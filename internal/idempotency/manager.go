package idempotency

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/backend"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/observability"
)

// OperationLease represents an acquired idempotency ownership lease for an in-flight request.
type OperationLease struct {
	ScopedKey   string
	ClientKey   string
	Fingerprint string
	OwnerToken  string
	Version     int64
	RouteOK     bool // True if the request route itself is explicitly opted-in
}

// Manager coordinates idempotency validation, fingerprinting, distributed acquisition,
// bounded waiting, response replay, and downstream cooperation checks.
type Manager struct {
	cfg      Config
	store    Store
	observer Observer
	logger   *slog.Logger
}

// NewManager initializes a Manager.
func NewManager(cfg Config, store Store, observer Observer, logger *slog.Logger) *Manager {
	if logger == nil {
		logger = slog.Default()
	}
	if cfg.HeaderName == "" {
		cfg.HeaderName = "Idempotency-Key"
	}
	if cfg.InProgressPoll <= 0 {
		cfg.InProgressPoll = 25 * time.Millisecond
	}
	if cfg.LeaseDuration <= 0 {
		cfg.LeaseDuration = 30 * time.Second
	}
	if cfg.TTL <= 0 {
		cfg.TTL = 24 * time.Hour
	}
	if cfg.MaxResponseBytes <= 0 {
		cfg.MaxResponseBytes = 1024 * 1024
	}
	if cfg.MaxRequestBytes <= 0 {
		cfg.MaxRequestBytes = 1024 * 1024
	}
	return &Manager{
		cfg:      cfg,
		store:    store,
		observer: observer,
		logger:   logger,
	}
}

// Config returns the active idempotency configuration.
func (m *Manager) Config() Config {
	return m.cfg
}

// IsEnabled reports whether idempotency handling is active.
func (m *Manager) IsEnabled() bool {
	return m.cfg.Enabled && m.store != nil
}

// IsBackendSupported reports whether the route or target backend explicitly supports
// the downstream idempotency cooperation contract.
func (m *Manager) IsBackendSupported(r *http.Request, b *backend.Backend) bool {
	if !m.cfg.Enabled || !m.cfg.RetryEnabled {
		return false
	}
	if m.cfg.AllowAllBackends {
		return true
	}
	if r != nil && IsRouteSupported(r.URL.Path, m.cfg.SupportedRoutes) {
		return true
	}
	if b != nil && b.IdempotencySupported() {
		return true
	}
	if b != nil {
		for _, id := range m.cfg.SupportedBackendIDs {
			if strings.TrimSpace(id) == b.ID() {
				return true
			}
		}
	}
	return false
}

// PrepareAndAcquire checks whether r carries an Idempotency-Key for a supported non-idempotent
// method. If so, it validates the key, buffers the bounded body for safe replay, acquires ownership,
// or writes the appropriate replay/conflict/error response directly and sets handled=true.
func (m *Manager) PrepareAndAcquire(w http.ResponseWriter, r *http.Request) (lease *OperationLease, handled bool) {
	if !m.cfg.Enabled || !IsMethodSupported(r.Method, m.cfg.SupportedMethods) {
		return nil, false
	}

	rawKey := r.Header.Get(m.cfg.HeaderName)
	if rawKey == "" {
		// No Idempotency-Key supplied: normal non-idempotent single-attempt path.
		return nil, false
	}

	if m.observer != nil {
		m.observer.IncIdempotencyRequest()
	}

	clientKey, err := ValidateKey(rawKey, m.cfg.MaxKeyLength)
	if err != nil {
		m.writeError(w, http.StatusBadRequest, "invalid_idempotency_key", err.Error())
		return nil, true
	}

	if m.store == nil {
		if m.observer != nil {
			m.observer.IncIdempotencyAcquisitionFailure()
		}
		if m.cfg.FailClosed {
			m.writeError(w, http.StatusServiceUnavailable, "idempotency_store_unavailable", "Idempotency store unavailable; request rejected to prevent duplicate side effects")
			return nil, true
		}
		return nil, false
	}

	bodyBytes, err := m.readAndRestoreBody(r)
	if err != nil {
		if errors.Is(err, ErrBodyTooLarge) {
			m.writeError(w, http.StatusRequestEntityTooLarge, "request_body_too_large", err.Error())
			return nil, true
		}
		m.writeError(w, http.StatusBadRequest, "invalid_request_body", "Failed to read request body")
		return nil, true
	}

	principal := ResolveScopePrincipal(r, m.cfg.UnauthScopeMode)
	route := NormalizeRoute(r)
	fp := ComputeFingerprint(r, bodyBytes, principal)
	scopedKey := BuildScopedKey(m.cfg.KeyPrefix, principal, r.Method, route, clientKey)
	ownerToken := NewOwnerToken()

	res, acqErr := m.acquireWithWait(r.Context(), scopedKey, fp, ownerToken)
	if acqErr != nil {
		if errors.Is(acqErr, context.Canceled) || r.Context().Err() != nil {
			return nil, true
		}
		if m.observer != nil {
			m.observer.IncIdempotencyRedisError()
			m.observer.IncIdempotencyAcquisitionFailure()
		}
		m.logger.ErrorContext(r.Context(), "Idempotency store error during acquisition",
			slog.String("requestId", observability.RequestIDFromContext(r.Context())),
			slog.Any("error", acqErr),
		)
		if m.cfg.FailClosed {
			m.writeError(w, http.StatusServiceUnavailable, "idempotency_store_unavailable", "Idempotency store unavailable; failing closed to prevent duplicate execution")
			return nil, true
		}
		return nil, false
	}

	switch res.Outcome {
	case OutcomeAcquired:
		if m.observer != nil {
			m.observer.IncIdempotencyRecordCreated()
		}
		m.logger.DebugContext(r.Context(), "Idempotency ownership acquired",
			slog.String("requestId", observability.RequestIDFromContext(r.Context())),
			slog.String("opId", ownerToken),
			slog.Int64("version", res.Version),
			slog.String("state", string(StateInProgress)),
		)
		// Ensure exact client key is preserved on outbound requests
		r.Header.Set(m.cfg.HeaderName, clientKey)
		return &OperationLease{
			ScopedKey:   scopedKey,
			ClientKey:   clientKey,
			Fingerprint: fp,
			OwnerToken:  ownerToken,
			Version:     res.Version,
			RouteOK:     IsRouteSupported(r.URL.Path, m.cfg.SupportedRoutes),
		}, false

	case OutcomeConflict:
		if m.observer != nil {
			m.observer.IncIdempotencyConflict()
		}
		m.writeError(w, http.StatusConflict, "idempotency_key_conflict", "Idempotency-Key was already used with a different request payload or parameters")
		return nil, true

	case OutcomeInProgress:
		if m.observer != nil {
			m.observer.IncIdempotencyInProgressDuplicate()
		}
		w.Header().Set("Retry-After", "1")
		m.writeError(w, http.StatusConflict, "idempotency_in_progress", "An operation with this Idempotency-Key is currently in progress")
		return nil, true

	case OutcomeReplay:
		if res.Replay == nil || res.Replay.Oversized {
			m.writeError(w, http.StatusConflict, "idempotency_replay_unavailable", "Original operation completed with an oversized response that cannot be replayed")
			return nil, true
		}
		if m.observer != nil {
			m.observer.IncIdempotencyReplay()
		}
		m.writeReplay(w, res.Replay)
		return nil, true

	case OutcomeFailed:
		if m.observer != nil {
			m.observer.IncIdempotencyAcquisitionFailure()
		}
		m.writeError(w, http.StatusBadGateway, "idempotency_operation_failed", "Previous operation for this Idempotency-Key failed terminally")
		return nil, true
	}

	return nil, false
}

func (m *Manager) acquireWithWait(ctx context.Context, scopedKey, fp, ownerToken string) (AcquireResult, error) {
	res, err := m.store.Acquire(ctx, scopedKey, fp, ownerToken, m.cfg.LeaseDuration, m.cfg.TTL)
	if err != nil || res.Outcome != OutcomeInProgress || m.cfg.InProgressWait <= 0 {
		return res, err
	}

	if m.observer != nil {
		m.observer.IncIdempotencyInProgressDuplicate()
	}

	deadline := time.Now().Add(m.cfg.InProgressWait)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return res, nil
		}
		wait := m.cfg.InProgressPoll
		if wait > remaining {
			wait = remaining
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return AcquireResult{}, ctx.Err()
		case <-timer.C:
		}

		res, err = m.store.Acquire(ctx, scopedKey, fp, ownerToken, m.cfg.LeaseDuration, m.cfg.TTL)
		if err != nil || res.Outcome != OutcomeInProgress {
			return res, err
		}
	}
}

func (m *Manager) readAndRestoreBody(r *http.Request) ([]byte, error) {
	if r.Body == nil || r.Body == http.NoBody {
		r.GetBody = func() (io.ReadCloser, error) {
			return http.NoBody, nil
		}
		return nil, nil
	}
	limited := io.LimitReader(r.Body, m.cfg.MaxRequestBytes+1)
	data, err := io.ReadAll(limited)
	_ = r.Body.Close()
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > m.cfg.MaxRequestBytes {
		return nil, ErrBodyTooLarge
	}
	r.Body = io.NopCloser(bytes.NewReader(data))
	r.ContentLength = int64(len(data))
	r.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(data)), nil
	}
	return data, nil
}

// Complete persists the completed response under the fencing lease.
func (m *Manager) Complete(ctx context.Context, lease *OperationLease, status int, headers http.Header, body []byte, oversized bool) {
	if lease == nil || m.store == nil {
		return
	}
	if oversized && m.observer != nil {
		m.observer.IncIdempotencyOversizedResponse()
	}
	// Use a bounded background context if client ctx was already done right at response completion
	opCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()

	if err := m.store.Complete(opCtx, lease.ScopedKey, lease.OwnerToken, lease.Version, status, headers, body, oversized, m.cfg.TTL); err != nil {
		if m.observer != nil && !errors.Is(err, ErrStaleOwner) {
			m.observer.IncIdempotencyRedisError()
		}
		m.logger.WarnContext(ctx, "Failed to mark idempotency record COMPLETED",
			slog.String("opId", lease.OwnerToken),
			slog.Int64("version", lease.Version),
			slog.Any("error", err),
		)
	}
}

// MarkRetryable transitions the lease to RETRYABLE after a safe pre-commit or retryable failure.
func (m *Manager) MarkRetryable(ctx context.Context, lease *OperationLease) {
	if lease == nil || m.store == nil {
		return
	}
	opCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	if err := m.store.MarkRetryable(opCtx, lease.ScopedKey, lease.OwnerToken, lease.Version, m.cfg.LeaseDuration); err != nil {
		if m.observer != nil && !errors.Is(err, ErrStaleOwner) {
			m.observer.IncIdempotencyRedisError()
		}
	}
}

// MarkFailed transitions the lease to terminal FAILED.
func (m *Manager) MarkFailed(ctx context.Context, lease *OperationLease) {
	if lease == nil || m.store == nil {
		return
	}
	opCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	if err := m.store.MarkFailed(opCtx, lease.ScopedKey, lease.OwnerToken, lease.Version, m.cfg.TTL); err != nil {
		if m.observer != nil && !errors.Is(err, ErrStaleOwner) {
			m.observer.IncIdempotencyRedisError()
		}
	}
}

// ReleaseLease releases an unused IN_PROGRESS lease (e.g. if no backend was ever contacted).
func (m *Manager) ReleaseLease(ctx context.Context, lease *OperationLease) {
	if lease == nil || m.store == nil {
		return
	}
	opCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	_ = m.store.ReleaseLease(opCtx, lease.ScopedKey, lease.OwnerToken, lease.Version)
}

func (m *Manager) writeReplay(w http.ResponseWriter, replay *ReplayResponse) {
	for k, vv := range replay.Headers {
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}
	w.Header().Set("X-Idempotency-Replay", "true")
	w.WriteHeader(replay.StatusCode)
	if len(replay.Body) > 0 {
		_, _ = w.Write(replay.Body)
	}
}

func (m *Manager) writeError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]any{
			"code":       code,
			"message":    message,
			"statusCode": status,
		},
		"timestamp": time.Now().UTC().Format(time.RFC3339Nano),
	})
}

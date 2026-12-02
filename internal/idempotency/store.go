package idempotency

import (
	"context"
	"net/http"
	"sync"
	"time"
)

// Store defines the atomic distributed idempotency record store contract.
type Store interface {
	Acquire(ctx context.Context, scopedKey, fingerprint, ownerToken string, leaseTTL, recordTTL time.Duration) (AcquireResult, error)
	Get(ctx context.Context, scopedKey string) (*Record, error)
	Complete(ctx context.Context, scopedKey, ownerToken string, version int64, status int, headers http.Header, body []byte, oversized bool, recordTTL time.Duration) error
	MarkRetryable(ctx context.Context, scopedKey, ownerToken string, version int64, leaseTTL time.Duration) error
	MarkFailed(ctx context.Context, scopedKey, ownerToken string, version int64, recordTTL time.Duration) error
	ReleaseLease(ctx context.Context, scopedKey, ownerToken string, version int64) error
	Ping(ctx context.Context) error
}

// MemoryStore is a concurrency-safe in-memory Store implementation used for unit tests
// and optional non-fail-closed fallback. It enforces identical fencing and lease-expiry rules.
type MemoryStore struct {
	mu          sync.Mutex
	records     map[string]*Record
	nowFn       func() time.Time
	maxInFlight int
}

// NewMemoryStore initializes a MemoryStore with an optional injectable clock.
func NewMemoryStore(maxInFlight int, nowFn func() time.Time) *MemoryStore {
	if nowFn == nil {
		nowFn = time.Now
	}
	if maxInFlight <= 0 {
		maxInFlight = 10000
	}
	return &MemoryStore{
		records:     make(map[string]*Record),
		nowFn:       nowFn,
		maxInFlight: maxInFlight,
	}
}

func (m *MemoryStore) evictExpiredLocked(now time.Time) {
	for k, rec := range m.records {
		if !rec.ExpiresAt.IsZero() && !now.Before(rec.ExpiresAt) {
			if rec.State == StateCompleted || rec.State == StateFailed || rec.State == StateRetryable {
				delete(m.records, k)
			}
		}
	}
}

// Acquire atomically claims ownership of scopedKey or returns replay/conflict/in-progress.
func (m *MemoryStore) Acquire(ctx context.Context, scopedKey, fingerprint, ownerToken string, leaseTTL, recordTTL time.Duration) (AcquireResult, error) {
	if err := ctx.Err(); err != nil {
		return AcquireResult{}, err
	}
	if leaseTTL <= 0 {
		leaseTTL = 30 * time.Second
	}

	now := m.nowFn()
	m.mu.Lock()
	defer m.mu.Unlock()

	m.evictExpiredLocked(now)

	rec, exists := m.records[scopedKey]
	if !exists {
		if len(m.records) >= m.maxInFlight {
			return AcquireResult{Outcome: OutcomeFailed}, ErrStoreUnavailable
		}
		newRec := &Record{
			ScopedKey:   scopedKey,
			Fingerprint: fingerprint,
			State:       StateInProgress,
			OwnerToken:  ownerToken,
			Version:     1,
			CreatedAt:   now,
			ExpiresAt:   now.Add(leaseTTL),
		}
		m.records[scopedKey] = newRec
		return AcquireResult{
			Outcome:    OutcomeAcquired,
			OwnerToken: ownerToken,
			Version:    1,
			Record:     cloneRecord(newRec),
		}, nil
	}

	if rec.Fingerprint != fingerprint {
		return AcquireResult{
			Outcome: OutcomeConflict,
			Version: rec.Version,
			Record:  cloneRecord(rec),
		}, nil
	}

	switch rec.State {
	case StateCompleted:
		if !rec.ExpiresAt.IsZero() && !now.Before(rec.ExpiresAt) {
			delete(m.records, scopedKey)
			newRec := &Record{
				ScopedKey:   scopedKey,
				Fingerprint: fingerprint,
				State:       StateInProgress,
				OwnerToken:  ownerToken,
				Version:     rec.Version + 1,
				CreatedAt:   now,
				ExpiresAt:   now.Add(leaseTTL),
			}
			m.records[scopedKey] = newRec
			return AcquireResult{
				Outcome:    OutcomeAcquired,
				OwnerToken: ownerToken,
				Version:    newRec.Version,
				Record:     cloneRecord(newRec),
			}, nil
		}
		return AcquireResult{
			Outcome: OutcomeReplay,
			Version: rec.Version,
			Replay:  cloneReplay(rec.Response),
			Record:  cloneRecord(rec),
		}, nil

	case StateFailed:
		return AcquireResult{
			Outcome: OutcomeFailed,
			Version: rec.Version,
			Record:  cloneRecord(rec),
		}, nil

	case StateRetryable:
		rec.State = StateInProgress
		rec.OwnerToken = ownerToken
		rec.Version++
		rec.ExpiresAt = now.Add(leaseTTL)
		return AcquireResult{
			Outcome:    OutcomeAcquired,
			OwnerToken: ownerToken,
			Version:    rec.Version,
			Record:     cloneRecord(rec),
		}, nil

	case StateInProgress:
		if !rec.ExpiresAt.IsZero() && !now.Before(rec.ExpiresAt) {
			// Lease expired / abandoned: take over with incremented fencing version
			rec.OwnerToken = ownerToken
			rec.Version++
			rec.ExpiresAt = now.Add(leaseTTL)
			return AcquireResult{
				Outcome:    OutcomeAcquired,
				OwnerToken: ownerToken,
				Version:    rec.Version,
				Record:     cloneRecord(rec),
			}, nil
		}
		return AcquireResult{
			Outcome: OutcomeInProgress,
			Version: rec.Version,
			Record:  cloneRecord(rec),
		}, nil
	}

	return AcquireResult{Outcome: OutcomeFailed}, ErrStoreUnavailable
}

// Get inspects an existing idempotency record.
func (m *MemoryStore) Get(ctx context.Context, scopedKey string) (*Record, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	now := m.nowFn()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.evictExpiredLocked(now)
	rec, ok := m.records[scopedKey]
	if !ok {
		return nil, ErrRecordNotFound
	}
	return cloneRecord(rec), nil
}

// Complete marks the record COMPLETED and stores the bounded replay response if ownerToken+version match.
func (m *MemoryStore) Complete(ctx context.Context, scopedKey, ownerToken string, version int64, status int, headers http.Header, body []byte, oversized bool, recordTTL time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if recordTTL <= 0 {
		recordTTL = 24 * time.Hour
	}
	now := m.nowFn()
	m.mu.Lock()
	defer m.mu.Unlock()

	rec, ok := m.records[scopedKey]
	if !ok || rec.OwnerToken != ownerToken || rec.Version != version {
		return ErrStaleOwner
	}

	var storedBody []byte
	if !oversized && len(body) > 0 {
		storedBody = make([]byte, len(body))
		copy(storedBody, body)
	}

	rec.State = StateCompleted
	rec.ExpiresAt = now.Add(recordTTL)
	rec.Response = &ReplayResponse{
		StatusCode:  status,
		Headers:     FilterReplayHeaders(headers),
		Body:        storedBody,
		Oversized:   oversized,
		CompletedAt: now,
	}
	return nil
}

// MarkRetryable marks an operation RETRYABLE if ownerToken+version match.
func (m *MemoryStore) MarkRetryable(ctx context.Context, scopedKey, ownerToken string, version int64, leaseTTL time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if leaseTTL <= 0 {
		leaseTTL = 30 * time.Second
	}
	now := m.nowFn()
	m.mu.Lock()
	defer m.mu.Unlock()

	rec, ok := m.records[scopedKey]
	if !ok || rec.OwnerToken != ownerToken || rec.Version != version {
		return ErrStaleOwner
	}
	rec.State = StateRetryable
	rec.ExpiresAt = now.Add(leaseTTL)
	return nil
}

// MarkFailed marks an operation terminally FAILED if ownerToken+version match.
func (m *MemoryStore) MarkFailed(ctx context.Context, scopedKey, ownerToken string, version int64, recordTTL time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if recordTTL <= 0 {
		recordTTL = 24 * time.Hour
	}
	now := m.nowFn()
	m.mu.Lock()
	defer m.mu.Unlock()

	rec, ok := m.records[scopedKey]
	if !ok || rec.OwnerToken != ownerToken || rec.Version != version {
		return ErrStaleOwner
	}
	rec.State = StateFailed
	rec.ExpiresAt = now.Add(recordTTL)
	return nil
}

// ReleaseLease removes an IN_PROGRESS lease if ownerToken+version still match.
func (m *MemoryStore) ReleaseLease(ctx context.Context, scopedKey, ownerToken string, version int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	rec, ok := m.records[scopedKey]
	if !ok || rec.OwnerToken != ownerToken || rec.Version != version {
		return ErrStaleOwner
	}
	if rec.State == StateInProgress {
		delete(m.records, scopedKey)
	}
	return nil
}

// Ping always succeeds for MemoryStore.
func (m *MemoryStore) Ping(ctx context.Context) error {
	return ctx.Err()
}

func cloneReplay(r *ReplayResponse) *ReplayResponse {
	if r == nil {
		return nil
	}
	cp := *r
	if r.Body != nil {
		cp.Body = make([]byte, len(r.Body))
		copy(cp.Body, r.Body)
	}
	if r.Headers != nil {
		cp.Headers = make(http.Header, len(r.Headers))
		for k, vv := range r.Headers {
			vcp := make([]string, len(vv))
			copy(vcp, vv)
			cp.Headers[k] = vcp
		}
	}
	return &cp
}

func cloneRecord(r *Record) *Record {
	if r == nil {
		return nil
	}
	cp := *r
	cp.Response = cloneReplay(r.Response)
	return &cp
}

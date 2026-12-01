package resilience

import (
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/backend"
)

var (
	ErrBreakerOpen        = errors.New("circuit breaker is open")
	ErrHalfOpenMaxProbes  = errors.New("circuit breaker in half-open state already has maximum probes active")
	ErrBreakerDisabled    = errors.New("circuit breaker is disabled")
	ErrBackendNotFound    = errors.New("backend not found in circuit breaker manager")
)

// Config defines thresholds and timings for circuit breaker operation.
type Config struct {
	Enabled           bool
	FailureThreshold  int
	Cooldown          time.Duration
	HalfOpenMaxProbes int
}

// DefaultConfig returns default circuit breaker settings matching Node.js config.security.circuitBreaker.
func DefaultConfig() Config {
	return Config{
		Enabled:           true,
		FailureThreshold:  5,
		Cooldown:          15 * time.Second,
		HalfOpenMaxProbes: 1,
	}
}

// BreakerState exposes an immutable snapshot of circuit breaker status matching Node.js getAllStates().
type BreakerState struct {
	BackendID           string               `json:"backendId"`
	URL                 string               `json:"url"`
	State               string               `json:"state"` // "CLOSED", "OPEN", "HALF_OPEN"
	CircuitState        backend.CircuitState `json:"circuitState"`
	ConsecutiveFailures int                  `json:"consecutiveFailures"`
	LastStateChange     string               `json:"lastStateChange"` // ISO-8601
	CooldownRemainingMs int64                `json:"cooldownRemainingMs"`
	LastError           string               `json:"lastError,omitempty"`
	HealthyInPool       bool                 `json:"healthyInPool"`
}

type backendBreaker struct {
	backendID           string
	consecutiveFailures int
	lastStateChange     time.Time
	lastError           string
}

// Manager coordinates three-state circuit breakers for backends in a backend.Pool.
// It uses Backend.CircuitState as the canonical source of truth for routing.
type Manager struct {
	mu       sync.RWMutex
	pool     *backend.Pool
	cfg      Config
	logger   *slog.Logger
	breakers map[string]*backendBreaker
	nowFunc  func() time.Time
}

// NewManager creates a new circuit breaker Manager.
func NewManager(pool *backend.Pool, cfg Config, logger *slog.Logger) *Manager {
	if cfg.FailureThreshold <= 0 {
		cfg.FailureThreshold = 5
	}
	if cfg.Cooldown <= 0 {
		cfg.Cooldown = 15 * time.Second
	}
	if cfg.HalfOpenMaxProbes <= 0 {
		cfg.HalfOpenMaxProbes = 1
	}
	if logger == nil {
		logger = slog.Default()
	}

	m := &Manager{
		pool:     pool,
		cfg:      cfg,
		logger:   logger,
		breakers: make(map[string]*backendBreaker),
	}

	if pool != nil {
		for _, b := range pool.Backends() {
			m.breakers[b.ID()] = &backendBreaker{
				backendID:       b.ID(),
				lastStateChange: m.now(),
			}
		}
	}

	return m
}

// SetClock injects a custom time provider for deterministic testing without sleep delays.
func (m *Manager) SetClock(fn func() time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nowFunc = fn
}

func (m *Manager) now() time.Time {
	if m.nowFunc != nil {
		return m.nowFunc()
	}
	return time.Now().UTC()
}

func (m *Manager) getOrCreateLocked(backendID string) *backendBreaker {
	b, exists := m.breakers[backendID]
	if !exists {
		b = &backendBreaker{
			backendID:       backendID,
			lastStateChange: m.now(),
		}
		m.breakers[backendID] = b
	}
	return b
}

// CheckAndTransitionCooldown checks if the backend is OPEN and its cooldown has expired.
// If expired, it transitions the backend to HALF_OPEN, making it eligible for 1 trial probe.
func (m *Manager) CheckAndTransitionCooldown(backendID string) bool {
	if !m.cfg.Enabled || m.pool == nil {
		return false
	}

	b, err := m.pool.Get(backendID)
	if err != nil {
		return false
	}

	if b.CircuitState() != backend.CircuitOpen {
		return false
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	rec := m.getOrCreateLocked(backendID)
	now := m.now()
	if now.Sub(rec.lastStateChange) >= m.cfg.Cooldown {
		// Cooldown elapsed -> transition to HALF_OPEN
		rec.lastStateChange = now
		b.SetCircuitState(backend.CircuitHalfOpen)
		m.logger.Info("Circuit breaker entered HALF_OPEN probe state",
			slog.String("backend", backendID),
			slog.Duration("cooldown", m.cfg.Cooldown),
		)
		return true
	}

	return false
}

// CheckAllCooldowns scans all backends in the pool and transitions any expired OPEN breakers to HALF_OPEN.
func (m *Manager) CheckAllCooldowns() {
	if !m.cfg.Enabled || m.pool == nil {
		return
	}
	for _, b := range m.pool.Backends() {
		m.CheckAndTransitionCooldown(b.ID())
	}
}

// CanExecute returns true if the backend can accept a request.
// If the breaker is OPEN and cooldown has expired, it atomically transitions to HALF_OPEN.
func (m *Manager) CanExecute(backendID string) bool {
	if !m.cfg.Enabled {
		return true
	}

	if m.pool == nil {
		return false
	}

	b, err := m.pool.Get(backendID)
	if err != nil {
		return false
	}

	state := b.CircuitState()
	if state == backend.CircuitClosed {
		return true
	}

	if state == backend.CircuitOpen {
		// Check cooldown expiration
		if m.CheckAndTransitionCooldown(backendID) {
			// Now HALF_OPEN, routability invariant will check if trial probe slot is free
			return b.IsRoutable()
		}
		return false
	}

	if state == backend.CircuitHalfOpen {
		return b.IsRoutable()
	}

	return true
}

// RecordSuccess records a successful user request.
// Invariant: If state was HALF_OPEN or OPEN, transitions to CLOSED and resets failures.
func (m *Manager) RecordSuccess(backendID string) {
	if !m.cfg.Enabled {
		return
	}

	if m.pool != nil {
		if b, err := m.pool.Get(backendID); err == nil {
			errProbe := b.ReportProbeResult(true)
			if errProbe == nil {
				m.logger.Info("Circuit breaker restored to CLOSED upon successful trial probe",
					slog.String("backend", backendID),
				)
			} else if errProbe == backend.ErrStaleProbeReport {
				m.logger.Warn("Ignoring stale probe success report", slog.String("backend", backendID))
				return
			} else if b.CircuitState() == backend.CircuitOpen {
				b.SetCircuitState(backend.CircuitClosed)
			}
		}
	}

	m.mu.Lock()
	rec := m.getOrCreateLocked(backendID)
	rec.consecutiveFailures = 0
	rec.lastError = ""
	m.mu.Unlock()
}

// RecordFailure records an upstream transport failure or HTTP 5xx response.
// Invariant:
// - If state was HALF_OPEN, immediately trips back to OPEN.
// - If state was CLOSED and consecutiveFailures >= FailureThreshold, trips to OPEN.
// - Late/stale probe failures (e.g. following admin reset) are safely ignored without reopening.
func (m *Manager) RecordFailure(backendID string, errorOrStatus string) {
	if !m.cfg.Enabled {
		return
	}

	if m.pool == nil {
		return
	}

	b, err := m.pool.Get(backendID)
	if err != nil {
		return
	}

	// Check if this was a trial probe report
	errProbe := b.ReportProbeResult(false)
	if errProbe == nil {
		// Valid trial probe failed: re-trip to OPEN
		m.mu.Lock()
		rec := m.getOrCreateLocked(backendID)
		rec.consecutiveFailures++
		rec.lastError = errorOrStatus
		rec.lastStateChange = m.now()
		m.mu.Unlock()
		m.logger.Warn("HALF_OPEN probe failed; re-tripping circuit breaker to OPEN",
			slog.String("backend", backendID),
			slog.String("reason", errorOrStatus),
		)
		return
	} else if errProbe == backend.ErrStaleProbeReport {
		// Stale probe (e.g. admin reset occurred while probe was in-flight):
		// Must not count as failure or reopen the newer circuit state
		m.logger.Warn("Ignoring stale probe failure report",
			slog.String("backend", backendID),
			slog.Any("error", errProbe),
		)
		return
	}

	// Normal failure accounting for non-probe requests on CLOSED breaker
	m.mu.Lock()
	rec := m.getOrCreateLocked(backendID)
	rec.consecutiveFailures++
	rec.lastError = errorOrStatus
	failures := rec.consecutiveFailures
	m.mu.Unlock()

	m.logger.Warn("Circuit breaker recorded failure",
		slog.String("backend", backendID),
		slog.Int("failures", failures),
		slog.String("error", errorOrStatus),
	)

	if b.CircuitState() == backend.CircuitClosed && failures >= m.cfg.FailureThreshold {
		// Threshold reached: trip to OPEN
		b.SetCircuitState(backend.CircuitOpen)
		m.mu.Lock()
		rec.lastStateChange = m.now()
		m.mu.Unlock()
		m.logger.Error("Circuit breaker tripped to OPEN after consecutive failures reached threshold",
			slog.String("backend", backendID),
			slog.Int("threshold", m.cfg.FailureThreshold),
			slog.String("lastError", errorOrStatus),
		)
	}
}

// Reset manually forces a circuit breaker back to CLOSED.
func (m *Manager) Reset(backendID string) error {
	if m.pool == nil {
		return ErrBackendNotFound
	}

	b, err := m.pool.Get(backendID)
	if err != nil {
		return err
	}

	m.mu.Lock()
	rec := m.getOrCreateLocked(backendID)
	rec.consecutiveFailures = 0
	rec.lastError = ""
	rec.lastStateChange = m.now()
	m.mu.Unlock()

	b.SetCircuitState(backend.CircuitClosed)
	m.logger.Info("Circuit breaker manually reset to CLOSED", slog.String("backend", backendID))
	return nil
}

// ResetAll resets circuit breakers across all backends in the pool.
func (m *Manager) ResetAll() {
	if m.pool == nil {
		return
	}
	for _, b := range m.pool.Backends() {
		_ = m.Reset(b.ID())
	}
}

// GetBreakerState returns the status snapshot for a single backend breaker.
func (m *Manager) GetBreakerState(backendID string) (*BreakerState, error) {
	if m.pool == nil {
		return nil, ErrBackendNotFound
	}

	b, err := m.pool.Get(backendID)
	if err != nil {
		return nil, err
	}

	m.mu.RLock()
	rec := m.getOrCreateLocked(backendID)
	failures := rec.consecutiveFailures
	lastErr := rec.lastError
	changeTime := rec.lastStateChange
	m.mu.RUnlock()

	circuitState := b.CircuitState()
	stateStr := "CLOSED"
	switch circuitState {
	case backend.CircuitClosed:
		stateStr = "CLOSED"
	case backend.CircuitOpen:
		stateStr = "OPEN"
	case backend.CircuitHalfOpen:
		stateStr = "HALF_OPEN"
	}

	now := m.now()
	var cooldownRemaining int64
	if circuitState == backend.CircuitOpen {
		elapsed := now.Sub(changeTime)
		if elapsed < m.cfg.Cooldown {
			cooldownRemaining = (m.cfg.Cooldown - elapsed).Milliseconds()
		}
	}

	snap := b.Snapshot()

	return &BreakerState{
		BackendID:           b.ID(),
		URL:                 b.URL(),
		State:               stateStr,
		CircuitState:        circuitState,
		ConsecutiveFailures: failures,
		LastStateChange:     changeTime.Format(time.RFC3339Nano),
		CooldownRemainingMs: cooldownRemaining,
		LastError:           lastErr,
		HealthyInPool:       snap.Routable,
	}, nil
}

// GetAllStates returns status snapshots for all backend breakers in pool order.
func (m *Manager) GetAllStates() []*BreakerState {
	if m.pool == nil {
		return nil
	}

	backends := m.pool.Backends()
	result := make([]*BreakerState, 0, len(backends))

	for _, b := range backends {
		if state, err := m.GetBreakerState(b.ID()); err == nil {
			result = append(result, state)
		}
	}

	return result
}

// Enabled returns whether the circuit breaker subsystem is enabled.
func (m *Manager) Enabled() bool {
	return m.cfg.Enabled
}

// FailureThreshold returns the configured failure threshold.
func (m *Manager) FailureThreshold() int {
	return m.cfg.FailureThreshold
}

// Cooldown returns the configured cooldown duration.
func (m *Manager) Cooldown() time.Duration {
	return m.cfg.Cooldown
}

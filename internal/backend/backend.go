package backend

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Sentinel errors for backend operations.
var (
	ErrDuplicateBackend     = errors.New("backend with ID already exists")
	ErrBackendNotFound      = errors.New("backend not found")
	ErrInvalidURL           = errors.New("invalid backend URL")
	ErrEmptyBackendID       = errors.New("backend ID cannot be empty")
	ErrNegativeWeight       = errors.New("backend weight cannot be negative")
	ErrBackendNotRoutable   = errors.New("backend is not eligible for routing")
	ErrNegativeConnections  = errors.New("active connections cannot be negative")
	ErrBackendDraining      = errors.New("backend is draining")
	ErrBackendAdminDisabled = errors.New("backend is administratively disabled")
	ErrBackendRemoved       = errors.New("backend has been removed from pool")
	ErrNoProbeActive        = errors.New("no trial probe currently active on backend")
	ErrStaleProbeReport     = errors.New("stale probe report ignored")
)

// AdminState represents manual administrative operational status.
type AdminState int

const (
	AdminNormal AdminState = iota
	AdminDisabled
)

func (s AdminState) String() string {
	switch s {
	case AdminNormal:
		return "normal"
	case AdminDisabled:
		return "disabled"
	default:
		return fmt.Sprintf("AdminState(%d)", s)
	}
}

// DrainState represents connection draining (maintenance mode).
type DrainState int

const (
	DrainNone DrainState = iota
	DrainDraining
	DrainOffline
)

func (s DrainState) String() string {
	switch s {
	case DrainNone:
		return "none"
	case DrainDraining:
		return "draining"
	case DrainOffline:
		return "offline"
	default:
		return fmt.Sprintf("DrainState(%d)", s)
	}
}

// HealthState represents proactive health monitoring status.
type HealthState int

const (
	HealthHealthy HealthState = iota
	HealthDegraded
	HealthUnhealthy
)

func (s HealthState) String() string {
	switch s {
	case HealthHealthy:
		return "healthy"
	case HealthDegraded:
		return "degraded"
	case HealthUnhealthy:
		return "unhealthy"
	default:
		return fmt.Sprintf("HealthState(%d)", s)
	}
}

// CircuitState represents reactive circuit breaker status.
type CircuitState int

const (
	CircuitClosed CircuitState = iota
	CircuitOpen
	CircuitHalfOpen
)

func (s CircuitState) String() string {
	switch s {
	case CircuitClosed:
		return "closed"
	case CircuitOpen:
		return "open"
	case CircuitHalfOpen:
		return "half-open"
	default:
		return fmt.Sprintf("CircuitState(%d)", s)
	}
}

// Backend represents a single upstream server target in SentinelADC.
type Backend struct {
	id     string
	rawURL string
	parsed *url.URL

	mu                   sync.RWMutex
	weight               int
	adminState           AdminState
	drainState           DrainState
	drainStart           *time.Time
	drainEpoch           uint64 // Incremented on every drain start, undrain, or drain replacement
	healthState          HealthState
	circuitState         CircuitState
	circuitEpoch         uint64 // Incremented on every circuit state change
	halfOpenProbe        bool   // True if trial probe in CircuitHalfOpen is currently reserved/active
	probeEpoch           uint64 // The circuitEpoch when current trial probe was reserved
	removed              bool   // True if backend was explicitly removed from pool
	idempotencySupported bool   // True if backend implements the downstream idempotency contract

	// activeConnections tracks active concurrent requests.
	// Atomic access ensures lock-free connection counting, but routing acquisition
	// and state changes synchronize via mu to guarantee invariant consistency.
	activeConnections atomic.Int64

	// onDrainComplete callback invoked when activeConnections drops to 0 during DrainDraining.
	onDrainComplete func(*Backend, uint64)
}

// BackendConfig holds creation parameters for a Backend.
type BackendConfig struct {
	ID     string
	URL    string
	Weight int
}

// NewBackend validates parameters and initializes a new Backend.
func NewBackend(cfg BackendConfig) (*Backend, error) {
	id := strings.TrimSpace(cfg.ID)
	if id == "" {
		return nil, ErrEmptyBackendID
	}

	trimmedURL := strings.TrimRight(strings.TrimSpace(cfg.URL), "/")
	parsed, err := url.Parse(trimmedURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return nil, fmt.Errorf("%w: %q", ErrInvalidURL, cfg.URL)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, fmt.Errorf("%w: scheme must be http or https (%s)", ErrInvalidURL, parsed.Scheme)
	}

	weight := cfg.Weight
	if weight < 0 {
		return nil, ErrNegativeWeight
	}
	if weight == 0 {
		weight = 1
	}

	return &Backend{
		id:           id,
		rawURL:       trimmedURL,
		parsed:       parsed,
		weight:       weight,
		adminState:   AdminNormal,
		drainState:   DrainNone,
		drainEpoch:   0,
		healthState:  HealthHealthy,
		circuitState: CircuitClosed,
		circuitEpoch: 0,
	}, nil
}

// ID returns the unique backend identifier.
func (b *Backend) ID() string {
	return b.id
}

// URL returns the canonical backend base URL string.
func (b *Backend) URL() string {
	return b.rawURL
}

// ParsedURL returns a shallow copy of the parsed URL.
func (b *Backend) ParsedURL() *url.URL {
	u := *b.parsed
	return &u
}

// Weight returns the current routing weight.
func (b *Backend) Weight() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.weight
}

// SetWeight updates the routing weight.
func (b *Backend) SetWeight(weight int) error {
	if weight < 0 {
		return ErrNegativeWeight
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.weight = weight
	return nil
}

// ActiveConnections returns the current active connection count.
func (b *Backend) ActiveConnections() int64 {
	return b.activeConnections.Load()
}

// IsRemoved returns whether the backend has been marked removed from pool.
func (b *Backend) IsRemoved() bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.removed
}

// MarkRemoved flags the backend as removed from the pool.
// Any subsequent TryAcquireForRouting will immediately fail with ErrBackendRemoved.
func (b *Backend) MarkRemoved() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.removed = true
}

// Snapshot captures an immutable point-in-time view of backend state.
type Snapshot struct {
	ID                string       `json:"id"`
	URL               string       `json:"url"`
	Weight            int          `json:"weight"`
	Healthy           bool         `json:"healthy"`
	Status            string       `json:"status"` // Node compatibility: "healthy", "degraded", "unhealthy", "draining", "offline"
	AdminDisabled     bool         `json:"adminDisabled"`
	AdminState        AdminState   `json:"adminState"`
	DrainState        DrainState   `json:"drainState"`
	DrainStartTime    *time.Time   `json:"drainStartTime,omitempty"`
	DrainEpoch        uint64       `json:"drainEpoch"`
	HealthState       HealthState  `json:"healthState"`
	CircuitState      CircuitState `json:"circuitState"`
	ActiveConnections int64        `json:"activeConnections"`
	Routable          bool         `json:"routable"`
	Removed           bool         `json:"removed"`
}

// Snapshot produces an immutable snapshot of the backend's current state.
func (b *Backend) Snapshot() Snapshot {
	b.mu.RLock()
	defer b.mu.RUnlock()

	activeConns := b.activeConnections.Load()
	routable := b.isRoutableLocked()

	// Compute legacy Node.js "status" and "healthy" fields
	statusStr := "healthy"
	isHealthyBool := true

	if b.adminState == AdminDisabled {
		statusStr = "unhealthy"
		isHealthyBool = false
	} else if b.drainState == DrainDraining {
		statusStr = "draining"
		isHealthyBool = false
	} else if b.drainState == DrainOffline {
		statusStr = "offline"
		isHealthyBool = false
	} else if b.circuitState == CircuitOpen {
		statusStr = "unhealthy"
		isHealthyBool = false
	} else {
		switch b.healthState {
		case HealthHealthy:
			statusStr = "healthy"
			isHealthyBool = true
		case HealthDegraded:
			statusStr = "degraded"
			isHealthyBool = true
		case HealthUnhealthy:
			statusStr = "unhealthy"
			isHealthyBool = false
		}
	}

	var drainTimeCopy *time.Time
	if b.drainStart != nil {
		t := *b.drainStart
		drainTimeCopy = &t
	}

	return Snapshot{
		ID:                b.id,
		URL:               b.rawURL,
		Weight:            b.weight,
		Healthy:           isHealthyBool,
		Status:            statusStr,
		AdminDisabled:     b.adminState == AdminDisabled,
		AdminState:        b.adminState,
		DrainState:        b.drainState,
		DrainStartTime:    drainTimeCopy,
		DrainEpoch:        b.drainEpoch,
		HealthState:       b.healthState,
		CircuitState:      b.circuitState,
		ActiveConnections: activeConns,
		Routable:          routable,
		Removed:           b.removed,
	}
}

// isRoutableLocked evaluates the combined routability invariant while holding b.mu.
// Invariant Precedence:
// 1. Removed: b.removed => strictly unroutable
// 2. AdminState: AdminDisabled => strictly unroutable
// 3. DrainState: DrainDraining or DrainOffline => strictly unroutable
// 4. HealthState: HealthUnhealthy => strictly unroutable
// 5. CircuitState: CircuitOpen => unroutable; CircuitHalfOpen => allows exactly one trial probe
func (b *Backend) isRoutableLocked() bool {
	if b.removed {
		return false
	}
	if b.adminState == AdminDisabled {
		return false
	}
	if b.drainState != DrainNone {
		return false
	}
	if b.healthState == HealthUnhealthy {
		return false
	}
	if b.circuitState == CircuitOpen {
		return false
	}
	if b.circuitState == CircuitHalfOpen && b.halfOpenProbe {
		// A trial probe is already in-flight; do not admit additional routing
		return false
	}
	return true
}

// IsRoutable returns whether the backend is currently eligible to accept new traffic.
func (b *Backend) IsRoutable() bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.isRoutableLocked()
}

// TryAcquireForRouting atomically verifies routability invariants and increments activeConnections.
// Returns a release function if successful, or nil and an error (ErrBackendNotRoutable or ErrBackendRemoved).
//
// Concurrency Guarantees:
//  1. Atomically checked and reserved inside b.mu.Lock().
//  2. If in CircuitHalfOpen, claims the single trial probe slot (halfOpenProbe = true) and captures probeEpoch.
//     NOTE: Unlike connection accounting, trial probe outcome must be explicitly reported
//     via ReportProbeResult(success). Calling the returned release() closure decrements activeConnections
//     WITHOUT resetting halfOpenProbe, avoiding probe leaking on uncompleted requests.
//  3. Returns a release closure protected by sync.Once that decrements activeConnections exactly once.
func (b *Backend) TryAcquireForRouting() (func(), error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.removed {
		return nil, ErrBackendRemoved
	}

	if !b.isRoutableLocked() {
		return nil, ErrBackendNotRoutable
	}

	if b.circuitState == CircuitHalfOpen {
		b.halfOpenProbe = true
		b.probeEpoch = b.circuitEpoch
	}

	b.activeConnections.Add(1)

	var once sync.Once
	release := func() {
		once.Do(func() {
			b.releaseConnection()
		})
	}

	return release, nil
}

// releaseConnection safely decrements the connection counter and triggers drain completion callback if needed.
// Does NOT touch halfOpenProbe (which must be concluded via ReportProbeResult).
func (b *Backend) releaseConnection() {
	b.mu.Lock()
	newCount := b.activeConnections.Add(-1)
	if newCount < 0 {
		b.activeConnections.Store(0)
		b.mu.Unlock()
		panic(fmt.Sprintf("sentinel: activeConnections became negative for backend %s", b.id))
	}

	var cb func(*Backend, uint64)
	epoch := b.drainEpoch
	if b.drainState == DrainDraining && newCount == 0 && b.onDrainComplete != nil {
		cb = b.onDrainComplete
		b.onDrainComplete = nil // Ensure callback is invoked only once per drain epoch
	}
	b.mu.Unlock()

	// Execute callback outside b.mu to prevent lock inversion
	if cb != nil {
		go cb(b, epoch)
	}
}

// ReportProbeResult explicitly completes an active HALF_OPEN trial probe.
// Transitions:
// - success = true: CircuitHalfOpen -> CircuitClosed, halfOpenProbe reset.
// - success = false: CircuitHalfOpen -> CircuitOpen, halfOpenProbe reset.
//
// Stale reports (where circuit state/epoch changed before report) are safely ignored and return ErrStaleProbeReport.
func (b *Backend) ReportProbeResult(success bool) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if !b.halfOpenProbe {
		return ErrNoProbeActive
	}

	if b.circuitState != CircuitHalfOpen || b.probeEpoch != b.circuitEpoch {
		b.halfOpenProbe = false
		return ErrStaleProbeReport
	}

	b.halfOpenProbe = false
	b.circuitEpoch++

	if success {
		b.circuitState = CircuitClosed
	} else {
		b.circuitState = CircuitOpen
	}

	return nil
}

// CancelProbe abandons an active HALF_OPEN probe (e.g. proxy timeout/cancellation)
// without recording a definitive success or failure, allowing a retry or state re-evaluation.
func (b *Backend) CancelProbe() error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.circuitState != CircuitHalfOpen || !b.halfOpenProbe {
		return ErrNoProbeActive
	}

	b.halfOpenProbe = false
	return nil
}

// SetAdminState updates the administrative state.
// Setting AdminDisabled prevents any future routing acquisitions.
func (b *Backend) SetAdminState(state AdminState) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.adminState = state
}

// AdminState returns the current administrative state.
func (b *Backend) AdminState() AdminState {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.adminState
}

// StartDrain transitions backend into DrainDraining.
// If activeConnections is already 0, it transitions immediately to DrainOffline.
// Returns the drainEpoch and whether it transitioned directly to DrainOffline.
func (b *Backend) StartDrain(onComplete func(*Backend, uint64)) (epoch uint64, immediatelyOffline bool) {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.drainEpoch++
	epoch = b.drainEpoch

	now := time.Now()
	b.drainStart = &now
	b.onDrainComplete = onComplete

	if b.activeConnections.Load() == 0 {
		b.drainState = DrainOffline
		b.onDrainComplete = nil
		return epoch, true
	}

	b.drainState = DrainDraining
	return epoch, false
}

// CompleteDrain marks connection draining as finished for a specific drainEpoch.
// If expectedEpoch is non-zero, it verifies that the backend is still in the same drainEpoch and DrainDraining.
// Returns true if state transitioned to DrainOffline, false if rejected due to stale epoch.
func (b *Backend) CompleteDrain(expectedEpoch uint64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()

	if expectedEpoch != 0 && b.drainEpoch != expectedEpoch {
		return false
	}

	if b.drainState != DrainDraining {
		return false
	}

	b.drainState = DrainOffline
	b.onDrainComplete = nil
	return true
}

// Undrain cancels draining and restores DrainNone, incrementing drainEpoch so any pending timers become stale.
// Preserves HealthState untouched.
func (b *Backend) Undrain() uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.drainEpoch++
	b.drainState = DrainNone
	b.drainStart = nil
	b.onDrainComplete = nil
	return b.drainEpoch
}

// DrainState returns the current drain state.
func (b *Backend) DrainState() DrainState {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.drainState
}

// DrainEpoch returns the current drain generation epoch.
func (b *Backend) DrainEpoch() uint64 {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.drainEpoch
}

// SetHealthState updates the health monitor state.
func (b *Backend) SetHealthState(state HealthState) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.healthState = state
}

// HealthState returns the current proactive health state.
func (b *Backend) HealthState() HealthState {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.healthState
}

// SetCircuitState updates the circuit breaker state and increments circuitEpoch.
func (b *Backend) SetCircuitState(state CircuitState) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.circuitState = state
	b.circuitEpoch++
}

// CircuitState returns the current reactive circuit breaker state.
func (b *Backend) CircuitState() CircuitState {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.circuitState
}

// CircuitEpoch returns the current circuit breaker epoch.
func (b *Backend) CircuitEpoch() uint64 {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.circuitEpoch
}

// IdempotencySupported reports whether this backend implements the downstream idempotency contract.
func (b *Backend) IdempotencySupported() bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.idempotencySupported
}

// SetIdempotencySupported configures whether this backend implements the downstream idempotency contract.
func (b *Backend) SetIdempotencySupported(supported bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.idempotencySupported = supported
}

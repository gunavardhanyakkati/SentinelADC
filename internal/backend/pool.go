package backend

import (
	"errors"
	"fmt"
	"sync"
	"time"
)

// Sentinel error for routing selection failure.
var (
	ErrNoRoutableBackend = errors.New("no routable backend candidate available in pool")
)

// Pool manages a thread-safe collection of Backend instances.
type Pool struct {
	mu           sync.RWMutex
	backends     map[string]*Backend
	order        []string // Stable insertion order for deterministic inspection
	drainManager *DrainManager
}

// NewPool initializes an empty Pool.
func NewPool() *Pool {
	return &Pool{
		backends: make(map[string]*Backend),
		order:    make([]string, 0),
	}
}

// AttachDrainManager links a DrainManager with this Pool.
func (p *Pool) AttachDrainManager(dm *DrainManager) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.drainManager = dm
}

// NewPoolFromURLs initializes a Pool given a list of backend URL strings.
// Assigns IDs in "backend-1", "backend-2", ... format and staggered weights (3, 2, 1, 1...)
// matching Node.js config/backends.js.
func NewPoolFromURLs(urls []string) (*Pool, error) {
	p := NewPool()
	for i, rawURL := range urls {
		id := fmt.Sprintf("backend-%d", i+1)
		weight := 1
		if i == 0 {
			weight = 3
		} else if i == 1 {
			weight = 2
		}

		b, err := NewBackend(BackendConfig{
			ID:     id,
			URL:    rawURL,
			Weight: weight,
		})
		if err != nil {
			return nil, fmt.Errorf("failed to initialize backend %q: %w", rawURL, err)
		}

		if err := p.Add(b); err != nil {
			return nil, err
		}
	}
	return p, nil
}

// Add registers a new backend into the pool. Returns ErrDuplicateBackend if the ID already exists.
func (p *Pool) Add(b *Backend) error {
	if b == nil {
		return ErrEmptyBackendID
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if _, exists := p.backends[b.ID()]; exists {
		return fmt.Errorf("%w: %q", ErrDuplicateBackend, b.ID())
	}

	p.backends[b.ID()] = b
	p.order = append(p.order, b.ID())
	return nil
}

// Get returns the backend with the specified ID or ErrBackendNotFound.
func (p *Pool) Get(id string) (*Backend, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()

	b, exists := p.backends[id]
	if !exists {
		return nil, fmt.Errorf("%w: %q", ErrBackendNotFound, id)
	}
	return b, nil
}

// Remove removes a backend from the pool by ID.
//
// Concurrency & Removal Semantics:
//  1. Backend is immediately flagged with b.MarkRemoved() under lock.
//     Any caller holding a stale reference from RoutableBackends() will receive
//     ErrBackendRemoved upon calling TryAcquireForRouting().
//  2. Any active drain timer in DrainManager is cancelled and purged.
//  3. Existing in-flight connections on the backend are NOT aborted; they release independently.
func (p *Pool) Remove(id string) (*Backend, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	b, exists := p.backends[id]
	if !exists {
		return nil, fmt.Errorf("%w: %q", ErrBackendNotFound, id)
	}

	b.MarkRemoved()
	delete(p.backends, id)

	newOrder := make([]string, 0, len(p.order)-1)
	for _, curID := range p.order {
		if curID != id {
			newOrder = append(newOrder, curID)
		}
	}
	p.order = newOrder

	if p.drainManager != nil {
		p.drainManager.CancelDrain(id)
	}

	return b, nil
}

// Len returns the total number of backends in the pool.
func (p *Pool) Len() int {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return len(p.backends)
}

// Snapshots returns point-in-time snapshots for all backends in insertion order.
func (p *Pool) Snapshots() []Snapshot {
	p.mu.RLock()
	defer p.mu.RUnlock()

	result := make([]Snapshot, 0, len(p.order))
	for _, id := range p.order {
		if b, ok := p.backends[id]; ok {
			result = append(result, b.Snapshot())
		}
	}
	return result
}

// Backends returns a slice of references to all backends in insertion order.
func (p *Pool) Backends() []*Backend {
	p.mu.RLock()
	defer p.mu.RUnlock()

	result := make([]*Backend, 0, len(p.order))
	for _, id := range p.order {
		if b, ok := p.backends[id]; ok {
			result = append(result, b)
		}
	}
	return result
}

// RoutableBackends returns all backends that currently satisfy the routability invariant.
// NOTE: This returns a point-in-time snapshot of candidates. Downstream consumers (Stage 3)
// MUST call TryAcquireForRouting() on the chosen backend, which atomically verifies
// all invariants before incrementing active connection counts.
func (p *Pool) RoutableBackends() []*Backend {
	p.mu.RLock()
	defer p.mu.RUnlock()

	result := make([]*Backend, 0, len(p.order))
	for _, id := range p.order {
		if b, ok := p.backends[id]; ok && b.IsRoutable() {
			result = append(result, b)
		}
	}
	return result
}

// AcquireRoutable executes a caller-provided selector over routable candidates and attempts atomic acquisition.
// If the selected candidate fails TryAcquireForRouting (e.g. concurrent state change or removal),
// it retries candidate evaluation until a backend is acquired or all candidates are exhausted.
//
// Crucially, the global Pool lock is NOT held during the caller's selector execution or backend acquisition.
func (p *Pool) AcquireRoutable(selectFunc func([]*Backend) *Backend) (*Backend, func(), error) {
	if selectFunc == nil {
		return nil, nil, errors.New("selector function cannot be nil")
	}

	candidates := p.RoutableBackends()
	if len(candidates) == 0 {
		return nil, nil, ErrNoRoutableBackend
	}

	// Make a working copy so failed candidates can be filtered out
	available := make([]*Backend, len(candidates))
	copy(available, candidates)

	for len(available) > 0 {
		selected := selectFunc(available)
		if selected == nil {
			return nil, nil, ErrNoRoutableBackend
		}

		release, err := selected.TryAcquireForRouting()
		if err == nil {
			return selected, release, nil
		}

		// Candidate failed acquisition (e.g., state changed concurrently); filter and retry
		newAvailable := make([]*Backend, 0, len(available)-1)
		for _, b := range available {
			if b.ID() != selected.ID() {
				newAvailable = append(newAvailable, b)
			}
		}
		available = newAvailable
	}

	return nil, nil, ErrNoRoutableBackend
}

// DrainTimerEntry holds timer details and generation token for scheduled drain deadlines.
type DrainTimerEntry struct {
	timer *time.Timer
	epoch uint64
}

// DrainManager coordinates graceful connection draining and maintenance timeouts across backends in a Pool.
type DrainManager struct {
	pool   *Pool
	mu     sync.Mutex
	timers map[string]DrainTimerEntry
}

// NewDrainManager creates a new DrainManager for a Pool.
func NewDrainManager(pool *Pool) *DrainManager {
	dm := &DrainManager{
		pool:   pool,
		timers: make(map[string]DrainTimerEntry),
	}
	pool.AttachDrainManager(dm)
	return dm
}

// DrainResult represents the response for a drain initiation or cancellation.
type DrainResult struct {
	Message string   `json:"message"`
	Backend Snapshot `json:"backend"`
}

// DrainBackend initiates connection draining on the given backend with a safety timeout.
//
// Generation & Cancellation Guarantees:
//  1. Any existing timer for this backend is cancelled under dm.mu.
//  2. b.StartDrain() atomically increments b.drainEpoch and sets drainState = DrainDraining.
//  3. A safety timer is scheduled capturing the exact drainEpoch.
//  4. When the timer expires, it calls b.CompleteDrain(epoch). If b.drainEpoch != epoch
//     (due to undrain or a newer drain), the transition is safely ignored.
func (dm *DrainManager) DrainBackend(id string, timeoutSec int) (*DrainResult, error) {
	b, err := dm.pool.Get(id)
	if err != nil {
		return nil, err
	}

	if timeoutSec <= 0 {
		timeoutSec = 30
	}

	dm.mu.Lock()
	defer dm.mu.Unlock()

	if b.DrainState() == DrainDraining {
		return &DrainResult{
			Message: fmt.Sprintf("Backend %s is already draining", id),
			Backend: b.Snapshot(),
		}, nil
	}

	// Cancel any existing timer for this backend
	if entry, exists := dm.timers[id]; exists {
		entry.timer.Stop()
		delete(dm.timers, id)
	}

	epoch, immediatelyOffline := b.StartDrain(func(target *Backend, cbEpoch uint64) {
		dm.mu.Lock()
		if entry, ok := dm.timers[target.ID()]; ok && entry.epoch == cbEpoch {
			entry.timer.Stop()
			delete(dm.timers, target.ID())
		}
		dm.mu.Unlock()

		target.CompleteDrain(cbEpoch)
	})

	if immediatelyOffline {
		return &DrainResult{
			Message: fmt.Sprintf("Backend %s had 0 active connections; transitioned directly to OFFLINE", id),
			Backend: b.Snapshot(),
		}, nil
	}

	timer := time.AfterFunc(time.Duration(timeoutSec)*time.Second, func() {
		dm.mu.Lock()
		if entry, ok := dm.timers[id]; ok && entry.epoch == epoch {
			delete(dm.timers, id)
		}
		dm.mu.Unlock()

		b.CompleteDrain(epoch)
	})

	dm.timers[id] = DrainTimerEntry{
		timer: timer,
		epoch: epoch,
	}

	return &DrainResult{
		Message: fmt.Sprintf("Connection drain initiated for %s. Waiting for %d active connections to finish (timeout: %ds)",
			id, b.ActiveConnections(), timeoutSec),
		Backend: b.Snapshot(),
	}, nil
}

// UndrainBackend cancels an active drain, cancels any scheduled timer, and restores DrainNone.
// Preserves underlying HealthState.
func (dm *DrainManager) UndrainBackend(id string) (*DrainResult, error) {
	b, err := dm.pool.Get(id)
	if err != nil {
		return nil, err
	}

	dm.mu.Lock()
	if entry, exists := dm.timers[id]; exists {
		entry.timer.Stop()
		delete(dm.timers, id)
	}
	dm.mu.Unlock()

	b.Undrain()
	snap := b.Snapshot()

	statusMsg := "RESTORED to routing pool"
	if !snap.Routable {
		statusMsg = "undrained but remains UNROUTABLE due to health/admin state (" + snap.Status + ")"
	}

	return &DrainResult{
		Message: fmt.Sprintf("Backend %s %s", id, statusMsg),
		Backend: snap,
	}, nil
}

// CancelDrain cancels and removes any scheduled drain timer for a backend (called when backend is removed).
func (dm *DrainManager) CancelDrain(id string) {
	dm.mu.Lock()
	defer dm.mu.Unlock()
	if entry, exists := dm.timers[id]; exists {
		entry.timer.Stop()
		delete(dm.timers, id)
	}
}

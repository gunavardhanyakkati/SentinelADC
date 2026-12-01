package resilience

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/backend"
)

func setupTestResiliencePool(t *testing.T) (*backend.Pool, *backend.Backend, *Manager) {
	t.Helper()
	pool := backend.NewPool()
	b, err := backend.NewBackend(backend.BackendConfig{
		ID:     "backend-1",
		URL:    "http://127.0.0.1:8081",
		Weight: 1,
	})
	if err != nil {
		t.Fatalf("failed to create backend: %v", err)
	}
	if err := pool.Add(b); err != nil {
		t.Fatalf("failed to add backend: %v", err)
	}

	cfg := Config{
		Enabled:           true,
		FailureThreshold:  5,
		Cooldown:          100 * time.Millisecond,
		HalfOpenMaxProbes: 1,
	}
	mgr := NewManager(pool, cfg, nil)
	return pool, b, mgr
}

func TestCircuitBreaker_ClosedToOpenAfterThreshold(t *testing.T) {
	_, b, mgr := setupTestResiliencePool(t)

	// Record 4 failures -> should remain CLOSED
	for i := 0; i < 4; i++ {
		mgr.RecordFailure(b.ID(), "HTTP 500")
	}
	state, _ := mgr.GetBreakerState(b.ID())
	if state.State != "CLOSED" || b.CircuitState() != backend.CircuitClosed {
		t.Fatalf("expected CLOSED after 4 failures, got %s", state.State)
	}
	if state.ConsecutiveFailures != 4 {
		t.Errorf("expected 4 consecutive failures, got %d", state.ConsecutiveFailures)
	}
	if !b.IsRoutable() {
		t.Errorf("backend should remain routable while CLOSED")
	}

	// 5th failure -> trips to OPEN
	mgr.RecordFailure(b.ID(), "HTTP 500")
	state, _ = mgr.GetBreakerState(b.ID())
	if state.State != "OPEN" || b.CircuitState() != backend.CircuitOpen {
		t.Fatalf("expected OPEN after 5 failures, got %s", state.State)
	}
	if b.IsRoutable() {
		t.Errorf("backend must NOT be routable when OPEN")
	}
}

func TestCircuitBreaker_OpenRejectionBeforeCooldown(t *testing.T) {
	_, b, mgr := setupTestResiliencePool(t)

	for i := 0; i < 5; i++ {
		mgr.RecordFailure(b.ID(), "ECONNREFUSED")
	}

	// Immediately check CanExecute -> must be false
	if mgr.CanExecute(b.ID()) {
		t.Fatalf("expected CanExecute to return false immediately post-trip")
	}
	if b.IsRoutable() {
		t.Fatalf("expected backend to be unroutable")
	}
}

func TestCircuitBreaker_OpenToHalfOpenAfterCooldown(t *testing.T) {
	_, b, mgr := setupTestResiliencePool(t)

	for i := 0; i < 5; i++ {
		mgr.RecordFailure(b.ID(), "ECONNREFUSED")
	}

	// Wait for cooldown (100ms in test config)
	time.Sleep(120 * time.Millisecond)

	// CanExecute should transition to HALF_OPEN and return true for the trial probe
	if !mgr.CanExecute(b.ID()) {
		t.Fatalf("expected CanExecute to return true after cooldown expired")
	}
	if b.CircuitState() != backend.CircuitHalfOpen {
		t.Fatalf("expected CircuitHalfOpen after cooldown, got %s", b.CircuitState())
	}
}

func TestCircuitBreaker_HalfOpenSuccessTransitionsToClosed(t *testing.T) {
	_, b, mgr := setupTestResiliencePool(t)

	for i := 0; i < 5; i++ {
		mgr.RecordFailure(b.ID(), "HTTP 503")
	}
	time.Sleep(120 * time.Millisecond)
	mgr.CanExecute(b.ID())

	// Acquire the trial probe
	release, err := b.TryAcquireForRouting()
	if err != nil {
		t.Fatalf("expected to acquire trial probe in HALF_OPEN: %v", err)
	}
	defer release()

	// Record success
	mgr.RecordSuccess(b.ID())

	if b.CircuitState() != backend.CircuitClosed {
		t.Fatalf("expected CircuitClosed after trial probe success, got %s", b.CircuitState())
	}
	state, _ := mgr.GetBreakerState(b.ID())
	if state.State != "CLOSED" || state.ConsecutiveFailures != 0 {
		t.Errorf("expected CLOSED with 0 failures, got %+v", state)
	}
}

func TestCircuitBreaker_HalfOpenFailureTripsBackToOpen(t *testing.T) {
	_, b, mgr := setupTestResiliencePool(t)

	for i := 0; i < 5; i++ {
		mgr.RecordFailure(b.ID(), "HTTP 503")
	}
	time.Sleep(120 * time.Millisecond)
	mgr.CanExecute(b.ID())

	// Acquire trial probe
	release, err := b.TryAcquireForRouting()
	if err != nil {
		t.Fatalf("failed to acquire trial probe: %v", err)
	}
	defer release()

	// Trial probe fails
	mgr.RecordFailure(b.ID(), "HTTP 502")

	if b.CircuitState() != backend.CircuitOpen {
		t.Fatalf("expected CircuitOpen after trial probe failure, got %s", b.CircuitState())
	}
	if b.IsRoutable() {
		t.Errorf("re-tripped backend must not be routable")
	}
}

func TestCircuitBreaker_ExactlyOneHalfOpenProbeAllowed(t *testing.T) {
	_, b, mgr := setupTestResiliencePool(t)

	for i := 0; i < 5; i++ {
		mgr.RecordFailure(b.ID(), "ECONNREFUSED")
	}
	time.Sleep(120 * time.Millisecond)
	mgr.CanExecute(b.ID())

	// First acquire succeeds (trial probe)
	release1, err1 := b.TryAcquireForRouting()
	if err1 != nil {
		t.Fatalf("first acquire must succeed: %v", err1)
	}
	defer release1()

	// Second acquire while probe in-flight must be rejected
	release2, err2 := b.TryAcquireForRouting()
	if err2 == nil {
		release2()
		t.Fatalf("expected second acquire in HALF_OPEN to fail with ErrBackendNotRoutable")
	}
}

func TestCircuitBreaker_CancelledProbePermitsRetry(t *testing.T) {
	_, b, mgr := setupTestResiliencePool(t)

	for i := 0; i < 5; i++ {
		mgr.RecordFailure(b.ID(), "ECONNREFUSED")
	}
	time.Sleep(120 * time.Millisecond)
	mgr.CanExecute(b.ID())

	// First acquire
	release1, err := b.TryAcquireForRouting()
	if err != nil {
		t.Fatalf("first acquire failed: %v", err)
	}

	// Cancel the probe (client aborted request)
	if err := b.CancelProbe(); err != nil {
		t.Fatalf("failed to cancel probe: %v", err)
	}
	release1()

	// Backend remains in HALF_OPEN and should permit a new probe
	if b.CircuitState() != backend.CircuitHalfOpen {
		t.Fatalf("expected CircuitHalfOpen after probe cancellation, got %s", b.CircuitState())
	}

	release2, err2 := b.TryAcquireForRouting()
	if err2 != nil {
		t.Fatalf("expected second acquire to succeed after probe was cancelled: %v", err2)
	}
	release2()
}

func TestCircuitBreaker_StaleProbeResultIgnored(t *testing.T) {
	_, b, _ := setupTestResiliencePool(t)

	b.SetCircuitState(backend.CircuitHalfOpen)
	release, err := b.TryAcquireForRouting()
	if err != nil {
		t.Fatalf("failed to acquire trial probe: %v", err)
	}
	defer release()

	// Admin or timeout changes circuit state while probe was in-flight
	b.SetCircuitState(backend.CircuitOpen)

	// Now stale probe attempts to report success
	err = b.ReportProbeResult(true)
	if err != backend.ErrStaleProbeReport {
		t.Fatalf("expected ErrStaleProbeReport on stale probe report, got: %v", err)
	}

	// Backend must remain in its updated state (CircuitOpen)
	if b.CircuitState() != backend.CircuitOpen {
		t.Errorf("backend circuit state was corrupted by stale probe: %s", b.CircuitState())
	}
}

func TestCircuitBreaker_ManualReset(t *testing.T) {
	_, b, mgr := setupTestResiliencePool(t)

	for i := 0; i < 5; i++ {
		mgr.RecordFailure(b.ID(), "HTTP 500")
	}
	if b.CircuitState() != backend.CircuitOpen {
		t.Fatalf("expected CircuitOpen")
	}

	if err := mgr.Reset(b.ID()); err != nil {
		t.Fatalf("failed to reset breaker: %v", err)
	}

	state, _ := mgr.GetBreakerState(b.ID())
	if state.State != "CLOSED" || state.ConsecutiveFailures != 0 {
		t.Errorf("expected CLOSED after reset, got %+v", state)
	}
	if b.CircuitState() != backend.CircuitClosed {
		t.Errorf("expected CircuitClosed on backend, got %s", b.CircuitState())
	}
}

func TestCircuitBreaker_ConcurrentFailuresSafe(t *testing.T) {
	_, b, mgr := setupTestResiliencePool(t)

	var wg sync.WaitGroup
	workers := 20
	failuresPerWorker := 10

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < failuresPerWorker; j++ {
				mgr.RecordFailure(b.ID(), "concurrent error")
			}
		}()
	}

	wg.Wait()

	state, _ := mgr.GetBreakerState(b.ID())
	if state.State != "OPEN" {
		t.Errorf("expected OPEN breaker, got %s", state.State)
	}
	if state.ConsecutiveFailures != workers*failuresPerWorker {
		t.Errorf("expected %d failures, got %d", workers*failuresPerWorker, state.ConsecutiveFailures)
	}
}

func TestCircuitBreaker_DeterministicClockCooldown(t *testing.T) {
	_, b, mgr := setupTestResiliencePool(t)

	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	mgr.SetClock(func() time.Time { return now })

	// Trip breaker
	for i := 0; i < 5; i++ {
		mgr.RecordFailure(b.ID(), "HTTP 500")
	}
	if b.CircuitState() != backend.CircuitOpen {
		t.Fatalf("expected CircuitOpen")
	}

	// 50ms later (less than 100ms cooldown) -> still OPEN
	now = now.Add(50 * time.Millisecond)
	if mgr.CanExecute(b.ID()) {
		t.Errorf("CanExecute should return false before cooldown expires")
	}
	if b.CircuitState() != backend.CircuitOpen {
		t.Errorf("expected CircuitOpen, got %s", b.CircuitState())
	}

	// 101ms later (cooldown expired) -> transitions to HALF_OPEN deterministically with zero sleep
	now = now.Add(51 * time.Millisecond)
	if !mgr.CanExecute(b.ID()) {
		t.Errorf("CanExecute should return true when cooldown expired")
	}
	if b.CircuitState() != backend.CircuitHalfOpen {
		t.Errorf("expected CircuitHalfOpen, got %s", b.CircuitState())
	}
}

func TestCircuitBreaker_AdminResetDuringInFlightProbeCannotBeUndone(t *testing.T) {
	_, b, mgr := setupTestResiliencePool(t)

	// Trip to OPEN, transition to HALF_OPEN
	for i := 0; i < 5; i++ {
		mgr.RecordFailure(b.ID(), "HTTP 500")
	}
	b.SetCircuitState(backend.CircuitHalfOpen)

	// Acquire in-flight trial probe
	release, err := b.TryAcquireForRouting()
	if err != nil {
		t.Fatalf("failed to acquire trial probe: %v", err)
	}
	defer release()

	// While probe is in-flight, admin resets the breaker
	if err := mgr.Reset(b.ID()); err != nil {
		t.Fatalf("failed to reset breaker: %v", err)
	}
	if b.CircuitState() != backend.CircuitClosed {
		t.Fatalf("expected CircuitClosed after reset")
	}

	// Now late probe finishes and reports failure
	mgr.RecordFailure(b.ID(), "late failure")

	// Invariant guarantee: late failure MUST NOT undo admin reset or trip the breaker back to OPEN
	if b.CircuitState() != backend.CircuitClosed {
		t.Errorf("CRITICAL REGRESSION: late probe failure overturned admin reset! CircuitState is %s", b.CircuitState())
	}
	state, _ := mgr.GetBreakerState(b.ID())
	if state.State != "CLOSED" {
		t.Errorf("expected CLOSED breaker, got %s", state.State)
	}
	if state.ConsecutiveFailures != 0 {
		t.Errorf("late probe failure should not increment failures on reset breaker, got %d", state.ConsecutiveFailures)
	}
}

func TestCircuitBreaker_ConcurrentHalfOpenAcquisition(t *testing.T) {
	_, b, _ := setupTestResiliencePool(t)

	b.SetCircuitState(backend.CircuitHalfOpen)

	var wg sync.WaitGroup
	var acquiredCount atomic.Int32
	goroutines := 50

	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			release, err := b.TryAcquireForRouting()
			if err == nil {
				acquiredCount.Add(1)
				// Hold probe briefly
				time.Sleep(10 * time.Millisecond)
				release()
			}
		}()
	}

	wg.Wait()

	// Exactly 1 probe should have been acquired while in HalfOpen
	if acquiredCount.Load() != 1 {
		t.Errorf("expected exactly 1 half-open probe reservation, got %d", acquiredCount.Load())
	}
}

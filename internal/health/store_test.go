package health

import (
	"sync"
	"testing"
	"time"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/backend"
)

func setupTestPool(t *testing.T) (*backend.Pool, *backend.Backend) {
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
	return pool, b
}

func TestHealthStore_EmptyWindowBehavior(t *testing.T) {
	pool, b := setupTestPool(t)
	store := NewStore(pool, DefaultStoreConfig())

	h := store.GetBackendHealth(b.ID())
	if h == nil {
		t.Fatalf("expected non-nil health for initialized backend")
	}

	if h.TotalChecks != 0 {
		t.Errorf("expected 0 total checks, got %d", h.TotalChecks)
	}
	if h.SuccessRate != 100.0 {
		t.Errorf("expected 100.0 initial success rate, got %f", h.SuccessRate)
	}
	if h.UptimePercentage != 100.0 {
		t.Errorf("expected 100.0 initial uptime percentage, got %f", h.UptimePercentage)
	}
	if len(h.Checks) != 0 {
		t.Errorf("expected empty checks list, got %d", len(h.Checks))
	}
	if store.GetGatewayOverallHealth() != "green" {
		t.Errorf("expected initial gateway status green, got %s", store.GetGatewayOverallHealth())
	}
}

func TestHealthStore_AllSuccessWindow(t *testing.T) {
	pool, b := setupTestPool(t)
	store := NewStore(pool, DefaultStoreConfig())

	for i := 0; i < 25; i++ {
		store.RecordResult(b.ID(), true, 10*time.Millisecond, 200, "")
	}

	h := store.GetBackendHealth(b.ID())
	if h.TotalChecks != 25 {
		t.Errorf("expected 25 total checks, got %d", h.TotalChecks)
	}
	if h.SuccessfulChecks != 25 {
		t.Errorf("expected 25 successful checks, got %d", h.SuccessfulChecks)
	}
	if len(h.Checks) != 20 {
		t.Errorf("expected window capped at 20, got %d", len(h.Checks))
	}
	if h.SuccessRate != 100.0 {
		t.Errorf("expected 100%% success rate, got %f", h.SuccessRate)
	}
	if h.UptimePercentage != 100.0 {
		t.Errorf("expected 100%% uptime, got %f", h.UptimePercentage)
	}
	if b.HealthState() != backend.HealthHealthy {
		t.Errorf("expected HealthHealthy, got %s", b.HealthState())
	}
	if store.GetGatewayOverallHealth() != "green" {
		t.Errorf("expected overall gateway status green, got %s", store.GetGatewayOverallHealth())
	}
}

func TestHealthStore_AllFailureWindow(t *testing.T) {
	pool, b := setupTestPool(t)
	store := NewStore(pool, DefaultStoreConfig())

	for i := 0; i < 25; i++ {
		store.RecordResult(b.ID(), false, 50*time.Millisecond, 500, "internal server error")
	}

	h := store.GetBackendHealth(b.ID())
	if h.TotalChecks != 25 {
		t.Errorf("expected 25 total checks, got %d", h.TotalChecks)
	}
	if h.SuccessfulChecks != 0 {
		t.Errorf("expected 0 successful checks, got %d", h.SuccessfulChecks)
	}
	if len(h.Checks) != 20 {
		t.Errorf("expected window capped at 20, got %d", len(h.Checks))
	}
	if h.SuccessRate != 0.0 {
		t.Errorf("expected 0%% success rate, got %f", h.SuccessRate)
	}
	if h.UptimePercentage != 0.0 {
		t.Errorf("expected 0%% uptime, got %f", h.UptimePercentage)
	}
	if b.HealthState() != backend.HealthUnhealthy {
		t.Errorf("expected HealthUnhealthy, got %s", b.HealthState())
	}
	if store.GetGatewayOverallHealth() != "red" {
		t.Errorf("expected overall gateway status red, got %s", store.GetGatewayOverallHealth())
	}
}

func TestHealthStore_ThresholdTransitions(t *testing.T) {
	pool, b := setupTestPool(t)
	// unhealthyThreshold=3, healthyThreshold=2
	store := NewStore(pool, StoreConfig{
		HistoryLimit:       20,
		UnhealthyThreshold: 3,
		HealthyThreshold:   2,
	})

	// 1. Initial healthy
	if b.HealthState() != backend.HealthHealthy {
		t.Fatalf("expected initial HealthHealthy")
	}

	// 2. 1 failure -> transitions to Degraded (consecutiveFailures > 0 but < 3)
	store.RecordResult(b.ID(), false, 20*time.Millisecond, 500, "timeout")
	if b.HealthState() != backend.HealthDegraded {
		t.Fatalf("expected HealthDegraded after 1 failure, got %s", b.HealthState())
	}

	// 3. 2nd failure -> still Degraded
	store.RecordResult(b.ID(), false, 20*time.Millisecond, 500, "timeout")
	if b.HealthState() != backend.HealthDegraded {
		t.Fatalf("expected HealthDegraded after 2 failures, got %s", b.HealthState())
	}

	// 4. 3rd failure -> reaches UnhealthyThreshold (3) -> transitions to HealthUnhealthy
	store.RecordResult(b.ID(), false, 20*time.Millisecond, 500, "timeout")
	if b.HealthState() != backend.HealthUnhealthy {
		t.Fatalf("expected HealthUnhealthy after 3 failures, got %s", b.HealthState())
	}

	// 5. 1 success while unhealthy -> remains HealthUnhealthy (requires 2 consecutive successes)
	store.RecordResult(b.ID(), true, 10*time.Millisecond, 200, "")
	if b.HealthState() != backend.HealthUnhealthy {
		t.Fatalf("expected HealthUnhealthy after 1 success, got %s", b.HealthState())
	}

	// 6. 2nd consecutive success -> reaches HealthyThreshold (2) -> recovers to HealthHealthy
	store.RecordResult(b.ID(), true, 10*time.Millisecond, 200, "")
	if b.HealthState() != backend.HealthHealthy {
		t.Fatalf("expected HealthHealthy after 2 consecutive successes, got %s", b.HealthState())
	}
}

func TestHealthStore_RecoveryCannotBeBypassedByHighSuccessRateFallback(t *testing.T) {
	pool, b := setupTestPool(t)
	// unhealthyThreshold=3, healthyThreshold=2
	store := NewStore(pool, StoreConfig{
		HistoryLimit:       20,
		UnhealthyThreshold: 3,
		HealthyThreshold:   2,
	})

	// Fill window with 17 successes
	for i := 0; i < 17; i++ {
		store.RecordResult(b.ID(), true, 5*time.Millisecond, 200, "")
	}

	// 3 consecutive failures trip backend to Unhealthy
	for i := 0; i < 3; i++ {
		store.RecordResult(b.ID(), false, 20*time.Millisecond, 500, "err")
	}
	if b.HealthState() != backend.HealthUnhealthy {
		t.Fatalf("expected HealthUnhealthy after 3 failures, got %s", b.HealthState())
	}

	// Record 1 success:
	// Window now has 17 + 1 = 18 successes out of 20 = 90% success rate!
	// consecutiveFailures is now 0.
	// Rule 2 check: consecutiveSuccesses is 1 (< healthyThreshold of 2).
	// Under buggy Node.js logic, successRate >= 90% caused early fallback to HealthHealthy!
	// In our implementation, Rule 2 strictly prevents early exit:
	store.RecordResult(b.ID(), true, 5*time.Millisecond, 200, "")

	if b.HealthState() != backend.HealthUnhealthy {
		t.Fatalf("CRITICAL REGRESSION: 1 success with 90%% window success rate prematurely marked backend %s (must remain HealthUnhealthy until 2 consecutive successes)", b.HealthState())
	}

	// 2nd consecutive success -> now reaches healthyThreshold (2) and recovers
	store.RecordResult(b.ID(), true, 5*time.Millisecond, 200, "")
	if b.HealthState() != backend.HealthHealthy {
		t.Fatalf("expected HealthHealthy after 2nd consecutive success, got %s", b.HealthState())
	}
}

func TestHealthStore_EmptyPoolGatewayStatusIsRed(t *testing.T) {
	emptyPool := backend.NewPool()
	store := NewStore(emptyPool, DefaultStoreConfig())

	// Empty pool must deterministically return "red" (critical, no upstream targets available)
	status := store.GetGatewayOverallHealth()
	if status != "red" {
		t.Errorf("expected empty backend pool status to be \"red\", got %q", status)
	}
}

func TestHealthStore_RecordOverridePreservesOtherStates(t *testing.T) {
	pool, b := setupTestPool(t)
	store := NewStore(pool, DefaultStoreConfig())

	b.SetAdminState(backend.AdminDisabled)
	b.SetCircuitState(backend.CircuitOpen)
	b.StartDrain(nil)

	// Admin health override to healthy
	store.RecordOverride(b.ID(), true)

	if b.HealthState() != backend.HealthHealthy {
		t.Errorf("expected HealthHealthy after override, got %s", b.HealthState())
	}
	if b.AdminState() != backend.AdminDisabled {
		t.Errorf("expected AdminDisabled to be preserved, got %s", b.AdminState())
	}
	if b.CircuitState() != backend.CircuitOpen {
		t.Errorf("expected CircuitOpen to be preserved, got %s", b.CircuitState())
	}
	if b.DrainState() == backend.DrainNone {
		t.Errorf("expected DrainState to be preserved, got DrainNone")
	}
	if b.IsRoutable() {
		t.Errorf("overridden backend must remain unroutable due to admin/drain/circuit invariants")
	}
}

func TestHealthStore_SlidingWindowEviction(t *testing.T) {
	pool, b := setupTestPool(t)
	store := NewStore(pool, StoreConfig{
		HistoryLimit:       5,
		UnhealthyThreshold: 3,
		HealthyThreshold:   2,
	})

	// Record 5 failures
	for i := 0; i < 5; i++ {
		store.RecordResult(b.ID(), false, 10*time.Millisecond, 500, "err")
	}
	h := store.GetBackendHealth(b.ID())
	if len(h.Checks) != 5 || h.SuccessRate != 0.0 {
		t.Fatalf("expected 5 failed checks in window, got %d, rate: %f", len(h.Checks), h.SuccessRate)
	}

	// Record 5 successes (which should completely evict the 5 failures)
	for i := 0; i < 5; i++ {
		store.RecordResult(b.ID(), true, 10*time.Millisecond, 200, "")
	}
	h = store.GetBackendHealth(b.ID())
	if len(h.Checks) != 5 {
		t.Fatalf("expected window size 5, got %d", len(h.Checks))
	}
	if h.SuccessRate != 100.0 {
		t.Errorf("expected 100%% success rate after full eviction, got %f", h.SuccessRate)
	}
	if h.TotalChecks != 10 {
		t.Errorf("expected 10 total checks, got %d", h.TotalChecks)
	}
	if h.SuccessfulChecks != 5 {
		t.Errorf("expected 5 successful checks, got %d", h.SuccessfulChecks)
	}
}

func TestHealthStore_PreservesAdminAndDrainState(t *testing.T) {
	pool, b := setupTestPool(t)
	store := NewStore(pool, DefaultStoreConfig())

	// Administratively disable backend
	b.SetAdminState(backend.AdminDisabled)
	if b.IsRoutable() {
		t.Fatalf("expected AdminDisabled backend to be unroutable")
	}

	// Health check returns 200 OK success
	store.RecordResult(b.ID(), true, 10*time.Millisecond, 200, "")

	// Invariant verification: AdminState MUST NOT be overwritten
	if b.AdminState() != backend.AdminDisabled {
		t.Errorf("expected AdminDisabled to be preserved, got %s", b.AdminState())
	}
	if b.IsRoutable() {
		t.Errorf("expected AdminDisabled backend to remain strictly unroutable despite healthy check")
	}

	// Re-enable admin, then initiate connection drain
	b.SetAdminState(backend.AdminNormal)
	b.StartDrain(nil)

	if b.DrainState() == backend.DrainNone {
		t.Fatalf("expected backend to be in drain state")
	}
	if b.IsRoutable() {
		t.Fatalf("expected draining backend to be unroutable")
	}

	// Health check returns 200 OK success
	store.RecordResult(b.ID(), true, 10*time.Millisecond, 200, "")

	// Invariant verification: DrainState MUST NOT be overwritten
	if b.DrainState() == backend.DrainNone {
		t.Errorf("expected DrainState to be preserved, got DrainNone")
	}
	if b.IsRoutable() {
		t.Errorf("expected draining backend to remain strictly unroutable despite healthy check")
	}
}

func TestHealthStore_ConcurrentReadsAndWrites(t *testing.T) {
	pool, b := setupTestPool(t)
	store := NewStore(pool, DefaultStoreConfig())

	var wg sync.WaitGroup
	workers := 10
	iterations := 100

	for i := 0; i < workers; i++ {
		wg.Add(2)
		// Writer
		go func(workerID int) {
			defer wg.Done()
			for j := 0; j < iterations; j++ {
				success := (workerID+j)%3 != 0
				store.RecordResult(b.ID(), success, time.Duration(j)*time.Millisecond, 200, "")
			}
		}(i)

		// Reader
		go func() {
			defer wg.Done()
			for j := 0; j < iterations; j++ {
				_ = store.GetBackendHealth(b.ID())
				_ = store.GetAllBackendHealth()
				_ = store.GetGatewayOverallHealth()
			}
		}()
	}

	wg.Wait()

	h := store.GetBackendHealth(b.ID())
	if h.TotalChecks != int64(workers*iterations) {
		t.Errorf("expected %d total checks, got %d", workers*iterations, h.TotalChecks)
	}
}

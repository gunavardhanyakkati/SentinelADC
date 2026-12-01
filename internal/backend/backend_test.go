package backend

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestNewBackend_Validation(t *testing.T) {
	tests := []struct {
		name       string
		cfg        BackendConfig
		wantErr    error
		errSnippet string
	}{
		{
			name:       "empty ID",
			cfg:        BackendConfig{ID: "", URL: "http://localhost:4001", Weight: 1},
			wantErr:    ErrEmptyBackendID,
			errSnippet: "empty",
		},
		{
			name:       "whitespace only ID",
			cfg:        BackendConfig{ID: "   ", URL: "http://localhost:4001", Weight: 1},
			wantErr:    ErrEmptyBackendID,
			errSnippet: "empty",
		},
		{
			name:       "missing scheme in URL",
			cfg:        BackendConfig{ID: "b1", URL: "localhost:4001", Weight: 1},
			wantErr:    ErrInvalidURL,
			errSnippet: "invalid backend URL",
		},
		{
			name:       "unsupported URL scheme",
			cfg:        BackendConfig{ID: "b1", URL: "tcp://localhost:4001", Weight: 1},
			wantErr:    ErrInvalidURL,
			errSnippet: "scheme must be http or https",
		},
		{
			name:       "negative weight",
			cfg:        BackendConfig{ID: "b1", URL: "http://localhost:4001", Weight: -5},
			wantErr:    ErrNegativeWeight,
			errSnippet: "weight cannot be negative",
		},
		{
			name:    "valid backend with zero weight defaults to 1",
			cfg:     BackendConfig{ID: "b1", URL: "http://localhost:4001", Weight: 0},
			wantErr: nil,
		},
		{
			name:    "valid backend with trailing slashes stripped",
			cfg:     BackendConfig{ID: "b2", URL: "http://localhost:4002///", Weight: 3},
			wantErr: nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b, err := NewBackend(tc.cfg)
			if tc.wantErr != nil {
				if err == nil {
					t.Fatalf("expected error, got nil")
				}
				if !errors.Is(err, tc.wantErr) {
					t.Errorf("expected error wrapping %v, got %v", tc.wantErr, err)
				}
			} else {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if b.ID() != tc.cfg.ID {
					t.Errorf("expected ID %q, got %q", tc.cfg.ID, b.ID())
				}
				if b.Weight() <= 0 {
					t.Errorf("expected positive weight, got %d", b.Weight())
				}
			}
		})
	}
}

func TestBackend_RoutabilityInvariants_Table(t *testing.T) {
	type stateCase struct {
		name         string
		admin        AdminState
		drain        DrainState
		health       HealthState
		circuit      CircuitState
		wantRoutable bool
	}

	cases := []stateCase{
		{
			name:         "All Normal / Healthy / Closed",
			admin:        AdminNormal,
			drain:        DrainNone,
			health:       HealthHealthy,
			circuit:      CircuitClosed,
			wantRoutable: true,
		},
		{
			name:         "Degraded Health is routable",
			admin:        AdminNormal,
			drain:        DrainNone,
			health:       HealthDegraded,
			circuit:      CircuitClosed,
			wantRoutable: true,
		},
		{
			name:         "Admin Disabled with healthy state is unroutable",
			admin:        AdminDisabled,
			drain:        DrainNone,
			health:       HealthHealthy,
			circuit:      CircuitClosed,
			wantRoutable: false,
		},
		{
			name:         "Drain Draining is unroutable for new ingress",
			admin:        AdminNormal,
			drain:        DrainDraining,
			health:       HealthHealthy,
			circuit:      CircuitClosed,
			wantRoutable: false,
		},
		{
			name:         "Drain Offline is unroutable",
			admin:        AdminNormal,
			drain:        DrainOffline,
			health:       HealthHealthy,
			circuit:      CircuitClosed,
			wantRoutable: false,
		},
		{
			name:         "Health Unhealthy is unroutable",
			admin:        AdminNormal,
			drain:        DrainNone,
			health:       HealthUnhealthy,
			circuit:      CircuitClosed,
			wantRoutable: false,
		},
		{
			name:         "Circuit Open is unroutable",
			admin:        AdminNormal,
			drain:        DrainNone,
			health:       HealthHealthy,
			circuit:      CircuitOpen,
			wantRoutable: false,
		},
		{
			name:         "Circuit Half-Open initial probe is routable",
			admin:        AdminNormal,
			drain:        DrainNone,
			health:       HealthHealthy,
			circuit:      CircuitHalfOpen,
			wantRoutable: true,
		},
		{
			name:         "Admin Disabled overrides Circuit Half-Open",
			admin:        AdminDisabled,
			drain:        DrainNone,
			health:       HealthHealthy,
			circuit:      CircuitHalfOpen,
			wantRoutable: false,
		},
		{
			name:         "Drain overrides Circuit Half-Open",
			admin:        AdminNormal,
			drain:        DrainDraining,
			health:       HealthHealthy,
			circuit:      CircuitHalfOpen,
			wantRoutable: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, err := NewBackend(BackendConfig{ID: "test-backend", URL: "http://localhost:4001", Weight: 1})
			if err != nil {
				t.Fatalf("failed to create backend: %v", err)
			}

			b.SetAdminState(tc.admin)
			b.drainState = tc.drain
			b.SetHealthState(tc.health)
			b.SetCircuitState(tc.circuit)

			routable := b.IsRoutable()
			if routable != tc.wantRoutable {
				t.Errorf("IsRoutable() = %v, want %v", routable, tc.wantRoutable)
			}

			release, err := b.TryAcquireForRouting()
			if tc.wantRoutable {
				if err != nil {
					t.Fatalf("expected successful TryAcquireForRouting, got error: %v", err)
				}
				if release == nil {
					t.Fatalf("expected non-nil release closure")
				}
				if b.ActiveConnections() != 1 {
					t.Errorf("expected activeConnections = 1, got %d", b.ActiveConnections())
				}
				release()
				if b.ActiveConnections() != 0 {
					t.Errorf("expected activeConnections = 0 after release, got %d", b.ActiveConnections())
				}
			} else {
				if err == nil {
					t.Fatalf("expected TryAcquireForRouting to fail, got success")
				}
				if !errors.Is(err, ErrBackendNotRoutable) {
					t.Errorf("expected ErrBackendNotRoutable, got %v", err)
				}
				if b.ActiveConnections() != 0 {
					t.Errorf("expected activeConnections to remain 0, got %d", b.ActiveConnections())
				}
			}
		})
	}
}

func TestBackend_HalfOpenProbeLifecycle(t *testing.T) {
	t.Run("successful probe transitions to CircuitClosed", func(t *testing.T) {
		b, _ := NewBackend(BackendConfig{ID: "cb-success", URL: "http://localhost:4001", Weight: 1})
		b.SetCircuitState(CircuitHalfOpen)

		// 1. Acquire probe slot
		release, err := b.TryAcquireForRouting()
		if err != nil {
			t.Fatalf("acquire probe failed: %v", err)
		}
		if b.ActiveConnections() != 1 {
			t.Errorf("expected 1 connection, got %d", b.ActiveConnections())
		}

		// 2. Second concurrent probe attempt must be rejected
		if _, err := b.TryAcquireForRouting(); !errors.Is(err, ErrBackendNotRoutable) {
			t.Fatalf("expected second concurrent probe to be rejected, got %v", err)
		}

		// 3. Release connection without reporting probe result
		release()
		if b.ActiveConnections() != 0 {
			t.Errorf("expected 0 active connections, got %d", b.ActiveConnections())
		}

		// Probe is still active; new acquisitions must STILL be blocked until result is reported
		if _, err := b.TryAcquireForRouting(); !errors.Is(err, ErrBackendNotRoutable) {
			t.Fatalf("expected acquire to be blocked while probe uncompleted, got %v", err)
		}

		// 4. Report probe success
		if err := b.ReportProbeResult(true); err != nil {
			t.Fatalf("failed to report probe result: %v", err)
		}
		if b.CircuitState() != CircuitClosed {
			t.Errorf("expected CircuitClosed after success, got %v", b.CircuitState())
		}

		// Subsequent routing can now acquire normally
		relNormal, err := b.TryAcquireForRouting()
		if err != nil {
			t.Fatalf("failed normal acquire after circuit closed: %v", err)
		}
		relNormal()
	})

	t.Run("failed probe transitions to CircuitOpen", func(t *testing.T) {
		b, _ := NewBackend(BackendConfig{ID: "cb-fail", URL: "http://localhost:4001", Weight: 1})
		b.SetCircuitState(CircuitHalfOpen)

		release, err := b.TryAcquireForRouting()
		if err != nil {
			t.Fatalf("acquire probe failed: %v", err)
		}
		release()

		if err := b.ReportProbeResult(false); err != nil {
			t.Fatalf("failed to report probe result: %v", err)
		}
		if b.CircuitState() != CircuitOpen {
			t.Errorf("expected CircuitOpen after failure, got %v", b.CircuitState())
		}
		if b.IsRoutable() {
			t.Errorf("backend should be unroutable after probe failure")
		}
	})

	t.Run("duplicate probe report returns ErrNoProbeActive", func(t *testing.T) {
		b, _ := NewBackend(BackendConfig{ID: "cb-dup", URL: "http://localhost:4001", Weight: 1})
		b.SetCircuitState(CircuitHalfOpen)

		release, _ := b.TryAcquireForRouting()
		release()

		_ = b.ReportProbeResult(true)
		err := b.ReportProbeResult(true)
		if !errors.Is(err, ErrNoProbeActive) {
			t.Errorf("expected ErrNoProbeActive on duplicate report, got %v", err)
		}
	})

	t.Run("probe cancellation allows subsequent probe retry", func(t *testing.T) {
		b, _ := NewBackend(BackendConfig{ID: "cb-cancel", URL: "http://localhost:4001", Weight: 1})
		b.SetCircuitState(CircuitHalfOpen)

		release, _ := b.TryAcquireForRouting()
		release()

		// Cancel abandoned probe
		if err := b.CancelProbe(); err != nil {
			t.Fatalf("cancel probe failed: %v", err)
		}

		// Subsequent trial probe can now be attempted
		relRetry, err := b.TryAcquireForRouting()
		if err != nil {
			t.Fatalf("expected successful probe re-acquisition, got %v", err)
		}
		relRetry()
		_ = b.ReportProbeResult(true)
	})
}

func TestDrainManager_GenerationAndStaleTimer_Deterministic(t *testing.T) {
	pool := NewPool()
	b1, _ := NewBackend(BackendConfig{ID: "b1", URL: "http://localhost:4001", Weight: 1})
	_ = pool.Add(b1)
	dm := NewDrainManager(pool)

	// Simulate active connection
	rel, err := b1.TryAcquireForRouting()
	if err != nil {
		t.Fatalf("acquire failed: %v", err)
	}

	// 1. Drain backend with 10s timeout
	res1, err := dm.DrainBackend("b1", 10)
	if err != nil {
		t.Fatalf("drain failed: %v", err)
	}
	drainEpoch := res1.Backend.DrainEpoch
	if b1.DrainState() != DrainDraining {
		t.Fatalf("expected DrainDraining, got %v", b1.DrainState())
	}

	// 2. Undrain backend before timeout
	res2, err := dm.UndrainBackend("b1")
	if err != nil {
		t.Fatalf("undrain failed: %v", err)
	}
	if !strings.Contains(res2.Message, "RESTORED") {
		t.Errorf("expected restore message on undrain, got %q", res2.Message)
	}
	if b1.DrainState() != DrainNone {
		t.Fatalf("expected DrainNone after undrain, got %v", b1.DrainState())
	}
	if b1.DrainEpoch() == drainEpoch {
		t.Fatalf("expected drainEpoch to increment on undrain")
	}

	// 3. Stale Timer Callback invocation with the old drainEpoch must be safely rejected
	staleTransitioned := b1.CompleteDrain(drainEpoch)
	if staleTransitioned {
		t.Fatalf("stale CompleteDrain should have been rejected by epoch check")
	}
	if b1.DrainState() != DrainNone {
		t.Fatalf("backend should remain DrainNone after stale timer callback, got %v", b1.DrainState())
	}

	// 4. Release in-flight connection
	rel()
	if b1.ActiveConnections() != 0 {
		t.Fatalf("expected 0 connections, got %d", b1.ActiveConnections())
	}

	// 5. Repeated Drain / Undrain cycles verify epoch monotonicity
	for i := 0; i < 5; i++ {
		curEpoch := b1.DrainEpoch()
		_, _ = dm.DrainBackend("b1", 5)
		if b1.DrainEpoch() <= curEpoch {
			t.Errorf("drainEpoch should increment on drain")
		}
		curEpoch = b1.DrainEpoch()
		_, _ = dm.UndrainBackend("b1")
		if b1.DrainEpoch() <= curEpoch {
			t.Errorf("drainEpoch should increment on undrain")
		}
	}
}

func TestDrainManager_UndrainPreservesHealthState(t *testing.T) {
	pool := NewPool()
	b1, _ := NewBackend(BackendConfig{ID: "b-unhealthy", URL: "http://localhost:4001", Weight: 1})
	b1.SetHealthState(HealthUnhealthy)
	_ = pool.Add(b1)
	dm := NewDrainManager(pool)

	// Acquire is already blocked due to unhealthy
	if b1.IsRoutable() {
		t.Fatalf("unhealthy backend must not be routable")
	}

	// Drain
	_, _ = dm.DrainBackend("b-unhealthy", 5)
	if b1.DrainState() != DrainOffline { // 0 active connections -> immediate offline
		t.Fatalf("expected DrainOffline, got %v", b1.DrainState())
	}

	// Undrain
	res, err := dm.UndrainBackend("b-unhealthy")
	if err != nil {
		t.Fatalf("undrain failed: %v", err)
	}

	// Undrain must NOT mark the backend as healthy
	if b1.HealthState() != HealthUnhealthy {
		t.Errorf("expected HealthUnhealthy to be preserved, got %v", b1.HealthState())
	}
	if b1.IsRoutable() {
		t.Errorf("undrained unhealthy backend must remain unroutable")
	}
	if strings.Contains(res.Message, "RESTORED to routing pool") {
		t.Errorf("response message should not claim backend was restored to routing pool: %q", res.Message)
	}
	if !strings.Contains(res.Message, "remains UNROUTABLE") {
		t.Errorf("response message should indicate backend remains unroutable: %q", res.Message)
	}
}

func TestPool_RemovalWithActiveTimer_And_AcquisitionExclusion(t *testing.T) {
	pool := NewPool()
	b1, _ := NewBackend(BackendConfig{ID: "b-remove", URL: "http://localhost:4001", Weight: 1})
	_ = pool.Add(b1)
	dm := NewDrainManager(pool)

	// In-flight connection
	release, _ := b1.TryAcquireForRouting()

	// Drain backend (creates active timer)
	_, _ = dm.DrainBackend("b-remove", 10)

	dm.mu.Lock()
	_, hasTimer := dm.timers["b-remove"]
	dm.mu.Unlock()
	if !hasTimer {
		t.Fatalf("expected timer to be registered in DrainManager")
	}

	// Remove backend from pool
	removed, err := pool.Remove("b-remove")
	if err != nil {
		t.Fatalf("remove failed: %v", err)
	}
	if !removed.IsRemoved() {
		t.Errorf("removed backend should have removed flag set")
	}

	// Active timer MUST be cancelled and purged
	dm.mu.Lock()
	_, hasTimerAfterRemove := dm.timers["b-remove"]
	dm.mu.Unlock()
	if hasTimerAfterRemove {
		t.Errorf("drain timer should have been purged upon backend removal")
	}

	// Stale reference cannot acquire new routing
	if _, err := removed.TryAcquireForRouting(); !errors.Is(err, ErrBackendRemoved) {
		t.Errorf("expected ErrBackendRemoved on stale acquire, got %v", err)
	}

	// In-flight connection releases cleanly
	release()
	if removed.ActiveConnections() != 0 {
		t.Errorf("expected 0 active connections, got %d", removed.ActiveConnections())
	}
}

func TestPool_AcquireRoutable_RetriesOnConcurrentExclusion(t *testing.T) {
	pool := NewPool()
	b1, _ := NewBackend(BackendConfig{ID: "b1", URL: "http://localhost:4001", Weight: 1})
	b2, _ := NewBackend(BackendConfig{ID: "b2", URL: "http://localhost:4002", Weight: 1})
	_ = pool.Add(b1)
	_ = pool.Add(b2)

	// Select function attempts b1 first.
	// But we disable b1 right before selection to simulate a concurrent admin disable.
	var attempts atomic.Int64
	selector := func(candidates []*Backend) *Backend {
		attempts.Add(1)
		for _, b := range candidates {
			if b.ID() == "b1" {
				b.SetAdminState(AdminDisabled) // Simulate concurrent race
				return b
			}
		}
		return candidates[0]
	}

	acquired, release, err := pool.AcquireRoutable(selector)
	if err != nil {
		t.Fatalf("expected AcquireRoutable to succeed by failing over to b2, got %v", err)
	}
	defer release()

	if acquired.ID() != "b2" {
		t.Errorf("expected b2 to be acquired after b1 failed, got %s", acquired.ID())
	}
	if attempts.Load() != 2 {
		t.Errorf("expected 2 selection attempts, got %d", attempts.Load())
	}
}

func TestBackend_ConcurrentAcquisitionRacingWithAdminDisableAndDrain(t *testing.T) {
	b, _ := NewBackend(BackendConfig{ID: "race-test", URL: "http://localhost:4001", Weight: 1})

	const numWorkers = 20
	const iterations = 100
	var wg sync.WaitGroup
	var acquiredCount atomic.Int64
	var rejectedCount atomic.Int64

	// Workers continuously try to acquire and release
	for i := 0; i < numWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < iterations; j++ {
				release, err := b.TryAcquireForRouting()
				if err == nil {
					acquiredCount.Add(1)
					time.Sleep(5 * time.Microsecond)
					release()
				} else {
					rejectedCount.Add(1)
					time.Sleep(5 * time.Microsecond)
				}
			}
		}()
	}

	// Disruptor goroutine flips admin state
	stopDisruptor := make(chan struct{})
	go func() {
		state := AdminNormal
		for {
			select {
			case <-stopDisruptor:
				return
			default:
				if state == AdminNormal {
					state = AdminDisabled
				} else {
					state = AdminNormal
				}
				b.SetAdminState(state)
				time.Sleep(50 * time.Microsecond)
			}
		}
	}()

	wg.Wait()
	close(stopDisruptor)

	if b.ActiveConnections() != 0 {
		t.Fatalf("expected 0 active connections after all goroutines finished, got %d", b.ActiveConnections())
	}
	if acquiredCount.Load() == 0 || rejectedCount.Load() == 0 {
		t.Errorf("expected mix of acquired (%d) and rejected (%d) requests during disruption",
			acquiredCount.Load(), rejectedCount.Load())
	}
}

func TestBackendManagementAPI_Endpoints(t *testing.T) {
	pool, err := NewPoolFromURLs([]string{"http://localhost:4001", "http://localhost:4002"})
	if err != nil {
		t.Fatalf("failed to initialize pool: %v", err)
	}

	dm := NewDrainManager(pool)
	handler := NewHandler(pool, dm)

	mux := http.NewServeMux()
	handler.RegisterRoutes(mux)

	t.Run("GET /api/admin/backends returns backend list", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/admin/backends", nil)
		rec := httptest.NewRecorder()

		mux.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d", rec.Code)
		}

		var resp BackendsResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("failed to unmarshal JSON: %v", err)
		}

		if len(resp.Backends) != 2 {
			t.Errorf("expected 2 backends, got %d", len(resp.Backends))
		}
	})

	t.Run("PUT /api/admin/backends/{id}/weight updates weight", func(t *testing.T) {
		body := bytes.NewBufferString(`{"weight": 10}`)
		req := httptest.NewRequest(http.MethodPut, "/api/admin/backends/backend-1/weight", body)
		rec := httptest.NewRecorder()

		mux.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d", rec.Code)
		}

		var resp WeightResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		if resp.Backend.Weight != 10 {
			t.Errorf("expected weight 10, got %d", resp.Backend.Weight)
		}
	})

	t.Run("POST /api/admin/backends/{id}/drain and undrain", func(t *testing.T) {
		drainReq := httptest.NewRequest(http.MethodPost, "/api/admin/backends/backend-1/drain?timeoutSec=5", nil)
		drainRec := httptest.NewRecorder()
		mux.ServeHTTP(drainRec, drainReq)

		if drainRec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK on drain, got %d", drainRec.Code)
		}

		undrainReq := httptest.NewRequest(http.MethodPost, "/api/admin/backends/backend-1/undrain", nil)
		undrainRec := httptest.NewRecorder()
		mux.ServeHTTP(undrainRec, undrainReq)

		if undrainRec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK on undrain, got %d", undrainRec.Code)
		}

		var undrainRes DrainResult
		_ = json.Unmarshal(undrainRec.Body.Bytes(), &undrainRes)
		if undrainRes.Backend.Status != "healthy" {
			t.Errorf("expected healthy status on undrain, got %s", undrainRes.Backend.Status)
		}
	})
}

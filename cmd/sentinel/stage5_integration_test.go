package main

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/backend"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/config"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/health"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/resilience"
)

// Scenario 1: Kill a backend
// - Health monitor detects failures
// - Health state changes
// - Circuit breaker opens after qualifying failures
// - Backend stops receiving new traffic
func TestE2E_Scenario1_KillBackend(t *testing.T) {
	var serverAlive atomic.Bool
	serverAlive.Store(true)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !serverAlive.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, `{"error":"killed"}`)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"status":"ok"}`)
	}))
	defer upstream.Close()

	cfg := config.DefaultConfig()
	cfg.Cache.Enabled = false // Stage 5 circuit-breaker test expects upstream 500s on repeated GET /service
	cfg.Backends = []string{upstream.URL}
	cfg.Health.Interval = 50 * time.Millisecond
	cfg.Health.Timeout = 100 * time.Millisecond
	cfg.Health.UnhealthyThreshold = 2
	cfg.Security.CircuitBreaker.FailureThreshold = 2
	cfg.Security.CircuitBreaker.Cooldown = 200 * time.Millisecond

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	app, err := NewApp(cfg, logger)
	if err != nil {
		t.Fatalf("failed to initialize app: %v", err)
	}

	b, _ := app.Pool.Get("backend-1")

	// 1. Initially healthy
	req := httptest.NewRequest(http.MethodGet, "/service", nil)
	rec := httptest.NewRecorder()
	app.Router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK initially, got %d", rec.Code)
	}
	if b.HealthState() != backend.HealthHealthy {
		t.Errorf("expected HealthHealthy, got %s", b.HealthState())
	}
	if b.CircuitState() != backend.CircuitClosed {
		t.Errorf("expected CircuitClosed, got %s", b.CircuitState())
	}

	// 2. Kill the backend
	serverAlive.Store(false)

	// User requests hit 500s from upstream -> trips circuit breaker to OPEN
	for i := 0; i < 2; i++ {
		req = httptest.NewRequest(http.MethodGet, "/service", nil)
		rec = httptest.NewRecorder()
		app.Router.ServeHTTP(rec, req)
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("expected 500 from failing upstream, got %d", rec.Code)
		}
	}

	if b.CircuitState() != backend.CircuitOpen {
		t.Fatalf("expected CircuitOpen after 2 failures, got %s", b.CircuitState())
	}

	// Active health monitor also detects failures and updates HealthState
	app.HealthMonitor.CheckAll(context.Background())
	app.HealthMonitor.CheckAll(context.Background())

	if b.HealthState() != backend.HealthUnhealthy {
		t.Fatalf("expected HealthUnhealthy after 2 failed health checks, got %s", b.HealthState())
	}

	// 3. Backend is now unroutable -> proxy fast-fails with 502 Bad Gateway
	req = httptest.NewRequest(http.MethodGet, "/service", nil)
	rec = httptest.NewRecorder()
	app.Router.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 Bad Gateway when backend is dead, got %d", rec.Code)
	}
}

// Scenario 2: Recover a backend
// - Backend becomes reachable again
// - Circuit enters HALF_OPEN according to cooldown/recovery policy
// - Successful trial closes the breaker
// - Backend becomes routable if all other state dimensions permit it
func TestE2E_Scenario2_RecoverBackend(t *testing.T) {
	var serverAlive atomic.Bool
	serverAlive.Store(false)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !serverAlive.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"status":"recovered"}`)
	}))
	defer upstream.Close()

	cfg := config.DefaultConfig()
	cfg.Cache.Enabled = false // Stage 5 circuit-breaker test expects upstream 500s on repeated GET /service
	cfg.Backends = []string{upstream.URL}
	cfg.Health.UnhealthyThreshold = 2
	cfg.Health.HealthyThreshold = 2
	cfg.Security.CircuitBreaker.FailureThreshold = 2
	cfg.Security.CircuitBreaker.Cooldown = 100 * time.Millisecond

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	app, _ := NewApp(cfg, logger)
	b, _ := app.Pool.Get("backend-1")

	// Trip circuit breaker to OPEN
	for i := 0; i < 2; i++ {
		app.Resilience.RecordFailure(b.ID(), "HTTP 503")
	}
	if b.CircuitState() != backend.CircuitOpen {
		t.Fatalf("expected CircuitOpen")
	}

	// Recover upstream server
	serverAlive.Store(true)

	// Health monitor runs 2 checks to restore HealthState to HealthHealthy
	app.HealthMonitor.CheckAll(context.Background())
	app.HealthMonitor.CheckAll(context.Background())

	if b.HealthState() != backend.HealthHealthy {
		t.Fatalf("expected HealthHealthy after 2 recovery health checks, got %s", b.HealthState())
	}

	// Cooldown expires -> transitions to HALF_OPEN
	time.Sleep(120 * time.Millisecond)

	// Next incoming request is the trial probe
	req := httptest.NewRequest(http.MethodGet, "/service", nil)
	rec := httptest.NewRecorder()
	app.Router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK on recovery trial probe, got %d", rec.Code)
	}

	// Circuit breaker should now be CLOSED
	if b.CircuitState() != backend.CircuitClosed {
		t.Fatalf("expected CircuitClosed after trial probe success, got %s", b.CircuitState())
	}
	if !b.IsRoutable() {
		t.Fatalf("recovered backend must be routable")
	}
}

// Scenario 3: Drain a backend
// - Existing slow request continues
// - New requests stop reaching that backend
// - Once the slow request finishes, backend transitions offline
func TestE2E_Scenario3_DrainBackend(t *testing.T) {
	requestStarted := make(chan struct{})
	requestHold := make(chan struct{})

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(requestStarted)
		<-requestHold
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "done")
	}))
	defer upstream.Close()

	cfg := config.DefaultConfig()
	cfg.Cache.Enabled = false // Stage 5 circuit-breaker test expects upstream 500s on repeated GET /service
	cfg.Backends = []string{upstream.URL}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	app, _ := NewApp(cfg, logger)
	b, _ := app.Pool.Get("backend-1")

	// 1. Start slow request in-flight
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		req := httptest.NewRequest(http.MethodGet, "/slow", nil)
		rec := httptest.NewRecorder()
		app.Router.ServeHTTP(rec, req)
	}()

	<-requestStarted

	// Verify active connection is 1
	if b.ActiveConnections() != 1 {
		t.Fatalf("expected active connection 1, got %d", b.ActiveConnections())
	}

	// 2. Initiate admin drain
	res, err := app.DrainManager.DrainBackend(b.ID(), 10)
	if err != nil {
		t.Fatalf("failed to initiate drain: %v", err)
	}
	if res.Backend.Status != "draining" || b.DrainState() != backend.DrainDraining {
		t.Fatalf("expected DrainDraining state")
	}

	// 3. New ingress requests must be rejected immediately (unroutable)
	newReq := httptest.NewRequest(http.MethodGet, "/new", nil)
	newRec := httptest.NewRecorder()
	app.Router.ServeHTTP(newRec, newReq)
	if newRec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 for new request to draining backend, got %d", newRec.Code)
	}

	// 4. Release in-flight slow request
	close(requestHold)
	wg.Wait()

	// Wait for async drain completion callback
	time.Sleep(50 * time.Millisecond)

	// Backend must now be DrainOffline
	if b.DrainState() != backend.DrainOffline {
		t.Fatalf("expected DrainOffline after active requests reached 0, got %s", b.DrainState())
	}
	if b.ActiveConnections() != 0 {
		t.Fatalf("expected active connections 0, got %d", b.ActiveConnections())
	}
}

// Scenario 4: Drain deadline
// - Backend remains draining until deadline
// - Deadline transitions it offline
// - Stale timer callbacks cannot change a later undrained state
func TestE2E_Scenario4_DrainDeadline(t *testing.T) {
	pool := backend.NewPool()
	b, _ := backend.NewBackend(backend.BackendConfig{
		ID:     "backend-timeout",
		URL:    "http://127.0.0.1:8081",
		Weight: 1,
	})
	_ = pool.Add(b)
	dm := backend.NewDrainManager(pool)

	// Simulate active in-flight connection
	release, err := b.TryAcquireForRouting()
	if err != nil {
		t.Fatalf("failed to acquire connection: %v", err)
	}
	defer release()

	// Drain with 1 second deadline
	_, err = dm.DrainBackend(b.ID(), 1)
	if err != nil {
		t.Fatalf("failed to drain: %v", err)
	}
	if b.DrainState() != backend.DrainDraining {
		t.Fatalf("expected DrainDraining")
	}

	// Wait for deadline to expire
	time.Sleep(1200 * time.Millisecond)

	if b.DrainState() != backend.DrainOffline {
		t.Fatalf("expected DrainOffline after deadline expired, got %s", b.DrainState())
	}

	// Undrain
	_, _ = dm.UndrainBackend(b.ID())
	if b.DrainState() != backend.DrainNone {
		t.Fatalf("expected DrainNone after undrain, got %s", b.DrainState())
	}

	// Verify a stale timer callback for older epoch does not transition it back to offline
	staleResult := b.CompleteDrain(1) // epoch was incremented by Undrain
	if staleResult {
		t.Errorf("expected CompleteDrain with stale epoch to be rejected")
	}
	if b.DrainState() != backend.DrainNone {
		t.Errorf("expected DrainNone to be preserved against stale timer callback")
	}
}

// Scenario 5: State isolation
// - Admin-disabled remains disabled after successful health checks
// - Draining remains draining after successful health checks
// - An OPEN circuit remains OPEN until its recovery policy permits a trial
func TestE2E_Scenario5_StateIsolation(t *testing.T) {
	pool := backend.NewPool()
	b, _ := backend.NewBackend(backend.BackendConfig{
		ID:     "backend-iso",
		URL:    "http://127.0.0.1:8081",
		Weight: 1,
	})
	_ = pool.Add(b)

	store := health.NewStore(pool, health.DefaultStoreConfig())
	cbMgr := resilience.NewManager(pool, resilience.Config{
		Enabled:          true,
		FailureThreshold: 2,
		Cooldown:         5 * time.Second,
	}, nil)

	// 1. Admin-disabled test
	b.SetAdminState(backend.AdminDisabled)
	store.RecordResult(b.ID(), true, 5*time.Millisecond, 200, "")

	if b.AdminState() != backend.AdminDisabled {
		t.Errorf("AdminState was corrupted by health check")
	}
	if b.IsRoutable() {
		t.Errorf("AdminDisabled backend must not become routable on health success")
	}

	// 2. Draining test
	b.SetAdminState(backend.AdminNormal)
	b.StartDrain(nil)
	store.RecordResult(b.ID(), true, 5*time.Millisecond, 200, "")

	if b.DrainState() == backend.DrainNone {
		t.Errorf("DrainState was corrupted by health check")
	}
	if b.IsRoutable() {
		t.Errorf("Draining backend must not become routable on health success")
	}

	// 3. Circuit breaker OPEN isolation
	b.Undrain()
	cbMgr.RecordFailure(b.ID(), "HTTP 500")
	cbMgr.RecordFailure(b.ID(), "HTTP 500")

	if b.CircuitState() != backend.CircuitOpen {
		t.Fatalf("expected CircuitOpen")
	}

	// Health check success must NOT overwrite CircuitState directly
	store.RecordResult(b.ID(), true, 5*time.Millisecond, 200, "")

	if b.CircuitState() != backend.CircuitOpen {
		t.Errorf("CircuitState was corrupted by health check; expected CircuitOpen, got %s", b.CircuitState())
	}
	if b.IsRoutable() {
		t.Errorf("OPEN circuit backend must not become routable before cooldown permits trial")
	}
}

package health

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/backend"
)

func TestMonitor_HealthyBackend(t *testing.T) {
	var bodyRead atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != "SentinelADC-HealthMonitor/1.0" {
			t.Errorf("unexpected User-Agent: %s", r.Header.Get("User-Agent"))
		}
		if r.URL.Path != "/health" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"status":"ok"}`)
		bodyRead.Store(true)
	}))
	defer server.Close()

	pool := backend.NewPool()
	b, _ := backend.NewBackend(backend.BackendConfig{
		ID:  "server-1",
		URL: server.URL,
	})
	_ = pool.Add(b)

	store := NewStore(pool, DefaultStoreConfig())
	monitor := NewMonitor(pool, store, MonitorConfig{
		Interval: 100 * time.Millisecond,
		Timeout:  1 * time.Second,
		Path:     "/health",
	}, nil)

	monitor.CheckAll(context.Background())

	h := store.GetBackendHealth(b.ID())
	if h.TotalChecks != 1 || h.SuccessfulChecks != 1 {
		t.Fatalf("expected 1 successful check, got %+v", h)
	}
	if b.HealthState() != backend.HealthHealthy {
		t.Errorf("expected HealthHealthy, got %s", b.HealthState())
	}
	// Verify ActiveConnections was NOT incremented by health check
	if b.ActiveConnections() != 0 {
		t.Errorf("expected ActiveConnections 0, got %d", b.ActiveConnections())
	}
	if !bodyRead.Load() {
		t.Errorf("server handler did not run")
	}
}

func TestMonitor_UnhealthyHTTPStatus(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, `{"error":"database unavailable"}`)
	}))
	defer server.Close()

	pool := backend.NewPool()
	b, _ := backend.NewBackend(backend.BackendConfig{
		ID:  "server-1",
		URL: server.URL,
	})
	_ = pool.Add(b)

	store := NewStore(pool, StoreConfig{
		HistoryLimit:       20,
		UnhealthyThreshold: 1, // 1 failure trips to Unhealthy for test
		HealthyThreshold:   2,
	})
	monitor := NewMonitor(pool, store, MonitorConfig{
		Timeout: 1 * time.Second,
		Path:    "/health",
	}, nil)

	monitor.CheckAll(context.Background())

	h := store.GetBackendHealth(b.ID())
	if h.TotalChecks != 1 || h.SuccessfulChecks != 0 {
		t.Fatalf("expected 1 failed check, got %+v", h)
	}
	if b.HealthState() != backend.HealthUnhealthy {
		t.Errorf("expected HealthUnhealthy, got %s", b.HealthState())
	}
}

func TestMonitor_ConnectionRefused(t *testing.T) {
	pool := backend.NewPool()
	// Non-listening local port
	b, _ := backend.NewBackend(backend.BackendConfig{
		ID:  "server-dead",
		URL: "http://127.0.0.1:59999",
	})
	_ = pool.Add(b)

	store := NewStore(pool, StoreConfig{
		HistoryLimit:       20,
		UnhealthyThreshold: 1,
		HealthyThreshold:   2,
	})
	monitor := NewMonitor(pool, store, MonitorConfig{
		Timeout: 500 * time.Millisecond,
		Path:    "/health",
	}, nil)

	monitor.CheckAll(context.Background())

	h := store.GetBackendHealth(b.ID())
	if h.TotalChecks != 1 || h.SuccessfulChecks != 0 {
		t.Fatalf("expected 1 check with 0 successes, got %+v", h)
	}
	if b.HealthState() != backend.HealthUnhealthy {
		t.Errorf("expected HealthUnhealthy, got %s", b.HealthState())
	}
}

func TestMonitor_Timeout(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	pool := backend.NewPool()
	b, _ := backend.NewBackend(backend.BackendConfig{
		ID:  "server-slow",
		URL: server.URL,
	})
	_ = pool.Add(b)

	store := NewStore(pool, StoreConfig{
		HistoryLimit:       20,
		UnhealthyThreshold: 1,
		HealthyThreshold:   2,
	})
	// Timeout set lower than server sleep
	monitor := NewMonitor(pool, store, MonitorConfig{
		Timeout: 50 * time.Millisecond,
		Path:    "/health",
	}, nil)

	monitor.CheckAll(context.Background())

	h := store.GetBackendHealth(b.ID())
	if h.TotalChecks != 1 || h.SuccessfulChecks != 0 {
		t.Fatalf("expected 1 check with 0 successes, got %+v", h)
	}
	if b.HealthState() != backend.HealthUnhealthy {
		t.Errorf("expected HealthUnhealthy on timeout, got %s", b.HealthState())
	}
}

func TestMonitor_CleanLifecycleStartStop(t *testing.T) {
	var checkCount atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		checkCount.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	pool := backend.NewPool()
	b, _ := backend.NewBackend(backend.BackendConfig{
		ID:  "server-lifecycle",
		URL: server.URL,
	})
	_ = pool.Add(b)

	store := NewStore(pool, DefaultStoreConfig())
	monitor := NewMonitor(pool, store, MonitorConfig{
		Interval: 25 * time.Millisecond,
		Timeout:  100 * time.Millisecond,
		Path:     "/health",
	}, nil)

	monitor.Start()
	time.Sleep(100 * time.Millisecond)
	monitor.Stop()

	countAfterStop := checkCount.Load()
	if countAfterStop == 0 {
		t.Fatalf("expected monitor to run at least 1 check")
	}

	time.Sleep(50 * time.Millisecond)
	if checkCount.Load() > countAfterStop+1 {
		t.Errorf("monitor continued running after Stop()")
	}
}

func TestMonitor_ConcurrentProbingAcrossMultipleBackends(t *testing.T) {
	backendsCount := 5
	servers := make([]*httptest.Server, backendsCount)
	pool := backend.NewPool()

	for i := 0; i < backendsCount; i++ {
		idx := i
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if idx%2 == 0 {
				w.WriteHeader(http.StatusOK)
			} else {
				w.WriteHeader(http.StatusServiceUnavailable)
			}
		}))
		servers[i] = s
		defer s.Close()

		b, _ := backend.NewBackend(backend.BackendConfig{
			ID:  s.URL,
			URL: s.URL,
		})
		_ = pool.Add(b)
	}

	store := NewStore(pool, DefaultStoreConfig())
	monitor := NewMonitor(pool, store, MonitorConfig{
		Timeout:             500 * time.Millisecond,
		Path:                "/health",
		MaxConcurrentProbes: 3,
	}, nil)

	monitor.CheckAll(context.Background())

	for i, s := range servers {
		h := store.GetBackendHealth(s.URL)
		if h == nil || h.TotalChecks != 1 {
			t.Fatalf("expected 1 check for server %d", i)
		}
		expectedSuccess := (i%2 == 0)
		if (h.SuccessfulChecks == 1) != expectedSuccess {
			t.Errorf("server %d: expected success %v, got successful checks %d", i, expectedSuccess, h.SuccessfulChecks)
		}
	}
}

type blockingRoundTripper struct {
	entered     chan struct{}
	release     chan struct{}
	enteredOnce atomic.Bool
}

func (rt *blockingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if rt.enteredOnce.CompareAndSwap(false, true) {
		close(rt.entered)
	}
	<-rt.release
	return nil, errors.New("probe released")
}

func TestMonitor_ShutdownLifecycle(t *testing.T) {
	t.Run("stop_before_start_is_safe_and_prevents_restart", func(t *testing.T) {
		pool := backend.NewPool()
		store := NewStore(pool, DefaultStoreConfig())
		m := NewMonitor(pool, store, MonitorConfig{Interval: 50 * time.Millisecond, Timeout: time.Second}, nil)

		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := m.StopWithContext(ctx); err != nil {
			t.Fatalf("StopWithContext before Start failed: %v", err)
		}
		m.Stop()

		m.Start()
		m.mu.Lock()
		started := m.started
		m.mu.Unlock()
		if started {
			t.Fatalf("expected Start after Stop not to start monitor")
		}
	})

	t.Run("normal_shutdown_stops_scheduling_and_joins_canceled_probe", func(t *testing.T) {
		var probeCount atomic.Int32
		var exitedCount atomic.Int32
		probe1Entered := make(chan struct{})

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := probeCount.Add(1)
			if n == 1 {
				close(probe1Entered)
				<-r.Context().Done()
				exitedCount.Add(1)
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		pool := backend.NewPool()
		for i := 0; i < 4; i++ {
			b, _ := backend.NewBackend(backend.BackendConfig{
				ID:  srv.URL + "-" + string(rune('a'+i)),
				URL: srv.URL,
			})
			_ = pool.Add(b)
		}

		store := NewStore(pool, DefaultStoreConfig())
		m := NewMonitor(pool, store, MonitorConfig{
			Interval:            50 * time.Millisecond,
			Timeout:             5 * time.Second,
			Path:                "/health",
			MaxConcurrentProbes: 1,
		}, nil)

		m.Start()
		<-probe1Entered

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := m.StopWithContext(ctx); err != nil {
			t.Fatalf("StopWithContext failed: %v", err)
		}

		if exitedCount.Load() != 1 {
			t.Fatalf("expected canceled probe to exit before StopWithContext returned, exited=%d", exitedCount.Load())
		}
		if probeCount.Load() != 1 {
			t.Fatalf("expected cancellation to stop scheduling remaining probes, got %d probes", probeCount.Load())
		}
	})

	t.Run("blocked_probe_and_concurrent_stop_callers", func(t *testing.T) {
		pool := backend.NewPool()
		b, _ := backend.NewBackend(backend.BackendConfig{
			ID:  "b1",
			URL: "http://127.0.0.1:1",
		})
		_ = pool.Add(b)

		store := NewStore(pool, DefaultStoreConfig())
		m := NewMonitor(pool, store, MonitorConfig{
			Interval:            50 * time.Millisecond,
			Timeout:             5 * time.Second,
			Path:                "/health",
			MaxConcurrentProbes: 1,
		}, nil)

		rt := &blockingRoundTripper{
			entered: make(chan struct{}),
			release: make(chan struct{}),
		}
		m.client.Transport = rt

		m.Start()
		<-rt.entered

		// Caller 1 with short deadline returns promptly while probe is still blocked
		shortCtx, shortCancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
		defer shortCancel()
		err1 := m.StopWithContext(shortCtx)
		if !errors.Is(err1, context.DeadlineExceeded) {
			close(rt.release)
			t.Fatalf("expected DeadlineExceeded for short caller, got %v", err1)
		}

		// Caller 2 (after Caller 1 returned, while probe is still blocked) must wait for actual completion
		caller2Done := make(chan error, 1)
		go func() {
			longCtx, longCancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer longCancel()
			caller2Done <- m.StopWithContext(longCtx)
		}()

		select {
		case err := <-caller2Done:
			close(rt.release)
			t.Fatalf("second StopWithContext returned before probe completed: %v", err)
		case <-time.After(50 * time.Millisecond):
		}

		// Now unblock probe; Caller 2 and a later Caller 3 must observe clean completion
		close(rt.release)
		if err := <-caller2Done; err != nil {
			t.Fatalf("expected second caller to complete cleanly, got %v", err)
		}

		ctx3, cancel3 := context.WithTimeout(context.Background(), time.Second)
		defer cancel3()
		if err := m.StopWithContext(ctx3); err != nil {
			t.Fatalf("later StopWithContext failed: %v", err)
		}
	})

	t.Run("start_stop_races_no_duplicate_loops", func(t *testing.T) {
		var loops atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			loops.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		pool := backend.NewPool()
		b, _ := backend.NewBackend(backend.BackendConfig{ID: "b1", URL: srv.URL})
		_ = pool.Add(b)

		store := NewStore(pool, DefaultStoreConfig())
		m := NewMonitor(pool, store, MonitorConfig{
			Interval: 100 * time.Millisecond,
			Timeout:  200 * time.Millisecond,
			Path:     "/health",
		}, nil)

		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				if idx%2 == 0 {
					m.Start()
				} else {
					ctx, cancel := context.WithTimeout(context.Background(), time.Second)
					defer cancel()
					_ = m.StopWithContext(ctx)
				}
			}(i)
		}
		wg.Wait()

		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := m.StopWithContext(ctx); err != nil {
			t.Fatalf("final StopWithContext failed: %v", err)
		}
	})
}

package health

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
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

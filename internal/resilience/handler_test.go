package resilience

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/backend"
)

func setupTestResilienceHandler(t *testing.T) (*Handler, *backend.Pool, *Manager, *backend.Backend) {
	t.Helper()
	pool := backend.NewPool()
	b, _ := backend.NewBackend(backend.BackendConfig{
		ID:     "backend-1",
		URL:    "http://127.0.0.1:8081",
		Weight: 1,
	})
	_ = pool.Add(b)

	mgr := NewManager(pool, Config{
		Enabled:           true,
		FailureThreshold:  3,
		Cooldown:          100 * time.Millisecond,
		HalfOpenMaxProbes: 1,
	}, nil)

	handler := NewHandler(mgr)
	return handler, pool, mgr, b
}

func TestResilienceHandler_Endpoints(t *testing.T) {
	handler, _, mgr, b := setupTestResilienceHandler(t)
	mux := http.NewServeMux()
	handler.RegisterRoutes(mux)

	// 1. GET /api/resilience/circuit-breakers
	t.Run("GET /api/resilience/circuit-breakers", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/resilience/circuit-breakers", nil)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d", rec.Code)
		}

		var resp BreakersResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("failed to decode response: %v", err)
		}
		if !resp.Enabled || resp.FailureThreshold != 3 || len(resp.CircuitBreakers) != 1 {
			t.Errorf("unexpected response: %+v", resp)
		}
	})

	// 2. GET /api/resilience/circuit-breakers/{id}
	t.Run("GET /api/resilience/circuit-breakers/{id}", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/resilience/circuit-breakers/backend-1", nil)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d", rec.Code)
		}

		var state BreakerState
		if err := json.Unmarshal(rec.Body.Bytes(), &state); err != nil {
			t.Fatalf("failed to decode response: %v", err)
		}
		if state.BackendID != "backend-1" || state.State != "CLOSED" {
			t.Errorf("unexpected state: %+v", state)
		}
	})

	// 3. POST /api/resilience/circuit-breakers/reset
	t.Run("POST /api/resilience/circuit-breakers/reset", func(t *testing.T) {
		// Trip breaker first
		for i := 0; i < 3; i++ {
			mgr.RecordFailure(b.ID(), "HTTP 500")
		}
		if b.CircuitState() != backend.CircuitOpen {
			t.Fatalf("expected CircuitOpen")
		}

		body := `{"backendId": "backend-1"}`
		req := httptest.NewRequest(http.MethodPost, "/api/resilience/circuit-breakers/reset", bytes.NewBufferString(body))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d: %s", rec.Code, rec.Body.String())
		}
		if b.CircuitState() != backend.CircuitClosed {
			t.Errorf("expected CircuitClosed after reset, got %s", b.CircuitState())
		}
	})

	// 4. POST /api/resilience/circuit-breakers/reset-all
	t.Run("POST /api/resilience/circuit-breakers/reset-all", func(t *testing.T) {
		// Trip breaker
		for i := 0; i < 3; i++ {
			mgr.RecordFailure(b.ID(), "HTTP 500")
		}
		req := httptest.NewRequest(http.MethodPost, "/api/resilience/circuit-breakers/reset-all", nil)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d", rec.Code)
		}
		if b.CircuitState() != backend.CircuitClosed {
			t.Errorf("expected CircuitClosed after reset-all, got %s", b.CircuitState())
		}
	})
}

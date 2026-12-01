package health

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/backend"
)

func setupTestHealthHandler(t *testing.T) (*Handler, *backend.Pool, *Store, *backend.Backend) {
	t.Helper()
	pool := backend.NewPool()
	b, _ := backend.NewBackend(backend.BackendConfig{
		ID:     "backend-1",
		URL:    "http://127.0.0.1:8081",
		Weight: 1,
	})
	_ = pool.Add(b)

	store := NewStore(pool, DefaultStoreConfig())
	handler := NewHandler(store, pool)
	return handler, pool, store, b
}

func TestHealthHandler_Endpoints(t *testing.T) {
	handler, _, store, b := setupTestHealthHandler(t)
	mux := http.NewServeMux()
	handler.RegisterRoutes(mux)

	store.RecordResult(b.ID(), true, 10*time.Millisecond, 200, "")

	// 1. GET /api/health
	t.Run("GET /api/health", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/health", nil)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d", rec.Code)
		}

		var resp GatewayHealth
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("failed to decode response: %v", err)
		}
		if resp.Status != "green" {
			t.Errorf("expected status green, got %s", resp.Status)
		}
		if len(resp.Backends) != 1 {
			t.Errorf("expected 1 backend, got %d", len(resp.Backends))
		}
	})

	// 2. GET /api/health/backends
	t.Run("GET /api/health/backends", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/health/backends", nil)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d", rec.Code)
		}

		var backends []*BackendHealth
		if err := json.Unmarshal(rec.Body.Bytes(), &backends); err != nil {
			t.Fatalf("failed to decode response: %v", err)
		}
		if len(backends) != 1 || backends[0].ID != b.ID() {
			t.Errorf("unexpected backends list: %+v", backends)
		}
	})

	// 3. GET /api/health/{id}
	t.Run("GET /api/health/{id}", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/health/backend-1", nil)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d", rec.Code)
		}

		var data BackendHealth
		if err := json.Unmarshal(rec.Body.Bytes(), &data); err != nil {
			t.Fatalf("failed to decode response: %v", err)
		}
		if data.ID != "backend-1" || data.TotalChecks != 1 {
			t.Errorf("unexpected backend data: %+v", data)
		}
	})

	// 4. POST /api/health/{id}/override
	t.Run("POST /api/health/{id}/override to unhealthy preserves AdminState", func(t *testing.T) {
		body := `{"healthy": false}`
		req := httptest.NewRequest(http.MethodPost, "/api/health/backend-1/override", bytes.NewBufferString(body))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d: %s", rec.Code, rec.Body.String())
		}
		if b.HealthState() != backend.HealthUnhealthy {
			t.Errorf("override failed to set HealthUnhealthy on backend")
		}
		if b.AdminState() != backend.AdminNormal {
			t.Errorf("override must NOT modify AdminState, got %s", b.AdminState())
		}

		// Subsequent real successful health checks should naturally recover the backend after 2 successes
		store.RecordResult(b.ID(), true, 10*time.Millisecond, 200, "")
		if b.HealthState() != backend.HealthUnhealthy {
			t.Errorf("single success after override should remain unhealthy (healthyThreshold=2), got %s", b.HealthState())
		}
		store.RecordResult(b.ID(), true, 10*time.Millisecond, 200, "")
		if b.HealthState() != backend.HealthHealthy {
			t.Errorf("two successes should restore HealthHealthy, got %s", b.HealthState())
		}
	})

	t.Run("POST /api/health/backends/{id}/override to healthy", func(t *testing.T) {
		// First trip to unhealthy
		b.SetHealthState(backend.HealthUnhealthy)

		body := `{"healthy": true}`
		req := httptest.NewRequest(http.MethodPost, "/api/health/backends/backend-1/override", bytes.NewBufferString(body))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d: %s", rec.Code, rec.Body.String())
		}
		if b.HealthState() != backend.HealthHealthy {
			t.Errorf("expected HealthHealthy after override")
		}

		// Subsequent failing check makes it degraded
		store.RecordResult(b.ID(), false, 10*time.Millisecond, 500, "fail")
		if b.HealthState() != backend.HealthDegraded {
			t.Errorf("expected HealthDegraded after failure, got %s", b.HealthState())
		}
	})
}

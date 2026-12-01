package main

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/config"
)

func TestPingHandler(t *testing.T) {
	cfg := config.DefaultConfig()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	router, pool, engine, err := SetupRouter(cfg, logger)
	if err != nil {
		t.Fatalf("failed to setup router: %v", err)
	}
	if pool.Len() != 3 {
		t.Errorf("expected 3 default backends, got %d", pool.Len())
	}
	if engine.CurrentAlgorithm() != "round-robin" {
		t.Errorf("expected round-robin algorithm, got %s", engine.CurrentAlgorithm())
	}

	t.Run("GET /api/status/ping returns 200 and expected JSON contract", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/status/ping", nil)
		rec := httptest.NewRecorder()

		router.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected status 200 OK, got %d", rec.Code)
		}

		contentType := rec.Header().Get("Content-Type")
		if contentType != "application/json" {
			t.Errorf("expected Content-Type application/json, got %q", contentType)
		}

		// Verify Stage 1 middleware headers
		reqID := rec.Header().Get("X-Request-ID")
		if reqID == "" {
			t.Error("expected X-Request-ID header to be set by middleware")
		}
		corrID := rec.Header().Get("X-Correlation-ID")
		if corrID == "" {
			t.Error("expected X-Correlation-ID header to be set by middleware")
		}
		respTime := rec.Header().Get("X-Response-Time")
		if respTime == "" {
			t.Error("expected X-Response-Time header to be set by middleware")
		}

		var resp PingResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("failed to decode response JSON: %v", err)
		}

		if resp.Status != "ok" {
			t.Errorf("expected status 'ok', got %q", resp.Status)
		}

		parsedTime, err := time.Parse(time.RFC3339Nano, resp.Timestamp)
		if err != nil {
			t.Fatalf("expected valid RFC3339 timestamp, got %q (err: %v)", resp.Timestamp, err)
		}

		if time.Since(parsedTime) > 5*time.Second {
			t.Errorf("timestamp %v seems too far in the past", parsedTime)
		}
	})

	t.Run("POST /api/status/ping returns 405 Method Not Allowed", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/status/ping", nil)
		rec := httptest.NewRecorder()

		router.ServeHTTP(rec, req)

		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("expected status 405 Method Not Allowed, got %d", rec.Code)
		}
	})

	t.Run("Non-API route is proxied to live upstream backend", func(t *testing.T) {
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("hello from upstream: " + r.URL.Path))
		}))
		defer upstream.Close()

		proxyCfg := config.DefaultConfig()
		proxyCfg.Backends = []string{upstream.URL}

		pRouter, _, _, err := SetupRouter(proxyCfg, logger)
		if err != nil {
			t.Fatalf("failed to setup router: %v", err)
		}

		req := httptest.NewRequest(http.MethodGet, "/products/123", nil)
		rec := httptest.NewRecorder()

		pRouter.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK from upstream proxy, got %d (body: %s)", rec.Code, rec.Body.String())
		}
		if rec.Body.String() != "hello from upstream: /products/123" {
			t.Errorf("unexpected body: %q", rec.Body.String())
		}
		if rec.Header().Get("X-Backend-ID") != "backend-1" {
			t.Errorf("expected X-Backend-ID backend-1, got %s", rec.Header().Get("X-Backend-ID"))
		}
	})

	t.Run("Unmatched /api route returns 404 and is not proxied", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/nonexistent-endpoint", nil)
		rec := httptest.NewRecorder()

		router.ServeHTTP(rec, req)

		if rec.Code != http.StatusNotFound {
			t.Errorf("expected 404 for unmatched /api path, got %d", rec.Code)
		}
	})
}

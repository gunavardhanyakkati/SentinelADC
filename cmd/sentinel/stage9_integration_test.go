package main

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/config"
)

func TestStage9_EndToEndMetricsAndAnalyticsAuth(t *testing.T) {
	var upstreamHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	cfg := config.DefaultConfig()
	cfg.Backends = []string{upstream.URL}
	cfg.Redis.Host = "offline"
	cfg.Mongo.URI = "offline"
	cfg.Security.RateLimit.Enabled = false
	cfg.Security.Anomaly.Enabled = false
	cfg.Security.JWTSecret = "sentinel-stage9-test-secret-key-32bytes!"

	app, err := NewApp(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("NewApp failed: %v", err)
	}

	// 1. First GET misses -> hits backend; second GET hits cache -> does NOT hit backend
	rec1 := httptest.NewRecorder()
	app.Router.ServeHTTP(rec1, httptest.NewRequest(http.MethodGet, "http://example.com/products", nil))
	rec2 := httptest.NewRecorder()
	app.Router.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "http://example.com/products", nil))

	if rec1.Header().Get("X-Cache") != "MISS" || rec2.Header().Get("X-Cache") != "HIT" {
		t.Fatalf("expected MISS then HIT, got %s then %s", rec1.Header().Get("X-Cache"), rec2.Header().Get("X-Cache"))
	}
	if upstreamHits.Load() != 1 {
		t.Fatalf("expected 1 upstream hit, got %d", upstreamHits.Load())
	}

	// 2. /metrics is unauthenticated and exposes Prometheus format
	recProm := httptest.NewRecorder()
	app.Router.ServeHTTP(recProm, httptest.NewRequest(http.MethodGet, "http://example.com/metrics", nil))
	if recProm.Code != http.StatusOK || !strings.Contains(recProm.Body.String(), "sentinel_http_requests_total") {
		t.Fatalf("expected 200 Prometheus /metrics, got %d", recProm.Code)
	}

	// 3. /api/metrics is unauthenticated (Node.js parity)
	recAPIMetrics := httptest.NewRecorder()
	app.Router.ServeHTTP(recAPIMetrics, httptest.NewRequest(http.MethodGet, "http://example.com/api/metrics", nil))
	if recAPIMetrics.Code != http.StatusOK || !strings.Contains(recAPIMetrics.Body.String(), "backend-1") {
		t.Fatalf("expected 200 /api/metrics, got %d %s", recAPIMetrics.Code, recAPIMetrics.Body.String())
	}

	// 4. /api/analytics/* requires admin JWT + admin role
	for _, ep := range []string{"/api/analytics/realtime", "/api/analytics/historical", "/api/analytics/backends"} {
		recUnauth := httptest.NewRecorder()
		app.Router.ServeHTTP(recUnauth, httptest.NewRequest(http.MethodGet, "http://example.com"+ep, nil))
		if recUnauth.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 for unauthenticated %s, got %d", ep, recUnauth.Code)
		}

		viewerTok, _ := app.JWTService.GenerateToken("viewer1", "viewer", time.Hour)
		reqViewer := httptest.NewRequest(http.MethodGet, "http://example.com"+ep, nil)
		reqViewer.Header.Set("Authorization", "Bearer "+viewerTok)
		recViewer := httptest.NewRecorder()
		app.Router.ServeHTTP(recViewer, reqViewer)
		if recViewer.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for viewer %s, got %d", ep, recViewer.Code)
		}

		adminTok, _ := app.JWTService.GenerateToken("admin", "admin", time.Hour)
		reqAdmin := httptest.NewRequest(http.MethodGet, "http://example.com"+ep, nil)
		reqAdmin.Header.Set("Authorization", "Bearer "+adminTok)
		recAdmin := httptest.NewRecorder()
		app.Router.ServeHTTP(recAdmin, reqAdmin)
		if recAdmin.Code != http.StatusOK {
			t.Fatalf("expected 200 for admin %s, got %d: %s", ep, recAdmin.Code, recAdmin.Body.String())
		}
	}

	// 5. Graceful shutdown flushes analytics queue cleanly
	app.Close()
	logsCount, _ := app.AnalyticsStore.MemoryCounts()
	if logsCount == 0 {
		t.Fatalf("expected flushed analytics logs after App.Close(), got 0")
	}
}

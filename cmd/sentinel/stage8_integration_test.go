package main

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/config"
)

func TestStage8_EndToEndCacheAndAuth(t *testing.T) {
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	cfg := config.DefaultConfig()
	cfg.Backends = []string{upstream.URL}
	cfg.Redis.Host = "offline"
	cfg.Security.RateLimit.Enabled = false
	cfg.Security.Anomaly.Enabled = false
	cfg.Security.JWTSecret = "sentinel-stage8-test-secret-key-32bytes!"
	cfg.Cache.Enabled = true
	cfg.Cache.TTL = 60 * time.Second

	app, err := NewApp(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("NewApp failed: %v", err)
	}
	defer app.Close()

	// 1. Proxy GET miss -> hit
	rec1 := httptest.NewRecorder()
	app.Router.ServeHTTP(rec1, httptest.NewRequest(http.MethodGet, "http://example.com/catalog", nil))
	if rec1.Code != http.StatusOK || rec1.Header().Get("X-Cache") != "MISS" {
		t.Fatalf("expected 200 MISS, got %d %s", rec1.Code, rec1.Header().Get("X-Cache"))
	}

	rec2 := httptest.NewRecorder()
	app.Router.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "http://example.com/catalog", nil))
	if rec2.Code != http.StatusOK || rec2.Header().Get("X-Cache") != "HIT" {
		t.Fatalf("expected 200 HIT, got %d %s", rec2.Code, rec2.Header().Get("X-Cache"))
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 upstream hit, got %d", hits.Load())
	}

	// 2. Unauthenticated /api/cache/stats must be rejected (401)
	recUnauth := httptest.NewRecorder()
	app.Router.ServeHTTP(recUnauth, httptest.NewRequest(http.MethodGet, "http://example.com/api/cache/stats", nil))
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated /api/cache/stats, got %d", recUnauth.Code)
	}

	// 3. Viewer role must be rejected (403)
	viewerTok, err := app.JWTService.GenerateToken("viewer1", "viewer", time.Hour)
	if err != nil {
		t.Fatalf("GenerateToken viewer failed: %v", err)
	}
	reqViewer := httptest.NewRequest(http.MethodGet, "http://example.com/api/cache/stats", nil)
	reqViewer.Header.Set("Authorization", "Bearer "+viewerTok)
	recViewer := httptest.NewRecorder()
	app.Router.ServeHTTP(recViewer, reqViewer)
	if recViewer.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer /api/cache/stats, got %d", recViewer.Code)
	}

	// 4. Admin role succeeds on /api/cache/stats and DELETE /api/cache
	adminTok, err := app.JWTService.GenerateToken("admin", "admin", time.Hour)
	if err != nil {
		t.Fatalf("GenerateToken admin failed: %v", err)
	}
	reqAdmin := httptest.NewRequest(http.MethodGet, "http://example.com/api/cache/stats", nil)
	reqAdmin.Header.Set("Authorization", "Bearer "+adminTok)
	recAdmin := httptest.NewRecorder()
	app.Router.ServeHTTP(recAdmin, reqAdmin)
	if recAdmin.Code != http.StatusOK {
		t.Fatalf("expected 200 for admin /api/cache/stats, got %d: %s", recAdmin.Code, recAdmin.Body.String())
	}

	reqFlush := httptest.NewRequest(http.MethodDelete, "http://example.com/api/cache", nil)
	reqFlush.Header.Set("Authorization", "Bearer "+adminTok)
	recFlush := httptest.NewRecorder()
	app.Router.ServeHTTP(recFlush, reqFlush)
	if recFlush.Code != http.StatusOK {
		t.Fatalf("expected 200 for admin DELETE /api/cache, got %d: %s", recFlush.Code, recFlush.Body.String())
	}

	// 5. After flush, next GET misses again
	rec3 := httptest.NewRecorder()
	app.Router.ServeHTTP(rec3, httptest.NewRequest(http.MethodGet, "http://example.com/catalog", nil))
	if rec3.Header().Get("X-Cache") != "MISS" || hits.Load() != 2 {
		t.Fatalf("expected MISS and 2 upstream hits after flush, got %s hits=%d", rec3.Header().Get("X-Cache"), hits.Load())
	}
}

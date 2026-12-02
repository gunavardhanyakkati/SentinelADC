package main

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/backend"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/config"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/metrics"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/routing"
)

func TestStatusHandler_OverviewAndStates(t *testing.T) {
	pool, err := backend.NewPoolFromURLs([]string{
		"http://127.0.0.1:4101",
		"http://127.0.0.1:4102",
		"http://127.0.0.1:4103",
		"http://127.0.0.1:4104",
	})
	if err != nil {
		t.Fatalf("NewPoolFromURLs: %v", err)
	}

	b1, _ := pool.Get("backend-1")
	b2, _ := pool.Get("backend-2")
	b3, _ := pool.Get("backend-3")
	b4, _ := pool.Get("backend-4")

	b2.SetHealthState(backend.HealthDegraded)
	b3.SetHealthState(backend.HealthUnhealthy)
	b3.SetAdminState(backend.AdminDisabled)
	b3.SetCircuitState(backend.CircuitOpen)
	_, _ = b4.StartDrain(nil) // 0 conns -> DrainOffline

	engine, err := routing.NewEngine(pool, routing.AlgorithmLeastConnections, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	mStore := metrics.NewStore(pool, metrics.DefaultWindow, metrics.DefaultHistoryLimit, time.Now)
	mStore.RecordTransaction(b1.ID(), 12*time.Millisecond, false)

	start := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	now := start.Add(42500 * time.Millisecond)
	h := NewStatusHandler(pool, engine, mStore, start, func() time.Time { return now })

	req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	rec := httptest.NewRecorder()
	h.HandleGetStatus(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	var resp GatewayOverviewResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to unmarshal status response: %v", err)
	}

	if resp.Gateway.Name != "SentinelADC" || resp.Gateway.Version != gatewayVersion {
		t.Fatalf("unexpected gateway identity: %+v", resp.Gateway)
	}
	if resp.Gateway.Status != "operational" {
		t.Fatalf("expected operational status, got %q", resp.Gateway.Status)
	}
	if resp.Gateway.UptimeSeconds != 42.5 {
		t.Fatalf("expected uptimeSeconds=42.5, got %v", resp.Gateway.UptimeSeconds)
	}
	if resp.LoadBalancing.Algorithm != routing.AlgorithmLeastConnections {
		t.Fatalf("expected algorithm %q, got %q", routing.AlgorithmLeastConnections, resp.LoadBalancing.Algorithm)
	}

	if resp.Backends.Total != 4 || resp.Backends.Healthy != 2 || resp.Backends.Degraded != 1 || resp.Backends.Unhealthy != 1 || resp.Backends.Disabled != 1 || resp.Backends.Offline != 1 {
		t.Fatalf("unexpected backend counts: %+v", resp.Backends)
	}
	if len(resp.Backends.Pool) != 4 {
		t.Fatalf("expected 4 pool items, got %d", len(resp.Backends.Pool))
	}

	var foundB1, foundB3 bool
	for _, item := range resp.Backends.Pool {
		if item.ID == "backend-1" {
			foundB1 = true
			if item.AverageLatencyMs != 12 || item.PerformanceScore <= 0 {
				t.Fatalf("expected backend-1 metrics populated, got %+v", item)
			}
		}
		if item.ID == "backend-3" {
			foundB3 = true
			if item.HealthState != "unhealthy" || item.AdminState != "disabled" || item.CircuitState != "open" {
				t.Fatalf("unexpected backend-3 states: %+v", item)
			}
		}
	}
	if !foundB1 || !foundB3 {
		t.Fatalf("missing expected backends in pool")
	}

	if resp.Runtime.GoVersion != runtime.Version() || resp.Runtime.OS != runtime.GOOS || resp.Runtime.Arch != runtime.GOARCH {
		t.Fatalf("unexpected runtime info: %+v", resp.Runtime)
	}
	if resp.Runtime.NumGoroutine <= 0 || resp.Runtime.NumCPU <= 0 || resp.Runtime.HeapAllocBytes == 0 {
		t.Fatalf("expected populated runtime metrics: %+v", resp.Runtime)
	}
}

func TestStatusHandler_EmptyPoolConcurrencyAndNoSecrets(t *testing.T) {
	emptyPool := backend.NewPool()
	engine, err := routing.NewEngine(emptyPool, routing.AlgorithmRoundRobin, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	h := NewStatusHandler(emptyPool, engine, nil, time.Now(), time.Now)

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
			rec := httptest.NewRecorder()
			h.HandleGetStatus(rec, req)
			if rec.Code != http.StatusOK {
				t.Errorf("expected 200 on empty pool, got %d", rec.Code)
			}
			var resp GatewayOverviewResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Errorf("invalid JSON: %v", err)
				return
			}
			if resp.Gateway.Status != "degraded" || resp.Backends.Total != 0 || len(resp.Backends.Pool) != 0 {
				t.Errorf("unexpected empty-pool status: %+v", resp)
			}
		}()
	}
	wg.Wait()

	// Verify /api/status via full App router does not expose secrets
	cfg := config.DefaultConfig()
	cfg.Redis.Host = "offline"
	cfg.Mongo.URI = "offline"
	cfg.Security.JWTSecret = "super-secret-jwt-value-must-never-leak"
	cfg.Security.AdminPassword = "ultra-secret-admin-password"
	app, err := NewApp(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	defer app.Close()

	req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	rec := httptest.NewRecorder()
	app.Router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from app /api/status, got %d", rec.Code)
	}
	body := rec.Body.String()
	if strings.Contains(body, cfg.Security.JWTSecret) || strings.Contains(body, cfg.Security.AdminPassword) {
		t.Fatalf("sensitive secrets leaked in /api/status response")
	}
}

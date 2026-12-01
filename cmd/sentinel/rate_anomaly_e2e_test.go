package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/anomaly"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/backend"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/config"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/ratelimit"
)

func TestRateLimit_E2E_429AndHeaders(t *testing.T) {
	backendServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("backend response"))
	}))
	defer backendServer.Close()

	cfg := config.DefaultConfig()
	cfg.Backends = []string{backendServer.URL}
	cfg.Security.JWTSecret = "test-jwt-secret-minimum-32-chars-long!"
	cfg.Security.RateLimit.Enabled = true
	cfg.Security.RateLimit.MaxRequests = 3
	cfg.Security.RateLimit.Window = time.Minute
	cfg.Redis.Host = "offline" // deterministic in-memory fallback for local E2E

	app, err := NewApp(cfg, nil)
	if err != nil {
		t.Fatalf("failed to initialize app: %v", err)
	}
	defer app.RateLimiter.Close()
	defer app.AnomalyDetector.Stop()

	clientIP := "198.51.100.55"

	// Requests 1, 2, 3: Allowed (returns 200 from backend)
	for i := 1; i <= 3; i++ {
		req := httptest.NewRequest("GET", "/data", nil)
		req.RemoteAddr = clientIP + ":12345"
		rec := httptest.NewRecorder()
		app.Router.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("request %d: expected 200, got %d", i, rec.Code)
		}
		if rec.Header().Get("X-RateLimit-Limit") != "3" {
			t.Errorf("request %d: expected X-RateLimit-Limit=3, got %s", i, rec.Header().Get("X-RateLimit-Limit"))
		}
		expectedRemaining := fmt.Sprintf("%d", 3-i)
		if rec.Header().Get("X-RateLimit-Remaining") != expectedRemaining {
			t.Errorf("request %d: expected X-RateLimit-Remaining=%s, got %s", i, expectedRemaining, rec.Header().Get("X-RateLimit-Remaining"))
		}
	}

	// Request 4: Rate limit exhausted -> 429 Too Many Requests
	req4 := httptest.NewRequest("GET", "/data", nil)
	req4.RemoteAddr = clientIP + ":12345"
	rec4 := httptest.NewRecorder()
	app.Router.ServeHTTP(rec4, req4)

	if rec4.Code != http.StatusTooManyRequests {
		t.Fatalf("request 4: expected 429, got %d", rec4.Code)
	}
	if rec4.Header().Get("Retry-After") == "" {
		t.Errorf("request 4: expected Retry-After header on 429")
	}

	var errResp ratelimit.RateLimitErrorResponse
	if err := json.Unmarshal(rec4.Body.Bytes(), &errResp); err != nil {
		t.Fatalf("failed to parse 429 response JSON: %v", err)
	}
	if errResp.Error.StatusCode != 429 || errResp.Error.Limit != 3 || errResp.Error.Remaining != 0 {
		t.Errorf("unexpected 429 error response payload: %+v", errResp)
	}

	// Crucial correctness check: Ensure 429 rate-limit rejection was NOT counted as an upstream backend failure!
	b := app.Pool.Backends()[0]
	if b.CircuitState() != backend.CircuitClosed {
		t.Errorf("expected circuit breaker to remain CLOSED after 429 rate-limit rejections, got %v", b.CircuitState())
	}
}

func TestAnomaly_E2E_AutoEnforcementFlow(t *testing.T) {
	backendServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))
	}))
	defer backendServer.Close()

	cfg := config.DefaultConfig()
	cfg.Backends = []string{backendServer.URL}
	cfg.Security.JWTSecret = "test-jwt-secret-minimum-32-chars-long!"
	cfg.Security.RateLimit.Enabled = true
	cfg.Security.RateLimit.MaxRequests = 100 // High normal capacity
	cfg.Security.Anomaly.Enabled = true
	cfg.Security.Anomaly.ZThreshold = 3.0
	cfg.Security.Anomaly.AutoEnforce = true
	cfg.Security.Anomaly.PenaltyMaxRequests = 2 // Tightened to 2 on anomaly
	cfg.Security.Anomaly.WindowDuration = 10 * time.Second
	cfg.Redis.Host = "offline"

	app, err := NewApp(cfg, nil)
	if err != nil {
		t.Fatalf("failed to initialize app: %v", err)
	}
	defer app.RateLimiter.Close()
	defer app.AnomalyDetector.Stop()

	attackerIP := "203.0.113.88"

	// Warm baseline for attacker IP
	app.AnomalyDetector.RecordRequest(attackerIP)
	stats, ok := app.AnomalyDetector.GetIPStatsForTest(attackerIP)
	if !ok {
		t.Fatalf("expected stats for IP %s", attackerIP)
	}
	stats.WindowStart = stats.WindowStart.Add(-10001 * time.Millisecond)
	app.AnomalyDetector.EvaluateWindows()

	// Simulate sudden traffic flood: 60 requests
	for i := 0; i < 60; i++ {
		app.AnomalyDetector.RecordRequest(attackerIP)
	}
	stats.WindowStart = stats.WindowStart.Add(-10001 * time.Millisecond)
	app.AnomalyDetector.EvaluateWindows()

	// Verify penalty was automatically applied by anomaly detector to the rate limiter
	pen, hasPen := app.RateLimiter.GetPenalty(attackerIP)
	if !hasPen {
		t.Fatalf("expected rate limit penalty to be auto-enforced for attacker IP %s", attackerIP)
	}
	if pen.MaxRequests != 2 {
		t.Errorf("expected penalty maxRequests=2, got %d", pen.MaxRequests)
	}

	// Now send requests from attacker IP through the gateway:
	// Requests 1 & 2: Allowed under tightened penalty capacity (2)
	for i := 1; i <= 2; i++ {
		req := httptest.NewRequest("GET", "/api-data", nil)
		req.RemoteAddr = attackerIP + ":4567"
		rec := httptest.NewRecorder()
		app.Router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("attacker req %d: expected 200 under penalty capacity, got %d", i, rec.Code)
		}
		if rec.Header().Get("X-RateLimit-Limit") != "2" {
			t.Errorf("expected tightened limit header 2, got %s", rec.Header().Get("X-RateLimit-Limit"))
		}
	}

	// Request 3: Throttled with 429
	req3 := httptest.NewRequest("GET", "/api-data", nil)
	req3.RemoteAddr = attackerIP + ":4567"
	rec3 := httptest.NewRecorder()
	app.Router.ServeHTTP(rec3, req3)

	if rec3.Code != http.StatusTooManyRequests {
		t.Fatalf("attacker req 3: expected 429 under tightened penalty, got %d", rec3.Code)
	}
}

func TestAnomalyAPI_E2E_ConfigUpdateAndClear(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Security.JWTSecret = "test-jwt-secret-minimum-32-chars-long!"
	cfg.Redis.Host = "offline"

	app, err := NewApp(cfg, nil)
	if err != nil {
		t.Fatalf("failed to initialize app: %v", err)
	}
	defer app.RateLimiter.Close()
	defer app.AnomalyDetector.Stop()

	adminToken, err := app.JWTService.GenerateToken("admin", "admin", time.Hour)
	if err != nil {
		t.Fatalf("failed to generate token: %v", err)
	}
	authHeader := "Bearer " + adminToken

	// 1. GET /api/security/anomalies
	reqGet := httptest.NewRequest("GET", "/api/security/anomalies", nil)
	reqGet.Header.Set("Authorization", authHeader)
	recGet := httptest.NewRecorder()
	app.Router.ServeHTTP(recGet, reqGet)

	if recGet.Code != http.StatusOK {
		t.Fatalf("GET anomalies: expected 200, got %d", recGet.Code)
	}

	// 2. POST /api/security/anomalies/config
	body := `{"autoEnforce":true,"zThreshold":4.5}`
	reqPost := httptest.NewRequest("POST", "/api/security/anomalies/config", strings.NewReader(body))
	reqPost.Header.Set("Authorization", authHeader)
	reqPost.Header.Set("Content-Type", "application/json")
	recPost := httptest.NewRecorder()
	app.Router.ServeHTTP(recPost, reqPost)

	if recPost.Code != http.StatusOK {
		t.Fatalf("POST anomalies config: expected 200, got %d", recPost.Code)
	}
	if !app.AnomalyDetector.IsAutoEnforce() {
		t.Errorf("expected autoEnforce to be updated to true")
	}
	if app.AnomalyDetector.ZThreshold() != 4.5 {
		t.Errorf("expected zThreshold to be updated to 4.5, got %f", app.AnomalyDetector.ZThreshold())
	}

	// 3. DELETE /api/security/anomalies
	reqDel := httptest.NewRequest("DELETE", "/api/security/anomalies", nil)
	reqDel.Header.Set("Authorization", authHeader)
	recDel := httptest.NewRecorder()
	app.Router.ServeHTTP(recDel, reqDel)

	if recDel.Code != http.StatusOK {
		t.Fatalf("DELETE anomalies: expected 200, got %d", recDel.Code)
	}
}

func TestRateLimit_E2E_ExemptHealthChecksAndMiddlewareOrder(t *testing.T) {
	backendServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer backendServer.Close()

	cfg := config.DefaultConfig()
	cfg.Backends = []string{backendServer.URL}
	cfg.Security.JWTSecret = "test-jwt-secret-minimum-32-chars-long!"
	cfg.Security.RateLimit.Enabled = true
	cfg.Security.RateLimit.MaxRequests = 2
	cfg.Security.RateLimit.Window = time.Minute
	cfg.Redis.Host = "offline"

	app, err := NewApp(cfg, nil)
	if err != nil {
		t.Fatalf("failed to initialize app: %v", err)
	}
	defer app.Close()

	clientIP := "198.51.100.88"

	// Exhaust the 2-token bucket and send a 3rd blocked request
	for i := 0; i < 3; i++ {
		req := httptest.NewRequest("GET", "/proxied", nil)
		req.RemoteAddr = clientIP + ":1000"
		rec := httptest.NewRecorder()
		app.Router.ServeHTTP(rec, req)
	}

	// Verify AnomalyDetector observed only the 2 admitted requests (Node.js parity: rateLimiter -> anomalyDetector)
	stats, ok := app.AnomalyDetector.GetIPStatsForTest(clientIP)
	if !ok {
		t.Fatalf("expected anomaly detector stats for %s", clientIP)
	}
	if stats.TotalRequests != 2 {
		t.Fatalf("expected anomaly detector TotalRequests=2 (excluding 429), got %d", stats.TotalRequests)
	}

	// Verify exempt health endpoints remain accessible despite exhausted bucket
	for _, exemptPath := range []string{"/api/status/ping", "/api/health"} {
		req := httptest.NewRequest("GET", exemptPath, nil)
		req.RemoteAddr = clientIP + ":1000"
		rec := httptest.NewRecorder()
		app.Router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("expected exempt route %s to return 200 even after exhaustion, got %d", exemptPath, rec.Code)
		}
	}
}

func TestRateLimit_E2E_SpoofedXFFBlocked(t *testing.T) {
	backendServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer backendServer.Close()

	cfg := config.DefaultConfig()
	cfg.Backends = []string{backendServer.URL}
	cfg.Security.JWTSecret = "test-jwt-secret-minimum-32-chars-long!"
	cfg.Security.RateLimit.Enabled = true
	cfg.Security.RateLimit.MaxRequests = 1
	cfg.Security.RateLimit.Window = time.Minute
	cfg.Redis.Host = "offline"

	app, err := NewApp(cfg, nil)
	if err != nil {
		t.Fatalf("failed to initialize app: %v", err)
	}
	defer app.Close()

	// Attacker from untrusted peer 203.0.113.99 tries rotating X-Forwarded-For to bypass 1-token limit
	req1 := httptest.NewRequest("GET", "/proxied", nil)
	req1.RemoteAddr = "203.0.113.99:4001"
	req1.Header.Set("X-Forwarded-For", "1.1.1.1")
	rec1 := httptest.NewRecorder()
	app.Router.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("expected first request allowed, got %d", rec1.Code)
	}

	req2 := httptest.NewRequest("GET", "/proxied", nil)
	req2.RemoteAddr = "203.0.113.99:4002"
	req2.Header.Set("X-Forwarded-For", "2.2.2.2")
	rec2 := httptest.NewRecorder()
	app.Router.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected second request with spoofed XFF to be rejected with 429, got %d", rec2.Code)
	}
}

// ─── Benchmarks ─────────────────────────────────────────────────────────────

func BenchmarkMemoryStore_Allow(b *testing.B) {
	store := ratelimit.NewMemoryStore(10000, 0, time.Now)
	defer store.Close()

	ctx := context.Background()
	ip := "192.168.1.100"
	capacity := 1000000 // Large capacity so it doesn't throttle during benchmark

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = store.Eval(ctx, ip, capacity, time.Minute, 1)
	}
}

func BenchmarkAnomalyDetector_Record(b *testing.B) {
	cfg := config.AnomalyConfig{
		Enabled:        true,
		MaxTrackedIPs: 10000,
	}
	d := anomaly.NewDetector(cfg, nil, nil, nil, time.Now)
	defer d.Stop()

	ip := "192.168.1.100"

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		d.RecordRequest(ip)
	}
}

func BenchmarkRateLimitMiddleware(b *testing.B) {
	cfg := config.RateLimitConfig{
		Enabled:              true,
		MaxRequests:          1000000,
		Window:               time.Minute,
		FallbackMemoryMaxIPs: 10000,
	}
	redisCfg := config.RedisConfig{Host: "offline"}
	limiter := ratelimit.NewDistributedLimiter(cfg, redisCfg, nil, nil, time.Now)
	defer limiter.Close()

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mw := ratelimit.Middleware(limiter, nil, nil)(handler)

	req := httptest.NewRequest("GET", "/bench", nil)
	req.RemoteAddr = "192.168.1.100:1234"
	w := httptest.NewRecorder()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		mw.ServeHTTP(w, req)
	}
}

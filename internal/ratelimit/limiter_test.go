package ratelimit

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/config"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/observability"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/security"
)

type mockAuditRecorder struct {
	mu     sync.Mutex
	events []string
}

func (m *mockAuditRecorder) LogEvent(eventType string, r *http.Request, details map[string]any) security.SecurityEvent {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events = append(m.events, eventType)
	return security.SecurityEvent{}
}

func TestMemoryStore_BasicAndRefill(t *testing.T) {
	currentTime := time.Now()
	clock := func() time.Time {
		return currentTime
	}

	store := NewMemoryStore(100, 0, clock)
	defer store.Close()

	ctx := context.Background()
	ip := "192.168.1.50"
	capacity := 5
	window := 60 * time.Second

	// Request 1: 5 -> 4 remaining
	res1, err := store.Eval(ctx, ip, capacity, window, 1)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res1.Allowed || res1.Remaining != 4 {
		t.Fatalf("expected allowed=true, remaining=4, got %+v", res1)
	}

	// Consume remaining 4 tokens
	for i := 0; i < 4; i++ {
		res, err := store.Eval(ctx, ip, capacity, window, 1)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !res.Allowed {
			t.Fatalf("expected token %d to be allowed", i)
		}
	}

	// 6th request: Empty bucket -> denied
	res6, err := store.Eval(ctx, ip, capacity, window, 1)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res6.Allowed {
		t.Fatalf("expected 6th request to be disallowed")
	}
	if res6.Remaining != 0 {
		t.Fatalf("expected 0 remaining, got %d", res6.Remaining)
	}
	if res6.RetryAfter <= 0 {
		t.Fatalf("expected positive RetryAfter, got %v", res6.RetryAfter)
	}

	// Advance time by half the window (30s) -> should refill ~2.5 tokens (2 integer tokens)
	currentTime = currentTime.Add(30 * time.Second)
	resRefill, err := store.Eval(ctx, ip, capacity, window, 1)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !resRefill.Allowed {
		t.Fatalf("expected refilled token to allow request")
	}
}

func TestMemoryStore_ContinuousRefillParity(t *testing.T) {
	currentTime := time.Now()
	clock := func() time.Time {
		return currentTime
	}

	store := NewMemoryStore(100, 0, clock)
	defer store.Close()

	ctx := context.Background()
	ip := "10.0.0.1"
	capacity := 2
	window := 1000 * time.Millisecond // 2 tokens per 1s

	// Exhaust capacity
	store.Eval(ctx, ip, capacity, window, 1)
	store.Eval(ctx, ip, capacity, window, 1)

	emptyRes, _ := store.Eval(ctx, ip, capacity, window, 1)
	if emptyRes.Allowed {
		t.Fatalf("expected empty bucket to reject")
	}

	// Advance time by 500ms (refills 1 token)
	currentTime = currentTime.Add(500 * time.Millisecond)
	refilledRes, _ := store.Eval(ctx, ip, capacity, window, 1)
	if !refilledRes.Allowed {
		t.Fatalf("expected refilled request to be allowed")
	}
	if refilledRes.Remaining != 0 {
		t.Fatalf("expected remaining=0 after consuming the 1 refilled token, got %d", refilledRes.Remaining)
	}
}

func TestMemoryStore_PenaltyTightening(t *testing.T) {
	currentTime := time.Now()
	clock := func() time.Time {
		return currentTime
	}

	store := NewMemoryStore(100, 0, clock)
	defer store.Close()

	ctx := context.Background()
	ip := "172.16.0.5"

	// Apply penalty: capacity reduced to 2 for 60s
	store.ApplyPenalty(ip, 2, 60*time.Second, "test-anomaly")

	// Verify penalty info
	pen, ok := store.GetPenalty(ip)
	if !ok || pen.MaxRequests != 2 {
		t.Fatalf("expected active penalty, got %+v", pen)
	}

	// Request 1: Allowed (limit 2, remaining 1)
	res1, _ := store.Eval(ctx, ip, 100, 60*time.Second, 1)
	if !res1.Allowed || res1.Limit != 2 || res1.Remaining != 1 {
		t.Fatalf("unexpected res1: %+v", res1)
	}

	// Request 2: Allowed (remaining 0)
	res2, _ := store.Eval(ctx, ip, 100, 60*time.Second, 1)
	if !res2.Allowed || res2.Remaining != 0 {
		t.Fatalf("unexpected res2: %+v", res2)
	}

	// Request 3: Throttled (429)
	res3, _ := store.Eval(ctx, ip, 100, 60*time.Second, 1)
	if res3.Allowed {
		t.Fatalf("expected request 3 to be throttled under penalty")
	}

	// Remove penalty manually
	store.RemovePenalty(ip)
	_, stillHasPen := store.GetPenalty(ip)
	if stillHasPen {
		t.Fatalf("expected penalty to be removed")
	}
}

func TestMemoryStore_BoundedCapacityAndEviction(t *testing.T) {
	currentTime := time.Now()
	clock := func() time.Time {
		return currentTime
	}

	// Max 5 IPs
	store := NewMemoryStore(5, 0, clock)
	defer store.Close()

	ctx := context.Background()
	for i := 1; i <= 5; i++ {
		ip := "10.0.0." + string(rune('0'+i))
		store.Eval(ctx, ip, 10, time.Minute, 1)
	}

	if store.TotalTrackedIPs() != 5 {
		t.Fatalf("expected 5 tracked IPs, got %d", store.TotalTrackedIPs())
	}

	// Add 6th IP: should trigger eviction and keep total tracked IPs bounded
	store.Eval(ctx, "10.0.0.99", 10, time.Minute, 1)
	if store.TotalTrackedIPs() > 5 {
		t.Fatalf("expected total tracked IPs bounded by 5, got %d", store.TotalTrackedIPs())
	}
}

func TestMemoryStore_HighConcurrency(t *testing.T) {
	store := NewMemoryStore(1000, 0, time.Now)
	defer store.Close()

	ctx := context.Background()
	const numGoroutines = 50
	const requestsPerGoroutine = 20
	var wg sync.WaitGroup

	wg.Add(numGoroutines)
	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			defer wg.Done()
			ip := "10.10.1." + string(rune('0'+(id%5)))
			for j := 0; j < requestsPerGoroutine; j++ {
				_, _ = store.Eval(ctx, ip, 1000, time.Minute, 1)
			}
		}(i)
	}

	wg.Wait()
}

func TestRateLimitMiddleware_HeadersAndResponse(t *testing.T) {
	mockAudit := &mockAuditRecorder{}
	currentTime := time.Now()
	clock := func() time.Time {
		return currentTime
	}

	store := NewMemoryStore(100, 0, clock)
	defer store.Close()

	cfg := config.RateLimitConfig{
		Enabled:              true,
		Window:               time.Minute,
		MaxRequests:          2,
		KeyPrefix:            "sentinel:tokenbucket:",
		FallbackMemoryMaxIPs: 100,
		ExemptPaths:          []string{"/health"},
	}

	redisCfg := config.RedisConfig{Host: "offline"}
	limiter := NewDistributedLimiter(cfg, redisCfg, mockAudit, nil, clock)
	defer limiter.Close()

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("OK"))
	})

	mw := Middleware(limiter, mockAudit, cfg.ExemptPaths)(handler)

	trustedChecker, _ := observability.NewTrustedProxyChecker([]string{"127.0.0.1/32"})
	app := observability.ClientIPMiddleware(trustedChecker)(mw)

	// Request 1: Allowed
	req1 := httptest.NewRequest("GET", "/test", nil)
	req1.RemoteAddr = "192.168.1.100:1234"
	w1 := httptest.NewRecorder()
	app.ServeHTTP(w1, req1)

	if w1.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w1.Code)
	}
	if w1.Header().Get("X-RateLimit-Limit") != "2" || w1.Header().Get("X-RateLimit-Remaining") != "1" {
		t.Fatalf("unexpected headers on req1: %v", w1.Header())
	}

	// Request 2: Allowed
	req2 := httptest.NewRequest("GET", "/test", nil)
	req2.RemoteAddr = "192.168.1.100:1234"
	w2 := httptest.NewRecorder()
	app.ServeHTTP(w2, req2)
	if w2.Code != http.StatusOK || w2.Header().Get("X-RateLimit-Remaining") != "0" {
		t.Fatalf("unexpected headers on req2: %v", w2.Header())
	}

	// Request 3: Throttled (429)
	req3 := httptest.NewRequest("GET", "/test", nil)
	req3.RemoteAddr = "192.168.1.100:1234"
	w3 := httptest.NewRecorder()
	app.ServeHTTP(w3, req3)

	if w3.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d", w3.Code)
	}
	if w3.Header().Get("Retry-After") == "" {
		t.Fatalf("expected Retry-After header on 429")
	}

	var errResp RateLimitErrorResponse
	if err := json.Unmarshal(w3.Body.Bytes(), &errResp); err != nil {
		t.Fatalf("failed to decode 429 response JSON: %v", err)
	}
	if errResp.Error.StatusCode != 429 || errResp.Error.Limit != 2 {
		t.Fatalf("unexpected error response body: %+v", errResp)
	}

	// Verify exempt path: /health should bypass rate limiting
	reqExempt := httptest.NewRequest("GET", "/health", nil)
	reqExempt.RemoteAddr = "192.168.1.100:1234"
	wExempt := httptest.NewRecorder()
	app.ServeHTTP(wExempt, reqExempt)
	if wExempt.Code != http.StatusOK {
		t.Fatalf("expected /health to bypass rate limiting, got %d", wExempt.Code)
	}
}

func TestMemoryStore_EdgeCases_BoundsAndClockBackward(t *testing.T) {
	baseTime := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	currentTime := baseTime
	clock := func() time.Time { return currentTime }

	store := NewMemoryStore(100, 0, clock)
	defer store.Close()
	ctx := context.Background()
	ip := "10.20.30.40"

	// 1. Consume 3 tokens out of 5 -> 2 remaining
	for i := 0; i < 3; i++ {
		res, _ := store.Eval(ctx, ip, 5, time.Minute, 1)
		if !res.Allowed || res.Remaining < 0 || res.Remaining > 5 {
			t.Fatalf("invariant violation at step %d: %+v", i, res)
		}
	}

	// 2. Clock moves backward by 5 seconds -> remaining should NOT become negative or gain bonus tokens
	currentTime = currentTime.Add(-5 * time.Second)
	resBack, _ := store.Eval(ctx, ip, 5, time.Minute, 1)
	if !resBack.Allowed || resBack.Remaining != 1 {
		t.Fatalf("expected allowed=true, remaining=1 after backward clock move, got %+v", resBack)
	}

	// 3. Long idle period (10 hours) -> should cap strictly at capacity (5), never overflow or exceed 5
	currentTime = currentTime.Add(10 * time.Hour)
	resIdle, _ := store.Eval(ctx, ip, 5, time.Minute, 1)
	if !resIdle.Allowed || resIdle.Remaining != 4 {
		t.Fatalf("expected full refill capped at 5 (4 remaining after consuming 1), got %+v", resIdle)
	}

	// 4. Penalty applied after existing bucket has 4 tokens -> lowering limit to 2 immediately clamps tokens
	store.ApplyPenalty(ip, 2, time.Minute, "spike")
	resPen1, _ := store.Eval(ctx, ip, 5, time.Minute, 1)
	if !resPen1.Allowed || resPen1.Limit != 2 || resPen1.Remaining != 1 {
		t.Fatalf("expected penalty clamping remaining=1, got %+v", resPen1)
	}
	resPen2, _ := store.Eval(ctx, ip, 5, time.Minute, 1)
	if !resPen2.Allowed || resPen2.Remaining != 0 {
		t.Fatalf("expected penalty second request allowed with 0 remaining, got %+v", resPen2)
	}
	resPen3, _ := store.Eval(ctx, ip, 5, time.Minute, 1)
	if resPen3.Allowed || resPen3.Remaining != 0 {
		t.Fatalf("expected penalty third request throttled with 0 remaining, got %+v", resPen3)
	}
}

func TestMemoryStore_ConcurrentBurstAtomicity(t *testing.T) {
	fixedTime := time.Now()
	store := NewMemoryStore(100, 0, func() time.Time { return fixedTime })
	defer store.Close()

	ctx := context.Background()
	ip := "192.0.2.55"
	const capacity = 10
	const totalRequests = 60

	var allowedCount atomic.Int64
	var deniedCount atomic.Int64
	var wg sync.WaitGroup
	startCh := make(chan struct{})

	wg.Add(totalRequests)
	for i := 0; i < totalRequests; i++ {
		go func() {
			defer wg.Done()
			<-startCh
			res, err := store.Eval(ctx, ip, capacity, time.Minute, 1)
			if err != nil {
				t.Errorf("unexpected error: %v", err)
				return
			}
			if res.Remaining < 0 || res.Remaining > capacity {
				t.Errorf("remaining out of bounds [0, %d]: %d", capacity, res.Remaining)
			}
			if res.Allowed {
				allowedCount.Add(1)
			} else {
				deniedCount.Add(1)
			}
		}()
	}

	close(startCh)
	wg.Wait()

	if allowedCount.Load() != capacity {
		t.Fatalf("expected exactly %d requests allowed, got %d", capacity, allowedCount.Load())
	}
	if deniedCount.Load() != totalRequests-capacity {
		t.Fatalf("expected %d requests denied, got %d", totalRequests-capacity, deniedCount.Load())
	}
}

func TestDistributedLimiter_UnreachableRedisFallback(t *testing.T) {
	// Grab an ephemeral unused local port so Redis dial fails immediately
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to open ephemeral listener: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	cfg := config.RateLimitConfig{
		Enabled:              true,
		Window:               time.Minute,
		MaxRequests:          2,
		KeyPrefix:            "sentinel:tokenbucket:",
		FallbackMemoryMaxIPs: 100,
	}
	redisCfg := config.RedisConfig{
		Host: "127.0.0.1",
		Port: port,
	}

	limiter := NewDistributedLimiter(cfg, redisCfg, nil, nil, time.Now)
	defer limiter.Close()

	if limiter.IsRedisActive() {
		t.Fatalf("expected Redis to be marked inactive when port is unreachable")
	}

	ctx := context.Background()
	res1, err := limiter.Allow(ctx, "198.51.100.1", 1)
	if err != nil || !res1.Allowed || !res1.IsFallback || res1.Remaining != 1 {
		t.Fatalf("expected fallback allow, got %+v (err=%v)", res1, err)
	}
	res2, _ := limiter.Allow(ctx, "198.51.100.1", 1)
	if !res2.Allowed || res2.Remaining != 0 {
		t.Fatalf("expected second fallback allow, got %+v", res2)
	}
	res3, _ := limiter.Allow(ctx, "198.51.100.1", 1)
	if res3.Allowed || !res3.IsFallback {
		t.Fatalf("expected third fallback deny, got %+v", res3)
	}
}

func TestRateLimitMiddleware_SpoofedXFF_UntrustedPeer(t *testing.T) {
	cfg := config.RateLimitConfig{
		Enabled:              true,
		Window:               time.Minute,
		MaxRequests:          1,
		KeyPrefix:            "sentinel:tokenbucket:",
		FallbackMemoryMaxIPs: 100,
	}
	limiter := NewDistributedLimiter(cfg, config.RedisConfig{Host: "offline"}, nil, nil, time.Now)
	defer limiter.Close()

	trustedChecker, _ := observability.NewTrustedProxyChecker([]string{"127.0.0.1/32"})
	handler := observability.ClientIPMiddleware(trustedChecker)(
		Middleware(limiter, nil, nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		})),
	)

	// First request from untrusted peer 203.0.113.10 with spoofed XFF 1.1.1.1 -> consumes 203.0.113.10's 1 token
	req1 := httptest.NewRequest("GET", "/resource", nil)
	req1.RemoteAddr = "203.0.113.10:5000"
	req1.Header.Set("X-Forwarded-For", "1.1.1.1")
	w1 := httptest.NewRecorder()
	handler.ServeHTTP(w1, req1)
	if w1.Code != http.StatusOK {
		t.Fatalf("expected req1 allowed, got %d", w1.Code)
	}

	// Second request from same untrusted peer changing spoofed XFF to 2.2.2.2 -> MUST still be throttled!
	req2 := httptest.NewRequest("GET", "/resource", nil)
	req2.RemoteAddr = "203.0.113.10:5001"
	req2.Header.Set("X-Forwarded-For", "2.2.2.2")
	w2 := httptest.NewRecorder()
	handler.ServeHTTP(w2, req2)
	if w2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected spoofed XFF from untrusted peer to be throttled (429), got %d", w2.Code)
	}

	// Request from trusted proxy 127.0.0.1 with XFF 8.8.8.8 -> resolves to 8.8.8.8 (separate bucket, allowed)
	reqTrusted := httptest.NewRequest("GET", "/resource", nil)
	reqTrusted.RemoteAddr = "127.0.0.1:6000"
	reqTrusted.Header.Set("X-Forwarded-For", "8.8.8.8")
	wTrusted := httptest.NewRecorder()
	handler.ServeHTTP(wTrusted, reqTrusted)
	if wTrusted.Code != http.StatusOK {
		t.Fatalf("expected trusted proxy request for 8.8.8.8 to be allowed, got %d", wTrusted.Code)
	}
}

func TestRateLimitHandler_EndpointsAndNoCredentialLeak(t *testing.T) {
	cfg := config.RateLimitConfig{
		Enabled:              true,
		Window:               time.Minute,
		MaxRequests:          50,
		KeyPrefix:            "sentinel:tokenbucket:",
		FallbackMemoryMaxIPs: 500,
		ExemptPaths:          []string{"/health"},
	}
	redisCfg := config.RedisConfig{
		Host:     "offline",
		Password: "super-secret-redis-password-123",
	}
	limiter := NewDistributedLimiter(cfg, redisCfg, nil, nil, time.Now)
	defer limiter.Close()

	h := NewHandler(limiter)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux, nil)

	// 1. GET /api/security/ratelimit
	req := httptest.NewRequest("GET", "/api/security/ratelimit", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "super-secret-redis-password-123") {
		t.Fatalf("Redis password leaked in rate limit status API response")
	}

	// 2. Apply penalty and remove it via DELETE /api/security/ratelimit/penalties/{ip}
	limiter.ApplyPenalty("198.51.100.77", 5, time.Minute, "test")
	reqDel := httptest.NewRequest("DELETE", "/api/security/ratelimit/penalties/198.51.100.77", nil)
	recDel := httptest.NewRecorder()
	mux.ServeHTTP(recDel, reqDel)
	if recDel.Code != http.StatusOK {
		t.Fatalf("expected 200 deleting penalty, got %d", recDel.Code)
	}

	// 3. Delete again -> 404 Not Found
	reqDel2 := httptest.NewRequest("DELETE", "/api/security/ratelimit/penalties/198.51.100.77", nil)
	recDel2 := httptest.NewRecorder()
	mux.ServeHTTP(recDel2, reqDel2)
	if recDel2.Code != http.StatusNotFound {
		t.Fatalf("expected 404 deleting absent penalty, got %d", recDel2.Code)
	}
}

func TestMemoryStore_RationalPrecision_SmallRateAndNonDivisible(t *testing.T) {
	baseTime := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	currentTime := baseTime
	clock := func() time.Time { return currentTime }

	store := NewMemoryStore(100, 0, clock)
	defer store.Close()
	ctx := context.Background()

	t.Run("capacity 1 window 2000000ms does not over-refill", func(t *testing.T) {
		ip := "10.0.1.1"
		window := 2_000_000 * time.Millisecond

		// Consume the 1 token
		res1, _ := store.Eval(ctx, ip, 1, window, 1)
		if !res1.Allowed || res1.Remaining != 0 {
			t.Fatalf("expected initial 1 token consumed, got %+v", res1)
		}

		// Immediately rejected with exact RetryAfter = 2,000,000 ms
		resDeny0, _ := store.Eval(ctx, ip, 1, window, 1)
		if resDeny0.Allowed || resDeny0.RetryAfter != 2_000_000*time.Millisecond {
			t.Fatalf("expected retryAfter=2000000ms, got %+v", resDeny0)
		}

		// Advance 1,000,000 ms (50% of window): MUST still be denied (no 2x over-refill!)
		currentTime = currentTime.Add(1_000_000 * time.Millisecond)
		resHalf, _ := store.Eval(ctx, ip, 1, window, 1)
		if resHalf.Allowed || resHalf.RetryAfter != 1_000_000*time.Millisecond {
			t.Fatalf("expected denied at 50%% window with retryAfter=1000000ms, got %+v", resHalf)
		}

		// Advance another 999,999 ms (1ms short): MUST still be denied with 1ms RetryAfter
		currentTime = currentTime.Add(999_999 * time.Millisecond)
		resAlmost, _ := store.Eval(ctx, ip, 1, window, 1)
		if resAlmost.Allowed || resAlmost.RetryAfter != 1*time.Millisecond {
			t.Fatalf("expected denied 1ms early with retryAfter=1ms, got %+v", resAlmost)
		}

		// Advance final 1 ms -> exactly 2,000,000 ms total elapsed -> 1 token available!
		currentTime = currentTime.Add(1 * time.Millisecond)
		resFull, _ := store.Eval(ctx, ip, 1, window, 1)
		if !resFull.Allowed || resFull.Remaining != 0 {
			t.Fatalf("expected allowed at exact 2000000ms, got %+v", resFull)
		}
	})

	t.Run("non-divisible capacity 5 window 3000ms across multiple intervals has zero drift", func(t *testing.T) {
		ip := "10.0.1.2"
		window := 3000 * time.Millisecond

		// Exhaust all 5 tokens
		for i := 0; i < 5; i++ {
			res, _ := store.Eval(ctx, ip, 5, window, 1)
			if !res.Allowed {
				t.Fatalf("expected initial token %d allowed", i)
			}
		}

		// Advance 3 separate 1000ms intervals (3000ms total):
		// Each 1000ms adds 5/3 = 1 + 2/3 tokens.
		// After 1000ms -> 1 token (rem=2000/3000). Consume 1 -> 0 remaining.
		currentTime = currentTime.Add(1000 * time.Millisecond)
		r1, _ := store.Eval(ctx, ip, 5, window, 1)
		if !r1.Allowed || r1.Remaining != 0 {
			t.Fatalf("at 1000ms expected 1 token available and consumed -> 0 remaining, got %+v", r1)
		}

		// After +1000ms (2000ms total) -> 1 + 2/3 + 2/3 = 2 + 1/3 tokens -> 2 tokens available. Consume 1 -> 1 remaining.
		currentTime = currentTime.Add(1000 * time.Millisecond)
		r2, _ := store.Eval(ctx, ip, 5, window, 1)
		if !r2.Allowed || r2.Remaining != 1 {
			t.Fatalf("at 2000ms expected 2 tokens available -> 1 remaining, got %+v", r2)
		}

		// After +1000ms (3000ms total) -> 1 + (1 + 1/3 + 2/3) = 3 tokens! Zero drift over 5/3*3 = 5 total!
		currentTime = currentTime.Add(1000 * time.Millisecond)
		r3, _ := store.Eval(ctx, ip, 5, window, 1)
		if !r3.Allowed || r3.Remaining != 2 {
			t.Fatalf("at 3000ms expected 3 tokens available -> 2 remaining (exact 5 total), got %+v", r3)
		}
	})

	t.Run("large valid configuration values do not overflow", func(t *testing.T) {
		ip := "10.0.1.3"
		capacity := 1_000_000
		window := 24 * time.Hour // 86,400,000 ms

		// Consume 500,000 tokens
		res1, _ := store.Eval(ctx, ip, capacity, window, 500_000)
		if !res1.Allowed || res1.Remaining != 500_000 {
			t.Fatalf("expected 500000 remaining, got %+v", res1)
		}

		// Advance 12 hours (50% of window) -> +500,000 tokens -> capped at 1,000,000
		currentTime = currentTime.Add(12 * time.Hour)
		res2, _ := store.Eval(ctx, ip, capacity, window, 1)
		if !res2.Allowed || res2.Remaining != 999_999 {
			t.Fatalf("expected 999999 remaining after 12h refill, got %+v", res2)
		}
	})
}

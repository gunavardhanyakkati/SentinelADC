package ratelimit

import (
	"context"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/config"
	"github.com/redis/go-redis/v9"
)

func isRedisReachable(addr string) bool {
	conn, err := net.DialTimeout("tcp", addr, 300*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func TestRedisLua_Integration(t *testing.T) {
	redisAddr := "127.0.0.1:6379"
	if !isRedisReachable(redisAddr) {
		t.Skip("Live Redis server not available at 127.0.0.1:6379; skipping Redis Lua integration test")
	}

	rdb := redis.NewClient(&redis.Options{
		Addr: redisAddr,
	})
	defer rdb.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	if err := rdb.Ping(ctx).Err(); err != nil {
		t.Skipf("Redis ping failed: %v; skipping", err)
	}

	testIP := fmt.Sprintf("test-ip-%d", time.Now().UnixNano())
	testKey := fmt.Sprintf("sentinel:tokenbucket:%s", testIP)
	defer rdb.Del(ctx, testKey)

	cfg := config.RateLimitConfig{
		Enabled:              true,
		Window:               time.Minute,
		MaxRequests:          5,
		KeyPrefix:            "sentinel:tokenbucket:",
		FallbackMemoryMaxIPs: 100,
	}
	redisCfg := config.RedisConfig{
		Host: "127.0.0.1",
		Port: 6379,
	}

	limiter := NewDistributedLimiter(cfg, redisCfg, nil, nil, time.Now)
	defer limiter.Close()

	if !limiter.IsRedisActive() {
		t.Fatalf("expected Redis to be active")
	}

	// 1. Initial bucket: 5 capacity -> 4 remaining
	res1, err := limiter.Allow(ctx, testIP, 1)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res1.Allowed || res1.Remaining != 4 || res1.IsFallback {
		t.Fatalf("expected allowed=true, remaining=4, fallback=false, got %+v", res1)
	}

	// 2. Consume remaining 4 tokens
	for i := 0; i < 4; i++ {
		res, err := limiter.Allow(ctx, testIP, 1)
		if err != nil {
			t.Fatalf("token %d eval failed: %v", i, err)
		}
		if !res.Allowed {
			t.Fatalf("expected token %d to be allowed", i)
		}
	}

	// 3. 6th request: Empty bucket -> rejected
	res6, err := limiter.Allow(ctx, testIP, 1)
	if err != nil {
		t.Fatalf("6th request eval failed: %v", err)
	}
	if res6.Allowed {
		t.Fatalf("expected 6th request to be disallowed")
	}
	if res6.Remaining != 0 {
		t.Fatalf("expected remaining=0, got %d", res6.Remaining)
	}
	if res6.RetryAfter <= 0 {
		t.Fatalf("expected positive RetryAfter, got %v", res6.RetryAfter)
	}

	// 4. Verify TTL was set on key
	ttl, err := rdb.TTL(ctx, testKey).Result()
	if err != nil {
		t.Fatalf("failed to query TTL: %v", err)
	}
	if ttl <= 0 || ttl > 2*time.Minute {
		t.Fatalf("unexpected TTL: %v", ttl)
	}

	// 5. Concurrent burst atomicity against Lua script
	burstIP := fmt.Sprintf("burst-ip-%d", time.Now().UnixNano())
	burstKey := fmt.Sprintf("sentinel:tokenbucket:%s", burstIP)
	defer rdb.Del(ctx, burstKey)

	var allowed atomic.Int64
	var wg sync.WaitGroup
	wg.Add(20)
	for i := 0; i < 20; i++ {
		go func() {
			defer wg.Done()
			r, err := limiter.Allow(ctx, burstIP, 1)
			if err == nil && r.Allowed {
				allowed.Add(1)
			}
		}()
	}
	wg.Wait()
	if allowed.Load() != 5 {
		t.Fatalf("expected exactly 5 requests allowed in Redis concurrent burst, got %d", allowed.Load())
	}

	// 6. Malformed stored value resilience
	badIP := fmt.Sprintf("bad-ip-%d", time.Now().UnixNano())
	badKey := fmt.Sprintf("sentinel:tokenbucket:%s", badIP)
	defer rdb.Del(ctx, badKey)
	rdb.HSet(ctx, badKey, "tokens", "not-a-number", "lastRefill", "corrupted")
	resBad, err := limiter.Allow(ctx, badIP, 1)
	if err != nil || !resBad.Allowed || resBad.Remaining != 4 {
		t.Fatalf("expected malformed bucket reset safely to capacity-1, got %+v (err=%v)", resBad, err)
	}

	// 7. Reconnect recovery via ProbeRedis after simulated disconnect flag
	limiter.redisActive.Store(false)
	if err := limiter.ProbeRedis(ctx); err != nil {
		t.Fatalf("ProbeRedis failed: %v", err)
	}
	if !limiter.IsRedisActive() {
		t.Fatalf("expected Redis active after ProbeRedis recovery")
	}

	// 8. EVALSHA & NOSCRIPT recovery after SCRIPT FLUSH
	if err := rdb.ScriptFlush(ctx).Err(); err != nil {
		t.Fatalf("ScriptFlush failed: %v", err)
	}
	resAfterFlush, err := limiter.Allow(ctx, badIP, 1)
	if err != nil || !resAfterFlush.Allowed {
		t.Fatalf("expected NOSCRIPT recovery via EVAL + ScriptLoad, got %+v (err=%v)", resAfterFlush, err)
	}

	// 9. Two independent gateway instances sharing one Redis bucket + distributed anomaly penalty
	gwA := NewDistributedLimiter(cfg, redisCfg, nil, nil, time.Now)
	defer gwA.Close()
	gwB := NewDistributedLimiter(cfg, redisCfg, nil, nil, time.Now)
	defer gwB.Close()

	sharedIP := fmt.Sprintf("shared-ip-%d", time.Now().UnixNano())
	defer rdb.Del(ctx, cfg.KeyPrefix+sharedIP, cfg.KeyPrefix+"penalty:"+sharedIP)

	// Gateway A consumes 3 of 5 -> 2 remaining; Gateway B sees 2 remaining -> consumes 1 -> 1 remaining
	rA1, _ := gwA.Allow(ctx, sharedIP, 3)
	if !rA1.Allowed || rA1.Remaining != 2 {
		t.Fatalf("gwA expected 2 remaining, got %+v", rA1)
	}
	rB1, _ := gwB.Allow(ctx, sharedIP, 1)
	if !rB1.Allowed || rB1.Remaining != 1 {
		t.Fatalf("gwB expected 1 remaining on shared Redis bucket, got %+v", rB1)
	}

	// Gateway A applies distributed penalty (maxRequests=2, 30s); Gateway B enforces limit=2 immediately
	gwA.ApplyPenalty(sharedIP, 2, 30*time.Second, "statistical-anomaly")
	rBpen, _ := gwB.Allow(ctx, sharedIP, 1)
	if !rBpen.Allowed || rBpen.Limit != 2 || rBpen.Remaining != 0 {
		t.Fatalf("gwB expected enforced distributed penalty limit=2 remaining=0, got %+v", rBpen)
	}
	rBpenDeny, _ := gwB.Allow(ctx, sharedIP, 1)
	if rBpenDeny.Allowed || rBpenDeny.Limit != 2 {
		t.Fatalf("gwB expected deny under distributed penalty, got %+v", rBpenDeny)
	}
	if !gwB.RemovePenalty(sharedIP) {
		t.Fatalf("expected gwB RemovePenalty to clear shared Redis penalty")
	}

	// 10. Exact Redis Lua vs MemoryStore rational arithmetic parity (capacity=5, window=3000ms)
	nowMs := time.Now().UnixMilli()
	memClock := time.UnixMilli(nowMs)
	memStore := NewMemoryStore(100, 0, func() time.Time { return memClock })
	defer memStore.Close()

	parityCfg := config.RateLimitConfig{
		Enabled:              true,
		Window:               3000 * time.Millisecond,
		MaxRequests:          5,
		KeyPrefix:            "sentinel:tokenbucket:",
		FallbackMemoryMaxIPs: 100,
	}
	redisParity := NewDistributedLimiter(parityCfg, redisCfg, nil, nil, func() time.Time { return memClock })
	defer redisParity.Close()
	parityIP := fmt.Sprintf("parity-ip-%d", time.Now().UnixNano())
	defer rdb.Del(ctx, parityCfg.KeyPrefix+parityIP)

	for step, advanceMs := range []int64{0, 0, 0, 0, 0, 1000, 1000, 1000} {
		nowMs += advanceMs
		memClock = memClock.Add(time.Duration(advanceMs) * time.Millisecond)
		redisParity.SetDeterministicNow(nowMs)

		mRes, _ := memStore.Eval(ctx, parityIP, 5, 3000*time.Millisecond, 1)
		rRes, err := redisParity.Allow(ctx, parityIP, 1)
		if err != nil {
			t.Fatalf("step %d redis parity error: %v", step, err)
		}
		if mRes.Allowed != rRes.Allowed || mRes.Remaining != rRes.Remaining || mRes.RetryAfter != rRes.RetryAfter {
			t.Fatalf("step %d parity mismatch: mem=%+v redis=%+v", step, mRes, rRes)
		}
	}
}

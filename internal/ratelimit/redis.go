package ratelimit

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/config"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/security"
	"github.com/redis/go-redis/v9"
)

// TokenBucketLuaScript is the atomic Redis Lua script enforcing exact rational token bucket evaluation.
// Each bucket stores integer `tokens` and fractional remainder `rem` in [0, windowMs-1] representing
// `rem / windowMs` fractional tokens, guaranteeing zero drift and zero small-rate over-refilling.
// KEYS[1] = bucket hash key, KEYS[2] = distributed anomaly penalty key.
// Server time via Redis TIME is used by default unless a positive override timestamp is passed for testing.
const TokenBucketLuaScript = `
local key = KEYS[1]
local penaltyKey = KEYS[2]
local capacity = tonumber(ARGV[1])
local windowMs = tonumber(ARGV[2])
local clientNow = tonumber(ARGV[3])
local cost = tonumber(ARGV[4]) or 1

if not capacity or capacity <= 0 then capacity = 1 end
if not windowMs or windowMs <= 0 then windowMs = 60000 end
if not cost or cost <= 0 then cost = 1 end
capacity = math.floor(capacity)
windowMs = math.floor(windowMs)
cost = math.floor(cost)

if penaltyKey and penaltyKey ~= '' then
  local penaltyVal = tonumber(redis.call('GET', penaltyKey))
  if penaltyVal and penaltyVal > 0 then
    capacity = math.min(capacity, math.floor(penaltyVal))
  end
end

local now = clientNow
if not now or now <= 0 then
  local t = redis.call('TIME')
  now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
end

local data = redis.call('HMGET', key, 'tokens', 'lastRefill', 'rem')
local tokens = tonumber(data[1])
local lastRefill = tonumber(data[2])
local rem = tonumber(data[3]) or 0

if not tokens or not lastRefill then
  tokens = capacity
  rem = 0
  lastRefill = now
else
  tokens = math.floor(tokens)
  if tokens >= capacity then
    tokens = capacity
    rem = 0
  else
    if tokens < 0 then tokens = 0 end
    rem = math.floor(rem)
    if rem < 0 or rem >= windowMs then rem = 0 end
  end

  local elapsed = now - lastRefill
  if elapsed >= windowMs then
    tokens = capacity
    rem = 0
    lastRefill = now
  elseif elapsed > 0 then
    local total = elapsed * capacity + rem
    local added = math.floor(total / windowMs)
    local newRem = total % windowMs
    if tokens + added >= capacity then
      tokens = capacity
      rem = 0
    else
      tokens = tokens + added
      rem = newRem
    end
    lastRefill = now
  elseif elapsed < 0 then
    lastRefill = now
  end
end

local allowed = 0
local retryAfterMs = 0

if tokens >= cost then
  allowed = 1
  tokens = tokens - cost
else
  allowed = 0
  local missingUnits = (cost - tokens) * windowMs - rem
  if missingUnits > 0 then
    retryAfterMs = math.ceil(missingUnits / capacity)
  end
end

local ttlSeconds = math.max(1, math.ceil(windowMs / 1000) + 60)
redis.call('HMSET', key, 'tokens', tokens, 'lastRefill', lastRefill, 'rem', rem)
redis.call('EXPIRE', key, ttlSeconds)

local remaining = math.max(0, math.min(capacity, tokens))
local resetMs = 0
if tokens < capacity then
  local neededUnits = (capacity - tokens) * windowMs - rem
  if neededUnits > 0 then
    resetMs = math.ceil(neededUnits / capacity)
  end
end

return { allowed, remaining, retryAfterMs, resetMs, capacity }
`

// AuditRecorder is an interface satisfied by the security audit logger.
type AuditRecorder interface {
	LogEvent(eventType string, r *http.Request, details map[string]any) security.SecurityEvent
}

// DistributedLimiter coordinates Redis distributed rate limiting with bounded in-memory fallback.
//
// Fallback semantics:
// During Redis outages, each gateway instance evaluates against its own local bounded MemoryStore.
// Local buckets are never merged back into Redis, so aggregate traffic across N instances can
// temporarily exceed the global limit by up to N*capacity until Redis reconnects.
type DistributedLimiter struct {
	client      *redis.Client
	shaMu       sync.RWMutex
	scriptSHA   string
	cfg         config.RateLimitConfig
	redisCfg    config.RedisConfig
	memoryStore *MemoryStore
	auditLogger AuditRecorder
	logger      *slog.Logger
	offlineMode bool
	redisActive atomic.Bool
	penaltiesMu sync.RWMutex
	penalties   map[string]Penalty
	clock       ClockFunc
	fixedNowMs  int64 // For deterministic testing; 0 = use Redis TIME
	stopCh      chan struct{}
	closed      atomic.Bool
	wg          sync.WaitGroup
}

// NewDistributedLimiter initializes Redis and in-memory fallback stores.
func NewDistributedLimiter(
	cfg config.RateLimitConfig,
	redisCfg config.RedisConfig,
	auditLogger AuditRecorder,
	logger *slog.Logger,
	clock ClockFunc,
) *DistributedLimiter {
	if clock == nil {
		clock = time.Now
	}
	if logger == nil {
		logger = slog.Default()
	}

	memoryStore := NewMemoryStore(cfg.FallbackMemoryMaxIPs, 5*time.Minute, clock)

	limiter := &DistributedLimiter{
		cfg:         cfg,
		redisCfg:    redisCfg,
		memoryStore: memoryStore,
		auditLogger: auditLogger,
		logger:      logger,
		penalties:   make(map[string]Penalty),
		clock:       clock,
		stopCh:      make(chan struct{}),
	}

	// Offline configuration check (Node.js parity: REDIS_HOST=offline)
	if redisCfg.Host == "offline" || redisCfg.Host == "" {
		limiter.offlineMode = true
		limiter.redisActive.Store(false)
		limiter.logger.Info("Redis rate limiter running in pure in-memory fallback mode (REDIS_HOST=offline)")
		return limiter
	}

	rdb := redis.NewClient(&redis.Options{
		Addr:         fmt.Sprintf("%s:%d", redisCfg.Host, redisCfg.Port),
		Password:     redisCfg.Password,
		DB:           redisCfg.DB,
		DialTimeout:  500 * time.Millisecond,
		ReadTimeout:  1 * time.Second,
		WriteTimeout: 1 * time.Second,
		MaxRetries:   1,
		PoolSize:     50,
	})

	limiter.client = rdb

	// Pre-load Lua script on startup
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()

	if err := limiter.ProbeRedis(ctx); err != nil {
		limiter.logger.Warn("Failed to connect or pre-load Lua script into Redis; operating with in-memory fallback active", slog.Any("error", err))
	} else {
		limiter.logger.Info("Successfully connected to Redis for distributed rate limiting", slog.String("addr", rdb.Options().Addr))
	}

	// Start background reconnection probe loop
	limiter.wg.Add(1)
	go limiter.reconnectLoop(5 * time.Second)

	return limiter
}

// Client returns the underlying Redis client (may be nil when offline).
func (d *DistributedLimiter) Client() *redis.Client {
	return d.client
}

// ProbeRedis checks Redis connectivity and ensures the token-bucket Lua script is loaded.
// If successful, marks Redis as active for distributed rate limiting.
func (d *DistributedLimiter) ProbeRedis(ctx context.Context) error {
	if d.offlineMode || d.client == nil {
		return ErrRedisUnavailable
	}

	sha, err := d.client.ScriptLoad(ctx, TokenBucketLuaScript).Result()
	if err != nil {
		d.redisActive.Store(false)
		return err
	}

	d.shaMu.Lock()
	d.scriptSHA = sha
	d.shaMu.Unlock()

	wasActive := d.redisActive.Swap(true)
	if !wasActive {
		d.logger.Info("Redis connection established/restored; distributed rate limiting active", slog.String("addr", d.client.Options().Addr))
	}
	return nil
}

func (d *DistributedLimiter) reconnectLoop(interval time.Duration) {
	defer d.wg.Done()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-d.stopCh:
			return
		case <-ticker.C:
			if !d.redisActive.Load() {
				ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
				_ = d.ProbeRedis(ctx)
				cancel()
			}
		}
	}
}

// IsRedisActive returns true if Redis is currently reachable.
func (d *DistributedLimiter) IsRedisActive() bool {
	if d.offlineMode || d.client == nil {
		return false
	}
	return d.redisActive.Load()
}

// SetDeterministicNow sets a fixed timestamp in epoch milliseconds for deterministic testing.
func (d *DistributedLimiter) SetDeterministicNow(nowMs int64) {
	d.fixedNowMs = nowMs
}

// Allow evaluates rate limits for client IP.
func (d *DistributedLimiter) Allow(ctx context.Context, ip string, cost int) (Result, error) {
	if cost <= 0 {
		cost = 1
	}

	now := d.clock()
	capacity := d.cfg.MaxRequests

	// Check penalty
	d.penaltiesMu.RLock()
	pen, hasPen := d.penalties[ip]
	d.penaltiesMu.RUnlock()

	if hasPen {
		if now.Before(pen.ExpiresAt) {
			capacity = pen.MaxRequests
		} else {
			d.penaltiesMu.Lock()
			delete(d.penalties, ip)
			d.penaltiesMu.Unlock()
		}
	}

	key := fmt.Sprintf("%s%s", d.cfg.KeyPrefix, ip)
	penaltyKey := d.penaltyRedisKey(ip)
	windowMs := d.cfg.Window.Milliseconds()
	if windowMs <= 0 {
		windowMs = 60000
	}

	// Attempt Redis evaluation if active
	if d.IsRedisActive() {
		res, err := d.evalRedis(ctx, key, penaltyKey, capacity, windowMs, cost)
		if err == nil {
			return res, nil
		}

		// Redis error: mark inactive and fall back to in-memory store
		d.redisActive.Store(false)
		d.logger.WarnContext(ctx, "Redis rate limiting failed; falling back to in-memory store", slog.String("ip", ip), slog.Any("error", err))

		if d.auditLogger != nil {
			d.auditLogger.LogEvent(
				"rate-limit-fallback",
				nil,
				map[string]any{
					"ip":     ip,
					"reason": fmt.Sprintf("Redis Token Bucket failed (%s). Falling back to memory.", err.Error()),
				},
			)
		}
	}

	// In-memory fallback
	return d.memoryStore.Eval(ctx, ip, capacity, d.cfg.Window, cost)
}

func (d *DistributedLimiter) penaltyRedisKey(ip string) string {
	return fmt.Sprintf("%spenalty:%s", d.cfg.KeyPrefix, ip)
}

func (d *DistributedLimiter) evalRedis(ctx context.Context, key, penaltyKey string, capacity int, windowMs int64, cost int) (Result, error) {
	evalCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()

	var nowMs int64
	if d.fixedNowMs > 0 {
		nowMs = d.fixedNowMs
	}

	d.shaMu.RLock()
	sha := d.scriptSHA
	d.shaMu.RUnlock()

	keys := []string{key, penaltyKey}
	var res any
	var err error

	if sha != "" {
		res, err = d.client.EvalSha(evalCtx, sha, keys, capacity, windowMs, nowMs, cost).Result()
		if err != nil && isNoScriptErr(err) {
			// Script evicted from Redis cache; re-evaluate with raw script and reload SHA
			res, err = d.client.Eval(evalCtx, TokenBucketLuaScript, keys, capacity, windowMs, nowMs, cost).Result()
			if err == nil {
				if newSHA, loadErr := d.client.ScriptLoad(evalCtx, TokenBucketLuaScript).Result(); loadErr == nil {
					d.shaMu.Lock()
					d.scriptSHA = newSHA
					d.shaMu.Unlock()
				}
			}
		}
	} else {
		res, err = d.client.Eval(evalCtx, TokenBucketLuaScript, keys, capacity, windowMs, nowMs, cost).Result()
	}

	if err != nil {
		return Result{}, err
	}

	slice, ok := res.([]any)
	if !ok || len(slice) < 5 {
		return Result{}, fmt.Errorf("unexpected Redis response format: %v", res)
	}

	allowedInt, ok0 := toInt64(slice[0])
	remainingInt, ok1 := toInt64(slice[1])
	retryAfterMs, ok2 := toInt64(slice[2])
	resetMs, ok3 := toInt64(slice[3])
	effectiveLimit, ok4 := toInt64(slice[4])
	if !ok0 || !ok1 || !ok2 || !ok3 || !ok4 {
		return Result{}, fmt.Errorf("unexpected Redis element types: %v", slice)
	}

	now := d.clock()
	return Result{
		Allowed:    allowedInt == 1,
		Limit:      int(effectiveLimit),
		Remaining:  int(remainingInt),
		RetryAfter: time.Duration(retryAfterMs) * time.Millisecond,
		ResetAt:    now.Add(time.Duration(resetMs) * time.Millisecond),
		IsFallback: false,
	}, nil
}

func toInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case int64:
		return n, true
	case int:
		return int64(n), true
	case float64:
		return int64(n), true
	default:
		return 0, false
	}
}

func isNoScriptErr(err error) bool {
	return err != nil && (err.Error() == "NOSCRIPT No matching script. Please use EVAL." ||
		len(err.Error()) >= 8 && err.Error()[:8] == "NOSCRIPT")
}

// RateLimitConfig returns a safe copy of the non-sensitive rate limit configuration.
func (d *DistributedLimiter) RateLimitConfig() config.RateLimitConfig {
	cfg := d.cfg
	if len(d.cfg.ExemptPaths) > 0 {
		cfg.ExemptPaths = make([]string, len(d.cfg.ExemptPaths))
		copy(cfg.ExemptPaths, d.cfg.ExemptPaths)
	}
	return cfg
}

// MemoryTrackedIPs returns the number of IPs currently stored in the in-memory fallback.
func (d *DistributedLimiter) MemoryTrackedIPs() int {
	return d.memoryStore.TotalTrackedIPs()
}

// ApplyPenalty tightens the rate limit capacity for a specific IP across Redis (when active) and local memory stores.
func (d *DistributedLimiter) ApplyPenalty(ip string, maxRequests int, duration time.Duration, reason string) {
	if maxRequests <= 0 {
		maxRequests = 1
	}
	if duration <= 0 {
		duration = time.Minute
	}

	d.penaltiesMu.Lock()
	d.penalties[ip] = Penalty{
		MaxRequests: maxRequests,
		ExpiresAt:   d.clock().Add(duration),
		Reason:      reason,
	}
	d.penaltiesMu.Unlock()

	d.memoryStore.ApplyPenalty(ip, maxRequests, duration, reason)

	if d.IsRedisActive() {
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()
		if err := d.client.Set(ctx, d.penaltyRedisKey(ip), maxRequests, duration).Err(); err != nil {
			d.logger.Warn("Failed to persist distributed rate-limit penalty in Redis", slog.String("ip", ip), slog.Any("error", err))
		}
	}
}

// RemovePenalty clears an active penalty from both local and Redis stores.
func (d *DistributedLimiter) RemovePenalty(ip string) bool {
	d.penaltiesMu.Lock()
	_, exists := d.penalties[ip]
	if exists {
		delete(d.penalties, ip)
	}
	d.penaltiesMu.Unlock()

	memExisted := d.memoryStore.RemovePenalty(ip)
	removed := exists || memExisted

	if d.IsRedisActive() {
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()
		if deleted, err := d.client.Del(ctx, d.penaltyRedisKey(ip)).Result(); err == nil && deleted > 0 {
			removed = true
		}
	}

	return removed
}

// GetPenalty returns the active penalty for an IP from local state or shared Redis state.
func (d *DistributedLimiter) GetPenalty(ip string) (Penalty, bool) {
	d.penaltiesMu.RLock()
	pen, exists := d.penalties[ip]
	d.penaltiesMu.RUnlock()

	if exists && d.clock().Before(pen.ExpiresAt) {
		return pen, true
	}

	if d.IsRedisActive() {
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()
		penaltyKey := d.penaltyRedisKey(ip)
		valStr, err := d.client.Get(ctx, penaltyKey).Result()
		if err == nil {
			if maxReq, convErr := strconv.Atoi(valStr); convErr == nil && maxReq > 0 {
				ttl, ttlErr := d.client.PTTL(ctx, penaltyKey).Result()
				expiresAt := d.clock().Add(time.Minute)
				if ttlErr == nil && ttl > 0 {
					expiresAt = d.clock().Add(ttl)
				}
				return Penalty{
					MaxRequests: maxReq,
					ExpiresAt:   expiresAt,
					Reason:      "distributed-redis-penalty",
				}, true
			}
		}
	}

	return Penalty{}, false
}

// Close gracefully closes the background reconnect loop, Redis client, and memory store routines.
func (d *DistributedLimiter) Close() error {
	if d.closed.CompareAndSwap(false, true) {
		close(d.stopCh)
	}
	d.wg.Wait()

	var err error
	if d.client != nil {
		err = d.client.Close()
	}
	if memErr := d.memoryStore.Close(); memErr != nil && err == nil {
		err = memErr
	}
	return err
}

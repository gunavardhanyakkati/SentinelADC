package cache

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/config"
	"github.com/redis/go-redis/v9"
)

const redisReconnectProbeInterval = 5 * time.Second

// redisCacheSetScript atomically enforces MaxVariantsPerKey, stores the variant via HSET,
// and ensures the hash key has an EXPIRE at least as long as ttlSec (preventing partial
// failures from leaving permanent keys and preventing shorter-TTL variants from truncating
// longer-TTL variants in the same hash).
var redisCacheSetScript = redis.NewScript(`
local key = KEYS[1]
local field = ARGV[1]
local payload = ARGV[2]
local ttlSec = tonumber(ARGV[3])
local maxVariants = tonumber(ARGV[4])

if redis.call('HEXISTS', key, field) == 0 then
  if redis.call('HLEN', key) >= maxVariants then
    return 0
  end
end

redis.call('HSET', key, field, payload)
local curTTL = redis.call('TTL', key)
if curTTL < ttlSec then
  redis.call('EXPIRE', key, ttlSec)
end
return 1
`)

// DistributedStore implements a Redis-backed shared HTTP response cache with
// automatic fail-open fallback to a bounded instance-local MemoryStore.
//
// IMPORTANT: When Redis is offline or unreachable, the in-memory fallback is
// instance-local and NOT distributed across multiple gateway instances.
type DistributedStore struct {
	cfg           config.CacheConfig
	redisCfg      config.RedisConfig
	logger        *slog.Logger
	nowFn         func() time.Time
	stats         *Stats
	fallback      *MemoryStore
	client        *redis.Client
	redisOffline  bool
	redisActive   atomic.Bool
	lastProbeNano atomic.Int64
}

// NewDistributedStore initializes a Redis-backed cache store with a bounded
// in-memory fallback. If REDIS_HOST is "offline" or empty, it operates in
// pure in-memory mode.
func NewDistributedStore(
	cacheCfg config.CacheConfig,
	redisCfg config.RedisConfig,
	logger *slog.Logger,
	nowFn func() time.Time,
) *DistributedStore {
	if logger == nil {
		logger = slog.Default()
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	if cacheCfg.LookupTimeout <= 0 {
		cacheCfg.LookupTimeout = 500 * time.Millisecond
	}
	if cacheCfg.KeyPrefix == "" {
		cacheCfg.KeyPrefix = "sentinel:cache:"
	}

	stats := &Stats{}
	fallback := NewMemoryStore(
		cacheCfg.Enabled,
		cacheCfg.KeyPrefix,
		cacheCfg.MaxEntries,
		cacheCfg.MaxMemoryBytes,
		stats,
		nowFn,
	)

	ds := &DistributedStore{
		cfg:      cacheCfg,
		redisCfg: redisCfg,
		logger:   logger,
		nowFn:    nowFn,
		stats:    stats,
		fallback: fallback,
	}

	if !cacheCfg.Enabled {
		return ds
	}

	if redisCfg.Host == "" || redisCfg.Host == "offline" {
		ds.redisOffline = true
		logger.Info("Redis disabled via offline configuration; cache operating in bounded instance-local memory mode")
		return ds
	}

	addr := fmt.Sprintf("%s:%d", redisCfg.Host, redisCfg.Port)
	ds.client = redis.NewClient(&redis.Options{
		Addr:         addr,
		Password:     redisCfg.Password,
		DB:           redisCfg.DB,
		DialTimeout:  cacheCfg.LookupTimeout,
		ReadTimeout:  cacheCfg.LookupTimeout,
		WriteTimeout: cacheCfg.LookupTimeout,
	})

	// Initial non-fatal connectivity check
	pingCtx, cancel := context.WithTimeout(context.Background(), cacheCfg.LookupTimeout)
	defer cancel()
	if err := ds.client.Ping(pingCtx).Err(); err != nil {
		ds.redisActive.Store(false)
		ds.lastProbeNano.Store(nowFn().UnixNano())
		logger.Warn("Redis unavailable at startup; cache failing open to bounded instance-local memory fallback",
			slog.String("addr", addr),
			slog.Any("error", err),
		)
	} else {
		ds.redisActive.Store(true)
		logger.Info("Cache connected to Redis", slog.String("addr", addr))
	}

	return ds
}

func (ds *DistributedStore) IsActive() bool {
	return ds.cfg.Enabled
}

func (ds *DistributedStore) IsRedisActive() bool {
	return ds.cfg.Enabled && !ds.redisOffline && ds.redisActive.Load()
}

func (ds *DistributedStore) maybeProbeRedis() bool {
	if ds.redisOffline || ds.client == nil {
		return false
	}
	if ds.redisActive.Load() {
		return true
	}

	nowNano := ds.nowFn().UnixNano()
	last := ds.lastProbeNano.Load()
	if nowNano-last < redisReconnectProbeInterval.Nanoseconds() {
		return false
	}
	if !ds.lastProbeNano.CompareAndSwap(last, nowNano) {
		return false
	}

	probeCtx, cancel := context.WithTimeout(context.Background(), ds.cfg.LookupTimeout)
	defer cancel()
	if err := ds.client.Ping(probeCtx).Err(); err == nil {
		ds.redisActive.Store(true)
		ds.logger.Info("Cache Redis connection restored")
		return true
	}
	return false
}

func (ds *DistributedStore) handleRedisErr(op string, err error) {
	ds.stats.RecordError()
	if ds.redisActive.Swap(false) {
		ds.lastProbeNano.Store(ds.nowFn().UnixNano())
		ds.logger.Warn("Cache Redis error; failing open to instance-local memory fallback",
			slog.String("op", op),
			slog.Any("error", err),
		)
	}
}

func (ds *DistributedStore) Get(ctx context.Context, baseKey string, reqHeaders http.Header) (*Entry, bool, error) {
	if !ds.cfg.Enabled {
		return nil, false, nil
	}

	if !ds.maybeProbeRedis() {
		return ds.fallback.Get(ctx, baseKey, reqHeaders)
	}

	opCtx, cancel := context.WithTimeout(ctx, ds.cfg.LookupTimeout)
	defer cancel()

	fields, err := ds.client.HGetAll(opCtx, baseKey).Result()
	if err != nil {
		ds.handleRedisErr("HGetAll", err)
		return ds.fallback.Get(ctx, baseKey, reqHeaders)
	}

	if len(fields) == 0 {
		return nil, false, nil
	}

	now := ds.nowFn()
	for _, raw := range fields {
		var entry Entry
		if err := json.Unmarshal([]byte(raw), &entry); err != nil {
			ds.stats.RecordError()
			continue
		}
		if entry.IsExpired(now) {
			continue
		}
		if MatchesVary(reqHeaders, entry.VaryHeaders, entry.VaryValues) {
			return entry.Clone(), true, nil
		}
	}

	return nil, false, nil
}

func (ds *DistributedStore) Set(ctx context.Context, entry *Entry, ttl time.Duration) error {
	if !ds.cfg.Enabled || entry == nil || ttl <= 0 {
		return nil
	}

	// Skip caching entries larger than configured memory bound
	if int64(len(entry.Body)) > ds.cfg.MaxBodyBytes {
		return nil
	}

	if !ds.maybeProbeRedis() {
		return ds.fallback.Set(ctx, entry, ttl)
	}

	now := ds.nowFn()
	clone := entry.Clone()
	clone.CreatedAt = now
	clone.ExpiresAt = now.Add(ttl)
	clone.SizeBytes = clone.ComputeSize()

	payload, err := json.Marshal(clone)
	if err != nil {
		ds.stats.RecordError()
		return err
	}

	fieldKey := varyFieldHash(clone.VaryHeaders, clone.VaryValues)
	ttlSec := int64(math.Ceil(ttl.Seconds()))
	if ttlSec < 1 {
		ttlSec = 1
	}

	opCtx, cancel := context.WithTimeout(ctx, ds.cfg.LookupTimeout)
	defer cancel()

	res, err := redisCacheSetScript.Run(opCtx, ds.client, []string{clone.BaseKey}, fieldKey, payload, ttlSec, MaxVariantsPerKey).Int64()
	if err != nil {
		ds.handleRedisErr("Set", err)
		return ds.fallback.Set(ctx, entry, ttl)
	}
	if res == 0 {
		ds.stats.RecordEviction(1)
	}

	return nil
}

func (ds *DistributedStore) InvalidatePattern(ctx context.Context, pattern string) (int64, error) {
	if !ds.cfg.Enabled {
		return 0, nil
	}

	localPurged, _ := ds.fallback.InvalidatePattern(ctx, pattern)

	if !ds.maybeProbeRedis() {
		return localPurged, nil
	}

	opCtx, cancel := context.WithTimeout(ctx, 5*ds.cfg.LookupTimeout)
	defer cancel()

	var redisPurged int64
	var cursor uint64
	scanPattern := ds.cfg.KeyPrefix + "*"

	for {
		keys, nextCursor, err := ds.client.Scan(opCtx, cursor, scanPattern, 100).Result()
		if err != nil {
			ds.handleRedisErr("Scan", err)
			return localPurged, nil
		}

		var toDelete []string
		for _, k := range keys {
			if matchWildcard(pattern, k) {
				toDelete = append(toDelete, k)
				continue
			}
			// Check stored LogicalURI inside the hash so logical path patterns (e.g. "/items*")
			// invalidate all Vary variants under the base key.
			vals, err := ds.client.HVals(opCtx, k).Result()
			if err != nil {
				continue
			}
			for _, raw := range vals {
				var e Entry
				if json.Unmarshal([]byte(raw), &e) == nil {
					if matchWildcard(pattern, e.LogicalURI) || matchWildcard(pattern, ds.cfg.KeyPrefix+e.LogicalURI) {
						toDelete = append(toDelete, k)
					}
					break
				}
			}
		}

		if len(toDelete) > 0 {
			deleted, err := ds.client.Del(opCtx, toDelete...).Result()
			if err != nil {
				ds.handleRedisErr("Del", err)
				return localPurged + redisPurged, nil
			}
			redisPurged += deleted
		}

		cursor = nextCursor
		if cursor == 0 {
			break
		}
	}

	return redisPurged + localPurged, nil
}

func (ds *DistributedStore) FlushAll(ctx context.Context) error {
	if !ds.cfg.Enabled {
		return nil
	}

	_ = ds.fallback.FlushAll(ctx)

	if !ds.maybeProbeRedis() {
		return nil
	}

	opCtx, cancel := context.WithTimeout(ctx, 5*ds.cfg.LookupTimeout)
	defer cancel()

	var cursor uint64
	scanPattern := ds.cfg.KeyPrefix + "*"
	for {
		keys, nextCursor, err := ds.client.Scan(opCtx, cursor, scanPattern, 200).Result()
		if err != nil {
			ds.handleRedisErr("FlushScan", err)
			return nil
		}
		if len(keys) > 0 {
			if err := ds.client.Del(opCtx, keys...).Err(); err != nil {
				ds.handleRedisErr("FlushDel", err)
				return nil
			}
		}
		cursor = nextCursor
		if cursor == 0 {
			break
		}
	}
	return nil
}

func (ds *DistributedStore) Stats() StatsSnapshot {
	if ds.IsRedisActive() {
		return ds.stats.Snapshot(ds.cfg.Enabled, "redis", "ready", true, 0, 0)
	}
	snap := ds.fallback.Stats()
	snap.Mode = "memory-fallback"
	if ds.redisOffline {
		snap.Mode = "memory"
	}
	snap.Distributed = false
	return snap
}

func (ds *DistributedStore) RecordHit(d time.Duration)  { ds.stats.RecordHit(d) }
func (ds *DistributedStore) RecordMiss(d time.Duration) { ds.stats.RecordMiss(d) }
func (ds *DistributedStore) RecordBypass()              { ds.stats.RecordBypass() }
func (ds *DistributedStore) RecordError()               { ds.stats.RecordError() }

func (ds *DistributedStore) Close() error {
	_ = ds.fallback.Close()
	if ds.client != nil {
		return ds.client.Close()
	}
	return nil
}

func varyFieldHash(varyHeaders []string, varyValues map[string][]string) string {
	if len(varyHeaders) == 0 {
		return "default"
	}
	h := sha256.New()
	for _, name := range varyHeaders {
		_, _ = fmt.Fprintf(h, "%d:%s=", len(name), name)
		vals, ok := varyValues[name]
		if !ok || vals == nil {
			_, _ = fmt.Fprint(h, "absent;")
			continue
		}
		_, _ = fmt.Fprintf(h, "present(%d):", len(vals))
		for _, v := range vals {
			_, _ = fmt.Fprintf(h, "%d:%s,", len(v), v)
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

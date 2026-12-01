package ratelimit

import (
	"context"
	"hash/fnv"
	"math/bits"
	"sync"
	"sync/atomic"
	"time"
)

// ClockFunc returns the current time.
type ClockFunc func() time.Time

// memoryBucket stores the state of an in-memory token bucket using exact rational arithmetic:
// fractional tokens = tokens + rem / windowMs, where 0 <= rem < windowMs.
type memoryBucket struct {
	tokens     int64     // integer whole tokens in [0, capacity]
	rem        int64     // fractional remainder numerator mod windowMs in [0, windowMs-1]
	lastRefill time.Time // timestamp of last refill
}

// shard holds a partition of memory buckets protected by its own RWMutex.
type shard struct {
	mu      sync.RWMutex
	buckets map[string]*memoryBucket
}

// MemoryStore implements an in-memory token-bucket rate limiter with bounded cardinality,
// sharded concurrency, and background cleanup.
type MemoryStore struct {
	shards        []shard
	numShards     uint32
	maxIPs        int
	totalIPs      int64
	penaltiesMu   sync.RWMutex
	penalties     map[string]Penalty
	clock         ClockFunc
	cleanupDone   chan struct{}
	cleanupClosed atomic.Bool
}

// NewMemoryStore creates a new in-memory token bucket rate limiter.
func NewMemoryStore(maxIPs int, cleanupInterval time.Duration, clock ClockFunc) *MemoryStore {
	if maxIPs <= 0 {
		maxIPs = 10000
	}
	if clock == nil {
		clock = time.Now
	}

	const numShards = 32
	shards := make([]shard, numShards)
	for i := 0; i < numShards; i++ {
		shards[i] = shard{
			buckets: make(map[string]*memoryBucket),
		}
	}

	store := &MemoryStore{
		shards:      shards,
		numShards:   numShards,
		maxIPs:      maxIPs,
		penalties:   make(map[string]Penalty),
		clock:       clock,
		cleanupDone: make(chan struct{}),
	}

	if cleanupInterval > 0 {
		go store.cleanupLoop(cleanupInterval)
	}

	return store
}

// getShardIndex hashes the IP to a shard index.
func (m *MemoryStore) getShardIndex(ip string) uint32 {
	h := fnv.New32a()
	h.Write([]byte(ip))
	return h.Sum32() % m.numShards
}

// Eval evaluates the token bucket for the given IP using exact rational integer arithmetic.
// Each bucket stores whole tokens plus a remainder `rem` in [0, windowMs-1] representing `rem / windowMs`
// fractional tokens, eliminating flooring drift and small-rate over-refill across arbitrary (capacity, window) pairs.
func (m *MemoryStore) Eval(ctx context.Context, ip string, capacity int, window time.Duration, cost int) (Result, error) {
	if cost <= 0 {
		cost = 1
	}
	if capacity <= 0 {
		capacity = 1
	}

	now := m.clock()
	effectiveCapacity := capacity

	// Check penalty
	m.penaltiesMu.RLock()
	pen, hasPen := m.penalties[ip]
	m.penaltiesMu.RUnlock()

	if hasPen {
		if now.Before(pen.ExpiresAt) {
			if pen.MaxRequests > 0 && pen.MaxRequests < effectiveCapacity {
				effectiveCapacity = pen.MaxRequests
			}
		} else {
			m.penaltiesMu.Lock()
			delete(m.penalties, ip)
			m.penaltiesMu.Unlock()
		}
	}

	cap64 := int64(effectiveCapacity)
	cost64 := int64(cost)
	windowMs := window.Milliseconds()
	if windowMs <= 0 {
		windowMs = 1
	}

	idx := m.getShardIndex(ip)
	s := &m.shards[idx]

	s.mu.Lock()
	bucket, exists := s.buckets[ip]
	if !exists {
		// Enforce maximum capacity bound across the store
		if int(atomic.LoadInt64(&m.totalIPs)) >= m.maxIPs {
			m.evictOneGlobal(s)
		}

		bucket = &memoryBucket{
			tokens:     cap64,
			rem:        0,
			lastRefill: now,
		}
		s.buckets[ip] = bucket
		atomic.AddInt64(&m.totalIPs, 1)
	} else {
		// Clamp pre-existing bucket state before refill (handles lowered penalty limits immediately)
		if bucket.tokens >= cap64 {
			bucket.tokens = cap64
			bucket.rem = 0
		} else if bucket.tokens < 0 {
			bucket.tokens = 0
		}
		if bucket.rem < 0 || bucket.rem >= windowMs {
			bucket.rem = 0
		}

		elapsedMs := now.Sub(bucket.lastRefill).Milliseconds()
		if elapsedMs >= windowMs {
			// Full refill after long idle period (guards against integer overflow)
			bucket.tokens = cap64
			bucket.rem = 0
			bucket.lastRefill = now
		} else if elapsedMs > 0 {
			// Exact 128-bit rational refill: (elapsedMs * cap64 + rem) / windowMs
			hi, lo := bits.Mul64(uint64(elapsedMs), uint64(cap64))
			lo, carry := bits.Add64(lo, uint64(bucket.rem), 0)
			hi += carry
			added, newRem := bits.Div64(hi, lo, uint64(windowMs))

			if added >= uint64(cap64-bucket.tokens) {
				bucket.tokens = cap64
				bucket.rem = 0
			} else {
				bucket.tokens += int64(added)
				bucket.rem = int64(newRem)
			}
			bucket.lastRefill = now
		} else if elapsedMs < 0 {
			// Time moved backwards: preserve current tokens/rem and update timestamp to now
			bucket.lastRefill = now
		}
	}

	var allowed bool
	var retryAfter time.Duration

	if bucket.tokens >= cost64 {
		allowed = true
		bucket.tokens -= cost64
		retryAfter = 0
	} else {
		allowed = false
		// Exact missing units in 1/windowMs: (cost64 - bucket.tokens)*windowMs - bucket.rem
		retryAfterMs := ceilDivUnits(cost64-bucket.tokens, windowMs, bucket.rem, cap64)
		retryAfter = time.Duration(retryAfterMs) * time.Millisecond
	}

	remainingTokens := int(bucket.tokens)
	if remainingTokens < 0 {
		remainingTokens = 0
	}

	// Calculate reset timestamp: ceil(((cap64 - bucket.tokens)*windowMs - bucket.rem) / cap64)
	var resetMs int64
	if bucket.tokens < cap64 {
		resetMs = ceilDivUnits(cap64-bucket.tokens, windowMs, bucket.rem, cap64)
	}
	resetAt := now.Add(time.Duration(resetMs) * time.Millisecond)

	s.mu.Unlock()

	return Result{
		Allowed:    allowed,
		Limit:      effectiveCapacity,
		Remaining:  remainingTokens,
		RetryAfter: retryAfter,
		ResetAt:    resetAt,
		IsFallback: true,
	}, nil
}

// ceilDivUnits computes ceil((missingTokens * windowMs - rem) / cap64) safely using 128-bit arithmetic.
func ceilDivUnits(missingTokens, windowMs, rem, cap64 int64) int64 {
	if missingTokens <= 0 || cap64 <= 0 {
		return 0
	}
	hi, lo := bits.Mul64(uint64(missingTokens), uint64(windowMs))
	var borrow uint64
	lo, borrow = bits.Sub64(lo, uint64(rem), 0)
	hi -= borrow
	if hi == 0 && lo == 0 {
		return 0
	}
	// ceil(x / cap64) = (x - 1) / cap64 + 1
	lo, borrow = bits.Sub64(lo, 1, 0)
	hi -= borrow
	q, _ := bits.Div64(hi, lo, uint64(cap64))
	return int64(q + 1)
}

// evictOneGlobal evicts expired or idle buckets, first attempting shard s, then searching other shards.
func (m *MemoryStore) evictOneGlobal(s *shard) {
	if m.evictFromShardLocked(s) {
		return
	}

	for i := range m.shards {
		target := &m.shards[i]
		if target == s {
			continue
		}
		if target.mu.TryLock() {
			evicted := m.evictFromShardLocked(target)
			target.mu.Unlock()
			if evicted {
				return
			}
		}
	}
}

func (m *MemoryStore) evictFromShardLocked(s *shard) bool {
	now := m.clock()
	var oldestKey string
	var oldestTime time.Time

	for k, b := range s.buckets {
		// Evict inactive entries older than 5 minutes immediately
		if now.Sub(b.lastRefill) > 5*time.Minute {
			delete(s.buckets, k)
			atomic.AddInt64(&m.totalIPs, -1)
			return true
		}
		if oldestKey == "" || b.lastRefill.Before(oldestTime) {
			oldestKey = k
			oldestTime = b.lastRefill
		}
	}

	// If all are recent, evict the oldest entry in this shard
	if oldestKey != "" {
		delete(s.buckets, oldestKey)
		atomic.AddInt64(&m.totalIPs, -1)
		return true
	}
	return false
}

// ApplyPenalty stores an IP rate limit penalty.
func (m *MemoryStore) ApplyPenalty(ip string, maxRequests int, duration time.Duration, reason string) {
	m.penaltiesMu.Lock()
	defer m.penaltiesMu.Unlock()

	m.penalties[ip] = Penalty{
		MaxRequests: maxRequests,
		ExpiresAt:   m.clock().Add(duration),
		Reason:      reason,
	}
}

// RemovePenalty removes an IP penalty.
func (m *MemoryStore) RemovePenalty(ip string) bool {
	m.penaltiesMu.Lock()
	defer m.penaltiesMu.Unlock()

	_, exists := m.penalties[ip]
	if exists {
		delete(m.penalties, ip)
	}
	return exists
}

// GetPenalty returns the active penalty for an IP.
func (m *MemoryStore) GetPenalty(ip string) (Penalty, bool) {
	m.penaltiesMu.RLock()
	defer m.penaltiesMu.RUnlock()

	pen, exists := m.penalties[ip]
	if !exists {
		return Penalty{}, false
	}
	if m.clock().After(pen.ExpiresAt) {
		return Penalty{}, false
	}
	return pen, true
}

// Cleanup removes stale buckets and expired penalties.
func (m *MemoryStore) Cleanup() {
	now := m.clock()

	for i := range m.shards {
		s := &m.shards[i]
		s.mu.Lock()
		for ip, b := range s.buckets {
			if now.Sub(b.lastRefill) > 5*time.Minute {
				delete(s.buckets, ip)
				atomic.AddInt64(&m.totalIPs, -1)
			}
		}
		s.mu.Unlock()
	}

	m.penaltiesMu.Lock()
	for ip, p := range m.penalties {
		if now.After(p.ExpiresAt) {
			delete(m.penalties, ip)
		}
	}
	m.penaltiesMu.Unlock()
}

func (m *MemoryStore) cleanupLoop(interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-m.cleanupDone:
			return
		case <-ticker.C:
			m.Cleanup()
		}
	}
}

// Close stops the background cleanup routine.
func (m *MemoryStore) Close() error {
	if m.cleanupClosed.CompareAndSwap(false, true) {
		close(m.cleanupDone)
	}
	return nil
}

// TotalTrackedIPs returns the total number of currently tracked IPs.
func (m *MemoryStore) TotalTrackedIPs() int {
	return int(atomic.LoadInt64(&m.totalIPs))
}

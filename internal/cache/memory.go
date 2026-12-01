package cache

import (
	"container/list"
	"context"
	"net/http"
	"strings"
	"sync"
	"time"
)

type varyBucket struct {
	baseKey    string
	logicalURI string
	variants   []*Entry
	sizeBytes  int64
}

// MemoryStore is a bounded, thread-safe, in-memory LRU cache with per-entry TTL
// and byte-budget enforcement. Note: MemoryStore is instance-local and not distributed.
type MemoryStore struct {
	mu             sync.Mutex
	enabled        bool
	keyPrefix      string
	maxEntries     int
	maxMemoryBytes int64
	nowFn          func() time.Time
	stats          *Stats

	items        map[string]*list.Element
	lru          *list.List
	totalEntries int
	totalBytes   int64
}

// NewMemoryStore creates a bounded in-memory LRU cache store.
func NewMemoryStore(enabled bool, keyPrefix string, maxEntries int, maxMemoryBytes int64, stats *Stats, nowFn func() time.Time) *MemoryStore {
	if maxEntries <= 0 {
		maxEntries = 10000
	}
	if maxMemoryBytes <= 0 {
		maxMemoryBytes = 64 * 1024 * 1024
	}
	if stats == nil {
		stats = &Stats{}
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	return &MemoryStore{
		enabled:        enabled,
		keyPrefix:      keyPrefix,
		maxEntries:     maxEntries,
		maxMemoryBytes: maxMemoryBytes,
		nowFn:          nowFn,
		stats:          stats,
		items:          make(map[string]*list.Element),
		lru:            list.New(),
	}
}

func (m *MemoryStore) IsActive() bool {
	return m.enabled
}

func (m *MemoryStore) Get(_ context.Context, baseKey string, reqHeaders http.Header) (*Entry, bool, error) {
	if !m.enabled {
		return nil, false, nil
	}

	now := m.nowFn()

	m.mu.Lock()
	defer m.mu.Unlock()

	elem, ok := m.items[baseKey]
	if !ok {
		return nil, false, nil
	}

	bucket := elem.Value.(*varyBucket)
	m.pruneExpiredBucketLocked(elem, bucket, now)
	if len(bucket.variants) == 0 {
		return nil, false, nil
	}

	for _, entry := range bucket.variants {
		if MatchesVary(reqHeaders, entry.VaryHeaders, entry.VaryValues) {
			m.lru.MoveToFront(elem)
			return entry.Clone(), true, nil
		}
	}

	return nil, false, nil
}

func (m *MemoryStore) Set(_ context.Context, entry *Entry, ttl time.Duration) error {
	if !m.enabled || entry == nil || ttl <= 0 {
		return nil
	}

	now := m.nowFn()
	clone := entry.Clone()
	clone.CreatedAt = now
	clone.ExpiresAt = now.Add(ttl)
	clone.SizeBytes = clone.ComputeSize()

	// Do not store single entries larger than the entire memory budget.
	if clone.SizeBytes > m.maxMemoryBytes {
		return nil
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	elem, ok := m.items[clone.BaseKey]
	if ok {
		bucket := elem.Value.(*varyBucket)
		m.pruneExpiredBucketLocked(elem, bucket, now)

		// If the bucket was removed because all variants expired, re-insert it.
		if _, stillPresent := m.items[clone.BaseKey]; !stillPresent {
			ok = false
		} else {
			replaced := false
			for i, existing := range bucket.variants {
				if SameVarySet(existing.VaryHeaders, existing.VaryValues, clone.VaryHeaders, clone.VaryValues) {
					m.totalBytes -= existing.SizeBytes
					bucket.sizeBytes -= existing.SizeBytes
					bucket.variants[i] = clone
					bucket.sizeBytes += clone.SizeBytes
					m.totalBytes += clone.SizeBytes
					replaced = true
					break
				}
			}
			if !replaced {
				if len(bucket.variants) >= MaxVariantsPerKey {
					evicted := bucket.variants[0]
					bucket.variants = bucket.variants[1:]
					bucket.sizeBytes -= evicted.SizeBytes
					m.totalBytes -= evicted.SizeBytes
					m.totalEntries--
					m.stats.RecordEviction(1)
				}
				bucket.variants = append(bucket.variants, clone)
				bucket.sizeBytes += clone.SizeBytes
				m.totalBytes += clone.SizeBytes
				m.totalEntries++
			}
			m.lru.MoveToFront(elem)
		}
	}

	if !ok {
		bucket := &varyBucket{
			baseKey:    clone.BaseKey,
			logicalURI: clone.LogicalURI,
			variants:   []*Entry{clone},
			sizeBytes:  clone.SizeBytes,
		}
		elem = m.lru.PushFront(bucket)
		m.items[clone.BaseKey] = elem
		m.totalEntries++
		m.totalBytes += clone.SizeBytes
	}

	m.evictUntilWithinBoundsLocked()
	return nil
}

func (m *MemoryStore) InvalidatePattern(_ context.Context, pattern string) (int64, error) {
	if !m.enabled {
		return 0, nil
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	var purged int64
	for elem := m.lru.Front(); elem != nil; {
		next := elem.Next()
		bucket := elem.Value.(*varyBucket)
		if matchWildcard(pattern, bucket.baseKey) ||
			matchWildcard(pattern, bucket.logicalURI) ||
			matchWildcard(pattern, m.keyPrefix+bucket.logicalURI) {
			purged += int64(len(bucket.variants))
			m.removeBucketLocked(elem, bucket)
		}
		elem = next
	}
	return purged, nil
}

func (m *MemoryStore) FlushAll(_ context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.items = make(map[string]*list.Element)
	m.lru.Init()
	m.totalEntries = 0
	m.totalBytes = 0
	return nil
}

func (m *MemoryStore) Stats() StatsSnapshot {
	m.mu.Lock()
	entries := m.totalEntries
	memBytes := m.totalBytes
	m.mu.Unlock()

	status := "disabled"
	if m.enabled {
		status = "ready"
	}
	return m.stats.Snapshot(m.enabled, "memory", status, false, entries, memBytes)
}

func (m *MemoryStore) RecordHit(d time.Duration)  { m.stats.RecordHit(d) }
func (m *MemoryStore) RecordMiss(d time.Duration) { m.stats.RecordMiss(d) }
func (m *MemoryStore) RecordBypass()              { m.stats.RecordBypass() }
func (m *MemoryStore) RecordError()               { m.stats.RecordError() }
func (m *MemoryStore) Close() error               { return nil }

func (m *MemoryStore) pruneExpiredBucketLocked(elem *list.Element, bucket *varyBucket, now time.Time) {
	kept := bucket.variants[:0]
	for _, v := range bucket.variants {
		if v.IsExpired(now) {
			bucket.sizeBytes -= v.SizeBytes
			m.totalBytes -= v.SizeBytes
			m.totalEntries--
		} else {
			kept = append(kept, v)
		}
	}
	bucket.variants = kept
	if len(bucket.variants) == 0 {
		m.removeBucketLocked(elem, bucket)
	}
}

func (m *MemoryStore) removeBucketLocked(elem *list.Element, bucket *varyBucket) {
	m.totalEntries -= len(bucket.variants)
	m.totalBytes -= bucket.sizeBytes
	m.lru.Remove(elem)
	delete(m.items, bucket.baseKey)
}

func (m *MemoryStore) evictUntilWithinBoundsLocked() {
	for m.totalEntries > m.maxEntries || m.totalBytes > m.maxMemoryBytes {
		back := m.lru.Back()
		if back == nil {
			break
		}
		bucket := back.Value.(*varyBucket)
		if len(bucket.variants) <= 1 {
			evictedCount := int64(len(bucket.variants))
			m.removeBucketLocked(back, bucket)
			m.stats.RecordEviction(evictedCount)
		} else {
			evicted := bucket.variants[0]
			bucket.variants = bucket.variants[1:]
			bucket.sizeBytes -= evicted.SizeBytes
			m.totalBytes -= evicted.SizeBytes
			m.totalEntries--
			m.stats.RecordEviction(1)
		}
	}
}

// matchWildcard performs simple '*' glob matching against s.
func matchWildcard(pattern, s string) bool {
	if pattern == "" {
		return false
	}
	if pattern == "*" {
		return true
	}
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == s
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	rest := s[len(parts[0]):]
	for i := 1; i < len(parts)-1; i++ {
		idx := strings.Index(rest, parts[i])
		if idx < 0 {
			return false
		}
		rest = rest[idx+len(parts[i]):]
	}
	return strings.HasSuffix(rest, parts[len(parts)-1])
}

package cache

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const (
	// HeaderCacheStatus is the response header indicating cache outcome (HIT, MISS, BYPASS).
	HeaderCacheStatus = "X-Cache"
	// HeaderCacheLatency is the response header reporting cache lookup latency on hits.
	HeaderCacheLatency = "X-Cache-Latency"

	CacheStatusHIT    = "HIT"
	CacheStatusMISS   = "MISS"
	CacheStatusBYPASS = "BYPASS"

	// MaxVariantsPerKey bounds the number of Vary variants stored under a single base key.
	MaxVariantsPerKey = 16
)

// Entry represents an immutable cached HTTP response.
type Entry struct {
	BaseKey     string              `json:"baseKey"`
	LogicalURI  string              `json:"logicalUri"`
	StatusCode  int                 `json:"statusCode"`
	Header      http.Header         `json:"headers"`
	Body        []byte              `json:"body"`
	VaryHeaders []string            `json:"varyHeaders,omitempty"`
	VaryValues  map[string][]string `json:"varyValues,omitempty"`
	CreatedAt   time.Time           `json:"createdAt"`
	ExpiresAt   time.Time           `json:"expiresAt"`
	SizeBytes   int64               `json:"sizeBytes"`
}

// Clone returns a deep copy of the Entry so callers cannot mutate cached state.
func (e *Entry) Clone() *Entry {
	if e == nil {
		return nil
	}
	var bodyCopy []byte
	if e.Body != nil {
		bodyCopy = make([]byte, len(e.Body))
		copy(bodyCopy, e.Body)
	}
	var varyHeadersCopy []string
	if e.VaryHeaders != nil {
		varyHeadersCopy = make([]string, len(e.VaryHeaders))
		copy(varyHeadersCopy, e.VaryHeaders)
	}
	var varyValuesCopy map[string][]string
	if e.VaryValues != nil {
		varyValuesCopy = make(map[string][]string, len(e.VaryValues))
		for k, v := range e.VaryValues {
			if v != nil {
				vc := make([]string, len(v))
				copy(vc, v)
				varyValuesCopy[k] = vc
			} else {
				varyValuesCopy[k] = nil
			}
		}
	}
	return &Entry{
		BaseKey:     e.BaseKey,
		LogicalURI:  e.LogicalURI,
		StatusCode:  e.StatusCode,
		Header:      e.Header.Clone(),
		Body:        bodyCopy,
		VaryHeaders: varyHeadersCopy,
		VaryValues:  varyValuesCopy,
		CreatedAt:   e.CreatedAt,
		ExpiresAt:   e.ExpiresAt,
		SizeBytes:   e.SizeBytes,
	}
}

// IsExpired reports whether the entry has passed its expiration time.
func (e *Entry) IsExpired(now time.Time) bool {
	return !now.Before(e.ExpiresAt)
}

// ComputeSize estimates the memory footprint of an Entry in bytes.
func (e *Entry) ComputeSize() int64 {
	size := int64(len(e.BaseKey) + len(e.LogicalURI) + len(e.Body) + 128)
	for k, vv := range e.Header {
		size += int64(len(k))
		for _, v := range vv {
			size += int64(len(v))
		}
	}
	for _, vh := range e.VaryHeaders {
		size += int64(len(vh))
	}
	for k, vv := range e.VaryValues {
		size += int64(len(k))
		for _, v := range vv {
			size += int64(len(v))
		}
	}
	return size
}

// StatsSnapshot holds a point-in-time view of cache counters and latency averages.
type StatsSnapshot struct {
	Enabled                 bool    `json:"enabled"`
	Mode                    string  `json:"mode"`
	Status                  string  `json:"status"`
	Distributed             bool    `json:"distributed"`
	Hits                    int64   `json:"hits"`
	Misses                  int64   `json:"misses"`
	TotalRequests           int64   `json:"totalRequests"`
	Bypasses                int64   `json:"bypasses"`
	Evictions               int64   `json:"evictions"`
	Errors                  int64   `json:"errors"`
	Entries                 int     `json:"entries"`
	MemoryBytes             int64   `json:"memoryBytes"`
	HitRatio                float64 `json:"hitRatio"`
	AverageCacheLatencyMs   float64 `json:"averageCacheLatencyMs"`
	AverageBackendLatencyMs float64 `json:"averageBackendLatencyMs"`
}

// Stats tracks atomic cache observability counters.
type Stats struct {
	hits            atomic.Int64
	misses          atomic.Int64
	bypasses        atomic.Int64
	evictions       atomic.Int64
	errors          atomic.Int64
	totalHitNs      atomic.Int64
	totalMissNs     atomic.Int64
}

func (s *Stats) RecordHit(d time.Duration) {
	s.hits.Add(1)
	s.totalHitNs.Add(d.Nanoseconds())
}

func (s *Stats) RecordMiss(d time.Duration) {
	s.misses.Add(1)
	s.totalMissNs.Add(d.Nanoseconds())
}

func (s *Stats) RecordBypass() {
	s.bypasses.Add(1)
}

func (s *Stats) RecordEviction(n int64) {
	if n > 0 {
		s.evictions.Add(n)
	}
}

func (s *Stats) RecordError() {
	s.errors.Add(1)
}

func (s *Stats) Snapshot(enabled bool, mode, status string, distributed bool, entries int, memBytes int64) StatsSnapshot {
	hits := s.hits.Load()
	misses := s.misses.Load()
	total := hits + misses

	var hitRatio float64
	if total > 0 {
		hitRatio = float64(int64((float64(hits)/float64(total))*10000+0.5)) / 100
	}

	var avgHitMs float64
	if hits > 0 {
		ms := float64(s.totalHitNs.Load()) / float64(hits) / 1e6
		avgHitMs = float64(int64(ms*100+0.5)) / 100
	}

	var avgMissMs float64
	if misses > 0 {
		ms := float64(s.totalMissNs.Load()) / float64(misses) / 1e6
		avgMissMs = float64(int64(ms*100+0.5)) / 100
	}

	return StatsSnapshot{
		Enabled:                 enabled,
		Mode:                    mode,
		Status:                  status,
		Distributed:             distributed,
		Hits:                    hits,
		Misses:                  misses,
		TotalRequests:           total,
		Bypasses:                s.bypasses.Load(),
		Evictions:               s.evictions.Load(),
		Errors:                  s.errors.Load(),
		Entries:                 entries,
		MemoryBytes:             memBytes,
		HitRatio:                hitRatio,
		AverageCacheLatencyMs:   avgHitMs,
		AverageBackendLatencyMs: avgMissMs,
	}
}

// Store defines the backend storage contract for cached HTTP responses.
type Store interface {
	Get(ctx context.Context, baseKey string, reqHeaders http.Header) (*Entry, bool, error)
	Set(ctx context.Context, entry *Entry, ttl time.Duration) error
	InvalidatePattern(ctx context.Context, pattern string) (int64, error)
	FlushAll(ctx context.Context) error
	Stats() StatsSnapshot
	RecordHit(d time.Duration)
	RecordMiss(d time.Duration)
	RecordBypass()
	RecordError()
	IsActive() bool
	Close() error
}

// RequestKey represents the deterministic, collision-resistant key components for an HTTP request.
type RequestKey struct {
	BaseKey    string
	LogicalURI string
}

// BuildRequestKey constructs a deterministic, collision-resistant cache key from
// scheme, normalized host, path, and raw query (preserving query parameter ordering).
func BuildRequestKey(prefix string, r *http.Request) RequestKey {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	} else if r.URL.Scheme != "" {
		scheme = strings.ToLower(r.URL.Scheme)
	}

	host := strings.ToLower(strings.TrimSpace(r.Host))
	if host == "" {
		host = strings.ToLower(strings.TrimSpace(r.URL.Host))
	}

	reqPath := r.URL.EscapedPath()
	if reqPath == "" {
		reqPath = "/"
	}

	rawQuery := r.URL.RawQuery

	// Length-prefixed canonical input prevents delimiter-injection collisions.
	canonical := fmt.Sprintf("%d:%s|%d:%s|%d:%s|%d:%s",
		len(scheme), scheme,
		len(host), host,
		len(reqPath), reqPath,
		len(rawQuery), rawQuery,
	)
	sum := sha256.Sum256([]byte(canonical))
	baseKey := prefix + hex.EncodeToString(sum[:])

	logicalURI := reqPath
	if rawQuery != "" {
		logicalURI += "?" + rawQuery
	}

	return RequestKey{
		BaseKey:    baseKey,
		LogicalURI: logicalURI,
	}
}

// RequestPolicy describes how an incoming request interacts with the cache.
type RequestPolicy struct {
	Eligible     bool // True if method & headers allow caching at all
	BypassRead   bool // True if cached entries must NOT be served (e.g. Cache-Control: no-cache)
	BypassWrite  bool // True if response must NOT be stored (e.g. Cache-Control: no-store)
	IsHead       bool
}

// EvaluateRequestPolicy determines whether an incoming HTTP request is eligible for caching.
func EvaluateRequestPolicy(r *http.Request) RequestPolicy {
	isGet := r.Method == http.MethodGet
	isHead := r.Method == http.MethodHead
	if !isGet && !isHead {
		return RequestPolicy{Eligible: false, BypassRead: true, BypassWrite: true}
	}

	// Never cache /api endpoints
	if strings.HasPrefix(r.URL.Path, "/api") {
		return RequestPolicy{Eligible: false, BypassRead: true, BypassWrite: true, IsHead: isHead}
	}

	// Bypass authenticated or cookie-bearing requests by default
	if r.Header.Get("Authorization") != "" || len(r.Header.Values("Authorization")) > 0 {
		return RequestPolicy{Eligible: false, BypassRead: true, BypassWrite: true, IsHead: isHead}
	}
	if len(r.Header.Values("Cookie")) > 0 {
		return RequestPolicy{Eligible: false, BypassRead: true, BypassWrite: true, IsHead: isHead}
	}

	cc := parseCacheControl(r.Header.Values("Cache-Control"))
	if cc.has("no-store") {
		return RequestPolicy{Eligible: false, BypassRead: true, BypassWrite: true, IsHead: isHead}
	}

	bypassRead := false
	if cc.has("no-cache") {
		bypassRead = true
	}
	if maxAge, ok := cc.intValue("max-age"); ok && maxAge <= 0 {
		bypassRead = true
	}
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Pragma")), "no-cache") {
		bypassRead = true
	}

	// HEAD requests can read from cached GET entries, but do not populate GET entries.
	bypassWrite := isHead

	return RequestPolicy{
		Eligible:    true,
		BypassRead:  bypassRead,
		BypassWrite: bypassWrite,
		IsHead:      isHead,
	}
}

// ResponseDecision describes whether an upstream response may be stored and for how long.
type ResponseDecision struct {
	Cacheable   bool
	TTL         time.Duration
	VaryHeaders []string
}

// EvaluateResponseCacheability checks HTTP response status and headers against RFC 9111
// and SentinelADC safety rules. Configured maxTTL caps (never extends) origin freshness.
func EvaluateResponseCacheability(statusCode int, hdr http.Header, maxTTL time.Duration, now time.Time) ResponseDecision {
	if statusCode != http.StatusOK {
		return ResponseDecision{Cacheable: false}
	}

	// Never cache responses that set cookies
	if len(hdr.Values("Set-Cookie")) > 0 {
		return ResponseDecision{Cacheable: false}
	}

	// Parse Vary headers; Vary: * is uncacheable
	varyHeaders, hasStar := parseVaryHeaders(hdr.Values("Vary"))
	if hasStar {
		return ResponseDecision{Cacheable: false}
	}

	// Parse response Cache-Control
	cc := parseCacheControl(hdr.Values("Cache-Control"))
	if cc.has("no-store") || cc.has("private") || cc.has("no-cache") {
		return ResponseDecision{Cacheable: false}
	}

	ttl := maxTTL
	hasExplicitTTL := false

	// s-maxage takes precedence over max-age for shared caches
	if sMaxAge, ok := cc.intValue("s-maxage"); ok {
		if sMaxAge <= 0 {
			return ResponseDecision{Cacheable: false}
		}
		originTTL := time.Duration(sMaxAge) * time.Second
		if originTTL < ttl {
			ttl = originTTL
		}
		hasExplicitTTL = true
	} else if maxAge, ok := cc.intValue("max-age"); ok {
		if maxAge <= 0 {
			return ResponseDecision{Cacheable: false}
		}
		originTTL := time.Duration(maxAge) * time.Second
		if originTTL < ttl {
			ttl = originTTL
		}
		hasExplicitTTL = true
	}

	if !hasExplicitTTL {
		if expStr := strings.TrimSpace(hdr.Get("Expires")); expStr != "" {
			expTime, err := http.ParseTime(expStr)
			if err != nil {
				return ResponseDecision{Cacheable: false}
			}
			originTTL := expTime.Sub(now)
			if originTTL <= 0 {
				return ResponseDecision{Cacheable: false}
			}
			if originTTL < ttl {
				ttl = originTTL
			}
		}
	}

	if ttl <= 0 {
		return ResponseDecision{Cacheable: false}
	}

	return ResponseDecision{
		Cacheable:   true,
		TTL:         ttl,
		VaryHeaders: varyHeaders,
	}
}

// ExtractVaryValues captures the request header values for the given canonical Vary header names.
// Missing headers are explicitly stored as nil slices to distinguish them from empty values.
func ExtractVaryValues(reqHeaders http.Header, varyHeaders []string) map[string][]string {
	if len(varyHeaders) == 0 {
		return nil
	}
	res := make(map[string][]string, len(varyHeaders))
	for _, name := range varyHeaders {
		vals := reqHeaders.Values(name)
		if vals == nil {
			res[name] = nil
		} else {
			cp := make([]string, len(vals))
			copy(cp, vals)
			res[name] = cp
		}
	}
	return res
}

// MatchesVary verifies that incoming request headers match all stored Vary header values.
func MatchesVary(reqHeaders http.Header, varyHeaders []string, storedValues map[string][]string) bool {
	for _, name := range varyHeaders {
		expected, exists := storedValues[name]
		actual := reqHeaders.Values(name)
		if !exists || expected == nil {
			if actual != nil {
				return false
			}
			continue
		}
		if actual == nil || len(actual) != len(expected) {
			return false
		}
		for i := range expected {
			if actual[i] != expected[i] {
				return false
			}
		}
	}
	return true
}

// SameVarySet reports whether two Vary header/value sets are identical.
func SameVarySet(h1 []string, v1 map[string][]string, h2 []string, v2 map[string][]string) bool {
	if len(h1) != len(h2) {
		return false
	}
	for i := range h1 {
		if h1[i] != h2[i] {
			return false
		}
		a := v1[h1[i]]
		b := v2[h1[i]]
		if (a == nil) != (b == nil) || len(a) != len(b) {
			return false
		}
		for j := range a {
			if a[j] != b[j] {
				return false
			}
		}
	}
	return true
}

func parseVaryHeaders(values []string) ([]string, bool) {
	if len(values) == 0 {
		return nil, false
	}
	seen := make(map[string]struct{})
	var headers []string
	for _, raw := range values {
		for _, part := range strings.Split(raw, ",") {
			token := strings.TrimSpace(part)
			if token == "" {
				continue
			}
			if token == "*" {
				return nil, true
			}
			canon := http.CanonicalHeaderKey(token)
			if _, ok := seen[canon]; !ok {
				seen[canon] = struct{}{}
				headers = append(headers, canon)
			}
		}
	}
	sort.Strings(headers)
	return headers, false
}

type cacheControlDirectives map[string]string

func parseCacheControl(values []string) cacheControlDirectives {
	directives := make(cacheControlDirectives)
	for _, raw := range values {
		for _, part := range strings.Split(raw, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if eq := strings.IndexByte(part, '='); eq >= 0 {
				name := strings.ToLower(strings.TrimSpace(part[:eq]))
				val := strings.TrimSpace(part[eq+1:])
				val = strings.Trim(val, `"`)
				directives[name] = val
			} else {
				directives[strings.ToLower(part)] = ""
			}
		}
	}
	return directives
}

func (cc cacheControlDirectives) has(name string) bool {
	_, ok := cc[name]
	return ok
}

func (cc cacheControlDirectives) intValue(name string) (int64, bool) {
	val, ok := cc[name]
	if !ok || val == "" {
		return 0, false
	}
	n, err := strconv.ParseInt(val, 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

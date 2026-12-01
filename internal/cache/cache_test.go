package cache

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/backend"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/config"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/proxy"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/routing"
)

func newTestProxyWithCache(t *testing.T, upstream http.Handler, opts MiddlewareOptions, store Store) (http.Handler, *backend.Pool) {
	t.Helper()
	srv := httptest.NewServer(upstream)
	t.Cleanup(srv.Close)

	pool, err := backend.NewPoolFromURLs([]string{srv.URL})
	if err != nil {
		t.Fatalf("NewPoolFromURLs: %v", err)
	}
	engine, err := routing.NewEngine(pool, routing.AlgorithmRoundRobin, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	tp := proxy.NewTransportPool(proxy.DefaultConfig())
	ph := proxy.NewHandler(engine, tp, slog.New(slog.NewTextHandler(io.Discard, nil)), proxy.DefaultConfig())

	wrapped := Middleware(store, opts)(ph)
	return wrapped, pool
}

func TestCacheHitMissAndBackendAccounting(t *testing.T) {
	var upstreamHits atomic.Int32
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := upstreamHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Custom", "v1")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"hit":` + strconv.Itoa(int(n)) + `}`))
	})

	store := NewMemoryStore(true, "sentinel:cache:", 100, 1024*1024, nil, time.Now)
	handler, pool := newTestProxyWithCache(t, upstream, MiddlewareOptions{
		KeyPrefix:    "sentinel:cache:",
		MaxTTL:       60 * time.Second,
		MaxBodyBytes: 1024 * 1024,
	}, store)

	// 1. First GET misses and hits backend
	req1 := httptest.NewRequest(http.MethodGet, "http://example.com/items?a=1", nil)
	rec1 := httptest.NewRecorder()
	handler.ServeHTTP(rec1, req1)

	if rec1.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec1.Code)
	}
	if rec1.Header().Get(HeaderCacheStatus) != CacheStatusMISS {
		t.Fatalf("expected X-Cache MISS, got %q", rec1.Header().Get(HeaderCacheStatus))
	}
	if rec1.Body.String() != `{"hit":1}` {
		t.Fatalf("unexpected body %q", rec1.Body.String())
	}
	if upstreamHits.Load() != 1 {
		t.Fatalf("expected 1 upstream hit, got %d", upstreamHits.Load())
	}

	// 2. Second equivalent GET hits cache without touching backend
	req2 := httptest.NewRequest(http.MethodGet, "http://example.com/items?a=1", nil)
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)

	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec2.Code)
	}
	if rec2.Header().Get(HeaderCacheStatus) != CacheStatusHIT {
		t.Fatalf("expected X-Cache HIT, got %q", rec2.Header().Get(HeaderCacheStatus))
	}
	if rec2.Header().Get("X-Custom") != "v1" {
		t.Fatalf("expected X-Custom header preserved, got %q", rec2.Header().Get("X-Custom"))
	}
	if rec2.Header().Get("X-Backend-ID") != "" {
		t.Fatalf("expected no X-Backend-ID on cache hit, got %q", rec2.Header().Get("X-Backend-ID"))
	}
	if rec2.Body.String() != `{"hit":1}` {
		t.Fatalf("unexpected cached body %q", rec2.Body.String())
	}
	if upstreamHits.Load() != 1 {
		t.Fatalf("expected upstreamHits to remain 1, got %d", upstreamHits.Load())
	}
	for _, b := range pool.Backends() {
		if b.ActiveConnections() != 0 {
			t.Fatalf("expected 0 active connections on backend, got %d", b.ActiveConnections())
		}
	}
}

func TestCacheKeyDimensions(t *testing.T) {
	r1 := httptest.NewRequest(http.MethodGet, "http://Example.COM/search?a=1&b=2", nil)
	r2 := httptest.NewRequest(http.MethodGet, "http://example.com/search?a=1&b=2", nil)
	r3 := httptest.NewRequest(http.MethodGet, "http://example.com/search?b=2&a=1", nil)
	r4 := httptest.NewRequest(http.MethodGet, "http://other.com/search?a=1&b=2", nil)
	r5 := httptest.NewRequest(http.MethodGet, "https://example.com/search?a=1&b=2", nil)

	k1 := BuildRequestKey("sentinel:cache:", r1)
	k2 := BuildRequestKey("sentinel:cache:", r2)
	k3 := BuildRequestKey("sentinel:cache:", r3)
	k4 := BuildRequestKey("sentinel:cache:", r4)
	k5 := BuildRequestKey("sentinel:cache:", r5)

	if k1.BaseKey != k2.BaseKey {
		t.Fatalf("expected normalized host to match: %s vs %s", k1.BaseKey, k2.BaseKey)
	}
	if k1.BaseKey == k3.BaseKey {
		t.Fatalf("expected different query ordering to produce distinct keys")
	}
	if k1.BaseKey == k4.BaseKey {
		t.Fatalf("expected different hosts to produce distinct keys")
	}
	if k1.BaseKey == k5.BaseKey {
		t.Fatalf("expected different schemes to produce distinct keys")
	}
}

func TestVaryHeadersAndInvalidation(t *testing.T) {
	var hits atomic.Int32
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Add("Vary", "Accept-Encoding")
		w.Header().Add("Vary", "x-locale")
		enc := r.Header.Get("Accept-Encoding")
		loc := r.Header.Get("X-Locale")
		if loc == "" && len(r.Header.Values("X-Locale")) == 0 {
			loc = "<missing>"
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(enc + "|" + loc))
	})

	store := NewMemoryStore(true, "sentinel:cache:", 100, 1024*1024, nil, time.Now)
	handler, _ := newTestProxyWithCache(t, upstream, MiddlewareOptions{
		KeyPrefix:    "sentinel:cache:",
		MaxTTL:       60 * time.Second,
		MaxBodyBytes: 1024 * 1024,
	}, store)

	// Variant 1: gzip + missing X-Locale
	req1 := httptest.NewRequest(http.MethodGet, "http://example.com/doc", nil)
	req1.Header.Set("Accept-Encoding", "gzip")
	rec1 := httptest.NewRecorder()
	handler.ServeHTTP(rec1, req1)
	if rec1.Body.String() != "gzip|<missing>" {
		t.Fatalf("unexpected body: %q", rec1.Body.String())
	}

	// Variant 2: br + en-US
	req2 := httptest.NewRequest(http.MethodGet, "http://example.com/doc", nil)
	req2.Header.Set("Accept-Encoding", "br")
	req2.Header.Set("X-Locale", "en-US")
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)
	if rec2.Header().Get(HeaderCacheStatus) != CacheStatusMISS || rec2.Body.String() != "br|en-US" {
		t.Fatalf("expected MISS with br|en-US, got %s %q", rec2.Header().Get(HeaderCacheStatus), rec2.Body.String())
	}

	// Variant 3: gzip + empty X-Locale (distinct from missing X-Locale!)
	req3 := httptest.NewRequest(http.MethodGet, "http://example.com/doc", nil)
	req3.Header.Set("Accept-Encoding", "gzip")
	req3.Header.Set("X-Locale", "")
	rec3 := httptest.NewRecorder()
	handler.ServeHTTP(rec3, req3)
	if rec3.Header().Get(HeaderCacheStatus) != CacheStatusMISS {
		t.Fatalf("expected MISS for empty header vs missing header, got %s", rec3.Header().Get(HeaderCacheStatus))
	}

	// Re-fetch Variant 1 -> HIT
	req1Again := httptest.NewRequest(http.MethodGet, "http://example.com/doc", nil)
	req1Again.Header.Set("Accept-Encoding", "gzip")
	rec1Again := httptest.NewRecorder()
	handler.ServeHTTP(rec1Again, req1Again)
	if rec1Again.Header().Get(HeaderCacheStatus) != CacheStatusHIT || rec1Again.Body.String() != "gzip|<missing>" {
		t.Fatalf("expected HIT with gzip|<missing>, got %s %q", rec1Again.Header().Get(HeaderCacheStatus), rec1Again.Body.String())
	}

	// Invalidate pattern covers all Vary variants
	purged, err := store.InvalidatePattern(context.Background(), "/doc*")
	if err != nil {
		t.Fatalf("InvalidatePattern error: %v", err)
	}
	if purged != 3 {
		t.Fatalf("expected 3 Vary variants purged, got %d", purged)
	}
}

func TestVaryStarNeverCached(t *testing.T) {
	var hits atomic.Int32
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Vary", "*")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("dynamic"))
	})

	store := NewMemoryStore(true, "sentinel:cache:", 100, 1024*1024, nil, time.Now)
	handler, _ := newTestProxyWithCache(t, upstream, MiddlewareOptions{
		KeyPrefix: "sentinel:cache:",
		MaxTTL:    60 * time.Second,
	}, store)

	for i := 0; i < 2; i++ {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.com/star", nil))
	}
	if hits.Load() != 2 {
		t.Fatalf("expected Vary: * to never cache (2 upstream hits), got %d", hits.Load())
	}
}

func TestExpirationAndFreshnessPrecedence(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }

	// s-maxage takes precedence over max-age, and configured MaxTTL caps origin TTL
	d1 := EvaluateResponseCacheability(200, http.Header{
		"Cache-Control": []string{"max-age=120, s-maxage=10"},
	}, 60*time.Second, now)
	if !d1.Cacheable || d1.TTL != 10*time.Second {
		t.Fatalf("expected TTL 10s (s-maxage), got %+v", d1)
	}

	// Configured MaxTTL caps larger origin TTL (never extends)
	d2 := EvaluateResponseCacheability(200, http.Header{
		"Cache-Control": []string{"max-age=300"},
	}, 60*time.Second, now)
	if !d2.Cacheable || d2.TTL != 60*time.Second {
		t.Fatalf("expected TTL capped at 60s, got %+v", d2)
	}

	// Expires header respected when Cache-Control lacks max-age
	d3 := EvaluateResponseCacheability(200, http.Header{
		"Expires": []string{now.Add(15 * time.Second).Format(http.TimeFormat)},
	}, 60*time.Second, now)
	if !d3.Cacheable || d3.TTL != 15*time.Second {
		t.Fatalf("expected TTL 15s from Expires, got %+v", d3)
	}

	// MemoryStore expiration with deterministic clock
	store := NewMemoryStore(true, "sentinel:cache:", 100, 1024*1024, nil, nowFn)
	rk := BuildRequestKey("sentinel:cache:", httptest.NewRequest(http.MethodGet, "http://example.com/ttl", nil))
	_ = store.Set(context.Background(), &Entry{
		BaseKey:    rk.BaseKey,
		LogicalURI: rk.LogicalURI,
		StatusCode: 200,
		Header:     http.Header{"Content-Type": []string{"text/plain"}},
		Body:       []byte("hello"),
	}, 10*time.Second)

	if _, ok, _ := store.Get(context.Background(), rk.BaseKey, http.Header{}); !ok {
		t.Fatalf("expected entry to be valid before expiration")
	}

	now = now.Add(11 * time.Second)
	if _, ok, _ := store.Get(context.Background(), rk.BaseKey, http.Header{}); ok {
		t.Fatalf("expected expired entry not to be served")
	}
}

func TestCacheBypassAndDirectives(t *testing.T) {
	var hits atomic.Int32
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/no-store":
			w.Header().Set("Cache-Control", "no-store")
		case "/private":
			w.Header().Set("Cache-Control", "private, max-age=60")
		case "/resp-no-cache":
			w.Header().Set("Cache-Control", "no-cache")
		case "/set-cookie":
			w.Header().Set("Set-Cookie", "sid=abc123; HttpOnly")
		case "/error":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("err"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok:" + r.URL.Path))
	})

	store := NewMemoryStore(true, "sentinel:cache:", 100, 1024*1024, nil, time.Now)
	handler, _ := newTestProxyWithCache(t, upstream, MiddlewareOptions{
		KeyPrefix: "sentinel:cache:",
		MaxTTL:    60 * time.Second,
	}, store)

	// Unsafe method POST bypasses
	recPost := httptest.NewRecorder()
	handler.ServeHTTP(recPost, httptest.NewRequest(http.MethodPost, "http://example.com/ok", strings.NewReader("x")))
	if recPost.Header().Get(HeaderCacheStatus) != CacheStatusBYPASS {
		t.Fatalf("expected POST BYPASS, got %s", recPost.Header().Get(HeaderCacheStatus))
	}

	// Authorization & Cookie requests bypass
	reqAuth := httptest.NewRequest(http.MethodGet, "http://example.com/ok", nil)
	reqAuth.Header.Set("Authorization", "Bearer tok")
	recAuth := httptest.NewRecorder()
	handler.ServeHTTP(recAuth, reqAuth)
	if recAuth.Header().Get(HeaderCacheStatus) != CacheStatusBYPASS {
		t.Fatalf("expected Authorization BYPASS, got %s", recAuth.Header().Get(HeaderCacheStatus))
	}

	reqCookie := httptest.NewRequest(http.MethodGet, "http://example.com/ok", nil)
	reqCookie.Header.Set("Cookie", "session=123")
	recCookie := httptest.NewRecorder()
	handler.ServeHTTP(recCookie, reqCookie)
	if recCookie.Header().Get(HeaderCacheStatus) != CacheStatusBYPASS {
		t.Fatalf("expected Cookie BYPASS, got %s", recCookie.Header().Get(HeaderCacheStatus))
	}

	// Request Cache-Control: no-store bypasses both reads & writes
	reqNoStore := httptest.NewRequest(http.MethodGet, "http://example.com/ok", nil)
	reqNoStore.Header.Set("Cache-Control", "no-store")
	recNoStore := httptest.NewRecorder()
	handler.ServeHTTP(recNoStore, reqNoStore)
	if recNoStore.Header().Get(HeaderCacheStatus) != CacheStatusBYPASS {
		t.Fatalf("expected request no-store BYPASS, got %s", recNoStore.Header().Get(HeaderCacheStatus))
	}

	// Response directives that must never be stored
	for _, p := range []string{"/no-store", "/private", "/resp-no-cache", "/set-cookie", "/error"} {
		for i := 0; i < 2; i++ {
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.com"+p, nil))
			if rec.Header().Get(HeaderCacheStatus) == CacheStatusHIT {
				t.Fatalf("path %s should never be a cache HIT", p)
			}
		}
	}

	// Populate /ok, then test request Cache-Control: no-cache does not serve cached entry
	recMiss := httptest.NewRecorder()
	handler.ServeHTTP(recMiss, httptest.NewRequest(http.MethodGet, "http://example.com/ok", nil))
	if recMiss.Header().Get(HeaderCacheStatus) != CacheStatusMISS {
		t.Fatalf("expected MISS, got %s", recMiss.Header().Get(HeaderCacheStatus))
	}

	reqNoCache := httptest.NewRequest(http.MethodGet, "http://example.com/ok", nil)
	reqNoCache.Header.Set("Cache-Control", "no-cache")
	recNoCache := httptest.NewRecorder()
	handler.ServeHTTP(recNoCache, reqNoCache)
	if recNoCache.Header().Get(HeaderCacheStatus) == CacheStatusHIT {
		t.Fatalf("expected request Cache-Control: no-cache not to serve HIT")
	}
}

func TestHeadUsesCachedGetWithoutPopulatingGet(t *testing.T) {
	var getHits atomic.Int32
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		getHits.Add(1)
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("X-Orig", "yes")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write([]byte("payload-body"))
		}
	})

	store := NewMemoryStore(true, "sentinel:cache:", 100, 1024*1024, nil, time.Now)
	handler, _ := newTestProxyWithCache(t, upstream, MiddlewareOptions{
		KeyPrefix: "sentinel:cache:",
		MaxTTL:    60 * time.Second,
	}, store)

	// HEAD miss does not populate GET cache
	recHeadMiss := httptest.NewRecorder()
	handler.ServeHTTP(recHeadMiss, httptest.NewRequest(http.MethodHead, "http://example.com/headtest", nil))
	if recHeadMiss.Header().Get(HeaderCacheStatus) != CacheStatusMISS {
		t.Fatalf("expected HEAD MISS, got %s", recHeadMiss.Header().Get(HeaderCacheStatus))
	}

	// GET miss populates cache
	recGet := httptest.NewRecorder()
	handler.ServeHTTP(recGet, httptest.NewRequest(http.MethodGet, "http://example.com/headtest", nil))
	if recGet.Header().Get(HeaderCacheStatus) != CacheStatusMISS || recGet.Body.String() != "payload-body" {
		t.Fatalf("expected GET MISS with body, got %s %q", recGet.Header().Get(HeaderCacheStatus), recGet.Body.String())
	}

	// HEAD hit serves cached GET headers/status with empty body
	recHeadHit := httptest.NewRecorder()
	handler.ServeHTTP(recHeadHit, httptest.NewRequest(http.MethodHead, "http://example.com/headtest", nil))
	if recHeadHit.Header().Get(HeaderCacheStatus) != CacheStatusHIT {
		t.Fatalf("expected HEAD HIT, got %s", recHeadHit.Header().Get(HeaderCacheStatus))
	}
	if recHeadHit.Header().Get("X-Orig") != "yes" {
		t.Fatalf("expected X-Orig header on HEAD hit, got %q", recHeadHit.Header().Get("X-Orig"))
	}
	if recHeadHit.Body.Len() != 0 {
		t.Fatalf("expected empty body for HEAD hit, got %d bytes", recHeadHit.Body.Len())
	}
	if getHits.Load() != 2 {
		t.Fatalf("expected 2 upstream hits total, got %d", getHits.Load())
	}
}

func TestOversizedStreamingBodyBypassesCacheAndDeliversCompletely(t *testing.T) {
	// 256 KB streamed in 8 chunks; cache limit is 64 KB
	totalBytes := 256 * 1024
	chunk := bytes.Repeat([]byte("A"), 32*1024)
	var hits atomic.Int32

	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		flusher, _ := w.(http.Flusher)
		for i := 0; i < 8; i++ {
			_, _ = w.Write(chunk)
			if flusher != nil {
				flusher.Flush()
			}
		}
	})

	store := NewMemoryStore(true, "sentinel:cache:", 100, 1024*1024, nil, time.Now)
	handler, _ := newTestProxyWithCache(t, upstream, MiddlewareOptions{
		KeyPrefix:    "sentinel:cache:",
		MaxTTL:       60 * time.Second,
		MaxBodyBytes: 64 * 1024, // smaller than 256 KB
	}, store)

	for i := 0; i < 2; i++ {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.com/large", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
		if rec.Body.Len() != totalBytes {
			t.Fatalf("expected full %d bytes delivered, got %d", totalBytes, rec.Body.Len())
		}
		if rec.Header().Get(HeaderCacheStatus) != CacheStatusMISS {
			t.Fatalf("expected MISS (not cached), got %s", rec.Header().Get(HeaderCacheStatus))
		}
	}
	if hits.Load() != 2 {
		t.Fatalf("expected oversized response not to be cached (2 upstream hits), got %d", hits.Load())
	}
}

func TestSingleflightStampedeAndWaiterCancellation(t *testing.T) {
	var upstreamHits atomic.Int32
	fetchStarted := make(chan struct{})
	releaseFetch := make(chan struct{})

	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		close(fetchStarted)
		<-releaseFetch
		if r.Context().Err() != nil {
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("coalesced-ok"))
	})

	store := NewMemoryStore(true, "sentinel:cache:", 100, 1024*1024, nil, time.Now)
	handler, _ := newTestProxyWithCache(t, upstream, MiddlewareOptions{
		KeyPrefix:    "sentinel:cache:",
		MaxTTL:       60 * time.Second,
		MaxBodyBytes: 1024 * 1024,
	}, store)

	// Launch leader
	var wg sync.WaitGroup
	wg.Add(1)
	leaderRec := httptest.NewRecorder()
	go func() {
		defer wg.Done()
		handler.ServeHTTP(leaderRec, httptest.NewRequest(http.MethodGet, "http://example.com/hot", nil))
	}()

	<-fetchStarted

	// Launch a waiter that cancels before leader finishes
	cancelCtx, cancelFn := context.WithCancel(context.Background())
	wg.Add(1)
	go func() {
		defer wg.Done()
		req := httptest.NewRequest(http.MethodGet, "http://example.com/hot", nil).WithContext(cancelCtx)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
	}()

	// Launch 5 normal waiters
	waiterRecs := make([]*httptest.ResponseRecorder, 5)
	for i := 0; i < 5; i++ {
		waiterRecs[i] = httptest.NewRecorder()
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			handler.ServeHTTP(waiterRecs[idx], httptest.NewRequest(http.MethodGet, "http://example.com/hot", nil))
		}(i)
	}

	// Give waiters a moment to enter singleflight, then cancel the cancellable waiter
	time.Sleep(30 * time.Millisecond)
	cancelFn()
	time.Sleep(20 * time.Millisecond)

	// Release leader's upstream response
	close(releaseFetch)
	wg.Wait()

	if upstreamHits.Load() != 1 {
		t.Fatalf("expected exactly 1 upstream fetch despite 7 concurrent requests, got %d", upstreamHits.Load())
	}
	if leaderRec.Body.String() != "coalesced-ok" {
		t.Fatalf("leader body mismatch: %q", leaderRec.Body.String())
	}
	for i, rec := range waiterRecs {
		if rec.Body.String() != "coalesced-ok" || rec.Header().Get(HeaderCacheStatus) != CacheStatusHIT {
			t.Fatalf("waiter %d expected HIT with coalesced-ok, got %s %q", i, rec.Header().Get(HeaderCacheStatus), rec.Body.String())
		}
	}
}

func TestClientCancellationDoesNotCacheIncompleteResponse(t *testing.T) {
	started := make(chan struct{})
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "100")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("partial"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		close(started)
		<-r.Context().Done()
	})

	store := NewMemoryStore(true, "sentinel:cache:", 100, 1024*1024, nil, time.Now)
	handler, _ := newTestProxyWithCache(t, upstream, MiddlewareOptions{
		KeyPrefix: "sentinel:cache:",
		MaxTTL:    60 * time.Second,
	}, store)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		req := httptest.NewRequest(http.MethodGet, "http://example.com/partial", nil).WithContext(ctx)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
	}()

	<-started
	cancel()
	<-done

	if _, ok, _ := store.Get(context.Background(), BuildRequestKey("sentinel:cache:", httptest.NewRequest(http.MethodGet, "http://example.com/partial", nil)).BaseKey, http.Header{}); ok {
		t.Fatalf("incomplete/canceled response must not be cached")
	}
}

func TestMemoryLRUEvictionAndImmutability(t *testing.T) {
	store := NewMemoryStore(true, "sentinel:cache:", 2, 1024*1024, nil, time.Now)

	e1 := &Entry{BaseKey: "k1", LogicalURI: "/1", StatusCode: 200, Header: http.Header{"X-A": []string{"1"}}, Body: []byte{0xff, 0x00, 0xfe}}
	e2 := &Entry{BaseKey: "k2", LogicalURI: "/2", StatusCode: 200, Header: http.Header{"X-A": []string{"2"}}, Body: []byte("two")}
	e3 := &Entry{BaseKey: "k3", LogicalURI: "/3", StatusCode: 200, Header: http.Header{"X-A": []string{"3"}}, Body: []byte("three")}

	_ = store.Set(context.Background(), e1, time.Minute)
	_ = store.Set(context.Background(), e2, time.Minute)
	// Touch k1 so k2 becomes LRU
	got1, ok, _ := store.Get(context.Background(), "k1", http.Header{})
	if !ok {
		t.Fatalf("expected k1 hit")
	}
	// Mutate returned entry; cached copy must remain immutable
	got1.Body[0] = 0x00
	got1.Header.Set("X-A", "mutated")

	// Adding k3 should evict k2
	_ = store.Set(context.Background(), e3, time.Minute)
	if _, ok, _ := store.Get(context.Background(), "k2", http.Header{}); ok {
		t.Fatalf("expected k2 to be evicted by LRU")
	}

	got1Again, ok, _ := store.Get(context.Background(), "k1", http.Header{})
	if !ok || !bytes.Equal(got1Again.Body, []byte{0xff, 0x00, 0xfe}) || got1Again.Header.Get("X-A") != "1" {
		t.Fatalf("cached entry mutated or missing: %+v", got1Again)
	}
	if store.Stats().Evictions != 1 {
		t.Fatalf("expected 1 eviction, got %d", store.Stats().Evictions)
	}
}

type failingStore struct {
	stats Stats
}

func (f *failingStore) Get(context.Context, string, http.Header) (*Entry, bool, error) {
	return nil, false, errors.New("redis down")
}
func (f *failingStore) Set(context.Context, *Entry, time.Duration) error {
	return errors.New("redis down")
}
func (f *failingStore) InvalidatePattern(context.Context, string) (int64, error) {
	return 0, errors.New("redis down")
}
func (f *failingStore) FlushAll(context.Context) error { return errors.New("redis down") }
func (f *failingStore) Stats() StatsSnapshot {
	return f.stats.Snapshot(true, "failing", "error", false, 0, 0)
}
func (f *failingStore) RecordHit(d time.Duration)  { f.stats.RecordHit(d) }
func (f *failingStore) RecordMiss(d time.Duration) { f.stats.RecordMiss(d) }
func (f *failingStore) RecordBypass()              { f.stats.RecordBypass() }
func (f *failingStore) RecordError()               { f.stats.RecordError() }
func (f *failingStore) IsActive() bool             { return true }
func (f *failingStore) Close() error               { return nil }

func TestStoreErrorsFailOpen(t *testing.T) {
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("origin-ok"))
	})
	fs := &failingStore{}
	handler, _ := newTestProxyWithCache(t, upstream, MiddlewareOptions{KeyPrefix: "sentinel:cache:", MaxTTL: time.Minute}, fs)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.com/failopen", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "origin-ok" {
		t.Fatalf("expected fail-open origin-ok, got %d %q", rec.Code, rec.Body.String())
	}
	if fs.Stats().Errors < 2 {
		t.Fatalf("expected errors recorded on Get and Set failure, got %d", fs.Stats().Errors)
	}
}

func TestTrailersPreservedThroughCacheMiddleware(t *testing.T) {
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Trailer", "X-Checksum")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("streamed"))
		w.Header().Set("X-Checksum", "abc123")
	})

	store := NewMemoryStore(true, "sentinel:cache:", 100, 1024*1024, nil, time.Now)
	handler, _ := newTestProxyWithCache(t, upstream, MiddlewareOptions{
		KeyPrefix: "sentinel:cache:",
		MaxTTL:    time.Minute,
	}, store)

	// Start real httptest server over the proxy+cache handler so HTTP/1.1 chunked trailers are serialized
	gw := httptest.NewServer(handler)
	defer gw.Close()

	resp, err := http.Get(gw.URL + "/trailers")
	if err != nil {
		t.Fatalf("GET failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if string(body) != "streamed" {
		t.Fatalf("expected body streamed, got %q", string(body))
	}
	if resp.Trailer.Get("X-Checksum") != "abc123" {
		t.Fatalf("expected trailer X-Checksum=abc123, got %q", resp.Trailer.Get("X-Checksum"))
	}
}

func TestCacheAdminHandlerEndpoints(t *testing.T) {
	store := NewMemoryStore(true, "sentinel:cache:", 100, 1024*1024, nil, time.Now)
	_ = store.Set(context.Background(), &Entry{
		BaseKey:    "k1",
		LogicalURI: "/users/1",
		StatusCode: 200,
		Body:       []byte("u1"),
	}, time.Minute)

	h := NewHandler(store, time.Now)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux, nil)

	// GET /api/cache/stats
	recStats := httptest.NewRecorder()
	mux.ServeHTTP(recStats, httptest.NewRequest(http.MethodGet, "/api/cache/stats", nil))
	if recStats.Code != http.StatusOK || !strings.Contains(recStats.Body.String(), `"entries":1`) {
		t.Fatalf("unexpected stats response: %d %s", recStats.Code, recStats.Body.String())
	}

	// DELETE /api/cache/invalidate missing pattern -> 400
	recBad := httptest.NewRecorder()
	mux.ServeHTTP(recBad, httptest.NewRequest(http.MethodDelete, "/api/cache/invalidate", nil))
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", recBad.Code)
	}

	// DELETE /api/cache/invalidate?pattern=/users* -> 200
	recInv := httptest.NewRecorder()
	mux.ServeHTTP(recInv, httptest.NewRequest(http.MethodDelete, "/api/cache/invalidate?pattern=/users*", nil))
	if recInv.Code != http.StatusOK || !strings.Contains(recInv.Body.String(), `"purgedCount":1`) {
		t.Fatalf("unexpected invalidate response: %d %s", recInv.Code, recInv.Body.String())
	}

	// DELETE /api/cache -> 200
	recFlush := httptest.NewRecorder()
	mux.ServeHTTP(recFlush, httptest.NewRequest(http.MethodDelete, "/api/cache", nil))
	if recFlush.Code != http.StatusOK {
		t.Fatalf("expected 200 on flush, got %d", recFlush.Code)
	}
}

func TestRedisCache_Integration(t *testing.T) {
	host := os.Getenv("REDIS_HOST")
	if host == "" || host == "offline" {
		t.Skip("Skipping live Redis cache integration test: REDIS_HOST not set or offline")
	}

	ds := NewDistributedStore(config.DefaultConfig().Cache, config.DefaultConfig().Redis, nil, time.Now)
	defer ds.Close()

	if !ds.IsRedisActive() {
		t.Skip("Skipping live Redis cache integration test: Redis server unreachable")
	}

	ctx := context.Background()
	_ = ds.FlushAll(ctx)

	req := httptest.NewRequest(http.MethodGet, "http://example.com/redis-it?x=1", nil)
	rk := BuildRequestKey("sentinel:cache:", req)

	err := ds.Set(ctx, &Entry{
		BaseKey:     rk.BaseKey,
		LogicalURI:  rk.LogicalURI,
		StatusCode:  200,
		Header:      http.Header{"Content-Type": []string{"text/plain"}},
		Body:        []byte("redis-payload"),
		VaryHeaders: []string{"Accept-Encoding"},
		VaryValues:  map[string][]string{"Accept-Encoding": {"gzip"}},
	}, 30*time.Second)
	if err != nil {
		t.Fatalf("Redis Set failed: %v", err)
	}

	got, hit, err := ds.Get(ctx, rk.BaseKey, http.Header{"Accept-Encoding": []string{"gzip"}})
	if err != nil || !hit || string(got.Body) != "redis-payload" {
		t.Fatalf("expected Redis HIT, got hit=%v err=%v", hit, err)
	}

	purged, err := ds.InvalidatePattern(ctx, "/redis-it*")
	if err != nil || purged == 0 {
		t.Fatalf("expected Redis InvalidatePattern to purge key, got purged=%d err=%v", purged, err)
	}
}

package cache

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/config"
)

func TestAudit_SingleflightLeaderCancellationDoesNotCancelWaiters(t *testing.T) {
	var upstreamHits atomic.Int32
	leaderStarted := make(chan struct{})
	releaseLeader := make(chan struct{})

	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := upstreamHits.Add(1)
		if n == 1 {
			close(leaderStarted)
			<-releaseLeader
			if r.Context().Err() != nil {
				return
			}
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(fmt.Sprintf("ok-%d", n)))
	})

	store := NewMemoryStore(true, "sentinel:cache:", 100, 1024*1024, nil, time.Now)
	handler, _ := newTestProxyWithCache(t, upstream, MiddlewareOptions{
		KeyPrefix: "sentinel:cache:",
		MaxTTL:    time.Minute,
	}, store)

	leaderCtx, cancelLeader := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		req := httptest.NewRequest(http.MethodGet, "http://example.com/sf-cancel", nil).WithContext(leaderCtx)
		handler.ServeHTTP(httptest.NewRecorder(), req)
	}()

	<-leaderStarted

	waiterRec := httptest.NewRecorder()
	wg.Add(1)
	go func() {
		defer wg.Done()
		req := httptest.NewRequest(http.MethodGet, "http://example.com/sf-cancel", nil)
		handler.ServeHTTP(waiterRec, req)
	}()

	time.Sleep(25 * time.Millisecond)
	cancelLeader()
	close(releaseLeader)
	wg.Wait()

	// Waiter must not inherit leader's cancellation; it must fall through to upstream and succeed.
	if waiterRec.Code != http.StatusOK || waiterRec.Body.String() != "ok-2" {
		t.Fatalf("expected waiter to succeed via fallback fetch with ok-2, got %d %q", waiterRec.Code, waiterRec.Body.String())
	}
}

func TestAudit_SingleflightWaiterLimitAndCleanup(t *testing.T) {
	sf := newSingleflightGroup(2) // max 2 waiters

	_, isLeader, finish, err := sf.acquire(context.Background(), "k")
	if !isLeader || err != nil {
		t.Fatalf("expected first caller to be leader, got isLeader=%v err=%v", isLeader, err)
	}

	var wg sync.WaitGroup
	waiterStarted := make(chan struct{}, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			waiterStarted <- struct{}{}
			e, ldr, _, werr := sf.acquire(context.Background(), "k")
			if ldr || werr != nil || e == nil || string(e.Body) != "done" {
				t.Errorf("unexpected waiter result: e=%v ldr=%v err=%v", e, ldr, werr)
			}
		}()
	}
	<-waiterStarted
	<-waiterStarted
	time.Sleep(20 * time.Millisecond)

	// 3rd waiter must be rejected immediately with errTooManyWaiters
	_, _, _, limitErr := sf.acquire(context.Background(), "k")
	if limitErr != errTooManyWaiters {
		t.Fatalf("expected errTooManyWaiters, got %v", limitErr)
	}

	finish(&Entry{BaseKey: "k", StatusCode: 200, Body: []byte("done")}, nil)
	wg.Wait()

	// After completion, calls map must be clean so a new leader can start
	_, isLeader2, finish2, err2 := sf.acquire(context.Background(), "k")
	if !isLeader2 || err2 != nil {
		t.Fatalf("expected new leader after completion, got isLeader=%v err=%v", isLeader2, err2)
	}
	finish2(nil, nil)
}

func TestAudit_SingleflightPanicCleansUpWaiters(t *testing.T) {
	store := NewMemoryStore(true, "sentinel:cache:", 100, 1024*1024, nil, time.Now)
	started := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32

	mw := Middleware(store, MiddlewareOptions{KeyPrefix: "sentinel:cache:", MaxTTL: time.Minute})(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if calls.Add(1) == 1 {
				close(started)
				<-release
				panic("simulated upstream panic")
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("recovered"))
		}),
	)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer func() { _ = recover() }()
		mw.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "http://example.com/panic", nil))
	}()

	<-started
	waiterRec := httptest.NewRecorder()
	wg.Add(1)
	go func() {
		defer wg.Done()
		mw.ServeHTTP(waiterRec, httptest.NewRequest(http.MethodGet, "http://example.com/panic", nil))
	}()

	time.Sleep(20 * time.Millisecond)
	close(release)
	wg.Wait()

	if waiterRec.Code != http.StatusOK || waiterRec.Body.String() != "recovered" {
		t.Fatalf("expected waiter to unblock after leader panic and fetch recovered, got %d %q", waiterRec.Code, waiterRec.Body.String())
	}
}

func TestAudit_VaryConcurrentWritesAndMaxVariants(t *testing.T) {
	store := NewMemoryStore(true, "sentinel:cache:", 1000, 10*1024*1024, nil, time.Now)
	var wg sync.WaitGroup
	for i := 0; i < 25; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			lang := fmt.Sprintf("lang-%d", idx)
			_ = store.Set(context.Background(), &Entry{
				BaseKey:     "vary-key",
				LogicalURI:  "/vary",
				StatusCode:  200,
				Header:      http.Header{"Vary": []string{"Accept-Language"}},
				Body:        []byte(lang),
				VaryHeaders: []string{"Accept-Language"},
				VaryValues:  map[string][]string{"Accept-Language": {lang}},
			}, time.Minute)
		}(i)
	}
	wg.Wait()

	snap := store.Stats()
	if snap.Entries != MaxVariantsPerKey {
		t.Fatalf("expected exactly MaxVariantsPerKey (%d) entries, got %d", MaxVariantsPerKey, snap.Entries)
	}
	if snap.Evictions != int64(25-MaxVariantsPerKey) {
		t.Fatalf("expected %d variant evictions, got %d", 25-MaxVariantsPerKey, snap.Evictions)
	}
}

func TestAudit_CacheControlEdgeCases(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

	// Case-insensitive, multiple Cache-Control headers, quoted values
	d1 := EvaluateResponseCacheability(200, http.Header{
		"Cache-Control": []string{`Public`, `MAX-AGE="120", S-MaxAge="20"`},
	}, 60*time.Second, now)
	if !d1.Cacheable || d1.TTL != 20*time.Second {
		t.Fatalf("expected cacheable with 20s s-maxage, got %+v", d1)
	}

	// Quoted no-cache="Set-Cookie" must not be stored
	d2 := EvaluateResponseCacheability(200, http.Header{
		"Cache-Control": []string{`no-cache="Set-Cookie", max-age=60`},
	}, 60*time.Second, now)
	if d2.Cacheable {
		t.Fatalf("expected no-cache=\"Set-Cookie\" not to be cacheable")
	}

	// Negative max-age and past Expires must not be cached
	d3 := EvaluateResponseCacheability(200, http.Header{
		"Cache-Control": []string{"max-age=-5"},
	}, 60*time.Second, now)
	if d3.Cacheable {
		t.Fatalf("expected negative max-age not to be cacheable")
	}

	d4 := EvaluateResponseCacheability(200, http.Header{
		"Expires": []string{now.Add(-time.Minute).Format(http.TimeFormat)},
	}, 60*time.Second, now)
	if d4.Cacheable {
		t.Fatalf("expected past Expires not to be cacheable")
	}

	// Invalid Expires must not be cached
	d5 := EvaluateResponseCacheability(200, http.Header{
		"Expires": []string{"not-a-date"},
	}, 60*time.Second, now)
	if d5.Cacheable {
		t.Fatalf("expected invalid Expires not to be cacheable")
	}
}

func TestAudit_ChunkedUpstreamCopyErrorNeverCached(t *testing.T) {
	var hits atomic.Int32
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		if n == 1 {
			// Simulate abrupt TCP connection drop mid-chunked response (no Content-Length)
			hj, ok := w.(http.Hijacker)
			if !ok {
				t.Fatal("ResponseWriter does not support Hijacker")
			}
			conn, rw, err := hj.Hijack()
			if err != nil {
				t.Fatalf("Hijack failed: %v", err)
			}
			// Send valid chunked 200 headers and one chunk, then close without terminating 0\r\n\r\n chunk!
			_, _ = rw.WriteString("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\n\r\n7\r\npartial\r\n")
			_ = rw.Flush()
			_ = conn.Close()
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("complete-response"))
	})

	store := NewMemoryStore(true, "sentinel:cache:", 100, 1024*1024, nil, time.Now)
	handler, pool := newTestProxyWithCache(t, upstream, MiddlewareOptions{
		KeyPrefix:    "sentinel:cache:",
		MaxTTL:       time.Minute,
		MaxBodyBytes: 1024 * 1024,
	}, store)

	// First request sees mid-stream TCP drop -> must NOT cache "partial"
	rec1 := httptest.NewRecorder()
	handler.ServeHTTP(rec1, httptest.NewRequest(http.MethodGet, "http://example.com/chunked-err", nil))

	if store.Stats().Entries != 0 {
		t.Fatalf("expected 0 cached entries after mid-stream chunked copy error, got %d", store.Stats().Entries)
	}

	// Second request must reach upstream and get "complete-response"
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "http://example.com/chunked-err", nil))
	if rec2.Body.String() != "complete-response" {
		t.Fatalf("expected complete-response on second request, got %q", rec2.Body.String())
	}
	if hits.Load() != 2 {
		t.Fatalf("expected 2 upstream hits, got %d", hits.Load())
	}
	for _, b := range pool.Backends() {
		if b.ActiveConnections() != 0 {
			t.Fatalf("expected 0 active connections, got %d", b.ActiveConnections())
		}
	}
}

func TestAudit_MemoryAccountingConcurrentAndLifecycle(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	nowFn := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}

	// Budget allows ~2 small entries
	store := NewMemoryStore(true, "sentinel:cache:", 10, 500, nil, nowFn)

	e1 := &Entry{BaseKey: "k1", LogicalURI: "/1", StatusCode: 200, Body: make([]byte, 100)}
	_ = store.Set(context.Background(), e1, 10*time.Second)
	size1 := store.Stats().MemoryBytes

	// Replacing k1 with smaller body must subtract old size and add new size
	e1Small := &Entry{BaseKey: "k1", LogicalURI: "/1", StatusCode: 200, Body: make([]byte, 20)}
	_ = store.Set(context.Background(), e1Small, 10*time.Second)
	sizeSmall := store.Stats().MemoryBytes
	if sizeSmall != size1-80 {
		t.Fatalf("expected MemoryBytes %d after replacement, got %d", size1-80, sizeSmall)
	}

	// Expiration must subtract memory & entries
	mu.Lock()
	now = now.Add(15 * time.Second)
	mu.Unlock()
	_, ok, _ := store.Get(context.Background(), "k1", http.Header{})
	if ok {
		t.Fatalf("expected k1 expired")
	}
	if store.Stats().Entries != 0 || store.Stats().MemoryBytes != 0 {
		t.Fatalf("expected 0 entries and 0 bytes after expiration, got %+v", store.Stats())
	}

	// Concurrent Set/Get/Invalidate under tight bounds
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				k := fmt.Sprintf("k-%d-%d", id, i%10)
				_ = store.Set(context.Background(), &Entry{
					BaseKey:    k,
					LogicalURI: "/" + k,
					StatusCode: 200,
					Body:       make([]byte, 64),
				}, time.Minute)
				_, _, _ = store.Get(context.Background(), k, http.Header{})
				if i%15 == 0 {
					_, _ = store.InvalidatePattern(context.Background(), "/k-0*")
				}
			}
		}(g)
	}
	wg.Wait()

	snap := store.Stats()
	if snap.Entries > 10 || snap.MemoryBytes > 500 || snap.MemoryBytes < 0 {
		t.Fatalf("bounds violated after concurrent workload: %+v", snap)
	}

	_ = store.FlushAll(context.Background())
	if store.Stats().Entries != 0 || store.Stats().MemoryBytes != 0 {
		t.Fatalf("expected 0 entries and 0 bytes after FlushAll, got %+v", store.Stats())
	}
}

func TestAudit_RedisFallbackReportsNonDistributed(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Redis.Host = "offline"
	ds := NewDistributedStore(cfg.Cache, cfg.Redis, nil, time.Now)
	defer ds.Close()

	snap := ds.Stats()
	if snap.Distributed {
		t.Fatalf("expected Distributed=false when Redis is offline")
	}
	if snap.Mode != "memory" {
		t.Fatalf("expected Mode=memory when REDIS_HOST=offline, got %q", snap.Mode)
	}
}

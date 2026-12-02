package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/backend"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/idempotency"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/resilience"
)

type failingIdempStore struct {
	idempotency.Store
}

func (f *failingIdempStore) Acquire(ctx context.Context, scopedKey, fingerprint, ownerToken string, leaseTTL, recordTTL time.Duration) (idempotency.AcquireResult, error) {
	return idempotency.AcquireResult{}, errors.New("redis connection refused")
}

func newIdempotencyProxySetup(t *testing.T, urls []string, supportBackend []bool, idempCfg idempotency.Config, store idempotency.Store) (*Handler, *backend.Pool, *resilience.Manager) {
	t.Helper()
	h, pool, rm := newRetryTestHandler(t, urls, fastRetryConfig())
	for i, b := range pool.Backends() {
		if i < len(supportBackend) && supportBackend[i] {
			b.SetIdempotencySupported(true)
		}
	}
	mgr := idempotency.NewManager(idempCfg, store, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	h.SetIdempotencyManager(mgr)
	return h, pool, rm
}

func TestIdempotencyProxy_PostWithKeyRetriesAndReplays(t *testing.T) {
	var b1Hits, b2Executions atomic.Int32
	var b1Key, b2Key string
	var mu sync.Mutex

	// Backend 1 fails with 503 on POST
	s1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b1Hits.Add(1)
		mu.Lock()
		b1Key = r.Header.Get("Idempotency-Key")
		mu.Unlock()
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer s1.Close()

	// Backend 2 succeeds and returns hop-by-hop + business headers
	s2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b2Executions.Add(1)
		mu.Lock()
		b2Key = r.Header.Get("Idempotency-Key")
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Payment-Ref", "pay_999")
		w.Header().Set("Connection", "X-Hop-Secret")
		w.Header().Set("X-Hop-Secret", "should-not-replay")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"status":"charged"}`))
	}))
	defer s2.Close()

	store := idempotency.NewMemoryStore(100, time.Now)
	cfg := idempotency.DefaultConfig()
	h, pool, _ := newIdempotencyProxySetup(t, []string{s1.URL, s2.URL}, []bool{true, true}, cfg, store)

	// 1. Initial POST retries s1 -> s2 and succeeds
	req1 := httptest.NewRequest(http.MethodPost, "http://gateway.local/api/payments", strings.NewReader(`{"amount":5000}`))
	req1.Header.Set("Content-Type", "application/json")
	req1.Header.Set("Idempotency-Key", "key-pay-1")
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, req1)

	if rec1.Code != http.StatusCreated || rec1.Body.String() != `{"status":"charged"}` {
		t.Fatalf("expected 201 charged, got %d %q", rec1.Code, rec1.Body.String())
	}
	if b1Hits.Load() != 1 || b2Executions.Load() != 1 {
		t.Fatalf("expected 1 hit on s1 and 1 execution on s2, got s1=%d s2=%d", b1Hits.Load(), b2Executions.Load())
	}
	mu.Lock()
	if b1Key != "key-pay-1" || b2Key != "key-pay-1" {
		t.Fatalf("expected Idempotency-Key preserved on all attempts, got b1=%q b2=%q", b1Key, b2Key)
	}
	mu.Unlock()

	// 2. Duplicate POST with same key & body replays without hitting any backend
	req2 := httptest.NewRequest(http.MethodPost, "http://gateway.local/api/payments", strings.NewReader(`{"amount":5000}`))
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set("Idempotency-Key", "key-pay-1")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)

	if rec2.Code != http.StatusCreated || rec2.Body.String() != `{"status":"charged"}` {
		t.Fatalf("expected replayed 201, got %d %q", rec2.Code, rec2.Body.String())
	}
	if rec2.Header().Get("X-Idempotency-Replay") != "true" {
		t.Fatalf("expected X-Idempotency-Replay: true")
	}
	if rec2.Header().Get("X-Hop-Secret") != "" {
		t.Fatalf("hop-by-hop header must not be replayed")
	}
	if b1Hits.Load() != 1 || b2Executions.Load() != 1 {
		t.Fatalf("replay must not hit backends again, got s1=%d s2=%d", b1Hits.Load(), b2Executions.Load())
	}

	// 3. Same key with changed body returns 409 Conflict
	req3 := httptest.NewRequest(http.MethodPost, "http://gateway.local/api/payments", strings.NewReader(`{"amount":9999}`))
	req3.Header.Set("Content-Type", "application/json")
	req3.Header.Set("Idempotency-Key", "key-pay-1")
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict for changed body, got %d", rec3.Code)
	}

	for _, b := range pool.Backends() {
		if b.ActiveConnections() != 0 {
			t.Fatalf("leaked active connections on %s: %d", b.ID(), b.ActiveConnections())
		}
	}
}

func TestIdempotencyProxy_WithoutKeyOrWithoutBackendSupportNotRetried(t *testing.T) {
	var s1Hits, s2Hits atomic.Int32
	s1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s1Hits.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer s1.Close()
	s2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s2Hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer s2.Close()

	store := idempotency.NewMemoryStore(100, time.Now)
	cfg := idempotency.DefaultConfig()

	// Case A: POST without Idempotency-Key -> NOT retried
	h, _, _ := newIdempotencyProxySetup(t, []string{s1.URL, s2.URL}, []bool{true, true}, cfg, store)
	reqNoKey := httptest.NewRequest(http.MethodPost, "http://gateway.local/api/payments", strings.NewReader(`{"x":1}`))
	recNoKey := httptest.NewRecorder()
	h.ServeHTTP(recNoKey, reqNoKey)
	if s1Hits.Load() != 1 || s2Hits.Load() != 0 {
		t.Fatalf("POST without key must not retry, s1=%d s2=%d", s1Hits.Load(), s2Hits.Load())
	}

	// Case B: POST with key, but backend & route NOT opted-in -> NOT retried
	s1Hits.Store(0)
	s2Hits.Store(0)
	hNoSupport, _, _ := newIdempotencyProxySetup(t, []string{s1.URL, s2.URL}, []bool{false, false}, cfg, store)
	reqNoSup := httptest.NewRequest(http.MethodPost, "http://gateway.local/api/payments", strings.NewReader(`{"x":2}`))
	reqNoSup.Header.Set("Idempotency-Key", "no-support-key")
	recNoSup := httptest.NewRecorder()
	hNoSupport.ServeHTTP(recNoSup, reqNoSup)
	if s1Hits.Load() != 1 || s2Hits.Load() != 0 {
		t.Fatalf("POST without backend/route support must not retry, s1=%d s2=%d", s1Hits.Load(), s2Hits.Load())
	}

	// Case C: PUT/PATCH/DELETE follow explicit route policy
	s1Hits.Store(0)
	s2Hits.Store(0)
	routeCfg := cfg
	routeCfg.SupportedRoutes = []string{"/api/orders"}
	hRoute, _, _ := newIdempotencyProxySetup(t, []string{s1.URL, s2.URL}, []bool{false, false}, routeCfg, store)
	for _, method := range []string{http.MethodPut, http.MethodPatch, http.MethodDelete} {
		req := httptest.NewRequest(method, "http://gateway.local/api/orders/42", strings.NewReader(`{"op":"update"}`))
		req.Header.Set("Idempotency-Key", "route-key-"+method)
		rec := httptest.NewRecorder()
		hRoute.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s on opted-in route expected 200 after retry, got %d", method, rec.Code)
		}
	}
}

func TestIdempotencyProxy_FailClosedOnStoreOutage(t *testing.T) {
	var hits atomic.Int32
	s1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer s1.Close()

	cfg := idempotency.DefaultConfig()
	cfg.FailClosed = true
	h, _, _ := newIdempotencyProxySetup(t, []string{s1.URL}, []bool{true}, cfg, &failingIdempStore{})

	// POST with Idempotency-Key fails closed with 503 without hitting backend
	reqPost := httptest.NewRequest(http.MethodPost, "http://gateway.local/api/payments", strings.NewReader(`{"amt":10}`))
	reqPost.Header.Set("Idempotency-Key", "outage-key")
	recPost := httptest.NewRecorder()
	h.ServeHTTP(recPost, reqPost)
	if recPost.Code != http.StatusServiceUnavailable || hits.Load() != 0 {
		t.Fatalf("expected 503 fail-closed and 0 backend hits, got %d hits=%d", recPost.Code, hits.Load())
	}

	// Normal GET unaffected by idempotency store outage
	reqGet := httptest.NewRequest(http.MethodGet, "http://gateway.local/items", nil)
	recGet := httptest.NewRecorder()
	h.ServeHTTP(recGet, reqGet)
	if recGet.Code != http.StatusOK || hits.Load() != 1 {
		t.Fatalf("normal GET must succeed during idempotency store outage, got %d hits=%d", recGet.Code, hits.Load())
	}
}

func TestIdempotencyProxy_AmbiguousCrashAfterCommitDeduplicated(t *testing.T) {
	// Shared downstream idempotency ledger simulating cooperating backends A and B
	var mu sync.Mutex
	ledger := make(map[string]struct {
		fp     string
		status int
		body   []byte
	})
	var businessExecutions atomic.Int32

	handlePayment := func(dropAfterCommit bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			key := r.Header.Get("Idempotency-Key")
			body, _ := io.ReadAll(r.Body)
			fp := string(body)

			mu.Lock()
			existing, ok := ledger[key]
			if ok {
				mu.Unlock()
				if existing.fp != fp {
					w.WriteHeader(http.StatusConflict)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(existing.status)
				_, _ = w.Write(existing.body)
				return
			}
			// Atomic business execution + ledger commit
			businessExecutions.Add(1)
			respBody, _ := json.Marshal(map[string]any{"txId": "tx-1", "executions": businessExecutions.Load()})
			ledger[key] = struct {
				fp     string
				status int
				body   []byte
			}{fp: fp, status: http.StatusCreated, body: respBody}
			mu.Unlock()

			if dropAfterCommit {
				if hj, ok := w.(http.Hijacker); ok {
					conn, _, err := hj.Hijack()
					if err == nil {
						_ = conn.Close() // Simulate crash before sending HTTP response!
						return
					}
				}
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write(respBody)
		}
	}

	backendA := httptest.NewServer(handlePayment(true))
	defer backendA.Close()
	backendB := httptest.NewServer(handlePayment(false))
	defer backendB.Close()

	store := idempotency.NewMemoryStore(100, time.Now)
	cfg := idempotency.DefaultConfig()
	h, _, _ := newIdempotencyProxySetup(t, []string{backendA.URL, backendB.URL}, []bool{true, true}, cfg, store)

	req := httptest.NewRequest(http.MethodPost, "http://gateway.local/api/payments", strings.NewReader(`{"amount":5000}`))
	req.Header.Set("Idempotency-Key", "ambiguous-crash-key")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 Created after failover from crashed Backend A to Backend B, got %d", rec.Code)
	}
	if businessExecutions.Load() != 1 {
		t.Fatalf("expected exactly 1 business operation execution across failover, got %d", businessExecutions.Load())
	}
}

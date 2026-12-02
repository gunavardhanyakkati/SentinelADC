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
	"github.com/gunavardhanyakkati/sentinel-adc/internal/resilience"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/routing"
)

func newRetryTestHandler(t *testing.T, urls []string, cfg Config) (*Handler, *backend.Pool, *resilience.Manager) {
	t.Helper()
	pool, err := backend.NewPoolFromURLs(urls)
	if err != nil {
		t.Fatalf("NewPoolFromURLs: %v", err)
	}
	engine, err := routing.NewEngine(pool, routing.AlgorithmRoundRobin, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	rm := resilience.NewManager(pool, resilience.Config{
		Enabled:           true,
		FailureThreshold:  5,
		Cooldown:          15 * time.Second,
		HalfOpenMaxProbes: 1,
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	tp := NewTransportPool(cfg)
	t.Cleanup(func() { _ = tp.Close() })
	h := NewHandler(engine, tp, slog.New(slog.NewTextHandler(io.Discard, nil)), cfg, rm)
	return h, pool, rm
}

func fastRetryConfig() Config {
	cfg := DefaultConfig()
	cfg.RetryEnabled = true
	cfg.MaxRetries = 2
	cfg.RetryBaseDelay = 1 * time.Millisecond
	cfg.RetryMaxDelay = 5 * time.Millisecond
	cfg.RetryJitterFn = func(max time.Duration) time.Duration { return 0 }
	return cfg
}

func TestRetry_IdempotentMethodsAndNonIdempotentExclusion(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodOptions} {
		t.Run("retries_"+method, func(t *testing.T) {
			var deadHits atomic.Int32
			dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				deadHits.Add(1)
			}))
			deadURL := dead.URL
			dead.Close() // Force connection refused

			var healthyHits atomic.Int32
			healthy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				healthyHits.Add(1)
				w.WriteHeader(http.StatusOK)
				if r.Method != http.MethodHead {
					_, _ = w.Write([]byte("ok"))
				}
			}))
			defer healthy.Close()

			h, pool, _ := newRetryTestHandler(t, []string{deadURL, healthy.URL}, fastRetryConfig())

			req := httptest.NewRequest(method, "http://gateway.local/test", nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("%s expected 200 after retry, got %d", method, rec.Code)
			}
			if healthyHits.Load() != 1 {
				t.Fatalf("%s expected 1 hit on healthy backend, got %d", method, healthyHits.Load())
			}
			for _, b := range pool.Backends() {
				if b.ActiveConnections() != 0 {
					t.Fatalf("backend %s leaked active connections: %d", b.ID(), b.ActiveConnections())
				}
			}
		})
	}

	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		t.Run("no_retry_"+method, func(t *testing.T) {
			dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
			deadURL := dead.URL
			dead.Close()

			var healthyHits atomic.Int32
			healthy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				healthyHits.Add(1)
				w.WriteHeader(http.StatusOK)
			}))
			defer healthy.Close()

			h, _, _ := newRetryTestHandler(t, []string{deadURL, healthy.URL}, fastRetryConfig())

			req := httptest.NewRequest(method, "http://gateway.local/submit", strings.NewReader(`{"x":1}`))
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if rec.Code != http.StatusBadGateway {
				t.Fatalf("%s expected 502 without retry, got %d", method, rec.Code)
			}
			if healthyHits.Load() != 0 {
				t.Fatalf("%s must not retry on second backend, got %d hits", method, healthyHits.Load())
			}
		})
	}
}

func TestRetry_Retryable5xxAndNonRetryable4xx(t *testing.T) {
	for _, status := range []int{http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout} {
		t.Run("retries_on_"+http.StatusText(status), func(t *testing.T) {
			var mu sync.Mutex
			var seen []string

			s1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				seen = append(seen, "s1")
				mu.Unlock()
				w.WriteHeader(status)
				_, _ = w.Write([]byte("transient failure"))
			}))
			defer s1.Close()

			s2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				seen = append(seen, "s2")
				mu.Unlock()
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("recovered"))
			}))
			defer s2.Close()

			h, pool, rm := newRetryTestHandler(t, []string{s1.URL, s2.URL}, fastRetryConfig())
			req := httptest.NewRequest(http.MethodGet, "http://gateway.local/data", nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK || rec.Body.String() != "recovered" {
				t.Fatalf("expected 200 recovered, got %d %q", rec.Code, rec.Body.String())
			}

			mu.Lock()
			gotSeen := append([]string(nil), seen...)
			mu.Unlock()
			if len(gotSeen) != 2 || gotSeen[0] != "s1" || gotSeen[1] != "s2" {
				t.Fatalf("expected failed backend exclusion [s1, s2], got %v", gotSeen)
			}

			// Circuit breaker accounting: s1 failed once, s2 succeeded
			b1, _ := pool.Get("backend-1")
			b2, _ := pool.Get("backend-2")
			snap1, err1 := rm.GetBreakerState(b1.ID())
			snap2, err2 := rm.GetBreakerState(b2.ID())
			if err1 != nil || err2 != nil {
				t.Fatalf("GetBreakerState errors: %v, %v", err1, err2)
			}
			if snap1.ConsecutiveFailures != 1 {
				t.Fatalf("expected backend-1 consecutiveFailures=1, got %d", snap1.ConsecutiveFailures)
			}
			if snap2.ConsecutiveFailures != 0 {
				t.Fatalf("expected backend-2 consecutiveFailures=0, got %d", snap2.ConsecutiveFailures)
			}
		})
	}

	for _, status := range []int{http.StatusBadRequest, http.StatusNotFound, http.StatusTooManyRequests} {
		t.Run("does_not_retry_4xx", func(t *testing.T) {
			var s1Hits, s2Hits atomic.Int32
			s1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				s1Hits.Add(1)
				w.WriteHeader(status)
			}))
			defer s1.Close()
			s2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				s2Hits.Add(1)
				w.WriteHeader(http.StatusOK)
			}))
			defer s2.Close()

			h, _, _ := newRetryTestHandler(t, []string{s1.URL, s2.URL}, fastRetryConfig())
			req := httptest.NewRequest(http.MethodGet, "http://gateway.local/4xx", nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if rec.Code != status {
				t.Fatalf("expected %d without retry, got %d", status, rec.Code)
			}
			if s1Hits.Load() != 1 || s2Hits.Load() != 0 {
				t.Fatalf("expected no retry on 4xx, s1=%d s2=%d", s1Hits.Load(), s2Hits.Load())
			}
		})
	}
}

func TestRetry_MaxRetriesExhaustedAndDisabled(t *testing.T) {
	var hits [4]atomic.Int32
	servers := make([]*httptest.Server, 4)
	urls := make([]string, 4)
	for i := 0; i < 4; i++ {
		idx := i
		servers[i] = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits[idx].Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("down"))
		}))
		defer servers[i].Close()
		urls[i] = servers[i].URL
	}

	h, pool, _ := newRetryTestHandler(t, urls, fastRetryConfig())
	req := httptest.NewRequest(http.MethodGet, "http://gateway.local/all-down", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	// MaxRetries=2 => 3 total attempts across 3 distinct backends (backend-4 untouched)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected final 503 when all attempts return 503, got %d", rec.Code)
	}
	totalHits := hits[0].Load() + hits[1].Load() + hits[2].Load() + hits[3].Load()
	if totalHits != 3 {
		t.Fatalf("expected exactly 3 total attempts (1 + MaxRetries=2), got %d", totalHits)
	}
	if hits[3].Load() != 0 {
		t.Fatalf("expected 4th backend not to be hit after MaxRetries=2, got %d", hits[3].Load())
	}
	for _, b := range pool.Backends() {
		if b.ActiveConnections() != 0 {
			t.Fatalf("leaked active connections on %s: %d", b.ID(), b.ActiveConnections())
		}
	}

	// Verify RetryEnabled=false performs only 1 attempt
	disabledCfg := fastRetryConfig()
	disabledCfg.RetryEnabled = false
	hDisabled, _, _ := newRetryTestHandler(t, urls[:2], disabledCfg)
	hits[0].Store(0)
	hits[1].Store(0)
	req2 := httptest.NewRequest(http.MethodGet, "http://gateway.local/no-retry", nil)
	rec2 := httptest.NewRecorder()
	hDisabled.ServeHTTP(rec2, req2)
	if hits[0].Load()+hits[1].Load() != 1 {
		t.Fatalf("expected 1 attempt when RetryEnabled=false, got %d", hits[0].Load()+hits[1].Load())
	}
}

func TestRetry_AllTransportFailuresReturns502(t *testing.T) {
	dead1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	u1 := dead1.URL
	dead1.Close()

	dead2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	u2 := dead2.URL
	dead2.Close()

	h, _, _ := newRetryTestHandler(t, []string{u1, u2}, fastRetryConfig())
	req := httptest.NewRequest(http.MethodGet, "http://gateway.local/fail", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 when all transport attempts fail, got %d", rec.Code)
	}
	var errResp ProxyErrorResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil {
		t.Fatalf("expected valid ProxyErrorResponse JSON, got %v", err)
	}
	if errResp.Error.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected error.statusCode=502, got %d", errResp.Error.StatusCode)
	}
}

func TestRetry_ClientCancellationStopsRetry(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())

	var s1Hits, s2Hits atomic.Int32
	s1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s1Hits.Add(1)
		cancel() // Cancel client context during first attempt
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer s1.Close()

	s2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s2Hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer s2.Close()

	cfg := fastRetryConfig()
	cfg.RetryBaseDelay = 20 * time.Millisecond
	cfg.RetryMaxDelay = 100 * time.Millisecond
	h, pool, _ := newRetryTestHandler(t, []string{s1.URL, s2.URL}, cfg)

	req := httptest.NewRequest(http.MethodGet, "http://gateway.local/cancel", nil).WithContext(ctx)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if s2Hits.Load() != 0 {
		t.Fatalf("expected no retry after client cancellation, s2Hits=%d", s2Hits.Load())
	}
	for _, b := range pool.Backends() {
		if b.ActiveConnections() != 0 {
			t.Fatalf("leaked active connections after cancel on %s: %d", b.ID(), b.ActiveConnections())
		}
	}
}

func TestRetry_NoRetryAfterHeadersCommitted(t *testing.T) {
	var s1Hits, s2Hits atomic.Int32
	s1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s1Hits.Add(1)
		w.Header().Set("Content-Length", "100")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("partial"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		if hj, ok := w.(http.Hijacker); ok {
			conn, _, err := hj.Hijack()
			if err == nil {
				_ = conn.Close() // Abrupt mid-stream EOF after headers & partial body
			}
		}
	}))
	defer s1.Close()

	s2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s2Hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer s2.Close()

	h, _, _ := newRetryTestHandler(t, []string{s1.URL, s2.URL}, fastRetryConfig())
	req := httptest.NewRequest(http.MethodGet, "http://gateway.local/stream", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if s1Hits.Load() != 1 || s2Hits.Load() != 0 {
		t.Fatalf("must never retry after headers committed; s1=%d s2=%d", s1Hits.Load(), s2Hits.Load())
	}
}

func TestRetry_BackoffBoundsAndContextSleep(t *testing.T) {
	base := 50 * time.Millisecond
	max := 500 * time.Millisecond

	// Max jitter function returns cap - 1
	maxFn := func(cap time.Duration) time.Duration { return cap - 1 }
	if d := calculateBackoffDelay(1, base, max, maxFn); d != 100*time.Millisecond-1 {
		t.Fatalf("attempt 1 expected cap 100ms-1, got %v", d)
	}
	if d := calculateBackoffDelay(2, base, max, maxFn); d != 200*time.Millisecond-1 {
		t.Fatalf("attempt 2 expected cap 200ms-1, got %v", d)
	}
	if d := calculateBackoffDelay(4, base, max, maxFn); d != 500*time.Millisecond-1 {
		t.Fatalf("attempt 4 expected ceiling 500ms-1, got %v", d)
	}

	// Random jitter stays within [0, cap)
	for i := 0; i < 100; i++ {
		d := calculateBackoffDelay(2, base, max, nil)
		if d < 0 || d >= 200*time.Millisecond {
			t.Fatalf("backoff out of bounds [0, 200ms): %v", d)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := sleepWithContext(ctx, 5*time.Second); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from sleepWithContext, got %v", err)
	}
}

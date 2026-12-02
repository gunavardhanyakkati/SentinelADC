package idempotency

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestValidateKey(t *testing.T) {
	if _, err := ValidateKey("", 128); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey for empty key, got %v", err)
	}
	if _, err := ValidateKey("has space", 128); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey for whitespace key, got %v", err)
	}
	if _, err := ValidateKey("bad\nkey", 128); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey for control char key, got %v", err)
	}
	if _, err := ValidateKey(strings.Repeat("a", 129), 128); !errors.Is(err, ErrKeyTooLong) {
		t.Fatalf("expected ErrKeyTooLong, got %v", err)
	}
	k, err := ValidateKey("payment-12345_abc:v1", 128)
	if err != nil || k != "payment-12345_abc:v1" {
		t.Fatalf("expected valid key, got %q err=%v", k, err)
	}
}

func TestFingerprintStabilityAndScoping(t *testing.T) {
	r1 := httptest.NewRequest(http.MethodPost, "/api/payments", nil)
	r1.Header.Set("Content-Type", "application/json; charset=utf-8")
	r1.Header.Set("X-Request-ID", "req-111")
	r1.Header.Set("X-Correlation-ID", "corr-111")
	r1.Header.Set("Authorization", "Bearer secret-token-A")

	r2 := httptest.NewRequest(http.MethodPost, "/api/payments", nil)
	r2.Header.Set("Content-Type", "application/json; charset=utf-8")
	r2.Header.Set("X-Request-ID", "req-222")
	r2.Header.Set("X-Correlation-ID", "corr-222")
	r2.Header.Set("Authorization", "Bearer secret-token-A")

	p1 := ResolveScopePrincipal(r1, "client-ip")
	p2 := ResolveScopePrincipal(r2, "client-ip")
	if p1 != p2 || strings.Contains(p1, "secret-token-A") {
		t.Fatalf("principal must be stable and hashed, got p1=%q p2=%q", p1, p2)
	}

	bodyA := []byte(`{"amount":5000,"currency":"INR"}`)
	bodyB := []byte(`{"amount":9000,"currency":"INR"}`)

	fp1 := ComputeFingerprint(r1, bodyA, p1)
	fp2 := ComputeFingerprint(r2, bodyA, p2)
	if fp1 != fp2 {
		t.Fatalf("volatile headers must not alter fingerprint: %q vs %q", fp1, fp2)
	}

	fpDifferentBody := ComputeFingerprint(r1, bodyB, p1)
	if fp1 == fpDifferentBody {
		t.Fatalf("different bodies must produce different fingerprints")
	}

	// Different auth tokens must produce different principals & scoped keys
	r3 := httptest.NewRequest(http.MethodPost, "/api/payments", nil)
	r3.Header.Set("Authorization", "Bearer secret-token-B")
	p3 := ResolveScopePrincipal(r3, "client-ip")
	k1 := BuildScopedKey("sentinel:idempotency:", p1, r1.Method, NormalizeRoute(r1), "same-key")
	k3 := BuildScopedKey("sentinel:idempotency:", p3, r3.Method, NormalizeRoute(r3), "same-key")
	if k1 == k3 {
		t.Fatalf("different principals must not share scoped keys")
	}
}

func TestFilterReplayHeaders(t *testing.T) {
	src := http.Header{
		"Content-Type":      {"application/json"},
		"X-Payment-ID":      {"pay_123"},
		"Connection":        {"keep-alive, X-Custom-Hop"},
		"X-Custom-Hop":      {"strip-me"},
		"Transfer-Encoding": {"chunked"},
		"Set-Cookie":        {"session=secret"},
		"Authorization":     {"Bearer top-secret"},
		"X-Request-ID":      {"old-req"},
		"Content-Length":    {"42"},
	}

	filtered := FilterReplayHeaders(src)
	if filtered.Get("Content-Type") != "application/json" || filtered.Get("X-Payment-ID") != "pay_123" {
		t.Fatalf("expected safe headers preserved, got %+v", filtered)
	}
	for _, forbidden := range []string{"Connection", "X-Custom-Hop", "Transfer-Encoding", "Set-Cookie", "Authorization", "X-Request-ID", "Content-Length"} {
		if filtered.Get(forbidden) != "" {
			t.Fatalf("expected %s to be stripped from replay headers", forbidden)
		}
	}
}

func TestMemoryStore_StateTransitionsFencingAndTTL(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	store := NewMemoryStore(100, func() time.Time { return now })
	ctx := context.Background()

	// 1. First acquire succeeds with version 1
	res1, err := store.Acquire(ctx, "k1", "fp1", "owner-1", 30*time.Second, time.Hour)
	if err != nil || res1.Outcome != OutcomeAcquired || res1.Version != 1 {
		t.Fatalf("expected ACQUIRED v1, got %+v err=%v", res1, err)
	}

	// 2. Different fingerprint returns conflict
	resConflict, err := store.Acquire(ctx, "k1", "fp2", "owner-2", 30*time.Second, time.Hour)
	if err != nil || resConflict.Outcome != OutcomeConflict {
		t.Fatalf("expected CONFLICT, got %+v err=%v", resConflict, err)
	}

	// 3. Same fingerprint while IN_PROGRESS returns IN_PROGRESS
	resInProg, err := store.Acquire(ctx, "k1", "fp1", "owner-2", 30*time.Second, time.Hour)
	if err != nil || resInProg.Outcome != OutcomeInProgress {
		t.Fatalf("expected IN_PROGRESS, got %+v err=%v", resInProg, err)
	}

	// 4. Advance past lease expiry -> owner-2 acquires with version 2
	now = now.Add(31 * time.Second)
	res2, err := store.Acquire(ctx, "k1", "fp1", "owner-2", 30*time.Second, time.Hour)
	if err != nil || res2.Outcome != OutcomeAcquired || res2.Version != 2 {
		t.Fatalf("expected takeover ACQUIRED v2, got %+v err=%v", res2, err)
	}

	// 5. Stale owner-1 (v1) cannot complete or mark failed
	if err := store.Complete(ctx, "k1", "owner-1", 1, 200, nil, []byte("stale"), false, time.Hour); !errors.Is(err, ErrStaleOwner) {
		t.Fatalf("expected ErrStaleOwner for stale owner-1, got %v", err)
	}
	if err := store.MarkFailed(ctx, "k1", "owner-1", 1, time.Hour); !errors.Is(err, ErrStaleOwner) {
		t.Fatalf("expected ErrStaleOwner for stale MarkFailed, got %v", err)
	}

	// 6. Current owner-2 (v2) marks retryable, then owner-3 acquires v3 and completes
	if err := store.MarkRetryable(ctx, "k1", "owner-2", 2, 30*time.Second); err != nil {
		t.Fatalf("MarkRetryable failed: %v", err)
	}
	res3, err := store.Acquire(ctx, "k1", "fp1", "owner-3", 30*time.Second, time.Hour)
	if err != nil || res3.Outcome != OutcomeAcquired || res3.Version != 3 {
		t.Fatalf("expected ACQUIRED v3 after RETRYABLE, got %+v err=%v", res3, err)
	}
	if err := store.Complete(ctx, "k1", "owner-3", 3, http.StatusCreated, http.Header{"X-Order": {"ord-1"}}, []byte(`{"ok":true}`), false, time.Hour); err != nil {
		t.Fatalf("Complete failed: %v", err)
	}

	// 7. Subsequent acquire returns COMPLETED replay
	resReplay, err := store.Acquire(ctx, "k1", "fp1", "owner-4", 30*time.Second, time.Hour)
	if err != nil || resReplay.Outcome != OutcomeReplay || resReplay.Replay == nil {
		t.Fatalf("expected REPLAY, got %+v err=%v", resReplay, err)
	}
	if resReplay.Replay.StatusCode != http.StatusCreated || string(resReplay.Replay.Body) != `{"ok":true}` {
		t.Fatalf("unexpected replay payload: %+v", resReplay.Replay)
	}

	// 8. Advance past record TTL -> record expires and can be acquired fresh
	now = now.Add(2 * time.Hour)
	resExpired, err := store.Acquire(ctx, "k1", "fp1", "owner-5", 30*time.Second, time.Hour)
	if err != nil || resExpired.Outcome != OutcomeAcquired {
		t.Fatalf("expected fresh ACQUIRED after TTL, got %+v err=%v", resExpired, err)
	}
}

func TestManager_ConcurrentAcquisitionAndOversizedResponse(t *testing.T) {
	store := NewMemoryStore(100, time.Now)
	cfg := DefaultConfig()
	cfg.InProgressWait = 15 * time.Millisecond
	cfg.InProgressPoll = 5 * time.Millisecond
	cfg.MaxResponseBytes = 10
	mgr := NewManager(cfg, store, nil, nil)

	const workers = 10
	var wg sync.WaitGroup
	outcomes := make(chan int, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodPost, "/api/payments", strings.NewReader(`{"amt":1}`))
			req.Header.Set("Idempotency-Key", "conc-key-1")
			rec := httptest.NewRecorder()
			lease, handled := mgr.PrepareAndAcquire(rec, req)
			if !handled && lease != nil {
				outcomes <- 1 // acquired
			} else {
				outcomes <- 0 // rejected/in-progress
			}
		}()
	}
	wg.Wait()
	close(outcomes)

	acquired := 0
	for o := range outcomes {
		acquired += o
	}
	if acquired != 1 {
		t.Fatalf("expected exactly 1 concurrent winner to acquire ownership, got %d", acquired)
	}

	// Verify oversized response marks Oversized=true and refuses truncated replay
	reqOver := httptest.NewRequest(http.MethodPost, "/api/payments", strings.NewReader(`{"amt":2}`))
	reqOver.Header.Set("Idempotency-Key", "oversized-key")
	recOver := httptest.NewRecorder()
	lease, handled := mgr.PrepareAndAcquire(recOver, reqOver)
	if handled || lease == nil {
		t.Fatalf("expected oversized-key acquisition")
	}
	mgr.Complete(context.Background(), lease, http.StatusOK, nil, []byte("0123456789ABCDEF"), true)

	reqReplay := httptest.NewRequest(http.MethodPost, "/api/payments", strings.NewReader(`{"amt":2}`))
	reqReplay.Header.Set("Idempotency-Key", "oversized-key")
	recReplay := httptest.NewRecorder()
	_, handled2 := mgr.PrepareAndAcquire(recReplay, reqReplay)
	if !handled2 || recReplay.Code != http.StatusConflict {
		t.Fatalf("expected 409 idempotency_replay_unavailable for oversized response, got handled=%v code=%d", handled2, recReplay.Code)
	}
}

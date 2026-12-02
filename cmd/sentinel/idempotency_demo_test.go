package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/config"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/idempotency"
)

// demoLedger models a downstream cooperating datastore shared by idempotency-aware backends.
type demoLedger struct {
	mu         sync.Mutex
	records    map[string]demoLedgerEntry
	executions atomic.Int64
}

type demoLedgerEntry struct {
	fingerprint string
	status      int
	body        []byte
}

func newDemoBackendServer(ledger *demoLedger, crashAfterCommit bool) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/payments" {
			w.WriteHeader(http.StatusNotFound)
			return
		}

		key := r.Header.Get("Idempotency-Key")
		if key == "" {
			http.Error(w, "missing Idempotency-Key", http.StatusBadRequest)
			return
		}
		rawBody, _ := io.ReadAll(r.Body)
		sum := sha256.Sum256(rawBody)
		fp := r.Method + ":" + r.URL.Path + ":" + hex.EncodeToString(sum[:])

		ledger.mu.Lock()
		if existing, ok := ledger.records[key]; ok {
			ledger.mu.Unlock()
			if existing.fingerprint != fp {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"error":"backend_idempotency_conflict"}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(existing.status)
			_, _ = w.Write(existing.body)
			return
		}

		// Atomically commit business operation and ledger entry
		execNum := ledger.executions.Add(1)
		respPayload, _ := json.Marshal(map[string]any{
			"paymentId":  "pay-demo-001",
			"executions": execNum,
		})
		ledger.records[key] = demoLedgerEntry{
			fingerprint: fp,
			status:      http.StatusCreated,
			body:        respPayload,
		}
		ledger.mu.Unlock()

		if crashAfterCommit {
			if hj, ok := w.(http.Hijacker); ok {
				conn, _, err := hj.Hijack()
				if err == nil {
					_ = conn.Close()
					return
				}
			}
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write(respPayload)
	}))
}

func TestDemo_IdempotencyAwareFailoverWithoutDuplicateExecution(t *testing.T) {
	ledger := &demoLedger{records: make(map[string]demoLedgerEntry)}
	backendA := newDemoBackendServer(ledger, true) // Commits, then crashes before responding
	defer backendA.Close()
	backendB := newDemoBackendServer(ledger, false) // Deduplicates and returns original result
	defer backendB.Close()

	cfg := config.DefaultConfig()
	cfg.Backends = []string{backendA.URL, backendB.URL}
	cfg.Redis.Host = "offline"
	cfg.Mongo.URI = "offline"
	cfg.Security.RateLimit.Enabled = false
	cfg.Security.Anomaly.Enabled = false
	cfg.Proxy.RetryBaseDelay = 1 * time.Millisecond
	cfg.Proxy.RetryMaxDelay = 5 * time.Millisecond
	cfg.Idempotency.FailClosed = false
	cfg.Idempotency.SupportedBackendIDs = []string{"backend-1", "backend-2"}

	app, err := NewApp(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	defer app.Close()

	// Ensure deterministic 0-jitter delay in test
	idempMgr := idempotency.NewManager(idempotency.Config{
		Enabled:          true,
		HeaderName:       "Idempotency-Key",
		TTL:              time.Hour,
		LeaseDuration:    30 * time.Second,
		MaxKeyLength:     128,
		MaxResponseBytes: 1024 * 1024,
		MaxRequestBytes:  1024 * 1024,
		InProgressWait:   500 * time.Millisecond,
		RetryEnabled:     true,
		FailClosed:       false,
		KeyPrefix:        "sentinel:idempotency:",
		SupportedMethods: []string{http.MethodPost},
		UnauthScopeMode:  "client-ip",
		AllowAllBackends: true,
	}, idempotency.NewMemoryStore(100, time.Now), app.MetricsExporter, nil)
	app.ProxyHandler.SetIdempotencyManager(idempMgr, app.MetricsExporter)

	// 1. POST hits Backend A (commits + crashes), SentinelADC retries to Backend B (deduplicates)
	req1 := httptest.NewRequest(http.MethodPost, "http://gateway.local/v1/payments", strings.NewReader(`{"amount":5000,"currency":"INR"}`))
	req1.Header.Set("Content-Type", "application/json")
	req1.Header.Set("Idempotency-Key", "demo-payment-123")
	rec1 := httptest.NewRecorder()
	app.Router.ServeHTTP(rec1, req1)

	if rec1.Code != http.StatusCreated {
		t.Fatalf("expected 201 Created, got %d body=%s", rec1.Code, rec1.Body.String())
	}
	if got := ledger.executions.Load(); got != 1 {
		t.Fatalf("expected exactly 1 business operation execution, got %d", got)
	}

	// 2. Repeated POST replays from SentinelADC store without touching backends
	req2 := httptest.NewRequest(http.MethodPost, "http://gateway.local/v1/payments", strings.NewReader(`{"amount":5000,"currency":"INR"}`))
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set("Idempotency-Key", "demo-payment-123")
	rec2 := httptest.NewRecorder()
	app.Router.ServeHTTP(rec2, req2)

	if rec2.Code != http.StatusCreated || rec2.Header().Get("X-Idempotency-Replay") != "true" {
		t.Fatalf("expected 201 replay, got %d replay=%q", rec2.Code, rec2.Header().Get("X-Idempotency-Replay"))
	}
	if got := ledger.executions.Load(); got != 1 {
		t.Fatalf("expected executions to remain 1 after replay, got %d", got)
	}

	// 3. Same key with different payload -> 409 Conflict
	req3 := httptest.NewRequest(http.MethodPost, "http://gateway.local/v1/payments", strings.NewReader(`{"amount":9999,"currency":"INR"}`))
	req3.Header.Set("Content-Type", "application/json")
	req3.Header.Set("Idempotency-Key", "demo-payment-123")
	rec3 := httptest.NewRecorder()
	app.Router.ServeHTTP(rec3, req3)

	if rec3.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict for changed payload, got %d", rec3.Code)
	}
}

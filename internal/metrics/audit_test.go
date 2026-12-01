package metrics

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/backend"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/proxy"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/routing"
)

func TestAudit_ExactScoreBoundaries(t *testing.T) {
	// Healthy, 0ms latency, 0% error, 0 conns -> 100
	if s := CalculateScore(true, 0, 0, 0); s != 100 {
		t.Fatalf("expected 100, got %d", s)
	}
	// Latency penalty capped at -40 even at 1000ms -> 60
	if s := CalculateScore(true, 1000, 0, 0); s != 60 {
		t.Fatalf("expected 60, got %d", s)
	}
	// Concurrency penalty capped at -30 even at 20 conns -> 70
	if s := CalculateScore(true, 0, 0, 20); s != 70 {
		t.Fatalf("expected 70, got %d", s)
	}
	// Combined max penalties (-40 -50 -30 = -120) clamped to 0
	if s := CalculateScore(true, 1000, 100, 20); s != 0 {
		t.Fatalf("expected 0, got %d", s)
	}
	// Unhealthy always 0
	if s := CalculateScore(false, 0, 0, 0); s != 0 {
		t.Fatalf("expected 0 when unhealthy, got %d", s)
	}
}

func TestAudit_CallbackPanicDoesNotBreakResponseDelivery(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("upstream-delivered"))
	}))
	defer upstream.Close()

	pool, err := backend.NewPoolFromURLs([]string{upstream.URL})
	if err != nil {
		t.Fatalf("NewPoolFromURLs: %v", err)
	}
	engine, err := routing.NewEngine(pool, routing.AlgorithmRoundRobin, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	tp := proxy.NewTransportPool(proxy.DefaultConfig())
	ph := proxy.NewHandler(engine, tp, slog.New(slog.NewTextHandler(io.Discard, nil)), proxy.DefaultConfig())
	ph.SetTransactionObserver(func(backendID string, statusCode int, duration time.Duration, isError bool) {
		panic("observer panic must not break proxy response")
	})

	rec := httptest.NewRecorder()
	ph.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.com/ok", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "upstream-delivered" {
		t.Fatalf("expected 200 upstream-delivered despite observer panic, got %d %q", rec.Code, rec.Body.String())
	}
}

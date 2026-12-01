package metrics

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/backend"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/cache"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/security"
	io_prometheus_client "github.com/prometheus/client_model/go"
)

func TestStoreSlidingWindowAndScoreFormula(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	nowFn := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}

	pool, err := backend.NewPoolFromURLs([]string{"http://localhost:4001"})
	if err != nil {
		t.Fatalf("NewPoolFromURLs: %v", err)
	}

	store := NewStore(pool, 60*time.Second, 100, nowFn)

	// Record 2 transactions: 100ms success, 300ms error -> avg 200ms, errorRate 50%
	// Score = 100 - min(40, 200/10=20) - (50/100)*50(=25) - 0 = 55
	store.RecordTransaction("backend-1", 100*time.Millisecond, false)
	store.RecordTransaction("backend-1", 300*time.Millisecond, true)

	bm, ok := store.GetBackendMetrics("backend-1")
	if !ok {
		t.Fatalf("expected backend-1 metrics")
	}
	if bm.RequestCount != 2 || bm.AverageLatency != 200 || bm.ErrorRate != 50 || bm.Score != 55 {
		t.Fatalf("unexpected metrics: %+v", bm)
	}

	// Active connections sourced from backend.Pool reduce score by 5 per connection
	b1, _ := pool.Get("backend-1")
	release, err := b1.TryAcquireForRouting()
	if err != nil {
		t.Fatalf("expected acquire to succeed: %v", err)
	}
	bmConn, _ := store.GetBackendMetrics("backend-1")
	if bmConn.ActiveConnections != 1 || bmConn.Score != 50 {
		t.Fatalf("expected activeConns=1 score=50, got %+v", bmConn)
	}
	release()

	// Unhealthy backend always scores 0
	b1.SetHealthState(backend.HealthUnhealthy)
	bmUnhealthy, _ := store.GetBackendMetrics("backend-1")
	if bmUnhealthy.Score != 0 || bmUnhealthy.Healthy {
		t.Fatalf("expected score=0 when unhealthy, got %+v", bmUnhealthy)
	}
	b1.SetHealthState(backend.HealthHealthy)

	// Advance time past 60s window -> expired samples removed
	mu.Lock()
	now = now.Add(61 * time.Second)
	mu.Unlock()

	bmExpired, _ := store.GetBackendMetrics("backend-1")
	if bmExpired.RequestCount != 0 || bmExpired.Score != 100 {
		t.Fatalf("expected 0 samples and score=100 after window expiry, got %+v", bmExpired)
	}

	// Verify 100-sample cap
	for i := 0; i < 120; i++ {
		store.RecordTransaction("backend-1", 10*time.Millisecond, false)
	}
	bmCapped, _ := store.GetBackendMetrics("backend-1")
	if bmCapped.RequestCount != 100 {
		t.Fatalf("expected RequestCount capped at 100, got %d", bmCapped.RequestCount)
	}
}

func TestPrometheusMetricsAndCacheSeparation(t *testing.T) {
	pool, _ := backend.NewPoolFromURLs([]string{"http://localhost:4001"})
	store := NewStore(pool, 60*time.Second, 100, time.Now)
	cacheStore := cache.NewMemoryStore(true, "sentinel:cache:", 100, 1024*1024, nil, time.Now)
	auditLogger := security.NewAuditLogger(100, nil)
	auditLogger.LogEvent(security.EventRateLimit, httptest.NewRequest(http.MethodGet, "/test", nil), nil)

	exporter := NewExporter(pool, store, cacheStore, auditLogger, func() int64 { return 3 })

	// 1. Simulate HTTP cache HIT (should NOT increment backend requests)
	exporter.RecordHTTPRequest("GET", 200, "HIT", 2*time.Millisecond)
	// 2. Simulate HTTP cache MISS + backend transaction
	exporter.RecordHTTPRequest("GET", 200, "MISS", 25*time.Millisecond)
	exporter.RecordBackendTransaction("backend-1", 200, 20*time.Millisecond, false)
	// 3. Simulate unusual method normalization -> OTHER
	exporter.RecordHTTPRequest("PROPFIND", 405, "", 1*time.Millisecond)

	mfs, err := exporter.Registry.Gather()
	if err != nil {
		t.Fatalf("Registry.Gather failed: %v", err)
	}

	byName := make(map[string]*io_prometheus_client.MetricFamily)
	for _, mf := range mfs {
		byName[mf.GetName()] = mf
	}

	// Verify HTTP requests total = 3 (2 GET, 1 OTHER), backend requests total = 1
	httpMF, ok := byName["sentinel_http_requests_total"]
	if !ok {
		t.Fatalf("missing sentinel_http_requests_total")
	}
	var httpSum float64
	for _, m := range httpMF.GetMetric() {
		httpSum += m.GetCounter().GetValue()
	}
	if httpSum != 3 {
		t.Fatalf("expected 3 total HTTP requests, got %v", httpSum)
	}

	backendMF, ok := byName["sentinel_backend_requests_total"]
	if !ok {
		t.Fatalf("missing sentinel_backend_requests_total")
	}
	var backendSum float64
	for _, m := range backendMF.GetMetric() {
		backendSum += m.GetCounter().GetValue()
	}
	if backendSum != 1 {
		t.Fatalf("expected 1 backend request (cache hit must not count), got %v", backendSum)
	}

	// Verify histogram buckets exist
	histMF, ok := byName["sentinel_http_request_duration_seconds"]
	if !ok || len(histMF.GetMetric()) == 0 || len(histMF.GetMetric()[0].GetHistogram().GetBucket()) != len(DefaultHTTPDurationBuckets) {
		t.Fatalf("unexpected histogram buckets for sentinel_http_request_duration_seconds")
	}

	// Verify dropped analytics & security events exposed
	if _, ok := byName["sentinel_analytics_dropped_events_total"]; !ok {
		t.Fatalf("missing sentinel_analytics_dropped_events_total")
	}
	if _, ok := byName["sentinel_security_recent_events"]; !ok {
		t.Fatalf("missing sentinel_security_recent_events")
	}

	// Verify /metrics HTTP endpoint renders Prometheus text
	h := NewHandler(store, exporter, time.Now)
	recProm := httptest.NewRecorder()
	h.PrometheusHandler().ServeHTTP(recProm, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if recProm.Code != http.StatusOK || !strings.Contains(recProm.Body.String(), "sentinel_http_requests_total") {
		t.Fatalf("unexpected /metrics response: %d", recProm.Code)
	}

	// Verify /api/metrics & /api/metrics/{id}
	mux := http.NewServeMux()
	h.RegisterAPIRoutes(mux)

	recAll := httptest.NewRecorder()
	mux.ServeHTTP(recAll, httptest.NewRequest(http.MethodGet, "/api/metrics", nil))
	if recAll.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/metrics, got %d", recAll.Code)
	}
	var allBody map[string]any
	if err := json.Unmarshal(recAll.Body.Bytes(), &allBody); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}

	recOne := httptest.NewRecorder()
	mux.ServeHTTP(recOne, httptest.NewRequest(http.MethodGet, "/api/metrics/backend-1", nil))
	if recOne.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/metrics/backend-1, got %d", recOne.Code)
	}

	recMissing := httptest.NewRecorder()
	mux.ServeHTTP(recMissing, httptest.NewRequest(http.MethodGet, "/api/metrics/does-not-exist", nil))
	if recMissing.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on unknown backend, got %d", recMissing.Code)
	}
}

package metrics

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/backend"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/cache"
)

func BenchmarkMetricsMiddleware(b *testing.B) {
	pool, _ := backend.NewPoolFromURLs([]string{"http://localhost:4001"})
	store := NewStore(pool, 60*time.Second, 100, time.Now)
	exporter := NewExporter(pool, store, nil, nil, nil)
	mw := exporter.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(cache.HeaderCacheStatus, cache.CacheStatusHIT)
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "http://example.com/items", nil)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
	}
}

func BenchmarkPrometheusScrape(b *testing.B) {
	pool, _ := backend.NewPoolFromURLs([]string{"http://localhost:4001", "http://localhost:4002", "http://localhost:4003"})
	store := NewStore(pool, 60*time.Second, 100, time.Now)
	cacheStore := cache.NewMemoryStore(true, "sentinel:cache:", 100, 1024*1024, nil, time.Now)
	exporter := NewExporter(pool, store, cacheStore, nil, func() int64 { return 0 })
	exporter.RecordHTTPRequest("GET", 200, "HIT", time.Millisecond)
	exporter.RecordBackendTransaction("backend-1", 200, 10*time.Millisecond, false)

	h := NewHandler(store, exporter, time.Now).PrometheusHandler()
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
	}
}

package cache

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func BenchmarkCacheHit(b *testing.B) {
	store := NewMemoryStore(true, "sentinel:cache:", 10000, 64*1024*1024, nil, time.Now)
	req := httptest.NewRequest(http.MethodGet, "http://example.com/v1/catalog?page=1&sort=asc", nil)
	rk := BuildRequestKey("sentinel:cache:", req)
	_ = store.Set(context.Background(), &Entry{
		BaseKey:    rk.BaseKey,
		LogicalURI: rk.LogicalURI,
		StatusCode: 200,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       []byte(`{"items":[1,2,3,4,5]}`),
	}, time.Minute)

	mw := Middleware(store, MiddlewareOptions{
		KeyPrefix:    "sentinel:cache:",
		MaxTTL:       time.Minute,
		MaxBodyBytes: 1024 * 1024,
	})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.Fatal("upstream should not be called on cache hit")
	}))

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
	}
}

func BenchmarkCacheBypassPost(b *testing.B) {
	store := NewMemoryStore(true, "sentinel:cache:", 10000, 64*1024*1024, nil, time.Now)
	req := httptest.NewRequest(http.MethodPost, "http://example.com/submit", nil)

	mw := Middleware(store, MiddlewareOptions{
		KeyPrefix:    "sentinel:cache:",
		MaxTTL:       time.Minute,
		MaxBodyBytes: 1024 * 1024,
	})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
	}
}

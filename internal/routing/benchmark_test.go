package routing

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/backend"
)

func generateBenchmarkBackends(count int) []*backend.Backend {
	res := make([]*backend.Backend, count)
	for i := 0; i < count; i++ {
		id := fmt.Sprintf("backend-%d", i+1)
		url := fmt.Sprintf("http://10.0.%d.%d:8080", i/256, i%256)
		b, _ := backend.NewBackend(backend.BackendConfig{
			ID:     id,
			URL:    url,
			Weight: 1 + (i % 5),
		})
		res[i] = b
	}
	return res
}

func BenchmarkRoundRobin(b *testing.B) {
	for _, size := range []int{3, 10, 100, 1000} {
		b.Run(fmt.Sprintf("%d_backends", size), func(b *testing.B) {
			backends := generateBenchmarkBackends(size)
			strat := NewRoundRobinStrategy()
			req := httptest.NewRequest(http.MethodGet, "/", nil)

			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				_, _ = strat.Select(backends, req)
			}
		})
	}
}

func BenchmarkWeightedRoundRobin(b *testing.B) {
	for _, size := range []int{3, 10, 100, 1000} {
		b.Run(fmt.Sprintf("%d_backends", size), func(b *testing.B) {
			backends := generateBenchmarkBackends(size)
			strat := NewWeightedRoundRobinStrategy(nil)
			req := httptest.NewRequest(http.MethodGet, "/", nil)

			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				_, _ = strat.Select(backends, req)
			}
		})
	}
}

func BenchmarkLeastConnections(b *testing.B) {
	for _, size := range []int{3, 10, 100, 1000} {
		b.Run(fmt.Sprintf("%d_backends", size), func(b *testing.B) {
			backends := generateBenchmarkBackends(size)
			strat := NewLeastConnectionsStrategy(nil)
			req := httptest.NewRequest(http.MethodGet, "/", nil)

			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				_, _ = strat.Select(backends, req)
			}
		})
	}
}

func BenchmarkIPHash(b *testing.B) {
	for _, size := range []int{3, 10, 100, 1000} {
		b.Run(fmt.Sprintf("%d_backends", size), func(b *testing.B) {
			backends := generateBenchmarkBackends(size)
			strat := NewIPHashStrategy()
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Header.Set("X-Forwarded-For", "192.168.1.100")

			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				_, _ = strat.Select(backends, req)
			}
		})
	}
}

// BenchmarkConsistentHash_BuildRing benchmarks cold uncached ring construction
func BenchmarkConsistentHash_BuildRing(b *testing.B) {
	for _, size := range []int{3, 10, 100, 1000} {
		b.Run(fmt.Sprintf("%d_backends", size), func(b *testing.B) {
			backends := generateBenchmarkBackends(size)
			strat := NewConsistentHashStrategy(40)

			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				_ = strat.BuildRing(backends)
			}
		})
	}
}

// BenchmarkConsistentHash_CachedLookup benchmarks binary search on a pre-built immutable ring
func BenchmarkConsistentHash_CachedLookup(b *testing.B) {
	for _, size := range []int{3, 10, 100, 1000} {
		b.Run(fmt.Sprintf("%d_backends", size), func(b *testing.B) {
			backends := generateBenchmarkBackends(size)
			strat := NewConsistentHashStrategy(40)
			ring := strat.GetOrBuildRing(backends)
			testHash := Hash32("192.168.1.100")

			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				_ = strat.FindRingIndex(ring.entries, testHash)
			}
		})
	}
}

// BenchmarkConsistentHash_FullSelect benchmarks the full Select path leveraging the cached ring
func BenchmarkConsistentHash_FullSelect(b *testing.B) {
	for _, size := range []int{3, 10, 100, 1000} {
		b.Run(fmt.Sprintf("%d_backends", size), func(b *testing.B) {
			backends := generateBenchmarkBackends(size)
			strat := NewConsistentHashStrategy(40)
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Header.Set("X-Forwarded-For", "192.168.1.100")

			// Warm up cache
			_, _ = strat.Select(backends, req)

			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				_, _ = strat.Select(backends, req)
			}
		})
	}
}

package main

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/config"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/routing"
)

var benchmarkPayload = []byte(`{"status":"ok","service":"backend","items":[1,2,3,4,5,6,7,8]}`)

func BenchmarkParity_DirectBackendBaseline(b *testing.B) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(benchmarkPayload)
	}))
	defer upstream.Close()

	client := &http.Client{
		Transport: &http.Transport{MaxIdleConnsPerHost: 256},
	}
	defer client.CloseIdleConnections()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		resp, err := client.Get(upstream.URL + "/data")
		if err != nil {
			b.Fatalf("GET: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
}

func BenchmarkParity_ProxyReuse_Uncached(b *testing.B) {
	benchmarkProxy(b, false, false, routing.AlgorithmRoundRobin, false)
}

func BenchmarkParity_ProxyNoReuse_Uncached(b *testing.B) {
	benchmarkProxy(b, false, true, routing.AlgorithmRoundRobin, false)
}

func BenchmarkParity_ProxyCacheHit(b *testing.B) {
	benchmarkProxy(b, true, false, routing.AlgorithmRoundRobin, false)
}

func BenchmarkParity_ProxyParallel_LeastConnections(b *testing.B) {
	benchmarkProxy(b, false, false, routing.AlgorithmLeastConnections, true)
}

func BenchmarkParity_ProxyParallel_ConsistentHash(b *testing.B) {
	benchmarkProxy(b, false, false, routing.AlgorithmConsistentHash, true)
}

func benchmarkProxy(b *testing.B, cacheEnabled, disableKeepAlive bool, algo string, parallel bool) {
	b.Helper()

	backends := make([]*httptest.Server, 3)
	urls := make([]string, 3)
	for i := 0; i < 3; i++ {
		backends[i] = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(benchmarkPayload)
		}))
		urls[i] = backends[i].URL
	}
	defer func() {
		for _, srv := range backends {
			srv.Close()
		}
	}()

	cfg := config.DefaultConfig()
	cfg.Backends = urls
	cfg.Redis.Host = "offline"
	cfg.Mongo.URI = "offline"
	cfg.Cache.Enabled = cacheEnabled
	cfg.Security.RateLimit.Enabled = false
	cfg.Security.Anomaly.Enabled = false

	app, err := NewApp(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		b.Fatalf("NewApp: %v", err)
	}
	defer app.Close()
	_ = app.RoutingEngine.SetAlgorithm(algo)

	if disableKeepAlive {
		app.TransportPool.Transport().DisableKeepAlives = true
	}

	gw := httptest.NewServer(app.Router)
	defer gw.Close()

	client := &http.Client{
		Transport: &http.Transport{
			MaxIdleConnsPerHost: 256,
			DisableKeepAlives:   disableKeepAlive,
		},
		Timeout: 5 * time.Second,
	}
	defer client.CloseIdleConnections()

	// Warm cache if testing cache hit
	if cacheEnabled {
		resp, err := client.Get(gw.URL + "/bench")
		if err != nil {
			b.Fatalf("warmup GET: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}

	b.ReportAllocs()
	b.ResetTimer()
	if parallel {
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				resp, err := client.Get(gw.URL + "/bench")
				if err != nil {
					b.Errorf("GET: %v", err)
					return
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
		})
	} else {
		for i := 0; i < b.N; i++ {
			resp, err := client.Get(gw.URL + "/bench")
			if err != nil {
				b.Fatalf("GET: %v", err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
	}
}

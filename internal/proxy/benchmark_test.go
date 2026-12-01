package proxy

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/backend"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/routing"
)

func BenchmarkProxy_DirectUpstream_Baseline(b *testing.B) {
	payload := []byte("hello world")
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write(payload)
	}))
	defer upstream.Close()

	client := upstream.Client()
	b.ReportAllocs()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		resp, err := client.Get(upstream.URL)
		if err != nil {
			b.Fatalf("direct get failed: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
}

func BenchmarkProxy_WithConnectionReuse(b *testing.B) {
	payload := []byte("hello world")
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write(payload)
	}))
	defer upstream.Close()

	pool, _ := backend.NewPoolFromURLs([]string{upstream.URL})
	engine, _ := routing.NewEngine(pool, routing.AlgorithmRoundRobin, nil)
	cfg := DefaultConfig()
	tp := NewTransportPool(cfg)
	defer tp.Close()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	handler := NewHandler(engine, tp, logger, cfg)

	proxyServer := httptest.NewServer(handler)
	defer proxyServer.Close()

	client := proxyServer.Client()
	b.ReportAllocs()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		resp, err := client.Get(proxyServer.URL + "/bench")
		if err != nil {
			b.Fatalf("proxy get failed: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
}

func BenchmarkProxy_WithoutConnectionReuse(b *testing.B) {
	payload := []byte("hello world")
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write(payload)
	}))
	defer upstream.Close()

	pool, _ := backend.NewPoolFromURLs([]string{upstream.URL})
	engine, _ := routing.NewEngine(pool, routing.AlgorithmRoundRobin, nil)

	// Transport with DisableKeepAlives to force fresh TCP connection every request
	cfg := DefaultConfig()
	tp := NewTransportPool(cfg)
	tp.Transport().DisableKeepAlives = true
	defer tp.Close()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	handler := NewHandler(engine, tp, logger, cfg)

	proxyServer := httptest.NewServer(handler)
	defer proxyServer.Close()

	client := proxyServer.Client()
	b.ReportAllocs()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		resp, err := client.Get(proxyServer.URL + "/bench-nokeepalive")
		if err != nil {
			b.Fatalf("proxy get failed: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
}

func BenchmarkProxy_PayloadSizes(b *testing.B) {
	for _, size := range []struct {
		name string
		data []byte
	}{
		{"1KB", bytes.Repeat([]byte("X"), 1024)},
		{"1MB", bytes.Repeat([]byte("Y"), 1024*1024)},
	} {
		b.Run(size.name, func(b *testing.B) {
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/octet-stream")
				_, _ = w.Write(size.data)
			}))
			defer upstream.Close()

			pool, _ := backend.NewPoolFromURLs([]string{upstream.URL})
			engine, _ := routing.NewEngine(pool, routing.AlgorithmRoundRobin, nil)
			cfg := DefaultConfig()
			tp := NewTransportPool(cfg)
			defer tp.Close()

			logger := slog.New(slog.NewTextHandler(io.Discard, nil))
			handler := NewHandler(engine, tp, logger, cfg)

			proxyServer := httptest.NewServer(handler)
			defer proxyServer.Close()

			client := proxyServer.Client()
			b.ReportAllocs()
			b.ResetTimer()

			for i := 0; i < b.N; i++ {
				resp, err := client.Get(proxyServer.URL + "/size")
				if err != nil {
					b.Fatalf("proxy get failed: %v", err)
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
			}
		})
	}
}

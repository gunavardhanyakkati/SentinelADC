package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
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
	"github.com/gunavardhanyakkati/sentinel-adc/internal/observability"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/resilience"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/routing"
)

func setupTestProxy(t *testing.T, upstreamURLs []string, algorithm string) (*Handler, *backend.Pool, *routing.Engine, *TransportPool) {
	t.Helper()
	pool, err := backend.NewPoolFromURLs(upstreamURLs)
	if err != nil {
		t.Fatalf("failed to create pool: %v", err)
	}

	engine, err := routing.NewEngine(pool, algorithm, nil)
	if err != nil {
		t.Fatalf("failed to create routing engine: %v", err)
	}

	cfg := DefaultConfig()
	cfg.DialTimeout = 500 * time.Millisecond
	cfg.ResponseHeaderTimeout = 1 * time.Second
	cfg.TrustedProxies = []string{"203.0.113.0/24", "127.0.0.1/32", "::1/128"} // Trusted proxy CIDR for test

	tp := NewTransportPool(cfg)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	handler := NewHandler(engine, tp, logger, cfg)

	return handler, pool, engine, tp
}

func TestProxy_BasicForwarding(t *testing.T) {
	var receivedMethod, receivedPath, receivedQuery, receivedBody string
	var receivedHeader http.Header

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedMethod = r.Method
		receivedPath = r.URL.Path
		receivedQuery = r.URL.RawQuery
		receivedHeader = r.Header.Clone()

		bodyBytes, _ := io.ReadAll(r.Body)
		receivedBody = string(bodyBytes)

		w.Header().Set("X-Custom-Response", "from-upstream")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"result":"created"}`))
	}))
	defer upstream.Close()

	handler, pool, _, tp := setupTestProxy(t, []string{upstream.URL}, routing.AlgorithmRoundRobin)
	defer tp.Close()

	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete} {
		t.Run(fmt.Sprintf("method_%s_with_query_and_body", method), func(t *testing.T) {
			bodyPayload := `{"test":"payload"}`
			req := httptest.NewRequest(method, "/api/v1/items?filter=active&limit=10", bytes.NewBufferString(bodyPayload))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()

			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusCreated {
				t.Fatalf("expected 201 Created, got %d (body: %s)", rec.Code, rec.Body.String())
			}
			if rec.Header().Get("X-Custom-Response") != "from-upstream" {
				t.Errorf("expected response header X-Custom-Response, got %q", rec.Header().Get("X-Custom-Response"))
			}
			if rec.Header().Get("X-Backend-ID") != "backend-1" {
				t.Errorf("expected X-Backend-ID backend-1, got %q", rec.Header().Get("X-Backend-ID"))
			}
			if rec.Header().Get("X-LB-Algorithm") != routing.AlgorithmRoundRobin {
				t.Errorf("expected X-LB-Algorithm round-robin, got %q", rec.Header().Get("X-LB-Algorithm"))
			}

			// Verify upstream received identical request details
			if receivedMethod != method {
				t.Errorf("expected upstream method %s, got %s", method, receivedMethod)
			}
			if receivedPath != "/api/v1/items" {
				t.Errorf("expected upstream path /api/v1/items, got %s", receivedPath)
			}
			if receivedQuery != "filter=active&limit=10" {
				t.Errorf("expected upstream query filter=active&limit=10, got %s", receivedQuery)
			}
			if method != http.MethodGet && receivedBody != bodyPayload {
				t.Errorf("expected upstream body %q, got %q", bodyPayload, receivedBody)
			}
			if receivedHeader.Get("Content-Type") != "application/json" {
				t.Errorf("expected Content-Type application/json, got %q", receivedHeader.Get("Content-Type"))
			}

			// Connection accounting check
			b := pool.Backends()[0]
			if b.ActiveConnections() != 0 {
				t.Errorf("expected activeConnections 0 after request, got %d", b.ActiveConnections())
			}
		})
	}
}

func TestProxy_ConnectionReuse(t *testing.T) {
	remoteAddrs := make([]string, 0, 5)
	var mu sync.Mutex

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		remoteAddrs = append(remoteAddrs, r.RemoteAddr)
		mu.Unlock()

		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	handler, _, _, tp := setupTestProxy(t, []string{upstream.URL}, routing.AlgorithmRoundRobin)
	defer tp.Close()

	// Execute 5 sequential requests via the proxy
	for i := 0; i < 5; i++ {
		req := httptest.NewRequest(http.MethodGet, "/reuse-check", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("request %d failed with status %d", i, rec.Code)
		}
	}

	mu.Lock()
	defer mu.Unlock()

	if len(remoteAddrs) != 5 {
		t.Fatalf("expected 5 requests recorded, got %d", len(remoteAddrs))
	}

	// Verify all sequential requests shared the EXACT SAME client TCP connection (RemoteAddr)
	firstAddr := remoteAddrs[0]
	for i, addr := range remoteAddrs {
		if addr != firstAddr {
			t.Errorf("request %d used a different TCP connection (%s != %s), keep-alive connection pooling failed", i, addr, firstAddr)
		}
	}
}

func TestProxy_IncrementalStreaming(t *testing.T) {
	// Upstream emits 2 chunks with a deliberate 80ms delay between them.
	// A non-streaming proxy would buffer both and deliver them together after 80ms+.
	// A true streaming proxy delivers chunk 1 immediately (< 40ms).
	chunk1Produced := make(chan struct{})
	chunk2CanProduce := make(chan struct{})

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		flusher, ok := w.(http.Flusher)
		if !ok {
			t.Fatal("upstream server does not support Flusher")
		}

		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Transfer-Encoding", "chunked")
		w.WriteHeader(http.StatusOK)

		_, _ = w.Write([]byte("CHUNK-ONE\n"))
		flusher.Flush()
		close(chunk1Produced)

		<-chunk2CanProduce
		_, _ = w.Write([]byte("CHUNK-TWO\n"))
		flusher.Flush()
	}))
	defer upstream.Close()

	handler, pool, _, tp := setupTestProxy(t, []string{upstream.URL}, routing.AlgorithmRoundRobin)
	defer tp.Close()

	proxyServer := httptest.NewServer(handler)
	defer proxyServer.Close()

	// Connect client to proxy
	client := proxyServer.Client()
	resp, err := client.Get(proxyServer.URL + "/stream-test")
	if err != nil {
		t.Fatalf("failed to initiate streaming GET: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", resp.StatusCode)
	}

	// Verify that the backend connection is accounted for during in-flight streaming
	b := pool.Backends()[0]
	if b.ActiveConnections() != 1 {
		t.Errorf("expected 1 active connection during stream, got %d", b.ActiveConnections())
	}

	reader := bufio.NewReader(resp.Body)

	// Read first chunk before allowing upstream to produce chunk 2
	line1, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("failed to read first chunk: %v", err)
	}
	if strings.TrimSpace(line1) != "CHUNK-ONE" {
		t.Errorf("expected 'CHUNK-ONE', got %q", line1)
	}

	// First chunk was successfully received while chunk 2 is still blocked!
	// Now release upstream to produce chunk 2
	close(chunk2CanProduce)

	line2, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("failed to read second chunk: %v", err)
	}
	if strings.TrimSpace(line2) != "CHUNK-TWO" {
		t.Errorf("expected 'CHUNK-TWO', got %q", line2)
	}

	// Close body and verify connection accounting is released
	_ = resp.Body.Close()
	time.Sleep(10 * time.Millisecond)

	if b.ActiveConnections() != 0 {
		t.Errorf("expected activeConnections 0 after stream close, got %d", b.ActiveConnections())
	}
}

func TestProxy_LargeResponseStreaming(t *testing.T) {
	const totalSize = 5 * 1024 * 1024 // 5 MB
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)

		chunk := bytes.Repeat([]byte("A"), 64*1024) // 64 KB chunks
		for written := 0; written < totalSize; written += len(chunk) {
			_, _ = w.Write(chunk)
		}
	}))
	defer upstream.Close()

	handler, pool, _, tp := setupTestProxy(t, []string{upstream.URL}, routing.AlgorithmRoundRobin)
	defer tp.Close()

	proxyServer := httptest.NewServer(handler)
	defer proxyServer.Close()

	resp, err := proxyServer.Client().Get(proxyServer.URL + "/large-response")
	if err != nil {
		t.Fatalf("failed to fetch large response: %v", err)
	}
	defer resp.Body.Close()

	bytesRead, err := io.Copy(io.Discard, resp.Body)
	if err != nil {
		t.Fatalf("failed reading large response stream: %v", err)
	}

	if bytesRead != totalSize {
		t.Errorf("expected %d bytes, got %d", totalSize, bytesRead)
	}

	b := pool.Backends()[0]
	if b.ActiveConnections() != 0 {
		t.Errorf("expected activeConnections 0 after stream drain, got %d", b.ActiveConnections())
	}
}

func TestProxy_ClientCancellation(t *testing.T) {
	streamStarted := make(chan struct{})
	upstreamFinished := make(chan struct{})

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		flusher, _ := w.(http.Flusher)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("start"))
		if flusher != nil {
			flusher.Flush()
		}
		close(streamStarted)

		// Wait until client disconnects or aborts
		<-r.Context().Done()
		close(upstreamFinished)
	}))
	defer upstream.Close()

	handler, pool, _, tp := setupTestProxy(t, []string{upstream.URL}, routing.AlgorithmRoundRobin)
	defer tp.Close()

	proxyServer := httptest.NewServer(handler)
	defer proxyServer.Close()

	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, proxyServer.URL+"/cancel-test", nil)

	resp, err := proxyServer.Client().Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()

	<-streamStarted
	// Cancel client context mid-stream
	cancel()

	select {
	case <-upstreamFinished:
		// Upstream context canceled cleanly
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for upstream context cancellation propagation")
	}

	time.Sleep(20 * time.Millisecond)
	b := pool.Backends()[0]
	if b.ActiveConnections() != 0 {
		t.Errorf("expected activeConnections 0 after client abort, got %d", b.ActiveConnections())
	}
}

func TestProxy_HeaderCorrectnessAndHopByHopStripping(t *testing.T) {
	var capturedHeader http.Header
	var capturedHost string

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedHeader = r.Header.Clone()
		capturedHost = r.Host

		// Set response header and hop-by-hop response header
		w.Header().Set("Keep-Alive", "timeout=30")
		w.Header().Set("Proxy-Authenticate", "Basic")
		w.Header().Set("X-Valid-Response", "public-data")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("headers-ok"))
	}))
	defer upstream.Close()

	handler, _, _, tp := setupTestProxy(t, []string{upstream.URL}, routing.AlgorithmRoundRobin)
	defer tp.Close()

	req := httptest.NewRequest(http.MethodGet, "/header-test", nil)
	req.Host = "public.example.com"
	req.RemoteAddr = "203.0.113.195:48123"

	// Standard hop-by-hop headers
	req.Header.Set("Connection", "keep-alive, X-Client-Hop")
	req.Header.Set("Keep-Alive", "timeout=30")
	req.Header.Set("Proxy-Authenticate", "Basic")
	req.Header.Set("Proxy-Authorization", "Basic 123")
	req.Header.Set("TE", "trailers")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("X-Client-Hop", "strip-me")

	// Custom forwarding headers
	req.Header.Set("X-Forwarded-For", "198.51.100.1")
	req.Header.Set("X-Forwarded-Proto", "https")

	// Correlation ID in context
	ctx := observability.WithRequestID(req.Context(), "req-uuid-test-999")
	req = req.WithContext(ctx)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", rec.Code)
	}

	// 1. Verify Hop-By-Hop headers were stripped from upstream request
	for _, hop := range []string{"Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Upgrade", "X-Client-Hop"} {
		if val := capturedHeader.Get(hop); val != "" {
			t.Errorf("hop-by-hop header %q was not stripped from upstream request (val: %q)", hop, val)
		}
	}

	// 2. Verify Forwarding headers on upstream request
	if xff := capturedHeader.Get("X-Forwarded-For"); xff != "198.51.100.1, 203.0.113.195" {
		t.Errorf("expected X-Forwarded-For chain '198.51.100.1, 203.0.113.195', got %q", xff)
	}
	if xRealIP := capturedHeader.Get("X-Real-IP"); xRealIP != "198.51.100.1" {
		t.Errorf("expected X-Real-IP 198.51.100.1 (original client in chain), got %q", xRealIP)
	}
	if xProto := capturedHeader.Get("X-Forwarded-Proto"); xProto != "https" {
		t.Errorf("expected X-Forwarded-Proto https, got %q", xProto)
	}
	if xHost := capturedHeader.Get("X-Forwarded-Host"); xHost != "public.example.com" {
		t.Errorf("expected X-Forwarded-Host public.example.com, got %q", xHost)
	}

	// 3. Verify Host rewritten to upstream target host (changeOrigin: true)
	expectedUpstreamHost := strings.TrimPrefix(upstream.URL, "http://")
	if capturedHost != expectedUpstreamHost {
		t.Errorf("expected Host rewritten to %q, got %q", expectedUpstreamHost, capturedHost)
	}

	// 4. Verify Context Request ID propagation
	if reqID := capturedHeader.Get("X-Request-ID"); reqID != "req-uuid-test-999" {
		t.Errorf("expected X-Request-ID req-uuid-test-999, got %q", reqID)
	}

	// 5. Verify Hop-By-Hop headers stripped from downstream response
	if ka := rec.Header().Get("Keep-Alive"); ka != "" {
		t.Errorf("hop-by-hop header Keep-Alive was forwarded to client: %q", ka)
	}
	if pa := rec.Header().Get("Proxy-Authenticate"); pa != "" {
		t.Errorf("hop-by-hop header Proxy-Authenticate was forwarded to client: %q", pa)
	}
	if rec.Header().Get("X-Valid-Response") != "public-data" {
		t.Errorf("expected response header X-Valid-Response public-data, got %q", rec.Header().Get("X-Valid-Response"))
	}
}

func TestProxy_ErrorHandling(t *testing.T) {
	t.Run("Connection refused returns 502 Bad Gateway JSON envelope", func(t *testing.T) {
		// Use a dead port guaranteed to reject TCP connect
		deadURL := "http://127.0.0.1:59999"
		handler, pool, _, tp := setupTestProxy(t, []string{deadURL}, routing.AlgorithmRoundRobin)
		defer tp.Close()

		req := httptest.NewRequest(http.MethodGet, "/down", nil)
		rec := httptest.NewRecorder()

		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadGateway {
			t.Fatalf("expected 502 Bad Gateway, got %d", rec.Code)
		}

		var resp ProxyErrorResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("failed to decode error response: %v (body: %s)", err, rec.Body.String())
		}

		if resp.Error.StatusCode != 502 {
			t.Errorf("expected error statusCode 502, got %d", resp.Error.StatusCode)
		}
		if !strings.Contains(resp.Error.Message, "Bad Gateway") {
			t.Errorf("unexpected error message: %q", resp.Error.Message)
		}
		if resp.Error.Backend != "backend-1" {
			t.Errorf("expected backend-1, got %q", resp.Error.Backend)
		}

		// Verify connection accounting was released
		b := pool.Backends()[0]
		if b.ActiveConnections() != 0 {
			t.Errorf("expected activeConnections 0 after connect failure, got %d", b.ActiveConnections())
		}
	})

	t.Run("All backends disabled returns 502 Bad Gateway", func(t *testing.T) {
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer upstream.Close()

		handler, pool, _, tp := setupTestProxy(t, []string{upstream.URL}, routing.AlgorithmRoundRobin)
		defer tp.Close()

		// Disable the backend
		pool.Backends()[0].SetAdminState(backend.AdminDisabled)

		req := httptest.NewRequest(http.MethodGet, "/no-backend", nil)
		rec := httptest.NewRecorder()

		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadGateway {
			t.Fatalf("expected 502 Bad Gateway, got %d", rec.Code)
		}
	})
}

func TestProxy_RoutingAlgorithmsIntegration(t *testing.T) {
	counts := make(map[string]*atomic.Int64)
	upstreams := make([]*httptest.Server, 3)
	urls := make([]string, 3)

	for i := 0; i < 3; i++ {
		backendID := fmt.Sprintf("backend-%d", i+1)
		counts[backendID] = &atomic.Int64{}

		bid := backendID
		upstreams[i] = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			counts[bid].Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer upstreams[i].Close()
		urls[i] = upstreams[i].URL
	}

	t.Run("round-robin distribution across 3 upstreams", func(t *testing.T) {
		handler, _, _, tp := setupTestProxy(t, urls, routing.AlgorithmRoundRobin)
		defer tp.Close()

		for i := 0; i < 9; i++ {
			req := httptest.NewRequest(http.MethodGet, "/rr", nil)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("request %d failed: %d", i, rec.Code)
			}
		}

		if counts["backend-1"].Load() != 3 || counts["backend-2"].Load() != 3 || counts["backend-3"].Load() != 3 {
			t.Errorf("expected 3 requests each, got b1=%d, b2=%d, b3=%d",
				counts["backend-1"].Load(), counts["backend-2"].Load(), counts["backend-3"].Load())
		}
	})
}

func TestProxy_ForwardingHeaderSecurity_UntrustedPeerSpoofing(t *testing.T) {
	var capturedHeader http.Header

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedHeader = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	// Only 10.0.0.0/8 is trusted
	cfg := DefaultConfig()
	cfg.TrustedProxies = []string{"10.0.0.0/8"}
	pool, _ := backend.NewPoolFromURLs([]string{upstream.URL})
	engine, _ := routing.NewEngine(pool, routing.AlgorithmRoundRobin, nil)
	tp := NewTransportPool(cfg)
	defer tp.Close()
	handler := NewHandler(engine, tp, nil, cfg)

	// Untrusted client at 198.51.100.77 attempts to spoof internal IPs
	req := httptest.NewRequest(http.MethodGet, "/secure", nil)
	req.RemoteAddr = "198.51.100.77:51234"
	req.Header.Set("X-Forwarded-For", "127.0.0.1, 10.0.0.1, 192.168.1.1")
	req.Header.Set("X-Real-IP", "127.0.0.1")
	req.Header.Set("X-Forwarded-Proto", "https")

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", rec.Code)
	}

	// Verify spoofed headers were discarded because peer is untrusted
	if xff := capturedHeader.Get("X-Forwarded-For"); xff != "198.51.100.77" {
		t.Errorf("expected X-Forwarded-For to be untrusted peer IP '198.51.100.77', got %q", xff)
	}
	if realIP := capturedHeader.Get("X-Real-IP"); realIP != "198.51.100.77" {
		t.Errorf("expected X-Real-IP to be untrusted peer IP '198.51.100.77', got %q", realIP)
	}
	if proto := capturedHeader.Get("X-Forwarded-Proto"); proto != "http" {
		t.Errorf("expected X-Forwarded-Proto http (discarding spoofed https), got %q", proto)
	}
}

func TestProxy_ResponseTrailers(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Trailer", "X-Streaming-Checksum, X-End-Timestamp")
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)

		_, _ = w.Write([]byte("streaming-data-chunk"))
		// Set trailer values after body write
		w.Header().Set(http.TrailerPrefix+"X-Streaming-Checksum", "sha256-dummy")
		w.Header().Set(http.TrailerPrefix+"X-End-Timestamp", "2026-11-30T22:00:00Z")
	}))
	defer upstream.Close()

	handler, _, _, tp := setupTestProxy(t, []string{upstream.URL}, routing.AlgorithmRoundRobin)
	defer tp.Close()

	proxyServer := httptest.NewServer(handler)
	defer proxyServer.Close()

	resp, err := proxyServer.Client().Get(proxyServer.URL + "/trailers")
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()

	// Drain full body to trigger trailer processing
	_, err = io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("failed to read body: %v", err)
	}

	// Verify trailer received on client
	checksum := resp.Trailer.Get("X-Streaming-Checksum")
	if checksum != "sha256-dummy" {
		t.Errorf("expected trailer X-Streaming-Checksum 'sha256-dummy', got %q", checksum)
	}
	endTs := resp.Trailer.Get("X-End-Timestamp")
	if endTs != "2026-11-30T22:00:00Z" {
		t.Errorf("expected trailer X-End-Timestamp '2026-11-30T22:00:00Z', got %q", endTs)
	}
}

func TestProxy_UpgradeHeaderStripped_NoWebSocketHijack(t *testing.T) {
	var capturedHeader http.Header

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedHeader = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("normal-http-response"))
	}))
	defer upstream.Close()

	handler, _, _, tp := setupTestProxy(t, []string{upstream.URL}, routing.AlgorithmRoundRobin)
	defer tp.Close()

	req := httptest.NewRequest(http.MethodGet, "/ws", nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", rec.Code)
	}

	// Upgrade and Connection headers must be stripped per hop-by-hop policy
	if up := capturedHeader.Get("Upgrade"); up != "" {
		t.Errorf("expected Upgrade header to be stripped, got %q", up)
	}
	if conn := capturedHeader.Get("Connection"); conn != "" {
		t.Errorf("expected Connection header to be stripped, got %q", conn)
	}
}

func TestProxy_MidStreamUpstreamFailure(t *testing.T) {
	// Upstream writes headers, sends partial body, and abruptly closes TCP connection
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("partial-start-bytes"))
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		// Force close underlying TCP connection mid-stream
		conn, _, _ := w.(http.Hijacker).Hijack()
		if conn != nil {
			_ = conn.Close()
		}
	}))
	defer upstream.Close()

	handler, pool, _, tp := setupTestProxy(t, []string{upstream.URL}, routing.AlgorithmRoundRobin)
	defer tp.Close()

	proxyServer := httptest.NewServer(handler)
	defer proxyServer.Close()

	resp, err := proxyServer.Client().Get(proxyServer.URL + "/abort-midstream")
	if err == nil {
		// Read until EOF or error
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
	}

	time.Sleep(20 * time.Millisecond)

	// Verify connection accounting was decremented even on mid-stream failure
	b := pool.Backends()[0]
	if b.ActiveConnections() != 0 {
		t.Errorf("expected activeConnections 0 after mid-stream abort, got %d", b.ActiveConnections())
	}
}

func TestProxy_ResponseWriterWrapper_FlushBeforeCommit(t *testing.T) {
	rec := httptest.NewRecorder()
	rw := observability.NewResponseWriterWrapper(rec)

	// Call Flush before WriteHeader or Write
	rw.Flush()

	if !rw.WroteHeader {
		t.Errorf("expected Flush() to commit headers if not yet written")
	}
	if rw.StatusCode != http.StatusOK {
		t.Errorf("expected status 200 OK after flush, got %d", rw.StatusCode)
	}
	if rec.Code != http.StatusOK {
		t.Errorf("expected recorder status 200 OK after flush, got %d", rec.Code)
	}
}

func TestProxy_CircuitBreakerIntegration(t *testing.T) {
	var statusCode atomic.Int32
	statusCode.Store(http.StatusInternalServerError)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		code := int(statusCode.Load())
		w.WriteHeader(code)
		_, _ = io.WriteString(w, fmt.Sprintf(`{"status":%d}`, code))
	}))
	defer upstream.Close()

	handler, pool, _, tp := setupTestProxy(t, []string{upstream.URL}, routing.AlgorithmRoundRobin)
	defer tp.Close()

	cbCfg := resilience.Config{
		Enabled:           true,
		FailureThreshold:  3,
		Cooldown:          100 * time.Millisecond,
		HalfOpenMaxProbes: 1,
	}
	cbManager := resilience.NewManager(pool, cbCfg, nil)
	handler.SetResilienceManager(cbManager)

	b := pool.Backends()[0]

	// 1. Send 2 requests returning 500 -> breaker remains CLOSED
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodGet, "/fail", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("expected 500, got %d", rec.Code)
		}
	}
	if b.CircuitState() != backend.CircuitClosed {
		t.Fatalf("expected CircuitClosed after 2 failures, got %s", b.CircuitState())
	}

	// 2. 3rd failure reaches threshold -> trips to OPEN
	req := httptest.NewRequest(http.MethodGet, "/fail", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", rec.Code)
	}
	if b.CircuitState() != backend.CircuitOpen {
		t.Fatalf("expected CircuitOpen after 3rd failure, got %s", b.CircuitState())
	}

	// 3. Next request should fast-fail with 502 Bad Gateway because only backend is OPEN
	req = httptest.NewRequest(http.MethodGet, "/fail", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 Bad Gateway when backend is OPEN, got %d", rec.Code)
	}

	// 4. Test 4xx neutrality: reset breaker, set status 404, send requests -> breaker must stay CLOSED
	_ = cbManager.Reset(b.ID())
	statusCode.Store(http.StatusNotFound)
	for i := 0; i < 5; i++ {
		req := httptest.NewRequest(http.MethodGet, "/not-found", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected 404, got %d", rec.Code)
		}
	}
	if b.CircuitState() != backend.CircuitClosed {
		t.Fatalf("expected breaker to remain CLOSED after 4xx client errors, got %s", b.CircuitState())
	}

	// 5. Trip to OPEN, wait cooldown, change upstream to 200 OK, verify trial probe closes breaker
	statusCode.Store(http.StatusBadGateway)
	for i := 0; i < 3; i++ {
		req := httptest.NewRequest(http.MethodGet, "/fail", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
	}
	if b.CircuitState() != backend.CircuitOpen {
		t.Fatalf("expected CircuitOpen")
	}

	time.Sleep(120 * time.Millisecond) // Cooldown expires
	statusCode.Store(http.StatusOK)

	// Trial probe request
	req = httptest.NewRequest(http.MethodGet, "/recover", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK on recovery trial probe, got %d", rec.Code)
	}
	if b.CircuitState() != backend.CircuitClosed {
		t.Fatalf("expected CircuitClosed after successful trial probe, got %s", b.CircuitState())
	}
}

func TestProxy_MultipleTrailersPropagatedOnceAndNotOnCopyError(t *testing.T) {
	t.Run("multiple trailers propagated exactly once on clean stream", func(t *testing.T) {
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Add("Trailer", "X-One")
			w.Header().Add("Trailer", "X-Two")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("chunk-1-"))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			_, _ = w.Write([]byte("chunk-2"))
			w.Header().Set("X-One", "val1")
			w.Header().Set("X-Two", "val2")
		}))
		defer upstream.Close()

		handler, _, _, tp := setupTestProxy(t, []string{upstream.URL}, routing.AlgorithmRoundRobin)
		defer tp.Close()

		gw := httptest.NewServer(handler)
		defer gw.Close()

		resp, err := http.Get(gw.URL + "/multi-trailers")
		if err != nil {
			t.Fatalf("GET failed: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()

		if string(body) != "chunk-1-chunk-2" {
			t.Fatalf("unexpected body: %q", string(body))
		}
		if vals := resp.Trailer.Values("X-One"); len(vals) != 1 || vals[0] != "val1" {
			t.Fatalf("expected X-One trailer exactly once with val1, got %v", vals)
		}
		if vals := resp.Trailer.Values("X-Two"); len(vals) != 1 || vals[0] != "val2" {
			t.Fatalf("expected X-Two trailer exactly once with val2, got %v", vals)
		}
	})

	t.Run("trailers not propagated when upstream body copy fails", func(t *testing.T) {
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hj, ok := w.(http.Hijacker)
			if !ok {
				t.Fatal("ResponseWriter does not support Hijacker")
			}
			conn, rw, err := hj.Hijack()
			if err != nil {
				t.Fatalf("Hijack failed: %v", err)
			}
			_, _ = rw.WriteString("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-One\r\n\r\n5\r\nhello\r\n")
			_ = rw.Flush()
			_ = conn.Close()
		}))
		defer upstream.Close()

		handler, _, _, tp := setupTestProxy(t, []string{upstream.URL}, routing.AlgorithmRoundRobin)
		defer tp.Close()

		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/broken-trailer", nil))

		if len(rec.Result().Trailer) != 0 {
			t.Fatalf("expected no trailers propagated on failed copy, got %v", rec.Result().Trailer)
		}
	})
}

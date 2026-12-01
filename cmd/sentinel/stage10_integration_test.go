package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/config"
)

func generateEphemeralCert(t *testing.T, dir string) (certPath, keyPath string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}

	certPath = filepath.Join(dir, "server.crt")
	keyPath = filepath.Join(dir, "server.key")

	certOut, err := os.Create(certPath)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	_ = pem.Encode(certOut, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	_ = certOut.Close()

	keyBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	keyOut, err := os.Create(keyPath)
	if err != nil {
		t.Fatalf("create key: %v", err)
	}
	_ = pem.Encode(keyOut, &pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})
	_ = keyOut.Close()
	return certPath, keyPath
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("freePort: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func TestStage10_TLSStartupMinVersionAndInvalidCerts(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("tls-ok"))
	}))
	defer upstream.Close()

	// 1. Missing/invalid cert must fail startup clearly
	badCfg := config.DefaultConfig()
	badCfg.Backends = []string{upstream.URL}
	badCfg.Redis.Host = "offline"
	badCfg.Mongo.URI = "offline"
	badCfg.Server.Port = freePort(t)
	badCfg.TLS.Enabled = true
	badCfg.TLS.Port = freePort(t)
	badCfg.TLS.CertPath = filepath.Join(t.TempDir(), "missing.crt")
	badCfg.TLS.KeyPath = filepath.Join(t.TempDir(), "missing.key")

	appBad, err := NewApp(badCfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	if _, err := StartServers(badCfg, appBad, nil); err == nil {
		appBad.Close()
		t.Fatalf("expected StartServers to fail with missing TLS certificate")
	}
	appBad.Close()

	// 2. Valid ephemeral cert starts HTTP and HTTPS (TLS 1.2+)
	certPath, keyPath := generateEphemeralCert(t, t.TempDir())
	cfg := config.DefaultConfig()
	cfg.Backends = []string{upstream.URL}
	cfg.Redis.Host = "offline"
	cfg.Mongo.URI = "offline"
	cfg.Security.RateLimit.Enabled = false
	cfg.Security.Anomaly.Enabled = false
	cfg.Server.Port = freePort(t)
	cfg.TLS.Enabled = true
	cfg.TLS.Port = freePort(t)
	cfg.TLS.CertPath = certPath
	cfg.TLS.KeyPath = keyPath
	cfg.TLS.Redirect = false

	app, err := NewApp(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	runner, err := StartServers(cfg, app, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		app.Close()
		t.Fatalf("StartServers: %v", err)
	}
	defer func() { _ = runner.Shutdown(5 * time.Second) }()

	// Verify TLS 1.2+ works
	httpsClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	resp, err := httpsClient.Get(fmt.Sprintf("https://127.0.0.1:%d/hello", cfg.TLS.Port))
	if err != nil {
		t.Fatalf("HTTPS GET failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "tls-ok" {
		t.Fatalf("unexpected HTTPS response: %d %q", resp.StatusCode, string(body))
	}
	if resp.TLS == nil || resp.TLS.Version < tls.VersionTLS12 {
		t.Fatalf("expected TLS 1.2+, got %v", resp.TLS)
	}

	// Verify TLS 1.1 is rejected
	legacyClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
				MaxVersion:         tls.VersionTLS11,
			},
		},
	}
	if _, err := legacyClient.Get(fmt.Sprintf("https://127.0.0.1:%d/hello", cfg.TLS.Port)); err == nil {
		t.Fatalf("expected TLS 1.1 handshake to be rejected")
	}
}

func TestStage10_TLSRedirectSecurityAndOpenRedirectPrevention(t *testing.T) {
	cfg := config.TLSConfig{
		Enabled:      true,
		Port:         8443,
		Redirect:     true,
		AllowedHosts: []string{"localhost", "127.0.0.1"},
	}

	mw := TLSRedirectMiddleware(cfg)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("passed"))
	}))

	// 1. Valid Host preserves path and query
	req1 := httptest.NewRequest(http.MethodGet, "http://localhost:3000/items/42?a=1&b=2", nil)
	req1.Host = "localhost:3000"
	req1.Header.Set("X-Forwarded-Host", "evil.com") // must be ignored!
	rec1 := httptest.NewRecorder()
	mw.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusMovedPermanently || rec1.Header().Get("Location") != "https://localhost:8443/items/42?a=1&b=2" {
		t.Fatalf("unexpected redirect: %d %q", rec1.Code, rec1.Header().Get("Location"))
	}

	// 2. Untrusted Host rejected with 400 (no open redirect / host poisoning)
	reqEvil := httptest.NewRequest(http.MethodGet, "http://evil.com/login", nil)
	reqEvil.Host = "evil.com"
	recEvil := httptest.NewRecorder()
	mw.ServeHTTP(recEvil, reqEvil)
	if recEvil.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for untrusted Host, got %d", recEvil.Code)
	}

	// 3. Protocol-relative //evil.com path normalized
	reqSlash := httptest.NewRequest(http.MethodGet, "http://localhost//evil.com/phish?x=1", nil)
	reqSlash.Host = "localhost"
	recSlash := httptest.NewRecorder()
	mw.ServeHTTP(recSlash, reqSlash)
	loc := recSlash.Header().Get("Location")
	if strings.HasPrefix(loc, "https://localhost:8443//") || !strings.HasPrefix(loc, "https://localhost:8443/evil.com") {
		t.Fatalf("expected normalized single-slash path, got %q", loc)
	}

	// 4. POST uses 308 Permanent Redirect
	reqPost := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/submit", nil)
	reqPost.Host = "127.0.0.1"
	recPost := httptest.NewRecorder()
	mw.ServeHTTP(recPost, reqPost)
	if recPost.Code != http.StatusPermanentRedirect {
		t.Fatalf("expected 308 for POST redirect, got %d", recPost.Code)
	}

	// 5. Healthcheck /api/status/ping is exempt
	reqPing := httptest.NewRequest(http.MethodGet, "http://localhost/api/status/ping", nil)
	reqPing.Host = "localhost"
	recPing := httptest.NewRecorder()
	mw.ServeHTTP(recPing, reqPing)
	if recPing.Code != http.StatusOK {
		t.Fatalf("expected /api/status/ping exempt from redirect, got %d", recPing.Code)
	}

	// 6. Percent-encoded paths and queries preserved without double-escaping
	encodedCases := []struct {
		rawURL   string
		expected string
	}{
		{"http://localhost/a%20b", "https://localhost:8443/a%20b"},
		{"http://localhost/a%2Fb", "https://localhost:8443/a%2Fb"},
		{"http://localhost/items/hello%20world%2B1/sub%2Fpath?q=a%20b&sort=asc", "https://localhost:8443/items/hello%20world%2B1/sub%2Fpath?q=a%20b&sort=asc"},
	}
	for _, tc := range encodedCases {
		req := httptest.NewRequest(http.MethodGet, tc.rawURL, nil)
		req.Host = "localhost"
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		if rec.Code != http.StatusMovedPermanently {
			t.Fatalf("expected 301 for %s, got %d", tc.rawURL, rec.Code)
		}
		if got := rec.Header().Get("Location"); got != tc.expected {
			t.Fatalf("Location mismatch for %s: expected %q, got %q", tc.rawURL, tc.expected, got)
		}
	}
}

func TestStage10_GracefulShutdownDrainsInFlightAndFlushesAnalytics(t *testing.T) {
	inFlightStarted := make(chan struct{})
	releaseInFlight := make(chan struct{})
	var completed atomic.Bool

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			close(inFlightStarted)
			<-releaseInFlight
			completed.Store(true)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("done"))
	}))
	defer upstream.Close()

	cfg := config.DefaultConfig()
	cfg.Backends = []string{upstream.URL}
	// Point Redis & Mongo to unreachable/offline to verify bounded non-hanging shutdown
	cfg.Redis.Host = "offline"
	cfg.Mongo.URI = "offline"
	cfg.Security.RateLimit.Enabled = false
	cfg.Security.Anomaly.Enabled = false
	cfg.Server.Port = freePort(t)

	app, err := NewApp(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	app.HealthMonitor.Start()

	runner, err := StartServers(cfg, app, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		app.Close()
		t.Fatalf("StartServers: %v", err)
	}

	var reqErr error
	var reqResp *http.Response
	reqDone := make(chan struct{})
	go func() {
		defer close(reqDone)
		reqResp, reqErr = http.Get(fmt.Sprintf("http://127.0.0.1:%d/slow", cfg.Server.Port))
	}()

	<-inFlightStarted

	shutdownDone := make(chan error, 1)
	go func() {
		shutdownDone <- runner.Shutdown(5 * time.Second)
	}()

	// Let Shutdown begin draining, then release slow upstream response
	time.Sleep(50 * time.Millisecond)
	close(releaseInFlight)

	<-reqDone
	if reqErr != nil {
		t.Fatalf("in-flight request failed during graceful shutdown: %v", reqErr)
	}
	reqResp.Body.Close()
	if !completed.Load() {
		t.Fatalf("expected in-flight request to complete before shutdown")
	}

	if err := <-shutdownDone; err != nil {
		t.Fatalf("Shutdown returned error: %v", err)
	}

	// Analytics event from the in-flight request must be flushed into memory store
	logsCount, _ := app.AnalyticsStore.MemoryCounts()
	if logsCount < 1 {
		t.Fatalf("expected >= 1 flushed analytics log after Shutdown, got %d", logsCount)
	}

	// Repeated and concurrent App.Close() calls must be safe and non-blocking
	var closeWG sync.WaitGroup
	for i := 0; i < 4; i++ {
		closeWG.Add(1)
		go func() {
			defer closeWG.Done()
			app.Close()
		}()
	}
	closeWG.Wait()

	// Repeated HealthMonitor.Stop() is safe after shutdown
	app.HealthMonitor.Stop()
}

func TestStage10_ShutdownTimeoutForcesClose(t *testing.T) {
	handlerEntered := make(chan struct{})
	handlerExited := make(chan struct{})
	releaseHandler := make(chan struct{})

	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/hung" {
			w.WriteHeader(http.StatusOK)
			return
		}
		close(handlerEntered)
		<-releaseHandler
		close(handlerExited)
	})
	upstreamSrv := httptest.NewServer(upstream)
	defer upstreamSrv.Close()

	cfg := config.DefaultConfig()
	cfg.Backends = []string{upstreamSrv.URL}
	cfg.Redis.Host = "offline"
	cfg.Mongo.URI = "offline"
	cfg.Security.RateLimit.Enabled = false
	cfg.Security.Anomaly.Enabled = false
	cfg.Server.Port = freePort(t)
	cfg.TLS.Enabled = false // HTTP-only ServerRunner configuration

	app, err := NewApp(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	app.HealthMonitor.Start()

	runner, err := StartServers(cfg, app, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		app.Close()
		t.Fatalf("StartServers: %v", err)
	}

	clientErrCh := make(chan error, 1)
	go func() {
		client := &http.Client{Timeout: 5 * time.Second}
		resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/hung", cfg.Server.Port))
		if resp != nil {
			resp.Body.Close()
		}
		clientErrCh <- err
	}()

	<-handlerEntered

	start := time.Now()
	shutErr := runner.Shutdown(80 * time.Millisecond)
	elapsed := time.Since(start)

	// Unblock upstream handler so no goroutine leaks
	close(releaseHandler)
	<-handlerExited

	if shutErr == nil || !errors.Is(shutErr, context.DeadlineExceeded) {
		t.Fatalf("expected Shutdown error wrapping context.DeadlineExceeded, got %v", shutErr)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("Shutdown took too long (%v); expected bounded timeout + force close", elapsed)
	}

	// Active client connection must have been forcefully closed
	select {
	case cErr := <-clientErrCh:
		if cErr == nil {
			t.Fatalf("expected client request error after forced server close, got nil")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("client connection was not forcefully closed on shutdown timeout")
	}
}

func TestStage10_SlowHealthProbeBoundedShutdown(t *testing.T) {
	probeEntered := make(chan struct{})
	releaseProbe := make(chan struct{})
	defer close(releaseProbe)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			select {
			case <-probeEntered:
			default:
				close(probeEntered)
			}
			select {
			case <-releaseProbe:
			case <-r.Context().Done():
			case <-time.After(5 * time.Second):
			}
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	cfg := config.DefaultConfig()
	cfg.Backends = []string{upstream.URL}
	cfg.Redis.Host = "offline"
	cfg.Mongo.URI = "offline"
	cfg.Health.Interval = 30 * time.Millisecond
	cfg.Health.Timeout = 20 * time.Millisecond
	// Override monitor timeout indirectly via fast interval; probe blocks on server until canceled
	app, err := NewApp(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	app.HealthMonitor.Start()

	<-probeEntered

	closeCtx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	app.CloseWithContext(closeCtx)
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("expected CloseWithContext to bound slow health probe shutdown, took %v", elapsed)
	}
}

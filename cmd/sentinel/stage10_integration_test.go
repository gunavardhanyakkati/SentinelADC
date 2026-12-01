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

	"github.com/gunavardhanyakkati/sentinel-adc/internal/anomaly"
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

type countingLogHandler struct {
	mu    sync.Mutex
	msgs  map[string]int
	inner slog.Handler
}

func newCountingLogHandler() *countingLogHandler {
	return &countingLogHandler{
		msgs:  make(map[string]int),
		inner: slog.NewTextHandler(io.Discard, nil),
	}
}

func (h *countingLogHandler) Enabled(ctx context.Context, level slog.Level) bool { return true }
func (h *countingLogHandler) Handle(ctx context.Context, r slog.Record) error {
	h.mu.Lock()
	h.msgs[r.Message]++
	h.mu.Unlock()
	return h.inner.Handle(ctx, r)
}
func (h *countingLogHandler) WithAttrs(attrs []slog.Attr) slog.Handler { return h }
func (h *countingLogHandler) WithGroup(name string) slog.Handler       { return h }
func (h *countingLogHandler) Count(msg string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.msgs[msg]
}

func TestStage10_AppCloseWithContextOverallDeadlineAndConcurrency(t *testing.T) {
	t.Run("anomaly_and_health_share_overall_deadline", func(t *testing.T) {
		healthEntered := make(chan struct{})
		releaseHealth := make(chan struct{})
		var healthOnce atomic.Bool

		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/health" {
				if healthOnce.CompareAndSwap(false, true) {
					close(healthEntered)
				}
				select {
				case <-releaseHealth:
				case <-r.Context().Done():
				case <-time.After(5 * time.Second):
				}
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer upstream.Close()
		defer close(releaseHealth)

		cfg := config.DefaultConfig()
		cfg.Backends = []string{upstream.URL}
		cfg.Redis.Host = "offline"
		cfg.Mongo.URI = "offline"
		cfg.Health.Interval = 20 * time.Millisecond
		cfg.Health.Timeout = 2 * time.Second
		cfg.Security.Anomaly.Enabled = true
		cfg.Security.Anomaly.ZThreshold = 1.5
		cfg.Security.Anomaly.Alpha = 0.3
		cfg.Security.Anomaly.WindowDuration = 10 * time.Millisecond
		cfg.Security.Anomaly.EvalInterval = 5 * time.Millisecond

		app, err := NewApp(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err != nil {
			t.Fatalf("NewApp: %v", err)
		}

		// Register blocking listener BEFORE recording traffic (NewApp already starts AnomalyDetector)
		anomalyEntered := make(chan struct{})
		releaseAnomaly := make(chan struct{})
		defer close(releaseAnomaly)
		var anomalyOnce atomic.Bool
		app.AnomalyDetector.OnAnomaly(func(ev anomaly.AnomalyEvent) {
			if anomalyOnce.CompareAndSwap(false, true) {
				close(anomalyEntered)
			}
			<-releaseAnomaly
		})

		// Establish anomaly baseline, then trigger a spike whose listener blocks
		for i := 0; i < 5; i++ {
			app.AnomalyDetector.RecordRequest("10.9.9.9")
		}
		time.Sleep(25 * time.Millisecond)
		app.AnomalyDetector.EvaluateWindows()

		for i := 0; i < 500; i++ {
			app.AnomalyDetector.RecordRequest("10.9.9.9")
		}

		app.HealthMonitor.Start()

		<-healthEntered
		<-anomalyEntered

		// Overall 150ms deadline must bound BOTH HealthMonitor and AnomalyDetector together
		overallCtx, overallCancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer overallCancel()
		start := time.Now()
		app.CloseWithContext(overallCtx)
		elapsed := time.Since(start)
		if elapsed > 600*time.Millisecond {
			t.Fatalf("expected overall deadline to bound all subsystems, took %v", elapsed)
		}
	})

	t.Run("concurrent_callers_short_deadline_returns_promptly_and_cleanup_once", func(t *testing.T) {
		logHandler := newCountingLogHandler()

		cfg := config.DefaultConfig()
		cfg.Backends = []string{"http://127.0.0.1:1"}
		cfg.Redis.Host = "offline"
		cfg.Mongo.URI = "offline"
		cfg.Security.Anomaly.Enabled = true
		cfg.Security.Anomaly.ZThreshold = 1.5
		cfg.Security.Anomaly.Alpha = 0.3
		cfg.Security.Anomaly.WindowDuration = 10 * time.Millisecond
		cfg.Security.Anomaly.EvalInterval = 5 * time.Millisecond

		app, err := NewApp(cfg, slog.New(logHandler))
		if err != nil {
			t.Fatalf("NewApp: %v", err)
		}

		anomalyEntered := make(chan struct{})
		releaseAnomaly := make(chan struct{})
		var anomalyOnce atomic.Bool
		app.AnomalyDetector.OnAnomaly(func(ev anomaly.AnomalyEvent) {
			if anomalyOnce.CompareAndSwap(false, true) {
				close(anomalyEntered)
			}
			<-releaseAnomaly
		})

		for i := 0; i < 5; i++ {
			app.AnomalyDetector.RecordRequest("10.8.8.8")
		}
		time.Sleep(25 * time.Millisecond)
		app.AnomalyDetector.EvaluateWindows()

		for i := 0; i < 500; i++ {
			app.AnomalyDetector.RecordRequest("10.8.8.8")
		}
		<-anomalyEntered

		// Long-deadline caller initiates shutdown and waits while AnomalyDetector is blocked
		longDone := make(chan struct{})
		go func() {
			defer close(longDone)
			longCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			app.CloseWithContext(longCtx)
		}()

		// Give the long-deadline caller a moment to enter runShutdown, then invoke short-deadline callers
		shortCtx, shortCancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
		defer shortCancel()
		shortStart := time.Now()
		app.CloseWithContext(shortCtx)
		if elapsed := time.Since(shortStart); elapsed > 300*time.Millisecond {
			close(releaseAnomaly)
			t.Fatalf("short-deadline CloseWithContext blocked too long (%v)", elapsed)
		}

		// Additional concurrent callers must not deadlock
		var extraWG sync.WaitGroup
		for i := 0; i < 4; i++ {
			extraWG.Add(1)
			go func() {
				defer extraWG.Done()
				cCtx, cCancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cCancel()
				app.CloseWithContext(cCtx)
			}()
		}

		// Unblock anomaly callback so long-deadline and extra callers finish cleanly
		close(releaseAnomaly)
		<-longDone
		extraWG.Wait()

		if count := logHandler.Count("Active health monitor stopped cleanly"); count != 1 {
			t.Fatalf("expected cleanup to run exactly once, got %d health monitor stop logs", count)
		}
	})
}

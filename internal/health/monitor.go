package health

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/backend"
)

// MonitorConfig configures the periodic active health-checking loop.
type MonitorConfig struct {
	Interval            time.Duration
	Timeout             time.Duration
	Path                string
	MaxConcurrentProbes int
}

// DefaultMonitorConfig provides production defaults matching Node.js config.health.
func DefaultMonitorConfig() MonitorConfig {
	return MonitorConfig{
		Interval:            5 * time.Second,
		Timeout:             3 * time.Second,
		Path:                "/health",
		MaxConcurrentProbes: 20,
	}
}

// Monitor periodically issues HTTP GET health checks directly to each upstream backend.
//
// Invariant Guarantees:
// 1. Probes bypass the reverse proxy entirely — no proxy headers, no retry mechanism triggered.
// 2. Probes DO NOT increment user-facing ActiveConnections on the Backend.
// 3. Dedicated reusable *http.Client with shared transport — no transport allocation per probe.
// 4. Response bodies are always drained to io.Discard and closed to avoid socket leaks.
// 5. Lifecycle managed: Start() spawns a background goroutine; Stop() cancels all active contexts and waits.
type Monitor struct {
	pool   *backend.Pool
	store  *Store
	cfg    MonitorConfig
	logger *slog.Logger
	client *http.Client

	mu      sync.Mutex
	running bool
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

// NewMonitor initializes a new active HealthMonitor.
func NewMonitor(pool *backend.Pool, store *Store, cfg MonitorConfig, logger *slog.Logger) *Monitor {
	if cfg.Interval <= 0 {
		cfg.Interval = 5 * time.Second
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 3 * time.Second
	}
	if cfg.Path == "" {
		cfg.Path = "/health"
	}
	if !strings.HasPrefix(cfg.Path, "/") {
		cfg.Path = "/" + cfg.Path
	}
	if cfg.MaxConcurrentProbes <= 0 {
		cfg.MaxConcurrentProbes = 20
	}
	if logger == nil {
		logger = slog.Default()
	}

	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   cfg.Timeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   10,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   cfg.Timeout,
		ResponseHeaderTimeout: cfg.Timeout,
		ExpectContinueTimeout: 1 * time.Second,
		DisableKeepAlives:     false,
	}

	client := &http.Client{
		Transport: transport,
		Timeout:   cfg.Timeout,
	}

	return &Monitor{
		pool:   pool,
		store:  store,
		cfg:    cfg,
		logger: logger,
		client: client,
	}
}

// Start begins periodic background health monitoring.
func (m *Monitor) Start() {
	m.mu.Lock()
	if m.running {
		m.mu.Unlock()
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	m.cancel = cancel
	m.running = true
	m.mu.Unlock()

	m.logger.Info("Starting active health monitor",
		slog.Duration("interval", m.cfg.Interval),
		slog.Duration("timeout", m.cfg.Timeout),
		slog.String("path", m.cfg.Path),
	)

	m.wg.Add(1)
	go m.runLoop(ctx)
}

// Stop terminates the background monitor loop and cancels all ongoing health-check requests.
func (m *Monitor) Stop() {
	m.StopWithContext(context.Background())
}

// StopWithContext terminates the background monitor loop, cancels active probes,
// and waits for completion bounded by ctx.
func (m *Monitor) StopWithContext(ctx context.Context) {
	m.mu.Lock()
	if !m.running {
		m.mu.Unlock()
		return
	}
	m.running = false
	if m.cancel != nil {
		m.cancel()
	}
	m.mu.Unlock()

	done := make(chan struct{})
	go func() {
		m.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-ctx.Done():
		select {
		case <-done:
		case <-time.After(100 * time.Millisecond):
		}
	}

	if m.client != nil {
		m.client.CloseIdleConnections()
	}
	m.logger.Info("Active health monitor stopped cleanly")
}

// CheckAll executes a single synchronous scan across all backends in the pool.
func (m *Monitor) CheckAll(ctx context.Context) {
	if m.pool == nil {
		return
	}

	backends := m.pool.Backends()
	if len(backends) == 0 {
		return
	}

	sem := make(chan struct{}, m.cfg.MaxConcurrentProbes)
	var wg sync.WaitGroup

	for _, b := range backends {
		if b.IsRemoved() {
			continue
		}

		select {
		case <-ctx.Done():
			return
		case sem <- struct{}{}:
		}

		wg.Add(1)
		go func(target *backend.Backend) {
			defer wg.Done()
			defer func() { <-sem }()
			m.checkBackend(ctx, target)
		}(b)
	}

	wg.Wait()
}

func (m *Monitor) runLoop(ctx context.Context) {
	defer m.wg.Done()

	// Initial scan immediately
	m.CheckAll(ctx)

	ticker := time.NewTicker(m.cfg.Interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.CheckAll(ctx)
		}
	}
}

func (m *Monitor) checkBackend(ctx context.Context, b *backend.Backend) {
	checkURL := strings.TrimRight(b.URL(), "/") + m.cfg.Path

	reqCtx, reqCancel := context.WithTimeout(ctx, m.cfg.Timeout)
	defer reqCancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, checkURL, nil)
	if err != nil {
		m.logger.Error("Failed to build health check request",
			slog.String("backend", b.ID()),
			slog.Any("error", err),
		)
		m.store.RecordResult(b.ID(), false, 0, 0, err.Error())
		return
	}

	req.Header.Set("User-Agent", "SentinelADC-HealthMonitor/1.0")
	req.Header.Set("Accept", "*/*")

	start := time.Now()
	resp, err := m.client.Do(req)
	elapsed := time.Since(start)

	if err != nil {
		errMsg := err.Error()
		if reqCtx.Err() == context.DeadlineExceeded {
			errMsg = "health check timed out"
		} else if ctx.Err() == context.Canceled {
			// Monitor stopping
			return
		}

		m.logger.Warn("Health check failed",
			slog.String("backend", b.ID()),
			slog.String("url", checkURL),
			slog.Duration("latency", elapsed),
			slog.String("error", errMsg),
		)
		m.store.RecordResult(b.ID(), false, elapsed, 0, errMsg)
		return
	}

	// Always discard remaining body and close response
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		m.logger.Debug("Health check passed",
			slog.String("backend", b.ID()),
			slog.String("url", checkURL),
			slog.Int("status", resp.StatusCode),
			slog.Duration("latency", elapsed),
		)
		m.store.RecordResult(b.ID(), true, elapsed, resp.StatusCode, "")
	} else {
		errMsg := fmt.Sprintf("HTTP %d", resp.StatusCode)
		m.logger.Warn("Health check returned non-2xx status",
			slog.String("backend", b.ID()),
			slog.String("url", checkURL),
			slog.Int("status", resp.StatusCode),
			slog.Duration("latency", elapsed),
		)
		m.store.RecordResult(b.ID(), false, elapsed, resp.StatusCode, errMsg)
	}
}

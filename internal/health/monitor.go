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
	started bool
	stopped bool
	cancel  context.CancelFunc
	doneCh  chan struct{}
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
// Start is idempotent and will not restart a monitor after Stop or StopWithContext has begun.
func (m *Monitor) Start() {
	m.mu.Lock()
	if m.started || m.stopped {
		m.mu.Unlock()
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	m.cancel = cancel
	m.started = true
	m.doneCh = make(chan struct{})
	m.wg.Add(1)
	m.mu.Unlock()

	m.logger.Info("Starting active health monitor",
		slog.Duration("interval", m.cfg.Interval),
		slog.Duration("timeout", m.cfg.Timeout),
		slog.String("path", m.cfg.Path),
	)

	go m.runLoop(ctx)
}

// Stop terminates the background monitor loop and cancels all ongoing health-check requests.
func (m *Monitor) Stop() {
	_ = m.StopWithContext(context.Background())
}

// StopWithContext terminates the background monitor loop, cancels active probes,
// and waits for actual completion bounded by ctx. Concurrent callers share the same
// completion channel; a caller whose ctx expires returns ctx.Err() promptly while
// later or longer-lived callers continue waiting for actual monitor and probe exit.
func (m *Monitor) StopWithContext(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}

	m.mu.Lock()
	if !m.stopped {
		m.stopped = true
		if m.cancel != nil {
			m.cancel()
		}
		if !m.started && m.doneCh == nil {
			m.doneCh = make(chan struct{})
			close(m.doneCh)
		}
	}
	done := m.doneCh
	m.mu.Unlock()

	select {
	case <-done:
		if m.client != nil {
			m.client.CloseIdleConnections()
		}
		m.logger.Info("Active health monitor stopped cleanly")
		return nil
	case <-ctx.Done():
		if m.client != nil {
			m.client.CloseIdleConnections()
		}
		m.logger.Warn("Active health monitor shutdown deadline expired before all probes exited",
			slog.Any("error", ctx.Err()),
		)
		return ctx.Err()
	}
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

loop:
	for _, b := range backends {
		if b.IsRemoved() {
			continue
		}
		if ctx.Err() != nil {
			break loop
		}

		select {
		case <-ctx.Done():
			break loop
		case sem <- struct{}{}:
		}

		if ctx.Err() != nil {
			<-sem
			break loop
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
	defer close(m.doneCh)
	defer m.wg.Done()

	// Initial scan immediately
	m.CheckAll(ctx)

	ticker := time.NewTicker(m.cfg.Interval)
	defer ticker.Stop()

	for {
		if ctx.Err() != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if ctx.Err() != nil {
				return
			}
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

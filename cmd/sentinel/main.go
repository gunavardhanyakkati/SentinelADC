package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/analytics"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/anomaly"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/backend"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/cache"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/config"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/health"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/idempotency"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/metrics"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/observability"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/proxy"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/ratelimit"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/resilience"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/routing"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/security"
)

// PingResponse represents the contract for GET /api/status/ping
type PingResponse struct {
	Status    string `json:"status"`
	Timestamp string `json:"timestamp"`
}

// PingHandler responds with {"status": "ok", "timestamp": "<ISO-8601>"}
func PingHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	resp := PingResponse{
		Status:    "ok",
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		slog.ErrorContext(r.Context(), "Failed to encode ping response", slog.Any("error", err))
	}
}

// isProtectedEndpoint determines if a canonical request path requires authentication and admin authorization.
func isProtectedEndpoint(p string) bool {
	clean := path.Clean(p)
	if clean == "/api/admin" || strings.HasPrefix(clean, "/api/admin/") {
		return true
	}
	if clean == "/api/analytics" || strings.HasPrefix(clean, "/api/analytics/") {
		return true
	}
	if clean == "/api/resilience" || strings.HasPrefix(clean, "/api/resilience/") {
		return true
	}
	if clean == "/api/cache" || strings.HasPrefix(clean, "/api/cache/") {
		return true
	}
	if clean == "/api/security/events" ||
		clean == "/api/security/blocklist" ||
		strings.HasPrefix(clean, "/api/security/blocklist/") ||
		clean == "/api/security/stats" ||
		clean == "/api/security/anomalies" ||
		strings.HasPrefix(clean, "/api/security/anomalies/") ||
		clean == "/api/security/ratelimit" ||
		strings.HasPrefix(clean, "/api/security/ratelimit/") {
		return true
	}
	if strings.HasSuffix(clean, "/override") || strings.Contains(clean, "/override") {
		return true
	}
	return false
}

// App encapsulates all application subsystems and their HTTP router.
type App struct {
	Router             http.Handler
	Pool               *backend.Pool
	DrainManager       *backend.DrainManager
	RoutingEngine      *routing.Engine
	HealthStore        *health.Store
	HealthMonitor      *health.Monitor
	Resilience         *resilience.Manager
	TransportPool      *proxy.TransportPool
	ProxyHandler       *proxy.Handler
	IdempotencyManager *idempotency.Manager
	AuditLogger        *security.AuditLogger
	IPBlocklist        *security.IPBlocklist
	HeaderValidator    *security.HeaderValidator
	WAF                *security.WAF
	JWTService         *security.JWTService
	SecurityHandler    *security.SecurityHandler
	RateLimiter        ratelimit.Limiter
	AnomalyDetector    *anomaly.Detector
	CacheStore         cache.Store
	MetricsStore       *metrics.Store
	MetricsExporter    *metrics.Exporter
	AnalyticsStore     *analytics.Store
	AnalyticsCollector *analytics.Collector
	AnalyticsWorker    *analytics.Worker
	analyticsShutdown  time.Duration
	closeOnce          sync.Once
	closeDone          chan struct{}
}

// NewApp initializes and wires together all core subsystems according to configuration.
func NewApp(cfg config.Config, logger *slog.Logger) (*App, error) {
	if logger == nil {
		logger = slog.Default()
	}

	pool, err := backend.NewPoolFromURLs(cfg.Backends)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize backend pool: %w", err)
	}

	drainManager := backend.NewDrainManager(pool)
	backendHandler := backend.NewHandler(pool, drainManager)

	routingEngine, err := routing.NewEngine(pool, routing.AlgorithmRoundRobin, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize routing engine: %w", err)
	}
	adminHandler := routing.NewAdminHandler(routingEngine)

	healthStore := health.NewStore(pool, health.StoreConfig{
		HistoryLimit:       20,
		UnhealthyThreshold: cfg.Health.UnhealthyThreshold,
		HealthyThreshold:   cfg.Health.HealthyThreshold,
	})
	healthHandler := health.NewHandler(healthStore, pool)

	monitorConfig := health.MonitorConfig{
		Interval: cfg.Health.Interval,
		Timeout:  cfg.Health.Timeout,
		Path:     cfg.Health.Path,
	}
	healthMonitor := health.NewMonitor(pool, healthStore, monitorConfig, logger)

	cbConfig := resilience.Config{
		Enabled:           cfg.Security.CircuitBreaker.Enabled,
		FailureThreshold:  cfg.Security.CircuitBreaker.FailureThreshold,
		Cooldown:          cfg.Security.CircuitBreaker.Cooldown,
		HalfOpenMaxProbes: cfg.Security.CircuitBreaker.HalfOpenMaxProbes,
	}
	resilienceManager := resilience.NewManager(pool, cbConfig, logger)
	resilienceHandler := resilience.NewHandler(resilienceManager)

	// Initialize Security Subsystems
	auditLogger := security.NewAuditLogger(cfg.Security.AuditBufferSize, logger)
	ipBlocklist := security.NewIPBlocklist(auditLogger)
	headerValidator := security.NewHeaderValidator(auditLogger)

	wafConfig := security.WAFConfig{
		Enabled:        cfg.Security.WAFEnabled,
		BodyInspection: cfg.Security.WAFBodyInspection,
		MaxBodyBytes:   cfg.Security.WAFMaxBodyBytes,
	}
	wafEngine := security.NewWAF(wafConfig, auditLogger)

	jwtSecret := cfg.Security.JWTSecret
	if jwtSecret == "" {
		jwtSecret = "sentinel-adc-dev-secret-change-in-production"
	}
	jwtService, err := security.NewJWTService(jwtSecret, auditLogger)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize JWT service: %w", err)
	}

	securityHandler := security.NewSecurityHandler(
		auditLogger,
		ipBlocklist,
		jwtService,
		cfg.Security.AdminUsername,
		cfg.Security.AdminPassword,
		cfg.Security.JWTExpiry,
	)

	// Rate Limiter & Anomaly Detector subsystems
	rateLimiter := ratelimit.NewDistributedLimiter(
		cfg.Security.RateLimit,
		cfg.Redis,
		auditLogger,
		logger,
		time.Now,
	)
	rateLimitHandler := ratelimit.NewHandler(rateLimiter)

	anomalyDetector := anomaly.NewDetector(
		cfg.Security.Anomaly,
		rateLimiter,
		auditLogger,
		logger,
		time.Now,
	)
	anomalyDetector.Start()
	anomalyHandler := anomaly.NewHandler(anomalyDetector)

	// Response Cache subsystem
	cacheStore := cache.NewDistributedStore(cfg.Cache, cfg.Redis, logger, time.Now)
	cacheHandler := cache.NewHandler(cacheStore, time.Now)

	// Analytics & Metrics subsystems
	analyticsStore := analytics.NewStore(cfg.Mongo, logger, time.Now)
	analyticsCollector := analytics.NewCollector(
		analyticsStore,
		cfg.Mongo.QueueSize,
		cfg.Mongo.BatchSize,
		cfg.Mongo.FlushInterval,
		time.Now,
	)
	analyticsWorker := analytics.NewWorker(analyticsStore, analytics.DefaultRollupInterval, logger, time.Now)
	analyticsWorker.Start()
	analyticsHandler := analytics.NewHandler(analyticsStore, time.Now)

	metricsStore := metrics.NewStore(pool, metrics.DefaultWindow, metrics.DefaultHistoryLimit, time.Now)
	metricsExporter := metrics.NewExporter(pool, metricsStore, cacheStore, auditLogger, analyticsCollector.Dropped)
	metricsHandler := metrics.NewHandler(metricsStore, metricsExporter, time.Now)
	statusHandler := NewStatusHandler(pool, routingEngine, metricsStore, time.Now(), time.Now)

	apiMux := http.NewServeMux()
	apiMux.HandleFunc("GET /api/status", statusHandler.HandleGetStatus)
	apiMux.HandleFunc("GET /api/status/ping", PingHandler)
	backendHandler.RegisterRoutes(apiMux)
	adminHandler.RegisterRoutes(apiMux)
	healthHandler.RegisterRoutes(apiMux)
	resilienceHandler.RegisterRoutes(apiMux)
	securityHandler.RegisterRoutes(apiMux)
	rateLimitHandler.RegisterRoutes(apiMux, nil)
	anomalyHandler.RegisterRoutes(apiMux, nil)
	cacheHandler.RegisterRoutes(apiMux, nil)
	metricsHandler.RegisterAPIRoutes(apiMux)
	analyticsHandler.RegisterRoutes(apiMux, nil)

	// Protected route middleware for sensitive administration endpoints
	authAdminMiddleware := func(next http.Handler) http.Handler {
		return jwtService.AuthenticateMiddleware()(security.RequireRoleMiddleware("admin")(next))
	}

	protectedAPIMux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isProtectedEndpoint(r.URL.Path) {
			authAdminMiddleware(apiMux).ServeHTTP(w, r)
			return
		}
		apiMux.ServeHTTP(w, r)
	})

	proxyCfg := proxy.DefaultConfig()
	proxyCfg.RetryEnabled = cfg.Proxy.RetryEnabled
	proxyCfg.MaxRetries = cfg.Proxy.MaxRetries
	proxyCfg.RetryBaseDelay = cfg.Proxy.RetryBaseDelay
	proxyCfg.RetryMaxDelay = cfg.Proxy.RetryMaxDelay
	proxyCfg.RetryMethods = cfg.Proxy.RetryMethods

	transportPool := proxy.NewTransportPool(proxyCfg)
	proxyHandler := proxy.NewHandler(routingEngine, transportPool, logger, proxyCfg, resilienceManager)
	proxyHandler.SetTransactionObserver(func(backendID string, statusCode int, duration time.Duration, isError bool) {
		metricsStore.RecordTransaction(backendID, duration, isError)
		metricsExporter.RecordBackendTransaction(backendID, statusCode, duration, isError)
	})

	var idempManager *idempotency.Manager
	if cfg.Idempotency.Enabled {
		for _, bid := range cfg.Idempotency.SupportedBackendIDs {
			if b, err := pool.Get(bid); err == nil && b != nil {
				b.SetIdempotencySupported(true)
			}
		}
		var idempStore idempotency.Store
		if cfg.Redis.Host != "offline" && cfg.Redis.Host != "" && rateLimiter != nil && rateLimiter.Client() != nil {
			idempStore = idempotency.NewRedisStore(rateLimiter.Client(), nil)
		}
		if idempStore == nil && !cfg.Idempotency.FailClosed {
			idempStore = idempotency.NewMemoryStore(10000, time.Now)
		}
		idempCfg := idempotency.DefaultConfig()
		idempCfg.Enabled = cfg.Idempotency.Enabled
		idempCfg.HeaderName = cfg.Idempotency.HeaderName
		idempCfg.TTL = cfg.Idempotency.TTL
		idempCfg.LeaseDuration = cfg.Idempotency.LeaseDuration
		idempCfg.MaxKeyLength = cfg.Idempotency.MaxKeyLength
		idempCfg.MaxResponseBytes = cfg.Idempotency.MaxResponseBytes
		idempCfg.MaxRequestBytes = cfg.Idempotency.MaxRequestBytes
		idempCfg.InProgressWait = cfg.Idempotency.InProgressWait
		idempCfg.RetryEnabled = cfg.Idempotency.RetryEnabled
		idempCfg.FailClosed = cfg.Idempotency.FailClosed
		idempCfg.KeyPrefix = cfg.Idempotency.KeyPrefix
		idempCfg.SupportedRoutes = cfg.Idempotency.SupportedRoutes
		idempCfg.SupportedBackendIDs = cfg.Idempotency.SupportedBackendIDs
		idempCfg.UnauthScopeMode = cfg.Idempotency.UnauthScopeMode

		idempManager = idempotency.NewManager(idempCfg, idempStore, metricsExporter, logger)
		proxyHandler.SetIdempotencyManager(idempManager, metricsExporter)
	}
	cachedProxyHandler := cache.Middleware(cacheStore, cache.MiddlewareOptions{
		KeyPrefix:    cfg.Cache.KeyPrefix,
		MaxTTL:       cfg.Cache.TTL,
		MaxBodyBytes: cfg.Cache.MaxBodyBytes,
		NowFn:        time.Now,
	})(proxyHandler)

	// Gateway dispatch: /metrics (Prometheus), /api/* (local), and all other paths proxy to backends.
	gatewayHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/metrics" && r.Method == http.MethodGet {
			metricsHandler.PrometheusHandler().ServeHTTP(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/api" {
			protectedAPIMux.ServeHTTP(w, r)
			return
		}
		cachedProxyHandler.ServeHTTP(w, r)
	})

	trustedChecker, _ := observability.NewTrustedProxyChecker([]string{"127.0.0.1/32", "::1/128"})

	// Security middleware chain assembled in proper order (matches Node.js pipeline):
	// PanicRecovery -> ResponseTimer -> ClientIP -> RequestID -> RequestLogger -> Blocklist -> HeaderValidator -> RateLimiter -> AnomalyDetector -> WAF
	middlewares := []func(http.Handler) http.Handler{
		observability.PanicRecoveryMiddleware(logger, cfg.IsDev()),
		observability.ResponseTimerMiddleware(),
		observability.ClientIPMiddleware(trustedChecker),
		observability.RequestIDMiddleware(),
		observability.RequestLoggerMiddleware(logger),
		observability.SecurityHeadersMiddleware(cfg.SecurityHeaders),
		observability.CORSMiddleware(cfg.CORS),
		metricsExporter.Middleware(),
		analyticsCollector.Middleware(),
	}

	if cfg.Security.BlocklistEnabled {
		middlewares = append(middlewares, ipBlocklist.Middleware())
	}
	if cfg.Security.HeaderValidationEnabled {
		middlewares = append(middlewares, headerValidator.Middleware())
	}
	if cfg.Security.RateLimit.Enabled {
		middlewares = append(middlewares, ratelimit.Middleware(rateLimiter, auditLogger, cfg.Security.RateLimit.ExemptPaths))
	}
	if cfg.Security.Anomaly.Enabled {
		middlewares = append(middlewares, anomalyDetector.Middleware())
	}
	if cfg.Security.WAFEnabled {
		middlewares = append(middlewares, wafEngine.Middleware())
	}

	chain := observability.MiddlewareChain(middlewares...)

	return &App{
		Router:             chain(gatewayHandler),
		Pool:               pool,
		DrainManager:       drainManager,
		RoutingEngine:      routingEngine,
		HealthStore:        healthStore,
		HealthMonitor:      healthMonitor,
		Resilience:         resilienceManager,
		TransportPool:      transportPool,
		ProxyHandler:       proxyHandler,
		IdempotencyManager: idempManager,
		AuditLogger:        auditLogger,
		IPBlocklist:        ipBlocklist,
		HeaderValidator:    headerValidator,
		WAF:                wafEngine,
		JWTService:         jwtService,
		SecurityHandler:    securityHandler,
		RateLimiter:        rateLimiter,
		AnomalyDetector:    anomalyDetector,
		CacheStore:         cacheStore,
		MetricsStore:       metricsStore,
		MetricsExporter:    metricsExporter,
		AnalyticsStore:     analyticsStore,
		AnalyticsCollector: analyticsCollector,
		AnalyticsWorker:    analyticsWorker,
		analyticsShutdown:  cfg.Mongo.ShutdownTimeout,
		closeDone:          make(chan struct{}),
	}, nil
}

// Close gracefully stops all background subsystem workers and external client connections.
// Repeated and concurrent calls are safe and block until shutdown has completed.
func (a *App) Close() {
	a.CloseWithContext(context.Background())
}

// CloseWithContext executes the ordered subsystem shutdown bounded by ctx's deadline:
// 1. Stop analytics producer & flush within remaining budget
// 2. Stop aggregation worker, health monitor, and anomaly detector
// 3. Close MongoDB, Redis rate-limiter, and cache resources
// 4. Close idle backend transport connections
//
// Shutdown is initiated at most once in a background goroutine using the initiating
// caller's context. Each caller waits until either all cleanup completes (closeDone)
// or its own ctx is canceled/expires. If a caller's ctx expires first, CloseWithContext
// returns promptly while the initiated shutdown goroutine finishes remaining cleanup
// and closes closeDone upon completion.
func (a *App) CloseWithContext(ctx context.Context) {
	if a.closeDone == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	a.closeOnce.Do(func() {
		go a.runShutdown(ctx)
	})

	select {
	case <-a.closeDone:
	case <-ctx.Done():
	}
}

func (a *App) runShutdown(ctx context.Context) {
	defer close(a.closeDone)

	if a.AnalyticsCollector != nil {
		timeout := a.analyticsShutdown
		if timeout <= 0 {
			timeout = 3 * time.Second
		}
		if dl, ok := ctx.Deadline(); ok {
			rem := time.Until(dl)
			if rem <= 0 {
				timeout = time.Millisecond
			} else if rem < timeout {
				timeout = rem
			}
		} else if ctx.Err() != nil {
			timeout = time.Millisecond
		}
		a.AnalyticsCollector.Stop(timeout)
	}
	if a.AnalyticsWorker != nil {
		wCtx, wCancel := context.WithTimeout(ctx, 2*time.Second)
		a.AnalyticsWorker.StopWithContext(wCtx)
		wCancel()
	}
	if a.HealthMonitor != nil {
		mCtx, mCancel := context.WithTimeout(ctx, 2*time.Second)
		_ = a.HealthMonitor.StopWithContext(mCtx)
		mCancel()
	}
	if a.AnomalyDetector != nil {
		aCtx, aCancel := context.WithTimeout(ctx, 2*time.Second)
		_ = a.AnomalyDetector.StopWithContext(aCtx)
		aCancel()
	}
	if a.AnalyticsStore != nil {
		dbCtx, dbCancel := context.WithTimeout(ctx, 2*time.Second)
		_ = a.AnalyticsStore.Close(dbCtx)
		dbCancel()
	}
	if a.RateLimiter != nil {
		_ = a.RateLimiter.Close()
	}
	if a.CacheStore != nil {
		_ = a.CacheStore.Close()
	}
	if a.TransportPool != nil {
		_ = a.TransportPool.Close()
	}
}

// SetupRouter creates the root HTTP handler and components for backwards compatibility in tests.
func SetupRouter(cfg config.Config, logger *slog.Logger) (http.Handler, *backend.Pool, *routing.Engine, error) {
	app, err := NewApp(cfg, logger)
	if err != nil {
		return nil, nil, nil, err
	}
	return app.Router, app.Pool, app.RoutingEngine, nil
}

// TLSRedirectMiddleware redirects plain HTTP requests to HTTPS when TLS and Redirect are enabled.
//
// Security guarantees:
//   - Never trusts X-Forwarded-Host.
//   - Validates Host against cfg.AllowedHosts (rejecting untrusted or malformed hosts with 400).
//   - Normalizes leading slashes in path and preserves query string to prevent open redirects.
//   - Exempts GET /api/status/ping so container HTTP health checks succeed when redirect is active;
//     /api/status/ping returns only {"status":"ok","timestamp":...} without sensitive data or auth.
func TLSRedirectMiddleware(tlsCfg config.TLSConfig) func(http.Handler) http.Handler {
	allowed := make(map[string]struct{}, len(tlsCfg.AllowedHosts))
	for _, h := range tlsCfg.AllowedHosts {
		allowed[strings.ToLower(strings.TrimSpace(h))] = struct{}{}
	}
	if len(allowed) == 0 {
		allowed["localhost"] = struct{}{}
		allowed["127.0.0.1"] = struct{}{}
		allowed["::1"] = struct{}{}
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !tlsCfg.Enabled || !tlsCfg.Redirect || r.TLS != nil {
				next.ServeHTTP(w, r)
				return
			}

			if r.Method == http.MethodGet && r.URL.Path == "/api/status/ping" {
				next.ServeHTTP(w, r)
				return
			}

			rawHost := strings.TrimSpace(r.Host)
			if rawHost == "" || strings.ContainsAny(rawHost, "@ \t\r\n/\\") {
				http.Error(w, "Invalid Host header", http.StatusBadRequest)
				return
			}

			hostOnly := rawHost
			if h, _, err := net.SplitHostPort(rawHost); err == nil {
				hostOnly = h
			} else if strings.HasPrefix(rawHost, "[") && strings.HasSuffix(rawHost, "]") {
				hostOnly = strings.TrimSuffix(strings.TrimPrefix(rawHost, "["), "]")
			}
			hostLower := strings.ToLower(hostOnly)
			if _, ok := allowed[hostLower]; !ok {
				http.Error(w, "Untrusted Host header", http.StatusBadRequest)
				return
			}

			targetHost := hostOnly
			if strings.Contains(hostOnly, ":") {
				targetHost = "[" + hostOnly + "]"
			}
			if tlsCfg.Port != 443 {
				targetHost = fmt.Sprintf("%s:%d", targetHost, tlsCfg.Port)
			}

			cleanPath := "/" + strings.TrimLeft(r.URL.Path, "/")
			cleanRawPath := "/" + strings.TrimLeft(r.URL.EscapedPath(), "/")
			target := url.URL{
				Scheme:   "https",
				Host:     targetHost,
				Path:     cleanPath,
				RawPath:  cleanRawPath,
				RawQuery: r.URL.RawQuery,
			}

			status := http.StatusMovedPermanently
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				status = http.StatusPermanentRedirect
			}
			http.Redirect(w, r, target.String(), status)
		})
	}
}

// ServerRunner manages the HTTP and optional HTTPS listeners and their coordinated shutdown.
type ServerRunner struct {
	HTTPServer  *http.Server
	HTTPSServer *http.Server
	HTTPAddr    string
	HTTPSAddr   string
	app         *App
	logger      *slog.Logger
}

// StartServers binds HTTP (and HTTPS when TLS is enabled, validating certificates first)
// and begins serving in background goroutines.
func StartServers(cfg config.Config, app *App, logger *slog.Logger) (*ServerRunner, error) {
	if logger == nil {
		logger = slog.Default()
	}

	var tlsConfig *tls.Config
	if cfg.TLS.Enabled {
		cert, err := tls.LoadX509KeyPair(cfg.TLS.CertPath, cfg.TLS.KeyPath)
		if err != nil {
			return nil, fmt.Errorf("failed to load TLS certificate/key (%s, %s): %w", cfg.TLS.CertPath, cfg.TLS.KeyPath, err)
		}
		tlsConfig = &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
		}
	}

	httpHandler := app.Router
	if cfg.TLS.Enabled && cfg.TLS.Redirect {
		httpHandler = TLSRedirectMiddleware(cfg.TLS)(app.Router)
	}

	httpLn, err := net.Listen("tcp", fmt.Sprintf(":%d", cfg.Server.Port))
	if err != nil {
		return nil, fmt.Errorf("failed to bind HTTP listener on port %d: %w", cfg.Server.Port, err)
	}

	httpSrv := &http.Server{
		Handler:           httpHandler,
		ReadHeaderTimeout: 5 * time.Second,
	}

	var httpsLn net.Listener
	var httpsSrv *http.Server
	if cfg.TLS.Enabled {
		rawLn, err := net.Listen("tcp", fmt.Sprintf(":%d", cfg.TLS.Port))
		if err != nil {
			_ = httpLn.Close()
			return nil, fmt.Errorf("failed to bind HTTPS listener on port %d: %w", cfg.TLS.Port, err)
		}
		httpsLn = tls.NewListener(rawLn, tlsConfig)
		httpsSrv = &http.Server{
			Handler:           app.Router,
			TLSConfig:         tlsConfig,
			ReadHeaderTimeout: 5 * time.Second,
		}
	}

	runner := &ServerRunner{
		HTTPServer:  httpSrv,
		HTTPSServer: httpsSrv,
		HTTPAddr:    httpLn.Addr().String(),
		app:         app,
		logger:      logger,
	}

	go func() {
		if err := httpSrv.Serve(httpLn); err != nil && err != http.ErrServerClosed {
			logger.Error("HTTP server terminated unexpectedly", slog.Any("error", err))
		}
	}()

	if httpsSrv != nil && httpsLn != nil {
		runner.HTTPSAddr = httpsLn.Addr().String()
		go func() {
			if err := httpsSrv.Serve(httpsLn); err != nil && err != http.ErrServerClosed {
				logger.Error("HTTPS server terminated unexpectedly", slog.Any("error", err))
			}
		}()
	}

	return runner, nil
}

// Shutdown stops accepting new connections on HTTP and HTTPS listeners, drains in-flight
// requests, and closes all application subsystems within an overall bounded deadline.
func (sr *ServerRunner) Shutdown(overallTimeout time.Duration) error {
	if overallTimeout <= 0 {
		overallTimeout = 10 * time.Second
	}
	overallCtx, cancel := context.WithTimeout(context.Background(), overallTimeout)
	defer cancel()

	var wg sync.WaitGroup
	var srvErr error
	var errMu sync.Mutex

	shutdownSrv := func(name string, srv *http.Server) {
		if srv == nil {
			return
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := srv.Shutdown(overallCtx); err != nil {
				closeErr := srv.Close()
				errMu.Lock()
				if closeErr != nil {
					srvErr = errors.Join(srvErr, fmt.Errorf("%s shutdown: %w (force close: %v)", name, err, closeErr))
				} else {
					srvErr = errors.Join(srvErr, fmt.Errorf("%s shutdown: %w", name, err))
				}
				errMu.Unlock()
			}
		}()
	}

	shutdownSrv("http", sr.HTTPServer)
	shutdownSrv("https", sr.HTTPSServer)
	wg.Wait()

	if sr.app != nil {
		sr.app.CloseWithContext(overallCtx)
	}
	return srvErr
}

func main() {
	cfg, err := config.LoadFromEnv()
	if err != nil {
		fmt.Fprintf(os.Stderr, "FATAL: Configuration error: %v\n", err)
		os.Exit(1)
	}

	logger := observability.NewLogger(cfg.Logging, os.Stdout)
	slog.SetDefault(logger)

	app, err := NewApp(cfg, logger)
	if err != nil {
		logger.Error("Failed to initialize application", slog.Any("error", err))
		os.Exit(1)
	}

	runner, err := StartServers(cfg, app, logger)
	if err != nil {
		app.Close()
		logger.Error("Failed to start server listeners", slog.Any("error", err))
		os.Exit(1)
	}

	// Start background health monitor after listeners are bound
	app.HealthMonitor.Start()

	logger.Info("SentinelADC (Go) started",
		slog.String("httpAddr", runner.HTTPAddr),
		slog.String("httpsAddr", runner.HTTPSAddr),
		slog.Bool("tlsEnabled", cfg.TLS.Enabled),
		slog.Bool("tlsRedirect", cfg.TLS.Redirect),
		slog.String("env", cfg.Server.Env),
		slog.Int("backends", app.Pool.Len()),
		slog.String("algorithm", app.RoutingEngine.CurrentAlgorithm()),
	)

	stopCtx, stopCancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopCancel()

	<-stopCtx.Done()
	logger.Info("Shutdown signal received, shutting down gracefully...")

	if err := runner.Shutdown(10 * time.Second); err != nil {
		logger.Error("Graceful shutdown completed with errors", slog.Any("error", err))
	} else {
		logger.Info("SentinelADC shutdown complete")
	}
}

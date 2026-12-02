# SentinelADC Architecture (Go)

This document describes the architecture of the Go implementation of **SentinelADC** (`cmd/sentinel` and `internal/*`), including initialization, request lifecycle, subsystem interactions, and graceful shutdown.

---

## 1. Application Initialization & Dependency Wiring

`NewApp(cfg, logger)` in [main.go](../cmd/sentinel/main.go) constructs all subsystems in dependency order:

1. **Backend Pool & Draining**: `backend.NewPoolFromURLs(cfg.Backends)` creates `backend-1..N` with staggered initial weights (`3, 2, 1...` matching Node.js) and attaches `backend.NewDrainManager(pool)`.
2. **Routing Engine**: `routing.NewEngine(pool, AlgorithmRoundRobin, nil)` initializes the 5 load-balancing strategies and atomic consistent-hash ring cache.
3. **Health & Resilience**: `health.NewStore` (20-sample sliding window), `health.NewMonitor` (active `/health` prober), and `resilience.NewManager` (per-backend circuit breakers).
4. **Security Pipeline**: `security.NewAuditLogger` (100-event ring), `security.NewIPBlocklist`, `security.NewHeaderValidator`, `security.NewWAF`, `security.NewJWTService` (HS256), and `security.NewSecurityHandler`.
5. **Rate Limiting & Anomaly Detection**: `ratelimit.NewDistributedLimiter` (Redis Lua + 32-shard memory fallback) and `anomaly.NewDetector` (10s window / 5s eval ticker, started immediately).
6. **Response Cache**: `cache.NewDistributedStore` (Redis hash + bounded LRU memory fallback).
7. **Analytics & Metrics**: `analytics.NewStore` (MongoDB + bounded memory fallback), `analytics.NewCollector` (bounded async channel + batch writer), `analytics.NewWorker` (10s 1-minute rollup ticker), `metrics.NewStore` (60s/100-sample scoring), and `metrics.NewExporter` (dedicated `prometheus.NewRegistry()`).
8. **Reverse Proxy**: `proxy.NewTransportPool` + `proxy.NewHandler` wired with `resilienceManager` and `SetTransactionObserver` (feeding `metrics.Store` and `metrics.Exporter` only on actual upstream transactions).

---

## 2. HTTP & HTTPS Server Startup

`StartServers(cfg, app, logger)` manages listeners:

- When `cfg.TLS.Enabled` is `true`, `tls.LoadX509KeyPair(cfg.TLS.CertPath, cfg.TLS.KeyPath)` is called **before** binding any TCP port. Missing or invalid certificates abort startup immediately.
- `tls.Config` enforces `MinVersion: tls.VersionTLS12` (supporting TLS 1.2 and TLS 1.3).
- The HTTP listener binds `:<PORT>`; if `TLS_ENABLED=true` and `TLS_REDIRECT=true`, it wraps `app.Router` with `TLSRedirectMiddleware(cfg.TLS)`.
- The HTTPS listener binds `:<TLS_PORT>` via `tls.NewListener` (cleaning up the HTTP listener if HTTPS binding fails).
- `app.HealthMonitor.Start()` starts after listeners are bound.

---

## 3. Request Lifecycle & Middleware Order

Every incoming request traverses the exact middleware chain assembled in [main.go](../cmd/sentinel/main.go):

```mermaid
flowchart TD
  IN["Incoming HTTP / HTTPS"] --> REDIR["TLSRedirectMiddleware (HTTP only, if TLS_REDIRECT=true)"]
  REDIR --> PANIC["PanicRecoveryMiddleware"]
  PANIC --> TIMER["ResponseTimerMiddleware (X-Response-Time)"]
  TIMER --> CIP["ClientIPMiddleware (TrustedProxyChecker)"]
  CIP --> RID["RequestIDMiddleware (X-Request-ID / X-Correlation-ID)"]
  RID --> LOG["RequestLoggerMiddleware (slog)"]
  LOG --> SECHDR["SecurityHeadersMiddleware (nosniff, X-Frame-Options, CSP, TLS HSTS)"]
  SECHDR --> CORS["CORSMiddleware (Origin Allowlist & Preflight)"]
  CORS --> MET["MetricsExporter.Middleware (HTTP counters/histogram)"]
  MET --> ANCOL["AnalyticsCollector.Middleware (non-blocking enqueue)"]
  ANCOL --> BLK["IPBlocklist.Middleware"]
  BLK --> HDR["HeaderValidator.Middleware"]
  HDR --> RL["RateLimiter.Middleware"]
  RL --> ANOM["AnomalyDetector.Middleware"]
  ANOM --> WAF["WAF.Middleware"]
  WAF --> DISP{"gatewayHandler"}
  DISP -->|"GET /metrics"| PROM["Prometheus /metrics"]
  DISP -->|"/api or /api/*"| APIMUX{"isProtectedEndpoint?"}
  APIMUX -->|"Yes"| AUTH["JWT Auth + RequireRole('admin')"] --> API["apiMux"]
  APIMUX -->|"No"| API
  DISP -->|"All other paths"| CACHE["cache.Middleware (Singleflight + Store)"]
  CACHE -->|"HIT"| RESP["Write Cached Response (no backend acquired)"]
  CACHE -->|"MISS / BYPASS"| PROXY["proxy.Handler -> routing.Engine -> TransportPool -> Backend"]
```

---

## 4. Core Architectural Guarantees

- **Independent Backend State Dimensions**: `AdminState` (admin APIs), `DrainState` (`DrainManager`), `HealthState` (`HealthStore`), and `CircuitState` (`resilience.Manager`) are owned independently under per-backend `RWMutex` + atomic `activeConnections`, avoiding global locks during routing or network I/O.
- **Trusted Proxy Policy**: `ClientIPMiddleware` and `proxy.Handler` use `observability.TrustedProxyChecker` (defaulting to loopback `127.0.0.1/32`, `::1/128`), stripping spoofed `X-Forwarded-*` headers from untrusted peers.
- **HTTP vs. Backend Instrumentation Separation**: `MetricsExporter.Middleware()` counts every HTTP request once; `proxy.Handler`'s `TransactionObserverFunc` records backend metrics only when an upstream transaction occurs (cache hits never increment backend counters).
- **Non-Blocking Telemetry**: `AnalyticsCollector.Enqueue` uses a non-blocking `select` on a bounded channel (`4,096` default), incrementing `Dropped()` when saturated rather than blocking proxy traffic.

---

## 5. Graceful Shutdown & Resource Ownership

`ServerRunner.Shutdown(10s)` and `App.CloseWithContext(overallCtx)` enforce a single shared shutdown budget:

```mermaid
flowchart TD
  SIG["SIGINT / SIGTERM"] --> SRV["1. HTTP & HTTPS Server.Shutdown(overallCtx) in parallel"]
  SRV -->|"Timeout"| FORCE["Force srv.Close() & join errors"]
  SRV -->|"Drained"| ACOL["2. AnalyticsCollector.Stop(remaining) — stop enqueue & flush batch"]
  FORCE --> ACOL
  ACOL --> AWRK["3. AnalyticsWorker.StopWithContext(wCtx) — finish or cancel 1m rollup"]
  AWRK --> HMON["4. HealthMonitor.StopWithContext(mCtx) — cancel & join probes, CloseIdleConnections()"]
  HMON --> ADET["5. AnomalyDetector.StopWithContext(aCtx) — stop EWMA evaluation loop"]
  ADET --> DB["6. Close AnalyticsStore (MongoDB), RateLimiter (Redis), CacheStore (Redis)"]
  DB --> TP["7. TransportPool.Close() — CloseIdleConnections()"]
```

- `App.Close()` / `App.CloseWithContext(ctx)` initiate `runShutdown(ctx)` at most once via `sync.Once` in a dedicated goroutine, and each caller waits on `select { case <-a.closeDone: case <-ctx.Done(): }`. A short-deadline caller returns promptly when its own context expires while longer-lived callers wait for actual completion.
- Subsystem contexts (`wCtx`, `mCtx`, `aCtx`, `dbCtx`) are derived directly from `ctx` via `context.WithTimeout(ctx, 2*time.Second)` so they never extend the caller's overall deadline.
- `AnalyticsCollector` remains open while `http.Server.Shutdown` drains in-flight requests, ensuring completing requests can still enqueue analytics events before the collector flushes.
- **Limitation**: If an arbitrary `OnAnomaly` listener callback or non-cancelable HTTP probe blocks past `ctx.Done()`, Go cannot forcibly terminate that goroutine; `StopWithContext` returns `ctx.Err()` by the deadline and prevents the subsystem from restarting.

For detailed behavior of each subsystem, see [SUBSYSTEMS.md](SUBSYSTEMS.md) and [FLOW_DIAGRAMS.md](FLOW_DIAGRAMS.md).

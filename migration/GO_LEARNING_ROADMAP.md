# Go Learning Roadmap for SentinelADC

> **Migration Status**: **Complete (Stages 0–10).** This reference roadmap was created during migration planning and is retained alongside the completed Go codebase (`cmd/sentinel/`, `internal/*`).

This roadmap is scoped strictly to the Go concepts required to build, debug, and maintain the Go rewrite of SentinelADC—ordered from highest-impact daily mechanics to specialized networking/concurrency internals.

---

## Priority 1 (Critical — Core Proxy, HTTP Pipeline & Concurrency)

### 1. `net/http` Server, Handler Composition & `http.ServeMux` (Go 1.22+)
- **Why it is needed**: Replaces Express (`app.js`) and all `*Routes.js` routers without framework magic.
- **Where it will appear**: `cmd/sentinel/main.go`, `internal/api/router.go`, all `internal/api/*.go` handlers, `internal/observability/middleware.go`.
- **What you should understand**:
  - `http.Handler` interface (`ServeHTTP(http.ResponseWriter, *http.Request)`) and `http.HandlerFunc` adapter.
  - Middleware wrapping pattern `func(http.Handler) http.Handler` and why execution order is outermost-to-innermost.
  - Go 1.22+ method+wildcard patterns (`"PUT /api/admin/backends/{id}/weight"`, `r.PathValue("id")`).
  - Server timeouts (`ReadHeaderTimeout`, `ReadTimeout`, `WriteTimeout`, `IdleTimeout`) and why leaving `WriteTimeout` unbounded vs bounded affects `/slow` and streaming responses.
- **Common mistakes**:
  - Calling `w.WriteHeader` after `w.Write` (ignored, logs `http: superfluous response.WriteHeader call`) or setting headers after `WriteHeader` (silently dropped!).
  - Forgetting `return` after writing a `401`/`403`/`429` error in middleware, causing downstream handlers to still run.
- **Interview questions**:
  - How does Go's `net/http` handle concurrency compared to Node.js's single-threaded event loop? (Goroutine per connection + `netpoller` epoll/kqueue/IOCP integration).
  - Why must `SetHeader` happen before `WriteHeader` or `Write`?

### 2. `net/http/httputil.ReverseProxy` & `http.Transport` Pooling
- **Why it is needed**: Replaces `http-proxy-middleware` and Node's `http.Agent` (`keepAliveAgent`).
- **Where it will appear**: `internal/proxy/proxy.go`, `internal/proxy/headers.go`.
- **What you should understand**:
  - `ReverseProxy.Rewrite` (Go 1.20+ replacement for `Director`), `ModifyResponse`, and `ErrorHandler`.
  - Why `Rewrite` strips inbound `X-Forwarded-*` by default via `ProxyRequest.SetXForwarded()`—and how to preserve/append `X-Forwarded-For` intentionally to match SentinelADC's behaviour.
  - `http.Transport` tuning: `MaxIdleConns`, `MaxIdleConnsPerHost` (default is only `2` in Go stdlib—a huge performance trap!), `MaxConnsPerHost`, `IdleConnTimeout`, `ResponseHeaderTimeout`.
  - Why **one** `*http.Transport` must be shared rather than created per request (creating a new `Transport` per request leaks sockets and disables keep-alive!).
- **Common mistakes**:
  - Leaving `MaxIdleConnsPerHost` at default `2`, causing massive TCP handshake churn under 100 concurrent connections.
  - Modifying `r.Body` in WAF without restoring `r.Body = io.NopCloser(bytes.NewReader(bodyBytes))` and `r.GetBody`.
  - Trying to retry inside `ErrorHandler` after bytes were already flushed to `http.ResponseWriter`.
- **Interview questions**:
  - Why is Go's default `http.DefaultTransport.MaxIdleConnsPerHost = 2` a bottleneck for reverse proxies?
  - How does `httputil.ReverseProxy` propagate client disconnects to upstream backends?

### 3. `context.Context` Cancellation, Deadlines & Request-Scoped Values
- **Why it is needed**: Replaces Node's `AsyncLocalStorage`, `AbortController`, and manual timeout cleanup.
- **Where it will appear**: `internal/observability/context.go`, `internal/health/monitor.go`, `internal/proxy/proxy.go`, `internal/cache/service.go`, `internal/analytics/*`, `cmd/sentinel/main.go`.
- **What you should understand**:
  - `r.Context()` lifecycle (cancelled automatically when client disconnects or server shuts down).
  - `context.WithTimeout` / `context.WithCancel` and **always** calling `defer cancel()` to avoid timer/goroutine leaks.
  - Unexported struct key types (`type ctxKey struct{}`) for `context.WithValue` (`CorrelationID`) so keys cannot collide across packages.
- **Common mistakes**:
  - Storing mutable request state or huge dependencies in `context.Value` instead of using explicit parameters/structs.
  - Using `r.Context()` for async fire-and-forget writes that should finish after the response (or ignoring `ctx.Done()` in retry backoff sleeps).
- **Interview questions**:
  - Why shouldn't you use string keys in `context.WithValue`?
  - What happens in `ReverseProxy` when the downstream client closes its TCP connection mid-request?

### 4. Synchronization: `sync.Mutex`, `sync.RWMutex`, `sync/atomic` & Race Detector
- **Why it is needed**: Node.js is single-threaded; Go runs HTTP handlers and background workers in parallel across all CPU cores. Unsynchronized maps crash Go (`fatal error: concurrent map read and map write`).
- **Where it will appear**: `internal/backend/pool.go`, `internal/routing/*`, `internal/resilience/*`, `internal/security/*`, `internal/metrics/store.go`, `internal/cache/service.go`.
- **What you should understand**:
  - `atomic.Int64` / `atomic.Uint64` / `atomic.Pointer` for lock-free counters (`activeConnections`, RoundRobin index, cached consistent hash ring).
  - `sync.RWMutex` for read-mostly structures (`IPBlocklist`, `BackendPool` snapshots) vs `sync.Mutex` for state machines (`CircuitBreaker`, `WeightedRoundRobin`, `TokenBucket` memory map).
  - Returning **copies/snapshots** from locked getters (never returning pointers to internal slices/maps mutated later!).
  - Running `go test -race` and understanding happens-before guarantees.
- **Common mistakes**:
  - Lock inversion deadlocks (e.g., `DrainManager` locking `DrainManager.mu` then `Backend.mu`, while `Proxy` locks `Backend.mu` then calls `DrainManager`).
  - Copying a struct containing a `sync.Mutex` by value (`go vet` catches this!).
  - Calling `RLock()` recursively from a goroutine while another goroutine waits on `Lock()` (causes deadlock in Go's `RWMutex`!).
- **Interview questions**:
  - When do you choose `sync/atomic` over `sync.Mutex`?
  - Why is recursive `RLock()` dangerous in Go?

---

## Priority 2 (High — Background Workers, Streams, Graceful Shutdown & IO)

### 5. Goroutines, Channels, `time.Ticker` & `errgroup`
- **Why it is needed**: Replaces `setInterval`, `Promise.all`, and unbounded fire-and-forget async calls.
- **Where it will appear**: `internal/health/monitor.go`, `internal/security/anomaly.go`, `internal/security/ratelimiter.go`, `internal/analytics/collector.go`, `internal/analytics/aggregator.go`.
- **What you should understand**:
  - Stopping `time.NewTicker` (`defer ticker.Stop()`) inside a `select { case <-ticker.C: ... case <-ctx.Done(): return }` loop.
  - Bounded worker channels (`chan RequestLog`) with `select { case ch <- rec: default: dropped.Inc() }` for backpressure instead of spawning a goroutine per request.
  - `errgroup.Group` for concurrent per-backend health checks (`CheckAll`).
- **Common mistakes**:
  - Forgetting `ticker.Stop()` or leaking goroutines with no exit condition on `ctx.Done()`.
  - Sending to a closed channel or closing a channel from the receiver side.
- **Interview questions**:
  - How do you prevent an analytics database slowdown from saturating gateway memory or goroutines in Go?

### 6. `http.ResponseWriter` Wrapping & `io` Interfaces
- **Why it is needed**: Replaces monkey-patching `res.write` and `res.end` in `responseTimer.js` and `cacheMiddleware.js`.
- **Where it will appear**: `internal/observability/middleware.go` (`ResponseTimer`), `internal/cache/middleware.go` (`responseRecorder` teeing), `internal/security/waf.go`.
- **What you should understand**:
  - Embedding or wrapping `http.ResponseWriter`, tracking `statusCode` (default `200` if `Write` is called without `WriteHeader`), and bounding buffered cache bytes.
  - Preserving optional `http.Flusher` / `http.Hijacker` interfaces (via `http.ResponseController` in Go 1.20+ or `Unwrap() http.ResponseWriter`) so streaming/WebSockets don't break!
  - Always draining/closing `resp.Body` (`defer resp.Body.Close()`) in `healthMonitor`'s `http.Client` so keep-alive connections can be reused.
- **Common mistakes**:
  - Wrapping `http.ResponseWriter` without implementing `Unwrap() http.ResponseWriter`, breaking `http.ResponseController` or WebSocket `Hijack`.
  - Forgetting to close `resp.Body` in health checks, leaking TCP sockets and FDs.
- **Interview questions**:
  - How does `http.ResponseController` (`Unwrap()`) solve wrapper composition in modern Go?

### 7. Graceful Shutdown (`os/signal` & `http.Server.Shutdown`)
- **Why it is needed**: Replaces Node's incomplete `SIGTERM` handler and ensures zero dropped requests on both HTTP and HTTPS listeners.
- **Where it will appear**: `cmd/sentinel/main.go`.
- **What you should understand**:
  - `signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)`.
  - Ordering: stop accepting new connections (`httpSrv.Shutdown`, `httpsSrv.Shutdown`) → cancel worker context & `wg.Wait()` → drain analytics channel → close Redis & Mongo clients.
- **Common mistakes**:
  - Cancelling the root `ctx` (or `BaseContext`) **before** `Server.Shutdown` completes, prematurely aborting in-flight proxied requests!
- **Interview questions**:
  - Why must `Server.Shutdown` run with a separate timeout context rather than the already-cancelled signal context?

---

## Priority 3 (Domain-Specific Libraries & Production Polish)

### 8. `log/slog` Custom Handlers
- **Why it is needed**: Replaces Winston + `AsyncLocalStorage` correlation injection.
- **Where it will appear**: `internal/observability/logger.go`.
- **What you should understand**: `slog.Handler` interface (`Enabled`, `Handle`, `WithAttrs`, `WithGroup`), wrapping `slog.NewJSONHandler` / `slog.NewTextHandler` to extract `CorrelationID` from `ctx` in `Handle(ctx, record)`.
- **Common mistakes**: Calling `r.Clone()` improperly or mutating shared `slog.Record` slices concurrently.

### 9. `crypto/tls`, `crypto/md5` & `encoding/binary`
- **Why it is needed**: TLS 1.2/1.3 listener configuration and binary-exact Consistent Hashing parity with Node.js.
- **Where it will appear**: `cmd/sentinel/main.go`, `internal/routing/consistent_hash.go`.
- **What you should understand**:
  - `tls.Config{MinVersion: tls.VersionTLS12}` and `ListenAndServeTLS(certPath, keyPath)`.
  - `md5.Sum([]byte(key))` + `binary.BigEndian.Uint32(sum[:4])` matching Node's `hash.readUInt32BE(0)`.
- **Common mistakes**: Using `LittleEndian` instead of `BigEndian` (breaks hash ring parity with Node!).

### 10. `go-redis/v9` Scripting (`redis.NewScript`), `mongo-driver/v2`, `golang-jwt/jwt/v5` & Prometheus
- **Why it is needed**: Distributed rate limiting, response caching, analytics rollups, admin JWT auth, and `/metrics` exposition.
- **Where it will appear**: `internal/cache/service.go`, `internal/security/{ratelimiter,jwt}.go`, `internal/analytics/store.go`, `internal/metrics/prometheus.go`.
- **What you should understand**:
  - `redis.NewScript(TOKEN_BUCKET_LUA).Run(ctx, rdb, keys, args...)` (handles `EVALSHA` + `NOSCRIPT` retry automatically) and `rdb.Scan` iteration instead of blocking `KEYS`.
  - `jwt.ParseWithClaims(..., jwt.WithValidMethods([]string{"HS256"}))` to prevent algorithm-confusion attacks.
  - `prometheus.NewCounterVec` / `prometheus.NewHistogramVec` cardinality pitfalls (never put unbounded `req.URL.Path` or client IP as Prometheus labels!).
- **Common mistakes**: Using client IP or raw URL path as a Prometheus metric label (causes unbounded time-series memory explosion).
- **Interview questions**:
  - Why does `go-redis` `NewScript` improve throughput over raw `EVAL`?
  - Why must Prometheus labels have bounded cardinality?

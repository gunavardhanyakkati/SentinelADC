# SentinelADC Comprehensive Feature Inventory & Behaviour Specification

> **Archival Pre-Migration Specification (Stages 0–10 + 10.1–10.2 Hardening Complete).**  
> This document is retained as the pre-migration Node.js feature inventory and initial migration proposal. Its *"Expected behaviour after migration"* notes reflect pre-migration proposals rather than final Go behavior (for example, §2.2 proposed an idempotent retry loop that the final Go proxy intentionally omitted). For verified current Go endpoints, configuration, and behavior, see [docs/API.md](../docs/API.md), [docs/CONFIGURATION.md](../docs/CONFIGURATION.md), and [docs/SUBSYSTEMS.md](../docs/SUBSYSTEMS.md).

This document catalogues **every** feature in SentinelADC—major and minor—verified against the actual Node.js source code. For each feature, current quirks and expected post-migration Go behaviour are specified explicitly so no behaviour is silently lost or altered unintentionally.

---

## 1. Core Infrastructure & Configuration

### 1.1 Centralized Environment Configuration
- **Existing implementation files**: `src/config/index.js`, `.env`, `.env.example`
- **Current behaviour**: Loads `.env` via `dotenv.config()`, parses env vars into a domain-structured object (`server`, `tls`, `logging`, `backends`, `loadBalancing`, `health`, `redis`, `cache`, `mongo`, `security`, `cors`), freezes top-level and 1-level nested objects (`rateLimit`, `anomaly`, `circuitBreaker` remain unfrozen). Uses `parseInt(..., 10) || default` (so `"0"` falls back to default). `REDIS_URL=offline` or `REDIS_HOST=offline` triggers in-memory Redis fallback in `cacheService.js`.
- **Configuration options**: `PORT` (3000), `NODE_ENV` (development), `TLS_ENABLED` (false), `TLS_PORT` (8443), `TLS_KEY_PATH` (`./certs/server.key`), `TLS_CERT_PATH` (`./certs/server.crt`), `TLS_REDIRECT` (false), `LOG_LEVEL` (info), `LOG_FORMAT` (json), `BACKENDS` (4001..4003), `LB_ALGORITHM` (round-robin), `STICKY_SESSION` (false, unused), `HEALTH_CHECK_INTERVAL` (5000), `HEALTH_CHECK_TIMEOUT` (3000), `HEALTH_CHECK_PATH` (`/health`), `UNHEALTHY_THRESHOLD` (3, unused in `HealthStore`), `HEALTHY_THRESHOLD` (2, unused in `HealthStore`), `REDIS_HOST` (localhost), `REDIS_PORT` (6379), `REDIS_PASSWORD`, `REDIS_URL`, `CACHE_ENABLED` (true), `CACHE_TTL` (60), `MONGO_URI` (`mongodb://localhost:27017/sentinel-adc`), `ANALYTICS_RETENTION_DAYS` (7), `JWT_SECRET`, `JWT_EXPIRY` (1h), `RATE_LIMIT_WINDOW_MS` (60000), `RATE_LIMIT_MAX_REQUESTS` (100), `ANOMALY_*`, `CIRCUIT_BREAKER_*`, `CORS_ORIGIN` (`http://localhost:5173`).
- **Dependencies**: `dotenv`.
- **External interfaces**: Environment variables and `.env` file.
- **Error-handling behaviour**: Missing `.env` is ignored; invalid numbers silently fall back to defaults.
- **Important edge cases**: Setting numeric fields to `0` falls back to defaults due to `||`; `MONGO_URI=offline` does not short-circuit connect like `REDIS_HOST=offline` does—it attempts a 2s Mongo connect and falls back on failure.
- **Existing tests**: None directly.
- **Expected behaviour after migration**: Support all identical env var names and defaults; fail fast on invalid explicit config (e.g., non-numeric port, missing TLS files when `TLS_ENABLED=true`—or log & degrade if parity mode configured); support `MONGO_URI=offline` and `REDIS_HOST=offline` cleanly; actually honor `UNHEALTHY_THRESHOLD` and `HEALTHY_THRESHOLD`.

### 1.2 Backend Pool Registry & Dynamic Weighting
- **Existing implementation files**: `src/config/backends.js`, `src/api/adminRoutes.js`
- **Current behaviour**: Creates mutable `Backend` array from `BACKENDS`: `id = backend-${index+1}`, trailing slashes stripped from `url`, staggered default weights (`3` for index 0, `2` for index 1, `1` for index 2+), `healthy: true`, `status: 'healthy'`, `activeConnections: 0`. `PUT /api/admin/backends/:id/weight` updates `backend.weight` (non-negative integer).
- **Configuration options**: `BACKENDS`.
- **Dependencies**: `src/config/index.js`.
- **External interfaces**: `GET /api/admin/backends`, `PUT /api/admin/backends/:id/weight`.
- **Error-handling behaviour**: `PUT .../weight` returns 400 on `NaN` or `< 0`, 404 if backend ID not found.
- **Important edge cases**: `parseInt(req.body.weight, 10)` truncates floats; weight `0` is allowed by API (handled via `|| 1` in strategies).
- **Existing tests**: Indirectly used by `circuitBreaker.test.js` and `connectionDrain.test.js`.
- **Expected behaviour after migration**: Preserve IDs (`backend-1..N`), staggered initial weights (`3, 2, 1`), URL normalization, and `GET`/`PUT` admin endpoints with thread-safe accessors.

### 1.3 Dual HTTP/HTTPS Listeners & TLS Termination
- **Existing implementation files**: `src/index.js`, `src/middleware/tlsRedirect.js`, `certs/server.crt`, `certs/server.key`
- **Current behaviour**: Always starts HTTP server on `PORT`. When `TLS_ENABLED=true`, reads `keyPath` and `certPath` synchronously and starts HTTPS server on `TLS_PORT` using OpenSSL defaults. `tlsRedirect` middleware returns `301 Moved Permanently` to `https://<hostWithoutPort>[:TLS_PORT]<req.url>` for all HTTP requests when `TLS_ENABLED=true && TLS_REDIRECT=true`.
- **Configuration options**: `PORT`, `TLS_ENABLED`, `TLS_PORT`, `TLS_KEY_PATH`, `TLS_CERT_PATH`, `TLS_REDIRECT`.
- **Dependencies**: `node:http`, `node:https`, `node:fs`.
- **External interfaces**: TCP `:3000` (HTTP), TCP `:8443` (HTTPS), `301` Location header.
- **Error-handling behaviour**: If cert/key read fails, logs error and continues serving HTTP only.
- **Important edge cases**: `tlsRedirect` redirects `POST`/`PUT` too (with 301, which browsers may convert to GET) despite comment saying GET/HEAD; `req.headers.host.split(':')[0]` breaks IPv6 bracketed hosts like `[::1]:3000`.
- **Existing tests**: Covered manually by `benchmarks/run.js` Scenario 4.
- **Expected behaviour after migration**: Dual `http.Server` listeners (`ListenAndServe` + `ListenAndServeTLS` with `tls.Config{MinVersion: tls.VersionTLS12}`); fix IPv6 host splitting via `net.SplitHostPort`; preserve `301` redirect behaviour (optionally 308 for non-GET/HEAD if configured, defaulting to 301 for parity).

### 1.4 Process Graceful Shutdown
- **Existing implementation files**: `src/index.js`
- **Current behaviour**: On `SIGTERM`/`SIGINT`, stops `healthMonitor` and `aggregationWorker`, calls `server.close()`, awaits `cacheService.close()` and `analyticsDb.close()`, and calls `process.exit(0)`. Sets a 10s `setTimeout` calling `process.exit(1)`. Does not close `httpsServer`, nor stop `anomalyDetector`/`rateLimiter` intervals.
- **Configuration options**: Hardcoded 10s force-exit timeout.
- **Dependencies**: `healthMonitor`, `aggregationWorker`, `cacheService`, `analyticsDb`.
- **External interfaces**: OS signals `SIGTERM`, `SIGINT`.
- **Error-handling behaviour**: `uncaughtException` and `unhandledRejection` log error and `process.exit(1)`.
- **Important edge cases**: `httpsServer` connections are abruptly killed on `process.exit(0)`.
- **Existing tests**: None.
- **Expected behaviour after migration**: `signal.NotifyContext` shuts down **both** HTTP and HTTPS servers via `Server.Shutdown(ctx)` (draining in-flight requests up to 10s), cancels background ticker goroutines via `context` + `WaitGroup`, and closes Redis/Mongo clients cleanly.

---

## 2. Reverse Proxy, Routing & Resilience

### 2.1 Reverse Proxy Forwarding & Connection Pooling
- **Existing implementation files**: `src/proxy/proxyMiddleware.js`, `src/proxy/proxyUtils.js`
- **Current behaviour**: Forwards all non-`/api` requests via `http-proxy-middleware` using a shared `http.Agent` (`keepAlive: true`, `keepAliveMsecs: 30000`, `maxSockets: 1000`, `maxFreeSockets: 256`, `timeout: 30000`), `changeOrigin: true`, `proxyTimeout: 30000`. Adds request headers (`X-Forwarded-For` appended, `X-Real-IP`, `X-Forwarded-Proto`, `X-Forwarded-Host`, `X-Request-ID`, `X-Correlation-ID`) and response headers (`X-Backend-ID`, `X-LB-Algorithm`, `X-LB-Reason`). Increments `backend.activeConnections` on selection and decrements once on `res` `finish` or `close`.
- **Configuration options**: `TIMEOUTS.PROXY_TIMEOUT` (30000ms hardcoded in `constants.js`).
- **Dependencies**: `http-proxy-middleware`, `node:http`, `routingEngine`, `circuitBreakerManager`, `metricsCollector`.
- **External interfaces**: Proxied HTTP traffic + `X-Forwarded-*` + `X-Backend-ID`, `X-LB-Algorithm`, `X-LB-Reason`.
- **Error-handling behaviour**: If `selectBackend` returns `null`, `router` returns `null`, triggering proxy error -> `handleProxyError` -> 502 JSON.
- **Important edge cases**: `proxyUtils.js` exports `HOP_BY_HOP_HEADERS` constant but never actually strips them in `addProxyHeaders` (relies on `node-http-proxy`). `X-Forwarded-For` sets `clientIp` which itself is derived from `X-Forwarded-For` leftmost entry (`${existingForwarded}, ${clientIp}`).
- **Existing tests**: Indirectly tested via `benchmarks/run.js` and `tests/retry.test.js`.
- **Expected behaviour after migration**: `httputil.ReverseProxy` with shared `*http.Transport` (`MaxIdleConnsPerHost: 1000`, `MaxConnsPerHost: 1000`, `IdleConnTimeout: 30s`, `ResponseHeaderTimeout: 30s`), `Rewrite` hook for `X-Forwarded-*` and trace headers, `ModifyResponse` for `X-Backend-ID`/`X-LB-*` and metrics/CB recording, and atomic `activeConnections` tracking via `defer`.

### 2.2 Idempotent Retry Policy with Exponential Backoff & Full Jitter
- **Existing implementation files**: `src/proxy/proxyMiddleware.js` (`handleProxyError`, `calculateBackoffJitter`)
- **Current behaviour**: On proxy transport/socket error (not HTTP 5xx response), records proxy error metric, adds `failedBackendId` to `req._failedBackends`, calls `circuitBreakerManager.recordFailure`. For `GET`, `HEAD`, `OPTIONS` only, if `req._attempts <= 2` (up to 3 total attempts) and `!res.headersSent`, increments `req._attempts`, sleeps `random(0, min(500, 50 * 2^attempt))` ms (note: `attempt` is already incremented to `2` on first retry so `cap = min(500, 200) = 200`, and `3` on second retry so `cap = min(500, 400) = 400`), clears `_targetBackend`/`_backendId`/`_lbAlgorithm`, and re-invokes proxy. Non-idempotent methods or exhausted retries return `502` JSON with `error.message`, `error.statusCode`, `error.backend`, `error.attempts`, `timestamp`.
- **Configuration options**: Hardcoded `MAX_RETRIES = 2`, `baseMs = 50`, `maxMs = 500`, idempotent set `['GET','HEAD','OPTIONS']`.
- **Dependencies**: `routingEngine`, `circuitBreakerManager`, `metricsCollector`.
- **External interfaces**: HTTP 502 JSON error response.
- **Error-handling behaviour**: Only triggers on transport error; if headers were already sent, skips retry and does not send 502.
- **Important edge cases**: If all healthy backends are in `_failedBackends`, `routingEngine.selectBackend` falls back to the full healthy list (so it may retry the same backend rather than returning 502 immediately). Also note `attempt` index is `2` and `3` during jitter calculation.
- **Existing tests**: `tests/retry.test.js` (4 tests).
- **Expected behaviour after migration *(Proposed in Plan — Omitted in Final Go)***: Preserve idempotent-only retry guard, 3 max attempts, failed-backend exclusion, and full-jitter backoff formula using a custom retry loop around `httputil.ReverseProxy` / `http.RoundTripper` (checking `ctx.Err() == nil` before sleeping/retrying). *(Note: The final Go `internal/proxy/handler.go` intentionally omitted automatic upstream retries, relying on circuit breakers, active health checks, and draining instead.)*

### 2.3 Load Balancing Strategies (`RoutingEngine` & `StrategyFactory`)
- **Existing implementation files**: `src/routing/routingEngine.js`, `src/routing/strategyFactory.js`, `src/routing/strategies/{roundRobin,weightedRoundRobin,leastConnections,ipHash,consistentHash}.js`
- **Current behaviour**:
  - `round-robin`: Cyclic `index = (index + 1) % len`, sets `req._lbReason`.
  - `weighted-round-robin`: Scales static weights by `metricsStore.getBackendMetrics(id).score / 100` (clamped `>= 1`), applies LVS GCD WRR across virtual weights.
  - `least-connections`: Finds minimum `backend.activeConnections`, breaks ties by highest `metricsStore` score.
  - `ip-hash`: `simpleHash(getClientIp(req)) % len`.
  - `consistent-hash`: Key is `req.headers['x-session-id'] || getClientIp(req)`. Builds sorted 32-bit MD5 ring (`40 * max(1, weight)` vnodes per healthy backend, key `${id}#vnode-${i}`, big-endian uint32 of first 4 MD5 bytes) on every `select()`, binary-searches first `hash >= clientHash` (wrapping to 0).
- **Configuration options**: `LB_ALGORITHM`, runtime switch via `PUT /api/admin/algorithm`, `PUT /api/admin/backends/:id/weight`.
- **Dependencies**: `backendPool`, `circuitBreakerManager`, `metricsStore`, `node:crypto`, `helpers`.
- **External interfaces**: `GET/PUT /api/admin/algorithm`, `X-LB-Algorithm`, `X-LB-Reason`.
- **Error-handling behaviour**: Unknown algorithm throws error -> `400 Bad Request` on `PUT /api/admin/algorithm`; empty healthy pool returns `null`.
- **Important edge cases**: `ConsistentHashStrategy` rebuilds the entire ring per request in Node; `WeightedRoundRobin` index state can behave unevenly when `healthy` slice length shrinks/grows between requests; `RoundRobin` resets/wraps when `backends.length` changes.
- **Existing tests**: `tests/consistentHash.test.js` (6 tests); others untested.
- **Expected behaviour after migration**: Preserve exact algorithms, MD5 32-bit big-endian vnode keys (`${id}#vnode-${i}`), 40 vnodes/weight, WRR dynamic score scaling, and LC score tie-breaking; optimize `ConsistentHash` in Go by caching the sorted ring and rebuilding only when backend membership/weights/health change (guarded by `sync.RWMutex`), and synchronize RR/WRR state with `atomic` / `sync.Mutex`.

### 2.4 Upstream Circuit Breakers
- **Existing implementation files**: `src/resilience/circuitBreakerManager.js`, `src/resilience/resilienceRoutes.js`
- **Current behaviour**: 3-state FSM (`CLOSED`, `OPEN`, `HALF_OPEN`) per backend. Threshold `5` consecutive failures trips `CLOSED -> OPEN` (sets `backend.healthy = false`, `status = 'unhealthy'`, logs security event `'circuit-breaker-tripped'`). After `15000ms` cooldown, `canExecute()` transitions `OPEN -> HALF_OPEN` (sets `backend.healthy = false`, `status = 'degraded'`, allows `halfOpenMaxProbes = 1`). `recordSuccess` (from proxy `<400` response or `healthMonitor` 200 OK) resets `consecutiveFailures = 0` and transitions `HALF_OPEN` or `OPEN` -> `CLOSED` (`healthy = true`, `status = 'healthy'`). Emits `'state-change'`. Exposes `GET /api/resilience/circuit-breakers`, `POST .../reset`, `POST .../reset-all` (JWT protected).
- **Configuration options**: `CIRCUIT_BREAKER_ENABLED` (true), `CIRCUIT_BREAKER_FAILURE_THRESHOLD` (5), `CIRCUIT_BREAKER_COOLDOWN_MS` (15000), `CIRCUIT_BREAKER_HALF_OPEN_PROBES` (1).
- **Dependencies**: `EventEmitter`, `backendPool`, `securityLogger`, `config`.
- **External interfaces**: `/api/resilience/circuit-breakers*`.
- **Error-handling behaviour**: `POST /reset` without `backendId` returns 400; unknown `backendId` creates a new breaker record on demand (`getBreaker`).
- **Important edge cases**: **Bug in Node**: Because `OPEN` sets `backend.healthy = false` and `RoutingEngine.getHealthyBackends()` evaluates `b.healthy && canExecute(b.id)`, short-circuit evaluation prevents `canExecute()` from ever triggering `OPEN -> HALF_OPEN` in live request routing! Also 4xx responses (`400..499`) neither count as failure nor success.
- **Existing tests**: `tests/circuitBreaker.test.js` (5 tests).
- **Expected behaviour after migration**: Fix the `&&` short-circuit bug via a unified backend availability model (`BackendState`: `healthOK`, `circuitState`, `drainState`, `adminDisabled`) so `HALF_OPEN` probes actually work in live routing; preserve all thresholds, 4xx neutrality, dual-path recovery, and JSON endpoints.

### 2.5 Active Health Monitoring & Health Store
- **Existing implementation files**: `src/health/healthMonitor.js`, `src/health/healthStore.js`, `src/health/healthRoutes.js`
- **Current behaviour**: Polls `GET <backend.url><HEALTH_CHECK_PATH>` every `5000ms` (plus immediately on `start()`) using native `fetch` + `AbortController` (`3000ms` timeout) with `User-Agent: SentinelADC-HealthMonitor/1.0`. `HealthStore` records latency and success in a 20-entry sliding window per backend, updating `averageLatency`, `successRate`, `uptimePercentage`, `consecutiveFailures`, `consecutiveSuccesses`, and `backend.healthy`/`status`. Calls `circuitBreakerManager.recordSuccess/Failure`. Exposes `GET /api/health`, `GET /api/health/:id`, and JWT-protected `POST /api/health/:id/override` (`{ healthy: boolean }`).
- **Configuration options**: `HEALTH_CHECK_INTERVAL`, `HEALTH_CHECK_TIMEOUT`, `HEALTH_CHECK_PATH`, `UNHEALTHY_THRESHOLD`, `HEALTHY_THRESHOLD`.
- **Dependencies**: `backendPool`, `circuitBreakerManager`, `jwtMiddleware`.
- **External interfaces**: `GET /api/health`, `GET /api/health/:id`, `POST /api/health/:id/override`.
- **Error-handling behaviour**: Unknown backend ID returns 404; non-boolean `healthy` returns 400.
- **Important edge cases**: `HealthStore` ignores `config.health.unhealthyThreshold` / `healthyThreshold` (hardcodes `3` and `2`). `adminDisabled = !healthy` is sticky only when overridden to `false` (overriding to `true` clears `adminDisabled`). Does not check `backend.status === 'draining'`, so passing health checks accidentally restore draining backends!
- **Existing tests**: None.
- **Expected behaviour after migration**: Honor `UNHEALTHY_THRESHOLD` and `HEALTHY_THRESHOLD` from config; prevent health checks from overriding `draining`/`offline` or `adminDisabled` states; preserve `/api/health*` JSON schemas and `green`/`yellow`/`red` overall status.

### 2.6 Graceful Connection Draining (Maintenance Mode)
- **Existing implementation files**: `src/admin/connectionDrainManager.js`, `src/api/adminRoutes.js`
- **Current behaviour**: `POST /api/admin/backends/:id/drain` (`timeoutSec`, default 30) sets `healthy = false`, `status = 'draining'`, `drainStartTime`. If `activeConnections <= 0`, immediately transitions to `offline`. Otherwise starts a timer for `timeoutSec` seconds and attaches `backend.onDrainComplete` callback invoked when `activeConnections` drops to 0. Logs `backend-drain-started` and `backend-drain-completed` to `securityLogger`. `POST /api/admin/backends/:id/undrain` cancels timer and sets `healthy = true`, `status = 'healthy'`.
- **Configuration options**: Per-request `timeoutSec` (default `30` via body or query).
- **Dependencies**: `backendPool`, `securityLogger`, `proxyMiddleware` (`activeConnections` decrement).
- **External interfaces**: `POST /api/admin/backends/:id/drain`, `POST /api/admin/backends/:id/undrain`.
- **Error-handling behaviour**: Returns 404 if backend ID not found; returns idempotent message if already draining.
- **Important edge cases**: Race with `HealthMonitor` (see §2.5). Also `undrain` unconditionally sets `healthy = true` even if the backend is down or its circuit breaker is `OPEN`.
- **Existing tests**: `tests/connectionDrain.test.js` (3 tests).
- **Expected behaviour after migration**: Protect draining state from `HealthMonitor` overwrites; use `atomic.Int64` + drain waiter/timer per backend; on `undrain`, clear drain state and allow health/CB state to govern readiness (or restore healthy if health is OK, matching test expectation).

---

## 3. Security & Traffic Control

### 3.1 IP Blocklist (L3/L4 Filter)
- **Existing implementation files**: `src/security/ipBlocklist.js`, `src/security/securityRoutes.js`
- **Current behaviour**: In-memory `Set` checked via `getClientIp(req)` (`X-Forwarded-For` leftmost IP or socket remoteAddress) early in pipeline. Returns `403` JSON and logs `ip-blocked` event. Managed via JWT-protected `GET /api/security/blocklist`, `POST /api/security/blocklist`, `DELETE /api/security/blocklist/:ip`.
- **Configuration options**: None (runtime API only).
- **Dependencies**: `helpers.getClientIp`, `securityLogger`.
- **External interfaces**: `/api/security/blocklist*`, HTTP 403 JSON.
- **Error-handling behaviour**: Missing `ip` on POST returns 400; missing `ip` on DELETE returns 404.
- **Important edge cases**: Trusts unvalidated `X-Forwarded-For` header from clients (trivial spoof bypass if gateway is internet-facing without trusted-proxy config).
- **Existing tests**: None.
- **Expected behaviour after migration**: Thread-safe `map[string]struct{}` with `sync.RWMutex`; preserve exact API & 403 JSON format (note: optionally support CIDR/trusted proxy config cleanly).

### 3.2 Header & Scanner Validator
- **Existing implementation files**: `src/security/headerValidator.js`
- **Current behaviour**: Rejects requests missing `Host` header with `400 Bad Request` (`header-invalid`). Checks `User-Agent` against 5 case-insensitive regexes (`/nikto/i`, `/sqlmap/i`, `/nmap/i`, `/acunetix/i`, `/w3af/i`) and rejects matches with `403 Forbidden` (`scanner-detected`).
- **Configuration options**: Hardcoded scanner regex list.
- **Dependencies**: `securityLogger`.
- **External interfaces**: HTTP 400 / 403 JSON responses.
- **Error-handling behaviour**: Immediate short-circuit response.
- **Important edge cases**: In Go's `net/http`, HTTP/1.1 servers automatically reject requests without a `Host` header with `400 Bad Request` at the server parser level before handlers even run (HTTP/2 uses `:authority` populated into `r.Host`).
- **Existing tests**: None.
- **Expected behaviour after migration**: Check `r.Host == ""` and match `User-Agent` against precompiled Go `regexp.Regexp` slice returning identical 400/403 JSON.

### 3.3 Security Headers (`helmet`) & CORS
- **Existing implementation files**: `src/app.js`
- **Current behaviour**: Applies `helmet({ contentSecurityPolicy: false })` (sets `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `X-DNS-Prefetch-Control`, `Cross-Origin-*`, etc.) and `cors` with `origin: config.cors.origin`, methods `GET,POST,PUT,DELETE,PATCH,OPTIONS`, allowedHeaders `Content-Type,Authorization,X-Request-ID,X-Correlation-ID`, exposedHeaders `X-Response-Time,X-Request-ID,X-Backend-ID,X-LB-Algorithm,X-LB-Reason,X-Cache`, `credentials: true`.
- **Configuration options**: `CORS_ORIGIN`.
- **Dependencies**: `helmet`, `cors`.
- **External interfaces**: CORS preflight `OPTIONS` + security headers on responses.
- **Error-handling behaviour**: Standard CORS header emission.
- **Important edge cases**: `helmet` runs before proxy, so upstream headers could override or combine; CORS `OPTIONS` preflight is handled before rate limiter? Wait: in `app.js`, `cors()` runs **before** `rateLimiter`, so `OPTIONS` preflight returns `204` inside `cors()` without hitting rate limiter or WAF!
- **Existing tests**: None.
- **Expected behaviour after migration**: Preserve exact CORS middleware behaviour (short-circuiting `OPTIONS` preflight with `204` before rate limiting, exposing all 6 headers) and equivalent security response headers middleware.

### 3.4 Distributed Token Bucket Rate Limiter (Redis Lua + Memory Fallback)
- **Existing implementation files**: `src/security/rateLimiter.js`
- **Current behaviour**: Evaluates Token Bucket per `getClientIp(req)`. Checks `penalizedIps` map for active anomaly penalty (`maxRequests`, `expiresAt`); otherwise uses `config.security.rateLimit.maxRequests`. Computes `refillRate = capacity / windowMs` (tokens/ms). If Redis is active, executes `TOKEN_BUCKET_LUA` via `EVAL` on key `sentinel:tokenbucket:<ip>` with TTL `ceil(capacity / (refillRate * 1000)) + 60`. Falls back to in-memory `Map` on offline/error (`rate-limit-fallback` security event). Sets `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset` (ISO timestamp). On exhaust: sets `Retry-After` (integer seconds `>= 1`), logs `rate-limit`, returns `429` JSON. Background `setInterval` cleans memory store every 300s.
- **Configuration options**: `RATE_LIMIT_WINDOW_MS` (60000), `RATE_LIMIT_MAX_REQUESTS` (100).
- **Dependencies**: `cacheService` (`ioredis`), `securityLogger`, `helpers.getClientIp`.
- **External interfaces**: `X-RateLimit-*`, `Retry-After`, HTTP 429 JSON.
- **Error-handling behaviour**: Redis errors fail open to in-memory bucket.
- **Important edge cases**: `eval` sends full script on every request (could use `EVALSHA` via `go-redis` `redis.NewScript`); in-memory fallback is per-process and non-shared across replicas; background `setInterval` blocks Node test exit.
- **Existing tests**: `tests/tokenBucket.test.js` (3 tests — memory + middleware penalty).
- **Expected behaviour after migration**: Identical Lua script executed via `go-redis` `redis.NewScript` (automatic `EVALSHA` + `NOSCRIPT` fallback); mutex-protected (or sharded) in-memory fallback with lifecycle-bound cleanup ticker; identical headers and 429 JSON schema.

### 3.5 Statistical Anomaly Detector (EWMA & Z-Score)
- **Existing implementation files**: `src/security/anomalyDetector.js`, `src/security/securityRoutes.js`
- **Current behaviour**: Records request count per IP (`req.ip || req.socket.remoteAddress || '127.0.0.1'`). Every 5s evaluates IPs whose `windowStart` elapsed `>= 10000ms`: converts count to req/min, initializes `ewma = currentRate`, `variance = max(1, currentRate * 0.2)` on first window, then computes `stddev = sqrt(max(1.0, variance))`, `zScore = round((diff / stddev) * 100) / 100`, updates EWMA ($\alpha=0.3$) and variance. Flags anomaly if `zScore >= zThreshold` (3.0) AND `currentRate >= 15`. Stores last 100 events, emits `'anomaly'`, logs via `securityLogger`, and if `autoEnforce` is true calls `rateLimiter.applyPenalty(ip, penaltyMaxRequests, penaltyWindowMs)`. Managed via JWT-protected `GET /api/security/anomalies`, `POST /api/security/anomalies/config`, `DELETE /api/security/anomalies`.
- **Configuration options**: `ANOMALY_DETECTION_ENABLED` (true), `ANOMALY_Z_THRESHOLD` (3.0), `ANOMALY_AUTO_ENFORCE` (false), `ANOMALY_PENALTY_MAX_REQUESTS` (10), `ANOMALY_PENALTY_WINDOW_MS` (300000).
- **Dependencies**: `EventEmitter`, `rateLimiter`, `securityLogger`.
- **External interfaces**: `/api/security/anomalies*`.
- **Error-handling behaviour**: Non-numeric `zThreshold` falls back to `3.0`.
- **Important edge cases**: `ipStats` map has **no eviction**, posing an unbounded memory leak under IP-spoofed traffic; uses `req.ip` rather than `getClientIp(req)` (inconsistent with `rateLimiter` & `ipBlocklist`).
- **Existing tests**: `tests/anomalyDetector.test.js` (3 tests).
- **Expected behaviour after migration**: Preserve exact math ($\alpha = 0.3$, 10s window, 5s tick, `>= 15 req/min` floor, rounding), lock-protected `ipStats` with bounded LRU/TTL eviction, consistent client IP extraction, and lifecycle-controlled `time.Ticker`.

### 3.6 Web Application Firewall (WAF)
- **Existing implementation files**: `src/security/wafMiddleware.js`
- **Current behaviour**: Runs before `cacheMiddleware`. Recursively scans `req.path` and `req.query` (and `req.body` if present, though `req.body` is always `undefined` in current `app.js` ordering) against 11 SQLi regexes and 11 XSS regexes. Blocks on first match with `403 Forbidden` JSON and logs `waf-block` via `securityLogger`.
- **Configuration options**: Hardcoded regex arrays.
- **Dependencies**: `securityLogger`.
- **External interfaces**: HTTP 403 JSON.
- **Error-handling behaviour**: Immediate 403 JSON response.
- **Important edge cases**: Because `express.json()` is mounted after `wafMiddleware` and only on `/api`, `POST`/`PUT` proxy payloads are **not** scanned today. Also regexes run on raw un-decoded or Express-decoded strings (Express decodes `req.path` and `req.query`).
- **Existing tests**: None.
- **Expected behaviour after migration**: Precompile all 22 regexes at startup; scan URL path, query params (both keys and values), and **optionally/properly** buffer & inspect JSON/form request bodies up to a configurable limit (restoring body via `io.NopCloser` before proxying—note: verify impact on Scenario 3 of `benchmarks/run.js`, where SQLi POST body is currently sent!).

### 3.7 JWT Authentication & Admin Login
- **Existing implementation files**: `src/security/jwtMiddleware.js`, `src/security/securityRoutes.js`
- **Current behaviour**: `POST /api/security/login` validates hardcoded `username === 'admin' && password === 'sentinel'` and signs HS256 JWT (`{ username: 'admin', role: 'admin' }`) with `jwtSecret` and `jwtExpiry`. `jwtMiddleware` verifies `Authorization: Bearer <token>`, sets `req.user`, or returns `401` JSON and logs `unauthorized-jwt`. Protects `/api/admin/*`, `/api/analytics/*`, `/api/resilience/*`, `/api/health/:id/override`, `DELETE /api/cache*`, `/api/security/*` (except `/login`).
- **Configuration options**: `JWT_SECRET`, `JWT_EXPIRY` (`1h`).
- **Dependencies**: `jsonwebtoken`, `securityLogger`.
- **External interfaces**: `POST /api/security/login`, `Authorization: Bearer <token>`, HTTP 401.
- **Error-handling behaviour**: Missing/malformed header or invalid/expired token returns `401`.
- **Important edge cases**: Hardcoded default credentials (`admin`/`sentinel`); `jwt.verify` accepts all symmetric/asymmetric algorithms by default unless restricted (Go `golang-jwt` should restrict to `jwt.SigningMethodHS256`!).
- **Existing tests**: None.
- **Expected behaviour after migration**: Use `golang-jwt/jwt/v5` enforcing `HS256`, preserve `admin/sentinel` (and optionally allow env override `ADMIN_USER`/`ADMIN_PASSWORD`), preserve exact protected route matrix.

### 3.8 Security Audit Logger
- **Existing implementation files**: `src/security/securityLogger.js`, `src/security/securityRoutes.js`
- **Current behaviour**: Logs security events (`warn` level) to Winston and prepends to an in-memory array capped at 100 items. Exposed via JWT-protected `GET /api/security/events` and `DELETE /api/security/events`.
- **Configuration options**: Hardcoded limit `100`.
- **Dependencies**: `logger`, `helpers.getClientIp`.
- **External interfaces**: `GET/DELETE /api/security/events`.
- **Error-handling behaviour**: Safe defaults (`userAgent: 'unknown'`).
- **Important edge cases**: `securityLogger` expects an `req`-like object (`req.originalUrl`, `req.method`, `req.headers`), which causes `method: undefined, path: undefined` when called from background systems (`circuitBreakerManager`, `connectionDrainManager`, `anomalyDetector`).
- **Existing tests**: Indirectly invoked in `anomalyDetector.test.js`, `circuitBreaker.test.js`, `tokenBucket.test.js`.
- **Expected behaviour after migration**: Typed `SecurityEvent` struct stored in a mutex-protected ring buffer of size 100; clean helper for both HTTP-originated and system-originated events without `undefined` fields.

---

## 4. Caching, Observability, Metrics & Analytics

### 4.1 Response Caching Layer (Redis + Memory Fallback)
- **Existing implementation files**: `src/cache/cacheService.js`, `src/cache/cacheMiddleware.js`, `src/cache/cacheRoutes.js`
- **Current behaviour**: Only caches `GET` non-`/api` requests when `CACHE_ENABLED !== 'false'` and neither `Cache-Control: no-cache` nor `Pragma: no-cache` is present. Key: `sentinel:cache:${req.originalUrl}`. On HIT: sets cached headers (excluding `connection`, `content-length`), sets `X-Cache: HIT`, `X-Cache-Latency`, returns cached status & body. On MISS: sets `X-Cache: MISS`, monkey-patches `res.write`/`res.end`, buffers chunks as UTF-8 string, stores `{ status, headers, body }` if `statusCode === 200` (TTL `60s`). Tracks hits, misses, bypasses, hit/miss latencies. Exposes `GET /api/cache/stats` (public) and JWT-protected `DELETE /api/cache`, `DELETE /api/cache/invalidate?pattern=...`.
- **Configuration options**: `CACHE_ENABLED` (true), `CACHE_TTL` (60s), `REDIS_HOST`, `REDIS_PORT`, `REDIS_PASSWORD`, `REDIS_URL=offline`.
- **Dependencies**: `ioredis`, `logger`.
- **External interfaces**: `X-Cache` (`HIT`/`MISS`/`BYPASS`), `X-Cache-Latency`, `/api/cache/*`.
- **Error-handling behaviour**: Fails open to `BYPASS` on Redis errors or disconnect.
- **Important edge cases**: UTF-8 conversion corrupts binary/gzipped payloads; Redis `KEYS pattern` in `invalidatePattern` blocks Redis; `memoryCache` Map has no max entry bound or background eviction; `isActive()` returns true if `useMemoryFallback || client.status === 'ready'`.
- **Existing tests**: None.
- **Expected behaviour after migration**: Store base64/binary-safe `[]byte` payload in cache value with max-body-size guard (e.g., 5MB); use `SCAN` instead of `KEYS` for pattern invalidation; bound in-memory cache with LRU/size cap; use `ResponseWriter` teeing instead of monkey-patching; preserve `X-Cache` headers and `/api/cache/*` endpoints.

### 4.2 Distributed Tracing, Request Timing, Logging & Error Handling
- **Existing implementation files**: `src/observability/traceContext.js`, `src/observability/logger.js`, `src/middleware/{correlationId,responseTimer,requestLogger,errorHandler}.js`
- **Current behaviour**:
  - `responseTimer`: Records `hrtime.bigint()`, wraps `res.end` to set `X-Response-Time: <ms>ms`.
  - `correlationId`: Reads `x-correlation-id` or `x-request-id` or generates UUIDv4; sets `req.correlationId` and response header `x-correlation-id`; runs downstream chain inside `AsyncLocalStorage`.
  - `logger`: Winston logger (`json` in prod with file rotation `logs/error.log` & `logs/combined.log`, colorized `printf` in dev) auto-injecting `correlationId` from `AsyncLocalStorage`.
  - `requestLogger`: Morgan custom format `:method :url :status :response-time ms | rid::request-id | be::backend | cache::cache` piped into Winston.
  - `errorHandler`: 4-arg Express handler returning `{ error: { message, statusCode, requestId, stack? }, timestamp }` (`stack` only in `NODE_ENV=development`; 5xx message sanitized).
- **Configuration options**: `LOG_LEVEL`, `LOG_FORMAT`, `NODE_ENV`.
- **Dependencies**: `node:async_hooks`, `winston`, `morgan`, `uuid`.
- **External interfaces**: `X-Correlation-ID`, `X-Response-Time`, structured logs, JSON error envelope.
- **Error-handling behaviour**: Sanitized 500 messages in production.
- **Important edge cases**: `requestLogger` and `errorHandler` look for `req.headers['x-request-id']` / `req.headers['x-backend-id']` instead of `req.correlationId` / `req._backendId`, resulting in `-` or `'unknown'`.
- **Existing tests**: None.
- **Expected behaviour after migration**: Store `correlationId` in `context.Context`; custom `slog.Handler` reads it from `ctx` on every log; fix `requestLogger` and `errorHandler` to read the active `correlationId` and selected `backendId`; wrap `http.ResponseWriter` for `X-Response-Time` and status capture; add panic-recovery middleware.

### 4.3 Real-Time Metrics Store & Dynamic Scoring
- **Existing implementation files**: `src/metrics/metricsCollector.js`, `src/metrics/metricsStore.js`, `src/metrics/metricsRoutes.js`
- **Current behaviour**: On proxy response or proxy error, records `{ latency, error: status >= 500 || transportError, timestamp }` into per-backend sliding window (last 60s, max 100 entries). Computes `averageLatency`, `errorRate` (%), `requestCount`, and dynamic `score` (0–100): starts at `100`, subtracts `min(40, avgLatency/10)`, `(errorRate/100)*50`, and `min(30, activeConnections*5)`; returns `0` if `!backend.healthy`. Used by `WeightedRoundRobin` and `LeastConnections` and exposed via public `GET /api/metrics` and `GET /api/metrics/:id`.
- **Configuration options**: Hardcoded 60s window, 100 entries, scoring weights.
- **Dependencies**: `backendPool`.
- **External interfaces**: `GET /api/metrics`, `GET /api/metrics/:id`.
- **Error-handling behaviour**: 404 if backend ID not found.
- **Important edge cases**: Uses `res.locals.startTime` (total pipeline time, not pure upstream latency) and reads `backend.activeConnections` via `backendPool`.
- **Existing tests**: None.
- **Expected behaviour after migration**: Thread-safe ring buffer per backend (size 100, 60s TTL) preserving exact scoring formula and `/api/metrics*` JSON API, **plus** optional `/metrics` Prometheus exposition endpoint (`prometheus/client_golang`) requested for the Go architecture.

### 4.4 Traffic Analytics & Background Aggregation Worker
- **Existing implementation files**: `src/analytics/analyticsCollector.js`, `src/analytics/analyticsDb.js`, `src/analytics/aggregationWorker.js`, `src/analytics/analyticsRoutes.js`
- **Current behaviour**: On `res.on('finish')`, `analyticsCollector` writes a `request_logs` document to MongoDB (TTL index `ANALYTICS_RETENTION_DAYS`, default 7 days) or in-memory array (max 1000). Every 10s, `aggregationWorker` aggregates the current 1-minute `timeBucket` into `analytics_aggregates` (upserted in Mongo or capped at 60 in memory). Exposes JWT-protected `GET /api/analytics/realtime` (last 5 min), `GET /api/analytics/historical` (last 60 min), `GET /api/analytics/backends` (last 30 min).
- **Configuration options**: `MONGO_URI`, `ANALYTICS_RETENTION_DAYS`.
- **Dependencies**: `mongodb`, `helpers`, `jwtMiddleware`.
- **External interfaces**: `/api/analytics/{realtime,historical,backends}`.
- **Error-handling behaviour**: 2s `serverSelectionTimeoutMS` falls back to memory; route query errors return 500 JSON.
- **Important edge cases**: `analyticsCollector` reads `req.selectedBackend` (always undefined, so `backendUrl: null`) and `req.headers['x-request-id']` (`requestId: null`). Fire-and-forget `insertOne` under high load spawns unbounded promises/goroutines unless buffered!
- **Existing tests**: None.
- **Expected behaviour after migration**: Fix `backendUrl` and `requestId` (`correlationId`) population; use a **bounded buffered channel + batch/async worker** (dropping/sampling gracefully if full instead of unbounded goroutine spawning); preserve Mongo collections, TTL index, memory fallback, and exact JSON response shapes.

---

## 5. Status API, Mock Backends, Benchmarks & Dashboard

### 5.1 Gateway Status & Ping Endpoints
- **Existing implementation files**: `src/api/statusRoutes.js`
- **Current behaviour**: Public `GET /api/status` returns gateway metadata (`name`, `version`, `status` = `'operational'` if `healthy.length > 0` else `'degraded'`, `uptime`, `timestamp`), `loadBalancing.algorithm`, `backends` summary + pool items, and `system` (`nodeVersion`, `platform`, `memoryUsage`, `cpuUsage`). Public `GET /api/status/ping` returns `{ status: 'ok', timestamp }` (used by Docker `HEALTHCHECK`).
- **Expected behaviour after migration**: Preserve JSON structure (replacing `nodeVersion` with Go runtime info / `runtime.MemStats` under `system`, keeping `status` and `ping` contract intact).

### 5.2 Mock Backend Server & Benchmark Suite
- **Existing implementation files**: `backends/server.js`, `benchmarks/run.js`
- **Current behaviour**: `backends/server.js` provides `/`, `/health`, `/api/data`, `/api/users`, `/slow`, `/error`, and catch-all `*` with optional 20–80ms latency (`SIMULATE_LATENCY`). `benchmarks/run.js` spawns 3 mock backends + gateway and runs 4 Autocannon 30s/100-conn scenarios.
- **Expected behaviour after migration**: Keep `backends/server.js` unchanged as the common test origin for both Node and Go gateways; adapt benchmark runner (or point `benchmarks/run.js`) to launch the compiled Go binary with identical env vars and compare metrics apples-to-apples.

### 5.3 Dashboard Frontend (`dashboard/`)
- **Existing implementation files**: `dashboard/src/App.tsx`
- **Current behaviour**: Standalone React SPA (not served by the gateway; connects via CORS to `http://localhost:3000`). Note that `App.tsx` contains 5 endpoint mismatches against the Node backend (`/api/security/logs`, `/api/health/override`, `DELETE /api/security/blocklist`, `POST /api/cache/clear`, `POST /api/cache/invalidate`).
- **Expected behaviour after migration**: Preserve all existing Node backend routes verbatim; document whether compatibility route aliases should be added in Go (recommended as non-breaking aliases or tracked separately without breaking existing API spec).

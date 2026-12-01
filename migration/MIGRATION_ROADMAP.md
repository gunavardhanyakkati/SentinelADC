# Staged Node.js → Go Migration Roadmap

> **Archival Status: Complete (Stages 0–10 + Stage 10.1–10.2 Hardening & Documentation Audit Complete).**  
> This document preserves the **original migration roadmap and planned acceptance gates**. For the final implemented architecture, testing status, and environment caveats, see [docs/ARCHITECTURE.md](../docs/ARCHITECTURE.md) and [TESTING_STRATEGY.md](TESTING_STRATEGY.md).  
> **Key Final Divergences & Caveats vs. Original Plan**:
> 1. **No Automatic Proxy Retries (Stage 4)**: The Go `proxy.Handler` intentionally omits automatic upstream retries (relying on circuit breakers, active health checks, and draining instead).
> 2. **Race Detector & Benchmarks (Stage 10)**: `go test -race ./...` could not run on the local Windows 32-bit MinGW GCC toolchain (`Illegal System DLL Relocation`) and requires a Linux/CI environment; side-by-side `autocannon` runs against the Go binary were not executed (Go `testing.B` parity benchmarks are in `cmd/sentinel/benchmark_parity_test.go`).

This roadmap broke the SentinelADC rewrite into **10 small, independently verifiable stages** ordered to minimize integration risk: foundational config/state/observability first, then core proxy/LB/resilience, then security/cache/analytics, and finally TLS, Prometheus, Docker, and parity benchmarking.

| Stage | Summary | Status |
|---|---|---|
| 0 | Go Module Bootstrap & Parity Harness | **Completed** |
| 1 | Configuration, Structured Logging & Context Tracing | **Completed** |
| 2 | Backend Pool & Thread-Safe State | **Completed** |
| 3 | Load Balancing Strategies & Routing Engine | **Completed** |
| 4 | Reverse Proxy, Connection Pooling & Streaming | **Completed** |
| 5 | Health Monitoring, Circuit Breakers & Draining | **Completed** |
| 6 | Security Pipeline (Blocklist, Headers, WAF, JWT) | **Completed** |
| 7 | Distributed Rate Limiter (Redis Lua) & Anomaly Detector | **Completed** |
| 8 | Response Caching (Redis + Memory LRU + Singleflight) | **Completed** |
| 9 | Metrics, Prometheus & MongoDB Analytics | **Completed** |
| 10 | TLS 1.2+, Graceful Shutdown, Docker & Parity Benchmarks | **Completed** |

---

## Stage Overview & Dependency Graph

```mermaid
flowchart LR
    S0["Stage 0: Repo & Harness"] --> S1["Stage 1: Config, Logging & Tracing"]
    S1 --> S2["Stage 2: Backend Pool & Status API"]
    S2 --> S3["Stage 3: LB Strategies & Routing Engine"]
    S3 --> S4["Stage 4: Reverse Proxy, Pooling & Retries"]
    S2 --> S5["Stage 5: Health Monitor, Circuit Breaker & Drain"]
    S4 --> S5
    S1 --> S6["Stage 6: Security Pipeline (Blocklist, WAF, JWT)"]
    S6 --> S7["Stage 7: Rate Limiter (Redis Lua) & Anomaly Detector"]
    S7 --> S8["Stage 8: Response Caching (Redis + Memory)"]
    S4 --> S9["Stage 9: Metrics, Prometheus & Mongo Analytics"]
    S5 --> S9
    S8 --> S9
    S9 --> S10["Stage 10: TLS, Shutdown, Docker & Parity Benchmarks"]
```

---

## Stage 0: Go Module Bootstrap & Parity Harness
- **Objective**: Initialize the Go module cleanly alongside (or in a separate sibling/sub-folder without disturbing) Node.js, verify toolchain (`go test -race`), and confirm mock backends (`backends/server.js`) run for integration testing.
- **Components involved**: Go module (`go.mod`), Makefile/task scripts, CI/test helper.
- **Implementation tasks**:
  1. Initialize `go.mod` targeting Go 1.22+ (`go 1.22` or `1.23+`).
  2. Add core dependencies (`google/uuid`, `joho/godotenv`).
  3. Create minimal `cmd/sentinel/main.go` serving `/api/status/ping` returning `{"status":"ok","timestamp":...}`.
- **Dependencies on previous stages**: None.
- **Expected files/packages**: `go.mod`, `cmd/sentinel/main.go`.
- **Acceptance criteria**: Binary compiles cleanly; `GET /api/status/ping` returns 200 JSON matching Node's `/api/status/ping`.
- **Unit tests**: Ping handler test.
- **Integration tests**: Start Go server and hit `/api/status/ping`.
- **Regression tests**: Verify Node `npm test` (with `--test-force-exit`) still passes untouched.
- **Completion conditions**: `go test -race ./...` passes with 0 warnings.

---

## Stage 1: Configuration, Structured Logging & Context Tracing
- **Objective**: Establish 12-factor configuration loading, `context.Context` correlation ID propagation, `slog` `ContextHandler`, `ResponseTimer`, `RequestLogger`, `Recoverer`, and JSON error envelopes.
- **Components involved**: Config loader, observability context, logger, base HTTP middlewares.
- **Implementation tasks**:
  1. Implement `config.Load()` parsing all env vars from `.env`/environment with exact defaults and validation.
  2. Implement `observability/context.go` (`WithCorrelationID`, `CorrelationIDFromContext`).
  3. Implement `observability/logger.go` (`slog.Handler` injecting `correlationId` automatically; text/dev vs JSON/prod formats).
  4. Implement `ResponseTimer` (`X-Response-Time`), `CorrelationID` (`X-Correlation-ID`), `RequestLogger`, `Recoverer`, `CORS`, and `SecurityHeaders` middlewares.
- **Dependencies on previous stages**: Stage 0.
- **Expected files/packages**: `internal/config/config.go`, `internal/observability/{context,logger,middleware}.go`, `internal/api/response.go`.
- **Acceptance criteria**: Every log line inside a request context carries `correlationId`; responses contain `X-Correlation-ID`, `X-Response-Time`, CORS headers, and Helmet-equivalent security headers; panics return sanitized 500 JSON in prod.
- **Unit tests**: Config parsing (all defaults, overrides, explicit `"0"`, invalid port), middleware header tests, panic recovery test.
- **Integration tests**: HTTP request with and without incoming `X-Correlation-ID` / `X-Request-ID`, CORS `OPTIONS` preflight test.
- **Regression tests**: Stage 0 `/api/status/ping` still passes through full base middleware chain.
- **Completion conditions**: `go test -race ./internal/config/... ./internal/observability/...` passes.

---

## Stage 2: Thread-Safe Backend Pool & Status / Admin Pool API
- **Objective**: Build the encapsulated `Backend` & `Pool` domain model separating admin/drain/health/circuit dimensions, plus `/api/status` and basic `/api/admin/backends` endpoints.
- **Components involved**: `backend.Pool`, `statusRoutes`, `adminRoutes` (pool inspection & weight updates).
- **Implementation tasks**:
  1. Implement `Backend` struct (`ID`, `URL`, `Weight`, `activeConnections atomic.Int64`, independent state fields protected by `sync.RWMutex`).
  2. Implement `CreatePool(urls)` matching `backend-1..N`, trailing-slash trim, and staggered weights (`3, 2, 1`).
  3. Implement `GET /api/status`, `GET /api/admin/backends`, `PUT /api/admin/backends/{id}/weight`.
- **Dependencies on previous stages**: Stage 1.
- **Expected files/packages**: `internal/backend/pool.go`, `internal/api/{router,status,admin}.go`.
- **Acceptance criteria**: `GET /api/status` and `/api/admin/backends` return JSON schemas matching Node; weight updates reflect immediately and reject negative/non-integer weights with 400.
- **Unit tests**: Pool initialization, weight updates, concurrent `Inc/DecActiveConns` and status snapshot under `-race`.
- **Integration tests**: HTTP `GET /api/status` and `PUT /api/admin/backends/backend-1/weight`.
- **Regression tests**: Ping & middleware tests pass.
- **Completion conditions**: `go test -race ./internal/backend/... ./internal/api/...` passes.

---

## Stage 3: Load Balancing Strategies & Routing Engine
- **Objective**: Implement all 5 load-balancing algorithms (`round-robin`, `weighted-round-robin`, `least-connections`, `ip-hash`, `consistent-hash`) and runtime switching (`GET/PUT /api/admin/algorithm`).
- **Components involved**: `RoutingEngine`, `Strategy` interface, 5 strategy implementations, `ScoreProvider` stub/interface.
- **Implementation tasks**:
  1. Port `RoundRobin` (atomic counter) and `IpHash` (`simpleHash` with exact 32-bit JS signed bitwise behavior).
  2. Port `WeightedRoundRobin` (LVS GCD + `ScoreProvider` dynamic scaling, mutex-protected).
  3. Port `LeastConnections` (`activeConnections` min + `ScoreProvider` tie-breaker).
  4. Implement `ConsistentHash` (MD5 `binary.BigEndian.Uint32`, `${id}#vnode-${i}`, `40 * weight`, `sort.Search`, cached ring invalidated on pool health/weight generation change).
  5. Wire `RoutingEngine` (`SelectBackend` with `failedBackends` exclusion) and `/api/admin/algorithm`.
- **Dependencies on previous stages**: Stage 2.
- **Expected files/packages**: `internal/routing/*.go`.
- **Acceptance criteria**: Consistent hash produces identical backend selections to Node (`consistentHash.test.js` test vectors); remapping on node removal stays `<= 45%` across 100 IPs; runtime switching via `PUT /api/admin/algorithm` works under concurrent traffic.
- **Unit tests**: All 5 strategies, consistent hash 1/N remapping & weighted vnodes, `failedBackends` fallback, concurrent `SelectBackend` + `SetAlgorithm` under `-race`.
- **Integration tests**: `GET/PUT /api/admin/algorithm` valid & invalid inputs.
- **Regression tests**: Stage 2 tests pass.
- **Completion conditions**: `go test -race ./internal/routing/...` passes with 100% parity on consistent hash vectors.

---

## Stage 4: Reverse Proxy, Connection Pooling & Idempotent Retries
- **Objective**: Implement L7 reverse proxying via `httputil.ReverseProxy`, persistent `*http.Transport` connection pooling, header rewriting, and idempotent-only retries with full jitter.
- **Components involved**: `ProxyHandler`, `ProxyTransport`, retry loop, `MetricsCollector` hook interface.
- **Implementation tasks**:
  1. Configure shared `*http.Transport` (`MaxIdleConnsPerHost: 1000`, `MaxConnsPerHost: 1000`, `IdleConnTimeout: 30s`, `ResponseHeaderTimeout: 30s`).
  2. Implement `addProxyHeaders` (`X-Forwarded-For` append, `X-Real-IP`, `X-Forwarded-Proto`, `X-Forwarded-Host`, `X-Request-ID`, `X-Correlation-ID`) and `addResponseHeaders` (`X-Backend-ID`, `X-LB-Algorithm`, `X-LB-Reason`).
  3. Implement retry loop: idempotent methods (`GET`, `HEAD`, `OPTIONS`) up to 3 attempts, failed backend exclusion, `random(0, min(500ms, 50ms * 2^attempt))` context-aware sleep, 502 JSON envelope on exhaustion or non-idempotent failure.
  4. Track `activeConnections` cleanly via `defer`.
- **Dependencies on previous stages**: Stage 3.
- **Expected files/packages**: `internal/proxy/{proxy,headers}.go`.
- **Acceptance criteria**: Proxies requests to `backends/server.js`, reuses TCP sockets across requests, retries `GET` when a backend is down and succeeds on alternate healthy backend, never retries `POST`.
- **Unit tests**: Jitter bounds, header rewriting, retry vs no-retry (`GET` vs `POST`), context cancellation during backoff.
- **Integration tests**: Spin up 3 `httptest.Server`s, kill 1 during `GET` (verify 200 via failover) and `POST` (verify immediate 502), verify `activeConnections == 0` after completion.
- **Regression tests**: `/api/*` routes are NOT proxied.
- **Completion conditions**: `go test -race ./internal/proxy/...` passes; integration failover passes.

---

## Stage 5: Health Monitoring, Circuit Breakers & Connection Draining
- **Objective**: Implement active `/health` polling, 20-sample `HealthStore`, 3-state `CircuitBreakerManager`, and zero-downtime `ConnectionDrainManager` with unified state reconciliation.
- **Components involved**: `health.Monitor`, `health.Store`, `resilience.CircuitBreakerManager`, `resilience.DrainManager`, `/api/health*`, `/api/resilience/*`, `/api/admin/backends/:id/{drain,undrain}`.
- **Implementation tasks**:
  1. Implement `HealthStore` (20-entry sliding window, configurable `UNHEALTHY_THRESHOLD`/`HEALTHY_THRESHOLD`, `green`/`yellow`/`red` status, `adminDisabled` override).
  2. Implement `HealthMonitor` (`time.Ticker`, `errgroup`, `http.Client` with 3s timeout, `User-Agent: SentinelADC-HealthMonitor/1.0`, clean body close).
  3. Implement `CircuitBreakerManager` (`CLOSED`, `OPEN`, `HALF_OPEN`, threshold 5, cooldown 15s, 1 probe, dual-path recovery, observer hook) fixing Node's `&&` short-circuit bug.
  4. Implement `DrainManager` (`drainBackend`, timeout deadline, zero-connection auto-offline, `undrainBackend`), immune to health-check overwrites.
  5. Wire proxy `ModifyResponse`/`ErrorHandler` to `CircuitBreakerManager` and expose all REST routes.
- **Dependencies on previous stages**: Stages 2 & 4.
- **Expected files/packages**: `internal/health/*.go`, `internal/resilience/*.go`, `internal/api/{health,resilience}.go`.
- **Acceptance criteria**: All scenarios from `tests/circuitBreaker.test.js` and `tests/connectionDrain.test.js` pass; drained backend stays draining even while `/health` returns 200; live `HALF_OPEN` probe closes breaker on 200; all state combinations in the 4-dimensional transition table satisfy the formalized invariants.
- **Unit tests**: Health sliding window, CB transitions, drain/undrain/timeout, comprehensive state-machine transition-table test covering all permutations of (AdminState x DrainState x HealthState x CircuitState) verifying `IsRoutable` invariants, and concurrent state reconciliation under `-race`.
- **Integration tests**: Kill backend -> 5xx/refused trips CB `OPEN` -> wait cooldown -> `HALF_OPEN` probe restores `CLOSED`; slow request completes during drain before transitioning to `offline`.
- **Regression tests**: Stage 4 failover works seamlessly when CB trips `OPEN`.
- **Completion conditions**: `go test -race ./internal/health/... ./internal/resilience/...` passes.

---

## Stage 6: Security Pipeline (IP Blocklist, Header Validator, WAF & JWT Auth)
- **Objective**: Implement L3/L4 firewall filters, signature-based WAF, security audit ring buffer, and JWT authentication protecting all admin/control routes.
- **Components involved**: `ipBlocklist`, `headerValidator`, `wafMiddleware`, `jwtMiddleware`, `securityLogger`, `/api/security/*`.
- **Implementation tasks**:
  1. Implement `AuditLogger` (100-event ring buffer + `slog.WarnContext`).
  2. Implement `IPBlocklist` (`RWMutex` map) + `/api/security/blocklist*` CRUD.
  3. Implement `HeaderValidator` (missing `Host` -> 400, 5 scanner regexes -> 403).
  4. Implement `WAF` (11 SQLi + 11 XSS precompiled regexes scanning path, decoded query params, and configurable bounded body inspection restoring `r.Body`).
  5. Implement `POST /api/security/login` (`admin`/`sentinel`, HS256 JWT) and `JWTMiddleware` protecting `/api/admin/*`, `/api/analytics/*`, `/api/resilience/*`, `/api/health/{id}/override`, `DELETE /api/cache*`, `/api/security/*` (except `/login`).
- **Dependencies on previous stages**: Stage 1.
- **Expected files/packages**: `internal/security/{blocklist,headers,waf,jwt,audit}.go`, `internal/api/security.go`.
- **Acceptance criteria**: Unauthorized requests to protected routes return 401; SQLi/XSS query/path payloads return 403 before cache/proxy; scanner User-Agents return 403; blocked IPs return 403.
- **Unit tests**: All 22 WAF regexes (positive & false-positive checks), scanner UAs, JWT valid/expired/invalid/wrong-alg, blocklist concurrency under `-race`.
- **Integration tests**: Login -> obtain JWT -> mutate algorithm/blocklist/drain -> block IP -> verify 403 on proxy.
- **Regression tests**: All existing `/api/*` tests pass with JWT auth applied where required.
- **Completion conditions**: `go test -race ./internal/security/...` passes.

---

## Stage 7: Distributed Token Bucket Rate Limiter (Redis Lua) & Anomaly Detector
- **Objective**: Implement atomic Redis Lua Token Bucket rate limiting with in-memory fallback, plus EWMA/Z-Score statistical anomaly detection and auto-enforcement penalties.
- **Components involved**: `RateLimiter`, `AnomalyDetector`, Redis client initialization, `/api/security/anomalies*`.
- **Implementation tasks**:
  1. Initialize `go-redis/v9` client with `REDIS_HOST=offline` support and fail-open health tracking.
  2. Implement `TOKEN_BUCKET_LUA` via `redis.NewScript`, plus sharded-mutex in-memory fallback and lifecycle-bound 300s cleanup ticker.
  3. Emit `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset`, `Retry-After`, and 429 JSON.
  4. Implement `AnomalyDetector` (10s window, 5s ticker, $\alpha=0.3$, Welford-style variance, `z >= 3.0 && rate >= 15`, bounded `ipStats` eviction, `autoEnforce` calling `RateLimiter.ApplyPenalty`).
  5. Wire `/api/security/anomalies*` endpoints.
- **Dependencies on previous stages**: Stage 6.
- **Expected files/packages**: `internal/security/{ratelimiter,anomaly}.go`.
- **Acceptance criteria**: Matches `tests/tokenBucket.test.js` and `tests/anomalyDetector.test.js` behaviour; Redis offline seamlessly uses memory fallback; concurrent bursts cannot exceed token capacity (no TOCTOU race).
- **Unit tests**: Memory token refill, penalty tightening, EWMA/Z-score calculations, eviction, `-race` high-concurrency burst tests.
- **Integration tests**: Redis-backed Lua evaluation across concurrent goroutines; Redis stop/restart fail-open & recovery test.
- **Regression tests**: Rate limiter headers present on both `/api/*` and proxied requests.
- **Completion conditions**: `go test -race` passes with real Redis (test container/local) and offline mode.

---

## Stage 8: Response Caching Layer (Redis + In-Memory Fallback)
- **Objective**: Implement binary-safe, bounded GET response caching positioned strictly *after* WAF and *before* proxy routing.
- **Components involved**: `cache.Service`, `cache.Middleware`, `/api/cache*`.
- **Implementation tasks**:
  1. Implement `cache.Service` supporting Redis (`GET`/`SET EX`/`DEL`/`SCAN`+`DEL`/`FLUSHDB`) and bounded in-memory TTL map fallback, plus hit/miss/bypass latency stats.
  2. Implement `cache.Middleware` using `ResponseWriter` teeing (binary-safe `[]byte`, max cache body limit, skip `/api`, non-GET, `Cache-Control: no-cache`, `Pragma: no-cache`, non-200).
  3. Wire `GET /api/cache/stats`, `DELETE /api/cache`, `DELETE /api/cache/invalidate`.
- **Dependencies on previous stages**: Stage 7.
- **Expected files/packages**: `internal/cache/{service,middleware}.go`, `internal/api/cache.go`.
- **Acceptance criteria**: First `GET` returns `X-Cache: MISS` from backend; second `GET` returns `X-Cache: HIT` + `X-Cache-Latency` without hitting backend; WAF blocks malicious query params even when URL path is cached.
- **Unit tests**: Cache hit/miss/bypass, binary body integrity, TTL expiration, wildcard pattern invalidation, concurrent access under `-race`.
- **Integration tests**: Cache with Redis + Redis offline fallback + `DELETE /api/cache/invalidate?pattern=...`.
- **Regression tests**: WAF-before-cache ordering verified (`GET /?q=<script>` returns 403 even if `/` is cached).
- **Completion conditions**: `go test -race ./internal/cache/...` passes.

---

## Stage 9: Real-Time Metrics, Prometheus & MongoDB Analytics Rollups
- **Objective**: Implement `MetricsStore` dynamic scoring, `/metrics` Prometheus exposition, non-blocking `AnalyticsCollector`, MongoDB `Repository` (with memory fallback), and 10s `AggregationWorker`.
- **Components involved**: `metrics.Store`, Prometheus collector, `analytics.Repository`, `analytics.Collector`, `analytics.Aggregator`, `/api/metrics*`, `/api/analytics/*`.
- **Implementation tasks**:
  1. Implement `MetricsStore` (60s/100-entry ring buffer per backend, exact 0–100 scoring formula) and wire into `ProxyHandler`, `WeightedRoundRobin`, `LeastConnections`, and `/api/metrics*`.
  2. Register Prometheus metrics and expose `GET /metrics`.
  3. Implement `AnalyticsRepository` (MongoDB `request_logs` with TTL index + `analytics_aggregates` + memory fallback capped at 1000/60).
  4. Implement bounded-channel `AnalyticsCollector` middleware (fixing `requestId` & `backendUrl` propagation) and 10s `AggregationWorker` ticker.
  5. Wire `/api/analytics/{realtime,historical,backends}`.
- **Dependencies on previous stages**: Stages 4, 5, 8.
- **Expected files/packages**: `internal/metrics/*.go`, `internal/analytics/*.go`, `internal/api/{metrics,analytics}.go`.
- **Acceptance criteria**: `/api/metrics` returns live scores influencing WRR/LC; `/metrics` returns valid Prometheus text format; MongoDB & memory fallback produce matching `/api/analytics/*` aggregates.
- **Unit tests**: Scoring formula boundary tests, bounded channel drop behavior under saturation, rollup math tests.
- **Integration tests**: MongoDB insertion + TTL index + aggregation query + fallback when Mongo unreachable.
- **Regression tests**: Full proxy + cache + security pipeline logs accurate `backendId`, `cacheStatus`, and `correlationId`.
- **Completion conditions**: `go test -race ./internal/metrics/... ./internal/analytics/...` passes.

---

## Stage 10: TLS Hardening, Graceful Shutdown, Docker & Parity Benchmarks
- **Objective**: Finalize dual-listener TLS termination, end-to-end graceful shutdown, multi-stage Docker build, and side-by-side Autocannon validation against Node.js.
- **Components involved**: `cmd/sentinel/main.go`, `Dockerfile`, `docker-compose.yml`, `benchmarks/`.
- **Implementation tasks**:
  1. Wire `http.Server` (`:3000`) and `https.Server` (`:8443`) with `tls.Config` (`MinVersion: tls.VersionTLS12`), `TLSRedirect`, and `signal.NotifyContext` coordinated shutdown (`http.Shutdown` -> `cancel()` -> `wg.Wait()` -> DB close).
  2. Create multi-stage `Dockerfile` (Go builder -> distroless/alpine runtime with `/api/status/ping` healthcheck and `certs/` mount support).
  3. Run full `TESTING_STRATEGY.md` parity suite and 4-scenario 30s/100-conn Autocannon benchmarks against `backends/server.js`.
- **Dependencies on previous stages**: Stage 9.
- **Expected files/packages**: `cmd/sentinel/main.go`, `Dockerfile`, `tests/integration/*`.
- **Acceptance criteria (Original Plan)**: Zero errors/timeouts in all 4 Autocannon scenarios; `SIGTERM` completes in-flight slow requests (`/slow`) cleanly on both HTTP and HTTPS without dropping active responses; `go test -race ./...` passes 100%. *(Note: in final execution, `go test ./...` and `go vet ./...` pass across all 14 packages, Go `testing.B` benchmarks were run in `cmd/sentinel/benchmark_parity_test.go`, while `-race` requires Linux/CI due to the local Windows MinGW GCC cgo limitation and `autocannon` was not re-run side-by-side.)*
- **Unit tests**: Full package suite.
- **Integration tests**: Graceful shutdown during `/slow` request on HTTP and HTTPS; full Docker Compose stack smoke test (`gateway` + 3 backends + Redis + Mongo).
- **Regression tests**: Full API contract comparison against Node.js gateway.
- **Completion conditions**: All acceptance gates in `TESTING_STRATEGY.md` signed off.

---

## Effort Estimates

| Stage | Description | Estimated Effort | Risk Level |
|---|---|---|---|
| Stage 0 | Go Module Bootstrap & Harness | 0.5 day | Low |
| Stage 1 | Config, `slog`, Context Tracing & Base Middleware | 1.5 days | Low |
| Stage 2 | Backend Pool & Status/Admin Pool API | 1 day | Low |
| Stage 3 | 5 LB Strategies & Routing Engine | 1.5 days | Medium (hash/WRR parity) |
| Stage 4 | Reverse Proxy, Transport Pooling & Retries | 2.5 days | High (streaming/retry semantics) |
| Stage 5 | Health Monitor, Circuit Breaker & Drain | 2.5 days | High (state reconciliation) |
| Stage 6 | Security Pipeline (Blocklist, Headers, WAF, JWT) | 1.5 days | Medium (WAF body buffering) |
| Stage 7 | Rate Limiter (Redis Lua) & Anomaly Detector | 2 days | Medium-High (Lua + concurrency) |
| Stage 8 | Response Caching (Redis + Memory Teeing) | 2 days | High (ResponseWriter buffering) |
| Stage 9 | Metrics, Prometheus & MongoDB Analytics | 2 days | Medium (Mongo aggregations) |
| Stage 10 | TLS, Graceful Shutdown, Docker & Benchmarks | 2 days | Medium |
| **Total** | **Full Staged Migration** | **~19 engineering days** | — |

# Go Architecture for SentinelADC

> **Archival Design Document — Implemented (Stages 0–10 + 10.1–10.2 Hardening + Feature Parity Complete).**  
> For the current canonical architecture, request lifecycle, and Stage 10.1–10.2 + feature-parity details, see [docs/ARCHITECTURE.md](../docs/ARCHITECTURE.md) and [docs/SUBSYSTEMS.md](../docs/SUBSYSTEMS.md).  
> **Note on Final Implementation**: `internal/proxy/handler.go` + `internal/proxy/retry.go` implement bounded idempotent retries around `TransportPool.RoundTrip`, `cmd/sentinel/status.go` implements `GET /api/status`, `internal/observability/{cors,security_headers}.go` implement CORS and security headers, and `StopWithContext` / `App.CloseWithContext` enforce deadline-bounded shutdown.

This document defines the idiomatic, modular Go architecture that preserves SentinelADC's Layer-7 ADC capabilities while eliminating single-threaded workarounds, shared-state races, and stream monkey-patching.

---

## 1. Implemented Directory Structure

```text
SentinelADC/
├── cmd/sentinel/
│   ├── main.go                      # Entrypoint: config, DI wiring, HTTP/HTTPS servers, shutdown
│   ├── main_test.go
│   ├── route_auth_audit_test.go
│   ├── rate_anomaly_e2e_test.go
│   ├── stage5_integration_test.go
│   ├── stage6_integration_test.go
│   ├── stage8_integration_test.go
│   ├── stage9_integration_test.go
│   ├── stage10_integration_test.go
│   └── benchmark_parity_test.go
├── internal/
│   ├── config/                      # Typed Config struct parsed from env + validation
│   ├── backend/                     # Thread-safe Backend & Pool (4D state) + DrainManager + handler
│   ├── routing/                     # Engine + 5 LB strategies + cached MD5 consistent-hash ring
│   ├── resilience/                  # Per-backend CLOSED/OPEN/HALF_OPEN circuit breakers + handler
│   ├── health/                      # 20-sample HealthStore + active HTTP Monitor + handler
│   ├── proxy/                       # TransportPool, header trust policy, incremental streaming
│   ├── security/                    # AuditLogger, IPBlocklist, HeaderValidator, WAF, HS256 JWT
│   ├── ratelimit/                   # Sharded memory & Redis Lua token bucket + handler
│   ├── anomaly/                     # EWMA & Z-score detector + auto-enforcement + handler
│   ├── cache/                       # Redis + bounded LRU, Vary, singleflight, capture writer
│   ├── metrics/                     # 60s/100-sample scoring + dedicated Prometheus registry
│   ├── analytics/                   # Bounded async queue, MongoDB + memory fallback, 1m rollup
│   └── observability/               # slog, panic recovery, timer, request ID, trusted proxy
├── Dockerfile.adc                   # Multi-stage non-root Go container image
└── docker-compose.go.yml            # Go gateway + 3 backends + Redis + MongoDB stack
```

---

## 2. Package Responsibilities & Technology Choices

| Component | Recommended Go Choice | Rationale (Why Idiomatic & Appropriate) |
|---|---|---|
| **HTTP Router & Server** | Standard `net/http` + Go 1.22+ `http.ServeMux` | Supports `METHOD /path/{id}` patterns natively (`PUT /api/admin/algorithm`, `DELETE /api/security/blocklist/{ip}`), zero framework lock-in, full control over timeouts (`ReadHeaderTimeout`, `IdleTimeout`) and `http.Server.Shutdown`. |
| **Reverse Proxy** | `net/http/httputil.ReverseProxy` + custom retry wrapper | Battle-tested header/body streaming, WebSocket upgrade support, automatic cancellation on client disconnect via `req.Context()`, and `Rewrite` + `ModifyResponse` + `ErrorHandler` hooks. |
| **Connection Pooling** | Shared `*http.Transport` | Native TCP keep-alive pooling (`MaxIdleConnsPerHost: 1000`, `MaxConnsPerHost: 1000`, `IdleConnTimeout: 30s`). Eliminates manual socket management. |
| **Concurrency & Sync** | `atomic.Int64`, `sync.RWMutex`, `sync.Mutex`, `errgroup` | Lock-free `atomic.Int64` for `activeConnections` and RR counters; `RWMutex` for read-heavy maps (`ipBlocklist`, `backendPool`, cached hash ring); `Mutex` for state transitions (`CircuitBreaker`, `TokenBucket` memory map). |
| **Context Propagation** | Explicit `ctx context.Context` | Replaces `AsyncLocalStorage` and `AbortController`. Carries `CorrelationID`, request deadlines, and client-cancel propagation down to Redis, Mongo, and upstream HTTP calls. |
| **Logging** | Standard `log/slog` with custom `ContextHandler` | Zero-dependency structured JSON (prod) and text (dev) logging; `ContextHandler` reads `CorrelationID` from `ctx` automatically—preserving `AsyncLocalStorage` convenience without hidden globals. |
| **Prometheus** | `github.com/prometheus/client_golang` | Standard Go metrics exposition on `GET /metrics` (request total, latency histogram, active connections, CB states, cache hits/misses, rate limit drops) alongside the existing JSON `/api/metrics` API. |
| **Redis Client** | `github.com/redis/go-redis/v9` | Supports connection pooling, `redis.NewScript` (automatic `EVALSHA` with `EVAL` fallback for `TOKEN_BUCKET_LUA`), `Scan` iterator for pattern invalidation, and clean timeouts. |
| **MongoDB Client** | `go.mongodb.org/mongo-driver/v2/mongo` | Official driver with pooled connections, `context.WithTimeout`, index creation, and aggregation pipelines (`$match`, `$group`, `ReplaceOne` upsert). |
| **JWT Auth** | `github.com/golang-jwt/jwt/v5` | Industry-standard, actively maintained, enforces `jwt.WithValidMethods([]string{"HS256"})` to prevent `alg=none` or key-confusion attacks. |
| **TLS Termination** | Standard `crypto/tls` + `http.Server.ListenAndServeTLS` | Native Go TLS stack (TLS 1.2/1.3, AES-GCM/ChaCha20-Poly1305 AEAD ciphers, hardware AES-NI, multi-core handshake scaling across goroutines). |

*(No external DI framework like Wire/Fx is used; plain constructor injection in `cmd/sentinel/main.go` keeps dependencies explicit and readable.)*

---

## 3. Core Interfaces & Contracts

Keep interfaces small, consumer-defined, and strictly purposeful:

```go
// internal/routing/strategy.go
type Strategy interface {
    Name() string
    Select(healthy []*backend.Backend, req *http.Request) (selected *backend.Backend, reason string)
}

// internal/backend/pool.go
type AvailabilityChecker interface {
    CanExecute(backendID string) bool
}

// internal/metrics/store.go
type ScoreProvider interface {
    GetScore(backendID string) int // 0..100; returns 100 if no samples yet
}

// internal/cache/service.go
type Store interface {
    IsActive() bool
    Get(ctx context.Context, key string) (*CachedResponse, error)
    Set(ctx context.Context, key string, val *CachedResponse, ttl time.Duration) error
    Delete(ctx context.Context, key string) error
    InvalidatePattern(ctx context.Context, pattern string) (int64, error)
    FlushAll(ctx context.Context) error
    EvalTokenBucket(ctx context.Context, key string, capacity int, refillRate float64, nowMs int64, cost int) (allowed bool, remaining int, retryAfterMs int64, err error)
    Stats() CacheStats
    Close() error
}

// internal/analytics/store.go
type Repository interface {
    IsActive() bool
    InsertRequestLog(ctx context.Context, rec RequestLog) error
    UpsertAggregate(ctx context.Context, agg AggregateBucket) error
    AggregateWindow(ctx context.Context, start, end time.Time) (*WindowStats, error)
    QueryRealtime(ctx context.Context, since time.Time) (*RealtimeSummary, error)
    QueryHistorical(ctx context.Context, since time.Time) ([]AggregateBucket, error)
    QueryBackends(ctx context.Context, since time.Time) ([]BackendAnalytics, error)
    Close(ctx context.Context) error
}
```

---

## 4. Main Application Lifecycle

```mermaid
sequenceDiagram
    participant Main as cmd/sentinel/main.go
    participant Cfg as config.Load()
    participant Stores as Redis / Mongo / Pools
    participant Workers as HealthMonitor / Anomaly / Aggregator / RateCleanup
    participant HTTP as HTTP :3000 & HTTPS :8443

    Main->>Cfg: Parse & validate env/.env
    Main->>Stores: Construct BackendPool, CacheService, AnalyticsRepo, MetricsStore, CircuitBreakers
    Main->>Workers: Start background goroutines under root lifecycle ctx + sync.WaitGroup
    Main->>HTTP: Start HTTP server (and HTTPS server if TLS enabled) in goroutines
    Note over Main: Wait on signal.NotifyContext(SIGTERM, SIGINT) or fatal server error
    Main->>HTTP: server.Shutdown(10s timeout ctx) on both HTTP and HTTPS servers
    Main->>Workers: cancel() root lifecycle ctx -> wait for wg.Wait()
    Main->>Stores: AnalyticsCollector flush/close -> CacheService.Close() -> AnalyticsRepo.Close()
```

---

## 5. Request Processing Architecture

Middleware is composed explicitly as `func(http.Handler) http.Handler` in `internal/api/router.go`:

1. `Recoverer` — catches panics, logs stack trace via `slog.ErrorContext`, returns 500 JSON (stack omitted in prod).
2. `ResponseTimer` — wraps `http.ResponseWriter` to capture status code, bytes written, and set `X-Response-Time` in `WriteHeader` (or before first `Write`).
3. `TLSRedirect` — if `TLS_ENABLED && TLS_REDIRECT && r.TLS == nil`, `301` redirect to `https://<host>:<tlsPort><requestURI>`.
4. `CorrelationID` — reads `X-Correlation-ID` or `X-Request-ID` or generates UUIDv4; sets `X-Correlation-ID` response header and attaches to `r.Context()`.
5. `AnalyticsCollector` — wraps `ResponseWriter` (records backend ID + cache status from headers/context) and enqueues `RequestLog` onto a bounded channel after `next.ServeHTTP` returns.
6. `RequestLogger` — logs method, URI, status, duration, `correlationId`, `backendId`, `cacheStatus` via `slog.InfoContext`.
7. `IPBlocklist` — `RLock` lookup of `ClientIP(r)`; 403 JSON on match.
8. `HeaderValidator` — checks `r.Host != ""` (400) and precompiled scanner `User-Agent` regexes (403).
9. `SecurityHeaders & CORS` — sets Helmet-equivalent security headers and CORS headers; short-circuits `OPTIONS` preflight with `204` before rate limiting.
10. `RateLimiter` — checks active penalty, runs Redis `EVALSHA` (or locked in-memory fallback), sets `X-RateLimit-*`, returns `429` + `Retry-After` if denied.
11. `AnomalyDetector` — increments `ipStats[ip]` counter under mutex/sharded lock.
12. `WAFMiddleware` — scans URL path, query params, and (when configured/enabled) bounded request body (restoring `r.Body` for downstream handlers) against precompiled SQLi/XSS regexes.
13. `CacheMiddleware` — for `GET` non-`/api` without `no-cache`: checks Redis/memory cache; on HIT writes cached status/headers/bytes (`X-Cache: HIT`); on MISS tees `ResponseWriter` up to `maxCacheBytes` and writes `200 OK` responses asynchronously or post-write.
14. `ServeMux` Routing:
    - `/api/...` routes matched directly (with `JWTMiddleware` wrapping protected subtrees).
    - `/` fallback dispatches to `ProxyHandler`.

### Proxy & Idempotent Retry Execution

#### 1. Retry Limitations of `httputil.ReverseProxy`
In standard Go, `httputil.ReverseProxy` is designed to stream downstream bytes immediately upon receiving status headers from the upstream server.
- Once headers or initial body bytes are written to downstream `http.ResponseWriter`, the HTTP response is **committed**.
- If a transport drop or connection reset occurs mid-stream, or if `httputil.ReverseProxy.ErrorHandler` is invoked after headers have already been committed (`w.WriteHeader`), it is **protocol-impossible** to backtrack, issue a new HTTP status line, and re-attempt the request on another backend.
- Conversely, buffering the *entire* upstream response before writing downstream would defeat streaming, cause huge memory spikes under high concurrency, and delay Time-to-First-Byte (TTFB) on large payloads or chunked endpoints.

#### 2. Chosen Design: Two-Phase Response Delay (Safe Streaming with Zero Body Buffering)
To guarantee that no downstream response headers or body bytes are committed before retry eligibility is decided, while strictly preserving full streaming:
1. **Upstream Attempt Loop via `http.RoundTripper`**:
   Instead of handing `http.ResponseWriter` directly to `httputil.ReverseProxy` on each trial, the proxy executes the retry loop around `Transport.RoundTrip(outReq)`.
2. **Phase 1: Header/Status Inspection (Before Downstream Write)**:
   - `resp, err := transport.RoundTrip(outReq)` performs the TCP connect, TLS handshake (if any), sends headers and body (using cached/rewound `GetBody()`), and reads *only the response status and headers* from upstream.
   - **Zero downstream bytes have been written at this stage**. The downstream `http.ResponseWriter` is completely untouched.
   - If `err != nil` (e.g. `ECONNREFUSED`, `ETIMEDOUT`, context cancellation, DNS failure):
     - The request is checked for retry eligibility (Idempotent: `GET`/`HEAD`/`OPTIONS`, attempts `< 3`, `ctx.Err() == nil`).
     - If eligible: failed backend is added to `failedBackends`, backoff with full jitter is applied, and the loop retries on a fresh backend.
     - If ineligible: `502 Bad Gateway` JSON is written to `http.ResponseWriter`.
3. **Phase 2: True Streaming Downstream (Once Success is Guaranteed)**:
   - If `err == nil`: Retry eligibility is finalized. The target backend is confirmed.
   - Circuit breaker and metrics record the status.
   - Response headers (including `X-Backend-ID`, `X-LB-Algorithm`, `X-LB-Reason`) are copied to downstream `w.Header()`.
   - `w.WriteHeader(resp.StatusCode)` commits the response.
   - `io.Copy(w, resp.Body)` streams upstream body bytes directly to the client without buffering the full payload in memory.
   - Flushing is supported via `http.Flusher` / `http.ResponseController`.
4. **Trade-offs**:
   - *Advantages*: Zero risk of corrupting client streams with partial retries; preserves streaming throughput and low memory footprint; complete control over retry decisions and metrics.
   - *Trade-off*: If an upstream backend crashes *after* it successfully sent headers and halfway through streaming its body, the HTTP response is already committed and cannot be retried to a new backend. This is an unavoidable fundamental constraint of HTTP streaming, and properly handled by client-side retry or connection resets.

#### 3. Stage 4 Reverse Proxy & Transport Pool Implementation
- **TransportPool (`internal/proxy/transport.go`)**:
  - Implements persistent connection pooling using `*http.Transport` with HTTP Keep-Alive enabled.
  - `MaxIdleConns: 1000`, `MaxIdleConnsPerHost: 256` (matching Node.js `maxFreeSockets`), `MaxConnsPerHost: 1000` (matching Node.js `maxSockets`), `IdleConnTimeout: 30s` (matching Node.js `keepAliveMsecs`), `ResponseHeaderTimeout: 30s` (`TIMEOUTS.PROXY_TIMEOUT`).
  - Distinguishes physical socket pool (`TransportPool`) from logical in-flight request counter (`Backend.activeConnections`).
- **Header Processing (`internal/proxy/headers.go`)**:
  - RFC 7230 §6.1 hop-by-hop stripping on request and response.
  - Origin host rewriting (`changeOrigin: true` sets `outReq.Host = targetHost`, preserving original host in `X-Forwarded-Host`).
  - Append peer IP to `X-Forwarded-For` chain when trusted, or overwrite when untrusted.
  - Decorates responses with `X-Backend-ID`, `X-LB-Algorithm`, and `X-LB-Reason`.
- **Streaming Pipeline (`internal/proxy/handler.go`)**:
  - Incremental delivery via `streamingWriter` leveraging `http.ResponseController.Flush()` and `http.Flusher`.
  - Zero buffering of entire response bodies in memory.
  - Exactly-once connection release (`defer result.Release()`) on success, error, timeout, or client cancellation.
- **Benchmarks (`internal/proxy/benchmark_test.go`)**:
  - Baseline Direct Upstream: 87.3 $\mu$s/op (5.9 KB/op, 69 allocs/op)
  - Proxy with Connection Reuse: **208.9 $\mu$s/op** (48.7 KB/op, 198 allocs/op)
  - Proxy without Connection Reuse: **687.8 $\mu$s/op** (64.4 KB/op, 274 allocs/op) — **3.29x speedup via connection pooling**
  - Streaming 1 MB: 3.62 ms/op with **only 51.8 KB allocated** (zero complete-body buffering).

---

## 6. Backend Management Architecture & State Invariants

In Node.js, `HealthStore`, `CircuitBreakerManager`, `ConnectionDrainManager`, and `AdminOverride` all overwrite the same `backend.healthy` boolean, causing drains to be undone by health checks and `&&` short-circuits to block `HALF_OPEN` probes.

In Go, we define **four orthogonal state dimensions** and strictly formalize their invariants and precedence.

### State Dimensions
```go
type AdminState int   // AdminNormal, AdminDisabled
type DrainState int   // DrainNone, DrainDraining, DrainOffline
type HealthState int  // HealthHealthy, HealthDegraded, HealthUnhealthy
type CircuitState int // CircuitClosed, CircuitOpen, CircuitHalfOpen
```

### Formal State Invariants
1. **Administrative Precedence Invariant**:
   If `adminState == AdminDisabled`, the backend is **strictly unroutable** regardless of `HealthState` or `CircuitState`. No active or reactive process can place it into routing rotation until explicitly re-enabled via `POST /api/health/:id/override` (`healthy: true`).
2. **Drain Isolation Invariant**:
   If `drainState == DrainDraining` or `drainState == DrainOffline`, the backend is **strictly unroutable for new ingress requests**. `HealthMonitor` probes must update `HealthState` without altering `DrainState`. Active connections must be tracked until `0`, transitioning to `DrainOffline`.
3. **Health Check Proactive Invariant**:
   `HealthMonitor` updates only `HealthState` based on consecutive checks (unhealthy threshold 3, healthy threshold 2). When `HealthState == HealthUnhealthy`, the backend is unroutable.
4. **Circuit Breaker Reactive Invariant**:
   `CircuitState` tracks per-request failures. When `CircuitState == CircuitOpen`, the backend is unroutable until `cooldownMs` expires. Upon cooldown expiration, exactly one `CircuitHalfOpen` probe is permitted.
5. **Combined Routability Invariant (`IsRoutable`)**:
   A backend is routable if and only if:
   $$\text{Routable} = (\text{adminState} == \text{AdminNormal}) \land (\text{drainState} == \text{DrainNone}) \land (\text{healthState} \ne \text{HealthUnhealthy}) \land (\text{circuitState} \ne \text{CircuitOpen})$$
   *(With the exception of the single controlled trial probe when `circuitState == CircuitHalfOpen`)*.
6. **Concurrency Safety & Epoch-Guarded Transitions**:
   - All state transitions and routability checks are guarded by `sync.RWMutex`, while `activeConnections` is updated lock-free via `atomic.Int64`.
   - **Drain Generation (`drainEpoch uint64`)**: Monotonically incremented on `StartDrain()` and `Undrain()`. Safety timer callbacks capture `epoch` and validate `b.drainEpoch == epoch && b.drainState == DrainDraining` atomically under `b.mu.Lock()` before executing `CompleteDrain()`, preventing stale timers from corrupting undrained or newly drained backends.
   - **HALF_OPEN Probe Lifecycle (`circuitEpoch uint64`, `probeEpoch uint64`)**: Trial probe reservation (`halfOpenProbe = true`) captures `probeEpoch`. Connection release (`release()`) decrements active connections without resetting probe reservation. Probe completion is explicitly finalized via `ReportProbeResult(success bool)` (or `CancelProbe()`), transitioning state to `CircuitClosed` on success or `CircuitOpen` on failure.
   - **Immediate Exclusion on Removal (`removed bool`)**: Removing a backend from `Pool` sets `b.removed = true` under lock and cancels active drain timers. Stale references held by routing candidates immediately fail `TryAcquireForRouting()` with `ErrBackendRemoved`.
   - **Lock Ordering**: Global `Pool.mu` is never held during `Backend.mu` acquisition, load-balancing strategy computation, or network I/O. `Pool.AcquireRoutable()` operates without holding the pool lock during candidate selection.

---

## 7. Concurrency and Synchronization Strategy

| State Structure | Access Pattern | Synchronization Primitive |
|---|---|---|
| `Backend.activeConnections` | High-frequency `++` / `--` per request | `atomic.Int64` (lock-free accounting; clamped with panic on underflow) |
| `Backend` status/weight/drain/CB | Frequent reads (routing), rare writes (health/CB/admin) | `sync.RWMutex` per backend + `drainEpoch` & `circuitEpoch` generation guards |
| `Pool` backend registry & order | Frequent reads (`RoutableBackends`, `Snapshots`), rare writes (`Add`, `Remove`) | `sync.RWMutex` around map and slice; never held during backend acquisition |
| `DrainManager.timers` | Rare admin drain/undrain/timeout | `sync.Mutex` mapping backend ID to active `time.Timer` and `epoch` |
| `RoundRobin.index` | Read + increment every request | `atomic.Uint64` (`idx.Add(1) - 1`) |
| `WeightedRoundRobin` state | Read + update `currentIndex`/`currentWeight` | `sync.Mutex` (tiny critical section) |
| `ConsistentHash` ring | Read every request; rebuild only on topology signature change | `atomic.Pointer[HashRing]` + double-checked `buildMu` + monotonic generation counter |
| `IPBlocklist` | Read every request; rare admin write | `sync.RWMutex` around `map[string]struct{}` |
| `RateLimiter` memory buckets & penalties | Per-request read+write when Redis offline | Sharded `sync.Mutex` (e.g., 64 shards by FNV hash of IP) or `sync.Mutex` |
| `AnomalyDetector.ipStats` | Increment per request; sweep every 5s | `sync.Mutex` (with max-entries LRU/TTL eviction) |
| `MetricsStore.history` | Append on proxy finish; read on WRR/LC/API | Per-backend `sync.RWMutex` ring buffer (`[100]sample`) |
| `AnalyticsCollector` | Produce on every request; consume asynchronously | Bounded `chan RequestLog` (e.g., cap 4096) drained by background worker goroutine |

### Consistent Hashing Immutable Cached Ring Architecture

1. **Topology Signature & Change Detection**:
   - Signature formula: Deterministic string constructed by sorting candidate backend IDs alphabetically with their effective weights: `fmt.Sprintf("%s:%d;", backend.id, effectiveWeight)`.
   - Independent of candidate slice order; invariant against order variations in candidate snapshots.
   - Detects all relevant topology events: backend addition, backend removal, backend weight update, and health/drain/admin state transitions that modify the routable candidate set.

2. **Concurrency Safety & Double-Checked Locking**:
   - `atomic.Pointer[HashRing]` stores the active immutable `HashRing`.
   - Read path (`GetOrBuildRing`): Lock-free fast path checks `current != nil && current.signature == sig`. If matching, returns cached ring immediately with zero lock contention and zero heap allocations.
   - Rebuild path: On signature mismatch, acquires `buildMu.Lock()` and performs double-checked re-validation. Builds new immutable ring, stores atomically in `atomic.Pointer`, and increments `currentGen`. Stale rebuilds or partially initialized rings cannot be observed by readers.

3. **Performance Parity & Benchmark Scaling**:
   - Preserves exact Node.js MD5 32-bit big-endian hash arithmetic, `${id}#vnode-${i}` naming, and binary search order.
   - Steady-state lookup (`BenchmarkConsistentHash_CachedLookup`) executes in **13–58 nanoseconds** with **0 heap allocations (0 B/op)** across 3 to 1,000 backends:

| Backend Count | Cold Ring Construction (`BuildRing`) | Cached Binary Search (`CachedLookup`) | Speedup vs Rebuild | Heap Allocations |
|:---:|:---:|:---:|:---:|:---:|
| **3 backends** | 108.06 $\mu$s/op (15.8 KB) | **13.60 ns/op** (0 B) | **7,945x faster** | **0 allocs/op** |
| **10 backends** | 640.33 $\mu$s/op (80.9 KB) | **22.36 ns/op** (0 B) | **28,637x faster** | **0 allocs/op** |
| **100 backends** | 7.03 ms/op (775.6 KB) | **58.18 ns/op** (0 B) | **120,814x faster** | **0 allocs/op** |
| **1,000 backends** | 87.27 ms/op (7.68 MB) | **29.69 ns/op** (0 B) | **2,939,460x faster** | **0 allocs/op** |

---

## 8. Configuration Management

- Load `.env` (if present, via a lightweight parser or `joho/godotenv`) and `os.Getenv`, mapping every existing SentinelADC env variable into an immutable `config.Config` struct passed at startup.
- Distinguish explicit `"0"` from unset (`strconv.Atoi` vs empty string check) while maintaining exact defaults.
- Validate invariants at startup (`PORT` 1..65535, valid `LB_ALGORITHM`, cert/key readability if `TLS_ENABLED=true`).

---

## 9. Error-Handling Strategy

- Domain sentinel errors (`ErrBackendNotFound`, `ErrUnknownAlgorithm`, `ErrNoHealthyBackends`) mapped centrally in `internal/api/response.go` to exact HTTP status codes (`400`, `401`, `403`, `404`, `429`, `500`, `502`, `503`).
- Consistent JSON error envelope matching existing endpoints (`{ "error": { "message": ..., "statusCode": ... }, "timestamp": ... }` or `{ "error": "..." }` where routes currently return flat error strings, preserving client compatibility).
- Proxy transport errors never leak internal upstream socket errors to clients; logged server-side with `correlationId` and `backendId`, returning sanitized `502 Bad Gateway`.

---

## 10. Observability Architecture

- **Correlation Tracing**: `CorrelationID` middleware injects ID into `ctx`; custom `slog.Handler` reads `CorrelationIDFromContext(ctx)` and appends `"correlationId"` automatically to every `slog` call.
- **Access Logging**: Middleware logs structured HTTP access fields (`method`, `path`, `status`, `latencyMs`, `correlationId`, `backendId`, `cacheStatus`, `clientIp`).
- **Dual Metrics**:
  - Preserve `GET /api/metrics` and `GET /api/metrics/:id` JSON endpoints (used by routing scores & dashboard).
  - Add `GET /metrics` Prometheus handler (`prometheus/client_golang`) exposing `sentinel_http_requests_total`, `sentinel_http_request_duration_seconds`, `sentinel_backend_active_connections`, `sentinel_circuit_breaker_state`, `sentinel_cache_operations_total`, `sentinel_ratelimit_rejections_total`, `sentinel_waf_blocks_total`, and `sentinel_retries_total`.

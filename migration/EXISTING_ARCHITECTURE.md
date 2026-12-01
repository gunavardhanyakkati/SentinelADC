# Existing SentinelADC Architecture & Node.js Runtime Analysis

> **Migration Status**: **Complete (Stages 0–10).** This document is retained as the historical analysis of the original Node.js runtime (`src/`). For the implemented Go architecture, see [docs/ARCHITECTURE.md](../docs/ARCHITECTURE.md) and [docs/SUBSYSTEMS.md](../docs/SUBSYSTEMS.md).

This document reconstructs the runtime architecture of the existing Node.js SentinelADC gateway strictly from source code inspection, documents each subsystem's contracts and failure modes, and maps Node.js-specific runtime semantics to idiomatic Go equivalents.

---

## 1. Module Dependency Map

```mermaid
flowchart TD
    index["src/index.js"] --> config["config/index.js"]
    index --> app["src/app.js"]
    index --> backends["config/backends.js"]
    index --> logger["observability/logger.js"]
    index --> healthMon["health/healthMonitor.js"]
    index --> aggWorker["analytics/aggregationWorker.js"]
    index --> analyticsDb["analytics/analyticsDb.js"]
    index --> cacheSvc["cache/cacheService.js"]

    app --> responseTimer["middleware/responseTimer.js"]
    app --> tlsRedirect["middleware/tlsRedirect.js"]
    app --> correlationId["middleware/correlationId.js"]
    app --> analyticsCol["analytics/analyticsCollector.js"]
    app --> requestLogger["middleware/requestLogger.js"]
    app --> ipBlocklist["security/ipBlocklist.js"]
    app --> headerValidator["security/headerValidator.js"]
    app --> rateLimiter["security/rateLimiter.js"]
    app --> anomalyDet["security/anomalyDetector.js"]
    app --> wafMw["security/wafMiddleware.js"]
    app --> cacheMw["cache/cacheMiddleware.js"]
    app --> jwtMw["security/jwtMiddleware.js"]
    app --> proxyMw["proxy/proxyMiddleware.js"]
    app --> routingEng["routing/routingEngine.js"]
    app --> errorHandler["middleware/errorHandler.js"]

    app --> statusRoutes["api/statusRoutes.js"]
    app --> adminRoutes["api/adminRoutes.js"]
    app --> healthRoutes["health/healthRoutes.js"]
    app --> metricsRoutes["metrics/metricsRoutes.js"]
    app --> cacheRoutes["cache/cacheRoutes.js"]
    app --> securityRoutes["security/securityRoutes.js"]
    app --> analyticsRoutes["analytics/analyticsRoutes.js"]
    app --> resilienceRoutes["resilience/resilienceRoutes.js"]

    correlationId --> traceCtx["observability/traceContext.js"]
    logger --> traceCtx

    routingEng --> backends
    routingEng --> stratFactory["routing/strategyFactory.js"]
    routingEng --> cbMgr["resilience/circuitBreakerManager.js"]
    stratFactory --> rr["roundRobin.js"]
    stratFactory --> wrr["weightedRoundRobin.js"]
    stratFactory --> lc["leastConnections.js"]
    stratFactory --> iph["ipHash.js"]
    stratFactory --> ch["consistentHash.js"]
    wrr --> metricsStore["metrics/metricsStore.js"]
    lc --> metricsStore

    proxyMw --> proxyUtils["proxy/proxyUtils.js"]
    proxyMw --> metricsCol["metrics/metricsCollector.js"]
    proxyMw --> cbMgr
    metricsCol --> metricsStore

    healthMon --> healthStore["health/healthStore.js"]
    healthMon --> cbMgr
    healthStore --> backends
    cbMgr --> backends
    cbMgr --> secLog["security/securityLogger.js"]

    rateLimiter --> cacheSvc
    rateLimiter --> secLog
    anomalyDet --> rateLimiter
    anomalyDet --> secLog
    wafMw --> secLog
    ipBlocklist --> secLog
    headerValidator --> secLog
    jwtMw --> secLog

    adminRoutes --> drainMgr["admin/connectionDrainManager.js"]
    drainMgr --> backends
    drainMgr --> secLog
    cacheMw --> cacheSvc
    analyticsCol --> analyticsDb
    aggWorker --> analyticsDb
```

---

## 2. Startup & Initialization Sequence

Import-time side effects execute before `index.js` runs its body because ES module singletons construct themselves on first import:

```mermaid
sequenceDiagram
    participant Node as Node.js Module Loader
    participant Config as config/index.js
    participant Singletons as Module Singletons
    participant Index as src/index.js
    participant Servers as HTTP :3000 & HTTPS :8443
    participant Workers as Background Timers

    Node->>Config: dotenv.config() & freeze config
    Node->>Singletons: Create backendPool (3 backends, weights 3,2,1)
    Node->>Singletons: CacheService.connect() (ioredis or offline fallback)
    Node->>Singletons: AnalyticsDb.connect() (MongoClient 2s timeout or fallback)
    Node->>Singletons: RateLimiter ctor -> setInterval(cleanup, 300s)
    Node->>Singletons: AnomalyDetector ctor -> setInterval(evaluateWindows, 5s)
    Node->>Singletons: CircuitBreakerManager, HealthStore, MetricsStore, RoutingEngine
    Index->>Index: createApp() wires Express middleware & routes
    Index->>Servers: http.createServer(app).listen(PORT)
    Servers-->>Index: listening callback fires
    opt config.tls.enabled === true
        Index->>Servers: fs.readFileSync(key, cert) -> https.createServer.listen(TLS_PORT)
    end
    Index->>Workers: healthMonitor.start() (immediate check + 5s setInterval)
    Index->>Workers: aggregationWorker.start() (10s setInterval)
```

---

## 3. End-to-End HTTP Request Lifecycle

Exact Express middleware order in `src/app.js`:

```mermaid
flowchart TD
    Req["Incoming HTTP (:3000) or HTTPS (:8443) Request"] --> M1["1. responseTimer: record hrtime, wrap res.end for X-Response-Time"]
    M1 --> M2{"2. tlsRedirect: TLS_ENABLED && TLS_REDIRECT && http?"}
    M2 -- Yes --> R301["301 Moved Permanently -> https://host:TLS_PORT/url"]
    M2 -- No --> M3["3. correlationId: read x-correlation-id/x-request-id or UUIDv4; ALS.run()"]
    M3 --> M4["4. analyticsCollector: attach res.on('finish') DB insert hook"]
    M4 --> M5["5. requestLogger: Morgan stream -> Winston on response finish"]
    M5 --> M6{"6. ipBlocklist: IP in blocked Set?"}
    M6 -- Yes --> R403a["403 Forbidden"]
    M6 -- No --> M7{"7. headerValidator: missing Host or scanner User-Agent?"}
    M7 -- "No Host" --> R400["400 Bad Request"]
    M7 -- "Scanner UA" --> R403b["403 Forbidden"]
    M7 -- Pass --> M8["8. helmet() + cors()"]
    M8 --> M9{"9. rateLimiter: Redis Lua / Map Token Bucket >= 1?"}
    M9 -- No --> R429["429 Too Many Requests + Retry-After"]
    M9 -- Yes --> M10["10. anomalyDetector: increment per-IP window counter"]
    M10 --> M11{"11. wafMiddleware: scan path & query (req.body is undefined)"}
    M11 -- Match --> R403c["403 Forbidden (SQLi/XSS)"]
    M11 -- Clean --> M12{"12. cacheMiddleware: GET && !/api && !no-cache?"}
    M12 -- Hit --> R200Cache["Return cached status/headers/body + X-Cache: HIT"]
    M12 -- "Miss / Bypass" --> M13{"13. Path starts with /api?"}
    M13 -- Yes --> Api["express.json(10mb) + urlencoded -> /api/* Routers"]
    M13 -- No --> Proxy["14. proxyMiddleware -> RoutingEngine -> Upstream Backend"]
    Api --> Err["15. errorHandler (4-arg middleware)"]
    Proxy --> Err
```

---

## 4. Backend Selection & Load-Balancing Flow

```mermaid
flowchart LR
    Call["routingEngine.selectBackend(req)"] --> Filter1["Filter backendPool: b.healthy && circuitBreaker.canExecute(b.id)"]
    Filter1 --> Filter2{"req._failedBackends non-empty?"}
    Filter2 -- Yes --> Exclude["Exclude failed IDs (if candidates remain, else keep full healthy list)"]
    Filter2 -- No --> EmptyCheck
    Exclude --> EmptyCheck{"healthy.length == 0?"}
    EmptyCheck -- Yes --> Null["Return null (proxy fails -> error handler)"]
    EmptyCheck -- No --> Strategy["this._strategy.select(healthy, req)"]
    Strategy --> Meta["Attach req._targetBackend, req._backendId, req._lbAlgorithm, req._lbReason"]
```

- **RoundRobin**: `index = (index + 1) % backends.length`.
- **WeightedRoundRobin**: Builds virtual weights `max(1, round(b.weight * (score / 100)))` from `metricsStore`, runs LVS GCD algorithm.
- **LeastConnections**: Scans `b.activeConnections || 0` for min, breaks ties by highest `metricsStore` score.
- **IpHash**: `simpleHash(getClientIp(req)) % backends.length`.
- **ConsistentHash**: `clientKey = req.headers['x-session-id'] || getClientIp(req)`. Rebuilds and sorts `40 * weight` vnodes per healthy backend using MD5 `readUInt32BE(0)` on every call, then binary-searches clockwise.

---

## 5. Connection Creation, Reuse, and Cleanup Lifecycle

```mermaid
sequenceDiagram
    participant Client
    participant Proxy as proxyMiddleware (http-proxy-middleware)
    participant Agent as http.Agent (keepAliveAgent)
    participant Backend as Upstream Server

    Client->>Proxy: Request arrives
    Proxy->>Proxy: router(req): selectBackend(req)
    Proxy->>Proxy: backend.activeConnections++
    Proxy->>Proxy: Register once-guarded decrement on req.res finish & close
    Proxy->>Agent: Request socket for backend.url (maxSockets: 1000, maxFreeSockets: 256)
    alt Idle keep-alive socket exists in pool
        Agent-->>Proxy: Reuse existing TCP socket
    else No free socket
        Agent->>Backend: TCP 3-way handshake
    end
    Proxy->>Backend: Forward request + X-Forwarded-* / X-Correlation-ID
    Backend-->>Proxy: Response stream
    Proxy->>Client: Stream response (or buffer via cacheMiddleware res.write/end)
    Note over Proxy,Agent: Socket returned to free pool (keepAliveMsecs: 30000)
    Note over Proxy: res finish/close fires -> backend.activeConnections-- -> check onDrainComplete()
```

---

## 6. Circuit-Breaker State Transitions

```mermaid
stateDiagram-v2
    [*] --> CLOSED: initBreakers()
    CLOSED --> OPEN: consecutiveFailures >= 5\n[backend.healthy=false, status='unhealthy']
    OPEN --> HALF_OPEN: canExecute() after cooldownMs (15s)\n[probeCount=1, backend.healthy=false, status='degraded']
    HALF_OPEN --> CLOSED: recordSuccess() via live probe or /health\n[consecutiveFailures=0, healthy=true, status='healthy']
    HALF_OPEN --> OPEN: recordFailure() (5xx or socket err)\n[healthy=false, status='unhealthy']
    OPEN --> CLOSED: healthMonitor 200 OK -> recordSuccess()\nOR admin POST /reset
```

*Note:* When `HALF_OPEN` enters via `canExecute()`, `backend.healthy` is set to `false` (`status = 'degraded'`), yet `canExecute()` returns `true` for the single probe request (up to `halfOpenMaxProbes = 1`). Because `getHealthyBackends()` checks `b.healthy && canExecute(b.id)`, if `b.healthy` became `false` on the first `canExecute()`, subsequent `selectBackend()` calls skip it during the `HALF_OPEN` probe window—and actually `b.healthy` is **already `false`** while `OPEN`, so `b.healthy && canExecute(b.id)` short-circuits to `false` before `canExecute()` is ever called! Wait: verify this in `routingEngine.js:42`!
In `routingEngine.js:42`:
```js
return this._pool.filter((b) => b.healthy && circuitBreakerManager.canExecute(b.id));
```
Because JavaScript `&&` short-circuits, when `backend.healthy === false` (which `transitionTo(OPEN)` sets on line 190!), `circuitBreakerManager.canExecute(b.id)` is **never invoked** by `RoutingEngine.getHealthyBackends()`! Therefore, in live traffic, recovery from `OPEN` happens primarily via `healthMonitor` (`GET /health` -> `recordSuccess()`) or manual admin reset, unless `canExecute()` is called directly (as in unit tests) or `HealthStore` flips `backend.healthy = true` first. This is a critical behavioural finding to fix cleanly in Go's unified backend state machine.

---

## 7. Health-Check Execution Flow

```mermaid
flowchart TD
    Timer["Every 5000ms (plus immediate on start)"] --> All["healthMonitor.checkAll() -> Promise.all per backend"]
    All --> Req["fetch(backend.url + /health) with AbortController (3000ms timeout)"]
    Req -- "response.ok (2xx)" --> Ok["healthStore.recordResult(id, true, elapsed)\ncircuitBreakerManager.recordSuccess(id)"]
    Req -- "non-2xx or fetch/abort error" --> Fail["healthStore.recordResult(id, false, elapsed)\ncircuitBreakerManager.recordFailure(id, err)"]
    Ok --> Update["HealthStore updates 20-item sliding window & backend.healthy/status"]
    Fail --> Update
```

---

## 8. Rate-Limiting Request Flow

```mermaid
flowchart TD
    Req["Request -> rateLimiter.middleware()"] --> Ip["Extract IP via getClientIp(req)"]
    Ip --> Pen{"penalizedIps.get(ip) active?"}
    Pen -- Yes --> CapPen["capacity = penalized.maxRequests (default 10)"]
    Pen -- No --> CapDef["capacity = config.maxRequests (default 100)"]
    CapPen --> Rate["refillRate = capacity / windowMs"]
    CapDef --> Rate
    Rate --> Redis{"cacheService.isActive() && cacheService.client?"}
    Redis -- Yes --> Lua["redis.eval(TOKEN_BUCKET_LUA, key, capacity, refillRate, now, 1)"]
    Lua -- Success --> Headers["Set X-RateLimit-Limit/Remaining/Reset"]
    Lua -- Error --> Mem["Fallback: evalTokenBucketMemory(ip, ...)"]
    Redis -- No --> Mem
    Mem --> Headers
    Headers --> Allow{"allowed == true?"}
    Allow -- Yes --> Next["next()"]
    Allow -- No --> R429["Set Retry-After, log security event, return 429 JSON"]
```

---

## 9. TLS Termination & Certificate Handling

- `src/index.js` reads PEM files synchronously on startup (`fs.readFileSync(keyPath)`, `fs.readFileSync(certPath)`) and creates `https.createServer({ key, cert }, app)` listening on `TLS_PORT` (8443).
- Relies on Node.js/OpenSSL default TLS 1.2/1.3 cipher suites and protocol negotiation (no explicit `minVersion` or `ciphers` option set in code).
- No hot-reload or ACME/SNI multi-cert support; invalid/missing cert files log an error and leave HTTP running without TLS.
- `tlsRedirect` middleware checks `!req.secure && req.protocol === 'http'` when `TLS_ENABLED=true && TLS_REDIRECT=true` and responds with `301` to `https://<hostWithoutPort>[:TLS_PORT]<req.url>`.

---

## 10. WAF Inspection Pipeline

```mermaid
flowchart LR
    In["Request enters wafMiddleware()"] --> Path["scanPayload(req.path)"]
    Path -- Match --> Block["securityLogger + 403 JSON"]
    Path -- Clean --> Query["scanPayload(req.query)"]
    Query -- Match --> Block
    Query -- Clean --> Body{"req.body truthy?"}
    Body -- "Always false in current app.js order" --> Next["next()"]
    Body -- "If parsed" --> ScanBody["scanPayload(req.body) recursively"]
```

`scanPayload` checks strings against 11 `SQLI_PATTERNS` first, then 11 `XSS_PATTERNS`, and recurses into arrays and object keys + values.

---

## 11. Anomaly Detection Pipeline

1. **Request Hook (`anomalyDetector.middleware`)**: Increments `ipStats.get(ip).windowCount` and `totalRequests` using `req.ip || req.socket.remoteAddress || '127.0.0.1'` (note: does **not** use `getClientIp(req)` / `X-Forwarded-For` unless Express `trust proxy` were set, which it is not!).
2. **Background Evaluator (`setInterval` every 5,000 ms)**:
   - Iterates `ipStats`; skips entries where `now - windowStart < 10000` (10s window).
   - Computes `currentRate = (windowCount / (elapsed / 1000)) * 60` (req/min).
   - First window initializes `ewma = currentRate`, `variance = max(1, currentRate * 0.2)`.
   - Subsequent windows compute `stddev = sqrt(max(1.0, variance))`, `zScore = round(((currentRate - ewma) / stddev) * 100) / 100`, then update `ewma` ($\alpha = 0.3$) and `variance` (`(1 - alpha) * (variance + alpha * diff^2)`).
   - If `zScore >= zThreshold` (3.0) **and** `currentRate >= 15`, records anomaly (capped at 100), emits `'anomaly'`, logs via `securityLogger`, and if `autoEnforce` is true calls `rateLimiter.applyPenalty(ip, penaltyMaxRequests, penaltyWindowMs)`.

---

## 12. Graceful Shutdown & Connection-Draining Flow

Two distinct mechanisms exist:
1. **Process Shutdown (`src/index.js`)**: `SIGTERM`/`SIGINT` -> stop `healthMonitor` & `aggregationWorker` -> `server.close()` -> `await cacheService.close()` -> `await analyticsDb.close()` -> `process.exit(0)` (with 10 s `setTimeout(() => process.exit(1), 10000)`). Does not close `httpsServer` or wait for upstream drain.
2. **Backend Maintenance Drain (`connectionDrainManager.js`)**: `POST /api/admin/backends/:id/drain` -> sets `backend.healthy = false`, `backend.status = 'draining'` -> if `activeConnections <= 0`, immediately `offline`; else starts `timeoutSec` timer (default 30s) and attaches `backend.onDrainComplete` hook triggered when `activeConnections` hits 0 in `proxyMiddleware`. Supports cancellation via `undrain`.

---

## 13. Subsystem Engineering Matrix

| Subsystem | Responsibility | Implementation Location | Dependencies | Public Interfaces | Internal State | Failure Modes | Concurrency Assumptions |
|---|---|---|---|---|---|---|---|
| **Config & Pool** | Env parsing, frozen config, backend list | `src/config/index.js`, `src/config/backends.js` | `dotenv` | `config`, `backendPool`, `createBackendPool()` | Mutable `Backend` objects (`healthy`, `status`, `weight`, `activeConnections`) | Missing/invalid env silently falls back via `||` | Single-threaded mutation without locks |
| **HTTP/HTTPS Server & Lifecycle** | Boot listeners, workers, shutdown | `src/index.js`, `src/app.js` | Express, `http`, `https`, `fs` | `createApp()`, exported `server` | `server`, `httpsServer` | Missing certs fail TLS silently; `httpsServer` unclosed on shutdown | Single Node event loop |
| **Routing Engine & Strategies** | Healthy filtering & L7 target selection | `src/routing/*` | `backends`, `circuitBreakerManager`, `metricsStore`, `crypto` | `selectBackend(req)`, `setAlgorithm()`, `getHealthyBackends()`, `getPool()` | `_algorithm`, `_strategy`, RR `index`, WRR `currentIndex`/`currentWeight` | `&&` short-circuit prevents `OPEN->HALF_OPEN` transition; `ConsistentHash` rebuilds ring per req | Sequential single-thread counter mutation |
| **Reverse Proxy & Retries** | Upstream forwarding, pooling, idempotent retry | `src/proxy/*` | `http-proxy-middleware`, `http.Agent`, `routingEngine`, `circuitBreakerManager`, `metricsCollector` | `createProxyMiddleware_()`, `handleProxyError()`, `calculateBackoffJitter()` | `keepAliveAgent`, per-req `_attempts`, `_failedBackends`, `_targetBackend` | `req.res` is Express-specific; retry does not fire on HTTP 5xx; activeConnections leak if neither finish nor close fires | Relies on single-thread `activeConnections++` / `--` |
| **Circuit Breaker** | Reactive per-backend fault isolation | `src/resilience/*` | `EventEmitter`, `backends`, `config`, `securityLogger` | `canExecute()`, `recordSuccess()`, `recordFailure()`, `reset()`, `getAllStates()` | `breakers` Map (`state`, `consecutiveFailures`, `lastStateChange`, `probeCount`) | Shared mutation of `backend.healthy` collides with `HealthStore` & `DrainManager` | Single-thread state transitions |
| **Health Monitor & Store** | Active `/health` polling & rolling stats | `src/health/*` | `fetch`, `AbortController`, `backends`, `circuitBreakerManager` | `start()`, `stop()`, `checkAll()`, `recordResult()`, `getBackendHealth()` | `intervalId`, `stats` (20-item history per backend) | Un-guarded `adminDisabled` vs `draining` conflict; hardcoded `3`/`2` thresholds | `Promise.all` concurrent fetches per tick, mutates `stats` sequentially |
| **Connection Drain** | Zero-downtime backend maintenance mode | `src/admin/connectionDrainManager.js` | `backends`, `securityLogger` | `drainBackend()`, `undrainBackend()`, `completeDrain()` | `drainTimers` Map, callback on `backend.onDrainComplete` | `HealthMonitor` overwrites `draining` state after 2 healthy checks | Single-thread timer + callback |
| **Rate Limiter** | Distributed Token Bucket + penalties | `src/security/rateLimiter.js` | `cacheService` (`ioredis`), `config`, `securityLogger` | `middleware()`, `applyPenalty()`, `removePenalty()`, `evalTokenBucketMemory()` | `memoryBuckets` Map, `penalizedIps` Map, un-unref'd `setInterval` | Redis failure falls back to non-shared per-instance memory; `setInterval` blocks test exit | Redis Lua atomic; in-memory single-thread atomic |
| **WAF / Firewall / Auth** | IP block, header/scanner check, SQLi/XSS, JWT | `src/security/ipBlocklist.js`, `headerValidator.js`, `wafMiddleware.js`, `jwtMiddleware.js`, `securityRoutes.js`, `securityLogger.js` | `jsonwebtoken`, `config`, `logger` | Express middlewares & `/api/security/*` routes | `blockedIps` Set, `events` array (last 100) | WAF `req.body` is always `undefined`; hardcoded `admin/sentinel` login; unbounded `events` slice | In-memory `Set`/array safe only in single thread |
| **Anomaly Detector** | Per-IP EWMA + Z-score spike detection | `src/security/anomalyDetector.js` | `EventEmitter`, `rateLimiter`, `securityLogger` | `middleware()`, `recordRequest()`, `evaluateWindows()`, `setAutoEnforce()`, `setZThreshold()` | `ipStats` Map (unbounded!), `anomalies` array (100), un-unref'd `setInterval` | Memory leak on unbounded `ipStats` under IP-spoofed DDoS; uses `req.ip` instead of `getClientIp` | Single-thread periodic sweep |
| **Response Cache** | GET response caching via Redis / RAM | `src/cache/*` | `ioredis`, `config`, `logger` | `middleware()`, `get()`, `set()`, `delete()`, `invalidatePattern()`, `flushAll()`, `getStats()` | `client`, `memoryCache` Map (unbounded!), `stats` counters | UTF-8 string conversion corrupts binary bodies; `KEYS` blocks Redis; unbounded RAM buffering | Async `get` before `next()`, synchronous `res.write/end` patches |
| **Observability & Metrics** | Tracing, Winston logs, backend scoring | `src/observability/*`, `src/middleware/*`, `src/metrics/*` | `AsyncLocalStorage`, `winston`, `morgan`, `uuid` | `runWithContext()`, `getCorrelationId()`, `metricsStore.*` | `traceContextStore`, `metricsStore.history` (100 entries/60s per backend) | `requestId` vs `correlationId` mismatch; `O(N)` array filter on every `getBackendMetrics()` | `AsyncLocalStorage` binds per async chain |
| **Analytics & Rollups** | Async transaction logging & 1-min rollups | `src/analytics/*` | `mongodb`, `logger` | `analyticsCollector()`, `analyticsDb.*`, `aggregationWorker.start/stop` | `memoryLogs` (1000), `memoryAggregates` (60), `running` flag | `req.selectedBackend` always undefined (`backendUrl: null`); `requestId` null | Fire-and-forget async `insertOne` on `res.finish` |

---

## 14. Node.js-Specific Behaviour → Go Equivalents

| Node.js Mechanism | How SentinelADC Uses It | Idiomatic Go Equivalent | Architectural Change Needed in Go |
|---|---|---|---|
| **Single-threaded Event Loop** | All in-memory Maps (`backendPool`, `breakers`, `ipStats`, `memoryCache`, `memoryBuckets`) are mutated without locks. | Multi-core goroutine-per-connection (`net/http` spawns a goroutine per incoming request + background goroutines). | **Mandatory synchronization**: every shared map, counter, ring, and backend state must be protected by `sync.RWMutex`, `sync.Mutex`, or `sync/atomic`. Run `go test -race` on all suites. |
| **Promises & `async/await`** | `healthMonitor` (`Promise.all`), `rateLimiter.evalTokenBucketRedis`, `cacheService.get`, `analyticsDb`. | Synchronous-looking blocking I/O on lightweight goroutines + `context.Context` timeouts + `errgroup.Group` for concurrent fan-out (e.g., health checks). | No callback/Promise nesting. Use `errgroup` or `sync.WaitGroup` for parallel health checks; use `context.WithTimeout` for Redis/Mongo/HTTP calls. |
| **`EventEmitter`** | `CircuitBreakerManager` emits `'state-change'`; `AnomalyDetector` emits `'anomaly'` (used by tests). | Explicit observer interface/callback slice, typed Go channel (`chan StateChangeEvent`), or `slog` audit hook. | Replace inheritance (`extends EventEmitter`) with composition: register listener callbacks or optional buffered non-blocking notification channels. |
| **Streams & `res.write`/`res.end` Monkey-Patching** | `http-proxy-middleware` pipes upstream streams; `cacheMiddleware` overwrites `res.write`/`res.end` to capture chunks; `responseTimer` wraps `res.end`. | `http.ResponseWriter` wrapper struct (for `X-Response-Time`, status capture, and bounded body teeing) and `httputil.ReverseProxy.ModifyResponse`. | Never monkey-patch functions. Implement a clean `responseRecorder` wrapping `http.ResponseWriter` for timing/status, and buffer cacheable responses up to a configurable max size (`maxCacheBodyBytes`) preserving raw `[]byte` (binary-safe). |
| **`AsyncLocalStorage`** | `traceContext.js` implicitly injects `correlationId` into Winston logs without passing `req`. | Explicit `context.Context` passed as the first argument down the call stack (`ctx context.Context`), paired with a custom `slog.Handler` that extracts `CorrelationIDFromContext(ctx)`. | Make `ctx` explicit in all proxy, security, routing, cache, and analytics interfaces. Zero hidden thread-local magic. |
| **`http.Agent` Connection Pooling** | Single `keepAliveAgent` (`maxSockets: 1000`, `maxFreeSockets: 256`, `keepAliveMsecs: 30000`). | `http.Transport` configured with `MaxIdleConns`, `MaxIdleConnsPerHost: 1000`, `MaxConnsPerHost: 1000`, `IdleConnTimeout: 30s`, `DialContext` timeout. | Reuse **one** shared `*http.Transport` across `httputil.ReverseProxy` instances (or per-pool). Keep a separate `*http.Client` for active health checks so health probes don't share proxy timeouts. |
| **Timers (`setInterval`/`setTimeout`)** | `healthMonitor`, `aggregationWorker`, `anomalyDetector`, `rateLimiter`, `connectionDrainManager`. | `time.NewTicker` / `time.AfterFunc` driven by `select { case <-ticker.C: ... case <-ctx.Done(): return }` inside managed goroutines. | Always tie background loops to a lifecycle `context.Context` and `sync.WaitGroup` so shutdown stops every goroutine cleanly (preventing the test hang seen in Node). |
| **Shared Mutable Objects** | `backend` objects in `backendPool` mutated directly by 5 modules (`healthy`, `status`, `activeConnections`, `onDrainComplete`). | Encapsulate `Backend` behind thread-safe methods (`BackendPool` + `Backend` with `atomic.Int64` for `activeConnections` and `sync.RWMutex` or atomic state for health/drain/CB status). | Replace ad-hoc boolean flags (`healthy`, `adminDisabled`, `status`) with an explicit precedence/reconciliation model so `HealthMonitor` cannot accidentally undrain a draining backend. |
| **Error Propagation & Cancellation** | Express `next(err)` -> `errorHandler`; `AbortController` for health check timeout; `uncaughtException` exits process. | Explicit `(T, error)` return values, `errors.Is`/`errors.As`, `context.WithTimeout` / `req.Context()` propagation (automatically cancels upstream proxy call if client disconnects!), and HTTP panic-recovery middleware. | Client disconnect cancels `req.Context()`, immediately aborting upstream `http.Transport` round-trips and freeing goroutines/sockets. |

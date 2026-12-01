# SentinelADC Codebase Analysis

> **Migration Status**: **Complete (Stages 0–10).** This document is retained as the historical pre-migration analysis of the original Node.js codebase (`src/`). For current Go documentation, see [README.md](../README.md) and [docs/ARCHITECTURE.md](../docs/ARCHITECTURE.md).

> **Scope & Verification Note:** Every finding in this document is derived directly from reading the source files, tests, Docker/deployment manifests, benchmark scripts, and documentation in this repository. Where documentation or inline comments diverge from the executed code, the actual runtime behaviour is explicitly called out.

---

## 1. Repository & Directory Structure

SentinelADC (`sentinel-adc` v1.0.0) is an ES-module (`"type": "module"`) Node.js Layer-7 Application Delivery Controller (ADC) / reverse proxy targeting Node `>=18.0.0`.

```text
SentinelADC/
├── .env                         # Local environment configuration (active defaults)
├── .env.example                 # Template env file (includes TLS, anomaly, circuit-breaker vars)
├── .gitignore
├── Dockerfile                   # Gateway image (node:20-alpine, exposes 3000)
├── docker-compose.yml           # Full stack: gateway, 3 backends, redis:7-alpine, mongo:7
├── package.json                 # Gateway deps & npm scripts
├── package-lock.json
├── README.md
├── backends/                    # Standalone mock upstream origin server
│   ├── Dockerfile               # node:20-alpine, exposes 4001
│   ├── package.json             # express ^4.21.2
│   └── server.js                # Mock Express backend (/, /health, /api/data, /api/users, /slow, /error, catch-all)
├── benchmarks/
│   ├── docker-compose.nginx.yml # Reference NGINX compose setup (points to ../Dockerfile.backend)
│   ├── nginx.conf               # Reference NGINX weighted upstream config
│   ├── run.js                   # Autocannon 4-scenario benchmark runner (30s, 100 conns)
│   └── results/baseline.md      # Recorded Phase 0 baseline results
├── certs/
│   ├── server.crt               # Self-signed X.509 certificate for TLS termination
│   └── server.key               # RSA/PEM private key
├── dashboard/                   # React + Vite + TypeScript frontend SPA (separate build)
│   ├── src/App.tsx              # Admin UI polling /api/* endpoints (with mock offline fallback)
│   └── dist/                    # Prebuilt static bundle (NOT served by src/app.js)
├── docs/                        # API, architecture, flow diagrams, benchmark comparison, interview guides
├── src/
│   ├── index.js                 # Process entrypoint, HTTP/HTTPS servers, background workers, signal handlers
│   ├── app.js                   # Express application factory and middleware pipeline wiring
│   ├── admin/
│   │   └── connectionDrainManager.js
│   ├── analytics/
│   │   ├── aggregationWorker.js
│   │   ├── analyticsCollector.js
│   │   ├── analyticsDb.js
│   │   └── analyticsRoutes.js
│   ├── api/
│   │   ├── adminRoutes.js
│   │   └── statusRoutes.js
│   ├── cache/
│   │   ├── cacheMiddleware.js
│   │   ├── cacheRoutes.js
│   │   └── cacheService.js
│   ├── config/
│   │   ├── backends.js
│   │   └── index.js
│   ├── health/
│   │   ├── healthMonitor.js
│   │   ├── healthRoutes.js
│   │   └── healthStore.js
│   ├── metrics/
│   │   ├── metricsCollector.js
│   │   ├── metricsRoutes.js
│   │   └── metricsStore.js
│   ├── middleware/
│   │   ├── correlationId.js
│   │   ├── errorHandler.js
│   │   ├── requestLogger.js
│   │   ├── responseTimer.js
│   │   └── tlsRedirect.js
│   ├── observability/
│   │   ├── logger.js
│   │   └── traceContext.js
│   ├── proxy/
│   │   ├── proxyMiddleware.js
│   │   └── proxyUtils.js
│   ├── resilience/
│   │   ├── circuitBreakerManager.js
│   │   └── resilienceRoutes.js
│   ├── routing/
│   │   ├── routingEngine.js
│   │   ├── strategyFactory.js
│   │   └── strategies/
│   │       ├── consistentHash.js
│   │       ├── ipHash.js
│   │       ├── leastConnections.js
│   │       ├── roundRobin.js
│   │       └── weightedRoundRobin.js
│   ├── security/
│   │   ├── anomalyDetector.js
│   │   ├── headerValidator.js
│   │   ├── ipBlocklist.js
│   │   ├── jwtMiddleware.js
│   │   ├── rateLimiter.js
│   │   ├── securityLogger.js
│   │   ├── securityRoutes.js
│   │   └── wafMiddleware.js
│   └── utils/
│       ├── constants.js
│       └── helpers.js
└── tests/                       # Node.js built-in test runner (`node --test`)
    ├── anomalyDetector.test.js
    ├── circuitBreaker.test.js
    ├── connectionDrain.test.js
    ├── consistentHash.test.js
    ├── retry.test.js
    └── tokenBucket.test.js
```

---

## 2. Package Dependencies & Configuration

### 2.1 Runtime & Dev Dependencies (`package.json`)

| Package | Version | Used In | Role |
|---|---|---|---|
| `express` | `^4.21.2` | `src/app.js`, all `*Routes.js` | HTTP routing and sequential middleware pipeline |
| `http-proxy-middleware` | `^3.0.3` | `src/proxy/proxyMiddleware.js` | Reverse proxy engine wrapping `http-proxy`, `router`, `on.proxyReq/proxyRes/error` |
| `ioredis` | `^5.4.2` | `src/cache/cacheService.js`, `src/security/rateLimiter.js` | Redis TCP client + Lua `EVAL` execution |
| `mongodb` | `^6.12.0` | `src/analytics/analyticsDb.js`, `aggregationWorker.js`, `analyticsRoutes.js` | MongoDB client, TTL index setup, `$group` aggregations |
| `jsonwebtoken` | `^9.0.2` | `src/security/jwtMiddleware.js`, `src/security/securityRoutes.js` | HS256 JWT signing (`admin/sentinel`) and Bearer verification |
| `winston` | `^3.17.0` | `src/observability/logger.js` | Structured JSON/colorized logging + production file rotation |
| `morgan` | `^1.10.0` | `src/middleware/requestLogger.js` | HTTP access line formatting streamed into Winston |
| `helmet` | `^8.0.0` | `src/app.js` | Security response headers (with `contentSecurityPolicy: false`) |
| `cors` | `^2.8.5` | `src/app.js` | CORS headers for dashboard origin (`CORS_ORIGIN`) |
| `dotenv` | `^16.4.7` | `src/config/index.js` | Loads `.env` at module import time |
| `uuid` | `^11.1.0` | `src/middleware/correlationId.js` | Generates UUIDv4 correlation IDs |
| `autocannon` | `^8.0.0` | `benchmarks/run.js` (dev) | HTTP/HTTPS load testing harness |
| `nodemon` | `^3.1.9` | Dev dependency (unused in scripts; `npm run dev` uses `node --watch`) | Watch mode |

### 2.2 Configuration Model (`src/config/index.js`, `.env.example`, `.env`)

- `dotenv.config()` runs at top-level module evaluation of `src/config/index.js`, followed by `Object.freeze()` on top-level and 1-level nested objects (`rateLimit`, `anomaly`, `circuitBreaker` inside `security` are **not** recursively frozen).
- Note on `.env` vs `.env.example`: `.env` in the workspace omits `TLS_*`, `ANOMALY_*`, and `CIRCUIT_BREAKER_*` variables (so they fall back to defaults in `src/config/index.js`), whereas `.env.example` documents them.
- **Note on numeric `||` fallbacks:** `parseInt(..., 10) || default` means setting `PORT=0`, `CACHE_TTL=0`, or `PENALTY_MAX_REQUESTS=0` silently falls back to the non-zero default.

---

## 3. Subsystem Inspection Summary

1. **Entry Point & Server Lifecycle (`src/index.js`, `src/app.js`)**:
   - Boots Express `app`, wraps it in `http.createServer(app)` on `PORT` (default `3000`), and optionally boots `https.createServer({ key, cert }, app)` on `TLS_PORT` (default `8443`) inside the HTTP `.listen()` callback.
   - Starts `healthMonitor` (active polling) and `aggregationWorker` (Mongo/memory rollups).
   - Handles `SIGTERM`/`SIGINT` with a 10s force-exit timer.
2. **HTTP Request Lifecycle (`src/app.js`)**:
   - 14 middleware registrations before `/api/*` routes, fallback reverse proxy for non-`/api` paths, and `errorHandler`.
3. **Backend Pool Management (`src/config/backends.js`, `src/api/adminRoutes.js`)**:
   - Mutable in-memory singleton array `backendPool`. Assigns IDs `backend-1..N` and staggered initial weights (`3, 2, 1` for indices `0, 1, 2+`). Mutated directly by `HealthStore`, `CircuitBreakerManager`, `ConnectionDrainManager`, `AdminRoutes`, `HealthRoutes`, and `proxyMiddleware`.
4. **Load Balancing (`src/routing/*`)**:
   - `RoutingEngine` + `StrategyFactory` holding stateful singleton strategy instances: `round-robin`, `weighted-round-robin` (LVS GCD + dynamic `metricsStore` score scaling), `least-connections` (tie-broken by `metricsStore` score), `ip-hash` (`simpleHash` % N), and `consistent-hash` (32-bit MD5 ring with `40 * weight` vnodes).
5. **Connection Pooling & Proxying (`src/proxy/*`)**:
   - Shared `http.Agent` (`keepAlive: true`, `keepAliveMsecs: 30000`, `maxSockets: 1000`, `maxFreeSockets: 256`, `timeout: 30000`) passed to `http-proxy-middleware` with `changeOrigin: true` and `proxyTimeout: 30000`.
   - Tracks `backend.activeConnections` on `router()` and decrements once via `req.res.on('finish')` / `req.res.on('close')`.
6. **Circuit Breakers & Retries (`src/resilience/*`, `src/proxy/proxyMiddleware.js`)**:
   - `CircuitBreakerManager` (`EventEmitter`) implements `CLOSED -> OPEN -> HALF_OPEN -> CLOSED` per backend (threshold 5, cooldown 15s, 1 probe), mutating `backend.healthy`/`backend.status`.
   - `handleProxyError` retries socket/proxy errors for `GET`/`HEAD`/`OPTIONS` up to 2 retries (3 total attempts) using exponential backoff + full jitter (`random(0, min(500, 50 * 2^attempt))`), excluding `req._failedBackends`.
7. **Health Monitoring (`src/health/*`)**:
   - `HealthMonitor` polls `GET <backend.url><HEALTH_CHECK_PATH>` every 5s with 3s `AbortController` timeout via native `fetch`. Updates `HealthStore` (20-entry rolling history) and notifies `CircuitBreakerManager` (`recordSuccess` / `recordFailure`).
8. **Rate Limiting & Redis Lua (`src/security/rateLimiter.js`, `src/cache/cacheService.js`)**:
   - Shares `cacheService.client` (`ioredis`). Executes `TOKEN_BUCKET_LUA` (`HMGET`, continuous refill `min(capacity, tokens + elapsed * refillRate)`, `HMSET`, `EXPIRE`). Falls back to in-memory `Map` on Redis offline/error. Supports temporary anomaly penalties (`penalizedIps`).
9. **Caching (`src/cache/*`)**:
   - Redis or in-memory `Map` cache for `GET` non-`/api` requests without `Cache-Control: no-cache` / `Pragma: no-cache`. Monkey-patches `res.write` and `res.end` to buffer response chunks and save HTTP 200 responses as JSON `{ status, headers, body }`.
10. **TLS Termination (`src/index.js`, `src/middleware/tlsRedirect.js`, `certs/*`)**:
    - Dual HTTP/HTTPS listeners sharing the same Express `app`; optional 301 redirect middleware when `TLS_ENABLED=true` and `TLS_REDIRECT=true`.
11. **WAF & L3/L4 Filters (`src/security/ipBlocklist.js`, `headerValidator.js`, `wafMiddleware.js`)**:
    - In-memory `Set` IP blocklist, mandatory `Host` header check + scanner `User-Agent` regexes (`nikto`, `sqlmap`, `nmap`, `acunetix`, `w3af`), and recursive SQLi (11 regexes) / XSS (11 regexes) inspection.
12. **Anomaly Detection (`src/security/anomalyDetector.js`)**:
    - Records per-IP request counts; every 5s evaluates buckets `>= 10s` old using EWMA ($\alpha=0.3$) and Welford-style online variance. Flags anomalies when `zScore >= 3.0` and `currentRate >= 15 req/min`, optionally tightening `rateLimiter` via `applyPenalty`.
13. **Tracing, Logging, Metrics & Analytics (`src/observability/*`, `src/metrics/*`, `src/analytics/*`)**:
    - `AsyncLocalStorage` (`traceContextStore`) injects `correlationId` into Winston logs.
    - `MetricsStore` maintains a 60s / 100-item sliding window per backend to compute average latency, error rate, and 0–100 score.
    - `AnalyticsCollector` inserts request logs on `res.on('finish')` into MongoDB (with TTL index) or in-memory arrays (capped at 1000 logs / 60 aggregates); `AggregationWorker` rolls up 1-minute buckets every 10s.
14. **Graceful Shutdown & Draining (`src/index.js`, `src/admin/connectionDrainManager.js`)**:
    - Per-backend draining sets `healthy = false`, `status = 'draining'`, transitions to `'offline'` when `activeConnections === 0` or `timeoutSec` expires, and supports `undrain`.
15. **Docker, Benchmarks & Tests**:
    - `Dockerfile` (note: copies `src/` only, does not copy `certs/` or `dashboard/dist/`), `docker-compose.yml` (runs gateway, 3 backends, Redis, MongoDB), `benchmarks/run.js` (4 Autocannon scenarios), `benchmarks/docker-compose.nginx.yml` (references non-existent `../Dockerfile.backend` — actual file is `backends/Dockerfile`).

---

## 4. Documentation vs. Actual Implementation Discrepancies (Critical Findings)

| Area | Documented / Commented Claim | Actual Source Code Behaviour | Source Location |
|---|---|---|---|
| **WAF Body Inspection** | README, `ARCHITECTURE.md`, `wafMiddleware.js` state WAF scans request bodies (`req.body`). | `wafMiddleware()` runs at `app.js:117` **before** `express.json()` at `app.js:123` (and `express.json()` is mounted only on `/api`). `req.body` is always `undefined` during WAF execution; proxy POST bodies are never scanned. | [app.js](file:///c:/project/SentinelADC/SentinelADC/src/app.js#L116-L125), [wafMiddleware.js](file:///c:/project/SentinelADC/SentinelADC/src/security/wafMiddleware.js#L128-L142) |
| **Correlation ID vs Request ID** | `correlationId.js` & `REFERENCE_ARCHITECTURE.md` imply unified request/trace ID propagation across logs and analytics. | `correlationId.js` sets `req.correlationId` and `res` header `x-correlation-id`. `requestLogger.js`, `errorHandler.js`, and `analyticsCollector.js` read `req.headers['x-request-id']`, which is never populated unless sent by the client. `requestLogger` also reads `req.headers['x-backend-id']` instead of `req._backendId`. | [correlationId.js](file:///c:/project/SentinelADC/SentinelADC/src/middleware/correlationId.js#L24-L38), [errorHandler.js](file:///c:/project/SentinelADC/SentinelADC/src/middleware/errorHandler.js#L38), [requestLogger.js](file:///c:/project/SentinelADC/SentinelADC/src/middleware/requestLogger.js#L31-L34), [analyticsCollector.js](file:///c:/project/SentinelADC/SentinelADC/src/analytics/analyticsCollector.js#L51) |
| **Analytics `selectedBackend`** | `analyticsCollector.js` records `backendUrl` from `req.selectedBackend`. | `routingEngine.js` attaches `req._targetBackend` and `req._backendId`, never `req.selectedBackend`. `backendUrl` is always `null` in `request_logs`. | [analyticsCollector.js](file:///c:/project/SentinelADC/SentinelADC/src/analytics/analyticsCollector.js#L60-L61), [routingEngine.js](file:///c:/project/SentinelADC/SentinelADC/src/routing/routingEngine.js#L72-L74) |
| **Drain vs HealthMonitor Race** | `connectionDrainManager.js` keeps drained backends out of rotation until `offline` or `undrain`. | `drainBackend` sets `backend.healthy = false; backend.status = 'draining'` without setting `adminDisabled`. `healthMonitor` keeps polling `/health`; after 2 passing checks, `HealthStore.updateBackendHealthState` sets `backend.healthy = true; backend.status = 'healthy'`, silently cancelling the drain. | [connectionDrainManager.js](file:///c:/project/SentinelADC/SentinelADC/src/admin/connectionDrainManager.js#L56-L58), [healthStore.js](file:///c:/project/SentinelADC/SentinelADC/src/health/healthStore.js#L100-L117) |
| **Health Thresholds Config** | `config.health.unhealthyThreshold` (3) and `healthyThreshold` (2) are configurable via env vars. | `HealthStore` hardcodes `3` and `2` instead of reading `config.health`. | [healthStore.js](file:///c:/project/SentinelADC/SentinelADC/src/health/healthStore.js#L109-L122) |
| **Sticky Sessions** | `STICKY_SESSION` / `config.loadBalancing.stickySession` exists in config. | Unused anywhere in `src/routing/` or `src/proxy/`. | [index.js](file:///c:/project/SentinelADC/SentinelADC/src/config/index.js#L80) |
| **Consistent Hash Ring & Failover** | Comments describe $O(\log V)$ lookup and clockwise ring walk on failure. | `select()` calls `this.buildRing(healthyBackends)` on **every request** ($O(V \log V)$ sort per request) and relies on `RoutingEngine` pre-filtering healthy backends rather than walking the ring. | [consistentHash.js](file:///c:/project/SentinelADC/SentinelADC/src/routing/strategies/consistentHash.js#L120-L131) |
| **TLS Redirect Method Guard** | `tlsRedirect.js` comment says "301 Moved Permanently for unencrypted HTTP GET/HEAD requests". | Redirects **all** HTTP methods (including `POST`/`PUT`) with 301. | [tlsRedirect.js](file:///c:/project/SentinelADC/SentinelADC/src/middleware/tlsRedirect.js#L26-L32) |
| **Graceful Shutdown Completeness** | `index.js` documents closing servers and connections cleanly. | Closes `server` (HTTP), `cacheService`, and `analyticsDb`. Does **not** close `httpsServer`, nor stop `anomalyDetector` / `rateLimiter` intervals, nor drain active proxy requests. | [index.js](file:///c:/project/SentinelADC/SentinelADC/src/index.js#L113-L135) |
| **Redis Anomaly Key** | `REFERENCE_ARCHITECTURE.md` documents `sentinel:anomaly:<ip>` in Redis. | Anomaly state (`ipStats`, `anomalies`) is 100% in-memory; Redis is never used by `anomalyDetector.js`. | [anomalyDetector.js](file:///c:/project/SentinelADC/SentinelADC/src/security/anomalyDetector.js#L46-L47) |
| **Dashboard vs Backend API** | `dashboard/src/App.tsx` is the frontend UI for the gateway. | Calls `/api/security/logs` (backend has `/api/security/events`), `/api/health/override` (backend has `/api/health/:id/override`), `DELETE /api/security/blocklist` with body (backend expects `/:ip`), `POST /api/cache/clear` (backend has `DELETE /api/cache`), `POST /api/cache/invalidate` (backend has `DELETE /api/cache/invalidate?pattern=...`). | [App.tsx](file:///c:/project/SentinelADC/SentinelADC/dashboard/src/App.tsx#L212-L384) |
| **Docker & Bench Configs** | `Dockerfile` & `benchmarks/docker-compose.nginx.yml`. | Gateway `Dockerfile` omits `certs/` (TLS fails unless volume-mounted). `docker-compose.nginx.yml` references `../Dockerfile.backend` instead of `../backends/Dockerfile`. | [Dockerfile](file:///c:/project/SentinelADC/SentinelADC/Dockerfile#L11-L13), [docker-compose.nginx.yml](file:///c:/project/SentinelADC/SentinelADC/benchmarks/docker-compose.nginx.yml#L16-L18) |

---

## 5. Existing Test Suite Verification

Running the existing Node.js test suite revealed an important lifecycle defect:
- **Standard run (`node --test tests/*.test.js`)**: Executes `anomalyDetector.test.js`, prints `ok 1` (all 3 subtests pass in ~10 ms), and then **hangs indefinitely** because importing `anomalyDetector.js` and `rateLimiter.js` registers un-`unref()`'d `setInterval` timers (5 s and 300 s) in constructors, preventing the Node.js event loop from exiting. Meanwhile `cacheService.js` attempts 3 Redis reconnects before entering memory fallback.
- **Forced exit offline run (`REDIS_HOST=offline node --test --test-force-exit tests/*.test.js`)**: Exits cleanly in `1546 ms` with **6 suites, 24 tests, 24 passed, 0 failed**:
  - `tests/anomalyDetector.test.js` (3 tests)
  - `tests/circuitBreaker.test.js` (5 tests)
  - `tests/connectionDrain.test.js` (3 tests)
  - `tests/consistentHash.test.js` (6 tests)
  - `tests/retry.test.js` (4 tests)
  - `tests/tokenBucket.test.js` (3 tests)
- **Coverage gaps in existing tests:** No automated tests exist for `src/app.js` integration, `src/index.js` startup/shutdown/TLS, `cacheMiddleware`/`cacheService`, `wafMiddleware`, `headerValidator`, `ipBlocklist`, `jwtMiddleware`, `healthMonitor`/`healthStore`, `metricsStore`, `analyticsDb`/`aggregationWorker`, `roundRobin`, `weightedRoundRobin`, `leastConnections`, `ipHash`, or any REST route handlers.

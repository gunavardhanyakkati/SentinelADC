# SentinelADC Migration Testing & Validation Strategy

> **Execution Summary (Stages 0–10 Complete)**:
> - `go test ./...`: All 14 Go packages (`cmd/sentinel` + 13 `internal/*` packages) pass.
> - `go vet ./...`: Passes with 0 warnings.
> - Original Node.js suite (`$env:REDIS_HOST='offline'; node --test --test-force-exit tests/*.test.js`): 24/24 tests pass across 6 suites.
> - Environment caveats: `go test -race` is unavailable on the local Windows 32-bit MinGW GCC toolchain (`Illegal System DLL Relocation`); live Redis/MongoDB integration tests skip cleanly when `REDIS_HOST` / `MONGO_URI` are offline/unset.

This strategy validates behavioural parity between the original Node.js gateway and the new Go implementation across unit correctness, concurrency safety, fault injection, security controls, and load benchmarks.

---

## 1. Dual-Implementation Parity Oracle

Because the Node.js codebase remains unmodified during migration, both gateways can run sequentially on port `3000` (HTTP) and `8443` (HTTPS) against identical `backends/server.js` origins, Redis, and MongoDB instances. A black-box contract test suite (HTTP client sending requests to `http://127.0.0.1:3000`) verifies identical status codes, headers, and JSON schema keys across both implementations.

---

## 2. Unit Testing (`go test ./...`)

Every `internal/*` package maintains isolated table-driven unit tests:
- **`internal/config`**: Default values, env overrides, `REDIS_HOST=offline`, invalid port/TLS validation.
- **`internal/routing`**:
  - Port all 6 assertions from `tests/consistentHash.test.js` (deterministic 32-bit MD5 `hash32`, `40*weight` vnodes, sorted ring, deterministic IP/session mapping, `<= 45%` remapping on 3→2 node drop, weighted ratio 3:1).
  - Verify `IpHash` matches Node `simpleHash` outputs for IPv4, IPv6, and `X-Forwarded-For` chains.
  - Verify `WeightedRoundRobin` LVS GCD distribution with dynamic score scaling (`score = 100` vs `score = 50`).
  - Verify `LeastConnections` tie-breaking by `MetricsStore` score.
- **`internal/resilience`**:
  - Port all 5 assertions from `tests/circuitBreaker.test.js` (`CLOSED` init, 5-failure trip to `OPEN`, 15s cooldown → `HALF_OPEN` allowing 1 probe, probe success → `CLOSED`, manual reset) plus 4xx neutrality and `HALF_OPEN` failure re-trip.
  - Port all 3 assertions from `tests/connectionDrain.test.js` (`draining` exclusion, auto-transition to `offline` at 0 conns, `undrain`, plus drain timeout deadline expiry).
- **`internal/proxy`**:
  - Port all 4 assertions from `tests/retry.test.js` (jitter cap `[0, min(500, 50*2^attempt)]`, 3 attempts for `GET`/`HEAD`/`OPTIONS`, immediate 502 for `POST`/`PUT`/`DELETE`, failed backend exclusion).
- **`internal/security`**:
  - Port `tests/tokenBucket.test.js` (capacity, continuous refill, `Retry-After`, penalty tightening).
  - Port `tests/anomalyDetector.test.js` (10s window, EWMA $\alpha=0.3$, `z >= 3.0 && rate >= 15`, `autoEnforce` penalty).
  - WAF matrix testing every SQLi (11 patterns) and XSS (11 patterns) signature plus benign payloads (HTML articles, JSON numbers, normal URLs) to verify zero false positives.

---

## 3. Integration Testing (`tests/integration`)

Using `httptest.Server` for upstream mocks and real/containerized Redis & MongoDB:
- Full middleware pipeline ordering: verify `WAF` blocks `GET /?q=<script>alert(1)</script>` with `403` **even after** `/` is cached (`X-Cache: HIT` is never returned for malicious query strings).
- Verify `OPTIONS` CORS preflight returns `204` with all 6 `Access-Control-Expose-Headers`.
- Verify `/api/*` routes are never proxied to backends, while all other paths are proxied.
- Verify JWT login (`POST /api/security/login`) and `401` enforcement across all protected routes (`/api/admin/*`, `/api/analytics/*`, `/api/resilience/*`, `/api/health/:id/override`, `DELETE /api/cache*`, `/api/security/*` except `/login`).
- Verify `X-Correlation-ID` propagation from client → Go logs → upstream backend (`req.headers['x-correlation-id']`) → client response.

---

## 4. Concurrent Request & Race Detection (`go test -race`)

Every package and integration suite **must** pass under Go's race detector:
```bash
go test -race -count=1 ./...
```
Dedicated high-concurrency stress tests (50–200 goroutines) target every shared mutable structure:
1. **Routing + Dynamic Weight/Algorithm Switching**: 100 goroutines calling `SelectBackend` while 2 goroutines toggle `SetAlgorithm` across all 5 strategies and mutate `Weight`.
2. **Active Connections & Draining**: 100 concurrent slow requests while `DrainBackend` and `UndrainBackend` execute mid-flight; assert `activeConnections == 0` when all requests finish.
3. **In-Memory Rate Limiter**: 200 concurrent goroutines bursting a single IP against `capacity=50`; assert **exactly 50** succeed and 150 receive `429` (no TOCTOU over-admission).
4. **Anomaly Detector**: Concurrent `RecordRequest` across 1,000 rotating IPs while `EvaluateWindows` ticks every 10ms in tests; assert bounded memory & zero map races.
5. **Metrics & Cache**: Concurrent reads/writes to `MetricsStore` and in-memory `CacheService` with `InvalidatePattern` and `FlushAll`.

---

## 5. Failure Injection Matrix

| Failure Scenario | Injection Method | Expected Go Behaviour | Verification |
|---|---|---|---|
| **Single Backend Unavailable** | Close 1 of 3 `httptest.Server`s | `GET`/`HEAD`/`OPTIONS` retries on healthy backend and returns `200`; `POST` returns `502` immediately; 5 failures trip CB `OPEN`. | Assert response status, attempt count (`X-Backend-ID`), CB state `OPEN`. |
| **All Backends Unavailable** | Close all 3 backends | Returns `502 Bad Gateway` JSON; `/api/status` reports `status: "degraded"`, `healthy: 0`; `/api/health` reports `status: "red"`. | Assert 502 JSON & status endpoints. |
| **Backend Slow / Timeout** | Backend sleeps `> PROXY_TIMEOUT` (or test-configured 200ms) | Proxy times out and triggers idempotent retry (for GET) or 502; `HealthMonitor` marks timeout failure after `HEALTH_CHECK_TIMEOUT`. | Assert timeout error recorded in `MetricsStore` & `CircuitBreaker`. |
| **Circuit Breaker Transitions** | Return 500s x5 → wait cooldown → return 200 | `CLOSED` → `OPEN` → `HALF_OPEN` (1 live probe allowed, 2nd concurrent probe blocked) → `CLOSED`. Also verify `HALF_OPEN` failure re-trips `OPEN`. | Assert state transitions, `securityLogger` event, and live probe routing! |
| **Redis Unavailable** | Stop Redis / invalid port / `REDIS_HOST=offline` | Gateway starts & runs cleanly; `RateLimiter` switches to memory Token Bucket; `CacheMiddleware` switches to memory cache (or bypasses cleanly); zero 500s. | Assert 200s on proxy, `X-RateLimit-*` present, and automatic recovery when Redis restarts. |
| **MongoDB Unavailable** | Stop Mongo / invalid URI | Gateway falls back to `memoryLogs` (cap 1000) and `memoryAggregates` (cap 60); `/api/analytics/*` still returns computed summaries (`dbConnected: true` in fallback mode, matching Node!). | Assert `/api/analytics/realtime` & `/historical` return data without errors. |
| **Graceful Shutdown** | Send `SIGTERM` while 10 `/slow` requests (1.5s) are in-flight on HTTP & HTTPS | Listeners stop accepting new connections; all 10 in-flight requests finish with `200`; background tickers exit; Redis/Mongo close; process exits `0` within `< 10s`. | Assert 0 dropped in-flight requests & exit code `0`. |
| **Drain Race Check** | `POST /drain` on healthy backend with 1 active slow request while `/health` returns `200` | Backend remains `draining` (excluded from new LB selections) until active request finishes, then becomes `offline` — **not** reverted to `healthy` by `/health`. | Assert new requests go only to other backends; final status is `offline`. |

---

## 6. TLS & Certificate Validation Tests

- Boot HTTPS listener on `:8443` with `certs/server.crt` & `certs/server.key`.
- Verify TLS 1.2 & TLS 1.3 handshakes succeed; verify TLS 1.0 / 1.1 connections are rejected (`tls.VersionTLS12` floor).
- Verify invalid/missing cert path fails cleanly (or logs error and keeps HTTP operational—matching documented policy).
- Verify `TLS_REDIRECT=true` returns `301` with exact `https://<host>:8443<path?query>` `Location` header for HTTP requests while HTTPS requests proceed normally.
- Verify IPv6 `Host: [::1]:3000` redirects to `https://[::1]:8443/...`.

---

## 7. WAF & Rate-Limiting Correctness

- **WAF Test Cases**:
  - Path injection: `GET /users/union%20select%201` and `GET /<script>alert(1)</script>` → `403`.
  - Query injection: `GET /?id=1 UNION SELECT * FROM users`, `GET /?q=<img src=x onerror=alert(1)>`, nested array/key query `?filter[<script>]=1` → `403`.
  - Scanner UA: `User-Agent: sqlmap/1.6`, `Nikto`, `Nmap` → `403`.
  - Missing `Host` (HTTP/1.1 raw TCP write) → `400`.
  - Body inspection mode (when enabled): `POST /submit` with `{"query":"SELECT * FROM users; DROP TABLE admin;"}` → `403`, and benign `POST` body reaches upstream intact (confirming `r.Body` restoration!).
- **Rate Limiting Correctness**:
  - Redis Lua parity test: run identical sequences (`capacity=5, window=60000ms`) against Redis via Node and Go; verify identical `allowed`, `remaining`, `retryAfterMs`, and Redis hash TTL.
  - Continuous refill check: exhaust bucket, advance/sleep half-window, verify fractional refill unlocks expected tokens.
  - Header validation: `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset` (valid ISO-8601), `Retry-After >= 1` on `429`.

---

## 8. Load Testing & Benchmarking (Preserving Existing Scenarios)

Preserve the exact 4 scenarios in `benchmarks/run.js` (`30s` duration, `100` concurrent connections, `pipelining: 1`, `3` `backends/server.js` instances with `SIMULATE_LATENCY=false`, `REDIS_URL=offline`, `MONGO_URI=offline`, `RATE_LIMIT_MAX_REQUESTS=1000000`, `TLS_ENABLED=true`):

1. **Scenario 1**: Raw HTTP Reverse Proxying (`POST /` JSON `{"ping":"pong"}` to `http://127.0.0.1:3000`).
2. **Scenario 2**: Cached Proxy Hit (`GET /` to `http://127.0.0.1:3000` after warm-up).
3. **Scenario 3**: WAF Attack Screening (`POST /` JSON SQLi payload — run **both** with WAF body inspection disabled for apples-to-apples Node parity and with WAF body inspection enabled to measure body-scan cost).
4. **Scenario 4**: HTTPS TLS Termination (`POST /` JSON `{"ping":"pong"}` to `https://127.0.0.1:8443`).

### Measurable Acceptance Criteria (No Invented Speedups)
- **Correctness & Stability**:
  - `go test -race ./...`: **0** data races, **100%** tests passing.
  - All 4 Autocannon 30s/100-conn scenarios: **0 errors, 0 socket timeouts (`0.00%` error rate)**.
  - Memory stability: RSS under 30s load returns to steady state without unbounded growth (`pprof` heap check).
- **Performance Floor (Parity Gate)**:
  - Go implementation must meet or exceed the recorded Node.js baseline (`benchmarks/results/baseline.md`: 753 RPS raw / 128 ms p50; 586–1,213 RPS cached; 510 RPS TLS) measured on the **same machine** under identical `autocannon` settings, with actual Go RPS, p50, p97.5, p99, max latency, and RSS recorded empirically post-migration.

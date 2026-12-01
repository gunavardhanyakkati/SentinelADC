# SentinelADC Migration Testing & Validation Strategy

> **Execution Summary (Stages 0–10.2 Complete)**:
> - `go test ./...`: All 14 Go packages (`cmd/sentinel` + 13 `internal/*` packages) pass.
> - `go vet ./...`: Passes with 0 warnings.
> - Original Node.js suite (`$env:REDIS_HOST='offline'; node --test --test-force-exit tests/anomalyDetector.test.js tests/circuitBreaker.test.js tests/connectionDrain.test.js tests/consistentHash.test.js tests/retry.test.js tests/tokenBucket.test.js`): 24/24 tests pass across 6 suites.
> - Environment caveats: `go test -race` fails on the local Windows 32-bit MinGW GCC toolchain (`cgo: exec gcc: fork/exec C:\MinGW\bin\gcc.exe: {Illegal System DLL Relocation}`); live Redis/MongoDB integration tests (`TestRedisLua_Integration`, `TestRedisCache_Integration`, `TestMongoAnalytics_Integration`) skip cleanly when `REDIS_HOST` / `MONGO_URI` are offline/unset.

This document records the original migration testing plan and reconciles it with the **actually executed Go and Node.js test suites**. Sections 1, 4, 5, and 6–7 below preserve the migration-plan design; where the Go implementation intentionally diverged (most notably, omitting automatic upstream retries in `internal/proxy`) or where checks are environment-gated (`-race`, live Redis/MongoDB, `autocannon`), those distinctions are noted explicitly.

---

## 1. Dual-Implementation Parity Oracle (Migration Plan)

During migration, the unmodified Node.js codebase (`src/`) and Go binary can be run sequentially on port `3000` (HTTP) and `8443` (HTTPS) against identical `backends/server.js` origins, Redis, and MongoDB instances to compare status codes, headers, and JSON schemas. *(In the automated test suite, Node.js parity is verified by running the 24 existing `tests/*.test.js` cases alongside the 14 Go packages in `go test ./...`, rather than a live dual-process oracle.)*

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
  - Tests shared `TransportPool` connection reuse, RFC hop-by-hop header stripping, trusted-proxy `X-Forwarded-*` policy, incremental streaming, single-pass trailer propagation on `io.Copy` success, and circuit-breaker error reporting.
  - **Note on Retries**: Unlike the legacy Node.js proxy (`tests/retry.test.js`), the Go proxy intentionally does **not** perform automatic upstream retries on failed requests (relying on circuit breakers, active health checks, and draining instead).
- **`internal/security`**:
  - Port `tests/tokenBucket.test.js` (capacity, continuous refill, `Retry-After`, penalty tightening).
  - Port `tests/anomalyDetector.test.js` (10s window, EWMA $\alpha=0.3$, `z >= 3.0 && rate >= 15`, `autoEnforce` penalty).
  - WAF matrix testing every SQLi (11 patterns) and XSS (11 patterns) signature plus benign payloads (HTML articles, JSON numbers, normal URLs) to verify zero false positives.

---

## 3. Integration Testing (`cmd/sentinel/stage10_integration_test.go` & Package Suites)

Using `httptest.Server` for upstream mocks and optional live Redis & MongoDB (skipping cleanly when offline):
- Full middleware pipeline ordering: verify `WAF` blocks `GET /?q=<script>alert(1)</script>` with `403` **even after** `/` is cached (`X-Cache: HIT` is never returned for malicious query strings).
- Verify `/api/*` routes are never proxied to backends, while all other paths are proxied.
- Verify JWT login (`POST /api/security/login`) and `401`/`403` enforcement across all protected routes (`isProtectedEndpoint` in `cmd/sentinel/main.go`).
- Verify `X-Request-ID` / `X-Correlation-ID` propagation from client → Go logs → upstream backend → client response.
- Verify TLS 1.2+ listener startup, invalid-cert failure, host-allowlisted HTTP→HTTPS redirect, graceful in-flight draining, analytics flushing, and `App.CloseWithContext` / `StopWithContext` overall deadline enforcement.

---

## 4. Concurrent Request & Race Detection (`go test -race`)

In Linux/CI environments with CGO enabled, run Go's race detector with:
```bash
go test -race -count=1 ./...
```
*(On the local Windows 32-bit MinGW GCC development machine, `go test -race` fails at cgo build with `C:\MinGW\bin\gcc.exe: {Illegal System DLL Relocation}` and is not reported as passing.)*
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
| **Single Backend Unavailable** | Close 1 of 3 `httptest.Server`s | Returns `502 Bad Gateway`; 5 consecutive 5xx/transport failures trip that backend's circuit breaker `OPEN` so subsequent requests route to healthy backends. | Assert 502 status and CB state `OPEN`. |
| **All Backends Unavailable** | Close all 3 backends | Returns `502 Bad Gateway` JSON; `/api/status` reports `status: "degraded"`, `healthy: 0`; `/api/health` reports `status: "red"` (`503`). | Assert 502 JSON & status endpoints. |
| **Backend Slow / Timeout** | Backend sleeps `> ResponseHeaderTimeout` (or test-configured timeout) | Proxy returns `502`/`504` and records failure in `CircuitBreaker`; `HealthMonitor` marks timeout failure after `HEALTH_CHECK_TIMEOUT`. | Assert timeout error recorded in `MetricsStore` & `CircuitBreaker`. |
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

## 8. Benchmarks (`cmd/sentinel/benchmark_parity_test.go` & Legacy `benchmarks/run.js`)

- **Go Benchmarks**: Run `go test -bench=BenchmarkParity -benchmem -run=NONE ./cmd/sentinel/...` and subsystem `testing.B` benchmarks (`internal/routing`, `internal/proxy`, `internal/cache`, `internal/metrics`). See [docs/BENCHMARK_COMPARISON.md](../docs/BENCHMARK_COMPARISON.md) for measured numbers and methodology.
- **Historical Node.js Scenarios**: `benchmarks/run.js` preserves the original 4 `autocannon` scenarios for the Node.js prototype (`src/`). No side-by-side `autocannon` comparison against the Go binary has been executed in this repository.
  - Go implementation must meet or exceed the recorded Node.js baseline (`benchmarks/results/baseline.md`: 753 RPS raw / 128 ms p50; 586–1,213 RPS cached; 510 RPS TLS) measured on the **same machine** under identical `autocannon` settings, with actual Go RPS, p50, p97.5, p99, max latency, and RSS recorded empirically post-migration.

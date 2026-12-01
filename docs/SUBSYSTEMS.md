# SentinelADC Subsystem Deep-Dive (Go)

---

## 1. Load Balancing (`internal/routing`)

Five strategies are supported and switchable at runtime via `PUT /api/admin/algorithm`:
- **`round-robin`**: Atomic counter across currently routable backends.
- **`weighted-round-robin`**: LVS GCD weighted scheduling using backend `Weight`.
- **`least-connections`**: Selects the routable backend with the lowest `activeConnections` (`atomic.Int64`).
- **`ip-hash`**: Preserves Node.js signed 32-bit hash semantics over client IP.
- **`consistent-hash`**: MD5 ring (`40 * weight` virtual nodes, key `<id>#vnode-<i >`, big-endian `uint32` of first 4 MD5 bytes) stored as an immutable atomic snapshot with topology-signature caching.

**Eligibility**: `Backend.TryAcquireForRouting()` checks `AdminNormal`, `DrainNone`, `HealthHealthy`/`HealthDegraded` (not `HealthUnhealthy`), and `CircuitClosed` (or `CircuitHalfOpen` with an available probe slot), returning a `release()` closure.

---

## 2. Backend Health & Resilience (`internal/backend`, `internal/health`, `internal/resilience`)

- **Four Independent State Dimensions**: `AdminState`, `DrainState`, `HealthState`, and `CircuitState` are stored per backend under `sync.RWMutex` + epoch tokens (`drainEpoch`, `circuitEpoch`) to reject stale callbacks.
- **HealthStore & Monitor**: 20-sample sliding window per backend. `UnhealthyThreshold=3` consecutive failures mark `unhealthy` (`red`); `HealthyThreshold=2` consecutive successes are required to recover. Active HTTP probes run every `5s` (`3s` timeout) on `/health`. Empty pools report gateway health as `red` (`503`).
- **Circuit Breakers**: Per-backend `CLOSED` → `OPEN` (default `5` failures) → `HALF_OPEN` (after `15s` cooldown, `1` trial probe) → `CLOSED`. Proxy transport errors and `5xx` responses count as failures; `4xx` and client cancellations are neutral.
- **Connection Draining (`DrainManager`)**: `POST /api/admin/backends/{id}/drain` transitions to `DrainDraining`, blocking new acquisitions while letting in-flight requests finish before moving to `DrainOffline` (or timing out).

---

## 3. Reverse Proxy (`internal/proxy`)

- **Connection Pooling (`TransportPool`)**: Single shared `*http.Transport` (`MaxIdleConns: 1000`, `MaxIdleConnsPerHost: 256`, `MaxConnsPerHost: 1000`, `IdleConnTimeout: 30s`, `ResponseHeaderTimeout: 30s`, `DialTimeout: 10s`). Logical `activeConnections` is tracked separately from physical TCP sockets.
- **Header & Trust Policy (`headers.go`, `observability/trusted_proxy.go`)**: Strips RFC hop-by-hop headers and `Connection`-named headers. Only peers matching `TrustedProxies` (loopback `127.0.0.1/32`, `::1/128` by default) preserve incoming `X-Forwarded-For`, `X-Real-IP`, and `X-Forwarded-Proto`; untrusted peers have spoofed forwarding headers stripped. If `TrustedProxies` is explicitly configured with `*`, `ResolveClientIP` scans `X-Forwarded-For` left-to-right for the first valid IP (unsafe if exposed directly to untrusted clients). Rewrites `Host` to target backend (`changeOrigin`).
- **Streaming & Trailers**: `streamingWriter` writes via `io.Copy` and flushes immediately via `http.ResponseController`, propagating HTTP response trailers once and only when `io.Copy` completes without error.
- **Limitations**: WebSocket / `Upgrade` requests are unsupported and stripped. Automatic upstream retries on failed requests are **not** implemented in the Go proxy (relying on circuit breakers and active health checks instead).

---

## 4. Security (`internal/security`)

- **JWT (`jwt.go`)**: HS256 Bearer tokens (`username`, `role`, `iat`, `exp`), enforcing `4096`-byte max token size, timestamp validity (`nowSec >= exp` rejected as expired), and strict `admin` role on protected routes (`isProtectedEndpoint` in `main.go`). Production mode rejects default credentials and weak/default secrets.
- **Login**: Uses `crypto/subtle.ConstantTimeCompare` for credential checks.
- **IP Blocklist (`blocklist.go`)**: Process-local IP/CIDR blocklist with TTL and IPv4-mapped IPv6 normalization.
- **Header Validator (`headers.go`)**: Rejects invalid `Host` headers and known scanner User-Agents.
- **WAF (`waf.go`)**: Signature-based regex detection (SQLi/XSS) with bounded body inspection (`64 KiB` default, supporting bounded gzip decompression while forwarding original compressed bytes). Restores consumed/partial body bytes + `Close()` even on read errors and fails closed with `400 Bad Request`. Binary/multipart payloads and bytes beyond `WAF_MAX_BODY_BYTES` are not inspected.
- **Audit Ring (`audit.go`)**: Bounded 100-event ring buffer with sensitive-field redaction and structured `slog` output.

---

## 5. Rate Limiting & Anomaly Detection (`internal/ratelimit`, `internal/anomaly`)

- **Rate Limiter**: Exact-rational token bucket (`100` req / `60s` default) implemented in both:
  - **Redis Lua**: Atomic script using Redis server `TIME`, distributed `penalty:<ip>` keys, and exact integer remainder arithmetic.
  - **In-Memory Fallback**: 32-shard FNV-1a store (bounded by `FallbackMemoryMaxIPs`, default `10,000`) when `REDIS_HOST=offline` or Redis is unreachable (fails open).
- **Anomaly Detector**: `10s` observation window, `5s` evaluation ticker, EWMA ($\alpha=0.3$), Z-score threshold `3.0`, minimum `15 req/min`, max `10,000` tracked IPs, 5-minute idle eviction. `ANOMALY_AUTO_ENFORCE=false` by default; when enabled, applies temporary rate-limit penalties (`10` req / `300s`).

---

## 6. Response Caching (`internal/cache`)

- **Eligibility**: Caches eligible `200 OK` `GET` responses (`HEAD` hits are served from cached `GET` entries with empty body; `HEAD` misses do not populate `GET` cache). Bypasses unsafe methods, `/api*`, `Authorization`, `Cookie`, and request `Cache-Control: no-store`. Request `no-cache` / `max-age=0` / `Pragma: no-cache` bypass reads. Never stores `Set-Cookie`, `Vary: *`, or response `Cache-Control: private` / `no-store` / `no-cache`.
- **Keys & `Vary`**: SHA-256 of length-prefixed `(scheme, normalized host, path, rawQuery)` preserving query ordering. `Vary` headers are parsed case-insensitively; missing headers are distinguished from empty headers and verified directly on lookup (`MaxVariantsPerKey=16`).
- **Freshness**: `s-maxage` > `max-age` > `Expires` > `CACHE_TTL`; `CACHE_TTL` caps (never extends) origin freshness.
- **Storage & Singleflight**: Atomic Redis Lua `HSET` + `EXPIRE` (`SCAN` for invalidation/flush, covering all `Vary` variants) with fail-open fallback to a bounded instance-local LRU (`10,000` entries, `64 MiB`). `singleflightGroup` coalesces concurrent misses with independent waiter cancellation (`1,024` max waiters).
- **Streaming Capture**: `captureResponseWriter` tees up to `CACHE_MAX_BODY_BYTES` (`1 MiB`), aborting and freeing the buffer if exceeded while streaming the full response. Client cancellations and mid-stream `io.Copy` errors (`AbortCapture()`) never cache partial responses.

---

## 7. Observability & Analytics (`internal/metrics`, `internal/analytics`)

- **Prometheus (`GET /metrics`)**: Dedicated `prometheus.NewRegistry()` (`prometheus/client_golang`). Bounded labels only (`method` normalized to standard verbs or `OTHER`, `status_class`, `cache_status`, `backend_id`, `type`). Cache hits increment `sentinel_http_requests_total` only, never `sentinel_backend_requests_total`.
- **Backend Metrics (`/api/metrics`)**: 60s / 100-sample sliding window per backend computing `0–100` performance scores using live `ActiveConnections` from `backend.Pool`.
- **Analytics (`/api/analytics/*`)**: Non-blocking bounded async queue (`4,096` default, counting `Dropped()` when full) batch-inserting into MongoDB (`request_logs`, `7d` TTL) with a `10s` worker executing idempotent 1-minute `timeBucket` upserts (`analytics_aggregates`, `30d` TTL, `IsComplete` flag). Fails open to a bounded instance-local memory fallback (`1,000` logs / `60` aggregates).

---

## 8. TLS, Deployment & Lifecycle (`cmd/sentinel/main.go`, `Dockerfile.adc`, `docker-compose.go.yml`)

- **TLS**: Validates and loads X.509 key pairs before binding listeners; enforces `MinVersion: tls.VersionTLS12`.
- **Redirect Security**: Never reads `X-Forwarded-Host`; validates `Host` against `TLS_ALLOWED_HOSTS`; normalizes `Path`/`RawPath` without double-escaping and prevents `//evil.com` open redirects; exempts `GET /api/status/ping` for container healthchecks.
- **Shutdown**: Single bounded overall deadline (`10s` in `ServerRunner.Shutdown`) draining HTTP+HTTPS (`srv.Close()` on timeout), flushing analytics, stopping `AnalyticsWorker`, `HealthMonitor`, and `AnomalyDetector` via `StopWithContext` derived from the caller's deadline, closing MongoDB/Redis/cache, and closing idle upstream sockets (`sync.Once` + `closeDone` with prompt return for short-deadline callers).

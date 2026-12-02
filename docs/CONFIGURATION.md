# SentinelADC Configuration Reference

All configuration is loaded from environment variables via `config.LoadFromEnv()` / `config.LoadWithLookup()` in [config.go](../internal/config/config.go) and validated on startup before any listeners bind.

---

## Server & Logging

| Variable | Type | Default | Required | Constraints / Notes |
|---|---|---|---|---|
| `PORT` | `int` | `3000` | No | `1–65535`. HTTP listener port. |
| `NODE_ENV` | `string` | `development` | No | `development`, `production`, or `test`. In `production`, strong `JWT_SECRET` and non-default admin credentials are enforced. |
| `LOG_LEVEL` | `string` | `info` | No | `debug`, `info`, `warn`, `error`. |
| `LOG_FORMAT` | `string` | `json` | No | `json`, `text`, or `simple` (mapped to `text`). |

---

## TLS / HTTPS

| Variable | Type | Default | Required | Constraints / Notes |
|---|---|---|---|---|
| `TLS_ENABLED` | `bool` | `false` | No | Enables HTTPS listener on `TLS_PORT`. |
| `TLS_PORT` | `int` | `8443` | No | `1–65535`; must not equal `PORT` when `TLS_ENABLED=true`. |
| `TLS_CERT_PATH` | `string` | `./certs/server.crt` | If TLS enabled | Non-empty path; loaded via `tls.LoadX509KeyPair` before listeners start. |
| `TLS_KEY_PATH` | `string` | `./certs/server.key` | If TLS enabled | Non-empty path; loaded via `tls.LoadX509KeyPair` before listeners start. |
| `TLS_REDIRECT` | `bool` | `false` | No | Redirects plain HTTP requests (`301` GET/HEAD, `308` others) except `GET /api/status/ping`. |
| `TLS_ALLOWED_HOSTS` | `csv` | `localhost,127.0.0.1,::1` | No | Allowlist of hostnames permitted in `Host` header during HTTP→HTTPS redirect; untrusted hosts receive `400`. |

---

## Backend Pool & Health Monitoring

| Variable | Type | Default | Required | Constraints / Notes |
|---|---|---|---|---|
| `BACKENDS` | `csv` | `http://localhost:4001,http://localhost:4002,http://localhost:4003` | No | At least 1 valid `http://` or `https://` URL. Trailing `/` trimmed. |
| `HEALTH_CHECK_INTERVAL` | `int` (ms) | `5000` | No | `> 0` and strictly greater than `HEALTH_CHECK_TIMEOUT`. |
| `HEALTH_CHECK_TIMEOUT` | `int` (ms) | `3000` | No | `> 0` and strictly `< HEALTH_CHECK_INTERVAL`. |
| `HEALTH_CHECK_PATH` | `string` | `/health` | No | Must start with `/`. |
| `UNHEALTHY_THRESHOLD` | `int` | `3` | No | `> 0`. Consecutive failures before marking backend unhealthy. |
| `HEALTHY_THRESHOLD` | `int` | `2` | No | `> 0`. Consecutive successes required to recover from unhealthy. |

---

## Security, Authentication & Circuit Breakers

| Variable | Type | Default | Required | Constraints / Notes |
|---|---|---|---|---|
| `JWT_SECRET` | `string` | `""` (dev fallback) | **Yes in prod** | In `production`: `>= 32` chars and must not match known dev/default secrets. |
| `JWT_EXPIRY` | `duration` | `1h` | No | Valid Go duration (e.g., `1h`, `30m`). |
| `ADMIN_USERNAME` | `string` | `admin` | **Custom in prod** | Default `admin`/`sentinel` pair is rejected when `NODE_ENV=production`. |
| `ADMIN_PASSWORD` | `string` | `sentinel` | **Custom in prod** | Default `admin`/`sentinel` pair is rejected when `NODE_ENV=production`. |
| `WAF_ENABLED` | `bool` | `true` | No | Enables signature-based SQLi/XSS WAF middleware. |
| `WAF_BODY_INSPECTION` | `bool` | `true` | No | Enables bounded request body (and gzip) inspection. |
| `WAF_MAX_BODY_BYTES` | `int64` | `65536` | No | `> 0`. Maximum body bytes inspected by WAF. |
| `HEADER_VALIDATION_ENABLED` | `bool` | `true` | No | Enables host and scanner User-Agent checks. |
| `BLOCKLIST_ENABLED` | `bool` | `true` | No | Enables IP/CIDR blocklist middleware. |
| `SECURITY_AUDIT_BUFFER_SIZE` | `int` | `100` | No | `> 0`. Bounded audit event ring capacity. |
| `CIRCUIT_BREAKER_ENABLED` | `bool` | `true` | No | Enables per-backend circuit breakers. |
| `CIRCUIT_BREAKER_FAILURE_THRESHOLD` | `int` | `5` | No | Consecutive 5xx/transport failures to trip `OPEN`. |
| `CIRCUIT_BREAKER_COOLDOWN_MS` | `int` (ms) | `15000` | No | Time in `OPEN` before transitioning to `HALF_OPEN`. |
| `CIRCUIT_BREAKER_HALF_OPEN_PROBES` | `int` | `1` | No | Concurrent trial probes permitted in `HALF_OPEN`. |

---

## Redis, Rate Limiting & Anomaly Detection

| Variable | Type | Default | Required | Constraints / Notes |
|---|---|---|---|---|
| `REDIS_HOST` | `string` | `localhost` | No | Set to `offline` (or empty) to disable Redis and use instance-local memory fallbacks. |
| `REDIS_PORT` | `int` | `6379` | No | `1–65535` when Redis is not `offline`. |
| `REDIS_PASSWORD` | `string` | `""` | No | Optional Redis AUTH password. |
| `REDIS_DB` | `int` | `0` | No | Redis logical database index. |
| `RATE_LIMIT_ENABLED` | `bool` | `true` | No | Enables token-bucket rate limiter middleware. |
| `RATE_LIMIT_WINDOW_MS` | `int` (ms) | `60000` | No | `> 0` when enabled. |
| `RATE_LIMIT_MAX_REQUESTS` | `int` | `100` | No | `> 0` when enabled. |
| `RATE_LIMIT_KEY_PREFIX` | `string` | `sentinel:tokenbucket:` | No | Redis key prefix for token buckets. |
| `RATE_LIMIT_MEMORY_MAX_IPS` | `int` | `10000` | No | `> 0` when enabled. Cap on in-memory fallback IP entries. |
| `ANOMALY_DETECTION_ENABLED` | `bool` | `true` | No | Enables EWMA/Z-score anomaly detector. |
| `ANOMALY_Z_THRESHOLD` | `float64` | `3.0` | No | `> 0` when enabled. |
| `ANOMALY_AUTO_ENFORCE` | `bool` | `false` | No | Automatically applies rate-limit penalties to flagged IPs. |
| `ANOMALY_PENALTY_MAX_REQUESTS` | `int` | `10` | No | `> 0` when enabled. |
| `ANOMALY_PENALTY_WINDOW_MS` | `int` (ms) | `300000` | No | `> 0` when enabled. |
| `ANOMALY_ALPHA` | `float64` | `0.3` | No | Strictly `0 < alpha < 1`. |
| `ANOMALY_WINDOW_MS` | `int` (ms) | `10000` | No | `> 0`. Observation window duration. |
| `ANOMALY_EVAL_INTERVAL_MS` | `int` (ms) | `5000` | No | `> 0`. Background evaluation ticker interval. |
| `ANOMALY_MAX_TRACKED_IPS` | `int` | `10000` | No | `> 0`. Maximum tracked IPs before eviction. |

---

## Response Caching

| Variable | Type | Default | Required | Constraints / Notes |
|---|---|---|---|---|
| `CACHE_ENABLED` | `bool` | `true` | No | Enables HTTP response caching middleware. |
| `CACHE_TTL` | `int` (sec) | `60` | No | `> 0` when enabled. Default and maximum freshness cap. |
| `CACHE_KEY_PREFIX` | `string` | `sentinel:cache:` | No | Key prefix for cache entries. |
| `CACHE_MAX_ENTRIES` | `int` | `10000` | No | `> 0` when enabled. Max variants in in-memory LRU fallback. |
| `CACHE_MAX_MEMORY_BYTES` | `int64` | `67108864` (64 MiB) | No | `> 0` when enabled. Byte budget for in-memory LRU fallback. |
| `CACHE_MAX_BODY_BYTES` | `int64` | `1048576` (1 MiB) | No | `> 0` when enabled. Larger responses bypass caching and stream directly. |
| `CACHE_LOOKUP_TIMEOUT_MS` | `int` (ms) | `500` | No | `> 0` when enabled. Redis cache operation timeout. |

---

## MongoDB & Analytics

| Variable | Type | Default | Required | Constraints / Notes |
|---|---|---|---|---|
| `MONGO_URI` | `string` | `mongodb://localhost:27017/sentinel-adc` | No | Set to `offline` or empty for bounded instance-local memory fallback. |
| `ANALYTICS_RETENTION_DAYS` | `int` | `7` | No | `> 0`. TTL index duration on `request_logs.timestamp`. |
| `ANALYTICS_AGGREGATES_RETENTION_DAYS` | `int` | `30` | No | `> 0`. TTL index duration on `analytics_aggregates.timeBucket`. |
| `ANALYTICS_QUEUE_SIZE` | `int` | `4096` | No | `> 0`. Bounded async channel capacity. |
| `ANALYTICS_BATCH_SIZE` | `int` | `100` | No | `> 0`. Max documents per MongoDB `InsertMany` batch. |
| `ANALYTICS_FLUSH_INTERVAL_MS` | `int` (ms) | `1000` | No | `> 0`. Max interval between batch flushes. |
| `ANALYTICS_SHUTDOWN_TIMEOUT_MS` | `int` (ms) | `3000` | No | `> 0`. Bounded drain timeout during `App.Close()`. |

---

## Reverse Proxy Retries

| Variable | Type | Default | Required | Constraints / Notes |
|---|---|---|---|---|
| `PROXY_RETRY_ENABLED` | `bool` | `true` | No | Enables bounded automatic retries for safe/idempotent methods. |
| `PROXY_MAX_RETRIES` | `int` | `2` | No | `>= 0`. Max retry attempts after initial try (`2` = 3 total attempts). |
| `PROXY_RETRY_BASE_DELAY_MS` | `int` (ms) | `50` | No | `> 0` when retries enabled. Base delay for exponential backoff with full jitter. |
| `PROXY_RETRY_MAX_DELAY_MS` | `int` (ms) | `500` | No | `>= PROXY_RETRY_BASE_DELAY_MS`. Maximum backoff jitter ceiling. |
| `PROXY_RETRY_METHODS` | `csv` | `GET,HEAD,OPTIONS` | No | HTTP methods eligible for automatic retry; non-idempotent methods require `Idempotency-Key` + explicit opt-in. |

---

## Idempotency-Aware Retries & Deduplication

| Variable | Type | Default | Required | Constraints / Notes |
|---|---|---|---|---|
| `IDEMPOTENCY_ENABLED` | `bool` | `true` | No | Enables `Idempotency-Key` handling for `POST`, `PUT`, `PATCH`, `DELETE`. |
| `IDEMPOTENCY_HEADER` | `string` | `Idempotency-Key` | No | Non-empty request header carrying client idempotency key. |
| `IDEMPOTENCY_TTL_SECONDS` | `int` (sec) | `86400` | No | `> 0`. Retention TTL for completed/failed idempotency records. |
| `IDEMPOTENCY_LEASE_MS` | `int` (ms) | `30000` | No | `> 0`. Ownership lease duration for `IN_PROGRESS` records. |
| `IDEMPOTENCY_MAX_KEY_LENGTH` | `int` | `128` | No | `> 0`. Maximum client key length (printable ASCII without spaces/control chars). |
| `IDEMPOTENCY_MAX_RESPONSE_BYTES` | `int64` | `1048576` (1 MiB) | No | `> 0`. Max response body size eligible for replay; larger responses are not truncated/replayed. |
| `IDEMPOTENCY_MAX_REQUEST_BYTES` | `int64` | `1048576` (1 MiB) | No | `> 0`. Max request body size buffered for fingerprinting and safe replay. |
| `IDEMPOTENCY_IN_PROGRESS_WAIT_MS` | `int` (ms) | `2000` | No | `>= 0`. Bounded wait for concurrent duplicate `IN_PROGRESS` requests. |
| `IDEMPOTENCY_RETRY_ENABLED` | `bool` | `true` | No | Allows retries of `Idempotency-Key` requests **only** when `PROXY_RETRY_ENABLED=true` and route/backend explicitly supports idempotency. |
| `IDEMPOTENCY_FAIL_CLOSED` | `bool` | `true` | No | Returns `503` if Redis is unavailable for `Idempotency-Key` requests instead of performing unsafe non-idempotent retries. |
| `IDEMPOTENCY_KEY_PREFIX` | `string` | `sentinel:idempotency:` | No | Redis key prefix for SHA-256-scoped idempotency hashes. |
| `IDEMPOTENCY_SUPPORTED_ROUTES` | `csv` | `""` | No | Explicit route prefixes opted in to downstream idempotency cooperation. |
| `IDEMPOTENCY_SUPPORTED_BACKENDS` | `csv` | `""` | No | Explicit backend IDs (e.g. `backend-1,backend-2`) opted in to downstream idempotency cooperation. |
| `IDEMPOTENCY_UNAUTH_SCOPE` | `string` | `client-ip` | No | `client-ip` or `global` scope for unauthenticated requests. |

---

## CORS

| Variable | Type | Default | Required | Constraints / Notes |
|---|---|---|---|---|
| `CORS_ENABLED` | `bool` | `true` | No | Enables CORS middleware. |
| `CORS_ORIGIN` | `csv` | `http://localhost:5173` | No | Allowed origins (`*` permitted only when `CORS_ALLOW_CREDENTIALS=false`). |
| `CORS_ALLOWED_METHODS` | `csv` | `GET,POST,PUT,DELETE,PATCH,OPTIONS` | No | Allowed preflight methods. |
| `CORS_ALLOWED_HEADERS` | `csv` | `Content-Type,Authorization,X-Request-ID,X-Correlation-ID` | No | Allowed preflight request headers. |
| `CORS_EXPOSED_HEADERS` | `csv` | `X-Response-Time,X-Request-ID,X-Correlation-ID,X-Backend-ID,X-LB-Algorithm,X-LB-Reason,X-Cache` | No | Response headers exposed to browsers. |
| `CORS_ALLOW_CREDENTIALS` | `bool` | `true` | No | Rejected by validation if `CORS_ORIGIN` includes `*`. |
| `CORS_MAX_AGE` | `int` (sec) | `600` | No | `>= 0`. Preflight `Access-Control-Max-Age`. |

---

## Security Response Headers

| Variable | Type | Default | Required | Constraints / Notes |
|---|---|---|---|---|
| `SECURITY_HEADERS_ENABLED` | `bool` | `true` | No | Enables defensive security response headers middleware. |
| `SECURITY_HEADERS_CSP` | `string` | `default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'` | No | `Content-Security-Policy` header (omitted if empty). |
| `SECURITY_HEADERS_FRAME_OPTIONS` | `string` | `DENY` | No | `X-Frame-Options` header. |
| `SECURITY_HEADERS_REFERRER_POLICY` | `string` | `strict-origin-when-cross-origin` | No | `Referrer-Policy` header. |
| `SECURITY_HEADERS_PERMISSIONS_POLICY` | `string` | `geolocation=(), microphone=(), camera=()` | No | `Permissions-Policy` header. |
| `SECURITY_HEADERS_HSTS_ENABLED` | `bool` | `false` | No | Emits `Strict-Transport-Security` **only** when `true` AND `r.TLS != nil`. |
| `SECURITY_HEADERS_HSTS_MAX_AGE` | `int` (sec) | `31536000` | No | `>= 0`. HSTS max-age in seconds. |

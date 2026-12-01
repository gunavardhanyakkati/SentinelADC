# SentinelADC Configuration Reference

All configuration is loaded from environment variables via `config.LoadFromEnv()` / `config.LoadWithLookup()` in [config.go](file:///c:/project/SentinelADC/SentinelADC/internal/config/config.go) and validated on startup before any listeners bind.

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

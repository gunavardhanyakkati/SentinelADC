# SentinelADC API Reference (Go)

All routes below are verified against the Go HTTP router in [main.go](../cmd/sentinel/main.go) and the subsystem handlers under `internal/*`.

**Authorization Model**:
- Protected endpoints (`isProtectedEndpoint` in [main.go](../cmd/sentinel/main.go)) require `Authorization: Bearer <JWT>` signed with HS256 **and** `role: "admin"`.
- Unauthenticated requests receive `401 Unauthorized`; non-admin roles (e.g., `viewer`) receive `403 Forbidden`.
- Unmatched paths under `/api/*` return `404 Not Found` locally and are never proxied upstream.

---

## 1. Public & Health Endpoints

| Method | Path | Auth | Purpose & Response |
|---|---|---|---|
| `GET` | `/api/status` | None | Public read-only gateway overview (identity, uptime, LB algorithm, backend counts/states/metrics, and Go runtime stats). |
| `GET` | `/api/status/ping` | None | Liveness check (`200`: `{"status":"ok","timestamp":"..."}`). Exempt from rate limiting and HTTP→HTTPS redirect. |
| `POST` | `/api/security/login` | None | Authenticates configured `ADMIN_USERNAME` / `ADMIN_PASSWORD` (`200`: `{"token":"..."}`; `401` on invalid credentials). |
| `GET` | `/api/health` | None | Overall gateway health (`green`/`yellow`/`red`) and backend summary (`200` or `503` when red/empty). |
| `GET` | `/api/health/backends` | None | Per-backend health snapshots and sliding-window stats (`200`). |
| `GET` | `/api/health/backends/{id}` | None | Single backend health detail (`200` or `404`). |
| `GET` | `/api/health/{id}` | None | Alias for `GET /api/health/backends/{id}` (`200` or `404`). |

### `GET /api/status` Schema & Example

`GET /api/status` is intentionally public and read-only (matching `/api/health` and `/api/metrics`) so the dashboard and external monitors can inspect gateway readiness before login. It never exposes secrets, JWT values, environment variables, or raw internal errors.

```json
{
  "gateway": {
    "name": "SentinelADC",
    "version": "1.0.0",
    "status": "operational",
    "uptimeSeconds": 42.5,
    "timestamp": "2026-12-02T14:00:00Z"
  },
  "loadBalancing": {
    "algorithm": "round-robin"
  },
  "backends": {
    "total": 3,
    "healthy": 3,
    "degraded": 0,
    "unhealthy": 0,
    "disabled": 0,
    "draining": 0,
    "offline": 0,
    "pool": [
      {
        "id": "backend-1",
        "url": "http://localhost:4001",
        "weight": 3,
        "healthy": true,
        "status": "healthy",
        "healthState": "healthy",
        "adminState": "normal",
        "drainState": "none",
        "circuitState": "closed",
        "activeConnections": 0,
        "averageLatencyMs": 12.0,
        "performanceScore": 98
      }
    ]
  },
  "runtime": {
    "goVersion": "go1.27.4",
    "os": "linux",
    "arch": "amd64",
    "numGoroutine": 18,
    "numCPU": 8,
    "heapAllocBytes": 4194304,
    "totalAllocBytes": 12582912,
    "sysBytes": 16777216,
    "numGC": 3
  }
}
```

---

## 2. Metrics Endpoints (Unauthenticated)

| Method | Path | Auth | Purpose & Response |
|---|---|---|---|
| `GET` | `/metrics` | None | Prometheus text exposition (`prometheus/client_golang`, rate-limit exempt). |
| `GET` | `/api/metrics` | None | Sliding-window performance metrics and `0–100` scores for all backends (`200`: `{"metrics":[...],"timestamp":"..."}`). |
| `GET` | `/api/metrics/{id}` | None | Sliding-window metrics and score for a single backend (`200` or `404`). |

---

## 3. Administrative Routing & Backend Endpoints (Admin JWT)

| Method | Path | Auth | Request / Response |
|---|---|---|---|
| `GET` | `/api/admin/algorithm` | Admin JWT | Returns current load-balancing algorithm (`200`). |
| `PUT` | `/api/admin/algorithm` | Admin JWT | Body: `{"algorithm":"round-robin\|weighted-round-robin\|least-connections\|ip-hash\|consistent-hash"}` (`200` or `400`). |
| `GET` | `/api/admin/backends` | Admin JWT | Lists all backend snapshots (`200`). |
| `PUT` | `/api/admin/backends/{id}/weight` | Admin JWT | Body: `{"weight": <int >= 0>}`. Updates backend weight (`200`, `400`, or `404`). |
| `POST` | `/api/admin/backends/{id}/drain` | Admin JWT | Optional body: `{"timeoutSec": <int>}`. Transitions backend to `draining` (`200` or `404`). |
| `POST` | `/api/admin/backends/{id}/undrain` | Admin JWT | Cancels active drain and restores routing eligibility (`200` or `404`). |
| `POST` | `/api/health/backends/{id}/override` | Admin JWT | Body: `{"state":"healthy\|degraded\|unhealthy"}` (or `healthy` bool). Overrides `HealthState` (`200`, `400`, or `404`). |
| `POST` | `/api/health/{id}/override` | Admin JWT | Alias for `POST /api/health/backends/{id}/override`. |

---

## 4. Resilience / Circuit Breaker Endpoints (Admin JWT)

| Method | Path | Auth | Request / Response |
|---|---|---|---|
| `GET` | `/api/resilience` | Admin JWT | Returns all per-backend circuit breaker states (`200`). |
| `GET` | `/api/resilience/circuit-breakers` | Admin JWT | Alias for `GET /api/resilience` (`200`). |
| `GET` | `/api/resilience/circuit-breakers/{id}` | Admin JWT | Single backend circuit breaker state (`200` or `404`). |
| `POST` | `/api/resilience/circuit-breakers/reset` | Admin JWT | Body: `{"backendId":"<id>"}`. Resets breaker to `CLOSED` (`200`, `400`, or `404`). |
| `POST` | `/api/resilience/circuit-breakers/reset-all` | Admin JWT | Resets all circuit breakers to `CLOSED` (`200`). |

---

## 5. Security, Rate Limit & Anomaly Endpoints (Admin JWT)

| Method | Path | Auth | Request / Response |
|---|---|---|---|
| `GET` | `/api/security/events` | Admin JWT | Returns recent security events from bounded audit ring (`200`). |
| `DELETE` | `/api/security/events` | Admin JWT | Clears the security audit ring (`200`). |
| `GET` | `/api/security/stats` | Admin JWT | Returns security subsystem status and audit counts (`200`). |
| `GET` | `/api/security/blocklist` | Admin JWT | Lists blocked IPs/CIDRs with expiration (`200`). |
| `POST` | `/api/security/blocklist` | Admin JWT | Body: `{"ip":"<ip-or-cidr>","reason":"...","ttlSeconds":<int>}`. Blocks IP/CIDR (`200` or `400`). |
| `DELETE` | `/api/security/blocklist/{ip...}` | Admin JWT | Unblocks an IP or CIDR (`200` or `404`). |
| `GET` | `/api/security/ratelimit` | Admin JWT | Returns rate-limiter mode (`redis` / `memory-fallback`), config, and tracked IP count (`200`). |
| `DELETE` | `/api/security/ratelimit/penalties/{ip...}` | Admin JWT | Removes active rate-limit penalty for an IP (`200` or `404`). |
| `GET` | `/api/security/anomalies` | Admin JWT | Returns anomaly detector config, flagged anomalies, and EWMA baselines (`200`). |
| `POST` | `/api/security/anomalies/config` | Admin JWT | Body: `{"autoEnforce":<bool>,"zThreshold":<float>}`. Updates anomaly config (`200` or `400`). |
| `DELETE` | `/api/security/anomalies` | Admin JWT | Clears recorded anomaly events (`200`). |

---

## 6. Cache Management Endpoints (Admin JWT)

| Method | Path | Auth | Request / Response |
|---|---|---|---|
| `GET` | `/api/cache/stats` | Admin JWT | Returns cache hits, misses, bypasses, evictions, errors, hit ratio, mode, and latency averages (`200`). |
| `DELETE` | `/api/cache` | Admin JWT | Flushes all cache keys (`200` or `503` if cache disabled). |
| `DELETE` | `/api/cache/invalidate?pattern=<glob>` | Admin JWT | Invalidates matching keys and all their `Vary` variants (`200`, `400` if `pattern` missing, `503` if disabled). |

---

## 7. Analytics Endpoints (Admin JWT)

| Method | Path | Auth | Purpose & Response |
|---|---|---|---|
| `GET` | `/api/analytics/realtime` | Admin JWT | 5-minute realtime summary (`throughputRps`, `averageLatencyMs`, `successRate`, `cacheHitRatio`, `totalRequests`), including the current minute (`200`). |
| `GET` | `/api/analytics/historical` | Admin JWT | Last 60 minutes of 1-minute `analytics_aggregates` rollup buckets (`isComplete` indicates whether the minute has closed) (`200`). |
| `GET` | `/api/analytics/backends` | Admin JWT | Last 30 minutes of per-backend request count, average latency, error count, and cache hit count (`200`). |

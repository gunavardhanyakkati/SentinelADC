# SentinelADC — Layer-7 Application Delivery Controller & Reverse Proxy (Go)

**SentinelADC** is a custom Layer-7 Application Delivery Controller (ADC), load balancer, and reverse proxy written in Go (`go1.27.4`). Originally prototyped in Node.js (preserved in `src/` as historical reference and for behavioral parity tests), the gateway has been migrated across 10 controlled stages (plus Stage 10.1–10.2 hardening) to Go for native concurrency, bounded memory, true response streaming, and predictable operational lifecycle management.

---

## Key Capabilities

- **L7 Load Balancing**: Five runtime-switchable strategies — `round-robin`, `weighted-round-robin` (LVS GCD), `least-connections`, `ip-hash` (signed 32-bit parity), and `consistent-hash` (MD5 ring, 40 virtual nodes per weight, atomic snapshot).
- **Reverse Proxy, Streaming & Idempotency-Aware Retries**: Shared `*http.Transport` connection pool (`MaxIdleConns: 1000`, `MaxIdleConnsPerHost: 256`), RFC hop-by-hop stripping, trusted-proxy forwarding header validation, bounded idempotent retries (`GET`/`HEAD`/`OPTIONS`, up to 2 retries with exponential backoff + full jitter and failed-backend exclusion), distributed `Idempotency-Key` deduplication & replay (`internal/idempotency/` with Redis Lua + fencing tokens, supporting safe retries of opted-in non-idempotent routes/backends), incremental `io.Copy` + `Flush()` streaming, and HTTP trailer propagation.
- **Health, Resilience & Draining**: Active HTTP health prober (20-sample sliding window), per-backend `CLOSED` / `OPEN` / `HALF_OPEN` circuit breakers, and epoch-guarded graceful connection draining (`AdminState`, `DrainState`, `HealthState`, `CircuitState` owned independently).
- **Security Pipeline, CORS & Headers**: Configurable CORS preflight/origin enforcement and security response headers (`nosniff`, `X-Frame-Options`, `Referrer-Policy`, CSP, `Permissions-Policy`, TLS-gated HSTS), IP/CIDR blocklist with TTL, host/scanner header validation, signature-based WAF (SQLi/XSS with bounded body & gzip inspection), HS256 JWT authentication, and admin role enforcement.
- **Distributed Rate Limiting & Anomaly Detection**: Exact-rational token bucket (Redis atomic Lua script with 32-shard in-memory fallback) and EWMA/Z-score statistical anomaly detector.
- **HTTP Response Caching**: Redis-backed shared cache with bounded in-memory LRU fallback, `Vary` variant verification, `Cache-Control` / `Expires` / `Set-Cookie` / `HEAD` semantics, `singleflight` stampede protection, and bounded streaming capture.
- **Observability & Analytics**: Dedicated Prometheus `/metrics` registry (`prometheus/client_golang`), sliding-window backend performance scoring (`/api/metrics`), and bounded non-blocking MongoDB analytics with 1-minute idempotent rollups (`/api/analytics/*`).
- **TLS & Graceful Shutdown**: Dual HTTP/HTTPS listeners (TLS 1.2+ minimum), host-allowlisted HTTP→HTTPS redirection, and single-budget deadline-aware graceful shutdown (`ServerRunner.Shutdown` + `App.CloseWithContext` + subsystem `StopWithContext`).

---

## High-Level Architecture

```mermaid
flowchart LR
  C["Client (HTTP :3000 / HTTPS :8443)"] --> R["TLS Redirect (Optional)"]
  R --> MW["Observability & Metrics"]
  MW --> SEC["Blocklist -> Headers -> RateLimit -> Anomaly -> WAF"]
  SEC -->|"/metrics"| PROM["Prometheus Exporter"]
  SEC -->|"/api/*"| API["Admin & Status APIs (JWT + Admin Role)"]
  SEC -->|"Proxy Traffic"| CACHE["Response Cache (Redis + Memory LRU + Singleflight)"]
  CACHE -->|"HIT"| C
  CACHE -->|"MISS / BYPASS"| LB["Routing Engine & Circuit Breakers"]
  LB --> PROXY["Reverse Proxy & TransportPool"]
  PROXY --> B1["Backend Pool (backend-1..N)"]
  MW -.->|"Non-blocking Queue"| AN["Analytics Worker -> MongoDB / Memory"]
```

For full request lifecycle details, middleware ordering, and shutdown dependency diagrams, see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/SUBSYSTEMS.md](docs/SUBSYSTEMS.md).

---

## Technology Stack

| Layer | Technology | Responsibility |
|---|---|---|
| Core Runtime | Go (`1.27.4`), `net/http` | HTTP/HTTPS servers, reverse proxy, concurrency, streaming |
| Distributed State | `github.com/redis/go-redis/v9` | Atomic Lua token-bucket rate limiting, shared HTTP cache |
| Analytics Persistence | `go.mongodb.org/mongo-driver` | Batched request logs, TTL retention, 1-minute rollup aggregates |
| Metrics | `github.com/prometheus/client_golang` | Dedicated Prometheus registry & `/metrics` exposition |
| Logging | `log/slog` | Structured JSON/text logging with request ID correlation |
| Containerization | Docker (`Dockerfile.adc`, `docker-compose.go.yml`) | Multi-stage non-root Alpine image + Redis/Mongo/backends stack |
| Legacy Reference | Node.js 20+ (`src/`, `tests/`) | Original prototype preserved for behavioral parity tests |

---

## Project Structure

```text
cmd/sentinel/          # Go entrypoint, server lifecycle, TLS redirect, integration & parity tests
internal/
  analytics/           # Bounded async queue, MongoDB + memory fallback, 1m rollup worker
  anomaly/             # EWMA & Z-score traffic anomaly detector
  backend/             # Thread-safe backend state, pool, and DrainManager
  cache/               # HTTP response cache, Vary, singleflight, memory LRU, Redis store
  config/              # Typed configuration loader (LoadWithLookup) & validation
  health/              # Sliding-window HealthStore and active HTTP Monitor
  metrics/             # Per-backend sliding-window scoring and Prometheus exporter
  observability/       # slog setup, panic recovery, response timer, request ID, trusted proxy
  proxy/               # Shared TransportPool, header trust policy, incremental streaming
  ratelimit/           # Sharded memory & Redis Lua token bucket
  resilience/          # Per-backend circuit breaker manager
  routing/             # 5 LB algorithms + consistent-hash ring
  security/            # IP blocklist, header validator, WAF, HS256 JWT, audit ring
docs/                  # Architecture, subsystems, API, configuration, deployment & benchmarks
src/ & tests/          # Original Node.js implementation & 24 parity tests
Dockerfile.adc         # Multi-stage non-root Go container build
docker-compose.go.yml  # Go gateway + 3 backends + Redis + MongoDB stack
```

---

## Quick Start (Local Development)

### Prerequisites
- Go `1.27.4` or compatible toolchain
- Optional: Redis 7+, MongoDB 7+, Node.js 18+ (for mock backends or legacy parity tests)

### Build and Run
```powershell
# Build binary
go build -o bin/sentinel.exe ./cmd/sentinel

# Run with Redis/MongoDB offline (uses bounded in-memory fallbacks)
$env:REDIS_HOST='offline'
$env:MONGO_URI='offline'
.\bin\sentinel.exe
```

Verify the gateway is running:
```powershell
curl http://localhost:3000/api/status/ping
```

See [docs/CONFIGURATION.md](docs/CONFIGURATION.md) for all environment variables and [docs/API.md](docs/API.md) for endpoint contracts.

---

## Docker Deployment

The Go stack uses [Dockerfile.adc](Dockerfile.adc) (`golang:1.27-alpine` builder → `alpine:3.20` non-root `UID 10001` runtime) and [docker-compose.go.yml](docker-compose.go.yml):

```powershell
# Validate Compose configuration
docker compose -f docker-compose.go.yml config --quiet

# Build and start gateway, 3 backends, Redis, and MongoDB
docker compose -f docker-compose.go.yml up --build
```

- **Exposed Ports**: `3000` (HTTP), `8443` (HTTPS when `TLS_ENABLED=true`)
- **TLS Mount**: `./certs:/app/certs:ro` (no certificates or `.env` files are baked into the image)
- **Legacy Node.js Docker**: `Dockerfile` and `docker-compose.yml` remain untouched for the Node.js implementation.

See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) for full operational and TLS setup instructions.

---

## Testing

```powershell
# Run all Go unit & integration tests (14 packages)
go test ./...

# Run static analysis
go vet ./...

# Run original Node.js regression suite (24 tests across 6 suites)
$env:REDIS_HOST='offline'
node --test --test-force-exit tests/anomalyDetector.test.js tests/circuitBreaker.test.js tests/connectionDrain.test.js tests/consistentHash.test.js tests/retry.test.js tests/tokenBucket.test.js
```

Optional live-service integration tests (skip automatically when services are unavailable):
- Redis rate limiter: `$env:REDIS_HOST='localhost'; go test -v -run TestRedisLua_Integration ./internal/ratelimit/...`
- Redis cache: `$env:REDIS_HOST='localhost'; go test -v -run TestRedisCache_Integration ./internal/cache/...`
- MongoDB analytics: `$env:MONGO_URI='mongodb://localhost:27017/sentinel-adc'; go test -v -run TestMongoAnalytics_Integration ./internal/analytics/...`

---

## Benchmarks

Go benchmarks cover routing ring lookups (`internal/routing`), proxy streaming & connection reuse (`internal/proxy`), cache hit/bypass (`internal/cache`), metrics/Prometheus scrape (`internal/metrics`), and end-to-end HTTP parity (`cmd/sentinel/benchmark_parity_test.go`).

```powershell
go test -bench=BenchmarkParity -benchmem -run=NONE ./cmd/sentinel/...
```

See [docs/BENCHMARK_COMPARISON.md](docs/BENCHMARK_COMPARISON.md) for measured numbers, sequential vs. parallel (`b.RunParallel`) distinctions, and methodology limitations.

---

## Known Limitations

- **WebSocket / HTTP Upgrade**: Explicitly unsupported; `Upgrade` headers are stripped as hop-by-hop.
- **WAF**: Signature-based regex inspection (SQLi/XSS) with bounded body/gzip inspection (`WAF_MAX_BODY_BYTES`, default 64 KB); payloads beyond the inspection limit may pass.
- **Process-Local Fallbacks & State**: When Redis or MongoDB is offline, rate-limit, cache, and analytics fallbacks are instance-local (not distributed or durable). IP blocklist, audit ring, and JWT revocation (not implemented) are also process-local.
- **HTTP Caching**: Conditional revalidation (`ETag` / `If-None-Match` / `304`) is not implemented; `Cache-Control: no-cache` responses are neither stored nor served.
- **Verification Environment Caveats**: On the Windows 32-bit MinGW GCC development environment, `go test -race` fails due to MinGW DLL relocation; live Redis/MongoDB integration tests and `docker build` require running external services/daemon.

---

## Documentation Index

- [Architecture & Request Lifecycle](docs/ARCHITECTURE.md)
- [Subsystem Deep-Dives](docs/SUBSYSTEMS.md)
- [Traffic Flow Diagrams](docs/FLOW_DIAGRAMS.md)
- [REST & Prometheus API Reference](docs/API.md)
- [Configuration Reference](docs/CONFIGURATION.md)
- [Deployment & Operations](docs/DEPLOYMENT.md)
- [Benchmarks & Methodology](docs/BENCHMARK_COMPARISON.md)

# SentinelADC Deployment & Operations Guide (Go)

This guide covers building, running, and operating the **Go** implementation of SentinelADC.

> **Legacy Node.js Files**: The original Node.js deployment files ([Dockerfile](../Dockerfile) and [docker-compose.yml](../docker-compose.yml)) are retained untouched for historical migration reference. Use [Dockerfile.adc](../Dockerfile.adc) and [docker-compose.go.yml](../docker-compose.go.yml) for the Go gateway.

---

## 1. Local Development (Without Docker)

### Build the Binary
```powershell
go build -o bin/sentinel.exe ./cmd/sentinel
```

### Run Standalone (Redis & MongoDB Offline)
```powershell
$env:REDIS_HOST='offline'
$env:MONGO_URI='offline'
$env:BACKENDS='http://localhost:4001,http://localhost:4002'
.\bin\sentinel.exe
```

When `REDIS_HOST=offline` and `MONGO_URI=offline`, SentinelADC operates with bounded instance-local memory fallbacks for rate limiting, caching, and analytics.

### Production Environment Requirements
When `NODE_ENV=production`:
- `JWT_SECRET` **must** be explicitly set, at least `32` characters long, and not a known development/default secret.
- `ADMIN_USERNAME` and `ADMIN_PASSWORD` **must** be changed from the default `admin` / `sentinel` pair.
- Startup fails immediately if these checks fail.

---

## 2. Docker & Docker Compose (Go Stack)

### Image Details (`Dockerfile.adc`)
- **Builder**: `golang:1.27-alpine` (`CGO_ENABLED=0 GOOS=linux`) matching `go.mod` (`go 1.27.4`).
- **Runtime**: `alpine:3.20` with `ca-certificates`, `wget`, and non-root user `sentinel` (`UID 10001`).
- **Entrypoint**: `ENTRYPOINT ["/usr/local/bin/sentinel"]` (exec form so `SIGTERM`/`SIGINT` reach PID 1 directly).
- **Security**: No `.env` files, private keys, or secrets are baked into the image.
- **Exposed Ports**: `3000` (HTTP) and `8443` (HTTPS).
- **Healthcheck**: `wget --no-verbose --tries=1 --spider http://localhost:3000/api/status/ping`.

### Running with Docker Compose
```powershell
# Validate Compose file
docker compose -f docker-compose.go.yml config --quiet

# Start gateway, 3 backends, Redis, and MongoDB
docker compose -f docker-compose.go.yml up --build
```

`docker-compose.go.yml` provisions:
- `gateway` (built from `Dockerfile.adc`, mounts `./certs:/app/certs:ro`)
- `backend-1`, `backend-2`, `backend-3` (mock upstream servers on `:4001`)
- `redis` (`redis:7-alpine` with `redis-go-data` volume and `redis-cli ping` healthcheck)
- `mongo` (`mongo:7` with `mongo-go-data` volume and `mongosh` healthcheck)

---

## 3. TLS Certificate Provisioning

1. Place your PEM-encoded certificate and private key in `./certs/server.crt` and `./certs/server.key` (mounted read-only at `/app/certs` in Docker).
2. Enable TLS:
   - `TLS_ENABLED=true`
   - `TLS_PORT=8443`
   - `TLS_CERT_PATH=/app/certs/server.crt`
   - `TLS_KEY_PATH=/app/certs/server.key`
   - `TLS_REDIRECT=true` (optional HTTP→HTTPS redirect)
   - `TLS_ALLOWED_HOSTS=yourdomain.com,localhost` (required for redirect host allowlist)
3. Minimum TLS protocol is enforced at **TLS 1.2** (`tls.VersionTLS12`). Missing or invalid certificates abort startup before any listener binds.

---

## 4. Observability, Logs & Graceful Shutdown

- **Structured Logs**: Written to `stdout` via `log/slog` (`LOG_FORMAT=json` or `text`, `LOG_LEVEL=info`).
- **Prometheus Scrape**: `GET /metrics` (unauthenticated, rate-limit exempt). Restrict network access at the ingress/firewall layer in production.
- **Graceful Shutdown**: On `SIGINT` or `SIGTERM`, `ServerRunner.Shutdown(10s)` stops accepting new connections, drains active requests (`srv.Close()` on timeout), and calls `App.CloseWithContext(overallCtx)` to flush queued analytics events, stop `AnalyticsWorker`, `HealthMonitor`, and `AnomalyDetector` via `StopWithContext` bounded by the same overall deadline, close MongoDB/Redis clients, and close idle upstream sockets. If an arbitrary `OnAnomaly` callback or non-cancelable probe blocks past the deadline, `StopWithContext` returns `ctx.Err()` promptly and prevents restart.

---

## 5. Troubleshooting

| Symptom | Cause | Resolution |
|---|---|---|
| `FATAL: Configuration error: JWT_SECRET...` | `NODE_ENV=production` with missing/weak `JWT_SECRET` or default admin credentials | Set a `>=32`-char `JWT_SECRET` and custom `ADMIN_USERNAME`/`ADMIN_PASSWORD`. |
| `failed to load TLS certificate/key` | `TLS_ENABLED=true` with missing/unreadable cert or key | Verify `TLS_CERT_PATH` / `TLS_KEY_PATH` and volume mount permissions for UID `10001`. |
| `400 Untrusted Host header` on HTTP redirect | `Host` header not in `TLS_ALLOWED_HOSTS` | Add the expected hostname to `TLS_ALLOWED_HOSTS`. |
| `Redis unavailable` / `MongoDB unreachable` warnings | External service offline | Gateway fails open to bounded instance-local memory fallbacks and probes every 5s (Redis) / 10s (MongoDB). |

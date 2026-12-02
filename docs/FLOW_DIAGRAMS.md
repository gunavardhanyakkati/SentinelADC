# SentinelADC Traffic & Lifecycle Flow Diagrams (Go)

---

## 1. Request Pipeline & Security Ordering

```mermaid
flowchart LR
  REQ["HTTP/HTTPS Request"] --> REDIR["TLSRedirect (HTTP)"]
  REDIR --> OBS["PanicRecovery -> Timer -> ClientIP -> RequestID -> Logger"]
  OBS --> SECCORS["SecurityHeaders -> CORS"]
  SECCORS --> TEL["MetricsMiddleware -> AnalyticsCollector"]
  TEL --> SEC["IPBlocklist -> HeaderValidator -> RateLimiter -> AnomalyDetector -> WAF"]
  SEC -->|"GET /metrics"| PROM["Prometheus /metrics"]
  SEC -->|"/api/*"| API["Admin / Status / Health / Cache / Analytics APIs"]
  SEC -->|"Other Paths"| CACHE["Response Cache"]
```

---

## 2. Cache Hit, Miss & Singleflight Stampede Protection

```mermaid
sequenceDiagram
  participant C1 as Client 1 (Leader)
  participant C2 as Client 2 (Waiter)
  participant MW as cache.Middleware
  participant SF as singleflightGroup
  participant ST as Cache Store (Redis/LRU)
  participant PX as proxy.Handler + Backend

  C1->>MW: GET /catalog
  MW->>ST: Get(baseKey, Vary headers)
  ST-->>MW: Miss
  MW->>SF: acquire(baseKey) -> Leader
  C2->>MW: GET /catalog (concurrent)
  MW->>ST: Get(baseKey, Vary headers)
  ST-->>MW: Miss
  MW->>SF: acquire(baseKey) -> Waiter (select on done / ctx.Done)
  MW->>PX: Forward Leader Request
  PX-->>MW: 200 OK (streamed via captureResponseWriter)
  MW->>ST: Set(Entry, TTL)
  MW->>SF: finish(Entry)
  SF-->>C2: Wake up & serve X-Cache: HIT (if Vary matches)
  MW-->>C1: Stream X-Cache: MISS
```

---

## 3. Circuit Breaker & Health State Reconciliation

```mermaid
stateDiagram-v2
  [*] --> CLOSED
  CLOSED --> OPEN: "5 consecutive 5xx / transport errors"
  OPEN --> HALF_OPEN: "15s cooldown elapsed"
  HALF_OPEN --> CLOSED: "1 trial probe succeeds"
  HALF_OPEN --> OPEN: "Trial probe fails"
```

---

## 4. Coordinated Graceful Shutdown

```mermaid
sequenceDiagram
  participant SIG as SIGINT / SIGTERM
  participant SRV as HTTP & HTTPS Servers
  participant COL as AnalyticsCollector
  participant WRK as Workers & Monitors
  participant DB as MongoDB / Redis / TransportPool

  SIG->>SRV: Shutdown(10s overallCtx)
  Note over SRV: Stop new accepts, drain in-flight requests
  SRV-->>SIG: Drained (or srv.Close() on timeout)
  SIG->>COL: Stop(remaining) & flush batch
  COL-->>SIG: Flushed (unflushed counted as Dropped)
  SIG->>WRK: StopWithContext (AnalyticsWorker, HealthMonitor, AnomalyDetector)
  SIG->>DB: Close MongoDB, RateLimiter, CacheStore, TransportPool
```

---

## 5. Idempotency-Aware Retry & Deduplication Flow

```mermaid
sequenceDiagram
  participant C as Client
  participant GW as SentinelADC Proxy + Retry Engine
  participant RD as Redis Idempotency Store (Lua + Fencing)
  participant B1 as Backend A (Opted-In)
  participant B2 as Backend B (Opted-In)

  C->>GW: POST /v1/payments (Idempotency-Key: k1)
  GW->>RD: Acquire(scopedKey, fingerprint, owner, leaseTTL)
  alt Replay (COMPLETED)
    RD-->>GW: OutcomeReplay (status, filtered headers, body)
    GW-->>C: Stored response (X-Idempotency-Replay: true)
  else Conflict (different fingerprint)
    RD-->>GW: OutcomeConflict
    GW-->>C: 409 Conflict (idempotency_key_conflict)
  else Acquired (IN_PROGRESS, owner+version)
    GW->>B1: POST /v1/payments (Idempotency-Key: k1)
    B1--xGW: Ambiguous crash / 502 / 503 / 504
    GW->>GW: Release B1, exclude B1, backoff jitter
    GW->>B2: Retry POST /v1/payments (Idempotency-Key: k1)
    B2-->>GW: 201 Created (atomically deduplicated)
    GW->>RD: Complete(owner, version, 201, headers, body)
    GW-->>C: 201 Created
  end
```

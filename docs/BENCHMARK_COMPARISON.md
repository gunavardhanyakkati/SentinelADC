# SentinelADC Benchmarks & Methodology

This document summarizes the **Go** benchmarks implemented in the repository and distinguishes them from the **legacy Node.js** baselines.

> **Important**: No controlled side-by-side `autocannon` load test comparing the Go binary and Node.js server under identical live conditions has been executed in this repository yet. Therefore, no direct Go-vs-Node throughput multiplier is claimed here.

---

## 1. Go End-to-End Parity Benchmarks (`cmd/sentinel/benchmark_parity_test.go`)

- **Environment**: Windows `amd64`, `12th Gen Intel(R) Core(TM) i5-12500H` (`GOMAXPROCS=16`)
- **Topology**: `httptest.Server` 3-backend cluster, `81`-byte JSON payload, `REDIS_HOST=offline`, `MONGO_URI=offline`, `RateLimit` and `Anomaly` disabled.
- **Command**: `go test -bench=BenchmarkParity -benchmem -run=NONE ./cmd/sentinel/...`

### Sequential Single-Request Benchmarks (`b.N` loop, 1 goroutine)

| Benchmark | Mean Latency / Op | Memory / Op | Allocs / Op | What It Measures |
|---|---:|---:|---:|---|
| `BenchmarkParity_DirectBackendBaseline-16` | `135.5 µs` | `5,972 B` | `70` | Direct `http.Client` → single `httptest` backend baseline |
| `BenchmarkParity_ProxyReuse_Uncached-16` | `434.3 µs` | `60,195 B` | `272` | Full Go gateway pipeline → Round Robin → backend with keep-alive reuse |
| `BenchmarkParity_ProxyNoReuse_Uncached-16` | `2,016.1 µs` | `91,756 B` | `414` | Full Go gateway pipeline with `DisableKeepAlives: true` (~4.64× slower than reuse) |
| `BenchmarkParity_ProxyCacheHit-16` | `283.3 µs` | `11,883 B` | `149` | Full Go gateway pipeline returning `X-Cache: HIT` from `MemoryStore` |

### Parallel Throughput Benchmarks (`b.RunParallel`, 16 workers)

> **Note**: In Go `testing.B.RunParallel`, `ns/op` is **wall-clock time per operation amortized across 16 concurrent goroutines** (inverse aggregate throughput), **not** individual request latency or p50/p99 tail latency.

| Benchmark | Amortized Time / Op | Memory / Op | Allocs / Op |
|---|---:|---:|---:|
| `BenchmarkParity_ProxyParallel_LeastConnections-16` | `165.3 µs` | `62,996 B` | `274` |
| `BenchmarkParity_ProxyParallel_ConsistentHash-16` | `175.3 µs` | `61,681 B` | `286` |

---

## 2. Go Subsystem Microbenchmarks

Measured on the same `12th Gen Intel(R) Core(TM) i5-12500H` (`windows/amd64`):

- **Cache (`internal/cache/benchmark_test.go`)**:
  - `BenchmarkCacheHit-16`: `7,064 ns/op` (`2,172 B/op`, `29 allocs/op`)
  - `BenchmarkCacheBypassPost-16`: `1,574 ns/op` (`944 B/op`, `8 allocs/op`)
- **Metrics (`internal/metrics/benchmark_test.go`)**:
  - `BenchmarkMetricsMiddleware-16`: `1,514 ns/op` (`995 B/op`, `10 allocs/op`)
  - `BenchmarkPrometheusScrape-16`: `127,279 ns/op` (`75,910 B/op`, `490 allocs/op`)
- **Proxy (`internal/proxy/benchmark_test.go`)** (Stage 4):
  - Direct baseline `87.3 µs/op`, Proxy with reuse `208.9 µs/op`, Proxy without reuse `687.9 µs/op` (~3.29× speedup from keep-alive pooling).
- **Routing (`internal/routing/benchmark_test.go`)** (Stage 3):
  - Cached consistent-hash ring lookup ~`13–58 ns/op`; full selection ~`35 µs` at 100 backends and ~`455 µs` at 1,000 backends.

---

## 3. Legacy Node.js Baseline (Historical Reference)

The legacy Node.js `autocannon` results (30s, 100 concurrent connections across 3 Node.js mock backends) are preserved in [benchmarks/results/baseline.md](file:///c:/project/SentinelADC/SentinelADC/benchmarks/results/baseline.md) and [benchmarks/run.js](file:///c:/project/SentinelADC/SentinelADC/benchmarks/run.js). Because those runs used a different harness (`autocannon` + separate OS processes) and were not re-executed alongside the Go binary in this environment, they are kept strictly as historical Node.js reference data.

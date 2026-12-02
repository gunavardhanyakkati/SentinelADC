package metrics

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/backend"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/cache"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/observability"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/security"
	"github.com/prometheus/client_golang/prometheus"
)

// DefaultHTTPDurationBuckets defines histogram buckets (in seconds) for HTTP and backend latencies.
var DefaultHTTPDurationBuckets = []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0}

// Exporter holds the dedicated Prometheus registry and bounded-cardinality metrics
// for SentinelADC HTTP traffic, backend transactions, cache, security, and analytics.
type Exporter struct {
	Registry *prometheus.Registry

	httpRequestsTotal *prometheus.CounterVec
	httpDuration      *prometheus.HistogramVec

	backendRequestsTotal *prometheus.CounterVec
	backendLatency       *prometheus.HistogramVec
	backendErrorsTotal   *prometheus.CounterVec

	idempRequestsTotal            prometheus.Counter
	idempRecordsCreatedTotal      prometheus.Counter
	idempReplaysTotal             prometheus.Counter
	idempInProgressDuplicates     prometheus.Counter
	idempConflictsTotal           prometheus.Counter
	idempAcquisitionFailuresTotal prometheus.Counter
	idempRedisErrorsTotal         prometheus.Counter
	idempRetriesTotal             prometheus.Counter
	idempRetriesPreventedTotal    prometheus.Counter
	idempOversizedResponsesTotal  prometheus.Counter
}

// NewExporter initializes a dedicated Prometheus Registry and registers all SentinelADC metrics.
func NewExporter(
	pool *backend.Pool,
	store *Store,
	cacheStore cache.Store,
	auditLogger *security.AuditLogger,
	droppedAnalyticsFn func() int64,
) *Exporter {
	reg := prometheus.NewRegistry()

	e := &Exporter{
		Registry: reg,
		httpRequestsTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "sentinel_http_requests_total",
				Help: "Total HTTP requests processed by SentinelADC partitioned by method, status_class, and cache_status.",
			},
			[]string{"method", "status_class", "cache_status"},
		),
		httpDuration: prometheus.NewHistogramVec(
			prometheus.HistogramOpts{
				Name:    "sentinel_http_request_duration_seconds",
				Help:    "HTTP request duration in seconds partitioned by method and status_class.",
				Buckets: DefaultHTTPDurationBuckets,
			},
			[]string{"method", "status_class"},
		),
		backendRequestsTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "sentinel_backend_requests_total",
				Help: "Total upstream backend transactions partitioned by backend_id and status_class.",
			},
			[]string{"backend_id", "status_class"},
		),
		backendLatency: prometheus.NewHistogramVec(
			prometheus.HistogramOpts{
				Name:    "sentinel_backend_latency_seconds",
				Help:    "Upstream backend transaction latency in seconds partitioned by backend_id.",
				Buckets: DefaultHTTPDurationBuckets,
			},
			[]string{"backend_id"},
		),
		backendErrorsTotal: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "sentinel_backend_errors_total",
				Help: "Total upstream backend errors (5xx or transport failures) partitioned by backend_id.",
			},
			[]string{"backend_id"},
		),
		idempRequestsTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "sentinel_idempotency_requests_total",
			Help: "Total requests received carrying an Idempotency-Key.",
		}),
		idempRecordsCreatedTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "sentinel_idempotency_records_created_total",
			Help: "Total new idempotency ownership records created.",
		}),
		idempReplaysTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "sentinel_idempotency_replays_total",
			Help: "Total completed responses replayed from idempotency store.",
		}),
		idempInProgressDuplicates: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "sentinel_idempotency_in_progress_duplicates_total",
			Help: "Total duplicate requests encountering an in-progress idempotency operation.",
		}),
		idempConflictsTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "sentinel_idempotency_conflicts_total",
			Help: "Total idempotency fingerprint conflicts (409 Conflict).",
		}),
		idempAcquisitionFailuresTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "sentinel_idempotency_acquisition_failures_total",
			Help: "Total idempotency ownership acquisition failures.",
		}),
		idempRedisErrorsTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "sentinel_idempotency_redis_errors_total",
			Help: "Total Redis errors encountered by the idempotency store.",
		}),
		idempRetriesTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "sentinel_idempotency_retries_total",
			Help: "Total idempotency-aware upstream retry attempts executed.",
		}),
		idempRetriesPreventedTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "sentinel_idempotency_unsafe_retries_prevented_total",
			Help: "Total unsafe non-idempotent retries prevented.",
		}),
		idempOversizedResponsesTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "sentinel_idempotency_oversized_responses_total",
			Help: "Total responses exceeding the idempotency replay size cap.",
		}),
	}

	reg.MustRegister(
		e.httpRequestsTotal,
		e.httpDuration,
		e.backendRequestsTotal,
		e.backendLatency,
		e.backendErrorsTotal,
		e.idempRequestsTotal,
		e.idempRecordsCreatedTotal,
		e.idempReplaysTotal,
		e.idempInProgressDuplicates,
		e.idempConflictsTotal,
		e.idempAcquisitionFailuresTotal,
		e.idempRedisErrorsTotal,
		e.idempRetriesTotal,
		e.idempRetriesPreventedTotal,
		e.idempOversizedResponsesTotal,
		&liveStateCollector{
			pool:               pool,
			store:              store,
			cacheStore:         cacheStore,
			auditLogger:        auditLogger,
			droppedAnalyticsFn: droppedAnalyticsFn,
		},
	)

	return e
}

// RecordHTTPRequest records a single completed HTTP request.
// Method, status_class, and cache_status are strictly bounded to prevent cardinality explosion.
func (e *Exporter) RecordHTTPRequest(method string, statusCode int, cacheStatus string, duration time.Duration) {
	m := normalizeMethod(method)
	sc := statusClass(statusCode)
	cs := normalizeCacheStatus(cacheStatus)

	e.httpRequestsTotal.WithLabelValues(m, sc, cs).Inc()
	e.httpDuration.WithLabelValues(m, sc).Observe(duration.Seconds())
}

// RecordBackendTransaction records a completed upstream backend transaction.
// Cache hits do NOT invoke this method.
func (e *Exporter) RecordBackendTransaction(backendID string, statusCode int, duration time.Duration, isError bool) {
	if backendID == "" {
		return
	}
	sc := statusClass(statusCode)
	if statusCode == 0 && isError {
		sc = "5xx"
	}

	e.backendRequestsTotal.WithLabelValues(backendID, sc).Inc()
	e.backendLatency.WithLabelValues(backendID).Observe(duration.Seconds())
	if isError {
		e.backendErrorsTotal.WithLabelValues(backendID).Inc()
	}
}

func (e *Exporter) IncIdempotencyRequest()             { e.idempRequestsTotal.Inc() }
func (e *Exporter) IncIdempotencyRecordCreated()       { e.idempRecordsCreatedTotal.Inc() }
func (e *Exporter) IncIdempotencyReplay()              { e.idempReplaysTotal.Inc() }
func (e *Exporter) IncIdempotencyInProgressDuplicate() { e.idempInProgressDuplicates.Inc() }
func (e *Exporter) IncIdempotencyConflict()            { e.idempConflictsTotal.Inc() }
func (e *Exporter) IncIdempotencyAcquisitionFailure()  { e.idempAcquisitionFailuresTotal.Inc() }
func (e *Exporter) IncIdempotencyRedisError()          { e.idempRedisErrorsTotal.Inc() }
func (e *Exporter) IncIdempotencyRetry()               { e.idempRetriesTotal.Inc() }
func (e *Exporter) IncIdempotencyRetryPrevented()      { e.idempRetriesPreventedTotal.Inc() }
func (e *Exporter) IncIdempotencyOversizedResponse()   { e.idempOversizedResponsesTotal.Inc() }

// Middleware instruments every HTTP request exactly once for Prometheus HTTP metrics
// without affecting proxy response streaming or error handling.
func (e *Exporter) Middleware() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			rw := observability.NewResponseWriterWrapper(w)
			next.ServeHTTP(rw, r)

			cacheStatus := rw.Header().Get(cache.HeaderCacheStatus)
			e.RecordHTTPRequest(r.Method, rw.StatusCode, cacheStatus, time.Since(start))
		})
	}
}

// liveStateCollector emits current gauges and subsystem counters on each Prometheus scrape
// directly from authoritative subsystem owners without duplicating state.
type liveStateCollector struct {
	pool               *backend.Pool
	store              *Store
	cacheStore         cache.Store
	auditLogger        *security.AuditLogger
	droppedAnalyticsFn func() int64
}

var (
	descBackendActiveConns = prometheus.NewDesc(
		"sentinel_backend_active_connections",
		"Current active connections per backend.",
		[]string{"backend_id"}, nil,
	)
	descBackendHealthState = prometheus.NewDesc(
		"sentinel_backend_health_state",
		"Current backend health state (0=healthy, 1=degraded, 2=unhealthy).",
		[]string{"backend_id"}, nil,
	)
	descBackendCircuitState = prometheus.NewDesc(
		"sentinel_backend_circuit_state",
		"Current backend circuit breaker state (0=closed, 1=open, 2=half_open).",
		[]string{"backend_id"}, nil,
	)
	descBackendScore = prometheus.NewDesc(
		"sentinel_backend_score",
		"Current sliding-window performance score (0-100) per backend.",
		[]string{"backend_id"}, nil,
	)
	descCacheRequests = prometheus.NewDesc(
		"sentinel_cache_requests_total",
		"Total cache lookups partitioned by result (hit, miss, bypass, error).",
		[]string{"result"}, nil,
	)
	descCacheEvictions = prometheus.NewDesc(
		"sentinel_cache_evictions_total",
		"Total cache entry evictions.",
		nil, nil,
	)
	descCacheEntries = prometheus.NewDesc(
		"sentinel_cache_entries",
		"Current number of entries in local cache store.",
		nil, nil,
	)
	descCacheMemoryBytes = prometheus.NewDesc(
		"sentinel_cache_memory_bytes",
		"Current estimated memory usage in bytes of local cache store.",
		nil, nil,
	)
	descSecurityRecentEvents = prometheus.NewDesc(
		"sentinel_security_recent_events",
		"Count of recent security events in the bounded audit ring partitioned by event type.",
		[]string{"type"}, nil,
	)
	descAnalyticsDropped = prometheus.NewDesc(
		"sentinel_analytics_dropped_events_total",
		"Total analytics events dropped due to bounded queue saturation or shutdown deadline.",
		nil, nil,
	)
)

func (c *liveStateCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- descBackendActiveConns
	ch <- descBackendHealthState
	ch <- descBackendCircuitState
	ch <- descBackendScore
	ch <- descCacheRequests
	ch <- descCacheEvictions
	ch <- descCacheEntries
	ch <- descCacheMemoryBytes
	ch <- descSecurityRecentEvents
	ch <- descAnalyticsDropped
}

func (c *liveStateCollector) Collect(ch chan<- prometheus.Metric) {
	if c.pool != nil {
		for _, snap := range c.pool.Snapshots() {
			ch <- prometheus.MustNewConstMetric(descBackendActiveConns, prometheus.GaugeValue, float64(snap.ActiveConnections), snap.ID)
			ch <- prometheus.MustNewConstMetric(descBackendHealthState, prometheus.GaugeValue, float64(snap.HealthState), snap.ID)
			ch <- prometheus.MustNewConstMetric(descBackendCircuitState, prometheus.GaugeValue, float64(snap.CircuitState), snap.ID)
		}
	}

	if c.store != nil {
		for _, bm := range c.store.GetAllMetrics() {
			ch <- prometheus.MustNewConstMetric(descBackendScore, prometheus.GaugeValue, float64(bm.Score), bm.ID)
		}
	}

	if c.cacheStore != nil {
		cs := c.cacheStore.Stats()
		ch <- prometheus.MustNewConstMetric(descCacheRequests, prometheus.CounterValue, float64(cs.Hits), "hit")
		ch <- prometheus.MustNewConstMetric(descCacheRequests, prometheus.CounterValue, float64(cs.Misses), "miss")
		ch <- prometheus.MustNewConstMetric(descCacheRequests, prometheus.CounterValue, float64(cs.Bypasses), "bypass")
		ch <- prometheus.MustNewConstMetric(descCacheRequests, prometheus.CounterValue, float64(cs.Errors), "error")
		ch <- prometheus.MustNewConstMetric(descCacheEvictions, prometheus.CounterValue, float64(cs.Evictions))
		ch <- prometheus.MustNewConstMetric(descCacheEntries, prometheus.GaugeValue, float64(cs.Entries))
		ch <- prometheus.MustNewConstMetric(descCacheMemoryBytes, prometheus.GaugeValue, float64(cs.MemoryBytes))
	}

	if c.auditLogger != nil {
		counts := map[string]int{
			security.EventIPBlocked:       0,
			security.EventHeaderInvalid:   0,
			security.EventScannerDetected: 0,
			security.EventWAFBlock:        0,
			security.EventUnauthorizedJWT: 0,
			security.EventForbiddenJWT:    0,
			security.EventRateLimit:       0,
			security.EventAnomalyDetected: 0,
		}
		for _, ev := range c.auditLogger.GetEvents() {
			if _, known := counts[ev.Type]; known {
				counts[ev.Type]++
			}
		}
		for typ, cnt := range counts {
			ch <- prometheus.MustNewConstMetric(descSecurityRecentEvents, prometheus.GaugeValue, float64(cnt), typ)
		}
	}

	if c.droppedAnalyticsFn != nil {
		ch <- prometheus.MustNewConstMetric(descAnalyticsDropped, prometheus.CounterValue, float64(c.droppedAnalyticsFn()))
	}
}

func normalizeMethod(m string) string {
	switch strings.ToUpper(m) {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch, http.MethodOptions:
		return strings.ToUpper(m)
	default:
		return "OTHER"
	}
}

func statusClass(code int) string {
	if code < 100 || code >= 600 {
		return "other"
	}
	return strconv.Itoa(code/100) + "xx"
}

func normalizeCacheStatus(cs string) string {
	switch strings.ToUpper(strings.TrimSpace(cs)) {
	case cache.CacheStatusHIT:
		return cache.CacheStatusHIT
	case cache.CacheStatusMISS:
		return cache.CacheStatusMISS
	case cache.CacheStatusBYPASS:
		return cache.CacheStatusBYPASS
	default:
		return "NONE"
	}
}

package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/backend"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/observability"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/resilience"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/routing"
)

// ProxyErrorResponse represents the JSON error contract matching Node.js handleProxyError.
type ProxyErrorResponse struct {
	Error struct {
		Message    string `json:"message"`
		StatusCode int    `json:"statusCode"`
		Backend    string `json:"backend,omitempty"`
	} `json:"error"`
	Timestamp string `json:"timestamp"`
}

// TransactionObserverFunc is invoked after an upstream backend transaction completes.
type TransactionObserverFunc func(backendID string, statusCode int, duration time.Duration, isError bool)

// Handler implements an L7 reverse proxy forwarding client traffic to backends
// selected dynamically by the routing engine.
type Handler struct {
	engine         *routing.Engine
	pool           *TransportPool
	logger         *slog.Logger
	config         Config
	trustedChecker *observability.TrustedProxyChecker
	resilience     *resilience.Manager
	onTransaction  TransactionObserverFunc
}

// NewHandler initializes a new reverse proxy Handler.
func NewHandler(engine *routing.Engine, pool *TransportPool, logger *slog.Logger, cfg Config, rm ...*resilience.Manager) *Handler {
	if logger == nil {
		logger = slog.Default()
	}

	var patterns []string
	if len(cfg.TrustedProxies) > 0 {
		patterns = cfg.TrustedProxies
	} else if cfg.TrustForwardingHeaders {
		patterns = []string{"*"}
	}
	checker, _ := observability.NewTrustedProxyChecker(patterns)

	var resManager *resilience.Manager
	if len(rm) > 0 {
		resManager = rm[0]
	}

	return &Handler{
		engine:         engine,
		pool:           pool,
		logger:         logger,
		config:         cfg,
		trustedChecker: checker,
		resilience:     resManager,
	}
}

// SetResilienceManager attaches a circuit breaker resilience manager to the handler.
func (h *Handler) SetResilienceManager(rm *resilience.Manager) {
	h.resilience = rm
}

// SetTransactionObserver attaches a lightweight callback invoked after each upstream backend transaction.
func (h *Handler) SetTransactionObserver(fn TransactionObserverFunc) {
	h.onTransaction = fn
}

func (h *Handler) notifyTransaction(backendID string, statusCode int, duration time.Duration, isError bool) {
	if h.onTransaction == nil {
		return
	}
	defer func() {
		_ = recover()
	}()
	h.onTransaction(backendID, statusCode, duration, isError)
}

// ServeHTTP handles the complete lifecycle of a proxied HTTP transaction:
// 1. Backend selection & acquisition via routing.Engine
// 2. Request header rewriting and forwarding
// 3. Upstream RoundTrip execution
// 4. Response header decoraton and true incremental streaming
// 5. Guaranteed connection release upon request completion or termination
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// 0. Transition any expired circuit breakers from OPEN to HALF_OPEN
	if h.resilience != nil {
		h.resilience.CheckAllCooldowns()
	}

	// 1. Select and acquire backend
	result, err := h.engine.SelectAndAcquire(r)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "No healthy backend available for routing",
			slog.Any("error", err),
			slog.String("path", r.URL.Path),
		)
		h.writeErrorResponse(w, r, http.StatusBadGateway, "Bad Gateway — upstream server unavailable", "")
		return
	}
	// Connection accounting: release acquired backend exactly once when request finishes
	defer result.Release()

	// 2. Construct outbound upstream request
	targetURL := result.Backend.ParsedURL()
	outURL := *r.URL
	outURL.Scheme = targetURL.Scheme
	outURL.Host = targetURL.Host
	if targetURL.Path != "" && targetURL.Path != "/" {
		outURL.Path = singleJoiningSlash(targetURL.Path, r.URL.Path)
		if r.URL.RawPath != "" {
			outURL.RawPath = singleJoiningSlash(targetURL.Path, r.URL.RawPath)
		}
	}

	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, outURL.String(), r.Body)
	if err != nil {
		h.logger.ErrorContext(r.Context(), "Failed to create upstream request",
			slog.Any("error", err),
			slog.String("backend", result.Backend.ID()),
		)
		h.writeErrorResponse(w, r, http.StatusInternalServerError, "Internal Server Error", result.Backend.ID())
		return
	}
	outReq.ContentLength = r.ContentLength

	// Header rewriting
	copyHeaderPreservingExclusions(outReq.Header, r.Header)
	applyProxyRequestHeaders(outReq, r, targetURL.Host, h.trustedChecker)
	if r.Close {
		outReq.Close = true
	}
	if len(r.Trailer) > 0 {
		outReq.Trailer = r.Trailer.Clone()
	}

	h.logger.DebugContext(r.Context(), "Proxying request",
		slog.String("method", outReq.Method),
		slog.String("path", r.URL.Path),
		slog.String("backend", result.Backend.ID()),
		slog.String("target", targetURL.String()),
		slog.String("algorithm", result.Algorithm),
	)

	// 3. Execute upstream HTTP transaction via shared connection pool
	txStart := time.Now()
	resp, err := h.pool.RoundTrip(outReq)
	if err != nil {
		// Client aborted request (e.g. closed browser tab or disconnected)
		if errors.Is(err, context.Canceled) || r.Context().Err() != nil {
			h.logger.DebugContext(r.Context(), "Client canceled request during upstream RoundTrip",
				slog.String("backend", result.Backend.ID()),
			)
			if result.Backend.CircuitState() == backend.CircuitHalfOpen {
				_ = result.Backend.CancelProbe()
			}
			return
		}

		// Record upstream failure on circuit breaker
		if h.resilience != nil {
			h.resilience.RecordFailure(result.Backend.ID(), err.Error())
		} else if result.Backend.CircuitState() == backend.CircuitHalfOpen {
			_ = result.Backend.ReportProbeResult(false)
		}

		// Timeout handling
		var netErr net.Error
		if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) {
			h.notifyTransaction(result.Backend.ID(), http.StatusGatewayTimeout, time.Since(txStart), true)
			h.logger.WarnContext(r.Context(), "Upstream request timed out",
				slog.String("backend", result.Backend.ID()),
				slog.Any("error", err),
			)
			h.writeErrorResponse(w, r, http.StatusGatewayTimeout, "Gateway Timeout — upstream backend timed out", result.Backend.ID())
			return
		}

		h.notifyTransaction(result.Backend.ID(), http.StatusBadGateway, time.Since(txStart), true)
		// Upstream transport error (connection refused, DNS error, broken socket)
		h.logger.ErrorContext(r.Context(), "Proxy upstream error",
			slog.String("backend", result.Backend.ID()),
			slog.Any("error", err),
		)
		h.writeErrorResponse(w, r, http.StatusBadGateway, "Bad Gateway — upstream server unavailable", result.Backend.ID())
		return
	}
	defer resp.Body.Close()

	// 4. Classify response outcome for circuit breaker
	if resp.StatusCode >= 500 {
		if h.resilience != nil {
			h.resilience.RecordFailure(result.Backend.ID(), fmt.Sprintf("HTTP %d", resp.StatusCode))
		} else if result.Backend.CircuitState() == backend.CircuitHalfOpen {
			_ = result.Backend.ReportProbeResult(false)
		}
	} else if resp.StatusCode < 400 {
		if h.resilience != nil {
			h.resilience.RecordSuccess(result.Backend.ID())
		} else if result.Backend.CircuitState() == backend.CircuitHalfOpen {
			_ = result.Backend.ReportProbeResult(true)
		}
	} else {
		// 4xx status codes are neutral (client errors, not upstream faults)
		if result.Backend.CircuitState() == backend.CircuitHalfOpen {
			_ = result.Backend.CancelProbe()
		}
	}

	// 4. Apply response headers and status
	applyProxyResponseHeaders(w, resp.Header, result.Backend.ID(), result.Algorithm, result.Reason)

	// Announce trailers if upstream advertised them
	trailerKeys := make(map[string]struct{})
	for _, tr := range resp.Header.Values("Trailer") {
		for _, key := range strings.Split(tr, ",") {
			key = strings.TrimSpace(key)
			if key != "" {
				trailerKeys[key] = struct{}{}
			}
		}
	}
	for trailerKey := range resp.Trailer {
		trailerKeys[trailerKey] = struct{}{}
	}
	for k := range trailerKeys {
		w.Header().Add("Trailer", k)
	}

	w.WriteHeader(resp.StatusCode)

	// 5. True incremental streaming downstream (Zero complete body buffering)
	sw := newStreamingWriter(w)
	_, copyErr := io.Copy(sw, resp.Body)
	if copyErr != nil {
		// Notify any response-capturing wrapper (e.g. cache) that the upstream stream was incomplete.
		if aborter, ok := w.(interface{ AbortCapture() }); ok {
			aborter.AbortCapture()
		}
		// Response headers already committed. Cannot send second JSON error. Log warning.
		h.logger.WarnContext(r.Context(), "Response streaming interrupted",
			slog.String("backend", result.Backend.ID()),
			slog.Any("error", copyErr),
		)
	}

	h.notifyTransaction(result.Backend.ID(), resp.StatusCode, time.Since(txStart), resp.StatusCode >= 500 || copyErr != nil)

	// Copy trailers after upstream body EOF is reached
	for k, vv := range resp.Trailer {
		for _, v := range vv {
			w.Header().Add(http.TrailerPrefix+k, v)
		}
	}
	for k, vv := range resp.Trailer {
		for _, v := range vv {
			w.Header().Add(http.TrailerPrefix+k, v)
		}
	}
}

// writeErrorResponse writes a standard JSON error envelope if headers have not yet been committed.
func (h *Handler) writeErrorResponse(w http.ResponseWriter, r *http.Request, statusCode int, message, backendID string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)

	var resp ProxyErrorResponse
	resp.Error.Message = message
	resp.Error.StatusCode = statusCode
	resp.Error.Backend = backendID
	resp.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)

	_ = json.NewEncoder(w).Encode(resp)
}

// streamingWriter wraps http.ResponseWriter to flush each written chunk immediately,
// supporting SSE, chunked transfer encoding, and low-latency incremental delivery.
type streamingWriter struct {
	w  http.ResponseWriter
	rc *http.ResponseController
}

func newStreamingWriter(w http.ResponseWriter) *streamingWriter {
	return &streamingWriter{
		w:  w,
		rc: http.NewResponseController(w),
	}
}

func (sw *streamingWriter) Write(p []byte) (int, error) {
	n, err := sw.w.Write(p)
	if n > 0 {
		_ = sw.rc.Flush()
	}
	return n, err
}

func (sw *streamingWriter) Flush() {
	_ = sw.rc.Flush()
}

func (sw *streamingWriter) Unwrap() http.ResponseWriter {
	return sw.w
}

// singleJoiningSlash safely joins URL path segments according to RFC 3986.
func singleJoiningSlash(a, b string) string {
	aslash := strings.HasSuffix(a, "/")
	bslash := strings.HasPrefix(b, "/")
	switch {
	case aslash && bslash:
		return a + b[1:]
	case !aslash && !bslash:
		return a + "/" + b
	}
	return a + b
}

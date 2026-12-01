package observability

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"runtime/debug"
	"strings"
	"time"
)

// ResponseWriterWrapper intercepts and records response status code and bytes written.
type ResponseWriterWrapper struct {
	http.ResponseWriter
	StatusCode   int
	BytesWritten int64
	WroteHeader  bool
}

// NewResponseWriterWrapper wraps an existing http.ResponseWriter.
func NewResponseWriterWrapper(w http.ResponseWriter) *ResponseWriterWrapper {
	return &ResponseWriterWrapper{
		ResponseWriter: w,
		StatusCode:     http.StatusOK, // Default status code if WriteHeader is not explicitly called
	}
}

// WriteHeader records status code and forwards to underlying writer.
func (rw *ResponseWriterWrapper) WriteHeader(statusCode int) {
	if !rw.WroteHeader {
		rw.StatusCode = statusCode
		rw.WroteHeader = true
		rw.ResponseWriter.WriteHeader(statusCode)
	}
}

// Write intercepts bytes written and forwards to underlying writer.
func (rw *ResponseWriterWrapper) Write(b []byte) (int, error) {
	if !rw.WroteHeader {
		rw.WriteHeader(http.StatusOK)
	}
	n, err := rw.ResponseWriter.Write(b)
	rw.BytesWritten += int64(n)
	return n, err
}

// Unwrap supports http.ResponseController unwrapping.
func (rw *ResponseWriterWrapper) Unwrap() http.ResponseWriter {
	return rw.ResponseWriter
}

// Flush supports http.Flusher streaming. If headers have not been sent,
// it commits status 200 OK before flushing.
func (rw *ResponseWriterWrapper) Flush() {
	if !rw.WroteHeader {
		rw.WriteHeader(http.StatusOK)
	}
	if flusher, ok := rw.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

// GenerateUUIDv4 generates a cryptographically random RFC 4122 v4 UUID string.
func GenerateUUIDv4() string {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		// Fallback to timestamp-based hex in extremely unlikely entropy failure
		return fmt.Sprintf("fallback-%x", time.Now().UnixNano())
	}

	buf[6] = (buf[6] & 0x0f) | 0x40 // Version 4
	buf[8] = (buf[8] & 0x3f) | 0x80 // Variant 10

	var dst [36]byte
	hex.Encode(dst[0:8], buf[0:4])
	dst[8] = '-'
	hex.Encode(dst[9:13], buf[4:6])
	dst[13] = '-'
	hex.Encode(dst[14:18], buf[6:8])
	dst[18] = '-'
	hex.Encode(dst[19:23], buf[8:10])
	dst[23] = '-'
	hex.Encode(dst[24:36], buf[10:16])

	return string(dst[:])
}

// isValidRequestID checks if incoming client ID matches safe format (alphanumeric, dashes, underscores, max 128 chars).
func isValidRequestID(id string) bool {
	if len(id) == 0 || len(id) > 128 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			continue
		}
		return false
	}
	return true
}

// RequestIDMiddleware extracts incoming correlation/request ID or generates a fresh UUIDv4,
// stores it in the request context, and writes both X-Request-ID and X-Correlation-ID headers.
func RequestIDMiddleware() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Check incoming headers according to documented SentinelADC policy
			reqID := r.Header.Get(HeaderCorrelationID)
			if reqID == "" {
				reqID = r.Header.Get(HeaderRequestID)
			}
			if reqID == "" {
				reqID = r.Header.Get("x-request-id")
			}

			// Validate incoming ID to prevent header injection; generate UUIDv4 if missing or invalid
			if !isValidRequestID(reqID) {
				reqID = GenerateUUIDv4()
			}

			// Bind to context
			ctx := WithRequestID(r.Context(), reqID)
			r = r.WithContext(ctx)

			// Set response headers
			w.Header().Set(HeaderRequestID, reqID)
			w.Header().Set(HeaderCorrelationID, reqID)

			next.ServeHTTP(w, r)
		})
	}
}

// ResponseTimerMiddleware records total pipeline duration and sets X-Response-Time header before headers are written.
func ResponseTimerMiddleware() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			r = r.WithContext(WithStartTime(r.Context(), start))

			tw := &timerResponseWriter{
				ResponseWriter: w,
				start:          start,
				statusCode:     http.StatusOK,
			}

			next.ServeHTTP(tw, r)

			// In case WriteHeader / Write was never called by downstream (e.g. empty 200 response)
			if !tw.wroteHeader {
				durationMs := float64(time.Since(start).Nanoseconds()) / 1e6
				tw.Header().Set(HeaderResponseTime, fmt.Sprintf("%.2fms", durationMs))
			}
		})
	}
}

type timerResponseWriter struct {
	http.ResponseWriter
	start       time.Time
	statusCode  int
	wroteHeader bool
}

func (tr *timerResponseWriter) WriteHeader(statusCode int) {
	if !tr.wroteHeader {
		durationMs := float64(time.Since(tr.start).Nanoseconds()) / 1e6
		tr.ResponseWriter.Header().Set(HeaderResponseTime, fmt.Sprintf("%.2fms", durationMs))
		tr.wroteHeader = true
		tr.statusCode = statusCode
		tr.ResponseWriter.WriteHeader(statusCode)
	}
}

func (tr *timerResponseWriter) Write(b []byte) (int, error) {
	if !tr.wroteHeader {
		tr.WriteHeader(http.StatusOK)
	}
	return tr.ResponseWriter.Write(b)
}

func (tr *timerResponseWriter) Unwrap() http.ResponseWriter {
	return tr.ResponseWriter
}

func (tr *timerResponseWriter) Flush() {
	if !tr.wroteHeader {
		tr.WriteHeader(http.StatusOK)
	}
	if flusher, ok := tr.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

// RequestLoggerMiddleware logs structured access lines for every completed HTTP transaction.
func RequestLoggerMiddleware(logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			rw := NewResponseWriterWrapper(w)

			next.ServeHTTP(rw, r)

			duration := time.Since(start)
			durationMs := float64(duration.Nanoseconds()) / 1e6

			// Do not log sensitive headers like Authorization or Cookie
			clientIP := ClientIP(r)
			reqID := RequestIDFromContext(r.Context())

			logger.InfoContext(r.Context(), "HTTP request completed",
				slog.String("module", "http"),
				slog.String("method", r.Method),
				slog.String("path", r.URL.Path),
				slog.String("rawQuery", sanitizeQuery(r.URL.RawQuery)),
				slog.Int("status", rw.StatusCode),
				slog.Float64("durationMs", durationMs),
				slog.Int64("bytes", rw.BytesWritten),
				slog.String("clientIp", clientIP),
				slog.String("requestId", reqID),
			)
		})
	}
}

// sanitizeQuery masks query values that might contain sensitive parameters like tokens/passwords
func sanitizeQuery(rawQuery string) string {
	if rawQuery == "" {
		return ""
	}
	parts := strings.Split(rawQuery, "&")
	for i, part := range parts {
		kv := strings.SplitN(part, "=", 2)
		key := strings.ToLower(kv[0])
		if len(kv) == 2 && (strings.Contains(key, "token") || strings.Contains(key, "secret") || strings.Contains(key, "key") || strings.Contains(key, "pass")) {
			parts[i] = kv[0] + "=[REDACTED]"
		}
	}
	return strings.Join(parts, "&")
}

// ErrorResponse defines the standard error envelope matching SentinelADC's errorHandler.js
type ErrorResponse struct {
	Error struct {
		Message    string `json:"message"`
		StatusCode int    `json:"statusCode"`
		RequestID  string `json:"requestId"`
	} `json:"error"`
	Timestamp string `json:"timestamp"`
}

// PanicRecoveryMiddleware catches panics, logs stack traces, and returns a safe HTTP 500 JSON response.
func PanicRecoveryMiddleware(logger *slog.Logger, isDev bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				if rec := recover(); rec != nil {
					reqID := RequestIDFromContext(r.Context())
					stack := string(debug.Stack())

					logger.ErrorContext(r.Context(), "Unhandled panic recovered",
						slog.Any("error", rec),
						slog.String("requestId", reqID),
						slog.String("method", r.Method),
						slog.String("path", r.URL.Path),
						slog.String("stack", stack),
					)

					var resp ErrorResponse
					resp.Error.Message = "Internal Server Error"
					resp.Error.StatusCode = http.StatusInternalServerError
					resp.Error.RequestID = reqID
					resp.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)

					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusInternalServerError)
					_ = json.NewEncoder(w).Encode(resp)
				}
			}()

			next.ServeHTTP(w, r)
		})
	}
}

// MiddlewareChain composes multiple middlewares into a single handler wrapper.
// Middlewares are executed in the order passed: Chain(m1, m2, m3)(h) executes m1 -> m2 -> m3 -> h.
func MiddlewareChain(middlewares ...func(http.Handler) http.Handler) func(http.Handler) http.Handler {
	return func(final http.Handler) http.Handler {
		for i := len(middlewares) - 1; i >= 0; i-- {
			final = middlewares[i](final)
		}
		return final
	}
}

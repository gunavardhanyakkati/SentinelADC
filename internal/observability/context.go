package observability

import (
	"context"
	"net"
	"net/http"
	"strings"
	"time"
)

type contextKey struct {
	name string
}

var (
	requestIDKey = &contextKey{name: "requestID"}
	startTimeKey = &contextKey{name: "startTime"}
)

// Header names matching Node.js SentinelADC constants
const (
	HeaderRequestID     = "X-Request-ID"
	HeaderCorrelationID = "X-Correlation-ID"
	HeaderResponseTime  = "X-Response-Time"
)

// WithRequestID returns a new context containing the request/correlation ID.
func WithRequestID(ctx context.Context, requestID string) context.Context {
	return context.WithValue(ctx, requestIDKey, requestID)
}

// RequestIDFromContext retrieves the request/correlation ID from the context if present.
func RequestIDFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if v, ok := ctx.Value(requestIDKey).(string); ok {
		return v
	}
	return ""
}

// WithStartTime sets the initial request processing start time on the context.
func WithStartTime(ctx context.Context, t time.Time) context.Context {
	return context.WithValue(ctx, startTimeKey, t)
}

// StartTimeFromContext returns the initial request start time from context.
func StartTimeFromContext(ctx context.Context) time.Time {
	if ctx == nil {
		return time.Time{}
	}
	if v, ok := ctx.Value(startTimeKey).(time.Time); ok {
		return v
	}
	return time.Time{}
}

// ClientIP returns the authentic client IP from request context if set by ClientIPMiddleware.
// Falls back to direct RemoteAddr / X-Forwarded-For resolution for unadorned requests.
func ClientIP(r *http.Request) string {
	if r == nil {
		return "0.0.0.0"
	}
	if ctxIP := ClientIPFromContext(r.Context()); ctxIP != "" {
		return ctxIP
	}

	forwarded := r.Header.Get("X-Forwarded-For")
	if forwarded != "" {
		parts := strings.Split(forwarded, ",")
		if len(parts) > 0 {
			ip := strings.TrimSpace(parts[0])
			if ip != "" {
				return ip
			}
		}
	}

	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	if r.RemoteAddr != "" {
		return r.RemoteAddr
	}
	return "0.0.0.0"
}

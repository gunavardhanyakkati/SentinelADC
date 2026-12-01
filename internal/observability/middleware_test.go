package observability

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/config"
)

func TestContextHelpers(t *testing.T) {
	ctx := context.Background()
	if id := RequestIDFromContext(ctx); id != "" {
		t.Errorf("expected empty string from background ctx, got %q", id)
	}

	ctx = WithRequestID(ctx, "req-12345")
	if id := RequestIDFromContext(ctx); id != "req-12345" {
		t.Errorf("expected 'req-12345', got %q", id)
	}

	now := time.Now()
	ctx = WithStartTime(ctx, now)
	if st := StartTimeFromContext(ctx); !st.Equal(now) {
		t.Errorf("expected start time %v, got %v", now, st)
	}
}

func TestClientIP(t *testing.T) {
	tests := []struct {
		name       string
		headers    map[string]string
		remoteAddr string
		expected   string
	}{
		{
			name:       "remote address with port",
			remoteAddr: "192.168.1.50:54321",
			expected:   "192.168.1.50",
		},
		{
			name:       "remote address without port",
			remoteAddr: "192.168.1.50",
			expected:   "192.168.1.50",
		},
		{
			name: "x-forwarded-for single",
			headers: map[string]string{
				"X-Forwarded-For": "203.0.113.195",
			},
			remoteAddr: "127.0.0.1:4000",
			expected:   "203.0.113.195",
		},
		{
			name: "x-forwarded-for chain leftmost",
			headers: map[string]string{
				"X-Forwarded-For": "203.0.113.195, 10.0.0.1, 127.0.0.1",
			},
			remoteAddr: "127.0.0.1:4000",
			expected:   "203.0.113.195",
		},
		{
			name:       "empty fallback",
			remoteAddr: "",
			expected:   "0.0.0.0",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			req.RemoteAddr = tc.remoteAddr

			ip := ClientIP(req)
			if ip != tc.expected {
				t.Errorf("expected %q, got %q", tc.expected, ip)
			}
		})
	}
}

func TestRequestIDMiddleware(t *testing.T) {
	t.Run("generates UUIDv4 when no request ID header present", func(t *testing.T) {
		var capturedCtxID string
		handler := RequestIDMiddleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			capturedCtxID = RequestIDFromContext(r.Context())
			w.WriteHeader(http.StatusOK)
		}))

		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		rec := httptest.NewRecorder()

		handler.ServeHTTP(rec, req)

		if capturedCtxID == "" {
			t.Fatal("expected request ID in context, got empty")
		}

		resReqID := rec.Header().Get(HeaderRequestID)
		resCorrID := rec.Header().Get(HeaderCorrelationID)

		if resReqID != capturedCtxID || resCorrID != capturedCtxID {
			t.Errorf("header mismatch: X-Request-ID=%q, X-Correlation-ID=%q, context=%q", resReqID, resCorrID, capturedCtxID)
		}
	})

	t.Run("accepts and preserves valid incoming correlation ID", func(t *testing.T) {
		incomingID := "trace-client-abc-987"
		var capturedCtxID string

		handler := RequestIDMiddleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			capturedCtxID = RequestIDFromContext(r.Context())
			w.WriteHeader(http.StatusOK)
		}))

		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		req.Header.Set(HeaderCorrelationID, incomingID)
		rec := httptest.NewRecorder()

		handler.ServeHTTP(rec, req)

		if capturedCtxID != incomingID {
			t.Errorf("expected preserved ID %q, got %q", incomingID, capturedCtxID)
		}
		if rec.Header().Get(HeaderCorrelationID) != incomingID {
			t.Errorf("expected response header %q, got %q", incomingID, rec.Header().Get(HeaderCorrelationID))
		}
	})

	t.Run("accepts and preserves incoming X-Request-ID if correlation ID is missing", func(t *testing.T) {
		incomingID := "req-client-xyz"
		var capturedCtxID string

		handler := RequestIDMiddleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			capturedCtxID = RequestIDFromContext(r.Context())
			w.WriteHeader(http.StatusOK)
		}))

		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		req.Header.Set(HeaderRequestID, incomingID)
		rec := httptest.NewRecorder()

		handler.ServeHTTP(rec, req)

		if capturedCtxID != incomingID {
			t.Errorf("expected preserved ID %q, got %q", incomingID, capturedCtxID)
		}
	})

	t.Run("rejects invalid characters in incoming request ID and generates fresh UUID", func(t *testing.T) {
		badID := "bad\r\ninjection\x00header"
		var capturedCtxID string

		handler := RequestIDMiddleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			capturedCtxID = RequestIDFromContext(r.Context())
			w.WriteHeader(http.StatusOK)
		}))

		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		req.Header.Set(HeaderCorrelationID, badID)
		rec := httptest.NewRecorder()

		handler.ServeHTTP(rec, req)

		if capturedCtxID == badID || strings.Contains(capturedCtxID, "injection") {
			t.Errorf("expected generated UUID instead of invalid %q", capturedCtxID)
		}
	})
}

func TestRequestLogger_And_ContextCorrelation(t *testing.T) {
	var buf bytes.Buffer
	logger := NewLogger(config.LoggingConfig{
		Level:  "info",
		Format: config.LogFormatJSON,
	}, &buf)

	mw := MiddlewareChain(
		RequestIDMiddleware(),
		RequestLoggerMiddleware(logger),
	)

	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"received":true}`))
	}))

	req := httptest.NewRequest(http.MethodPost, "/api/data?token=secret123&page=1", bytes.NewBufferString(`test`))
	req.Header.Set(HeaderCorrelationID, "fixed-corr-id-42")
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	logOutput := buf.String()
	if !strings.Contains(logOutput, `"correlationId":"fixed-corr-id-42"`) {
		t.Errorf("expected log to contain correlationId attribute, got %s", logOutput)
	}
	if !strings.Contains(logOutput, `"status":202`) {
		t.Errorf("expected log to contain status 202, got %s", logOutput)
	}
	if !strings.Contains(logOutput, `"service":"sentinel-adc"`) {
		t.Errorf("expected log to contain service attribute, got %s", logOutput)
	}
	if strings.Contains(logOutput, "secret123") {
		t.Errorf("expected sensitive query parameter to be redacted in logs, got %s", logOutput)
	}
	if !strings.Contains(logOutput, "token=[REDACTED]") {
		t.Errorf("expected token=[REDACTED] in query log, got %s", logOutput)
	}
}

func TestPanicRecoveryMiddleware(t *testing.T) {
	var buf bytes.Buffer
	logger := NewLogger(config.LoggingConfig{
		Level:  "error",
		Format: config.LogFormatJSON,
	}, &buf)

	mw := MiddlewareChain(
		RequestIDMiddleware(),
		PanicRecoveryMiddleware(logger, false),
	)

	panickingHandler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic("database connection exploded!")
	}))

	req := httptest.NewRequest(http.MethodGet, "/panic-route", nil)
	req.Header.Set(HeaderCorrelationID, "panic-trace-id")
	rec := httptest.NewRecorder()

	panickingHandler.ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Errorf("expected status 500, got %d", rec.Code)
	}

	contentType := rec.Header().Get("Content-Type")
	if contentType != "application/json" {
		t.Errorf("expected Content-Type application/json, got %q", contentType)
	}

	var errResp ErrorResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil {
		t.Fatalf("failed to parse error response JSON: %v", err)
	}

	if errResp.Error.Message != "Internal Server Error" {
		t.Errorf("expected safe error message, got %q", errResp.Error.Message)
	}
	if errResp.Error.StatusCode != 500 {
		t.Errorf("expected statusCode 500, got %d", errResp.Error.StatusCode)
	}
	if errResp.Error.RequestID != "panic-trace-id" {
		t.Errorf("expected requestId 'panic-trace-id', got %q", errResp.Error.RequestID)
	}

	// Verify panic stack and correlation ID were logged
	logOutput := buf.String()
	if !strings.Contains(logOutput, "Unhandled panic recovered") || !strings.Contains(logOutput, "database connection exploded") {
		t.Errorf("expected panic log with details, got %s", logOutput)
	}
	if !strings.Contains(logOutput, "panic-trace-id") {
		t.Errorf("expected panic log to include correlationId, got %s", logOutput)
	}
}

func TestMiddlewareChain_Ordering(t *testing.T) {
	var executionOrder []string

	m1 := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			executionOrder = append(executionOrder, "m1_in")
			next.ServeHTTP(w, r)
			executionOrder = append(executionOrder, "m1_out")
		})
	}

	m2 := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			executionOrder = append(executionOrder, "m2_in")
			next.ServeHTTP(w, r)
			executionOrder = append(executionOrder, "m2_out")
		})
	}

	m3 := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			executionOrder = append(executionOrder, "m3_in")
			next.ServeHTTP(w, r)
			executionOrder = append(executionOrder, "m3_out")
		})
	}

	chain := MiddlewareChain(m1, m2, m3)
	finalHandler := chain(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		executionOrder = append(executionOrder, "handler")
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/order-test", nil)
	rec := httptest.NewRecorder()

	finalHandler.ServeHTTP(rec, req)

	expectedOrder := []string{"m1_in", "m2_in", "m3_in", "handler", "m3_out", "m2_out", "m1_out"}
	if len(executionOrder) != len(expectedOrder) {
		t.Fatalf("expected %d steps, got %d: %v", len(expectedOrder), len(executionOrder), executionOrder)
	}

	for i := range expectedOrder {
		if executionOrder[i] != expectedOrder[i] {
			t.Errorf("order step %d: expected %s, got %s", i, expectedOrder[i], executionOrder[i])
		}
	}
}

func TestTrustedProxyChecker_And_ResolveClientIP(t *testing.T) {
	checker, err := NewTrustedProxyChecker([]string{"10.0.0.0/8", "192.168.1.50"})
	if err != nil {
		t.Fatalf("failed to create checker: %v", err)
	}

	t.Run("trusted peer allows X-Forwarded-For", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = "10.1.2.3:41234"
		req.Header.Set("X-Forwarded-For", "203.0.113.195")

		ip := ResolveClientIP(req, checker)
		if ip != "203.0.113.195" {
			t.Errorf("expected 203.0.113.195, got %s", ip)
		}
	})

	t.Run("untrusted peer ignores spoofed X-Forwarded-For", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = "198.51.100.9:54321"
		req.Header.Set("X-Forwarded-For", "127.0.0.1, 10.0.0.1")

		ip := ResolveClientIP(req, checker)
		if ip != "198.51.100.9" {
			t.Errorf("expected peer IP 198.51.100.9 (spoof ignored), got %s", ip)
		}
	})

	t.Run("multi-hop chain through trusted proxy resolves authentic client", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = "10.0.0.1:1234"
		// Chain: original client 203.0.113.5 -> trusted internal proxy 10.1.1.1
		req.Header.Set("X-Forwarded-For", "203.0.113.5, 10.1.1.1")

		ip := ResolveClientIP(req, checker)
		if ip != "203.0.113.5" {
			t.Errorf("expected original client 203.0.113.5, got %s", ip)
		}
	})

	t.Run("ClientIPMiddleware binds resolved IP to context", func(t *testing.T) {
		var extractedIP string
		mw := ClientIPMiddleware(checker)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			extractedIP = ClientIP(r)
			w.WriteHeader(http.StatusOK)
		}))

		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = "10.0.0.2:9999"
		req.Header.Set("X-Forwarded-For", "198.51.100.7")
		rec := httptest.NewRecorder()

		mw.ServeHTTP(rec, req)

		if extractedIP != "198.51.100.7" {
			t.Errorf("expected ClientIP from context to be 198.51.100.7, got %s", extractedIP)
		}
	})
}

func TestTrustedProxyChecker_TrustAllAndEdgeCases(t *testing.T) {
	trustAllChecker, err := NewTrustedProxyChecker([]string{"*"})
	if err != nil {
		t.Fatalf("NewTrustedProxyChecker: %v", err)
	}

	cases := []struct {
		name       string
		remoteAddr string
		xff        string
		expected   string
	}{
		{"single IPv4", "10.0.0.1:1234", "203.0.113.10", "203.0.113.10"},
		{"client and proxy1", "10.0.0.1:1234", "203.0.113.10, 198.51.100.2", "203.0.113.10"},
		{"client proxy1 proxy2", "10.0.0.1:1234", "203.0.113.10, 198.51.100.2, 10.1.1.1", "203.0.113.10"},
		{"IPv6 chain", "10.0.0.1:1234", "2001:db8::1, 2001:db8::2", "2001:db8::1"},
		{"malformed prefix skipped", "10.0.0.1:1234", "not-an-ip, 203.0.113.44, 198.51.100.2", "203.0.113.44"},
		{"all malformed falls back to peer", "192.0.2.55:9999", "invalid, ???", "192.0.2.55"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.RemoteAddr = tc.remoteAddr
			req.Header.Set("X-Forwarded-For", tc.xff)
			if got := ResolveClientIP(req, trustAllChecker); got != tc.expected {
				t.Fatalf("expected %q, got %q", tc.expected, got)
			}
		})
	}
}

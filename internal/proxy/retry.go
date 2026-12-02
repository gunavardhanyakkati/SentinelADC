package proxy

import (
	"context"
	"errors"
	"math/rand/v2"
	"net/http"
	"strings"
	"time"
)

var defaultRetryMethods = []string{http.MethodGet, http.MethodHead, http.MethodOptions}

// isRetryableMethod reports whether method is in the configured retryable set.
// Non-idempotent methods (POST, PUT, PATCH, DELETE) are excluded by default.
func isRetryableMethod(method string, allowed []string) bool {
	if len(allowed) == 0 {
		allowed = defaultRetryMethods
	}
	upper := strings.ToUpper(strings.TrimSpace(method))
	for _, m := range allowed {
		if upper == strings.ToUpper(strings.TrimSpace(m)) {
			return true
		}
	}
	return false
}

// canSafelyRetryRequest returns true when retries are enabled, the method is eligible,
// and any non-empty request body can be safely replayed via GetBody.
func canSafelyRetryRequest(r *http.Request, cfg Config) bool {
	if !cfg.RetryEnabled || cfg.MaxRetries <= 0 {
		return false
	}
	if !isRetryableMethod(r.Method, cfg.RetryMethods) {
		return false
	}
	if r.Body != nil && r.Body != http.NoBody && r.ContentLength != 0 && r.GetBody == nil {
		return false
	}
	return true
}

// isRetryableTransportError returns true for upstream transport errors when the client
// context has not been canceled.
func isRetryableTransportError(ctx context.Context, err error) bool {
	if err == nil {
		return false
	}
	if ctx.Err() != nil || errors.Is(err, context.Canceled) {
		return false
	}
	return true
}

// isRetryableStatus returns true for transient upstream gateway/availability statuses (502, 503, 504).
// Ordinary 4xx client errors and 500/501 are not retried.
func isRetryableStatus(status int) bool {
	return status == http.StatusBadGateway ||
		status == http.StatusServiceUnavailable ||
		status == http.StatusGatewayTimeout
}

// calculateBackoffDelay computes exponential backoff with full jitter:
// delay = random(0, min(maxDelay, baseDelay * 2^attempt))
// where attempt is 1-based (1 for first retry, 2 for second retry, etc.).
func calculateBackoffDelay(attempt int, baseDelay, maxDelay time.Duration, jitterFn func(time.Duration) time.Duration) time.Duration {
	if baseDelay <= 0 || maxDelay <= 0 {
		return 0
	}
	if attempt < 1 {
		attempt = 1
	}
	if attempt > 30 {
		attempt = 30
	}
	capDelay := baseDelay * time.Duration(1<<attempt)
	if capDelay <= 0 || capDelay > maxDelay {
		capDelay = maxDelay
	}
	if jitterFn != nil {
		d := jitterFn(capDelay)
		if d < 0 {
			return 0
		}
		if d >= capDelay {
			return capDelay - 1
		}
		return d
	}
	return time.Duration(rand.Int64N(int64(capDelay)))
}

// sleepWithContext waits for duration d or exits early if ctx is canceled.
func sleepWithContext(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

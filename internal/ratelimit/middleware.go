package ratelimit

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"path"
	"strconv"
	"time"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/observability"
)

// RateLimitErrorResponse models the HTTP 429 JSON response payload.
type RateLimitErrorResponse struct {
	Error struct {
		Message    string `json:"message"`
		StatusCode int    `json:"statusCode"`
		Limit      int    `json:"limit"`
		Remaining  int    `json:"remaining"`
		RetryAfter string `json:"retryAfter"`
	} `json:"error"`
	Timestamp string `json:"timestamp"`
}

// Middleware creates an HTTP middleware enforcing rate limits.
func Middleware(limiter Limiter, auditLogger AuditRecorder, exemptPaths []string) func(http.Handler) http.Handler {
	exemptMap := make(map[string]struct{})
	for _, p := range exemptPaths {
		exemptMap[p] = struct{}{}
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Skip OPTIONS preflight
			if r.Method == http.MethodOptions {
				next.ServeHTTP(w, r)
				return
			}

			// Skip exempt paths (e.g. /health, /api/health, /api/status/ping, /metrics)
			cleanPath := path.Clean(r.URL.Path)
			if _, exempt := exemptMap[cleanPath]; exempt {
				next.ServeHTTP(w, r)
				return
			}

			clientIP := observability.ClientIP(r)
			if clientIP == "" {
				clientIP = "127.0.0.1"
			}

			res, err := limiter.Allow(r.Context(), clientIP, 1)
			if err != nil {
				// Fail-open: on unexpected limiter error, continue to next handler
				next.ServeHTTP(w, r)
				return
			}

			// Format headers
			w.Header().Set("X-RateLimit-Limit", strconv.Itoa(res.Limit))
			w.Header().Set("X-RateLimit-Remaining", strconv.Itoa(res.Remaining))
			w.Header().Set("X-RateLimit-Reset", res.ResetAt.UTC().Format(time.RFC3339))

			if !res.Allowed {
				retryAfterSec := int(math.Max(1, math.Ceil(res.RetryAfter.Seconds())))
				w.Header().Set("Retry-After", strconv.Itoa(retryAfterSec))

				if auditLogger != nil {
					auditLogger.LogEvent(
						"rate-limit",
						r,
						map[string]any{
							"reason": fmt.Sprintf("Token Bucket rate limit exceeded for IP %s. Capacity: %d, Remaining: %d", clientIP, res.Limit, res.Remaining),
						},
					)
				}

				resp := RateLimitErrorResponse{
					Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
				}
				resp.Error.Message = "Too Many Requests — Rate limit bucket exhausted. Please try again later."
				resp.Error.StatusCode = http.StatusTooManyRequests
				resp.Error.Limit = res.Limit
				resp.Error.Remaining = res.Remaining
				resp.Error.RetryAfter = fmt.Sprintf("%ds", retryAfterSec)

				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusTooManyRequests)
				_ = json.NewEncoder(w).Encode(resp)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

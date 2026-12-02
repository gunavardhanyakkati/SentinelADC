package observability

import (
	"fmt"
	"net/http"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/config"
)

// SecurityHeadersMiddleware sets defensive HTTP response headers on all responses.
// Strict-Transport-Security is emitted only when HSTSEnabled is true AND the request
// arrived directly over TLS (r.TLS != nil), avoiding accidental HSTS on plain HTTP.
func SecurityHeadersMiddleware(cfg config.SecurityHeadersConfig) func(http.Handler) http.Handler {
	if !cfg.Enabled {
		return func(next http.Handler) http.Handler { return next }
	}

	var hstsValue string
	if cfg.HSTSEnabled && cfg.HSTSMaxAge > 0 {
		hstsValue = fmt.Sprintf("max-age=%d; includeSubDomains", cfg.HSTSMaxAge)
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hdr := w.Header()
			setHeaderIfAbsent(hdr, "X-Content-Type-Options", "nosniff")
			if cfg.FrameOptions != "" {
				setHeaderIfAbsent(hdr, "X-Frame-Options", cfg.FrameOptions)
			}
			if cfg.ReferrerPolicy != "" {
				setHeaderIfAbsent(hdr, "Referrer-Policy", cfg.ReferrerPolicy)
			}
			if cfg.ContentSecurityPolicy != "" {
				setHeaderIfAbsent(hdr, "Content-Security-Policy", cfg.ContentSecurityPolicy)
			}
			if cfg.PermissionsPolicy != "" {
				setHeaderIfAbsent(hdr, "Permissions-Policy", cfg.PermissionsPolicy)
			}
			if hstsValue != "" && r.TLS != nil {
				setHeaderIfAbsent(hdr, "Strict-Transport-Security", hstsValue)
			}

			next.ServeHTTP(w, r)
		})
	}
}

func setHeaderIfAbsent(h http.Header, key, value string) {
	if h.Get(key) == "" {
		h.Set(key, value)
	}
}

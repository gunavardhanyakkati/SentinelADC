package security

import (
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
)

// Precompiled scanner signatures matching Node.js SCANNERS.
var defaultScannerPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)nikto`),
	regexp.MustCompile(`(?i)sqlmap`),
	regexp.MustCompile(`(?i)nmap`),
	regexp.MustCompile(`(?i)acunetix`),
	regexp.MustCompile(`(?i)w3af`),
}

// HeaderValidatorError represents standard 400/403 responses matching Node.js SentinelADC.
type HeaderValidatorError struct {
	Error      string `json:"error"`
	StatusCode int    `json:"statusCode"`
}

// HeaderValidator validates required HTTP/1.1 protocol headers and screens for known vulnerability scanners.
type HeaderValidator struct {
	scanners []*regexp.Regexp
	audit    *AuditLogger
}

// NewHeaderValidator creates a HeaderValidator with standard scanner patterns.
func NewHeaderValidator(audit *AuditLogger) *HeaderValidator {
	return &HeaderValidator{
		scanners: defaultScannerPatterns,
		audit:    audit,
	}
}

// isValidHost checks if the Host header is non-empty and contains only valid hostname/port characters without CRLF.
func isValidHost(host string) bool {
	host = strings.TrimSpace(host)
	if host == "" {
		return false
	}
	// Disallow control characters, newlines, and carriage returns (CRLF injection prevention)
	for i := 0; i < len(host); i++ {
		c := host[i]
		if c <= 32 || c >= 127 || c == '/' || c == '\\' || c == '<' || c == '>' || c == '"' {
			return false
		}
	}
	return true
}

// Middleware returns an HTTP middleware enforcing Host validation and User-Agent scanner detection.
func (hv *HeaderValidator) Middleware() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// In Go's net/http server, the Host header is parsed into r.Host (and may be stripped from r.Header["Host"]).
			// We check both r.Host and r.Header.Get("Host").
			host := r.Host
			if host == "" {
				host = r.Header.Get("Host")
			}

			// 1. Validate mandatory Host header exists and is well-formed (HTTP/1.1 requirement)
			if !isValidHost(host) {
				if hv.audit != nil {
					hv.audit.LogEvent(EventHeaderInvalid, r, map[string]any{
						"reason": "Request missing mandatory HTTP Host header",
					})
				}

				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(HeaderValidatorError{
					Error:      "Bad Request — Missing Host header",
					StatusCode: http.StatusBadRequest,
				})
				return
			}

			// 2. Inspect User-Agent for known vulnerability scanners
			userAgent := r.Header.Get("User-Agent")
			if userAgent != "" {
				for _, scannerRegex := range hv.scanners {
					if scannerRegex.MatchString(userAgent) {
						if hv.audit != nil {
							hv.audit.LogEvent(EventScannerDetected, r, map[string]any{
								"reason": "Malicious scanner User-Agent detected: \"" + userAgent + "\"",
								"match":  scannerRegex.String(),
							})
						}

						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(http.StatusForbidden)
						_ = json.NewEncoder(w).Encode(HeaderValidatorError{
							Error:      "Forbidden — scanner signature detected",
							StatusCode: http.StatusForbidden,
						})
						return
					}
				}
			}

			next.ServeHTTP(w, r)
		})
	}
}

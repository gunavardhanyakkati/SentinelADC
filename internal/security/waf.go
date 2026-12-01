package security

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// WAFMatch details a detected security signature hit.
type WAFMatch struct {
	AttackType     string `json:"attackType"`
	MatchedPattern string `json:"matchedPattern"`
	InputSnippet   string `json:"inputSnippet"`
}

// Precompiled SQLi patterns matching Node.js SQLI_PATTERNS.
var defaultSQLIPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\bunion\b.*\bselect\b`),
	regexp.MustCompile(`(?i)\bselect\b.*\bfrom\b`),
	regexp.MustCompile(`(?i)\binsert\b.*\binto\b`),
	regexp.MustCompile(`(?i)\bupdate\b.*\bset\b`),
	regexp.MustCompile(`(?i)\bdelete\b.*\bfrom\b`),
	regexp.MustCompile(`(?i)\bdrop\b.*\btable\b`),
	regexp.MustCompile(`(?i)exec\s*\(`),
	regexp.MustCompile(`(?i)cast\s*\(.*as`),
	regexp.MustCompile(`(?i)convert\s*\(`),
	regexp.MustCompile(`(?i)char\s*\(`),
	regexp.MustCompile(`(?i)--\s*$`),
}

// Precompiled XSS patterns matching Node.js XSS_PATTERNS.
var defaultXSSPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)<script[^>]*>`),
	regexp.MustCompile(`(?i)</script>`),
	regexp.MustCompile(`(?i)javascript:`),
	regexp.MustCompile(`(?i)onerror\s*=`),
	regexp.MustCompile(`(?i)onload\s*=`),
	regexp.MustCompile(`(?i)onclick\s*=`),
	regexp.MustCompile(`(?i)src\s*=\s*['"]?javascript:`),
	regexp.MustCompile(`(?i)eval\s*\(`),
	regexp.MustCompile(`(?i)expression\s*\(`),
	regexp.MustCompile(`(?i)<\s*img\s+[^>]*onerror`),
	regexp.MustCompile(`(?i)<\s*svg\s+[^>]*onload`),
}

// WAFConfig holds runtime parameters for the Web Application Firewall.
type WAFConfig struct {
	Enabled        bool
	BodyInspection bool
	MaxBodyBytes   int64
}

// DefaultWAFConfig returns sensible defaults for the WAF.
func DefaultWAFConfig() WAFConfig {
	return WAFConfig{
		Enabled:        true,
		BodyInspection: true,
		MaxBodyBytes:   64 * 1024, // 64 KB limit for body inspection
	}
}

// WAF represents the Layer-7 inspection engine.
type WAF struct {
	cfg          WAFConfig
	sqliPatterns []*regexp.Regexp
	xssPatterns  []*regexp.Regexp
	audit        *AuditLogger
}

// NewWAF creates a new WAF instance with precompiled signatures.
func NewWAF(cfg WAFConfig, audit *AuditLogger) *WAF {
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = 64 * 1024
	}
	return &WAF{
		cfg:          cfg,
		sqliPatterns: defaultSQLIPatterns,
		xssPatterns:  defaultXSSPatterns,
		audit:        audit,
	}
}

// ScanString tests a single string against SQLi and XSS regex sets.
func (w *WAF) ScanString(val string) *WAFMatch {
	if val == "" {
		return nil
	}

	// 1. Scan for SQL Injection patterns
	for _, regex := range w.sqliPatterns {
		if regex.MatchString(val) {
			return &WAFMatch{
				AttackType:     "sqli",
				MatchedPattern: regex.String(),
				InputSnippet:   truncateSnippet(val, 200),
			}
		}
	}

	// 2. Scan for Cross-Site Scripting patterns
	for _, regex := range w.xssPatterns {
		if regex.MatchString(val) {
			return &WAFMatch{
				AttackType:     "xss",
				MatchedPattern: regex.String(),
				InputSnippet:   truncateSnippet(val, 200),
			}
		}
	}

	return nil
}

// ScanGeneric recursively scans generic JSON/map/slice structures matching Node.js scanPayload().
func (w *WAF) ScanGeneric(val any) *WAFMatch {
	switch v := val.(type) {
	case string:
		return w.ScanString(v)
	case []any:
		for _, item := range v {
			if match := w.ScanGeneric(item); match != nil {
				return match
			}
		}
	case map[string]any:
		for key, item := range v {
			// Scan keys as well as values
			if match := w.ScanString(key); match != nil {
				return match
			}
			if match := w.ScanGeneric(item); match != nil {
				return match
			}
		}
	}
	return nil
}

func truncateSnippet(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

// isBinaryOrMultipart reports whether the Content-Type header suggests non-text/binary content.
func isBinaryOrMultipart(contentType string) bool {
	ct := strings.ToLower(contentType)
	if strings.Contains(ct, "multipart/") ||
		strings.Contains(ct, "application/octet-stream") ||
		strings.Contains(ct, "image/") ||
		strings.Contains(ct, "video/") ||
		strings.Contains(ct, "audio/") ||
		strings.Contains(ct, "application/pdf") ||
		strings.Contains(ct, "application/zip") ||
		strings.Contains(ct, "application/gzip") {
		return true
	}
	return false
}

// WAFErrorResponse matches the Node.js SentinelADC WAF error response format.
type WAFErrorResponse struct {
	Error      string `json:"error"`
	StatusCode int    `json:"statusCode"`
}

type readCloserWrapper struct {
	io.Reader
	closer io.Closer
}

func (rc *readCloserWrapper) Close() error {
	if rc.closer != nil {
		return rc.closer.Close()
	}
	return nil
}

type errReader struct {
	err error
}

func (e errReader) Read([]byte) (int, error) {
	return 0, e.err
}

// Middleware creates the WAF inspection HTTP middleware.
func (w *WAF) Middleware() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			if !w.cfg.Enabled {
				next.ServeHTTP(rw, r)
				return
			}

			// 1. Scan URI path (raw, unescaped, and RawPath if present)
			if match := w.ScanString(r.URL.Path); match != nil {
				w.rejectRequest(rw, r, "uri-path", "the URI path", match)
				return
			}
			if r.URL.RawPath != "" && r.URL.RawPath != r.URL.Path {
				if match := w.ScanString(r.URL.RawPath); match != nil {
					w.rejectRequest(rw, r, "uri-path", "the URI path", match)
					return
				}
			}
			if decoded, err := url.PathUnescape(r.URL.Path); err == nil && decoded != r.URL.Path {
				if match := w.ScanString(decoded); match != nil {
					w.rejectRequest(rw, r, "uri-path", "the URI path", match)
					return
				}
			}

			// 2. Scan Query string parameters (both structured parsed values and raw query string)
			for key, vals := range r.URL.Query() {
				if match := w.ScanString(key); match != nil {
					w.rejectRequest(rw, r, "query-params", "query parameters", match)
					return
				}
				for _, val := range vals {
					if match := w.ScanString(val); match != nil {
						w.rejectRequest(rw, r, "query-params", "query parameters", match)
						return
					}
				}
			}
			// Scan raw query string and unescaped variant in case of malformed percent-encoding
			if r.URL.RawQuery != "" {
				if match := w.ScanString(r.URL.RawQuery); match != nil {
					w.rejectRequest(rw, r, "query-params", "query parameters", match)
					return
				}
				if unescapedQuery, err := url.QueryUnescape(r.URL.RawQuery); err == nil && unescapedQuery != r.URL.RawQuery {
					if match := w.ScanString(unescapedQuery); match != nil {
						w.rejectRequest(rw, r, "query-params", "query parameters", match)
						return
					}
				}
			}

			// 3. Scan Request Body (if enabled and applicable)
			if w.cfg.BodyInspection && r.Body != nil && r.ContentLength != 0 {
				contentType := r.Header.Get("Content-Type")
				if !isBinaryOrMultipart(contentType) {
					origCloser := r.Body

					// Read bounded payload into buffer
					limitedReader := io.LimitReader(r.Body, w.cfg.MaxBodyBytes+1)
					bodyBytes, err := io.ReadAll(limitedReader)

					// Always restore consumed bytes and preserve underlying Close()
					if err != nil {
						r.Body = &readCloserWrapper{
							Reader: io.MultiReader(bytes.NewReader(bodyBytes), errReader{err: err}),
							closer: origCloser,
						}
					} else {
						r.Body = &readCloserWrapper{
							Reader: io.MultiReader(bytes.NewReader(bodyBytes), origCloser),
							closer: origCloser,
						}
					}

					if len(bodyBytes) > 0 {
						// Determine if body exceeded inspection limit
						inspectedBytes := bodyBytes
						if int64(len(bodyBytes)) > w.cfg.MaxBodyBytes {
							inspectedBytes = bodyBytes[:w.cfg.MaxBodyBytes]
						}

						// If GetBody was supported, update it when body is complete and within limit
						if err == nil && int64(len(bodyBytes)) <= w.cfg.MaxBodyBytes {
							captured := make([]byte, len(bodyBytes))
							copy(captured, bodyBytes)
							r.GetBody = func() (io.ReadCloser, error) {
								return io.NopCloser(bytes.NewReader(captured)), nil
							}
						}

						// Handle decompression if payload is gzip compressed
						contentEncoding := strings.ToLower(r.Header.Get("Content-Encoding"))
						payloadForScan := inspectedBytes

						if contentEncoding == "gzip" {
							if gzReader, gzErr := gzip.NewReader(bytes.NewReader(inspectedBytes)); gzErr == nil {
								decompressed, readErr := io.ReadAll(io.LimitReader(gzReader, w.cfg.MaxBodyBytes))
								_ = gzReader.Close()
								if readErr == nil && len(decompressed) > 0 {
									payloadForScan = decompressed
								}
							}
						}

						// Attempt JSON structured scan if JSON content-type
						var parsedBody any
						if strings.Contains(strings.ToLower(contentType), "application/json") {
							if jsonErr := json.Unmarshal(payloadForScan, &parsedBody); jsonErr == nil {
								if match := w.ScanGeneric(parsedBody); match != nil {
									w.rejectRequest(rw, r, "request-body", "request payload", match)
									return
								}
							} else {
								// Malformed JSON or truncated - fallback to raw string scan
								if match := w.ScanString(string(payloadForScan)); match != nil {
									w.rejectRequest(rw, r, "request-body", "request payload", match)
									return
								}
							}
						} else {
							// Form-encoded or raw text scan
							if match := w.ScanString(string(payloadForScan)); match != nil {
								w.rejectRequest(rw, r, "request-body", "request payload", match)
								return
							}
						}
					}

					// Fail closed if the request body failed to read reliably
					if err != nil {
						rw.Header().Set("Content-Type", "application/json")
						rw.WriteHeader(http.StatusBadRequest)
						_ = json.NewEncoder(rw).Encode(WAFErrorResponse{
							Error:      "Bad Request — failed to read request body",
							StatusCode: http.StatusBadRequest,
						})
						return
					}
				}
			}

			next.ServeHTTP(rw, r)
		})
	}
}

// rejectRequest logs the security event and returns HTTP 403 Forbidden with exact Node.js error copy.
func (w *WAF) rejectRequest(rw http.ResponseWriter, r *http.Request, source, sourceDesc string, match *WAFMatch) {
	if w.audit != nil {
		w.audit.LogEvent(EventWAFBlock, r, map[string]any{
			"source":         source,
			"attackType":     match.AttackType,
			"matchedPattern": match.MatchedPattern,
			"inputSnippet":   match.InputSnippet,
		})
	}

	errorMsg := fmt.Sprintf("Access Blocked — WAF detected a potential %s attempt in %s",
		strings.ToUpper(match.AttackType), sourceDesc)

	rw.Header().Set("Content-Type", "application/json")
	rw.WriteHeader(http.StatusForbidden)
	_ = json.NewEncoder(rw).Encode(WAFErrorResponse{
		Error:      errorMsg,
		StatusCode: http.StatusForbidden,
	})
}

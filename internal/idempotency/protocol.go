package idempotency

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"mime"
	"net/http"
	"path"
	"strings"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/observability"
)

// ValidateKey validates the client-supplied Idempotency-Key header value.
// Keys must be non-empty, <= maxLen, and contain only printable ASCII characters
// without whitespace or control characters.
func ValidateKey(raw string, maxLen int) (string, error) {
	if maxLen <= 0 {
		maxLen = 128
	}
	if raw == "" {
		return "", ErrInvalidKey
	}
	if len(raw) > maxLen {
		return "", ErrKeyTooLong
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c <= 0x20 || c >= 0x7f {
			return "", ErrInvalidKey
		}
	}
	return raw, nil
}

// NewOwnerToken generates a random 128-bit hex token identifying the current operation owner.
func NewOwnerToken() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "fallback-owner"
	}
	return hex.EncodeToString(b[:])
}

// ResolveScopePrincipal derives a non-raw, deterministic client/tenant scope identifier.
// Raw authorization tokens are never stored; instead they are SHA-256 hashed.
func ResolveScopePrincipal(r *http.Request, unauthMode string) string {
	if r == nil {
		return "anon:unknown"
	}
	if tenant := strings.TrimSpace(r.Header.Get("X-Tenant-ID")); tenant != "" {
		sum := sha256.Sum256([]byte("tenant:" + tenant))
		return "tenant:" + hex.EncodeToString(sum[:16])
	}
	if auth := strings.TrimSpace(r.Header.Get("Authorization")); auth != "" {
		sum := sha256.Sum256([]byte(auth))
		return "auth:" + hex.EncodeToString(sum[:16])
	}
	if strings.EqualFold(unauthMode, "global") {
		return "anon:global"
	}
	return "ip:" + observability.ClientIP(r)
}

// NormalizeRoute returns a canonical route path (cleaned, preserving raw query if present).
func NormalizeRoute(r *http.Request) string {
	if r == nil || r.URL == nil {
		return "/"
	}
	p := path.Clean(r.URL.Path)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if r.URL.RawQuery != "" {
		return p + "?" + r.URL.RawQuery
	}
	return p
}

// NormalizeContentType extracts the canonical media type (e.g. "application/json").
func NormalizeContentType(raw string) string {
	if raw == "" {
		return ""
	}
	mt, _, err := mime.ParseMediaType(raw)
	if err != nil {
		return strings.ToLower(strings.TrimSpace(raw))
	}
	return strings.ToLower(mt)
}

// ComputeFingerprint computes a deterministic SHA-256 request fingerprint covering
// principal scope, HTTP method, normalized route, normalized Content-Type, and body hash.
// Volatile headers (X-Request-ID, X-Correlation-ID, Date, Connection) and raw tokens are excluded.
func ComputeFingerprint(r *http.Request, body []byte, principal string) string {
	bodySum := sha256.Sum256(body)
	h := sha256.New()
	writeLenPrefixed(h, principal)
	writeLenPrefixed(h, strings.ToUpper(r.Method))
	writeLenPrefixed(h, NormalizeRoute(r))
	writeLenPrefixed(h, NormalizeContentType(r.Header.Get("Content-Type")))
	_, _ = h.Write(bodySum[:])
	return hex.EncodeToString(h.Sum(nil))
}

// BuildScopedKey builds a fixed-length, namespaced idempotency key from
// prefix, principal scope, HTTP method, normalized route, and the client key.
func BuildScopedKey(prefix, principal, method, normalizedRoute, clientKey string) string {
	h := sha256.New()
	writeLenPrefixed(h, principal)
	writeLenPrefixed(h, strings.ToUpper(method))
	writeLenPrefixed(h, normalizedRoute)
	writeLenPrefixed(h, clientKey)
	return fmt.Sprintf("%s%s", prefix, hex.EncodeToString(h.Sum(nil)))
}

func writeLenPrefixed(h interface{ Write([]byte) (int, error) }, s string) {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(s)))
	_, _ = h.Write(lenBuf[:])
	_, _ = h.Write([]byte(s))
}

var excludedReplayHeaders = map[string]struct{}{
	// Hop-by-hop headers
	"connection":          {},
	"keep-alive":          {},
	"proxy-authenticate":  {},
	"proxy-authorization": {},
	"te":                  {},
	"trailer":             {},
	"trailers":            {},
	"transfer-encoding":   {},
	"upgrade":             {},
	// Sensitive auth/cookie headers
	"set-cookie":       {},
	"www-authenticate": {},
	"authorization":    {},
	// Request-specific observability headers (re-populated per request)
	"x-request-id":     {},
	"x-correlation-id": {},
	"x-response-time":  {},
	"content-length":   {},
}

// FilterReplayHeaders returns a copy of headers with hop-by-hop, sensitive credential/cookie,
// and per-request volatile headers removed.
func FilterReplayHeaders(src http.Header) http.Header {
	out := make(http.Header)
	if len(src) == 0 {
		return out
	}

	// Also exclude any headers named in Connection header
	connExcluded := make(map[string]struct{})
	for _, connVal := range src.Values("Connection") {
		for _, field := range strings.Split(connVal, ",") {
			trimmed := strings.ToLower(strings.TrimSpace(field))
			if trimmed != "" {
				connExcluded[trimmed] = struct{}{}
			}
		}
	}

	for k, vv := range src {
		lower := strings.ToLower(k)
		if _, skip := excludedReplayHeaders[lower]; skip {
			continue
		}
		if _, skip := connExcluded[lower]; skip {
			continue
		}
		copied := make([]string, len(vv))
		copy(copied, vv)
		out[http.CanonicalHeaderKey(k)] = copied
	}
	return out
}

// IsRouteSupported returns true if the request path matches any configured route prefix.
func IsRouteSupported(reqPath string, supportedRoutes []string) bool {
	if len(supportedRoutes) == 0 {
		return false
	}
	clean := path.Clean(reqPath)
	for _, route := range supportedRoutes {
		trimmed := strings.TrimSpace(route)
		if trimmed == "" {
			continue
		}
		if trimmed == "*" {
			return true
		}
		if clean == trimmed || strings.HasPrefix(clean, strings.TrimRight(trimmed, "/")+"/") {
			return true
		}
	}
	return false
}

// IsMethodSupported returns true if method is configured for idempotency handling.
func IsMethodSupported(method string, supportedMethods []string) bool {
	upper := strings.ToUpper(strings.TrimSpace(method))
	if len(supportedMethods) == 0 {
		return upper == http.MethodPost || upper == http.MethodPut || upper == http.MethodPatch || upper == http.MethodDelete
	}
	for _, m := range supportedMethods {
		if upper == strings.ToUpper(strings.TrimSpace(m)) {
			return true
		}
	}
	return false
}

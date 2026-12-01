package observability

import (
	"context"
	"net"
	"net/http"
	"strings"
)

var clientIPKey = &contextKey{name: "clientIP"}

// WithClientIP returns a context containing the validated client IP address.
func WithClientIP(ctx context.Context, clientIP string) context.Context {
	return context.WithValue(ctx, clientIPKey, clientIP)
}

// ClientIPFromContext retrieves the validated client IP from context if present.
func ClientIPFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if v, ok := ctx.Value(clientIPKey).(string); ok {
		return v
	}
	return ""
}

// TrustedProxyChecker validates whether an incoming peer IP belongs to a trusted proxy CIDR or address.
type TrustedProxyChecker struct {
	trustAll bool
	cidrs    []*net.IPNet
	ips      []net.IP
}

// NewTrustedProxyChecker compiles a list of CIDR blocks, IP strings, or "*" (trust all) into a checker.
func NewTrustedProxyChecker(patterns []string) (*TrustedProxyChecker, error) {
	c := &TrustedProxyChecker{}
	for _, p := range patterns {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if p == "*" || strings.EqualFold(p, "all") {
			c.trustAll = true
			continue
		}
		if strings.Contains(p, "/") {
			_, ipNet, err := net.ParseCIDR(p)
			if err != nil {
				return nil, err
			}
			c.cidrs = append(c.cidrs, ipNet)
		} else {
			ip := net.ParseIP(p)
			if ip != nil {
				c.ips = append(c.ips, ip)
			}
		}
	}
	return c, nil
}

// IsTrusted reports whether the given remoteAddr originates from a configured trusted proxy.
func (c *TrustedProxyChecker) IsTrusted(remoteAddr string) bool {
	if c == nil {
		return false
	}
	if c.trustAll {
		return true
	}
	host := RemoteIP(remoteAddr)
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}

	for _, trustedIP := range c.ips {
		if trustedIP.Equal(ip) {
			return true
		}
	}
	for _, ipNet := range c.cidrs {
		if ipNet.Contains(ip) {
			return true
		}
	}
	return false
}

// RemoteIP extracts the bare host/IP from an address string (stripping port if present).
func RemoteIP(remoteAddr string) string {
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil && host != "" {
		return host
	}
	return remoteAddr
}

// ResolveClientIP inspects an incoming request and determines the authentic client IP.
//
// Security Policy:
// 1. If checker is nil or IsTrusted(r.RemoteAddr) is false:
//    The immediate connecting peer is UNTRUSTED. Any client-supplied X-Forwarded-For
//    header is ignored to prevent IP spoofing, and the peer's RemoteAddr is returned.
// 2. If IsTrusted(r.RemoteAddr) is true:
//    The immediate peer is a verified trusted upstream proxy. The incoming X-Forwarded-For
//    chain is parsed from right to left to locate the first untrusted client IP.
func ResolveClientIP(r *http.Request, checker *TrustedProxyChecker) string {
	if r == nil {
		return "0.0.0.0"
	}

	peerIP := RemoteIP(r.RemoteAddr)
	if peerIP == "" {
		peerIP = "0.0.0.0"
	}

	if checker == nil || !checker.IsTrusted(r.RemoteAddr) {
		return peerIP
	}

	forwarded := r.Header.Get("X-Forwarded-For")
	if forwarded == "" {
		forwarded = r.Header.Get("x-forwarded-for")
	}
	if forwarded == "" {
		return peerIP
	}

	parts := strings.Split(forwarded, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		candidate := strings.TrimSpace(parts[i])
		if candidate == "" {
			continue
		}
		// If we encounter a non-trusted IP while scanning from right, this is the client
		if checker.trustAll || !checker.IsTrusted(candidate) {
			return candidate
		}
	}

	// All IPs in the chain were trusted proxies; return leftmost as original client
	first := strings.TrimSpace(parts[0])
	if first != "" {
		return first
	}
	return peerIP
}

// ClientIPMiddleware determines the authentic client IP using checker and attaches it to the request context.
func ClientIPMiddleware(checker *TrustedProxyChecker) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			clientIP := ResolveClientIP(r, checker)
			r = r.WithContext(WithClientIP(r.Context(), clientIP))
			next.ServeHTTP(w, r)
		})
	}
}

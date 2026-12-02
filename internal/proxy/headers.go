package proxy

import (
	"net/http"
	"strings"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/observability"
)

// Standard SentinelADC custom header constants matching Node.js SENTINEL_HEADERS.
const (
	HeaderRequestID      = "x-request-id"
	HeaderCorrelationID  = "x-correlation-id"
	HeaderTraceID        = "x-trace-id"
	HeaderBackendID      = "x-backend-id"
	HeaderBackendLatency = "x-backend-latency"
	HeaderCacheStatus    = "x-cache"
	HeaderLBAlgorithm    = "x-lb-algorithm"
	HeaderLBReason       = "x-lb-reason"
	HeaderForwardedFor   = "x-forwarded-for"
	HeaderForwardedProto = "x-forwarded-proto"
	HeaderForwardedHost  = "x-forwarded-host"
	HeaderRealIP         = "x-real-ip"
)

// hopByHopHeaders defines standard RFC 2616 / RFC 7230 Section 6.1 hop-by-hop headers.
// These headers belong to a single transport link and MUST NOT be forwarded by an L7 proxy.
var hopByHopHeaders = map[string]struct{}{
	"connection":          {},
	"keep-alive":          {},
	"proxy-authenticate":  {},
	"proxy-authorization": {},
	"te":                  {},
	"trailer":             {},
	"transfer-encoding":   {},
	"upgrade":             {},
}

// IsHopByHop reports whether an HTTP header key is a hop-by-hop header.
func IsHopByHop(header string) bool {
	_, found := hopByHopHeaders[strings.ToLower(strings.TrimSpace(header))]
	return found
}

// copyHeaderPreservingExclusions copies headers from src to dst, stripping hop-by-hop headers
// and any connection-specific tokens named in the incoming "Connection" header.
func copyHeaderPreservingExclusions(dst, src http.Header) {
	// Collect any custom hop-by-hop header names specified in "Connection" header value
	connectionTokens := make(map[string]struct{})
	for _, val := range src.Values("Connection") {
		for _, token := range strings.Split(val, ",") {
			token = strings.ToLower(strings.TrimSpace(token))
			if token != "" {
				connectionTokens[token] = struct{}{}
			}
		}
	}
	for _, val := range src.Values("connection") {
		for _, token := range strings.Split(val, ",") {
			token = strings.ToLower(strings.TrimSpace(token))
			if token != "" {
				connectionTokens[token] = struct{}{}
			}
		}
	}

	for k, vv := range src {
		lowerKey := strings.ToLower(k)
		if IsHopByHop(lowerKey) {
			continue
		}
		if _, found := connectionTokens[lowerKey]; found {
			continue
		}
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
}

// remoteIP extracts the IP address from http.Request.RemoteAddr, stripping the port.
func remoteIP(r *http.Request) string {
	return observability.RemoteIP(r.RemoteAddr)
}

// applyProxyRequestHeaders decorates an outbound upstream request with forwarding,
// origin rewriting, and trace propagation headers.
//
// Forwarding Header Trust Policy:
//   - Evaluates checker.IsTrusted(inReq.RemoteAddr) to verify whether the connecting peer is trusted.
//   - If peer is TRUSTED:
//     Preserves existing `X-Forwarded-For` chains and appends the immediate peer IP.
//     `X-Real-IP` is set to the authentic client IP resolved via observability.ResolveClientIP.
//     `X-Forwarded-Proto` preserves incoming proto if present.
//   - If peer is UNTRUSTED (direct edge traffic or unauthorized proxy):
//     Discard all client-supplied `X-Forwarded-*` headers to prevent IP-spoofing.
//     `X-Forwarded-For` is initialized with the immediate peer IP.
//     `X-Real-IP` is set to the immediate peer IP.
//     `X-Forwarded-Proto` is determined solely by client TLS state ("https" or "http").
//   - `Host`: Set to targetHost matching Node.js `changeOrigin: true` for upstream virtual host routing.
//   - `X-Forwarded-Host`: Preserves original client Host.
//
// Protocol Limitation:
// WebSocket and HTTP/1.1 Upgrade requests (RFC 6455 / RFC 7230 §6.7) are NOT supported.
// The "Upgrade" header is treated as hop-by-hop and stripped; SentinelADC operates purely as
// an L7 HTTP request/response streaming proxy and does not hijack raw TCP sockets.
func applyProxyRequestHeaders(outReq *http.Request, inReq *http.Request, targetHost string, checker *observability.TrustedProxyChecker) {
	peerIP := remoteIP(inReq)
	if peerIP == "" {
		peerIP = "0.0.0.0"
	}

	isTrusted := checker != nil && checker.IsTrusted(inReq.RemoteAddr)

	if isTrusted {
		// 1. X-Forwarded-For
		existingXFF := inReq.Header.Get(HeaderForwardedFor)
		if existingXFF != "" {
			outReq.Header.Set(HeaderForwardedFor, existingXFF+", "+peerIP)
		} else {
			outReq.Header.Set(HeaderForwardedFor, peerIP)
		}

		// 2. X-Real-IP
		realIP := observability.ResolveClientIP(inReq, checker)
		outReq.Header.Set(HeaderRealIP, realIP)

		// 3. X-Forwarded-Proto
		proto := "http"
		if inReq.TLS != nil {
			proto = "https"
		} else if incomingProto := inReq.Header.Get(HeaderForwardedProto); incomingProto != "" {
			proto = incomingProto
		}
		outReq.Header.Set(HeaderForwardedProto, proto)
	} else {
		// Untrusted peer: discard spoofed client headers
		outReq.Header.Set(HeaderForwardedFor, peerIP)
		outReq.Header.Set(HeaderRealIP, peerIP)

		proto := "http"
		if inReq.TLS != nil {
			proto = "https"
		}
		outReq.Header.Set(HeaderForwardedProto, proto)
	}

	// 4. X-Forwarded-Host
	outReq.Header.Set(HeaderForwardedHost, inReq.Host)

	// 5. Host rewriting (changeOrigin: true)
	if targetHost != "" {
		outReq.Host = targetHost
	}

	// 6. Trace & correlation context propagation
	reqID := inReq.Header.Get(HeaderCorrelationID)
	if reqID == "" {
		reqID = inReq.Header.Get(HeaderRequestID)
	}
	if reqID == "" {
		reqID = observability.RequestIDFromContext(inReq.Context())
	}
	if reqID != "" {
		outReq.Header.Set(HeaderRequestID, reqID)
		outReq.Header.Set(HeaderCorrelationID, reqID)
	}
}

// applyProxyResponseHeaders copies upstream response headers and decorates with SentinelADC metadata.
func applyProxyResponseHeaders(w http.ResponseWriter, upstreamHeader http.Header, backendID, algorithm, reason string) {
	copyHeaderPreservingExclusions(w.Header(), upstreamHeader)

	if backendID != "" {
		w.Header().Set(HeaderBackendID, backendID)
	}
	if algorithm != "" {
		w.Header().Set(HeaderLBAlgorithm, algorithm)
	}
	if reason != "" {
		w.Header().Set(HeaderLBReason, reason)
	}
}

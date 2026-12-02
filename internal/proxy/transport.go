package proxy

import (
	"net"
	"net/http"
	"sync"
	"time"
)

// TransportPool encapsulates a shared, persistent *http.Transport configured for
// high-concurrency Layer-7 reverse proxying and TCP connection reuse.
//
// Architectural Distinction:
//   - Upstream Connection Pool (TransportPool): Governs physical TCP/TLS sockets kept open
//     between SentinelADC and upstream backends (idle vs active sockets, keep-alives).
//   - Backend Active-Request Counter (Backend.activeConnections): Governs logical in-flight
//     HTTP transactions currently routed to a backend, used for Least Connections scheduling
//     and zero-downtime draining.
//
// These are fundamentally distinct resources with different lifecycles and concurrency rules.
type TransportPool struct {
	transport *http.Transport
	closeOnce sync.Once
}

// NewTransportPool initializes a persistent, shared connection pool using the provided Config.
//
// Default Rationale:
//   - MaxIdleConns (1000): Allows up to 1,000 idle keep-alive connections across all upstream backends,
//     minimizing TCP handshakes during bursts across large clusters.
//   - MaxIdleConnsPerHost (256): Matches Node.js `maxFreeSockets: 256`, preventing rapid socket churn
//     and TIME_WAIT socket exhaustion when routing high-volume traffic to a single host.
//   - MaxConnsPerHost (1000): Matches Node.js `maxSockets: 1000`, setting a safe ceiling on concurrent
//     connections to prevent overwhelming upstream servers.
//   - IdleConnTimeout (30s): Matches Node.js `keepAliveMsecs: 30000`, cleanly reaping stale sockets.
//   - ResponseHeaderTimeout (30s): Matches Node.js `TIMEOUTS.PROXY_TIMEOUT (30s)`, bounding upstream hangs.
func NewTransportPool(cfg Config) *TransportPool {
	dialer := &net.Dialer{
		Timeout:   cfg.DialTimeout,
		KeepAlive: cfg.KeepAliveInterval,
	}

	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          cfg.MaxIdleConns,
		MaxIdleConnsPerHost:   cfg.MaxIdleConnsPerHost,
		MaxConnsPerHost:       cfg.MaxConnsPerHost,
		IdleConnTimeout:       cfg.IdleConnTimeout,
		TLSHandshakeTimeout:   cfg.TLSHandshakeTimeout,
		ResponseHeaderTimeout: cfg.ResponseHeaderTimeout,
		ExpectContinueTimeout: 1 * time.Second,
		DisableKeepAlives:     false,
	}

	return &TransportPool{
		transport: tr,
	}
}

// RoundTrip executes a single HTTP transaction via the shared connection pool.
// It respects request contexts for deadline cancellation and connection aborts.
func (tp *TransportPool) RoundTrip(req *http.Request) (*http.Response, error) {
	return tp.transport.RoundTrip(req)
}

// Close closes all idle connections in the transport pool.
func (tp *TransportPool) Close() error {
	tp.closeOnce.Do(func() {
		tp.transport.CloseIdleConnections()
	})
	return nil
}

// Transport returns the underlying *http.Transport for testing or inspection.
func (tp *TransportPool) Transport() *http.Transport {
	return tp.transport
}

package proxy

import "time"

// Config defines the operational parameters for the reverse proxy and transport pool.
type Config struct {
	// ResponseHeaderTimeout is the maximum duration for reading response headers from the upstream backend.
	// Matches Node.js TIMEOUTS.PROXY_TIMEOUT (30s).
	ResponseHeaderTimeout time.Duration

	// IdleConnTimeout is the maximum duration an idle keep-alive connection will remain in the pool.
	// Matches Node.js keepAliveMsecs (30s).
	IdleConnTimeout time.Duration

	// MaxIdleConns controls the maximum number of idle (keep-alive) connections across all hosts.
	MaxIdleConns int

	// MaxIdleConnsPerHost controls the maximum idle (keep-alive) connections to keep per host.
	// Matches Node.js maxFreeSockets (256).
	MaxIdleConnsPerHost int

	// MaxConnsPerHost limits the total number of connections per host (active + idle).
	// Matches Node.js maxSockets (1000). 0 means unlimited.
	MaxConnsPerHost int

	// DialTimeout is the maximum duration for establishing a TCP connection to an upstream backend.
	DialTimeout time.Duration

	// KeepAliveInterval specifies the interval between keep-alive probes for an active network connection.
	KeepAliveInterval time.Duration

	// TLSHandshakeTimeout specifies the maximum amount of time waiting for a TLS handshake.
	TLSHandshakeTimeout time.Duration

	// TrustedProxies contains CIDR blocks and IP addresses of upstream proxies whose
	// forwarding headers (X-Forwarded-For, X-Forwarded-Proto, X-Forwarded-Host) are trusted.
	// If the immediate connecting peer does not match any entry in TrustedProxies,
	// incoming forwarding headers are discarded to prevent IP spoofing.
	// A special value "*" trusts all incoming forwarding headers.
	TrustedProxies []string

	// TrustForwardingHeaders controls fallback trust when TrustedProxies is not explicitly configured.
	// Defaults to false for secure-by-default perimeter protection against IP spoofing.
	TrustForwardingHeaders bool

	// RetryEnabled enables bounded automatic retries for safe/idempotent methods.
	RetryEnabled bool

	// MaxRetries is the maximum number of retry attempts after the initial attempt (e.g., 2 => 3 total attempts).
	MaxRetries int

	// RetryBaseDelay is the base delay for exponential backoff with full jitter.
	RetryBaseDelay time.Duration

	// RetryMaxDelay is the ceiling for exponential backoff with full jitter.
	RetryMaxDelay time.Duration

	// RetryMethods lists HTTP methods eligible for automatic retries (default: GET, HEAD, OPTIONS).
	RetryMethods []string

	// RetryJitterFn optionally overrides random jitter calculation [0, max) for deterministic tests.
	RetryJitterFn func(max time.Duration) time.Duration
}

// DefaultConfig provides production-tuned defaults matching Node.js architecture.
func DefaultConfig() Config {
	return Config{
		ResponseHeaderTimeout:  30 * time.Second,
		IdleConnTimeout:        30 * time.Second,
		MaxIdleConns:           1000,
		MaxIdleConnsPerHost:    256,
		MaxConnsPerHost:        1000,
		DialTimeout:            10 * time.Second,
		KeepAliveInterval:      30 * time.Second,
		TLSHandshakeTimeout:    10 * time.Second,
		TrustedProxies:         []string{"127.0.0.1/32", "::1/128"}, // Trust localhost loopback by default
		TrustForwardingHeaders: false,
		RetryEnabled:           true,
		MaxRetries:             2,
		RetryBaseDelay:         50 * time.Millisecond,
		RetryMaxDelay:          500 * time.Millisecond,
		RetryMethods:           []string{"GET", "HEAD", "OPTIONS"},
	}
}

package ratelimit

import (
	"context"
	"errors"
	"time"
)

var (
	// ErrRedisUnavailable indicates Redis is disconnected, unconfigured, or unreachable.
	ErrRedisUnavailable = errors.New("redis rate limit store is unavailable")
)

// Result represents the outcome of an evaluated rate-limit decision.
type Result struct {
	Allowed      bool          `json:"allowed"`
	Limit        int           `json:"limit"`
	Remaining    int           `json:"remaining"`
	RetryAfter   time.Duration `json:"retryAfter"`
	ResetAt      time.Time     `json:"resetAt"`
	IsFallback   bool          `json:"isFallback"`
}

// Penalty represents a temporary rate-limit restriction applied to a specific IP.
type Penalty struct {
	MaxRequests int       `json:"maxRequests"`
	ExpiresAt   time.Time `json:"expiresAt"`
	Reason      string    `json:"reason"`
}

// Limiter defines the rate limiting interface.
type Limiter interface {
	// Allow evaluates whether a request from client IP is allowed.
	Allow(ctx context.Context, ip string, cost int) (Result, error)

	// ApplyPenalty tightens the rate limit capacity for a specific IP.
	ApplyPenalty(ip string, maxRequests int, duration time.Duration, reason string)

	// RemovePenalty clears any active penalty for a specific IP.
	RemovePenalty(ip string) bool

	// GetPenalty returns the active penalty for a specific IP if present.
	GetPenalty(ip string) (Penalty, bool)

	// IsRedisActive returns true if Redis is currently connected and operational.
	IsRedisActive() bool

	// Close terminates background routines and connections cleanly.
	Close() error
}

// MicrotokensPerToken is the fixed-point scaling factor used in integer token bucket math.
const MicrotokensPerToken = 1_000_000

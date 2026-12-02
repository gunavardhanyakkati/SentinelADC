package idempotency

import (
	"errors"
	"net/http"
	"time"
)

// RecordState represents the lifecycle state of a distributed idempotency record.
type RecordState string

const (
	StateInProgress RecordState = "IN_PROGRESS"
	StateCompleted  RecordState = "COMPLETED"
	StateRetryable  RecordState = "RETRYABLE"
	StateFailed     RecordState = "FAILED"
)

// AcquireOutcome classifies the result of attempting to acquire ownership of an idempotency key.
type AcquireOutcome int

const (
	OutcomeAcquired AcquireOutcome = iota + 1
	OutcomeReplay
	OutcomeInProgress
	OutcomeConflict
	OutcomeFailed
)

var (
	ErrInvalidKey       = errors.New("invalid idempotency key")
	ErrKeyTooLong       = errors.New("idempotency key exceeds maximum length")
	ErrStaleOwner       = errors.New("stale idempotency owner or fencing version mismatch")
	ErrRecordNotFound   = errors.New("idempotency record not found")
	ErrStoreUnavailable = errors.New("idempotency store unavailable")
	ErrBodyTooLarge     = errors.New("request body exceeds idempotency replay limit")
)

// Config configures the idempotency-aware retry and deduplication subsystem.
type Config struct {
	Enabled             bool
	HeaderName          string
	TTL                 time.Duration
	LeaseDuration       time.Duration
	MaxKeyLength        int
	MaxResponseBytes    int64
	MaxRequestBytes     int64
	InProgressWait      time.Duration
	InProgressPoll      time.Duration
	MaxInProgress       int
	RetryEnabled        bool
	FailClosed          bool
	KeyPrefix           string
	SupportedRoutes     []string
	SupportedMethods    []string
	UnauthScopeMode     string // "client-ip" (default) or "global"
	AllowAllBackends    bool   // Explicit opt-in for all backends (e.g. via env), false by default
	SupportedBackendIDs []string
}

// DefaultConfig returns production-conscious defaults for idempotency handling.
func DefaultConfig() Config {
	return Config{
		Enabled:          true,
		HeaderName:       "Idempotency-Key",
		TTL:              24 * time.Hour,
		LeaseDuration:    30 * time.Second,
		MaxKeyLength:     128,
		MaxResponseBytes: 1024 * 1024, // 1 MiB
		MaxRequestBytes:  1024 * 1024, // 1 MiB
		InProgressWait:   2 * time.Second,
		InProgressPoll:   25 * time.Millisecond,
		MaxInProgress:    10000,
		RetryEnabled:     true,
		FailClosed:       true,
		KeyPrefix:        "sentinel:idempotency:",
		SupportedMethods: []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete},
		UnauthScopeMode:  "client-ip",
	}
}

// ReplayResponse holds a bounded, header-filtered completed HTTP response for replay.
type ReplayResponse struct {
	StatusCode  int                 `json:"statusCode"`
	Headers     map[string][]string `json:"headers,omitempty"`
	Body        []byte              `json:"body,omitempty"`
	Oversized   bool                `json:"oversized,omitempty"`
	CompletedAt time.Time           `json:"completedAt"`
}

// Record represents a distributed idempotency record stored in Redis or memory.
type Record struct {
	ScopedKey   string          `json:"scopedKey"`
	Fingerprint string          `json:"fingerprint"`
	State       RecordState     `json:"state"`
	OwnerToken  string          `json:"ownerToken"`
	Version     int64           `json:"version"`
	CreatedAt   time.Time       `json:"createdAt"`
	ExpiresAt   time.Time       `json:"expiresAt"`
	Response    *ReplayResponse `json:"response,omitempty"`
}

// AcquireResult is returned by Store.Acquire.
type AcquireResult struct {
	Outcome    AcquireOutcome
	OwnerToken string
	Version    int64
	Replay     *ReplayResponse
	Record     *Record
}

// Observer receives bounded-cardinality idempotency events for Prometheus/metrics.
type Observer interface {
	IncIdempotencyRequest()
	IncIdempotencyRecordCreated()
	IncIdempotencyReplay()
	IncIdempotencyInProgressDuplicate()
	IncIdempotencyConflict()
	IncIdempotencyAcquisitionFailure()
	IncIdempotencyRedisError()
	IncIdempotencyRetry()
	IncIdempotencyRetryPrevented()
	IncIdempotencyOversizedResponse()
}

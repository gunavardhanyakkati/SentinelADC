package health

import (
	"math"
	"sync"
	"time"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/backend"
)

// CheckSample represents an individual health-check observation in the sliding window.
type CheckSample struct {
	Timestamp  time.Time     `json:"timestamp"`
	Success    bool          `json:"success"`
	Latency    time.Duration `json:"latency"`
	LatencyMs  float64       `json:"latencyMs"`
	StatusCode int           `json:"statusCode,omitempty"`
	Error      string        `json:"error,omitempty"`
}

// BackendStats represents rolling aggregate metrics computed from the sliding window.
type BackendStats struct {
	TotalChecks          int64         `json:"totalChecks"`
	SuccessfulChecks     int64         `json:"successfulChecks"`
	ConsecutiveFailures  int           `json:"consecutiveFailures"`
	ConsecutiveSuccesses int           `json:"consecutiveSuccesses"`
	AverageLatency       float64       `json:"averageLatency"`
	SuccessRate          float64       `json:"successRate"`
	UptimePercentage     float64       `json:"uptimePercentage"`
	LastCheckTime        *time.Time    `json:"lastCheckTime,omitempty"`
	Checks               []CheckSample `json:"checks"`
}

// BackendHealth combines backend identity, current state, and rolling health statistics.
type BackendHealth struct {
	ID                   string              `json:"id"`
	URL                  string              `json:"url"`
	Healthy              bool                `json:"healthy"`
	Status               string              `json:"status"` // "healthy", "degraded", "unhealthy"
	HealthState          backend.HealthState `json:"healthState"`
	Weight               int                 `json:"weight"`
	ActiveConnections    int64               `json:"activeConnections"`
	TotalChecks          int64               `json:"totalChecks"`
	SuccessfulChecks     int64               `json:"successfulChecks"`
	ConsecutiveFailures  int                 `json:"consecutiveFailures"`
	ConsecutiveSuccesses int                 `json:"consecutiveSuccesses"`
	AverageLatency       float64             `json:"averageLatency"`
	SuccessRate          float64             `json:"successRate"`
	UptimePercentage     float64             `json:"uptimePercentage"`
	LastCheckTime        *time.Time          `json:"lastCheckTime,omitempty"`
	Checks               []CheckSample       `json:"checks"`
}

// GatewayHealth represents the overall gateway status envelope matching Node.js GET /api/health.
type GatewayHealth struct {
	Status    string           `json:"status"` // "green", "yellow", "red"
	Backends  []*BackendHealth `json:"backends"`
	Timestamp string           `json:"timestamp"`
}

// StoreConfig controls window size and health state thresholds.
type StoreConfig struct {
	HistoryLimit       int
	UnhealthyThreshold int
	HealthyThreshold   int
}

// DefaultStoreConfig provides default settings matching Node.js healthStore.
func DefaultStoreConfig() StoreConfig {
	return StoreConfig{
		HistoryLimit:       20,
		UnhealthyThreshold: 3,
		HealthyThreshold:   2,
	}
}

// Store maintains an in-memory 20-sample sliding window and calculates health states for a backend Pool.
type Store struct {
	mu     sync.RWMutex
	pool   *backend.Pool
	cfg    StoreConfig
	stats  map[string]*BackendStats
	window map[string][]CheckSample
}

// NewStore initializes a HealthStore attached to the given backend Pool.
func NewStore(pool *backend.Pool, cfg StoreConfig) *Store {
	if cfg.HistoryLimit <= 0 {
		cfg.HistoryLimit = 20
	}
	if cfg.UnhealthyThreshold <= 0 {
		cfg.UnhealthyThreshold = 3
	}
	if cfg.HealthyThreshold <= 0 {
		cfg.HealthyThreshold = 2
	}

	s := &Store{
		pool:   pool,
		cfg:    cfg,
		stats:  make(map[string]*BackendStats),
		window: make(map[string][]CheckSample),
	}

	// Initialize tracking for existing backends
	if pool != nil {
		for _, b := range pool.Backends() {
			s.initBackendLocked(b.ID())
		}
	}

	return s
}

func (s *Store) initBackendLocked(backendID string) {
	if _, exists := s.stats[backendID]; !exists {
		s.stats[backendID] = &BackendStats{
			UptimePercentage: 100.0,
			SuccessRate:      100.0,
			Checks:           make([]CheckSample, 0, s.cfg.HistoryLimit),
		}
		s.window[backendID] = make([]CheckSample, 0, s.cfg.HistoryLimit)
	}
}

// RecordResult records a single health-check sample and updates the backend's HealthState dimension.
//
// INVARIANT GUARANTEE:
// Store updates ONLY backend.SetHealthState(). It NEVER overwrites AdminState, DrainState,
// or CircuitState. Even if a health check returns 200, an administratively disabled or
// draining backend remains disabled/draining.
func (s *Store) RecordResult(backendID string, success bool, latency time.Duration, statusCode int, errMsg string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.initBackendLocked(backendID)

	stats := s.stats[backendID]
	samples := s.window[backendID]

	now := time.Now().UTC()
	latencyMs := float64(latency.Microseconds()) / 1000.0

	stats.TotalChecks++
	stats.LastCheckTime = &now

	if success {
		stats.SuccessfulChecks++
		stats.ConsecutiveFailures = 0
		stats.ConsecutiveSuccesses++
	} else {
		stats.ConsecutiveFailures++
		stats.ConsecutiveSuccesses = 0
	}

	sample := CheckSample{
		Timestamp:  now,
		Success:    success,
		Latency:    latency,
		LatencyMs:  roundTwoDecimals(latencyMs),
		StatusCode: statusCode,
		Error:      errMsg,
	}

	// Maintain 20-sample sliding window
	samples = append(samples, sample)
	if len(samples) > s.cfg.HistoryLimit {
		samples = samples[len(samples)-s.cfg.HistoryLimit:]
	}
	s.window[backendID] = samples

	// Compute rolling window metrics
	windowLen := len(samples)
	var successfulRecent int
	var totalLatencyMs float64

	for _, c := range samples {
		if c.Success {
			successfulRecent++
		}
		totalLatencyMs += c.LatencyMs
	}

	if windowLen > 0 {
		stats.SuccessRate = roundTwoDecimals((float64(successfulRecent) / float64(windowLen)) * 100.0)
		stats.AverageLatency = roundTwoDecimals(totalLatencyMs / float64(windowLen))
	} else {
		stats.SuccessRate = 100.0
		stats.AverageLatency = 0.0
	}

	if stats.TotalChecks > 0 {
		stats.UptimePercentage = roundTwoDecimals((float64(stats.SuccessfulChecks) / float64(stats.TotalChecks)) * 100.0)
	} else {
		stats.UptimePercentage = 100.0
	}

	// Copy samples into stats slice for external inspection
	stats.Checks = make([]CheckSample, len(samples))
	copy(stats.Checks, samples)

	// Evaluate new HealthState and update backend instance
	if s.pool != nil {
		if b, err := s.pool.Get(backendID); err == nil {
			newHealth := s.calculateHealthState(b.HealthState(), stats)
			b.SetHealthState(newHealth)
		}
	}
}

// RecordOverride applies an operator health override without touching AdminState, DrainState, or CircuitState.
// It seeds consecutive check counts so the backend reflects the requested HealthState immediately,
// while allowing subsequent health checks to naturally update the state based on actual upstream observations.
func (s *Store) RecordOverride(backendID string, healthy bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.initBackendLocked(backendID)

	stats := s.stats[backendID]
	samples := s.window[backendID]

	now := time.Now().UTC()
	stats.TotalChecks++
	stats.LastCheckTime = &now

	statusCode := 200
	errMsg := ""
	if healthy {
		stats.SuccessfulChecks++
		stats.ConsecutiveFailures = 0
		stats.ConsecutiveSuccesses = s.cfg.HealthyThreshold
	} else {
		statusCode = 503
		errMsg = "operator health override"
		stats.ConsecutiveFailures = s.cfg.UnhealthyThreshold
		stats.ConsecutiveSuccesses = 0
	}

	sample := CheckSample{
		Timestamp:  now,
		Success:    healthy,
		Latency:    0,
		LatencyMs:  0,
		StatusCode: statusCode,
		Error:      errMsg,
	}

	samples = append(samples, sample)
	if len(samples) > s.cfg.HistoryLimit {
		samples = samples[len(samples)-s.cfg.HistoryLimit:]
	}
	s.window[backendID] = samples

	// Compute rolling window metrics
	windowLen := len(samples)
	var successfulRecent int
	var totalLatencyMs float64
	for _, c := range samples {
		if c.Success {
			successfulRecent++
		}
		totalLatencyMs += c.LatencyMs
	}
	if windowLen > 0 {
		stats.SuccessRate = roundTwoDecimals((float64(successfulRecent) / float64(windowLen)) * 100.0)
		stats.AverageLatency = roundTwoDecimals(totalLatencyMs / float64(windowLen))
	}
	if stats.TotalChecks > 0 {
		stats.UptimePercentage = roundTwoDecimals((float64(stats.SuccessfulChecks) / float64(stats.TotalChecks)) * 100.0)
	}

	stats.Checks = make([]CheckSample, len(samples))
	copy(stats.Checks, samples)

	if s.pool != nil {
		if b, err := s.pool.Get(backendID); err == nil {
			if healthy {
				b.SetHealthState(backend.HealthHealthy)
			} else {
				b.SetHealthState(backend.HealthUnhealthy)
			}
		}
	}
}

// calculateHealthState evaluates the sliding window metrics against configured thresholds.
//
// Rules:
// 1. Consecutive failures >= UnhealthyThreshold => HealthUnhealthy
// 2. Consecutive successes >= HealthyThreshold (when currently unhealthy) => HealthHealthy
// 3. Consecutive failures > 0 OR SuccessRate < 90% => HealthDegraded
// 4. Otherwise => HealthHealthy
func (s *Store) calculateHealthState(current backend.HealthState, stats *BackendStats) backend.HealthState {
	if stats.ConsecutiveFailures >= s.cfg.UnhealthyThreshold {
		return backend.HealthUnhealthy
	}

	if current == backend.HealthUnhealthy {
		if stats.ConsecutiveSuccesses >= s.cfg.HealthyThreshold {
			return backend.HealthHealthy
		}
		return backend.HealthUnhealthy
	}

	if stats.ConsecutiveFailures > 0 || stats.SuccessRate < 90.0 {
		return backend.HealthDegraded
	}

	return backend.HealthHealthy
}

// GetBackendHealth returns health metrics and snapshots for a single backend.
func (s *Store) GetBackendHealth(backendID string) *BackendHealth {
	s.mu.RLock()
	defer s.mu.RUnlock()

	stats, exists := s.stats[backendID]
	if !exists || s.pool == nil {
		return nil
	}

	b, err := s.pool.Get(backendID)
	if err != nil {
		return nil
	}

	snap := b.Snapshot()

	statusStr := "healthy"
	switch snap.HealthState {
	case backend.HealthHealthy:
		statusStr = "healthy"
	case backend.HealthDegraded:
		statusStr = "degraded"
	case backend.HealthUnhealthy:
		statusStr = "unhealthy"
	}

	checksCopy := make([]CheckSample, len(stats.Checks))
	copy(checksCopy, stats.Checks)

	var lastCheckCopy *time.Time
	if stats.LastCheckTime != nil {
		t := *stats.LastCheckTime
		lastCheckCopy = &t
	}

	return &BackendHealth{
		ID:                   b.ID(),
		URL:                  b.URL(),
		Healthy:              snap.HealthState != backend.HealthUnhealthy,
		Status:               statusStr,
		HealthState:          snap.HealthState,
		Weight:               b.Weight(),
		ActiveConnections:    b.ActiveConnections(),
		TotalChecks:          stats.TotalChecks,
		SuccessfulChecks:     stats.SuccessfulChecks,
		ConsecutiveFailures:  stats.ConsecutiveFailures,
		ConsecutiveSuccesses: stats.ConsecutiveSuccesses,
		AverageLatency:       stats.AverageLatency,
		SuccessRate:          stats.SuccessRate,
		UptimePercentage:     stats.UptimePercentage,
		LastCheckTime:        lastCheckCopy,
		Checks:               checksCopy,
	}
}

// GetAllBackendHealth returns health metrics for all backends in the pool in stable order.
func (s *Store) GetAllBackendHealth() []*BackendHealth {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.pool == nil {
		return nil
	}

	backends := s.pool.Backends()
	result := make([]*BackendHealth, 0, len(backends))

	for _, b := range backends {
		s.initBackendLocked(b.ID())
		stats := s.stats[b.ID()]
		snap := b.Snapshot()

		statusStr := "healthy"
		switch snap.HealthState {
		case backend.HealthHealthy:
			statusStr = "healthy"
		case backend.HealthDegraded:
			statusStr = "degraded"
		case backend.HealthUnhealthy:
			statusStr = "unhealthy"
		}

		checksCopy := make([]CheckSample, len(stats.Checks))
		copy(checksCopy, stats.Checks)

		var lastCheckCopy *time.Time
		if stats.LastCheckTime != nil {
			t := *stats.LastCheckTime
			lastCheckCopy = &t
		}

		result = append(result, &BackendHealth{
			ID:                   b.ID(),
			URL:                  b.URL(),
			Healthy:              snap.HealthState != backend.HealthUnhealthy,
			Status:               statusStr,
			HealthState:          snap.HealthState,
			Weight:               b.Weight(),
			ActiveConnections:    b.ActiveConnections(),
			TotalChecks:          stats.TotalChecks,
			SuccessfulChecks:     stats.SuccessfulChecks,
			ConsecutiveFailures:  stats.ConsecutiveFailures,
			ConsecutiveSuccesses: stats.ConsecutiveSuccesses,
			AverageLatency:       stats.AverageLatency,
			SuccessRate:          stats.SuccessRate,
			UptimePercentage:     stats.UptimePercentage,
			LastCheckTime:        lastCheckCopy,
			Checks:               checksCopy,
		})
	}

	return result
}

// GetGatewayOverallHealth returns "green", "yellow", or "red" matching Node.js getGatewayOverallHealth.
// - "green": all backends are healthy
// - "yellow": some backends healthy, some degraded or unhealthy
// - "red": zero backends healthy
func (s *Store) GetGatewayOverallHealth() string {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.pool == nil || s.pool.Len() == 0 {
		return "red"
	}

	backends := s.pool.Backends()
	total := len(backends)
	healthyCount := 0

	for _, b := range backends {
		if b.HealthState() == backend.HealthHealthy {
			healthyCount++
		}
	}

	if healthyCount == total {
		return "green"
	}
	if healthyCount > 0 {
		return "yellow"
	}
	return "red"
}

func roundTwoDecimals(val float64) float64 {
	return math.Round(val*100) / 100
}

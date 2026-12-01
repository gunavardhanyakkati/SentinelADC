package metrics

import (
	"math"
	"sync"
	"time"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/backend"
)

const (
	DefaultWindow       = 60 * time.Second
	DefaultHistoryLimit = 100
)

type sample struct {
	latencyMs float64
	isError   bool
	timestamp time.Time
}

type backendHistory struct {
	mu      sync.Mutex
	samples []sample
}

// BackendMetrics represents real-time sliding-window performance metrics and score for a backend.
type BackendMetrics struct {
	ID                string  `json:"id"`
	URL               string  `json:"url"`
	Healthy           bool    `json:"healthy"`
	Status            string  `json:"status"`
	RequestCount      int     `json:"requestCount"`
	AverageLatency    float64 `json:"averageLatency"`
	ErrorRate         float64 `json:"errorRate"`
	ActiveConnections int64   `json:"activeConnections"`
	Score             int     `json:"score"`
}

// Store maintains bounded per-backend sliding-window transaction metrics (60s, max 100 samples)
// and computes 0-100 performance scores while sourcing live connection/health state from backend.Pool.
type Store struct {
	pool         *backend.Pool
	window       time.Duration
	historyLimit int
	nowFn        func() time.Time

	mu      sync.RWMutex
	history map[string]*backendHistory
}

// NewStore creates a new sliding-window backend metrics Store.
func NewStore(pool *backend.Pool, window time.Duration, historyLimit int, nowFn func() time.Time) *Store {
	if window <= 0 {
		window = DefaultWindow
	}
	if historyLimit <= 0 {
		historyLimit = DefaultHistoryLimit
	}
	if nowFn == nil {
		nowFn = time.Now
	}

	hist := make(map[string]*backendHistory)
	if pool != nil {
		for _, b := range pool.Backends() {
			hist[b.ID()] = &backendHistory{
				samples: make([]sample, 0, historyLimit),
			}
		}
	}

	return &Store{
		pool:         pool,
		window:       window,
		historyLimit: historyLimit,
		nowFn:        nowFn,
		history:      hist,
	}
}

// RecordTransaction records a completed upstream backend transaction.
func (s *Store) RecordTransaction(backendID string, latency time.Duration, isError bool) {
	if backendID == "" {
		return
	}

	bh := s.getOrCreateHistory(backendID)
	now := s.nowFn()
	latencyMs := float64(latency.Nanoseconds()) / 1e6

	bh.mu.Lock()
	bh.samples = append(bh.samples, sample{
		latencyMs: latencyMs,
		isError:   isError,
		timestamp: now,
	})
	s.cleanupLocked(bh, now)
	bh.mu.Unlock()
}

// GetBackendMetrics computes aggregated sliding-window metrics and score for a single backend.
func (s *Store) GetBackendMetrics(backendID string) (BackendMetrics, bool) {
	if s.pool == nil {
		return BackendMetrics{}, false
	}
	b, err := s.pool.Get(backendID)
	if err != nil || b == nil {
		return BackendMetrics{}, false
	}
	return s.computeForBackend(b), true
}

// GetAllMetrics computes metrics and scores for all backends currently in the pool.
func (s *Store) GetAllMetrics() []BackendMetrics {
	if s.pool == nil {
		return []BackendMetrics{}
	}
	backends := s.pool.Backends()
	out := make([]BackendMetrics, 0, len(backends))
	for _, b := range backends {
		out = append(out, s.computeForBackend(b))
	}
	return out
}

func (s *Store) computeForBackend(b *backend.Backend) BackendMetrics {
	now := s.nowFn()
	bh := s.getOrCreateHistory(b.ID())

	bh.mu.Lock()
	s.cleanupLocked(bh, now)
	reqCount := len(bh.samples)
	var totalLatency float64
	var errorCount int
	for _, sm := range bh.samples {
		totalLatency += sm.latencyMs
		if sm.isError {
			errorCount++
		}
	}
	bh.mu.Unlock()

	var avgLatency float64
	var errorRate float64
	if reqCount > 0 {
		avgLatency = math.Round((totalLatency/float64(reqCount))*100) / 100
		errorRate = math.Round((float64(errorCount)/float64(reqCount))*10000) / 100
	}

	snap := b.Snapshot()
	healthy := snap.HealthState == backend.HealthHealthy
	activeConns := snap.ActiveConnections
	score := CalculateScore(healthy, avgLatency, errorRate, activeConns)

	return BackendMetrics{
		ID:                snap.ID,
		URL:               snap.URL,
		Healthy:           healthy,
		Status:            snap.HealthState.String(),
		RequestCount:      reqCount,
		AverageLatency:    avgLatency,
		ErrorRate:         errorRate,
		ActiveConnections: activeConns,
		Score:             score,
	}
}

// CalculateScore implements the Node.js 0-100 backend performance scoring formula:
// Base 100 - latencyPenalty (max 40) - errorPenalty (max 50) - concurrencyPenalty (max 30);
// returns 0 immediately if backend is unhealthy.
func CalculateScore(healthy bool, avgLatencyMs, errorRatePct float64, activeConnections int64) int {
	if !healthy {
		return 0
	}

	score := 100.0
	latencyPenalty := math.Min(40.0, avgLatencyMs/10.0)
	score -= latencyPenalty

	errorPenalty := (errorRatePct / 100.0) * 50.0
	score -= errorPenalty

	connPenalty := math.Min(30.0, float64(activeConnections)*5.0)
	score -= connPenalty

	if score < 0 {
		return 0
	}
	return int(math.Round(score))
}

func (s *Store) getOrCreateHistory(backendID string) *backendHistory {
	s.mu.RLock()
	bh, ok := s.history[backendID]
	s.mu.RUnlock()
	if ok {
		return bh
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if bh, ok = s.history[backendID]; ok {
		return bh
	}
	bh = &backendHistory{
		samples: make([]sample, 0, s.historyLimit),
	}
	s.history[backendID] = bh
	return bh
}

func (s *Store) cleanupLocked(bh *backendHistory, now time.Time) {
	cutoff := now.Add(-s.window)
	n := 0
	for _, sm := range bh.samples {
		if sm.timestamp.After(cutoff) {
			bh.samples[n] = sm
			n++
		}
	}
	bh.samples = bh.samples[:n]

	if len(bh.samples) > s.historyLimit {
		excess := len(bh.samples) - s.historyLimit
		copy(bh.samples, bh.samples[excess:])
		bh.samples = bh.samples[:s.historyLimit]
	}
}

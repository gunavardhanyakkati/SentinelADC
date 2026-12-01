package anomaly

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/config"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/observability"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/security"
)

// ClockFunc returns the current time.
type ClockFunc func() time.Time

// PenaltyApplier allows the anomaly detector to apply rate limit penalties to flagged IPs.
type PenaltyApplier interface {
	ApplyPenalty(ip string, maxRequests int, duration time.Duration, reason string)
}

// AuditRecorder records security events into the audit log.
type AuditRecorder interface {
	LogEvent(eventType string, r *http.Request, details map[string]any) security.SecurityEvent
}

// AnomalyEvent models a flagged traffic anomaly.
type AnomalyEvent struct {
	ID          string  `json:"id"`
	IP          string  `json:"ip"`
	CurrentRate int     `json:"currentRate"`
	EWMA        float64 `json:"ewma"`
	StdDev      float64 `json:"stddev"`
	ZScore      float64 `json:"zScore"`
	Threshold   float64 `json:"threshold"`
	Timestamp   string  `json:"timestamp"`
	Enforced    bool    `json:"enforced"`
}

// Baseline models the current statistical baseline for an IP.
type Baseline struct {
	IP             string  `json:"ip"`
	EWMA           float64 `json:"ewma"`
	StdDev         float64 `json:"stddev"`
	TotalRequests  int64   `json:"totalRequests"`
	TotalAnomalies int64   `json:"totalAnomalies"`
	LastZScore     float64 `json:"lastZScore"`
	LastFlagged    string  `json:"lastFlagged,omitempty"`
}

// IPStats tracks internal statistics for a single client IP.
type IPStats struct {
	EWMA           float64
	Variance       float64
	WindowCount    int64
	WindowStart    time.Time
	LastSeen       time.Time
	TotalRequests  int64
	TotalAnomalies int64
	LastZScore     float64
	LastFlagged    string
}

// Detector manages online statistical anomaly detection over client request rates.
type Detector struct {
	mu                 sync.RWMutex
	enabled            atomic.Bool
	alpha              float64
	zThreshold         float64
	autoEnforce        atomic.Bool
	penaltyMaxRequests int
	penaltyWindow      time.Duration
	windowDuration     time.Duration
	evalInterval       time.Duration
	idleTTL            time.Duration
	maxTrackedIPs      int

	ipStats        map[string]*IPStats
	anomalies      []AnomalyEvent
	listeners      []func(AnomalyEvent)
	penaltyApplier PenaltyApplier
	auditLogger    AuditRecorder
	logger         *slog.Logger
	clock          ClockFunc

	lifecycleMu sync.Mutex
	stopCh      chan struct{}
	doneCh      chan struct{}
	started     atomic.Bool
	closed      atomic.Bool
	wg          sync.WaitGroup
}

// NewDetector creates a new Detector with the specified configuration.
func NewDetector(
	cfg config.AnomalyConfig,
	penaltyApplier PenaltyApplier,
	auditLogger AuditRecorder,
	logger *slog.Logger,
	clock ClockFunc,
) *Detector {
	if clock == nil {
		clock = time.Now
	}
	if logger == nil {
		logger = slog.Default()
	}

	alpha := cfg.Alpha
	if alpha <= 0 || alpha >= 1 {
		alpha = 0.3
	}

	zThreshold := cfg.ZThreshold
	if zThreshold <= 0 {
		zThreshold = 3.0
	}

	windowDuration := cfg.WindowDuration
	if windowDuration <= 0 {
		windowDuration = 10 * time.Second
	}

	evalInterval := cfg.EvalInterval
	if evalInterval <= 0 {
		evalInterval = 5 * time.Second
	}

	penaltyMaxRequests := cfg.PenaltyMaxRequests
	if penaltyMaxRequests <= 0 {
		penaltyMaxRequests = 10
	}

	penaltyWindow := cfg.PenaltyWindow
	if penaltyWindow <= 0 {
		penaltyWindow = 300 * time.Second
	}

	maxTrackedIPs := cfg.MaxTrackedIPs
	if maxTrackedIPs <= 0 {
		maxTrackedIPs = 10000
	}

	d := &Detector{
		alpha:              alpha,
		zThreshold:         zThreshold,
		penaltyMaxRequests: penaltyMaxRequests,
		penaltyWindow:      penaltyWindow,
		windowDuration:     windowDuration,
		evalInterval:       evalInterval,
		idleTTL:            5 * time.Minute,
		maxTrackedIPs:      maxTrackedIPs,
		ipStats:            make(map[string]*IPStats),
		anomalies:          make([]AnomalyEvent, 0, 100),
		penaltyApplier:     penaltyApplier,
		auditLogger:        auditLogger,
		logger:             logger,
		clock:              clock,
		stopCh:             make(chan struct{}),
		doneCh:             make(chan struct{}),
	}

	d.enabled.Store(cfg.Enabled)
	d.autoEnforce.Store(cfg.AutoEnforce)

	return d
}

// Start launches the background window evaluation goroutine.
func (d *Detector) Start() {
	d.lifecycleMu.Lock()
	defer d.lifecycleMu.Unlock()
	if !d.enabled.Load() || d.closed.Load() || d.started.Load() {
		return
	}
	d.started.Store(true)
	d.wg.Add(1)
	go d.evaluationLoop()
}

// Stop cleanly terminates the background evaluation goroutine and waits for exit.
func (d *Detector) Stop() {
	_ = d.StopWithContext(context.Background())
}

// StopWithContext signals the background evaluation loop to stop and waits for exit
// up to ctx's deadline. Repeated and concurrent calls are safe.
//
// Limitation: EvaluateWindows invokes registered listeners, audit logging, and
// penalty callbacks outside the detector mutex. Go cannot forcibly terminate a
// goroutine blocked inside an arbitrary callback; if a callback remains blocked
// past ctx's deadline, StopWithContext returns ctx.Err() promptly and the detector
// cannot be restarted or accept new background evaluation work afterward.
func (d *Detector) StopWithContext(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}

	d.lifecycleMu.Lock()
	if d.closed.CompareAndSwap(false, true) {
		close(d.stopCh)
		if !d.started.Load() {
			close(d.doneCh)
		}
	}
	done := d.doneCh
	d.lifecycleMu.Unlock()

	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (d *Detector) evaluationLoop() {
	defer close(d.doneCh)
	defer d.wg.Done()
	ticker := time.NewTicker(d.evalInterval)
	defer ticker.Stop()

	for {
		select {
		case <-d.stopCh:
			return
		case <-ticker.C:
			if d.closed.Load() {
				return
			}
			d.EvaluateWindows()
		}
	}
}

// OnAnomaly registers a callback for anomaly notifications.
func (d *Detector) OnAnomaly(fn func(AnomalyEvent)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.listeners = append(d.listeners, fn)
}

// RecordRequest records a single incoming request for the client IP.
func (d *Detector) RecordRequest(ip string) {
	if !d.enabled.Load() || ip == "" {
		return
	}

	now := d.clock()

	d.mu.Lock()
	defer d.mu.Unlock()

	stats, exists := d.ipStats[ip]
	if !exists {
		// Enforce maximum capacity bound
		if len(d.ipStats) >= d.maxTrackedIPs {
			d.evictOldestLocked(now)
		}

		stats = &IPStats{
			EWMA:        0,
			Variance:    1.0, // Default initial variance to prevent divide by zero
			WindowCount: 0,
			WindowStart: now,
			LastSeen:    now,
		}
		d.ipStats[ip] = stats
	}

	stats.WindowCount++
	stats.TotalRequests++
	stats.LastSeen = now
}

// evictOldestLocked evicts inactive or least recently seen IP stats when capacity is reached.
func (d *Detector) evictOldestLocked(now time.Time) {
	var oldestIP string
	var oldestTime time.Time

	for ip, stats := range d.ipStats {
		// Evict idle IPs immediately (no requests past idleTTL)
		if now.Sub(stats.LastSeen) > d.idleTTL && stats.WindowCount == 0 {
			delete(d.ipStats, ip)
			return
		}
		if oldestIP == "" || stats.LastSeen.Before(oldestTime) {
			oldestIP = ip
			oldestTime = stats.LastSeen
		}
	}

	if oldestIP != "" {
		delete(d.ipStats, oldestIP)
	}
}

// EvaluateWindows processes all accumulated IP windows, baselines, and flags anomalies.
func (d *Detector) EvaluateWindows() {
	if !d.enabled.Load() {
		return
	}

	now := d.clock()

	var flaggedEvents []AnomalyEvent
	var penaltiesToApply []string

	d.mu.Lock()
	for ip, stats := range d.ipStats {
		// Evict idle IPs that have received no traffic past idleTTL
		if stats.WindowCount == 0 && now.Sub(stats.LastSeen) > d.idleTTL {
			delete(d.ipStats, ip)
			continue
		}

		elapsed := now.Sub(stats.WindowStart)
		if elapsed < d.windowDuration {
			continue // Window still accumulating
		}

		// Convert current window count to rate (requests per minute equivalent)
		// Dividing by actual elapsed seconds ensures delayed/missed ticker intervals compute accurate rates.
		elapsedSeconds := elapsed.Seconds()
		if elapsedSeconds <= 0 {
			elapsedSeconds = 1.0
		}
		currentRate := (float64(stats.WindowCount) / elapsedSeconds) * 60.0
		stats.WindowStart = now
		stats.WindowCount = 0

		// Initialize baseline on first interval (EWMA == 0)
		if stats.EWMA == 0 {
			stats.EWMA = currentRate
			stats.Variance = math.Max(1.0, currentRate*0.2)
			continue
		}

		// Compute stddev with 1.0 floor
		stddev := CalculateStdDev(stats.Variance)

		// Calculate Z-Score deviation: (currentRate - prevEWMA) / stddev
		prevEWMA := stats.EWMA
		diff := currentRate - prevEWMA
		zScore := Round2(diff / stddev)
		stats.LastZScore = zScore

		// Update EWMA and variance estimates using Welford's EWMA update AFTER calculating z-score
		stats.EWMA = CalculateEWMA(d.alpha, currentRate, prevEWMA)
		stats.Variance = CalculateVariance(d.alpha, currentRate, prevEWMA, stats.Variance)

		// Anomaly trigger condition: z-score >= zThreshold AND minimum volume threshold (>= 15 req/min)
		threshold := d.zThreshold
		if zScore >= threshold && currentRate >= 15.0 {
			stats.TotalAnomalies++
			isoTime := now.UTC().Format(time.RFC3339)
			stats.LastFlagged = isoTime

			event := AnomalyEvent{
				ID:          generateAnomalyID(),
				IP:          ip,
				CurrentRate: int(math.Round(currentRate)),
				EWMA:        stats.EWMA,
				StdDev:      Round2(stddev),
				ZScore:      zScore,
				Threshold:   threshold,
				Timestamp:   isoTime,
				Enforced:    d.autoEnforce.Load(),
			}

			flaggedEvents = append(flaggedEvents, event)
			d.anomalies = append(d.anomalies, event)
			if len(d.anomalies) > 100 {
				d.anomalies = d.anomalies[1:]
			}

			if d.autoEnforce.Load() {
				penaltiesToApply = append(penaltiesToApply, ip)
			}
		}
	}

	listeners := make([]func(AnomalyEvent), len(d.listeners))
	copy(listeners, d.listeners)
	d.mu.Unlock()

	// Post-processing outside mutex lock
	for _, event := range flaggedEvents {
		d.logger.Warn(
			"🚨 Statistical anomaly flagged",
			slog.String("ip", event.IP),
			slog.Int("rate", event.CurrentRate),
			slog.Float64("ewma", event.EWMA),
			slog.Float64("zScore", event.ZScore),
		)

		if d.auditLogger != nil {
			d.auditLogger.LogEvent(
				"statistical-anomaly",
				nil,
				map[string]any{
					"reason": fmt.Sprintf(
						"Statistical anomaly detected: IP %s request rate (%d/min) exceeded baseline EWMA (%.2f/min) by %.2f stddevs (z-threshold: %.2f).",
						event.IP, event.CurrentRate, event.EWMA, event.ZScore, event.Threshold,
					),
					"id":          event.ID,
					"ip":          event.IP,
					"path":        "N/A (Rate Anomaly)",
					"currentRate": event.CurrentRate,
					"ewma":        event.EWMA,
					"stddev":      event.StdDev,
					"zScore":      event.ZScore,
					"threshold":   event.Threshold,
					"timestamp":   event.Timestamp,
					"enforced":    event.Enforced,
				},
			)
		}

		for _, fn := range listeners {
			fn(event)
		}
	}

	for _, ip := range penaltiesToApply {
		if d.penaltyApplier != nil {
			d.penaltyApplier.ApplyPenalty(ip, d.penaltyMaxRequests, d.penaltyWindow, "statistical-anomaly")
			d.logger.Info(
				"🛡️ Auto-enforcement applied: Throttled rate limit",
				slog.String("ip", ip),
				slog.Int("maxRequests", d.penaltyMaxRequests),
				slog.Duration("duration", d.penaltyWindow),
			)
		}
	}
}

func generateAnomalyID() string {
	b := make([]byte, 3)
	_, _ = rand.Read(b)
	return fmt.Sprintf("anomaly-%d-%s", time.Now().UnixMilli(), hex.EncodeToString(b))
}

// SetAutoEnforce toggles auto-enforcement mode.
func (d *Detector) SetAutoEnforce(enabled bool) {
	d.autoEnforce.Store(enabled)
	d.logger.Info("Anomaly auto-enforcement mode set", slog.Bool("enabled", enabled))
}

// IsAutoEnforce returns whether auto-enforcement is active.
func (d *Detector) IsAutoEnforce() bool {
	return d.autoEnforce.Load()
}

// SetZThreshold sets the Z-score threshold.
func (d *Detector) SetZThreshold(threshold float64) {
	if threshold <= 0 {
		threshold = 3.0
	}
	d.mu.Lock()
	d.zThreshold = threshold
	d.mu.Unlock()
	d.logger.Info("Anomaly z-score threshold set", slog.Float64("threshold", threshold))
}

// ZThreshold returns the current Z-score threshold.
func (d *Detector) ZThreshold() float64 {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.zThreshold
}

// Alpha returns the smoothing factor alpha.
func (d *Detector) Alpha() float64 {
	return d.alpha
}

// PenaltyMaxRequests returns the configured penalty max requests.
func (d *Detector) PenaltyMaxRequests() int {
	return d.penaltyMaxRequests
}

// PenaltyWindow returns the configured penalty window.
func (d *Detector) PenaltyWindow() time.Duration {
	return d.penaltyWindow
}

// IsEnabled returns whether anomaly detection is enabled.
func (d *Detector) IsEnabled() bool {
	return d.enabled.Load()
}

// SetEnabled toggles whether anomaly detection is enabled.
func (d *Detector) SetEnabled(enabled bool) {
	d.enabled.Store(enabled)
}

// GetAnomalies returns the sliding window log of flagged anomaly events.
func (d *Detector) GetAnomalies() []AnomalyEvent {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make([]AnomalyEvent, len(d.anomalies))
	copy(out, d.anomalies)
	return out
}

// GetBaselines returns active IP baseline metrics.
func (d *Detector) GetBaselines() []Baseline {
	d.mu.RLock()
	defer d.mu.RUnlock()

	out := make([]Baseline, 0, len(d.ipStats))
	for ip, stats := range d.ipStats {
		stddev := Round2(CalculateStdDev(stats.Variance))
		out = append(out, Baseline{
			IP:             ip,
			EWMA:           stats.EWMA,
			StdDev:         stddev,
			TotalRequests:  stats.TotalRequests,
			TotalAnomalies: stats.TotalAnomalies,
			LastZScore:     stats.LastZScore,
			LastFlagged:    stats.LastFlagged,
		})
	}
	return out
}

// ClearAnomalies clears all recorded anomaly events and IP baseline statistics.
func (d *Detector) ClearAnomalies() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.anomalies = make([]AnomalyEvent, 0, 100)
	d.ipStats = make(map[string]*IPStats)
}

// Middleware creates an HTTP observation middleware that records client IPs for statistical baselining.
// To satisfy Section 6 ("Anomaly observation and middleware ordering"), it observes incoming requests
// without blocking the critical path.
func (d *Detector) Middleware() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if d.enabled.Load() {
				clientIP := observability.ClientIP(r)
				if clientIP == "" {
					clientIP = "127.0.0.1"
				}
				d.RecordRequest(clientIP)
			}
			next.ServeHTTP(w, r)
		})
	}
}

// GetIPStatsForTest returns the internal IPStats for testing inspection.
func (d *Detector) GetIPStatsForTest(ip string) (*IPStats, bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	stats, ok := d.ipStats[ip]
	return stats, ok
}

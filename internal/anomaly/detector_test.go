package anomaly

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/config"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/security"
)

type mockPenaltyApplier struct {
	mu        sync.Mutex
	penalties map[string]int
}

func (m *mockPenaltyApplier) ApplyPenalty(ip string, maxRequests int, duration time.Duration, reason string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.penalties[ip] = maxRequests
}

type mockAuditRecorder struct {
	mu     sync.Mutex
	events []string
}

func (m *mockAuditRecorder) LogEvent(eventType string, r *http.Request, details map[string]any) security.SecurityEvent {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events = append(m.events, eventType)
	return security.SecurityEvent{}
}

func TestAnomalyDetector_Defaults(t *testing.T) {
	cfg := config.AnomalyConfig{
		Enabled:            true,
		ZThreshold:         3.0,
		AutoEnforce:        false,
		PenaltyMaxRequests: 10,
		PenaltyWindow:      300 * time.Second,
		Alpha:              0.3,
		WindowDuration:     10 * time.Second,
		EvalInterval:       5 * time.Second,
		MaxTrackedIPs:      10000,
	}

	d := NewDetector(cfg, nil, nil, nil, time.Now)
	defer d.Stop()

	if d.ZThreshold() != 3.0 {
		t.Errorf("expected zThreshold 3.0, got %f", d.ZThreshold())
	}
	if d.Alpha() <= 0 || d.Alpha() >= 1 {
		t.Errorf("expected alpha in (0, 1), got %f", d.Alpha())
	}
}

func TestAnomalyDetector_EWMA_And_TrafficSpikeParity(t *testing.T) {
	currentTime := time.Now()
	clock := func() time.Time {
		return currentTime
	}

	cfg := config.AnomalyConfig{
		Enabled:            true,
		ZThreshold:         3.0,
		AutoEnforce:        false,
		PenaltyMaxRequests: 10,
		PenaltyWindow:      300 * time.Second,
		Alpha:              0.3,
		WindowDuration:     10 * time.Second,
		EvalInterval:       5 * time.Second,
		MaxTrackedIPs:      1000,
	}

	mockAudit := &mockAuditRecorder{}
	d := NewDetector(cfg, nil, mockAudit, nil, clock)
	defer d.Stop()

	d.ClearAnomalies()
	testIP := "10.0.0.50"

	// 1. Establish steady baseline: 10 requests total across window (~60 req/min rate)
	for i := 0; i < 10; i++ {
		d.RecordRequest(testIP)
	}

	// Advance time by 10.001 seconds to allow evaluation
	currentTime = currentTime.Add(10001 * time.Millisecond)

	// Trigger window evaluation to establish initial EWMA baseline
	d.EvaluateWindows()

	baselines := d.GetBaselines()
	var testBaseline *Baseline
	for i := range baselines {
		if baselines[i].IP == testIP {
			testBaseline = &baselines[i]
			break
		}
	}

	if testBaseline == nil {
		t.Fatalf("expected baseline for IP %s to be created", testIP)
	}
	if testBaseline.EWMA <= 0 {
		t.Fatalf("expected positive EWMA, got %f", testBaseline.EWMA)
	}

	// 2. Simulate traffic spike: 50 requests in next window (~300 req/min rate)
	for i := 0; i < 50; i++ {
		d.RecordRequest(testIP)
	}

	currentTime = currentTime.Add(10001 * time.Millisecond)

	var anomalyEmitted bool
	var emittedEvent AnomalyEvent
	d.OnAnomaly(func(e AnomalyEvent) {
		anomalyEmitted = true
		emittedEvent = e
	})

	d.EvaluateWindows()

	if !anomalyEmitted {
		t.Fatalf("expected anomaly event to be emitted on traffic burst")
	}
	if emittedEvent.IP != testIP {
		t.Errorf("expected IP %s in event, got %s", testIP, emittedEvent.IP)
	}
	if emittedEvent.ZScore < d.ZThreshold() {
		t.Errorf("expected zScore (%f) >= threshold (%f)", emittedEvent.ZScore, d.ZThreshold())
	}
	if len(d.GetAnomalies()) == 0 {
		t.Fatalf("expected anomaly to be recorded in event history")
	}
}

func TestAnomalyDetector_AutoEnforcement(t *testing.T) {
	currentTime := time.Now()
	clock := func() time.Time {
		return currentTime
	}

	cfg := config.AnomalyConfig{
		Enabled:            true,
		ZThreshold:         3.0,
		AutoEnforce:        true,
		PenaltyMaxRequests: 10,
		PenaltyWindow:      300 * time.Second,
		Alpha:              0.3,
		WindowDuration:     10 * time.Second,
		EvalInterval:       5 * time.Second,
		MaxTrackedIPs:      1000,
	}

	mockPenalty := &mockPenaltyApplier{penalties: make(map[string]int)}
	d := NewDetector(cfg, mockPenalty, nil, nil, clock)
	defer d.Stop()

	attackerIP := "192.168.1.200"

	// Warm baseline
	d.RecordRequest(attackerIP)
	currentTime = currentTime.Add(10001 * time.Millisecond)
	d.EvaluateWindows()

	// Trigger heavy burst: 60 requests
	for i := 0; i < 60; i++ {
		d.RecordRequest(attackerIP)
	}
	currentTime = currentTime.Add(10001 * time.Millisecond)
	d.EvaluateWindows()

	mockPenalty.mu.Lock()
	penLimit, ok := mockPenalty.penalties[attackerIP]
	mockPenalty.mu.Unlock()

	if !ok {
		t.Fatalf("expected penalty to be applied to attacker IP")
	}
	if penLimit != 10 {
		t.Errorf("expected penalty maxRequests=10, got %d", penLimit)
	}
}

func TestAnomalyDetector_LowVolumeThresholdGuard(t *testing.T) {
	currentTime := time.Now()
	clock := func() time.Time {
		return currentTime
	}

	cfg := config.AnomalyConfig{
		Enabled:            true,
		ZThreshold:         3.0,
		AutoEnforce:        false,
		PenaltyMaxRequests: 10,
		PenaltyWindow:      300 * time.Second,
		Alpha:              0.3,
		WindowDuration:     10 * time.Second,
		EvalInterval:       5 * time.Second,
		MaxTrackedIPs:      1000,
	}

	d := NewDetector(cfg, nil, nil, nil, clock)
	defer d.Stop()

	ip := "10.0.0.99"

	// Baseline: 1 request in 10s (~6 req/min)
	d.RecordRequest(ip)
	currentTime = currentTime.Add(10001 * time.Millisecond)
	d.EvaluateWindows()

	// Second window: 2 requests in 10s (~12 req/min)
	// Rate is 12 req/min (< 15 req/min threshold), so despite relative spike, it must NOT flag an anomaly!
	d.RecordRequest(ip)
	d.RecordRequest(ip)
	currentTime = currentTime.Add(10001 * time.Millisecond)
	d.EvaluateWindows()

	if len(d.GetAnomalies()) != 0 {
		t.Fatalf("expected low volume (<15 req/min) traffic to NOT trigger anomaly, got %d anomalies", len(d.GetAnomalies()))
	}
}

func TestAnomalyDetector_MaxTrackedIPsEviction(t *testing.T) {
	currentTime := time.Now()
	clock := func() time.Time {
		return currentTime
	}

	cfg := config.AnomalyConfig{
		Enabled:            true,
		ZThreshold:         3.0,
		AutoEnforce:        false,
		PenaltyMaxRequests: 10,
		PenaltyWindow:      300 * time.Second,
		Alpha:              0.3,
		WindowDuration:     10 * time.Second,
		EvalInterval:       5 * time.Second,
		MaxTrackedIPs:      5, // Bound to 5 IPs
	}

	d := NewDetector(cfg, nil, nil, nil, clock)
	defer d.Stop()

	for i := 1; i <= 5; i++ {
		ip := "10.0.0." + string(rune('0'+i))
		d.RecordRequest(ip)
	}

	if len(d.GetBaselines()) != 5 {
		t.Fatalf("expected 5 tracked baselines, got %d", len(d.GetBaselines()))
	}

	// Add 6th IP
	d.RecordRequest("10.0.0.99")
	if len(d.GetBaselines()) > 5 {
		t.Fatalf("expected tracked IPs to remain bounded at 5, got %d", len(d.GetBaselines()))
	}
}

func TestAnomalyDetector_ExactWelfordFormulaAndZeroVariance(t *testing.T) {
	currentTime := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return currentTime }

	cfg := config.AnomalyConfig{
		Enabled:        true,
		ZThreshold:     3.0,
		Alpha:          0.3,
		WindowDuration: 10 * time.Second,
		EvalInterval:   5 * time.Second,
		MaxTrackedIPs:  100,
	}

	d := NewDetector(cfg, nil, nil, nil, clock)
	defer d.Stop()

	ip := "10.0.0.1"
	// Window 1: 10 requests in 10.0s -> currentRate = 60.0 req/min
	for i := 0; i < 10; i++ {
		d.RecordRequest(ip)
	}
	currentTime = currentTime.Add(10 * time.Second)
	d.EvaluateWindows()

	stats, ok := d.GetIPStatsForTest(ip)
	if !ok {
		t.Fatalf("expected stats for %s", ip)
	}
	// Initialized baseline: ewma = 60.0, variance = max(1, 60*0.2) = 12.0
	if stats.EWMA != 60.0 || stats.Variance != 12.0 {
		t.Fatalf("unexpected initial baseline: ewma=%v variance=%v", stats.EWMA, stats.Variance)
	}

	// Window 2: 10 requests in 10.0s -> currentRate = 60.0 (zero deviation -> z=0)
	for i := 0; i < 10; i++ {
		d.RecordRequest(ip)
	}
	currentTime = currentTime.Add(10 * time.Second)
	d.EvaluateWindows()

	// diff = 60 - 60 = 0
	// ewma = round2(0.3*60 + 0.7*60) = 60.0
	// variance = round2(0.7 * (12.0 + 0.3 * 0)) = 8.4
	if stats.LastZScore != 0 {
		t.Errorf("expected zScore=0, got %v", stats.LastZScore)
	}
	if stats.EWMA != 60.0 || math.Abs(stats.Variance-8.4) > 0.001 {
		t.Errorf("expected ewma=60.0, variance=8.4, got ewma=%v, variance=%v", stats.EWMA, stats.Variance)
	}

	// Verify CalculateStdDev(0) uses 1.0 floor and avoids division by zero
	if stddev := CalculateStdDev(0); stddev != 1.0 {
		t.Errorf("expected CalculateStdDev(0)=1.0, got %v", stddev)
	}
	if z := CalculateZScore(20, 10, 0); z != 10.0 {
		t.Errorf("expected CalculateZScore with 0 stddev fallback to 1.0 give 10.0, got %v", z)
	}
}

func TestAnomalyDetector_MissedTickerIntervalAccuracy(t *testing.T) {
	currentTime := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return currentTime }

	cfg := config.AnomalyConfig{
		Enabled:        true,
		ZThreshold:     3.0,
		Alpha:          0.3,
		WindowDuration: 10 * time.Second,
		EvalInterval:   5 * time.Second,
		MaxTrackedIPs:  100,
	}

	d := NewDetector(cfg, nil, nil, nil, clock)
	defer d.Stop()

	ip := "10.0.0.77"
	// Steady 60 req/min rate across a missed/delayed 30s interval (30 requests in 30s = 60/min)
	for i := 0; i < 30; i++ {
		d.RecordRequest(ip)
	}
	currentTime = currentTime.Add(30 * time.Second)
	d.EvaluateWindows()

	stats, _ := d.GetIPStatsForTest(ip)
	if math.Abs(stats.EWMA-60.0) > 0.01 {
		t.Fatalf("expected accurate 60.0 req/min rate across 30s delayed window, got %v", stats.EWMA)
	}

	// Next delayed 25s interval with 25 requests (also 60/min) -> must NOT falsely spike!
	for i := 0; i < 25; i++ {
		d.RecordRequest(ip)
	}
	currentTime = currentTime.Add(25 * time.Second)
	d.EvaluateWindows()

	if len(d.GetAnomalies()) != 0 {
		t.Fatalf("expected delayed interval with steady 60/min rate to produce 0 anomalies, got %d", len(d.GetAnomalies()))
	}
}

func TestAnomalyDetector_IdleIPEviction(t *testing.T) {
	currentTime := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return currentTime }

	cfg := config.AnomalyConfig{
		Enabled:        true,
		ZThreshold:     3.0,
		Alpha:          0.3,
		WindowDuration: 10 * time.Second,
		EvalInterval:   5 * time.Second,
		MaxTrackedIPs:  100,
	}

	d := NewDetector(cfg, nil, nil, nil, clock)
	defer d.Stop()

	ip := "198.51.100.22"
	d.RecordRequest(ip)
	currentTime = currentTime.Add(11 * time.Second)
	d.EvaluateWindows()

	if _, ok := d.GetIPStatsForTest(ip); !ok {
		t.Fatalf("expected IP to still be tracked after 11s")
	}

	// Advance past 5m idleTTL with 0 new requests
	currentTime = currentTime.Add(6 * time.Minute)
	d.EvaluateWindows()

	if _, ok := d.GetIPStatsForTest(ip); ok {
		t.Fatalf("expected idle IP to be evicted after idleTTL")
	}
}

func TestAnomalyDetector_BoundedHistoryAndHighCardinalityConcurrency(t *testing.T) {
	currentTime := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	var timeMu sync.Mutex
	clock := func() time.Time {
		timeMu.Lock()
		defer timeMu.Unlock()
		return currentTime
	}

	cfg := config.AnomalyConfig{
		Enabled:        true,
		ZThreshold:     1.5, // Sensitive threshold to ensure many anomalies trigger
		Alpha:          0.3,
		WindowDuration: 10 * time.Second,
		EvalInterval:   20 * time.Millisecond,
		MaxTrackedIPs:  250,
	}

	d := NewDetector(cfg, nil, nil, nil, clock)
	d.Start()
	defer d.Stop()

	// Concurrent high-cardinality traffic: 500 distinct IPs across 20 goroutines -> map bounded at 250
	var wg sync.WaitGroup
	wg.Add(20)
	for g := 0; g < 20; g++ {
		go func(gid int) {
			defer wg.Done()
			for i := 0; i < 25; i++ {
				ip := fmt.Sprintf("10.%d.%d.1", gid, i)
				d.RecordRequest(ip)
			}
		}(g)
	}
	wg.Wait()

	if count := len(d.GetBaselines()); count > 250 {
		t.Fatalf("expected tracked IPs bounded <= 250, got %d", count)
	}

	// Verify bounded anomaly event history capped at 100
	d.ClearAnomalies()
	spikeIP := "203.0.113.1"
	d.RecordRequest(spikeIP)
	timeMu.Lock()
	currentTime = currentTime.Add(11 * time.Second)
	timeMu.Unlock()
	d.EvaluateWindows()

	for round := 0; round < 115; round++ {
		for req := 0; req < 500; req++ {
			d.RecordRequest(spikeIP)
		}
		timeMu.Lock()
		currentTime = currentTime.Add(11 * time.Second)
		timeMu.Unlock()
		d.EvaluateWindows()
	}

	events := d.GetAnomalies()
	if len(events) > 100 {
		t.Fatalf("expected anomaly event history capped at 100, got %d", len(events))
	}
	if len(events) == 0 {
		t.Fatalf("expected at least some anomaly events recorded")
	}
}

func TestAnomalyHandler_Endpoints(t *testing.T) {
	cfg := config.AnomalyConfig{
		Enabled:            true,
		ZThreshold:         3.0,
		AutoEnforce:        false,
		PenaltyMaxRequests: 10,
		PenaltyWindow:      300 * time.Second,
		Alpha:              0.3,
		WindowDuration:     10 * time.Second,
		EvalInterval:       5 * time.Second,
		MaxTrackedIPs:      100,
	}
	d := NewDetector(cfg, nil, nil, nil, time.Now)
	defer d.Stop()

	h := NewHandler(d)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux, nil)

	// GET /api/security/anomalies
	reqGet := httptest.NewRequest("GET", "/api/security/anomalies", nil)
	recGet := httptest.NewRecorder()
	mux.ServeHTTP(recGet, reqGet)
	if recGet.Code != http.StatusOK {
		t.Fatalf("expected 200 on GET, got %d", recGet.Code)
	}

	// POST /api/security/anomalies/config (malformed JSON -> 400)
	reqBad := httptest.NewRequest("POST", "/api/security/anomalies/config", strings.NewReader("{bad"))
	recBad := httptest.NewRecorder()
	mux.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on malformed config update, got %d", recBad.Code)
	}

	// POST /api/security/anomalies/config (valid)
	reqPost := httptest.NewRequest("POST", "/api/security/anomalies/config", strings.NewReader(`{"autoEnforce":true,"zThreshold":4.25}`))
	recPost := httptest.NewRecorder()
	mux.ServeHTTP(recPost, reqPost)
	if recPost.Code != http.StatusOK {
		t.Fatalf("expected 200 on POST config, got %d", recPost.Code)
	}
	var postResp map[string]any
	if err := json.Unmarshal(recPost.Body.Bytes(), &postResp); err != nil {
		t.Fatalf("failed to decode POST response: %v", err)
	}
	if !d.IsAutoEnforce() || d.ZThreshold() != 4.25 {
		t.Fatalf("unexpected detector config state after update: autoEnforce=%v zThreshold=%v", d.IsAutoEnforce(), d.ZThreshold())
	}

	// DELETE /api/security/anomalies
	d.RecordRequest("10.0.0.1")
	reqDel := httptest.NewRequest("DELETE", "/api/security/anomalies", nil)
	recDel := httptest.NewRecorder()
	mux.ServeHTTP(recDel, reqDel)
	if recDel.Code != http.StatusOK || len(d.GetBaselines()) != 0 {
		t.Fatalf("expected baselines cleared on DELETE, got code=%d len=%d", recDel.Code, len(d.GetBaselines()))
	}
}

func TestAnomalyDetector_ShutdownLifecycle(t *testing.T) {
	t.Run("stop_before_start_and_no_restart", func(t *testing.T) {
		cfg := config.AnomalyConfig{
			Enabled:        true,
			WindowDuration: 10 * time.Millisecond,
			EvalInterval:   5 * time.Millisecond,
		}
		d := NewDetector(cfg, nil, nil, nil, time.Now)

		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := d.StopWithContext(ctx); err != nil {
			t.Fatalf("StopWithContext before Start failed: %v", err)
		}
		d.Stop()

		// Start after shutdown must not launch evaluation loop
		d.Start()
		if d.started.Load() {
			t.Fatalf("expected detector not to start after shutdown")
		}
	})

	t.Run("normal_repeated_and_concurrent_stop", func(t *testing.T) {
		cfg := config.AnomalyConfig{
			Enabled:        true,
			WindowDuration: 10 * time.Millisecond,
			EvalInterval:   5 * time.Millisecond,
		}
		d := NewDetector(cfg, nil, nil, nil, time.Now)
		d.Start()
		d.Start() // idempotent

		var wg sync.WaitGroup
		errs := make(chan error, 6)
		for i := 0; i < 6; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				errs <- d.StopWithContext(ctx)
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatalf("unexpected StopWithContext error: %v", err)
			}
		}

		// Repeated call after completion
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := d.StopWithContext(ctx); err != nil {
			t.Fatalf("repeated StopWithContext failed: %v", err)
		}

		// Start after shutdown must be ignored
		d.Start()
	})

	t.Run("blocked_callback_respects_deadline", func(t *testing.T) {
		var mu sync.Mutex
		now := time.Now()
		clock := func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		}

		cfg := config.AnomalyConfig{
			Enabled:        true,
			ZThreshold:     1.5,
			Alpha:          0.3,
			WindowDuration: 10 * time.Millisecond,
			EvalInterval:   5 * time.Millisecond,
			MaxTrackedIPs:  100,
		}
		d := NewDetector(cfg, nil, nil, nil, clock)

		// Establish baseline first
		for i := 0; i < 5; i++ {
			d.RecordRequest("10.1.1.1")
		}
		mu.Lock()
		now = now.Add(20 * time.Millisecond)
		mu.Unlock()
		d.EvaluateWindows()

		// Record spike for next window
		for i := 0; i < 50; i++ {
			d.RecordRequest("10.1.1.1")
		}
		mu.Lock()
		now = now.Add(20 * time.Millisecond)
		mu.Unlock()

		callbackEntered := make(chan struct{})
		releaseCallback := make(chan struct{})
		var enteredOnce atomic.Bool
		d.OnAnomaly(func(ev AnomalyEvent) {
			if enteredOnce.CompareAndSwap(false, true) {
				close(callbackEntered)
			}
			<-releaseCallback
		})

		d.Start()
		<-callbackEntered

		shortCtx, shortCancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer shortCancel()
		start := time.Now()
		err := d.StopWithContext(shortCtx)
		elapsed := time.Since(start)
		if !errors.Is(err, context.DeadlineExceeded) {
			close(releaseCallback)
			t.Fatalf("expected DeadlineExceeded when callback blocks, got %v", err)
		}
		if elapsed > 500*time.Millisecond {
			close(releaseCallback)
			t.Fatalf("StopWithContext took too long (%v) past deadline", elapsed)
		}

		// Start after shutdown begun must not restart
		d.Start()

		// Unblock callback and confirm a subsequent StopWithContext observes completion
		close(releaseCallback)
		longCtx, longCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer longCancel()
		if err := d.StopWithContext(longCtx); err != nil {
			t.Fatalf("expected clean completion after unblocking callback, got %v", err)
		}
	})
}

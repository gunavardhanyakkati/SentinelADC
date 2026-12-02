package main

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"runtime"
	"time"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/backend"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/metrics"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/routing"
)

const gatewayVersion = "1.0.0"

// GatewayStatusInfo summarizes gateway identity, availability, and uptime.
type GatewayStatusInfo struct {
	Name          string  `json:"name"`
	Version       string  `json:"version"`
	Status        string  `json:"status"`
	UptimeSeconds float64 `json:"uptimeSeconds"`
	Timestamp     string  `json:"timestamp"`
}

// LoadBalancingStatusInfo reports the active load-balancing strategy.
type LoadBalancingStatusInfo struct {
	Algorithm string `json:"algorithm"`
}

// BackendStatusDetail represents a single backend's full operational state and metrics.
type BackendStatusDetail struct {
	ID                string  `json:"id"`
	URL               string  `json:"url"`
	Weight            int     `json:"weight"`
	Healthy           bool    `json:"healthy"`
	Status            string  `json:"status"`
	HealthState       string  `json:"healthState"`
	AdminState        string  `json:"adminState"`
	DrainState        string  `json:"drainState"`
	CircuitState      string  `json:"circuitState"`
	ActiveConnections int64   `json:"activeConnections"`
	AverageLatencyMs  float64 `json:"averageLatencyMs"`
	PerformanceScore  int     `json:"performanceScore"`
}

// BackendsStatusSummary aggregates backend counts across independent state dimensions.
type BackendsStatusSummary struct {
	Total     int                   `json:"total"`
	Healthy   int                   `json:"healthy"`
	Degraded  int                   `json:"degraded"`
	Unhealthy int                   `json:"unhealthy"`
	Disabled  int                   `json:"disabled"`
	Draining  int                   `json:"draining"`
	Offline   int                   `json:"offline"`
	Pool      []BackendStatusDetail `json:"pool"`
}

// RuntimeStatusInfo reports Go runtime and memory statistics.
type RuntimeStatusInfo struct {
	GoVersion       string `json:"goVersion"`
	OS              string `json:"os"`
	Arch            string `json:"arch"`
	NumGoroutine    int    `json:"numGoroutine"`
	NumCPU          int    `json:"numCPU"`
	HeapAllocBytes  uint64 `json:"heapAllocBytes"`
	TotalAllocBytes uint64 `json:"totalAllocBytes"`
	SysBytes        uint64 `json:"sysBytes"`
	NumGC           uint32 `json:"numGC"`
}

// GatewayOverviewResponse is the response schema for GET /api/status.
type GatewayOverviewResponse struct {
	Gateway       GatewayStatusInfo       `json:"gateway"`
	LoadBalancing LoadBalancingStatusInfo `json:"loadBalancing"`
	Backends      BackendsStatusSummary   `json:"backends"`
	Runtime       RuntimeStatusInfo       `json:"runtime"`
}

// StatusHandler serves the public read-only GET /api/status gateway overview endpoint.
type StatusHandler struct {
	pool      *backend.Pool
	engine    *routing.Engine
	metrics   *metrics.Store
	startTime time.Time
	nowFn     func() time.Time
}

// NewStatusHandler creates a StatusHandler backed by existing pool, routing, and metrics stores.
func NewStatusHandler(pool *backend.Pool, engine *routing.Engine, metricsStore *metrics.Store, startTime time.Time, nowFn func() time.Time) *StatusHandler {
	if nowFn == nil {
		nowFn = time.Now
	}
	if startTime.IsZero() {
		startTime = nowFn()
	}
	return &StatusHandler{
		pool:      pool,
		engine:    engine,
		metrics:   metricsStore,
		startTime: startTime,
		nowFn:     nowFn,
	}
}

// HandleGetStatus returns a concurrency-safe, read-only overview of gateway, backend, and Go runtime state.
func (h *StatusHandler) HandleGetStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	now := h.nowFn()
	uptime := now.Sub(h.startTime).Seconds()
	if uptime < 0 {
		uptime = 0
	}

	algorithm := ""
	if h.engine != nil {
		algorithm = h.engine.CurrentAlgorithm()
	}

	metricsByID := make(map[string]metrics.BackendMetrics)
	if h.metrics != nil {
		for _, m := range h.metrics.GetAllMetrics() {
			metricsByID[m.ID] = m
		}
	}

	var snapshots []backend.Snapshot
	if h.pool != nil {
		snapshots = h.pool.Snapshots()
	}

	summary := BackendsStatusSummary{
		Total: len(snapshots),
		Pool:  make([]BackendStatusDetail, 0, len(snapshots)),
	}

	routableCount := 0
	for _, s := range snapshots {
		if s.Routable {
			routableCount++
		}
		switch s.HealthState {
		case backend.HealthHealthy:
			summary.Healthy++
		case backend.HealthDegraded:
			summary.Degraded++
		case backend.HealthUnhealthy:
			summary.Unhealthy++
		}
		if s.AdminState == backend.AdminDisabled {
			summary.Disabled++
		}
		switch s.DrainState {
		case backend.DrainDraining:
			summary.Draining++
		case backend.DrainOffline:
			summary.Offline++
		}

		detail := BackendStatusDetail{
			ID:                s.ID,
			URL:               s.URL,
			Weight:            s.Weight,
			Healthy:           s.Healthy,
			Status:            s.Status,
			HealthState:       s.HealthState.String(),
			AdminState:        s.AdminState.String(),
			DrainState:        s.DrainState.String(),
			CircuitState:      s.CircuitState.String(),
			ActiveConnections: s.ActiveConnections,
		}
		if m, ok := metricsByID[s.ID]; ok {
			detail.AverageLatencyMs = m.AverageLatency
			detail.PerformanceScore = m.Score
		}
		summary.Pool = append(summary.Pool, detail)
	}

	gatewayStatus := "degraded"
	if routableCount > 0 {
		gatewayStatus = "operational"
	}

	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)

	resp := GatewayOverviewResponse{
		Gateway: GatewayStatusInfo{
			Name:          "SentinelADC",
			Version:       gatewayVersion,
			Status:        gatewayStatus,
			UptimeSeconds: uptime,
			Timestamp:     now.UTC().Format(time.RFC3339Nano),
		},
		LoadBalancing: LoadBalancingStatusInfo{
			Algorithm: algorithm,
		},
		Backends: summary,
		Runtime: RuntimeStatusInfo{
			GoVersion:       runtime.Version(),
			OS:              runtime.GOOS,
			Arch:            runtime.GOARCH,
			NumGoroutine:    runtime.NumGoroutine(),
			NumCPU:          runtime.NumCPU(),
			HeapAllocBytes:  mem.HeapAlloc,
			TotalAllocBytes: mem.TotalAlloc,
			SysBytes:        mem.Sys,
			NumGC:           mem.NumGC,
		},
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		slog.ErrorContext(r.Context(), "Failed to encode status response", slog.Any("error", err))
	}
}

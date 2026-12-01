package health

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/backend"
)

// Handler exposes HTTP REST endpoints for querying and managing health monitoring data.
type Handler struct {
	store *Store
	pool  *backend.Pool
}

// NewHandler initializes a new health API Handler.
func NewHandler(store *Store, pool *backend.Pool) *Handler {
	return &Handler{
		store: store,
		pool:  pool,
	}
}

// RegisterRoutes registers health endpoints on the provided ServeMux.
// Endpoints:
// - GET /api/health
// - GET /api/health/backends
// - GET /api/health/backends/{id}
// - GET /api/health/{id}
// - POST /api/health/backends/{id}/override
// - POST /api/health/{id}/override
func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/health", h.HandleGetOverallHealth)
	mux.HandleFunc("GET /api/health/backends", h.HandleGetAllBackends)
	mux.HandleFunc("GET /api/health/backends/{id}", h.HandleGetBackendHealth)
	mux.HandleFunc("GET /api/health/{id}", h.HandleGetBackendHealth)
	mux.HandleFunc("POST /api/health/backends/{id}/override", h.HandleOverrideHealth)
	mux.HandleFunc("POST /api/health/{id}/override", h.HandleOverrideHealth)
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// HandleGetOverallHealth responds with the summary of all backends and overall status ("green", "yellow", "red").
func (h *Handler) HandleGetOverallHealth(w http.ResponseWriter, r *http.Request) {
	backends := h.store.GetAllBackendHealth()
	resp := GatewayHealth{
		Status:    h.store.GetGatewayOverallHealth(),
		Backends:  backends,
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
	}
	writeJSON(w, http.StatusOK, resp)
}

// HandleGetAllBackends responds with a list of all backend health metrics.
func (h *Handler) HandleGetAllBackends(w http.ResponseWriter, r *http.Request) {
	backends := h.store.GetAllBackendHealth()
	writeJSON(w, http.StatusOK, backends)
}

// HandleGetBackendHealth responds with health metrics and rolling window history for a single backend.
func (h *Handler) HandleGetBackendHealth(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "Missing backend ID in path")
		return
	}

	data := h.store.GetBackendHealth(id)
	if data == nil {
		writeError(w, http.StatusNotFound, fmt.Sprintf("Backend with ID %q not found", id))
		return
	}

	writeJSON(w, http.StatusOK, data)
}

// OverrideRequestBody represents the payload for POST /api/health/{id}/override.
type OverrideRequestBody struct {
	Healthy *bool `json:"healthy"`
}

// HandleOverrideHealth allows an admin to temporarily seed a backend's health status in HealthStore.
//
// Invariant Guarantees:
// 1. Modifies ONLY HealthState in HealthStore and Backend.
// 2. NEVER modifies AdminState, DrainState, or CircuitState.
// 3. Subsequent real health observations from HealthMonitor will naturally evaluate and govern state.
func (h *Handler) HandleOverrideHealth(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "Missing backend ID in path")
		return
	}

	var req OverrideRequestBody
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Healthy == nil {
		writeError(w, http.StatusBadRequest, "Missing or invalid parameter \"healthy\" (must be boolean)")
		return
	}

	if h.pool == nil {
		writeError(w, http.StatusInternalServerError, "Backend pool not attached")
		return
	}

	if _, err := h.pool.Get(id); err != nil {
		writeError(w, http.StatusNotFound, fmt.Sprintf("Backend with ID %q not found", id))
		return
	}

	healthy := *req.Healthy
	h.store.RecordOverride(id, healthy)

	writeJSON(w, http.StatusOK, map[string]any{
		"message": fmt.Sprintf("Backend %q health manually overridden to %s (override is temporary until next health check)",
			id, map[bool]string{true: "HEALTHY", false: "UNHEALTHY"}[healthy]),
		"backend": h.store.GetBackendHealth(id),
	})
}

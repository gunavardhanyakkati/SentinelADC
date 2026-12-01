package resilience

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// Handler exposes HTTP REST endpoints for circuit breaker monitoring and management.
type Handler struct {
	manager *Manager
}

// NewHandler initializes a new resilience API Handler.
func NewHandler(manager *Manager) *Handler {
	return &Handler{
		manager: manager,
	}
}

// RegisterRoutes registers resilience endpoints on the provided ServeMux.
// Endpoints:
// - GET /api/resilience
// - GET /api/resilience/circuit-breakers
// - GET /api/resilience/circuit-breakers/{id}
// - POST /api/resilience/circuit-breakers/reset
// - POST /api/resilience/circuit-breakers/reset-all
func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/resilience", h.HandleGetBreakers)
	mux.HandleFunc("GET /api/resilience/circuit-breakers", h.HandleGetBreakers)
	mux.HandleFunc("GET /api/resilience/circuit-breakers/{id}", h.HandleGetSingleBreaker)
	mux.HandleFunc("POST /api/resilience/circuit-breakers/reset", h.HandleResetBreaker)
	mux.HandleFunc("POST /api/resilience/circuit-breakers/reset-all", h.HandleResetAll)
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// BreakersResponse matches Node.js GET /api/resilience/circuit-breakers response envelope.
type BreakersResponse struct {
	Enabled          bool            `json:"enabled"`
	FailureThreshold int             `json:"failureThreshold"`
	CooldownMs       int64           `json:"cooldownMs"`
	CircuitBreakers  []*BreakerState `json:"circuitBreakers"`
	Timestamp        string          `json:"timestamp"`
}

// HandleGetBreakers returns status for all circuit breakers.
func (h *Handler) HandleGetBreakers(w http.ResponseWriter, r *http.Request) {
	states := h.manager.GetAllStates()
	resp := BreakersResponse{
		Enabled:          h.manager.Enabled(),
		FailureThreshold: h.manager.FailureThreshold(),
		CooldownMs:       h.manager.Cooldown().Milliseconds(),
		CircuitBreakers:  states,
		Timestamp:        time.Now().UTC().Format(time.RFC3339Nano),
	}
	writeJSON(w, http.StatusOK, resp)
}

// HandleGetSingleBreaker returns status for a single backend's circuit breaker.
func (h *Handler) HandleGetSingleBreaker(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "Missing backend ID in path")
		return
	}

	state, err := h.manager.GetBreakerState(id)
	if err != nil {
		writeError(w, http.StatusNotFound, fmt.Sprintf("Backend with ID %q not found", id))
		return
	}

	writeJSON(w, http.StatusOK, state)
}

// ResetRequestBody represents the JSON payload for POST /api/resilience/circuit-breakers/reset.
type ResetRequestBody struct {
	BackendID string `json:"backendId"`
}

// ResetResponse matches Node.js POST reset response envelope.
type ResetResponse struct {
	Message         string          `json:"message"`
	CircuitBreakers []*BreakerState `json:"circuitBreakers"`
	Timestamp       string          `json:"timestamp"`
}

// HandleResetBreaker manually resets a circuit breaker to CLOSED.
func (h *Handler) HandleResetBreaker(w http.ResponseWriter, r *http.Request) {
	var body ResetRequestBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.BackendID == "" {
		writeError(w, http.StatusBadRequest, "Missing required parameter \"backendId\"")
		return
	}

	if err := h.manager.Reset(body.BackendID); err != nil {
		writeError(w, http.StatusNotFound, fmt.Sprintf("Backend with ID %q not found", body.BackendID))
		return
	}

	states := h.manager.GetAllStates()
	writeJSON(w, http.StatusOK, ResetResponse{
		Message:         fmt.Sprintf("Circuit breaker for backend %q reset to CLOSED successfully.", body.BackendID),
		CircuitBreakers: states,
		Timestamp:       time.Now().UTC().Format(time.RFC3339Nano),
	})
}

// HandleResetAll manually resets all circuit breakers in the pool.
func (h *Handler) HandleResetAll(w http.ResponseWriter, r *http.Request) {
	h.manager.ResetAll()
	states := h.manager.GetAllStates()
	writeJSON(w, http.StatusOK, ResetResponse{
		Message:         "All circuit breakers reset to CLOSED successfully.",
		CircuitBreakers: states,
		Timestamp:       time.Now().UTC().Format(time.RFC3339Nano),
	})
}

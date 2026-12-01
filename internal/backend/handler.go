package backend

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/observability"
)

// Handler provides HTTP handlers for backend management and status querying.
type Handler struct {
	pool         *Pool
	drainManager *DrainManager
}

// NewHandler creates a new Handler with the given Pool and DrainManager.
func NewHandler(pool *Pool, drainManager *DrainManager) *Handler {
	if drainManager == nil {
		drainManager = NewDrainManager(pool)
	}
	return &Handler{
		pool:         pool,
		drainManager: drainManager,
	}
}

// RegisterRoutes mounts the backend management and status endpoints onto the provided http.ServeMux.
// Endpoints registered:
// - GET /api/admin/backends
// - PUT /api/admin/backends/{id}/weight
// - POST /api/admin/backends/{id}/drain
// - POST /api/admin/backends/{id}/undrain
func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/admin/backends", h.HandleGetBackends)
	mux.HandleFunc("PUT /api/admin/backends/{id}/weight", h.HandleUpdateWeight)
	mux.HandleFunc("POST /api/admin/backends/{id}/drain", h.HandleDrain)
	mux.HandleFunc("POST /api/admin/backends/{id}/undrain", h.HandleUndrain)
}

// BackendsResponse matches Node GET /api/admin/backends response: { backends: [...] }
type BackendsResponse struct {
	Backends []Snapshot `json:"backends"`
}

// ErrorResponse matches Node error responses: { error: "message" }
type ErrorResponse struct {
	Error string `json:"error"`
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, ErrorResponse{Error: message})
}

// HandleGetBackends returns detailed status of the backend pool (including weights and active connections).
func (h *Handler) HandleGetBackends(w http.ResponseWriter, r *http.Request) {
	snapshots := h.pool.Snapshots()
	writeJSON(w, http.StatusOK, BackendsResponse{
		Backends: snapshots,
	})
}

// WeightRequestBody represents the JSON payload for PUT /api/admin/backends/{id}/weight
type WeightRequestBody struct {
	Weight any `json:"weight"` // Can be number or string representation
}

// WeightResponse represents the JSON response for successful weight updates
type WeightResponse struct {
	Message string   `json:"message"`
	Backend Snapshot `json:"backend"`
}

// HandleUpdateWeight dynamically changes the weight of a backend.
func (h *Handler) HandleUpdateWeight(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "Missing backend ID in path")
		return
	}

	b, err := h.pool.Get(id)
	if err != nil {
		if errors.Is(err, ErrBackendNotFound) {
			writeError(w, http.StatusNotFound, "Backend with ID \""+id+"\" not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	var reqBody WeightRequestBody
	if err := json.NewDecoder(r.Body).Decode(&reqBody); err != nil {
		writeError(w, http.StatusBadRequest, "Weight must be a non-negative integer")
		return
	}

	var weight int
	switch v := reqBody.Weight.(type) {
	case float64:
		weight = int(v)
		if float64(weight) != v { // fractional weight rejected
			writeError(w, http.StatusBadRequest, "Weight must be a non-negative integer")
			return
		}
	case string:
		parsed, err := strconv.Atoi(v)
		if err != nil {
			writeError(w, http.StatusBadRequest, "Weight must be a non-negative integer")
			return
		}
		weight = parsed
	default:
		writeError(w, http.StatusBadRequest, "Weight must be a non-negative integer")
		return
	}

	if weight < 0 {
		writeError(w, http.StatusBadRequest, "Weight must be a non-negative integer")
		return
	}

	if err := b.SetWeight(weight); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, WeightResponse{
		Message: "Successfully updated weight of " + id + " to " + strconv.Itoa(weight),
		Backend: b.Snapshot(),
	})
}

// DrainRequestBody represents optional body for POST /api/admin/backends/{id}/drain
type DrainRequestBody struct {
	TimeoutSec any `json:"timeoutSec"`
}

// HandleDrain initiates connection draining (maintenance mode) for a backend.
func (h *Handler) HandleDrain(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "Missing backend ID in path")
		return
	}

	timeoutSec := 30
	// Check query parameter first
	if q := r.URL.Query().Get("timeoutSec"); q != "" {
		if val, err := strconv.Atoi(q); err == nil && val > 0 {
			timeoutSec = val
		}
	} else if r.Body != nil && r.ContentLength > 0 {
		var reqBody DrainRequestBody
		if err := json.NewDecoder(r.Body).Decode(&reqBody); err == nil {
			switch v := reqBody.TimeoutSec.(type) {
			case float64:
				if int(v) > 0 {
					timeoutSec = int(v)
				}
			case string:
				if val, err := strconv.Atoi(v); err == nil && val > 0 {
					timeoutSec = val
				}
			}
		}
	}

	result, err := h.drainManager.DrainBackend(id, timeoutSec)
	if err != nil {
		if errors.Is(err, ErrBackendNotFound) {
			writeError(w, http.StatusNotFound, "Backend with ID \""+id+"\" not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, result)
}

// HandleUndrain cancels connection draining and restores the backend to normal routing status.
func (h *Handler) HandleUndrain(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "Missing backend ID in path")
		return
	}

	result, err := h.drainManager.UndrainBackend(id)
	if err != nil {
		if errors.Is(err, ErrBackendNotFound) {
			writeError(w, http.StatusNotFound, "Backend with ID \""+id+"\" not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, result)
}

// Unused reference helper ensuring observability package can be linked if required.
var _ = observability.HeaderRequestID

package anomaly

import (
	"encoding/json"
	"net/http"
	"time"
)

// ConfigUpdateRequest represents the body for POST /api/security/anomalies/config.
type ConfigUpdateRequest struct {
	AutoEnforce *bool    `json:"autoEnforce,omitempty"`
	ZThreshold  *float64 `json:"zThreshold,omitempty"`
}

// Handler provides HTTP administration endpoints for the anomaly detector.
type Handler struct {
	detector *Detector
}

// NewHandler creates a new anomaly administration Handler.
func NewHandler(detector *Detector) *Handler {
	return &Handler{
		detector: detector,
	}
}

// RegisterRoutes registers the anomaly administration endpoints.
func (h *Handler) RegisterRoutes(mux *http.ServeMux, authMiddleware func(http.Handler) http.Handler) {
	wrap := func(hf http.HandlerFunc) http.Handler {
		if authMiddleware != nil {
			return authMiddleware(hf)
		}
		return hf
	}

	mux.Handle("GET /api/security/anomalies", wrap(h.handleGetAnomalies))
	mux.Handle("POST /api/security/anomalies/config", wrap(h.handleUpdateConfig))
	mux.Handle("DELETE /api/security/anomalies", wrap(h.handleClearAnomalies))
}

func (h *Handler) handleGetAnomalies(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	resp := map[string]any{
		"config": map[string]any{
			"enabled":            h.detector.IsEnabled(),
			"zThreshold":         h.detector.ZThreshold(),
			"autoEnforce":        h.detector.IsAutoEnforce(),
			"penaltyMaxRequests": h.detector.PenaltyMaxRequests(),
			"penaltyWindowMs":    h.detector.PenaltyWindow().Milliseconds(),
		},
		"anomalies": h.detector.GetAnomalies(),
		"baselines": h.detector.GetBaselines(),
		"timestamp": time.Now().UTC().Format(time.RFC3339Nano),
	}
	_ = json.NewEncoder(w).Encode(resp)
}

func (h *Handler) handleUpdateConfig(w http.ResponseWriter, r *http.Request) {
	var req ConfigUpdateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error":      "Malformed request body",
			"statusCode": http.StatusBadRequest,
		})
		return
	}

	if req.AutoEnforce != nil {
		h.detector.SetAutoEnforce(*req.AutoEnforce)
	}
	if req.ZThreshold != nil {
		h.detector.SetZThreshold(*req.ZThreshold)
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"message": "Anomaly detection configuration updated successfully",
		"config": map[string]any{
			"enabled":     h.detector.IsEnabled(),
			"zThreshold":  h.detector.ZThreshold(),
			"autoEnforce": h.detector.IsAutoEnforce(),
		},
	})
}

func (h *Handler) handleClearAnomalies(w http.ResponseWriter, r *http.Request) {
	h.detector.ClearAnomalies()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"message": "Anomaly detection records and baselines cleared successfully",
	})
}

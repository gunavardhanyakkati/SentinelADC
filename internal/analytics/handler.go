package analytics

import (
	"encoding/json"
	"net/http"
	"time"
)

// Handler exposes /api/analytics/* endpoints.
type Handler struct {
	store *Store
	nowFn func() time.Time
}

// NewHandler creates a new analytics HTTP Handler.
func NewHandler(store *Store, nowFn func() time.Time) *Handler {
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Handler{
		store: store,
		nowFn: nowFn,
	}
}

// RegisterRoutes registers analytics endpoints on the API ServeMux.
func (h *Handler) RegisterRoutes(mux *http.ServeMux, authMiddleware func(http.Handler) http.Handler) {
	wrap := func(hf http.HandlerFunc) http.Handler {
		if authMiddleware != nil {
			return authMiddleware(hf)
		}
		return hf
	}

	mux.Handle("GET /api/analytics/realtime", wrap(h.handleRealtime))
	mux.Handle("GET /api/analytics/historical", wrap(h.handleHistorical))
	mux.Handle("GET /api/analytics/backends", wrap(h.handleBackends))
}

func (h *Handler) handleRealtime(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if h.store == nil {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"dbConnected": false,
			"summary":     RealtimeSummary{SuccessRate: 100},
		})
		return
	}

	win := 5 * time.Minute
	since := h.nowFn().UTC().Add(-win)
	summary, dbConnected, err := h.store.QueryRealtime(r.Context(), since, win)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
		return
	}

	_ = json.NewEncoder(w).Encode(map[string]any{
		"dbConnected": dbConnected,
		"summary":     summary,
	})
}

func (h *Handler) handleHistorical(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if h.store == nil {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"dbConnected": false,
			"timeline":    []AggregateBucket{},
		})
		return
	}

	since := h.nowFn().UTC().Add(-60 * time.Minute)
	timeline, dbConnected, err := h.store.QueryHistorical(r.Context(), since)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
		return
	}

	_ = json.NewEncoder(w).Encode(map[string]any{
		"dbConnected": dbConnected,
		"timeline":    timeline,
	})
}

func (h *Handler) handleBackends(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if h.store == nil {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"dbConnected": false,
			"backends":    []BackendAnalytics{},
		})
		return
	}

	since := h.nowFn().UTC().Add(-30 * time.Minute)
	backends, dbConnected, err := h.store.QueryBackends(r.Context(), since)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
		return
	}

	_ = json.NewEncoder(w).Encode(map[string]any{
		"dbConnected": dbConnected,
		"backends":    backends,
	})
}

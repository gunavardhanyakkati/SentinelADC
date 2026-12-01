package metrics

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Handler exposes /metrics (Prometheus) and /api/metrics endpoints.
type Handler struct {
	store    *Store
	exporter *Exporter
	promHTTP http.Handler
	nowFn    func() time.Time
}

// NewHandler creates a new metrics HTTP Handler.
func NewHandler(store *Store, exporter *Exporter, nowFn func() time.Time) *Handler {
	if nowFn == nil {
		nowFn = time.Now
	}
	var ph http.Handler
	if exporter != nil {
		ph = promhttp.HandlerFor(exporter.Registry, promhttp.HandlerOpts{})
	}
	return &Handler{
		store:    store,
		exporter: exporter,
		promHTTP: ph,
		nowFn:    nowFn,
	}
}

// RegisterAPIRoutes registers /api/metrics and /api/metrics/{id} on the API ServeMux.
func (h *Handler) RegisterAPIRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/metrics", h.handleGetAllMetrics)
	mux.HandleFunc("GET /api/metrics/{id}", h.handleGetBackendMetrics)
}

// PrometheusHandler returns the HTTP handler for GET /metrics.
func (h *Handler) PrometheusHandler() http.Handler {
	if h.promHTTP != nil {
		return h.promHTTP
	}
	return http.NotFoundHandler()
}

func (h *Handler) handleGetAllMetrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	var list []BackendMetrics
	if h.store != nil {
		list = h.store.GetAllMetrics()
	} else {
		list = []BackendMetrics{}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"metrics":   list,
		"timestamp": h.nowFn().UTC().Format(time.RFC3339Nano),
	})
}

func (h *Handler) handleGetBackendMetrics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	id := r.PathValue("id")
	if h.store == nil || id == "" {
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": fmt.Sprintf("Backend with ID %q not found", id),
		})
		return
	}

	bm, ok := h.store.GetBackendMetrics(id)
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": fmt.Sprintf("Backend with ID %q not found", id),
		})
		return
	}

	_ = json.NewEncoder(w).Encode(bm)
}

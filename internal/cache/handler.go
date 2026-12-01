package cache

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// Handler exposes administration and observability endpoints for the cache subsystem.
type Handler struct {
	store Store
	nowFn func() time.Time
}

// NewHandler creates a new cache administration Handler.
func NewHandler(store Store, nowFn func() time.Time) *Handler {
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Handler{
		store: store,
		nowFn: nowFn,
	}
}

// RegisterRoutes registers cache admin endpoints on the provided ServeMux.
func (h *Handler) RegisterRoutes(mux *http.ServeMux, authMiddleware func(http.Handler) http.Handler) {
	wrap := func(hf http.HandlerFunc) http.Handler {
		if authMiddleware != nil {
			return authMiddleware(hf)
		}
		return hf
	}

	mux.Handle("GET /api/cache/stats", wrap(h.handleGetStats))
	mux.Handle("DELETE /api/cache", wrap(h.handleFlushAll))
	mux.Handle("DELETE /api/cache/invalidate", wrap(h.handleInvalidatePattern))
}

func (h *Handler) handleGetStats(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	var snap StatsSnapshot
	if h.store != nil {
		snap = h.store.Stats()
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"stats":     snap,
		"timestamp": h.nowFn().UTC().Format(time.RFC3339Nano),
	})
}

func (h *Handler) handleFlushAll(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if h.store == nil || !h.store.IsActive() {
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": "Cache service is currently offline or disabled",
		})
		return
	}

	if err := h.store.FlushAll(r.Context()); err != nil {
		h.store.RecordError()
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": "Failed to flush cache",
		})
		return
	}

	_ = json.NewEncoder(w).Encode(map[string]any{
		"message": "Cache database flushed successfully",
	})
}

func (h *Handler) handleInvalidatePattern(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	pattern := r.URL.Query().Get("pattern")
	if pattern == "" {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": `Missing required query parameter "pattern"`,
		})
		return
	}

	if h.store == nil || !h.store.IsActive() {
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": "Cache service is currently offline or disabled",
		})
		return
	}

	purgedCount, err := h.store.InvalidatePattern(r.Context(), pattern)
	if err != nil {
		h.store.RecordError()
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": "Failed to invalidate cache keys",
		})
		return
	}

	_ = json.NewEncoder(w).Encode(map[string]any{
		"message":     fmt.Sprintf("Successfully invalidated cache keys matching pattern: %q", pattern),
		"purgedCount": purgedCount,
	})
}

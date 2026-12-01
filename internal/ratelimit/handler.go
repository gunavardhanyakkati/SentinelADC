package ratelimit

import (
	"encoding/json"
	"net/http"
	"time"
)

// Handler provides administration endpoints for the rate limiter.
type Handler struct {
	limiter Limiter
}

// NewHandler creates a new rate limiter administration Handler.
func NewHandler(limiter Limiter) *Handler {
	return &Handler{
		limiter: limiter,
	}
}

// RegisterRoutes registers the rate limiter administration endpoints.
func (h *Handler) RegisterRoutes(mux *http.ServeMux, authMiddleware func(http.Handler) http.Handler) {
	wrap := func(hf http.HandlerFunc) http.Handler {
		if authMiddleware != nil {
			return authMiddleware(hf)
		}
		return hf
	}

	mux.Handle("GET /api/security/ratelimit", wrap(h.handleGetStatus))
	mux.Handle("DELETE /api/security/ratelimit/penalties/{ip...}", wrap(h.handleRemovePenalty))
}

func (h *Handler) handleGetStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	redisActive := h.limiter.IsRedisActive()
	mode := "memory-fallback"
	if redisActive {
		mode = "redis"
	}

	resp := map[string]any{
		"redisActive": redisActive,
		"mode":        mode,
		"distributed": redisActive,
		"timestamp":   time.Now().UTC().Format(time.RFC3339Nano),
	}

	if dl, ok := h.limiter.(*DistributedLimiter); ok {
		cfg := dl.RateLimitConfig()
		resp["config"] = map[string]any{
			"enabled":              cfg.Enabled,
			"maxRequests":          cfg.MaxRequests,
			"windowMs":             cfg.Window.Milliseconds(),
			"keyPrefix":            cfg.KeyPrefix,
			"fallbackMemoryMaxIPs": cfg.FallbackMemoryMaxIPs,
			"exemptPaths":          cfg.ExemptPaths,
		}
		resp["memoryTrackedIPs"] = dl.MemoryTrackedIPs()
	}

	_ = json.NewEncoder(w).Encode(resp)
}

func (h *Handler) handleRemovePenalty(w http.ResponseWriter, r *http.Request) {
	ip := r.PathValue("ip")
	if ip == "" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": "Missing IP parameter",
		})
		return
	}

	existed := h.limiter.RemovePenalty(ip)
	w.Header().Set("Content-Type", "application/json")
	if !existed {
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": "No active penalty found for IP",
		})
		return
	}

	_ = json.NewEncoder(w).Encode(map[string]any{
		"message": "Penalty removed successfully",
		"ip":      ip,
	})
}

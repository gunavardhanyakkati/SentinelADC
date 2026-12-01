package security

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// LoginCredentials represents the request body for POST /api/security/login.
type LoginCredentials struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// LoginResponse represents the success payload for login.
type LoginResponse struct {
	Token string `json:"token"`
}

// BlocklistRequestBody represents the request body for POST /api/security/blocklist.
type BlocklistRequestBody struct {
	IP     string `json:"ip"`
	Reason string `json:"reason,omitempty"`
}

// SecurityHandler wires up the HTTP endpoints for security administration.
type SecurityHandler struct {
	audit         *AuditLogger
	blocklist     *IPBlocklist
	jwtSvc        *JWTService
	adminUsername string
	adminPassword string
	tokenExpiry   time.Duration
}

// NewSecurityHandler initializes a new SecurityHandler.
func NewSecurityHandler(
	audit *AuditLogger,
	blocklist *IPBlocklist,
	jwtSvc *JWTService,
	adminUsername string,
	adminPassword string,
	tokenExpiry time.Duration,
) *SecurityHandler {
	if adminUsername == "" {
		adminUsername = "admin"
	}
	if adminPassword == "" {
		adminPassword = "sentinel"
	}
	if tokenExpiry <= 0 {
		tokenExpiry = 1 * time.Hour
	}

	return &SecurityHandler{
		audit:         audit,
		blocklist:     blocklist,
		jwtSvc:        jwtSvc,
		adminUsername: adminUsername,
		adminPassword: adminPassword,
		tokenExpiry:   tokenExpiry,
	}
}

// RegisterRoutes registers public and protected security routes into the provided ServeMux.
func (h *SecurityHandler) RegisterRoutes(mux *http.ServeMux) {
	// Public endpoint
	mux.HandleFunc("POST /api/security/login", h.handleLogin)

	// Protected endpoints (require authenticated admin role)
	authAdmin := func(handler http.Handler) http.Handler {
		return h.jwtSvc.AuthenticateMiddleware()(RequireRoleMiddleware("admin")(handler))
	}

	mux.Handle("GET /api/security/events", authAdmin(http.HandlerFunc(h.handleGetEvents)))
	mux.Handle("DELETE /api/security/events", authAdmin(http.HandlerFunc(h.handleClearEvents)))

	mux.Handle("GET /api/security/blocklist", authAdmin(http.HandlerFunc(h.handleGetBlocklist)))
	mux.Handle("POST /api/security/blocklist", authAdmin(http.HandlerFunc(h.handleBlockIP)))
	mux.Handle("DELETE /api/security/blocklist/{ip...}", authAdmin(http.HandlerFunc(h.handleUnblockIP)))

	mux.Handle("GET /api/security/stats", authAdmin(http.HandlerFunc(h.handleGetStats)))
}

func (h *SecurityHandler) handleLogin(w http.ResponseWriter, r *http.Request) {
	var creds LoginCredentials
	if err := json.NewDecoder(r.Body).Decode(&creds); err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error":      "Malformed request body",
			"statusCode": http.StatusBadRequest,
		})
		return
	}

	userMatch := subtle.ConstantTimeCompare([]byte(creds.Username), []byte(h.adminUsername)) == 1
	passMatch := subtle.ConstantTimeCompare([]byte(creds.Password), []byte(h.adminPassword)) == 1

	if userMatch && passMatch {
		token, err := h.jwtSvc.GenerateToken(creds.Username, "admin", h.tokenExpiry)
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error": "Failed to generate token",
			})
			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(LoginResponse{Token: token})
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error":      fmt.Sprintf("Invalid credentials. Default: %s / sentinel", h.adminUsername),
		"statusCode": http.StatusUnauthorized,
	})
}

func (h *SecurityHandler) handleGetEvents(w http.ResponseWriter, r *http.Request) {
	events := h.audit.GetEvents()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"events":    events,
		"timestamp": time.Now().UTC().Format(time.RFC3339Nano),
	})
}

func (h *SecurityHandler) handleClearEvents(w http.ResponseWriter, r *http.Request) {
	h.audit.Clear()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"message": "Security event logs cleared successfully",
	})
}

func (h *SecurityHandler) handleGetBlocklist(w http.ResponseWriter, r *http.Request) {
	list := h.blocklist.GetBlockedList()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"blocklist": list,
		"timestamp": time.Now().UTC().Format(time.RFC3339Nano),
	})
}

func (h *SecurityHandler) handleBlockIP(w http.ResponseWriter, r *http.Request) {
	var body BlocklistRequestBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": "Malformed request body",
		})
		return
	}

	if strings.TrimSpace(body.IP) == "" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": "Missing required body field: \"ip\"",
		})
		return
	}

	if err := h.blocklist.Block(body.IP, body.Reason, 0); err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": err.Error(),
		})
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"message":   fmt.Sprintf("Manually blocked IP: %q successfully", body.IP),
		"blocklist": h.blocklist.GetBlockedList(),
	})
}

func (h *SecurityHandler) handleUnblockIP(w http.ResponseWriter, r *http.Request) {
	ip := r.PathValue("ip")
	ip = strings.TrimPrefix(ip, "/")

	if !h.blocklist.Unblock(ip) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": fmt.Sprintf("IP address %q was not found in the blocklist", ip),
		})
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"message":   fmt.Sprintf("Manually unblocked IP: %q successfully", ip),
		"blocklist": h.blocklist.GetBlockedList(),
	})
}

func (h *SecurityHandler) handleGetStats(w http.ResponseWriter, r *http.Request) {
	list := h.blocklist.GetBlockedList()
	stats := h.audit.Stats()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"totalBlocked": len(list),
		"blockedList":  list,
		"eventStats":   stats,
		"timestamp":    time.Now().UTC().Format(time.RFC3339Nano),
	})
}

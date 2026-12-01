package main

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/config"
)

func setupAuthAuditApp(t *testing.T) (*App, *httptest.Server, int32) {
	t.Helper()
	var upstreamHits int32
	backendSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&upstreamHits, 1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("upstream-response"))
	}))

	cfg := config.DefaultConfig()
	cfg.Backends = []string{backendSrv.URL}
	cfg.Security.JWTSecret = "sentinel-auth-audit-secret-key-32bytes!!"
	cfg.Security.AdminUsername = "auditadmin"
	cfg.Security.AdminPassword = "auditpassword"

	app, err := NewApp(cfg, slog.Default())
	if err != nil {
		t.Fatalf("failed to create App: %v", err)
	}

	return app, backendSrv, upstreamHits
}

func TestRouteAuthorization_TableDrivenMatrix(t *testing.T) {
	app, backendSrv, _ := setupAuthAuditApp(t)
	defer backendSrv.Close()

	// Generate valid admin and viewer tokens
	adminToken, err := app.JWTService.GenerateToken("superadmin", "admin", 1*time.Hour)
	if err != nil {
		t.Fatalf("failed to generate admin token: %v", err)
	}
	viewerToken, err := app.JWTService.GenerateToken("readviewer", "viewer", 1*time.Hour)
	if err != nil {
		t.Fatalf("failed to generate viewer token: %v", err)
	}

	adminBearer := "Bearer " + adminToken
	viewerBearer := "Bearer " + viewerToken
	invalidBearer := "Bearer invalid.token.payload"

	type routeExpectation struct {
		name       string
		method     string
		path       string
		body       string
		isPublic   bool
		expAdmin   int // expected status code for valid admin token
		expViewer  int // expected status code for viewer token (403 if protected)
		expUnauth  int // expected status code for missing token (401 if protected)
		expInvalid int // expected status code for bad token (401 if protected)
	}

	routes := []routeExpectation{
		// ── Public Routes ──────────────────────────────────────────
		{
			name:       "Ping",
			method:     http.MethodGet,
			path:       "/api/status/ping",
			isPublic:   true,
			expAdmin:   http.StatusOK,
			expViewer:  http.StatusOK,
			expUnauth:  http.StatusOK,
			expInvalid: http.StatusOK,
		},
		{
			name:       "HealthSummary",
			method:     http.MethodGet,
			path:       "/api/health",
			isPublic:   true,
			expAdmin:   http.StatusOK,
			expViewer:  http.StatusOK,
			expUnauth:  http.StatusOK,
			expInvalid: http.StatusOK,
		},
		{
			name:       "HealthBackends",
			method:     http.MethodGet,
			path:       "/api/health/backends",
			isPublic:   true,
			expAdmin:   http.StatusOK,
			expViewer:  http.StatusOK,
			expUnauth:  http.StatusOK,
			expInvalid: http.StatusOK,
		},
		{
			name:       "SecurityLogin",
			method:     http.MethodPost,
			path:       "/api/security/login",
			body:       `{"username":"auditadmin","password":"auditpassword"}`,
			isPublic:   true,
			expAdmin:   http.StatusOK,
			expViewer:  http.StatusOK,
			expUnauth:  http.StatusOK,
			expInvalid: http.StatusOK,
		},

		// ── Protected Admin Endpoints ──────────────────────────────
		{
			name:       "AdminBackends",
			method:     http.MethodGet,
			path:       "/api/admin/backends",
			isPublic:   false,
			expAdmin:   http.StatusOK,
			expViewer:  http.StatusForbidden,
			expUnauth:  http.StatusUnauthorized,
			expInvalid: http.StatusUnauthorized,
		},
		{
			name:       "AdminGetAlgorithm",
			method:     http.MethodGet,
			path:       "/api/admin/algorithm",
			isPublic:   false,
			expAdmin:   http.StatusOK,
			expViewer:  http.StatusForbidden,
			expUnauth:  http.StatusUnauthorized,
			expInvalid: http.StatusUnauthorized,
		},
		{
			name:       "AdminPutAlgorithm",
			method:     http.MethodPut,
			path:       "/api/admin/algorithm",
			body:       `{"algorithm":"round-robin"}`,
			isPublic:   false,
			expAdmin:   http.StatusOK,
			expViewer:  http.StatusForbidden,
			expUnauth:  http.StatusUnauthorized,
			expInvalid: http.StatusUnauthorized,
		},
		{
			name:       "AdminDrainBackend",
			method:     http.MethodPost,
			path:       "/api/admin/backends/" + app.Pool.Backends()[0].ID() + "/drain",
			isPublic:   false,
			expAdmin:   http.StatusOK,
			expViewer:  http.StatusForbidden,
			expUnauth:  http.StatusUnauthorized,
			expInvalid: http.StatusUnauthorized,
		},
		{
			name:       "AdminUndrainBackend",
			method:     http.MethodPost,
			path:       "/api/admin/backends/" + app.Pool.Backends()[0].ID() + "/undrain",
			isPublic:   false,
			expAdmin:   http.StatusOK,
			expViewer:  http.StatusForbidden,
			expUnauth:  http.StatusUnauthorized,
			expInvalid: http.StatusUnauthorized,
		},

		// ── Protected Resilience Endpoints ─────────────────────────
		{
			name:       "ResilienceStatus",
			method:     http.MethodGet,
			path:       "/api/resilience",
			isPublic:   false,
			expAdmin:   http.StatusOK,
			expViewer:  http.StatusForbidden,
			expUnauth:  http.StatusUnauthorized,
			expInvalid: http.StatusUnauthorized,
		},
		{
			name:       "ResilienceResetBreakers",
			method:     http.MethodPost,
			path:       "/api/resilience/circuit-breakers/reset-all",
			isPublic:   false,
			expAdmin:   http.StatusOK,
			expViewer:  http.StatusForbidden,
			expUnauth:  http.StatusUnauthorized,
			expInvalid: http.StatusUnauthorized,
		},

		// ── Protected Health Override Endpoints ────────────────────
		{
			name:       "HealthOverride",
			method:     http.MethodPost,
			path:       "/api/health/" + app.Pool.Backends()[0].ID() + "/override",
			body:       `{"healthy":true}`,
			isPublic:   false,
			expAdmin:   http.StatusOK,
			expViewer:  http.StatusForbidden,
			expUnauth:  http.StatusUnauthorized,
			expInvalid: http.StatusUnauthorized,
		},

		// ── Protected Security Management Endpoints ────────────────
		{
			name:       "SecurityEvents",
			method:     http.MethodGet,
			path:       "/api/security/events",
			isPublic:   false,
			expAdmin:   http.StatusOK,
			expViewer:  http.StatusForbidden,
			expUnauth:  http.StatusUnauthorized,
			expInvalid: http.StatusUnauthorized,
		},
		{
			name:       "SecurityBlocklist",
			method:     http.MethodGet,
			path:       "/api/security/blocklist",
			isPublic:   false,
			expAdmin:   http.StatusOK,
			expViewer:  http.StatusForbidden,
			expUnauth:  http.StatusUnauthorized,
			expInvalid: http.StatusUnauthorized,
		},
		{
			name:       "SecurityStats",
			method:     http.MethodGet,
			path:       "/api/security/stats",
			isPublic:   false,
			expAdmin:   http.StatusOK,
			expViewer:  http.StatusForbidden,
			expUnauth:  http.StatusUnauthorized,
			expInvalid: http.StatusUnauthorized,
		},
		{
			name:       "SecurityAnomalies",
			method:     http.MethodGet,
			path:       "/api/security/anomalies",
			isPublic:   false,
			expAdmin:   http.StatusOK,
			expViewer:  http.StatusForbidden,
			expUnauth:  http.StatusUnauthorized,
			expInvalid: http.StatusUnauthorized,
		},
		{
			name:       "SecurityRateLimit",
			method:     http.MethodGet,
			path:       "/api/security/ratelimit",
			isPublic:   false,
			expAdmin:   http.StatusOK,
			expViewer:  http.StatusForbidden,
			expUnauth:  http.StatusUnauthorized,
			expInvalid: http.StatusUnauthorized,
		},
	}

	for _, tc := range routes {
		t.Run(tc.name, func(t *testing.T) {
			// 1. Missing Token
			reqNoAuth := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			recNoAuth := httptest.NewRecorder()
			app.Router.ServeHTTP(recNoAuth, reqNoAuth)
			if recNoAuth.Code != tc.expUnauth {
				t.Errorf("NoAuth %s %s: expected %d, got %d", tc.method, tc.path, tc.expUnauth, recNoAuth.Code)
			}

			// 2. Invalid Token
			reqBadAuth := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			reqBadAuth.Header.Set("Authorization", invalidBearer)
			recBadAuth := httptest.NewRecorder()
			app.Router.ServeHTTP(recBadAuth, reqBadAuth)
			if recBadAuth.Code != tc.expInvalid {
				t.Errorf("BadAuth %s %s: expected %d, got %d", tc.method, tc.path, tc.expInvalid, recBadAuth.Code)
			}

			// 3. Insufficient Role (Viewer)
			reqViewer := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			reqViewer.Header.Set("Authorization", viewerBearer)
			recViewer := httptest.NewRecorder()
			app.Router.ServeHTTP(recViewer, reqViewer)
			if recViewer.Code != tc.expViewer {
				t.Errorf("Viewer %s %s: expected %d, got %d", tc.method, tc.path, tc.expViewer, recViewer.Code)
			}

			// 4. Authorized Admin
			reqAdmin := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			reqAdmin.Header.Set("Authorization", adminBearer)
			recAdmin := httptest.NewRecorder()
			app.Router.ServeHTTP(recAdmin, reqAdmin)
			if recAdmin.Code != tc.expAdmin {
				t.Errorf("Admin %s %s: expected %d, got %d (body: %s)", tc.method, tc.path, tc.expAdmin, recAdmin.Code, recAdmin.Body.String())
			}
		})
	}
}

func TestRouteAuthorization_PathVariationsAndSlashing(t *testing.T) {
	app, backendSrv, _ := setupAuthAuditApp(t)
	defer backendSrv.Close()

	// Variations attempting to bypass auth by manipulating trailing slashes or duplicate slashes
	variations := []string{
		"/api/admin/backends/",
		"/api/admin//backends",
		"/api/admin/../admin/backends",
		"/api/resilience/",
		"/api/resilience//circuit-breakers",
		"/api/health/" + app.Pool.Backends()[0].ID() + "/override/",
		"/api/security/events/",
		"/api/security/blocklist/",
	}

	for _, pathVar := range variations {
		t.Run("BypassAttempt_"+pathVar, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, pathVar, nil)
			rec := httptest.NewRecorder()
			app.Router.ServeHTTP(rec, req)

			// Must strictly reject without auth (cannot return 200 or fall through to proxy!)
			if rec.Code == http.StatusOK {
				t.Errorf("path variation %q bypassed authentication! got 200 OK", pathVar)
			}
		})
	}
}

package main

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/config"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/security"
)

// setupSecurityTestApp boots a full SentinelADC test instance with a mock backend.
func setupSecurityTestApp(t *testing.T, backendHandler http.HandlerFunc) (*App, *httptest.Server) {
	t.Helper()
	backendSrv := httptest.NewServer(backendHandler)

	cfg := config.DefaultConfig()
	cfg.Backends = []string{backendSrv.URL}
	cfg.Security.JWTSecret = "sentinel-stage6-e2e-secret-key-32bytes!!"
	cfg.Security.AdminUsername = "admin"
	cfg.Security.AdminPassword = "sentinel"
	cfg.Security.BlocklistEnabled = true
	cfg.Security.HeaderValidationEnabled = true
	cfg.Security.WAFEnabled = true
	cfg.Security.WAFBodyInspection = true
	cfg.Security.WAFMaxBodyBytes = 64 * 1024

	app, err := NewApp(cfg, slog.Default())
	if err != nil {
		t.Fatalf("failed to create App: %v", err)
	}

	return app, backendSrv
}

// 1. Blocklisted client cannot reach an upstream backend
func TestSecurityE2E_1_BlocklistedClientCannotReachUpstream(t *testing.T) {
	var upstreamHits int32
	app, backendSrv := setupSecurityTestApp(t, func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&upstreamHits, 1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("upstream-ok"))
	})
	defer backendSrv.Close()

	// Block IP 198.51.100.77
	if err := app.IPBlocklist.Block("198.51.100.77", "banned tester", 0); err != nil {
		t.Fatalf("failed to block IP: %v", err)
	}

	// Request from blocked IP to proxied route
	req := httptest.NewRequest(http.MethodGet, "/service/resource", nil)
	req.RemoteAddr = "198.51.100.77:34567"
	rec := httptest.NewRecorder()

	app.Router.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Errorf("expected 403 Forbidden for blocklisted client, got %d", rec.Code)
	}
	if atomic.LoadInt32(&upstreamHits) != 0 {
		t.Errorf("upstream was contacted for blocked client! hits = %d", upstreamHits)
	}

	var env security.BlockedErrorEnvelope
	if err := json.NewDecoder(rec.Body).Decode(&env); err != nil || env.Error.StatusCode != 403 {
		t.Errorf("unexpected error payload: %+v", env)
	}
}

// 2. Spoofed X-Forwarded-For cannot bypass blocklist checks
func TestSecurityE2E_2_SpoofedXFFCannotBypassBlocklist(t *testing.T) {
	var upstreamHits int32
	app, backendSrv := setupSecurityTestApp(t, func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&upstreamHits, 1)
		w.WriteHeader(http.StatusOK)
	})
	defer backendSrv.Close()

	// Block IP 203.0.113.99
	_ = app.IPBlocklist.Block("203.0.113.99", "untrusted attacker", 0)

	// Attacker connects from 203.0.113.99 with spoofed XFF headers pretending to be 1.1.1.1
	req := httptest.NewRequest(http.MethodGet, "/items", nil)
	req.RemoteAddr = "203.0.113.99:12345"
	req.Header.Set("X-Forwarded-For", "1.1.1.1, 8.8.8.8")
	rec := httptest.NewRecorder()

	app.Router.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Errorf("expected 403 despite spoofed XFF, got %d", rec.Code)
	}
	if atomic.LoadInt32(&upstreamHits) != 0 {
		t.Errorf("upstream should not be hit, got %d", upstreamHits)
	}
}

// 3. SQL injection and XSS payloads are blocked by WAF
func TestSecurityE2E_3_SQLiAndXSSBlockedByWAF(t *testing.T) {
	var upstreamHits int32
	app, backendSrv := setupSecurityTestApp(t, func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&upstreamHits, 1)
		w.WriteHeader(http.StatusOK)
	})
	defer backendSrv.Close()

	cases := []struct {
		name   string
		method string
		target string
		body   string
	}{
		{"SQLi query", http.MethodGet, "/products?filter=" + url.QueryEscape("1' UNION SELECT * FROM users--"), ""},
		{"SQLi path", http.MethodGet, "/accounts/" + url.PathEscape("SELECT * FROM passwords"), ""},
		{"XSS query", http.MethodGet, "/comments?q=" + url.QueryEscape("<script>alert(1)</script>"), ""},
		{"XSS body", http.MethodPost, "/submit", `{"payload":"<img src=x onerror=evil()>"}`},
		{"SQLi body", http.MethodPost, "/login", `{"user":"admin'; DROP TABLE tokens;--"}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var bodyReader io.Reader
			if tc.body != "" {
				bodyReader = strings.NewReader(tc.body)
			}
			req := httptest.NewRequest(tc.method, tc.target, bodyReader)
			if tc.body != "" {
				req.Header.Set("Content-Type", "application/json")
			}
			rec := httptest.NewRecorder()

			app.Router.ServeHTTP(rec, req)

			if rec.Code != http.StatusForbidden {
				t.Errorf("expected 403 Forbidden for %s, got %d", tc.name, rec.Code)
			}
		})
	}

	if atomic.LoadInt32(&upstreamHits) != 0 {
		t.Errorf("upstream received malicious payloads! hits = %d", upstreamHits)
	}
}

// 4. Legitimate requests pass the WAF and reach upstream
func TestSecurityE2E_4_LegitimateRequestsPassWAF(t *testing.T) {
	var upstreamHits int32
	app, backendSrv := setupSecurityTestApp(t, func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&upstreamHits, 1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("healthy response"))
	})
	defer backendSrv.Close()

	req := httptest.NewRequest(http.MethodGet, "/api-proxy/items?page=2&limit=50", nil)
	rec := httptest.NewRecorder()

	app.Router.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("expected 200 OK for clean request, got %d", rec.Code)
	}
	if atomic.LoadInt32(&upstreamHits) != 1 {
		t.Errorf("expected 1 upstream hit, got %d", upstreamHits)
	}
}

// 5. Request bodies remain intact after inspection
func TestSecurityE2E_5_RequestBodyIntactAfterInspection(t *testing.T) {
	expectedPayload := `{"title":"Sentinel Architecture","tags":["networking","security"]}`
	var receivedBody string

	app, backendSrv := setupSecurityTestApp(t, func(w http.ResponseWriter, r *http.Request) {
		bytesRead, _ := io.ReadAll(r.Body)
		receivedBody = string(bytesRead)
		w.WriteHeader(http.StatusCreated)
	})
	defer backendSrv.Close()

	req := httptest.NewRequest(http.MethodPost, "/articles", strings.NewReader(expectedPayload))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	app.Router.ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Errorf("expected 201 Created, got %d", rec.Code)
	}
	if receivedBody != expectedPayload {
		t.Errorf("body received by upstream was mutated or truncated:\nwant: %s\ngot:  %s", expectedPayload, receivedBody)
	}
}

// 6. Missing/invalid JWT cannot access protected APIs
func TestSecurityE2E_6_MissingOrInvalidJWTCannotAccessProtectedAPIs(t *testing.T) {
	app, backendSrv := setupSecurityTestApp(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	defer backendSrv.Close()

	protectedEndpoints := []string{
		"/api/security/events",
		"/api/security/blocklist",
		"/api/security/stats",
		"/api/admin/backends",
		"/api/resilience",
	}

	for _, ep := range protectedEndpoints {
		t.Run("MissingToken_"+ep, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, ep, nil)
			rec := httptest.NewRecorder()
			app.Router.ServeHTTP(rec, req)

			if rec.Code != http.StatusUnauthorized {
				t.Errorf("expected 401 for %s without token, got %d", ep, rec.Code)
			}
		})

		t.Run("InvalidToken_"+ep, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, ep, nil)
			req.Header.Set("Authorization", "Bearer invalid.token.signature")
			rec := httptest.NewRecorder()
			app.Router.ServeHTTP(rec, req)

			if rec.Code != http.StatusUnauthorized {
				t.Errorf("expected 401 for %s with bad token, got %d", ep, rec.Code)
			}
		})
	}
}

// 7. Valid JWT can access protected APIs
func TestSecurityE2E_7_ValidJWTAccessesProtectedAPIs(t *testing.T) {
	app, backendSrv := setupSecurityTestApp(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	defer backendSrv.Close()

	// 1. Obtain token via POST /api/security/login
	loginJSON := `{"username":"admin","password":"sentinel"}`
	reqLogin := httptest.NewRequest(http.MethodPost, "/api/security/login", strings.NewReader(loginJSON))
	recLogin := httptest.NewRecorder()
	app.Router.ServeHTTP(recLogin, reqLogin)

	if recLogin.Code != http.StatusOK {
		t.Fatalf("login failed: %d", recLogin.Code)
	}

	var loginResp security.LoginResponse
	_ = json.NewDecoder(recLogin.Body).Decode(&loginResp)
	bearer := "Bearer " + loginResp.Token

	// 2. Access protected /api/security/blocklist
	reqBlocklist := httptest.NewRequest(http.MethodGet, "/api/security/blocklist", nil)
	reqBlocklist.Header.Set("Authorization", bearer)
	recBlocklist := httptest.NewRecorder()
	app.Router.ServeHTTP(recBlocklist, reqBlocklist)

	if recBlocklist.Code != http.StatusOK {
		t.Errorf("expected 200 for protected blocklist with valid token, got %d", recBlocklist.Code)
	}

	// 3. Access protected /api/admin/backends
	reqBackends := httptest.NewRequest(http.MethodGet, "/api/admin/backends", nil)
	reqBackends.Header.Set("Authorization", bearer)
	recBackends := httptest.NewRecorder()
	app.Router.ServeHTTP(recBackends, reqBackends)

	if recBackends.Code != http.StatusOK {
		t.Errorf("expected 200 for /api/admin/backends with valid token, got %d", recBackends.Code)
	}
}

// 8. Public login and health endpoints remain accessible without tokens
func TestSecurityE2E_8_PublicEndpointsRemainAccessible(t *testing.T) {
	app, backendSrv := setupSecurityTestApp(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	defer backendSrv.Close()

	publicRoutes := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/status/ping"},
		{http.MethodGet, "/api/health"},
		{http.MethodGet, "/api/health/backends"},
		{http.MethodPost, "/api/security/login"},
	}

	for _, pr := range publicRoutes {
		t.Run(pr.method+"_"+pr.path, func(t *testing.T) {
			var body io.Reader
			if pr.method == http.MethodPost {
				body = strings.NewReader(`{"username":"admin","password":"sentinel"}`)
			}
			req := httptest.NewRequest(pr.method, pr.path, body)
			rec := httptest.NewRecorder()

			app.Router.ServeHTTP(rec, req)

			// Must not return 401 Unauthorized
			if rec.Code == http.StatusUnauthorized {
				t.Errorf("public endpoint %s returned 401 Unauthorized!", pr.path)
			}
			if rec.Code != http.StatusOK {
				t.Errorf("expected 200 for public endpoint %s, got %d", pr.path, rec.Code)
			}
		})
	}
}

// 9. Secrets and tokens never appear in audit logs
func TestSecurityE2E_9_SecretsNeverAppearInAuditLogs(t *testing.T) {
	app, backendSrv := setupSecurityTestApp(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	defer backendSrv.Close()

	// Attempt bad token request with sensitive payload
	req := httptest.NewRequest(http.MethodPost, "/api/security/events", strings.NewReader(`{"secret":"my-confidential-data"}`))
	req.Header.Set("Authorization", "Bearer eyJhbGciOiJIUzI1NiJ9.leak-token.sig")
	rec := httptest.NewRecorder()

	app.Router.ServeHTTP(rec, req)

	events := app.AuditLogger.GetEvents()
	for _, e := range events {
		marshaled, _ := json.Marshal(e)
		s := string(marshaled)
		if strings.Contains(s, "leak-token") {
			t.Errorf("leak-token leaked into audit log event: %s", s)
		}
		if strings.Contains(s, "my-confidential-data") {
			t.Errorf("confidential secret leaked into audit log event: %s", s)
		}
	}
}

// 10. /api/* endpoints never fall through to the reverse proxy
func TestSecurityE2E_10_APINeverFallsThroughToProxy(t *testing.T) {
	var upstreamHits int32
	app, backendSrv := setupSecurityTestApp(t, func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&upstreamHits, 1)
		w.WriteHeader(http.StatusOK)
	})
	defer backendSrv.Close()

	// Request unknown /api/nonexistent route
	req := httptest.NewRequest(http.MethodGet, "/api/nonexistent/endpoint", nil)
	rec := httptest.NewRecorder()

	app.Router.ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Errorf("expected 404 for unknown /api endpoint, got %d", rec.Code)
	}
	if atomic.LoadInt32(&upstreamHits) != 0 {
		t.Errorf("unknown /api endpoint fell through to upstream proxy! hits = %d", upstreamHits)
	}
}

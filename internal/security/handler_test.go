package security

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestSecurityHandler_Endpoints(t *testing.T) {
	audit := NewAuditLogger(10, nil)
	bl := NewIPBlocklist(audit)
	jwtSvc, _ := NewJWTService("sentinel-test-secret-key-32bytes!", audit)
	handler := NewSecurityHandler(audit, bl, jwtSvc, "admin", "sentinel", 1*time.Hour)

	mux := http.NewServeMux()
	handler.RegisterRoutes(mux)

	// 1. POST /api/security/login - invalid credentials
	badLoginBody := bytes.NewReader([]byte(`{"username":"admin","password":"wrongpassword"}`))
	reqBadLogin := httptest.NewRequest(http.MethodPost, "/api/security/login", badLoginBody)
	recBadLogin := httptest.NewRecorder()
	mux.ServeHTTP(recBadLogin, reqBadLogin)

	if recBadLogin.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 for bad login, got %d", recBadLogin.Code)
	}

	// 2. POST /api/security/login - valid credentials
	goodLoginBody := bytes.NewReader([]byte(`{"username":"admin","password":"sentinel"}`))
	reqGoodLogin := httptest.NewRequest(http.MethodPost, "/api/security/login", goodLoginBody)
	recGoodLogin := httptest.NewRecorder()
	mux.ServeHTTP(recGoodLogin, reqGoodLogin)

	if recGoodLogin.Code != http.StatusOK {
		t.Fatalf("expected 200 for good login, got %d", recGoodLogin.Code)
	}

	var loginResp LoginResponse
	if err := json.NewDecoder(recGoodLogin.Body).Decode(&loginResp); err != nil || loginResp.Token == "" {
		t.Fatalf("failed to decode login token: %v", err)
	}

	authBearer := "Bearer " + loginResp.Token

	// 3. GET /api/security/blocklist - without auth -> 401
	reqUnauth := httptest.NewRequest(http.MethodGet, "/api/security/blocklist", nil)
	recUnauth := httptest.NewRecorder()
	mux.ServeHTTP(recUnauth, reqUnauth)
	if recUnauth.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 without auth, got %d", recUnauth.Code)
	}

	// 4. POST /api/security/blocklist - with auth -> add 192.0.2.10
	blockBody := bytes.NewReader([]byte(`{"ip":"192.0.2.10","reason":"abusive scraper"}`))
	reqBlock := httptest.NewRequest(http.MethodPost, "/api/security/blocklist", blockBody)
	reqBlock.Header.Set("Authorization", authBearer)
	recBlock := httptest.NewRecorder()
	mux.ServeHTTP(recBlock, reqBlock)

	if recBlock.Code != http.StatusOK {
		t.Fatalf("expected 200 for block request, got %d: %s", recBlock.Code, recBlock.Body.String())
	}

	// Verify blocked in blocklist
	if !bl.IsBlocked("192.0.2.10") {
		t.Errorf("expected 192.0.2.10 to be blocked in blocklist")
	}

	// 5. GET /api/security/blocklist - with auth -> 200
	reqGetBlocklist := httptest.NewRequest(http.MethodGet, "/api/security/blocklist", nil)
	reqGetBlocklist.Header.Set("Authorization", authBearer)
	recGetBlocklist := httptest.NewRecorder()
	mux.ServeHTTP(recGetBlocklist, reqGetBlocklist)

	if recGetBlocklist.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", recGetBlocklist.Code)
	}

	// 6. DELETE /api/security/blocklist/192.0.2.10 -> 200
	reqUnblock := httptest.NewRequest(http.MethodDelete, "/api/security/blocklist/192.0.2.10", nil)
	reqUnblock.Header.Set("Authorization", authBearer)
	recUnblock := httptest.NewRecorder()
	mux.ServeHTTP(recUnblock, reqUnblock)

	if recUnblock.Code != http.StatusOK {
		t.Errorf("expected 200 for unblock, got %d", recUnblock.Code)
	}

	// 7. DELETE /api/security/blocklist/192.0.2.10 again -> 404
	reqUnblockAgain := httptest.NewRequest(http.MethodDelete, "/api/security/blocklist/192.0.2.10", nil)
	reqUnblockAgain.Header.Set("Authorization", authBearer)
	recUnblockAgain := httptest.NewRecorder()
	mux.ServeHTTP(recUnblockAgain, reqUnblockAgain)

	if recUnblockAgain.Code != http.StatusNotFound {
		t.Errorf("expected 404 for missing unblock target, got %d", recUnblockAgain.Code)
	}

	// 8. GET /api/security/events & DELETE /api/security/events
	audit.LogEvent(EventIPBlocked, nil, map[string]any{"test": true})

	reqEvents := httptest.NewRequest(http.MethodGet, "/api/security/events", nil)
	reqEvents.Header.Set("Authorization", authBearer)
	recEvents := httptest.NewRecorder()
	mux.ServeHTTP(recEvents, reqEvents)
	if recEvents.Code != http.StatusOK {
		t.Errorf("expected 200 for get events, got %d", recEvents.Code)
	}

	reqClear := httptest.NewRequest(http.MethodDelete, "/api/security/events", nil)
	reqClear.Header.Set("Authorization", authBearer)
	recClear := httptest.NewRecorder()
	mux.ServeHTTP(recClear, reqClear)
	if recClear.Code != http.StatusOK {
		t.Errorf("expected 200 for clear events, got %d", recClear.Code)
	}

	// 9. GET /api/security/stats
	reqStats := httptest.NewRequest(http.MethodGet, "/api/security/stats", nil)
	reqStats.Header.Set("Authorization", authBearer)
	recStats := httptest.NewRecorder()
	mux.ServeHTTP(recStats, reqStats)
	if recStats.Code != http.StatusOK {
		t.Errorf("expected 200 for stats, got %d", recStats.Code)
	}
}

package security

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

const testSecret = "my-test-sentinel-jwt-secret-key-32bytes!!"

func TestJWT_IssuanceAndVerification(t *testing.T) {
	jwtSvc, err := NewJWTService(testSecret, nil)
	if err != nil {
		t.Fatalf("failed to init jwt: %v", err)
	}

	token, err := jwtSvc.GenerateToken("admin", "admin", 1*time.Hour)
	if err != nil {
		t.Fatalf("failed to generate token: %v", err)
	}

	claims, err := jwtSvc.VerifyToken(token)
	if err != nil {
		t.Fatalf("token verification failed: %v", err)
	}

	if claims.Username != "admin" || claims.Role != "admin" {
		t.Errorf("unexpected claims: %+v", claims)
	}
}

func TestJWT_Expiration(t *testing.T) {
	fakeTime := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	jwtSvc, _ := NewJWTService(testSecret, nil)
	jwtSvc.SetClock(func() time.Time { return fakeTime })

	// Token valid for 10 seconds
	token, _ := jwtSvc.GenerateToken("admin", "admin", 10*time.Second)

	// Verify before expiry
	if _, err := jwtSvc.VerifyToken(token); err != nil {
		t.Errorf("token should be valid before expiry: %v", err)
	}

	// Advance time by 15 seconds
	fakeTime = fakeTime.Add(15 * time.Second)

	if _, err := jwtSvc.VerifyToken(token); err != ErrTokenExpired {
		t.Errorf("expected ErrTokenExpired after expiry, got %v", err)
	}
}

func TestJWT_TamperedSignature(t *testing.T) {
	jwtSvc, _ := NewJWTService(testSecret, nil)
	token, _ := jwtSvc.GenerateToken("admin", "admin", 1*time.Hour)

	// Tamper with payload
	parts := []byte(token)
	parts[len(parts)-5] ^= 0xFF
	tampered := string(parts)

	if _, err := jwtSvc.VerifyToken(tampered); err == nil {
		t.Errorf("tampered token should fail verification")
	}
}

func TestJWT_RejectAlgorithmNoneAndSubstitution(t *testing.T) {
	jwtSvc, _ := NewJWTService(testSecret, nil)

	// Create token with alg: "none"
	header := jwtHeader{Alg: "none", Typ: "JWT"}
	claims := Claims{Username: "attacker", Role: "admin", IssuedAt: time.Now().Unix(), ExpiresAt: time.Now().Add(time.Hour).Unix()}
	hJSON, _ := json.Marshal(header)
	cJSON, _ := json.Marshal(claims)

	noneToken := base64.RawURLEncoding.EncodeToString(hJSON) + "." + base64.RawURLEncoding.EncodeToString(cJSON) + "."

	if _, err := jwtSvc.VerifyToken(noneToken); err == nil {
		t.Errorf("token with alg:none must be rejected")
	}

	// Create token with alg: "RS256"
	headerRS := jwtHeader{Alg: "RS256", Typ: "JWT"}
	hRSJSON, _ := json.Marshal(headerRS)
	rsToken := base64.RawURLEncoding.EncodeToString(hRSJSON) + "." + base64.RawURLEncoding.EncodeToString(cJSON) + ".fakesig"

	if _, err := jwtSvc.VerifyToken(rsToken); err == nil {
		t.Errorf("token with alg:RS256 must be rejected")
	}
}

func TestJWT_MiddlewareAuthentication(t *testing.T) {
	audit := NewAuditLogger(10, nil)
	jwtSvc, _ := NewJWTService(testSecret, audit)

	var authenticatedUser *Claims
	protectedHandler := jwtSvc.AuthenticateMiddleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, ok := UserFromContext(r.Context())
		if ok {
			authenticatedUser = claims
		}
		w.WriteHeader(http.StatusOK)
	}))

	// Case 1: Missing header -> 401
	reqMissing := httptest.NewRequest(http.MethodGet, "/api/admin/data", nil)
	recMissing := httptest.NewRecorder()
	protectedHandler.ServeHTTP(recMissing, reqMissing)

	if recMissing.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 for missing header, got %d", recMissing.Code)
	}

	// Case 2: Invalid token -> 401
	reqInvalid := httptest.NewRequest(http.MethodGet, "/api/admin/data", nil)
	reqInvalid.Header.Set("Authorization", "Bearer invalid.garbage.token")
	recInvalid := httptest.NewRecorder()
	protectedHandler.ServeHTTP(recInvalid, reqInvalid)

	if recInvalid.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 for invalid token, got %d", recInvalid.Code)
	}

	// Case 3: Valid token -> 200 with User in context
	validToken, _ := jwtSvc.GenerateToken("alice", "operator", 1*time.Hour)
	reqValid := httptest.NewRequest(http.MethodGet, "/api/admin/data", nil)
	reqValid.Header.Set("Authorization", "Bearer "+validToken)
	recValid := httptest.NewRecorder()
	protectedHandler.ServeHTTP(recValid, reqValid)

	if recValid.Code != http.StatusOK {
		t.Errorf("expected 200 for valid token, got %d", recValid.Code)
	}
	if authenticatedUser == nil || authenticatedUser.Username != "alice" || authenticatedUser.Role != "operator" {
		t.Errorf("expected authenticated user in context, got %+v", authenticatedUser)
	}
}

func TestJWT_RequireRoleMiddleware(t *testing.T) {
	jwtSvc, _ := NewJWTService(testSecret, nil)

	pipeline := func(userRole string) int {
		token, _ := jwtSvc.GenerateToken("user", userRole, 1*time.Hour)
		req := httptest.NewRequest(http.MethodGet, "/api/admin/delete", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()

		chain := http.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		chain = RequireRoleMiddleware("admin")(chain)
		chain = jwtSvc.AuthenticateMiddleware()(chain)

		chain.ServeHTTP(rec, req)
		return rec.Code
	}

	// "admin" should succeed with 200
	if code := pipeline("admin"); code != http.StatusOK {
		t.Errorf("expected 200 for admin role, got %d", code)
	}

	// "viewer" should be rejected with 403 Forbidden
	if code := pipeline("viewer"); code != http.StatusForbidden {
		t.Errorf("expected 403 for viewer role, got %d", code)
	}
}

func TestJWT_MissingRequiredClaims(t *testing.T) {
	jwtSvc, _ := NewJWTService(testSecret, nil)

	// Missing username
	c1 := Claims{Username: "", Role: "admin", IssuedAt: time.Now().Unix(), ExpiresAt: time.Now().Add(time.Hour).Unix()}
	if err := c1.Valid(time.Now()); err == nil {
		t.Errorf("expected error for empty username")
	}

	// Missing role
	c2 := Claims{Username: "admin", Role: "", IssuedAt: time.Now().Unix(), ExpiresAt: time.Now().Add(time.Hour).Unix()}
	if err := c2.Valid(time.Now()); err == nil {
		t.Errorf("expected error for empty role")
	}

	// Missing iat
	c3 := Claims{Username: "admin", Role: "admin", IssuedAt: 0, ExpiresAt: time.Now().Add(time.Hour).Unix()}
	if err := c3.Valid(time.Now()); err == nil {
		t.Errorf("expected error for missing iat")
	}

	// Missing exp
	c4 := Claims{Username: "admin", Role: "admin", IssuedAt: time.Now().Unix(), ExpiresAt: 0}
	if err := c4.Valid(time.Now()); err == nil {
		t.Errorf("expected error for missing exp")
	}

	// Exp <= Iat
	c5 := Claims{Username: "admin", Role: "admin", IssuedAt: time.Now().Unix(), ExpiresAt: time.Now().Unix() - 10}
	if err := c5.Valid(time.Now()); err == nil {
		t.Errorf("expected error for exp <= iat")
	}

	_ = jwtSvc
}

func TestJWT_OversizedToken(t *testing.T) {
	jwtSvc, _ := NewJWTService(testSecret, nil)
	hugeToken := make([]byte, 5000)
	for i := range hugeToken {
		hugeToken[i] = 'a'
	}

	if _, err := jwtSvc.VerifyToken(string(hugeToken)); err == nil {
		t.Errorf("expected error for oversized token")
	}
}

func TestJWT_ExpirationBoundaryDeterministicClock(t *testing.T) {
	jwtSvc, err := NewJWTService(testSecret, nil)
	if err != nil {
		t.Fatalf("NewJWTService: %v", err)
	}

	issued := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	now := issued
	jwtSvc.SetClock(func() time.Time { return now })

	tok, err := jwtSvc.GenerateToken("admin", "admin", 60*time.Second)
	if err != nil {
		t.Fatalf("GenerateToken: %v", err)
	}

	// now < exp -> accepted
	now = issued.Add(59 * time.Second)
	if _, err := jwtSvc.VerifyToken(tok); err != nil {
		t.Fatalf("expected token valid at now < exp, got %v", err)
	}

	// now == exp -> rejected (RFC 7519 standard semantics)
	now = issued.Add(60 * time.Second)
	if _, err := jwtSvc.VerifyToken(tok); err != ErrTokenExpired {
		t.Fatalf("expected ErrTokenExpired at now == exp, got %v", err)
	}

	// now > exp -> rejected
	now = issued.Add(61 * time.Second)
	if _, err := jwtSvc.VerifyToken(tok); err != ErrTokenExpired {
		t.Fatalf("expected ErrTokenExpired at now > exp, got %v", err)
	}
}

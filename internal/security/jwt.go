package security

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

var (
	ErrInvalidTokenFormat = errors.New("token must contain exactly 3 segments separated by dots")
	ErrUnsupportedAlg     = errors.New("unsupported algorithm: only HS256 is accepted")
	ErrInvalidSignature   = errors.New("invalid signature")
	ErrTokenExpired       = errors.New("token has expired")
	ErrTokenNotYetValid   = errors.New("token used before issued")
	ErrEmptySecret        = errors.New("JWT secret cannot be empty")
)

type userContextKey struct{}

var userKey = &userContextKey{}

// Claims represents the standard SentinelADC JWT payload matching Node.js jwt.sign({ username, role }).
type Claims struct {
	Username  string `json:"username"`
	Role      string `json:"role"`
	IssuedAt  int64  `json:"iat"`
	ExpiresAt int64  `json:"exp"`
}

// Valid validates token expiration, issued-at, and required claims against current time.
func (c *Claims) Valid(now time.Time) error {
	if strings.TrimSpace(c.Username) == "" {
		return errors.New("missing or empty username claim")
	}
	if strings.TrimSpace(c.Role) == "" {
		return errors.New("missing or empty role claim")
	}
	if c.IssuedAt <= 0 {
		return errors.New("missing or invalid issued-at (iat) claim")
	}
	if c.ExpiresAt <= 0 {
		return errors.New("missing or invalid expiration (exp) claim")
	}
	if c.ExpiresAt <= c.IssuedAt {
		return errors.New("expiration (exp) must be strictly after issued-at (iat)")
	}

	nowSec := now.Unix()
	if nowSec >= c.ExpiresAt {
		return ErrTokenExpired
	}
	// Allow small clock skew of 5 seconds for iat
	if nowSec < c.IssuedAt-5 {
		return ErrTokenNotYetValid
	}
	return nil
}

// jwtHeader represents the JWT JOSE header.
type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
}

// JWTService handles cryptographic token generation and verification.
type JWTService struct {
	secret []byte
	audit  *AuditLogger
	nowFn  func() time.Time
}

// NewJWTService creates a new token service using the specified secret.
func NewJWTService(secret string, audit *AuditLogger) (*JWTService, error) {
	if strings.TrimSpace(secret) == "" {
		return nil, ErrEmptySecret
	}
	return &JWTService{
		secret: []byte(secret),
		audit:  audit,
		nowFn:  time.Now,
	}, nil
}

// SetClock allows deterministic time testing.
func (j *JWTService) SetClock(fn func() time.Time) {
	if fn != nil {
		j.nowFn = fn
	}
}

func (j *JWTService) now() time.Time {
	if j.nowFn != nil {
		return j.nowFn()
	}
	return time.Now()
}

// GenerateToken creates an RFC 7519 compliant HS256 JWT for the given username and role.
func (j *JWTService) GenerateToken(username, role string, expiry time.Duration) (string, error) {
	now := j.now().UTC()
	claims := Claims{
		Username:  username,
		Role:      role,
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(expiry).Unix(),
	}

	header := jwtHeader{
		Alg: "HS256",
		Typ: "JWT",
	}

	headerJSON, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}

	headerB64 := base64.RawURLEncoding.EncodeToString(headerJSON)
	claimsB64 := base64.RawURLEncoding.EncodeToString(claimsJSON)

	unsignedToken := headerB64 + "." + claimsB64
	sig := j.signString(unsignedToken)
	sigB64 := base64.RawURLEncoding.EncodeToString(sig)

	return unsignedToken + "." + sigB64, nil
}

// VerifyToken parses, verifies the HS256 HMAC signature, and validates claims.
func (j *JWTService) VerifyToken(tokenString string) (*Claims, error) {
	if len(tokenString) == 0 {
		return nil, errors.New("empty token")
	}
	if len(tokenString) > 4096 {
		return nil, errors.New("token exceeds maximum allowed length of 4096 bytes")
	}

	parts := strings.Split(tokenString, ".")
	if len(parts) != 3 {
		return nil, ErrInvalidTokenFormat
	}

	headerB64 := parts[0]
	claimsB64 := parts[1]
	sigB64 := parts[2]

	// 1. Decode and strictly validate header
	headerBytes, err := base64.RawURLEncoding.DecodeString(headerB64)
	if err != nil {
		return nil, fmt.Errorf("malformed header encoding: %w", err)
	}

	var header jwtHeader
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return nil, fmt.Errorf("invalid header JSON: %w", err)
	}

	// Strictly reject algorithm substitution ("none", "RS256", etc.)
	if header.Alg != "HS256" {
		return nil, fmt.Errorf("%w: received %q", ErrUnsupportedAlg, header.Alg)
	}

	// 2. Verify HMAC-SHA256 signature using constant-time comparison
	expectedSig := j.signString(headerB64 + "." + claimsB64)
	actualSig, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil {
		return nil, fmt.Errorf("malformed signature encoding: %w", err)
	}

	if !hmac.Equal(expectedSig, actualSig) {
		return nil, ErrInvalidSignature
	}

	// 3. Decode and validate claims
	claimsBytes, err := base64.RawURLEncoding.DecodeString(claimsB64)
	if err != nil {
		return nil, fmt.Errorf("malformed claims encoding: %w", err)
	}

	var claims Claims
	if err := json.Unmarshal(claimsBytes, &claims); err != nil {
		return nil, fmt.Errorf("invalid claims JSON: %w", err)
	}

	if err := claims.Valid(j.now()); err != nil {
		return nil, err
	}

	return &claims, nil
}

func (j *JWTService) signString(msg string) []byte {
	h := hmac.New(sha256.New, j.secret)
	h.Write([]byte(msg))
	return h.Sum(nil)
}

// WithUser associates authenticated claims with the context.
func WithUser(ctx context.Context, claims *Claims) context.Context {
	return context.WithValue(ctx, userKey, claims)
}

// UserFromContext retrieves authenticated claims from the context if present.
func UserFromContext(ctx context.Context) (*Claims, bool) {
	if ctx == nil {
		return nil, false
	}
	claims, ok := ctx.Value(userKey).(*Claims)
	return claims, ok
}

// JWTAuthErrorResponse represents standard 401/403 error payloads matching Node.js.
type JWTAuthErrorResponse struct {
	Error      string `json:"error"`
	StatusCode int    `json:"statusCode"`
}

// AuthenticateMiddleware verifies Bearer tokens and populates request context with authenticated user claims.
func (j *JWTService) AuthenticateMiddleware() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			authHeader := r.Header.Get("Authorization")
			if authHeader == "" || !strings.HasPrefix(authHeader, "Bearer ") {
				if j.audit != nil {
					j.audit.LogEvent(EventUnauthorizedJWT, r, map[string]any{
						"reason": "Missing or malformed Authorization Bearer header",
					})
				}

				rw.Header().Set("Content-Type", "application/json")
				rw.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(rw).Encode(JWTAuthErrorResponse{
					Error:      "Unauthorized — Missing or malformed Authorization token",
					StatusCode: http.StatusUnauthorized,
				})
				return
			}

			tokenStr := strings.TrimPrefix(authHeader, "Bearer ")
			claims, err := j.VerifyToken(tokenStr)
			if err != nil {
				if j.audit != nil {
					j.audit.LogEvent(EventUnauthorizedJWT, r, map[string]any{
						"reason": "JWT verification failed: " + err.Error(),
						"error":  err.Error(),
					})
				}

				rw.Header().Set("Content-Type", "application/json")
				rw.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(rw).Encode(JWTAuthErrorResponse{
					Error:      "Unauthorized — Invalid or expired token: " + err.Error(),
					StatusCode: http.StatusUnauthorized,
				})
				return
			}

			ctx := WithUser(r.Context(), claims)
			next.ServeHTTP(rw, r.WithContext(ctx))
		})
	}
}

// RequireRoleMiddleware verifies that the authenticated user possesses at least one of the allowed roles.
func RequireRoleMiddleware(roles ...string) func(http.Handler) http.Handler {
	allowed := make(map[string]struct{}, len(roles))
	for _, r := range roles {
		allowed[strings.ToLower(strings.TrimSpace(r))] = struct{}{}
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			claims, ok := UserFromContext(r.Context())
			if !ok || claims == nil {
				rw.Header().Set("Content-Type", "application/json")
				rw.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(rw).Encode(JWTAuthErrorResponse{
					Error:      "Unauthorized — Authentication required",
					StatusCode: http.StatusUnauthorized,
				})
				return
			}

			if _, hasRole := allowed[strings.ToLower(claims.Role)]; !hasRole {
				rw.Header().Set("Content-Type", "application/json")
				rw.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(rw).Encode(JWTAuthErrorResponse{
					Error:      "Forbidden — Insufficient permissions",
					StatusCode: http.StatusForbidden,
				})
				return
			}

			next.ServeHTTP(rw, r)
		})
	}
}

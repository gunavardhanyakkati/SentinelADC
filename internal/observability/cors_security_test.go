package observability

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/config"
)

func TestCORSMiddleware(t *testing.T) {
	baseCfg := config.DefaultConfig().CORS
	baseCfg.AllowedOrigins = []string{"http://localhost:5173", "https://admin.example.com"}

	okHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	t.Run("allowed_multiple_origins_and_vary", func(t *testing.T) {
		mw := CORSMiddleware(baseCfg)(okHandler)

		for _, origin := range baseCfg.AllowedOrigins {
			req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
			req.Header.Set("Origin", origin)
			rec := httptest.NewRecorder()
			mw.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("expected 200 for %s, got %d", origin, rec.Code)
			}
			if got := rec.Header().Get("Access-Control-Allow-Origin"); got != origin {
				t.Fatalf("expected Allow-Origin %q, got %q", origin, got)
			}
			if got := rec.Header().Get("Access-Control-Allow-Credentials"); got != "true" {
				t.Fatalf("expected Allow-Credentials true, got %q", got)
			}
			if got := rec.Header().Get("Access-Control-Expose-Headers"); !strings.Contains(got, "X-Request-ID") {
				t.Fatalf("expected exposed headers, got %q", got)
			}
			if vary := strings.Join(rec.Header().Values("Vary"), ","); !strings.Contains(vary, "Origin") {
				t.Fatalf("expected Vary: Origin, got %q", vary)
			}
		}
	})

	t.Run("disallowed_origin_omits_cors_headers_and_rejects_preflight", func(t *testing.T) {
		mw := CORSMiddleware(baseCfg)(okHandler)

		// Normal GET from disallowed origin omits permission headers
		req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
		req.Header.Set("Origin", "https://evil.example.com")
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)

		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
			t.Fatalf("expected no Allow-Origin for disallowed origin, got %q", got)
		}
		if got := rec.Header().Get("Access-Control-Allow-Credentials"); got != "" {
			t.Fatalf("expected no Allow-Credentials for disallowed origin, got %q", got)
		}

		// Preflight from disallowed origin returns 403 without CORS headers
		pre := httptest.NewRequest(http.MethodOptions, "/api/admin/algorithm", nil)
		pre.Header.Set("Origin", "https://evil.example.com")
		pre.Header.Set("Access-Control-Request-Method", "PUT")
		preRec := httptest.NewRecorder()
		mw.ServeHTTP(preRec, pre)

		if preRec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for disallowed preflight origin, got %d", preRec.Code)
		}
		if got := preRec.Header().Get("Access-Control-Allow-Origin"); got != "" {
			t.Fatalf("expected no Allow-Origin on rejected preflight, got %q", got)
		}
	})

	t.Run("wildcard_without_credentials", func(t *testing.T) {
		cfg := baseCfg
		cfg.AllowedOrigins = []string{"*"}
		cfg.AllowCredentials = false
		mw := CORSMiddleware(cfg)(okHandler)

		req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
		req.Header.Set("Origin", "https://any.example.com")
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)

		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "*" {
			t.Fatalf("expected *, got %q", got)
		}
		if got := rec.Header().Get("Access-Control-Allow-Credentials"); got != "" {
			t.Fatalf("wildcard must not emit Allow-Credentials, got %q", got)
		}
	})

	t.Run("preflight_allowed_and_disallowed_method_and_header", func(t *testing.T) {
		mw := CORSMiddleware(baseCfg)(okHandler)

		// Valid preflight
		okPre := httptest.NewRequest(http.MethodOptions, "/api/admin/algorithm", nil)
		okPre.Header.Set("Origin", "http://localhost:5173")
		okPre.Header.Set("Access-Control-Request-Method", "PUT")
		okPre.Header.Set("Access-Control-Request-Headers", "Content-Type, Authorization")
		okRec := httptest.NewRecorder()
		mw.ServeHTTP(okRec, okPre)

		if okRec.Code != http.StatusNoContent {
			t.Fatalf("expected 204 for valid preflight, got %d", okRec.Code)
		}
		if okRec.Header().Get("Access-Control-Allow-Origin") != "http://localhost:5173" {
			t.Fatalf("missing Allow-Origin on valid preflight")
		}
		if okRec.Header().Get("Access-Control-Max-Age") != "600" {
			t.Fatalf("expected Max-Age 600, got %q", okRec.Header().Get("Access-Control-Max-Age"))
		}

		// Disallowed method
		badMethod := httptest.NewRequest(http.MethodOptions, "/api/admin/algorithm", nil)
		badMethod.Header.Set("Origin", "http://localhost:5173")
		badMethod.Header.Set("Access-Control-Request-Method", "TRACE")
		badMethodRec := httptest.NewRecorder()
		mw.ServeHTTP(badMethodRec, badMethod)
		if badMethodRec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for disallowed preflight method, got %d", badMethodRec.Code)
		}

		// Disallowed header
		badHeader := httptest.NewRequest(http.MethodOptions, "/api/admin/algorithm", nil)
		badHeader.Header.Set("Origin", "http://localhost:5173")
		badHeader.Header.Set("Access-Control-Request-Method", "GET")
		badHeader.Header.Set("Access-Control-Request-Headers", "X-Evil-Header")
		badHeaderRec := httptest.NewRecorder()
		mw.ServeHTTP(badHeaderRec, badHeader)
		if badHeaderRec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for disallowed preflight header, got %d", badHeaderRec.Code)
		}
	})
}

func TestSecurityHeadersMiddleware(t *testing.T) {
	cfg := config.DefaultConfig().SecurityHeaders
	cfg.HSTSEnabled = true

	handler := SecurityHeadersMiddleware(cfg)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/err" {
			http.Error(w, "boom", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))

	// Plain HTTP: security headers present on both 200 and 400, HSTS absent
	for _, path := range []string{"/ok", "/err"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("%s missing nosniff", path)
		}
		if rec.Header().Get("X-Frame-Options") != "DENY" {
			t.Fatalf("%s missing X-Frame-Options", path)
		}
		if rec.Header().Get("Referrer-Policy") != "strict-origin-when-cross-origin" {
			t.Fatalf("%s missing Referrer-Policy", path)
		}
		if rec.Header().Get("Content-Security-Policy") == "" {
			t.Fatalf("%s missing CSP", path)
		}
		if rec.Header().Get("Permissions-Policy") == "" {
			t.Fatalf("%s missing Permissions-Policy", path)
		}
		if rec.Header().Get("Strict-Transport-Security") != "" {
			t.Fatalf("%s must not emit HSTS over plain HTTP", path)
		}
	}

	// HTTPS (r.TLS != nil): HSTS emitted
	tlsReq := httptest.NewRequest(http.MethodGet, "https://gateway.local/ok", nil)
	tlsReq.TLS = &tls.ConnectionState{}
	tlsRec := httptest.NewRecorder()
	handler.ServeHTTP(tlsRec, tlsReq)
	if !strings.Contains(tlsRec.Header().Get("Strict-Transport-Security"), "max-age=31536000") {
		t.Fatalf("expected HSTS on TLS request, got %q", tlsRec.Header().Get("Strict-Transport-Security"))
	}
}

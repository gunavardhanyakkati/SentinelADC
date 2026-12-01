package security

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHeaderValidator_MissingOrMalformedHost(t *testing.T) {
	audit := NewAuditLogger(10, nil)
	validator := NewHeaderValidator(audit)

	handler := validator.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	cases := []struct {
		name string
		host string
	}{
		{"empty host", ""},
		{"whitespace only", "   "},
		{"crlf injection", "example.com\r\nInjected: true"},
		{"newline in host", "example.com\ninvalid"},
		{"brackets or html in host", "<script>"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/test", nil)
			req.Host = tc.host
			req.Header.Del("Host")
			rec := httptest.NewRecorder()

			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest {
				t.Errorf("expected status 400 for host %q, got %d", tc.host, rec.Code)
			}

			var errResp HeaderValidatorError
			_ = json.NewDecoder(rec.Body).Decode(&errResp)
			if errResp.StatusCode != 400 || errResp.Error != "Bad Request — Missing Host header" {
				t.Errorf("unexpected error payload: %+v", errResp)
			}
		})
	}
}

func TestHeaderValidator_ScannersDetected(t *testing.T) {
	audit := NewAuditLogger(10, nil)
	validator := NewHeaderValidator(audit)

	handler := validator.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	scanners := []string{
		"Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)",
		"sqlmap/1.5.2#stable (http://sqlmap.org)",
		"SQLMAP/1.4",
		"Nikto/2.1.6",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) Acunetix Web Vulnerability Scanner",
		"w3af.org",
	}

	for _, ua := range scanners {
		t.Run(ua, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/index", nil)
			req.Host = "localhost:3000"
			req.Header.Set("User-Agent", ua)
			rec := httptest.NewRecorder()

			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusForbidden {
				t.Errorf("expected 403 for scanner UA %q, got %d", ua, rec.Code)
			}

			var errResp HeaderValidatorError
			_ = json.NewDecoder(rec.Body).Decode(&errResp)
			if errResp.StatusCode != 403 || errResp.Error != "Forbidden — scanner signature detected" {
				t.Errorf("unexpected error payload: %+v", errResp)
			}
		})
	}

	// Verify events in audit logger
	events := audit.GetEvents()
	if len(events) != len(scanners) {
		t.Errorf("expected %d audit events, got %d", len(scanners), len(events))
	}
}

func TestHeaderValidator_LegitimateTraffic(t *testing.T) {
	audit := NewAuditLogger(10, nil)
	validator := NewHeaderValidator(audit)

	handler := validator.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	legitimate := []string{
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
		"curl/7.88.1",
		"PostmanRuntime/7.32.3",
		"Go-http-client/1.1",
		"Prometheus/2.45.0",
		"", // Empty UA allowed
	}

	for _, ua := range legitimate {
		t.Run("UA_"+ua, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/data", nil)
			req.Host = "sentinel.local:8080"
			if ua != "" {
				req.Header.Set("User-Agent", ua)
			} else {
				req.Header.Del("User-Agent")
			}
			rec := httptest.NewRecorder()

			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Errorf("expected 200 for legitimate UA %q, got %d", ua, rec.Code)
			}
		})
	}
}

package config

import (
	"strings"
	"testing"
	"time"
)

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()

	if err := cfg.Validate(); err != nil {
		t.Fatalf("DefaultConfig should be valid: %v", err)
	}

	if cfg.Server.Port != 3000 {
		t.Errorf("expected default Port 3000, got %d", cfg.Server.Port)
	}
	if cfg.Server.Env != EnvDevelopment {
		t.Errorf("expected default Env development, got %s", cfg.Server.Env)
	}
	if cfg.TLS.Enabled {
		t.Errorf("expected default TLS.Enabled false, got true")
	}
	if len(cfg.Backends) != 3 {
		t.Errorf("expected 3 default backends, got %d", len(cfg.Backends))
	}
	if cfg.Health.Interval != 5*time.Second {
		t.Errorf("expected default Health.Interval 5s, got %v", cfg.Health.Interval)
	}
	if cfg.Health.Timeout != 3*time.Second {
		t.Errorf("expected default Health.Timeout 3s, got %v", cfg.Health.Timeout)
	}
	if !cfg.IsDev() || cfg.IsProd() {
		t.Errorf("IsDev/IsProd inconsistent with development environment")
	}
}

func TestLoadWithLookup_ValidOverrides(t *testing.T) {
	mockEnv := map[string]string{
		"PORT":                         "8080",
		"NODE_ENV":                     "production",
		"TLS_ENABLED":                  "true",
		"TLS_PORT":                     "9443",
		"TLS_KEY_PATH":                 "/etc/certs/key.pem",
		"TLS_CERT_PATH":                "/etc/certs/cert.pem",
		"TLS_REDIRECT":                 "true",
		"LOG_LEVEL":                    "debug",
		"LOG_FORMAT":                   "simple", // should map to text
		"BACKENDS":                     "http://app1:8000/, https://app2:8000",
		"HEALTH_CHECK_INTERVAL":        "10000",
		"HEALTH_CHECK_TIMEOUT":         "4000",
		"HEALTH_CHECK_PATH":            "/api/healthz",
		"UNHEALTHY_THRESHOLD":          "5",
		"HEALTHY_THRESHOLD":            "3",
		"JWT_SECRET":                   "super-secret-key-1234567890-32bytes-long!",
		"JWT_EXPIRY":                   "2h",
		"ADMIN_USERNAME":               "prod-admin",
		"ADMIN_PASSWORD":               "strong-prod-password-123!",
		"REDIS_HOST":                   "redis.internal",
		"REDIS_PORT":                   "6380",
		"REDIS_PASSWORD":               "redis-secret",
		"RATE_LIMIT_ENABLED":           "true",
		"RATE_LIMIT_WINDOW_MS":         "30000",
		"RATE_LIMIT_MAX_REQUESTS":      "250",
		"ANOMALY_DETECTION_ENABLED":    "true",
		"ANOMALY_Z_THRESHOLD":          "3.5",
		"ANOMALY_AUTO_ENFORCE":         "true",
		"ANOMALY_PENALTY_MAX_REQUESTS": "5",
		"ANOMALY_PENALTY_WINDOW_MS":    "120000",
	}

	lookup := func(k string) (string, bool) {
		val, ok := mockEnv[k]
		return val, ok
	}

	cfg, err := LoadWithLookup(lookup)
	if err != nil {
		t.Fatalf("LoadWithLookup returned unexpected error: %v", err)
	}

	if cfg.Server.Port != 8080 {
		t.Errorf("expected Port 8080, got %d", cfg.Server.Port)
	}
	if cfg.Server.Env != EnvProduction {
		t.Errorf("expected Env production, got %s", cfg.Server.Env)
	}
	if !cfg.TLS.Enabled || cfg.TLS.Port != 9443 || cfg.TLS.KeyPath != "/etc/certs/key.pem" {
		t.Errorf("TLS config override mismatch: %+v", cfg.TLS)
	}
	if cfg.Logging.Level != "debug" || cfg.Logging.Format != LogFormatText {
		t.Errorf("Logging config mismatch: %+v", cfg.Logging)
	}
	if len(cfg.Backends) != 2 || cfg.Backends[0] != "http://app1:8000" || cfg.Backends[1] != "https://app2:8000" {
		t.Errorf("Backends override mismatch: %+v", cfg.Backends)
	}
	if cfg.Health.Interval != 10*time.Second || cfg.Health.Timeout != 4*time.Second || cfg.Health.Path != "/api/healthz" {
		t.Errorf("Health config mismatch: %+v", cfg.Health)
	}
	if cfg.Health.UnhealthyThreshold != 5 || cfg.Health.HealthyThreshold != 3 {
		t.Errorf("Health thresholds mismatch: %+v", cfg.Health)
	}
	if cfg.Security.JWTSecret != "super-secret-key-1234567890-32bytes-long!" || cfg.Security.JWTExpiry != 2*time.Hour {
		t.Errorf("Security config mismatch: %+v", cfg.Security)
	}
	if cfg.Redis.Host != "redis.internal" || cfg.Redis.Port != 6380 || cfg.Redis.Password != "redis-secret" {
		t.Errorf("Redis config mismatch: %+v", cfg.Redis)
	}
	if cfg.Security.RateLimit.Window != 30*time.Second || cfg.Security.RateLimit.MaxRequests != 250 {
		t.Errorf("RateLimit config mismatch: %+v", cfg.Security.RateLimit)
	}
	if cfg.Security.Anomaly.ZThreshold != 3.5 || !cfg.Security.Anomaly.AutoEnforce || cfg.Security.Anomaly.PenaltyMaxRequests != 5 {
		t.Errorf("Anomaly config mismatch: %+v", cfg.Security.Anomaly)
	}
	if !cfg.IsProd() || cfg.IsDev() {
		t.Errorf("IsProd/IsDev inconsistent with production environment")
	}
}

func TestLoadWithLookup_InvalidValues(t *testing.T) {
	testCases := []struct {
		name       string
		env        map[string]string
		errSnippet string
	}{
		{
			name:       "invalid port string",
			env:        map[string]string{"PORT": "abc"},
			errSnippet: "invalid PORT",
		},
		{
			name:       "port out of range low",
			env:        map[string]string{"PORT": "0"},
			errSnippet: "port 0 out of range",
		},
		{
			name:       "port out of range high",
			env:        map[string]string{"PORT": "70000"},
			errSnippet: "port 70000 out of range",
		},
		{
			name:       "TLS port collision with server port",
			env:        map[string]string{"TLS_ENABLED": "true", "PORT": "8443", "TLS_PORT": "8443"},
			errSnippet: "cannot be identical",
		},
		{
			name:       "TLS enabled with empty paths",
			env:        map[string]string{"TLS_ENABLED": "true", "TLS_KEY_PATH": ""},
			errSnippet: "TLS key path cannot be empty",
		},
		{
			name:       "invalid environment",
			env:        map[string]string{"NODE_ENV": "staging"},
			errSnippet: "invalid environment",
		},
		{
			name:       "invalid log level",
			env:        map[string]string{"LOG_LEVEL": "verbose"},
			errSnippet: "invalid log level",
		},
		{
			name:       "invalid log format",
			env:        map[string]string{"LOG_FORMAT": "yaml"},
			errSnippet: "invalid log format",
		},
		{
			name:       "invalid backend URL scheme",
			env:        map[string]string{"BACKENDS": "tcp://10.0.0.1:8080"},
			errSnippet: "unsupported scheme",
		},
		{
			name:       "malformed backend URL",
			env:        map[string]string{"BACKENDS": "::bad-url::"},
			errSnippet: "must include scheme and host",
		},
		{
			name:       "empty backends list",
			env:        map[string]string{"BACKENDS": "  ,  "},
			errSnippet: "at least one backend URL must be configured",
		},
		{
			name:       "health timeout greater than interval",
			env:        map[string]string{"HEALTH_CHECK_INTERVAL": "2000", "HEALTH_CHECK_TIMEOUT": "3000"},
			errSnippet: "must be strictly less than check interval",
		},
		{
			name:       "health path missing slash",
			env:        map[string]string{"HEALTH_CHECK_PATH": "health"},
			errSnippet: "health check path must start with '/'",
		},
		{
			name:       "unhealthy threshold zero",
			env:        map[string]string{"UNHEALTHY_THRESHOLD": "0"},
			errSnippet: "unhealthy threshold must be greater than 0",
		},
		{
			name:       "production missing JWT secret",
			env:        map[string]string{"NODE_ENV": "production", "JWT_SECRET": ""},
			errSnippet: "JWT_SECRET must be explicitly configured in production",
		},
		{
			name:       "production weak JWT secret",
			env:        map[string]string{"NODE_ENV": "production", "JWT_SECRET": "short-secret"},
			errSnippet: "JWT_SECRET is too weak",
		},
		{
			name:       "production known dev JWT secret",
			env:        map[string]string{"NODE_ENV": "production", "JWT_SECRET": "sentinel-adc-dev-secret-change-in-production"},
			errSnippet: "JWT_SECRET cannot use a known default or development secret in production",
		},
		{
			name: "production default admin credentials",
			env: map[string]string{
				"NODE_ENV":   "production",
				"JWT_SECRET": "my-very-strong-production-secret-at-least-32-chars-long",
			},
			errSnippet: "default credentials 'admin / sentinel' are forbidden in production",
		},
		{
			name:       "rate limit invalid window",
			env:        map[string]string{"RATE_LIMIT_WINDOW_MS": "0"},
			errSnippet: "rate limit window must be positive",
		},
		{
			name:       "rate limit invalid max requests",
			env:        map[string]string{"RATE_LIMIT_MAX_REQUESTS": "-5"},
			errSnippet: "rate limit max requests must be greater than 0",
		},
		{
			name:       "anomaly invalid alpha",
			env:        map[string]string{"ANOMALY_ALPHA": "1.5"},
			errSnippet: "anomaly alpha smoothing factor must be strictly between 0 and 1",
		},
		{
			name:       "redis port out of range",
			env:        map[string]string{"REDIS_PORT": "70000"},
			errSnippet: "redis port 70000 out of range",
		},
		{
			name:       "cache invalid ttl",
			env:        map[string]string{"CACHE_TTL": "0"},
			errSnippet: "cache TTL must be positive",
		},
		{
			name:       "cache invalid max entries",
			env:        map[string]string{"CACHE_MAX_ENTRIES": "-1"},
			errSnippet: "cache max entries must be greater than 0",
		},
		{
			name:       "cache invalid max body bytes",
			env:        map[string]string{"CACHE_MAX_BODY_BYTES": "0"},
			errSnippet: "cache max body bytes must be greater than 0",
		},
		{
			name:       "analytics invalid retention days",
			env:        map[string]string{"ANALYTICS_RETENTION_DAYS": "0"},
			errSnippet: "analytics retention days must be greater than 0",
		},
		{
			name:       "analytics invalid queue size",
			env:        map[string]string{"ANALYTICS_QUEUE_SIZE": "-1"},
			errSnippet: "analytics queue size must be greater than 0",
		},
		{
			name:       "cors wildcard with credentials rejected",
			env:        map[string]string{"CORS_ORIGIN": "*", "CORS_ALLOW_CREDENTIALS": "true"},
			errSnippet: "CORS_ALLOW_CREDENTIALS cannot be true when CORS_ORIGIN includes wildcard '*'",
		},
		{
			name:       "proxy negative max retries rejected",
			env:        map[string]string{"PROXY_MAX_RETRIES": "-1"},
			errSnippet: "PROXY_MAX_RETRIES (-1) must be >= 0",
		},
		{
			name:       "proxy retry max delay below base delay rejected",
			env:        map[string]string{"PROXY_RETRY_BASE_DELAY_MS": "200", "PROXY_RETRY_MAX_DELAY_MS": "100"},
			errSnippet: "PROXY_RETRY_MAX_DELAY_MS must be >= PROXY_RETRY_BASE_DELAY_MS",
		},
		{
			name:       "security headers negative hsts max age rejected",
			env:        map[string]string{"SECURITY_HEADERS_HSTS_MAX_AGE": "-1"},
			errSnippet: "SECURITY_HEADERS_HSTS_MAX_AGE (-1) must be >= 0",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			lookup := func(k string) (string, bool) {
				val, ok := tc.env[k]
				return val, ok
			}

			_, err := LoadWithLookup(lookup)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.errSnippet)
			}
			if !strings.Contains(err.Error(), tc.errSnippet) {
				t.Errorf("expected error to contain %q, got %q", tc.errSnippet, err.Error())
			}
		})
	}
}

package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Environment names
const (
	EnvDevelopment = "development"
	EnvProduction  = "production"
)

// Logging format and level constants
const (
	LogFormatJSON   = "json"
	LogFormatText   = "text"
	LogFormatSimple = "simple" // Node.js parity synonym for text
)

// ServerConfig contains HTTP server configuration.
type ServerConfig struct {
	Port int
	Env  string
}

// TLSConfig contains HTTPS/TLS configuration.
type TLSConfig struct {
	Enabled      bool
	Port         int
	KeyPath      string
	CertPath     string
	Redirect     bool
	AllowedHosts []string
}

// LoggingConfig holds structured logging parameters.
type LoggingConfig struct {
	Level  string // debug, info, warn, error
	Format string // json, text
}

// HealthConfig contains active health check parameters.
type HealthConfig struct {
	Interval           time.Duration
	Timeout            time.Duration
	Path               string
	UnhealthyThreshold int
	HealthyThreshold   int
}

// CircuitBreakerConfig contains upstream circuit breaker parameters.
type CircuitBreakerConfig struct {
	Enabled           bool
	FailureThreshold  int
	Cooldown          time.Duration
	HalfOpenMaxProbes int
}

// RedisConfig holds connection and authentication details for Redis.
type RedisConfig struct {
	Host     string
	Port     int
	Password string
	DB       int
}

// RateLimitConfig holds distributed token-bucket rate limiter settings.
type RateLimitConfig struct {
	Enabled              bool
	Window               time.Duration
	MaxRequests          int
	KeyPrefix            string
	FallbackMemoryMaxIPs int
	ExemptPaths          []string
}

// AnomalyConfig holds traffic anomaly detection and auto-enforcement thresholds.
type AnomalyConfig struct {
	Enabled            bool
	ZThreshold         float64
	AutoEnforce        bool
	PenaltyMaxRequests int
	PenaltyWindow      time.Duration
	Alpha              float64
	WindowDuration     time.Duration
	EvalInterval       time.Duration
	MaxTrackedIPs      int
}

// SecurityConfig contains security thresholds, pipeline toggles, and credentials.
type SecurityConfig struct {
	JWTSecret               string
	JWTExpiry               time.Duration
	AdminUsername           string
	AdminPassword           string
	WAFEnabled              bool
	WAFBodyInspection       bool
	WAFMaxBodyBytes         int64
	HeaderValidationEnabled bool
	BlocklistEnabled        bool
	AuditBufferSize         int
	CircuitBreaker          CircuitBreakerConfig
	RateLimit               RateLimitConfig
	Anomaly                 AnomalyConfig
}

// CacheConfig holds HTTP response caching parameters.
type CacheConfig struct {
	Enabled        bool
	TTL            time.Duration
	KeyPrefix      string
	MaxEntries     int
	MaxMemoryBytes int64
	MaxBodyBytes   int64
	LookupTimeout  time.Duration
}

// MongoConfig holds MongoDB analytics persistence, batching, and retention settings.
type MongoConfig struct {
	URI             string
	RetentionDays   int
	AggregatesDays  int
	QueueSize       int
	BatchSize       int
	FlushInterval   time.Duration
	ShutdownTimeout time.Duration
	ConnectTimeout  time.Duration
}

// ProxyConfig holds reverse proxy retry parameters.
type ProxyConfig struct {
	RetryEnabled   bool
	MaxRetries     int
	RetryBaseDelay time.Duration
	RetryMaxDelay  time.Duration
	RetryMethods   []string
}

// CORSConfig holds Cross-Origin Resource Sharing middleware parameters.
type CORSConfig struct {
	Enabled          bool
	AllowedOrigins   []string
	AllowedMethods   []string
	AllowedHeaders   []string
	ExposedHeaders   []string
	AllowCredentials bool
	MaxAge           int
}

// SecurityHeadersConfig holds HTTP security response header parameters.
type SecurityHeadersConfig struct {
	Enabled               bool
	ContentSecurityPolicy string
	FrameOptions          string
	ReferrerPolicy        string
	PermissionsPolicy     string
	HSTSEnabled           bool
	HSTSMaxAge            int
}

// IdempotencyConfig holds distributed Idempotency-Key deduplication and retry settings.
type IdempotencyConfig struct {
	Enabled             bool
	HeaderName          string
	TTL                 time.Duration
	LeaseDuration       time.Duration
	MaxKeyLength        int
	MaxResponseBytes    int64
	MaxRequestBytes     int64
	InProgressWait      time.Duration
	RetryEnabled        bool
	FailClosed          bool
	KeyPrefix           string
	SupportedRoutes     []string
	SupportedBackendIDs []string
	UnauthScopeMode     string
}

// Config represents the complete, validated SentinelADC configuration.
type Config struct {
	Server          ServerConfig
	TLS             TLSConfig
	Logging         LoggingConfig
	Backends        []string
	Health          HealthConfig
	Proxy           ProxyConfig
	Idempotency     IdempotencyConfig
	CORS            CORSConfig
	SecurityHeaders SecurityHeadersConfig
	Security        SecurityConfig
	Redis           RedisConfig
	Cache           CacheConfig
	Mongo           MongoConfig
}

// DefaultConfig returns safe development defaults.
func DefaultConfig() Config {
	return Config{
		Server: ServerConfig{
			Port: 3000,
			Env:  EnvDevelopment,
		},
		TLS: TLSConfig{
			Enabled:      false,
			Port:         8443,
			KeyPath:      "./certs/server.key",
			CertPath:     "./certs/server.crt",
			Redirect:     false,
			AllowedHosts: []string{"localhost", "127.0.0.1", "::1"},
		},
		Logging: LoggingConfig{
			Level:  "info",
			Format: LogFormatJSON,
		},
		Backends: []string{
			"http://localhost:4001",
			"http://localhost:4002",
			"http://localhost:4003",
		},
		Health: HealthConfig{
			Interval:           5 * time.Second,
			Timeout:            3 * time.Second,
			Path:               "/health",
			UnhealthyThreshold: 3,
			HealthyThreshold:   2,
		},
		Proxy: ProxyConfig{
			RetryEnabled:   true,
			MaxRetries:     2,
			RetryBaseDelay: 50 * time.Millisecond,
			RetryMaxDelay:  500 * time.Millisecond,
			RetryMethods:   []string{"GET", "HEAD", "OPTIONS"},
		},
		Idempotency: IdempotencyConfig{
			Enabled:          true,
			HeaderName:       "Idempotency-Key",
			TTL:              24 * time.Hour,
			LeaseDuration:    30 * time.Second,
			MaxKeyLength:     128,
			MaxResponseBytes: 1024 * 1024, // 1 MiB
			MaxRequestBytes:  1024 * 1024, // 1 MiB
			InProgressWait:   2 * time.Second,
			RetryEnabled:     true,
			FailClosed:       true,
			KeyPrefix:        "sentinel:idempotency:",
			UnauthScopeMode:  "client-ip",
		},
		CORS: CORSConfig{
			Enabled:          true,
			AllowedOrigins:   []string{"http://localhost:5173"},
			AllowedMethods:   []string{"GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"},
			AllowedHeaders:   []string{"Content-Type", "Authorization", "X-Request-ID", "X-Correlation-ID"},
			ExposedHeaders:   []string{"X-Response-Time", "X-Request-ID", "X-Correlation-ID", "X-Backend-ID", "X-LB-Algorithm", "X-LB-Reason", "X-Cache"},
			AllowCredentials: true,
			MaxAge:           600,
		},
		SecurityHeaders: SecurityHeadersConfig{
			Enabled:               true,
			ContentSecurityPolicy: "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'",
			FrameOptions:          "DENY",
			ReferrerPolicy:        "strict-origin-when-cross-origin",
			PermissionsPolicy:     "geolocation=(), microphone=(), camera=()",
			HSTSEnabled:           false,
			HSTSMaxAge:            31536000,
		},
		Security: SecurityConfig{
			JWTSecret:               "", // Must be provided or uses safe dev fallback when Env is development
			JWTExpiry:               1 * time.Hour,
			AdminUsername:           "admin",
			AdminPassword:           "sentinel",
			WAFEnabled:              true,
			WAFBodyInspection:       true,
			WAFMaxBodyBytes:         64 * 1024,
			HeaderValidationEnabled: true,
			BlocklistEnabled:        true,
			AuditBufferSize:         100,
			CircuitBreaker: CircuitBreakerConfig{
				Enabled:           true,
				FailureThreshold:  5,
				Cooldown:          15 * time.Second,
				HalfOpenMaxProbes: 1,
			},
			RateLimit: RateLimitConfig{
				Enabled:              true,
				Window:               60 * time.Second,
				MaxRequests:          100,
				KeyPrefix:            "sentinel:tokenbucket:",
				FallbackMemoryMaxIPs: 10000,
				ExemptPaths:          []string{"/health", "/api/health", "/api/status/ping", "/metrics"},
			},
			Anomaly: AnomalyConfig{
				Enabled:            true,
				ZThreshold:         3.0,
				AutoEnforce:        false,
				PenaltyMaxRequests: 10,
				PenaltyWindow:      300 * time.Second,
				Alpha:              0.3,
				WindowDuration:     10 * time.Second,
				EvalInterval:       5 * time.Second,
				MaxTrackedIPs:      10000,
			},
		},
		Redis: RedisConfig{
			Host:     "localhost",
			Port:     6379,
			Password: "",
			DB:       0,
		},
		Cache: CacheConfig{
			Enabled:        true,
			TTL:            60 * time.Second,
			KeyPrefix:      "sentinel:cache:",
			MaxEntries:     10000,
			MaxMemoryBytes: 64 * 1024 * 1024, // 64 MiB
			MaxBodyBytes:   1024 * 1024,      // 1 MiB
			LookupTimeout:  500 * time.Millisecond,
		},
		Mongo: MongoConfig{
			URI:             "mongodb://localhost:27017/sentinel-adc",
			RetentionDays:   7,
			AggregatesDays:  30,
			QueueSize:       4096,
			BatchSize:       100,
			FlushInterval:   1 * time.Second,
			ShutdownTimeout: 3 * time.Second,
			ConnectTimeout:  2 * time.Second,
		},
	}
}

// LookupEnvFunc allows mocking environment lookups in tests.
type LookupEnvFunc func(string) (string, bool)

// LoadFromEnv loads and validates configuration from environment variables.
func LoadFromEnv() (Config, error) {
	return LoadWithLookup(os.LookupEnv)
}

// LoadWithLookup parses configuration using a custom lookup function.
func LoadWithLookup(lookup LookupEnvFunc) (Config, error) {
	cfg := DefaultConfig()

	// Server
	if val, ok := lookup("PORT"); ok && val != "" {
		p, err := strconv.Atoi(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid PORT %q: %w", val, err)
		}
		cfg.Server.Port = p
	}

	if val, ok := lookup("NODE_ENV"); ok && val != "" {
		cfg.Server.Env = strings.ToLower(val)
	}

	// TLS
	if val, ok := lookup("TLS_ENABLED"); ok && val != "" {
		b, err := strconv.ParseBool(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid TLS_ENABLED %q: %w", val, err)
		}
		cfg.TLS.Enabled = b
	}

	if val, ok := lookup("TLS_PORT"); ok && val != "" {
		p, err := strconv.Atoi(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid TLS_PORT %q: %w", val, err)
		}
		cfg.TLS.Port = p
	}

	if val, ok := lookup("TLS_KEY_PATH"); ok {
		cfg.TLS.KeyPath = val
	}
	if val, ok := lookup("TLS_CERT_PATH"); ok {
		cfg.TLS.CertPath = val
	}

	if val, ok := lookup("TLS_REDIRECT"); ok && val != "" {
		b, err := strconv.ParseBool(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid TLS_REDIRECT %q: %w", val, err)
		}
		cfg.TLS.Redirect = b
	}
	if val, ok := lookup("TLS_ALLOWED_HOSTS"); ok && val != "" {
		raw := strings.Split(val, ",")
		var hosts []string
		for _, h := range raw {
			trimmed := strings.ToLower(strings.TrimSpace(h))
			if trimmed != "" {
				hosts = append(hosts, trimmed)
			}
		}
		if len(hosts) > 0 {
			cfg.TLS.AllowedHosts = hosts
		}
	}

	// Logging
	if val, ok := lookup("LOG_LEVEL"); ok && val != "" {
		cfg.Logging.Level = strings.ToLower(val)
	}
	if val, ok := lookup("LOG_FORMAT"); ok && val != "" {
		f := strings.ToLower(val)
		if f == LogFormatSimple {
			f = LogFormatText
		}
		cfg.Logging.Format = f
	}

	// Backends
	if val, ok := lookup("BACKENDS"); ok {
		raw := strings.Split(val, ",")
		var backends []string
		for _, b := range raw {
			trimmed := strings.TrimRight(strings.TrimSpace(b), "/")
			if trimmed != "" {
				backends = append(backends, trimmed)
			}
		}
		cfg.Backends = backends
	}

	// Health
	if val, ok := lookup("HEALTH_CHECK_INTERVAL"); ok && val != "" {
		ms, err := strconv.Atoi(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid HEALTH_CHECK_INTERVAL %q: %w", val, err)
		}
		cfg.Health.Interval = time.Duration(ms) * time.Millisecond
	}
	if val, ok := lookup("HEALTH_CHECK_TIMEOUT"); ok && val != "" {
		ms, err := strconv.Atoi(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid HEALTH_CHECK_TIMEOUT %q: %w", val, err)
		}
		cfg.Health.Timeout = time.Duration(ms) * time.Millisecond
	}
	if val, ok := lookup("HEALTH_CHECK_PATH"); ok && val != "" {
		cfg.Health.Path = val
	}
	if val, ok := lookup("UNHEALTHY_THRESHOLD"); ok && val != "" {
		t, err := strconv.Atoi(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid UNHEALTHY_THRESHOLD %q: %w", val, err)
		}
		cfg.Health.UnhealthyThreshold = t
	}
	if val, ok := lookup("HEALTHY_THRESHOLD"); ok && val != "" {
		t, err := strconv.Atoi(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid HEALTHY_THRESHOLD %q: %w", val, err)
		}
		cfg.Health.HealthyThreshold = t
	}

	// Security
	if val, ok := lookup("JWT_SECRET"); ok && val != "" {
		cfg.Security.JWTSecret = val
	}
	if val, ok := lookup("JWT_EXPIRY"); ok && val != "" {
		d, err := time.ParseDuration(val)
		if err != nil {
			// Also support simple format like "1h" or "3600" (seconds)
			if secs, secErr := strconv.Atoi(val); secErr == nil {
				d = time.Duration(secs) * time.Second
			} else {
				return cfg, fmt.Errorf("invalid JWT_EXPIRY %q: %w", val, err)
			}
		}
		cfg.Security.JWTExpiry = d
	}
	if val, ok := lookup("ADMIN_USERNAME"); ok && val != "" {
		cfg.Security.AdminUsername = val
	}
	if val, ok := lookup("ADMIN_PASSWORD"); ok && val != "" {
		cfg.Security.AdminPassword = val
	}
	if val, ok := lookup("WAF_ENABLED"); ok && val != "" {
		b, err := strconv.ParseBool(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid WAF_ENABLED %q: %w", val, err)
		}
		cfg.Security.WAFEnabled = b
	}
	if val, ok := lookup("WAF_BODY_INSPECTION"); ok && val != "" {
		b, err := strconv.ParseBool(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid WAF_BODY_INSPECTION %q: %w", val, err)
		}
		cfg.Security.WAFBodyInspection = b
	}
	if val, ok := lookup("WAF_MAX_BODY_BYTES"); ok && val != "" {
		n, err := strconv.ParseInt(val, 10, 64)
		if err != nil {
			return cfg, fmt.Errorf("invalid WAF_MAX_BODY_BYTES %q: %w", val, err)
		}
		cfg.Security.WAFMaxBodyBytes = n
	}
	if val, ok := lookup("HEADER_VALIDATION_ENABLED"); ok && val != "" {
		b, err := strconv.ParseBool(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid HEADER_VALIDATION_ENABLED %q: %w", val, err)
		}
		cfg.Security.HeaderValidationEnabled = b
	}
	if val, ok := lookup("BLOCKLIST_ENABLED"); ok && val != "" {
		b, err := strconv.ParseBool(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid BLOCKLIST_ENABLED %q: %w", val, err)
		}
		cfg.Security.BlocklistEnabled = b
	}
	if val, ok := lookup("SECURITY_AUDIT_BUFFER_SIZE"); ok && val != "" {
		n, err := strconv.Atoi(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid SECURITY_AUDIT_BUFFER_SIZE %q: %w", val, err)
		}
		cfg.Security.AuditBufferSize = n
	}
	if val, ok := lookup("CIRCUIT_BREAKER_ENABLED"); ok && val != "" {
		b, err := strconv.ParseBool(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid CIRCUIT_BREAKER_ENABLED %q: %w", val, err)
		}
		cfg.Security.CircuitBreaker.Enabled = b
	}
	if val, ok := lookup("CIRCUIT_BREAKER_FAILURE_THRESHOLD"); ok && val != "" {
		t, err := strconv.Atoi(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid CIRCUIT_BREAKER_FAILURE_THRESHOLD %q: %w", val, err)
		}
		cfg.Security.CircuitBreaker.FailureThreshold = t
	}
	if val, ok := lookup("CIRCUIT_BREAKER_COOLDOWN_MS"); ok && val != "" {
		ms, err := strconv.Atoi(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid CIRCUIT_BREAKER_COOLDOWN_MS %q: %w", val, err)
		}
		cfg.Security.CircuitBreaker.Cooldown = time.Duration(ms) * time.Millisecond
	}
	if val, ok := lookup("CIRCUIT_BREAKER_HALF_OPEN_PROBES"); ok && val != "" {
		p, err := strconv.Atoi(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid CIRCUIT_BREAKER_HALF_OPEN_PROBES %q: %w", val, err)
		}
		cfg.Security.CircuitBreaker.HalfOpenMaxProbes = p
	}

	// Redis
	if val, ok := lookup("REDIS_HOST"); ok && val != "" {
		cfg.Redis.Host = val
	}
	if val, ok := lookup("REDIS_PORT"); ok && val != "" {
		p, err := strconv.Atoi(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid REDIS_PORT %q: %w", val, err)
		}
		cfg.Redis.Port = p
	}
	if val, ok := lookup("REDIS_PASSWORD"); ok {
		cfg.Redis.Password = val
	}
	if val, ok := lookup("REDIS_DB"); ok && val != "" {
		db, err := strconv.Atoi(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid REDIS_DB %q: %w", val, err)
		}
		cfg.Redis.DB = db
	}

	// Rate Limiting
	if val, ok := lookup("RATE_LIMIT_ENABLED"); ok && val != "" {
		b, err := strconv.ParseBool(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid RATE_LIMIT_ENABLED %q: %w", val, err)
		}
		cfg.Security.RateLimit.Enabled = b
	}
	if val, ok := lookup("RATE_LIMIT_WINDOW_MS"); ok && val != "" {
		ms, err := strconv.Atoi(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid RATE_LIMIT_WINDOW_MS %q: %w", val, err)
		}
		cfg.Security.RateLimit.Window = time.Duration(ms) * time.Millisecond
	}
	if val, ok := lookup("RATE_LIMIT_MAX_REQUESTS"); ok && val != "" {
		n, err := strconv.Atoi(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid RATE_LIMIT_MAX_REQUESTS %q: %w", val, err)
		}
		cfg.Security.RateLimit.MaxRequests = n
	}
	if val, ok := lookup("RATE_LIMIT_KEY_PREFIX"); ok && val != "" {
		cfg.Security.RateLimit.KeyPrefix = val
	}
	if val, ok := lookup("RATE_LIMIT_MEMORY_MAX_IPS"); ok && val != "" {
		n, err := strconv.Atoi(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid RATE_LIMIT_MEMORY_MAX_IPS %q: %w", val, err)
		}
		cfg.Security.RateLimit.FallbackMemoryMaxIPs = n
	}

	// Anomaly Detection
	if val, ok := lookup("ANOMALY_DETECTION_ENABLED"); ok && val != "" {
		b, err := strconv.ParseBool(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid ANOMALY_DETECTION_ENABLED %q: %w", val, err)
		}
		cfg.Security.Anomaly.Enabled = b
	}
	if val, ok := lookup("ANOMALY_Z_THRESHOLD"); ok && val != "" {
		f, err := strconv.ParseFloat(val, 64)
		if err != nil {
			return cfg, fmt.Errorf("invalid ANOMALY_Z_THRESHOLD %q: %w", val, err)
		}
		cfg.Security.Anomaly.ZThreshold = f
	}
	if val, ok := lookup("ANOMALY_AUTO_ENFORCE"); ok && val != "" {
		b, err := strconv.ParseBool(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid ANOMALY_AUTO_ENFORCE %q: %w", val, err)
		}
		cfg.Security.Anomaly.AutoEnforce = b
	}
	if val, ok := lookup("ANOMALY_PENALTY_MAX_REQUESTS"); ok && val != "" {
		n, err := strconv.Atoi(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid ANOMALY_PENALTY_MAX_REQUESTS %q: %w", val, err)
		}
		cfg.Security.Anomaly.PenaltyMaxRequests = n
	}
	if val, ok := lookup("ANOMALY_PENALTY_WINDOW_MS"); ok && val != "" {
		ms, err := strconv.Atoi(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid ANOMALY_PENALTY_WINDOW_MS %q: %w", val, err)
		}
		cfg.Security.Anomaly.PenaltyWindow = time.Duration(ms) * time.Millisecond
	}
	if val, ok := lookup("ANOMALY_ALPHA"); ok && val != "" {
		f, err := strconv.ParseFloat(val, 64)
		if err != nil {
			return cfg, fmt.Errorf("invalid ANOMALY_ALPHA %q: %w", val, err)
		}
		cfg.Security.Anomaly.Alpha = f
	}
	if val, ok := lookup("ANOMALY_WINDOW_MS"); ok && val != "" {
		ms, err := strconv.Atoi(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid ANOMALY_WINDOW_MS %q: %w", val, err)
		}
		cfg.Security.Anomaly.WindowDuration = time.Duration(ms) * time.Millisecond
	}
	if val, ok := lookup("ANOMALY_EVAL_INTERVAL_MS"); ok && val != "" {
		ms, err := strconv.Atoi(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid ANOMALY_EVAL_INTERVAL_MS %q: %w", val, err)
		}
		cfg.Security.Anomaly.EvalInterval = time.Duration(ms) * time.Millisecond
	}
	if val, ok := lookup("ANOMALY_MAX_TRACKED_IPS"); ok && val != "" {
		n, err := strconv.Atoi(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid ANOMALY_MAX_TRACKED_IPS %q: %w", val, err)
		}
		cfg.Security.Anomaly.MaxTrackedIPs = n
	}

	// Cache
	if val, ok := lookup("CACHE_ENABLED"); ok && val != "" {
		b, err := strconv.ParseBool(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid CACHE_ENABLED %q: %w", val, err)
		}
		cfg.Cache.Enabled = b
	}
	if val, ok := lookup("CACHE_TTL"); ok && val != "" {
		secs, err := strconv.Atoi(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid CACHE_TTL %q: %w", val, err)
		}
		cfg.Cache.TTL = time.Duration(secs) * time.Second
	}
	if val, ok := lookup("CACHE_KEY_PREFIX"); ok && val != "" {
		cfg.Cache.KeyPrefix = val
	}
	if val, ok := lookup("CACHE_MAX_ENTRIES"); ok && val != "" {
		n, err := strconv.Atoi(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid CACHE_MAX_ENTRIES %q: %w", val, err)
		}
		cfg.Cache.MaxEntries = n
	}
	if val, ok := lookup("CACHE_MAX_MEMORY_BYTES"); ok && val != "" {
		n, err := strconv.ParseInt(val, 10, 64)
		if err != nil {
			return cfg, fmt.Errorf("invalid CACHE_MAX_MEMORY_BYTES %q: %w", val, err)
		}
		cfg.Cache.MaxMemoryBytes = n
	}
	if val, ok := lookup("CACHE_MAX_BODY_BYTES"); ok && val != "" {
		n, err := strconv.ParseInt(val, 10, 64)
		if err != nil {
			return cfg, fmt.Errorf("invalid CACHE_MAX_BODY_BYTES %q: %w", val, err)
		}
		cfg.Cache.MaxBodyBytes = n
	}
	if val, ok := lookup("CACHE_LOOKUP_TIMEOUT_MS"); ok && val != "" {
		ms, err := strconv.Atoi(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid CACHE_LOOKUP_TIMEOUT_MS %q: %w", val, err)
		}
		cfg.Cache.LookupTimeout = time.Duration(ms) * time.Millisecond
	}

	// MongoDB / Analytics
	if val, ok := lookup("MONGO_URI"); ok {
		cfg.Mongo.URI = strings.TrimSpace(val)
	}
	if val, ok := lookup("ANALYTICS_RETENTION_DAYS"); ok && val != "" {
		d, err := strconv.Atoi(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid ANALYTICS_RETENTION_DAYS %q: %w", val, err)
		}
		cfg.Mongo.RetentionDays = d
	}
	if val, ok := lookup("ANALYTICS_AGGREGATES_RETENTION_DAYS"); ok && val != "" {
		d, err := strconv.Atoi(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid ANALYTICS_AGGREGATES_RETENTION_DAYS %q: %w", val, err)
		}
		cfg.Mongo.AggregatesDays = d
	}
	if val, ok := lookup("ANALYTICS_QUEUE_SIZE"); ok && val != "" {
		n, err := strconv.Atoi(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid ANALYTICS_QUEUE_SIZE %q: %w", val, err)
		}
		cfg.Mongo.QueueSize = n
	}
	if val, ok := lookup("ANALYTICS_BATCH_SIZE"); ok && val != "" {
		n, err := strconv.Atoi(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid ANALYTICS_BATCH_SIZE %q: %w", val, err)
		}
		cfg.Mongo.BatchSize = n
	}
	if val, ok := lookup("ANALYTICS_FLUSH_INTERVAL_MS"); ok && val != "" {
		ms, err := strconv.Atoi(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid ANALYTICS_FLUSH_INTERVAL_MS %q: %w", val, err)
		}
		cfg.Mongo.FlushInterval = time.Duration(ms) * time.Millisecond
	}
	if val, ok := lookup("ANALYTICS_SHUTDOWN_TIMEOUT_MS"); ok && val != "" {
		ms, err := strconv.Atoi(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid ANALYTICS_SHUTDOWN_TIMEOUT_MS %q: %w", val, err)
		}
		cfg.Mongo.ShutdownTimeout = time.Duration(ms) * time.Millisecond
	}

	// Proxy Retry
	if val, ok := lookup("PROXY_RETRY_ENABLED"); ok && val != "" {
		b, err := strconv.ParseBool(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid PROXY_RETRY_ENABLED %q: %w", val, err)
		}
		cfg.Proxy.RetryEnabled = b
	}
	if val, ok := lookup("PROXY_MAX_RETRIES"); ok && val != "" {
		n, err := strconv.Atoi(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid PROXY_MAX_RETRIES %q: %w", val, err)
		}
		cfg.Proxy.MaxRetries = n
	}
	if val, ok := lookup("PROXY_RETRY_BASE_DELAY_MS"); ok && val != "" {
		ms, err := strconv.Atoi(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid PROXY_RETRY_BASE_DELAY_MS %q: %w", val, err)
		}
		cfg.Proxy.RetryBaseDelay = time.Duration(ms) * time.Millisecond
	}
	if val, ok := lookup("PROXY_RETRY_MAX_DELAY_MS"); ok && val != "" {
		ms, err := strconv.Atoi(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid PROXY_RETRY_MAX_DELAY_MS %q: %w", val, err)
		}
		cfg.Proxy.RetryMaxDelay = time.Duration(ms) * time.Millisecond
	}
	if val, ok := lookup("PROXY_RETRY_METHODS"); ok && val != "" {
		raw := strings.Split(val, ",")
		var methods []string
		for _, m := range raw {
			trimmed := strings.ToUpper(strings.TrimSpace(m))
			if trimmed != "" {
				methods = append(methods, trimmed)
			}
		}
		cfg.Proxy.RetryMethods = methods
	}

	// CORS
	if val, ok := lookup("CORS_ENABLED"); ok && val != "" {
		b, err := strconv.ParseBool(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid CORS_ENABLED %q: %w", val, err)
		}
		cfg.CORS.Enabled = b
	}
	if val, ok := lookup("CORS_ORIGIN"); ok {
		if strings.TrimSpace(val) == "" {
			cfg.CORS.AllowedOrigins = nil
		} else {
			raw := strings.Split(val, ",")
			var origins []string
			for _, o := range raw {
				trimmed := strings.TrimSpace(o)
				if trimmed != "" {
					origins = append(origins, trimmed)
				}
			}
			cfg.CORS.AllowedOrigins = origins
		}
	}
	if val, ok := lookup("CORS_ALLOWED_METHODS"); ok && val != "" {
		raw := strings.Split(val, ",")
		var methods []string
		for _, m := range raw {
			trimmed := strings.ToUpper(strings.TrimSpace(m))
			if trimmed != "" {
				methods = append(methods, trimmed)
			}
		}
		cfg.CORS.AllowedMethods = methods
	}
	if val, ok := lookup("CORS_ALLOWED_HEADERS"); ok && val != "" {
		raw := strings.Split(val, ",")
		var headers []string
		for _, h := range raw {
			trimmed := strings.TrimSpace(h)
			if trimmed != "" {
				headers = append(headers, trimmed)
			}
		}
		cfg.CORS.AllowedHeaders = headers
	}
	if val, ok := lookup("CORS_EXPOSED_HEADERS"); ok && val != "" {
		raw := strings.Split(val, ",")
		var headers []string
		for _, h := range raw {
			trimmed := strings.TrimSpace(h)
			if trimmed != "" {
				headers = append(headers, trimmed)
			}
		}
		cfg.CORS.ExposedHeaders = headers
	}
	if val, ok := lookup("CORS_ALLOW_CREDENTIALS"); ok && val != "" {
		b, err := strconv.ParseBool(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid CORS_ALLOW_CREDENTIALS %q: %w", val, err)
		}
		cfg.CORS.AllowCredentials = b
	}
	if val, ok := lookup("CORS_MAX_AGE"); ok && val != "" {
		n, err := strconv.Atoi(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid CORS_MAX_AGE %q: %w", val, err)
		}
		cfg.CORS.MaxAge = n
	}

	// Security Headers
	if val, ok := lookup("SECURITY_HEADERS_ENABLED"); ok && val != "" {
		b, err := strconv.ParseBool(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid SECURITY_HEADERS_ENABLED %q: %w", val, err)
		}
		cfg.SecurityHeaders.Enabled = b
	}
	if val, ok := lookup("SECURITY_HEADERS_CSP"); ok {
		cfg.SecurityHeaders.ContentSecurityPolicy = strings.TrimSpace(val)
	}
	if val, ok := lookup("SECURITY_HEADERS_FRAME_OPTIONS"); ok {
		cfg.SecurityHeaders.FrameOptions = strings.TrimSpace(val)
	}
	if val, ok := lookup("SECURITY_HEADERS_REFERRER_POLICY"); ok {
		cfg.SecurityHeaders.ReferrerPolicy = strings.TrimSpace(val)
	}
	if val, ok := lookup("SECURITY_HEADERS_PERMISSIONS_POLICY"); ok {
		cfg.SecurityHeaders.PermissionsPolicy = strings.TrimSpace(val)
	}
	if val, ok := lookup("SECURITY_HEADERS_HSTS_ENABLED"); ok && val != "" {
		b, err := strconv.ParseBool(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid SECURITY_HEADERS_HSTS_ENABLED %q: %w", val, err)
		}
		cfg.SecurityHeaders.HSTSEnabled = b
	}
	if val, ok := lookup("SECURITY_HEADERS_HSTS_MAX_AGE"); ok && val != "" {
		n, err := strconv.Atoi(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid SECURITY_HEADERS_HSTS_MAX_AGE %q: %w", val, err)
		}
		cfg.SecurityHeaders.HSTSMaxAge = n
	}

	// Idempotency
	if val, ok := lookup("IDEMPOTENCY_ENABLED"); ok && val != "" {
		b, err := strconv.ParseBool(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid IDEMPOTENCY_ENABLED %q: %w", val, err)
		}
		cfg.Idempotency.Enabled = b
	}
	if val, ok := lookup("IDEMPOTENCY_HEADER"); ok && strings.TrimSpace(val) != "" {
		cfg.Idempotency.HeaderName = strings.TrimSpace(val)
	}
	if val, ok := lookup("IDEMPOTENCY_TTL_SECONDS"); ok && val != "" {
		sec, err := strconv.Atoi(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid IDEMPOTENCY_TTL_SECONDS %q: %w", val, err)
		}
		cfg.Idempotency.TTL = time.Duration(sec) * time.Second
	}
	if val, ok := lookup("IDEMPOTENCY_LEASE_MS"); ok && val != "" {
		ms, err := strconv.Atoi(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid IDEMPOTENCY_LEASE_MS %q: %w", val, err)
		}
		cfg.Idempotency.LeaseDuration = time.Duration(ms) * time.Millisecond
	}
	if val, ok := lookup("IDEMPOTENCY_MAX_KEY_LENGTH"); ok && val != "" {
		n, err := strconv.Atoi(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid IDEMPOTENCY_MAX_KEY_LENGTH %q: %w", val, err)
		}
		cfg.Idempotency.MaxKeyLength = n
	}
	if val, ok := lookup("IDEMPOTENCY_MAX_RESPONSE_BYTES"); ok && val != "" {
		n, err := strconv.ParseInt(val, 10, 64)
		if err != nil {
			return cfg, fmt.Errorf("invalid IDEMPOTENCY_MAX_RESPONSE_BYTES %q: %w", val, err)
		}
		cfg.Idempotency.MaxResponseBytes = n
	}
	if val, ok := lookup("IDEMPOTENCY_MAX_REQUEST_BYTES"); ok && val != "" {
		n, err := strconv.ParseInt(val, 10, 64)
		if err != nil {
			return cfg, fmt.Errorf("invalid IDEMPOTENCY_MAX_REQUEST_BYTES %q: %w", val, err)
		}
		cfg.Idempotency.MaxRequestBytes = n
	}
	if val, ok := lookup("IDEMPOTENCY_IN_PROGRESS_WAIT_MS"); ok && val != "" {
		ms, err := strconv.Atoi(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid IDEMPOTENCY_IN_PROGRESS_WAIT_MS %q: %w", val, err)
		}
		cfg.Idempotency.InProgressWait = time.Duration(ms) * time.Millisecond
	}
	if val, ok := lookup("IDEMPOTENCY_RETRY_ENABLED"); ok && val != "" {
		b, err := strconv.ParseBool(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid IDEMPOTENCY_RETRY_ENABLED %q: %w", val, err)
		}
		cfg.Idempotency.RetryEnabled = b
	}
	if val, ok := lookup("IDEMPOTENCY_FAIL_CLOSED"); ok && val != "" {
		b, err := strconv.ParseBool(val)
		if err != nil {
			return cfg, fmt.Errorf("invalid IDEMPOTENCY_FAIL_CLOSED %q: %w", val, err)
		}
		cfg.Idempotency.FailClosed = b
	}
	if val, ok := lookup("IDEMPOTENCY_KEY_PREFIX"); ok && strings.TrimSpace(val) != "" {
		cfg.Idempotency.KeyPrefix = strings.TrimSpace(val)
	}
	if val, ok := lookup("IDEMPOTENCY_SUPPORTED_ROUTES"); ok && strings.TrimSpace(val) != "" {
		for _, r := range strings.Split(val, ",") {
			if tr := strings.TrimSpace(r); tr != "" {
				cfg.Idempotency.SupportedRoutes = append(cfg.Idempotency.SupportedRoutes, tr)
			}
		}
	}
	if val, ok := lookup("IDEMPOTENCY_SUPPORTED_BACKENDS"); ok && strings.TrimSpace(val) != "" {
		for _, b := range strings.Split(val, ",") {
			if tr := strings.TrimSpace(b); tr != "" {
				cfg.Idempotency.SupportedBackendIDs = append(cfg.Idempotency.SupportedBackendIDs, tr)
			}
		}
	}
	if val, ok := lookup("IDEMPOTENCY_UNAUTH_SCOPE"); ok && strings.TrimSpace(val) != "" {
		cfg.Idempotency.UnauthScopeMode = strings.ToLower(strings.TrimSpace(val))
	}

	if err := cfg.Validate(); err != nil {
		return cfg, err
	}

	return cfg, nil
}

// Validate validates the configuration.
func (c *Config) Validate() error {
	var errs []string

	// Port validations
	if c.Server.Port <= 0 || c.Server.Port > 65535 {
		errs = append(errs, fmt.Sprintf("server port %d out of range (1-65535)", c.Server.Port))
	}
	if c.TLS.Enabled && (c.TLS.Port <= 0 || c.TLS.Port > 65535) {
		errs = append(errs, fmt.Sprintf("TLS port %d out of range (1-65535)", c.TLS.Port))
	}
	if c.TLS.Enabled && c.TLS.Port == c.Server.Port {
		errs = append(errs, fmt.Sprintf("TLS port (%d) cannot be identical to HTTP server port", c.TLS.Port))
	}

	// TLS Path validations
	if c.TLS.Enabled {
		if strings.TrimSpace(c.TLS.KeyPath) == "" {
			errs = append(errs, "TLS key path cannot be empty when TLS is enabled")
		}
		if strings.TrimSpace(c.TLS.CertPath) == "" {
			errs = append(errs, "TLS cert path cannot be empty when TLS is enabled")
		}
	}

	// Environment validation
	switch c.Server.Env {
	case EnvDevelopment, EnvProduction, "test":
		// valid
	default:
		errs = append(errs, fmt.Sprintf("invalid environment %q (allowed: development, production, test)", c.Server.Env))
	}

	// Log Level validation
	switch c.Logging.Level {
	case "debug", "info", "warn", "error":
		// valid
	default:
		errs = append(errs, fmt.Sprintf("invalid log level %q (allowed: debug, info, warn, error)", c.Logging.Level))
	}

	// Log Format validation
	switch c.Logging.Format {
	case LogFormatJSON, LogFormatText:
		// valid
	default:
		errs = append(errs, fmt.Sprintf("invalid log format %q (allowed: json, text, simple)", c.Logging.Format))
	}

	// Backend URLs validation
	if len(c.Backends) == 0 {
		errs = append(errs, "at least one backend URL must be configured")
	}
	for i, b := range c.Backends {
		u, err := url.Parse(b)
		if err != nil || u.Scheme == "" || u.Host == "" {
			errs = append(errs, fmt.Sprintf("invalid backend URL at index %d: %q (must include scheme and host)", i, b))
		} else if u.Scheme != "http" && u.Scheme != "https" {
			errs = append(errs, fmt.Sprintf("unsupported scheme for backend %q (only http and https allowed)", b))
		}
	}

	// Health check validation
	if c.Health.Interval <= 0 {
		errs = append(errs, fmt.Sprintf("health check interval must be positive: %v", c.Health.Interval))
	}
	if c.Health.Timeout <= 0 {
		errs = append(errs, fmt.Sprintf("health check timeout must be positive: %v", c.Health.Timeout))
	}
	if c.Health.Timeout >= c.Health.Interval {
		errs = append(errs, fmt.Sprintf("health check timeout (%v) must be strictly less than check interval (%v)", c.Health.Timeout, c.Health.Interval))
	}
	if !strings.HasPrefix(c.Health.Path, "/") {
		errs = append(errs, fmt.Sprintf("health check path must start with '/': %q", c.Health.Path))
	}
	if c.Health.UnhealthyThreshold <= 0 {
		errs = append(errs, "unhealthy threshold must be greater than 0")
	}
	if c.Health.HealthyThreshold <= 0 {
		errs = append(errs, "healthy threshold must be greater than 0")
	}

	// Security validations
	if c.Security.AuditBufferSize <= 0 {
		errs = append(errs, "security audit buffer size must be greater than 0")
	}
	if c.Security.WAFMaxBodyBytes <= 0 {
		errs = append(errs, "WAF max body bytes must be greater than 0")
	}

	// Rate limit validations
	if c.Security.RateLimit.Enabled {
		if c.Security.RateLimit.Window <= 0 {
			errs = append(errs, "rate limit window must be positive")
		}
		if c.Security.RateLimit.MaxRequests <= 0 {
			errs = append(errs, "rate limit max requests must be greater than 0")
		}
		if c.Security.RateLimit.FallbackMemoryMaxIPs <= 0 {
			errs = append(errs, "rate limit fallback memory max IPs must be greater than 0")
		}
	}

	// Anomaly detection validations
	if c.Security.Anomaly.Enabled {
		if c.Security.Anomaly.ZThreshold <= 0 {
			errs = append(errs, "anomaly z-threshold must be positive")
		}
		if c.Security.Anomaly.Alpha <= 0 || c.Security.Anomaly.Alpha >= 1 {
			errs = append(errs, "anomaly alpha smoothing factor must be strictly between 0 and 1")
		}
		if c.Security.Anomaly.WindowDuration <= 0 {
			errs = append(errs, "anomaly window duration must be positive")
		}
		if c.Security.Anomaly.EvalInterval <= 0 {
			errs = append(errs, "anomaly evaluation interval must be positive")
		}
		if c.Security.Anomaly.PenaltyMaxRequests <= 0 {
			errs = append(errs, "anomaly penalty max requests must be greater than 0")
		}
		if c.Security.Anomaly.PenaltyWindow <= 0 {
			errs = append(errs, "anomaly penalty window duration must be positive")
		}
		if c.Security.Anomaly.MaxTrackedIPs <= 0 {
			errs = append(errs, "anomaly max tracked IPs must be greater than 0")
		}
	}

	// Redis validations
	if c.Redis.Host != "offline" && c.Redis.Host != "" {
		if c.Redis.Port <= 0 || c.Redis.Port > 65535 {
			errs = append(errs, fmt.Sprintf("redis port %d out of range (1-65535)", c.Redis.Port))
		}
	}

	// Cache validations
	if c.Cache.Enabled {
		if c.Cache.TTL <= 0 {
			errs = append(errs, "cache TTL must be positive")
		}
		if c.Cache.MaxEntries <= 0 {
			errs = append(errs, "cache max entries must be greater than 0")
		}
		if c.Cache.MaxMemoryBytes <= 0 {
			errs = append(errs, "cache max memory bytes must be greater than 0")
		}
		if c.Cache.MaxBodyBytes <= 0 {
			errs = append(errs, "cache max body bytes must be greater than 0")
		}
		if c.Cache.LookupTimeout <= 0 {
			errs = append(errs, "cache lookup timeout must be positive")
		}
	}

	// Mongo / Analytics validations
	if c.Mongo.RetentionDays <= 0 {
		errs = append(errs, "analytics retention days must be greater than 0")
	}
	if c.Mongo.AggregatesDays <= 0 {
		errs = append(errs, "analytics aggregates retention days must be greater than 0")
	}
	if c.Mongo.QueueSize <= 0 {
		errs = append(errs, "analytics queue size must be greater than 0")
	}
	if c.Mongo.BatchSize <= 0 {
		errs = append(errs, "analytics batch size must be greater than 0")
	}
	if c.Mongo.FlushInterval <= 0 {
		errs = append(errs, "analytics flush interval must be positive")
	}
	if c.Mongo.ShutdownTimeout <= 0 {
		errs = append(errs, "analytics shutdown timeout must be positive")
	}

	knownInsecureSecrets := map[string]struct{}{
		"sentinel-adc-dev-secret-change-in-production": {},
		"sentinel-adc-secret-change-in-production":     {},
		"sentinel-stage6-e2e-secret-key-32bytes!!":     {},
		"secret":   {},
		"changeme": {},
		"admin":    {},
	}

	if c.Server.Env == EnvProduction {
		trimmedSecret := strings.TrimSpace(c.Security.JWTSecret)
		if trimmedSecret == "" {
			errs = append(errs, "JWT_SECRET must be explicitly configured in production")
		} else if len(trimmedSecret) < 32 {
			errs = append(errs, fmt.Sprintf("JWT_SECRET is too weak (length %d, minimum 32 characters required in production)", len(trimmedSecret)))
		} else if _, insecure := knownInsecureSecrets[strings.ToLower(trimmedSecret)]; insecure {
			errs = append(errs, "JWT_SECRET cannot use a known default or development secret in production")
		}

		if c.Security.AdminUsername == "admin" && c.Security.AdminPassword == "sentinel" {
			errs = append(errs, "default credentials 'admin / sentinel' are forbidden in production; custom ADMIN_USERNAME and ADMIN_PASSWORD must be configured")
		}
	} else if c.Security.JWTSecret == "" {
		// Explicit safe fallback only in development/test
		c.Security.JWTSecret = "sentinel-adc-dev-secret-change-in-production"
	}

	if c.Proxy.MaxRetries < 0 {
		errs = append(errs, fmt.Sprintf("PROXY_MAX_RETRIES (%d) must be >= 0", c.Proxy.MaxRetries))
	}
	if c.Proxy.RetryEnabled {
		if c.Proxy.RetryBaseDelay <= 0 {
			errs = append(errs, "PROXY_RETRY_BASE_DELAY_MS must be > 0 when retries are enabled")
		}
		if c.Proxy.RetryMaxDelay < c.Proxy.RetryBaseDelay {
			errs = append(errs, "PROXY_RETRY_MAX_DELAY_MS must be >= PROXY_RETRY_BASE_DELAY_MS")
		}
	}

	if c.CORS.MaxAge < 0 {
		errs = append(errs, fmt.Sprintf("CORS_MAX_AGE (%d) must be >= 0", c.CORS.MaxAge))
	}
	if c.CORS.Enabled && c.CORS.AllowCredentials {
		for _, o := range c.CORS.AllowedOrigins {
			if strings.TrimSpace(o) == "*" {
				errs = append(errs, "CORS_ALLOW_CREDENTIALS cannot be true when CORS_ORIGIN includes wildcard '*'")
				break
			}
		}
	}

	if c.SecurityHeaders.HSTSMaxAge < 0 {
		errs = append(errs, fmt.Sprintf("SECURITY_HEADERS_HSTS_MAX_AGE (%d) must be >= 0", c.SecurityHeaders.HSTSMaxAge))
	}

	if c.Idempotency.Enabled {
		if strings.TrimSpace(c.Idempotency.HeaderName) == "" {
			errs = append(errs, "IDEMPOTENCY_HEADER cannot be empty")
		}
		if c.Idempotency.TTL <= 0 {
			errs = append(errs, "IDEMPOTENCY_TTL_SECONDS must be > 0")
		}
		if c.Idempotency.LeaseDuration <= 0 {
			errs = append(errs, "IDEMPOTENCY_LEASE_MS must be > 0")
		}
		if c.Idempotency.MaxKeyLength <= 0 {
			errs = append(errs, "IDEMPOTENCY_MAX_KEY_LENGTH must be > 0")
		}
		if c.Idempotency.MaxResponseBytes <= 0 {
			errs = append(errs, "IDEMPOTENCY_MAX_RESPONSE_BYTES must be > 0")
		}
		if c.Idempotency.MaxRequestBytes <= 0 {
			errs = append(errs, "IDEMPOTENCY_MAX_REQUEST_BYTES must be > 0")
		}
		if c.Idempotency.InProgressWait < 0 {
			errs = append(errs, "IDEMPOTENCY_IN_PROGRESS_WAIT_MS must be >= 0")
		}
		switch c.Idempotency.UnauthScopeMode {
		case "client-ip", "global":
		default:
			errs = append(errs, fmt.Sprintf("invalid IDEMPOTENCY_UNAUTH_SCOPE %q (allowed: client-ip, global)", c.Idempotency.UnauthScopeMode))
		}
	}

	if len(errs) > 0 {
		return errors.New("configuration validation failed: " + strings.Join(errs, "; "))
	}

	return nil
}

// IsDev returns whether current environment is development.
func (c *Config) IsDev() bool {
	return c.Server.Env == EnvDevelopment
}

// IsProd returns whether current environment is production.
func (c *Config) IsProd() bool {
	return c.Server.Env == EnvProduction
}

package security

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/observability"
)

// Standard security event types matching Node.js SentinelADC.
const (
	EventIPBlocked       = "ip-blocked"
	EventHeaderInvalid   = "header-invalid"
	EventScannerDetected = "scanner-detected"
	EventWAFBlock        = "waf-block"
	EventUnauthorizedJWT = "unauthorized-jwt"
	EventForbiddenJWT    = "forbidden-jwt"
	EventRateLimit       = "rate-limit"
	EventAnomalyDetected = "statistical-anomaly"
)

// SecurityEvent represents a structured, redacted security incident.
type SecurityEvent struct {
	ID        string         `json:"id"`
	Type      string         `json:"type"`
	Severity  string         `json:"severity"`
	IP        string         `json:"ip"`
	Path      string         `json:"path"`
	Method    string         `json:"method"`
	UserAgent string         `json:"userAgent"`
	Details   map[string]any `json:"details"`
	Timestamp string         `json:"timestamp"`
}

// AuditLogger manages a bounded, concurrency-safe ring buffer of recent security events
// and emits structured logs via slog.
type AuditLogger struct {
	mu     sync.RWMutex
	events []SecurityEvent
	limit  int
	logger *slog.Logger
}

// NewAuditLogger initializes a new AuditLogger with the given capacity limit.
func NewAuditLogger(limit int, logger *slog.Logger) *AuditLogger {
	if limit <= 0 {
		limit = 100
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &AuditLogger{
		events: make([]SecurityEvent, 0, limit),
		limit:  limit,
		logger: logger,
	}
}

// generateEventID generates a unique identifier matching Node.js `<timestamp_ms>-<rand9>` format.
func generateEventID() string {
	var b [5]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%d-%x", time.Now().UnixMilli(), time.Now().UnixNano()%1000000000)
	}
	return fmt.Sprintf("%d-%s", time.Now().UnixMilli(), hex.EncodeToString(b[:])[:9])
}

// sensitiveKeys identifies field names that must never be recorded in audit details.
var sensitiveKeys = map[string]struct{}{
	"password":      {},
	"passwd":        {},
	"secret":        {},
	"token":         {},
	"authorization": {},
	"jwt":           {},
	"cookie":        {},
	"set-cookie":    {},
	"api_key":       {},
	"apikey":        {},
}

// sanitizeDetails creates a deep copy of details with all sensitive fields redacted.
func sanitizeDetails(details map[string]any) map[string]any {
	if details == nil {
		return make(map[string]any)
	}
	sanitized := make(map[string]any, len(details))
	for k, v := range details {
		lowerKey := strings.ToLower(k)
		if isSensitiveKey(lowerKey) {
			sanitized[k] = "[REDACTED]"
			continue
		}

		switch val := v.(type) {
		case map[string]any:
			sanitized[k] = sanitizeDetails(val)
		case string:
			if isSensitiveContent(val) {
				sanitized[k] = "[REDACTED]"
			} else {
				sanitized[k] = val
			}
		default:
			sanitized[k] = val
		}
	}
	return sanitized
}

func isSensitiveKey(k string) bool {
	if _, found := sensitiveKeys[k]; found {
		return true
	}
	for sk := range sensitiveKeys {
		if strings.Contains(k, sk) {
			return true
		}
	}
	return false
}

func isSensitiveContent(s string) bool {
	// Redact bearer tokens if embedded in a string
	if strings.HasPrefix(strings.ToLower(s), "bearer ") {
		return true
	}
	return false
}

// LogEvent records a security event into the sliding history and emits a structured slog entry.
func (a *AuditLogger) LogEvent(eventType string, r *http.Request, details map[string]any) SecurityEvent {
	clientIP := "0.0.0.0"
	path := ""
	method := "UNKNOWN"
	userAgent := "unknown"

	if r != nil {
		clientIP = observability.ClientIP(r)
		path = r.URL.Path
		if r.URL.RawQuery != "" {
			path += "?" + r.URL.RawQuery
		}
		method = r.Method
		if ua := r.Header.Get("User-Agent"); ua != "" {
			userAgent = ua
		}
	} else if details != nil {
		if ip, ok := details["ip"].(string); ok && ip != "" {
			clientIP = ip
		}
		if p, ok := details["path"].(string); ok && p != "" {
			path = p
		}
		method = "SYSTEM"
		userAgent = "sentinel-internal"
	}

	sanitizedDetails := sanitizeDetails(details)

	event := SecurityEvent{
		ID:        generateEventID(),
		Type:      eventType,
		Severity:  "warn",
		IP:        clientIP,
		Path:      path,
		Method:    method,
		UserAgent: userAgent,
		Details:   sanitizedDetails,
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
	}

	// 1. Thread-safe insertion into sliding-window buffer (most recent first)
	a.mu.Lock()
	if len(a.events) >= a.limit {
		// Evict oldest (last element)
		a.events = a.events[:len(a.events)-1]
	}
	a.events = append([]SecurityEvent{event}, a.events...)
	a.mu.Unlock()

	// 2. Structured log output (never panic if logging fails)
	msg := fmt.Sprintf("Security Event: [%s] from IP: %s on %s %s",
		strings.ToUpper(eventType), clientIP, method, path)

	ctx := contextOrBackground(r)
	a.logger.WarnContext(ctx, msg,
		slog.String("module", "security"),
		slog.String("service", "sentinel-adc"),
		slog.Any("securityEvent", event),
	)

	return event
}

// LogManualEvent records a security event directly when an http.Request object is not available
// (e.g. background anomaly detection or internal system events).
func (a *AuditLogger) LogManualEvent(eventType string, ip string, path string, details map[string]any) SecurityEvent {
	if ip == "" {
		ip = "SYSTEM"
	}
	if path == "" {
		path = "N/A"
	}
	sanitizedDetails := sanitizeDetails(details)

	event := SecurityEvent{
		ID:        generateEventID(),
		Type:      eventType,
		Severity:  "warn",
		IP:        ip,
		Path:      path,
		Method:    "SYSTEM",
		UserAgent: "sentinel-internal",
		Details:   sanitizedDetails,
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
	}

	a.mu.Lock()
	if len(a.events) >= a.limit {
		a.events = a.events[:len(a.events)-1]
	}
	a.events = append([]SecurityEvent{event}, a.events...)
	a.mu.Unlock()

	msg := fmt.Sprintf("Security Event: [%s] from IP: %s on %s %s",
		strings.ToUpper(eventType), ip, event.Method, path)

	a.logger.Warn(msg,
		slog.String("module", "security"),
		slog.String("service", "sentinel-adc"),
		slog.Any("securityEvent", event),
	)

	return event
}

func contextOrBackground(r *http.Request) context.Context {
	if r != nil && r.Context() != nil {
		return r.Context()
	}
	return context.Background()
}

// GetEvents returns a snapshot copy of current events in reverse chronological order (newest first).
func (a *AuditLogger) GetEvents() []SecurityEvent {
	a.mu.RLock()
	defer a.mu.RUnlock()

	result := make([]SecurityEvent, len(a.events))
	copy(result, a.events)
	return result
}

// Clear clears all events from the buffer.
func (a *AuditLogger) Clear() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = make([]SecurityEvent, 0, a.limit)
	a.logger.Info("Security event log cleared.", slog.String("module", "security"))
}

// Stats returns an aggregate breakdown of recorded event counts by type.
func (a *AuditLogger) Stats() map[string]int {
	a.mu.RLock()
	defer a.mu.RUnlock()

	stats := make(map[string]int)
	for _, e := range a.events {
		stats[e.Type]++
	}
	stats["total"] = len(a.events)
	return stats
}

package security

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

func TestAuditLogger_CapacityAndEviction(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	audit := NewAuditLogger(3, logger)

	for i := 1; i <= 5; i++ {
		req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/test/%d", i), nil)
		audit.LogEvent(EventIPBlocked, req, map[string]any{"index": i})
	}

	events := audit.GetEvents()
	if len(events) != 3 {
		t.Fatalf("expected 3 events after eviction, got %d", len(events))
	}

	// Verify reverse-chronological order (5, 4, 3)
	if events[0].Path != "/test/5" {
		t.Errorf("expected newest event to be /test/5, got %s", events[0].Path)
	}
	if events[1].Path != "/test/4" {
		t.Errorf("expected middle event to be /test/4, got %s", events[1].Path)
	}
	if events[2].Path != "/test/3" {
		t.Errorf("expected oldest retained event to be /test/3, got %s", events[2].Path)
	}
}

func TestAuditLogger_Redaction(t *testing.T) {
	audit := NewAuditLogger(10, nil)
	req := httptest.NewRequest(http.MethodPost, "/api/login", nil)
	req.Header.Set("Authorization", "Bearer sensitive-secret-token")

	details := map[string]any{
		"username": "admin",
		"password": "supersecretpassword",
		"token":    "eyJh.secret.token",
		"nested": map[string]any{
			"api_key": "raw-key-12345",
			"safe":    "visible-value",
		},
		"headerValue": "Bearer token123",
	}

	audit.LogEvent(EventUnauthorizedJWT, req, details)
	events := audit.GetEvents()
	if len(events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(events))
	}

	evt := events[0]
	if evt.Details["password"] != "[REDACTED]" {
		t.Errorf("expected password to be redacted, got %v", evt.Details["password"])
	}
	if evt.Details["token"] != "[REDACTED]" {
		t.Errorf("expected token to be redacted, got %v", evt.Details["token"])
	}
	if evt.Details["headerValue"] != "[REDACTED]" {
		t.Errorf("expected headerValue to be redacted, got %v", evt.Details["headerValue"])
	}

	nested, ok := evt.Details["nested"].(map[string]any)
	if !ok {
		t.Fatalf("expected nested map, got %T", evt.Details["nested"])
	}
	if nested["api_key"] != "[REDACTED]" {
		t.Errorf("expected nested api_key to be redacted, got %v", nested["api_key"])
	}
	if nested["safe"] != "visible-value" {
		t.Errorf("expected safe value preserved, got %v", nested["safe"])
	}
}

func TestAuditLogger_ConcurrentWritesAndReads(t *testing.T) {
	audit := NewAuditLogger(50, nil)
	var wg sync.WaitGroup

	numWriters := 20
	iterations := 50

	for w := 0; w < numWriters; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/worker/%d/%d", workerID, i), nil)
				audit.LogEvent(EventWAFBlock, req, map[string]any{"iter": i})
			}
		}(w)
	}

	numReaders := 10
	for r := 0; r < numReaders; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				evts := audit.GetEvents()
				if len(evts) > 50 {
					t.Errorf("events length %d exceeded capacity 50", len(evts))
				}
				_ = audit.Stats()
			}
		}()
	}

	wg.Wait()

	events := audit.GetEvents()
	if len(events) != 50 {
		t.Fatalf("expected 50 events capped at capacity, got %d", len(events))
	}
	stats := audit.Stats()
	if stats["total"] != 50 {
		t.Errorf("expected stats total 50, got %d", stats["total"])
	}
}

func TestAuditLogger_Clear(t *testing.T) {
	audit := NewAuditLogger(10, nil)
	audit.LogEvent(EventScannerDetected, nil, map[string]any{"scanner": "nikto"})
	if len(audit.GetEvents()) != 1 {
		t.Fatalf("expected 1 event, got %d", len(audit.GetEvents()))
	}

	audit.Clear()
	if len(audit.GetEvents()) != 0 {
		t.Fatalf("expected 0 events after clear, got %d", len(audit.GetEvents()))
	}
}

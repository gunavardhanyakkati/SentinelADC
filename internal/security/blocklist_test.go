package security

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/observability"
)

func TestIPBlocklist_IPv4AndIPv6Exact(t *testing.T) {
	bl := NewIPBlocklist(nil)

	if err := bl.Block("192.168.1.100", "malicious scraper", 0); err != nil {
		t.Fatalf("failed to block ipv4: %v", err)
	}
	if err := bl.Block("2001:db8::1", "bad actor", 0); err != nil {
		t.Fatalf("failed to block ipv6: %v", err)
	}

	if !bl.IsBlocked("192.168.1.100") {
		t.Errorf("expected 192.168.1.100 to be blocked")
	}
	if bl.IsBlocked("192.168.1.101") {
		t.Errorf("192.168.1.101 should not be blocked")
	}
	if !bl.IsBlocked("2001:db8::1") {
		t.Errorf("expected 2001:db8::1 to be blocked")
	}
	if bl.IsBlocked("2001:db8::2") {
		t.Errorf("2001:db8::2 should not be blocked")
	}

	// Unblock
	if !bl.Unblock("192.168.1.100") {
		t.Errorf("expected unblock to return true")
	}
	if bl.IsBlocked("192.168.1.100") {
		t.Errorf("192.168.1.100 should now be unblocked")
	}
}

func TestIPBlocklist_IPv4MappedIPv6Normalization(t *testing.T) {
	bl := NewIPBlocklist(nil)

	// Block standard IPv4
	if err := bl.Block("10.50.1.20", "test", 0); err != nil {
		t.Fatalf("block failed: %v", err)
	}

	// Probe with IPv4-mapped IPv6
	if !bl.IsBlocked("::ffff:10.50.1.20") {
		t.Errorf("expected ::ffff:10.50.1.20 to be recognized as blocked 10.50.1.20")
	}

	// Block via IPv4-mapped IPv6, probe via plain IPv4
	if err := bl.Block("::ffff:172.16.0.5", "test mapped", 0); err != nil {
		t.Fatalf("block failed: %v", err)
	}
	if !bl.IsBlocked("172.16.0.5") {
		t.Errorf("expected 172.16.0.5 to be blocked via normalized mapped address")
	}
}

func TestIPBlocklist_CIDRMatching(t *testing.T) {
	bl := NewIPBlocklist(nil)

	if err := bl.Block("192.168.10.0/24", "subnet ban", 0); err != nil {
		t.Fatalf("failed to block CIDR: %v", err)
	}
	if err := bl.Block("2001:db8:abcd::/48", "ipv6 subnet ban", 0); err != nil {
		t.Fatalf("failed to block IPv6 CIDR: %v", err)
	}

	// Inside CIDR
	if !bl.IsBlocked("192.168.10.1") {
		t.Errorf("expected 192.168.10.1 to be blocked by /24")
	}
	if !bl.IsBlocked("192.168.10.254") {
		t.Errorf("expected 192.168.10.254 to be blocked by /24")
	}
	// Outside CIDR
	if bl.IsBlocked("192.168.11.1") {
		t.Errorf("192.168.11.1 should not be blocked")
	}

	// IPv6 CIDR
	if !bl.IsBlocked("2001:db8:abcd:0001::1") {
		t.Errorf("expected IPv6 inside /48 to be blocked")
	}
	if bl.IsBlocked("2001:db8:abce::1") {
		t.Errorf("IPv6 outside /48 should not be blocked")
	}

	// Unblock CIDR
	if !bl.Unblock("192.168.10.0/24") {
		t.Errorf("failed to unblock CIDR")
	}
	if bl.IsBlocked("192.168.10.1") {
		t.Errorf("192.168.10.1 should not be blocked after unblock")
	}
}

func TestIPBlocklist_ExpirationTTL(t *testing.T) {
	bl := NewIPBlocklist(nil)

	// Block with 50ms TTL
	ttl := 50 * time.Millisecond
	if err := bl.Block("10.0.0.99", "temporary ban", ttl); err != nil {
		t.Fatalf("block failed: %v", err)
	}

	if !bl.IsBlocked("10.0.0.99") {
		t.Fatalf("expected 10.0.0.99 to be blocked initially")
	}

	time.Sleep(70 * time.Millisecond)

	if bl.IsBlocked("10.0.0.99") {
		t.Errorf("expected 10.0.0.99 to be unblocked after TTL expired")
	}
}

func TestIPBlocklist_InvalidAndDuplicates(t *testing.T) {
	bl := NewIPBlocklist(nil)

	if err := bl.Block("invalid-ip", "", 0); err == nil {
		t.Errorf("expected error for invalid IP")
	}
	if err := bl.Block("192.168.1.300", "", 0); err == nil {
		t.Errorf("expected error for out of range octet")
	}
	if err := bl.Block("10.0.0.0/35", "", 0); err == nil {
		t.Errorf("expected error for invalid CIDR bits")
	}

	// Duplicate should update smoothly
	if err := bl.Block("10.0.0.1", "first reason", 0); err != nil {
		t.Fatalf("initial block failed: %v", err)
	}
	if err := bl.Block("10.0.0.1", "updated reason", 0); err != nil {
		t.Fatalf("duplicate block update failed: %v", err)
	}

	list := bl.GetBlockedList()
	if len(list) != 1 {
		t.Errorf("expected 1 entry in list after duplicate update, got %d", len(list))
	}
}

func TestIPBlocklist_Middleware(t *testing.T) {
	audit := NewAuditLogger(10, nil)
	bl := NewIPBlocklist(audit)
	_ = bl.Block("203.0.113.50", "spammer", 0)

	nextCalled := false
	handler := bl.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
		w.WriteHeader(http.StatusOK)
	}))

	// 1. Blocked request
	req := httptest.NewRequest(http.MethodGet, "/data", nil)
	req.RemoteAddr = "203.0.113.50:54321"
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if nextCalled {
		t.Errorf("next handler should not be called for blocked client")
	}
	if rec.Code != http.StatusForbidden {
		t.Errorf("expected status 403, got %d", rec.Code)
	}

	var env BlockedErrorEnvelope
	if err := json.NewDecoder(rec.Body).Decode(&env); err != nil {
		t.Fatalf("failed to decode error body: %v", err)
	}
	if env.Error.StatusCode != 403 || env.Error.IP != "203.0.113.50" {
		t.Errorf("unexpected error envelope: %+v", env)
	}

	// Check audit log
	events := audit.GetEvents()
	if len(events) != 1 || events[0].Type != EventIPBlocked {
		t.Errorf("expected 1 ip-blocked audit event, got %+v", events)
	}

	// 2. Allowed request
	nextCalled = false
	reqOK := httptest.NewRequest(http.MethodGet, "/data", nil)
	reqOK.RemoteAddr = "198.51.100.22:12345"
	recOK := httptest.NewRecorder()

	handler.ServeHTTP(recOK, reqOK)
	if !nextCalled {
		t.Errorf("next handler should have been called for allowed IP")
	}
	if recOK.Code != http.StatusOK {
		t.Errorf("expected status 200, got %d", recOK.Code)
	}
}

func TestIPBlocklist_SpoofedXFFUntrustedPeer(t *testing.T) {
	audit := NewAuditLogger(10, nil)
	bl := NewIPBlocklist(audit)
	_ = bl.Block("198.51.100.88", "abusive client", 0)

	// Untrusted proxy checker (no proxies trusted)
	trustedChecker, _ := observability.NewTrustedProxyChecker(nil)

	pipeline := observability.MiddlewareChain(
		observability.ClientIPMiddleware(trustedChecker),
		bl.Middleware(),
	)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Case 1: Attacker connects from blocked IP 198.51.100.88 but claims to be innocent via X-Forwarded-For
	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	req.RemoteAddr = "198.51.100.88:4567"
	req.Header.Set("X-Forwarded-For", "8.8.8.8, 1.1.1.1")
	rec := httptest.NewRecorder()

	pipeline.ServeHTTP(rec, req)

	// Must be blocked because peer 198.51.100.88 is untrusted, so XFF is ignored!
	if rec.Code != http.StatusForbidden {
		t.Errorf("expected status 403 despite spoofed XFF, got %d", rec.Code)
	}
}

func TestIPBlocklist_Concurrency(t *testing.T) {
	bl := NewIPBlocklist(nil)
	var wg sync.WaitGroup

	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				ip := "10.1." + string(rune('0'+(workerID%10))) + "." + string(rune('0'+(j%10)))
				_ = bl.Block(ip, "stress", 0)
				_ = bl.IsBlocked(ip)
				_ = bl.GetBlockedList()
				_ = bl.Unblock(ip)
			}
		}(i)
	}

	wg.Wait()
}

func TestIPBlocklist_IPv4MappedCIDR(t *testing.T) {
	bl := NewIPBlocklist(nil)

	// Block ::ffff:192.168.50.0/120 (which is 192.168.50.0/24 in IPv4)
	if err := bl.Block("::ffff:192.168.50.0/120", "mapped subnet", 0); err != nil {
		t.Fatalf("failed to block IPv4-mapped CIDR: %v", err)
	}

	// Probe with standard IPv4 in range
	if !bl.IsBlocked("192.168.50.45") {
		t.Errorf("expected 192.168.50.45 to be blocked by mapped subnet")
	}

	// Probe with mapped address in range
	if !bl.IsBlocked("::ffff:192.168.50.99") {
		t.Errorf("expected ::ffff:192.168.50.99 to be blocked by mapped subnet")
	}

	// Outside range
	if bl.IsBlocked("192.168.51.1") {
		t.Errorf("192.168.51.1 should not be blocked")
	}
}

func TestIPBlocklist_ConcurrentTTLExpiration(t *testing.T) {
	bl := NewIPBlocklist(nil)

	// Add 50 IPs with a 40ms TTL
	for i := 0; i < 50; i++ {
		ip := "10.200.0." + string(rune('0'+(i%10)))
		_ = bl.Block(ip, "ttl test", 40*time.Millisecond)
	}

	time.Sleep(50 * time.Millisecond)

	// Concurrently query all expired IPs from 20 goroutines
	var wg sync.WaitGroup
	for w := 0; w < 20; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				ip := "10.200.0." + string(rune('0'+(i%10)))
				if bl.IsBlocked(ip) {
					t.Errorf("ip %s should be unblocked after TTL expiry", ip)
				}
			}
		}()
	}

	wg.Wait()

	if len(bl.GetBlockedList()) != 0 {
		t.Errorf("expected 0 active blocked entries after concurrent cleanup, got %d", len(bl.GetBlockedList()))
	}
}


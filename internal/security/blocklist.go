package security

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/observability"
)

var (
	ErrInvalidIPOrCIDR = errors.New("invalid IP address or CIDR range")
	ErrEntryNotFound   = errors.New("entry not found in blocklist")
)

// BlockEntry represents a single blocked target (IP or CIDR).
type BlockEntry struct {
	Original  string       `json:"original"`
	IsCIDR    bool         `json:"isCidr"`
	Addr      netip.Addr   `json:"-"`
	Prefix    netip.Prefix `json:"-"`
	Reason    string       `json:"reason,omitempty"`
	CreatedAt time.Time    `json:"createdAt"`
	ExpiresAt *time.Time   `json:"expiresAt,omitempty"`
}

// IPBlocklist maintains an in-memory, thread-safe collection of blocked IPs and CIDR ranges.
type IPBlocklist struct {
	mu    sync.RWMutex
	addrs map[netip.Addr]BlockEntry
	cidrs []BlockEntry
	audit *AuditLogger
}

// NewIPBlocklist initializes an empty IPBlocklist.
func NewIPBlocklist(audit *AuditLogger) *IPBlocklist {
	return &IPBlocklist{
		addrs: make(map[netip.Addr]BlockEntry),
		cidrs: make([]BlockEntry, 0),
		audit: audit,
	}
}

// normalizeAddr parses and normalizes an IP address, converting IPv4-mapped IPv6 to pure IPv4.
func normalizeAddr(ipStr string) (netip.Addr, error) {
	ipStr = strings.TrimSpace(ipStr)
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return netip.Addr{}, err
	}
	return addr.Unmap(), nil
}

// Block adds an IP address or CIDR range to the blocklist.
func (b *IPBlocklist) Block(target string, reason string, ttl time.Duration) error {
	target = strings.TrimSpace(target)
	if target == "" {
		return ErrInvalidIPOrCIDR
	}

	var expiresAt *time.Time
	if ttl > 0 {
		exp := time.Now().UTC().Add(ttl)
		expiresAt = &exp
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	// 1. Try parsing as CIDR prefix
	if strings.Contains(target, "/") {
		prefix, err := netip.ParsePrefix(target)
		if err != nil {
			return fmt.Errorf("%w: %q", ErrInvalidIPOrCIDR, target)
		}
		prefix = prefix.Masked()
		// Normalize prefix address if IPv4-mapped (e.g. ::ffff:192.0.2.0/120 -> 192.0.2.0/24)
		if prefix.Addr().Is4In6() && prefix.Bits() >= 96 {
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}

		entry := BlockEntry{
			Original:  target,
			IsCIDR:    true,
			Prefix:    prefix,
			Reason:    reason,
			CreatedAt: time.Now().UTC(),
			ExpiresAt: expiresAt,
		}

		// Update or append
		for i, c := range b.cidrs {
			if c.Prefix == prefix {
				b.cidrs[i] = entry
				return nil
			}
		}
		b.cidrs = append(b.cidrs, entry)
		return nil
	}

	// 2. Parse as individual IP
	addr, err := normalizeAddr(target)
	if err != nil {
		return fmt.Errorf("%w: %q", ErrInvalidIPOrCIDR, target)
	}

	b.addrs[addr] = BlockEntry{
		Original:  target,
		IsCIDR:    false,
		Addr:      addr,
		Reason:    reason,
		CreatedAt: time.Now().UTC(),
		ExpiresAt: expiresAt,
	}

	return nil
}

// Unblock removes an IP address or CIDR range from the blocklist.
// Returns true if an entry was removed, false otherwise.
func (b *IPBlocklist) Unblock(target string) bool {
	target = strings.TrimSpace(target)
	if target == "" {
		return false
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	// Try removing from CIDR list
	if strings.Contains(target, "/") {
		prefix, err := netip.ParsePrefix(target)
		if err == nil {
			prefix = prefix.Masked()
			for i, c := range b.cidrs {
				if c.Prefix == prefix || c.Original == target {
					b.cidrs = append(b.cidrs[:i], b.cidrs[i+1:]...)
					return true
				}
			}
		}
		// Fallback check by original string
		for i, c := range b.cidrs {
			if c.Original == target {
				b.cidrs = append(b.cidrs[:i], b.cidrs[i+1:]...)
				return true
			}
		}
		return false
	}

	// Try removing from exact IP map
	addr, err := normalizeAddr(target)
	if err == nil {
		if _, ok := b.addrs[addr]; ok {
			delete(b.addrs, addr)
			return true
		}
	}

	// Also check original string match in map
	for k, v := range b.addrs {
		if v.Original == target {
			delete(b.addrs, k)
			return true
		}
	}

	return false
}

// IsBlocked checks if an IP address is blocked. Handles TTL expiration and IPv4-mapped IPv6.
func (b *IPBlocklist) IsBlocked(ipStr string) bool {
	blocked, _ := b.CheckBlocked(ipStr)
	return blocked
}

// CheckBlocked returns whether an IP is blocked along with matched entry details.
func (b *IPBlocklist) CheckBlocked(ipStr string) (bool, *BlockEntry) {
	addr, err := normalizeAddr(ipStr)
	if err != nil {
		return false, nil
	}

	now := time.Now().UTC()

	b.mu.RLock()
	// 1. Fast O(1) exact address lookup
	if entry, ok := b.addrs[addr]; ok {
		if entry.ExpiresAt == nil || entry.ExpiresAt.After(now) {
			b.mu.RUnlock()
			return true, &entry
		}
		// Expired entry - upgrade to write lock to clean up
		b.mu.RUnlock()
		b.cleanupExpired()
		return false, nil
	}

	// 2. CIDR prefix scan
	for _, c := range b.cidrs {
		if c.ExpiresAt != nil && !c.ExpiresAt.After(now) {
			continue
		}
		if c.Prefix.Contains(addr) {
			entryCopy := c
			b.mu.RUnlock()
			return true, &entryCopy
		}
	}
	b.mu.RUnlock()

	return false, nil
}

// cleanupExpired removes any expired entries.
func (b *IPBlocklist) cleanupExpired() {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now().UTC()

	for k, v := range b.addrs {
		if v.ExpiresAt != nil && !v.ExpiresAt.After(now) {
			delete(b.addrs, k)
		}
	}

	activeCIDRs := make([]BlockEntry, 0, len(b.cidrs))
	for _, c := range b.cidrs {
		if c.ExpiresAt == nil || c.ExpiresAt.After(now) {
			activeCIDRs = append(activeCIDRs, c)
		}
	}
	b.cidrs = activeCIDRs
}

// GetBlockedList returns all active blocked target strings, matching Node.js getBlockedList().
func (b *IPBlocklist) GetBlockedList() []string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	now := time.Now().UTC()

	list := make([]string, 0, len(b.addrs)+len(b.cidrs))
	for _, v := range b.addrs {
		if v.ExpiresAt == nil || v.ExpiresAt.After(now) {
			list = append(list, v.Original)
		}
	}
	for _, c := range b.cidrs {
		if c.ExpiresAt == nil || c.ExpiresAt.After(now) {
			list = append(list, c.Original)
		}
	}
	return list
}

// Clear removes all entries from the blocklist.
func (b *IPBlocklist) Clear() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.addrs = make(map[netip.Addr]BlockEntry)
	b.cidrs = make([]BlockEntry, 0)
}

// BlockedErrorEnvelope matches the Node.js SentinelADC 403 error response format.
type BlockedErrorEnvelope struct {
	Error struct {
		Message    string `json:"message"`
		StatusCode int    `json:"statusCode"`
		IP         string `json:"ip"`
	} `json:"error"`
	Timestamp string `json:"timestamp"`
}

// Middleware returns an HTTP middleware that blocks blacklisted clients before reverse proxying.
func (b *IPBlocklist) Middleware() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			clientIP := observability.ClientIP(r)

			if blocked, entry := b.CheckBlocked(clientIP); blocked {
				details := map[string]any{
					"reason": "Client IP is present in the firewall blocklist",
				}
				if entry != nil && entry.Reason != "" {
					details["blockReason"] = entry.Reason
				}
				if entry != nil && entry.IsCIDR {
					details["matchedCIDR"] = entry.Prefix.String()
				}

				if b.audit != nil {
					b.audit.LogEvent(EventIPBlocked, r, details)
				}

				resp := BlockedErrorEnvelope{
					Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
				}
				resp.Error.Message = "Access Forbidden — client IP has been blocked by administrator"
				resp.Error.StatusCode = http.StatusForbidden
				resp.Error.IP = clientIP

				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(resp)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

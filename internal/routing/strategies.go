package routing

import (
	"crypto/md5"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/backend"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/observability"
)

// Supported load balancing algorithm identifiers matching Node.js LB_ALGORITHMS constants.
const (
	AlgorithmRoundRobin         = "round-robin"
	AlgorithmLeastConnections   = "least-connections"
	AlgorithmWeightedRoundRobin = "weighted-round-robin"
	AlgorithmIPHash             = "ip-hash"
	AlgorithmConsistentHash     = "consistent-hash"
)

// AvailableAlgorithms returns the canonical list of load balancing algorithms supported by SentinelADC.
func AvailableAlgorithms() []string {
	return []string{
		AlgorithmRoundRobin,
		AlgorithmLeastConnections,
		AlgorithmWeightedRoundRobin,
		AlgorithmIPHash,
		AlgorithmConsistentHash,
	}
}

// Strategy is the common contract implemented by all load balancing algorithms.
type Strategy interface {
	// Name returns the algorithm identifier.
	Name() string
	// Select selects a candidate backend from the provided candidate slice.
	// Returns the chosen backend and a diagnostic selection reason string.
	// If candidates is empty, returns (nil, "").
	Select(candidates []*backend.Backend, r *http.Request) (*backend.Backend, string)
}

// --- 1. Round Robin Strategy ---

// RoundRobinStrategy sequentially distributes requests across candidates using an atomic counter.
type RoundRobinStrategy struct {
	counter atomic.Uint64
}

// NewRoundRobinStrategy initializes a new RoundRobinStrategy.
func NewRoundRobinStrategy() *RoundRobinStrategy {
	return &RoundRobinStrategy{}
}

func (s *RoundRobinStrategy) Name() string {
	return AlgorithmRoundRobin
}

func (s *RoundRobinStrategy) Select(candidates []*backend.Backend, r *http.Request) (*backend.Backend, string) {
	n := uint64(len(candidates))
	if n == 0 {
		return nil, ""
	}

	count := s.counter.Add(1) - 1
	idx := count % n
	selected := candidates[idx]

	nextIdx := (idx + 1) % n
	reason := fmt.Sprintf("round-robin (cyclic index %d)", nextIdx)
	return selected, reason
}

// --- 2. Weighted Round Robin Strategy (LVS Dynamic Ratio) ---

// MetricsScoreProvider optionally supplies real-time performance scores (0..100) per backend.
type MetricsScoreProvider interface {
	GetBackendScore(backendID string) int
}

// DefaultMetricsScoreProvider returns 100 for all backends when Stage 4/7 metrics store is not attached.
type DefaultMetricsScoreProvider struct{}

func (d DefaultMetricsScoreProvider) GetBackendScore(backendID string) int {
	return 100
}

// WeightedRoundRobinStrategy implements the classic LVS (Linux Virtual Server) algorithm,
// dynamically scaling configured weights by real-time backend performance scores.
type WeightedRoundRobinStrategy struct {
	mu            sync.Mutex
	currentIndex  int
	currentWeight int
	scores        MetricsScoreProvider
}

// NewWeightedRoundRobinStrategy initializes WeightedRoundRobinStrategy.
func NewWeightedRoundRobinStrategy(scores MetricsScoreProvider) *WeightedRoundRobinStrategy {
	if scores == nil {
		scores = DefaultMetricsScoreProvider{}
	}
	return &WeightedRoundRobinStrategy{
		currentIndex:  -1,
		currentWeight: 0,
		scores:        scores,
	}
}

func (s *WeightedRoundRobinStrategy) Name() string {
	return AlgorithmWeightedRoundRobin
}

type virtualMember struct {
	b             *backend.Backend
	dynamicWeight int
}

func gcd(a, b int) int {
	for b != 0 {
		t := b
		b = a % b
		a = t
	}
	return a
}

func getGcdOfWeights(members []virtualMember) int {
	if len(members) == 0 {
		return 1
	}
	res := members[0].dynamicWeight
	for i := 1; i < len(members); i++ {
		res = gcd(res, members[i].dynamicWeight)
	}
	if res <= 0 {
		return 1
	}
	return res
}

func getMaxWeight(members []virtualMember) int {
	maxW := 0
	for _, m := range members {
		if m.dynamicWeight > maxW {
			maxW = m.dynamicWeight
		}
	}
	return maxW
}

func (s *WeightedRoundRobinStrategy) Select(candidates []*backend.Backend, r *http.Request) (*backend.Backend, string) {
	n := len(candidates)
	if n == 0 {
		return nil, ""
	}

	virtualPool := make([]virtualMember, n)
	for i, b := range candidates {
		cfgWeight := b.Weight()
		if cfgWeight <= 0 {
			cfgWeight = 1
		}
		score := s.scores.GetBackendScore(b.ID())
		if score < 0 {
			score = 0
		} else if score > 100 {
			score = 100
		}

		// dynamicWeight = Math.max(1, Math.round(weight * (score / 100)))
		dynW := int(math.Round(float64(cfgWeight) * (float64(score) / 100.0)))
		if dynW < 1 {
			dynW = 1
		}
		virtualPool[i] = virtualMember{
			b:             b,
			dynamicWeight: dynW,
		}
	}

	maxWeight := getMaxWeight(virtualPool)
	gcdWeight := getGcdOfWeights(virtualPool)

	s.mu.Lock()
	defer s.mu.Unlock()

	if maxWeight == 0 {
		s.currentIndex = (s.currentIndex + 1) % n
		selected := virtualPool[s.currentIndex].b
		return selected, "weighted-round-robin (dynamic fallback to RR)"
	}

	for {
		s.currentIndex = (s.currentIndex + 1) % n
		if s.currentIndex == 0 {
			s.currentWeight = s.currentWeight - gcdWeight
			if s.currentWeight <= 0 {
				s.currentWeight = maxWeight
				if s.currentWeight == 0 {
					return virtualPool[0].b, "weighted-round-robin (zero weight fallback)"
				}
			}
		}

		vm := virtualPool[s.currentIndex]
		if vm.dynamicWeight >= s.currentWeight {
			reason := fmt.Sprintf("weighted-round-robin (dynamic weight: %d/%d, selection: %d)",
				vm.dynamicWeight, vm.b.Weight(), s.currentWeight)
			return vm.b, reason
		}
	}
}

// --- 3. Least Connections Strategy ---

// LeastConnectionsStrategy routes traffic to the candidate with the fewest active connections,
// breaking ties using the backend's metrics performance score.
type LeastConnectionsStrategy struct {
	scores MetricsScoreProvider
}

// NewLeastConnectionsStrategy initializes LeastConnectionsStrategy.
func NewLeastConnectionsStrategy(scores MetricsScoreProvider) *LeastConnectionsStrategy {
	if scores == nil {
		scores = DefaultMetricsScoreProvider{}
	}
	return &LeastConnectionsStrategy{scores: scores}
}

func (s *LeastConnectionsStrategy) Name() string {
	return AlgorithmLeastConnections
}

func (s *LeastConnectionsStrategy) Select(candidates []*backend.Backend, r *http.Request) (*backend.Backend, string) {
	if len(candidates) == 0 {
		return nil, ""
	}

	minConns := int64(math.MaxInt64)
	var tied []*backend.Backend

	for _, b := range candidates {
		active := b.ActiveConnections()
		if active < minConns {
			minConns = active
			tied = []*backend.Backend{b}
		} else if active == minConns {
			tied = append(tied, b)
		}
	}

	// Tie-breaking using performance score
	selected := tied[0]
	bestScore := -1

	for _, b := range tied {
		score := s.scores.GetBackendScore(b.ID())
		if score > bestScore {
			bestScore = score
			selected = b
		}
	}

	reason := fmt.Sprintf("least-connections (connections: %d, tie-breaker score: %d)", minConns, bestScore)
	return selected, reason
}

// --- 4. IP Hash Strategy ---

// SimpleHash replicates JavaScript 32-bit integer simpleHash from src/utils/helpers.js:
//
//	let hash = 0;
//	for (let i = 0; i < str.length; i++) {
//	  const char = str.charCodeAt(i);
//	  hash = ((hash << 5) - hash) + char;
//	  hash = hash & hash;
//	}
//	return Math.abs(hash);
func SimpleHash(str string) uint32 {
	var hash int32 = 0
	for i := 0; i < len(str); i++ {
		char := int32(str[i])
		hash = ((hash << 5) - hash) + char
	}
	if hash < 0 {
		// Handle int32 minimum (-2147483648) overflow where -hash overflows
		if hash == math.MinInt32 {
			return 2147483648
		}
		hash = -hash
	}
	return uint32(hash)
}

// IPHashStrategy maps client IP to a backend using modulo arithmetic.
type IPHashStrategy struct{}

// NewIPHashStrategy initializes IPHashStrategy.
func NewIPHashStrategy() *IPHashStrategy {
	return &IPHashStrategy{}
}

func (s *IPHashStrategy) Name() string {
	return AlgorithmIPHash
}

func (s *IPHashStrategy) Select(candidates []*backend.Backend, r *http.Request) (*backend.Backend, string) {
	n := uint32(len(candidates))
	if n == 0 {
		return nil, ""
	}

	clientIP := "0.0.0.0"
	if r != nil {
		clientIP = observability.ClientIP(r)
	}

	hashVal := SimpleHash(clientIP)
	idx := hashVal % n
	selected := candidates[idx]

	reason := fmt.Sprintf("ip-hash (client IP: %s, hash: %d, index: %d)", clientIP, hashVal, idx)
	return selected, reason
}

// --- 5. Consistent Hashing Strategy ---

// Hash32 computes a 32-bit unsigned integer hash using the first 4 bytes of MD5 in big-endian order.
// Replicates export function hash32(key) from src/routing/strategies/consistentHash.js:
//
//	const hash = crypto.createHash('md5').update(key).digest();
//	return hash.readUInt32BE(0);
func Hash32(key string) uint32 {
	h := md5.Sum([]byte(key))
	return binary.BigEndian.Uint32(h[0:4])
}

type ringEntry struct {
	hash      uint32
	backendID string
}

// HashRing represents an immutable virtual node hash ring.
type HashRing struct {
	entries   []ringEntry
	signature string
}

// Entries returns a copy of the ring entries to prevent external mutation.
func (hr *HashRing) Entries() []ringEntry {
	if hr == nil || len(hr.entries) == 0 {
		return nil
	}
	res := make([]ringEntry, len(hr.entries))
	copy(res, hr.entries)
	return res
}

// Len returns the number of virtual nodes on the ring.
func (hr *HashRing) Len() int {
	if hr == nil {
		return 0
	}
	return len(hr.entries)
}

// ConsistentHashStrategy implements 32-bit MD5 virtual node consistent hashing with an immutable cached ring.
type ConsistentHashStrategy struct {
	vnodesPerWeight int
	cachedRing      atomic.Pointer[HashRing]
	buildMu         sync.Mutex // Serializes ring construction to prevent redundant or stale concurrent rebuilds
	currentGen      atomic.Uint64
}

// NewConsistentHashStrategy initializes ConsistentHashStrategy with default 40 vnodes per weight unit.
func NewConsistentHashStrategy(vnodesPerWeight int) *ConsistentHashStrategy {
	if vnodesPerWeight <= 0 {
		vnodesPerWeight = 40
	}
	return &ConsistentHashStrategy{
		vnodesPerWeight: vnodesPerWeight,
	}
}

func (s *ConsistentHashStrategy) Name() string {
	return AlgorithmConsistentHash
}

// computeTopologySignature generates a deterministic signature string for a set of candidate backends.
// Sorts backend IDs alphabetically to ensure the signature is independent of slice order.
func (s *ConsistentHashStrategy) computeTopologySignature(candidates []*backend.Backend) string {
	if len(candidates) == 0 {
		return ""
	}

	type nodeInfo struct {
		id     string
		weight int
	}

	nodes := make([]nodeInfo, len(candidates))
	for i, b := range candidates {
		w := b.Weight()
		if w < 1 {
			w = 1
		}
		nodes[i] = nodeInfo{id: b.ID(), weight: w}
	}

	sort.Slice(nodes, func(i, j int) bool {
		return nodes[i].id < nodes[j].id
	})

	var b strings.Builder
	for _, n := range nodes {
		b.WriteString(n.id)
		b.WriteByte(':')
		b.WriteString(fmt.Sprintf("%d;", n.weight))
	}
	return b.String()
}

// BuildRing creates and sorts the virtual node ring matching Node.js buildRing:
// vnodeKey = `${backend.id}#vnode-${i}`
func (s *ConsistentHashStrategy) BuildRing(candidates []*backend.Backend) []ringEntry {
	var totalVnodes int
	for _, b := range candidates {
		w := b.Weight()
		if w < 1 {
			w = 1
		}
		totalVnodes += s.vnodesPerWeight * w
	}

	ring := make([]ringEntry, 0, totalVnodes)
	for _, b := range candidates {
		w := b.Weight()
		if w < 1 {
			w = 1
		}
		count := s.vnodesPerWeight * w
		for i := 0; i < count; i++ {
			vnodeKey := fmt.Sprintf("%s#vnode-%d", b.ID(), i)
			h := Hash32(vnodeKey)
			ring = append(ring, ringEntry{
				hash:      h,
				backendID: b.ID(),
			})
		}
	}

	sort.Slice(ring, func(i, j int) bool {
		return ring[i].hash < ring[j].hash
	})

	return ring
}

// GetOrBuildRing returns the cached immutable HashRing matching the candidate topology.
// If the candidate signature differs from the cached ring, it acquires buildMu, re-verifies,
// builds an immutable HashRing, and publishes it via atomic.Pointer.
func (s *ConsistentHashStrategy) GetOrBuildRing(candidates []*backend.Backend) *HashRing {
	if len(candidates) == 0 {
		return nil
	}

	sig := s.computeTopologySignature(candidates)
	current := s.cachedRing.Load()
	if current != nil && current.signature == sig {
		return current
	}

	s.buildMu.Lock()
	defer s.buildMu.Unlock()

	// Double-check under build lock in case another goroutine already completed build
	current = s.cachedRing.Load()
	if current != nil && current.signature == sig {
		return current
	}

	entries := s.BuildRing(candidates)
	newRing := &HashRing{
		entries:   entries,
		signature: sig,
	}

	s.cachedRing.Store(newRing)
	s.currentGen.Add(1)
	return newRing
}

// FindRingIndex performs binary search for the first ring entry with hash >= targetHash.
// Wraps around to 0 if targetHash > max ring hash.
func (s *ConsistentHashStrategy) FindRingIndex(ring []ringEntry, targetHash uint32) int {
	if len(ring) == 0 {
		return 0
	}

	if targetHash > ring[len(ring)-1].hash {
		return 0
	}

	low := 0
	high := len(ring) - 1
	result := 0

	for low <= high {
		mid := (low + high) / 2
		if ring[mid].hash >= targetHash {
			result = mid
			high = mid - 1
		} else {
			low = mid + 1
		}
	}

	return result
}

// CachedRing returns the currently loaded HashRing, if any.
func (s *ConsistentHashStrategy) CachedRing() *HashRing {
	return s.cachedRing.Load()
}

// Generation returns the ring build generation counter.
func (s *ConsistentHashStrategy) Generation() uint64 {
	return s.currentGen.Load()
}

func (s *ConsistentHashStrategy) Select(candidates []*backend.Backend, r *http.Request) (*backend.Backend, string) {
	if len(candidates) == 0 {
		return nil, ""
	}

	// Extract key: X-Session-ID header or ClientIP fallback
	clientKey := "0.0.0.0"
	if r != nil {
		if sessID := r.Header.Get("X-Session-ID"); sessID != "" {
			clientKey = sessID
		} else if sessIDLower := r.Header.Get("x-session-id"); sessIDLower != "" {
			clientKey = sessIDLower
		} else {
			clientKey = observability.ClientIP(r)
		}
	}

	clientHash := Hash32(clientKey)
	ring := s.GetOrBuildRing(candidates)
	if ring == nil || len(ring.entries) == 0 {
		return candidates[0], "consistent-hash (empty ring fallback)"
	}

	startIndex := s.FindRingIndex(ring.entries, clientHash)
	selectedEntry := ring.entries[startIndex]

	var selected *backend.Backend
	for _, b := range candidates {
		if b.ID() == selectedEntry.backendID {
			selected = b
			break
		}
	}
	if selected == nil {
		selected = candidates[0]
	}

	reason := fmt.Sprintf("consistent-hash (key: %s, hash: %d, vnode: %s, index: %d/%d)",
		clientKey, clientHash, selectedEntry.backendID, startIndex, len(ring.entries))
	return selected, reason
}

// --- Strategy Factory ---

// StrategyFactory creates and caches singleton instances of each strategy.
type StrategyFactory struct {
	strategies map[string]Strategy
}

// NewStrategyFactory initializes standard strategies.
func NewStrategyFactory(scores MetricsScoreProvider) *StrategyFactory {
	return &StrategyFactory{
		strategies: map[string]Strategy{
			AlgorithmRoundRobin:         NewRoundRobinStrategy(),
			AlgorithmLeastConnections:   NewLeastConnectionsStrategy(scores),
			AlgorithmWeightedRoundRobin: NewWeightedRoundRobinStrategy(scores),
			AlgorithmIPHash:             NewIPHashStrategy(),
			AlgorithmConsistentHash:     NewConsistentHashStrategy(40),
		},
	}
}

// GetStrategy resolves an algorithm name or returns an error.
func (f *StrategyFactory) GetStrategy(name string) (Strategy, error) {
	s, exists := f.strategies[name]
	if !exists {
		return nil, fmt.Errorf("unknown load balancing algorithm: %q", name)
	}
	return s, nil
}

// Unused import reference check
var _ = errors.New

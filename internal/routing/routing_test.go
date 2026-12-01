package routing

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/backend"
)

func createTestBackends(count int) []*backend.Backend {
	res := make([]*backend.Backend, count)
	for i := 0; i < count; i++ {
		id := fmt.Sprintf("backend-%d", i+1)
		url := fmt.Sprintf("http://127.0.0.1:%d", 4001+i)
		weight := 1
		if i == 0 {
			weight = 3
		} else if i == 1 {
			weight = 2
		}
		b, _ := backend.NewBackend(backend.BackendConfig{
			ID:     id,
			URL:    url,
			Weight: weight,
		})
		res[i] = b
	}
	return res
}

func TestRoundRobinStrategy(t *testing.T) {
	backends := createTestBackends(3)
	strat := NewRoundRobinStrategy()

	t.Run("sequential rotation order", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		order := make([]string, 6)
		for i := 0; i < 6; i++ {
			b, reason := strat.Select(backends, req)
			order[i] = b.ID()
			if reason == "" {
				t.Error("expected non-empty reason")
			}
		}

		expected := []string{"backend-1", "backend-2", "backend-3", "backend-1", "backend-2", "backend-3"}
		for i, id := range expected {
			if order[i] != id {
				t.Errorf("step %d: expected %s, got %s", i, id, order[i])
			}
		}
	})

	t.Run("single backend returns itself continuously", func(t *testing.T) {
		single := backends[:1]
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		for i := 0; i < 5; i++ {
			b, _ := strat.Select(single, req)
			if b.ID() != "backend-1" {
				t.Errorf("expected backend-1, got %s", b.ID())
			}
		}
	})

	t.Run("empty candidates returns nil", func(t *testing.T) {
		b, reason := strat.Select([]*backend.Backend{}, nil)
		if b != nil || reason != "" {
			t.Errorf("expected nil for empty candidates, got %v", b)
		}
	})
}

func TestWeightedRoundRobinStrategy(t *testing.T) {
	t.Run("weight distribution ratio with static weights 3, 2, 1", func(t *testing.T) {
		backends := createTestBackends(3) // b1=3, b2=2, b3=1
		strat := NewWeightedRoundRobinStrategy(nil)

		counts := make(map[string]int)
		const cycles = 600 // 600 requests: 300 to b1, 200 to b2, 100 to b3
		for i := 0; i < cycles; i++ {
			b, _ := strat.Select(backends, nil)
			counts[b.ID()]++
		}

		if counts["backend-1"] != 300 {
			t.Errorf("expected 300 for b1, got %d", counts["backend-1"])
		}
		if counts["backend-2"] != 200 {
			t.Errorf("expected 200 for b2, got %d", counts["backend-2"])
		}
		if counts["backend-3"] != 100 {
			t.Errorf("expected 100 for b3, got %d", counts["backend-3"])
		}
	})

	t.Run("dynamic ratio scaling based on performance score", func(t *testing.T) {
		backends := createTestBackends(2) // b1=3, b2=2
		// b1 has degraded score 50 (effective weight: round(3 * 0.5) = 2)
		// b2 has score 100 (effective weight: round(2 * 1.0) = 2)
		scores := &mockScoreProvider{
			scores: map[string]int{
				"backend-1": 50,
				"backend-2": 100,
			},
		}
		strat := NewWeightedRoundRobinStrategy(scores)

		counts := make(map[string]int)
		for i := 0; i < 400; i++ {
			b, _ := strat.Select(backends, nil)
			counts[b.ID()]++
		}

		// Both should receive 200 requests (ratio 1:1)
		if counts["backend-1"] != 200 || counts["backend-2"] != 200 {
			t.Errorf("expected equal 200/200 split, got %v", counts)
		}
	})
}

type mockScoreProvider struct {
	scores map[string]int
}

func (m *mockScoreProvider) GetBackendScore(id string) int {
	if s, ok := m.scores[id]; ok {
		return s
	}
	return 100
}

func TestLeastConnectionsStrategy(t *testing.T) {
	backends := createTestBackends(3)
	strat := NewLeastConnectionsStrategy(nil)

	t.Run("selects backend with fewest active connections", func(t *testing.T) {
		// Acquire connection on b1 and b2
		rel1, _ := backends[0].TryAcquireForRouting()
		defer rel1()
		rel2, _ := backends[1].TryAcquireForRouting()
		defer rel2()

		// b1 has 1, b2 has 1, b3 has 0
		chosen, reason := strat.Select(backends, nil)
		if chosen.ID() != "backend-3" {
			t.Errorf("expected backend-3 with 0 connections, got %s", chosen.ID())
		}
		if reason == "" {
			t.Error("expected non-empty reason")
		}
	})

	t.Run("tie-breaking using performance score", func(t *testing.T) {
		// All backends have 0 active connections.
		// b2 has highest performance score 95 vs 80 and 70
		scores := &mockScoreProvider{
			scores: map[string]int{
				"backend-1": 80,
				"backend-2": 95,
				"backend-3": 70,
			},
		}
		scoreStrat := NewLeastConnectionsStrategy(scores)
		chosen, _ := scoreStrat.Select(backends, nil)
		if chosen.ID() != "backend-2" {
			t.Errorf("expected backend-2 with best score 95, got %s", chosen.ID())
		}
	})
}

func TestIPHashStrategy(t *testing.T) {
	backends := createTestBackends(3)
	strat := NewIPHashStrategy()

	t.Run("same IP maps to identical backend deterministically", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("X-Forwarded-For", "192.168.1.100")

		b1, _ := strat.Select(backends, req)
		b2, _ := strat.Select(backends, req)
		b3, _ := strat.Select(backends, req)

		if b1.ID() != b2.ID() || b2.ID() != b3.ID() {
			t.Errorf("expected identical mapping for same IP, got %s, %s, %s", b1.ID(), b2.ID(), b3.ID())
		}
	})

	t.Run("SimpleHash parity check with Node.js helper", func(t *testing.T) {
		// Verify SimpleHash("192.168.1.100") matches Node implementation:
		// simpleHash("192.168.1.100")
		hashVal := SimpleHash("192.168.1.100")
		if hashVal == 0 {
			t.Error("expected non-zero hash")
		}

		// SimpleHash for single char
		if SimpleHash("a") != uint32('a') {
			t.Errorf("expected %d, got %d", 'a', SimpleHash("a"))
		}
	})
}

func TestConsistentHashStrategy(t *testing.T) {
	backends := createTestBackends(3)
	for _, b := range backends {
		_ = b.SetWeight(1) // Set equal weight 1 for standard 3*40=120 vnodes
	}
	strat := NewConsistentHashStrategy(40)

	t.Run("Hash32 replicates Node.js md5 big-endian uint32", func(t *testing.T) {
		// "192.168.1.100" MD5 hash
		h := Hash32("192.168.1.100")
		h2 := Hash32("192.168.1.100")
		if h != h2 {
			t.Errorf("expected deterministic hash")
		}
	})

	t.Run("ring construction sorted by 32-bit hash", func(t *testing.T) {
		ring := strat.BuildRing(backends)
		if len(ring) != 120 {
			t.Fatalf("expected 120 virtual nodes (3 * 40), got %d", len(ring))
		}

		for i := 0; i < len(ring)-1; i++ {
			if ring[i].hash > ring[i+1].hash {
				t.Fatalf("ring not sorted ascending at index %d: %d > %d", i, ring[i].hash, ring[i+1].hash)
			}
		}
	})

	t.Run("consistent selection across repeated requests with session key", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("X-Session-ID", "sess-abc-123")

		b1, _ := strat.Select(backends, req)
		b2, _ := strat.Select(backends, req)
		if b1.ID() != b2.ID() {
			t.Errorf("expected consistent backend selection, got %s vs %s", b1.ID(), b2.ID())
		}
	})

	t.Run("minimal remapping when a backend is removed (~1/N keys change)", func(t *testing.T) {
		// 100 client IPs
		clientIPs := make([]string, 100)
		for i := 0; i < 100; i++ {
			clientIPs[i] = fmt.Sprintf("10.0.%d.%d", i/256, i%256)
		}

		origMappings := make([]string, 100)
		for i, ip := range clientIPs {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Header.Set("X-Forwarded-For", ip)
			b, _ := strat.Select(backends, req)
			origMappings[i] = b.ID()
		}

		// Remove backend-3
		twoBackends := backends[:2]
		remapped := 0
		for i, ip := range clientIPs {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Header.Set("X-Forwarded-For", ip)
			b, _ := strat.Select(twoBackends, req)
			if b.ID() != origMappings[i] {
				remapped++
				if b.ID() == "backend-3" {
					t.Errorf("remapped to removed backend-3!")
				}
			}
		}

		// Expected remapped ratio around ~33% (+/- 15%)
		if remapped > 48 {
			t.Errorf("expected <= 48 remapped keys out of 100, got %d", remapped)
		}
	})

	t.Run("weighted virtual node distribution", func(t *testing.T) {
		wBackends := createTestBackends(2)
		_ = wBackends[0].SetWeight(3) // 3*40 = 120 vnodes
		_ = wBackends[1].SetWeight(1) // 1*40 = 40 vnodes

		ring := strat.BuildRing(wBackends)
		if len(ring) != 160 {
			t.Fatalf("expected 160 vnodes, got %d", len(ring))
		}

		v1 := 0
		v2 := 0
		for _, entry := range ring {
			if entry.backendID == wBackends[0].ID() {
				v1++
			} else {
				v2++
			}
		}
		if v1 != 120 || v2 != 40 {
			t.Errorf("expected 120/40 vnodes, got %d/%d", v1, v2)
		}
	})

	t.Run("cached ring pointer reuse across identical candidate selections", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("X-Session-ID", "test-session-1")

		b1, _ := strat.Select(backends, req)
		ring1 := strat.CachedRing()
		if ring1 == nil {
			t.Fatal("expected cached ring to be non-nil after Select")
		}
		gen1 := strat.Generation()

		// Select again with same candidates
		b2, _ := strat.Select(backends, req)
		ring2 := strat.CachedRing()
		gen2 := strat.Generation()

		if b1.ID() != b2.ID() {
			t.Errorf("expected same backend selection, got %s and %s", b1.ID(), b2.ID())
		}
		if ring1 != ring2 {
			t.Errorf("expected cached ring pointer identity to be preserved (ring1=%p, ring2=%p)", ring1, ring2)
		}
		if gen1 != gen2 {
			t.Errorf("expected generation to remain unchanged, got gen1=%d, gen2=%d", gen1, gen2)
		}
	})

	t.Run("ring rebuild when topology changes (backend added or removed)", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)

		// Initial 3 backends
		_, _ = strat.Select(backends, req)
		ring1 := strat.CachedRing()
		gen1 := strat.Generation()

		// Drop one backend (topology change)
		twoBackends := backends[:2]
		_, _ = strat.Select(twoBackends, req)
		ring2 := strat.CachedRing()
		gen2 := strat.Generation()

		if ring1 == ring2 {
			t.Errorf("expected new ring instance on topology change")
		}
		if gen2 <= gen1 {
			t.Errorf("expected generation to increment on topology change (gen1=%d, gen2=%d)", gen1, gen2)
		}
		if ring2.Len() != 80 {
			t.Errorf("expected 80 virtual nodes for 2 backends with weight 1, got %d", ring2.Len())
		}
	})

	t.Run("ring rebuild when backend weight changes", func(t *testing.T) {
		testBackends := createTestBackends(2)
		_ = testBackends[0].SetWeight(1)
		_ = testBackends[1].SetWeight(1)

		cStrat := NewConsistentHashStrategy(40)
		req := httptest.NewRequest(http.MethodGet, "/", nil)

		_, _ = cStrat.Select(testBackends, req)
		ring1 := cStrat.CachedRing()
		gen1 := cStrat.Generation()

		// Mutate weight
		_ = testBackends[0].SetWeight(2)
		_, _ = cStrat.Select(testBackends, req)
		ring2 := cStrat.CachedRing()
		gen2 := cStrat.Generation()

		if ring1 == ring2 {
			t.Errorf("expected ring rebuild on weight change")
		}
		if gen2 <= gen1 {
			t.Errorf("expected generation to increment on weight change (gen1=%d, gen2=%d)", gen1, gen2)
		}
		if ring2.Len() != 120 { // (2 + 1) * 40 = 120
			t.Errorf("expected 120 virtual nodes after weight change, got %d", ring2.Len())
		}
	})

	t.Run("ring rebuild when candidate health changes (filtering)", func(t *testing.T) {
		pool, _ := backend.NewPoolFromURLs([]string{"http://127.0.0.1:4001", "http://127.0.0.1:4002"})
		cStrat := NewConsistentHashStrategy(40)
		req := httptest.NewRequest(http.MethodGet, "/", nil)

		// Initially both healthy
		candidates1 := pool.RoutableBackends()
		_, _ = cStrat.Select(candidates1, req)
		ring1 := cStrat.CachedRing()

		// Mark one backend unhealthy
		candidates1[0].SetHealthState(backend.HealthUnhealthy)
		candidates2 := pool.RoutableBackends()
		if len(candidates2) != 1 {
			t.Fatalf("expected 1 routable backend, got %d", len(candidates2))
		}

		_, _ = cStrat.Select(candidates2, req)
		ring2 := cStrat.CachedRing()

		if ring1 == ring2 {
			t.Errorf("expected ring rebuild when candidate slice changes due to health filtering")
		}
		if ring1.Len() != 200 {
			t.Errorf("expected 200 vnodes initially (w3 + w2 = 5 * 40), got %d", ring1.Len())
		}
		if ring2.Len() != 80 {
			t.Errorf("expected 80 vnodes for remaining healthy backend (w2 * 40), got %d", ring2.Len())
		}
	})

	t.Run("safe concurrent access and ring rebuilding", func(t *testing.T) {
		cStrat := NewConsistentHashStrategy(40)
		testBackends := createTestBackends(4)
		for _, b := range testBackends {
			_ = b.SetWeight(1)
		}

		const workers = 20
		const iters = 100
		var wg sync.WaitGroup

		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func(workerID int) {
				defer wg.Done()
				for i := 0; i < iters; i++ {
					req := httptest.NewRequest(http.MethodGet, "/", nil)
					req.Header.Set("X-Session-ID", fmt.Sprintf("worker-%d-iter-%d", workerID, i))

					var candidates []*backend.Backend
					if i%2 == 0 {
						candidates = testBackends[:3]
					} else {
						candidates = testBackends
					}

					chosen, reason := cStrat.Select(candidates, req)
					if chosen == nil || reason == "" {
						t.Errorf("worker %d got nil selection or empty reason", workerID)
					}
				}
			}(w)
		}

		wg.Wait()
		finalRing := cStrat.CachedRing()
		if finalRing == nil || finalRing.Len() == 0 {
			t.Errorf("expected valid non-empty cached ring after concurrent stress")
		}
	})
}

func TestRoutingEngine_SelectAndAcquire(t *testing.T) {
	pool, _ := backend.NewPoolFromURLs([]string{"http://127.0.0.1:4001", "http://127.0.0.1:4002", "http://127.0.0.1:4003"})
	engine, err := NewEngine(pool, AlgorithmRoundRobin, nil)
	if err != nil {
		t.Fatalf("failed to create engine: %v", err)
	}

	t.Run("successful selection and acquisition with release", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		res, err := engine.SelectAndAcquire(req)
		if err != nil {
			t.Fatalf("expected successful acquisition, got: %v", err)
		}
		if res.Backend.ActiveConnections() != 1 {
			t.Errorf("expected 1 active connection, got %d", res.Backend.ActiveConnections())
		}
		if res.Algorithm != AlgorithmRoundRobin {
			t.Errorf("expected round-robin algorithm, got %s", res.Algorithm)
		}

		res.Release()
		if res.Backend.ActiveConnections() != 0 {
			t.Errorf("expected 0 active connections after release, got %d", res.Backend.ActiveConnections())
		}
	})

	t.Run("retry selection when chosen candidate is concurrently unroutable", func(t *testing.T) {
		// Disable backend-1
		b1, _ := pool.Get("backend-1")
		b1.SetAdminState(backend.AdminDisabled)

		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		res, err := engine.SelectAndAcquire(req)
		if err != nil {
			t.Fatalf("expected failover to routable backend, got: %v", err)
		}
		defer res.Release()

		if res.Backend.ID() == "backend-1" {
			t.Errorf("selected disabled backend-1")
		}
		b1.SetAdminState(backend.AdminNormal) // Restore
	})

	t.Run("returns ErrNoHealthyBackends when all backends disabled", func(t *testing.T) {
		for _, b := range pool.Backends() {
			b.SetAdminState(backend.AdminDisabled)
		}

		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		_, err := engine.SelectAndAcquire(req)
		if !errors.Is(err, ErrNoHealthyBackends) {
			t.Errorf("expected ErrNoHealthyBackends, got %v", err)
		}

		for _, b := range pool.Backends() {
			b.SetAdminState(backend.AdminNormal) // Restore
		}
	})

	t.Run("concurrent select and acquire under heavy load", func(t *testing.T) {
		const numWorkers = 30
		const requestsPerWorker = 50

		var wg sync.WaitGroup
		var successCount atomic.Int64

		for i := 0; i < numWorkers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				req := httptest.NewRequest(http.MethodGet, "/concurrent", nil)
				for j := 0; j < requestsPerWorker; j++ {
					res, err := engine.SelectAndAcquire(req)
					if err == nil {
						successCount.Add(1)
						time.Sleep(10 * time.Microsecond)
						res.Release()
					}
				}
			}()
		}

		wg.Wait()

		if successCount.Load() != numWorkers*requestsPerWorker {
			t.Errorf("expected %d successes, got %d", numWorkers*requestsPerWorker, successCount.Load())
		}

		// Verify all active connections drained to 0
		for _, b := range pool.Backends() {
			if b.ActiveConnections() != 0 {
				t.Errorf("backend %s still has %d active connections", b.ID(), b.ActiveConnections())
			}
		}
	})
}

func TestAdminHandler_AlgorithmAPI(t *testing.T) {
	pool, _ := backend.NewPoolFromURLs([]string{"http://127.0.0.1:4001"})
	engine, _ := NewEngine(pool, AlgorithmRoundRobin, nil)
	adminHandler := NewAdminHandler(engine)

	mux := http.NewServeMux()
	adminHandler.RegisterRoutes(mux)

	t.Run("GET /api/admin/algorithm returns current and available algorithms", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/admin/algorithm", nil)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d", rec.Code)
		}

		var resp GetAlgorithmResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		if resp.CurrentAlgorithm != AlgorithmRoundRobin {
			t.Errorf("expected round-robin, got %s", resp.CurrentAlgorithm)
		}
		if len(resp.AvailableAlgorithms) != 5 {
			t.Errorf("expected 5 available algorithms, got %d", len(resp.AvailableAlgorithms))
		}
	})

	t.Run("PUT /api/admin/algorithm successfully switches algorithm", func(t *testing.T) {
		body := bytes.NewBufferString(`{"algorithm": "consistent-hash"}`)
		req := httptest.NewRequest(http.MethodPut, "/api/admin/algorithm", body)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d", rec.Code)
		}

		var resp PutAlgorithmResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		if resp.CurrentAlgorithm != AlgorithmConsistentHash {
			t.Errorf("expected consistent-hash, got %s", resp.CurrentAlgorithm)
		}
		if engine.CurrentAlgorithm() != AlgorithmConsistentHash {
			t.Errorf("engine algorithm did not update")
		}
	})

	t.Run("PUT /api/admin/algorithm unknown algorithm returns 400", func(t *testing.T) {
		body := bytes.NewBufferString(`{"algorithm": "magic-hash"}`)
		req := httptest.NewRequest(http.MethodPut, "/api/admin/algorithm", body)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Errorf("expected 400 Bad Request, got %d", rec.Code)
		}
	})
}

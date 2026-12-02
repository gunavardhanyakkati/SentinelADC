package routing

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/backend"
)

// Sentinel errors for RoutingEngine operations.
var (
	ErrNoHealthyBackends = errors.New("no healthy backends available in pool")
)

// SelectionResult encapsulates the selected backend, acquisition release closure, and diagnostic metadata.
type SelectionResult struct {
	Backend   *backend.Backend
	Release   func()
	Algorithm string
	Reason    string
}

// Engine coordinates request routing and load balancing across a backend Pool.
type Engine struct {
	pool    *backend.Pool
	factory *StrategyFactory

	mu        sync.RWMutex
	algorithm string
	strategy  Strategy
}

// NewEngine initializes a new RoutingEngine.
func NewEngine(pool *backend.Pool, defaultAlgorithm string, scores MetricsScoreProvider) (*Engine, error) {
	if defaultAlgorithm == "" {
		defaultAlgorithm = AlgorithmRoundRobin
	}

	factory := NewStrategyFactory(scores)
	strat, err := factory.GetStrategy(defaultAlgorithm)
	if err != nil {
		return nil, err
	}

	return &Engine{
		pool:      pool,
		factory:   factory,
		algorithm: defaultAlgorithm,
		strategy:  strat,
	}, nil
}

// CurrentAlgorithm returns the currently active algorithm name.
func (e *Engine) CurrentAlgorithm() string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.algorithm
}

// SetAlgorithm dynamically switches the active load balancing algorithm.
func (e *Engine) SetAlgorithm(name string) error {
	strat, err := e.factory.GetStrategy(name)
	if err != nil {
		return err
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	e.algorithm = name
	e.strategy = strat
	return nil
}

// SelectAndAcquire selects a backend from the pool using the active strategy and atomically acquires it.
// If the chosen backend becomes unroutable before acquisition (e.g., due to concurrent drain or removal),
// it retries candidate selection among remaining candidates.
//
// Concurrency Guarantees:
// 1. The global pool mutex is NOT held during strategy execution or acquisition.
// 2. The strategy lock (if any) is held only during selection calculation.
// 3. Final acquisition is validated atomically by Backend.TryAcquireForRouting().
// 4. Returns a SelectionResult containing the release closure, which the caller MUST call when finished.
func (e *Engine) SelectAndAcquire(r *http.Request) (*SelectionResult, error) {
	return e.SelectAndAcquireExcluding(r, nil)
}

// SelectAndAcquireExcluding selects and acquires a routable backend while excluding any backend IDs
// in excluded (e.g., backends that have already failed during an in-progress retry sequence).
func (e *Engine) SelectAndAcquireExcluding(r *http.Request, excluded map[string]struct{}) (*SelectionResult, error) {
	candidates := e.pool.RoutableBackends()
	if len(candidates) == 0 {
		return nil, ErrNoHealthyBackends
	}

	e.mu.RLock()
	alg := e.algorithm
	strat := e.strategy
	e.mu.RUnlock()

	// Make a working copy of candidate slice excluding previously failed backends
	available := make([]*backend.Backend, 0, len(candidates))
	for _, c := range candidates {
		if len(excluded) > 0 {
			if _, skip := excluded[c.ID()]; skip {
				continue
			}
		}
		available = append(available, c)
	}
	if len(available) == 0 {
		return nil, ErrNoHealthyBackends
	}

	var lastReason string

	for len(available) > 0 {
		chosen, reason := strat.Select(available, r)
		if chosen == nil {
			return nil, ErrNoHealthyBackends
		}
		lastReason = reason

		release, err := chosen.TryAcquireForRouting()
		if err == nil {
			return &SelectionResult{
				Backend:   chosen,
				Release:   release,
				Algorithm: alg,
				Reason:    reason,
			}, nil
		}

		// Chosen candidate failed acquisition (e.g. concurrent drain or admin disable).
		// Exclude this candidate and retry with remaining available candidates.
		remaining := make([]*backend.Backend, 0, len(available)-1)
		for _, b := range available {
			if b.ID() != chosen.ID() {
				remaining = append(remaining, b)
			}
		}
		available = remaining
	}

	return nil, fmt.Errorf("%w: all candidates failed acquisition (last reason: %s)", ErrNoHealthyBackends, lastReason)
}

// Pool returns the underlying backend Pool.
func (e *Engine) Pool() *backend.Pool {
	return e.pool
}

// --- Admin HTTP API Handler ---

// AdminHandler handles algorithm inspection and switching over HTTP:
// - GET /api/admin/algorithm
// - PUT /api/admin/algorithm
type AdminHandler struct {
	engine *Engine
}

// NewAdminHandler creates an AdminHandler.
func NewAdminHandler(engine *Engine) *AdminHandler {
	return &AdminHandler{engine: engine}
}

// RegisterRoutes registers algorithm admin endpoints on the provided ServeMux.
func (h *AdminHandler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/admin/algorithm", h.HandleGetAlgorithm)
	mux.HandleFunc("PUT /api/admin/algorithm", h.HandlePutAlgorithm)
}

// GetAlgorithmResponse matches Node GET /api/admin/algorithm:
// { currentAlgorithm: "...", availableAlgorithms: [...] }
type GetAlgorithmResponse struct {
	CurrentAlgorithm    string   `json:"currentAlgorithm"`
	AvailableAlgorithms []string `json:"availableAlgorithms"`
}

// HandleGetAlgorithm returns the current algorithm and list of available algorithms.
func (h *AdminHandler) HandleGetAlgorithm(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(GetAlgorithmResponse{
		CurrentAlgorithm:    h.engine.CurrentAlgorithm(),
		AvailableAlgorithms: AvailableAlgorithms(),
	})
}

// PutAlgorithmRequest matches Node PUT /api/admin/algorithm: { algorithm: "..." }
type PutAlgorithmRequest struct {
	Algorithm string `json:"algorithm"`
}

// PutAlgorithmResponse matches Node PUT /api/admin/algorithm response on success.
type PutAlgorithmResponse struct {
	Message          string `json:"message"`
	CurrentAlgorithm string `json:"currentAlgorithm"`
}

// HandlePutAlgorithm dynamically switches the active load balancing algorithm.
func (h *AdminHandler) HandlePutAlgorithm(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	var reqBody PutAlgorithmRequest
	if err := json.NewDecoder(r.Body).Decode(&reqBody); err != nil || reqBody.Algorithm == "" {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error": "Missing required field: \"algorithm\"",
		})
		return
	}

	if err := h.engine.SetAlgorithm(reqBody.Algorithm); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error": err.Error(),
		})
		return
	}

	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(PutAlgorithmResponse{
		Message:          fmt.Sprintf("Load balancing algorithm successfully switched to %s", reqBody.Algorithm),
		CurrentAlgorithm: h.engine.CurrentAlgorithm(),
	})
}

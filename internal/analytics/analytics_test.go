package analytics

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/config"
)

func TestCollectorSaturationAndBoundedFlush(t *testing.T) {
	cfg := config.DefaultConfig().Mongo
	cfg.URI = "offline"
	store := NewStore(cfg, nil, time.Now)

	// Queue size 5, large batch/interval so items sit in queue until Stop()
	col := NewCollector(store, 5, 100, 10*time.Second, time.Now)

	// Enqueue 12 items -> 5 queued, 7 dropped immediately without blocking
	for i := 0; i < 12; i++ {
		col.Enqueue(RequestLog{
			RequestID:  fmt.Sprintf("req-%d", i),
			Timestamp:  time.Now().UTC(),
			Method:     "GET",
			Path:       "/items",
			StatusCode: 200,
			LatencyMs:  5.0,
		})
	}

	if col.Dropped() != 7 {
		t.Fatalf("expected 7 dropped events on saturation, got %d", col.Dropped())
	}

	// Stop flushes the 5 queued items within deadline
	col.Stop(2 * time.Second)
	logsCount, _ := store.MemoryCounts()
	if logsCount != 5 {
		t.Fatalf("expected 5 flushed logs after Stop, got %d", logsCount)
	}

	// Enqueue after Stop must be dropped immediately
	col.Enqueue(RequestLog{RequestID: "after-stop"})
	if col.Dropped() != 8 {
		t.Fatalf("expected 8 dropped after Stop, got %d", col.Dropped())
	}
}

func TestIdempotentAggregationAndMemoryLimits(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 5, 30, 0, time.UTC)
	nowFn := func() time.Time { return now }

	cfg := config.DefaultConfig().Mongo
	cfg.URI = "offline"
	store := NewStore(cfg, nil, nowFn)

	bucketTime := now.Truncate(time.Minute)
	store.InsertBatch(context.Background(), []RequestLog{
		{RequestID: "1", Timestamp: bucketTime.Add(5 * time.Second), Method: "GET", Path: "/a", StatusCode: 200, LatencyMs: 10, BackendID: "backend-1", CacheStatus: "MISS", BytesTransferred: 100},
		{RequestID: "2", Timestamp: bucketTime.Add(10 * time.Second), Method: "GET", Path: "/a", StatusCode: 500, LatencyMs: 30, BackendID: "backend-1", CacheStatus: "HIT", BytesTransferred: 200},
	})

	worker := NewWorker(store, 10*time.Second, nil, nowFn)
	// Run rollup twice for the same minute bucket -> must upsert idempotently without double-counting
	worker.RunOnce(context.Background())
	worker.RunOnce(context.Background())

	_, aggCount := store.MemoryCounts()
	if aggCount != 1 {
		t.Fatalf("expected exactly 1 aggregate bucket after repeated rollups, got %d", aggCount)
	}

	hist, dbConn, err := store.QueryHistorical(context.Background(), bucketTime.Add(-time.Hour))
	if err != nil || dbConn || len(hist) != 1 {
		t.Fatalf("unexpected historical query result: len=%d dbConn=%v err=%v", len(hist), dbConn, err)
	}
	if hist[0].RequestCount != 2 || hist[0].AverageLatencyMs != 20 || hist[0].ErrorRate != 50 || hist[0].CacheHitRatio != 50 {
		t.Fatalf("unexpected bucket metrics: %+v", hist[0])
	}

	// Verify realtime & backend queries
	rt, _, _ := store.QueryRealtime(context.Background(), now.Add(-5*time.Minute), 5*time.Minute)
	if rt.TotalRequests != 2 || rt.SuccessRate != 50 {
		t.Fatalf("unexpected realtime summary: %+v", rt)
	}
	be, _, _ := store.QueryBackends(context.Background(), now.Add(-30*time.Minute))
	if len(be) != 1 || be[0].BackendID != "backend-1" || be[0].RequestCount != 2 || be[0].ErrorCount != 1 {
		t.Fatalf("unexpected backend analytics: %+v", be)
	}

	// Verify memory log cap (1000) and aggregate cap (60)
	batch := make([]RequestLog, 1200)
	for i := range batch {
		batch[i] = RequestLog{RequestID: fmt.Sprintf("cap-%d", i), Timestamp: now}
	}
	store.InsertBatch(context.Background(), batch)
	for i := 0; i < 70; i++ {
		store.upsertMemoryAggregate(AggregateBucket{TimeBucket: bucketTime.Add(time.Duration(i) * time.Minute)})
	}
	logsCount, aggCount := store.MemoryCounts()
	if logsCount != defaultMemoryLogCap || aggCount != defaultMemoryAggregateCap {
		t.Fatalf("expected memory caps (%d, %d), got (%d, %d)", defaultMemoryLogCap, defaultMemoryAggregateCap, logsCount, aggCount)
	}
}

func TestAnalyticsHTTPHandlers(t *testing.T) {
	cfg := config.DefaultConfig().Mongo
	cfg.URI = "offline"
	store := NewStore(cfg, nil, time.Now)
	h := NewHandler(store, time.Now)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux, nil)

	for _, path := range []string{"/api/analytics/realtime", "/api/analytics/historical", "/api/analytics/backends"} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 for %s, got %d", path, rec.Code)
		}
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("invalid JSON on %s: %v", path, err)
		}
		if body["dbConnected"] != false {
			t.Fatalf("expected dbConnected=false in offline mode for %s, got %v", path, body["dbConnected"])
		}
	}
}

func TestMongoAnalytics_Integration(t *testing.T) {
	uri := os.Getenv("MONGO_URI")
	if uri == "" || uri == "offline" {
		t.Skip("Skipping live MongoDB integration test: MONGO_URI not set or offline")
	}

	cfg := config.DefaultConfig().Mongo
	cfg.URI = uri
	store := NewStore(cfg, nil, time.Now)
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = store.Close(ctx)
	}()

	if !store.IsMongoConnected() {
		t.Skip("Skipping live MongoDB integration test: MongoDB unreachable")
	}

	now := time.Now().UTC()
	store.InsertBatch(context.Background(), []RequestLog{
		{RequestID: "mongo-it-1", Timestamp: now, Method: "GET", Path: "/it", StatusCode: 200, LatencyMs: 12.5, BackendID: "backend-1", CacheStatus: "MISS", BytesTransferred: 64},
	})
	if err := store.RollupMinute(context.Background(), now); err != nil {
		t.Fatalf("RollupMinute failed: %v", err)
	}
}

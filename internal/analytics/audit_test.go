package analytics

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/config"
)

func TestAudit_LateArrivingAndBoundaryTimestamps(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 1, 1, 0, time.UTC)
	var mu sync.Mutex
	nowFn := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}

	cfg := config.DefaultConfig().Mongo
	cfg.URI = "offline"
	store := NewStore(cfg, nil, nowFn)

	b1200 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	b1201 := time.Date(2026, 1, 1, 12, 1, 0, 0, time.UTC)

	// Insert event at 12:00:59.900 (belongs to 12:00) and exact boundary 12:01:00.000 (belongs to 12:01)
	store.InsertBatch(context.Background(), []RequestLog{
		{RequestID: "e1", Timestamp: b1200.Add(59*time.Second + 900*time.Millisecond), Method: "GET", Path: "/a", StatusCode: 200, LatencyMs: 10},
		{RequestID: "e2", Timestamp: b1201, Method: "GET", Path: "/a", StatusCode: 200, LatencyMs: 20},
	})

	worker := NewWorker(store, 10*time.Second, nil, nowFn)
	worker.RunOnce(context.Background())

	hist, _, err := store.QueryHistorical(context.Background(), b1200.Add(-time.Minute))
	if err != nil || len(hist) != 2 {
		t.Fatalf("expected 2 buckets (12:00 complete, 12:01 partial), got %d (err=%v)", len(hist), err)
	}
	if !hist[0].TimeBucket.Equal(b1200) || hist[0].RequestCount != 1 || !hist[0].IsComplete {
		t.Fatalf("expected 12:00 bucket complete with 1 req, got %+v", hist[0])
	}
	if !hist[1].TimeBucket.Equal(b1201) || hist[1].RequestCount != 1 || hist[1].IsComplete {
		t.Fatalf("expected 12:01 bucket incomplete with 1 req, got %+v", hist[1])
	}

	// Late-arriving event for 12:00:58.000 arrives at 12:01:05 -> next RunOnce updates 12:00 without double-counting
	store.InsertBatch(context.Background(), []RequestLog{
		{RequestID: "late", Timestamp: b1200.Add(58 * time.Second), Method: "GET", Path: "/a", StatusCode: 500, LatencyMs: 30},
	})
	worker.RunOnce(context.Background())

	hist2, _, _ := store.QueryHistorical(context.Background(), b1200.Add(-time.Minute))
	if hist2[0].RequestCount != 2 || hist2[0].ErrorRate != 50 {
		t.Fatalf("expected late event incorporated (count=2, errRate=50), got %+v", hist2[0])
	}
}

func TestAudit_ConcurrentRollupAndRepeatedClose(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 30, 0, time.UTC)
	cfg := config.DefaultConfig().Mongo
	cfg.URI = "offline"
	store := NewStore(cfg, nil, func() time.Time { return now })
	worker := NewWorker(store, 10*time.Second, nil, func() time.Time { return now })
	col := NewCollector(store, 256, 32, 50*time.Millisecond, func() time.Time { return now })

	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 30; i++ {
				col.Enqueue(RequestLog{
					RequestID:  fmt.Sprintf("c-%d-%d", id, i),
					Timestamp:  now,
					Method:     "GET",
					Path:       "/p",
					StatusCode: 200,
					LatencyMs:  5,
					BackendID:  "backend-1",
				})
				worker.RunOnce(context.Background())
				_, _, _ = store.QueryRealtime(context.Background(), now.Add(-5*time.Minute), 5*time.Minute)
				_, _, _ = store.QueryHistorical(context.Background(), now.Add(-time.Hour))
				_, _, _ = store.QueryBackends(context.Background(), now.Add(-30*time.Minute))
			}
		}(g)
	}
	wg.Wait()

	// Repeated Stop / Close calls must be idempotent and safe
	col.Stop(time.Second)
	col.Stop(time.Second)
	worker.Stop()
	worker.Stop()
	_ = store.Close(context.Background())
	_ = store.Close(context.Background())
}

func TestAudit_WorkerStopWithContextBoundedDeadline(t *testing.T) {
	cfg := config.DefaultConfig().Mongo
	cfg.URI = "offline"
	store := NewStore(cfg, nil, time.Now)
	worker := NewWorker(store, 10*time.Millisecond, nil, time.Now)
	worker.Start()

	// Verify StopWithContext completes cleanly and is safe on repeated calls
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	worker.StopWithContext(ctx)
	if time.Since(start) > time.Second {
		t.Fatalf("expected StopWithContext to return promptly, took %v", time.Since(start))
	}

	// Simulate an already-canceled context with an in-flight RunOnce
	w2 := NewWorker(store, time.Hour, nil, time.Now)
	w2.wg.Add(1)
	unblocked := make(chan struct{})
	go func() {
		defer w2.wg.Done()
		<-w2.runCtx.Done()
		close(unblocked)
	}()

	expiredCtx, expiredCancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer expiredCancel()
	start2 := time.Now()
	w2.StopWithContext(expiredCtx)
	<-unblocked
	if time.Since(start2) > time.Second {
		t.Fatalf("expected StopWithContext to cancel blocked rollup within deadline, took %v", time.Since(start2))
	}
}

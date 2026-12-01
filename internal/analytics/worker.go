package analytics

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

const DefaultRollupInterval = 10 * time.Second

// Worker periodically rolls up raw request_logs into 1-minute idempotent
// analytics_aggregates buckets.
type Worker struct {
	store    *Store
	interval time.Duration
	logger   *slog.Logger
	nowFn    func() time.Time

	runCtx    context.Context
	runCancel context.CancelFunc

	stopOnce sync.Once
	stopCh   chan struct{}
	wg       sync.WaitGroup
}

// NewWorker creates a background 1-minute aggregation Worker.
func NewWorker(store *Store, interval time.Duration, logger *slog.Logger, nowFn func() time.Time) *Worker {
	if interval <= 0 {
		interval = DefaultRollupInterval
	}
	if logger == nil {
		logger = slog.Default()
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	runCtx, runCancel := context.WithCancel(context.Background())
	return &Worker{
		store:     store,
		interval:  interval,
		logger:    logger,
		nowFn:     nowFn,
		runCtx:    runCtx,
		runCancel: runCancel,
		stopCh:    make(chan struct{}),
	}
}

// Start launches the background rollup ticker goroutine.
func (w *Worker) Start() {
	w.wg.Add(1)
	go func() {
		defer w.wg.Done()
		ticker := time.NewTicker(w.interval)
		defer ticker.Stop()

		for {
			select {
			case <-ticker.C:
				w.RunOnce(w.runCtx)
			case <-w.stopCh:
				return
			}
		}
	}()
}

// RunOnce executes idempotent rollups for both the previous minute bucket (capturing
// any late-flushed events near minute boundaries) and the current minute bucket.
func (w *Worker) RunOnce(ctx context.Context) {
	if w.store == nil {
		return
	}
	bucketTime := w.nowFn().UTC().Truncate(time.Minute)
	prevBucket := bucketTime.Add(-time.Minute)
	if err := w.store.RollupMinute(ctx, prevBucket); err != nil {
		w.logger.Warn("Analytics previous-minute rollup failed", slog.Any("error", err))
	}
	if err := w.store.RollupMinute(ctx, bucketTime); err != nil {
		w.logger.Warn("Analytics current-minute rollup failed", slog.Any("error", err))
	}
}

// Stop signals the rollup worker to stop and waits for any active rollup to finish.
func (w *Worker) Stop() {
	w.StopWithContext(context.Background())
}

// StopWithContext signals the rollup worker to stop, canceling any in-flight rollup
// if ctx expires so shutdown stays bounded by the caller's deadline.
func (w *Worker) StopWithContext(ctx context.Context) {
	w.stopOnce.Do(func() {
		close(w.stopCh)
	})

	done := make(chan struct{})
	go func() {
		w.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		if w.runCancel != nil {
			w.runCancel()
		}
	case <-ctx.Done():
		if w.runCancel != nil {
			w.runCancel()
		}
		select {
		case <-done:
		case <-time.After(100 * time.Millisecond):
		}
	}
}

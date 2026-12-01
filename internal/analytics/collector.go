package analytics

import (
	"context"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/cache"
	"github.com/gunavardhanyakkati/sentinel-adc/internal/observability"
)

// Collector is a bounded, non-blocking async telemetry collector that batches
// RequestLogs to Store without ever delaying proxy request handling.
type Collector struct {
	store         *Store
	batchSize     int
	flushInterval time.Duration
	nowFn         func() time.Time

	ch      chan RequestLog
	closed  atomic.Bool
	dropped atomic.Int64

	stopOnce        sync.Once
	stopCh          chan struct{}
	doneCh          chan struct{}
	shutdownTimeout atomic.Int64
}

// NewCollector creates a bounded async analytics Collector.
func NewCollector(store *Store, queueSize, batchSize int, flushInterval time.Duration, nowFn func() time.Time) *Collector {
	if queueSize <= 0 {
		queueSize = 4096
	}
	if batchSize <= 0 {
		batchSize = 100
	}
	if flushInterval <= 0 {
		flushInterval = time.Second
	}
	if nowFn == nil {
		nowFn = time.Now
	}

	c := &Collector{
		store:         store,
		batchSize:     batchSize,
		flushInterval: flushInterval,
		nowFn:         nowFn,
		ch:            make(chan RequestLog, queueSize),
		stopCh:        make(chan struct{}),
		doneCh:        make(chan struct{}),
	}
	go c.run()
	return c
}

// Enqueue attempts to enqueue a RequestLog without blocking.
// If the queue is full or the collector is stopped, it increments Dropped() and returns immediately.
func (c *Collector) Enqueue(ev RequestLog) {
	if c.closed.Load() {
		c.dropped.Add(1)
		return
	}
	select {
	case c.ch <- ev:
	default:
		c.dropped.Add(1)
	}
}

// Dropped returns the total number of dropped analytics events.
func (c *Collector) Dropped() int64 {
	return c.dropped.Load()
}

// Middleware records HTTP transaction telemetry into the bounded queue after each request completes.
func (c *Collector) Middleware() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := c.nowFn()
			rw := observability.NewResponseWriterWrapper(w)
			next.ServeHTTP(rw, r)

			reqID := observability.RequestIDFromContext(r.Context())
			if reqID == "" {
				reqID = rw.Header().Get("X-Request-ID")
			}

			c.Enqueue(RequestLog{
				RequestID:        reqID,
				Timestamp:        c.nowFn().UTC(),
				Method:           r.Method,
				Path:             r.URL.Path,
				StatusCode:       rw.StatusCode,
				LatencyMs:        round2(float64(c.nowFn().Sub(start).Nanoseconds()) / 1e6),
				BackendID:        rw.Header().Get("X-Backend-ID"),
				CacheStatus:      rw.Header().Get(cache.HeaderCacheStatus),
				BytesTransferred: rw.BytesWritten,
			})
		})
	}
}

func (c *Collector) run() {
	defer close(c.doneCh)
	ticker := time.NewTicker(c.flushInterval)
	defer ticker.Stop()

	batch := make([]RequestLog, 0, c.batchSize)
	flush := func(ctx context.Context) {
		if len(batch) == 0 {
			return
		}
		if c.store != nil {
			c.store.InsertBatch(ctx, batch)
		}
		batch = batch[:0]
	}

	for {
		select {
		case ev := <-c.ch:
			batch = append(batch, ev)
			if len(batch) >= c.batchSize {
				flush(context.Background())
			}
		case <-ticker.C:
			flush(context.Background())
		case <-c.stopCh:
			// Drain remaining queued items within bounded shutdown deadline
			dl := time.Duration(c.shutdownTimeout.Load())
			if dl <= 0 {
				dl = 3 * time.Second
			}
			drainCtx, cancel := context.WithTimeout(context.Background(), dl)
			for {
				select {
				case ev := <-c.ch:
					batch = append(batch, ev)
					if len(batch) >= c.batchSize {
						flush(drainCtx)
					}
				default:
					flush(drainCtx)
					cancel()
					return
				}
			}
		}
	}
}

// Stop stops accepting new events and waits up to timeout for queued events to flush.
// Any events still remaining if timeout expires are counted as dropped.
func (c *Collector) Stop(timeout time.Duration) {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	c.stopOnce.Do(func() {
		c.shutdownTimeout.Store(int64(timeout))
		c.closed.Store(true)
		close(c.stopCh)

		select {
		case <-c.doneCh:
		case <-time.After(timeout):
			// Count any un-drained items remaining in the channel as dropped
			remaining := len(c.ch)
			if remaining > 0 {
				c.dropped.Add(int64(remaining))
			}
		}
	})
}

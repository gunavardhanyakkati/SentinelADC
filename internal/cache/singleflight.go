package cache

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
)

const defaultMaxSingleflightWaiters = 1024

var errTooManyWaiters = errors.New("singleflight: max waiters exceeded")

type sfCall struct {
	done    chan struct{}
	entry   *Entry
	err     error
	waiters atomic.Int32
}

// singleflightGroup coalesces concurrent cache-miss fetches for the same key.
// Waiting callers block on their own goroutine with independent context cancellation;
// canceling a waiter never cancels the leader's upstream fetch.
type singleflightGroup struct {
	mu         sync.Mutex
	calls      map[string]*sfCall
	maxWaiters int32
}

func newSingleflightGroup(maxWaiters int32) *singleflightGroup {
	if maxWaiters <= 0 {
		maxWaiters = defaultMaxSingleflightWaiters
	}
	return &singleflightGroup{
		calls:      make(map[string]*sfCall),
		maxWaiters: maxWaiters,
	}
}

// acquire either joins an in-flight call as a waiter or registers the caller as the leader.
// If isLeader is true, the caller MUST invoke finish(entry, err) when done.
func (g *singleflightGroup) acquire(ctx context.Context, key string) (entry *Entry, isLeader bool, finish func(*Entry, error), err error) {
	g.mu.Lock()
	if c, ok := g.calls[key]; ok {
		if c.waiters.Load() >= g.maxWaiters {
			g.mu.Unlock()
			return nil, false, nil, errTooManyWaiters
		}
		c.waiters.Add(1)
		g.mu.Unlock()

		select {
		case <-c.done:
			c.waiters.Add(-1)
			if c.entry != nil {
				return c.entry.Clone(), false, nil, c.err
			}
			return nil, false, nil, c.err
		case <-ctx.Done():
			c.waiters.Add(-1)
			return nil, false, nil, ctx.Err()
		}
	}

	c := &sfCall{done: make(chan struct{})}
	g.calls[key] = c
	g.mu.Unlock()

	var once sync.Once
	finish = func(res *Entry, callErr error) {
		once.Do(func() {
			if res != nil {
				c.entry = res.Clone()
			}
			c.err = callErr

			g.mu.Lock()
			if g.calls[key] == c {
				delete(g.calls, key)
			}
			g.mu.Unlock()

			close(c.done)
		})
	}

	return nil, true, finish, nil
}

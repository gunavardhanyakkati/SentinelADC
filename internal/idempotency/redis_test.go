package idempotency

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

func newTestRedisStore(t *testing.T) (*RedisStore, *redis.Client) {
	t.Helper()
	host := os.Getenv("REDIS_HOST")
	if host == "" || host == "offline" {
		t.Skip("REDIS_HOST not set or offline; skipping live Redis idempotency tests")
	}
	port := os.Getenv("REDIS_PORT")
	if port == "" {
		port = "6379"
	}
	rdb := redis.NewClient(&redis.Options{
		Addr:        fmt.Sprintf("%s:%s", host, port),
		DialTimeout: 500 * time.Millisecond,
	})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := rdb.Ping(ctx).Err(); err != nil {
		_ = rdb.Close()
		t.Skipf("Redis unreachable (%v); skipping live Redis idempotency tests", err)
	}
	t.Cleanup(func() { _ = rdb.Close() })
	return NewRedisStore(rdb, nil), rdb
}

func TestRedisStore_Integration(t *testing.T) {
	store, rdb := newTestRedisStore(t)
	ctx := context.Background()
	key := fmt.Sprintf("sentinel:idempotency:test:%d", time.Now().UnixNano())
	defer func() { _ = rdb.Del(context.Background(), key).Err() }()

	// Concurrent acquisition across simulated gateway instances
	var wg sync.WaitGroup
	var winners int
	var mu sync.Mutex
	var winLease AcquireResult
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			res, err := store.Acquire(ctx, key, "fp-1", fmt.Sprintf("owner-%d", idx), 2*time.Second, 10*time.Second)
			if err != nil {
				t.Errorf("Acquire error: %v", err)
				return
			}
			if res.Outcome == OutcomeAcquired {
				mu.Lock()
				winners++
				winLease = res
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	if winners != 1 {
		t.Fatalf("expected exactly 1 Redis winner, got %d", winners)
	}

	// Complete and replay
	if err := store.Complete(ctx, key, winLease.OwnerToken, winLease.Version, http.StatusCreated, http.Header{"Content-Type": {"application/json"}}, []byte(`{"id":"1"}`), false, 10*time.Second); err != nil {
		t.Fatalf("Complete failed: %v", err)
	}
	replayRes, err := store.Acquire(ctx, key, "fp-1", "other-owner", 2*time.Second, 10*time.Second)
	if err != nil || replayRes.Outcome != OutcomeReplay || replayRes.Replay == nil || string(replayRes.Replay.Body) != `{"id":"1"}` {
		t.Fatalf("expected Redis replay, got %+v err=%v", replayRes, err)
	}

	// Stale owner rejected
	if err := store.Complete(ctx, key, "stale-owner", 1, http.StatusOK, nil, nil, false, 10*time.Second); !errors.Is(err, ErrStaleOwner) {
		t.Fatalf("expected ErrStaleOwner, got %v", err)
	}
}

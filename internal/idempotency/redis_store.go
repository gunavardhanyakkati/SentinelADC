package idempotency

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"
)

// acquireLuaScript atomically acquires or inspects a distributed idempotency record.
// KEYS[1] = scopedKey
// ARGV[1] = fingerprint
// ARGV[2] = ownerToken
// ARGV[3] = leaseTTLMs
// ARGV[4] = nowMs (optional positive override for deterministic tests; 0 => Redis TIME)
//
// Return array: { statusCode, version, responseJSON }
//
//	1 = ACQUIRED
//	2 = REPLAY (responseJSON populated)
//	3 = IN_PROGRESS
//	4 = CONFLICT (different fingerprint)
//	5 = FAILED
var acquireLuaScript = redis.NewScript(`
local key = KEYS[1]
local fp = ARGV[1]
local owner = ARGV[2]
local leaseMs = tonumber(ARGV[3]) or 30000
local nowMs = tonumber(ARGV[4])
if not nowMs or nowMs <= 0 then
  local t = redis.call('TIME')
  nowMs = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
end

local data = redis.call('HMGET', key, 'state', 'fp', 'owner', 'version', 'expiresAt', 'response')
local state = data[1]
if not state then
  local exp = nowMs + leaseMs
  redis.call('HSET', key,
    'state', 'IN_PROGRESS',
    'fp', fp,
    'owner', owner,
    'version', 1,
    'createdAt', nowMs,
    'expiresAt', exp
  )
  redis.call('PEXPIRE', key, leaseMs)
  return {1, 1, ''}
end

local existingFP = data[2] or ''
local version = tonumber(data[4]) or 1
if existingFP ~= fp then
  return {4, version, ''}
end

if state == 'COMPLETED' then
  return {2, version, data[6] or ''}
end

if state == 'FAILED' then
  return {5, version, ''}
end

local expiresAt = tonumber(data[5]) or 0
if state == 'RETRYABLE' or (state == 'IN_PROGRESS' and nowMs >= expiresAt) then
  version = version + 1
  local exp = nowMs + leaseMs
  redis.call('HSET', key,
    'state', 'IN_PROGRESS',
    'owner', owner,
    'version', version,
    'expiresAt', exp
  )
  redis.call('PEXPIRE', key, leaseMs)
  return {1, version, ''}
end

return {3, version, ''}
`)

// transitionLuaScript atomically transitions an owned record using (ownerToken, version) fencing.
// KEYS[1] = scopedKey
// ARGV[1] = expectedOwner
// ARGV[2] = expectedVersion
// ARGV[3] = action ("COMPLETE" | "RETRYABLE" | "FAILED" | "RELEASE")
// ARGV[4] = ttlMs
// ARGV[5] = nowMs (0 => Redis TIME)
// ARGV[6] = responseJSON (for COMPLETE)
//
// Returns 1 on success, 0 on stale owner / version mismatch / missing record.
var transitionLuaScript = redis.NewScript(`
local key = KEYS[1]
local expectedOwner = ARGV[1]
local expectedVersion = tonumber(ARGV[2])
local action = ARGV[3]
local ttlMs = tonumber(ARGV[4]) or 86400000
local nowMs = tonumber(ARGV[5])
local respJSON = ARGV[6] or ''

if not nowMs or nowMs <= 0 then
  local t = redis.call('TIME')
  nowMs = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
end

local data = redis.call('HMGET', key, 'state', 'owner', 'version')
local state = data[1]
if not state then
  return 0
end
local owner = data[2] or ''
local version = tonumber(data[3]) or 0
if owner ~= expectedOwner or version ~= expectedVersion then
  return 0
end

if action == 'RELEASE' then
  if state == 'IN_PROGRESS' then
    redis.call('DEL', key)
  end
  return 1
end

local exp = nowMs + ttlMs
if action == 'COMPLETE' then
  redis.call('HSET', key, 'state', 'COMPLETED', 'expiresAt', exp, 'response', respJSON)
  redis.call('PEXPIRE', key, ttlMs)
  return 1
elseif action == 'RETRYABLE' then
  redis.call('HSET', key, 'state', 'RETRYABLE', 'expiresAt', exp)
  redis.call('PEXPIRE', key, ttlMs)
  return 1
elseif action == 'FAILED' then
  redis.call('HSET', key, 'state', 'FAILED', 'expiresAt', exp)
  redis.call('PEXPIRE', key, ttlMs)
  return 1
end

return 0
`)

// RedisStore implements Store backed by atomic Redis Lua scripts and fencing tokens.
type RedisStore struct {
	client *redis.Client
	nowFn  func() time.Time // nil in production so Redis TIME is authoritative
}

// NewRedisStore creates a RedisStore reusing an existing *redis.Client.
func NewRedisStore(client *redis.Client, nowFn func() time.Time) *RedisStore {
	return &RedisStore{
		client: client,
		nowFn:  nowFn,
	}
}

func (r *RedisStore) nowMsArg() int64 {
	if r.nowFn == nil {
		return 0
	}
	return r.nowFn().UnixMilli()
}

// Acquire atomically claims ownership of scopedKey in Redis.
func (r *RedisStore) Acquire(ctx context.Context, scopedKey, fingerprint, ownerToken string, leaseTTL, recordTTL time.Duration) (AcquireResult, error) {
	if r.client == nil {
		return AcquireResult{}, ErrStoreUnavailable
	}
	if leaseTTL <= 0 {
		leaseTTL = 30 * time.Second
	}

	res, err := acquireLuaScript.Run(ctx, r.client, []string{scopedKey},
		fingerprint,
		ownerToken,
		leaseTTL.Milliseconds(),
		r.nowMsArg(),
	).Result()
	if err != nil {
		return AcquireResult{}, err
	}

	arr, ok := res.([]any)
	if !ok || len(arr) < 3 {
		return AcquireResult{}, ErrStoreUnavailable
	}

	code, _ := toInt64(arr[0])
	version, _ := toInt64(arr[1])
	respStr, _ := arr[2].(string)

	switch code {
	case 1:
		return AcquireResult{
			Outcome:    OutcomeAcquired,
			OwnerToken: ownerToken,
			Version:    version,
		}, nil
	case 2:
		var replay ReplayResponse
		if respStr != "" {
			if err := json.Unmarshal([]byte(respStr), &replay); err != nil {
				return AcquireResult{}, err
			}
		}
		return AcquireResult{
			Outcome: OutcomeReplay,
			Version: version,
			Replay:  &replay,
		}, nil
	case 3:
		return AcquireResult{
			Outcome: OutcomeInProgress,
			Version: version,
		}, nil
	case 4:
		return AcquireResult{
			Outcome: OutcomeConflict,
			Version: version,
		}, nil
	case 5:
		return AcquireResult{
			Outcome: OutcomeFailed,
			Version: version,
		}, nil
	default:
		return AcquireResult{}, ErrStoreUnavailable
	}
}

// Get retrieves an idempotency record from Redis.
func (r *RedisStore) Get(ctx context.Context, scopedKey string) (*Record, error) {
	if r.client == nil {
		return nil, ErrStoreUnavailable
	}
	vals, err := r.client.HGetAll(ctx, scopedKey).Result()
	if err != nil {
		return nil, err
	}
	if len(vals) == 0 {
		return nil, ErrRecordNotFound
	}
	ver, _ := strconv.ParseInt(vals["version"], 10, 64)
	createdMs, _ := strconv.ParseInt(vals["createdAt"], 10, 64)
	expMs, _ := strconv.ParseInt(vals["expiresAt"], 10, 64)

	rec := &Record{
		ScopedKey:   scopedKey,
		Fingerprint: vals["fp"],
		State:       RecordState(vals["state"]),
		OwnerToken:  vals["owner"],
		Version:     ver,
		CreatedAt:   time.UnixMilli(createdMs),
		ExpiresAt:   time.UnixMilli(expMs),
	}
	if rawResp := vals["response"]; rawResp != "" {
		var replay ReplayResponse
		if err := json.Unmarshal([]byte(rawResp), &replay); err == nil {
			rec.Response = &replay
		}
	}
	return rec, nil
}

// Complete marks the record COMPLETED in Redis if ownerToken and version match.
func (r *RedisStore) Complete(ctx context.Context, scopedKey, ownerToken string, version int64, status int, headers http.Header, body []byte, oversized bool, recordTTL time.Duration) error {
	if r.client == nil {
		return ErrStoreUnavailable
	}
	if recordTTL <= 0 {
		recordTTL = 24 * time.Hour
	}
	var storedBody []byte
	if !oversized && len(body) > 0 {
		storedBody = body
	}
	replay := ReplayResponse{
		StatusCode:  status,
		Headers:     FilterReplayHeaders(headers),
		Body:        storedBody,
		Oversized:   oversized,
		CompletedAt: time.Now().UTC(),
	}
	payload, err := json.Marshal(replay)
	if err != nil {
		return err
	}

	okInt, err := transitionLuaScript.Run(ctx, r.client, []string{scopedKey},
		ownerToken,
		version,
		"COMPLETE",
		recordTTL.Milliseconds(),
		r.nowMsArg(),
		string(payload),
	).Int64()
	if err != nil {
		return err
	}
	if okInt != 1 {
		return ErrStaleOwner
	}
	return nil
}

// MarkRetryable transitions an owned record to RETRYABLE in Redis.
func (r *RedisStore) MarkRetryable(ctx context.Context, scopedKey, ownerToken string, version int64, leaseTTL time.Duration) error {
	if r.client == nil {
		return ErrStoreUnavailable
	}
	if leaseTTL <= 0 {
		leaseTTL = 30 * time.Second
	}
	okInt, err := transitionLuaScript.Run(ctx, r.client, []string{scopedKey},
		ownerToken,
		version,
		"RETRYABLE",
		leaseTTL.Milliseconds(),
		r.nowMsArg(),
		"",
	).Int64()
	if err != nil {
		return err
	}
	if okInt != 1 {
		return ErrStaleOwner
	}
	return nil
}

// MarkFailed transitions an owned record to FAILED in Redis.
func (r *RedisStore) MarkFailed(ctx context.Context, scopedKey, ownerToken string, version int64, recordTTL time.Duration) error {
	if r.client == nil {
		return ErrStoreUnavailable
	}
	if recordTTL <= 0 {
		recordTTL = 24 * time.Hour
	}
	okInt, err := transitionLuaScript.Run(ctx, r.client, []string{scopedKey},
		ownerToken,
		version,
		"FAILED",
		recordTTL.Milliseconds(),
		r.nowMsArg(),
		"",
	).Int64()
	if err != nil {
		return err
	}
	if okInt != 1 {
		return ErrStaleOwner
	}
	return nil
}

// ReleaseLease deletes an IN_PROGRESS record in Redis if ownerToken and version match.
func (r *RedisStore) ReleaseLease(ctx context.Context, scopedKey, ownerToken string, version int64) error {
	if r.client == nil {
		return ErrStoreUnavailable
	}
	okInt, err := transitionLuaScript.Run(ctx, r.client, []string{scopedKey},
		ownerToken,
		version,
		"RELEASE",
		0,
		r.nowMsArg(),
		"",
	).Int64()
	if err != nil {
		return err
	}
	if okInt != 1 {
		return ErrStaleOwner
	}
	return nil
}

// Ping checks Redis connectivity.
func (r *RedisStore) Ping(ctx context.Context) error {
	if r.client == nil {
		return ErrStoreUnavailable
	}
	return errors.Join(r.client.Ping(ctx).Err())
}

func toInt64(v any) (int64, bool) {
	switch x := v.(type) {
	case int64:
		return x, true
	case int:
		return int64(x), true
	case string:
		n, err := strconv.ParseInt(x, 10, 64)
		return n, err == nil
	default:
		return 0, false
	}
}

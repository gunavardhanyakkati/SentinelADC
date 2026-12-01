package analytics

import (
	"context"
	"log/slog"
	"math"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gunavardhanyakkati/sentinel-adc/internal/config"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

const (
	defaultMemoryLogCap       = 1000
	defaultMemoryAggregateCap = 60
	mongoProbeInterval        = 10 * time.Second
)

// RequestLog represents a compact, bounded telemetry record for a completed HTTP request.
type RequestLog struct {
	RequestID        string    `bson:"requestId" json:"requestId"`
	Timestamp        time.Time `bson:"timestamp" json:"timestamp"`
	Method           string    `bson:"method" json:"method"`
	Path             string    `bson:"path" json:"path"`
	StatusCode       int       `bson:"statusCode" json:"statusCode"`
	LatencyMs        float64   `bson:"latencyMs" json:"latencyMs"`
	BackendID        string    `bson:"backendId,omitempty" json:"backendId,omitempty"`
	CacheStatus      string    `bson:"cacheStatus,omitempty" json:"cacheStatus,omitempty"`
	BytesTransferred int64     `bson:"bytesTransferred" json:"bytesTransferred"`
}

// AggregateBucket represents a 1-minute idempotent rollup bucket.
type AggregateBucket struct {
	TimeBucket       time.Time `bson:"timeBucket" json:"timeBucket"`
	RequestCount     int64     `bson:"requestCount" json:"requestCount"`
	AverageLatencyMs float64   `bson:"averageLatencyMs" json:"averageLatencyMs"`
	MinLatencyMs     float64   `bson:"minLatencyMs" json:"minLatencyMs"`
	MaxLatencyMs     float64   `bson:"maxLatencyMs" json:"maxLatencyMs"`
	ErrorRate        float64   `bson:"errorRate" json:"errorRate"`
	CacheHitRatio    float64   `bson:"cacheHitRatio" json:"cacheHitRatio"`
	BytesTransferred int64     `bson:"bytesTransferred" json:"bytesTransferred"`
	IsComplete       bool      `bson:"isComplete" json:"isComplete"`
	UpdatedAt        time.Time `bson:"updatedAt" json:"updatedAt"`
}

// RealtimeSummary represents the 5-minute realtime analytics summary (includes current minute).
type RealtimeSummary struct {
	ThroughputRps    float64 `json:"throughputRps"`
	AverageLatencyMs float64 `json:"averageLatencyMs"`
	SuccessRate      float64 `json:"successRate"`
	CacheHitRatio    float64 `json:"cacheHitRatio"`
	TotalRequests    int64   `json:"totalRequests"`
}

// BackendAnalytics represents per-backend aggregated analytics over the last 30 minutes.
type BackendAnalytics struct {
	BackendID        string  `bson:"backendId" json:"backendId"`
	RequestCount     int64   `bson:"requestCount" json:"requestCount"`
	AverageLatencyMs float64 `bson:"averageLatencyMs" json:"averageLatencyMs"`
	ErrorCount       int64   `bson:"errorCount" json:"errorCount"`
	CacheHitCount    int64   `bson:"cacheHitCount" json:"cacheHitCount"`
}

// Store manages MongoDB persistence with automatic fail-open to a bounded
// instance-local in-memory fallback.
//
// NOTE: The in-memory fallback is best-effort and instance-local, not durable storage.
type Store struct {
	cfg    config.MongoConfig
	logger *slog.Logger
	nowFn  func() time.Time

	client         *mongo.Client
	db             *mongo.Database
	offline        bool
	mongoConnected atomic.Bool
	lastProbeNano  atomic.Int64
	closeOnce      sync.Once
	rollupMu       sync.Mutex

	memMu            sync.RWMutex
	memoryLogs       []RequestLog
	memoryAggregates []AggregateBucket
}

// NewStore initializes the analytics Store. Connection establishment is bounded by
// cfg.ConnectTimeout so startup is never delayed indefinitely.
func NewStore(cfg config.MongoConfig, logger *slog.Logger, nowFn func() time.Time) *Store {
	if logger == nil {
		logger = slog.Default()
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	if cfg.ConnectTimeout <= 0 {
		cfg.ConnectTimeout = 2 * time.Second
	}
	if cfg.RetentionDays <= 0 {
		cfg.RetentionDays = 7
	}
	if cfg.AggregatesDays <= 0 {
		cfg.AggregatesDays = 30
	}

	s := &Store{
		cfg:              cfg,
		logger:           logger,
		nowFn:            nowFn,
		memoryLogs:       make([]RequestLog, 0, defaultMemoryLogCap),
		memoryAggregates: make([]AggregateBucket, 0, defaultMemoryAggregateCap),
	}

	if cfg.URI == "" || cfg.URI == "offline" {
		s.offline = true
		logger.Info("MongoDB disabled via offline configuration; analytics operating in bounded instance-local memory mode")
		return s
	}

	ctx, cancel := context.WithTimeout(context.Background(), cfg.ConnectTimeout)
	defer cancel()

	clientOpts := options.Client().
		ApplyURI(cfg.URI).
		SetServerSelectionTimeout(cfg.ConnectTimeout).
		SetConnectTimeout(cfg.ConnectTimeout)

	client, err := mongo.Connect(ctx, clientOpts)
	if err != nil {
		s.lastProbeNano.Store(nowFn().UnixNano())
		logger.Warn("MongoDB client init failed; failing open to bounded instance-local memory analytics", slog.Any("error", err))
		return s
	}
	s.client = client

	if err := client.Ping(ctx, nil); err != nil {
		s.lastProbeNano.Store(nowFn().UnixNano())
		logger.Warn("MongoDB unreachable at startup; failing open to bounded instance-local memory analytics", slog.Any("error", err))
		return s
	}

	s.db = extractDatabase(client, cfg.URI)
	s.mongoConnected.Store(true)
	s.initIndices(ctx)
	logger.Info("Analytics connected to MongoDB")
	return s
}

func extractDatabase(client *mongo.Client, uri string) *mongo.Database {
	// Default database name if URI omits path
	dbName := "sentinel-adc"
	if idx := len("mongodb://"); len(uri) > idx {
		// Let mongo-driver parse default database if present; fallback to sentinel-adc
		if slash := lastPathSegment(uri); slash != "" {
			dbName = slash
		}
	}
	return client.Database(dbName)
}

func lastPathSegment(uri string) string {
	// Strip query string
	if q := indexByte(uri, '?'); q >= 0 {
		uri = uri[:q]
	}
	// Find scheme separator
	schemeIdx := -1
	for i := 0; i+2 < len(uri); i++ {
		if uri[i] == ':' && uri[i+1] == '/' && uri[i+2] == '/' {
			schemeIdx = i + 3
			break
		}
	}
	if schemeIdx < 0 || schemeIdx >= len(uri) {
		return ""
	}
	rest := uri[schemeIdx:]
	slash := indexByte(rest, '/')
	if slash < 0 || slash+1 >= len(rest) {
		return ""
	}
	return rest[slash+1:]
}

func indexByte(s string, b byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == b {
			return i
		}
	}
	return -1
}

// IsMongoConnected reports whether MongoDB is currently active.
func (s *Store) IsMongoConnected() bool {
	return !s.offline && s.mongoConnected.Load() && s.db != nil
}

func (s *Store) maybeProbeMongo() bool {
	if s.offline || s.client == nil {
		return false
	}
	if s.mongoConnected.Load() && s.db != nil {
		return true
	}

	nowNano := s.nowFn().UnixNano()
	last := s.lastProbeNano.Load()
	if nowNano-last < mongoProbeInterval.Nanoseconds() {
		return false
	}
	if !s.lastProbeNano.CompareAndSwap(last, nowNano) {
		return false
	}

	ctx, cancel := context.WithTimeout(context.Background(), s.cfg.ConnectTimeout)
	defer cancel()
	if err := s.client.Ping(ctx, nil); err == nil {
		s.db = extractDatabase(s.client, s.cfg.URI)
		s.mongoConnected.Store(true)
		s.initIndices(ctx)
		s.logger.Info("MongoDB analytics connection restored")
		return true
	}
	return false
}

func (s *Store) handleMongoErr(op string, err error) {
	if s.mongoConnected.Swap(false) {
		s.lastProbeNano.Store(s.nowFn().UnixNano())
		s.logger.Warn("MongoDB error; failing open to bounded instance-local memory analytics",
			slog.String("op", op),
			slog.Any("error", err),
		)
	}
}

func (s *Store) initIndices(ctx context.Context) {
	if s.db == nil {
		return
	}

	logsCol := s.db.Collection("request_logs")
	aggCol := s.db.Collection("analytics_aggregates")

	rawTTL := int32(s.cfg.RetentionDays * 24 * 60 * 60)
	aggTTL := int32(s.cfg.AggregatesDays * 24 * 60 * 60)

	_, err := logsCol.Indexes().CreateMany(ctx, []mongo.IndexModel{
		{
			Keys:    bson.D{{Key: "timestamp", Value: 1}},
			Options: options.Index().SetExpireAfterSeconds(rawTTL).SetName("ttl_timestamp"),
		},
		{
			Keys:    bson.D{{Key: "timestamp", Value: -1}},
			Options: options.Index().SetName("idx_timestamp_desc"),
		},
		{
			Keys:    bson.D{{Key: "statusCode", Value: 1}},
			Options: options.Index().SetName("idx_status_code"),
		},
		{
			Keys:    bson.D{{Key: "backendId", Value: 1}},
			Options: options.Index().SetName("idx_backend_id"),
		},
	})
	if err != nil {
		s.logger.Warn("Failed to create request_logs indexes", slog.Any("error", err))
	}

	_, err = aggCol.Indexes().CreateMany(ctx, []mongo.IndexModel{
		{
			Keys:    bson.D{{Key: "timeBucket", Value: 1}},
			Options: options.Index().SetUnique(true).SetExpireAfterSeconds(aggTTL).SetName("uniq_ttl_time_bucket"),
		},
	})
	if err != nil {
		s.logger.Warn("Failed to create analytics_aggregates indexes", slog.Any("error", err))
	}
}

// InsertBatch writes a batch of RequestLogs to MongoDB, failing open to bounded
// instance-local memory if MongoDB is offline or fails.
func (s *Store) InsertBatch(ctx context.Context, logs []RequestLog) {
	if len(logs) == 0 {
		return
	}

	if !s.maybeProbeMongo() {
		s.insertMemoryLogs(logs)
		return
	}

	docs := make([]any, len(logs))
	for i := range logs {
		docs[i] = logs[i]
	}

	opCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	if _, err := s.db.Collection("request_logs").InsertMany(opCtx, docs, options.InsertMany().SetOrdered(false)); err != nil {
		s.handleMongoErr("InsertMany", err)
		s.insertMemoryLogs(logs)
	}
}

func (s *Store) insertMemoryLogs(logs []RequestLog) {
	s.memMu.Lock()
	defer s.memMu.Unlock()

	s.memoryLogs = append(s.memoryLogs, logs...)
	if len(s.memoryLogs) > defaultMemoryLogCap {
		excess := len(s.memoryLogs) - defaultMemoryLogCap
		copy(s.memoryLogs, s.memoryLogs[excess:])
		s.memoryLogs = s.memoryLogs[:defaultMemoryLogCap]
	}
}

// RollupMinute aggregates request_logs in [windowStart, windowStart+1m) and
// idempotently upserts the resulting AggregateBucket by timeBucket.
func (s *Store) RollupMinute(ctx context.Context, timeBucket time.Time) error {
	s.rollupMu.Lock()
	defer s.rollupMu.Unlock()

	windowStart := timeBucket.UTC().Truncate(time.Minute)
	windowEnd := windowStart.Add(time.Minute)
	nowUTC := s.nowFn().UTC()
	isComplete := !nowUTC.Before(windowEnd)

	if !s.maybeProbeMongo() {
		bucket, ok := s.aggregateMemoryWindow(windowStart, windowEnd, isComplete, nowUTC)
		if ok {
			s.upsertMemoryAggregate(bucket)
		}
		return nil
	}

	opCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	pipeline := mongo.Pipeline{
		{{Key: "$match", Value: bson.D{
			{Key: "timestamp", Value: bson.D{
				{Key: "$gte", Value: windowStart},
				{Key: "$lt", Value: windowEnd},
			}},
		}}},
		{{Key: "$group", Value: bson.D{
			{Key: "_id", Value: nil},
			{Key: "requestCount", Value: bson.D{{Key: "$sum", Value: 1}}},
			{Key: "totalLatency", Value: bson.D{{Key: "$sum", Value: "$latencyMs"}}},
			{Key: "minLatency", Value: bson.D{{Key: "$min", Value: "$latencyMs"}}},
			{Key: "maxLatency", Value: bson.D{{Key: "$max", Value: "$latencyMs"}}},
			{Key: "errorCount", Value: bson.D{{Key: "$sum", Value: bson.D{{Key: "$cond", Value: bson.A{bson.D{{Key: "$gte", Value: bson.A{"$statusCode", 400}}}, 1, 0}}}}}},
			{Key: "cacheHitCount", Value: bson.D{{Key: "$sum", Value: bson.D{{Key: "$cond", Value: bson.A{bson.D{{Key: "$eq", Value: bson.A{"$cacheStatus", "HIT"}}}, 1, 0}}}}}},
			{Key: "bytesTransferred", Value: bson.D{{Key: "$sum", Value: "$bytesTransferred"}}},
		}}},
	}

	cur, err := s.db.Collection("request_logs").Aggregate(opCtx, pipeline)
	if err != nil {
		s.handleMongoErr("RollupAggregate", err)
		bucket, ok := s.aggregateMemoryWindow(windowStart, windowEnd, isComplete, nowUTC)
		if ok {
			s.upsertMemoryAggregate(bucket)
		}
		return err
	}
	defer cur.Close(opCtx)

	var results []struct {
		RequestCount     int64   `bson:"requestCount"`
		TotalLatency     float64 `bson:"totalLatency"`
		MinLatency       float64 `bson:"minLatency"`
		MaxLatency       float64 `bson:"maxLatency"`
		ErrorCount       int64   `bson:"errorCount"`
		CacheHitCount    int64   `bson:"cacheHitCount"`
		BytesTransferred int64   `bson:"bytesTransferred"`
	}
	if err := cur.All(opCtx, &results); err != nil {
		s.handleMongoErr("RollupCursor", err)
		return err
	}
	if len(results) == 0 || results[0].RequestCount == 0 {
		return nil
	}

	r := results[0]
	bucket := buildBucket(windowStart, r.RequestCount, r.TotalLatency, r.MinLatency, r.MaxLatency, r.ErrorCount, r.CacheHitCount, r.BytesTransferred, isComplete, nowUTC)

	_, err = s.db.Collection("analytics_aggregates").ReplaceOne(
		opCtx,
		bson.D{{Key: "timeBucket", Value: windowStart}},
		bucket,
		options.Replace().SetUpsert(true),
	)
	if err != nil {
		s.handleMongoErr("RollupUpsert", err)
		s.upsertMemoryAggregate(bucket)
		return err
	}
	return nil
}

func (s *Store) aggregateMemoryWindow(windowStart, windowEnd time.Time, isComplete bool, nowUTC time.Time) (AggregateBucket, bool) {
	s.memMu.RLock()
	defer s.memMu.RUnlock()

	var count, errorsCount, cacheHits, bytesTotal int64
	var totalLat, minLat, maxLat float64

	for _, l := range s.memoryLogs {
		if !l.Timestamp.Before(windowStart) && l.Timestamp.Before(windowEnd) {
			if count == 0 {
				minLat = l.LatencyMs
				maxLat = l.LatencyMs
			} else {
				if l.LatencyMs < minLat {
					minLat = l.LatencyMs
				}
				if l.LatencyMs > maxLat {
					maxLat = l.LatencyMs
				}
			}
			count++
			totalLat += l.LatencyMs
			if l.StatusCode >= 400 {
				errorsCount++
			}
			if l.CacheStatus == "HIT" {
				cacheHits++
			}
			bytesTotal += l.BytesTransferred
		}
	}

	if count == 0 {
		return AggregateBucket{}, false
	}

	return buildBucket(windowStart, count, totalLat, minLat, maxLat, errorsCount, cacheHits, bytesTotal, isComplete, nowUTC), true
}

func (s *Store) upsertMemoryAggregate(bucket AggregateBucket) {
	s.memMu.Lock()
	defer s.memMu.Unlock()

	for i := range s.memoryAggregates {
		if s.memoryAggregates[i].TimeBucket.Equal(bucket.TimeBucket) {
			s.memoryAggregates[i] = bucket
			return
		}
	}
	s.memoryAggregates = append(s.memoryAggregates, bucket)
	if len(s.memoryAggregates) > defaultMemoryAggregateCap {
		excess := len(s.memoryAggregates) - defaultMemoryAggregateCap
		copy(s.memoryAggregates, s.memoryAggregates[excess:])
		s.memoryAggregates = s.memoryAggregates[:defaultMemoryAggregateCap]
	}
}

func buildBucket(timeBucket time.Time, count int64, totalLat, minLat, maxLat float64, errorsCount, cacheHits, bytesTotal int64, isComplete bool, updatedAt time.Time) AggregateBucket {
	avgLat := totalLat / float64(count)
	errRate := (float64(errorsCount) / float64(count)) * 100.0
	hitRatio := (float64(cacheHits) / float64(count)) * 100.0
	return AggregateBucket{
		TimeBucket:       timeBucket,
		RequestCount:     count,
		AverageLatencyMs: round2(avgLat),
		MinLatencyMs:     round2(minLat),
		MaxLatencyMs:     round2(maxLat),
		ErrorRate:        round2(errRate),
		CacheHitRatio:    round2(hitRatio),
		BytesTransferred: bytesTotal,
		IsComplete:       isComplete,
		UpdatedAt:        updatedAt,
	}
}

// QueryRealtime computes the 5-minute realtime summary (including the current minute).
func (s *Store) QueryRealtime(ctx context.Context, since time.Time, windowDuration time.Duration) (RealtimeSummary, bool, error) {
	if windowDuration <= 0 {
		windowDuration = 5 * time.Minute
	}

	if !s.maybeProbeMongo() {
		return s.queryMemoryRealtime(since, windowDuration), false, nil
	}

	opCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	pipeline := mongo.Pipeline{
		{{Key: "$match", Value: bson.D{{Key: "timestamp", Value: bson.D{{Key: "$gte", Value: since}}}}}},
		{{Key: "$group", Value: bson.D{
			{Key: "_id", Value: nil},
			{Key: "totalRequests", Value: bson.D{{Key: "$sum", Value: 1}}},
			{Key: "totalLatency", Value: bson.D{{Key: "$sum", Value: "$latencyMs"}}},
			{Key: "successCount", Value: bson.D{{Key: "$sum", Value: bson.D{{Key: "$cond", Value: bson.A{bson.D{{Key: "$lt", Value: bson.A{"$statusCode", 400}}}, 1, 0}}}}}},
			{Key: "cacheHitCount", Value: bson.D{{Key: "$sum", Value: bson.D{{Key: "$cond", Value: bson.A{bson.D{{Key: "$eq", Value: bson.A{"$cacheStatus", "HIT"}}}, 1, 0}}}}}},
		}}},
	}

	cur, err := s.db.Collection("request_logs").Aggregate(opCtx, pipeline)
	if err != nil {
		s.handleMongoErr("QueryRealtime", err)
		return s.queryMemoryRealtime(since, windowDuration), false, nil
	}
	defer cur.Close(opCtx)

	var res []struct {
		TotalRequests int64   `bson:"totalRequests"`
		TotalLatency  float64 `bson:"totalLatency"`
		SuccessCount  int64   `bson:"successCount"`
		CacheHitCount int64   `bson:"cacheHitCount"`
	}
	if err := cur.All(opCtx, &res); err != nil {
		s.handleMongoErr("QueryRealtimeCursor", err)
		return s.queryMemoryRealtime(since, windowDuration), false, nil
	}

	if len(res) == 0 || res[0].TotalRequests == 0 {
		return RealtimeSummary{SuccessRate: 100}, true, nil
	}
	d := res[0]
	return RealtimeSummary{
		ThroughputRps:    round2(float64(d.TotalRequests) / windowDuration.Seconds()),
		AverageLatencyMs: round2(d.TotalLatency / float64(d.TotalRequests)),
		SuccessRate:      round2((float64(d.SuccessCount) / float64(d.TotalRequests)) * 100.0),
		CacheHitRatio:    round2((float64(d.CacheHitCount) / float64(d.TotalRequests)) * 100.0),
		TotalRequests:    d.TotalRequests,
	}, true, nil
}

func (s *Store) queryMemoryRealtime(since time.Time, windowDuration time.Duration) RealtimeSummary {
	s.memMu.RLock()
	defer s.memMu.RUnlock()

	var total, success, hits int64
	var totalLat float64
	for _, l := range s.memoryLogs {
		if !l.Timestamp.Before(since) {
			total++
			totalLat += l.LatencyMs
			if l.StatusCode < 400 {
				success++
			}
			if l.CacheStatus == "HIT" {
				hits++
			}
		}
	}
	if total == 0 {
		return RealtimeSummary{SuccessRate: 100}
	}
	return RealtimeSummary{
		ThroughputRps:    round2(float64(total) / windowDuration.Seconds()),
		AverageLatencyMs: round2(totalLat / float64(total)),
		SuccessRate:      round2((float64(success) / float64(total)) * 100.0),
		CacheHitRatio:    round2((float64(hits) / float64(total)) * 100.0),
		TotalRequests:    total,
	}
}

// QueryHistorical returns 1-minute rollup buckets since the given time, sorted ascending.
// Note: The current minute's bucket reflects partial-minute traffic until the minute closes.
func (s *Store) QueryHistorical(ctx context.Context, since time.Time) ([]AggregateBucket, bool, error) {
	if !s.maybeProbeMongo() {
		return s.queryMemoryHistorical(since), false, nil
	}

	opCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	opts := options.Find().SetSort(bson.D{{Key: "timeBucket", Value: 1}})
	cur, err := s.db.Collection("analytics_aggregates").Find(opCtx, bson.D{{Key: "timeBucket", Value: bson.D{{Key: "$gte", Value: since}}}}, opts)
	if err != nil {
		s.handleMongoErr("QueryHistorical", err)
		return s.queryMemoryHistorical(since), false, nil
	}
	defer cur.Close(opCtx)

	var out []AggregateBucket
	if err := cur.All(opCtx, &out); err != nil {
		s.handleMongoErr("QueryHistoricalCursor", err)
		return s.queryMemoryHistorical(since), false, nil
	}
	if out == nil {
		out = []AggregateBucket{}
	}
	return out, true, nil
}

func (s *Store) queryMemoryHistorical(since time.Time) []AggregateBucket {
	s.memMu.RLock()
	defer s.memMu.RUnlock()

	out := make([]AggregateBucket, 0, len(s.memoryAggregates))
	for _, b := range s.memoryAggregates {
		if !b.TimeBucket.Before(since) {
			out = append(out, b)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].TimeBucket.Before(out[j].TimeBucket)
	})
	return out
}

// QueryBackends returns per-backend aggregated statistics for requests that reached a backend.
func (s *Store) QueryBackends(ctx context.Context, since time.Time) ([]BackendAnalytics, bool, error) {
	if !s.maybeProbeMongo() {
		return s.queryMemoryBackends(since), false, nil
	}

	opCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	pipeline := mongo.Pipeline{
		{{Key: "$match", Value: bson.D{
			{Key: "timestamp", Value: bson.D{{Key: "$gte", Value: since}}},
			{Key: "backendId", Value: bson.D{{Key: "$nin", Value: bson.A{nil, ""}}}},
		}}},
		{{Key: "$group", Value: bson.D{
			{Key: "_id", Value: "$backendId"},
			{Key: "requestCount", Value: bson.D{{Key: "$sum", Value: 1}}},
			{Key: "totalLatency", Value: bson.D{{Key: "$sum", Value: "$latencyMs"}}},
			{Key: "errorCount", Value: bson.D{{Key: "$sum", Value: bson.D{{Key: "$cond", Value: bson.A{bson.D{{Key: "$gte", Value: bson.A{"$statusCode", 400}}}, 1, 0}}}}}},
			{Key: "cacheHitCount", Value: bson.D{{Key: "$sum", Value: bson.D{{Key: "$cond", Value: bson.A{bson.D{{Key: "$eq", Value: bson.A{"$cacheStatus", "HIT"}}}, 1, 0}}}}}},
		}}},
	}

	cur, err := s.db.Collection("request_logs").Aggregate(opCtx, pipeline)
	if err != nil {
		s.handleMongoErr("QueryBackends", err)
		return s.queryMemoryBackends(since), false, nil
	}
	defer cur.Close(opCtx)

	var raw []struct {
		ID            string  `bson:"_id"`
		RequestCount  int64   `bson:"requestCount"`
		TotalLatency  float64 `bson:"totalLatency"`
		ErrorCount    int64   `bson:"errorCount"`
		CacheHitCount int64   `bson:"cacheHitCount"`
	}
	if err := cur.All(opCtx, &raw); err != nil {
		s.handleMongoErr("QueryBackendsCursor", err)
		return s.queryMemoryBackends(since), false, nil
	}

	out := make([]BackendAnalytics, 0, len(raw))
	for _, r := range raw {
		avg := 0.0
		if r.RequestCount > 0 {
			avg = round2(r.TotalLatency / float64(r.RequestCount))
		}
		out = append(out, BackendAnalytics{
			BackendID:        r.ID,
			RequestCount:     r.RequestCount,
			AverageLatencyMs: avg,
			ErrorCount:       r.ErrorCount,
			CacheHitCount:    r.CacheHitCount,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].BackendID < out[j].BackendID })
	return out, true, nil
}

func (s *Store) queryMemoryBackends(since time.Time) []BackendAnalytics {
	s.memMu.RLock()
	defer s.memMu.RUnlock()

	type acc struct {
		count     int64
		totalLat  float64
		errors    int64
		cacheHits int64
	}
	groups := make(map[string]*acc)
	for _, l := range s.memoryLogs {
		if l.Timestamp.Before(since) || l.BackendID == "" {
			continue
		}
		g, ok := groups[l.BackendID]
		if !ok {
			g = &acc{}
			groups[l.BackendID] = g
		}
		g.count++
		g.totalLat += l.LatencyMs
		if l.StatusCode >= 400 {
			g.errors++
		}
		if l.CacheStatus == "HIT" {
			g.cacheHits++
		}
	}

	out := make([]BackendAnalytics, 0, len(groups))
	for id, g := range groups {
		out = append(out, BackendAnalytics{
			BackendID:        id,
			RequestCount:     g.count,
			AverageLatencyMs: round2(g.totalLat / float64(g.count)),
			ErrorCount:       g.errors,
			CacheHitCount:    g.cacheHits,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].BackendID < out[j].BackendID })
	return out
}

// MemoryCounts returns the current in-memory log and aggregate counts (for testing/observability).
func (s *Store) MemoryCounts() (logs int, aggregates int) {
	s.memMu.RLock()
	defer s.memMu.RUnlock()
	return len(s.memoryLogs), len(s.memoryAggregates)
}

// Close closes the underlying MongoDB client if initialized. Safe to call multiple times.
func (s *Store) Close(ctx context.Context) error {
	var err error
	s.closeOnce.Do(func() {
		if s.client != nil {
			s.mongoConnected.Store(false)
			err = s.client.Disconnect(ctx)
		}
	})
	return err
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

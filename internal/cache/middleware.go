package cache

import (
	"bytes"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// transientResponseHeaders are per-transaction headers that must not be stored in or served from cache.
var transientResponseHeaders = map[string]struct{}{
	"x-cache":             {},
	"x-cache-latency":     {},
	"x-backend-id":        {},
	"x-backend-latency":   {},
	"x-lb-algorithm":      {},
	"x-lb-reason":         {},
	"x-request-id":        {},
	"x-correlation-id":    {},
	"x-trace-id":          {},
	"x-response-time":     {},
	"connection":          {},
	"keep-alive":          {},
	"proxy-authenticate":  {},
	"proxy-authorization": {},
	"te":                  {},
	"trailer":             {},
	"transfer-encoding":   {},
	"upgrade":             {},
}

// MiddlewareOptions configures the HTTP response caching middleware.
type MiddlewareOptions struct {
	KeyPrefix    string
	MaxTTL       time.Duration
	MaxBodyBytes int64
	NowFn        func() time.Time
}

// Middleware wraps an upstream proxy http.Handler with HTTP response caching,
// bounded body capture, Vary support, and singleflight stampede protection.
func Middleware(store Store, opts MiddlewareOptions) func(http.Handler) http.Handler {
	if opts.KeyPrefix == "" {
		opts.KeyPrefix = "sentinel:cache:"
	}
	if opts.MaxTTL <= 0 {
		opts.MaxTTL = 60 * time.Second
	}
	if opts.MaxBodyBytes <= 0 {
		opts.MaxBodyBytes = 1024 * 1024
	}
	if opts.NowFn == nil {
		opts.NowFn = time.Now
	}

	sf := newSingleflightGroup(defaultMaxSingleflightWaiters)

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if store == nil || !store.IsActive() {
				next.ServeHTTP(w, r)
				return
			}

			policy := EvaluateRequestPolicy(r)
			if !policy.Eligible {
				store.RecordBypass()
				w.Header().Set(HeaderCacheStatus, CacheStatusBYPASS)
				next.ServeHTTP(w, r)
				return
			}

			start := opts.NowFn()
			reqKey := BuildRequestKey(opts.KeyPrefix, r)

			// 1. Attempt cache lookup when request allows reading cached entries
			if !policy.BypassRead {
				entry, hit, err := store.Get(r.Context(), reqKey.BaseKey, r.Header)
				if err != nil {
					store.RecordError()
				} else if hit && entry != nil {
					latency := opts.NowFn().Sub(start)
					store.RecordHit(latency)
					writeCachedResponse(w, entry, policy.IsHead, latency)
					return
				}
			}

			// HEAD misses or write-bypassing requests forward directly without populating GET cache
			if policy.BypassWrite {
				w.Header().Set(HeaderCacheStatus, CacheStatusMISS)
				next.ServeHTTP(w, r)
				store.RecordMiss(opts.NowFn().Sub(start))
				return
			}

			// 2. Coalesce concurrent misses for the same BaseKey when reads are allowed
			var finishSF func(*Entry, error)
			if !policy.BypassRead {
				sfEntry, isLeader, finish, sfErr := sf.acquire(r.Context(), reqKey.BaseKey)
				if sfErr != nil {
					// If waiter's client canceled, abort cleanly without touching the leader
					if r.Context().Err() != nil {
						return
					}
					// Too many waiters: fail open directly to upstream
					store.RecordBypass()
					w.Header().Set(HeaderCacheStatus, CacheStatusBYPASS)
					next.ServeHTTP(w, r)
					return
				}
				if !isLeader {
					if sfEntry != nil && MatchesVary(r.Header, sfEntry.VaryHeaders, sfEntry.VaryValues) {
						latency := opts.NowFn().Sub(start)
						store.RecordHit(latency)
						writeCachedResponse(w, sfEntry, policy.IsHead, latency)
						return
					}
					// Leader's response was uncacheable, oversized, failed, or Vary-mismatched: fail open
					w.Header().Set(HeaderCacheStatus, CacheStatusMISS)
					next.ServeHTTP(w, r)
					store.RecordMiss(opts.NowFn().Sub(start))
					return
				}
				finishSF = finish
			}

			var cachedEntry *Entry
			defer func() {
				if finishSF != nil {
					var sfErr error
					if cachedEntry == nil {
						sfErr = r.Context().Err()
					}
					finishSF(cachedEntry, sfErr)
				}
			}()

			// 3. Execute upstream fetch with bounded capture writer (preserves streaming & trailers)
			cw := newCaptureResponseWriter(w, opts.MaxTTL, opts.MaxBodyBytes, opts.NowFn)
			next.ServeHTTP(cw, r)

			// 4. Commit to cache only if response was complete, cacheable, and not canceled
			if cw.isCompleteAndCacheable(r) {
				varyValues := ExtractVaryValues(r.Header, cw.decision.VaryHeaders)
				entry := &Entry{
					BaseKey:     reqKey.BaseKey,
					LogicalURI:  reqKey.LogicalURI,
					StatusCode:  cw.statusCode,
					Header:      cw.snapHeaders,
					Body:        bytes.Clone(cw.buf.Bytes()),
					VaryHeaders: cw.decision.VaryHeaders,
					VaryValues:  varyValues,
				}
				if err := store.Set(r.Context(), entry, cw.decision.TTL); err != nil {
					store.RecordError()
				} else {
					cachedEntry = entry
				}
			}

			store.RecordMiss(opts.NowFn().Sub(start))
		})
	}
}

func writeCachedResponse(w http.ResponseWriter, entry *Entry, isHead bool, latency time.Duration) {
	dst := w.Header()
	for k, vv := range entry.Header {
		if _, skip := transientResponseHeaders[strings.ToLower(k)]; skip {
			continue
		}
		for _, v := range vv {
			dst.Add(k, v)
		}
	}

	dst.Set(HeaderCacheStatus, CacheStatusHIT)
	ms := float64(int64((float64(latency.Nanoseconds())/1e6)*100+0.5)) / 100
	dst.Set(HeaderCacheLatency, strconv.FormatFloat(ms, 'f', -1, 64)+"ms")

	w.WriteHeader(entry.StatusCode)
	if !isHead && len(entry.Body) > 0 {
		_, _ = w.Write(entry.Body)
	}
}

// captureResponseWriter wraps http.ResponseWriter to tee cacheable responses up to maxBodyBytes
// while preserving immediate incremental streaming, http.Flusher, and http.ResponseController.
type captureResponseWriter struct {
	w            http.ResponseWriter
	maxTTL       time.Duration
	maxBodyBytes int64
	nowFn        func() time.Time

	wroteHeader bool
	statusCode  int
	aborted     bool
	decision    ResponseDecision
	snapHeaders http.Header
	buf         bytes.Buffer
}

func newCaptureResponseWriter(w http.ResponseWriter, maxTTL time.Duration, maxBodyBytes int64, nowFn func() time.Time) *captureResponseWriter {
	return &captureResponseWriter{
		w:            w,
		maxTTL:       maxTTL,
		maxBodyBytes: maxBodyBytes,
		nowFn:        nowFn,
		statusCode:   http.StatusOK,
	}
}

func (cw *captureResponseWriter) Header() http.Header {
	return cw.w.Header()
}

func (cw *captureResponseWriter) WriteHeader(statusCode int) {
	if cw.wroteHeader {
		return
	}
	cw.wroteHeader = true
	cw.statusCode = statusCode

	hdr := cw.w.Header()
	cw.decision = EvaluateResponseCacheability(statusCode, hdr, cw.maxTTL, cw.nowFn())
	if !cw.decision.Cacheable {
		cw.aborted = true
	} else {
		cw.snapHeaders = cloneCacheableHeaders(hdr)
	}

	hdr.Set(HeaderCacheStatus, CacheStatusMISS)
	cw.w.WriteHeader(statusCode)
}

func (cw *captureResponseWriter) Write(p []byte) (int, error) {
	if !cw.wroteHeader {
		cw.WriteHeader(http.StatusOK)
	}

	n, err := cw.w.Write(p)
	if err != nil {
		cw.aborted = true
		cw.buf.Reset()
		return n, err
	}

	if !cw.aborted && n > 0 {
		if int64(cw.buf.Len())+int64(n) > cw.maxBodyBytes {
			cw.aborted = true
			cw.buf.Reset()
		} else {
			cw.buf.Write(p[:n])
		}
	}

	return n, nil
}

func (cw *captureResponseWriter) Flush() {
	if !cw.wroteHeader {
		cw.WriteHeader(http.StatusOK)
	}
	if flusher, ok := cw.w.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (cw *captureResponseWriter) Unwrap() http.ResponseWriter {
	return cw.w
}

// AbortCapture marks the captured response as incomplete and releases its buffer.
// Called by proxy.Handler if upstream body streaming fails mid-transfer.
func (cw *captureResponseWriter) AbortCapture() {
	cw.aborted = true
	cw.buf.Reset()
}

func (cw *captureResponseWriter) isCompleteAndCacheable(r *http.Request) bool {
	if !cw.wroteHeader || cw.aborted || !cw.decision.Cacheable {
		return false
	}
	if r.Context().Err() != nil {
		return false
	}
	if clStr := cw.snapHeaders.Get("Content-Length"); clStr != "" {
		if cl, err := strconv.ParseInt(strings.TrimSpace(clStr), 10, 64); err == nil && cl >= 0 {
			if int64(cw.buf.Len()) != cl {
				return false
			}
		}
	}
	return true
}

func cloneCacheableHeaders(src http.Header) http.Header {
	dst := make(http.Header, len(src))
	for k, vv := range src {
		if _, skip := transientResponseHeaders[strings.ToLower(k)]; skip {
			continue
		}
		cp := make([]string, len(vv))
		copy(cp, vv)
		dst[k] = cp
	}
	return dst
}

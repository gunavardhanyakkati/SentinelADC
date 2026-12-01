package security

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestWAF_SQLInjectionSignatures(t *testing.T) {
	audit := NewAuditLogger(10, nil)
	waf := NewWAF(DefaultWAFConfig(), audit)

	handler := waf.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	sqliPayloads := []string{
		"1' UNION SELECT username, password FROM users--",
		"SELECT * FROM accounts WHERE id = 1",
		"admin'; INSERT INTO audit_log VALUES ('x');--",
		"UPDATE users SET role='admin'",
		"DELETE FROM tokens WHERE 1=1",
		"DROP TABLE records",
		"exec(xp_cmdshell 'dir')",
		"cast(pass as varchar)",
		"convert(int, '123')",
		"char(65)",
	}

	for _, p := range sqliPayloads {
		t.Run("SQLi_"+p, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/search?q="+url.QueryEscape(p), nil)
			rec := httptest.NewRecorder()

			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusForbidden {
				t.Errorf("expected 403 for SQLi payload %q, got %d", p, rec.Code)
			}

			var errResp WAFErrorResponse
			_ = json.NewDecoder(rec.Body).Decode(&errResp)
			if !strings.Contains(errResp.Error, "SQLI") {
				t.Errorf("expected error message to mention SQLI, got %q", errResp.Error)
			}
		})
	}
}

func TestWAF_XSSSignatures(t *testing.T) {
	audit := NewAuditLogger(10, nil)
	waf := NewWAF(DefaultWAFConfig(), audit)

	handler := waf.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	xssPayloads := []string{
		"<script>alert('xss')</script>",
		"</script><script>alert(1)</script>",
		"javascript:alert(1)",
		"<img src=x onerror=alert(1)>",
		"<body onload=steal()>",
		"<a onclick=evil()>",
		"<iframe src='javascript:alert(1)'>",
		"eval('alert(1)')",
		"expression(alert(1))",
		"<svg onload=alert(1)>",
	}

	for _, p := range xssPayloads {
		t.Run("XSS_"+p, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/view?data="+url.QueryEscape(p), nil)
			rec := httptest.NewRecorder()

			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusForbidden {
				t.Errorf("expected 403 for XSS payload %q, got %d", p, rec.Code)
			}

			var errResp WAFErrorResponse
			_ = json.NewDecoder(rec.Body).Decode(&errResp)
			if !strings.Contains(errResp.Error, "XSS") {
				t.Errorf("expected error message to mention XSS, got %q", errResp.Error)
			}
		})
	}
}

func TestWAF_URLPathPayload(t *testing.T) {
	audit := NewAuditLogger(10, nil)
	waf := NewWAF(DefaultWAFConfig(), audit)

	handler := waf.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Encoded script tag in URL path
	req := httptest.NewRequest(http.MethodGet, "/api/v1/%3Cscript%3Ealert(1)%3C/script%3E", nil)
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Errorf("expected 403 for malicious URL path, got %d", rec.Code)
	}

	var errResp WAFErrorResponse
	_ = json.NewDecoder(rec.Body).Decode(&errResp)
	if !strings.Contains(errResp.Error, "the URI path") {
		t.Errorf("expected error to indicate URI path, got %q", errResp.Error)
	}
}

func TestWAF_RequestBodyAndRestoration(t *testing.T) {
	audit := NewAuditLogger(10, nil)
	waf := NewWAF(DefaultWAFConfig(), audit)

	var downstreamBody []byte
	handler := waf.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		downstreamBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))

	// 1. Malicious JSON body
	maliciousJSON := `{"user": "admin", "comment": "<script>alert('pwned')</script>"}`
	reqMalicious := httptest.NewRequest(http.MethodPost, "/api/comments", strings.NewReader(maliciousJSON))
	reqMalicious.Header.Set("Content-Type", "application/json")
	recMalicious := httptest.NewRecorder()

	handler.ServeHTTP(recMalicious, reqMalicious)

	if recMalicious.Code != http.StatusForbidden {
		t.Errorf("expected 403 for malicious body, got %d", recMalicious.Code)
	}

	// 2. Legitimate JSON body with restoration check
	cleanJSON := `{"user": "john_doe", "comment": "Hello, world! This is a clean comment."}`
	reqClean := httptest.NewRequest(http.MethodPost, "/api/comments", strings.NewReader(cleanJSON))
	reqClean.Header.Set("Content-Type", "application/json")
	recClean := httptest.NewRecorder()

	handler.ServeHTTP(recClean, reqClean)

	if recClean.Code != http.StatusOK {
		t.Errorf("expected 200 for clean body, got %d", recClean.Code)
	}
	if string(downstreamBody) != cleanJSON {
		t.Errorf("expected downstream handler to receive intact body:\nwant: %s\ngot:  %s", cleanJSON, string(downstreamBody))
	}
}

func TestWAF_MultipartSkipped(t *testing.T) {
	audit := NewAuditLogger(10, nil)
	waf := NewWAF(DefaultWAFConfig(), audit)

	handler := waf.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Binary file upload containing SQL keywords as raw bytes should not be blocked by body parser
	multipartBody := "--BOUNDARY\r\nContent-Disposition: form-data; name=\"file\"; filename=\"dump.sql\"\r\n\r\nSELECT * FROM data\r\n--BOUNDARY--"
	req := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(multipartBody))
	req.Header.Set("Content-Type", "multipart/form-data; boundary=BOUNDARY")
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("expected 200 for multipart payload, got %d", rec.Code)
	}
}

func TestWAF_OversizedBodyRestoration(t *testing.T) {
	audit := NewAuditLogger(10, nil)
	cfg := DefaultWAFConfig()
	cfg.MaxBodyBytes = 100 // small limit for testing
	waf := NewWAF(cfg, audit)

	var receivedLength int
	handler := waf.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		receivedLength = len(body)
		w.WriteHeader(http.StatusOK)
	}))

	// Clean body of 500 bytes (larger than MaxBodyBytes 100)
	largeCleanBody := bytes.Repeat([]byte("A"), 500)
	req := httptest.NewRequest(http.MethodPost, "/large", bytes.NewReader(largeCleanBody))
	req.Header.Set("Content-Type", "text/plain")
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", rec.Code)
	}
	if receivedLength != 500 {
		t.Errorf("expected full 500 bytes received downstream, got %d", receivedLength)
	}
}

func TestWAF_Concurrency(t *testing.T) {
	audit := NewAuditLogger(100, nil)
	waf := NewWAF(DefaultWAFConfig(), audit)

	handler := waf.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 30; j++ {
				var req *http.Request
				if j%2 == 0 {
					req = httptest.NewRequest(http.MethodGet, "/clean?name=alice", nil)
				} else {
					req = httptest.NewRequest(http.MethodGet, "/malicious?q=union+select+1", nil)
				}
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
				if j%2 == 0 && rec.Code != http.StatusOK {
					t.Errorf("expected 200, got %d", rec.Code)
				}
				if j%2 != 0 && rec.Code != http.StatusForbidden {
					t.Errorf("expected 403, got %d", rec.Code)
				}
			}
		}(i)
	}

	wg.Wait()
}

func TestWAF_BoundaryAndLimitScenarios(t *testing.T) {
	audit := NewAuditLogger(10, nil)
	cfg := DefaultWAFConfig()
	cfg.MaxBodyBytes = 100 // set small limit
	waf := NewWAF(cfg, audit)

	var downstreamBytes []byte
	handler := waf.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		downstreamBytes, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))

	// 1. Empty body
	t.Run("EmptyBody", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/empty", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("expected 200 for empty body, got %d", rec.Code)
		}
	})

	// 2. Payload entirely before limit (starts at byte 20, limit is 100)
	t.Run("PayloadBeforeLimit", func(t *testing.T) {
		body := strings.Repeat(" ", 20) + "UNION SELECT 1" + strings.Repeat(" ", 50)
		req := httptest.NewRequest(http.MethodPost, "/test", strings.NewReader(body))
		req.Header.Set("Content-Type", "text/plain")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("expected 403 for payload before limit, got %d", rec.Code)
		}
	})

	// 3. Exact limit body (exactly 100 bytes containing payload)
	t.Run("ExactLimitBody", func(t *testing.T) {
		payload := "UNION SELECT 1"
		padLen := 100 - len(payload)
		body := strings.Repeat(" ", padLen) + payload
		if len(body) != 100 {
			t.Fatalf("expected 100 bytes, got %d", len(body))
		}
		req := httptest.NewRequest(http.MethodPost, "/test", strings.NewReader(body))
		req.Header.Set("Content-Type", "text/plain")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("expected 403 for exact limit body, got %d", rec.Code)
		}
	})

	// 4. Payload entirely after limit (starts at byte 120, limit is 100)
	// Documents inspection gap: WAF inspects only first 100 bytes; downstream receives all bytes intact
	t.Run("PayloadAfterLimitInspectionGap", func(t *testing.T) {
		body := strings.Repeat(" ", 120) + "UNION SELECT 1" + strings.Repeat(" ", 30)
		req := httptest.NewRequest(http.MethodPost, "/test", strings.NewReader(body))
		req.Header.Set("Content-Type", "text/plain")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		// Passes WAF because malicious content is beyond MaxBodyBytes inspection window
		if rec.Code != http.StatusOK {
			t.Errorf("expected 200 due to bounded inspection window, got %d", rec.Code)
		}
		// Downstream receives entire intact body
		if string(downstreamBytes) != body {
			t.Errorf("downstream did not receive entire body intact")
		}
	})

	// 5. Payload crossing boundary (starts at byte 95, ends at 109, limit is 100)
	t.Run("PayloadCrossingBoundary", func(t *testing.T) {
		body := strings.Repeat(" ", 95) + "UNION SELECT 1" + strings.Repeat(" ", 50)
		req := httptest.NewRequest(http.MethodPost, "/test", strings.NewReader(body))
		req.Header.Set("Content-Type", "text/plain")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		// First 100 bytes only contain "ZZZZ...UNION", so signature is truncated at boundary
		// Downstream must receive all bytes intact
		if len(downstreamBytes) != len(body) {
			t.Errorf("expected downstream to receive all %d bytes, got %d", len(body), len(downstreamBytes))
		}
	})
}

func TestWAF_MalformedURLAndRepeatedParams(t *testing.T) {
	audit := NewAuditLogger(10, nil)
	waf := NewWAF(DefaultWAFConfig(), audit)

	handler := waf.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// 1. Malformed percent-encoding with SQLi in raw query
	t.Run("MalformedURLEncoding", func(t *testing.T) {
		// %ZZ is invalid percent encoding
		req := httptest.NewRequest(http.MethodGet, "/test?bad=%ZZ&q=union+select+1", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusForbidden {
			t.Errorf("expected 403 for malformed URL with attack payload, got %d", rec.Code)
		}
	})

	// 2. Repeated query parameters
	t.Run("RepeatedQueryParams", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/search?tag=safe&tag=%3Cscript%3Ealert(1)%3C/script%3E", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusForbidden {
			t.Errorf("expected 403 for repeated query param with XSS, got %d", rec.Code)
		}
	})
}

func TestWAF_GzipCompressedPayload(t *testing.T) {
	audit := NewAuditLogger(10, nil)
	waf := NewWAF(DefaultWAFConfig(), audit)

	var downstreamBytes []byte
	handler := waf.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		downstreamBytes, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))

	// 1. Gzip compressed payload with XSS
	var compressedAttack bytes.Buffer
	gzWriter := gzip.NewWriter(&compressedAttack)
	_, _ = gzWriter.Write([]byte(`{"data": "<script>alert('gz')</script>"}`))
	_ = gzWriter.Close()

	reqAttack := httptest.NewRequest(http.MethodPost, "/gz", bytes.NewReader(compressedAttack.Bytes()))
	reqAttack.Header.Set("Content-Type", "application/json")
	reqAttack.Header.Set("Content-Encoding", "gzip")
	recAttack := httptest.NewRecorder()

	handler.ServeHTTP(recAttack, reqAttack)

	if recAttack.Code != http.StatusForbidden {
		t.Errorf("expected 403 for gzip-compressed XSS payload, got %d", recAttack.Code)
	}

	// 2. Gzip compressed clean payload
	var compressedClean bytes.Buffer
	gzCleanWriter := gzip.NewWriter(&compressedClean)
	cleanPayload := []byte(`{"data": "clean payload through gzip compression"}`)
	_, _ = gzCleanWriter.Write(cleanPayload)
	_ = gzCleanWriter.Close()

	reqClean := httptest.NewRequest(http.MethodPost, "/gz", bytes.NewReader(compressedClean.Bytes()))
	reqClean.Header.Set("Content-Type", "application/json")
	reqClean.Header.Set("Content-Encoding", "gzip")
	recClean := httptest.NewRecorder()

	handler.ServeHTTP(recClean, reqClean)

	if recClean.Code != http.StatusOK {
		t.Errorf("expected 200 for clean gzip payload, got %d", recClean.Code)
	}
	if !bytes.Equal(downstreamBytes, compressedClean.Bytes()) {
		t.Errorf("expected downstream to receive exact compressed bytes intact")
	}
}

func TestWAF_LargeStreamingBodyIntegrity(t *testing.T) {
	audit := NewAuditLogger(10, nil)
	waf := NewWAF(DefaultWAFConfig(), audit)

	// Stream 1MB of clean text
	oneMB := bytes.Repeat([]byte("0123456789abcdef"), 64*1024)
	var streamReceived []byte

	handler := waf.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		streamReceived, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/upload-large", bytes.NewReader(oneMB))
	req.Header.Set("Content-Type", "text/plain")
	rec := httptest.NewRecorder()

	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if len(streamReceived) != len(oneMB) {
		t.Fatalf("stream length mismatch: got %d, want %d", len(streamReceived), len(oneMB))
	}
	if !bytes.Equal(streamReceived, oneMB) {
		t.Errorf("stream content corrupted during WAF inspection")
	}
}

type failingBodyReader struct {
	chunks [][]byte
	idx    int
	err    error
	closed atomic.Bool
}

func (f *failingBodyReader) Read(p []byte) (int, error) {
	if f.idx < len(f.chunks) {
		n := copy(p, f.chunks[f.idx])
		f.chunks[f.idx] = f.chunks[f.idx][n:]
		if len(f.chunks[f.idx]) == 0 {
			f.idx++
		}
		return n, nil
	}
	return 0, f.err
}

func (f *failingBodyReader) Close() error {
	f.closed.Store(true)
	return nil
}

func TestWAF_BodyReadErrorRestorationAndFailure(t *testing.T) {
	audit := NewAuditLogger(10, nil)
	waf := NewWAF(DefaultWAFConfig(), audit)
	readErr := errors.New("simulated mid-body read error")

	t.Run("partial benign body followed by read error fails closed with 400 and preserves bytes", func(t *testing.T) {
		downstreamCalled := false
		handler := waf.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			downstreamCalled = true
			w.WriteHeader(http.StatusOK)
		}))

		fb := &failingBodyReader{chunks: [][]byte{[]byte("hello-partial")}, err: readErr}
		req := httptest.NewRequest(http.MethodPost, "/submit", fb)
		req.Header.Set("Content-Type", "text/plain")
		req.ContentLength = -1
		rec := httptest.NewRecorder()

		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 on body read error, got %d", rec.Code)
		}
		if downstreamCalled {
			t.Fatalf("downstream handler must not be called on body read error")
		}
		restored, rErr := io.ReadAll(req.Body)
		if string(restored) != "hello-partial" || !errors.Is(rErr, readErr) {
			t.Fatalf("expected restored bytes 'hello-partial' + readErr, got %q err=%v", string(restored), rErr)
		}
		_ = req.Body.Close()
		if !fb.closed.Load() {
			t.Fatalf("expected underlying Close() to be preserved")
		}
	})

	t.Run("partial malicious body followed by read error still blocked with 403", func(t *testing.T) {
		handler := waf.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))

		fb := &failingBodyReader{chunks: [][]byte{[]byte("q=UNION SELECT 1")}, err: readErr}
		req := httptest.NewRequest(http.MethodPost, "/submit", fb)
		req.Header.Set("Content-Type", "text/plain")
		req.ContentLength = -1
		rec := httptest.NewRecorder()

		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 WAF block on malicious partial chunk, got %d", rec.Code)
		}
	})

	t.Run("read error before any bytes fails closed with 400 and preserves Close", func(t *testing.T) {
		handler := waf.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))

		fb := &failingBodyReader{err: readErr}
		req := httptest.NewRequest(http.MethodPost, "/submit", fb)
		req.Header.Set("Content-Type", "text/plain")
		req.ContentLength = -1
		rec := httptest.NewRecorder()

		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 on immediate read error, got %d", rec.Code)
		}
		_ = req.Body.Close()
		if !fb.closed.Load() {
			t.Fatalf("expected underlying Close() to be preserved")
		}
	})
}

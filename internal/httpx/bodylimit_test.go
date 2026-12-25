package httpx

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/imleafz/containix/internal/core"
)

func TestBodyLimitContentLengthExceeded(t *testing.T) {
	cases := []struct {
		name     string
		path     string
		headers  map[string]string
		wantJSON bool
		wantHTML bool
	}{
		{"api json", "http://example.test/api/v1/upload", nil, true, false},
		{"html page", "http://example.test/page", nil, false, true},
		{"htmx fragment", "http://example.test/partials/form", map[string]string{"HX-Request": "true", "HX-Request-Type": "partial"}, false, true},
		{"probe plain", "http://example.test/metrics", nil, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logger, buf := newTestLogger(t)
			base := testBaseline(t)
			h := New(Options{Logger: logger, Metrics: base, LogSampleRate: 0, MaxBodyBytes: 16}).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				t.Fatal("handler must not run when Content-Length exceeds limit")
			}))
			req := httptest.NewRequest(http.MethodPost, tc.path, bytes.NewReader(bytes.Repeat([]byte("a"), 17)))
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusRequestEntityTooLarge {
				t.Fatalf("status = %d, want 413", rec.Code)
			}
			assertStaticSecurityHeaders(t, rec.Header())
			if rec.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("Cache-Control = %q", rec.Header().Get("Cache-Control"))
			}
			body := rec.Body.String()
			if tc.wantJSON {
				var env core.Envelope
				if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
					t.Fatalf("decode envelope: %v body=%q", err, body)
				}
				if env.Success || env.Code != core.CodePayloadTooLarge || env.RequestID != rec.Header().Get(RequestIDHeader) {
					t.Fatalf("unexpected envelope: %+v", env)
				}
				var data struct {
					MaxBytes int64 `json:"max_bytes"`
				}
				if err := json.Unmarshal(env.Data, &data); err != nil || data.MaxBytes != 16 {
					t.Fatalf("missing max_bytes: %s err=%v", env.Data, err)
				}
			}
			if tc.wantHTML {
				if !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") {
					t.Fatalf("content type = %q", rec.Header().Get("Content-Type"))
				}
				if !strings.Contains(body, "413") && !strings.Contains(body, "Payload too large") && !strings.Contains(body, "Payload Too Large") && !strings.Contains(body, "Request Entity Too Large") {
					t.Fatalf("HTML 413 body missing status text: %q", body)
				}
			}
			if !tc.wantJSON && !tc.wantHTML {
				if !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain") || strings.Contains(body, "{") {
					t.Fatalf("probe 413 must be plain text: ct=%q body=%q", rec.Header().Get("Content-Type"), body)
				}
			}
			lines := parseJSONLines(t, buf.String())
			access := findLogEvent(lines, "http.request")
			if access == nil || int(access["status"].(float64)) != 413 || access["error_code"] != string(core.CodePayloadTooLarge) || access["level"] != "WARN" {
				t.Fatalf("missing unsampled 413 access log: %#v", lines)
			}
			if strings.Contains(buf.String(), strings.Repeat("a", 17)) {
				t.Fatal("oversized body leaked into logs")
			}
			wantCount := 1.0
			if tc.name == "probe plain" {
				wantCount = 0 // 探针路径豁免 HTTP 指标
			}
			if got := base.HTTPRequests.Value("POST", "unmatched", "413"); got != wantCount {
				t.Fatalf("413 metric count = %v, want %v", got, wantCount)
			}
		})
	}
}

func TestBodyLimitWithinLimitAndChunkedOverflow(t *testing.T) {
	logger, _ := newTestLogger(t)
	h := New(Options{Logger: logger, LogSampleRate: 0, MaxBodyBytes: 8}).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := readAll(r)
		if WriteBodyLimitError(w, r, err, 8) {
			return
		}
		if err != nil {
			t.Errorf("read error: %v", err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)
	}))
	rec := doRequest(h, http.MethodPost, "http://example.test/api/v1/echo", bytes.NewReader([]byte("12345678")), nil)
	if rec.Code != http.StatusOK || rec.Body.String() != "12345678" {
		t.Fatalf("within limit failed: %d %q", rec.Code, rec.Body.String())
	}

	req := httptest.NewRequest(http.MethodPost, "http://example.test/api/v1/echo", bytes.NewReader(bytes.Repeat([]byte("b"), 20)))
	req.ContentLength = -1
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("chunked oversized status = %d, want 413", rec.Code)
	}
	var env core.Envelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil || env.Code != core.CodePayloadTooLarge {
		t.Fatalf("chunked 413 envelope = %q err=%v", rec.Body.String(), err)
	}
	if WriteBodyLimitError(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), http.ErrBodyReadAfterClose, 8) {
		t.Fatal("non-MaxBytesError must not be handled as body limit error")
	}
}

func readAll(r *http.Request) ([]byte, error) {
	var buf bytes.Buffer
	_, err := buf.ReadFrom(r.Body)
	return buf.Bytes(), err
}

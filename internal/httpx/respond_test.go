package httpx

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/imleafz/containix/internal/core"
)

func TestWriteErrorRateLimitEnvelopeAndHeaders(t *testing.T) {
	logger, buf := newTestLogger(t)
	base := testBaseline(t)
	h := New(Options{Logger: logger, Metrics: base, LogSampleRate: 0}).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st := StateFromContext(r.Context())
		st.SetRoute("api.auth.login", "/api/v1/auth/login")
		st.SetOutcome("rate_limited")
		st.MarkNonRoutine()
		appErr := core.New(core.CodeRateLimitExceeded, core.WithRetryAfter(7))
		WriteError(w, r, appErr, RequestID(r.Context()))
	}))
	rec := doRequest(h, http.MethodPost, "http://example.test/api/v1/auth/login", nil, nil)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", rec.Code)
	}
	if rec.Header().Get("Retry-After") != "7" {
		t.Fatalf("Retry-After = %q, want 7", rec.Header().Get("Retry-After"))
	}
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("429 missing security/cache headers: %v", rec.Header())
	}
	var env core.Envelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode 429 envelope: %v", err)
	}
	if env.Success || env.Code != core.CodeRateLimitExceeded || env.RequestID != rec.Header().Get(RequestIDHeader) {
		t.Fatalf("unexpected 429 envelope: %+v", env)
	}
	lines := parseJSONLines(t, buf.String())
	access := findLogEvent(lines, "http.request")
	if access == nil || int(access["status"].(float64)) != 429 || access["level"] != "WARN" ||
		access["outcome"] != "rate_limited" || access["error_code"] != string(core.CodeRateLimitExceeded) {
		t.Fatalf("unexpected 429 access log: %#v", lines)
	}
	if got := base.HTTPRequests.Value("POST", "api.auth.login", "429"); got != 1 {
		t.Fatalf("429 metric count = %v, want 1", got)
	}
}

func TestWriteErrorProbePlainAndNoJSON(t *testing.T) {
	logger, _ := newTestLogger(t)
	h := New(Options{Logger: logger, LogSampleRate: 0}).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		WriteError(w, r, core.New(core.CodePayloadTooLarge, core.WithData(core.MaxBytesData{MaxBytes: 64})), RequestID(r.Context()))
	}))
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://example.test/health", nil)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct[:len("text/plain")] != "text/plain" {
		t.Fatalf("probe content type = %q", ct)
	}
	if !strings.Contains(rec.Body.String(), "too large") || strings.Contains(rec.Body.String(), "{") {
		t.Fatalf("probe body = %q", rec.Body.String())
	}
}

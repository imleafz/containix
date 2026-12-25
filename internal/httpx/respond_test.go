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

func TestWriteErrorHTMLFragmentRequiresHXRequestAndPartialType(t *testing.T) {
	logger, _ := newTestLogger(t)
	h := New(Options{Logger: logger, LogSampleRate: 0}).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		WriteError(w, r, core.New(core.CodeValidationError, core.WithFields(core.FieldError{Field: "name", Code: core.FieldRequired, Message: "required"})), RequestID(r.Context()))
	}))
	cases := []struct {
		name     string
		headers  map[string]string
		fragment bool
	}{
		{"partial", map[string]string{"HX-Request": "true", "HX-Request-Type": "partial"}, true},
		{"partial mixed case", map[string]string{"HX-Request": "TRUE", "HX-Request-Type": "Partial"}, true},
		{"full", map[string]string{"HX-Request": "true", "HX-Request-Type": "full"}, false},
		{"missing type", map[string]string{"HX-Request": "true"}, false},
		{"unknown type", map[string]string{"HX-Request": "true", "HX-Request-Type": "morph"}, false},
		{"type only", map[string]string{"HX-Request-Type": "partial"}, false},
		{"not htmx", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "http://example.test/form", nil)
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnprocessableEntity {
				t.Fatalf("status = %d, want 422", rec.Code)
			}
			body := rec.Body.String()
			if tc.fragment {
				if !strings.HasPrefix(body, "<div role=\"alert\"") || strings.Contains(body, "<!DOCTYPE") {
					t.Fatalf("expected fragment, got %q", body)
				}
			} else {
				if !strings.HasPrefix(body, "<!DOCTYPE html>") {
					t.Fatalf("expected full page, got %q", body)
				}
			}
			if rec.Header().Get("Vary") != "HX-Request, HX-Request-Type" {
				t.Fatalf("Vary = %q", rec.Header().Get("Vary"))
			}
			if rec.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("Cache-Control = %q", rec.Header().Get("Cache-Control"))
			}
			if rec.Header().Get("Content-Type") != "text/html; charset=utf-8" {
				t.Fatalf("Content-Type = %q", rec.Header().Get("Content-Type"))
			}
		})
	}
}

func TestWriteErrorHTMLRendersSharedFieldErrorsEscaped(t *testing.T) {
	logger, _ := newTestLogger(t)
	h := New(Options{Logger: logger, LogSampleRate: 0}).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		appErr := core.ValidationError(
			core.FieldError{Field: "email", Code: core.FieldRequired, Message: "required <script>"},
			core.FieldError{Field: "query<bad>", Code: core.FieldUnknownParameter, Message: "unknown"},
		)
		WriteError(w, r, appErr, RequestID(r.Context()))
	}))
	for _, fragment := range []bool{false, true} {
		req := httptest.NewRequest(http.MethodPost, "http://example.test/form", nil)
		if fragment {
			req.Header.Set("HX-Request", "true")
			req.Header.Set("HX-Request-Type", "partial")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("fragment=%v status=%d", fragment, rec.Code)
		}
		body := rec.Body.String()
		if !strings.Contains(body, `data-error-fields`) || !strings.Contains(body, `data-field="email"`) ||
			!strings.Contains(body, `data-code="required"`) || !strings.Contains(body, `data-field="query&lt;bad&gt;"`) {
			t.Fatalf("fragment=%v missing rendered fields: %q", fragment, body)
		}
		if strings.Contains(body, "<script>") || !strings.Contains(body, "required &lt;script&gt;") {
			t.Fatalf("fragment=%v field/error not escaped: %q", fragment, body)
		}
	}
}

func TestWriteErrorHTMLErrorContractHeaders(t *testing.T) {
	logger, _ := newTestLogger(t)
	h := New(Options{Logger: logger, LogSampleRate: 0}).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/method":
			WriteError(w, r, core.New(core.CodeMethodNotAllowed, core.WithAllow(http.MethodGet, http.MethodHead)), RequestID(r.Context()))
		case "/limit":
			WriteError(w, r, core.New(core.CodeRateLimitExceeded, core.WithRetryAfter(9)), RequestID(r.Context()))
		case "/notfound":
			WriteError(w, r, core.New(core.CodeNotFound), RequestID(r.Context()))
		}
	}))
	rec := doRequest(h, http.MethodPost, "http://example.test/method", nil, nil)
	if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("405 HTML Allow = %q status=%d", rec.Header().Get("Allow"), rec.Code)
	}
	if rec.Header().Get("Vary") != "HX-Request, HX-Request-Type" {
		t.Fatalf("405 Vary = %q", rec.Header().Get("Vary"))
	}
	rec = doRequest(h, http.MethodPost, "http://example.test/limit", nil, nil)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "9" {
		t.Fatalf("429 HTML Retry-After = %q status=%d", rec.Header().Get("Retry-After"), rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "Rate limit exceeded") {
		t.Fatalf("429 HTML missing message: %q", rec.Body.String())
	}
	rec = doRequest(h, http.MethodGet, "http://example.test/notfound", nil, nil)
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "Not found.") {
		t.Fatalf("404 HTML = %d %q", rec.Code, rec.Body.String())
	}
}

func TestWriteErrorProbe404MatchesHTTPNotFound(t *testing.T) {
	logger, _ := newTestLogger(t)
	h := New(Options{Logger: logger, LogSampleRate: 0}).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/metrics" {
			WriteError(w, r, core.New(core.CodeNotFound), RequestID(r.Context()))
			return
		}
		http.NotFound(w, r)
	}))
	recWrite := doRequest(h, http.MethodGet, "http://example.test/metrics", nil, nil)
	recMux := doRequest(h, http.MethodGet, "http://example.test/unregistered", nil, nil)
	if recWrite.Code != http.StatusNotFound || recMux.Code != http.StatusNotFound {
		t.Fatalf("status write=%d mux=%d", recWrite.Code, recMux.Code)
	}
	if recWrite.Body.String() != recMux.Body.String() || recWrite.Body.String() != "404 page not found\n" {
		t.Fatalf("probe 404 body %q != unregistered route body %q", recWrite.Body.String(), recMux.Body.String())
	}
	if recWrite.Header().Get("Content-Type") != recMux.Header().Get("Content-Type") {
		t.Fatalf("probe 404 content type %q != %q", recWrite.Header().Get("Content-Type"), recMux.Header().Get("Content-Type"))
	}
}

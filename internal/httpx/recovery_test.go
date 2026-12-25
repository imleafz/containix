package httpx

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/imleafz/containix/internal/core"
)

func TestRecoveryAPIReturnsEnvelopeWithoutLeaks(t *testing.T) {
	logger, buf := newTestLogger(t)
	base := testBaseline(t)
	opts := Options{Logger: logger, Metrics: base, LogSampleRate: 0}
	secret := "panic-secret-value-email@example.com"
	h := New(opts).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if state := StateFromContext(r.Context()); state != nil {
			state.SetRoute("api.boom.get", "/api/v1/boom")
		}
		panic("boom: " + secret)
	}))
	rec := doRequest(h, http.MethodGet, "http://example.test/api/v1/boom?token=secret-query", nil, nil)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("content type = %q", ct)
	}
	requestID := rec.Header().Get(RequestIDHeader)
	if !uuidv7Pattern.MatchString(requestID) {
		t.Fatalf("request id = %q", requestID)
	}
	var env core.Envelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode envelope: %v body=%s", err, rec.Body.String())
	}
	if env.Success || env.Code != core.CodeInternalError || env.RequestID != requestID || env.Message != core.CodeInternalError.DefaultMessage() {
		t.Fatalf("unexpected envelope: %+v", env)
	}
	if env.Validate() != nil {
		t.Fatalf("envelope validation failed: %v", env.Validate())
	}
	// 密码/查询串/堆栈/SQL/绝对路径不得泄露到响应。
	body := rec.Body.String()
	for _, forbidden := range []string{secret, "secret-query", "goroutine", "/Users/", ".go:", "panic-recovered"} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("response leaked %q: %s", forbidden, body)
		}
	}
	assertStaticSecurityHeaders(t, rec.Header())
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control = %q", rec.Header().Get("Cache-Control"))
	}
	// 日志：含脱敏 stack、request_id、panic 事件与访问日志 500，不含秘密/绝对路径。
	lines := parseJSONLines(t, buf.String())
	panicLog := findLogEvent(lines, "http.panic")
	if panicLog == nil {
		t.Fatalf("missing panic log: %s", buf.String())
	}
	if panicLog["level"] != "ERROR" || panicLog["request_id"] != requestID {
		t.Fatalf("unexpected panic log fields: %#v", panicLog)
	}
	if panicLog["panic_type"] != "string" {
		t.Fatalf("panic_type = %v, want string", panicLog["panic_type"])
	}
	stack, _ := panicLog["stack"].(string)
	if stack == "" || strings.Contains(stack, "/Users/") || strings.Contains(stack, "\\") && strings.Contains(stack, "C:") {
		t.Fatalf("stack not sanitized: %q", stack)
	}
	if strings.Contains(buf.String(), secret) || strings.Contains(buf.String(), "secret-query") {
		t.Fatalf("log leaked secret/query: %s", buf.String())
	}
	access := findLogEvent(lines, "http.request")
	if access == nil || access["level"] != "ERROR" || int(access["status"].(float64)) != 500 ||
		access["error_code"] != string(core.CodeInternalError) || access["outcome"] != "panic" {
		t.Fatalf("unexpected access log after panic: %#v", access)
	}
	if got := base.HTTPRequests.Value("GET", "api.boom.get", "500"); got != 1 {
		t.Fatalf("panic request metric = %v, want 1", got)
	}
	if got := base.HTTPRequests.Value("GET", "unmatched", "500"); got != 0 {
		t.Fatalf("panic request leaked raw/unmatched metric: %v", got)
	}
}

func TestRecoveryHTMLPageFragmentAndProbe(t *testing.T) {
	for _, tc := range []struct {
		name       string
		method     string
		target     string
		headers    map[string]string
		wantPrefix string
		wantHTML   bool
		wantPlain  bool
	}{
		{"html page", http.MethodGet, "http://example.test/", nil, "<!DOCTYPE html>", true, false},
		{"htmx fragment", http.MethodGet, "http://example.test/partials/x", map[string]string{"HX-Request": "true"}, "<div role=\"alert\"", true, false},
		{"probe plain", http.MethodGet, "http://example.test/health", nil, "", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logger, _ := newTestLogger(t)
			h := New(Options{Logger: logger, LogSampleRate: 0}).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				panic("internal detail /secret/path")
			}))
			req := httptest.NewRequest(tc.method, tc.target, nil)
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusInternalServerError {
				t.Fatalf("status = %d", rec.Code)
			}
			body := rec.Body.String()
			if strings.Contains(body, "/secret/path") || strings.Contains(body, "goroutine") {
				t.Fatalf("response leaked internal panic details: %s", body)
			}
			assertStaticSecurityHeaders(t, rec.Header())
			if tc.wantHTML {
				if !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") || !strings.HasPrefix(body, tc.wantPrefix) {
					t.Fatalf("unexpected HTML response: ct=%q body=%q", rec.Header().Get("Content-Type"), body)
				}
				if tc.name == "htmx fragment" && strings.Contains(body, "<!DOCTYPE html>") {
					t.Fatalf("htmx fragment response must not be full page: %s", body)
				}
			}
			if tc.wantPlain {
				if !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain") {
					t.Fatalf("probe content type = %q", rec.Header().Get("Content-Type"))
				}
				if strings.Contains(body, "{") || strings.Contains(body, "code") {
					t.Fatalf("probe panic response must be plain: %q", body)
				}
				if rec.Header().Get("WWW-Authenticate") != "" {
					t.Fatal("probe 500 must not send WWW-Authenticate")
				}
			}
		})
	}
}

func TestRecoveryDoesNotWriteAfterPartialResponse(t *testing.T) {
	logger, buf := newTestLogger(t)
	h := New(Options{Logger: logger, LogSampleRate: 0}).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("partial"))
		panic("late panic")
	}))
	rec := doRequest(h, http.MethodGet, "http://example.test/api/v1/partial", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 after partial response", rec.Code)
	}
	if rec.Body.String() != "partial" {
		t.Fatalf("body = %q, want partial only", rec.Body.String())
	}
	if findLogEvent(parseJSONLines(t, buf.String()), "http.panic") == nil {
		t.Fatal("panic after partial response was not logged")
	}
}

func TestRecoveryRepanicsAbortHandler(t *testing.T) {
	logger, _ := newTestLogger(t)
	h := New(Options{Logger: logger, LogSampleRate: 0}).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic(http.ErrAbortHandler)
	}))
	defer func() {
		if got := recover(); got != http.ErrAbortHandler {
			t.Fatalf("recover = %v, want ErrAbortHandler", got)
		}
	}()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/abort", nil)
	h.ServeHTTP(rec, req)
	t.Fatal("expected panic rethrow")
}

func TestSanitizeStackRemovesAbsolutePathsAndCapsLength(t *testing.T) {
	raw := []byte("goroutine 1 [running]:\nmain.foo()\n\t/Users/alice/private/project/internal/x.go:42 +0x1a\nmain.bar()\n\tC:\\Users\\bob\\repo\\y.go:7 +0x2\n")
	got := SanitizeStack(raw, 512)
	if strings.Contains(got, "/Users/") || strings.Contains(got, "C:\\Users") || strings.Contains(got, "alice") || strings.Contains(got, "bob") {
		t.Fatalf("stack leaked host path: %q", got)
	}
	if !strings.Contains(got, "x.go:42") || !strings.Contains(got, "y.go:7") {
		t.Fatalf("stack lost file basenames: %q", got)
	}
	capped := SanitizeStack([]byte(strings.Repeat("frame\n", 200)), 50)
	if len(capped) > 50 {
		t.Fatalf("stack length = %d, want <=50", len(capped))
	}
}

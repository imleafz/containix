package httpx

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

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
		name         string
		path         string
		headers      map[string]string
		wantFragment bool
		wantPlain    bool
	}{
		{"html page", "/", nil, false, false},
		{"htmx partial fragment", "/partials/x", map[string]string{"HX-Request": "true", "HX-Request-Type": "partial"}, true, false},
		{"htmx partial mixed case", "/partials/x", map[string]string{"HX-Request": "TRUE", "HX-Request-Type": "Partial"}, true, false},
		{"htmx full falls back to full page", "/partials/x", map[string]string{"HX-Request": "true", "HX-Request-Type": "full"}, false, false},
		{"htmx missing type falls back to full page", "/partials/x", map[string]string{"HX-Request": "true"}, false, false},
		{"htmx unknown type falls back to full page", "/partials/x", map[string]string{"HX-Request": "true", "HX-Request-Type": "morph"}, false, false},
		{"HX-Request-Type partial without HX-Request falls back", "/partials/x", map[string]string{"HX-Request-Type": "partial"}, false, false},
		{"probe plain", "/health", nil, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logger, _ := newTestLogger(t)
			h := New(Options{Logger: logger, LogSampleRate: 0}).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				panic("internal detail /secret/path")
			}))
			req := httptest.NewRequest(http.MethodGet, "http://example.test"+tc.path, nil)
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
				return
			}
			if !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") {
				t.Fatalf("content type = %q", rec.Header().Get("Content-Type"))
			}
			if got := rec.Header().Get("Vary"); got != "HX-Request, HX-Request-Type" {
				t.Fatalf("Vary = %q", got)
			}
			if tc.wantFragment {
				if !strings.HasPrefix(body, "<div role=\"alert\"") || strings.Contains(body, "<!DOCTYPE html>") {
					t.Fatalf("expected HTML fragment, got %q", body)
				}
			} else {
				if !strings.HasPrefix(body, "<!DOCTYPE html>") {
					t.Fatalf("expected full HTML page, got %q", body)
				}
			}
		})
	}
}

func TestRecoveryAbortsConnectionAfterPartialResponse(t *testing.T) {
	logger, buf := newTestLogger(t)
	base := testBaseline(t)
	handlerDone := make(chan struct{})
	h := New(Options{Logger: logger, Metrics: base, LogSampleRate: 0}).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if st := StateFromContext(r.Context()); st != nil {
			st.SetRoute("api.partial.get", "/api/v1/partial")
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("partial"))
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		close(handlerDone)
		panic("late panic")
	}))
	srv := httptest.NewServer(h)
	defer srv.Close()

	conn, err := net.DialTimeout("tcp", srv.Listener.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := fmt.Fprintf(conn, "GET /api/v1/partial HTTP/1.1\r\nHost: example.test\r\n\r\n"); err != nil {
		t.Fatalf("write request: %v", err)
	}
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("read response headers: %v", err)
	}
	data, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if readErr == nil {
		t.Fatalf("aborted response must not look complete: status=%d body=%q", resp.StatusCode, data)
	}
	if resp.StatusCode == http.StatusOK && string(data) == "partial" && readErr == nil {
		t.Fatalf("truncated response treated as complete 200 partial")
	}
	select {
	case <-handlerDone:
	case <-time.After(2 * time.Second):
		t.Fatal("handler did not finish")
	}

	// 外层 AccessLog/Metrics defer 在中止 panic 传播期间仍必须记录统计。
	lines := parseJSONLines(t, buf.String())
	panicLog := findLogEvent(lines, "http.panic")
	if panicLog == nil || panicLog["level"] != "ERROR" {
		t.Fatalf("missing panic log: %s", buf.String())
	}
	access := findLogEvent(lines, "http.request")
	if access == nil || access["level"] != "ERROR" || int(access["status"].(float64)) != 500 ||
		access["outcome"] != "panic" || access["error_code"] != "INTERNAL_ERROR" {
		t.Fatalf("outer access log did not record aborted response: %#v", access)
	}
	if got := base.HTTPRequests.Value("GET", "api.partial.get", "500"); got != 1 {
		t.Fatalf("outer metrics did not record aborted response: %v", got)
	}
	if got := base.HTTPInFlight.Value(); got != 0 {
		t.Fatalf("in-flight gauge leaked after abort: %v", got)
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

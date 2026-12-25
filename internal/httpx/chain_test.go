package httpx

import (
	"bufio"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestStackOrderContract(t *testing.T) {
	logger, buf := newTestLogger(t)
	base := testBaseline(t)
	called := false
	h := New(Options{
		Logger:        logger,
		Metrics:       base,
		LogSampleRate: 0,
		MaxBodyBytes:  4,
	}).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))
	// BodyLimit 在安全头之内：413 仍带安全头、X-Request-Id、CSP、no-store 与被计数/记录。
	rec := doRequest(h, http.MethodPost, "http://example.test/api/v1/thing", strings.NewReader("12345"), nil)
	if called {
		t.Fatal("body limit did not run before handler")
	}
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d", rec.Code)
	}
	if rec.Header().Get(RequestIDHeader) == "" || rec.Header().Get("X-Content-Type-Options") != "nosniff" ||
		rec.Header().Get("Content-Security-Policy") != CSPNonHTML || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("missing integrated headers on body limit response: %v", rec.Header())
	}
	if got := base.HTTPRequests.Value("POST", "unmatched", "413"); got != 1 {
		t.Fatalf("body limit response not counted: %v", got)
	}
	lines := parseJSONLines(t, buf.String())
	if findLogEvent(lines, "http.request") == nil {
		t.Fatalf("body limit response not logged: %s", buf.String())
	}
}

func TestStackRecoverySeesSecurityHeadersAndLogging(t *testing.T) {
	logger, buf := newTestLogger(t)
	base := testBaseline(t)
	h := New(Options{Logger: logger, Metrics: base, LogSampleRate: 0, SlowRequestThreshold: 2 * time.Millisecond}).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		StateFromContext(r.Context()).SetRoute("api.panic.get", "/api/v1/panic")
		panic("secret panic value")
	}))
	rec := doRequest(h, http.MethodGet, "http://example.test/api/v1/panic", nil, nil)
	if rec.Code != 500 {
		t.Fatalf("status = %d", rec.Code)
	}
	assertStaticSecurityHeaders(t, rec.Header())
	if rec.Header().Get("Content-Type") != "application/json; charset=utf-8" {
		t.Fatalf("API panic content type = %q", rec.Header().Get("Content-Type"))
	}
	if rec.Header().Get("Content-Security-Policy") != CSPNonHTML {
		t.Fatalf("API panic CSP = %q", rec.Header().Get("Content-Security-Policy"))
	}
	lines := parseJSONLines(t, buf.String())
	if findLogEvent(lines, "http.panic") == nil || findLogEvent(lines, "http.request") == nil {
		t.Fatalf("missing recovery/access logs: %s", buf.String())
	}
	if got := base.HTTPRequests.Value("GET", "api.panic.get", "500"); got != 1 {
		t.Fatalf("panic metric = %v", got)
	}
	if base.HTTPInFlight.Value() != 0 {
		t.Fatalf("in-flight gauge leaked: %v", base.HTTPInFlight.Value())
	}
}

func TestStackWriterInterfacesSupportsFlushAndHijack(t *testing.T) {
	logger, _ := newTestLogger(t)
	h := New(Options{Logger: logger, LogSampleRate: 0}).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := w.(http.Flusher); !ok {
			t.Error("wrapped writer does not implement http.Flusher")
		}
		if _, ok := w.(http.Hijacker); !ok {
			t.Error("wrapped writer does not implement http.Hijacker")
		}
		rc := http.NewResponseController(w)
		if err := rc.Flush(); err != nil {
			t.Errorf("ResponseController.Flush: %v", err)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(": ping\n\n"))
	}))
	base := &fakeHijackWriter{header: make(http.Header), conn: &net.TCPConn{}}
	req := httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/stream", nil)
	h.ServeHTTP(base, req)
	if !base.flushed {
		t.Fatal("Flush did not propagate through middleware writers")
	}
	if base.status != http.StatusOK {
		t.Fatalf("status = %d", base.status)
	}
	if !strings.Contains(base.body.String(), ": ping") {
		t.Fatalf("response body = %q", base.body.String())
	}
}

type fakeHijackWriter struct {
	header  http.Header
	status  int
	body    strings.Builder
	flushed bool
	conn    net.Conn
}

func (f *fakeHijackWriter) Header() http.Header { return f.header }

func (f *fakeHijackWriter) WriteHeader(status int) {
	if f.status == 0 {
		f.status = status
	}
}

func (f *fakeHijackWriter) Write(p []byte) (int, error) {
	if f.status == 0 {
		f.status = http.StatusOK
	}
	return f.body.Write(p)
}

func (f *fakeHijackWriter) Flush() { f.flushed = true }

func (f *fakeHijackWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return f.conn, bufio.NewReadWriter(bufio.NewReader(strings.NewReader("")), bufio.NewWriter(&strings.Builder{})), nil
}

func TestStackImplementsResponseWriterInterfacesChain(t *testing.T) {
	logger, _ := newTestLogger(t)
	// 安全头 writer 的 Hijack 委托到底层。
	called := false
	h := SecurityHeadersMiddleware(Options{Logger: logger})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		if _, ok := w.(http.Hijacker); !ok {
			t.Error("securityHeadersWriter missing Hijacker")
		}
		nc, _, err := w.(http.Hijacker).Hijack()
		if err != nil || nc == nil {
			t.Errorf("Hijack failed: %v", err)
		}
	}))
	base := &fakeHijackWriter{header: make(http.Header), conn: &net.TCPConn{}}
	req := httptest.NewRequest(http.MethodGet, "http://example.test/ws", nil)
	h.ServeHTTP(base, req)
	if !called {
		t.Fatal("handler not called")
	}
}

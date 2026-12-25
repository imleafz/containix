package httpx

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type featureWriter struct {
	header  http.Header
	status  int
	body    bytes.Buffer
	reads   int
	pushed  []string
	flushed bool
}

func newFeatureWriter() *featureWriter {
	return &featureWriter{header: make(http.Header)}
}

func (f *featureWriter) Header() http.Header { return f.header }

func (f *featureWriter) WriteHeader(code int) {
	if f.status == 0 {
		f.status = code
	}
}

func (f *featureWriter) Write(p []byte) (int, error) {
	if f.status == 0 {
		f.status = http.StatusOK
	}
	return f.body.Write(p)
}

func (f *featureWriter) ReadFrom(r io.Reader) (int64, error) {
	if f.status == 0 {
		f.status = http.StatusOK
	}
	f.reads++
	return f.body.ReadFrom(r)
}

func (f *featureWriter) Push(target string, opts *http.PushOptions) error {
	f.pushed = append(f.pushed, target)
	return nil
}

func (f *featureWriter) Flush() { f.flushed = true }

type writeOnlyWriter struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func newWriteOnlyWriter() *writeOnlyWriter {
	return &writeOnlyWriter{header: make(http.Header)}
}

func (w *writeOnlyWriter) Header() http.Header { return w.header }

func (w *writeOnlyWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
}

func (w *writeOnlyWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.body.Write(p)
}

func TestStackReadFromAndPushPassthroughWithByteCount(t *testing.T) {
	logger, buf := newTestLogger(t)
	h := New(Options{Logger: logger, LogSampleRate: 1}).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if st := StateFromContext(r.Context()); st != nil {
			st.SetRoute("api.asset.get", "/api/v1/asset")
		}
		if pusher, ok := w.(http.Pusher); ok {
			if err := pusher.Push("/static/app-12345678.js", nil); err != nil {
				t.Errorf("Push: %v", err)
			}
		} else {
			t.Error("wrapped writer does not implement http.Pusher")
		}
		rf, ok := w.(io.ReaderFrom)
		if !ok {
			t.Fatal("wrapped writer does not implement io.ReaderFrom")
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		n, err := rf.ReadFrom(strings.NewReader("hello readerfrom"))
		if err != nil || n != int64(len("hello readerfrom")) {
			t.Fatalf("ReadFrom = %d, %v", n, err)
		}
	}))
	base := newFeatureWriter()
	req := httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/asset", nil)
	h.ServeHTTP(base, req)
	if base.reads != 1 {
		t.Fatalf("underlying ReaderFrom calls = %d, want 1", base.reads)
	}
	if base.body.String() != "hello readerfrom" {
		t.Fatalf("body = %q", base.body.String())
	}
	if len(base.pushed) != 1 || base.pushed[0] != "/static/app-12345678.js" {
		t.Fatalf("pushed = %v", base.pushed)
	}
	if base.status != http.StatusOK {
		t.Fatalf("status = %d", base.status)
	}
	if base.header.Get("X-Content-Type-Options") != "nosniff" || base.header.Get("Content-Security-Policy") != CSPNonHTML {
		t.Fatalf("security headers not applied on ReadFrom path: %v", base.header)
	}
	lines := parseJSONLines(t, buf.String())
	access := findLogEvent(lines, "http.request")
	if access == nil {
		t.Fatalf("missing access log: %s", buf.String())
	}
	if got := int64(access["bytes"].(float64)); got != int64(len("hello readerfrom")) {
		t.Fatalf("access log bytes = %d, want %d", got, len("hello readerfrom"))
	}
}

func TestStackReadFromFallbackWithoutUnderlyingReaderFromKeepsByteCount(t *testing.T) {
	logger, buf := newTestLogger(t)
	h := New(Options{Logger: logger, LogSampleRate: 1}).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if st := StateFromContext(r.Context()); st != nil {
			st.SetRoute("api.fallback.get", "/api/v1/fallback")
		}
		rf, ok := w.(io.ReaderFrom)
		if !ok {
			t.Fatal("wrapped writer does not implement io.ReaderFrom")
		}
		n, err := rf.ReadFrom(strings.NewReader("fallback body"))
		if err != nil || n != int64(len("fallback body")) {
			t.Fatalf("ReadFrom = %d, %v", n, err)
		}
	}))
	base := newWriteOnlyWriter()
	req := httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/fallback", nil)
	h.ServeHTTP(base, req)
	if base.body.String() != "fallback body" {
		t.Fatalf("body = %q", base.body.String())
	}
	lines := parseJSONLines(t, buf.String())
	access := findLogEvent(lines, "http.request")
	if access == nil || int64(access["bytes"].(float64)) != int64(len("fallback body")) {
		t.Fatalf("fallback byte count wrong: %#v", access)
	}
}

func TestResponseCapturePushUnsupportedDelegates(t *testing.T) {
	rec := httptest.NewRecorder()
	capture := &responseCapture{ResponseWriter: rec}
	if err := capture.Push("/x", nil); err != http.ErrNotSupported {
		t.Fatalf("Push on non-Pusher = %v, want ErrNotSupported", err)
	}
	if _, err := capture.ReadFrom(strings.NewReader("abc")); err != nil {
		t.Fatalf("ReadFrom fallback: %v", err)
	}
	if rec.Body.String() != "abc" || capture.bytes != 3 {
		t.Fatalf("body=%q bytes=%d", rec.Body.String(), capture.bytes)
	}
}

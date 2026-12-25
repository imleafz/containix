package httpx

import (
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func assertStaticSecurityHeaders(t *testing.T, h http.Header) {
	t.Helper()
	want := map[string]string{
		"X-Content-Type-Options":       "nosniff",
		"X-Frame-Options":              "DENY",
		"Referrer-Policy":              "strict-origin-when-cross-origin",
		"Permissions-Policy":           PermissionsPolicyValue,
		"Cross-Origin-Opener-Policy":   "same-origin",
		"Cross-Origin-Resource-Policy": "same-origin",
		"X-XSS-Protection":             "0",
	}
	for k, v := range want {
		if got := h.Get(k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
	if h.Get("Server") != "" || h.Get("X-Powered-By") != "" {
		t.Errorf("leaky server headers present: %v", h)
	}
	for k := range h {
		if strings.HasPrefix(k, "Access-Control-") {
			t.Errorf("unexpected CORS header %s", k)
		}
	}
}

func TestSecurityHeadersHTMLCSPNonceAndCache(t *testing.T) {
	logger, _ := newTestLogger(t)
	opts := Options{Logger: logger, LogSampleRate: 0}
	nonces := map[string]bool{}
	h := New(opts).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nonce := CSPNonce(r.Context())
		if nonce == "" {
			t.Error("handler missing CSP nonce")
		}
		nonces[nonce] = true
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<p>ok</p>"))
	}))
	noncePattern := regexp.MustCompile(`'nonce-([A-Za-z0-9+/=]+)'`)
	for i := 0; i < 2; i++ {
		rec := doRequest(h, http.MethodGet, "http://example.test/page", nil, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d", rec.Code)
		}
		assertStaticSecurityHeaders(t, rec.Header())
		csp := rec.Header().Get("Content-Security-Policy")
		for _, want := range []string{
			"default-src 'none'",
			"script-src 'self' 'nonce-",
			"script-src-attr 'none'",
			"'strict-dynamic'",
			"style-src 'self' 'nonce-",
			"style-src-attr 'none'",
			"img-src 'self' data:",
			"connect-src 'self'",
			"object-src 'none'",
			"base-uri 'none'",
			"form-action 'self'",
			"frame-ancestors 'none'",
			"manifest-src 'self'",
			"worker-src 'none'",
		} {
			if !strings.Contains(csp, want) {
				t.Errorf("HTML CSP missing %q: %s", want, csp)
			}
		}
		if strings.Contains(csp, "unsafe-inline") || strings.Contains(csp, "unsafe-eval") {
			t.Errorf("CSP must not contain unsafe-*: %s", csp)
		}
		matches := noncePattern.FindAllStringSubmatch(csp, -1)
		if len(matches) < 2 {
			t.Fatalf("expected script/style nonces in CSP: %s", csp)
		}
		sawNonce := matches[0][1]
		for _, m := range matches[1:] {
			if m[1] != sawNonce {
				t.Errorf("script/style nonces differ: %v", matches)
			}
		}
		if rec.Header().Get("Strict-Transport-Security") != "" {
			t.Fatal("HSTS must not be sent over plain HTTP")
		}
		if rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("Cache-Control = %q, want no-store", rec.Header().Get("Cache-Control"))
		}
	}
	if len(nonces) != 2 {
		t.Fatalf("expected distinct per-response nonces, got %d", len(nonces))
	}
}

func TestSecurityHeadersNonHTMLCSPAndCORSStripping(t *testing.T) {
	logger, _ := newTestLogger(t)
	h := New(Options{Logger: logger, LogSampleRate: 0}).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		w.Header().Set("Access-Control-Allow-Headers", "Authorization")
		w.Header().Set("Access-Control-Allow-Methods", "GET")
		w.Header().Set("Access-Control-Expose-Headers", "X-Evil")
		w.Header().Set("Access-Control-Max-Age", "600")
		w.Header().Set("Server", "leaky")
		w.Header().Set("X-Powered-By", "leaky")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	}))
	rec := doRequest(h, http.MethodGet, "http://example.test/api/v1/thing", nil, map[string]string{"Origin": "https://evil.example"})
	if rec.Header().Get("Content-Security-Policy") != CSPNonHTML {
		t.Fatalf("non-HTML CSP = %q, want %q", rec.Header().Get("Content-Security-Policy"), CSPNonHTML)
	}
	assertStaticSecurityHeaders(t, rec.Header())
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control = %q", rec.Header().Get("Cache-Control"))
	}
}

func TestSecurityHeadersQuietProbeHTMLUsesNonHTMLCSP(t *testing.T) {
	logger, _ := newTestLogger(t)
	h := New(Options{Logger: logger, LogSampleRate: 0}).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
	}))
	rec := doRequest(h, http.MethodGet, "http://example.test/debug/pprof/", nil, nil)
	if got := rec.Header().Get("Content-Security-Policy"); got != CSPNonHTML {
		t.Fatalf("probe CSP = %q, want non-HTML policy", got)
	}
}

func TestSecurityHeadersPreserveExplicitPublicCacheControl(t *testing.T) {
	logger, _ := newTestLogger(t)
	h := New(Options{Logger: logger, LogSampleRate: 0}).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		w.Header().Set("ETag", `"abc"`)
		w.WriteHeader(http.StatusOK)
	}))
	rec := doRequest(h, http.MethodGet, "http://example.test/static/app-12345678.css", nil, nil)
	if got := rec.Header().Get("Cache-Control"); got != "public, max-age=31536000, immutable" {
		t.Fatalf("static cache control overwritten: %q", got)
	}
	if rec.Header().Get("ETag") != `"abc"` {
		t.Fatal("ETag missing")
	}
	assertStaticSecurityHeaders(t, rec.Header())
}

func TestSecurityHeadersNonceFailureFailsClosed(t *testing.T) {
	logger, buf := newTestLogger(t)
	base := testBaseline(t)
	// Request ID 读取 10 字节后随机源耗尽，nonce 生成失败。
	reader := &limitedThenFailReader{data: []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}}
	opts := Options{Logger: logger, Metrics: base, Random: reader, LogSampleRate: 0}
	called := false
	h := New(opts).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))
	rec := doRequest(h, http.MethodGet, "http://example.test/page", nil, nil)
	if called {
		t.Fatal("handler must not run when nonce generation fails")
	}
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "code") && strings.Contains(rec.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("HTML request should not receive JSON envelope: %s", rec.Body.String())
	}
	assertStaticSecurityHeaders(t, rec.Header())
	if rec.Header().Get("Content-Security-Policy") != CSPNonHTML {
		t.Fatalf("failure CSP = %q", rec.Header().Get("Content-Security-Policy"))
	}
	lines := parseJSONLines(t, buf.String())
	entry := findLogEvent(lines, "http.csp_nonce_failed")
	if entry == nil || entry["level"] != "ERROR" {
		t.Fatalf("missing nonce failure error log: %#v", lines)
	}
}

type limitedThenFailReader struct {
	data []byte
	off  int
}

func (r *limitedThenFailReader) Read(p []byte) (int, error) {
	if r.off >= len(r.data) {
		return 0, io.ErrUnexpectedEOF
	}
	n := copy(p, r.data[r.off:])
	r.off += n
	return n, nil
}

func TestSecurityHeadersHSTSWithTLS(t *testing.T) {
	logger, _ := newTestLogger(t)
	h := New(Options{Logger: logger, LogSampleRate: 0}).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodGet, "https://example.test/", nil)
	req.TLS = &tlsStatePlaceholder
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if got := rec.Header().Get("Strict-Transport-Security"); got != HSTSValue {
		t.Fatalf("HSTS = %q, want %q", got, HSTSValue)
	}
	if strings.Contains(HSTSValue, "preload") {
		t.Fatal("HSTS must not include preload by default")
	}
}

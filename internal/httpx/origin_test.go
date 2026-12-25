package httpx

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/imleafz/containix/internal/core"
)

func TestNormalizeOrigin(t *testing.T) {
	valid := map[string]string{
		"https://Example.COM":       "https://example.com",
		"https://example.com:443":   "https://example.com",
		"http://example.com:80":     "http://example.com",
		"http://example.com:8080":   "http://example.com:8080",
		"http://[::1]:8090":         "http://[::1]:8090",
		"https://[2001:db8::1]:443": "https://[2001:db8::1]",
		"http://127.0.0.1:8090":     "http://127.0.0.1:8090",
	}
	for raw, want := range valid {
		got, ok := NormalizeOrigin(raw)
		if !ok || got != want {
			t.Errorf("NormalizeOrigin(%q) = %q,%v want %q", raw, got, ok, want)
		}
	}
	for _, raw := range []string{
		"", "null", "NULL", "https://", "https:///path", "https://example.com/path",
		"https://example.com/", "https://user@example.com", "https://example.com?x=1",
		"https://example.com#frag", "https://example.com:", "https://example.com:0",
		"https://example.com:65536", "https://example.com:abc", "ftp://example.com",
		" https://example.com", "https://example.com ", "https://exa mple.com",
		"https://example.com\n",
	} {
		if got, ok := NormalizeOrigin(raw); ok {
			t.Errorf("NormalizeOrigin(%q) unexpectedly accepted as %q", raw, got)
		}
	}
}

func TestOriginPolicyExpectedAndCheck(t *testing.T) {
	policy := OriginPolicy{PublicOrigin: "https://public.example.com/"}
	if got := policy.ExpectedOrigin(httptest.NewRequest(http.MethodGet, "http://internal.example/", nil)); got != "https://public.example.com" {
		t.Fatalf("expected configured public origin, got %q", got)
	}
	// 仅设置 PUBLIC_ORIGIN 不改变有效 scheme/HSTS。
	req := httptest.NewRequest(http.MethodGet, "http://internal.example/", nil)
	if EffectiveScheme(req) != "http" {
		t.Fatal("PUBLIC_ORIGIN must not change effective scheme")
	}

	derived := OriginPolicy{}
	req = httptest.NewRequest(http.MethodPost, "http://app.example.com:8090/api/v1/x", nil)
	req.RemoteAddr = "10.0.0.5:1234"
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Host", "app.example.com")
	req = req.WithContext(contextWithClientInfo(req.Context(), ClientInfo{
		Scheme: "https", Host: "app.example.com", TrustedProxy: true, Forwarded: true,
	}))
	if got := derived.ExpectedOrigin(req); got != "https://app.example.com" {
		t.Fatalf("derived expected origin = %q", got)
	}

	tests := []struct {
		name    string
		headers map[string]string
		want    OriginCheck
	}{
		{"exact origin", map[string]string{"Origin": "https://app.example.com"}, OriginOK},
		{"origin default port normalized", map[string]string{"Origin": "https://app.example.com:443"}, OriginOK},
		{"origin null rejected", map[string]string{"Origin": "null"}, OriginMismatch},
		{"origin suffix attack rejected", map[string]string{"Origin": "https://app.example.com.evil.com"}, OriginMismatch},
		{"origin prefix attack rejected", map[string]string{"Origin": "https://evil-app.example.com"}, OriginMismatch},
		{"origin wrong scheme rejected", map[string]string{"Origin": "http://app.example.com"}, OriginMismatch},
		{"origin with path rejected", map[string]string{"Origin": "https://app.example.com/"}, OriginMismatch},
		{"referer fallback matching", map[string]string{"Referer": "https://app.example.com/some/page?x=1"}, OriginOK},
		{"referer fallback mismatching", map[string]string{"Referer": "https://evil.example/page"}, OriginMismatch},
		{"referer malformed", map[string]string{"Referer": "not a url"}, OriginMismatch},
		{"both missing", nil, OriginMissing},
		{"origin takes precedence over referer", map[string]string{"Origin": "https://evil.example", "Referer": "https://app.example.com/"}, OriginMismatch},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			checkReq := httptest.NewRequest(http.MethodPost, "http://app.example.com/api/v1/x", nil)
			checkReq = checkReq.WithContext(contextWithClientInfo(checkReq.Context(), ClientInfo{Scheme: "https", Host: "app.example.com"}))
			for k, v := range tc.headers {
				checkReq.Header.Set(k, v)
			}
			if got := derived.Check(checkReq); got != tc.want {
				t.Fatalf("Check = %v, want %v", got, tc.want)
			}
		})
	}

	multi := httptest.NewRequest(http.MethodPost, "http://app.example.com/", nil)
	multi = multi.WithContext(contextWithClientInfo(multi.Context(), ClientInfo{Scheme: "https", Host: "app.example.com"}))
	multi.Header.Add("Origin", "https://app.example.com")
	multi.Header.Add("Origin", "https://evil.example")
	if policy.Check(multi) != OriginMismatch {
		t.Fatal("multiple Origin headers must be rejected")
	}
}

func TestOriginGuardMiddleware(t *testing.T) {
	logger, _ := newTestLogger(t)
	opts := Options{Logger: logger, LogSampleRate: 0, PublicOrigin: "https://app.example.com"}
	guard := OriginGuardMiddleware(opts)
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	h := guard(ok)

	cases := []struct {
		name    string
		method  string
		path    string
		origin  string
		referer string
		want    int
	}{
		{"safe GET ignores bad origin", http.MethodGet, "/api/v1/x", "https://evil.example", "", http.StatusNoContent},
		{"POST matching origin ok", http.MethodPost, "/api/v1/x", "https://app.example.com", "", http.StatusNoContent},
		{"POST mismatching origin rejected", http.MethodPost, "/api/v1/x", "https://evil.example", "", http.StatusForbidden},
		{"POST null origin rejected", http.MethodPost, "/api/v1/x", "null", "", http.StatusForbidden},
		{"POST matching referer ok", http.MethodPost, "/api/v1/x", "", "https://app.example.com/form", http.StatusNoContent},
		{"POST bad referer rejected", http.MethodPost, "/api/v1/x", "", "https://evil.example/form", http.StatusForbidden},
		{"POST no origin/referer deferred to CSRF", http.MethodPost, "/api/v1/x", "", "", http.StatusNoContent},
		{"PUT bad origin rejected", http.MethodPut, "/api/v1/x", "https://evil.example", "", http.StatusForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, "http://example.test"+tc.path, nil)
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			if tc.referer != "" {
				req.Header.Set("Referer", tc.referer)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d body=%s", rec.Code, tc.want, rec.Body.String())
			}
			if tc.want == http.StatusForbidden {
				if strings.Contains(rec.Body.String(), "evil") {
					t.Fatal("rejection response echoed Origin")
				}
				if strings.HasPrefix(tc.path, "/api/") {
					var env core.Envelope
					if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil || env.Code != core.CodeCSRFailed {
						t.Fatalf("expected CSRF_FAILED envelope: %q %v", rec.Body.String(), err)
					}
				}
			}
		})
	}
}

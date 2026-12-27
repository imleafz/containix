package errorpage_test

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/ui"
	"github.com/imleafz/containix/internal/ui/errorpage"
	"github.com/imleafz/containix/internal/ui/layout"
)

func newHandlerWithCSRFResolver(csrf func(http.ResponseWriter, *http.Request) string) http.Handler {
	opts := httpx.Options{
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		HTMLErrorRenderer: errorpage.Renderer(errorpage.Options{
			LocaleResolver: func(r *http.Request) string { return "zh-CN" },
			ThemeResolver:  func(*http.Request) layout.Theme { return layout.ThemeDark },
			CSRFResolver:   csrf,
			NavBuilder: func(locale, currentPath string) []layout.NavSection {
				return []layout.NavSection{{ID: "system", Title: "系统", Items: []layout.NavItem{{ID: "page.home", Label: "总览", Href: "/"}}}}
			},
			Brand:  layout.BrandProps{SystemName: "Containix"},
			Assets: testAssets(),
		}),
	}
	return httpx.New(opts).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/403":
			httpx.WriteError(w, r, core.New(core.CodeCSRFailed), httpx.RequestID(r.Context()))
		case "/404":
			httpx.WriteError(w, r, core.New(core.CodeNotFound), httpx.RequestID(r.Context()))
		case "/422":
			httpx.WriteError(w, r, core.ValidationError(
				core.FieldError{Field: "name", Code: core.FieldRequired},
				core.FieldError{Field: "<evil>", Code: core.FieldTooLong},
			), httpx.RequestID(r.Context()))
		case "/429":
			httpx.WriteError(w, r, core.New(core.CodeRateLimitExceeded, core.WithRetryAfter(12)), httpx.RequestID(r.Context()))
		case "/401":
			httpx.WriteError(w, r, core.New(core.CodeUnauthenticated), httpx.RequestID(r.Context()))
		}
	}))
}

func newHandler() http.Handler {
	return newHandlerWithCSRFResolver(func(http.ResponseWriter, *http.Request) string { return "csrf-x" })
}

func TestErrorPageRendererContract(t *testing.T) {
	h := newHandler()
	cases := []struct {
		path string
		code int
		want string
	}{
		{"/403", 403, "拒绝访问。"},
		{"/404", 404, "未找到。"},
		{"/422", 422, "此字段为必填项。"},
		{"/429", 429, "请在 12 秒后重试。"},
		{"/401", 401, "需要认证。"},
	}
	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.test"+tc.path, nil))
			body := rec.Body.String()
			if rec.Code != tc.code || !strings.Contains(body, tc.want) {
				t.Fatalf("code=%d want=%d body=%.300s", rec.Code, tc.code, body)
			}
			if !strings.Contains(body, `<html lang="zh-CN" data-theme="dark">`) ||
				!strings.Contains(body, `<script type="module" src="/static/generated/app-0123456789abcdef.js" nonce="`) ||
				!strings.Contains(body, `hx-headers:inherited=`) ||
				!strings.Contains(body, `class="cx-nav-link"`) {
				t.Fatalf("layout/nonce/nav missing: %.300s", body)
			}
			if strings.Contains(body, "<h3>"+tc.want+"</h3>") {
				t.Fatalf("duplicate title in error page h1/h3: %.300s", body)
			}
			if rec.Header().Get("HX-Trigger") != "" || rec.Header().Get("HX-Redirect") != "" {
				t.Fatalf("non-2xx error carried HX-* headers: %v", rec.Header())
			}
			if rec.Header().Get("Vary") == "" || rec.Header().Get("Cache-Control") != "no-store" ||
				!strings.Contains(rec.Header().Get("Content-Security-Policy"), "'nonce-") {
				t.Fatalf("security headers missing: %v", rec.Header())
			}
			if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Fatalf("nosniff missing: %v", rec.Header())
			}
		})
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.test/429", nil))
	if rec.Header().Get("Retry-After") != "12" {
		t.Fatalf("Retry-After = %q", rec.Header().Get("Retry-After"))
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.test/422", nil))
	if !strings.Contains(rec.Body.String(), `data-field="&lt;evil&gt;"`) || strings.Contains(rec.Body.String(), "<evil>") {
		t.Fatalf("field escaping failed: %s", rec.Body.String())
	}
}

func TestErrorFragmentAnd401Redirect(t *testing.T) {
	h := newHandler()
	req := httptest.NewRequest(http.MethodPost, "http://example.test/422", nil)
	req.Header.Set("HX-Request", "true")
	req.Header.Set("HX-Request-Type", "partial")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 422 || !strings.Contains(rec.Body.String(), `id="error-errors"`) ||
		!strings.Contains(rec.Body.String(), `<ul data-error-fields>`) || strings.Contains(rec.Body.String(), "<!doctype") {
		t.Fatalf("422 fragment wrong: code=%d body=%s", rec.Code, rec.Body.String())
	}
	// 片段内不得有重复 id（历史缺陷：外层与 ErrorState 同用 error-fragment）。
	var idRe = regexp.MustCompile(`\bid="([^"]+)"`)
	seen := map[string]int{}
	for _, m := range idRe.FindAllStringSubmatch(rec.Body.String(), -1) {
		seen[m[1]]++
	}
	for id, n := range seen {
		if n > 1 {
			t.Fatalf("duplicate id %q (%d) in error fragment: %s", id, n, rec.Body.String())
		}
	}
	if strings.Count(rec.Body.String(), `id="error-fragment"`) != 1 {
		t.Fatalf("expected exactly one error-fragment root id: %s", rec.Body.String())
	}
	if rec.Header().Get("HX-Trigger") != "" || rec.Header().Get("HX-Redirect") != "" {
		t.Fatalf("422 carried HX-* headers: %v", rec.Header())
	}

	unauth := httptest.NewRequest(http.MethodGet, "http://example.test/401", nil)
	unauth.Header.Set("HX-Request", "true")
	unauth.Header.Set("HX-Request-Type", "partial")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, unauth)
	if rec.Code != 401 || !strings.HasPrefix(rec.Header().Get("HX-Redirect"), "/login?return_to=") ||
		rec.Header().Get("WWW-Authenticate") != "" || rec.Header().Get("HX-Trigger") != "" {
		t.Fatalf("htmx 401 wrong: code=%d headers=%v", rec.Code, rec.Header())
	}
}

func TestErrorPageCSRFResolverFailureFailsClosed500(t *testing.T) {
	h := newHandlerWithCSRFResolver(func(http.ResponseWriter, *http.Request) string { return "" })
	cases := []struct {
		name   string
		path   string
		header map[string]string
	}{
		{"full page", "/404", nil},
		{"htmx 401", "/401", map[string]string{"HX-Request": "true", "HX-Request-Type": "partial"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "http://example.test"+tc.path, nil)
			for k, v := range tc.header {
				req.Header.Set(k, v)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusInternalServerError {
				t.Fatalf("error page with failing CSRF resolver = %d body=%s", rec.Code, rec.Body.String())
			}
			if len(rec.Result().Cookies()) != 0 {
				t.Fatalf("error page failing CSRF resolver wrote cookies: %v", rec.Result().Cookies())
			}
			if rec.Header().Get("HX-Redirect") != "" || rec.Header().Get("HX-Trigger") != "" ||
				rec.Header().Get("Location") != "" || rec.Header().Get("WWW-Authenticate") != "" ||
				rec.Header().Get("Retry-After") != "" {
				t.Fatalf("error page 500 leaked headers: %v", rec.Header())
			}
			if !strings.Contains(rec.Header().Get("Content-Type"), "text/plain") || rec.Body.String() != "500\n" {
				t.Fatalf("error page 500 body/type = %q %q", rec.Header().Get("Content-Type"), rec.Body.String())
			}
		})
	}
}

func testAssets() ui.Assets {
	return ui.Assets{
		JS:  "/static/generated/app-0123456789abcdef.js",
		CSS: "/static/generated/app-abcdef012345.css",
		Islands: map[string]string{
			"chart":       "/static/generated/chart-0123456789ab.js",
			"upload":      "/static/generated/upload-0123456789cd.js",
			"yaml-editor": "/static/generated/yaml-editor-abcdef012345.js",
		},
	}
}

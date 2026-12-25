package server_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/imleafz/containix/internal/config"
	uicsrf "github.com/imleafz/containix/internal/ui/csrf"
)

var cspNoncePattern = regexp.MustCompile(`'nonce-([A-Za-z0-9+/_=-]+)'`)

func cspNonce(rec *httptest.ResponseRecorder) string {
	match := cspNoncePattern.FindStringSubmatch(rec.Header().Get("Content-Security-Policy"))
	if len(match) != 2 {
		return ""
	}
	return match[1]
}

func uiSession(t *testing.T, h http.Handler) (http.Handler, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / = %d: %s", rec.Code, rec.Body.String())
	}
	var token string
	for _, c := range rec.Result().Cookies() {
		if c.Name == uicsrf.CookieName {
			token = c.Value
		}
	}
	if token == "" {
		t.Fatalf("missing CSRF cookie in %v", rec.Result().Cookies())
	}
	// 同一会话复用 Cookie，使后续请求带有已建立的 cookie。
	return h, token
}

func uiPost(t *testing.T, h http.Handler, path, csrf string, values url.Values, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	if values == nil {
		values = url.Values{}
	}
	if csrf != "" {
		values.Set("_csrf", csrf)
	}
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(values.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if csrf != "" {
		req.AddCookie(&http.Cookie{Name: uicsrf.CookieName, Value: csrf})
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func uiConfig() config.Config {
	return serverTestConfig(config.RoleAll)
}

func TestUIRootPageDualRepresentationAndNonce(t *testing.T) {
	h := newTestHandler(t, uiConfig())
	rec := do(h, http.MethodGet, "/", nil)
	body := rec.Body.String()
	nonce := cspNonce(rec)
	if nonce == "" {
		t.Fatalf("missing HTML nonce: %v", rec.Header())
	}
	if strings.Contains(body, `style="`) || strings.Contains(body, "hx-on") || strings.Contains(body, "<script>") ||
		strings.Contains(body, "<style") {
		t.Fatal("root page contains forbidden inline construct")
	}
	for _, want := range []string{
		"<!doctype html>", `<html lang="en" data-theme="system">`,
		`<script src="/static/app.js" defer nonce="` + nonce + `"></script>`,
		`hx-headers:inherited="{&#34;X-CSRF-Token&#34;:`,
		`<a class="cx-skip-link" href="#main">`,
		`<main id="main" tabindex="-1"`,
		`hx-status:422="swap:outerHTML target:#demo-form-errors"`,
		`hx-disable="findAll button[type=submit], findAll input[type=submit]"`,
		`id="toast-region"`, `id="demo-confirm"`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q in root page", want)
		}
	}
	if strings.Contains(body, `name="csrf-token"`) {
		t.Fatal("CSRF token delivered twice")
	}
	vary := rec.Header().Get("Vary")
	for _, want := range []string{"HX-Request", "HX-Request-Type", "Accept-Language", "Cookie"} {
		if !strings.Contains(vary, want) {
			t.Fatalf("Vary missing %q: %q", want, vary)
		}
	}
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("HX-Trigger") != "" {
		t.Fatalf("bad cache/trigger headers: %v", rec.Header())
	}

	// htmx 4 整页表示（full）与缺失 type 均返回整页。
	for _, reqType := range []string{"full", ""} {
		headers := map[string]string{"HX-Request": "true"}
		if reqType != "" {
			headers["HX-Request-Type"] = reqType
		}
		r2 := do(h, http.MethodGet, "/", headers)
		if !strings.Contains(r2.Body.String(), "<!doctype html>") {
			t.Fatalf("reqType=%q should return full page", reqType)
		}
	}
	// 定向片段表示：稳定根 id，无文档壳/nonce 脚本。
	frag := do(h, http.MethodGet, "/", map[string]string{"HX-Request": "true", "HX-Request-Type": "partial"})
	if frag.Code != 200 || !strings.Contains(frag.Body.String(), `<div id="system-content"`) ||
		strings.Contains(frag.Body.String(), "<!doctype") || strings.Contains(frag.Body.String(), "<script") {
		t.Fatalf("partial representation wrong: code=%d body=%.200s", frag.Code, frag.Body.String())
	}
	if !strings.Contains(frag.Header().Get("Content-Security-Policy"), "'nonce-") {
		t.Fatal("fragment missing HTML CSP nonce")
	}
}

func TestUIPreferencesAndCSRFContract(t *testing.T) {
	h := newTestHandler(t, uiConfig())
	_, csrf := uiSession(t, h)

	// CSRF 缺失/错误返回 403（新错误页带 nonce/布局，无 HX-Trigger）。
	bad := uiPost(t, h, "/preferences/theme", "wrong-token", url.Values{"theme": {"dark"}, "return_to": {"/"}}, nil)
	if bad.Code != http.StatusForbidden || bad.Header().Get("HX-Trigger") != "" || cspNonce(bad) == "" {
		t.Fatalf("CSRF failure wrong: code=%d headers=%v body=%.200s", bad.Code, bad.Header(), bad.Body.String())
	}

	dark := uiPost(t, h, "/preferences/theme", csrf, url.Values{"theme": {"dark"}, "return_to": {"/#components"}}, nil)
	if dark.Code != http.StatusSeeOther || dark.Header().Get("Location") != "/#components" {
		t.Fatalf("theme POST = %d Location=%q", dark.Code, dark.Header().Get("Location"))
	}
	themeCookie := ""
	for _, c := range dark.Result().Cookies() {
		if c.Name == "containix_theme" {
			themeCookie = c.Value
		}
	}
	if themeCookie != "dark" {
		t.Fatalf("theme cookie = %q", themeCookie)
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: "containix_theme", Value: "dark"})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if !strings.Contains(rec.Body.String(), `<html lang="en" data-theme="dark">`) {
		t.Fatalf("theme cookie not applied: %.200s", rec.Body.String())
	}

	// 非法 locale 返回 422 字段错误。
	invalid := uiPost(t, h, "/preferences/locale", csrf, url.Values{"locale": {"fr"}, "return_to": {"/"}}, nil)
	if invalid.Code != http.StatusUnprocessableEntity || !strings.Contains(invalid.Body.String(), `data-field="locale"`) ||
		invalid.Header().Get("HX-Trigger") != "" {
		t.Fatalf("invalid locale = %d body=%.200s", invalid.Code, invalid.Body.String())
	}
	loc := uiPost(t, h, "/preferences/locale", csrf, url.Values{"locale": {"zh-CN"}, "return_to": {"/"}}, nil)
	if loc.Code != http.StatusSeeOther {
		t.Fatalf("locale POST = %d", loc.Code)
	}
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: "containix_locale", Value: "zh-CN"})
	req.AddCookie(&http.Cookie{Name: "__Host-containix_locale", Value: "zh-CN"})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if !strings.Contains(rec.Body.String(), `<html lang="zh-CN"`) || !strings.Contains(rec.Body.String(), "跳转到主内容") {
		t.Fatalf("locale cookie not applied: %.300s", rec.Body.String())
	}
	// htmx 提交偏好：2xx + HX-Redirect（非 303）。
	htmxLoc := uiPost(t, h, "/preferences/locale", csrf, url.Values{"locale": {"en"}, "return_to": {"/"}},
		map[string]string{"HX-Request": "true", "HX-Request-Type": "partial"})
	if htmxLoc.Code != 200 || htmxLoc.Header().Get("HX-Redirect") != "/" || htmxLoc.Header().Get("HX-Trigger") != "" {
		t.Fatalf("htmx locale redirect wrong: code=%d headers=%v", htmxLoc.Code, htmxLoc.Header())
	}
}

func TestUIDemoForm422PartialAndPRG(t *testing.T) {
	h := newTestHandler(t, uiConfig())
	_, csrf := uiSession(t, h)
	htmxHeaders := map[string]string{"HX-Request": "true", "HX-Request-Type": "partial"}

	invalid := uiPost(t, h, "/demo/form", csrf, url.Values{"display_name": {"a"}}, htmxHeaders)
	body := invalid.Body.String()
	if invalid.Code != 422 || !strings.Contains(body, `id="demo-form-errors"`) ||
		!strings.Contains(body, `data-field="display_name"`) || strings.Contains(body, "<!doctype") {
		t.Fatalf("htmx 422 wrong: code=%d body=%s", invalid.Code, body)
	}
	if invalid.Header().Get("HX-Trigger") != "" || invalid.Header().Get("HX-Redirect") != "" ||
		!strings.Contains(invalid.Header().Get("Vary"), "HX-Request-Type") {
		t.Fatalf("htmx 422 headers wrong: %v", invalid.Header())
	}

	fullInvalid := uiPost(t, h, "/demo/form", csrf, url.Values{"display_name": {"a"}}, nil)
	if fullInvalid.Code != 422 || !strings.Contains(fullInvalid.Body.String(), `value="a"`) ||
		!strings.Contains(fullInvalid.Body.String(), `aria-invalid="true"`) ||
		!strings.Contains(fullInvalid.Body.String(), "<!doctype") {
		t.Fatalf("full 422 wrong: code=%d body=%.500s", fullInvalid.Code, fullInvalid.Body.String())
	}

	ok := uiPost(t, h, "/demo/form", csrf, url.Values{"display_name": {"Alice <script>"}}, htmxHeaders)
	body = ok.Body.String()
	if ok.Code != 200 || !strings.Contains(body, `<hx-partial hx-target="#demo-result" hx-swap="outerHTML">`) ||
		!strings.Contains(body, `<hx-partial hx-target="#demo-last-submission" hx-swap="outerHTML">`) ||
		!strings.Contains(body, `<hx-partial hx-target="#demo-form" hx-swap="outerHTML">`) ||
		!strings.Contains(body, "Hello, Alice &lt;script&gt;!") ||
		!strings.Contains(body, `id="demo-form-errors"`) ||
		strings.Contains(body, `aria-invalid="true"`) ||
		strings.Contains(body, "<script>") {
		t.Fatalf("htmx partial success wrong: code=%d body=%s", ok.Code, body)
	}
	trigger := ok.Header().Get("HX-Trigger")
	if !strings.Contains(trigger, `"containix-toast"`) || !strings.Contains(trigger, "Demo form saved.") {
		t.Fatalf("HX-Trigger wrong: %q", trigger)
	}
	if !strings.HasPrefix(body, "<hx-partial ") || strings.Contains(body, "</hx-partial><form") {
		t.Fatal("pure partial response should not include main form swap")
	}

	prg := uiPost(t, h, "/demo/form", csrf, url.Values{"display_name": {"Bob"}}, nil)
	if prg.Code != http.StatusSeeOther || prg.Header().Get("Location") != "/" || prg.Header().Get("HX-Redirect") != "" {
		t.Fatalf("non-htmx PRG wrong: code=%d headers=%v", prg.Code, prg.Header())
	}
}

func TestUIErrorPagesAndExistingEndpoints(t *testing.T) {
	h := newTestHandler(t, uiConfig())
	notFound := do(h, http.MethodGet, "/nonexistent", nil)
	if notFound.Code != 404 || !strings.Contains(notFound.Body.String(), "Not found.") ||
		!strings.Contains(notFound.Body.String(), cspNonce(notFound)) ||
		notFound.Header().Get("HX-Trigger") != "" {
		t.Fatalf("404 error page wrong: code=%d headers=%v body=%.300s", notFound.Code, notFound.Header(), notFound.Body.String())
	}
	frag := do(h, http.MethodGet, "/nonexistent", map[string]string{"HX-Request": "true", "HX-Request-Type": "partial"})
	if frag.Code != 404 || !strings.Contains(frag.Body.String(), `id="error-fragment"`) || strings.Contains(frag.Body.String(), "<!doctype") {
		t.Fatalf("404 fragment wrong: code=%d body=%.200s", frag.Code, frag.Body.String())
	}
	for _, path := range []string{"/health", "/api/v1/version", "/static/placeholder.txt"} {
		if rec := do(h, http.MethodGet, path, nil); rec.Code != 200 {
			t.Fatalf("regression on %s: %d", path, rec.Code)
		}
	}
	// 过渡期 app.js/app.css 为未入库的构建产物：存在时才断言可服务，
	// 保证干净检出下单元测试不依赖前端构建。
	for _, name := range []string{"app.css", "app.js"} {
		rec := do(h, http.MethodGet, "/static/"+name, nil)
		_, statErr := os.Stat(filepath.Join("..", "ui", "static", name))
		if statErr == nil && rec.Code != 200 {
			t.Fatalf("built asset %s unavailable: %d", name, rec.Code)
		}
		if statErr != nil && rec.Code != 404 {
			t.Fatalf("absent untracked asset %s should 404, got %d", name, rec.Code)
		}
	}
	// 未注入 Store 时 /ready 按既有基线返回 503（README/#42）。
	if rec := do(h, http.MethodGet, "/ready", nil); rec.Code != 503 {
		t.Fatalf("ready regression: %d", rec.Code)
	}
	metrics := do(h, http.MethodGet, "/metrics", map[string]string{"Authorization": "Bearer " + token32})
	if metrics.Code != 200 {
		t.Fatalf("metrics regression: %d", metrics.Code)
	}
	// 健康检查保持纯文本（不套 HTML 布局）。
	if got := do(h, http.MethodGet, "/health", nil).Body.String(); got != "ok\n" {
		t.Fatalf("health body = %q", got)
	}
}

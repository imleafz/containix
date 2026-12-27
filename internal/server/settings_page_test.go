package server_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/imleafz/containix/internal/config"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/crypto"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/server"
	"github.com/imleafz/containix/internal/settings"
	"github.com/imleafz/containix/internal/store"
	"github.com/imleafz/containix/internal/testutil/testdb"
	"github.com/imleafz/containix/internal/ui/page"
)

type settingsPageAuthorizer struct {
	read   bool
	update bool
}

func (a settingsPageAuthorizer) Authorize(_ context.Context, _ *http.Request, meta httpx.RouteMeta, _ httpx.Principal) error {
	switch meta.Permission {
	case "settings:read":
		if !a.read {
			return core.New(core.CodeForbidden)
		}
	case "settings:update":
		if !a.update {
			return core.New(core.CodeForbidden)
		}
	}
	return nil
}

func (a settingsPageAuthorizer) AccessSurface(_ context.Context, _ *http.Request, _ httpx.ScopeSelection, _ httpx.Principal) (httpx.AccessSurfaceDecision, error) {
	perms := make([]string, 0, 2)
	if a.read {
		perms = append(perms, "settings:read")
	}
	if a.update {
		perms = append(perms, "settings:update")
	}
	return httpx.AccessSurfaceDecision{HasPlatformRole: true, ScopeAllowed: true, Permissions: perms}, nil
}

type settingsPageEnv struct {
	h             http.Handler
	svc           *settings.Service
	identity      *identity.Service
	cfg           config.Config
	sessionCookie string
	csrf          string
	userID        string
	auditEvents   []settings.AuditEvent
}

func newSettingsPageEnv(t *testing.T, authz settingsPageAuthorizer) *settingsPageEnv {
	t.Helper()
	st := testdb.SQLite(t).Open(t)
	env := &settingsPageEnv{cfg: serverTestConfig(config.RoleAll)}
	env.cfg.PublicOrigin = "https://app.example.com"
	svc, err := settings.NewService(st, settings.WithAuditRecorder(settings.AuditFunc(
		func(_ context.Context, _ store.Tx, ev settings.AuditEvent) error {
			env.auditEvents = append(env.auditEvents, ev)
			return nil
		},
	)))
	if err != nil {
		t.Fatal(err)
	}
	env.svc = svc
	suite, err := crypto.NewDefaultSuite("")
	if err != nil {
		t.Fatal(err)
	}
	idSvc, err := identity.New(st, suite, identity.WithSecuritySettingsProvider(svc))
	if err != nil {
		t.Fatal(err)
	}
	env.identity = idSvc

	// 开启首管理员引导注册并注册/登录真实用户会话。
	yes := true
	if _, appErr := svc.Update(context.Background(), settings.UpdateInput{
		ExpectedVersion: 1,
		Patch:           settings.Patch{RegistrationEnabled: &yes},
		ActorID:         "seed",
	}); appErr != nil {
		t.Fatalf("enable registration: %v", appErr)
	}
	// 注册阶段审计事件不计入页面测试断言。
	env.auditEvents = nil
	reg, appErr := idSvc.Register(context.Background(), identity.RegisterInput{
		Email: "admin@example.com", Password: "correct horse battery staple", DisplayName: "Admin",
	})
	if appErr != nil || !reg.FirstUser {
		t.Fatalf("register first admin: %v first=%v", appErr, reg.FirstUser)
	}
	login, appErr := idSvc.Login(context.Background(), "admin@example.com", "correct horse battery staple")
	if appErr != nil || login.Session == nil {
		t.Fatalf("login: %v", appErr)
	}
	env.sessionCookie = login.Session.Token
	env.csrf = identity.SessionCSRFToken(login.Session.Token)
	env.userID = login.User.ID

	h, err := server.NewHandler(env.cfg, slog.New(slog.NewTextHandler(io.Discard, nil)),
		server.WithDB(st),
		server.WithIdentity(idSvc),
		server.WithSettingsService(svc),
		server.WithGateServices(httpx.GateServices{Authorizer: authz}),
		server.WithAssets(testUIAssets()),
	)
	if err != nil {
		t.Fatal(err)
	}
	env.h = h
	return env
}

func (e *settingsPageEnv) request(method, target string, form url.Values, headers map[string]string, authenticated bool) *httptest.ResponseRecorder {
	var body io.Reader
	if form != nil {
		if form.Get("_csrf") == "" && authenticated {
			form.Set("_csrf", e.csrf)
		}
		body = strings.NewReader(form.Encode())
	}
	req := httptest.NewRequest(method, "https://app.example.com"+target, body)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if authenticated {
		req.AddCookie(&http.Cookie{Name: identity.SessionCookieName, Value: e.sessionCookie})
		req.AddCookie(&http.Cookie{Name: identity.CSRFCookieName, Value: e.csrf})
	}
	req.Header.Set("Accept-Language", "en")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec
}

func settingsFormValues(view settings.View, name string, locale string, moduleKubernetes bool) url.Values {
	values := url.Values{
		"version":                 {strconv.FormatInt(view.Version, 10)},
		"system_name":             {name},
		"default_locale":          {locale},
		"registration_enabled":    {"true", "false"},
		"security.single_session": {"true", "false"},
		"security.otp_enabled":    {"false"},
	}
	for _, short := range settings.KnownModuleShortKeys() {
		if short == settings.ModuleKubernetes && moduleKubernetes {
			values.Set(settings.ModulePrefix+short, "true")
		} else {
			values.Set(settings.ModulePrefix+short, "false")
		}
	}
	return values
}

var htmxPartialHeaders = map[string]string{"HX-Request": "true", "HX-Request-Type": "partial"}

func TestSettingsPageUnauthenticatedAndAuthorization(t *testing.T) {
	env := newSettingsPageEnv(t, settingsPageAuthorizer{read: true, update: true})
	rec := env.request(http.MethodGet, "/admin/settings", nil, nil, false)
	if rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "/login?return_to=") {
		t.Fatalf("unauthenticated GET = %d Location=%q", rec.Code, rec.Header().Get("Location"))
	}
	htmxRec := env.request(http.MethodGet, "/admin/settings", nil, htmxPartialHeaders, false)
	if htmxRec.Code != http.StatusUnauthorized || !strings.HasPrefix(htmxRec.Header().Get("HX-Redirect"), "/login?return_to=") ||
		htmxRec.Header().Get("WWW-Authenticate") != "" || htmxRec.Header().Get("HX-Trigger") != "" {
		t.Fatalf("htmx unauthenticated = %d headers=%v", htmxRec.Code, htmxRec.Header())
	}
	fragRec := env.request(http.MethodGet, page.SettingsRefreshPath, nil, nil, false)
	if fragRec.Code != http.StatusUnauthorized || fragRec.Header().Get("HX-Redirect") != "" ||
		!strings.Contains(fragRec.Body.String(), "<!doctype html>") {
		t.Fatalf("fragment non-htmx unauthenticated = %d headers=%v body=%.200s", fragRec.Code, fragRec.Header(), fragRec.Body.String())
	}
	postRec := env.request(http.MethodPost, "/admin/settings", url.Values{}, nil, false)
	if postRec.Code != http.StatusUnauthorized || postRec.Header().Get("HX-Trigger") != "" {
		t.Fatalf("unauthenticated POST = %d headers=%v", postRec.Code, postRec.Header())
	}

	denied := newSettingsPageEnv(t, settingsPageAuthorizer{read: false, update: false})
	deniedGet := denied.request(http.MethodGet, "/admin/settings", nil, nil, true)
	if deniedGet.Code != http.StatusForbidden || deniedGet.Header().Get("HX-Trigger") != "" {
		t.Fatalf("forbidden GET = %d headers=%v", deniedGet.Code, deniedGet.Header())
	}
	deniedFrag := denied.request(http.MethodGet, page.SettingsRefreshPath, nil, htmxPartialHeaders, true)
	if deniedFrag.Code != http.StatusForbidden || !strings.Contains(deniedFrag.Body.String(), `id="error-fragment"`) ||
		deniedFrag.Header().Get("HX-Trigger") != "" {
		t.Fatalf("forbidden fragment = %d body=%.200s", deniedFrag.Code, deniedFrag.Body.String())
	}
	deniedPost := denied.request(http.MethodPost, "/admin/settings", url.Values{}, htmxPartialHeaders, true)
	if deniedPost.Code != http.StatusForbidden || deniedPost.Header().Get("HX-Trigger") != "" {
		t.Fatalf("forbidden POST = %d", deniedPost.Code)
	}
}

func TestSettingsPageRenderAndNavigation(t *testing.T) {
	env := newSettingsPageEnv(t, settingsPageAuthorizer{read: true, update: true})
	rec := env.request(http.MethodGet, "/admin/settings", nil, nil, true)
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, "<!doctype html>") {
		t.Fatalf("GET /admin/settings = %d body=%.300s", rec.Code, body)
	}
	for _, want := range []string{
		`<html lang="en" data-theme="system">`,
		`hx-headers:inherited="{&#34;X-CSRF-Token&#34;:`,
		`id="settings-form"`,
		`id="settings-form-errors"`,
		`hx-status:422="swap:outerHTML target:#settings-form-errors"`,
		`hx-status:409="swap:outerHTML target:#settings-conflict"`,
		`hx-status:428="swap:outerHTML target:#settings-conflict"`,
		`hx-disable="findAll button[type=submit], findAll input[type=submit]"`,
		`hx-sync="this:drop"`,
		`name="version" value="2"`,
		`name="system_name"`,
		`name="default_locale"`,
		`name="registration_enabled"`,
		`name="security.single_session"`,
		`name="security.otp_enabled"`,
		`href="/admin/settings"`,
		`id="settings-conflict"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("settings page missing %q", want)
		}
	}
	for _, short := range settings.KnownModuleShortKeys() {
		if !strings.Contains(body, `name="modules.`+short+`"`) {
			t.Errorf("settings page missing module field %q", short)
		}
	}
	if strings.Contains(body, `style="`) || strings.Contains(body, "hx-on") || strings.Contains(body, "<script>") ||
		strings.Contains(body, `name="csrf-token"`) {
		t.Fatal("settings page contains forbidden inline construct or duplicate CSRF")
	}
	if rec.Header().Get("Cache-Control") != "no-store" || cspNonce(rec) == "" || rec.Header().Get("HX-Trigger") != "" {
		t.Fatalf("settings page headers wrong: %v", rec.Header())
	}
	vary := rec.Header().Get("Vary")
	for _, want := range []string{"HX-Request", "HX-Request-Type", "Accept-Language", "Cookie"} {
		if !strings.Contains(vary, want) {
			t.Errorf("Vary missing %q: %q", want, vary)
		}
	}
	// 隐藏 false 值紧随复选框之后，保证未勾选也能关闭开关。
	if !strings.Contains(body, `type="checkbox" value="true"`) || !strings.Contains(body, `type="hidden" name="modules.kubernetes" value="false"`) {
		t.Fatal("checkbox hidden-false pair missing")
	}
	// htmx 全页表示（HX-Request-Type: full）与定向片段表示。
	full := env.request(http.MethodGet, "/admin/settings", nil, map[string]string{"HX-Request": "true", "HX-Request-Type": "full"}, true)
	if !strings.Contains(full.Body.String(), "<!doctype html>") {
		t.Fatal("HX-Request-Type: full must render full page")
	}
	partial := env.request(http.MethodGet, "/admin/settings", nil, htmxPartialHeaders, true)
	if partial.Code != 200 || !strings.Contains(partial.Body.String(), `<div id="settings-content"`) ||
		strings.Contains(partial.Body.String(), "<!doctype") || strings.Contains(partial.Body.String(), "<script") {
		t.Fatalf("partial representation wrong: code=%d body=%.300s", partial.Code, partial.Body.String())
	}
	// 中文文案（cookie 决定，URL 无 locale 前缀）。
	zhReq := httptest.NewRequest(http.MethodGet, "https://app.example.com/admin/settings", nil)
	zhReq.AddCookie(&http.Cookie{Name: identity.SessionCookieName, Value: env.sessionCookie})
	zhReq.AddCookie(&http.Cookie{Name: "__Host-containix_locale", Value: "zh-CN"})
	zhRec := httptest.NewRecorder()
	env.h.ServeHTTP(zhRec, zhReq)
	if zhRec.Code != 200 || !strings.Contains(zhRec.Body.String(), `<html lang="zh-CN"`) ||
		!strings.Contains(zhRec.Body.String(), "系统设置") || !strings.Contains(zhRec.Body.String(), "版本 2") {
		t.Fatalf("zh-CN settings page wrong: code=%d", zhRec.Code)
	}
	// 精确路径激活态：侧栏导航在设置页与首页均只有一个 aria-current="page"。
	if n := strings.Count(sidebarHTML(body), `aria-current="page"`); n != 1 ||
		!strings.Contains(sidebarHTML(body), `href="/admin/settings" class="cx-nav-link cx-nav-active" aria-current="page"`) {
		t.Fatalf("settings sidebar aria-current count = %d, html=%s", n, sidebarHTML(body))
	}
	homeRec := env.request(http.MethodGet, "/", nil, nil, true)
	if homeRec.Code != 200 || strings.Count(sidebarHTML(homeRec.Body.String()), `aria-current="page"`) != 1 ||
		!strings.Contains(sidebarHTML(homeRec.Body.String()), `href="/" class="cx-nav-link cx-nav-active" aria-current="page"`) {
		t.Fatalf("home sidebar aria-current wrong: %s", sidebarHTML(homeRec.Body.String()))
	}
	// 空状态容器不带 cx-panel，避免空白带边框矩形，同时 role=alert/status 仍存在。
	for _, want := range []string{
		`id="settings-conflict" class="" role="alert"`,
		`id="settings-notice" class="" role="status"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("empty panel not collapsed: %q", want)
		}
	}
	// 未知查询参数与非法 saved 返回独立 422 校验错误页，不呈现空表单。
	for _, target := range []string{"/admin/settings?evil=1", "/admin/settings?saved=bad"} {
		badQuery := env.request(http.MethodGet, target, nil, nil, true)
		if badQuery.Code != 422 || badQuery.Header().Get("HX-Trigger") != "" ||
			strings.Contains(badQuery.Body.String(), `id="settings-form"`) ||
			!strings.Contains(badQuery.Body.String(), `aria-current="page"`) {
			t.Fatalf("%s = %d, body should be standalone 422 error page without empty settings form", target, badQuery.Code)
		}
	}
}

func TestSettingsPageReadOnlyView(t *testing.T) {
	env := newSettingsPageEnv(t, settingsPageAuthorizer{read: true, update: false})
	rec := env.request(http.MethodGet, "/admin/settings", nil, nil, true)
	body := rec.Body.String()
	formHTML := settingsFormHTML(body)
	if rec.Code != 200 || !strings.Contains(formHTML, `id="settings-readonly-note"`) ||
		strings.Contains(formHTML, `id="settings-save"`) ||
		strings.Contains(formHTML, `name="version"`) ||
		strings.Contains(formHTML, `name="_csrf"`) {
		t.Fatalf("read-only view wrong: code=%d form=%.400s", rec.Code, formHTML)
	}
	for _, field := range []string{
		"system_name", "default_locale", "registration_enabled",
		"security.single_session", "security.otp_enabled", "modules.kubernetes",
	} {
		id := primitiveFieldID(field)
		if !strings.Contains(formHTML, `id="`+id+`"`) {
			t.Errorf("read-only field %q missing readable control", field)
		}
		if !strings.Contains(formHTML, `id="`+id+`"`+` name="`+field+`"`) ||
			!disabledAttrForField(formHTML, id) {
			t.Errorf("read-only field %q is not disabled", field)
		}
	}
	// 只读用户即使绕过 UI 直接 POST 仍被后端 settings:update 门控拒绝。
	view, _ := env.svc.Get(context.Background())
	post := env.request(http.MethodPost, "/admin/settings", settingsFormValues(view, "Forbidden Edit", "en", false), htmxPartialHeaders, true)
	if post.Code != http.StatusForbidden || post.Header().Get("HX-Trigger") != "" {
		t.Fatalf("read-only POST = %d", post.Code)
	}
	after, _ := env.svc.Get(context.Background())
	if after.SystemName != view.SystemName || after.Version != view.Version {
		t.Fatal("read-only POST mutated settings")
	}
}

func primitiveFieldID(field string) string {
	var b strings.Builder
	for _, r := range field {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' {
			b.WriteRune(r)
		}
	}
	return "settings-form-" + b.String()
}

func sidebarHTML(body string) string {
	start := strings.Index(body, `<aside class="cx-sidebar">`)
	if start < 0 {
		return ""
	}
	rest := body[start:]
	end := strings.Index(rest, "</aside>")
	if end < 0 {
		return rest
	}
	return rest[:end]
}

func settingsFormHTML(body string) string {
	start := strings.Index(body, `<form id="settings-form"`)
	if start < 0 {
		return ""
	}
	rest := body[start:]
	end := strings.Index(rest, "</form>")
	if end < 0 {
		return rest
	}
	return rest[:end]
}

func disabledAttrForField(body, id string) bool {
	idx := strings.Index(body, `id="`+id+`"`)
	if idx < 0 {
		return false
	}
	end := strings.Index(body[idx:], ">")
	if end < 0 {
		return false
	}
	return strings.Contains(body[idx:idx+end], " disabled")
}

func TestSettingsPageValidationCSRFAndContentType(t *testing.T) {
	env := newSettingsPageEnv(t, settingsPageAuthorizer{read: true, update: true})
	view, _ := env.svc.Get(context.Background())

	// 有效会话但 CSRF token 错误返回 403 且不变更状态。
	csrfForm := settingsFormValues(view, "Evil", "en", false)
	csrfForm.Set("_csrf", "wrong-token")
	csrfReq := httptest.NewRequest(http.MethodPost, "https://app.example.com/admin/settings", strings.NewReader(csrfForm.Encode()))
	csrfReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	csrfReq.AddCookie(&http.Cookie{Name: identity.SessionCookieName, Value: env.sessionCookie})
	csrfReq.AddCookie(&http.Cookie{Name: identity.CSRFCookieName, Value: "wrong-token"})
	for k, v := range htmxPartialHeaders {
		csrfReq.Header.Set(k, v)
	}
	badCSRF := httptest.NewRecorder()
	env.h.ServeHTTP(badCSRF, csrfReq)
	if badCSRF.Code != http.StatusForbidden || badCSRF.Header().Get("HX-Trigger") != "" {
		t.Fatalf("CSRF failure = %d headers=%v", badCSRF.Code, badCSRF.Header())
	}
	// 非法 Content-Type 415。
	ctReq := httptest.NewRequest(http.MethodPost, "https://app.example.com/admin/settings", strings.NewReader("{}"))
	ctReq.Header.Set("Content-Type", "application/json")
	ctReq.Header.Set(identity.CSRFHeaderName, env.csrf)
	ctReq.AddCookie(&http.Cookie{Name: identity.SessionCookieName, Value: env.sessionCookie})
	ctReq.AddCookie(&http.Cookie{Name: identity.CSRFCookieName, Value: env.csrf})
	ctRec := httptest.NewRecorder()
	env.h.ServeHTTP(ctRec, ctReq)
	if ctRec.Code != http.StatusUnsupportedMediaType || ctRec.Header().Get("HX-Trigger") != "" {
		t.Fatalf("bad content type = %d", ctRec.Code)
	}
	// 无 Content-Length 的超限请求体经 BodyLimitMiddleware/MaxBytesReader 返回 413。
	bigBody := "system_name=" + strings.Repeat("a", 1<<20+128)
	bigReq := httptest.NewRequest(http.MethodPost, "https://app.example.com/admin/settings", strings.NewReader(bigBody))
	bigReq.ContentLength = -1
	bigReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	bigReq.Header.Set(identity.CSRFHeaderName, env.csrf)
	bigReq.AddCookie(&http.Cookie{Name: identity.SessionCookieName, Value: env.sessionCookie})
	bigReq.AddCookie(&http.Cookie{Name: identity.CSRFCookieName, Value: env.csrf})
	bigRec := httptest.NewRecorder()
	env.h.ServeHTTP(bigRec, bigReq)
	if bigRec.Code != 413 || bigRec.Header().Get("HX-Trigger") != "" {
		t.Fatalf("oversized body = %d headers=%v", bigRec.Code, bigRec.Header())
	}

	// 422：空 system_name + 非法 locale + 未知字段，htmx 仅交换错误汇总，保留版本。
	form := settingsFormValues(view, "   ", "fr", false)
	form.Set("evil_field", "x")
	invalid := env.request(http.MethodPost, "/admin/settings", form, htmxPartialHeaders, true)
	body := invalid.Body.String()
	if invalid.Code != http.StatusUnprocessableEntity || !strings.Contains(body, `id="settings-form-errors"`) ||
		!strings.Contains(body, `data-field="system_name"`) || !strings.Contains(body, `data-field="default_locale"`) ||
		!strings.Contains(body, `data-field="evil_field"`) || strings.Contains(body, "<!doctype") ||
		invalid.Header().Get("HX-Trigger") != "" || invalid.Header().Get("HX-Redirect") != "" ||
		!strings.Contains(invalid.Header().Get("Vary"), "HX-Request-Type") {
		t.Fatalf("htmx 422 wrong: code=%d headers=%v body=%s", invalid.Code, invalid.Header(), body)
	}
	after, _ := env.svc.Get(context.Background())
	if after.Version != view.Version || after.SystemName != view.SystemName {
		t.Fatalf("422 mutated settings: %+v", after)
	}

	// 非 htmx 422 整页回退：保留用户输入并关联 aria-invalid。
	fullInvalid := env.request(http.MethodPost, "/admin/settings", settingsFormValues(view, "X", "fr", false), nil, true)
	fb := fullInvalid.Body.String()
	if fullInvalid.Code != http.StatusUnprocessableEntity || !strings.Contains(fb, "<!doctype html>") ||
		!strings.Contains(fb, `value="X"`) || !strings.Contains(fb, `aria-invalid="true"`) ||
		!strings.Contains(fb, `data-field="default_locale"`) || fullInvalid.Header().Get("HX-Trigger") != "" {
		t.Fatalf("full 422 wrong: code=%d body=%.600s", fullInvalid.Code, fb)
	}
	// 字段标签统一：整页 422 的模块字段错误也带本地化模块标签前缀。
	modForm := settingsFormValues(view, "X", "en", false)
	modForm.Set(settings.ModulePrefix+"helm", "maybe")
	modInvalid := env.request(http.MethodPost, "/admin/settings", modForm, nil, true)
	if modInvalid.Code != http.StatusUnprocessableEntity ||
		!strings.Contains(modInvalid.Body.String(), `data-field="modules.helm"`) ||
		!strings.Contains(modInvalid.Body.String(), "Helm: Invalid type.") {
		t.Fatalf("full 422 module label missing: code=%d body=%.600s", modInvalid.Code, modInvalid.Body.String())
	}
}

func TestSettingsPageSaveConflictAndRefresh(t *testing.T) {
	env := newSettingsPageEnv(t, settingsPageAuthorizer{read: true, update: true})
	view, _ := env.svc.Get(context.Background())

	// 成功保存：HX-Trigger 仅 2xx、<hx-partial> 更新表单与冲突容器、版本递增、审计记录。
	form := settingsFormValues(view, "Containix Ops", "zh-CN", true)
	ok := env.request(http.MethodPost, "/admin/settings", form, htmxPartialHeaders, true)
	body := ok.Body.String()
	if ok.Code != http.StatusOK || !strings.Contains(ok.Header().Get("HX-Trigger"), `"containix-toast"`) ||
		!strings.Contains(body, `<hx-partial hx-target="#settings-form" hx-swap="outerHTML">`) ||
		!strings.Contains(body, `<hx-partial hx-target="#settings-conflict" hx-swap="outerHTML">`) ||
		!strings.Contains(body, `name="version" value="3"`) ||
		!strings.Contains(body, "Settings saved (version 3).") || strings.Contains(body, `aria-invalid="true"`) {
		t.Fatalf("htmx save wrong: code=%d headers=%v body=%.1200s", ok.Code, ok.Header(), body)
	}
	updated, _ := env.svc.Get(context.Background())
	if updated.Version != 3 || updated.SystemName != "Containix Ops" || updated.DefaultLocale != "zh-CN" ||
		!updated.Security.SingleSession || updated.Security.OTPEnabled {
		t.Fatalf("saved settings wrong: %+v", updated)
	}
	k8s, _ := updated.Modules.Enabled("modules.kubernetes")
	helm, _ := updated.Modules.Enabled("modules.helm")
	if !k8s || helm {
		t.Fatalf("module flags wrong: kubernetes=%v helm=%v", k8s, helm)
	}
	if len(env.auditEvents) != 1 || env.auditEvents[0].RouteID != server.RouteIDSettingsPagePost ||
		env.auditEvents[0].ActorID != env.userID || env.auditEvents[0].Version != 3 ||
		len(env.auditEvents[0].Changes) == 0 {
		t.Fatalf("audit event wrong: %+v", env.auditEvents)
	}

	// 409 版本冲突：保留用户输入、展示当前/最新版本信息与显式刷新，不静默覆盖。
	staleForm := settingsFormValues(view, "My Stale Edit", "en", false)
	conflict := env.request(http.MethodPost, "/admin/settings", staleForm, htmxPartialHeaders, true)
	cb := conflict.Body.String()
	if conflict.Code != http.StatusConflict || !strings.Contains(cb, `id="settings-conflict"`) ||
		!strings.Contains(cb, `data-conflict-kind="version_conflict"`) ||
		!strings.Contains(cb, `data-current-version="3"`) ||
		!strings.Contains(cb, "based on version 2, while the current version is 3") ||
		!strings.Contains(cb, `hx-get="/partials/admin/settings/form"`) ||
		conflict.Header().Get("HX-Trigger") != "" || conflict.Header().Get("HX-Redirect") != "" {
		t.Fatalf("409 conflict wrong: code=%d headers=%v body=%s", conflict.Code, conflict.Header(), cb)
	}
	afterConflict, _ := env.svc.Get(context.Background())
	if afterConflict.Version != 3 || afterConflict.SystemName != "Containix Ops" {
		t.Fatalf("409 overwrote settings: %+v", afterConflict)
	}
	// 非 htmx 409 整页保留用户输入并显示冲突块。
	fullConflict := env.request(http.MethodPost, "/admin/settings", staleForm, nil, true)
	if fullConflict.Code != http.StatusConflict || !strings.Contains(fullConflict.Body.String(), `value="My Stale Edit"`) ||
		!strings.Contains(fullConflict.Body.String(), `data-conflict-kind="version_conflict"`) ||
		fullConflict.Header().Get("HX-Trigger") != "" {
		t.Fatalf("full 409 wrong: code=%d body=%.600s", fullConflict.Code, fullConflict.Body.String())
	}

	// 428 缺失版本前置条件（表单无 version 字段）。
	noVersion := settingsFormValues(updated, "No Version", "en", false)
	noVersion.Del("version")
	pre := env.request(http.MethodPost, "/admin/settings", noVersion, htmxPartialHeaders, true)
	if pre.Code != http.StatusPreconditionRequired || !strings.Contains(pre.Body.String(), `data-conflict-kind="precondition_required"`) ||
		!strings.Contains(pre.Body.String(), `data-current-version="3"`) || pre.Header().Get("HX-Trigger") != "" {
		t.Fatalf("428 precondition wrong: code=%d body=%s", pre.Code, pre.Body.String())
	}

	// 刷新片段路由：以权威快照替换表单并清空冲突容器。
	refresh := env.request(http.MethodGet, page.SettingsRefreshPath, nil, htmxPartialHeaders, true)
	if refresh.Code != 200 || !strings.Contains(refresh.Body.String(), `<hx-partial hx-target="#settings-form" hx-swap="outerHTML">`) ||
		!strings.Contains(refresh.Body.String(), `<hx-partial hx-target="#settings-conflict" hx-swap="outerHTML">`) ||
		!strings.Contains(refresh.Body.String(), `name="version" value="3"`) ||
		!strings.Contains(refresh.Body.String(), `value="Containix Ops"`) ||
		!strings.Contains(refresh.Body.String(), `name="modules.kubernetes" type="checkbox" value="true" checked`) ||
		refresh.Header().Get("HX-Trigger") != "" {
		t.Fatalf("refresh fragment wrong: code=%d body=%.600s", refresh.Code, refresh.Body.String())
	}
	refreshPlain := env.request(http.MethodGet, page.SettingsRefreshPath, nil, nil, true)
	if refreshPlain.Code != 200 || !strings.Contains(refreshPlain.Body.String(), `id="settings-form"`) ||
		strings.Contains(refreshPlain.Body.String(), "<!doctype") {
		t.Fatalf("non-htmx fragment wrong: code=%d body=%.300s", refreshPlain.Code, refreshPlain.Body.String())
	}

	// 非 htmx 成功保存 PRG 与 ?saved=1 成功提示。
	prgForm := settingsFormValues(updated, "Containix Final", "en", false)
	prg := env.request(http.MethodPost, "/admin/settings", prgForm, nil, true)
	if prg.Code != http.StatusSeeOther || prg.Header().Get("Location") != "/admin/settings?saved=1" ||
		prg.Header().Get("HX-Redirect") != "" || prg.Header().Get("HX-Trigger") != "" {
		t.Fatalf("non-htmx PRG wrong: code=%d headers=%v", prg.Code, prg.Header())
	}
	saved := env.request(http.MethodGet, "/admin/settings?saved=1", nil, nil, true)
	if saved.Code != 200 || !strings.Contains(saved.Body.String(), "Settings saved (version 4).") {
		t.Fatalf("saved notice wrong: code=%d body=%.400s", saved.Code, saved.Body.String())
	}
}

// TestSettingsPageFullPageErrorsPreserveSubmittedVersion 回归复核阻塞项 1：
// 非 htmx 422/409/428 必须保留用户提交的 version/ETag，不得推进为最新值造成静默覆盖；
// 只有显式刷新载入权威快照后才允许成功写入。
func TestSettingsPageFullPageErrorsPreserveSubmittedVersion(t *testing.T) {
	env := newSettingsPageEnv(t, settingsPageAuthorizer{read: true, update: true})
	initial, _ := env.svc.Get(context.Background())
	if initial.Version != 2 {
		t.Fatalf("initial version = %d, want 2", initial.Version)
	}
	external := "External Update"
	if _, appErr := env.svc.Update(context.Background(), settings.UpdateInput{
		ExpectedVersion: 2,
		Patch:           settings.Patch{SystemName: &external},
		ActorID:         "other-admin",
	}); appErr != nil {
		t.Fatalf("external update: %v", appErr)
	}

	// (a) 旧页面 version=2 非 htmx 422：保留 version=2 与用户输入。
	invalid := settingsFormValues(initial, "Edited But Invalid", "fr", false)
	r422 := env.request(http.MethodPost, "/admin/settings", invalid, nil, true)
	if r422.Code != http.StatusUnprocessableEntity ||
		!strings.Contains(r422.Body.String(), `name="version" value="2"`) ||
		!strings.Contains(r422.Body.String(), `value="Edited But Invalid"`) ||
		!strings.Contains(r422.Body.String(), `data-field="default_locale"`) {
		t.Fatalf("full 422 advanced version: code=%d form=%s", r422.Code, settingsFormHTML(r422.Body.String()))
	}
	// 修正 locale 后沿用原提交版本 → 仍 409，不覆盖外部更新。
	fixed := settingsFormValues(initial, "After 422 Fix", "en", false)
	r422Then409 := env.request(http.MethodPost, "/admin/settings", fixed, nil, true)
	if r422Then409.Code != http.StatusConflict ||
		!strings.Contains(r422Then409.Body.String(), `name="version" value="2"`) ||
		!strings.Contains(r422Then409.Body.String(), `data-current-version="3"`) {
		t.Fatalf("full 422 fix should conflict: code=%d body=%.400s", r422Then409.Code, r422Then409.Body.String())
	}
	current, _ := env.svc.Get(context.Background())
	if current.Version != 3 || current.SystemName != external {
		t.Fatalf("full 422 fix silently overwrote external update: %+v", current)
	}

	// (b) 旧页面 version=2 非 htmx 409：隐藏 version 仍为 2，再次提交仍 409。
	stale := settingsFormValues(initial, "My Stale Edit", "en", false)
	r409 := env.request(http.MethodPost, "/admin/settings", stale, nil, true)
	if r409.Code != http.StatusConflict ||
		!strings.Contains(r409.Body.String(), `name="version" value="2"`) ||
		!strings.Contains(r409.Body.String(), `data-conflict-kind="version_conflict"`) ||
		!strings.Contains(r409.Body.String(), `data-current-version="3"`) {
		t.Fatalf("full 409 advanced version: code=%d form=%s", r409.Code, settingsFormHTML(r409.Body.String()))
	}
	retry409 := env.request(http.MethodPost, "/admin/settings", stale, nil, true)
	if retry409.Code != http.StatusConflict || !strings.Contains(retry409.Body.String(), `name="version" value="2"`) {
		t.Fatalf("full 409 second submit = %d, want 409 with version 2", retry409.Code)
	}
	// (c) 428 缺失 version：保留 version=0，再提交仍 428。
	noVersion := settingsFormValues(initial, "No Version", "en", false)
	noVersion.Del("version")
	r428 := env.request(http.MethodPost, "/admin/settings", noVersion, nil, true)
	if r428.Code != http.StatusPreconditionRequired ||
		!strings.Contains(r428.Body.String(), `name="version" value="0"`) ||
		!strings.Contains(r428.Body.String(), `data-conflict-kind="precondition_required"`) {
		t.Fatalf("full 428 advanced version: code=%d form=%s", r428.Code, settingsFormHTML(r428.Body.String()))
	}
	retry428 := env.request(http.MethodPost, "/admin/settings", noVersion, nil, true)
	if retry428.Code != http.StatusPreconditionRequired {
		t.Fatalf("full 428 second submit = %d, want 428", retry428.Code)
	}
	current, _ = env.svc.Get(context.Background())
	if current.Version != 3 || current.SystemName != external {
		t.Fatalf("conflict/precondition silently overwrote external update: %+v", current)
	}

	// (d) 显式刷新后载入权威快照（version=3），再提交才 303 成功写入。
	refresh := env.request(http.MethodGet, page.SettingsRefreshPath, nil, htmxPartialHeaders, true)
	if refresh.Code != 200 || !strings.Contains(refresh.Body.String(), `name="version" value="3"`) ||
		!strings.Contains(refresh.Body.String(), `value="External Update"`) {
		t.Fatalf("explicit refresh did not load authoritative snapshot: code=%d body=%.400s", refresh.Code, refresh.Body.String())
	}
	latest, _ := env.svc.Get(context.Background())
	ok := env.request(http.MethodPost, "/admin/settings", settingsFormValues(latest, "After Refresh", "en", false), nil, true)
	if ok.Code != http.StatusSeeOther || ok.Header().Get("Location") != "/admin/settings?saved=1" {
		t.Fatalf("post-refresh save = %d Location=%q", ok.Code, ok.Header().Get("Location"))
	}
	after, _ := env.svc.Get(context.Background())
	if after.Version != 4 || after.SystemName != "After Refresh" {
		t.Fatalf("post-refresh state = %+v", after)
	}
}

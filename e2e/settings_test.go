package e2e

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/crypto"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/server"
	"github.com/imleafz/containix/internal/settings"
	"github.com/imleafz/containix/internal/testutil/testdb"
	"github.com/imleafz/containix/internal/ui/page"
)

type settingsE2EAuthorizer struct {
	viewerID string
}

func (a settingsE2EAuthorizer) Authorize(_ context.Context, _ *http.Request, meta httpx.RouteMeta, principal httpx.Principal) error {
	switch meta.Permission {
	case "settings:read":
		return nil
	case "settings:update":
		if principal.ActorID != a.viewerID {
			return nil
		}
	}
	return core.New(core.CodeForbidden)
}

func (a settingsE2EAuthorizer) AccessSurface(_ context.Context, _ *http.Request, _ httpx.ScopeSelection, principal httpx.Principal) (httpx.AccessSurfaceDecision, error) {
	perms := []string{"settings:read"}
	if principal.ActorID != a.viewerID {
		perms = append(perms, "settings:update")
	}
	return httpx.AccessSurfaceDecision{
		HasPlatformRole: true,
		ScopeAllowed:    true,
		Permissions:     perms,
	}, nil
}

type settingsBrowserFixture struct {
	Fixture       *Fixture
	Settings      *settings.Service
	adminSession  string
	adminCSRF     string
	viewerID      string
	viewerSession string
	viewerCSRF    string
}

func newSettingsBrowserFixture(t *testing.T) settingsBrowserFixture {
	t.Helper()
	requireE2E(t)
	requireUIAssets(t)
	st := testdb.SQLite(t).Open(t)
	settingsSvc, err := settings.NewService(st)
	if err != nil {
		t.Fatal(err)
	}
	suite, err := crypto.NewDefaultSuite("")
	if err != nil {
		t.Fatal(err)
	}
	identitySvc, err := identity.New(st, suite, identity.WithSecuritySettingsProvider(settingsSvc))
	if err != nil {
		t.Fatal(err)
	}
	yes := true
	if _, appErr := settingsSvc.Update(context.Background(), settings.UpdateInput{
		ExpectedVersion: 1,
		Patch:           settings.Patch{RegistrationEnabled: &yes},
		ActorID:         "seed",
	}); appErr != nil {
		t.Fatalf("enable registration: %v", appErr)
	}
	if _, appErr := identitySvc.Register(context.Background(), identity.RegisterInput{
		Email: "admin@example.com", Password: "correct horse battery staple", DisplayName: "Admin",
	}); appErr != nil {
		t.Fatalf("register first admin: %v", appErr)
	}
	viewerReg, appErr := identitySvc.Register(context.Background(), identity.RegisterInput{
		Email: "viewer@example.com", Password: "correct horse battery staple", DisplayName: "Viewer",
	})
	if appErr != nil || viewerReg.FirstUser {
		t.Fatalf("register viewer: %v first=%v", appErr, viewerReg.FirstUser)
	}
	f := NewAppFixture(t, WithRealAssets(), WithServerOptions(
		server.WithDB(st),
		server.WithSettingsService(settingsSvc),
		server.WithIdentity(identitySvc),
		server.WithGateServices(httpx.GateServices{Authorizer: settingsE2EAuthorizer{viewerID: viewerReg.User.ID}}),
	))
	adminLogin, appErr := identitySvc.Login(context.Background(), "admin@example.com", "correct horse battery staple")
	if appErr != nil || adminLogin.Session == nil {
		t.Fatalf("admin login: %v", appErr)
	}
	viewerLogin, appErr := identitySvc.Login(context.Background(), "viewer@example.com", "correct horse battery staple")
	if appErr != nil || viewerLogin.Session == nil {
		t.Fatalf("viewer login: %v", appErr)
	}
	return settingsBrowserFixture{
		Fixture:       f,
		Settings:      settingsSvc,
		adminSession:  adminLogin.Session.Token,
		adminCSRF:     identity.SessionCSRFToken(adminLogin.Session.Token),
		viewerID:      viewerReg.User.ID,
		viewerSession: viewerLogin.Session.Token,
		viewerCSRF:    identity.SessionCSRFToken(viewerLogin.Session.Token),
	}
}

// loginBrowser 将登录会话、会话派生 CSRF 与固定 en locale Cookie 注入真实 Chrome（__Host- 属性）。
func (e settingsBrowserFixture) loginBrowser(b *Browser) {
	e.setBrowserCookies(b, e.adminSession, e.adminCSRF)
}

func (e settingsBrowserFixture) loginBrowserAsViewer(b *Browser) {
	e.setBrowserCookies(b, e.viewerSession, e.viewerCSRF)
}

func (e settingsBrowserFixture) setBrowserCookies(b *Browser, session, csrf string) {
	b.Do(chromedp.Func(func(ctx context.Context, t *chromedp.Target) error {
		params := []*network.CookieParam{
			{
				Name:     identity.SessionCookieName,
				Value:    session,
				URL:      e.Fixture.URL,
				Path:     "/",
				Secure:   true,
				HTTPOnly: true,
				SameSite: network.CookieSameSiteLax,
			},
			{
				Name:     identity.CSRFCookieName,
				Value:    csrf,
				URL:      e.Fixture.URL,
				Path:     "/",
				Secure:   true,
				SameSite: network.CookieSameSiteLax,
			},
			{
				Name:     "__Host-containix_locale",
				Value:    "en",
				URL:      e.Fixture.URL,
				Path:     "/",
				Secure:   true,
				HTTPOnly: true,
				SameSite: network.CookieSameSiteLax,
			},
		}
		_, err := cdp.Call(ctx, t, network.SetCookies, network.SetCookiesParams{Cookies: params})
		return err
	}))
}

// TestSettingsPageFlow 用真实 Chrome 验证 #70 设置页关键流程：
// 已登录会话打开、常规字段/模块开关保存成功（HX-Trigger Toast）、422 字段错误聚焦与 ARIA 关联、
// 409 VERSION_CONFLICT 刷新提示与显式刷新动作、严格 CSP 零违规与空面板折叠。
func TestSettingsPageFlow(t *testing.T) {
	env := newSettingsBrowserFixture(t)
	b := NewBrowser(t)
	env.loginBrowser(b)

	b.Navigate(env.Fixture.URL + page.SettingsAction)
	b.WaitVisible("#settings-form")
	b.WaitPredicate(`document.documentElement.dataset.uiReady === 'true'`)

	// 初始状态：8 个模块开关均默认关闭，隐藏版本为 2，CSRF 继承头已由服务端渲染，空容器不带面板边框。
	if got := b.EvalInt(`Number(document.querySelector('#settings-form input[name=version]')?.value || 0)`); got != 2 {
		t.Fatalf("initial version = %d, want 2", got)
	}
	moduleCount := b.EvalInt(`document.querySelectorAll('#settings-form input[type=checkbox][name^="modules."]').length`)
	checkedModules := b.EvalInt(`document.querySelectorAll('#settings-form input[type=checkbox][name^="modules."]:checked').length`)
	if moduleCount != 8 || checkedModules != 0 {
		t.Fatalf("modules count=%d checked=%d, want 8/0", moduleCount, checkedModules)
	}
	csrfHeader := b.EvalString(`document.body.getAttribute('hx-headers:inherited') || ''`)
	hasStyle := b.EvalBool(`Array.from(document.querySelectorAll('[style]')).some((el) => !el.closest('.cm-editor'))`)
	if !strings.Contains(csrfHeader, "X-CSRF-Token") || hasStyle {
		t.Fatalf("initial CSP/CSRF state wrong: csrf=%q hasStyle=%v", csrfHeader, hasStyle)
	}
	if b.EvalBool(`getComputedStyle(document.querySelector('#settings-conflict')).borderTopWidth !== '0px'`) ||
		b.EvalBool(`getComputedStyle(document.querySelector('#settings-notice')).borderTopWidth !== '0px'`) {
		t.Fatal("empty conflict/notice containers must not render a visible panel border")
	}
	if n := b.EvalInt(`document.querySelectorAll('nav[aria-label="Main navigation"] [aria-current="page"]').length`); n != 1 {
		t.Fatalf("sidebar aria-current count = %d, want 1", n)
	}

	// 监听 2xx toast 事件；409/422 不得触发。
	if !b.EvalBool(`(() => { window.__settingsToasts = 0; document.addEventListener('containix-toast', () => { window.__settingsToasts += 1; }); return true; })()`) {
		t.Fatal("failed to install toast listener")
	}

	// 1) 修改常规字段、安全开关与模块开关并保存成功。
	b.SetValue("#settings-form-system_name", "Containix Ops")
	b.SetValue("#settings-form-default_locale", "zh-CN")
	b.Click(`#settings-form input[name="security.single_session"]`)
	b.Click(`#settings-form input[name="modules.kubernetes"]`)
	b.Click("#settings-save")
	b.WaitPredicate(`document.querySelector('#settings-notice')?.textContent.includes('Settings saved (version 3).') === true`)
	if got := b.EvalInt(`Number(document.querySelector('#settings-form input[name=version]')?.value || 0)`); got != 3 {
		t.Fatalf("version after save = %d, want 3", got)
	}
	if focused := b.EvalString(`document.activeElement?.id || ''`); focused != "settings-notice" {
		t.Fatalf("focus after successful settings save = %q, want settings-notice", focused)
	}
	if !b.EvalBool(`document.querySelector('#settings-form input[name="modules.kubernetes"]')?.checked === true`) ||
		!b.EvalBool(`document.querySelector('#settings-form input[name="security.single_session"]')?.checked === true`) ||
		!b.EvalBool(`document.querySelector('#settings-form input[name="security.otp_enabled"]')?.checked === false`) {
		t.Fatal("saved switches not reflected in authoritative form")
	}
	if b.EvalInt(`window.__settingsToasts || 0`) < 1 || !strings.Contains(b.Text("#toast-region"), "Settings saved (version 3).") {
		t.Fatalf("success toast missing: count=%d text=%q", b.EvalInt(`window.__settingsToasts || 0`), b.Text("#toast-region"))
	}
	view, appErr := env.Settings.Get(context.Background())
	if appErr != nil || view.Version != 3 || view.SystemName != "Containix Ops" || view.DefaultLocale != "zh-CN" ||
		!view.Security.SingleSession || view.Security.OTPEnabled {
		t.Fatalf("service state after save = %+v err=%v", view, appErr)
	}
	k8s, _ := view.Modules.Enabled("modules.kubernetes")
	if !k8s {
		t.Fatal("kubernetes module not enabled")
	}

	// 2) 422 校验错误：提交仅空白的 system_name，错误汇总交换、aria-invalid、焦点落到错误汇总。
	b.SetValue("#settings-form-system_name", "   ")
	b.Click("#settings-save")
	b.WaitPredicate(`document.querySelector('#settings-form-errors')?.textContent.includes('Please correct the following errors') === true`)
	if !b.EvalBool(`document.querySelector('#settings-form-errors [data-field="system_name"]') !== null`) ||
		b.EvalString(`document.querySelector('#settings-form-system_name')?.getAttribute('aria-invalid') || ''`) != "true" ||
		b.EvalString(`document.activeElement?.id || ''`) != "settings-form-errors" {
		t.Fatalf("422 a11y state wrong: aria-invalid=%q focus=%q",
			b.EvalString(`document.querySelector('#settings-form-system_name')?.getAttribute('aria-invalid') || ''`),
			b.EvalString(`document.activeElement?.id || ''`))
	}
	if b.EvalInt(`window.__settingsToasts || 0`) != 1 {
		t.Fatal("422 must not emit HX-Trigger toast")
	}

	// 3) 409 版本冲突：另一客户端先提交使版本递增，浏览器保留用户输入并显示刷新提示。
	externalName := "External Update"
	_, appErr = env.Settings.Update(context.Background(), settings.UpdateInput{
		ExpectedVersion: 3,
		Patch:           settings.Patch{SystemName: &externalName},
		ActorID:         "another-admin",
	})
	if appErr != nil {
		t.Fatalf("external update: %v", appErr)
	}
	b.SetValue("#settings-form-system_name", "Local Stale Edit")
	b.Click("#settings-save")
	b.WaitPredicate(`document.querySelector('#settings-conflict')?.dataset.conflictKind === 'version_conflict'`)
	if b.EvalString(`document.querySelector('#settings-conflict')?.dataset.currentVersion || ''`) != "4" ||
		!strings.Contains(b.Text("#settings-conflict"), "based on version 3, while the current version is 4") ||
		b.EvalString(`document.querySelector('#settings-form-system_name')?.value || ''`) != "Local Stale Edit" {
		t.Fatalf("409 conflict state wrong: conflict=%q input=%q",
			b.Text("#settings-conflict"),
			b.EvalString(`document.querySelector('#settings-form-system_name')?.value || ''`))
	}
	if b.EvalInt(`window.__settingsToasts || 0`) != 1 {
		t.Fatal("409 must not emit HX-Trigger toast")
	}
	latest, _ := env.Settings.Get(context.Background())
	if latest.Version != 4 || latest.SystemName != externalName {
		t.Fatalf("409 silently overwrote settings: %+v", latest)
	}

	// 4) 显式刷新载入权威快照并清空冲突提示。
	b.WaitVisible("#settings-conflict-refresh")
	b.Click("#settings-conflict-refresh")
	b.WaitPredicate(`document.querySelector('#settings-form input[name=version]')?.value === '4'`)
	if b.EvalString(`document.querySelector('#settings-form-system_name')?.value || ''`) != externalName ||
		strings.TrimSpace(b.Text("#settings-conflict")) != "" ||
		b.EvalBool(`getComputedStyle(document.querySelector('#settings-conflict')).borderTopWidth !== '0px'`) {
		t.Fatalf("refresh did not load authoritative snapshot: name=%q conflict=%q",
			b.EvalString(`document.querySelector('#settings-form-system_name')?.value || ''`),
			b.Text("#settings-conflict"))
	}

	b.Screenshot("settings-page-flow")
	b.AssertNoProblems()
}

// TestSettingsPageFullPageConflictFlow 用真实 Chrome 验证非 htmx 全页 422/409 不推进隐藏 version、
// 二次提交仍 409、显式刷新后才可成功保存（复核阻塞项 1）。
func TestSettingsPageFullPageConflictFlow(t *testing.T) {
	env := newSettingsBrowserFixture(t)
	b := NewBrowser(t)
	env.loginBrowser(b)

	b.Navigate(env.Fixture.URL + page.SettingsAction)
	b.WaitVisible("#settings-form")
	b.WaitPredicate(`document.documentElement.dataset.uiReady === 'true'`)
	// 以原生非 htmx POST 提交表单，走整页 422/409/303 PRG 回退路径：
	// - 直接调用 HTMLFormElement.submit() 绕过 submit 事件监听，避免 htmx 4 初始化时序
	//   导致 removeAttribute('hx-post') 后仍被拦截；
	// - 原生提交会整页替换文档，必须等待新文档就绪后再断言/点击后续节点，避免旧页面
	//   已满足条件而提前通过并与导航竞争节点（-32000）。
	submitNative := func() {
		t.Helper()
		b.WaitForPageReload(func() {
			if !b.EvalBool(`(() => {
				const form = document.querySelector('#settings-form');
				if (!(form instanceof HTMLFormElement)) return false;
				form.removeAttribute('hx-post');
				HTMLFormElement.prototype.submit.call(form);
				return true;
			})()`) {
				t.Fatal("failed to trigger native settings form submit")
			}
		})
	}

	external := "External Update"
	if _, appErr := env.Settings.Update(context.Background(), settings.UpdateInput{
		ExpectedVersion: 2,
		Patch:           settings.Patch{SystemName: &external},
		ActorID:         "another-admin",
	}); appErr != nil {
		t.Fatalf("external update: %v", appErr)
	}

	// 1) 全页 422：隐藏 version 仍为提交的 2，非最新 3。
	b.SetValue("#settings-form-system_name", "   ")
	submitNative()
	b.WaitPredicate(`document.querySelector('#settings-form-errors')?.textContent.includes('Please correct the following errors') === true`)
	if got := b.EvalInt(`Number(document.querySelector('#settings-form input[name=version]')?.value || 0)`); got != 2 {
		t.Fatalf("full 422 advanced hidden version to %d", got)
	}
	// 2) 修正字段后仍按原 version=2 判 409。
	b.SetValue("#settings-form-system_name", "After 422 Fix")
	submitNative()
	b.WaitPredicate(`document.querySelector('#settings-conflict')?.dataset.conflictKind === 'version_conflict'`)
	if got := b.EvalInt(`Number(document.querySelector('#settings-form input[name=version]')?.value || 0)`); got != 2 ||
		b.EvalString(`document.querySelector('#settings-conflict')?.dataset.currentVersion || ''`) != "3" {
		t.Fatalf("full 409 version state wrong: hidden=%d current=%q", got,
			b.EvalString(`document.querySelector('#settings-conflict')?.dataset.currentVersion || ''`))
	}
	// 3) 再次原生提交仍 409，不覆盖外部更新；旧页已满足冲突条件，必须等待新文档再点击刷新。
	submitNative()
	b.WaitPredicate(`document.querySelector('#settings-conflict')?.dataset.conflictKind === 'version_conflict'`)
	latest, _ := env.Settings.Get(context.Background())
	if latest.Version != 3 || latest.SystemName != external {
		t.Fatalf("full page conflict silently overwrote external update: %+v", latest)
	}
	// 4) 显式刷新载入 version=3 权威快照后，原生提交 303 PRG 成功。
	b.WaitVisible("#settings-conflict-refresh")
	// 刷新按钮走 htmx GET；等待 htmx 完成初始化/绑定后再点击，避免整页重载后早于 setTimeout 初始化。
	b.WaitPredicate(`document.querySelector('#settings-conflict-refresh')?.dataset.htmxPowered === 'true'`)
	b.Click("#settings-conflict-refresh")
	b.WaitPredicate(`document.querySelector('#settings-form input[name=version]')?.value === '3'`)
	b.SetValue("#settings-form-system_name", "After Refresh")
	submitNative()
	b.WaitPredicate(`document.querySelector('#settings-notice')?.textContent.includes('Settings saved (version 4).') === true`)
	after, _ := env.Settings.Get(context.Background())
	if after.Version != 4 || after.SystemName != "After Refresh" {
		t.Fatalf("post-refresh state = %+v", after)
	}
	b.AssertNoProblems()
}

// TestSettingsPageReadOnlyFlow 用真实 Chrome 验证 settings:read 只读角色：
// 页面保留可读展示但无启用保存/可编辑控件，直接写入仍 403。
func TestSettingsPageReadOnlyFlow(t *testing.T) {
	env := newSettingsBrowserFixture(t)
	b := NewBrowser(t)
	env.loginBrowserAsViewer(b)

	b.Navigate(env.Fixture.URL + page.SettingsAction)
	b.WaitVisible("#settings-form")
	b.WaitPredicate(`document.documentElement.dataset.uiReady === 'true'`)
	if !b.EvalBool(`document.querySelector('#settings-readonly-note') !== null`) ||
		b.EvalBool(`document.querySelector('#settings-save') !== null`) ||
		b.EvalBool(`document.querySelector('#settings-form input[name=version]') !== null`) ||
		b.EvalBool(`document.querySelector('#settings-form input[name=_csrf]') !== null`) {
		t.Fatal("read-only page still exposes editable form controls")
	}
	enabledControls := b.EvalInt(`Array.from(document.querySelectorAll('#settings-form input, #settings-form select, #settings-form button')).filter((el) => !el.disabled).length`)
	if enabledControls != 0 {
		t.Fatalf("read-only page has %d enabled controls, want 0", enabledControls)
	}
	if !b.EvalBool(`document.querySelector('#settings-form-system_name')?.value === 'Containix'`) ||
		!b.EvalBool(`document.querySelector('#settings-form input[name="modules.kubernetes"]')?.checked === false`) {
		t.Fatal("read-only page lost readable current values")
	}
	// 绕过 UI 直接 POST 仍由网关 settings:update 权限拒绝。
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, env.Fixture.URL+page.SettingsAction, strings.NewReader("system_name=Hacked"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: identity.SessionCookieName, Value: env.viewerSession})
	req.AddCookie(&http.Cookie{Name: identity.CSRFCookieName, Value: env.viewerCSRF})
	resp, err := env.Fixture.Client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("read-only direct POST = %d, want 403", resp.StatusCode)
	}
	latest, _ := env.Settings.Get(context.Background())
	if latest.SystemName != "Containix" || latest.Version != 2 {
		t.Fatalf("read-only direct POST mutated settings: %+v", latest)
	}
	b.AssertNoProblems()
}

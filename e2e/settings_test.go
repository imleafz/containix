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

type settingsE2EAuthorizer struct{}

func (settingsE2EAuthorizer) Authorize(_ context.Context, _ *http.Request, meta httpx.RouteMeta, _ httpx.Principal) error {
	switch meta.Permission {
	case "settings:read", "settings:update":
		return nil
	}
	return core.New(core.CodeForbidden)
}

func (settingsE2EAuthorizer) AccessSurface(_ context.Context, _ *http.Request, _ httpx.ScopeSelection, _ httpx.Principal) (httpx.AccessSurfaceDecision, error) {
	return httpx.AccessSurfaceDecision{
		HasPlatformRole: true,
		ScopeAllowed:    true,
		Permissions:     []string{"settings:read", "settings:update"},
	}, nil
}

type settingsBrowserFixture struct {
	Fixture  *Fixture
	Settings *settings.Service
	session  string
	csrf     string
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
	f := NewAppFixture(t, WithRealAssets(), WithServerOptions(
		server.WithDB(st),
		server.WithSettingsService(settingsSvc),
		server.WithIdentity(identitySvc),
		server.WithGateServices(httpx.GateServices{Authorizer: settingsE2EAuthorizer{}}),
	))
	login, appErr := identitySvc.Login(context.Background(), "admin@example.com", "correct horse battery staple")
	if appErr != nil || login.Session == nil {
		t.Fatalf("login: %v", appErr)
	}
	return settingsBrowserFixture{
		Fixture:  f,
		Settings: settingsSvc,
		session:  login.Session.Token,
		csrf:     identity.SessionCSRFToken(login.Session.Token),
	}
}

// loginBrowser 将登录会话与会话派生 CSRF Cookie 注入真实 Chrome（__Host- 属性）。
func (e settingsBrowserFixture) loginBrowser(b *Browser) {
	b.Do(chromedp.Func(func(ctx context.Context, t *chromedp.Target) error {
		params := []*network.CookieParam{
			{
				Name:     identity.SessionCookieName,
				Value:    e.session,
				URL:      e.Fixture.URL,
				Path:     "/",
				Secure:   true,
				HTTPOnly: true,
				SameSite: network.CookieSameSiteLax,
			},
			{
				Name:     identity.CSRFCookieName,
				Value:    e.csrf,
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
// 409 VERSION_CONFLICT 刷新提示与显式刷新动作、严格 CSP 零违规。
func TestSettingsPageFlow(t *testing.T) {
	env := newSettingsBrowserFixture(t)
	b := NewBrowser(t)
	env.loginBrowser(b)

	b.Navigate(env.Fixture.URL + page.SettingsAction)
	b.WaitVisible("#settings-form")
	b.WaitPredicate(`document.documentElement.dataset.uiReady === 'true'`)

	// 初始状态：8 个模块开关均默认关闭，隐藏版本为 2，CSRF 继承头已由服务端渲染。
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
	view, appErr := env.Settings.Get(context.Background())
	if appErr != nil || view.Version != 3 || view.SystemName != "Containix Ops" || view.DefaultLocale != "zh-CN" ||
		!view.Security.SingleSession || view.Security.OTPEnabled {
		t.Fatalf("service state after save = %+v err=%v", view, appErr)
	}
	k8s, _ := view.Modules.Enabled("modules.kubernetes")
	if !k8s {
		t.Fatalf("kubernetes module not enabled: modules=%+v", view.Modules)
	}
	k8sChecked := b.EvalBool(`document.querySelector('#settings-form input[name="modules.kubernetes"]')?.checked === true`)
	singleChecked := b.EvalBool(`document.querySelector('#settings-form input[name="security.single_session"]')?.checked === true`)
	otpUnchecked := b.EvalBool(`document.querySelector('#settings-form input[name="security.otp_enabled"]')?.checked === false`)
	if !k8sChecked || !singleChecked || !otpUnchecked {
		t.Fatalf("saved switches not reflected: k8s=%v single=%v otpOff=%v", k8sChecked, singleChecked, otpUnchecked)
	}
	if b.EvalInt(`window.__settingsToasts || 0`) < 1 || !strings.Contains(b.Text("#toast-region"), "Settings saved (version 3).") {
		t.Fatalf("success toast missing: count=%d text=%q", b.EvalInt(`window.__settingsToasts || 0`), b.Text("#toast-region"))
	}

	// 2) 422 校验错误：提交仅空白的 system_name（通过浏览器 required 但被 service 判为必填），
	// 错误汇总交换、aria-invalid、焦点落到错误汇总。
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
	b.Click("#settings-conflict-refresh")
	b.WaitPredicate(`document.querySelector('#settings-form input[name=version]')?.value === '4'`)
	if b.EvalString(`document.querySelector('#settings-form-system_name')?.value || ''`) != externalName ||
		strings.TrimSpace(b.Text("#settings-conflict")) != "" {
		t.Fatalf("refresh did not load authoritative snapshot: name=%q conflict=%q",
			b.EvalString(`document.querySelector('#settings-form-system_name')?.value || ''`),
			b.Text("#settings-conflict"))
	}

	b.Screenshot("settings-page-flow")
	b.AssertNoProblems()
}

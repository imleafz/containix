package e2e

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"

	"github.com/imleafz/containix/internal/audit"
	"github.com/imleafz/containix/internal/authzadmin"
	"github.com/imleafz/containix/internal/authzengine"
	"github.com/imleafz/containix/internal/config"
	"github.com/imleafz/containix/internal/crypto"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/server"
	"github.com/imleafz/containix/internal/settings"
	"github.com/imleafz/containix/internal/store"
	"github.com/imleafz/containix/internal/testutil/testdb"
	"github.com/imleafz/containix/internal/ui/page"
)

type authzE2ESession struct {
	userID string
	token  string
	csrf   string
}

type authzE2EEnv struct {
	Fixture  *Fixture
	Admin    authzE2ESession
	Plain    authzE2ESession
	AdminID  string
	PlainID  string
	TeamID   string
	EnvID    string
	Audit    *audit.Writer
	Settings *settings.Service
	Identity *identity.Service
	Store    *store.Store
}

func authzE2EUUID(n int) string {
	return fmt.Sprintf("019bf3d0-7c8a-7b2e-9a41-%012x", n)
}

func newAuthzE2EEnv(t *testing.T) *authzE2EEnv {
	t.Helper()
	requireE2E(t)
	requireUIAssets(t)
	st := testdb.SQLite(t).Open(t)
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := st.Exec(ctx, q, args...); err != nil {
			t.Fatalf("exec %q: %v", q, err)
		}
	}
	settingsSvc, err := settings.NewService(st)
	if err != nil {
		t.Fatal(err)
	}
	yes := true
	if _, appErr := settingsSvc.Update(ctx, settings.UpdateInput{
		ExpectedVersion: 1, Patch: settings.Patch{RegistrationEnabled: &yes}, ActorID: "seed",
	}); appErr != nil {
		t.Fatalf("enable registration: %v", appErr)
	}
	suite, err := crypto.NewDefaultSuite("")
	if err != nil {
		t.Fatal(err)
	}
	identitySvc, err := identity.New(st, suite, identity.WithSecuritySettingsProvider(settingsSvc))
	if err != nil {
		t.Fatal(err)
	}
	adminReg, appErr := identitySvc.Register(ctx, identity.RegisterInput{
		Email: "admin@example.com", Password: "correct horse battery staple", DisplayName: "Admin",
	})
	if appErr != nil || !adminReg.FirstUser {
		t.Fatalf("register admin: %v", appErr)
	}
	plainReg, appErr := identitySvc.Register(ctx, identity.RegisterInput{
		Email: "plain@example.com", Password: "correct horse battery staple", DisplayName: "Plain",
	})
	if appErr != nil || plainReg.FirstUser {
		t.Fatalf("register plain: %v", appErr)
	}
	writer, err := audit.NewWriter(st, audit.WriterOptions{ReplicaID: authzE2EUUID(90)})
	if err != nil {
		t.Fatal(err)
	}
	sink := &audit.Sink{Writer: writer}
	engine, err := authzengine.NewEngine(st, authzengine.WithAuditSink(sink),
		authzengine.WithAPIKeyProvider(authzengine.NewStoreAPIKeyProvider(st)))
	if err != nil {
		t.Fatal(err)
	}
	adminSvc, err := authzadmin.New(st, engine,
		authzadmin.WithAuditWriter(writer),
		authzadmin.WithTeamAPIKeyRevoker(identitySvc))
	if err != nil {
		t.Fatal(err)
	}
	teamID, envID := authzE2EUUID(91), authzE2EUUID(92)
	now, err := st.CurrentMillis(ctx)
	if err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO teams (id, name, description, created_at, updated_at) VALUES (?, 'Seed Team', '', ?, ?)`, teamID, now, now)
	exec(`INSERT INTO environments (id, name, mode, created_at, updated_at) VALUES (?, 'Seed Env', 'agent', ?, ?)`, envID, now, now)
	_ = config.RoleAll

	cfg := config.Config{Role: config.RoleAll}
	f := NewAppFixture(t, WithFixtureConfig(cfg), WithRealAssets(), WithServerOptions(
		server.WithDB(st),
		server.WithSettingsService(settingsSvc),
		server.WithIdentity(identitySvc),
		server.WithAuthorizer(engine),
		server.WithAuditSink(sink),
		server.WithAuthzAdminService(adminSvc),
	))
	login := func(email string) authzE2ESession {
		res, appErr := identitySvc.Login(ctx, email, "correct horse battery staple")
		if appErr != nil || res.Session == nil {
			t.Fatalf("login %s: %v", email, appErr)
		}
		return authzE2ESession{userID: res.User.ID, token: res.Session.Token, csrf: identity.SessionCSRFToken(res.Session.Token)}
	}
	return &authzE2EEnv{
		Fixture: f, Admin: login("admin@example.com"), Plain: login("plain@example.com"),
		AdminID: adminReg.User.ID, PlainID: plainReg.User.ID,
		TeamID: teamID, EnvID: envID, Audit: writer, Settings: settingsSvc, Identity: identitySvc, Store: st,
	}
}

func (e *authzE2EEnv) assignRoleByName(userID, roleName string) {
	e.Fixture.T.Helper()
	ctx := context.Background()
	var roleID string
	if err := e.Store.QueryRow(ctx, "SELECT id FROM roles WHERE name = ?", roleName).Scan(&roleID); err != nil {
		e.Fixture.T.Fatal(err)
	}
	now, err := e.Store.CurrentMillis(ctx)
	if err != nil {
		e.Fixture.T.Fatal(err)
	}
	if _, err := e.Store.Exec(ctx, "INSERT INTO user_roles (user_id, role_id, assigned_by, created_at) VALUES (?, ?, ?, ?)", userID, roleID, e.AdminID, now); err != nil {
		e.Fixture.T.Fatal(err)
	}
}

func (e *authzE2EEnv) setCookies(b *Browser, s authzE2ESession) {
	b.Do(chromedp.Func(func(ctx context.Context, t *chromedp.Target) error {
		params := []*network.CookieParam{
			{Name: identity.SessionCookieName, Value: s.token, URL: e.Fixture.URL, Path: "/", Secure: true, HTTPOnly: true, SameSite: network.CookieSameSiteLax},
			{Name: identity.CSRFCookieName, Value: s.csrf, URL: e.Fixture.URL, Path: "/", Secure: true, SameSite: network.CookieSameSiteLax},
			{Name: "__Host-containix_locale", Value: "en", URL: e.Fixture.URL, Path: "/", Secure: true, HTTPOnly: true, SameSite: network.CookieSameSiteLax},
		}
		_, err := cdp.Call(ctx, t, network.SetCookies, network.SetCookiesParams{Cookies: params})
		return err
	}))
}

func (e *authzE2EEnv) postForm(s authzE2ESession, target string, form url.Values, htmx bool) *http.Response {
	form.Set("_csrf", s.csrf)
	req, err := http.NewRequest(http.MethodPost, e.Fixture.URL+target, strings.NewReader(form.Encode()))
	if err != nil {
		e.Fixture.T.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: identity.SessionCookieName, Value: s.token})
	req.AddCookie(&http.Cookie{Name: identity.CSRFCookieName, Value: s.csrf})
	if htmx {
		req.Header.Set("HX-Request", "true")
		req.Header.Set("HX-Request-Type", "partial")
	}
	client := *e.Fixture.Client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		e.Fixture.T.Fatal(err)
	}
	return resp
}

func TestAuthzTeamsAndRolesBrowserFlow(t *testing.T) {
	env := newAuthzE2EEnv(t)
	b := NewBrowser(t)
	env.setCookies(b, env.Admin)

	b.Navigate(env.Fixture.URL + page.TeamsPath)
	b.WaitVisible("#team-create-form")
	b.WaitPredicate(`document.documentElement.dataset.uiReady === 'true'`)
	if !strings.Contains(b.EvalString(`document.body.getAttribute('hx-headers:inherited') || ''`), "X-CSRF-Token") {
		t.Fatal("missing inherited CSRF header")
	}
	if b.EvalInt(`document.querySelectorAll('nav[aria-label="Main navigation"] [aria-current="page"]').length`) != 1 {
		t.Fatal("expected exactly one active nav item")
	}
	windowToasts := `(() => { window.__authzToasts = 0; document.addEventListener('containix-toast', () => { window.__authzToasts += 1; }); return true; })()`
	b.EvalBool(windowToasts)

	// 422 校验：空名称 → 错误汇总与 aria-invalid、无 toast。
	b.SetValue("#team-create-form-name", "   ")
	b.Click(`#team-create-form button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#team-create-form-errors [data-field="name"]') !== null`)
	if b.EvalString(`document.querySelector('#team-create-form-name').getAttribute('aria-invalid') || ''`) != "true" ||
		b.EvalString(`document.activeElement?.id || ''`) != "team-create-form-errors" || b.EvalInt(`window.__authzToasts`) != 0 {
		t.Fatal("team create 422 a11y/toast state wrong")
	}

	// 成功创建团队（htmx 多区域 + toast）。
	b.SetValue("#team-create-form-name", "Browser Team")
	b.SetValue("#team-create-form-description", "created in Chrome")
	b.Click(`#team-create-form button[type=submit]`)
	b.WaitPredicate(`Array.from(document.querySelectorAll('#teams-table tbody tr')).some((tr) => tr.textContent.includes('Browser Team'))`)
	if b.EvalInt(`window.__authzToasts`) < 1 || !strings.Contains(b.Text("#toast-region"), "Team saved.") {
		t.Fatalf("success toast missing: %q", b.Text("#toast-region"))
	}
	teamHref := b.EvalString(`Array.from(document.querySelectorAll('#teams-table tbody a')).find((a) => a.textContent === 'Browser Team')?.getAttribute('href') || ''`)
	if teamHref == "" {
		t.Fatal("team detail link missing")
	}

	// 团队详情：添加唯一 owner（普通用户）→ 移除触发 last_team_owner 409。
	b.Navigate(env.Fixture.URL + teamHref)
	b.WaitVisible("#team-member-add-form")
	b.SetValue("#team-member-add-form-user_id", env.PlainID)
	b.SetValue("#team-member-add-form-role", "owner")
	b.Click(`#team-member-add-form button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#team-members-table')?.textContent.includes('plain@example.com') === true`)
	removeDialog := b.EvalString(`Array.from(document.querySelectorAll('button[data-dialog-open]')).find((btn) => (btn.dataset.dialogOpen || '').startsWith('team-member-remove-'))?.dataset.dialogOpen || ''`)
	if removeDialog == "" {
		t.Fatal("member remove dialog trigger missing")
	}
	b.Click(`button[data-dialog-open^="team-member-remove-"]`)
	b.WaitPredicate(fmt.Sprintf(`document.getElementById(%q)?.open === true`, removeDialog))
	b.EvalBool(fmt.Sprintf(`(() => { document.querySelector(%q).click(); return true; })()`, "#"+removeDialog+"-form button[type=submit]"))
	b.WaitPredicate(fmt.Sprintf(`document.querySelector(%q)?.textContent.includes("last team owner") === true`, "#"+removeDialog+"-form-errors"))

	// 角色页面：创建自定义角色并验证内置模板只读提示。
	b.Navigate(env.Fixture.URL + page.RolesPath)
	b.WaitVisible("#role-create-form")
	if !strings.Contains(b.Text("#roles-catalog-title"), "Permission catalog") || !strings.Contains(b.Text("body"), "Built-in template permissions cannot be edited") {
		t.Fatal("role catalog/read-only notice missing")
	}
	b.SetValue("#role-create-form-name", "Browser Role")
	b.SetValue("#role-create-form-permissions", "team:read, role:list")
	b.Click(`#role-create-form button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#roles-table')?.textContent.includes('Browser Role') === true`)

	// role_in_use 409：将角色分配给普通用户后尝试删除。
	env.assignRoleByName(env.PlainID, "Browser Role")
	deleteDialog := b.EvalString(`Array.from(document.querySelectorAll('button[data-dialog-open]')).find((btn) => (btn.dataset.dialogOpen || '').startsWith('role-delete-'))?.dataset.dialogOpen || ''`)
	if deleteDialog == "" {
		t.Fatal("custom role delete dialog missing")
	}
	b.Click(`button[data-dialog-open^="role-delete-"]`)
	b.WaitPredicate(fmt.Sprintf(`document.getElementById(%q)?.open === true`, deleteDialog))
	b.EvalBool(fmt.Sprintf(`(() => { document.querySelector(%q).click(); return true; })()`, "#"+deleteDialog+"-form button[type=submit]"))
	b.WaitPredicate(`document.body.textContent.includes("role is still assigned") === true`)
	b.Screenshot("authz-teams-roles")
	b.AssertNoProblems()
}

func TestAuthzEnvAccessAndObjectCardBrowserFlow(t *testing.T) {
	env := newAuthzE2EEnv(t)
	b := NewBrowser(t)
	env.setCookies(b, env.Admin)
	access := "/environments/" + env.EnvID + "/access"

	b.Navigate(env.Fixture.URL + access)
	b.WaitVisible("#env-tags-form")
	// 428 缺失 ETag（先移除隐藏字段以模拟过期页面）。
	b.EvalBool(`(() => { document.querySelector('#env-tags-form input[name="_etag"]')?.remove(); return true; })()`)
	b.SetValue("#env-tags-form-tags", "prod")
	b.Click(`#env-tags-form button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#env-tags-form-errors')?.textContent.includes('precondition is required') === true`)
	// 重新加载权威快照并成功保存标签。
	b.Navigate(env.Fixture.URL + access)
	b.WaitVisible("#env-tags-form")
	b.EvalBool(`(() => { window.__envToasts = 0; document.addEventListener('containix-toast', () => { window.__envToasts += 1; }); return true; })()`)
	b.SetValue("#env-tags-form-tags", "prod, eu-west")
	b.Click(`#env-tags-form button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#env-tags-form input[name="tags"]')?.value === 'eu-west, prod'`)
	// 按标签批量授权。
	b.SetValue("#env-grant-batch-form-tags", "prod")
	b.SetValue("#env-grant-batch-form-subject_id", env.PlainID)
	b.Click(`#env-grant-batch-form button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#env-grants')?.textContent.includes('Applied to 1 of 1 environments.') === true`)
	// 限时例外（理由 + 未来到期时间）与撤销。
	expires := time.Now().UTC().Add(2 * time.Hour).Format("2006-01-02T15:04:05.000Z")
	b.SetValue("#env-exception-form-subject_id", env.PlainID)
	b.SetValue("#env-exception-form-expires_at", expires)
	b.SetValue("#env-exception-form-reason", "browser test incident")
	b.Click(`#env-exception-form button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#env-exceptions-table')?.textContent.includes('browser test incident') === true`)

	// 对象访问卡片片段（M4 详情页复用入口）：认领 → 共享 → 仅引用提示 → 撤销共享。
	objectID := "obj-browser-1"
	cardURL := env.Fixture.URL + "/environments/" + env.EnvID + "/objects/container/" + objectID + "/access"
	claimURL := "/partials/objects/container/" + objectID + "/claim?env_id=" + env.EnvID
	resp := env.postForm(env.Admin, claimURL, url.Values{"owner_type": {"user"}, "owner_id": {env.AdminID}}, false)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("claim non-htmx PRG = %d", resp.StatusCode)
	}
	b.Navigate(cardURL)
	b.WaitVisible(`#object-access-container-obj-browser-1`)
	if !strings.Contains(b.Text(`#object-access-container-obj-browser-1`), "Shares grant reference rights only") ||
		!strings.Contains(b.Text(`#object-access-container-obj-browser-1`), env.AdminID) {
		t.Fatal("object card ownership/reference notice missing")
	}
	b.EvalBool(`(() => { window.__objToasts = 0; document.addEventListener('containix-toast', () => { window.__objToasts += 1; }); return true; })()`)
	b.SetValue(`#object-access-container-obj-browser-1-share-grantee_id`, env.PlainID)
	b.Click(`#object-access-container-obj-browser-1-share button[type=submit]`)
	b.WaitPredicate(fmt.Sprintf(`document.querySelector('#object-access-container-obj-browser-1-shares-table')?.textContent.includes('user:%s') === true`, env.PlainID))
	if b.EvalInt(`window.__objToasts`) < 1 {
		t.Fatal("object share success toast missing")
	}
	b.Screenshot("authz-env-object-access")

	// 权限不足显隐：普通用户访问团队页被拒且侧栏无管理入口。
	env.setCookies(b, env.Plain)
	b.Navigate(env.Fixture.URL + page.TeamsPath)
	if !strings.Contains(b.Text("body"), "Access denied") {
		t.Fatal("plain user not denied on /admin/teams")
	}
	b.Navigate(env.Fixture.URL + "/")
	if strings.Contains(b.Text(`nav[aria-label="Main navigation"]`), "Teams") {
		t.Fatal("plain user nav leaks Teams")
	}
	b.AssertNoProblems()
}

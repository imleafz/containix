package e2e

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"

	"github.com/imleafz/containix/internal/audit"
	"github.com/imleafz/containix/internal/authz"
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
	Fixture     *Fixture
	Admin       authzE2ESession
	Plain       authzE2ESession
	TeamOwner   authzE2ESession
	Viewer      authzE2ESession
	Mixed       authzE2ESession
	TeamBID     string
	TeamOwnerID string
	ViewerID    string
	AdminID     string
	PlainID     string
	TeamID      string
	EnvID       string
	Audit       *audit.Writer
	Settings    *settings.Service
	Identity    *identity.Service
	Store       *store.Store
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
	teamID, envID, teamB := authzE2EUUID(91), authzE2EUUID(92), authzE2EUUID(96)
	now, err := st.CurrentMillis(ctx)
	if err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO teams (id, name, description, created_at, updated_at) VALUES (?, 'Seed Team', '', ?, ?)`, teamID, now, now)
	exec(`INSERT INTO teams (id, name, description, created_at, updated_at) VALUES (?, 'Team B', '', ?, ?)`, teamB, now, now)
	exec(`INSERT INTO environments (id, name, mode, created_at, updated_at) VALUES (?, 'Seed Env', 'agent', ?, ?)`, envID, now, now)
	teamOwnerReg, appErr := identitySvc.Register(ctx, identity.RegisterInput{
		Email: "team-owner@example.com", Password: "correct horse battery staple", DisplayName: "Team Owner",
	})
	if appErr != nil || teamOwnerReg.FirstUser {
		t.Fatalf("register team owner: %v", appErr)
	}
	viewerReg, appErr := identitySvc.Register(ctx, identity.RegisterInput{
		Email: "viewer@example.com", Password: "correct horse battery staple", DisplayName: "Viewer",
	})
	if appErr != nil || viewerReg.FirstUser {
		t.Fatalf("register viewer: %v", appErr)
	}
	mixedReg, appErr := identitySvc.Register(ctx, identity.RegisterInput{
		Email: "mixed@example.com", Password: "correct horse battery staple", DisplayName: "Mixed",
	})
	if appErr != nil || mixedReg.FirstUser {
		t.Fatalf("register mixed: %v", appErr)
	}
	seedRole := func(id, teamID string, key authz.TemplateKey) {
		perms, err := authz.ExpandTemplate(key)
		if err != nil {
			t.Fatal(err)
		}
		var tid any
		if teamID != "" {
			tid = teamID
		}
		exec(`INSERT INTO roles (id, team_id, template_key, name, description, is_builtin, created_at, updated_at) VALUES (?, ?, ?, ?, '', 1, ?, ?)`, id, tid, string(key), string(key), now, now)
		for _, perm := range perms {
			exec(`INSERT INTO role_permissions (role_id, permission) VALUES (?, ?)`, id, perm)
		}
	}
	roleTeamOwner := authzE2EUUID(93)
	seedRole(roleTeamOwner, teamID, authz.TemplateTeamOwner)
	var roleViewer string
	if err := st.QueryRow(ctx, "SELECT id FROM roles WHERE team_id IS NULL AND template_key = ?", string(authz.TemplatePlatformViewer)).Scan(&roleViewer); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO user_roles (user_id, role_id, assigned_by, created_at) VALUES (?, ?, NULL, ?)`, teamOwnerReg.User.ID, roleTeamOwner, now)
	exec(`INSERT INTO user_roles (user_id, role_id, assigned_by, created_at) VALUES (?, ?, NULL, ?)`, viewerReg.User.ID, roleViewer, now)
	exec(`INSERT INTO team_members (team_id, user_id, role, source, identity_provider_id, created_at, updated_at) VALUES (?, ?, 'owner', 'manual', NULL, ?, ?)`, teamID, teamOwnerReg.User.ID, now, now)
	exec(`INSERT INTO environment_grants (id, env_id, subject_type, subject_id, permission, granted_by, created_at, updated_at) VALUES (?, ?, 'team', ?, 'environment:manage', NULL, ?, ?)`, authzE2EUUID(95), envID, teamID, now, now)
	// 混合团队用户：Team A owner + Team B viewer。
	roleOwnerA, roleViewerB := roleTeamOwner, authzE2EUUID(98)
	seedRole(roleViewerB, teamB, authz.TemplateTeamViewer)
	exec(`INSERT INTO user_roles (user_id, role_id, assigned_by, created_at) VALUES (?, ?, NULL, ?)`, mixedReg.User.ID, roleOwnerA, now)
	exec(`INSERT INTO user_roles (user_id, role_id, assigned_by, created_at) VALUES (?, ?, NULL, ?)`, mixedReg.User.ID, roleViewerB, now)
	exec(`INSERT INTO team_members (team_id, user_id, role, source, identity_provider_id, created_at, updated_at) VALUES (?, ?, 'owner', 'manual', NULL, ?, ?)`, teamID, mixedReg.User.ID, now, now)
	exec(`INSERT INTO team_members (team_id, user_id, role, source, identity_provider_id, created_at, updated_at) VALUES (?, ?, 'member', 'manual', NULL, ?, ?)`, teamB, mixedReg.User.ID, now, now)
	customA, customB := authzE2EUUID(99), authzE2EUUID(100)
	for _, item := range []struct{ id, team, name string }{{customA, teamID, "A Custom Role"}, {customB, teamB, "B Custom Role"}} {
		exec(`INSERT INTO roles (id, team_id, template_key, name, description, is_builtin, created_at, updated_at) VALUES (?, ?, '', ?, '', 0, ?, ?)`, item.id, item.team, item.name, now, now)
		exec(`INSERT INTO role_permissions (role_id, permission) VALUES (?, 'team:read')`, item.id)
	}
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
		TeamOwner: login("team-owner@example.com"), Viewer: login("viewer@example.com"), Mixed: login("mixed@example.com"),
		TeamBID: teamB,
		AdminID: adminReg.User.ID, PlainID: plainReg.User.ID,
		TeamOwnerID: teamOwnerReg.User.ID, ViewerID: viewerReg.User.ID,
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
	if form == nil {
		form = url.Values{}
	}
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
	if !strings.Contains(b.Text("#teams-table"), "Open") || strings.Contains(b.Text("#teams-table"), "teams.table.view") {
		t.Fatalf("team table action label not localized: %q", b.Text("#teams-table"))
	}
	b.EvalBool(`(() => { window.__authzToasts = 0; document.addEventListener('containix-toast', () => { window.__authzToasts += 1; }); return true; })()`)

	// 422 校验：空名称 → 错误汇总与 aria-invalid、无 toast。
	b.SetValue("#team-create-form-name", "   ")
	b.Click(`#team-create-form button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#team-create-form-errors [data-field="name"]') !== null`)
	if b.EvalString(`document.querySelector('#team-create-form-name').getAttribute('aria-invalid') || ''`) != "true" ||
		b.EvalString(`document.activeElement?.id || ''`) != "team-create-form-errors" || b.EvalInt(`window.__authzToasts`) != 0 {
		t.Fatal("team create 422 a11y/toast state wrong")
	}

	// 成功创建团队（htmx 多区域 + toast，含转义 XSS 名称）。
	xssName := `<img src=x onerror=alert(1)>`
	b.SetValue("#team-create-form-name", xssName)
	b.SetValue("#team-create-form-description", "created in Chrome")
	b.Click(`#team-create-form button[type=submit]`)
	b.WaitPredicate(`Array.from(document.querySelectorAll('#teams-table tbody tr')).some((tr) => tr.textContent.includes('<img src=x onerror=alert(1)>'))`)
	if b.EvalInt(`window.__authzToasts`) < 1 {
		t.Fatal("success toast missing")
	}
	if b.EvalInt(`document.querySelectorAll('img[onerror]').length`) != 0 {
		t.Fatal("XSS payload rendered as real element")
	}
	teamHref := b.EvalString(`Array.from(document.querySelectorAll('#teams-table tbody a')).find((a) => a.textContent.includes('<img src=x'))?.getAttribute('href') || ''`)
	if teamHref == "" {
		t.Fatal("team detail link missing")
	}

	// q 筛选真实生效，非法 limit=abc → 422。
	b.Navigate(env.Fixture.URL + page.TeamsPath + "?q=Browser+Team")
	b.WaitPredicate(`document.querySelectorAll('#teams-table tbody tr').length === 0`)
	b.Navigate(env.Fixture.URL + page.TeamsPath + "?limit=abc")
	b.WaitPredicate(`document.body?.textContent.includes('Page size') || document.body?.textContent.includes('Invalid format')`)

	// 团队详情（转义 XSS 名称不得触发 AssertHTMLSafe 500），角色下拉与成员操作按钮。
	b.Navigate(env.Fixture.URL + teamHref)
	b.WaitVisible("#team-member-add-form")
	if !strings.Contains(b.Text("h1"), xssName) {
		t.Fatal("team detail missing escaped name")
	}
	if b.EvalInt(`document.querySelectorAll('#team-member-add-form input[type=checkbox][name="role_ids"]').length`) < 3 {
		t.Fatal("member team-role checkbox selector missing built-in roles")
	}
	if b.EvalInt(`document.querySelectorAll('#team-member-add-form input[type=checkbox][name="role_ids"]').length`) < 3 {
		t.Fatal("team role checkbox selector missing built-in roles")
	}
	b.SetValue("#team-member-add-form-user_id", env.PlainID)
	b.SetValue("#team-member-add-form-role", "owner")
	b.Click(`#team-member-add-form button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#team-members-table')?.textContent.includes('plain@example.com') === true`)

	// 行内「编辑角色」真实按钮 → 原生对话框 → 保存角色下拉。
	editDialog := b.EvalString(`Array.from(document.querySelectorAll('button[data-dialog-open]')).find((btn) => (btn.dataset.dialogOpen || '').startsWith('team-member-role-'))?.dataset.dialogOpen || ''`)
	if editDialog == "" {
		t.Fatal("member update dialog trigger missing")
	}
	b.Click(fmt.Sprintf(`button[data-dialog-open=%q]`, editDialog))
	b.WaitPredicate(fmt.Sprintf(`document.getElementById(%q)?.open === true`, editDialog))
	b.EvalBool(fmt.Sprintf(`(() => { document.querySelector(%q).click(); return true; })()`, "#"+editDialog+" button[type=submit]"))
	b.WaitPredicate(fmt.Sprintf(`document.getElementById(%q)?.open === false && !!document.querySelector('button[data-dialog-open^="team-member-remove-"]')`, editDialog))

	// 行内「移除」真实按钮 → 最后 owner 409。
	removeDialog := b.EvalString(`Array.from(document.querySelectorAll('button[data-dialog-open]')).find((btn) => (btn.dataset.dialogOpen || '').startsWith('team-member-remove-'))?.dataset.dialogOpen || ''`)
	if removeDialog == "" {
		t.Fatal("member remove dialog trigger missing")
	}
	b.Click(fmt.Sprintf(`button[data-dialog-open=%q]`, removeDialog))
	b.WaitPredicate(fmt.Sprintf(`document.getElementById(%q)?.open === true`, removeDialog))
	b.EvalBool(fmt.Sprintf(`(() => { document.querySelector(%q).click(); return true; })()`, "#"+removeDialog+"-form button[type=submit]"))
	b.WaitPredicate(fmt.Sprintf(`document.querySelector(%q)?.textContent.includes("last team owner") === true`, "#"+removeDialog+"-form-errors"))

	// 角色页面：权限复选框、防提权 422、自定义角色创建、编辑 ETag/412、role_in_use 409。
	b.Navigate(env.Fixture.URL + page.RolesPath)
	b.WaitVisible("#role-create-form")
	if b.EvalInt(`document.querySelectorAll('#role-create-form input[name="permissions"]').length`) != 94 ||
		!strings.Contains(b.Text("body"), "Built-in template permissions cannot be edited") {
		t.Fatal("permission catalog checkboxes or read-only notice missing")
	}
	b.Click(`#role-create-form-perm-teamread`)
	// 通过真实表单提交团队角色携带平台专属动作（勾选 environment:manage 后禁用态无法勾选，直接 HTTP 探针验证 422）。
	resp := env.postForm(env.Admin, page.RolesPath, url.Values{
		"name": {"Escalation"}, "team_id": {env.TeamID}, "permissions": {"environment:manage"},
	}, true)
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("team-role platform-only action = %d, want 422", resp.StatusCode)
	}
	// 复选框创建自定义角色。
	b.SetValue("#role-create-form-name", "Browser Role")
	b.Click(`#role-create-form-perm-teamread`)
	b.Click(`#role-create-form-perm-rolelist`)
	b.Click(`#role-create-form button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#roles-table')?.textContent.includes('Browser Role') === true`)
	// 编辑对话框含隐藏 _etag；提交过期 etag 返回 412。
	editRoleDialog := b.EvalString(`Array.from(document.querySelectorAll('button[data-dialog-open]')).find((btn) => (btn.dataset.dialogOpen || '').startsWith('role-edit-'))?.dataset.dialogOpen || ''`)
	if editRoleDialog == "" {
		t.Fatal("role edit dialog missing")
	}
	b.Click(fmt.Sprintf(`button[data-dialog-open=%q]`, editRoleDialog))
	b.WaitPredicate(fmt.Sprintf(`document.querySelector('#%s input[name="_etag"]')?.value.length > 0`, editRoleDialog))
	b.EvalBool(fmt.Sprintf(`(() => { document.querySelector('#%s input[name="_etag"]').value = '"stale"'; document.querySelector('#%s button[type=submit]').click(); return true; })()`, editRoleDialog, editRoleDialog))
	b.WaitPredicate(fmt.Sprintf(`document.querySelector(%q)?.textContent.includes('precondition') === true`, "#"+strings.TrimSuffix(editRoleDialog, "-dialog")+"-errors"))

	// 关闭 412 编辑对话框，再测试真实 Remove 按钮。
	b.EvalBool(fmt.Sprintf(`(() => { document.getElementById(%q).close(); return true; })()`, editRoleDialog))

	// role_in_use 409：将角色分配给普通用户后点击真实 Remove 按钮。
	env.assignRoleByName(env.PlainID, "Browser Role")
	deleteDialog := b.EvalString(`Array.from(document.querySelectorAll('button[data-dialog-open]')).find((btn) => (btn.dataset.dialogOpen || '').startsWith('role-delete-'))?.dataset.dialogOpen || ''`)
	if deleteDialog == "" {
		t.Fatal("custom role delete dialog missing")
	}
	b.Click(fmt.Sprintf(`button[data-dialog-open=%q]`, deleteDialog))
	b.WaitPredicate(fmt.Sprintf(`document.getElementById(%q)?.open === true`, deleteDialog))
	b.EvalBool(fmt.Sprintf(`(() => { document.querySelector(%q).click(); return true; })()`, "#"+deleteDialog+"-form button[type=submit]"))
	b.WaitPredicate(`document.body.textContent.includes("role is still assigned") === true`)

	// team_owner 可管理本团队角色（按 team 作用域显隐并保留 ?team_id 过滤）。
	env.setCookies(b, env.TeamOwner)
	b.Navigate(env.Fixture.URL + page.RolesPath + "?team_id=" + env.TeamID)
	b.WaitVisible("#role-create-form")
	if !strings.Contains(b.EvalString(`document.querySelector('#role-create-form input[name="team_id"]')?.value || ''`), env.TeamID) {
		t.Fatal("team_id filter not preserved in role create form")
	}
	b.SetValue("#role-create-form-name", "Team Custom Role")
	b.SetValue("#role-create-form-team_id", env.TeamID)
	b.Click(`#role-create-form-perm-teamread`)
	b.Click(`#role-create-form button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#roles-table')?.textContent.includes('Team Custom Role') === true && location.search.includes('team_id=')`)

	// 混合团队用户（Team A owner + Team B viewer）：全局 /admin/roles 仅显示 A 角色编辑/删除，隐藏 B 与创建表单。
	env.setCookies(b, env.Mixed)
	b.Navigate(env.Fixture.URL + page.RolesPath)
	b.WaitVisible("#roles-table")
	if b.EvalInt(`document.querySelectorAll('#role-create-form').length`) != 0 ||
		b.EvalInt(`Array.from(document.querySelectorAll('button[data-dialog-open^="role-edit-"]')).filter((btn) => !!document.getElementById(btn.dataset.dialogOpen + '-title')).length`) < 1 {
		t.Fatal("mixed user global roles visibility wrong")
	}
	aDialog := b.EvalString(`(() => { const row = Array.from(document.querySelectorAll('#roles-table tbody tr')).find((r) => r.textContent.includes('A Custom Role')); return row?.querySelector('button[data-dialog-open^="role-edit-"]')?.dataset.dialogOpen || ''; })()`)
	bDialog := b.EvalString(`(() => { const row = Array.from(document.querySelectorAll('#roles-table tbody tr')).find((r) => r.textContent.includes('B Custom Role')); return row?.querySelector('button[data-dialog-open^="role-edit-"]')?.dataset.dialogOpen || ''; })()`)
	if aDialog == "" || bDialog != "" {
		t.Fatalf("mixed user per-role controls wrong: A=%q B=%q", aDialog, bDialog)
	}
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
	// 428 缺失 ETag 与 412 过期 ETag。
	b.EvalBool(`(() => { document.querySelector('#env-tags-form input[name="_etag"]')?.remove(); return true; })()`)
	b.SetValue("#env-tags-form-tags", "prod")
	b.Click(`#env-tags-form button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#env-tags-form-errors')?.textContent.includes('precondition is required') === true`)
	b.EvalBool(`(() => { const input = document.createElement('input'); input.type='hidden'; input.name='_etag'; input.value='"stale"'; document.querySelector('#env-tags-form').append(input); document.querySelector('#env-tags-form button[type=submit]').click(); return true; })()`)
	b.WaitPredicate(`document.querySelector('#env-tags-form-errors')?.textContent.includes('precondition') === true`)
	// 权威快照并成功保存标签。
	b.Navigate(env.Fixture.URL + access)
	b.WaitVisible("#env-tags-form")
	b.EvalBool(`(() => { window.__envToasts = 0; document.addEventListener('containix-toast', () => { window.__envToasts += 1; }); return true; })()`)
	b.SetValue("#env-tags-form-tags", "prod, eu-west")
	b.Click(`#env-tags-form button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#env-tags-form input[name="tags"]')?.value === 'eu-west, prod'`)

	// 授权边新增、批量授权与真实行内撤销按钮。
	b.SetValue("#env-grant-form-subject_id", env.PlainID)
	b.Click(`#env-grant-form button[type=submit]`)
	b.WaitPredicate(fmt.Sprintf(`document.querySelector('#env-grants-table')?.textContent.includes('user:%s') === true`, env.PlainID))
	if strings.Contains(b.Text("#env-grants-table"), "revoke|") {
		t.Fatal("grant action rendered as raw placeholder")
	}
	b.SetValue("#env-grant-batch-form-tags", "prod")
	b.SetValue("#env-grant-batch-form-subject_id", env.PlainID)
	b.Click(`#env-grant-batch-form button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#env-grants')?.textContent.includes('Applied to 1 of 1 environments.') === true`)
	b.EvalBool(fmt.Sprintf(`(() => { const row = Array.from(document.querySelectorAll('#env-grants-table tbody tr')).find((r) => r.textContent.includes('user:%s')); row.querySelector('form button[type=submit]').click(); return true; })()`, env.PlainID))
	b.WaitPredicate(fmt.Sprintf(`!document.querySelector('#env-grants-table')?.textContent.includes('user:%s')`, env.PlainID))

	// 限时例外新增与真实行内撤销按钮。
	expires := time.Now().UTC().Add(2 * time.Hour).Format("2006-01-02T15:04:05.000Z")
	b.SetValue("#env-exception-form-subject_id", env.PlainID)
	b.SetValue("#env-exception-form-expires_at", expires)
	b.SetValue("#env-exception-form-reason", "browser test incident")
	b.Click(`#env-exception-form button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#env-exceptions-table')?.textContent.includes('browser test incident') === true`)
	if strings.Contains(b.Text("#env-exceptions-table"), "revoke|") {
		t.Fatal("exception action rendered as raw placeholder")
	}
	b.EvalBool(`(() => { const row = Array.from(document.querySelectorAll('#env-exceptions-table tbody tr')).find((r) => r.textContent.includes('browser test incident')); row.querySelector('form button[type=submit]').click(); return true; })()`)
	b.WaitPredicate(`Array.from(document.querySelectorAll('#env-exceptions-table tbody tr')).filter((r) => r.textContent.includes('browser test incident')).every((r) => r.textContent.includes('Revoked')) === true`)

	// 权限显隐：platform_viewer 隐藏全部写表单且直写 403；team_owner 仅显示标签表单，grants/exceptions 写表单隐藏且直写 403。
	env.setCookies(b, env.Viewer)
	b.Navigate(env.Fixture.URL + access)
	if b.EvalInt(`document.querySelectorAll('#env-access-content form').length`) != 0 {
		t.Fatal("platform viewer sees write forms")
	}
	viewerPost := env.postForm(env.Viewer, access+"/grants", url.Values{"subject_type": {"user"}, "subject_id": {env.PlainID}, "permission": {"environment:read"}}, true)
	if viewerPost.StatusCode != http.StatusForbidden {
		t.Fatalf("viewer direct write = %d, want 403", viewerPost.StatusCode)
	}
	env.setCookies(b, env.TeamOwner)
	b.Navigate(env.Fixture.URL + access)
	b.WaitVisible("#env-tags-form")
	if b.EvalInt(`document.querySelectorAll('#env-tags-form').length`) != 1 ||
		b.EvalInt(`document.querySelectorAll('#env-grant-form, #env-grant-batch-form, #env-exception-form').length`) != 0 {
		t.Fatal("team_owner capability visibility mismatch")
	}
	teamPost := env.postForm(env.TeamOwner, access+"/grants", url.Values{"subject_type": {"user"}, "subject_id": {env.PlainID}, "permission": {"environment:read"}}, true)
	if teamPost.StatusCode != http.StatusForbidden {
		t.Fatalf("team_owner direct grant write = %d, want 403", teamPost.StatusCode)
	}

	// 未认领对象卡片可见认领表单 → UI 认领 → 共享 → 真实撤销按钮 → 404/CSRF 探针。
	env.setCookies(b, env.Admin)
	objectID := "obj-unclaimed-1"
	cardURL := env.Fixture.URL + "/environments/" + env.EnvID + "/objects/container/" + objectID + "/access"
	b.Navigate(cardURL)
	b.WaitVisible(`#object-access-container-obj-unclaimed-1`)
	if !strings.Contains(b.Text(`#object-access-container-obj-unclaimed-1`), "Unclaimed") ||
		b.EvalInt(`document.querySelectorAll('#object-access-container-obj-unclaimed-1-claim').length`) != 1 ||
		b.EvalInt(`document.querySelectorAll('#object-access-container-obj-unclaimed-1-share').length`) != 0 {
		t.Fatal("unclaimed object card capability mismatch")
	}
	b.SetValue(`#object-access-container-obj-unclaimed-1-claim-owner_id`, env.AdminID)
	b.Click(`#object-access-container-obj-unclaimed-1-claim button[type=submit]`)
	b.WaitPredicate(fmt.Sprintf(`document.querySelector('#object-access-container-obj-unclaimed-1')?.textContent.includes(%q) === true && !!document.querySelector('#object-access-container-obj-unclaimed-1-share')`, env.AdminID))
	b.SetValue(`#object-access-container-obj-unclaimed-1-share-grantee_id`, env.PlainID)
	b.Click(`#object-access-container-obj-unclaimed-1-share button[type=submit]`)
	b.WaitPredicate(fmt.Sprintf(`document.querySelector('#object-access-container-obj-unclaimed-1-shares-table')?.textContent.includes('user:%s') === true`, env.PlainID))
	if strings.Contains(b.Text(`#object-access-container-obj-unclaimed-1-shares-table`), "revoke|") {
		t.Fatal("share action rendered as raw placeholder")
	}
	b.EvalBool(`(() => { document.querySelector('#object-access-container-obj-unclaimed-1-shares-table form button[type=submit]').click(); return true; })()`)
	b.WaitPredicate(fmt.Sprintf(`!document.querySelector('#object-access-container-obj-unclaimed-1-shares-table')?.textContent.includes('user:%s')`, env.PlainID))

	// 不存在的共享删除 htmx 404 片段根 id 必须与行表单错误目标一致。
	missingShareID := authzE2EUUID(120)
	missingShare := env.postForm(env.Admin,
		"/partials/objects/container/"+objectID+"/shares/"+missingShareID+"/delete?env_id="+env.EnvID, url.Values{}, true)
	missingShareBody, _ := io.ReadAll(missingShare.Body)
	if missingShare.StatusCode == http.StatusOK ||
		!strings.Contains(string(missingShareBody), `id="object-access-container-`+objectID+`-share-delete-`+missingShareID+`-errors"`) {
		t.Fatalf("share delete 404 fragment root mismatch: code=%d body=%s", missingShare.StatusCode, string(missingShareBody))
	}
	unknownKind := env.postForm(env.Admin, "/partials/objects/service/"+objectID+"/access?env_id="+env.EnvID, nil, false)
	if unknownKind.StatusCode != http.StatusNotFound && unknownKind.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown kind fragment = %d", unknownKind.StatusCode)
	}
	noCSRF := env.postForm(env.Admin, "/partials/objects/container/"+objectID+"/claim?env_id="+env.EnvID, nil, false)
	_ = noCSRF // postForm injects CSRF; explicit probe below
	req, _ := http.NewRequest(http.MethodPost, env.Fixture.URL+"/partials/objects/container/"+objectID+"/claim?env_id="+env.EnvID, strings.NewReader(url.Values{"owner_type": {"user"}, "owner_id": {env.AdminID}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: identity.SessionCookieName, Value: env.Admin.token})
	csrfResp, err := env.Fixture.Client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if csrfResp.StatusCode != http.StatusForbidden {
		t.Fatalf("missing CSRF on claim = %d, want 403", csrfResp.StatusCode)
	}
	b.Screenshot("authz-env-object-access")
	b.AssertNoProblems()
}

// TestAuthzMemberRolesMultiAndClearBrowser 用真实 Chrome 验证成员团队角色多选与全部取消后的清除语义。
func TestAuthzMemberRolesMultiAndClearBrowser(t *testing.T) {
	env := newAuthzE2EEnv(t)
	b := NewBrowser(t)
	env.setCookies(b, env.Admin)
	ctx := context.Background()
	now, err := env.Store.CurrentMillis(ctx)
	if err != nil {
		t.Fatal(err)
	}
	role1, role2 := authzE2EUUID(110), authzE2EUUID(111)
	for _, item := range []struct{ id, key, name string }{{role1, "custom_multi_1", "Multi Role 1"}, {role2, "custom_multi_2", "Multi Role 2"}} {
		if _, err := env.Store.Exec(ctx,
			`INSERT INTO roles (id, team_id, template_key, name, description, is_builtin, created_at, updated_at) VALUES (?, ?, ?, ?, '', 0, ?, ?)`,
			item.id, env.TeamID, item.key, item.name, now, now); err != nil {
			t.Fatal(err)
		}
		if _, err := env.Store.Exec(ctx, `INSERT INTO role_permissions (role_id, permission) VALUES (?, 'team:read')`, item.id); err != nil {
			t.Fatal(err)
		}
	}
	countRoles := func() int {
		var n int
		if err := env.Store.QueryRow(ctx,
			"SELECT COUNT(*) FROM user_roles ur JOIN roles r ON r.id = ur.role_id WHERE ur.user_id = ? AND r.team_id = ?",
			env.PlainID, env.TeamID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	teamPath := page.TeamsAction(env.TeamID)
	env.postForm(env.Admin, teamPath+"/members", url.Values{"user_id": {env.PlainID}, "role": {"member"}}, true)
	b.Navigate(env.Fixture.URL + teamPath)
	b.WaitVisible("#team-members-table")
	editDialog := "team-member-role-" + strings.ReplaceAll(env.PlainID, "-", "") + "-dialog"
	editDialog = b.EvalString(fmt.Sprintf(`Array.from(document.querySelectorAll('button[data-dialog-open]')).find((btn) => (btn.dataset.dialogOpen || '') === %q)?.dataset.dialogOpen || ''`, editDialog))
	if editDialog == "" {
		editDialog = b.EvalString(fmt.Sprintf(`Array.from(document.querySelectorAll('button[data-dialog-open]')).find((btn) => (btn.dataset.dialogOpen || '').includes(%q) && (btn.dataset.dialogOpen || '').startsWith('team-member-role-'))?.dataset.dialogOpen || ''`, env.PlainID))
	}
	if editDialog == "" {
		t.Fatal("Plain member role edit dialog missing")
	}
	// 安装可观察的浏览器侧完成信号：等待 #team-members 交换真正落地后再执行下一次提交，
	// 避免在 htmx 请求在途（hx-sync="this:drop"）或旧 dialog/form 尚未被替换时重复提交。
	b.EvalBool(`(() => {
		window.__authzMemberSwaps = 0;
		document.addEventListener('htmx:after:swap', () => { window.__authzMemberSwaps += 1; });
		return true;
	})()`)
	b.Click(fmt.Sprintf(`button[data-dialog-open=%q]`, editDialog))
	b.WaitPredicate(fmt.Sprintf(`document.getElementById(%q)?.open === true`, editDialog))
	formID := strings.TrimSuffix(editDialog, "-dialog")
	b.EvalBool(fmt.Sprintf(`(() => {
		const form = document.getElementById(%q);
		form.querySelector('select[name="role"]').value = 'member';
		[%q, %q].forEach((id) => { const cb = form.querySelector('input[type=checkbox][name="role_ids"][value="' + id + '"]'); if (cb) cb.checked = true; });
		form.querySelector('button[type=submit]').click(); return true;
	})()`, formID, role1, role2))
	b.WaitPredicate(fmt.Sprintf(`window.__authzMemberSwaps >= 1 && document.getElementById(%q)?.open === false && !!document.querySelector('#team-members-table')?.textContent.includes('Multi Role 1')`, editDialog))
	for i := 0; i < 20 && countRoles() != 2; i++ {
		b.Sleep(100 * time.Millisecond)
	}
	if got := countRoles(); got != 2 {
		t.Fatalf("multi role count = %d, want 2", got)
	}
	// 取消全部团队角色并保存 → 明确清除（需等待新 DOM 中的编辑按钮就绪）。
	b.Click(fmt.Sprintf(`button[data-dialog-open=%q]`, editDialog))
	b.WaitPredicate(fmt.Sprintf(`document.getElementById(%q)?.open === true`, editDialog))
	b.EvalBool(fmt.Sprintf(`(() => {
		const form = document.getElementById(%q);
		[%q, %q].forEach((id) => { const cb = form.querySelector('input[type=checkbox][name="role_ids"][value="' + id + '"]'); if (cb) cb.checked = false; });
		form.querySelector('button[type=submit]').click(); return true;
	})()`, formID, role1, role2))
	b.WaitPredicate(fmt.Sprintf(`window.__authzMemberSwaps >= 2 && document.getElementById(%q)?.open === false && !document.querySelector('#team-members-table')?.textContent.includes('Multi Role 1')`, editDialog))
	for i := 0; i < 20 && countRoles() != 0; i++ {
		b.Sleep(100 * time.Millisecond)
	}
	if got := countRoles(); got != 0 {
		t.Fatalf("cleared role count = %d, want 0", got)
	}
	b.AssertNoProblems()
}

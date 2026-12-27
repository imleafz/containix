package e2e

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"

	"github.com/imleafz/containix/internal/audit"
	"github.com/imleafz/containix/internal/authzadmin"
	"github.com/imleafz/containix/internal/authzengine"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/server"
	"github.com/imleafz/containix/internal/settings"
	"github.com/imleafz/containix/internal/testutil/testdb"
	"github.com/imleafz/containix/internal/testutil/testkeys"
	"github.com/imleafz/containix/internal/ui/page"
)

type adminUsersBrowserFixture struct {
	Fixture              *Fixture
	Identity             *identity.Service
	AuthzAdmin           *authzadmin.Service
	AdminID              string
	AdminSession         string
	AdminCSRF            string
	ViewerSession        string
	ViewerCSRF           string
	PlatformAdminRoleID  string
	PlatformViewerRoleID string
}

func newAdminUsersBrowserFixture(t *testing.T) adminUsersBrowserFixture {
	t.Helper()
	requireE2E(t)
	requireUIAssets(t)
	st := testdb.SQLite(t).Open(t)
	suite := testkeys.Suite(t)
	settingsSvc, err := settings.NewService(st)
	if err != nil {
		t.Fatal(err)
	}
	writer, err := audit.NewWriter(st, audit.WriterOptions{ReplicaID: "replica-admin-users-e2e"})
	if err != nil {
		t.Fatal(err)
	}
	sink := &audit.Sink{Writer: writer}
	idSvc, err := identity.New(st, suite,
		identity.WithSecuritySettingsProvider(settingsSvc),
		identity.WithBuiltinTOTPVerifier(),
		identity.WithAuditWriter(writer),
		identity.WithAuditSink(&identity.IdentityEventSink{Writer: writer}),
	)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := authzengine.NewEngine(st, authzengine.WithAuditSink(sink))
	if err != nil {
		t.Fatal(err)
	}
	authzSvc, err := authzadmin.New(st, engine,
		authzadmin.WithAuditWriter(writer), authzadmin.WithTeamAPIKeyRevoker(idSvc))
	if err != nil {
		t.Fatal(err)
	}
	yes := true
	if _, appErr := settingsSvc.Update(context.Background(), settings.UpdateInput{
		ExpectedVersion: 1,
		Patch:           settings.Patch{RegistrationEnabled: &yes},
	}); appErr != nil {
		view, getErr := settingsSvc.Get(context.Background())
		if getErr != nil {
			t.Fatal(getErr)
		}
		if _, appErr := settingsSvc.Update(context.Background(), settings.UpdateInput{
			ExpectedVersion: view.Version,
			Patch:           settings.Patch{RegistrationEnabled: &yes},
		}); appErr != nil {
			t.Fatal(appErr)
		}
	}
	f := NewAppFixture(t, WithRealAssets(), WithServerOptions(
		server.WithDB(st),
		server.WithSettingsService(settingsSvc),
		server.WithIdentity(idSvc),
		server.WithAuthorizer(engine),
		server.WithAuthzAdminService(authzSvc),
		server.WithAuditSink(sink),
	))
	adminReg, appErr := idSvc.Register(context.Background(), identity.RegisterInput{
		Email: "admin@example.com", Password: "correct horse battery staple", DisplayName: "Admin",
	})
	if appErr != nil || !adminReg.FirstUser {
		t.Fatalf("bootstrap admin: %v first=%v", appErr, adminReg.FirstUser)
	}
	viewerReg, appErr := idSvc.Register(context.Background(), identity.RegisterInput{
		Email: "viewer@example.com", Password: "correct horse battery staple", DisplayName: "Viewer",
	})
	if appErr != nil || viewerReg.FirstUser {
		t.Fatalf("register viewer: %v", appErr)
	}
	roles, appErr := authzSvc.ListRoles(context.Background(), httpx.Principal{
		Method: httpx.AuthMethodSession, ActorType: "user", ActorID: adminReg.User.ID,
	}, nil, 200, 0)
	if appErr != nil {
		t.Fatalf("list roles: %v", appErr)
	}
	var adminRoleID, viewerRoleID string
	for _, role := range roles.Items {
		if role.TeamID != nil {
			continue
		}
		switch role.TemplateKey {
		case "platform_admin":
			adminRoleID = role.ID
		case "platform_viewer":
			viewerRoleID = role.ID
		}
	}
	if adminRoleID == "" || viewerRoleID == "" {
		t.Fatalf("missing builtin platform roles: admin=%q viewer=%q", adminRoleID, viewerRoleID)
	}
	customViewer, appErr := authzSvc.CreateRole(context.Background(), httpx.Principal{
		Method: httpx.AuthMethodSession, ActorType: "user", ActorID: adminReg.User.ID,
	}, authzadmin.CreateRoleInput{
		Name: "User Read Only", Description: "read-only user management",
		Permissions: []string{"user:list", "user:read"},
	})
	if appErr != nil {
		t.Fatalf("create custom user viewer role: %v", appErr)
	}
	if _, appErr := idSvc.AssignUserRole(context.Background(), adminReg.User.ID, viewerReg.User.ID, customViewer.ID); appErr != nil {
		t.Fatalf("assign custom user viewer role: %v", appErr)
	}
	viewerRoleID = customViewer.ID
	adminLogin, appErr := idSvc.Login(context.Background(), "admin@example.com", "correct horse battery staple")
	if appErr != nil || adminLogin.Session == nil {
		t.Fatalf("admin login: %v", appErr)
	}
	viewerLogin, appErr := idSvc.Login(context.Background(), "viewer@example.com", "correct horse battery staple")
	if appErr != nil || viewerLogin.Session == nil {
		t.Fatalf("viewer login: %v", appErr)
	}
	return adminUsersBrowserFixture{
		Fixture: f, Identity: idSvc, AuthzAdmin: authzSvc,
		AdminID:      adminReg.User.ID,
		AdminSession: adminLogin.Session.Token, AdminCSRF: identity.SessionCSRFToken(adminLogin.Session.Token),
		ViewerSession: viewerLogin.Session.Token, ViewerCSRF: identity.SessionCSRFToken(viewerLogin.Session.Token),
		PlatformAdminRoleID: adminRoleID, PlatformViewerRoleID: viewerRoleID,
	}
}

func (e adminUsersBrowserFixture) setCookies(b *Browser, session, csrf string) {
	b.Do(chromedp.Func(func(ctx context.Context, t *chromedp.Target) error {
		params := []*network.CookieParam{
			{Name: identity.SessionCookieName, Value: session, URL: e.Fixture.URL, Path: "/", Secure: true, HTTPOnly: true, SameSite: network.CookieSameSiteLax},
			{Name: identity.CSRFCookieName, Value: csrf, URL: e.Fixture.URL, Path: "/", Secure: true, SameSite: network.CookieSameSiteLax},
			{Name: "__Host-containix_locale", Value: "en", URL: e.Fixture.URL, Path: "/", Secure: true, HTTPOnly: true, SameSite: network.CookieSameSiteLax},
		}
		_, err := cdp.Call(ctx, t, network.SetCookies, network.SetCookiesParams{Cookies: params})
		return err
	}))
}

func (e adminUsersBrowserFixture) loginAdmin(b *Browser) {
	e.setCookies(b, e.AdminSession, e.AdminCSRF)
}
func (e adminUsersBrowserFixture) loginViewer(b *Browser) {
	e.setCookies(b, e.ViewerSession, e.ViewerCSRF)
}

// TestAdminUsersBrowserFlow 用真实 Chrome 覆盖管理后台用户列表筛选/分页、创建与 422/409、
// 详情 ETag 412/刷新、编辑、启停、重置密码、角色分配/最后管理员 409、TOTP 解绑与删除确认，
// 并断言严格 CSP 零违规、零控制台错误与无内联样式。
func TestAdminUsersBrowserFlow(t *testing.T) {
	env := newAdminUsersBrowserFixture(t)
	b := NewBrowser(t)
	env.loginAdmin(b)

	b.Navigate(env.Fixture.URL + page.AdminUsersListPath)
	b.WaitVisible("#admin-users-panel")
	b.WaitPredicate(`document.documentElement.dataset.uiReady === 'true'`)
	if !strings.Contains(b.EvalString(`document.body.getAttribute('hx-headers:inherited') || ''`), "X-CSRF-Token") ||
		b.EvalBool(`Array.from(document.querySelectorAll('[style]')).length > 0`) ||
		b.EvalInt(`document.querySelectorAll('nav[aria-label="Main navigation"] [aria-current="page"]').length`) != 1 {
		t.Fatal("initial admin users page CSP/CSRF/nav state wrong")
	}
	if !b.EvalBool(`document.querySelector('#admin-users-create-dialog') !== null`) ||
		!b.EvalBool(`document.querySelector('script[nonce]') !== null`) {
		t.Fatal("create dialog or nonce script missing")
	}
	if !b.EvalBool(`(() => { window.__adminToasts = 0; document.addEventListener('containix-toast', () => { window.__adminToasts += 1; }); return true; })()`) {
		t.Fatal("failed to install toast listener")
	}

	// 1) 创建用户 422：字段错误汇总聚焦，不触发 HX-Trigger Toast，密码不回显。
	b.Click(`[data-dialog-open="admin-users-create-dialog"]`)
	b.WaitPredicate(`document.querySelector('#admin-users-create-dialog')?.open === true`)
	b.SetValue("#admin-users-create-form-email", "alice@example.com")
	b.SetValue("#admin-users-create-form-display_name", strings.Repeat("A", 101))
	b.SetValue("#admin-users-create-form-password", "short")
	b.Click(`#admin-users-create-form button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#admin-users-create-form-errors')?.textContent.includes('Please correct the following errors') === true`)
	if b.EvalString(`document.activeElement?.id || ''`) != "admin-users-create-form-errors" ||
		b.EvalString(`document.querySelector('#admin-users-create-form-password')?.getAttribute('aria-invalid') || ''`) != "true" ||
		b.EvalString(`document.querySelector('#admin-users-create-form-display_name')?.getAttribute('aria-invalid') || ''`) != "true" ||
		b.EvalString(`document.querySelector('#admin-users-create-form-password')?.value || ''`) != "short" ||
		b.EvalInt(`window.__adminToasts || 0`) != 0 {
		t.Fatal("create 422 ARIA/focus/input preservation/toast state wrong")
	}

	// 2) 重复邮箱 409：本地化错误提示，无 Toast。
	b.SetValue("#admin-users-create-form-email", "ADMIN@EXAMPLE.COM")
	b.SetValue("#admin-users-create-form-display_name", "Dup")
	b.SetValue("#admin-users-create-form-password", "correct horse battery staple")
	b.Click(`#admin-users-create-form button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#admin-users-create-form')?.textContent.includes('conflicts with the current state') === true`)
	if b.EvalInt(`window.__adminToasts || 0`) != 0 {
		t.Fatal("409 must not emit HX-Trigger toast")
	}

	// 3) 创建成功：2xx HX-Redirect 整页重载并展示新用户。
	b.SetValue("#admin-users-create-form-email", "alice@example.com")
	b.SetValue("#admin-users-create-form-display_name", "Alice")
	b.SetValue("#admin-users-create-form-password", "correct horse battery staple")
	b.Click(`#admin-users-create-form button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#admin-users-notice')?.textContent.includes('User created.') === true`)
	if !b.EvalBool(`document.body.textContent.includes('alice@example.com')`) {
		t.Fatal("created user missing from list")
	}

	// 4) 列表筛选（htmx 片段）与分页/空态。
	b.SetValue("#admin-users-filter-q", "alice")
	b.Click(`#admin-users-filter button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#admin-users-panel')?.textContent.includes('alice@example.com') === true && !document.querySelector('#admin-users-panel')?.textContent.includes('admin@example.com')`)
	b.SetValue("#admin-users-filter-q", "nobody")
	b.Click(`#admin-users-filter button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#admin-users-panel')?.textContent.includes('No users found') === true`)
	b.Click(`#admin-users-filter a[href="/admin/users"]`)
	b.WaitPredicate(`document.querySelector('#admin-users-panel')?.textContent.includes('alice@example.com') === true`)

	// 进入 Alice 详情页。
	aliceDetail, appErr := env.Identity.GetUser(context.Background(), env.AdminID, "")
	_ = aliceDetail
	_ = appErr
	b.Click(`a[href^="/admin/users/"][href$="#admin-users-password-form"]`)
	b.WaitVisible("#admin-users-detail")
	detailPath := b.EvalString(`location.pathname`)
	if !strings.HasPrefix(detailPath, "/admin/users/") {
		t.Fatalf("unexpected detail path %q", detailPath)
	}
	targetID := strings.TrimPrefix(detailPath, "/admin/users/")
	if b.EvalBool(`document.body.textContent.includes('password_hash')`) ||
		b.EvalBool(`document.body.textContent.includes('secret_encrypted')`) ||
		b.EvalString(`document.querySelector('#admin-users-edit-form input[name=_etag]')?.value || ''`) == "" {
		t.Fatal("detail leaks secret or lacks ETag")
	}
	originalETag := b.EvalString(`document.querySelector('#admin-users-edit-form input[name=_etag]').value`)

	// 5) 编辑 422 → 412 ETag 冲突（外部更新）→ 显式刷新 → 成功保存。
	b.SetValue("#admin-users-edit-form-display_name", strings.Repeat("B", 101))
	b.Click(`#admin-users-edit-form button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#admin-users-edit-form-errors')?.textContent.includes('Please correct the following errors') === true`)
	if b.EvalString(`document.activeElement?.id || ''`) != "admin-users-edit-form-errors" {
		t.Fatal("edit 422 did not focus error summary")
	}
	b.SetValue("#admin-users-edit-form-display_name", "Alice Local")

	_extName := "Alice External"
	if _, appErr := env.Identity.UpdateUser(context.Background(), env.AdminID, targetID, identity.UpdateUserInput{
		DisplayName: &_extName,
	}); appErr != nil {
		t.Fatalf("external edit: %v", appErr)
	}
	b.Click(`#admin-users-edit-form button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#admin-users-conflict')?.dataset.currentEtag !== undefined`)
	if b.EvalString(`document.querySelector('#admin-users-edit-form-display_name')?.value || ''`) != "Alice Local" ||
		b.EvalInt(`window.__adminToasts || 0`) != 0 {
		t.Fatal("412 conflict lost user input or emitted toast")
	}
	b.Click(`#admin-users-conflict a`)
	b.WaitPredicate(`document.querySelector('#admin-users-edit-form input[name=_etag]')?.value !== ` + quoteJS(originalETag))
	b.SetValue("#admin-users-edit-form-display_name", "Alice Saved")
	b.Click(`#admin-users-edit-form button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#toast-region')?.textContent.includes('User updated.') === true`)

	// 6) 停用（确认对话框）→ 启用。
	b.Click(`[data-dialog-open="admin-users-disable-dialog"]`)
	b.WaitPredicate(`document.querySelector('#admin-users-disable-dialog')?.open === true`)
	b.Click(`#admin-users-disable-dialog-form button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#admin-users-status-title') !== null && document.querySelector('#admin-users-enable-form') !== null`)
	b.Click(`#admin-users-enable-form button[type=submit]`)
	b.WaitPredicate(`document.querySelector('[data-dialog-open="admin-users-disable-dialog"]') !== null`)

	// 7) 角色分配与移除；最后活跃平台管理员角色移除返回 409。
	b.SetValue("#admin-users-role-assign-form-role_id", env.PlatformViewerRoleID)
	b.Click(`#admin-users-role-assign-form button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#admin-user-role-` + env.PlatformViewerRoleID + `') !== null`)
	b.Click(`#admin-user-role-` + env.PlatformViewerRoleID + ` button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#admin-user-role-` + env.PlatformViewerRoleID + `') === null`)

	b.Navigate(env.Fixture.URL + page.AdminUsersListPath + "/" + env.AdminID)
	b.WaitVisible("#admin-users-detail")
	b.Click(`#admin-user-role-` + env.PlatformAdminRoleID + ` button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#admin-users-detail')?.textContent.includes('last active platform administrator') === true`)
	if strings.Contains(b.Text("#toast-region"), "Platform role") {
		t.Fatal("409 last_platform_admin must not emit toast")
	}

	// 8) 重置密码（确认不一致 422 → 成功），口令不回显。
	b.Navigate(env.Fixture.URL + detailPath)
	b.WaitVisible("#admin-users-password-form")
	b.SetValue("#admin-users-password-form-new_password", "a-new-correct-horse-battery")
	b.SetValue("#admin-users-password-form-new_password_confirm", "different-long-password")
	b.Click(`#admin-users-password-form button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#admin-users-password-form-errors')?.textContent.includes('Please correct the following errors') === true`)
	b.SetValue("#admin-users-password-form-new_password_confirm", "a-new-correct-horse-battery")
	b.Click(`#admin-users-password-form button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#admin-users-notice')?.textContent.includes('Password reset') === true`)
	if b.EvalBool(`document.body.textContent.includes('a-new-correct-horse-battery')`) {
		t.Fatal("password echoed in page")
	}

	// 9) TOTP 管理员解绑（确认对话框）。
	b.Click(`[data-dialog-open="admin-users-totp-dialog"]`)
	b.WaitPredicate(`document.querySelector('#admin-users-totp-dialog')?.open === true`)
	b.Click(`#admin-users-totp-dialog-form button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#admin-users-notice')?.textContent.includes('TOTP unbound') === true`)

	// 10) 删除确认：整页跳转回列表并显示提示。
	b.Click(`[data-dialog-open="admin-users-delete-dialog"]`)
	b.WaitPredicate(`document.querySelector('#admin-users-delete-dialog')?.open === true`)
	b.Click(`#admin-users-delete-dialog-form button[type=submit]`)
	b.WaitPredicate(`location.pathname === '/admin/users' && document.querySelector('#admin-users-notice')?.textContent.includes('User deleted.') === true`)
	if b.EvalBool(`document.body.textContent.includes('alice@example.com')`) {
		t.Fatal("deleted user still visible")
	}

	b.Screenshot("admin-users-flow")
	b.AssertNoProblems()
}

// TestAdminUsersBrowserReadOnlyAndCSP 用真实 Chrome 验证平台只读角色：
// 菜单可见但无创建/编辑/删除控件，直写 403，严格 CSP 零违规。
func TestAdminUsersBrowserReadOnlyAndCSP(t *testing.T) {
	env := newAdminUsersBrowserFixture(t)
	b := NewBrowser(t)
	env.loginViewer(b)

	b.Navigate(env.Fixture.URL + page.AdminUsersListPath)
	b.WaitVisible("#admin-users-panel")
	b.WaitPredicate(`document.documentElement.dataset.uiReady === 'true'`)
	if b.EvalBool(`document.querySelector('[data-dialog-open="admin-users-create-dialog"]') !== null`) ||
		b.EvalBool(`document.querySelector('[data-dialog-open^="admin-users-delete-"]') !== null`) ||
		!b.EvalBool(`document.querySelector('nav[aria-label="Main navigation"] a[href="/admin/users"]') !== null`) {
		t.Fatal("read-only list still exposes write controls or hides menu")
	}
	b.Navigate(env.Fixture.URL + page.AdminUsersListPath + "/" + env.AdminID)
	b.WaitVisible("#admin-users-detail")
	if !b.EvalBool(`document.querySelector('#admin-users-readonly-note') !== null`) ||
		b.EvalBool(`document.querySelector('#admin-users-edit-form') !== null`) ||
		b.EvalBool(`document.querySelector('#admin-users-delete-dialog') !== null`) ||
		b.EvalInt(`document.querySelectorAll('#admin-users-detail input:not([disabled]), #admin-users-detail select:not([disabled]), #admin-users-detail button:not([disabled])').length`) != 0 {
		t.Fatal("read-only detail still exposes enabled write controls")
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost,
		env.Fixture.URL+page.AdminUsersListPath+"/"+env.AdminID+"/disable", strings.NewReader("_source=detail"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: identity.SessionCookieName, Value: env.ViewerSession})
	req.AddCookie(&http.Cookie{Name: identity.CSRFCookieName, Value: env.ViewerCSRF})
	resp, err := env.Fixture.Client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("read-only direct POST = %d, want 403", resp.StatusCode)
	}
	b.AssertNoProblems()
}

func quoteJS(s string) string {
	return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
}

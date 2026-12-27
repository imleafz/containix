package e2e

import (
	"context"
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
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/server"
	"github.com/imleafz/containix/internal/settings"
	"github.com/imleafz/containix/internal/store"
	"github.com/imleafz/containix/internal/testutil/testdb"
	"github.com/imleafz/containix/internal/testutil/testkeys"
	"github.com/imleafz/containix/internal/ui/page"
)

type adminUsersBrowserFixture struct {
	Fixture              *Fixture
	Store                *store.Store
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
		Patch: settings.Patch{
			RegistrationEnabled: &yes,
			Security:            &settings.SecurityPatch{OTPEnabled: &yes},
		},
	}); appErr != nil {
		view, getErr := settingsSvc.Get(context.Background())
		if getErr != nil {
			t.Fatal(getErr)
		}
		if _, appErr := settingsSvc.Update(context.Background(), settings.UpdateInput{
			ExpectedVersion: view.Version,
			Patch: settings.Patch{
				RegistrationEnabled: &yes,
				Security:            &settings.SecurityPatch{OTPEnabled: &yes},
			},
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
		Fixture: f, Store: st, Identity: idSvc, AuthzAdmin: authzSvc,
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

// browserHTMXProbe 在真实浏览器上下文发起同源 htmx 写请求，用于断言错误片段根与目标对齐。
func (b *Browser) browserHTMXProbe(path, body string) (int, string) {
	expr := `(() => {
		window.__probe = null;
		(async () => {
			const token = JSON.parse(document.body.getAttribute('hx-headers:inherited') || '{}')['X-CSRF-Token'] || '';
			const r = await fetch(` + quoteJS(path) + `, {
				method: 'POST', credentials: 'same-origin',
				headers: {'Content-Type': 'application/x-www-form-urlencoded', 'X-CSRF-Token': token, 'HX-Request': 'true', 'HX-Request-Type': 'partial'},
				body: '` + body + `&_csrf=' + encodeURIComponent(token)
			});
			window.__probe = {status: r.status, body: await r.text()};
		})();
		return true;
	})()`
	b.EvalBool(expr)
	b.WaitPredicate(`window.__probe !== null`)
	return b.EvalInt(`window.__probe.status`), b.EvalString(`window.__probe.body || ''`)
}

// TestAdminUsersBrowserFlow 用真实 Chrome 覆盖管理后台用户列表筛选/分页、创建与 422/409、
// 详情 ETag 412/428 冲突与唯一 detail 根、编辑、启停（含列表行启用成功/失败）、
// 重置密码、角色分配/最后管理员 409、真实 TOTP 启用后解绑与删除确认，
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

	// 4) 列表筛选（htmx 片段）与分页（真实点击 Next）。
	b.SetValue("#admin-users-filter-q", "alice")
	b.Click(`#admin-users-filter button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#admin-users-panel')?.textContent.includes('alice@example.com') === true && !document.querySelector('#admin-users-panel')?.textContent.includes('admin@example.com')`)
	b.SetValue("#admin-users-filter-q", "nobody")
	b.Click(`#admin-users-filter button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#admin-users-panel')?.textContent.includes('No users found') === true`)
	b.Click(`#admin-users-filter a[href="/admin/users"]`)
	b.WaitPredicate(`document.querySelector('#admin-users-panel')?.textContent.includes('alice@example.com') === true`)

	for i := 0; i < 12; i++ {
		_, appErr := env.Identity.CreateUser(context.Background(), env.AdminID, identity.CreateUserInput{
			Email: "page" + string(rune('a'+i)) + "@example.com", Password: "correct horse battery staple", DisplayName: "Page User",
		})
		if appErr != nil {
			t.Fatalf("seed page user: %v", appErr)
		}
	}
	b.Navigate(env.Fixture.URL + page.AdminUsersListPath + "?limit=10&sort=email")
	b.WaitVisible("#admin-users-panel")
	firstPage := b.Text("#admin-users-panel")
	b.Click(`nav.cx-pagination a:last-of-type`)
	b.WaitPredicate(`location.search.includes('offset=10')`)
	if b.Text("#admin-users-panel") == firstPage {
		t.Fatal("pagination Next did not change rows")
	}
	b.Navigate(env.Fixture.URL + page.AdminUsersListPath + "?q=alice")
	b.WaitVisible("#admin-users-panel")

	// 进入 Alice 详情页。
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
	if b.EvalBool(`document.querySelector('[data-dialog-open="admin-users-totp-dialog"]') !== null`) ||
		!b.EvalBool(`document.querySelector('#admin-users-totp-title')?.textContent.includes('TOTP') === true`) {
		t.Fatal("TOTP unbind dialog must be hidden for user without TOTP")
	}

	// 5) 编辑 422 → 412 ETag 冲突 → 428 缺少 ETag → 唯一 detail 根与表单状态正确 → 显式刷新 → 成功。
	b.SetValue("#admin-users-edit-form-display_name", strings.Repeat("B", 101))
	b.Click(`#admin-users-edit-form button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#admin-users-edit-form-errors')?.textContent.includes('Please correct the following errors') === true`)
	if b.EvalString(`document.activeElement?.id || ''`) != "admin-users-edit-form-errors" ||
		b.EvalInt(`document.querySelectorAll('#admin-users-detail').length`) != 1 {
		t.Fatal("edit 422 focus or unique detail root wrong")
	}
	b.SetValue("#admin-users-edit-form-display_name", "Alice Local")

	_extName := "Alice External"
	if _, appErr := env.Identity.UpdateUser(context.Background(), env.AdminID, targetID, identity.UpdateUserInput{
		DisplayName: &_extName,
	}); appErr != nil {
		t.Fatalf("external edit: %v", appErr)
	}
	b.Click(`#admin-users-edit-form button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#admin-users-conflict-inline')?.dataset.currentEtag !== undefined`)
	if b.EvalString(`document.querySelector('#admin-users-edit-form-display_name')?.value || ''`) != "Alice Local" ||
		b.EvalInt(`document.querySelectorAll('#admin-users-detail').length`) != 1 ||
		b.EvalInt(`document.querySelectorAll('#admin-users-edit-title').length`) != 1 ||
		b.EvalInt(`document.querySelectorAll('section[aria-labelledby="admin-users-edit-title"]').length`) != 1 ||
		b.EvalBool(`document.querySelector('#admin-users-edit-form')?.closest('section')?.parentElement?.closest('section') !== null`) ||
		b.EvalInt(`window.__adminToasts || 0`) != 0 {
		t.Fatal("412 conflict lost user input, nested panel/duplicate id or emitted toast")
	}
	// 428：缺少 _etag 前置条件，同样只替换编辑表单片段，detail 根唯一。
	b.EvalBool(`(() => { document.querySelector('#admin-users-edit-form input[name=_etag]')?.remove(); return true; })()`)
	b.Click(`#admin-users-edit-form button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#admin-users-edit-form')?.textContent.includes('out of date') === true`)
	if b.EvalInt(`document.querySelectorAll('#admin-users-detail').length`) != 1 ||
		b.EvalInt(`document.querySelectorAll('#admin-users-edit-title').length`) != 1 ||
		b.EvalInt(`document.querySelectorAll('section[aria-labelledby="admin-users-edit-title"]').length`) != 1 ||
		b.EvalBool(`document.querySelector('#admin-users-edit-form')?.closest('section')?.parentElement?.closest('section') !== null`) {
		t.Fatal("428 conflict nested panel/duplicate id")
	}
	b.Navigate(env.Fixture.URL + detailPath)
	b.WaitVisible("#admin-users-detail")
	_extName2 := "Alice External 2"
	if _, appErr := env.Identity.UpdateUser(context.Background(), env.AdminID, targetID, identity.UpdateUserInput{
		DisplayName: &_extName2,
	}); appErr != nil {
		t.Fatalf("second external edit: %v", appErr)
	}
	b.SetValue("#admin-users-edit-form-display_name", "Alice Local")
	b.Click(`#admin-users-edit-form button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#admin-users-conflict-inline')?.dataset.currentEtag !== undefined`)
	b.Click(`#admin-users-conflict-inline a`)
	b.WaitPredicate(`document.querySelector('#admin-users-conflict-inline') === null && document.querySelector('#admin-users-edit-form-display_name')?.value === 'Alice External 2'`)
	b.SetValue("#admin-users-edit-form-display_name", "Alice Saved")
	b.Click(`#admin-users-edit-form button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#admin-users-notice')?.textContent.includes('User updated.') === true`)

	// 6) 详情页停用 → 启用。
	b.Click(`[data-dialog-open="admin-users-disable-dialog"]`)
	b.WaitPredicate(`document.querySelector('#admin-users-disable-dialog')?.open === true`)
	b.Click(`#admin-users-disable-dialog-form button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#admin-users-status-title') !== null && document.querySelector('#admin-users-enable-form') !== null`)
	b.Click(`#admin-users-enable-form button[type=submit]`)
	b.WaitPredicate(`document.querySelector('[data-dialog-open="admin-users-disable-dialog"]') !== null`)
	if b.EvalInt(`document.querySelectorAll('#admin-users-detail').length`) != 1 {
		t.Fatal("enable/disable nested duplicate #admin-users-detail")
	}

	// 6b) 列表行启用成功与失败：_source=list、行变 Active、按钮消失、无嵌套 detail。
	if _, appErr := env.Identity.DisableUser(context.Background(), env.AdminID, targetID); appErr != nil {
		t.Fatal(appErr)
	}
	b.Navigate(env.Fixture.URL + page.AdminUsersListPath + "?status=disabled&q=alice")
	b.WaitPredicate(`document.querySelector('#admin-users-enable-` + targetID + `-form input[name=_source]')?.value === 'list'`)
	b.Click(`#admin-users-enable-` + targetID + `-form button[type=submit]`)
	b.WaitPredicate(`location.pathname === '/admin/users' && document.querySelector('#admin-users-notice')?.textContent.includes('User enabled.') === true`)
	if b.EvalBool(`document.querySelector('#admin-users-enable-`+targetID+`-form') !== null`) ||
		b.EvalInt(`document.querySelectorAll('#admin-users-detail').length`) != 0 {
		t.Fatal("list row enable did not refresh row or produced nested detail")
	}
	disposable, appErr := env.Identity.CreateUser(context.Background(), env.AdminID, identity.CreateUserInput{
		Email: "stale-enable@example.com", Password: "correct horse battery staple", DisplayName: "Stale Enable",
	})
	if appErr != nil {
		t.Fatal(appErr)
	}
	if _, appErr := env.Identity.DisableUser(context.Background(), env.AdminID, disposable.ID); appErr != nil {
		t.Fatal(appErr)
	}
	b.Navigate(env.Fixture.URL + page.AdminUsersListPath + "?status=disabled&q=stale-enable&notice=created")
	b.WaitPredicate(`document.querySelector('#admin-users-enable-` + disposable.ID + `-form') !== null`)
	if appErr := env.Identity.DeleteUser(context.Background(), env.AdminID, disposable.ID, nil); appErr != nil {
		t.Fatal(appErr)
	}
	b.Click(`#admin-users-enable-` + disposable.ID + `-form button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#admin-users-panel')?.textContent.includes('The user or role was not found.') === true`)
	if b.EvalInt(`document.querySelectorAll('#admin-users-detail').length`) != 0 ||
		b.EvalBool(`document.querySelector('#error-fragment') !== null`) ||
		b.EvalString(`document.querySelector('#admin-users-filter-q')?.value || ''`) != "stale-enable" {
		t.Fatal("list enable error with notice Referer nested #admin-users-detail, generic error or lost filter state")
	}

	// 7) 角色分配与移除；最后活跃平台管理员角色移除返回 409 且 detail 根唯一。
	b.Navigate(env.Fixture.URL + detailPath)
	b.WaitVisible("#admin-users-detail")
	b.SetValue("#admin-users-role-assign-form-role_id", env.PlatformViewerRoleID)
	b.Click(`#admin-users-role-assign-form button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#admin-user-role-` + env.PlatformViewerRoleID + `') !== null`)
	b.Click(`#admin-user-role-` + env.PlatformViewerRoleID + ` button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#admin-user-role-` + env.PlatformViewerRoleID + `') === null`)

	b.Navigate(env.Fixture.URL + page.AdminUsersListPath + "/" + env.AdminID)
	b.WaitVisible("#admin-users-detail")
	b.Click(`#admin-user-role-` + env.PlatformAdminRoleID + ` button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#admin-users-detail')?.textContent.includes('last active platform administrator') === true`)
	if b.EvalInt(`document.querySelectorAll('#admin-users-detail').length`) != 1 ||
		strings.Contains(b.Text("#toast-region"), "Platform role") {
		t.Fatal("409 last_platform_admin nested detail or emitted toast")
	}

	// 7b) disable/TOTP/delete 409 错误片段目标对齐，无嵌套 detail。
	status, disableBody := b.browserHTMXProbe(page.AdminUsersListPath+"/"+env.AdminID+"/disable", "_source=detail")
	if status != http.StatusConflict || !strings.Contains(disableBody, `id="admin-users-disable-dialog-form"`) ||
		strings.Contains(disableBody, `id="admin-users-detail"`) {
		t.Fatalf("disable 409 error target mismatch: status=%d body=%s", status, disableBody)
	}
	status, deleteBody := b.browserHTMXProbe(page.AdminUsersListPath+"/"+env.AdminID+"/delete", "_source=detail")
	if status != http.StatusConflict || !strings.Contains(deleteBody, `id="admin-users-delete-dialog-form"`) ||
		strings.Contains(deleteBody, `id="admin-users-detail"`) {
		t.Fatalf("delete 409 error target mismatch: status=%d body=%s", status, deleteBody)
	}
	status, totpBody := b.browserHTMXProbe(page.AdminUsersListPath+"/019bf3d0-7c8a-7b2e-9a41-000000000999/totp/revoke", "_source=detail")
	if status != http.StatusNotFound ||
		!strings.HasPrefix(totpBody, `<form id="admin-users-totp-dialog-form"`) ||
		strings.Contains(totpBody, `id="error-fragment"`) ||
		strings.Contains(totpBody, `id="admin-users-detail"`) {
		t.Fatalf("TOTP 404 dialog fragment = %d body=%s", status, totpBody)
	}
	// 非 htmx 删除/停用不存在用户 → 404（不回归 500）。
	for _, action := range []string{"disable", "delete"} {
		probe, err := http.NewRequestWithContext(context.Background(), http.MethodPost,
			env.Fixture.URL+page.AdminUsersListPath+"/019bf3d0-7c8a-7b2e-9a41-000000000999/"+action,
			strings.NewReader("_source=detail&_csrf="+url.QueryEscape(env.AdminCSRF)))
		if err != nil {
			t.Fatal(err)
		}
		probe.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		probe.AddCookie(&http.Cookie{Name: identity.SessionCookieName, Value: env.AdminSession})
		probe.AddCookie(&http.Cookie{Name: identity.CSRFCookieName, Value: env.AdminCSRF})
		resp, err := (&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(probe)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("non-htmx %s missing user = %d, want 404", action, resp.StatusCode)
		}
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

	// 9) 真实 TOTP 解绑：先由 Alice 服务端启用 TOTP，记录旧会话，再经浏览器确认对话框解绑。
	aliceLogin, appErr := env.Identity.Login(context.Background(), "alice@example.com", "a-new-correct-horse-battery")
	if appErr != nil || aliceLogin.Session == nil {
		t.Fatalf("alice login: %v", appErr)
	}
	setup, appErr := env.Identity.SetupTOTP(context.Background(), targetID)
	if appErr != nil {
		t.Fatalf("alice SetupTOTP: %v", appErr)
	}
	code, err := identity.GenerateTOTPCode(setup.Secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, appErr := env.Identity.EnableTOTP(context.Background(), targetID, aliceLogin.Session.ID, code); appErr != nil {
		t.Fatalf("alice EnableTOTP: %v", appErr)
	}
	b.Navigate(env.Fixture.URL + detailPath)
	b.WaitPredicate(`document.querySelector('[data-dialog-open="admin-users-totp-dialog"]') !== null`)
	b.Click(`[data-dialog-open="admin-users-totp-dialog"]`)
	b.WaitPredicate(`document.querySelector('#admin-users-totp-dialog')?.open === true`)
	b.Click(`#admin-users-totp-dialog-form button[type=submit]`)
	b.WaitPredicate(`document.querySelector('#admin-users-notice')?.textContent.includes('TOTP unbound') === true`)
	if status, appErr := env.Identity.TOTPStatus(context.Background(), targetID); appErr != nil || status.Enabled {
		t.Fatalf("TOTP still enabled after admin unbind: %+v err=%v", status, appErr)
	}
	aliceProbe, err := http.NewRequestWithContext(context.Background(), http.MethodGet, env.Fixture.URL+"/profile", nil)
	if err != nil {
		t.Fatal(err)
	}
	aliceProbe.AddCookie(&http.Cookie{Name: identity.SessionCookieName, Value: aliceLogin.Session.Token})
	aliceProbe.AddCookie(&http.Cookie{Name: identity.CSRFCookieName, Value: identity.SessionCSRFToken(aliceLogin.Session.Token)})
	aliceResp, err := (&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(aliceProbe)
	if err != nil {
		t.Fatal(err)
	}
	_ = aliceResp.Body.Close()
	if aliceResp.StatusCode != http.StatusSeeOther && aliceResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("alice old session alive after TOTP unbind: %d", aliceResp.StatusCode)
	}
	auditRows, err := env.Store.Query(context.Background(),
		"SELECT action FROM audit_logs WHERE action = 'auth.totp.admin_reset' AND resource_id = ?", targetID)
	if err != nil {
		t.Fatal(err)
	}
	hasAdminReset := false
	for auditRows.Next() {
		var action string
		if err := auditRows.Scan(&action); err != nil {
			_ = auditRows.Close()
			t.Fatal(err)
		}
		if action == "auth.totp.admin_reset" {
			hasAdminReset = true
		}
	}
	_ = auditRows.Close()
	if !hasAdminReset {
		t.Fatal("missing auth.totp.admin_reset audit after browser TOTP unbind")
	}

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

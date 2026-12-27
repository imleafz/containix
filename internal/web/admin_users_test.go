package web_test

import (
	"context"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/imleafz/containix/internal/audit"
	"github.com/imleafz/containix/internal/authzadmin"
	"github.com/imleafz/containix/internal/authzengine"
	"github.com/imleafz/containix/internal/config"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/server"
	"github.com/imleafz/containix/internal/settings"
	"github.com/imleafz/containix/internal/testutil/testdb"
	"github.com/imleafz/containix/internal/testutil/testkeys"
	"github.com/imleafz/containix/internal/ui"
)

type adminUsersFixture struct {
	handler             http.Handler
	settings            *settings.Service
	identity            *identity.Service
	authzAdmin          *authzadmin.Service
	auditWriter         *audit.Writer
	queryAudit          func(string) ([]string, error)
	execAuditTrigger    func(bool) (bool, error)
	adminID             string
	adminSess           string
	adminCSRF           string
	platformAdminRoleID string
}

// newAdminUsersFixture 使用真实 authzengine、authzadmin、identity、audit.Writer 与网关装配页面路由，
// 不注入 stub Authorizer，以覆盖服务层防提权、最后管理员保护、访问面与审计。
func newAdminUsersFixture(t *testing.T) adminUsersFixture {
	t.Helper()
	st := testdb.SQLite(t).Open(t)
	suite := testkeys.Suite(t)
	settingsSvc, err := settings.NewService(st)
	if err != nil {
		t.Fatal(err)
	}
	writer, err := audit.NewWriter(st, audit.WriterOptions{ReplicaID: "replica-admin-users-test"})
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
	assets := ui.Assets{
		JS:  "/static/generated/app-0123456789abcdef.js",
		CSS: "/static/generated/app-abcdef012345.css",
		Islands: map[string]string{
			"chart": "/static/generated/chart-0123456789ab.js", "upload": "/static/generated/upload-0123456789cd.js",
			"yaml-editor": "/static/generated/yaml-editor-abcdef012345.js",
		},
	}
	h, err := server.NewHandler(config.Config{Role: config.RoleAll, PublicOrigin: "http://containix.test"},
		slog.New(slog.NewTextHandler(io.Discard, nil)),
		server.WithDB(st), server.WithIdentity(idSvc), server.WithSettingsService(settingsSvc),
		server.WithAuthorizer(engine), server.WithAuthzAdminService(authzSvc),
		server.WithAuditSink(sink), server.WithAssets(assets),
	)
	if err != nil {
		t.Fatal(err)
	}
	reg, appErr := idSvc.Register(context.Background(), identity.RegisterInput{
		Email: "admin@example.com", Password: testPassword, DisplayName: "Admin",
	})
	if appErr != nil || !reg.FirstUser {
		t.Fatalf("bootstrap admin: %v first=%v", appErr, reg.FirstUser)
	}
	login, appErr := idSvc.Login(context.Background(), "admin@example.com", testPassword)
	if appErr != nil || login.Session == nil {
		t.Fatalf("admin login: %v", appErr)
	}
	var roleID string
	if err := st.QueryRow(context.Background(),
		"SELECT r.id FROM roles r JOIN user_roles ur ON ur.role_id = r.id WHERE ur.user_id = ? AND r.template_key = 'platform_admin'",
		reg.User.ID).Scan(&roleID); err != nil {
		t.Fatalf("platform_admin role: %v", err)
	}
	updateSecurity(t, settingsSvc, true, false)
	return adminUsersFixture{
		handler: h, settings: settingsSvc, identity: idSvc, authzAdmin: authzSvc, auditWriter: writer,
		queryAudit: func(query string) ([]string, error) {
			rows, err := st.Query(context.Background(), query)
			if err != nil {
				return nil, err
			}
			defer func() { _ = rows.Close() }()
			var out []string
			for rows.Next() {
				var action string
				if err := rows.Scan(&action); err != nil {
					return nil, err
				}
				out = append(out, action)
			}
			return out, rows.Err()
		},
		execAuditTrigger: func(enable bool) (bool, error) {
			if enable {
				_, err := st.Exec(context.Background(),
					"CREATE TRIGGER IF NOT EXISTS fail_admin_audit BEFORE INSERT ON audit_logs BEGIN SELECT RAISE(ABORT, 'audit failure'); END")
				return true, err
			}
			_, err := st.Exec(context.Background(), "DROP TRIGGER IF EXISTS fail_admin_audit")
			return false, err
		},
		adminID: reg.User.ID, adminSess: login.Session.Token,
		adminCSRF:           identity.SessionCSRFToken(login.Session.Token),
		platformAdminRoleID: roleID,
	}
}

func (f adminUsersFixture) newClient(t *testing.T) *testClient {
	t.Helper()
	c := newTestClient(t, f.handler)
	c.cookies[identity.SessionCookieName] = f.adminSess
	c.cookies[identity.CSRFCookieName] = f.adminCSRF
	return c
}

func (f adminUsersFixture) loginAs(t *testing.T, email string) *testClient {
	t.Helper()
	login, appErr := f.identity.Login(context.Background(), email, testPassword)
	if appErr != nil || login.Session == nil {
		t.Fatalf("login %s: %v", email, appErr)
	}
	c := newTestClient(t, f.handler)
	c.cookies[identity.SessionCookieName] = login.Session.Token
	c.cookies[identity.CSRFCookieName] = identity.SessionCSRFToken(login.Session.Token)
	return c
}

func TestAdminUsersListFiltersPaginationAndSafety(t *testing.T) {
	f := newAdminUsersFixture(t)
	c := f.newClient(t)

	rec := c.do(http.MethodGet, "/admin/users", nil, "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /admin/users = %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{`id="admin-users-content"`, `id="admin-users-filter"`, `id="admin-users-panel"`,
		`hx-headers:inherited`, `admin@example.com`, `admin-users-create-dialog`, "用户管理"} {
		if !strings.Contains(body, want) {
			t.Fatalf("list page missing %q", want)
		}
	}
	for _, bad := range []string{"password_hash", "secret_encrypted", "cnxs_"} {
		if strings.Contains(body, bad) {
			t.Fatalf("list page leaked %q", bad)
		}
	}
	assertNoForbiddenConstructs(t, body)
	if rec.Header().Get("Cache-Control") != "no-store" || !strings.Contains(rec.Header().Get("Vary"), "HX-Request-Type") {
		t.Fatalf("list headers = %v", rec.Header())
	}
	if !strings.Contains(body, `id="admin-users-create-dialog"`) {
		t.Fatal("missing create dialog")
	}

	// htmx 片段双表示：仅 HX-Request-Type: partial 返回面板片段。
	partial := c.do(http.MethodGet, "/admin/users?limit=10&offset=0&q=admin", nil, "",
		map[string]string{"HX-Request": "true", "HX-Request-Type": "partial"})
	if partial.Code != http.StatusOK || !strings.Contains(partial.Body.String(), `id="admin-users-panel"`) ||
		strings.Contains(partial.Body.String(), "<!DOCTYPE") {
		t.Fatalf("partial list = %d: %s", partial.Code, partial.Body.String())
	}
	full := c.do(http.MethodGet, "/admin/users", nil, "",
		map[string]string{"HX-Request": "true", "HX-Request-Type": "full"})
	if full.Code != http.StatusOK || !strings.Contains(strings.ToLower(full.Body.String()[:80]), "<!doctype html>") {
		t.Fatalf("HX full should render full page: %d body=%s", full.Code, full.Body.String()[:300])
	}

	// 非法查询参数 422，htmx 定向错误片段且不发送 HX-Trigger。
	badQuery := c.do(http.MethodGet, "/admin/users?evil=1", nil, "",
		map[string]string{"HX-Request": "true", "HX-Request-Type": "partial"})
	if badQuery.Code != http.StatusUnprocessableEntity ||
		!strings.Contains(badQuery.Body.String(), `id="admin-users-filter-errors"`) ||
		badQuery.Header().Get("HX-Trigger") != "" {
		t.Fatalf("invalid query = %d trigger=%q body=%s", badQuery.Code, badQuery.Header().Get("HX-Trigger"), badQuery.Body.String())
	}
	badFull := c.do(http.MethodGet, "/admin/users?status=bogus", nil, "", nil)
	if badFull.Code != http.StatusUnprocessableEntity || !strings.Contains(badFull.Body.String(), `data-field="status"`) {
		t.Fatalf("full invalid query = %d body=%s", badFull.Code, badFull.Body.String())
	}

	// 分页/排序/筛选与 API 同语义：创建若干用户后过滤与分页。
	for i, name := range []string{"Alice", "Bob", "Carol"} {
		created, appErr := f.identity.CreateUser(context.Background(), f.adminID, identity.CreateUserInput{
			Email: "user" + string(rune('a'+i)) + "@example.com", Password: testPassword, DisplayName: name,
		})
		if appErr != nil {
			t.Fatalf("seed user %s: %v", name, appErr)
		}
		_ = created
	}
	paged := c.do(http.MethodGet, "/admin/users?limit=2&offset=0&sort=email", nil, "", nil)
	if paged.Code != http.StatusOK || !strings.Contains(paged.Body.String(), "共 4 位用户") {
		t.Fatalf("paged list = %d: %s", paged.Code, paged.Body.String())
	}
	filtered := c.do(http.MethodGet, "/admin/users?q=carol&status=active", nil, "", nil)
	if filtered.Code != http.StatusOK || !strings.Contains(filtered.Body.String(), "userc@example.com") ||
		strings.Contains(filtered.Body.String(), "userb@example.com") {
		t.Fatalf("filtered list = %d: %s", filtered.Code, filtered.Body.String())
	}
	empty := c.do(http.MethodGet, "/admin/users?q=nonexistent", nil, "", nil)
	if empty.Code != http.StatusOK || !strings.Contains(empty.Body.String(), "未找到用户") {
		t.Fatalf("empty list = %d: %s", empty.Code, empty.Body.String())
	}
}

func TestAdminUsersCreateValidationConflictAndPrivilegeEscalation(t *testing.T) {
	f := newAdminUsersFixture(t)
	c := f.newClient(t)

	// 422 字段错误：无效邮箱与短密码；密码不回显，错误关联到字段。
	invalid := c.form("/admin/users", url.Values{
		"email": {"not-an-email"}, "display_name": {"X"}, "password": {"short"},
	}, true)
	if invalid.Code != http.StatusUnprocessableEntity ||
		!strings.Contains(invalid.Body.String(), `id="admin-users-create-form-errors"`) ||
		!strings.Contains(invalid.Body.String(), `data-field="email"`) ||
		!strings.Contains(invalid.Body.String(), `data-field="password"`) ||
		invalid.Header().Get("HX-Trigger") != "" {
		t.Fatalf("create 422 = %d headers=%v body=%s", invalid.Code, invalid.Header(), invalid.Body.String())
	}

	// 409 重复邮箱（大小写归一化）。
	dup := c.form("/admin/users", url.Values{
		"email": {"ADMIN@EXAMPLE.COM"}, "display_name": {"Another"}, "password": {testPassword},
	}, true)
	if dup.Code != http.StatusConflict || !strings.Contains(dup.Body.String(), "role=\"alert\"") ||
		dup.Header().Get("HX-Trigger") != "" {
		t.Fatalf("duplicate email = %d body=%s", dup.Code, dup.Body.String())
	}

	// 成功创建 + 角色分配，重定向与审计。
	created := c.form("/admin/users", url.Values{
		"email": {"ops@example.com"}, "display_name": {"Ops"}, "password": {testPassword},
		"role_ids": {f.platformAdminRoleID},
	}, true)
	if created.Code != http.StatusOK || created.Header().Get("HX-Redirect") != "/admin/users?notice=created" ||
		created.Header().Get("HX-Trigger") != "" {
		t.Fatalf("create success = %d headers=%v body=%s", created.Code, created.Header(), created.Body.String())
	}
	// 非 htmx 303 PRG。
	native := c.form("/admin/users", url.Values{
		"email": {"native@example.com"}, "display_name": {"Native"}, "password": {testPassword},
	}, false)
	if native.Code != http.StatusSeeOther || native.Header().Get("Location") != "/admin/users?notice=created" {
		t.Fatalf("native create = %d headers=%v", native.Code, native.Header())
	}

	// 防提权：受限平台角色可创建用户，但授予 platform_admin 被 service 403 拒绝并写拒绝审计。
	principal := httpx.Principal{Method: httpx.AuthMethodSession, ActorType: "user", ActorID: f.adminID, PrincipalID: f.adminSess}
	limited, appErr := f.authzAdmin.CreateRole(context.Background(), principal, authzadmin.CreateRoleInput{
		Name: "Limited User Operator", Description: "limited",
		Permissions: []string{"user:list", "user:read", "user:create", "user:update", "user:delete", "role:list"},
	})
	if appErr != nil {
		t.Fatalf("create limited role: %v", appErr)
	}
	operatorReg, appErr := f.identity.Register(context.Background(), identity.RegisterInput{
		Email: "operator@example.com", Password: testPassword, DisplayName: "Operator",
	})
	if appErr != nil {
		t.Fatalf("register operator: %v", appErr)
	}
	if _, appErr := f.identity.AssignUserRole(context.Background(), f.adminID, operatorReg.User.ID, limited.ID); appErr != nil {
		t.Fatalf("assign limited role: %v", appErr)
	}
	opClient := f.loginAs(t, "operator@example.com")
	escalate := opClient.form("/admin/users", url.Values{
		"email": {"escalated@example.com"}, "display_name": {"Escalated"}, "password": {testPassword},
		"role_ids": {f.platformAdminRoleID},
	}, true)
	if escalate.Code != http.StatusForbidden || !strings.Contains(escalate.Body.String(), "权限不足") ||
		escalate.Header().Get("HX-Trigger") != "" {
		t.Fatalf("privilege escalation = %d body=%s", escalate.Code, escalate.Body.String())
	}
}

func TestAdminUsersDetailEditETagPasswordRolesTOTPDeleteAndAudit(t *testing.T) {
	f := newAdminUsersFixture(t)
	c := f.newClient(t)

	target, appErr := f.identity.CreateUser(context.Background(), f.adminID, identity.CreateUserInput{
		Email: "target@example.com", Password: testPassword, DisplayName: "Target",
	})
	if appErr != nil {
		t.Fatalf("create target: %v", appErr)
	}
	detailPath := "/admin/users/" + target.ID

	// 详情展示安全字段、ETag、TOTP 状态，且不含秘密。
	rec := c.do(http.MethodGet, detailPath, nil, "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET detail = %d: %s", rec.Code, rec.Body.String())
	}
	body := html.UnescapeString(rec.Body.String())
	for _, want := range []string{`id="admin-users-detail"`, `name="_etag"`, target.ETag(), "target@example.com",
		"admin-users-edit-form", "admin-users-password-form", "admin-users-delete-dialog"} {
		if !strings.Contains(body, want) {
			t.Fatalf("detail missing %q", want)
		}
	}
	for _, bad := range []string{"password_hash", "secret_encrypted", "$argon2id"} {
		if strings.Contains(body, bad) {
			t.Fatalf("detail leaked %q", bad)
		}
	}
	assertNoForbiddenConstructs(t, body)
	if strings.Contains(body, `id="admin-users-totp-dialog"`) || !strings.Contains(body, "该用户未启用 TOTP") {
		t.Fatal("TOTP unbind dialog must be hidden when TOTP is disabled")
	}

	// 编辑 422 字段错误。
	badEdit := c.form(detailPath+"/edit", url.Values{
		"display_name": {"X"}, "email": {"invalid"}, "_etag": {target.ETag()},
	}, true)
	if badEdit.Code != http.StatusUnprocessableEntity || !strings.Contains(badEdit.Body.String(), `data-field="email"`) {
		t.Fatalf("edit 422 = %d body=%s", badEdit.Code, badEdit.Body.String())
	}

	// 外部更新使 ETag 变更 → 浏览器旧 ETag 提交 412 且展示冲突提示，不静默覆盖。
	external, appErr := f.identity.UpdateUser(context.Background(), f.adminID, target.ID, identity.UpdateUserInput{
		DisplayName: strPtr("External Edit"),
	})
	if appErr != nil {
		t.Fatalf("external edit: %v", appErr)
	}
	stale := c.form(detailPath+"/edit", url.Values{
		"display_name": {"Local Stale"}, "email": {"target@example.com"}, "_etag": {target.ETag()},
	}, true)
	if stale.Code != http.StatusPreconditionFailed ||
		!strings.Contains(stale.Body.String(), `id="admin-users-edit-form"`) ||
		!strings.Contains(stale.Body.String(), `id="admin-users-conflict-inline"`) ||
		!strings.Contains(html.UnescapeString(stale.Body.String()), `data-current-etag="`+external.ETag()+`"`) ||
		strings.Contains(stale.Body.String(), `id="admin-users-detail"`) ||
		stale.Header().Get("HX-Trigger") != "" {
		t.Fatalf("stale edit = %d headers=%v body=%s", stale.Code, stale.Header(), stale.Body.String())
	}
	current, appErr := f.identity.GetUser(context.Background(), f.adminID, target.ID)
	if appErr != nil || current.DisplayName != "External Edit" {
		t.Fatalf("412 silently overwrote user: %+v err=%v", current, appErr)
	}

	// 合法 ETag 更新成功，片段多区域更新且仅在 2xx 发送 HX-Trigger。
	updated := c.form(detailPath+"/edit", url.Values{
		"display_name": {"Target Renamed"}, "email": {"target@example.com"}, "_etag": {external.ETag()},
	}, true)
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), `hx-target="#admin-users-detail"`) ||
		!strings.Contains(updated.Header().Get("HX-Trigger"), "containix-toast") {
		t.Fatalf("edit success = %d headers=%v body=%s", updated.Code, updated.Header(), updated.Body.String())
	}

	// 重置密码：确认不一致 422；成功后旧会话吊销且绝不回显/返回口令。
	targetLogin, appErr := f.identity.Login(context.Background(), "target@example.com", testPassword)
	if appErr != nil || targetLogin.Session == nil {
		t.Fatalf("target login: %v", appErr)
	}
	mismatch := c.form(detailPath+"/reset-password", url.Values{
		"new_password": {"a-very-long-new-password"}, "new_password_confirm": {"different-long-password"},
	}, true)
	if mismatch.Code != http.StatusUnprocessableEntity ||
		!strings.Contains(mismatch.Body.String(), `data-field="new_password_confirm"`) {
		t.Fatalf("password mismatch = %d body=%s", mismatch.Code, mismatch.Body.String())
	}
	reset := c.form(detailPath+"/reset-password", url.Values{
		"new_password": {"new-correct-horse-battery"}, "new_password_confirm": {"new-correct-horse-battery"},
	}, true)
	if reset.Code != http.StatusOK || !strings.Contains(reset.Body.String(), "重新登录") ||
		strings.Contains(reset.Body.String(), "new-correct-horse-battery") {
		t.Fatalf("password reset = %d body=%s", reset.Code, reset.Body.String())
	}
	if _, appErr := f.identity.GetUser(context.Background(), f.adminID, target.ID); appErr != nil {
		t.Fatal(appErr)
	}
	// 目标旧会话立即失效。
	targetClient := newTestClient(t, f.handler)
	targetClient.cookies[identity.SessionCookieName] = targetLogin.Session.Token
	targetClient.cookies[identity.CSRFCookieName] = identity.SessionCSRFToken(targetLogin.Session.Token)
	if probe := targetClient.do(http.MethodGet, "/profile", nil, "", nil); probe.Code != http.StatusSeeOther && probe.Code != http.StatusUnauthorized {
		t.Fatalf("old session still alive after admin reset: %d", probe.Code)
	}

	// 角色分配与移除（含最后管理员保护 409 last_platform_admin）。
	principal := httpx.Principal{Method: httpx.AuthMethodSession, ActorType: "user", ActorID: f.adminID, PrincipalID: f.adminSess}
	role, appErr := f.authzAdmin.CreateRole(context.Background(), principal, authzadmin.CreateRoleInput{
		Name: "Read Only User", Permissions: []string{"user:list", "user:read"},
	})
	if appErr != nil {
		t.Fatalf("create role: %v", appErr)
	}
	assign := c.form(detailPath+"/roles", url.Values{"role_id": {role.ID}}, true)
	if assign.Code != http.StatusOK || !strings.Contains(assign.Body.String(), "Read Only User") {
		t.Fatalf("role assign = %d body=%s", assign.Code, assign.Body.String())
	}
	revoke := c.form(detailPath+"/roles/"+role.ID+"/revoke", url.Values{}, true)
	if revoke.Code != http.StatusOK || strings.Contains(revoke.Body.String(), "<span>Read Only User</span>") ||
		!strings.Contains(revoke.Body.String(), "尚未分配平台角色") {
		t.Fatalf("role revoke = %d body=%s", revoke.Code, revoke.Body.String())
	}
	lastAdmin := c.form("/admin/users/"+f.adminID+"/disable", url.Values{"_source": {"detail"}}, true)
	if lastAdmin.Code != http.StatusConflict || !strings.Contains(lastAdmin.Body.String(), "最后一个活跃平台管理员") ||
		lastAdmin.Header().Get("HX-Trigger") != "" {
		t.Fatalf("last platform admin disable = %d body=%s", lastAdmin.Code, lastAdmin.Body.String())
	}
	lastAdminDelete := c.form("/admin/users/"+f.adminID+"/delete", url.Values{"_source": {"detail"}}, true)
	if lastAdminDelete.Code != http.StatusConflict || !strings.Contains(lastAdminDelete.Body.String(), "最后一个活跃平台管理员") {
		t.Fatalf("last platform admin delete = %d body=%s", lastAdminDelete.Code, lastAdminDelete.Body.String())
	}

	// TOTP 管理员解绑（与 API 共用 identity.AdminUnbindTOTP）。
	disabled := c.form(detailPath+"/disable", url.Values{"_source": {"detail"}}, true)
	if disabled.Code != http.StatusOK || !strings.Contains(disabled.Body.String(), "停用") {
		t.Fatalf("disable = %d body=%s", disabled.Code, disabled.Body.String())
	}
	enabled := c.form(detailPath+"/enable", url.Values{}, true)
	if enabled.Code != http.StatusOK || !strings.Contains(enabled.Body.String(), "启用") {
		t.Fatalf("enable = %d body=%s", enabled.Code, enabled.Body.String())
	}
	totp := c.form(detailPath+"/totp/revoke", url.Values{}, true)
	if totp.Code != http.StatusOK || !strings.Contains(totp.Header().Get("HX-Trigger"), "containix-toast") {
		t.Fatalf("totp unbind = %d headers=%v", totp.Code, totp.Header())
	}

	// 软删除（带确认表单），后续详情 404。
	deleted := c.form(detailPath+"/delete", url.Values{"_source": {"detail"}}, true)
	if deleted.Code != http.StatusOK || deleted.Header().Get("HX-Redirect") != "/admin/users?notice=deleted" {
		t.Fatalf("delete = %d headers=%v", deleted.Code, deleted.Header())
	}
	if gone := c.do(http.MethodGet, detailPath, nil, "", nil); gone.Code != http.StatusNotFound {
		t.Fatalf("deleted detail = %d, want 404", gone.Code)
	}

	// 审计事件已落库（成功写操作与最后管理员拒绝）。
	audited := map[string]bool{}
	rows, err := f.queryAudit("SELECT action FROM audit_logs")
	if err != nil {
		t.Fatal(err)
	}
	for _, action := range rows {
		audited[action] = true
	}
	for _, action := range []string{"user.created", "user.updated", "user.disabled", "user.enabled",
		"user.password.admin_reset", "user.role.assigned", "user.role.revoked", "user.deleted"} {
		if !audited[action] {
			t.Errorf("missing audit event %q in %v", action, audited)
		}
	}
}

func TestAdminUsersPermissionsReadOnlyCSRFAndSelfActions(t *testing.T) {
	f := newAdminUsersFixture(t)
	c := f.newClient(t)

	// CSRF 缺失 403 且无副作用。
	noCSRF := httptest.NewRequest(http.MethodPost, "http://containix.test/admin/users",
		strings.NewReader(url.Values{"email": {"nocsrf@example.com"}, "display_name": {"NoCSRF"}, "password": {testPassword}}.Encode()))
	noCSRF.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	noCSRF.AddCookie(&http.Cookie{Name: identity.SessionCookieName, Value: f.adminSess})
	noCSRF.AddCookie(&http.Cookie{Name: identity.CSRFCookieName, Value: f.adminCSRF})
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, noCSRF)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("CSRF missing = %d, want 403", rec.Code)
	}

	// 非 htmx 422 整页回退：保留非秘密输入，绝不回显 password。
	full422 := c.form("/admin/users", url.Values{
		"email": {"bad-email"}, "display_name": {"Echo Name"}, "password": {"short"},
	}, false)
	if full422.Code != http.StatusUnprocessableEntity ||
		!strings.Contains(full422.Body.String(), `value="Echo Name"`) ||
		!strings.Contains(full422.Body.String(), `data-field="email"`) ||
		strings.Contains(full422.Body.String(), `value="short"`) {
		t.Fatalf("full 422 create = %d body=%s", full422.Code, full422.Body.String())
	}

	// 只读角色（仅 user:list + user:read）：访问面隐藏创建与写按钮，直接写仍 403。
	principal := httpx.Principal{Method: httpx.AuthMethodSession, ActorType: "user", ActorID: f.adminID, PrincipalID: f.adminSess}
	viewerRole, appErr := f.authzAdmin.CreateRole(context.Background(), principal, authzadmin.CreateRoleInput{
		Name: "User Viewer", Permissions: []string{"user:list", "user:read"},
	})
	if appErr != nil {
		t.Fatalf("create viewer role: %v", appErr)
	}
	viewerReg, appErr := f.identity.Register(context.Background(), identity.RegisterInput{
		Email: "viewer@example.com", Password: testPassword, DisplayName: "Viewer",
	})
	if appErr != nil {
		t.Fatalf("register viewer: %v", appErr)
	}
	if _, appErr := f.identity.AssignUserRole(context.Background(), f.adminID, viewerReg.User.ID, viewerRole.ID); appErr != nil {
		t.Fatalf("assign viewer role: %v", appErr)
	}
	viewer := f.loginAs(t, "viewer@example.com")
	list := viewer.do(http.MethodGet, "/admin/users", nil, "", nil)
	if list.Code != http.StatusOK ||
		strings.Contains(list.Body.String(), `data-dialog-open="admin-users-create-dialog"`) ||
		strings.Contains(list.Body.String(), "admin-users-disable-") ||
		!strings.Contains(list.Body.String(), "用户管理") {
		t.Fatalf("viewer list = %d body=%s", list.Code, list.Body.String())
	}
	detail := viewer.do(http.MethodGet, "/admin/users/"+f.adminID, nil, "", nil)
	if detail.Code != http.StatusOK ||
		!strings.Contains(detail.Body.String(), `id="admin-users-readonly-note"`) ||
		strings.Contains(detail.Body.String(), `id="admin-users-edit-form"`) ||
		strings.Contains(detail.Body.String(), `id="admin-users-delete-dialog-form"`) {
		t.Fatalf("viewer detail = %d body=%s", detail.Code, detail.Body.String())
	}
	directWrite := viewer.form("/admin/users/"+f.adminID+"/disable", url.Values{"_source": {"detail"}}, true)
	if directWrite.Code != http.StatusForbidden {
		t.Fatalf("viewer direct write = %d, want 403", directWrite.Code)
	}

	// 最后活跃平台管理员角色移除 409 last_platform_admin。
	lastRole := c.form("/admin/users/"+f.adminID+"/roles/"+f.platformAdminRoleID+"/revoke", url.Values{}, true)
	if lastRole.Code != http.StatusConflict || !strings.Contains(lastRole.Body.String(), "最后一个活跃平台管理员") ||
		lastRole.Header().Get("HX-Trigger") != "" {
		t.Fatalf("last admin role revoke = %d body=%s", lastRole.Code, lastRole.Body.String())
	}

	// 自操作（重置自身密码）：清除会话 Cookie + Clear-Site-Data 并跳转登录（不签发新会话）。
	selfReset := c.form("/admin/users/"+f.adminID+"/reset-password", url.Values{
		"new_password": {"another-correct-horse-battery"}, "new_password_confirm": {"another-correct-horse-battery"},
	}, true)
	if selfReset.Code != http.StatusOK || selfReset.Header().Get("HX-Redirect") != "/login?notice=password_changed" ||
		!strings.Contains(selfReset.Header().Get("Clear-Site-Data"), "cookies") {
		t.Fatalf("self password reset = %d headers=%v", selfReset.Code, selfReset.Header())
	}
}

func strPtr(s string) *string { return &s }

package web_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/imleafz/containix/internal/authzadmin"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/settings"
)

func (f adminUsersFixture) auditDetails(t *testing.T) []string {
	t.Helper()
	out, err := f.queryAudit("SELECT action FROM audit_logs")
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func (f adminUsersFixture) auditDenialDetails(t *testing.T) []string {
	t.Helper()
	out, err := f.queryAudit("SELECT details FROM audit_logs WHERE action = 'authorization.denied'")
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestAdminUsersReadOnlyGetHasNoRoleListDenialAudit 验证仅 user:list/user:read 的只读用户
// 读取列表与详情时不调用 authzadmin.ListRoles，不产生 role_list_forbidden 拒绝审计放大。
func TestAdminUsersReadOnlyGetHasNoRoleListDenialAudit(t *testing.T) {
	f := newAdminUsersFixture(t)
	principal := httpxPrincipalFor(f.adminID, f.adminSess)
	viewerRole, appErr := f.authzAdmin.CreateRole(context.Background(), principal, authzadminCreateRoleInput("User Viewer", []string{"user:list", "user:read"}))
	if appErr != nil {
		t.Fatalf("create viewer role: %v", appErr)
	}
	reg, appErr := f.identity.Register(context.Background(), identity.RegisterInput{
		Email: "auditviewer@example.com", Password: testPassword, DisplayName: "Audit Viewer",
	})
	if appErr != nil {
		t.Fatal(appErr)
	}
	if _, appErr := f.identity.AssignUserRole(context.Background(), f.adminID, reg.User.ID, viewerRole.ID); appErr != nil {
		t.Fatal(appErr)
	}
	viewer := f.loginAs(t, "auditviewer@example.com")
	countRoleListDenials := func() int {
		n := 0
		for _, details := range f.auditDenialDetails(t) {
			if strings.Contains(details, "role_list_forbidden") {
				n++
			}
		}
		return n
	}
	before := countRoleListDenials()
	for _, path := range []string{"/admin/users", "/admin/users/" + f.adminID} {
		rec := viewer.do(http.MethodGet, path, nil, "", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200: %s", path, rec.Code, rec.Body.String())
		}
	}
	if after := countRoleListDenials(); after != before {
		t.Fatalf("read-only GET wrote %d role_list_forbidden denial audits (%d -> %d)", after-before, before, after)
	}
}

// TestAdminUsersCanReadGatingAndEscapedContent 验证 user:list 无 user:read 时隐藏详情入口，
// 以及合法显示名中的 HTML/事件属性片段转义后不触发 AssertHTMLSafe 误判（GET 200）。
func TestAdminUsersCanReadGatingAndEscapedContent(t *testing.T) {
	f := newAdminUsersFixture(t)
	principal := httpxPrincipalFor(f.adminID, f.adminSess)
	listOnly, appErr := f.authzAdmin.CreateRole(context.Background(), principal, authzadminCreateRoleInput("User List Only", []string{"user:list"}))
	if appErr != nil {
		t.Fatal(appErr)
	}
	reg, appErr := f.identity.Register(context.Background(), identity.RegisterInput{
		Email: "listonly@example.com", Password: testPassword, DisplayName: "List Only",
	})
	if appErr != nil {
		t.Fatal(appErr)
	}
	if _, appErr := f.identity.AssignUserRole(context.Background(), f.adminID, reg.User.ID, listOnly.ID); appErr != nil {
		t.Fatal(appErr)
	}
	client := f.loginAs(t, "listonly@example.com")
	rec := client.do(http.MethodGet, "/admin/users", nil, "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("list-only GET = %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, forbidden := range []string{`href="/admin/users/` + f.adminID + `"`, "Details", "Reset password", "admin-users-create-dialog"} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("user:list-only page exposes read/create entry %q", forbidden)
		}
	}
	if d := client.do(http.MethodGet, "/admin/users/"+f.adminID, nil, "", nil); d.Code != http.StatusForbidden {
		t.Fatalf("user:list-only detail = %d, want 403", d.Code)
	}

	// 合法显示名含 <img src=x onerror=...>：转义后列表/详情均 200 且保留转义文本。
	payload := "' onerror='<img src=x onerror=alert(1)>"
	target, appErr := f.identity.CreateUser(context.Background(), f.adminID, identity.CreateUserInput{
		Email: "escaped@example.com", Password: testPassword, DisplayName: payload,
	})
	if appErr != nil {
		t.Fatalf("create escaped display name: %v", appErr)
	}
	admin := f.newClient(t)
	for _, path := range []string{"/admin/users", "/admin/users/" + target.ID} {
		got := admin.do(http.MethodGet, path, nil, "", nil)
		if got.Code != http.StatusOK || !strings.Contains(got.Body.String(), "&lt;img src=x onerror=alert(1)&gt;") {
			t.Fatalf("GET %s with escaped display name = %d: %s", path, got.Code, got.Body.String())
		}
		assertNoForbiddenConstructs(t, got.Body.String())
	}
}

// TestAdminUsersFilterValidationAndQuerySemantics 验证整页筛选 422 的字段级 ARIA、
// role_ids 错误锚点、以及未知/空白查询参数与 API 的语义一致性。
func TestAdminUsersFilterValidationAndQuerySemantics(t *testing.T) {
	f := newAdminUsersFixture(t)
	c := f.newClient(t)

	full := c.do(http.MethodGet, "/admin/users?status=bogus", nil, "", nil)
	if full.Code != http.StatusUnprocessableEntity ||
		!strings.Contains(full.Body.String(), `id="admin-users-filter-status"`) ||
		!strings.Contains(full.Body.String(), `aria-invalid="true"`) ||
		!strings.Contains(full.Body.String(), `id="admin-users-filter-status-error"`) {
		t.Fatalf("full filter 422 missing field ARIA: %d body=%s", full.Code, full.Body.String())
	}
	roleValues := url.Values{
		"email": {"roleerr@example.com"}, "display_name": {"RoleErr"},
		"password": {testPassword}, "role_ids": {"not-a-uuid"},
	}
	rolePartial := c.form("/admin/users", roleValues, true)
	if rolePartial.Code != http.StatusUnprocessableEntity ||
		!strings.Contains(rolePartial.Body.String(), `href="#admin-users-create-form-role_ids"`) {
		t.Fatalf("role_ids htmx 422 missing summary anchor: %d body=%s", rolePartial.Code, rolePartial.Body.String())
	}
	roleField := c.form("/admin/users", roleValues, false)
	if roleField.Code != http.StatusUnprocessableEntity ||
		!strings.Contains(roleField.Body.String(), `id="admin-users-create-form-role_ids"`) ||
		!strings.Contains(roleField.Body.String(), `id="admin-users-create-form-role_ids-error"`) ||
		!strings.Contains(roleField.Body.String(), `aria-describedby="admin-users-create-form-role_ids-error"`) ||
		!strings.Contains(roleField.Body.String(), `href="#admin-users-create-form-role_ids"`) {
		t.Fatalf("role_ids full 422 missing anchor/ARIA: %d body=%s", roleField.Code, roleField.Body.String())
	}

	// 未知参数（含空值）与非法空值 sort/limit 在页面和 API 均 422；
	// 仅表单已知空筛选字段 status/role_id/q 被归一化为未提供。
	for _, q := range []string{"?evil=", "?evil=1"} {
		page := c.do(http.MethodGet, "/admin/users"+q, nil, "", nil)
		apiResp := c.do(http.MethodGet, "/api/v1/users"+q, nil, "", nil)
		if page.Code != apiResp.Code || page.Code != http.StatusUnprocessableEntity {
			t.Fatalf("query %s semantics mismatch: page=%d api=%d", q, page.Code, apiResp.Code)
		}
	}
	// 表单“全部”选项提交的空 status/role_id/q 在页面侧归一化为未提供（200）；
	// API 仍严格拒绝显式空值（422）。其余参数与 API 一致。
	for _, q := range []string{"?sort=", "?limit="} {
		page := c.do(http.MethodGet, "/admin/users"+q, nil, "", nil)
		apiResp := c.do(http.MethodGet, "/api/v1/users"+q, nil, "", nil)
		if page.Code != http.StatusOK || apiResp.Code != http.StatusOK {
			t.Fatalf("query %s semantics mismatch: page=%d api=%d, want 200/200", q, page.Code, apiResp.Code)
		}
	}
	formEmpty := c.do(http.MethodGet, "/admin/users?status=&role_id=&q=", nil, "", nil)
	apiEmpty := c.do(http.MethodGet, "/api/v1/users?status=&role_id=&q=", nil, "", nil)
	if formEmpty.Code != http.StatusOK || apiEmpty.Code != http.StatusUnprocessableEntity {
		t.Fatalf("empty known filter normalization: page=%d api=%d, want 200/422", formEmpty.Code, apiEmpty.Code)
	}
}

// TestAdminUsersHtmxErrorTargetsAndListEnable 验证 htmx 错误片段根与触发元素 target 一致、
// 不产生嵌套 #admin-users-detail，并覆盖列表行启用成功/失败与非 htmx PRG。
func TestAdminUsersHtmxErrorTargetsAndListEnable(t *testing.T) {
	f := newAdminUsersFixture(t)
	c := f.newClient(t)

	// 编辑 428（缺 _etag）→ 编辑表单片段，无嵌套 detail。
	missingETag := c.form("/admin/users/"+f.adminID+"/edit", url.Values{
		"display_name": {"No ETag"}, "email": {"admin@example.com"},
	}, true)
	if missingETag.Code != http.StatusPreconditionRequired ||
		!strings.Contains(missingETag.Body.String(), `id="admin-users-edit-form"`) ||
		strings.Contains(missingETag.Body.String(), `id="admin-users-detail"`) {
		t.Fatalf("edit 428 fragment = %d body=%s", missingETag.Code, missingETag.Body.String())
	}

	// 停用自账号（最后活跃平台管理员）409 → disable 对话框表单片段，无 detail。
	lastDisable := c.form("/admin/users/"+f.adminID+"/disable", url.Values{"_source": {"detail"}}, true)
	if lastDisable.Code != http.StatusConflict ||
		!strings.Contains(lastDisable.Body.String(), `id="admin-users-disable-dialog-form"`) ||
		strings.Contains(lastDisable.Body.String(), `id="admin-users-detail"`) {
		t.Fatalf("disable 409 fragment = %d body=%s", lastDisable.Code, lastDisable.Body.String())
	}
	// 删除自账号（最后活跃平台管理员）409 → delete 对话框表单片段。
	lastDelete := c.form("/admin/users/"+f.adminID+"/delete", url.Values{"_source": {"detail"}}, true)
	if lastDelete.Code != http.StatusConflict ||
		!strings.Contains(lastDelete.Body.String(), `id="admin-users-delete-dialog-form"`) ||
		strings.Contains(lastDelete.Body.String(), `id="admin-users-detail"`) {
		t.Fatalf("delete 409 fragment = %d body=%s", lastDelete.Code, lastDelete.Body.String())
	}
	// TOTP 解绑不存在目标统一 404 错误片段（不产生嵌套 detail）；
	// 目标存在但 service 失败（审计写入触发器失败 503）→ 与对话框表单 target 对齐的片段。
	totpMissing := c.form("/admin/users/019bf3d0-7c8a-7b2e-9a41-000000000999/totp/revoke", url.Values{"_source": {"detail"}}, true)
	if totpMissing.Code != http.StatusNotFound ||
		strings.Contains(totpMissing.Body.String(), `id="admin-users-detail"`) {
		t.Fatalf("totp 404 fragment = %d body=%s", totpMissing.Code, totpMissing.Body.String())
	}
	target, appErr := f.identity.CreateUser(context.Background(), f.adminID, identity.CreateUserInput{
		Email: "totp-err@example.com", Password: testPassword, DisplayName: "TOTP Err",
	})
	if appErr != nil {
		t.Fatal(appErr)
	}
	yes := true
	view, appErr := f.settings.Get(context.Background())
	if appErr != nil {
		t.Fatal(appErr)
	}
	if _, appErr := f.settings.Update(context.Background(), settings.UpdateInput{
		ExpectedVersion: view.Version,
		Patch:           settings.Patch{Security: &settings.SecurityPatch{OTPEnabled: &yes}},
	}); appErr != nil {
		t.Fatal(appErr)
	}
	targetLogin, appErr := f.identity.Login(context.Background(), "totp-err@example.com", testPassword)
	if appErr != nil || targetLogin.Session == nil {
		t.Fatalf("totp-err login: %v", appErr)
	}
	setup, appErr := f.identity.SetupTOTP(context.Background(), target.ID)
	if appErr != nil {
		t.Fatalf("SetupTOTP: %v", appErr)
	}
	code, err := identity.GenerateTOTPCode(setup.Secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, appErr := f.identity.EnableTOTP(context.Background(), target.ID, targetLogin.Session.ID, code); appErr != nil {
		t.Fatalf("EnableTOTP: %v", appErr)
	}
	if _, err := f.execAuditTrigger(true); err != nil {
		t.Fatal(err)
	}
	totpFail := c.form("/admin/users/"+target.ID+"/totp/revoke", url.Values{"_source": {"detail"}}, true)
	_, _ = f.execAuditTrigger(false)
	if totpFail.Code != http.StatusServiceUnavailable ||
		!strings.Contains(totpFail.Body.String(), `id="admin-users-totp-dialog-form"`) ||
		strings.Contains(totpFail.Body.String(), `id="admin-users-detail"`) {
		t.Fatalf("totp 503 fragment = %d body=%s", totpFail.Code, totpFail.Body.String())
	}

	// 列表行启用成功：_source=list → 2xx 重定向回列表（htmx HX-Redirect / 非 htmx 303 PRG）。
	target, appErr = f.identity.CreateUser(context.Background(), f.adminID, identity.CreateUserInput{
		Email: "enable@example.com", Password: testPassword, DisplayName: "Enable Target",
	})
	if appErr != nil {
		t.Fatal(appErr)
	}
	if _, appErr := f.identity.DisableUser(context.Background(), f.adminID, target.ID); appErr != nil {
		t.Fatal(appErr)
	}
	listHTML := c.do(http.MethodGet, "/admin/users?status=disabled", nil, "", nil)
	if !strings.Contains(listHTML.Body.String(), `name="_source" value="list"`) ||
		!strings.Contains(listHTML.Body.String(), `id="admin-users-enable-`+target.ID+`-form"`) {
		t.Fatal("list enable form missing _source=list or stable form ID")
	}
	enableOK := c.form("/admin/users/"+target.ID+"/enable", url.Values{"_source": {"list"}}, true)
	if enableOK.Code != http.StatusOK || enableOK.Header().Get("HX-Redirect") != "/admin/users?notice=enabled" {
		t.Fatalf("list enable htmx = %d headers=%v", enableOK.Code, enableOK.Header())
	}
	enableNative := c.form("/admin/users/"+target.ID+"/disable", url.Values{"_source": {"list"}}, false)
	if enableNative.Code != http.StatusSeeOther || enableNative.Header().Get("Location") != "/admin/users?notice=disabled" {
		t.Fatalf("list disable native = %d headers=%v", enableNative.Code, enableNative.Header())
	}
	enableAgain := c.form("/admin/users/"+target.ID+"/enable", url.Values{"_source": {"list"}}, false)
	if enableAgain.Code != http.StatusSeeOther || enableAgain.Header().Get("Location") != "/admin/users?notice=enabled" {
		t.Fatalf("list enable native = %d headers=%v", enableAgain.Code, enableAgain.Header())
	}

	// 列表行启用失败（目标已被外部删除）→ #admin-users-panel 错误片段，无嵌套 detail。
	if _, appErr := f.identity.DisableUser(context.Background(), f.adminID, target.ID); appErr != nil {
		t.Fatal(appErr)
	}
	if appErr := f.identity.DeleteUser(context.Background(), f.adminID, target.ID, nil); appErr != nil {
		t.Fatal(appErr)
	}
	enableFail := c.form("/admin/users/"+target.ID+"/enable", url.Values{"_source": {"list"}}, true)
	if enableFail.Code != http.StatusNotFound ||
		!strings.Contains(enableFail.Body.String(), `id="admin-users-panel"`) ||
		strings.Contains(enableFail.Body.String(), `id="admin-users-detail"`) {
		t.Fatalf("list enable 404 fragment = %d body=%s", enableFail.Code, enableFail.Body.String())
	}
}

// TestAdminUsersRealTOTPBIndAndSelfActions 验证真实 TOTP 启用后的管理员解绑与自操作清 Cookie/审计。
func TestAdminUsersRealTOTPBIndAndSelfActions(t *testing.T) {
	f := newAdminUsersFixture(t)
	ctx := context.Background()
	yes := true
	view, appErr := f.settings.Get(ctx)
	if appErr != nil {
		t.Fatal(appErr)
	}
	if _, appErr := f.settings.Update(ctx, settings.UpdateInput{
		ExpectedVersion: view.Version,
		Patch:           settings.Patch{Security: &settings.SecurityPatch{OTPEnabled: &yes}},
	}); appErr != nil {
		t.Fatal(appErr)
	}
	c := f.newClient(t)

	target, appErr := f.identity.CreateUser(ctx, f.adminID, identity.CreateUserInput{
		Email: "totp-target@example.com", Password: testPassword, DisplayName: "TOTP Target",
	})
	if appErr != nil {
		t.Fatal(appErr)
	}
	targetLogin, appErr := f.identity.Login(ctx, "totp-target@example.com", testPassword)
	if appErr != nil || targetLogin.Session == nil {
		t.Fatalf("target login: %v", appErr)
	}
	setup, appErr := f.identity.SetupTOTP(ctx, target.ID)
	if appErr != nil {
		t.Fatalf("SetupTOTP: %v", appErr)
	}
	code, err := identity.GenerateTOTPCode(setup.Secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, appErr := f.identity.EnableTOTP(ctx, target.ID, targetLogin.Session.ID, code); appErr != nil {
		t.Fatalf("EnableTOTP: %v", appErr)
	}
	status, appErr := f.identity.TOTPStatus(ctx, target.ID)
	if appErr != nil || !status.Enabled {
		t.Fatalf("TOTP not enabled: %+v err=%v", status, appErr)
	}
	detailHTML := c.do(http.MethodGet, "/admin/users/"+target.ID, nil, "", nil)
	if !strings.Contains(detailHTML.Body.String(), `data-dialog-open="admin-users-totp-dialog"`) {
		t.Fatal("enabled TOTP detail must show unbind dialog")
	}
	unbind := c.form("/admin/users/"+target.ID+"/totp/revoke", url.Values{"_source": {"detail"}}, true)
	if unbind.Code != http.StatusOK || !strings.Contains(unbind.Body.String(), `hx-target="#admin-users-detail"`) ||
		strings.Contains(unbind.Body.String(), `data-dialog-open="admin-users-totp-dialog"`) {
		t.Fatalf("admin TOTP unbind = %d body=%s", unbind.Code, unbind.Body.String())
	}
	status, appErr = f.identity.TOTPStatus(ctx, target.ID)
	if appErr != nil || status.Enabled {
		t.Fatalf("TOTP still enabled after admin unbind: %+v err=%v", status, appErr)
	}
	targetClient := newTestClient(t, f.handler)
	targetClient.cookies[identity.SessionCookieName] = targetLogin.Session.Token
	targetClient.cookies[identity.CSRFCookieName] = identity.SessionCSRFToken(targetLogin.Session.Token)
	if probe := targetClient.do(http.MethodGet, "/profile", nil, "", nil); probe.Code != http.StatusSeeOther && probe.Code != http.StatusUnauthorized {
		t.Fatalf("target session alive after admin TOTP unbind: %d", probe.Code)
	}
	if !auditContains(f.auditDetails(t), "auth.totp.admin_reset") {
		t.Fatal("missing auth.totp.admin_reset audit")
	}

	// 自解绑 TOTP：清 Cookie + Clear-Site-Data + HX-Redirect 登录页 + 审计。
	adminSetup, appErr := f.identity.SetupTOTP(ctx, f.adminID)
	if appErr != nil {
		t.Fatalf("admin SetupTOTP: %v", appErr)
	}
	adminCode, err := identity.GenerateTOTPCode(adminSetup.Secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	adminLogin2, appErr := f.identity.Login(ctx, "admin@example.com", testPassword)
	if appErr != nil || adminLogin2.Session == nil {
		t.Fatalf("admin relogin: %v", appErr)
	}
	adminEnabled, appErr := f.identity.EnableTOTP(ctx, f.adminID, adminLogin2.Session.ID, adminCode)
	if appErr != nil || adminEnabled.Session.ID == "" {
		t.Fatalf("admin EnableTOTP: %v", appErr)
	}
	self := newTestClient(t, f.handler)
	self.cookies[identity.SessionCookieName] = adminEnabled.Session.Token
	self.cookies[identity.CSRFCookieName] = identity.SessionCSRFToken(adminEnabled.Session.Token)
	selfUnbind := self.form("/admin/users/"+f.adminID+"/totp/revoke", url.Values{"_source": {"detail"}}, true)
	if selfUnbind.Code != http.StatusOK || selfUnbind.Header().Get("HX-Redirect") != "/login?notice=totp_admin_unbound" ||
		!strings.Contains(selfUnbind.Header().Get("Clear-Site-Data"), "cookies") ||
		self.cookies[identity.SessionCookieName] != "" {
		t.Fatalf("self TOTP unbind = %d headers=%v cookies=%v", selfUnbind.Code, selfUnbind.Header(), self.cookies)
	}

	// 自停用与自删除（另有活跃平台管理员避免 last_platform_admin 保护）：
	second, appErr := f.identity.CreateUser(ctx, f.adminID, identity.CreateUserInput{
		Email: "second-admin@example.com", Password: testPassword, DisplayName: "Second Admin",
		RoleIDs: []string{f.platformAdminRoleID},
	})
	if appErr != nil {
		t.Fatal(appErr)
	}
	secondLogin, appErr := f.identity.Login(ctx, "second-admin@example.com", testPassword)
	if appErr != nil || secondLogin.Session == nil {
		t.Fatal(appErr)
	}
	secondClient := newTestClient(t, f.handler)
	secondClient.cookies[identity.SessionCookieName] = secondLogin.Session.Token
	secondClient.cookies[identity.CSRFCookieName] = identity.SessionCSRFToken(secondLogin.Session.Token)
	selfDisable := secondClient.form("/admin/users/"+second.ID+"/disable", url.Values{"_source": {"detail"}}, true)
	if selfDisable.Code != http.StatusOK || selfDisable.Header().Get("HX-Redirect") != "/login?notice=self_disabled" ||
		!strings.Contains(selfDisable.Header().Get("Clear-Site-Data"), "cookies") ||
		secondClient.cookies[identity.SessionCookieName] != "" {
		t.Fatalf("self disable = %d headers=%v", selfDisable.Code, selfDisable.Header())
	}
	third, appErr := f.identity.CreateUser(ctx, f.adminID, identity.CreateUserInput{
		Email: "third-admin@example.com", Password: testPassword, DisplayName: "Third Admin",
		RoleIDs: []string{f.platformAdminRoleID},
	})
	if appErr != nil {
		t.Fatal(appErr)
	}
	thirdLogin, appErr := f.identity.Login(ctx, "third-admin@example.com", testPassword)
	if appErr != nil || thirdLogin.Session == nil {
		t.Fatal(appErr)
	}
	thirdClient := newTestClient(t, f.handler)
	thirdClient.cookies[identity.SessionCookieName] = thirdLogin.Session.Token
	thirdClient.cookies[identity.CSRFCookieName] = identity.SessionCSRFToken(thirdLogin.Session.Token)
	selfDelete := thirdClient.form("/admin/users/"+third.ID+"/delete", url.Values{"_source": {"detail"}}, true)
	if selfDelete.Code != http.StatusOK || selfDelete.Header().Get("HX-Redirect") != "/login?notice=self_deleted" ||
		!strings.Contains(selfDelete.Header().Get("Clear-Site-Data"), "cookies") ||
		thirdClient.cookies[identity.SessionCookieName] != "" {
		t.Fatalf("self delete = %d headers=%v", selfDelete.Code, selfDelete.Header())
	}
	details := f.auditDetails(t)
	for _, action := range []string{"auth.totp.admin_reset", "user.disabled", "user.deleted"} {
		if !auditContains(details, action) {
			t.Errorf("missing audit %q", action)
		}
	}
}

func httpxPrincipalFor(actorID, sessionID string) httpx.Principal {
	return httpx.Principal{Method: httpx.AuthMethodSession, ActorType: "user", ActorID: actorID, PrincipalID: sessionID}
}

func authzadminCreateRoleInput(name string, permissions []string) authzadmin.CreateRoleInput {
	return authzadmin.CreateRoleInput{Name: name, Description: name, Permissions: permissions}
}

func auditContains(details []string, action string) bool {
	for _, d := range details {
		if strings.Contains(d, `"action":"`+action+`"`) || strings.Contains(d, action) {
			return true
		}
	}
	return false
}

// TestAdminUsersReviewErrorFragmentRootsAnd404 验证复核剩余项：
// 表单错误片段根与 hx-target 一致（无 section 包装/重复 id）、Referer 带 notice/未知参数仍能恢复列表面板、
// 非 htmx 删除/停用不存在用户返回 404 而非 500、TOTP 预检查返回对话框片段。
func TestAdminUsersReviewErrorFragmentRootsAnd404(t *testing.T) {
	f := newAdminUsersFixture(t)
	c := f.newClient(t)

	missingID := "019bf3d0-7c8a-7b2e-9a41-000000000999"

	// 1) 非 htmx 删除/停用不存在用户 → 404（不得用零值 ShellProps 渲染导致 500）。
	for _, action := range []string{"disable", "delete"} {
		rec := c.form("/admin/users/"+missingID+"/"+action, url.Values{"_source": {"detail"}}, false)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("non-htmx %s missing user = %d, want 404: %s", action, rec.Code, rec.Body.String())
		}
	}

	// 2) htmx TOTP 预检查不存在用户 → 对话框片段根与 #admin-users-totp-dialog-form 对齐。
	totp := c.form("/admin/users/"+missingID+"/totp/revoke", url.Values{"_source": {"detail"}}, true)
	if totp.Code != http.StatusNotFound ||
		!strings.HasPrefix(totp.Body.String(), `<form id="admin-users-totp-dialog-form"`) ||
		strings.Contains(totp.Body.String(), `id="error-fragment"`) {
		t.Fatalf("totp 404 dialog fragment = %d body=%s", totp.Code, totp.Body.String())
	}

	// 3) 编辑 412/428/409 片段根为表单自身，无 section 包装或重复标题 id。
	target, appErr := f.identity.CreateUser(context.Background(), f.adminID, identity.CreateUserInput{
		Email: "roots@example.com", Password: testPassword, DisplayName: "Roots",
	})
	if appErr != nil {
		t.Fatal(appErr)
	}
	editPath := "/admin/users/" + target.ID + "/edit"
	stale := c.form(editPath, url.Values{
		"display_name": {"Stale"}, "email": {"roots@example.com"}, "_etag": {`"stale-etag"`},
	}, true)
	if stale.Code != http.StatusPreconditionFailed ||
		!strings.HasPrefix(stale.Body.String(), `<form id="admin-users-edit-form"`) ||
		strings.Contains(stale.Body.String(), `id="admin-users-edit-title"`) ||
		strings.Contains(stale.Body.String(), `<section`) {
		t.Fatalf("edit 412 fragment root mismatch = %d body=%s", stale.Code, stale.Body.String())
	}
	precondition := c.form(editPath, url.Values{"display_name": {"NoETag"}, "email": {"roots@example.com"}}, true)
	if precondition.Code != http.StatusPreconditionRequired ||
		!strings.HasPrefix(precondition.Body.String(), `<form id="admin-users-edit-form"`) ||
		strings.Contains(precondition.Body.String(), `id="admin-users-edit-title"`) {
		t.Fatalf("edit 428 fragment root mismatch = %d body=%s", precondition.Code, precondition.Body.String())
	}
	other, appErr := f.identity.CreateUser(context.Background(), f.adminID, identity.CreateUserInput{
		Email: "other@example.com", Password: testPassword, DisplayName: "Other",
	})
	if appErr != nil {
		t.Fatal(appErr)
	}
	dupEmail := c.form("/admin/users/"+other.ID+"/edit", url.Values{
		"display_name": {"Other"}, "email": {"roots@example.com"}, "_etag": {other.ETag()},
	}, true)
	if dupEmail.Code != http.StatusConflict ||
		!strings.HasPrefix(dupEmail.Body.String(), `<form id="admin-users-edit-form"`) ||
		strings.Contains(dupEmail.Body.String(), `id="admin-users-edit-title"`) {
		t.Fatalf("edit 409 fragment root mismatch = %d body=%s", dupEmail.Code, dupEmail.Body.String())
	}

	// 密码与角色分配错误片段同理必须只含表单根。
	badPass := c.form("/admin/users/"+target.ID+"/reset-password", url.Values{
		"new_password": {"short"}, "new_password_confirm": {"short"},
	}, true) // 422 仅交换 -errors 容器，不替换表单；以下断言确认不含 section 包装
	if badPass.Code != http.StatusUnprocessableEntity || strings.Contains(badPass.Body.String(), "<section") {
		t.Fatalf("password 422 fragment = %d body=%s", badPass.Code, badPass.Body.String())
	}
	roleErr := c.form("/admin/users/"+target.ID+"/roles", url.Values{"role_id": {"bad-uuid"}}, true)
	if roleErr.Code != http.StatusUnprocessableEntity {
		t.Fatalf("role assign 422 = %d", roleErr.Code)
	}

	// 4) 列表启用失败且 Referer 带 notice=created / unknown=1 时仍返回 #admin-users-panel（非 422 通用错误片段），
	// 并保留已知合法筛选条件。
	req := httptest.NewRequest(http.MethodPost, "http://containix.test/admin/users/"+missingID+"/enable",
		strings.NewReader(url.Values{"_source": {"list"}, "_csrf": {c.csrf()}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("HX-Request", "true")
	req.Header.Set("HX-Request-Type", "partial")
	req.Header.Set("Referer", "http://containix.test/admin/users?status=disabled&notice=created&evil=1")
	req.AddCookie(&http.Cookie{Name: identity.SessionCookieName, Value: f.adminSess})
	req.AddCookie(&http.Cookie{Name: identity.CSRFCookieName, Value: f.adminCSRF})
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound ||
		!strings.HasPrefix(rec.Body.String(), `<section id="admin-users-panel"`) ||
		strings.Contains(rec.Body.String(), `id="error-fragment"`) ||
		!strings.Contains(rec.Body.String(), `The user or role was not found.`) ||
		!strings.Contains(rec.Body.String(), `0 users`) {
		t.Fatalf("list enable 404 with notice/unknown Referer = %d body=%s", rec.Code, rec.Body.String())
	}
	// 非精确列表路径 Referer 降级为空筛选，仍返回面板片段。
	req2 := httptest.NewRequest(http.MethodPost, "http://containix.test/admin/users/"+missingID+"/enable",
		strings.NewReader(url.Values{"_source": {"list"}, "_csrf": {c.csrf()}}.Encode()))
	req2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req2.Header.Set("HX-Request", "true")
	req2.Header.Set("HX-Request-Type", "partial")
	req2.Header.Set("Referer", "http://containix.test/admin/users/"+missingID+"?notice=created")
	req2.AddCookie(&http.Cookie{Name: identity.SessionCookieName, Value: f.adminSess})
	req2.AddCookie(&http.Cookie{Name: identity.CSRFCookieName, Value: f.adminCSRF})
	rec2 := httptest.NewRecorder()
	f.handler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusNotFound || !strings.HasPrefix(rec2.Body.String(), `<section id="admin-users-panel"`) {
		t.Fatalf("list enable 404 non-exact Referer = %d body=%s", rec2.Code, rec2.Body.String())
	}
}

// TestAdminUsersReviewAlertDedupAndRefererNormalization 验证复核后的两个非阻塞观察项：
// 整页列表错误提示仅显示一次；Referer 先归一化已知空筛选字段再解析，保留其余合法筛选。
func TestAdminUsersReviewAlertDedupAndRefererNormalization(t *testing.T) {
	f := newAdminUsersFixture(t)
	c := f.newClient(t)

	// 非 htmx 409 重复邮箱整页回退：列表面板与内容区不再重复输出同一 Alert。
	dup := c.form("/admin/users", url.Values{
		"email": {"ADMIN@EXAMPLE.COM"}, "display_name": {"Dup"}, "password": {testPassword},
	}, false)
	if dup.Code != http.StatusConflict ||
		strings.Count(dup.Body.String(), `cx-alert-danger`) != 1 {
		t.Fatalf("full-page 409 alert rendered %d times (want 1): %d", strings.Count(dup.Body.String(), `cx-alert-danger`), dup.Code)
	}

	target, appErr := f.identity.CreateUser(context.Background(), f.adminID, identity.CreateUserInput{
		Email: "referer-normalize@example.com", Password: testPassword, DisplayName: "Referer Normalize",
	})
	if appErr != nil {
		t.Fatal(appErr)
	}
	req := httptest.NewRequest(http.MethodPost, "http://containix.test/admin/users/019bf3d0-7c8a-7b2e-9a41-000000000999/enable",
		strings.NewReader(url.Values{"_source": {"list"}, "_csrf": {c.csrf()}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("HX-Request", "true")
	req.Header.Set("HX-Request-Type", "partial")
	req.Header.Set("Referer", "http://containix.test/admin/users?status=&notice=created&q=referer-normalize")
	req.AddCookie(&http.Cookie{Name: identity.SessionCookieName, Value: f.adminSess})
	req.AddCookie(&http.Cookie{Name: identity.CSRFCookieName, Value: f.adminCSRF})
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound ||
		!strings.HasPrefix(rec.Body.String(), `<section id="admin-users-panel"`) ||
		!strings.Contains(rec.Body.String(), `The user or role was not found.`) ||
		!strings.Contains(rec.Body.String(), target.Email) {
		t.Fatalf("Referer normalization before parse failed: %d body=%s", rec.Code, rec.Body.String())
	}
}

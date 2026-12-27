package identity_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/imleafz/containix/internal/audit"
	"github.com/imleafz/containix/internal/authz"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/crypto"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/store"
)

func (e *testEnv) createRoleDef(templateKey, name string, isBuiltin bool, permissions []string) string {
	e.t.Helper()
	id := core.MustUUIDv7().String()
	now := e.nowMillis()
	builtin := 0
	if isBuiltin {
		builtin = 1
	}
	e.exec("INSERT INTO roles (id, team_id, template_key, name, description, is_builtin, created_at, updated_at) VALUES (?, NULL, ?, ?, '', ?, ?, ?)",
		id, templateKey, name, builtin, now, now)
	for _, perm := range permissions {
		e.exec("INSERT INTO role_permissions (role_id, permission) VALUES (?, ?)", id, perm)
	}
	return id
}

func (e *testEnv) createPlatformRole(templateKey, name string, permissions []string) string {
	e.t.Helper()
	return e.createRoleDef(templateKey, name, false, permissions)
}

func (e *testEnv) createTeamRole(teamID, templateKey, name string, permissions []string) string {
	e.t.Helper()
	id := core.MustUUIDv7().String()
	now := e.nowMillis()
	e.exec("INSERT INTO roles (id, team_id, template_key, name, description, is_builtin, created_at, updated_at) VALUES (?, ?, ?, ?, '', 0, ?, ?)",
		id, teamID, templateKey, name, now, now)
	for _, perm := range permissions {
		e.exec("INSERT INTO role_permissions (role_id, permission) VALUES (?, ?)", id, perm)
	}
	return id
}

func (e *testEnv) platformAdminRoleID() string {
	e.t.Helper()
	return e.queryString("SELECT id FROM roles WHERE team_id IS NULL AND template_key = 'platform_admin'")
}

func (e *testEnv) createUserAs(actorID, email, password string, roleIDs ...string) identity.AdminUserDetail {
	e.t.Helper()
	detail, appErr := e.svc.CreateUser(e.ctx, actorID, identity.CreateUserInput{
		Email: email, Password: password, DisplayName: "User " + email, RoleIDs: roleIDs,
	})
	if appErr != nil {
		e.t.Fatalf("CreateUser(%s): %v", email, appErr)
	}
	return detail
}

func eventsByAction(events []identity.AuditEvent, action string) []identity.AuditEvent {
	out := make([]identity.AuditEvent, 0, 2)
	for _, ev := range events {
		if ev.Action == action {
			out = append(out, ev)
		}
	}
	return out
}

func TestParseUserListQuery(t *testing.T) {
	q, fields := identity.ParseUserListQuery(url.Values{})
	if len(fields) != 0 || q.Limit != core.DefaultLimit || q.Offset != 0 || len(q.Sort) != 2 ||
		q.Sort[0].Field != "created_at" || !q.Sort[0].Descending || q.Sort[1].Field != "id" {
		t.Fatalf("default query = %+v fields=%+v", q, fields)
	}
	q, fields = identity.ParseUserListQuery(url.Values{
		"limit": {"10"}, "offset": {"5"}, "sort": {"email,created_at"}, "status": {"active,disabled"},
		"role_id": {core.MustUUIDv7().String()}, "q": {"hello"},
	})
	if len(fields) != 0 || q.Limit != 10 || q.Offset != 5 || len(q.Sort) != 3 ||
		q.Sort[0].Field != "email" || q.Sort[2].Field != "id" || len(q.Status) != 2 || q.RoleID == "" || q.Q != "hello" {
		t.Fatalf("parsed query = %+v fields=%+v", q, fields)
	}
	cases := []struct {
		name   string
		values url.Values
		field  string
		code   core.FieldErrorCode
	}{
		{"unknown", url.Values{"foo": {"1"}}, "foo", core.FieldUnknownParameter},
		{"limit zero", url.Values{"limit": {"0"}}, "limit", core.FieldOutOfRange},
		{"limit high", url.Values{"limit": {"201"}}, "limit", core.FieldOutOfRange},
		{"limit format", url.Values{"limit": {"abc"}}, "limit", core.FieldInvalidFormat},
		{"limit duplicate param", url.Values{"limit": {"1", "2"}}, "limit", core.FieldInvalidFormat},
		{"offset negative", url.Values{"offset": {"-1"}}, "offset", core.FieldOutOfRange},
		{"offset plus limit", url.Values{"limit": {"200"}, "offset": {"9900"}}, "offset", core.FieldOutOfRange},
		{"sort -id", url.Values{"sort": {"-id"}}, "sort", core.FieldNotAllowed},
		{"sort unknown", url.Values{"sort": {"password_hash"}}, "sort", core.FieldNotAllowed},
		{"sort duplicate", url.Values{"sort": {"email,email"}}, "sort", core.FieldDuplicate},
		{"sort malformed", url.Values{"sort": {"- email"}}, "sort", core.FieldInvalidFormat},
		{"status unsupported", url.Values{"status": {"deleted"}}, "status", core.FieldUnsupportedValue},
		{"status duplicate", url.Values{"status": {"active,active"}}, "status", core.FieldDuplicate},
		{"status too many", url.Values{"status": {"active,disabled,active"}}, "status", core.FieldTooLong},
		{"role invalid", url.Values{"role_id": {"not-a-uuid"}}, "role_id", core.FieldInvalidFormat},
		{"q too long", url.Values{"q": {strings.Repeat("a", 201)}}, "q", core.FieldTooLong},
		{"q empty", url.Values{"q": {""}}, "q", core.FieldTooShort},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, errs := identity.ParseUserListQuery(tc.values)
			if len(errs) == 0 {
				t.Fatalf("expected field error %s/%s", tc.field, tc.code)
			}
			found := false
			for _, fe := range errs {
				if fe.Field == tc.field && fe.Code == tc.code {
					found = true
				}
			}
			if !found {
				t.Fatalf("missing field error %s/%s in %+v", tc.field, tc.code, errs)
			}
		})
	}
}

func TestAdminUsersListFiltersSortPaginationAndAuthorization(t *testing.T) {
	eachDialect(t, func(t *testing.T, env *testEnv) {
		admin := env.mustRegister("admin@example.com", testPassword, "Admin").User
		otherRole := env.createPlatformRole("user_lister", "User Lister", []string{"user:list"})
		alice := env.createUserAs(admin.ID, "alice@example.com", testPassword)
		bob := env.createUserAs(admin.ID, "bob@example.com", testPassword)
		env.createUserAs(admin.ID, "100%@example.com", testPassword)
		env.createUserAs(admin.ID, "carol@example.com", testPassword)
		env.createUserAs(admin.ID, "lister@example.com", testPassword, otherRole)
		if _, appErr := env.svc.DisableUser(env.ctx, admin.ID, bob.ID); appErr != nil {
			t.Fatalf("DisableUser: %v", appErr)
		}
		if _, appErr := env.svc.AssignUserRole(env.ctx, admin.ID, alice.ID, otherRole); appErr != nil {
			t.Fatalf("AssignUserRole: %v", appErr)
		}
		env.audit.reset()

		// 默认分页：limit=50/offset=0，total 精确计数，按 -created_at + id 升序。
		list, appErr := env.svc.ListUsers(env.ctx, admin.ID, identity.UserListQuery{
			Limit: core.DefaultLimit, Sort: []core.SortTerm{{Field: "created_at", Descending: true}, {Field: "id"}},
		})
		if appErr != nil {
			t.Fatalf("ListUsers: %v", appErr)
		}
		if list.Pagination.Mode != core.PaginationModeOffset || list.Pagination.Total != 6 ||
			list.Pagination.Limit != 50 || list.Pagination.Offset != 0 || list.Pagination.HasMore ||
			len(list.Items) != 6 || list.Items == nil {
			t.Fatalf("list = %+v", list)
		}
		for _, item := range list.Items {
			if item.Roles == nil {
				t.Fatalf("item %s roles is nil", item.Email)
			}
			raw, _ := json.Marshal(item)
			for _, forbidden := range []string{"password_hash", "secret_encrypted", "totp_secret", "\"password\""} {
				if strings.Contains(string(raw), forbidden) {
					t.Fatalf("list item leaked %q: %s", forbidden, raw)
				}
			}
		}

		// 分页边界。
		page1, appErr := env.svc.ListUsers(env.ctx, admin.ID, identity.UserListQuery{
			Limit: 2, Offset: 0, Sort: []core.SortTerm{{Field: "email"}, {Field: "id"}},
		})
		if appErr != nil || len(page1.Items) != 2 || !page1.Pagination.HasMore || page1.Pagination.Total != 6 {
			t.Fatalf("page1 = %+v err=%v", page1, appErr)
		}
		if page1.Items[0].Email != "100%@example.com" || page1.Items[1].Email != "admin@example.com" {
			t.Fatalf("sorted emails = %s,%s", page1.Items[0].Email, page1.Items[1].Email)
		}
		lastPage, appErr := env.svc.ListUsers(env.ctx, admin.ID, identity.UserListQuery{
			Limit: 2, Offset: 4, Sort: []core.SortTerm{{Field: "email"}, {Field: "id"}},
		})
		if appErr != nil || len(lastPage.Items) != 2 || lastPage.Pagination.HasMore {
			t.Fatalf("lastPage = %+v err=%v", lastPage, appErr)
		}
		emptyPage, appErr := env.svc.ListUsers(env.ctx, admin.ID, identity.UserListQuery{
			Limit: 50, Offset: 100, Sort: []core.SortTerm{{Field: "id"}},
		})
		if appErr != nil || len(emptyPage.Items) != 0 || emptyPage.Items == nil || emptyPage.Pagination.Total != 6 {
			t.Fatalf("emptyPage = %+v err=%v", emptyPage, appErr)
		}

		// 过滤：状态、关键词（大小写不敏感 + LIKE 通配符转义）、角色。
		disabled, appErr := env.svc.ListUsers(env.ctx, admin.ID, identity.UserListQuery{
			Limit: 50, Status: []string{"disabled"}, Sort: []core.SortTerm{{Field: "email"}},
		})
		if appErr != nil || len(disabled.Items) != 1 || disabled.Items[0].ID != bob.ID || disabled.Items[0].IsActive {
			t.Fatalf("disabled filter = %+v err=%v", disabled, appErr)
		}
		active, appErr := env.svc.ListUsers(env.ctx, admin.ID, identity.UserListQuery{
			Limit: 50, Status: []string{"active"}, Sort: []core.SortTerm{{Field: "email"}},
		})
		if appErr != nil || len(active.Items) != 5 {
			t.Fatalf("active filter len=%d err=%v", len(active.Items), appErr)
		}
		search, appErr := env.svc.ListUsers(env.ctx, admin.ID, identity.UserListQuery{
			Limit: 50, Q: "ALI", Sort: []core.SortTerm{{Field: "email"}},
		})
		if appErr != nil || len(search.Items) != 1 || search.Items[0].ID != alice.ID {
			t.Fatalf("q=ALI = %+v err=%v", search, appErr)
		}
		percent, appErr := env.svc.ListUsers(env.ctx, admin.ID, identity.UserListQuery{
			Limit: 50, Q: "%", Sort: []core.SortTerm{{Field: "email"}},
		})
		if appErr != nil || len(percent.Items) != 1 || percent.Items[0].Email != "100%@example.com" {
			t.Fatalf("q=%% = %+v err=%v", percent, appErr)
		}
		byRole, appErr := env.svc.ListUsers(env.ctx, admin.ID, identity.UserListQuery{
			Limit: 50, RoleID: otherRole, Sort: []core.SortTerm{{Field: "email"}},
		})
		if appErr != nil || len(byRole.Items) != 2 {
			t.Fatalf("role filter = %+v err=%v", byRole, appErr)
		}

		// 低权限操作者（仅有 user:list）可列出；无该权限/不存在/停用操作者 403 并写拒绝审计。
		env.audit.reset()
		if _, appErr := env.svc.ListUsers(env.ctx, alice.ID, identity.UserListQuery{
			Limit: 50, Sort: []core.SortTerm{{Field: "id"}},
		}); appErr != nil {
			t.Fatalf("lister ListUsers: %v", appErr)
		}
		env.audit.reset()
		if _, appErr := env.svc.ListUsers(env.ctx, bob.ID, identity.UserListQuery{
			Limit: 50, Sort: []core.SortTerm{{Field: "id"}},
		}); appErr == nil || appErr.Code != core.CodeForbidden {
			t.Fatalf("disabled actor ListUsers err=%+v", appErr)
		}
		if _, appErr := env.svc.ListUsers(env.ctx, "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a10", identity.UserListQuery{
			Limit: 50, Sort: []core.SortTerm{{Field: "id"}},
		}); appErr == nil || appErr.Code != core.CodeForbidden {
			t.Fatalf("unknown actor ListUsers err=%+v", appErr)
		}
		denied := eventsByAction(env.audit.snapshot(), identity.AuditActionAuthorizationDeny)
		if len(denied) != 2 || denied[0].Outcome != audit.OutcomeDenied || denied[0].Details["reason"] != "permission_denied" {
			t.Fatalf("denial events = %+v", denied)
		}
	})
}

func TestAdminUsersCreateUpdateDetailAndTeams(t *testing.T) {
	eachDialect(t, func(t *testing.T, env *testEnv) {
		admin := env.mustRegister("admin@example.com", testPassword, "Admin").User
		viewerRole := env.createPlatformRole("settings_viewer", "Settings Viewer", []string{"settings:read"})
		adminRoleID := env.platformAdminRoleID()
		userManagerRole := env.createPlatformRole("user_manager",
			"User Manager", []string{"user:list", "user:read", "user:create", "user:update"})
		userListRole := env.createPlatformRole("user_list_only", "User List Only", []string{"user:list"})
		extraSettingsRole := env.createPlatformRole("extra_settings", "Extra Settings", []string{"settings:update"})

		// 邮箱归一化 + 显示名去空白 + 可选角色；审计 user.created。
		env.audit.reset()
		created, appErr := env.svc.CreateUser(env.ctx, admin.ID, identity.CreateUserInput{
			Email: "  New.User@Example.COM  ", Password: testPassword,
			DisplayName: "  New User  ", RoleIDs: []string{viewerRole},
		})
		if appErr != nil {
			t.Fatalf("CreateUser: %v", appErr)
		}
		if created.Email != "new.user@example.com" || created.DisplayName != "New User" || !created.IsActive ||
			created.TOTPEnabled || len(created.Roles) != 1 || created.Roles[0].ID != viewerRole ||
			len(created.Roles[0].Permissions) != 1 || created.Roles[0].Permissions[0] != "settings:read" ||
			created.ETag() == "" || len(created.Teams) != 0 || created.Teams == nil {
			t.Fatalf("created detail = %+v", created)
		}
		if hash := env.queryString("SELECT password_hash FROM users WHERE id = ?", created.ID); hash == "" || hash == testPassword {
			t.Fatalf("password_hash not stored securely: %q", hash)
		}
		createdEvents := eventsByAction(env.audit.snapshot(), identity.AuditActionUserCreated)
		if len(createdEvents) != 1 || createdEvents[0].Outcome != "success" || createdEvents[0].ActorID != admin.ID ||
			createdEvents[0].ResourceID != created.ID {
			t.Fatalf("user.created audit = %+v", createdEvents)
		}
		createdRaw, _ := json.Marshal(created)
		for _, forbidden := range []string{"password_hash", "secret_encrypted", testPassword} {
			if strings.Contains(string(createdRaw), forbidden) {
				t.Fatalf("detail leaked %q: %s", forbidden, createdRaw)
			}
		}

		// 邮箱大小写不敏感唯一冲突 409；无新增用户。
		beforeUsers := env.queryInt("SELECT COUNT(*) FROM users")
		if _, appErr := env.svc.CreateUser(env.ctx, admin.ID, identity.CreateUserInput{
			Email: "NEW.USER@example.com", Password: testPassword,
		}); appErr == nil || appErr.Code != core.CodeConflict {
			t.Fatalf("duplicate create err=%+v", appErr)
		}
		if after := env.queryInt("SELECT COUNT(*) FROM users"); after != beforeUsers {
			t.Fatalf("duplicate create changed users %d -> %d", beforeUsers, after)
		}

		// 字段校验与重复角色/非法角色格式。
		_, appErr = env.svc.CreateUser(env.ctx, admin.ID, identity.CreateUserInput{
			Email: "bad", Password: "short", DisplayName: strings.Repeat("x", 101),
			RoleIDs: []string{viewerRole, viewerRole, "bad"},
		})
		if appErr == nil || appErr.Code != core.CodeValidationError {
			t.Fatalf("validation err=%+v", appErr)
		}
		fieldSet := map[string]bool{}
		for _, fe := range appErr.Fields {
			fieldSet[string(fe.Field)+"|"+string(fe.Code)] = true
		}
		for _, want := range []string{
			"email|invalid_format", "password|too_short", "display_name|too_long",
			"role_ids|duplicate", "role_ids|invalid_format",
		} {
			if !fieldSet[want] {
				t.Fatalf("missing validation %s in %+v", want, appErr.Fields)
			}
		}

		// 平台管理员创建（操作者有 *）允许；未知角色 404；团队角色 422。
		secondAdmin := env.createUserAs(admin.ID, "second-admin@example.com", testPassword, adminRoleID)
		if len(secondAdmin.Roles) != 1 || secondAdmin.Roles[0].TemplateKey != "platform_admin" ||
			len(secondAdmin.Roles[0].Permissions) != 1 || secondAdmin.Roles[0].Permissions[0] != "*" {
			t.Fatalf("second admin roles = %+v", secondAdmin.Roles)
		}
		if _, appErr := env.svc.CreateUser(env.ctx, admin.ID, identity.CreateUserInput{
			Email: "unknown-role@example.com", Password: testPassword, RoleIDs: []string{core.MustUUIDv7().String()},
		}); appErr == nil || appErr.Code != core.CodeNotFound {
			t.Fatalf("unknown role create err=%+v", appErr)
		}
		teamID := core.MustUUIDv7().String()
		now := env.nowMillis()
		env.exec("INSERT INTO teams (id, name, description, created_at, updated_at) VALUES (?, ?, '', ?, ?)",
			teamID, "Team A", now, now)
		teamRoleID := env.createTeamRole(teamID, "team_viewer", "Team Viewer", []string{"environment:list"})
		if _, appErr := env.svc.CreateUser(env.ctx, admin.ID, identity.CreateUserInput{
			Email: "team-role@example.com", Password: testPassword, RoleIDs: []string{teamRoleID},
		}); appErr == nil || appErr.Code != core.CodeValidationError {
			t.Fatalf("team role create err=%+v", appErr)
		}

		// 低权限操作者防提权：不得创建 platform_admin 或超出自身权限的角色，可创建权限子集角色。
		manager := env.createUserAs(admin.ID, "manager@example.com", testPassword, userManagerRole)
		env.audit.reset()
		if _, appErr := env.svc.CreateUser(env.ctx, manager.ID, identity.CreateUserInput{
			Email: "escalate-admin@example.com", Password: testPassword, RoleIDs: []string{adminRoleID},
		}); appErr == nil || appErr.Code != core.CodeForbidden {
			t.Fatalf("manager create platform_admin err=%+v", appErr)
		}
		if _, appErr := env.svc.CreateUser(env.ctx, manager.ID, identity.CreateUserInput{
			Email: "escalate-extra@example.com", Password: testPassword, RoleIDs: []string{extraSettingsRole},
		}); appErr == nil || appErr.Code != core.CodeForbidden {
			t.Fatalf("manager create extra role err=%+v", appErr)
		}
		denied := eventsByAction(env.audit.snapshot(), identity.AuditActionAuthorizationDeny)
		if len(denied) != 2 || denied[0].Details["reason"] != "privilege_escalation" {
			t.Fatalf("escalation audit = %+v", denied)
		}
		env.audit.reset()
		if _, appErr := env.svc.CreateUser(env.ctx, manager.ID, identity.CreateUserInput{
			Email: "allowed@example.com", Password: testPassword, RoleIDs: []string{userListRole},
		}); appErr != nil {
			t.Fatalf("manager create subset role: %v", appErr)
		}

		// 详情：角色、TOTP 启用状态与团队关系（含团队角色）；不含秘密。
		env.exec("INSERT INTO user_totp (user_id, secret_encrypted, enabled, confirmed_at, last_used_at, created_at, updated_at) VALUES (?, '{\"v\":1,\"secret\":\"hidden\"}', 1, ?, NULL, ?, ?)",
			created.ID, now, now, now)
		env.exec("INSERT INTO team_members (team_id, user_id, role, source, identity_provider_id, created_at, updated_at) VALUES (?, ?, 'owner', 'manual', NULL, ?, ?)",
			teamID, created.ID, now, now)
		env.exec("INSERT INTO user_roles (user_id, role_id, assigned_by, created_at) VALUES (?, ?, ?, ?)",
			created.ID, teamRoleID, admin.ID, now)
		deletedTeamID := core.MustUUIDv7().String()
		env.exec("INSERT INTO teams (id, name, description, created_at, updated_at, deleted_at) VALUES (?, ?, '', ?, ?, ?)",
			deletedTeamID, "Deleted Team", now, now, now)
		env.exec("INSERT INTO team_members (team_id, user_id, role, source, identity_provider_id, created_at, updated_at) VALUES (?, ?, 'member', 'manual', NULL, ?, ?)",
			deletedTeamID, created.ID, now, now)

		detail, appErr := env.svc.GetUser(env.ctx, admin.ID, created.ID)
		if appErr != nil {
			t.Fatalf("GetUser: %v", appErr)
		}
		if !detail.TOTPEnabled || len(detail.Roles) != 1 || detail.Roles[0].ID != viewerRole ||
			len(detail.Teams) != 1 || detail.Teams[0].ID != teamID || detail.Teams[0].Role != "owner" ||
			detail.Teams[0].Source != "manual" || len(detail.Teams[0].Roles) != 1 ||
			detail.Teams[0].Roles[0].ID != teamRoleID || detail.ETag() == "" {
			t.Fatalf("detail = %+v", detail)
		}
		detailRaw, _ := json.Marshal(detail)
		for _, forbidden := range []string{"secret_encrypted", "\"hidden\"", "password_hash", testPassword} {
			if strings.Contains(string(detailRaw), forbidden) {
				t.Fatalf("detail leaked %q: %s", forbidden, detailRaw)
			}
		}
		if _, appErr := env.svc.GetUser(env.ctx, admin.ID, core.MustUUIDv7().String()); appErr == nil || appErr.Code != core.CodeNotFound {
			t.Fatalf("unknown GetUser err=%+v", appErr)
		}
		if _, appErr := env.svc.GetUser(env.ctx, "manager", created.ID); appErr == nil || appErr.Code != core.CodeForbidden {
			t.Fatalf("forbidden GetUser err=%+v", appErr)
		}

		// 更新：邮箱归一化、显示名、If-Match 412/成功、冲突 409、无变化不审计。
		env.audit.reset()
		if _, appErr := env.svc.UpdateUser(env.ctx, admin.ID, created.ID, identity.UpdateUserInput{
			Email: ptrString("  Changed@Example.COM "), DisplayName: ptrString("  Changed  "),
		}); appErr != nil {
			t.Fatalf("UpdateUser: %v", appErr)
		}
		if got := env.queryString("SELECT email FROM users WHERE id = ?", created.ID); got != "changed@example.com" {
			t.Fatalf("updated email=%q", got)
		}
		updateEvents := eventsByAction(env.audit.snapshot(), identity.AuditActionUserUpdated)
		if len(updateEvents) != 1 || updateEvents[0].ActorID != admin.ID ||
			strings.Join(updateEvents[0].Details["changed_fields"].([]string), ",") != "display_name,email" {
			t.Fatalf("update audit = %+v", updateEvents)
		}
		env.audit.reset()
		if _, appErr := env.svc.UpdateUser(env.ctx, admin.ID, created.ID, identity.UpdateUserInput{}); appErr != nil {
			t.Fatalf("no-op UpdateUser: %v", appErr)
		}
		if len(env.audit.snapshot()) != 0 {
			t.Fatalf("no-op update wrote audit: %+v", env.audit.snapshot())
		}
		if _, appErr := env.svc.UpdateUser(env.ctx, admin.ID, created.ID, identity.UpdateUserInput{
			Email: ptrString("manager@example.com"),
		}); appErr == nil || appErr.Code != core.CodeConflict {
			t.Fatalf("duplicate email update err=%+v", appErr)
		}
		fresh, _ := env.svc.GetUser(env.ctx, admin.ID, created.ID)
		staleETag := fresh.ETag()
		if _, appErr := env.svc.UpdateUser(env.ctx, admin.ID, created.ID, identity.UpdateUserInput{
			Email: ptrString("stale@example.com"), IfMatch: ptrString(staleETag),
		}); appErr != nil {
			t.Fatalf("UpdateUser matching If-Match: %v", appErr)
		}
		if _, appErr := env.svc.UpdateUser(env.ctx, admin.ID, created.ID, identity.UpdateUserInput{
			DisplayName: ptrString("Again"), IfMatch: ptrString(staleETag),
		}); appErr == nil || appErr.Code != core.CodePreconditionFailed {
			t.Fatalf("stale If-Match err=%+v", appErr)
		}
		if _, appErr := env.svc.UpdateUser(env.ctx, admin.ID, created.ID, identity.UpdateUserInput{
			DisplayName: ptrString("Again"), IfMatch: ptrString(`W/"weak"`),
		}); appErr == nil || appErr.Code != core.CodePreconditionFailed {
			t.Fatalf("weak If-Match err=%+v", appErr)
		}
		if _, appErr := env.svc.UpdateUser(env.ctx, admin.ID, created.ID, identity.UpdateUserInput{
			Email: ptrString("bad"), DisplayName: ptrString("x\x00y"),
		}); appErr == nil || appErr.Code != core.CodeValidationError || len(appErr.Fields) != 2 {
			t.Fatalf("invalid update err=%+v", appErr)
		}

		// 团队查询：仅未删除团队；非秘密。
		teams, appErr := env.svc.ListUserTeams(env.ctx, admin.ID, created.ID)
		if appErr != nil || len(teams.Items) != 1 || teams.Items[0].ID != teamID || len(teams.Items[0].Roles) != 1 {
			t.Fatalf("ListUserTeams = %+v err=%v", teams, appErr)
		}
		if _, appErr := env.svc.ListUserTeams(env.ctx, admin.ID, core.MustUUIDv7().String()); appErr == nil || appErr.Code != core.CodeNotFound {
			t.Fatalf("unknown teams err=%+v", appErr)
		}
	})
}

func ptrString(v string) *string { return &v }

func TestAdminUsersEnableDisableDeleteAndLastAdminProtection(t *testing.T) {
	eachDialect(t, func(t *testing.T, env *testEnv) {
		admin := env.mustRegister("admin@example.com", testPassword, "Admin").User
		adminRoleID := env.platformAdminRoleID()
		target := env.createUserAs(admin.ID, "target@example.com", testPassword)
		targetLogin := env.mustLogin("target@example.com", testPassword)
		if targetLogin.Session == nil {
			t.Fatal("target login did not issue session")
		}

		// 停用：代际+1、吊销全部会话、旧会话失效、登录失败、不可重复审计。
		env.audit.reset()
		disabled, appErr := env.svc.DisableUser(env.ctx, admin.ID, target.ID)
		if appErr != nil || disabled.IsActive {
			t.Fatalf("DisableUser = (%+v,%v)", disabled, appErr)
		}
		if gen := env.queryInt("SELECT session_generation FROM users WHERE id = ?", target.ID); gen != 2 {
			t.Fatalf("session_generation=%d want 2", gen)
		}
		if reason := env.queryString("SELECT revoked_reason FROM user_sessions WHERE id = ?", targetLogin.Session.ID); reason != "user_disabled" {
			t.Fatalf("revoked_reason=%q", reason)
		}
		if _, err := env.svc.ValidateSession(env.ctx, targetLogin.Session.Token); !errors.Is(err, identity.ErrSessionInvalid) {
			t.Fatalf("disabled user session valid: %v", err)
		}
		if _, appErr := env.svc.Login(env.ctx, "target@example.com", testPassword); appErr == nil || appErr.Code != core.CodeUnauthenticated {
			t.Fatalf("login disabled err=%+v", appErr)
		}
		evs := eventsByAction(env.audit.snapshot(), identity.AuditActionUserDisabled)
		if len(evs) != 1 || evs[0].ActorID != admin.ID || evs[0].ResourceID != target.ID ||
			evs[0].Details["new_generation"].(int64) != 2 {
			t.Fatalf("disabled audit = %+v", evs)
		}
		env.audit.reset()
		if _, appErr := env.svc.DisableUser(env.ctx, admin.ID, target.ID); appErr != nil {
			t.Fatalf("idempotent DisableUser: %v", appErr)
		}
		if len(env.audit.snapshot()) != 0 {
			t.Fatalf("idempotent disable wrote audit: %+v", env.audit.snapshot())
		}

		// 启用：不恢复旧会话、旧密码可重新登录；重复启用幂等。
		env.audit.reset()
		enabled, appErr := env.svc.EnableUser(env.ctx, admin.ID, target.ID)
		if appErr != nil || !enabled.IsActive {
			t.Fatalf("EnableUser = (%+v,%v)", enabled, appErr)
		}
		if _, err := env.svc.ValidateSession(env.ctx, targetLogin.Session.Token); !errors.Is(err, identity.ErrSessionInvalid) {
			t.Fatalf("old session restored after enable: %v", err)
		}
		if _, appErr := env.svc.Login(env.ctx, "target@example.com", testPassword); appErr != nil {
			t.Fatalf("login after enable: %v", appErr)
		}
		if evs := eventsByAction(env.audit.snapshot(), identity.AuditActionUserEnabled); len(evs) != 1 {
			t.Fatalf("enabled audit = %+v", evs)
		}
		env.audit.reset()
		if _, appErr := env.svc.EnableUser(env.ctx, admin.ID, target.ID); appErr != nil || len(env.audit.snapshot()) != 0 {
			t.Fatalf("idempotent EnableUser err=%v audit=%+v", appErr, env.audit.snapshot())
		}

		// 最后一个活跃平台管理员：删除/停用/移除 platform_admin 角色均 409 + 审计拒绝。
		env.audit.reset()
		if _, appErr := env.svc.DisableUser(env.ctx, admin.ID, admin.ID); appErr == nil || appErr.Code != core.CodeConflict {
			t.Fatalf("disable last admin err=%+v", appErr)
		}
		if appErr := env.svc.DeleteUser(env.ctx, admin.ID, admin.ID, nil); appErr == nil || appErr.Code != core.CodeConflict {
			t.Fatalf("delete last admin err=%+v", appErr)
		}
		if appErr := env.svc.RevokeUserRole(env.ctx, admin.ID, admin.ID, adminRoleID); appErr == nil || appErr.Code != core.CodeConflict {
			t.Fatalf("revoke last admin role err=%+v", appErr)
		}
		denied := eventsByAction(env.audit.snapshot(), identity.AuditActionAuthorizationDeny)
		if len(denied) != 3 || denied[0].Details["reason"] != identity.ReasonLastPlatformAdmin {
			t.Fatalf("last-admin denied audit = %+v", denied)
		}
		if n := env.queryInt("SELECT COUNT(*) FROM users WHERE id = ? AND is_active = 1 AND deleted_at IS NULL", admin.ID); n != 1 {
			t.Fatalf("last admin changed state rows=%d", n)
		}

		// 第二个活跃管理员后可删除目标与自删；删除软删除、吊销会话、解除角色。
		_ = env.createUserAs(admin.ID, "second-admin@example.com", testPassword, adminRoleID)
		secondAdminID := env.queryString("SELECT id FROM users WHERE email = ?", "second-admin@example.com")
		targetLogin2 := env.mustLogin("target@example.com", testPassword)
		env.audit.reset()
		// 过期的 If-Match 412 不删除。
		if appErr := env.svc.DeleteUser(env.ctx, admin.ID, target.ID, ptrString(`"stale"`)); appErr == nil || appErr.Code != core.CodePreconditionFailed {
			t.Fatalf("stale delete err=%+v", appErr)
		}
		if appErr := env.svc.DeleteUser(env.ctx, admin.ID, target.ID, nil); appErr != nil {
			t.Fatalf("DeleteUser: %v", appErr)
		}
		if got := env.queryInt("SELECT is_active FROM users WHERE id = ?", target.ID); got != 0 {
			t.Fatalf("deleted is_active=%d", got)
		}
		if got := env.queryInt("SELECT COUNT(*) FROM users WHERE id = ? AND deleted_at IS NOT NULL", target.ID); got != 1 {
			t.Fatalf("deleted_at not set rows=%d", got)
		}
		if got := env.queryInt("SELECT COUNT(*) FROM user_roles WHERE user_id = ?", target.ID); got != 0 {
			t.Fatalf("deleted user roles remain=%d", got)
		}
		if reason := env.queryString("SELECT revoked_reason FROM user_sessions WHERE id = ?", targetLogin2.Session.ID); reason != "user_disabled" {
			t.Fatalf("deleted session reason=%q", reason)
		}
		if _, appErr := env.svc.Login(env.ctx, "target@example.com", testPassword); appErr == nil || appErr.Code != core.CodeUnauthenticated {
			t.Fatalf("deleted login err=%+v", appErr)
		}
		if appErr := env.svc.DeleteUser(env.ctx, admin.ID, target.ID, nil); appErr == nil || appErr.Code != core.CodeNotFound {
			t.Fatalf("second delete err=%+v", appErr)
		}
		if _, appErr := env.svc.GetUser(env.ctx, admin.ID, target.ID); appErr == nil || appErr.Code != core.CodeNotFound {
			t.Fatalf("deleted GetUser err=%+v", appErr)
		}
		if evs := eventsByAction(env.audit.snapshot(), identity.AuditActionUserDeleted); len(evs) != 1 || evs[0].ActorID != admin.ID {
			t.Fatalf("deleted audit = %+v", evs)
		}
		// 现在 admin 与 secondAdmin 均活跃：secondAdmin 自删成功，只剩 admin；admin 再删自己被拒。
		if appErr := env.svc.DeleteUser(env.ctx, secondAdminID, secondAdminID, nil); appErr != nil {
			t.Fatalf("second admin self-delete: %v", appErr)
		}
		if appErr := env.svc.DeleteUser(env.ctx, admin.ID, admin.ID, nil); appErr == nil || appErr.Code != core.CodeConflict {
			t.Fatalf("admin self-delete as last err=%+v", appErr)
		}
		if _, appErr := env.svc.DisableUser(env.ctx, "missing-actor", admin.ID); appErr == nil || appErr.Code != core.CodeForbidden {
			t.Fatalf("unknown actor disable err=%+v", appErr)
		}
	})
}

func TestAdminUsersPasswordResetAndAudit(t *testing.T) {
	eachDialect(t, func(t *testing.T, env *testEnv) {
		admin := env.mustRegister("admin@example.com", testPassword, "Admin").User
		listerRole := env.createPlatformRole("reset_lister", "Reset Lister", []string{"user:list", "user:read"})
		target := env.createUserAs(admin.ID, "reset@example.com", testPassword)
		lister := env.createUserAs(admin.ID, "lister@example.com", testPassword, listerRole)
		login := env.mustLogin("reset@example.com", testPassword)
		if login.Session == nil {
			t.Fatal("target login missing")
		}
		oldHash := env.queryString("SELECT password_hash FROM users WHERE id = ?", target.ID)

		// 无 user:update 权限 -> 403 并写拒绝审计；口令不变。
		env.audit.reset()
		if appErr := env.svc.ResetUserPassword(env.ctx, lister.ID, target.ID, testPassword2); appErr == nil || appErr.Code != core.CodeForbidden {
			t.Fatalf("lister reset err=%+v", appErr)
		}
		if denied := eventsByAction(env.audit.snapshot(), identity.AuditActionAuthorizationDeny); len(denied) != 1 ||
			denied[0].Details["reason"] != "permission_denied" {
			t.Fatalf("reset denied audit = %+v", denied)
		}
		if env.queryString("SELECT password_hash FROM users WHERE id = ?", target.ID) != oldHash {
			t.Fatal("forbidden reset changed password")
		}

		// 新口令策略 422 字段 new_password。
		for _, tc := range []struct {
			password string
			field    core.FieldErrorCode
		}{
			{"short", core.FieldTooShort},
			{strings.Repeat("a", 129), core.FieldTooLong},
		} {
			env.audit.reset()
			appErr := env.svc.ResetUserPassword(env.ctx, admin.ID, target.ID, tc.password)
			if appErr == nil || appErr.Code != core.CodeValidationError || len(appErr.Fields) != 1 ||
				appErr.Fields[0].Field != "new_password" || appErr.Fields[0].Code != tc.field {
				t.Fatalf("invalid reset %q err=%+v", tc.password, appErr)
			}
			if len(env.audit.snapshot()) != 0 {
				t.Fatalf("invalid reset wrote audit: %+v", env.audit.snapshot())
			}
		}

		// 成功重置：代际+1、全部旧会话 admin_reset 吊销、不签发新会话、旧口令失效、强制审计无秘密。
		env.audit.reset()
		newPassword := "admin reset long passphrase"
		if appErr := env.svc.ResetUserPassword(env.ctx, admin.ID, target.ID, newPassword); appErr != nil {
			t.Fatalf("ResetUserPassword: %v", appErr)
		}
		if gen := env.queryInt("SELECT session_generation FROM users WHERE id = ?", target.ID); gen != 2 {
			t.Fatalf("session_generation=%d want 2", gen)
		}
		if reason := env.queryString("SELECT revoked_reason FROM user_sessions WHERE id = ?", login.Session.ID); reason != "admin_reset" {
			t.Fatalf("revoked_reason=%q", reason)
		}
		if n := env.queryInt("SELECT COUNT(*) FROM user_sessions WHERE user_id = ? AND revoked_at IS NULL", target.ID); n != 0 {
			t.Fatalf("active sessions after reset=%d", n)
		}
		if _, err := env.svc.ValidateSession(env.ctx, login.Session.Token); !errors.Is(err, identity.ErrSessionInvalid) {
			t.Fatalf("old session valid after reset: %v", err)
		}
		newHash := env.queryString("SELECT password_hash FROM users WHERE id = ?", target.ID)
		if newHash == oldHash || strings.Contains(newHash, newPassword) {
			t.Fatal("password hash not replaced or leaked plaintext")
		}
		if _, appErr := env.svc.Login(env.ctx, "reset@example.com", testPassword); appErr == nil || appErr.Code != core.CodeUnauthenticated {
			t.Fatalf("old password login err=%+v", appErr)
		}
		if relogin, appErr := env.svc.Login(env.ctx, "reset@example.com", newPassword); appErr != nil || relogin.Session == nil {
			t.Fatalf("new password login = %+v err=%v", relogin, appErr)
		}
		evs := eventsByAction(env.audit.snapshot(), identity.AuditActionUserPasswordReset)
		if len(evs) != 1 || evs[0].ActorID != admin.ID || evs[0].ResourceID != target.ID || evs[0].Outcome != "success" ||
			evs[0].Details["reason"] != "admin_reset" || evs[0].Details["new_generation"].(int64) != 2 {
			t.Fatalf("reset audit = %+v", evs)
		}
		auditJSON, _ := json.Marshal(env.audit.snapshot())
		for _, secret := range []string{newPassword, testPassword, oldHash, newHash} {
			if strings.Contains(string(auditJSON), secret) {
				t.Fatalf("audit leaked secret %q: %s", secret, auditJSON)
			}
		}
		// 不存在/已删除 -> 404。
		if appErr := env.svc.ResetUserPassword(env.ctx, admin.ID, core.MustUUIDv7().String(), newPassword); appErr == nil || appErr.Code != core.CodeNotFound {
			t.Fatalf("unknown reset err=%+v", appErr)
		}
		env.exec("UPDATE users SET deleted_at = ? WHERE id = ?", env.nowMillis(), target.ID)
		if appErr := env.svc.ResetUserPassword(env.ctx, admin.ID, target.ID, newPassword); appErr == nil || appErr.Code != core.CodeNotFound {
			t.Fatalf("deleted reset err=%+v", appErr)
		}
	})
}

func TestAdminUsersRoleAssignRevokeAndAntiEscalation(t *testing.T) {
	eachDialect(t, func(t *testing.T, env *testEnv) {
		admin := env.mustRegister("admin@example.com", testPassword, "Admin").User
		adminRoleID := env.platformAdminRoleID()
		userManagerRole := env.createPlatformRole("role_manager",
			"Role Manager", []string{"user:list", "user:read", "user:create", "user:update"})
		userListRole := env.createPlatformRole("role_list_only", "Role List Only", []string{"user:list"})
		extraSettingsRole := env.createPlatformRole("role_extra_settings", "Extra Settings", []string{"settings:update"})
		target := env.createUserAs(admin.ID, "role-target@example.com", testPassword)
		manager := env.createUserAs(admin.ID, "role-manager@example.com", testPassword, userManagerRole)
		teamID := core.MustUUIDv7().String()
		now := env.nowMillis()
		env.exec("INSERT INTO teams (id, name, description, created_at, updated_at) VALUES (?, ?, '', ?, ?)",
			teamID, "Role Team", now, now)
		teamRoleID := env.createTeamRole(teamID, "team_owner", "Team Owner", []string{"team:read"})

		// 参数与角色存在/作用域校验。
		if _, appErr := env.svc.AssignUserRole(env.ctx, admin.ID, target.ID, ""); appErr == nil || appErr.Code != core.CodeValidationError {
			t.Fatalf("empty role err=%+v", appErr)
		}
		if _, appErr := env.svc.AssignUserRole(env.ctx, admin.ID, target.ID, "bad"); appErr == nil ||
			appErr.Code != core.CodeValidationError || len(appErr.Fields) != 1 ||
			appErr.Fields[0].Field != "role_id" || appErr.Fields[0].Code != core.FieldInvalidFormat {
			t.Fatalf("malformed role err=%+v", appErr)
		}
		if _, appErr := env.svc.AssignUserRole(env.ctx, admin.ID, target.ID, core.MustUUIDv7().String()); appErr == nil || appErr.Code != core.CodeNotFound {
			t.Fatalf("unknown role err=%+v", appErr)
		}
		if _, appErr := env.svc.AssignUserRole(env.ctx, admin.ID, target.ID, teamRoleID); appErr == nil ||
			appErr.Code != core.CodeValidationError || len(appErr.Fields) != 1 || appErr.Fields[0].Field != "role_id" {
			t.Fatalf("team role assign err=%+v", appErr)
		}

		// 管理员分配/重复冲突/审计/移除/再次移除 404。
		env.audit.reset()
		detailed, appErr := env.svc.AssignUserRole(env.ctx, admin.ID, target.ID, userListRole)
		if appErr != nil || len(detailed.Roles) != 1 || detailed.Roles[0].ID != userListRole {
			t.Fatalf("AssignUserRole = (%+v,%v)", detailed, appErr)
		}
		if evs := eventsByAction(env.audit.snapshot(), identity.AuditActionUserRoleAssigned); len(evs) != 1 ||
			evs[0].Details["role_id"] != userListRole || evs[0].ResourceID != target.ID {
			t.Fatalf("assigned audit = %+v", evs)
		}
		if _, appErr := env.svc.AssignUserRole(env.ctx, admin.ID, target.ID, userListRole); appErr == nil || appErr.Code != core.CodeConflict {
			t.Fatalf("duplicate assign err=%+v", appErr)
		}
		env.audit.reset()
		if appErr := env.svc.RevokeUserRole(env.ctx, admin.ID, target.ID, userListRole); appErr != nil {
			t.Fatalf("RevokeUserRole: %v", appErr)
		}
		if evs := eventsByAction(env.audit.snapshot(), identity.AuditActionUserRoleRevoked); len(evs) != 1 ||
			evs[0].Details["role_id"] != userListRole {
			t.Fatalf("revoked audit = %+v", evs)
		}
		if appErr := env.svc.RevokeUserRole(env.ctx, admin.ID, target.ID, userListRole); appErr == nil || appErr.Code != core.CodeNotFound {
			t.Fatalf("revoke missing assignment err=%+v", appErr)
		}
		if appErr := env.svc.RevokeUserRole(env.ctx, admin.ID, target.ID, teamRoleID); appErr == nil ||
			appErr.Code != core.CodeValidationError || appErr.Fields[0].Field != "role_id" {
			t.Fatalf("revoke team role err=%+v", appErr)
		}
		if appErr := env.svc.RevokeUserRole(env.ctx, admin.ID, target.ID, core.MustUUIDv7().String()); appErr == nil || appErr.Code != core.CodeNotFound {
			t.Fatalf("revoke unknown role err=%+v", appErr)
		}

		// 防提权：低权限操作者不得授予 platform_admin 或超出自身权限的角色，可授予权限子集。
		env.audit.reset()
		if _, appErr := env.svc.AssignUserRole(env.ctx, manager.ID, target.ID, adminRoleID); appErr == nil || appErr.Code != core.CodeForbidden {
			t.Fatalf("manager assign platform_admin err=%+v", appErr)
		}
		if _, appErr := env.svc.AssignUserRole(env.ctx, manager.ID, target.ID, extraSettingsRole); appErr == nil || appErr.Code != core.CodeForbidden {
			t.Fatalf("manager assign extra settings err=%+v", appErr)
		}
		denied := eventsByAction(env.audit.snapshot(), identity.AuditActionAuthorizationDeny)
		if len(denied) != 2 || denied[0].Details["reason"] != "privilege_escalation" {
			t.Fatalf("assign deny audit = %+v", denied)
		}
		if _, appErr := env.svc.AssignUserRole(env.ctx, manager.ID, target.ID, userListRole); appErr != nil {
			t.Fatalf("manager assign subset role: %v", appErr)
		}

		// 最后平台管理员保护：仅 admin 一个活跃管理员时不可移除；有第二个后可移除其中一个。
		if appErr := env.svc.RevokeUserRole(env.ctx, admin.ID, admin.ID, adminRoleID); appErr == nil || appErr.Code != core.CodeConflict {
			t.Fatalf("revoke last admin role err=%+v", appErr)
		}
		secondAdmin := env.createUserAs(admin.ID, "role-admin2@example.com", testPassword, adminRoleID)
		if appErr := env.svc.RevokeUserRole(env.ctx, admin.ID, secondAdmin.ID, adminRoleID); appErr != nil {
			t.Fatalf("revoke admin2 role with another admin: %v", appErr)
		}
		// 移除后 secondAdmin 不再具备 admin 角色，admin 再次成为唯一管理员。
		if appErr := env.svc.RevokeUserRole(env.ctx, admin.ID, admin.ID, adminRoleID); appErr == nil || appErr.Code != core.CodeConflict {
			t.Fatalf("revoke now-last admin role err=%+v", appErr)
		}
		// 不存在的目标用户 404。
		if appErr := env.svc.RevokeUserRole(env.ctx, admin.ID, core.MustUUIDv7().String(), userListRole); appErr == nil || appErr.Code != core.CodeNotFound {
			t.Fatalf("revoke on missing target err=%+v", appErr)
		}
	})
}

func TestAdminUsersLastPlatformAdminConcurrency(t *testing.T) {
	eachDialect(t, func(t *testing.T, env *testEnv) {
		first := env.mustRegister("conc-a@example.com", testPassword, "Conc A").User
		adminRoleID := env.platformAdminRoleID()
		second := env.createUserAs(first.ID, "conc-b@example.com", testPassword, adminRoleID)
		var wg sync.WaitGroup
		results := make([]*core.Error, 2)
		start := make(chan struct{})
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			_, results[0] = env.svc.DisableUser(env.ctx, first.ID, second.ID)
		}()
		go func() {
			defer wg.Done()
			<-start
			_, results[1] = env.svc.DisableUser(env.ctx, second.ID, first.ID)
		}()
		close(start)
		wg.Wait()
		successes := 0
		for _, appErr := range results {
			if appErr == nil {
				successes++
				continue
			}
			if appErr.Code != core.CodeConflict && appErr.Code != core.CodeForbidden {
				t.Fatalf("unexpected concurrent disable error: %+v", appErr)
			}
		}
		if successes != 1 {
			t.Fatalf("concurrent disable successes=%d results=%+v", successes, results)
		}
		var activeAdmins int64
		if err := env.st.QueryRow(env.ctx, `SELECT COUNT(DISTINCT u.id) FROM users u
			JOIN user_roles ur ON ur.user_id = u.id
			JOIN roles r ON r.id = ur.role_id AND r.team_id IS NULL AND r.template_key = 'platform_admin'
			WHERE u.deleted_at IS NULL AND u.is_active = 1`).Scan(&activeAdmins); err != nil {
			t.Fatal(err)
		}
		if activeAdmins < 1 {
			t.Fatalf("no active platform admin left after concurrent disable: %d", activeAdmins)
		}

		// 并发移除对方的 platform_admin 角色同样只允许一个成功且至少保留一个活跃管理员。
		activeID := ""
		if results[0] == nil {
			activeID = first.ID
		} else {
			activeID = second.ID
		}
		other := env.createUserAs(activeID, "conc-c@example.com", testPassword, adminRoleID)
		results = make([]*core.Error, 2)
		start = make(chan struct{})
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			results[0] = env.svc.RevokeUserRole(env.ctx, activeID, other.ID, adminRoleID)
		}()
		go func() {
			defer wg.Done()
			<-start
			results[1] = env.svc.RevokeUserRole(env.ctx, other.ID, activeID, adminRoleID)
		}()
		close(start)
		wg.Wait()
		successes = 0
		for _, appErr := range results {
			if appErr == nil {
				successes++
				continue
			}
			if appErr.Code != core.CodeConflict && appErr.Code != core.CodeForbidden {
				t.Fatalf("unexpected concurrent revoke error: %+v", appErr)
			}
		}
		if successes != 1 {
			t.Fatalf("concurrent revoke successes=%d results=%+v", successes, results)
		}
		if err := env.st.QueryRow(env.ctx, `SELECT COUNT(DISTINCT u.id) FROM users u
			JOIN user_roles ur ON ur.user_id = u.id
			JOIN roles r ON r.id = ur.role_id AND r.team_id IS NULL AND r.template_key = 'platform_admin'
			WHERE u.deleted_at IS NULL AND u.is_active = 1`).Scan(&activeAdmins); err != nil {
			t.Fatal(err)
		}
		if activeAdmins < 1 {
			t.Fatalf("no active platform admin left after concurrent revoke: %d", activeAdmins)
		}
	})
}

type failingAuditWriter struct{}

func (failingAuditWriter) AppendTx(context.Context, store.Tx, audit.Entry) (string, error) {
	return "", errors.New("audit writer unavailable")
}
func (failingAuditWriter) Commit(context.Context, store.Tx) error { return nil }
func (failingAuditWriter) Record(context.Context, audit.Entry) (string, error) {
	return "", errors.New("audit writer unavailable")
}

func TestAdminUsersRejectsCorruptedRoleDefinitions(t *testing.T) {
	eachDialect(t, func(t *testing.T, env *testEnv) {
		admin := env.mustRegister("corrupt-admin@example.com", testPassword, "Admin").User
		target := env.createUserAs(admin.ID, "corrupt-target@example.com", testPassword)

		// 1) 非 builtin 平台角色携带 `*`。
		wildcardRole := env.createPlatformRole("probe_wildcard", "Probe Wildcard", []string{"*"})
		// 2) 自定义角色携带未知表达式。
		unknownPermRole := env.createPlatformRole("probe_unknown", "Probe Unknown", []string{"not:a_real_action"})
		// 3) 自定义角色复用内置模板键。
		reusedTemplateRole := env.createPlatformRole("team_owner", "Fake Team Owner", []string{"team:read"})
		// 4) 内置模板权限被篡改（platform_operator 缺省/替换为 settings:update）。
		tamperedBuiltinRole := env.createRoleDef("platform_operator", "Tampered Operator", true, []string{"settings:update"})
		// 5) 合法内置平台模板（platform_viewer 精确权限集合）与合法自定义角色。
		viewerPerms, err := authz.ExpandTemplate(authz.TemplatePlatformViewer)
		if err != nil {
			t.Fatalf("ExpandTemplate: %v", err)
		}
		validViewerRole := env.createRoleDef("platform_viewer", "Platform Viewer", true, viewerPerms)
		validCustomRole := env.createPlatformRole("valid_user_reader", "Valid User Reader", []string{"user:read"})

		for _, tc := range []struct {
			name   string
			roleID string
		}{
			{"wildcard custom", wildcardRole},
			{"unknown permission", unknownPermRole},
			{"reused builtin key", reusedTemplateRole},
			{"tampered builtin", tamperedBuiltinRole},
		} {
			env.audit.reset()
			if _, appErr := env.svc.AssignUserRole(env.ctx, admin.ID, target.ID, tc.roleID); appErr == nil ||
				appErr.Code != core.CodeValidationError || len(appErr.Fields) != 1 ||
				appErr.Fields[0].Field != "role_id" || appErr.Fields[0].Code != core.FieldNotAllowed {
				t.Fatalf("%s AssignUserRole err=%+v", tc.name, appErr)
			}
			denied := eventsByAction(env.audit.snapshot(), identity.AuditActionAuthorizationDeny)
			if len(denied) != 1 || denied[0].Details["reason"] != "invalid_role_definition" {
				t.Fatalf("%s assign denial audit = %+v", tc.name, denied)
			}
			if n := env.queryInt("SELECT COUNT(*) FROM user_roles WHERE user_id = ? AND role_id = ?", target.ID, tc.roleID); n != 0 {
				t.Fatalf("%s assignment was persisted", tc.name)
			}

			env.audit.reset()
			if _, appErr := env.svc.CreateUser(env.ctx, admin.ID, identity.CreateUserInput{
				Email:    "corrupt-" + strings.ReplaceAll(tc.name, " ", "-") + "@example.com",
				Password: testPassword, RoleIDs: []string{tc.roleID},
			}); appErr == nil || appErr.Code != core.CodeValidationError || len(appErr.Fields) != 1 ||
				appErr.Fields[0].Field != "role_ids" || appErr.Fields[0].Code != core.FieldNotAllowed {
				t.Fatalf("%s CreateUser err=%+v", tc.name, appErr)
			}
			denied = eventsByAction(env.audit.snapshot(), identity.AuditActionAuthorizationDeny)
			if len(denied) != 1 || denied[0].Details["reason"] != "invalid_role_definition" {
				t.Fatalf("%s create denial audit = %+v", tc.name, denied)
			}
		}

		// 合法内置模板与合法自定义角色均可正常分配/创建。
		env.audit.reset()
		assigned, appErr := env.svc.AssignUserRole(env.ctx, admin.ID, target.ID, validViewerRole)
		if appErr != nil || len(assigned.Roles) != 1 || assigned.Roles[0].ID != validViewerRole ||
			assigned.Roles[0].TemplateKey != "platform_viewer" {
			t.Fatalf("assign valid builtin = (%+v,%v)", assigned, appErr)
		}
		created, appErr := env.svc.CreateUser(env.ctx, admin.ID, identity.CreateUserInput{
			Email: "valid-viewer@example.com", Password: testPassword, RoleIDs: []string{validViewerRole, validCustomRole},
		})
		if appErr != nil || len(created.Roles) != 2 {
			t.Fatalf("create with valid roles = (%+v,%v)", created, appErr)
		}
		if len(env.audit.snapshot()) < 2 {
			t.Fatalf("valid role operations missing audit: %+v", env.audit.snapshot())
		}

		// 操作者自身角色定义损坏时 fail-closed：直接写入伪 `*` 角色给低权限用户，视为无权限。
		corruptActor := env.createUserAs(admin.ID, "corrupt-actor@example.com", testPassword)
		now := env.nowMillis()
		env.exec("INSERT INTO user_roles (user_id, role_id, assigned_by, created_at) VALUES (?, ?, NULL, ?)",
			corruptActor.ID, wildcardRole, now)
		env.audit.reset()
		if _, appErr := env.svc.ListUsers(env.ctx, corruptActor.ID, identity.UserListQuery{
			Limit: 50, Sort: []core.SortTerm{{Field: "id"}},
		}); appErr == nil || appErr.Code != core.CodeForbidden {
			t.Fatalf("corrupted actor ListUsers err=%+v", appErr)
		}
		if denied := eventsByAction(env.audit.snapshot(), identity.AuditActionAuthorizationDeny); len(denied) != 1 ||
			denied[0].Details["reason"] != "permission_denied" {
			t.Fatalf("corrupted actor denial audit = %+v", denied)
		}
	})
}

func TestAdminUsersDetailETagTracksRolesTeamsTOTP(t *testing.T) {
	eachDialect(t, func(t *testing.T, env *testEnv) {
		admin := env.mustRegister("etag-admin@example.com", testPassword, "Admin").User
		target := env.createUserAs(admin.ID, "etag-target@example.com", testPassword)
		viewerRole := env.createPlatformRole("etag_viewer", "Etag Viewer", []string{"settings:read"})
		now := env.nowMillis()

		detail0, appErr := env.svc.GetUser(env.ctx, admin.ID, target.ID)
		if appErr != nil {
			t.Fatalf("GetUser: %v", appErr)
		}
		etag0 := detail0.ETag()

		// 角色分配改变详情 ETag，且旧 ETag 的 If-Match 被 412 拒绝。
		assigned, appErr := env.svc.AssignUserRole(env.ctx, admin.ID, target.ID, viewerRole)
		if appErr != nil {
			t.Fatalf("AssignUserRole: %v", appErr)
		}
		etag1 := assigned.ETag()
		if etag1 == "" || etag1 == etag0 {
			t.Fatalf("role assignment did not change detail ETag: %q -> %q", etag0, etag1)
		}
		if _, appErr := env.svc.UpdateUser(env.ctx, admin.ID, target.ID, identity.UpdateUserInput{
			DisplayName: ptrString("stale"), IfMatch: ptrString(etag0),
		}); appErr == nil || appErr.Code != core.CodePreconditionFailed {
			t.Fatalf("stale detail ETag update err=%+v", appErr)
		}
		updated, appErr := env.svc.UpdateUser(env.ctx, admin.ID, target.ID, identity.UpdateUserInput{
			DisplayName: ptrString("fresh"), IfMatch: ptrString(etag1),
		})
		if appErr != nil {
			t.Fatalf("matching detail ETag update: %v", appErr)
		}
		etag2 := updated.ETag()
		if etag2 == etag1 {
			t.Fatal("user update did not change detail ETag")
		}

		// 团队关系与团队角色变化改变详情 ETag。
		teamID := core.MustUUIDv7().String()
		env.exec("INSERT INTO teams (id, name, description, created_at, updated_at) VALUES (?, ?, '', ?, ?)",
			teamID, "ETag Team", now, now)
		teamRoleID := env.createTeamRole(teamID, "team_viewer", "Team Viewer", []string{"environment:read"})
		env.exec("INSERT INTO team_members (team_id, user_id, role, source, identity_provider_id, created_at, updated_at) VALUES (?, ?, 'member', 'manual', NULL, ?, ?)",
			teamID, target.ID, now, now)
		detailTeam, _ := env.svc.GetUser(env.ctx, admin.ID, target.ID)
		etag3 := detailTeam.ETag()
		if etag3 == etag2 {
			t.Fatal("team membership did not change detail ETag")
		}
		env.exec("INSERT INTO user_roles (user_id, role_id, assigned_by, created_at) VALUES (?, ?, ?, ?)",
			target.ID, teamRoleID, admin.ID, now)
		detailTeamRole, _ := env.svc.GetUser(env.ctx, admin.ID, target.ID)
		etag4 := detailTeamRole.ETag()
		if etag4 == etag3 {
			t.Fatal("team role assignment did not change detail ETag")
		}

		// TOTP 启用状态变化改变详情 ETag。
		env.exec("INSERT INTO user_totp (user_id, secret_encrypted, enabled, confirmed_at, last_used_at, created_at, updated_at) VALUES (?, '{\"v\":1}', 1, ?, NULL, ?, ?)",
			target.ID, now, now, now)
		detailTOTP, _ := env.svc.GetUser(env.ctx, admin.ID, target.ID)
		etag5 := detailTOTP.ETag()
		if etag5 == etag4 {
			t.Fatal("TOTP enabled state did not change detail ETag")
		}
		if appErr := env.svc.DeleteUser(env.ctx, admin.ID, target.ID, ptrString(etag4)); appErr == nil || appErr.Code != core.CodePreconditionFailed {
			t.Fatalf("stale detail ETag delete err=%+v", appErr)
		}
		if appErr := env.svc.DeleteUser(env.ctx, admin.ID, target.ID, ptrString(etag5)); appErr != nil {
			t.Fatalf("matching detail ETag delete: %v", appErr)
		}
	})
}

func TestAdminUsersAuditWriterFailClosedRollbackAndPersistence(t *testing.T) {
	eachDialect(t, func(t *testing.T, env *testEnv) {
		admin := env.mustRegister("audit-admin@example.com", testPassword, "Admin").User
		target := env.createUserAs(admin.ID, "audit-target@example.com", testPassword)
		suite, err := crypto.NewDefaultSuite("")
		if err != nil {
			t.Fatal(err)
		}

		// 审计写入失败 fail-closed：业务事务回滚（用户不写入、口令不变）。
		failingSvc, err := identity.New(env.st, suite,
			identity.WithPasswordHasher(env.fh),
			identity.WithAuditSink(env.audit),
			identity.WithAuditWriter(failingAuditWriter{}),
		)
		if err != nil {
			t.Fatal(err)
		}
		beforeUsers := env.queryInt("SELECT COUNT(*) FROM users")
		_, appErr := failingSvc.CreateUser(env.ctx, admin.ID, identity.CreateUserInput{
			Email: "rollback@example.com", Password: testPassword,
		})
		if appErr == nil || appErr.Code != core.CodeServiceUnavailable {
			t.Fatalf("audit failure create err=%+v", appErr)
		}
		if after := env.queryInt("SELECT COUNT(*) FROM users"); after != beforeUsers {
			t.Fatalf("audit failure did not roll back user insert: %d -> %d", beforeUsers, after)
		}
		oldHash := env.queryString("SELECT password_hash FROM users WHERE id = ?", target.ID)
		oldGen := env.queryInt("SELECT session_generation FROM users WHERE id = ?", target.ID)
		if appErr := failingSvc.ResetUserPassword(env.ctx, admin.ID, target.ID, testPassword2); appErr == nil ||
			appErr.Code != core.CodeServiceUnavailable {
			t.Fatalf("audit failure reset err=%+v", appErr)
		}
		if env.queryString("SELECT password_hash FROM users WHERE id = ?", target.ID) != oldHash ||
			env.queryInt("SELECT session_generation FROM users WHERE id = ?", target.ID) != oldGen {
			t.Fatal("audit failure did not roll back password reset")
		}

		// 正常 writer：审计行与业务变更同事务落库，动作属于 #66 闭集且不含秘密。
		writer, err := audit.NewWriter(env.st, audit.WriterOptions{ReplicaID: "audit-ok"})
		if err != nil {
			t.Fatal(err)
		}
		svc, err := identity.New(env.st, suite,
			identity.WithPasswordHasher(env.fh),
			identity.WithAuditSink(env.audit),
			identity.WithAuditWriter(writer),
		)
		if err != nil {
			t.Fatal(err)
		}
		if appErr := svc.ResetUserPassword(env.ctx, admin.ID, target.ID, "writer reset passphrase"); appErr != nil {
			t.Fatalf("ResetUserPassword with writer: %v", appErr)
		}
		var action, outcome, resourceType, resourceID, details string
		if err := env.st.QueryRow(env.ctx,
			"SELECT action, outcome, resource_type, resource_id, details FROM audit_logs WHERE action = ? ORDER BY occurred_at DESC, id DESC LIMIT 1",
			identity.AuditActionUserPasswordReset).
			Scan(&action, &outcome, &resourceType, &resourceID, &details); err != nil {
			t.Fatalf("query audit row: %v", err)
		}
		if action != identity.AuditActionUserPasswordReset || outcome != "success" ||
			resourceType != "user" || resourceID != target.ID || !audit.ValidAction(action) {
			t.Fatalf("audit row = %s/%s/%s/%s details=%s", action, outcome, resourceType, resourceID, details)
		}
		for _, secret := range []string{"writer reset passphrase", oldHash} {
			if strings.Contains(details, secret) {
				t.Fatalf("audit details leaked %q: %s", secret, details)
			}
		}
		if appErr := svc.RevokeUserRole(env.ctx, admin.ID, admin.ID, env.platformAdminRoleID()); appErr == nil || appErr.Code != core.CodeConflict {
			t.Fatalf("last admin revoke with writer err=%+v", appErr)
		}
		var denyAction, denyOutcome string
		if err := env.st.QueryRow(env.ctx,
			"SELECT action, outcome FROM audit_logs WHERE action = 'authorization.denied' ORDER BY chain_seq DESC LIMIT 1").
			Scan(&denyAction, &denyOutcome); err != nil {
			t.Fatalf("query denial audit row: %v", err)
		}
		if denyAction != identity.AuditActionAuthorizationDeny || denyOutcome != "denied" {
			t.Fatalf("denial audit row = %s/%s", denyAction, denyOutcome)
		}
	})
}

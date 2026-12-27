package authzadmin_test

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/imleafz/containix/internal/audit"
	"github.com/imleafz/containix/internal/authz"
	"github.com/imleafz/containix/internal/authzadmin"
	"github.com/imleafz/containix/internal/authzengine"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/crypto"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/metrics"
	"github.com/imleafz/containix/internal/store"
	"github.com/imleafz/containix/internal/testutil/testdb"
)

func testUUID(n int) string {
	return fmt.Sprintf("019bf3d0-7c8a-7b2e-9a41-%012x", n)
}

type fixture struct {
	t       *testing.T
	st      *store.Store
	engine  *authzengine.Engine
	writer  *audit.Writer
	metrics *metrics.Baseline
	apiKeys *identity.Service
	svc     *authzadmin.Service
	seq     int
}

func newFixture(t *testing.T, db *testdb.DB) *fixture {
	t.Helper()
	st := db.Open(t)
	engine, err := authzengine.NewEngine(st)
	if err != nil {
		t.Fatal(err)
	}
	baseline := metrics.NewBaseline("test", "all", "go-test")
	writer, err := audit.NewWriter(st, audit.WriterOptions{ReplicaID: "authzadmin-test", Metrics: baseline})
	if err != nil {
		t.Fatal(err)
	}
	suite, err := crypto.NewDefaultSuite("")
	if err != nil {
		t.Fatal(err)
	}
	apiKeys, err := identity.New(st, suite,
		identity.WithAuditWriter(writer),
		identity.WithAPIKeyTeamAuthorizer(engine),
	)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := authzadmin.New(st, engine,
		authzadmin.WithAuditWriter(writer),
		authzadmin.WithTeamAPIKeyRevoker(apiKeys),
	)
	if err != nil {
		t.Fatal(err)
	}
	return &fixture{t: t, st: st, engine: engine, writer: writer, metrics: baseline, apiKeys: apiKeys, svc: svc}
}

func (f *fixture) now() int64 {
	f.t.Helper()
	now, err := f.st.CurrentMillis(context.Background())
	if err != nil {
		f.t.Fatal(err)
	}
	return now
}

func (f *fixture) exec(query string, args ...any) {
	f.t.Helper()
	if _, err := f.st.Exec(context.Background(), query, args...); err != nil {
		f.t.Fatalf("exec %q: %v", query, err)
	}
}

func (f *fixture) user(n int) string {
	f.t.Helper()
	id := testUUID(1000 + n)
	now := f.now()
	f.exec(`INSERT INTO users (id, email, display_name, password_hash, session_generation, is_active, created_at, updated_at)
		VALUES (?, ?, ?, '', 1, 1, ?, ?)`, id, fmt.Sprintf("user-%d-%d@example.com", n, f.now()), fmt.Sprintf("User %d", n), now, now)
	return id
}

func (f *fixture) env(n int) string {
	f.t.Helper()
	id := testUUID(2000 + n)
	now := f.now()
	f.exec(`INSERT INTO environments (id, name, mode, created_at, updated_at) VALUES (?, ?, 'agent', ?, ?)`,
		id, fmt.Sprintf("env-%d", n), now, now)
	return id
}

func (f *fixture) roleID(teamID *string, templateKey string) string {
	f.t.Helper()
	var id string
	var err error
	if teamID == nil {
		err = f.st.QueryRow(context.Background(),
			"SELECT id FROM roles WHERE team_id IS NULL AND template_key = ?", templateKey).Scan(&id)
	} else {
		err = f.st.QueryRow(context.Background(),
			"SELECT id FROM roles WHERE team_id = ? AND template_key = ?", *teamID, templateKey).Scan(&id)
	}
	if err != nil {
		f.t.Fatalf("roleID(%v, %s): %v", teamID, templateKey, err)
	}
	return id
}

func (f *fixture) assignRole(userID, roleID string) {
	f.t.Helper()
	f.exec("INSERT INTO user_roles (user_id, role_id, assigned_by, created_at) VALUES (?, ?, NULL, ?)",
		userID, roleID, f.now())
}

func (f *fixture) assignPlatformTemplate(userID string, key authz.TemplateKey) {
	f.t.Helper()
	f.assignRole(userID, f.roleID(nil, string(key)))
}

func (f *fixture) addMemberDirect(teamID, userID, role string) {
	f.t.Helper()
	now := f.now()
	f.exec(`INSERT INTO team_members (team_id, user_id, role, source, identity_provider_id, created_at, updated_at)
		VALUES (?, ?, ?, 'manual', NULL, ?, ?)`, teamID, userID, role, now, now)
}

func (f *fixture) grantDirect(envID, subjectType, subjectID, permission string) {
	f.t.Helper()
	now := f.now()
	f.seq++
	f.exec(`INSERT INTO environment_grants (id, env_id, subject_type, subject_id, permission, granted_by, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, NULL, ?, ?)`, testUUID(5000+f.seq), envID, subjectType, subjectID, permission, now, now)
}

func session(userID string) httpx.Principal {
	return httpx.Principal{Method: httpx.AuthMethodSession, ActorType: "user", ActorID: userID, PrincipalID: "sess-" + userID}
}

func (f *fixture) auditActions() []string {
	f.t.Helper()
	rows, err := f.st.Query(context.Background(), "SELECT action FROM audit_logs ORDER BY occurred_at ASC, chain_seq ASC")
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var actions []string
	for rows.Next() {
		var action string
		if err := rows.Scan(&action); err != nil {
			f.t.Fatal(err)
		}
		actions = append(actions, action)
	}
	if err := rows.Err(); err != nil {
		f.t.Fatal(err)
	}
	return actions
}

func containsAction(actions []string, want string) bool {
	for _, action := range actions {
		if action == want {
			return true
		}
	}
	return false
}

func TestTeamRoleMemberCRUDAndProtectionsDualDialect(t *testing.T) {
	testdb.EachDialect(t, func(t *testing.T, db *testdb.DB) {
		f := newFixture(t, db)
		ctx := context.Background()
		admin, helper, owner, member, outsider := f.user(1), f.user(2), f.user(3), f.user(4), f.user(5)
		f.assignPlatformTemplate(admin, authz.TemplatePlatformAdmin)

		// 平台内置模板角色已物化，GET /roles（平台作用域）包含内置模板与权限。
		roles, appErr := f.svc.ListRoles(ctx, session(admin), nil, 50, 0)
		if appErr != nil {
			t.Fatalf("ListRoles platform: %v", appErr)
		}
		keys := map[string]bool{}
		for _, role := range roles.Items {
			keys[role.TemplateKey] = true
			if len(role.Permissions) == 0 {
				t.Fatalf("builtin role %s missing permissions", role.TemplateKey)
			}
		}
		for _, want := range []string{"platform_admin", "platform_operator", "platform_viewer"} {
			if !keys[want] {
				t.Fatalf("ListRoles missing builtin %s: %+v", want, keys)
			}
		}

		// 创建团队：201 语义由 API 负责，服务返回详情含空成员；重名 409。
		detail, appErr := f.svc.CreateTeam(ctx, session(admin), authzadmin.CreateTeamInput{Name: " Alpha ", Description: "desc"})
		if appErr != nil {
			t.Fatalf("CreateTeam: %v", appErr)
		}
		if detail.Name != "Alpha" || detail.Description != "desc" || len(detail.Members) != 0 {
			t.Fatalf("team detail = %+v", detail)
		}
		teamID := detail.ID
		if _, appErr := f.svc.CreateTeam(ctx, session(admin), authzadmin.CreateTeamInput{Name: "Alpha"}); appErr == nil || appErr.Code != core.CodeConflict {
			t.Fatalf("duplicate team = %v, want 409 conflict", appErr)
		}
		// 非平台创建者被拒绝。
		if _, appErr := f.svc.CreateTeam(ctx, session(outsider), authzadmin.CreateTeamInput{Name: "Beta"}); appErr == nil || appErr.Code != core.CodeForbidden {
			t.Fatalf("outsider create team = %v, want 403", appErr)
		}

		// 团队创建时物化三个团队内置角色。
		teamRoles, appErr := f.svc.ListRoles(ctx, session(admin), &teamID, 50, 0)
		if appErr != nil {
			t.Fatalf("ListRoles team: %v", appErr)
		}
		if len(teamRoles.Items) != 3 {
			t.Fatalf("team builtin roles = %d, want 3", len(teamRoles.Items))
		}

		// 添加 owner：自动分配内置 team_owner 角色。
		ownerMember, appErr := f.svc.AddTeamMember(ctx, session(admin), teamID, authzadmin.AddTeamMemberInput{
			UserID: owner, Role: "owner",
		})
		if appErr != nil {
			t.Fatalf("AddTeamMember owner: %v", appErr)
		}
		if ownerMember.Role != "owner" || len(ownerMember.Roles) != 1 || ownerMember.Roles[0].TemplateKey != "team_owner" {
			t.Fatalf("owner member = %+v", ownerMember)
		}
		// 添加普通 member（无默认角色）；重复成员 409。
		memberRow, appErr := f.svc.AddTeamMember(ctx, session(admin), teamID, authzadmin.AddTeamMemberInput{
			UserID: member,
		})
		if appErr != nil || memberRow.Role != "member" || len(memberRow.Roles) != 0 {
			t.Fatalf("member add = %+v err=%v", memberRow, appErr)
		}
		if _, appErr := f.svc.AddTeamMember(ctx, session(admin), teamID, authzadmin.AddTeamMemberInput{UserID: member}); appErr == nil || appErr.Code != core.CodeConflict {
			t.Fatalf("duplicate member = %v, want 409", appErr)
		}
		// 不存在的用户 422。
		if _, appErr := f.svc.AddTeamMember(ctx, session(admin), teamID, authzadmin.AddTeamMemberInput{UserID: testUUID(9999)}); appErr == nil || appErr.Code != core.CodeValidationError {
			t.Fatalf("add missing user = %v, want 422", appErr)
		}

		// 团队 owner（凭 team_owner 模板）可管理成员与角色，不能含平台专属动作。
		if _, appErr := f.svc.CreateRole(ctx, session(owner), authzadmin.CreateRoleInput{
			TeamID: &teamID, Name: "custom-operator", Permissions: []string{"container:read", "container:use"},
		}); appErr != nil {
			t.Fatalf("owner create custom role: %v", appErr)
		}
		for _, bad := range [][]string{{"*"}, {"config:share"}, {"secret:share"}, {"environment:manage"}, {"user:list"}} {
			_, err := f.svc.CreateRole(ctx, session(owner), authzadmin.CreateRoleInput{
				TeamID: &teamID, Name: "bad", Permissions: bad,
			})
			if err == nil || err.Code != core.CodeValidationError {
				t.Fatalf("owner create bad role %v = %v, want 422", bad, err)
			}
		}
		// 团队 owner 不能创建平台角色，也不能管理其他团队。
		if _, appErr := f.svc.CreateRole(ctx, session(owner), authzadmin.CreateRoleInput{
			Name: "plat", Permissions: []string{"settings:read"},
		}); appErr == nil || appErr.Code != core.CodeForbidden {
			t.Fatalf("team owner create platform role = %v, want 403", appErr)
		}

		// 防提权：仅有 membership:manage 的自定义团队角色不能创建超出自身权限的角色。
		limitedRole, appErr := f.svc.CreateRole(ctx, session(admin), authzadmin.CreateRoleInput{
			TeamID: &teamID, Name: "limited", Permissions: []string{"membership:manage", "team:read"},
		})
		if appErr != nil {
			t.Fatalf("admin create limited role: %v", appErr)
		}
		if _, appErr := f.svc.AddTeamMember(ctx, session(admin), teamID, authzadmin.AddTeamMemberInput{
			UserID: helper, Role: "member", RoleIDs: &[]string{limitedRole.ID},
		}); appErr != nil {
			t.Fatalf("add limited helper: %v", appErr)
		}
		if _, appErr := f.svc.CreateRole(ctx, session(helper), authzadmin.CreateRoleInput{
			TeamID: &teamID, Name: "escalated", Permissions: []string{"container:delete"},
		}); appErr == nil || appErr.Code != core.CodeValidationError {
			t.Fatalf("helper escalation = %v, want 422", appErr)
		}
		// 但 helper 可以创建自身权限子集角色。
		subRole, appErr := f.svc.CreateRole(ctx, session(helper), authzadmin.CreateRoleInput{
			TeamID: &teamID, Name: "sub", Permissions: []string{"team:read"},
		})
		if appErr != nil {
			t.Fatalf("helper create subset role: %v", appErr)
		}

		// 内置模板只读：PATCH/DELETE 403；自定义角色可更新/删除，仍被引用删除 409。
		builtinID := f.roleID(&teamID, "team_owner")
		if _, _, appErr := f.svc.UpdateRole(ctx, session(owner), builtinID, authzadmin.UpdateRoleInput{
			Description: strPtr("nope"),
		}); appErr == nil || appErr.Code != core.CodeForbidden {
			t.Fatalf("update builtin role = %v, want 403", appErr)
		}
		if appErr := f.svc.DeleteRole(ctx, session(owner), builtinID, nil); appErr == nil || appErr.Code != core.CodeForbidden {
			t.Fatalf("delete builtin role = %v, want 403", appErr)
		}
		if appErr := f.svc.DeleteRole(ctx, session(owner), limitedRole.ID, nil); appErr == nil || appErr.Code != core.CodeConflict {
			t.Fatalf("delete referenced role = %v, want 409", appErr)
		}
		updated, etag, appErr := f.svc.UpdateRole(ctx, session(owner), subRole.ID, authzadmin.UpdateRoleInput{
			Description: strPtr("updated"), IfMatch: strPtr(authzadmin.RoleETag(subRole)),
		})
		if appErr != nil {
			t.Fatalf("update custom role: %v", appErr)
		}
		if updated.Description != "updated" || etag == "" || etag == authzadmin.RoleETag(subRole) {
			t.Fatalf("updated role = %+v etag=%q", updated, etag)
		}
		if _, _, appErr := f.svc.UpdateRole(ctx, session(owner), subRole.ID, authzadmin.UpdateRoleInput{
			Description: strPtr("stale"), IfMatch: strPtr(authzadmin.RoleETag(subRole)),
		}); appErr == nil || appErr.Code != core.CodePreconditionFailed {
			t.Fatalf("stale role update = %v, want 412", appErr)
		}
		if appErr := f.svc.DeleteRole(ctx, session(owner), subRole.ID, &etag); appErr != nil {
			t.Fatalf("delete custom role: %v", appErr)
		}

		// 最后 owner 保护：不能降级/移除唯一 owner。
		if _, appErr := f.svc.UpdateTeamMember(ctx, session(admin), teamID, owner, authzadmin.UpdateTeamMemberInput{
			Role: strPtr("member"),
		}); appErr == nil || appErr.Code != core.CodeConflict || !strings.Contains(fmt.Sprint(appErr.Data), "last_team_owner") {
			t.Fatalf("demote last owner = %v, want 409 last_team_owner", appErr)
		}
		if appErr := f.svc.RemoveTeamMember(ctx, session(admin), teamID, owner); appErr == nil || appErr.Code != core.CodeConflict {
			t.Fatalf("remove last owner = %v, want 409", appErr)
		}
		// 提升第二个 owner 后可降级原 owner。
		if _, appErr := f.svc.UpdateTeamMember(ctx, session(admin), teamID, member, authzadmin.UpdateTeamMemberInput{
			Role: strPtr("owner"),
		}); appErr != nil {
			t.Fatalf("promote second owner: %v", appErr)
		}
		if _, appErr := f.svc.UpdateTeamMember(ctx, session(admin), teamID, owner, authzadmin.UpdateTeamMemberInput{
			Role: strPtr("member"),
		}); appErr != nil {
			t.Fatalf("demote owner with second owner: %v", appErr)
		}
		// 成员降级时自动移除 team_owner 角色。
		var ownerRoles int
		if err := f.st.QueryRow(context.Background(),
			"SELECT COUNT(*) FROM user_roles WHERE user_id = ? AND role_id = ?", owner, builtinID).Scan(&ownerRoles); err != nil {
			t.Fatal(err)
		}
		if ownerRoles != 0 {
			t.Fatalf("demoted owner still has team_owner role: %d", ownerRoles)
		}
		// 移除成员清理其团队角色。
		limitedID := limitedRole.ID
		if appErr := f.svc.RemoveTeamMember(ctx, session(admin), teamID, helper); appErr != nil {
			t.Fatalf("remove helper: %v", appErr)
		}
		var helperRoles int
		if err := f.st.QueryRow(context.Background(),
			"SELECT COUNT(*) FROM user_roles WHERE user_id = ? AND role_id = ?", helper, limitedID).Scan(&helperRoles); err != nil {
			t.Fatal(err)
		}
		if helperRoles != 0 {
			t.Fatalf("removed member still has team role: %d", helperRoles)
		}

		// 团队更新与 ETag。
		got, teamETag, appErr := f.svc.GetTeam(ctx, session(admin), teamID)
		if appErr != nil || got.Name != "Alpha" || teamETag == "" {
			t.Fatalf("GetTeam = %+v etag=%q err=%v", got, teamETag, appErr)
		}
		updatedTeam, newTeamETag, appErr := f.svc.UpdateTeam(ctx, session(admin), teamID, authzadmin.UpdateTeamInput{
			Description: strPtr("changed"), IfMatch: &teamETag,
		})
		if appErr != nil || updatedTeam.Description != "changed" || newTeamETag == teamETag {
			t.Fatalf("UpdateTeam = %+v etag=%q err=%v", updatedTeam, newTeamETag, appErr)
		}
		if _, _, appErr := f.svc.UpdateTeam(ctx, session(admin), teamID, authzadmin.UpdateTeamInput{
			Description: strPtr("stale"), IfMatch: &teamETag,
		}); appErr == nil || appErr.Code != core.CodePreconditionFailed {
			t.Fatalf("stale team update = %v, want 412", appErr)
		}

		// 团队删除：软删除、吊销团队 API Key 并保留历史、清理成员/角色/授权/共享并写审计。
		envID := f.env(1)
		f.grantDirect(envID, "team", teamID, "environment:read")
		now := f.now()
		keyID := testUUID(7001)
		f.exec(`INSERT INTO api_keys
			(id, scope, owner_user_id, team_id, name, token_prefix, token_hash, permissions, expires_at, last_used_at, revoked_at, revoked_reason, created_at, updated_at)
			VALUES (?, 'team', ?, ?, 'team key', 'cnx_12345678', 'hash-team-key', '["team:read"]', NULL, NULL, NULL, NULL, ?, ?)`,
			keyID, owner, teamID, now, now)
		successBefore := f.metrics.AuditWrites.Value("success")
		if appErr := f.svc.DeleteTeam(ctx, session(admin), teamID, &newTeamETag); appErr != nil {
			t.Fatalf("DeleteTeam: %v", appErr)
		}
		if successAfter := f.metrics.AuditWrites.Value("success"); successAfter != successBefore+1 {
			t.Fatalf("team deletion shared audit success metric delta = %v, want 1", successAfter-successBefore)
		}
		if _, _, appErr := f.svc.GetTeam(ctx, session(admin), teamID); appErr == nil || appErr.Code != core.CodeNotFound {
			t.Fatalf("GetTeam after delete = %v, want 404", appErr)
		}
		if appErr := f.svc.DeleteTeam(ctx, session(admin), teamID, nil); appErr == nil || appErr.Code != core.CodeNotFound {
			t.Fatalf("repeat DeleteTeam = %v, want 404", appErr)
		}
		var deletedAt int64
		if err := f.st.QueryRow(context.Background(), "SELECT deleted_at FROM teams WHERE id = ?", teamID).Scan(&deletedAt); err != nil || deletedAt == 0 {
			t.Fatalf("team deleted_at = %d err=%v", deletedAt, err)
		}
		var revokedReason string
		if err := f.st.QueryRow(context.Background(), "SELECT revoked_reason FROM api_keys WHERE id = ?", keyID).Scan(&revokedReason); err != nil || revokedReason != "team_deleted" {
			t.Fatalf("team key revoked_reason = %q err=%v", revokedReason, err)
		}
		// #63 真实事务内吊销钩子恰好写一条 batch_revoked 审计（actor=操作者用户、resource=api_key），
		// 且与 team.deleted 共享同一 audit.Writer.Commit（上方成功指标仅 +1）。
		var batchCount int
		var batchActorType, batchTeamID, batchDetails string
		var batchActorID, batchResourceID *string
		if err := f.st.QueryRow(context.Background(),
			`SELECT COUNT(*), MAX(actor_type), MAX(actor_id), MAX(resource_id), MAX(team_id), MAX(details)
			 FROM audit_logs WHERE action = 'auth.api_key.batch_revoked' AND resource_id = ?`, keyID).
			Scan(&batchCount, &batchActorType, &batchActorID, &batchResourceID, &batchTeamID, &batchDetails); err != nil {
			t.Fatal(err)
		}
		if batchCount != 1 || batchActorType != "user" || batchActorID == nil || *batchActorID != admin ||
			batchResourceID == nil || *batchResourceID != keyID || batchTeamID != teamID ||
			!strings.Contains(batchDetails, `"revoked_reason":"team_deleted"`) || !strings.Contains(batchDetails, `"scope":"team"`) {
			t.Fatalf("batch_revoked audit = count=%d actor=%s/%v resource=%v team=%q details=%s",
				batchCount, batchActorType, batchActorID, batchResourceID, batchTeamID, batchDetails)
		}
		var members, cleanRoles, grants int
		_ = f.st.QueryRow(context.Background(), "SELECT COUNT(*) FROM team_members WHERE team_id = ?", teamID).Scan(&members)
		_ = f.st.QueryRow(context.Background(), "SELECT COUNT(*) FROM roles WHERE team_id = ?", teamID).Scan(&cleanRoles)
		_ = f.st.QueryRow(context.Background(), "SELECT COUNT(*) FROM environment_grants WHERE subject_type = 'team' AND subject_id = ?", teamID).Scan(&grants)
		if members != 0 || cleanRoles != 0 || grants != 0 {
			t.Fatalf("team cleanup members=%d roles=%d grants=%d", members, cleanRoles, grants)
		}
		actions := f.auditActions()
		for _, want := range []string{
			"team.created", "team.membership.added", "role.created", "role.updated", "role.deleted",
			"team.membership.role_changed", "team.membership.removed", "team.updated",
			"auth.api_key.batch_revoked", "team.deleted", "authorization.denied",
		} {
			if !containsAction(actions, want) {
				t.Errorf("audit actions missing %q: %v", want, actions)
			}
		}
	})
}

func TestConcurrentTeamNameConflictAndLastOwnerRaceDualDialect(t *testing.T) {
	testdb.EachDialect(t, func(t *testing.T, db *testdb.DB) {
		f := newFixture(t, db)
		ctx := context.Background()
		admin := f.user(1)
		f.assignPlatformTemplate(admin, authz.TemplatePlatformAdmin)

		// 并发同名创建：恰好一个成功，其余 409。
		var wg sync.WaitGroup
		results := make([]*core.Error, 4)
		for i := range results {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				_, results[i] = f.svc.CreateTeam(ctx, session(admin), authzadmin.CreateTeamInput{Name: "RaceTeam"})
			}(i)
		}
		wg.Wait()
		success := 0
		conflicts := 0
		for _, err := range results {
			switch {
			case err == nil:
				success++
			case err.Code == core.CodeConflict:
				conflicts++
			default:
				t.Fatalf("unexpected concurrent create error: %v", err)
			}
		}
		if success != 1 || conflicts != len(results)-1 {
			t.Fatalf("concurrent create success=%d conflicts=%d", success, conflicts)
		}

		// 两个 owner 并发互相降级/移除：至多一个成功，至少保留一个 owner。
		detail, appErr := f.svc.CreateTeam(ctx, session(admin), authzadmin.CreateTeamInput{Name: "Owners"})
		if appErr != nil {
			t.Fatal(appErr)
		}
		teamID := detail.ID
		ownerA, ownerB := f.user(2), f.user(3)
		for _, owner := range []string{ownerA, ownerB} {
			if _, appErr := f.svc.AddTeamMember(ctx, session(admin), teamID, authzadmin.AddTeamMemberInput{
				UserID: owner, Role: "owner",
			}); appErr != nil {
				t.Fatal(appErr)
			}
		}
		var raceWG sync.WaitGroup
		errs := make([]*core.Error, 2)
		raceWG.Add(2)
		go func() {
			defer raceWG.Done()
			errs[0] = f.svc.RemoveTeamMember(ctx, session(admin), teamID, ownerA)
		}()
		go func() {
			defer raceWG.Done()
			errs[1] = f.svc.RemoveTeamMember(ctx, session(admin), teamID, ownerB)
		}()
		raceWG.Wait()
		okCount := 0
		for _, err := range errs {
			if err == nil {
				okCount++
			} else if err.Code != core.CodeConflict {
				t.Fatalf("unexpected concurrent owner removal error: %v", err)
			}
		}
		var owners int
		if err := f.st.QueryRow(context.Background(),
			"SELECT COUNT(*) FROM team_members WHERE team_id = ? AND role = 'owner'", teamID).Scan(&owners); err != nil {
			t.Fatal(err)
		}
		if owners < 1 {
			t.Fatalf("last owner protection violated: owners=%d", owners)
		}
		if owners == 1 && okCount > 1 {
			t.Fatalf("both removals succeeded leaving one owner? ok=%d", okCount)
		}
	})
}

func TestAuditRollbackOnWriterFailureDualDialect(t *testing.T) {
	testdb.EachDialect(t, func(t *testing.T, db *testdb.DB) {
		f := newFixture(t, db)
		ctx := context.Background()
		admin := f.user(1)
		f.assignPlatformTemplate(admin, authz.TemplatePlatformAdmin)

		failing := &failingWriter{inner: f.writer, failAction: "team.created"}
		failingSvc, err := authzadmin.New(f.st, f.engine,
			authzadmin.WithAuditWriter(failing),
			authzadmin.WithTeamAPIKeyRevoker(f.apiKeys),
		)
		if err != nil {
			t.Fatal(err)
		}
		if _, appErr := failingSvc.CreateTeam(ctx, session(admin), authzadmin.CreateTeamInput{Name: "Rollback"}); appErr == nil || appErr.Code != core.CodeServiceUnavailable {
			t.Fatalf("CreateTeam with audit failure = %v, want 503", appErr)
		}
		var count int
		if err := f.st.QueryRow(ctx, "SELECT COUNT(*) FROM teams WHERE name = 'Rollback'").Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 0 {
			t.Fatalf("audit failure did not roll back team insert: count=%d", count)
		}
		var rollbackRoles int
		if err := f.st.QueryRow(ctx, "SELECT COUNT(*) FROM roles WHERE name = 'Rollback'").Scan(&rollbackRoles); err != nil {
			t.Fatal(err)
		}
		if rollbackRoles != 0 {
			t.Fatalf("unexpected rollback roles: %d", rollbackRoles)
		}
	})
}

type failingWriter struct {
	inner      authzadmin.AuditWriter
	failAction string
}

func (w *failingWriter) AppendTx(ctx context.Context, tx store.Tx, entry audit.Entry) (string, error) {
	if entry.Action == w.failAction {
		return "", errors.New("audit backend down")
	}
	return w.inner.AppendTx(ctx, tx, entry)
}

func (w *failingWriter) Commit(ctx context.Context, tx store.Tx) error {
	return w.inner.Commit(ctx, tx)
}

func (w *failingWriter) Record(ctx context.Context, entry audit.Entry) (string, error) {
	if entry.Action == w.failAction {
		return "", errors.New("audit backend down")
	}
	return w.inner.Record(ctx, entry)
}

func strPtr(v string) *string { return &v }

func TestEnvironmentGrantsTagsBatchExceptionsAndRuntimeSemanticsDualDialect(t *testing.T) {
	testdb.EachDialect(t, func(t *testing.T, db *testdb.DB) {
		f := newFixture(t, db)
		ctx := context.Background()
		admin, operator, teamOwner, teamMember := f.user(1), f.user(2), f.user(3), f.user(4)
		f.assignPlatformTemplate(admin, authz.TemplatePlatformAdmin)
		f.assignPlatformTemplate(operator, authz.TemplatePlatformOperator)
		env1, env2, env3 := f.env(1), f.env(2), f.env(3)
		teamID := testUUID(3001)
		now := f.now()
		f.exec("INSERT INTO teams (id, name, created_at, updated_at) VALUES (?, 'grant-team', ?, ?)", teamID, now, now)
		f.addMemberDirect(teamID, teamOwner, "owner")
		f.addMemberDirect(teamID, teamMember, "member")
		// 用服务创建团队角色需要团队存在内置模板；直接创建自定义角色并授权。
		tmplRoleID := testUUID(3101)
		f.exec(`INSERT INTO roles (id, team_id, template_key, name, description, is_builtin, created_at, updated_at)
			VALUES (?, ?, 'custom_member', 'member-custom', '', 0, ?, ?)`, tmplRoleID, teamID, now, now)
		for _, perm := range []string{"environment:read", "container:read", "role:list"} {
			f.exec("INSERT INTO role_permissions (role_id, permission) VALUES (?, ?)", tmplRoleID, perm)
		}
		f.assignRole(teamMember, tmplRoleID)

		// 创建授权边：权限必须是范围级别；写需要平台专属 environment:manage 动作。
		if _, appErr := f.svc.CreateGrant(ctx, session(teamOwner), env1, authzadmin.CreateGrantInput{
			SubjectType: "team", SubjectID: teamID, Permission: "environment:read",
		}); appErr == nil || appErr.Code != core.CodeForbidden {
			t.Fatalf("team owner create grant = %v, want 403", appErr)
		}
		for _, bad := range []string{"environment:list", "container:read", "*", ""} {
			if _, appErr := f.svc.CreateGrant(ctx, session(admin), env1, authzadmin.CreateGrantInput{
				SubjectType: "team", SubjectID: teamID, Permission: bad,
			}); appErr == nil || appErr.Code != core.CodeValidationError {
				t.Fatalf("invalid grant permission %q = %v, want 422", bad, appErr)
			}
		}
		if _, appErr := f.svc.CreateGrant(ctx, session(admin), env1, authzadmin.CreateGrantInput{
			SubjectType: "team", SubjectID: testUUID(9999), Permission: "environment:read",
		}); appErr == nil || appErr.Code != core.CodeValidationError {
			t.Fatalf("missing subject grant = %v, want 422", appErr)
		}
		grant, appErr := f.svc.CreateGrant(ctx, session(admin), env1, authzadmin.CreateGrantInput{
			SubjectType: "team", SubjectID: teamID, Permission: "environment:use",
		})
		if appErr != nil {
			t.Fatalf("CreateGrant: %v", appErr)
		}
		if _, appErr := f.svc.CreateGrant(ctx, session(admin), env1, authzadmin.CreateGrantInput{
			SubjectType: "team", SubjectID: teamID, Permission: "environment:use",
		}); appErr == nil || appErr.Code != core.CodeConflict {
			t.Fatalf("duplicate grant = %v, want 409", appErr)
		}
		// 运行时求值：团队通道 grant 生效。
		if err := f.engine.AuthorizeEnvironment(ctx, session(teamMember), env1, "container:read", authz.ScopeLevelRead); err != nil {
			t.Fatalf("grant not effective: %v", err)
		}
		// 平台 operator 拥有全局环境范围与 environment:read 但缺少 environment:manage 动作：不能创建授权边。
		if _, appErr := f.svc.CreateGrant(ctx, session(operator), env2, authzadmin.CreateGrantInput{
			SubjectType: "team", SubjectID: teamID, Permission: "environment:read",
		}); appErr == nil || appErr.Code != core.CodeForbidden {
			t.Fatalf("platform operator create grant = %v, want 403", appErr)
		}
		// 读取授权边：团队 read 级别不足；团队 manage 级别 + environment:read 可读；平台角色全局范围可读。
		if _, appErr := f.svc.ListGrants(ctx, session(teamMember), env1, 50, 0); appErr == nil || appErr.Code != core.CodeForbidden {
			t.Fatalf("team read-level list grants = %v, want 403", appErr)
		}
		if _, appErr := f.svc.ListGrants(ctx, session(operator), env1, 50, 0); appErr != nil {
			t.Fatalf("platform operator list grants: %v", appErr)
		}
		if _, appErr := f.svc.ListGrants(ctx, session(admin), env1, 50, 0); appErr != nil {
			t.Fatalf("admin list grants: %v", appErr)
		}
		// 平台 admin 删除授权边；不存在/错误 env 404。
		if appErr := f.svc.DeleteGrant(ctx, session(admin), env2, grant.ID); appErr == nil || appErr.Code != core.CodeNotFound {
			t.Fatalf("delete grant wrong env = %v, want 404", appErr)
		}
		if appErr := f.svc.DeleteGrant(ctx, session(admin), env1, grant.ID); appErr != nil {
			t.Fatalf("DeleteGrant: %v", appErr)
		}
		if err := f.engine.AuthorizeEnvironment(ctx, session(teamMember), env1, "container:read", authz.ScopeLevelRead); err == nil || !strings.Contains(err.Error(), "Forbidden") {
			// 403 通过 code 判定
			if core.CodeOf(err) != core.CodeForbidden {
				t.Fatalf("revoked grant still effective: %v", err)
			}
		}

		// 环境标签：PUT 需要 environment:update 动作 + manage 范围级别；etag_required。
		if _, _, appErr := f.svc.PutTags(ctx, session(operator), env1, authzadmin.PutTagsInput{Tags: []string{"Prod", "EU"}}); appErr == nil || appErr.Code != core.CodePreconditionRequired {
			t.Fatalf("PutTags missing If-Match = %v, want 428", appErr)
		}
		if _, _, appErr := f.svc.PutTags(ctx, session(operator), env1, authzadmin.PutTagsInput{
			Tags: []string{"Prod", "EU"}, IfMatch: strPtr(`"wrong"`),
		}); appErr == nil || appErr.Code != core.CodePreconditionFailed {
			t.Fatalf("PutTags bad If-Match = %v, want 412", appErr)
		}
		_, etag, appErr := f.svc.GetTags(ctx, session(operator), env1)
		if appErr != nil {
			t.Fatalf("GetTags: %v", appErr)
		}
		tags, putETag, appErr := f.svc.PutTags(ctx, session(operator), env1, authzadmin.PutTagsInput{
			Tags: []string{"Prod", "EU"}, IfMatch: &etag,
		})
		if appErr != nil {
			t.Fatalf("PutTags: %v", appErr)
		}
		if len(tags.Tags) != 2 || tags.Tags[0] != "eu" || tags.Tags[1] != "prod" || putETag == etag {
			t.Fatalf("tags = %+v etag=%q", tags, putETag)
		}
		if _, _, appErr := f.svc.GetTags(ctx, session(operator), env1); appErr != nil {
			t.Fatalf("GetTags after put: %v", appErr)
		}
		// 团队 read 级别不能读标签敏感页；团队 manage 例外后可读。
		if _, _, appErr := f.svc.GetTags(ctx, session(teamMember), env1); appErr == nil || appErr.Code != core.CodeForbidden {
			t.Fatalf("team read-level GetTags = %v, want 403", appErr)
		}
		// 给 env2 加相同标签，env3 不加；tags 本身不参与运行时授权。
		f.exec("INSERT INTO environment_tags (env_id, tag, created_at) VALUES (?, 'prod', ?)", env2, f.now())
		f.exec("INSERT INTO environment_tags (env_id, tag, created_at) VALUES (?, 'eu', ?)", env2, f.now())
		if err := f.engine.AuthorizeEnvironment(ctx, session(teamMember), env2, "container:read", authz.ScopeLevelRead); core.CodeOf(err) != core.CodeForbidden {
			t.Fatalf("tag granted runtime scope unexpectedly: %v", err)
		}
		// 平台 operator 有 environment:manage 动作吗？没有：批量授权应 403。
		if _, appErr := f.svc.BatchGrants(ctx, session(operator), env1, authzadmin.BatchGrantsInput{
			Tags: []string{"prod"}, SubjectType: "team", SubjectID: teamID, Permission: "environment:read", Action: "grant",
		}); appErr == nil || appErr.Code != core.CodeForbidden {
			t.Fatalf("operator batch grant = %v, want 403", appErr)
		}
		// admin 批量授权 prod 标签匹配 env1/env2，物化环境授权边（并写审计）。
		batchData, appErr := f.svc.BatchGrants(ctx, session(admin), env1, authzadmin.BatchGrantsInput{
			Tags: []string{"prod"}, SubjectType: "team", SubjectID: teamID, Permission: "environment:read", Action: "grant",
		})
		if appErr != nil {
			t.Fatalf("BatchGrants grant: %v", appErr)
		}
		if batchData.Summary.Total != 2 || batchData.Summary.Succeeded != 2 || batchData.Summary.Failed != 0 {
			t.Fatalf("batch grant summary = %+v", batchData.Summary)
		}
		for _, envID := range []string{env1, env2} {
			if err := f.engine.AuthorizeEnvironment(ctx, session(teamMember), envID, "container:read", authz.ScopeLevelRead); err != nil {
				t.Fatalf("batch grant not effective on %s: %v", envID, err)
			}
		}
		if err := f.engine.AuthorizeEnvironment(ctx, session(teamMember), env3, "container:read", authz.ScopeLevelRead); core.CodeOf(err) != core.CodeForbidden {
			t.Fatalf("env3 without tag unexpectedly granted: %v", err)
		}
		// 批量撤销 prod 标签：移除环境授权边。
		batchData, appErr = f.svc.BatchGrants(ctx, session(admin), env1, authzadmin.BatchGrantsInput{
			Tag: "prod", SubjectType: "team", SubjectID: teamID, Permission: "environment:read", Action: "revoke",
		})
		if appErr != nil || batchData.Summary.Succeeded != 2 {
			t.Fatalf("BatchGrants revoke = %+v err=%v", batchData, appErr)
		}
		if err := f.engine.AuthorizeEnvironment(ctx, session(teamMember), env1, "container:read", authz.ScopeLevelRead); core.CodeOf(err) != core.CodeForbidden {
			t.Fatalf("batch revoke not effective env1: %v", err)
		}
		if err := f.engine.AuthorizeEnvironment(ctx, session(teamMember), env2, "container:read", authz.ScopeLevelRead); core.CodeOf(err) != core.CodeForbidden {
			t.Fatalf("batch revoke not effective env2: %v", err)
		}
		// 非法批量字段。
		if _, appErr := f.svc.BatchGrants(ctx, session(admin), env1, authzadmin.BatchGrantsInput{
			Tags: []string{"prod"}, SubjectType: "team", SubjectID: teamID, Permission: "environment:read", Action: "bogus",
		}); appErr == nil || appErr.Code != core.CodeValidationError {
			t.Fatalf("invalid batch action = %v, want 422", appErr)
		}

		// 限时例外：必须未来到期与 reason；写为平台专属动作。
		past := core.Millis(f.now() - 1000)
		if _, appErr := f.svc.CreateException(ctx, session(admin), env1, authzadmin.CreateExceptionInput{
			SubjectType: "team", SubjectID: teamID, Permission: "environment:use", Reason: "temp", ExpiresAt: past,
		}); appErr == nil || appErr.Code != core.CodeValidationError {
			t.Fatalf("past exception = %v, want 422", appErr)
		}
		if _, appErr := f.svc.CreateException(ctx, session(admin), env1, authzadmin.CreateExceptionInput{
			SubjectType: "team", SubjectID: teamID, Permission: "environment:use", Reason: "", ExpiresAt: past.Add(3600_000_000_000),
		}); appErr == nil || appErr.Code != core.CodeValidationError {
			t.Fatalf("empty reason exception = %v, want 422", appErr)
		}
		future := core.Millis(f.now() + 3_600_000)
		if _, appErr := f.svc.CreateException(ctx, session(teamOwner), env1, authzadmin.CreateExceptionInput{
			SubjectType: "team", SubjectID: teamID, Permission: "environment:use", Reason: "temp", ExpiresAt: future,
		}); appErr == nil || appErr.Code != core.CodeForbidden {
			t.Fatalf("team owner create exception = %v, want 403", appErr)
		}
		exc, appErr := f.svc.CreateException(ctx, session(admin), env1, authzadmin.CreateExceptionInput{
			SubjectType: "team", SubjectID: teamID, Permission: "environment:use", Reason: "break-glass window", ExpiresAt: future,
		})
		if appErr != nil {
			t.Fatalf("CreateException: %v", appErr)
		}
		if err := f.engine.AuthorizeEnvironment(ctx, session(teamMember), env1, "container:read", authz.ScopeLevelUse); err != nil {
			t.Fatalf("exception not effective: %v", err)
		}
		// 读取例外敏感页：团队 read 级别不足；平台 operator 可读。
		if _, appErr := f.svc.ListExceptions(ctx, session(teamMember), env1, 50, 0); appErr == nil || appErr.Code != core.CodeForbidden {
			t.Fatalf("team read-level list exceptions = %v, want 403", appErr)
		}
		list, appErr := f.svc.ListExceptions(ctx, session(operator), env1, 50, 0)
		if appErr != nil || len(list.Items) != 1 || list.Items[0].ID != exc.ID {
			t.Fatalf("list exceptions = %+v err=%v", list, appErr)
		}
		// 过期语义：直接改 expires_at 为过去，engine 不再授权。
		f.exec("UPDATE environment_grant_exceptions SET expires_at = ? WHERE id = ?", f.now()-1000, exc.ID)
		if err := f.engine.AuthorizeEnvironment(ctx, session(teamMember), env1, "container:read", authz.ScopeLevelUse); core.CodeOf(err) != core.CodeForbidden {
			t.Fatalf("expired exception still effective: %v", err)
		}
		// 撤销语义：更新 revoked_at/revoked_by 并保留历史行；重复撤销幂等。
		if appErr := f.svc.RevokeException(ctx, session(admin), env1, exc.ID); appErr != nil {
			t.Fatalf("RevokeException: %v", appErr)
		}
		var revokedAt int64
		var revokedBy string
		if err := f.st.QueryRow(ctx, "SELECT revoked_at, revoked_by FROM environment_grant_exceptions WHERE id = ?", exc.ID).Scan(&revokedAt, &revokedBy); err != nil {
			t.Fatal(err)
		}
		if revokedAt == 0 || revokedBy != admin {
			t.Fatalf("exception revoke fields revoked_at=%d revoked_by=%q", revokedAt, revokedBy)
		}
		if appErr := f.svc.RevokeException(ctx, session(admin), env1, exc.ID); appErr != nil {
			t.Fatalf("repeat RevokeException: %v", appErr)
		}
		actions := f.auditActions()
		for _, want := range []string{
			"environment.grant.created", "environment.grant.deleted", "environment.tags.updated",
			"environment.grant.batch_applied", "environment.grant_exception.created",
			"environment.grant_exception.revoked", "authorization.denied",
		} {
			if !containsAction(actions, want) {
				t.Errorf("audit actions missing %q: %v", want, actions)
			}
		}
	})
}

func TestObjectClaimSharesBoundariesAndLabelStrippingDualDialect(t *testing.T) {
	testdb.EachDialect(t, func(t *testing.T, db *testdb.DB) {
		f := newFixture(t, db)
		ctx := context.Background()
		admin, teamOwner, teamMember, other := f.user(1), f.user(2), f.user(3), f.user(4)
		f.assignPlatformTemplate(admin, authz.TemplatePlatformAdmin)
		envID := f.env(1)
		teamID := testUUID(4001)
		now := f.now()
		f.exec("INSERT INTO teams (id, name, created_at, updated_at) VALUES (?, 'obj-team', ?, ?)", teamID, now, now)
		objOwnerRole := testUUID(4101)
		f.exec(`INSERT INTO roles (id, team_id, template_key, name, description, is_builtin, created_at, updated_at)
			VALUES (?, ?, 'custom_obj', 'obj-role', '', 0, ?, ?)`, objOwnerRole, teamID, now, now)
		for _, perm := range []string{
			"environment:read", "container:read", "container:update", "container:share", "image:share",
		} {
			f.exec("INSERT INTO role_permissions (role_id, permission) VALUES (?, ?)", objOwnerRole, perm)
		}
		f.addMemberDirect(teamID, teamOwner, "owner")
		f.addMemberDirect(teamID, teamMember, "member")
		f.assignRole(teamOwner, objOwnerRole)
		f.assignRole(teamMember, objOwnerRole)
		f.grantDirect(envID, "team", teamID, "environment:use")
		// 给另一用户平台只读角色用于 403 边界。
		f.assignPlatformTemplate(other, authz.TemplatePlatformViewer)

		// 认领：平台专属 environment:claim；team owner 403，platform admin 可认领并默认归属自己。
		if _, appErr := f.svc.ClaimObject(ctx, session(teamOwner), envID, "container", "obj-unowned", authzadmin.ClaimObjectInput{}); appErr == nil || appErr.Code != core.CodeForbidden {
			t.Fatalf("team owner claim = %v, want 403", appErr)
		}
		if _, appErr := f.svc.ClaimObject(ctx, session(other), envID, "container", "obj-unowned", authzadmin.ClaimObjectInput{}); appErr == nil || appErr.Code != core.CodeForbidden {
			t.Fatalf("viewer claim = %v, want 403", appErr)
		}
		ownership, appErr := f.svc.ClaimObject(ctx, session(admin), envID, "container", "obj-unowned", authzadmin.ClaimObjectInput{})
		if appErr != nil {
			t.Fatalf("admin claim: %v", appErr)
		}
		if ownership.OwnerType != "user" || ownership.OwnerID != admin {
			t.Fatalf("default claim ownership = %+v", ownership)
		}
		// 转移给团队。
		ownership, appErr = f.svc.ClaimObject(ctx, session(admin), envID, "container", "obj-unowned", authzadmin.ClaimObjectInput{
			OwnerType: strPtr("team"), OwnerID: strPtr(teamID),
		})
		if appErr != nil || ownership.OwnerType != "team" || ownership.OwnerID != teamID {
			t.Fatalf("transfer claim = %+v err=%v", ownership, appErr)
		}
		// 非法 kind / objectID / 环境不存在统一对象层 404。
		if _, appErr := f.svc.ClaimObject(ctx, session(admin), envID, "service", "obj-x", authzadmin.ClaimObjectInput{}); appErr == nil || appErr.Code != core.CodeNotFound {
			t.Fatalf("claim invalid kind = %v, want 404", appErr)
		}
		if _, appErr := f.svc.ClaimObject(ctx, session(admin), testUUID(9999), "container", "obj-x", authzadmin.ClaimObjectInput{}); appErr == nil || appErr.Code != core.CodeNotFound {
			t.Fatalf("claim missing env = %v, want 404", appErr)
		}
		// 共享：团队 owner/成员（团队归属对象）可管理 container 共享；仅 reference；重复 409。
		if _, appErr := f.svc.CreateObjectShare(ctx, session(teamOwner), envID, "container", "obj-unowned", authzadmin.CreateShareInput{
			GranteeType: "user", GranteeID: other, Permission: "read",
		}); appErr == nil || appErr.Code != core.CodeValidationError {
			t.Fatalf("share non-reference = %v, want 422", appErr)
		}
		share, appErr := f.svc.CreateObjectShare(ctx, session(teamOwner), envID, "container", "obj-unowned", authzadmin.CreateShareInput{
			GranteeType: "user", GranteeID: other,
		})
		if appErr != nil {
			t.Fatalf("create share: %v", appErr)
		}
		if share.Permission != "reference" || share.GranteeID != other {
			t.Fatalf("share = %+v", share)
		}
		if _, appErr := f.svc.CreateObjectShare(ctx, session(teamOwner), envID, "container", "obj-unowned", authzadmin.CreateShareInput{
			GranteeType: "user", GranteeID: other,
		}); appErr == nil || appErr.Code != core.CodeConflict {
			t.Fatalf("duplicate share = %v, want 409", appErr)
		}
		// 无归属对象 / 不存在对象 share 管理 404。
		if _, appErr := f.svc.ListObjectShares(ctx, session(teamOwner), envID, "container", "missing-obj", 50, 0); appErr == nil || appErr.Code != core.CodeNotFound {
			t.Fatalf("missing object shares = %v, want 404", appErr)
		}
		// 非归属其他团队用户（viewer）不能管理共享 403。
		if _, appErr := f.svc.ListObjectShares(ctx, session(other), envID, "container", "obj-unowned", 50, 0); appErr == nil || appErr.Code != core.CodeForbidden {
			t.Fatalf("viewer list shares = %v, want 403", appErr)
		}
		// 他团队成员有 container:share 动作但对象归属本团队：对象层 404 不泄露存在性。
		envRoleID := testUUID(4102)
		otherTeam := testUUID(4002)
		f.exec("INSERT INTO teams (id, name, created_at, updated_at) VALUES (?, 'other-team', ?, ?)", otherTeam, now, now)
		f.exec(`INSERT INTO roles (id, team_id, template_key, name, description, is_builtin, created_at, updated_at)
			VALUES (?, ?, 'custom_other', 'other-role', '', 0, ?, ?)`, envRoleID, otherTeam, now, now)
		for _, perm := range []string{"environment:read", "container:share"} {
			f.exec("INSERT INTO role_permissions (role_id, permission) VALUES (?, ?)", envRoleID, perm)
		}
		otherTeamUser := f.user(5)
		f.addMemberDirect(otherTeam, otherTeamUser, "member")
		f.assignRole(otherTeamUser, envRoleID)
		f.grantDirect(envID, "team", otherTeam, "environment:use")
		if _, appErr := f.svc.ListObjectShares(ctx, session(otherTeamUser), envID, "container", "obj-unowned", 50, 0); appErr == nil || appErr.Code != core.CodeNotFound {
			t.Fatalf("other team owner-ish share list = %v, want 404", appErr)
		}
		// config 共享：团队角色不允许 config:share（即使数据里被植入，对象授权失败 403）。
		// 先由 platform admin 认领 config 对象并共享成功。
		if _, appErr := f.svc.ClaimObject(ctx, session(admin), envID, "config", "cfg-1", authzadmin.ClaimObjectInput{}); appErr != nil {
			t.Fatalf("claim config: %v", appErr)
		}
		if _, appErr := f.svc.CreateObjectShare(ctx, session(teamOwner), envID, "config", "cfg-1", authzadmin.CreateShareInput{
			GranteeType: "team", GranteeID: teamID,
		}); appErr == nil || appErr.Code != core.CodeForbidden {
			t.Fatalf("team config share = %v, want 403", appErr)
		}
		cfgShare, appErr := f.svc.CreateObjectShare(ctx, session(admin), envID, "config", "cfg-1", authzadmin.CreateShareInput{
			GranteeType: "team", GranteeID: teamID,
		})
		if appErr != nil {
			t.Fatalf("admin config share: %v", appErr)
		}
		// 团队被共享后，同团队通道成员可 reference 该 config。
		ref, err := f.engine.CanReferenceObject(ctx, session(teamMember), envID, "config", "cfg-1")
		if err != nil || !ref {
			t.Fatalf("shared config reference = %v err=%v", ref, err)
		}
		// 撤回共享：仅删除共享行，归属与既有引用不受影响。
		if appErr := f.svc.DeleteObjectShare(ctx, session(admin), envID, "config", "cfg-1", cfgShare.ID); appErr != nil {
			t.Fatalf("delete config share: %v", appErr)
		}
		var ownershipRows, shareRows int
		_ = f.st.QueryRow(ctx, "SELECT COUNT(*) FROM object_ownership WHERE env_id = ? AND object_kind = 'config' AND object_id = 'cfg-1'", envID).Scan(&ownershipRows)
		_ = f.st.QueryRow(ctx, "SELECT COUNT(*) FROM object_shares WHERE id = ?", cfgShare.ID).Scan(&shareRows)
		if ownershipRows != 1 || shareRows != 0 {
			t.Fatalf("revoke share must keep ownership and remove only share: ownership=%d shares=%d", ownershipRows, shareRows)
		}
		ref, err = f.engine.CanReferenceObject(ctx, session(teamMember), envID, "config", "cfg-1")
		if err != nil || ref {
			t.Fatalf("revoked share reference = %v err=%v, want false", ref, err)
		}
		// 标签剥离：containix.* 与 com.docker.compose.* 均被剥离且不修改输入。
		labels := map[string]string{
			"containix.owner": "user:evil", "Containix.Role": "admin", "com.docker.compose.project": "p",
			"app": "web", "tier": "frontend",
		}
		stripped := authzadmin.StripReservedLabels(labels)
		if len(stripped) != 2 || stripped["app"] != "web" || stripped["tier"] != "frontend" {
			t.Fatalf("stripped labels = %+v", stripped)
		}
		if len(labels) != 5 {
			t.Fatalf("StripReservedLabels mutated input: %+v", labels)
		}
		if !authzadmin.IsReservedObjectLabel("com.docker.compose.service") || authzadmin.IsReservedObjectLabel("app") {
			t.Fatalf("IsReservedObjectLabel mismatch")
		}
		// 审计事件。
		actions := f.auditActions()
		for _, want := range []string{
			"object.claimed", "object.ownership.transferred", "object.share.created",
			"object.share.revoked", "authorization.object_denied", "authorization.denied",
		} {
			if !containsAction(actions, want) {
				t.Errorf("audit actions missing %q: %v", want, actions)
			}
		}
	})
}

func TestListPaginationAndSortingStable(t *testing.T) {
	testdb.EachDialect(t, func(t *testing.T, db *testdb.DB) {
		f := newFixture(t, db)
		ctx := context.Background()
		admin := f.user(1)
		f.assignPlatformTemplate(admin, authz.TemplatePlatformAdmin)
		var ids []string
		for _, name := range []string{"C", "A", "B"} {
			detail, appErr := f.svc.CreateTeam(ctx, session(admin), authzadmin.CreateTeamInput{Name: name})
			if appErr != nil {
				t.Fatal(appErr)
			}
			ids = append(ids, detail.ID)
		}
		page1, appErr := f.svc.ListTeams(ctx, session(admin), 2, 0)
		if appErr != nil || page1.Pagination.Total != 3 || len(page1.Items) != 2 || !page1.Pagination.HasMore {
			t.Fatalf("page1 = %+v err=%v", page1, appErr)
		}
		names := []string{page1.Items[0].Name, page1.Items[1].Name}
		if !sort.StringsAreSorted(names) || names[0] != "A" || names[1] != "B" {
			t.Fatalf("team order = %v", names)
		}
		page2, appErr := f.svc.ListTeams(ctx, session(admin), 2, 2)
		if appErr != nil || len(page2.Items) != 1 || page2.Items[0].Name != "C" || page2.Pagination.HasMore {
			t.Fatalf("page2 = %+v err=%v", page2, appErr)
		}
		_ = ids
	})
}

type recordingTeamAPIKeyRevoker struct {
	calls       int
	actorUserID string
	teamID      string
	keys        []identity.APIKey
	err         error
}

func (r *recordingTeamAPIKeyRevoker) RevokeTeamAPIKeysWithAuditTx(_ context.Context, _ store.Tx, actorUserID, teamID string, _ int64) ([]identity.APIKey, error) {
	r.calls++
	r.actorUserID = actorUserID
	r.teamID = teamID
	if r.err != nil {
		return nil, r.err
	}
	return append([]identity.APIKey(nil), r.keys...), nil
}

func TestDeleteTeamUsesInjectedAPIKeyRevoker(t *testing.T) {
	testdb.EachDialect(t, func(t *testing.T, db *testdb.DB) {
		st := db.Open(t)
		engine, err := authzengine.NewEngine(st)
		if err != nil {
			t.Fatal(err)
		}
		writer, err := audit.NewWriter(st, audit.WriterOptions{ReplicaID: "authzadmin-revoker-test"})
		if err != nil {
			t.Fatal(err)
		}
		keyID := testUUID(7101)
		hook := &recordingTeamAPIKeyRevoker{keys: []identity.APIKey{{ID: keyID}}}
		svc, err := authzadmin.New(st, engine, authzadmin.WithAuditWriter(writer), authzadmin.WithTeamAPIKeyRevoker(hook))
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		now, err := st.CurrentMillis(ctx)
		if err != nil {
			t.Fatal(err)
		}
		admin := testUUID(101)
		if _, err := st.Exec(ctx, `INSERT INTO users (id, email, display_name, password_hash, session_generation, is_active, created_at, updated_at)
			VALUES (?, 'revoker@example.com', 'Admin', '', 1, 1, ?, ?)`, admin, now, now); err != nil {
			t.Fatal(err)
		}
		var adminRoleID string
		if err := st.QueryRow(ctx, "SELECT id FROM roles WHERE team_id IS NULL AND template_key = 'platform_admin'").Scan(&adminRoleID); err != nil {
			t.Fatal(err)
		}
		if _, err := st.Exec(ctx, "INSERT INTO user_roles (user_id, role_id, assigned_by, created_at) VALUES (?, ?, NULL, ?)",
			admin, adminRoleID, now); err != nil {
			t.Fatal(err)
		}
		team, appErr := svc.CreateTeam(ctx, session(admin), authzadmin.CreateTeamInput{Name: "Hooked"})
		if appErr != nil {
			t.Fatalf("CreateTeam: %v", appErr)
		}
		// 钩子失败时团队删除事务回滚并返回 503（无软删除、无 team.deleted 审计）。
		hook.err = errors.New("revoker unavailable")
		if appErr := svc.DeleteTeam(ctx, session(admin), team.ID, nil); appErr == nil || appErr.Code != core.CodeServiceUnavailable {
			t.Fatalf("DeleteTeam with failing hook = %v, want 503", appErr)
		}
		if hook.calls != 1 || hook.actorUserID != admin || hook.teamID != team.ID {
			t.Fatalf("hook calls=%d actor=%q team=%q", hook.calls, hook.actorUserID, hook.teamID)
		}
		if _, _, appErr := svc.GetTeam(ctx, session(admin), team.ID); appErr != nil {
			t.Fatalf("team after failed hook = %v, want still visible", appErr)
		}
		// 钩子成功时审计由钩子负责；authzadmin 不得重复写 auth.api_key.batch_revoked。
		hook.err = nil
		if appErr := svc.DeleteTeam(ctx, session(admin), team.ID, nil); appErr != nil {
			t.Fatalf("DeleteTeam: %v", appErr)
		}
		if hook.calls != 2 || hook.actorUserID != admin {
			t.Fatalf("hook calls = %d actor=%q, want 2/admin", hook.calls, hook.actorUserID)
		}
		var actionCount int
		if err := st.QueryRow(ctx, `SELECT COUNT(*) FROM audit_logs WHERE action = 'auth.api_key.batch_revoked' AND resource_id = ?`,
			keyID).Scan(&actionCount); err != nil {
			t.Fatal(err)
		}
		if actionCount != 0 {
			t.Fatalf("authzadmin wrote duplicate batch_revoked audit rows = %d, want 0", actionCount)
		}
	})
}

func TestTeamDetailETagCoversMembersAndIfMatchDualDialect(t *testing.T) {
	testdb.EachDialect(t, func(t *testing.T, db *testdb.DB) {
		f := newFixture(t, db)
		ctx := context.Background()
		admin, member, second := f.user(1), f.user(2), f.user(3)
		f.assignPlatformTemplate(admin, authz.TemplatePlatformAdmin)
		team, appErr := f.svc.CreateTeam(ctx, session(admin), authzadmin.CreateTeamInput{Name: "ETag Team"})
		if appErr != nil {
			t.Fatalf("CreateTeam: %v", appErr)
		}
		teamID := team.ID
		_, etag0, appErr := f.svc.GetTeam(ctx, session(admin), teamID)
		if appErr != nil || etag0 == "" {
			t.Fatalf("GetTeam initial = %q err=%v", etag0, appErr)
		}
		// 添加成员后 detail ETag 必变；旧 ETag 的 PATCH/DELETE 412。
		if _, appErr := f.svc.AddTeamMember(ctx, session(admin), teamID, authzadmin.AddTeamMemberInput{UserID: member}); appErr != nil {
			t.Fatalf("AddTeamMember: %v", appErr)
		}
		_, etag1, appErr := f.svc.GetTeam(ctx, session(admin), teamID)
		if appErr != nil || etag1 == "" || etag1 == etag0 {
			t.Fatalf("ETag after add member = %q (prev %q) err=%v", etag1, etag0, appErr)
		}
		if _, _, appErr := f.svc.UpdateTeam(ctx, session(admin), teamID, authzadmin.UpdateTeamInput{
			Description: strPtr("should-fail"), IfMatch: &etag0,
		}); appErr == nil || appErr.Code != core.CodePreconditionFailed {
			t.Fatalf("UpdateTeam with old member ETag = %v, want 412", appErr)
		}
		if appErr := f.svc.DeleteTeam(ctx, session(admin), teamID, &etag0); appErr == nil || appErr.Code != core.CodePreconditionFailed {
			t.Fatalf("DeleteTeam with old member ETag = %v, want 412", appErr)
		}
		// 有效 ETag PATCH 成功并产生新 ETag。
		_, etag2, appErr := f.svc.UpdateTeam(ctx, session(admin), teamID, authzadmin.UpdateTeamInput{
			Description: strPtr("changed"), IfMatch: &etag1,
		})
		if appErr != nil || etag2 == "" || etag2 == etag1 {
			t.Fatalf("UpdateTeam valid = etag=%q (prev %q) err=%v", etag2, etag1, appErr)
		}
		// 用户资料展示字段变化也改变 ETag。
		f.exec("UPDATE users SET display_name = ?, email = ? WHERE id = ?", "Member Renamed", "renamed-member@example.com", member)
		_, etag3, appErr := f.svc.GetTeam(ctx, session(admin), teamID)
		if appErr != nil || etag3 == etag2 {
			t.Fatalf("ETag after user profile change = %q (prev %q) err=%v", etag3, etag2, appErr)
		}
		// 团队成员角色分配变化（自定义角色）改变 ETag；角色定义/描述变化也改变 ETag。
		role, appErr := f.svc.CreateRole(ctx, session(admin), authzadmin.CreateRoleInput{
			TeamID: &teamID, Name: "etag-role", Permissions: []string{"container:read", "container:use"},
		})
		if appErr != nil {
			t.Fatalf("CreateRole: %v", appErr)
		}
		if _, appErr := f.svc.UpdateTeamMember(ctx, session(admin), teamID, member, authzadmin.UpdateTeamMemberInput{
			RoleIDs: &[]string{role.ID},
		}); appErr != nil {
			t.Fatalf("assign role: %v", appErr)
		}
		_, etag4, appErr := f.svc.GetTeam(ctx, session(admin), teamID)
		if appErr != nil || etag4 == etag3 {
			t.Fatalf("ETag after member role assignment = %q (prev %q) err=%v", etag4, etag3, appErr)
		}
		if _, _, appErr := f.svc.UpdateRole(ctx, session(admin), role.ID, authzadmin.UpdateRoleInput{
			Description: strPtr("role description changed"),
		}); appErr != nil {
			t.Fatalf("UpdateRole: %v", appErr)
		}
		_, etag5, appErr := f.svc.GetTeam(ctx, session(admin), teamID)
		if appErr != nil || etag5 == etag4 {
			t.Fatalf("ETag after role definition change = %q (prev %q) err=%v", etag5, etag4, appErr)
		}
		// 再添加/移除成员均改变 ETag。
		if _, appErr := f.svc.AddTeamMember(ctx, session(admin), teamID, authzadmin.AddTeamMemberInput{UserID: second}); appErr != nil {
			t.Fatalf("AddTeamMember second: %v", appErr)
		}
		_, etag6, appErr := f.svc.GetTeam(ctx, session(admin), teamID)
		if appErr != nil || etag6 == etag5 {
			t.Fatalf("ETag after second member = %q (prev %q) err=%v", etag6, etag5, appErr)
		}
		if appErr := f.svc.RemoveTeamMember(ctx, session(admin), teamID, second); appErr != nil {
			t.Fatalf("RemoveTeamMember second: %v", appErr)
		}
		_, etag7, appErr := f.svc.GetTeam(ctx, session(admin), teamID)
		if appErr != nil || etag7 == etag6 {
			t.Fatalf("ETag after member removal = %q (prev %q) err=%v", etag7, etag6, appErr)
		}
	})
}

func TestNoChangePatchDoesNotUpdateTimestampsOrAuditDualDialect(t *testing.T) {
	testdb.EachDialect(t, func(t *testing.T, db *testdb.DB) {
		f := newFixture(t, db)
		ctx := context.Background()
		admin := f.user(1)
		f.assignPlatformTemplate(admin, authz.TemplatePlatformAdmin)
		team, appErr := f.svc.CreateTeam(ctx, session(admin), authzadmin.CreateTeamInput{Name: "NoChange", Description: "desc"})
		if appErr != nil {
			t.Fatalf("CreateTeam: %v", appErr)
		}
		teamID := team.ID
		var teamUpdatedBefore int64
		if err := f.st.QueryRow(ctx, "SELECT updated_at FROM teams WHERE id = ?", teamID).Scan(&teamUpdatedBefore); err != nil {
			t.Fatal(err)
		}
		_, etagBefore, appErr := f.svc.GetTeam(ctx, session(admin), teamID)
		if appErr != nil {
			t.Fatalf("GetTeam: %v", appErr)
		}
		updated, etagAfter, appErr := f.svc.UpdateTeam(ctx, session(admin), teamID, authzadmin.UpdateTeamInput{
			Name: strPtr("NoChange"), Description: strPtr("desc"), IfMatch: &etagBefore,
		})
		if appErr != nil {
			t.Fatalf("no-op UpdateTeam: %v", appErr)
		}
		var teamUpdatedAfter int64
		if err := f.st.QueryRow(ctx, "SELECT updated_at FROM teams WHERE id = ?", teamID).Scan(&teamUpdatedAfter); err != nil {
			t.Fatal(err)
		}
		if teamUpdatedAfter != teamUpdatedBefore || etagAfter != etagBefore || updated.Name != "NoChange" {
			t.Fatalf("no-op team patch mutated state: updated_at %d->%d etag %q->%q", teamUpdatedBefore, teamUpdatedAfter, etagBefore, etagAfter)
		}
		teamAuditUpdated := 0
		if err := f.st.QueryRow(ctx, "SELECT COUNT(*) FROM audit_logs WHERE action = 'team.updated'").Scan(&teamAuditUpdated); err != nil {
			t.Fatal(err)
		}
		if teamAuditUpdated != 0 {
			t.Fatalf("no-op team patch wrote %d team.updated audits", teamAuditUpdated)
		}

		role, appErr := f.svc.CreateRole(ctx, session(admin), authzadmin.CreateRoleInput{
			TeamID: &teamID, Name: "NoChange Role", Description: "desc", Permissions: []string{"container:read", "container:use"},
		})
		if appErr != nil {
			t.Fatalf("CreateRole: %v", appErr)
		}
		gotRole, roleETagBefore, appErr := f.svc.GetRole(ctx, session(admin), role.ID)
		if appErr != nil {
			t.Fatalf("GetRole: %v", appErr)
		}
		var roleUpdatedBefore int64
		if err := f.st.QueryRow(ctx, "SELECT updated_at FROM roles WHERE id = ?", role.ID).Scan(&roleUpdatedBefore); err != nil {
			t.Fatal(err)
		}
		reversed := []string{"container:use", "container:read"}
		gotRole2, roleETagAfter, appErr := f.svc.UpdateRole(ctx, session(admin), role.ID, authzadmin.UpdateRoleInput{
			Name: strPtr(gotRole.Name), Description: strPtr(gotRole.Description), Permissions: &reversed, IfMatch: &roleETagBefore,
		})
		if appErr != nil {
			t.Fatalf("no-op UpdateRole: %v", appErr)
		}
		var roleUpdatedAfter int64
		if err := f.st.QueryRow(ctx, "SELECT updated_at FROM roles WHERE id = ?", role.ID).Scan(&roleUpdatedAfter); err != nil {
			t.Fatal(err)
		}
		roleAuditUpdated := 0
		if err := f.st.QueryRow(ctx, "SELECT COUNT(*) FROM audit_logs WHERE action = 'role.updated'").Scan(&roleAuditUpdated); err != nil {
			t.Fatal(err)
		}
		if roleUpdatedAfter != roleUpdatedBefore || roleETagAfter != roleETagBefore || roleAuditUpdated != 0 ||
			strings.Join(gotRole2.Permissions, ",") != strings.Join(gotRole.Permissions, ",") {
			t.Fatalf("no-op role patch mutated state: updated_at %d->%d etag %q->%q audits=%d",
				roleUpdatedBefore, roleUpdatedAfter, roleETagBefore, roleETagAfter, roleAuditUpdated)
		}
		// 真正变更仍更新 updated_at/ETag 并写审计。
		if _, changedETag, appErr := f.svc.UpdateRole(ctx, session(admin), role.ID, authzadmin.UpdateRoleInput{
			Description: strPtr("changed"), IfMatch: &roleETagAfter,
		}); appErr != nil || changedETag == roleETagAfter {
			t.Fatalf("changed UpdateRole = etag=%q err=%v", changedETag, appErr)
		}
		if err := f.st.QueryRow(ctx, "SELECT COUNT(*) FROM audit_logs WHERE action = 'role.updated'").Scan(&roleAuditUpdated); err != nil || roleAuditUpdated != 1 {
			t.Fatalf("role.updated audit count after real change = %d err=%v", roleAuditUpdated, err)
		}
	})
}

func TestCorruptTeamRoleDefinitionRejectedOnAssignmentDualDialect(t *testing.T) {
	testdb.EachDialect(t, func(t *testing.T, db *testdb.DB) {
		f := newFixture(t, db)
		ctx := context.Background()
		admin, member, owner := f.user(1), f.user(2), f.user(3)
		f.assignPlatformTemplate(admin, authz.TemplatePlatformAdmin)
		team, appErr := f.svc.CreateTeam(ctx, session(admin), authzadmin.CreateTeamInput{Name: "Corrupt Roles"})
		if appErr != nil {
			t.Fatalf("CreateTeam: %v", appErr)
		}
		teamID := team.ID
		role, appErr := f.svc.CreateRole(ctx, session(admin), authzadmin.CreateRoleInput{
			TeamID: &teamID, Name: "corruptible", Permissions: []string{"team:read"},
		})
		if appErr != nil {
			t.Fatalf("CreateRole: %v", appErr)
		}
		// 注入危险权限 * 破坏自定义角色定义。
		f.exec("INSERT INTO role_permissions (role_id, permission) VALUES (?, '*')", role.ID)
		_, appErr = f.svc.AddTeamMember(ctx, session(admin), teamID, authzadmin.AddTeamMemberInput{
			UserID: member, RoleIDs: &[]string{role.ID},
		})
		if appErr == nil || appErr.Code != core.CodeValidationError {
			t.Fatalf("add member with corrupt custom role = %v, want 422", appErr)
		}
		hasField := false
		for _, fe := range appErr.Fields {
			if fe.Field == "role_ids" && fe.Code == core.FieldNotAllowed {
				hasField = true
			}
		}
		if !hasField {
			t.Fatalf("corrupt role fields = %+v", appErr.Fields)
		}
		var memberCount, denyCount int
		_ = f.st.QueryRow(ctx, "SELECT COUNT(*) FROM team_members WHERE team_id = ? AND user_id = ?", teamID, member).Scan(&memberCount)
		_ = f.st.QueryRow(ctx, `SELECT COUNT(*) FROM audit_logs WHERE action = 'authorization.denied' AND team_id = ?
			AND details LIKE '%invalid_role_definition%'`, teamID).Scan(&denyCount)
		if memberCount != 0 || denyCount != 1 {
			t.Fatalf("corrupt role add: members=%d denyAudit=%d, want 0/1", memberCount, denyCount)
		}
		// 已存在成员更新分配损坏角色同样拒绝且不改变现有角色。
		if _, appErr := f.svc.AddTeamMember(ctx, session(admin), teamID, authzadmin.AddTeamMemberInput{UserID: member}); appErr != nil {
			t.Fatalf("add valid member: %v", appErr)
		}
		_, appErr = f.svc.UpdateTeamMember(ctx, session(admin), teamID, member, authzadmin.UpdateTeamMemberInput{
			RoleIDs: &[]string{role.ID},
		})
		if appErr == nil || appErr.Code != core.CodeValidationError {
			t.Fatalf("update member with corrupt custom role = %v, want 422", appErr)
		}
		var assigned int
		_ = f.st.QueryRow(ctx, "SELECT COUNT(*) FROM user_roles WHERE user_id = ?", member).Scan(&assigned)
		if assigned != 0 {
			t.Fatalf("corrupt role update assigned %d roles", assigned)
		}
		_ = f.st.QueryRow(ctx, `SELECT COUNT(*) FROM audit_logs WHERE action = 'authorization.denied' AND team_id = ?
			AND details LIKE '%invalid_role_definition%'`, teamID).Scan(&denyCount)
		if denyCount != 2 {
			t.Fatalf("deny audit count after update = %d, want 2", denyCount)
		}
		// 篡改内置 team_owner 权限集合（注入 *）后添加 owner 同样 422 + 拒绝审计。
		builtinOwnerID := f.roleID(&teamID, "team_owner")
		f.exec("INSERT INTO role_permissions (role_id, permission) VALUES (?, '*')", builtinOwnerID)
		_, appErr = f.svc.AddTeamMember(ctx, session(admin), teamID, authzadmin.AddTeamMemberInput{
			UserID: owner, Role: "owner",
		})
		if appErr == nil || appErr.Code != core.CodeValidationError {
			t.Fatalf("add owner with tampered builtin role = %v, want 422", appErr)
		}
		_ = f.st.QueryRow(ctx, `SELECT COUNT(*) FROM audit_logs WHERE action = 'authorization.denied' AND team_id = ?
			AND details LIKE '%invalid_role_definition%'`, teamID).Scan(&denyCount)
		if denyCount != 3 {
			t.Fatalf("deny audit count after builtin tamper = %d, want 3", denyCount)
		}
	})
}

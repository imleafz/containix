package authzengine_test

import (
	"testing"

	"github.com/imleafz/containix/internal/authz"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/testutil/testdb"
)

func TestAPIKeyPersonalAndTeamSemantics(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *testdb.DB) {
		f := newFixture(t, db)
		env1, env2 := testUUID(1), testUUID(2)
		teamA, teamB := testUUID(30), testUUID(31)
		f.insertEnv(env1, false)
		f.insertEnv(env2, false)
		f.insertTeam(teamA, false)
		f.insertTeam(teamB, false)

		admin, teamOwner, limited := testUUID(80), testUUID(81), testUUID(82)
		for _, id := range []string{admin, teamOwner, limited} {
			f.insertUser(id)
		}
		roleAdmin := testUUID(90)
		f.insertBuiltinRole(roleAdmin, "", authz.TemplatePlatformAdmin)
		f.assignRole(admin, roleAdmin)

		roleOwnerA := testUUID(91)
		f.insertBuiltinRole(roleOwnerA, teamA, authz.TemplateTeamOwner)
		f.assignRole(teamOwner, roleOwnerA)
		f.insertMember(teamA, teamOwner, "owner")
		f.insertGrant(env1, "team", teamA, "environment:use")

		roleLimited := testUUID(92)
		f.insertBuiltinRole(roleLimited, teamA, authz.TemplateTeamViewer)
		f.assignRole(limited, roleLimited)
		f.insertMember(teamA, limited, "member")

		settingsRead := testRoute("settings:read", httpx.MetaScopePlatform, "/api/v1/settings")
		auditRead := testRoute("audit:read", httpx.MetaScopePlatform, "/api/v1/audit")
		envRead := testRoute("environment:read", httpx.MetaScopeEnvironment, "/api/v1/environments/{envId}")
		containerRead := testRoute("container:read", httpx.MetaScopeEnvironment, "/api/v1/docker/{envId}/containers")
		containerCreate := testRoute("container:create", httpx.MetaScopeEnvironment, "/api/v1/docker/{envId}/containers")
		containerList := testRoute("container:list", httpx.MetaScopeEnvironment, "/api/v1/docker/{envId}/containers")
		containerExec := testRoute("container:exec", httpx.MetaScopeEnvironment, "/api/v1/docker/{envId}/containers")
		teamRead := testRoute("team:read", httpx.MetaScopeTeam, "/api/v1/teams/{id}")
		envPath := "/api/v1/environments/" + env1
		containerPath := "/api/v1/docker/" + env1 + "/containers"
		now := f.now()
		future := now + 3_600_000
		past := now - 1_000

		// 个人密钥 admin permissions=[] 不额外收窄；owner 全部通道实时求值。
		keyAdminAll := testUUID(200)
		f.insertAPIKey(keyAdminAll, "personal", admin, "", `[]`, nil, nil)
		p := apiKeyPrincipal(keyAdminAll)
		wantAllowed(t, f.authorize(p, settingsRead, "/api/v1/settings"))
		wantAllowed(t, f.authorize(p, auditRead, "/api/v1/audit"))
		wantAllowed(t, f.authorize(p, containerCreate, containerPath))
		decision, err := f.engine.AccessSurface(f.ctx(), nil, httpx.ScopeSelection{Kind: httpx.AccessScopePlatform}, p)
		if err != nil || !decision.HasPlatformRole || !decision.ScopeAllowed || len(decision.Permissions) != 1 || decision.Permissions[0] != "*" {
			t.Fatalf("admin all key access-surface = %+v err=%v", decision, err)
		}

		// 个人密钥非空 permissions 与 owner 实时权限取交集（不能持有 *）。
		keyAdminNarrow := testUUID(201)
		f.insertAPIKey(keyAdminNarrow, "personal", admin, "", `["settings:read"]`, nil, nil)
		p = apiKeyPrincipal(keyAdminNarrow)
		wantAllowed(t, f.authorize(p, settingsRead, "/api/v1/settings"))
		wantForbidden(t, f.authorize(p, auditRead, "/api/v1/audit"))
		wantForbidden(t, f.authorize(p, containerRead, containerPath))
		decision, err = f.engine.AccessSurface(f.ctx(), nil, httpx.ScopeSelection{Kind: httpx.AccessScopePlatform}, p)
		if err != nil || !decision.ScopeAllowed || len(decision.Permissions) != 1 || decision.Permissions[0] != "settings:read" {
			t.Fatalf("admin narrow key platform access-surface = %+v err=%v", decision, err)
		}
		// admin 全局环境范围仍存在，但有效权限被密钥 permissions 收窄。
		decision, err = f.engine.AccessSurface(f.ctx(), nil, httpx.ScopeSelection{Kind: httpx.AccessScopeEnvironment, EnvID: env1}, p)
		if err != nil || !decision.ScopeAllowed || len(decision.Permissions) != 1 || decision.Permissions[0] != "settings:read" {
			t.Fatalf("admin narrow key env access-surface = %+v err=%v", decision, err)
		}

		// 个人密钥以 owner 团队通道求值并受密钥 permissions 收窄。
		keyOwnerList := testUUID(202)
		f.insertAPIKey(keyOwnerList, "personal", teamOwner, "", `["container:list"]`, nil, nil)
		p = apiKeyPrincipal(keyOwnerList)
		wantAllowed(t, f.authorize(p, containerList, containerPath))
		wantForbidden(t, f.authorize(p, containerRead, containerPath))
		wantForbidden(t, f.authorize(p, envRead, envPath))
		decision, err = f.engine.AccessSurface(f.ctx(), nil, httpx.ScopeSelection{Kind: httpx.AccessScopeTeam, TeamID: teamA}, p)
		if err != nil || !decision.ScopeAllowed || len(decision.Permissions) != 1 || decision.Permissions[0] != "container:list" {
			t.Fatalf("owner narrowed team access-surface = %+v err=%v", decision, err)
		}

		keyOwnerEmpty := testUUID(203)
		f.insertAPIKey(keyOwnerEmpty, "personal", teamOwner, "", `[]`, nil, nil)
		p = apiKeyPrincipal(keyOwnerEmpty)
		wantAllowed(t, f.authorize(p, containerRead, containerPath))
		wantAllowed(t, f.authorize(p, containerCreate, containerPath))
		wantForbidden(t, f.authorize(p, testRoute("environment:read", httpx.MetaScopeEnvironment, "/api/v1/environments/{envId}/tags"), "/api/v1/environments/"+env1+"/tags"))

		// 团队密钥只走指定团队通道；权限 = 密钥 permissions ∩ 签发人该团队当前权限与范围。
		keyTeamA := testUUID(204)
		f.insertAPIKey(keyTeamA, "team", teamOwner, teamA, `["team:read","container:list","container:read"]`, &future, nil)
		p = apiKeyPrincipal(keyTeamA)
		wantAllowed(t, f.authorize(p, containerRead, containerPath))
		wantAllowed(t, f.authorize(p, containerList, containerPath))
		wantAllowed(t, f.authorize(p, teamRead, "/api/v1/teams/"+teamA))
		wantForbidden(t, f.authorize(p, teamRead, "/api/v1/teams/"+teamB))
		wantForbidden(t, f.authorize(p, settingsRead, "/api/v1/settings"))
		wantForbidden(t, f.authorize(p, envRead, "/api/v1/environments/"+env2))
		wantForbidden(t, f.authorize(p, containerCreate, containerPath))

		decision, err = f.engine.AccessSurface(f.ctx(), nil, httpx.ScopeSelection{Kind: httpx.AccessScopePlatform}, p)
		if err != nil || decision.HasPlatformRole || decision.ScopeAllowed {
			t.Fatalf("team key platform access-surface = %+v err=%v", decision, err)
		}
		decision, err = f.engine.AccessSurface(f.ctx(), nil, httpx.ScopeSelection{Kind: httpx.AccessScopeTeam, TeamID: teamA}, p)
		if err != nil {
			t.Fatal(err)
		}
		assertPerms(t, "team key teamA access-surface", decision.ScopeAllowed, decision.Permissions, []string{"container:list", "container:read", "team:read"})
		decision, err = f.engine.AccessSurface(f.ctx(), nil, httpx.ScopeSelection{Kind: httpx.AccessScopeTeam, TeamID: teamB}, p)
		if err != nil || decision.ScopeAllowed {
			t.Fatalf("team key teamB access-surface = %+v err=%v", decision, err)
		}
		decision, err = f.engine.AccessSurface(f.ctx(), nil, httpx.ScopeSelection{Kind: httpx.AccessScopeEnvironment, EnvID: env1}, p)
		if err != nil {
			t.Fatal(err)
		}
		assertPerms(t, "team key env1 access-surface", decision.ScopeAllowed, decision.Permissions, []string{"container:list", "container:read", "team:read"})

		// 密钥权限不得超过签发人团队当前权限：limited 只有 team_viewer，团队密钥含 container:exec 被交集剔除。
		keyLimited := testUUID(205)
		f.insertAPIKey(keyLimited, "team", limited, teamA, `["container:read","container:exec"]`, nil, nil)
		p = apiKeyPrincipal(keyLimited)
		wantAllowed(t, f.authorize(p, containerRead, containerPath))
		wantForbidden(t, f.authorize(p, containerExec, containerPath))

		// 团队密钥 owner 被移出团队即时失效；团队软删除即时失效。
		f.removeMember(teamA, teamOwner)
		wantForbidden(t, f.authorize(apiKeyPrincipal(keyTeamA), containerRead, containerPath))
		f.insertMember(teamA, teamOwner, "owner")
		wantAllowed(t, f.authorize(apiKeyPrincipal(keyTeamA), containerRead, containerPath))
		now2 := f.now()
		f.exec(`UPDATE teams SET deleted_at = ? WHERE id = ?`, now2, teamA)
		wantForbidden(t, f.authorize(apiKeyPrincipal(keyTeamA), containerRead, containerPath))
		f.exec(`UPDATE teams SET deleted_at = NULL WHERE id = ?`, teamA)

		// 停用/删除 owner、吊销、过期、非法 permissions/scope 一律 fail-closed 拒绝。
		f.exec(`UPDATE users SET is_active = 0 WHERE id = ?`, teamOwner)
		wantForbidden(t, f.authorize(apiKeyPrincipal(keyTeamA), containerRead, containerPath))
		f.exec(`UPDATE users SET is_active = 1, deleted_at = ? WHERE id = ?`, f.now(), teamOwner)
		wantForbidden(t, f.authorize(apiKeyPrincipal(keyTeamA), containerRead, containerPath))
		f.exec(`UPDATE users SET deleted_at = NULL WHERE id = ?`, teamOwner)
		wantAllowed(t, f.authorize(apiKeyPrincipal(keyTeamA), containerRead, containerPath))

		keyRevoked := testUUID(206)
		revoked := f.now()
		f.insertAPIKey(keyRevoked, "team", teamOwner, teamA, `["container:read"]`, nil, &revoked)
		wantForbidden(t, f.authorize(apiKeyPrincipal(keyRevoked), containerRead, containerPath))
		keyExpired := testUUID(207)
		f.insertAPIKey(keyExpired, "team", teamOwner, teamA, `["container:read"]`, &past, nil)
		wantForbidden(t, f.authorize(apiKeyPrincipal(keyExpired), containerRead, containerPath))
		keyFuture := testUUID(208)
		f.insertAPIKey(keyFuture, "team", teamOwner, teamA, `["container:read"]`, &future, nil)
		wantAllowed(t, f.authorize(apiKeyPrincipal(keyFuture), containerRead, containerPath))

		badPersonal := testUUID(209)
		f.insertAPIKey(badPersonal, "personal", admin, "", `not-json`, nil, nil)
		wantForbidden(t, f.authorize(apiKeyPrincipal(badPersonal), settingsRead, "/api/v1/settings"))
		badWildcard := testUUID(210)
		f.insertAPIKey(badWildcard, "personal", admin, "", `["*"]`, nil, nil)
		wantForbidden(t, f.authorize(apiKeyPrincipal(badWildcard), settingsRead, "/api/v1/settings"))
		badUnknown := testUUID(211)
		f.insertAPIKey(badUnknown, "personal", admin, "", `["nope:action"]`, nil, nil)
		wantForbidden(t, f.authorize(apiKeyPrincipal(badUnknown), settingsRead, "/api/v1/settings"))
		badTeamEmpty := testUUID(212)
		f.insertAPIKey(badTeamEmpty, "team", teamOwner, teamA, `[]`, nil, nil)
		wantForbidden(t, f.authorize(apiKeyPrincipal(badTeamEmpty), containerRead, containerPath))
		badTeamPlatform := testUUID(213)
		f.insertAPIKey(badTeamPlatform, "team", teamOwner, teamA, `["settings:read"]`, nil, nil)
		wantForbidden(t, f.authorize(apiKeyPrincipal(badTeamPlatform), containerRead, containerPath))
		missingKey := testUUID(214)
		wantForbidden(t, f.authorize(apiKeyPrincipal(missingKey), containerRead, containerPath))
	})
}

func TestElevationRequiresPlatformAdminForSessions(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *testdb.DB) {
		f := newFixture(t, db)
		env1 := testUUID(1)
		f.insertEnv(env1, false)
		admin, operator, custom := testUUID(10), testUUID(11), testUUID(12)
		for _, id := range []string{admin, operator, custom} {
			f.insertUser(id)
		}
		roleAdmin := testUUID(100)
		roleOperator := testUUID(101)
		f.insertBuiltinRole(roleAdmin, "", authz.TemplatePlatformAdmin)
		f.insertBuiltinRole(roleOperator, "", authz.TemplatePlatformOperator)
		roleCustom := testUUID(102)
		f.insertRole(roleCustom, "", "custom_node_file", []string{"environment:read", "node_file:update"})
		f.assignRole(admin, roleAdmin)
		f.assignRole(operator, roleOperator)
		f.assignRole(custom, roleCustom)
		f.insertGrant(env1, "user", custom, "environment:manage")

		meta := testRoute("node_file:update", httpx.MetaScopeObject, "/api/v1/environments/{envId}/files/content")
		meta.Method = "PUT"
		meta.Elevation = httpx.MetaElevationRequired
		target := "/api/v1/environments/" + env1 + "/files/content"

		// 内置 platform_admin 用户会话通过授权（头校验在网关 elevation 阶段）。
		wantAllowed(t, f.authorize(sessionPrincipal(admin), meta, target))
		// 缺少动作（operator）403。
		wantForbidden(t, f.authorize(sessionPrincipal(operator), meta, target))
		// 自定义平台角色具备动作与环境范围，但不是内置 platform_admin -> 403。
		wantForbidden(t, f.authorize(sessionPrincipal(custom), meta, target))

		keyID := testUUID(200)
		f.insertAPIKey(keyID, "personal", admin, "", `["node_file:update"]`, nil, nil)
		// API Key 先完成 permission 授权即通过 Authorizer；网关随后返回 ELEVATION_REQUIRED。
		wantAllowed(t, f.authorize(apiKeyPrincipal(keyID), meta, target))
		keyNoPerm := testUUID(201)
		f.insertAPIKey(keyNoPerm, "personal", admin, "", `["settings:read"]`, nil, nil)
		wantForbidden(t, f.authorize(apiKeyPrincipal(keyNoPerm), meta, target))
	})
}

func TestAccessSurfaceScopesPermissionsAndValidation(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *testdb.DB) {
		f := newFixture(t, db)
		env1, env2, envDel, envMissing := testUUID(1), testUUID(2), testUUID(3), testUUID(4)
		teamA, teamB, teamMissing, teamDel := testUUID(30), testUUID(31), testUUID(32), testUUID(33)
		f.insertEnv(env1, false)
		f.insertEnv(env2, false)
		f.insertEnv(envDel, true)
		f.insertTeam(teamA, false)
		f.insertTeam(teamB, false)
		f.insertTeam(teamDel, true)

		admin, viewer, teamOwner, plain := testUUID(80), testUUID(81), testUUID(82), testUUID(83)
		for _, id := range []string{admin, viewer, teamOwner, plain} {
			f.insertUser(id)
		}
		roleAdmin := testUUID(90)
		f.insertBuiltinRole(roleAdmin, "", authz.TemplatePlatformAdmin)
		f.assignRole(admin, roleAdmin)
		roleViewer := testUUID(91)
		f.insertBuiltinRole(roleViewer, "", authz.TemplatePlatformViewer)
		f.assignRole(viewer, roleViewer)
		roleOwnerA := testUUID(92)
		f.insertBuiltinRole(roleOwnerA, teamA, authz.TemplateTeamOwner)
		f.assignRole(teamOwner, roleOwnerA)
		f.insertMember(teamA, teamOwner, "owner")
		f.insertGrant(env1, "team", teamA, "environment:read")

		// 平台作用域。
		decision, err := f.engine.AccessSurface(f.ctx(), nil, httpx.ScopeSelection{Kind: httpx.AccessScopePlatform}, sessionPrincipal(admin))
		assertPerms(t, "admin platform", decision.HasPlatformRole && decision.ScopeAllowed, decision.Permissions, []string{"*"})
		if err != nil {
			t.Fatal(err)
		}
		decision, err = f.engine.AccessSurface(f.ctx(), nil, httpx.ScopeSelection{Kind: httpx.AccessScopePlatform}, sessionPrincipal(viewer))
		if err != nil || !decision.HasPlatformRole || !decision.ScopeAllowed {
			t.Fatalf("viewer platform decision = %+v err=%v", decision, err)
		}
		assertSortedUnique(t, "viewer platform permissions", decision.Permissions)
		if !containsString(decision.Permissions, "settings:read") || !containsString(decision.Permissions, "container:list") || containsString(decision.Permissions, "*") {
			t.Fatalf("viewer platform permissions unexpected: %v", decision.Permissions)
		}
		decision, err = f.engine.AccessSurface(f.ctx(), nil, httpx.ScopeSelection{Kind: httpx.AccessScopePlatform}, sessionPrincipal(teamOwner))
		if err != nil || decision.HasPlatformRole || decision.ScopeAllowed || len(decision.Permissions) != 0 {
			t.Fatalf("teamOwner platform decision = %+v err=%v", decision, err)
		}

		// 团队作用域：成员可访问自己的团队；其他团队/不存在/已删除团队不可访问。
		decision, err = f.engine.AccessSurface(f.ctx(), nil, httpx.ScopeSelection{Kind: httpx.AccessScopeTeam, TeamID: teamA}, sessionPrincipal(teamOwner))
		if err != nil || !decision.ScopeAllowed {
			t.Fatalf("teamOwner teamA decision = %+v err=%v", decision, err)
		}
		assertSortedUnique(t, "teamOwner teamA permissions", decision.Permissions)
		ownerPerms, _ := authz.ExpandTemplate(authz.TemplateTeamOwner)
		assertPerms(t, "teamOwner teamA perms", decision.ScopeAllowed, decision.Permissions, ownerPerms)
		for _, teamID := range []string{teamB, teamMissing, teamDel} {
			decision, err = f.engine.AccessSurface(f.ctx(), nil, httpx.ScopeSelection{Kind: httpx.AccessScopeTeam, TeamID: teamID}, sessionPrincipal(teamOwner))
			if err != nil || decision.ScopeAllowed || len(decision.Permissions) != 0 {
				t.Fatalf("teamOwner team %s decision = %+v err=%v", teamID, decision, err)
			}
		}
		// 平台角色可访问既有团队作用域（team:read）；已删除/不存在团队 403（ScopeAllowed=false）。
		decision, err = f.engine.AccessSurface(f.ctx(), nil, httpx.ScopeSelection{Kind: httpx.AccessScopeTeam, TeamID: teamA}, sessionPrincipal(admin))
		if err != nil {
			t.Fatal(err)
		}
		assertPerms(t, "admin teamA", decision.HasPlatformRole && decision.ScopeAllowed, decision.Permissions, []string{"*"})
		for _, teamID := range []string{teamDel, teamMissing} {
			decision, err = f.engine.AccessSurface(f.ctx(), nil, httpx.ScopeSelection{Kind: httpx.AccessScopeTeam, TeamID: teamID}, sessionPrincipal(admin))
			if err != nil || decision.ScopeAllowed {
				t.Fatalf("admin team %s decision = %+v err=%v", teamID, decision, err)
			}
		}

		// 环境作用域：团队 read 授权只暴露 read 级别动作；例外可临时提升到 use/manage。
		decision, err = f.engine.AccessSurface(f.ctx(), nil, httpx.ScopeSelection{Kind: httpx.AccessScopeEnvironment, EnvID: env1}, sessionPrincipal(teamOwner))
		if err != nil || !decision.ScopeAllowed {
			t.Fatalf("teamOwner env1 decision = %+v err=%v", decision, err)
		}
		assertSortedUnique(t, "teamOwner env1 permissions", decision.Permissions)
		if !containsString(decision.Permissions, "container:read") || !containsString(decision.Permissions, "environment:read") {
			t.Fatalf("teamOwner env1 missing read actions: %v", decision.Permissions)
		}
		if containsString(decision.Permissions, "container:create") || containsString(decision.Permissions, "environment:update") {
			t.Fatalf("teamOwner env1 includes actions above read grant: %v", decision.Permissions)
		}
		// 环境 use 例外：新增 use 级别动作，仍不含 manage 级别 environment:update。
		future := f.now() + 3_600_000
		f.insertException(env2, "team", teamA, "environment:use", future, nil)
		decision, err = f.engine.AccessSurface(f.ctx(), nil, httpx.ScopeSelection{Kind: httpx.AccessScopeEnvironment, EnvID: env2}, sessionPrincipal(teamOwner))
		if err != nil || !decision.ScopeAllowed {
			t.Fatalf("teamOwner env2 decision = %+v err=%v", decision, err)
		}
		if !containsString(decision.Permissions, "container:create") || containsString(decision.Permissions, "environment:update") {
			t.Fatalf("teamOwner env2 use permissions = %v", decision.Permissions)
		}
		f.insertException(env2, "team", teamA, "environment:manage", future, nil)
		decision, err = f.engine.AccessSurface(f.ctx(), nil, httpx.ScopeSelection{Kind: httpx.AccessScopeEnvironment, EnvID: env2}, sessionPrincipal(teamOwner))
		if err != nil || !decision.ScopeAllowed || !containsString(decision.Permissions, "environment:update") {
			t.Fatalf("teamOwner env2 manage permissions = %v err=%v", decision.Permissions, err)
		}
		for _, envID := range []string{envDel, envMissing, ""} {
			decision, err = f.engine.AccessSurface(f.ctx(), nil, httpx.ScopeSelection{Kind: httpx.AccessScopeEnvironment, EnvID: envID}, sessionPrincipal(teamOwner))
			if err != nil || decision.ScopeAllowed || len(decision.Permissions) != 0 {
				t.Fatalf("teamOwner env %q decision = %+v err=%v", envID, decision, err)
			}
		}
		// 平台只读通道 env 权限去重排序、不含 *，包含 read 级别动作。
		decision, err = f.engine.AccessSurface(f.ctx(), nil, httpx.ScopeSelection{Kind: httpx.AccessScopeEnvironment, EnvID: env1}, sessionPrincipal(viewer))
		if err != nil || !decision.ScopeAllowed {
			t.Fatalf("viewer env1 decision = %+v err=%v", decision, err)
		}
		assertSortedUnique(t, "viewer env1 permissions", decision.Permissions)
		if !containsString(decision.Permissions, "container:read") || containsString(decision.Permissions, "container:create") || containsString(decision.Permissions, "*") {
			t.Fatalf("viewer env1 permissions = %v", decision.Permissions)
		}
		decision, err = f.engine.AccessSurface(f.ctx(), nil, httpx.ScopeSelection{Kind: httpx.AccessScopeEnvironment, EnvID: envDel}, sessionPrincipal(viewer))
		if err != nil || decision.ScopeAllowed {
			t.Fatalf("viewer deleted env decision = %+v err=%v", decision, err)
		}
		// 无角色普通用户所有作用域均不可访问。
		for _, sel := range []httpx.ScopeSelection{
			{Kind: httpx.AccessScopePlatform},
			{Kind: httpx.AccessScopeTeam, TeamID: teamA},
			{Kind: httpx.AccessScopeEnvironment, EnvID: env1},
		} {
			decision, err = f.engine.AccessSurface(f.ctx(), nil, sel, sessionPrincipal(plain))
			if err != nil || decision.ScopeAllowed {
				t.Fatalf("plain %+v decision = %+v err=%v", sel, decision, err)
			}
			if sel.Kind == httpx.AccessScopePlatform && decision.HasPlatformRole {
				t.Fatalf("plain platform HasPlatformRole=true")
			}
		}
		// 非法作用域类型 fail-closed。
		_, err = f.engine.AccessSurface(f.ctx(), nil, httpx.ScopeSelection{Kind: "bogus"}, sessionPrincipal(admin))
		wantForbidden(t, err)
	})
}

func containsString(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

func assertSortedUnique(t *testing.T, label string, list []string) {
	t.Helper()
	for i := 1; i < len(list); i++ {
		if list[i-1] >= list[i] {
			t.Fatalf("%s not strictly sorted/unique: %v", label, list)
		}
	}
}

func assertPerms(t *testing.T, label string, ok bool, got, want []string) {
	t.Helper()
	if !ok {
		t.Fatalf("%s: expected allowed, got denied (perms=%v)", label, got)
	}
	if len(got) != len(want) {
		t.Fatalf("%s perms = %v, want %v", label, got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("%s perms = %v, want %v", label, got, want)
		}
	}
}

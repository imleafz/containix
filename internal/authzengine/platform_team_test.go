package authzengine_test

import (
	"net/http"
	"testing"

	"github.com/imleafz/containix/internal/authz"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/testutil/testdb"
)

func TestPlatformChannelsScopeLevelsAndBuiltinGlobalScope(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *testdb.DB) {
		f := newFixture(t, db)
		env1, env2 := testUUID(1), testUUID(2)
		admin, operator, viewer := testUUID(10), testUUID(11), testUUID(12)
		custom, plain := testUUID(13), testUUID(14)
		for _, id := range []string{admin, operator, viewer, custom, plain} {
			f.insertUser(id)
		}
		f.insertEnv(env1, false)
		f.insertEnv(env2, true)

		roleAdmin, roleOperator, roleViewer := testUUID(100), testUUID(101), testUUID(102)
		f.insertBuiltinRole(roleAdmin, "", authz.TemplatePlatformAdmin)
		f.insertBuiltinRole(roleOperator, "", authz.TemplatePlatformOperator)
		f.insertBuiltinRole(roleViewer, "", authz.TemplatePlatformViewer)
		roleCustom := testUUID(103)
		f.insertRole(roleCustom, "", "custom_env_ops", []string{"environment:read", "environment:update", "container:read"})
		f.assignRole(admin, roleAdmin)
		f.assignRole(operator, roleOperator)
		f.assignRole(viewer, roleViewer)
		f.assignRole(custom, roleCustom)

		envRead := testRoute("environment:read", httpx.MetaScopeEnvironment, "/api/v1/environments/{envId}")
		containerRead := testRoute("container:read", httpx.MetaScopeEnvironment, "/api/v1/docker/{envId}/containers")
		containerCreate := testRoute("container:create", httpx.MetaScopeEnvironment, "/api/v1/docker/{envId}/containers")
		settingsRead := testRoute("settings:read", httpx.MetaScopePlatform, "/api/v1/settings")
		settingsUpdate := testRoute("settings:update", httpx.MetaScopePlatform, "/api/v1/settings")
		tagsRead := testRoute("environment:read", httpx.MetaScopeEnvironment, "/api/v1/environments/{envId}/tags")
		tagsWrite := testRoute("environment:update", httpx.MetaScopeEnvironment, "/api/v1/environments/{envId}/tags")
		grantsWrite := testRoute("environment:manage", httpx.MetaScopeEnvironment, "/api/v1/environments/{envId}/grants")

		envPath := "/api/v1/environments/" + env1
		containerPath := "/api/v1/docker/" + env1 + "/containers"

		// platform_admin: `*` + 未删除环境隐式全局范围；删除环境 404。
		wantAllowed(t, f.authorize(sessionPrincipal(admin), envRead, envPath))
		wantNotFound(t, f.authorize(sessionPrincipal(admin), envRead, "/api/v1/environments/"+env2))
		wantAllowed(t, f.authorize(sessionPrincipal(admin), containerCreate, containerPath))
		wantAllowed(t, f.authorize(sessionPrincipal(admin), settingsRead, "/api/v1/settings"))
		wantAllowed(t, f.authorize(sessionPrincipal(admin), grantsWrite, "/api/v1/environments/"+env1+"/grants"))

		// platform_operator / platform_viewer 自动拥有全局范围，按各自动作集合受限。
		wantAllowed(t, f.authorize(sessionPrincipal(operator), envRead, envPath))
		wantAllowed(t, f.authorize(sessionPrincipal(operator), containerCreate, containerPath))
		wantAllowed(t, f.authorize(sessionPrincipal(operator), settingsRead, "/api/v1/settings"))
		wantForbidden(t, f.authorize(sessionPrincipal(operator), settingsUpdate, "/api/v1/settings"))

		wantAllowed(t, f.authorize(sessionPrincipal(viewer), envRead, envPath))
		wantAllowed(t, f.authorize(sessionPrincipal(viewer), containerRead, containerPath))
		wantForbidden(t, f.authorize(sessionPrincipal(viewer), containerCreate, containerPath))
		wantAllowed(t, f.authorize(sessionPrincipal(viewer), settingsRead, "/api/v1/settings"))
		// 平台内置角色的全局范围满足敏感环境页面 manage 级别 + environment:read 动作。
		wantAllowed(t, f.authorize(sessionPrincipal(viewer), tagsRead, "/api/v1/environments/"+env1+"/tags"))

		// 自定义平台角色不自动获得环境范围，需显式 user grant（或有效例外）。
		wantForbidden(t, f.authorize(sessionPrincipal(custom), envRead, envPath))
		wantForbidden(t, f.authorize(sessionPrincipal(custom), containerRead, containerPath))
		// 直接用户 grant 仅与平台通道动作组合。
		f.insertGrant(env1, "user", custom, "environment:read")
		wantAllowed(t, f.authorize(sessionPrincipal(custom), envRead, envPath))
		wantAllowed(t, f.authorize(sessionPrincipal(custom), containerRead, containerPath))
		// 敏感环境页面读要求 manage 级别；写环境设置另需 environment:update（已有）且 manage 级别。
		wantForbidden(t, f.authorize(sessionPrincipal(custom), tagsRead, "/api/v1/environments/"+env1+"/tags"))
		wantForbidden(t, f.authorize(sessionPrincipal(custom), tagsWrite, "/api/v1/environments/"+env1+"/tags"))
		// 目录动作 environment:manage 仍仅平台角色可持有；namespace 隔离：
		// 授予范围级别 environment:manage 不授予同名动作。
		f.insertGrant(env1, "user", custom, "environment:manage")
		wantAllowed(t, f.authorize(sessionPrincipal(custom), tagsRead, "/api/v1/environments/"+env1+"/tags"))
		wantAllowed(t, f.authorize(sessionPrincipal(custom), tagsWrite, "/api/v1/environments/"+env1+"/tags"))
		wantForbidden(t, f.authorize(sessionPrincipal(custom), grantsWrite, "/api/v1/environments/"+env1+"/grants"))

		// 环境范围级别命名空间不接受目录动作；非法范围值不授予范围。
		badGrantUser := testUUID(15)
		f.insertUser(badGrantUser)
		f.assignRole(badGrantUser, roleCustom)
		f.insertGrant(env1, "user", badGrantUser, "container:read")
		wantForbidden(t, f.authorize(sessionPrincipal(badGrantUser), envRead, envPath))

		// grant 不使已软删除环境可访问。
		f.insertGrant(env2, "user", custom, "environment:manage")
		wantNotFound(t, f.authorize(sessionPrincipal(custom), envRead, "/api/v1/environments/"+env2))

		// 普通用户无任何平台通道。
		wantForbidden(t, f.authorize(sessionPrincipal(plain), settingsRead, "/api/v1/settings"))
	})
}

func TestTeamChannelsIsolationGrantsExceptionsAndTags(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *testdb.DB) {
		f := newFixture(t, db)
		env1, env2 := testUUID(1), testUUID(2)
		teamA, teamB, teamDel := testUUID(30), testUUID(31), testUUID(32)
		f.insertEnv(env1, false)
		f.insertEnv(env2, false)
		f.insertTeam(teamA, false)
		f.insertTeam(teamB, false)
		f.insertTeam(teamDel, true)

		envRead := testRoute("environment:read", httpx.MetaScopeEnvironment, "/api/v1/environments/{envId}")
		containerRead := testRoute("container:read", httpx.MetaScopeEnvironment, "/api/v1/docker/{envId}/containers")
		containerCreate := testRoute("container:create", httpx.MetaScopeEnvironment, "/api/v1/docker/{envId}/containers")
		tagsRead := testRoute("environment:read", httpx.MetaScopeEnvironment, "/api/v1/environments/{envId}/tags")
		tagsWrite := testRoute("environment:update", httpx.MetaScopeEnvironment, "/api/v1/environments/{envId}/tags")
		grantsWrite := testRoute("environment:manage", httpx.MetaScopeEnvironment, "/api/v1/environments/{envId}/grants")
		teamRead := testRoute("team:read", httpx.MetaScopeTeam, "/api/v1/teams/{id}")

		envPath := "/api/v1/environments/" + env1
		containerPath := "/api/v1/docker/" + env1 + "/containers"

		// 跨团队不并集：userAB 在 A 有 create 动作无范围，在 B 有范围无 create 动作。
		userAB := testUUID(20)
		f.insertUser(userAB)
		f.insertMember(teamA, userAB, "member")
		f.insertMember(teamB, userAB, "member")
		roleTA := testUUID(40)
		roleTB := testUUID(41)
		f.insertRole(roleTA, teamA, "custom_team_a", []string{"environment:read", "container:create"})
		f.insertRole(roleTB, teamB, "custom_team_b", []string{"environment:read", "container:read"})
		f.assignRole(userAB, roleTA)
		f.assignRole(userAB, roleTB)
		f.insertGrant(env1, "team", teamB, "environment:use")
		wantForbidden(t, f.authorize(sessionPrincipal(userAB), containerCreate, containerPath))
		wantAllowed(t, f.authorize(sessionPrincipal(userAB), containerRead, containerPath))
		wantAllowed(t, f.authorize(sessionPrincipal(userAB), envRead, envPath))

		// A 只有 read 范围时 create 仍拒绝（use 级别不足）；限时例外提供 use 后放行。
		f.insertGrant(env1, "team", teamA, "environment:read")
		wantForbidden(t, f.authorize(sessionPrincipal(userAB), containerCreate, containerPath))
		now := f.now()
		future := now + 3_600_000
		revoked := now
		f.insertException(env1, "team", teamA, "environment:use", future, nil)
		wantAllowed(t, f.authorize(sessionPrincipal(userAB), containerCreate, containerPath))
		// 过期例外（数据库时间）不再生效。
		f.exec(`UPDATE environment_grant_exceptions SET expires_at = ? WHERE subject_type = 'team' AND subject_id = ?`,
			now-1_000, teamA)
		wantForbidden(t, f.authorize(sessionPrincipal(userAB), containerCreate, containerPath))
		// 撤销例外失效。
		f.exec(`UPDATE environment_grant_exceptions SET expires_at = ?, revoked_at = ? WHERE subject_type = 'team' AND subject_id = ?`,
			future, revoked, teamA)
		wantForbidden(t, f.authorize(sessionPrincipal(userAB), containerCreate, containerPath))
		// 恢复有效例外后再次放行；其他环境无范围（environment_tags 不参与运行时求值）。
		f.insertException(env1, "team", teamA, "environment:use", future, nil)
		wantAllowed(t, f.authorize(sessionPrincipal(userAB), containerCreate, containerPath))
		f.exec(`INSERT INTO environment_tags (env_id, tag, created_at) VALUES (?, 'prod', ?)`, env2, now)
		wantForbidden(t, f.authorize(sessionPrincipal(userAB), containerRead, "/api/v1/docker/"+env2+"/containers"))
		// env2 只有 tag 没有授权边 -> 拒绝；env1 有授权边无 tag -> 已放行。

		// 直接用户 grant 只与平台通道动作组合，不能与团队角色能力组合。
		userDirect := testUUID(22)
		f.insertUser(userDirect)
		f.insertMember(teamA, userDirect, "owner")
		roleOwnerA := testUUID(42)
		f.insertBuiltinRole(roleOwnerA, teamA, authz.TemplateTeamOwner)
		f.assignRole(userDirect, roleOwnerA)
		// 清掉 teamA 现有 grant/exception，仅保留用户直接 grant。
		f.exec(`DELETE FROM environment_grants WHERE env_id = ? AND subject_type = 'team' AND subject_id = ?`, env1, teamA)
		f.exec(`DELETE FROM environment_grant_exceptions WHERE env_id = ? AND subject_type = 'team' AND subject_id = ?`, env1, teamA)
		f.insertGrant(env1, "user", userDirect, "environment:manage")
		wantForbidden(t, f.authorize(sessionPrincipal(userDirect), envRead, envPath))
		wantForbidden(t, f.authorize(sessionPrincipal(userDirect), containerCreate, containerPath))
		wantForbidden(t, f.authorize(sessionPrincipal(userDirect), tagsRead, "/api/v1/environments/"+env1+"/tags"))

		// team_owner + 团队 use 范围：基础动作可用，敏感环境页面需 manage 级别；平台专属动作永不可用。
		f.insertGrant(env1, "team", teamA, "environment:use")
		wantAllowed(t, f.authorize(sessionPrincipal(userDirect), envRead, envPath))
		wantAllowed(t, f.authorize(sessionPrincipal(userDirect), containerCreate, containerPath))
		wantForbidden(t, f.authorize(sessionPrincipal(userDirect), tagsRead, "/api/v1/environments/"+env1+"/tags"))
		wantForbidden(t, f.authorize(sessionPrincipal(userDirect), tagsWrite, "/api/v1/environments/"+env1+"/tags"))
		f.insertException(env1, "team", teamA, "environment:manage", future, nil)
		wantAllowed(t, f.authorize(sessionPrincipal(userDirect), tagsRead, "/api/v1/environments/"+env1+"/tags"))
		wantAllowed(t, f.authorize(sessionPrincipal(userDirect), tagsWrite, "/api/v1/environments/"+env1+"/tags"))
		wantForbidden(t, f.authorize(sessionPrincipal(userDirect), grantsWrite, "/api/v1/environments/"+env1+"/grants"))

		// 团队作用域：成员可访问自己的团队，非成员 403；已删除团队 404。
		wantAllowed(t, f.authorize(sessionPrincipal(userDirect), teamRead, "/api/v1/teams/"+teamA))
		otherUser := testUUID(23)
		f.insertUser(otherUser)
		wantForbidden(t, f.authorize(sessionPrincipal(otherUser), teamRead, "/api/v1/teams/"+teamA))
		wantNotFound(t, f.authorize(sessionPrincipal(userDirect), teamRead, "/api/v1/teams/"+teamDel))

		// 移出团队后即使 user_roles 仍保留，团队通道立即失效。
		f.removeMember(teamA, userDirect)
		wantForbidden(t, f.authorize(sessionPrincipal(userDirect), containerRead, containerPath))

		// 已软删除团队的有效成员关系与授权均不生效。
		userDel := testUUID(24)
		f.insertUser(userDel)
		f.insertMember(teamDel, userDel, "owner")
		roleDel := testUUID(43)
		f.insertBuiltinRole(roleDel, teamDel, authz.TemplateTeamViewer)
		f.assignRole(userDel, roleDel)
		f.insertGrant(env1, "team", teamDel, "environment:manage")
		wantForbidden(t, f.authorize(sessionPrincipal(userDel), containerRead, containerPath))

		// 损坏的团队角色（内置模板集合不匹配 / 自定义角色含平台专属动作）fail-closed。
		teamBad := testUUID(33)
		f.insertTeam(teamBad, false)
		userBad := testUUID(25)
		f.insertUser(userBad)
		f.insertMember(teamBad, userBad, "member")
		roleBadCustom := testUUID(44)
		f.insertRole(roleBadCustom, teamBad, "custom_team_bad", []string{"container:read", "settings:read"})
		f.assignRole(userBad, roleBadCustom)
		f.insertGrant(env1, "team", teamBad, "environment:use")
		wantForbidden(t, f.authorize(sessionPrincipal(userBad), containerRead, containerPath))

		teamBad2 := testUUID(34)
		f.insertTeam(teamBad2, false)
		userBad2 := testUUID(26)
		f.insertUser(userBad2)
		f.insertMember(teamBad2, userBad2, "member")
		roleBadBuiltin := testUUID(45)
		f.insertRole(roleBadBuiltin, teamBad2, string(authz.TemplateTeamOwner), []string{"container:read"})
		f.assignRole(userBad2, roleBadBuiltin)
		f.insertGrant(env1, "team", teamBad2, "environment:use")
		wantForbidden(t, f.authorize(sessionPrincipal(userBad2), containerRead, containerPath))

		// 自定义平台角色携带 `*` 视为损坏权限，fail-closed。
		userWildcard := testUUID(27)
		f.insertUser(userWildcard)
		roleWildcard := testUUID(46)
		f.insertRole(roleWildcard, "", "custom_wildcard", []string{"*"})
		f.assignRole(userWildcard, roleWildcard)
		wantForbidden(t, f.authorize(sessionPrincipal(userWildcard), testRoute("settings:read", httpx.MetaScopePlatform, "/api/v1/settings"), "/api/v1/settings"))
	})
}

func TestRequestMethodDoesNotBypassRouteScope(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *testdb.DB) {
		f := newFixture(t, db)
		user := testUUID(50)
		f.insertUser(user)
		// 缺失环境上下文（scope=environment 但路径无 envId）fail-closed。
		meta := testRoute("container:read", httpx.MetaScopeEnvironment, "/api/v1/containers")
		meta.Method = http.MethodGet
		wantForbidden(t, f.authorize(sessionPrincipal(user), meta, "/api/v1/containers"))
		// 未认证 principal fail-closed。
		wantForbidden(t, f.authorize(httpx.Principal{}, testRoute("", httpx.MetaScopeNone, "/x"), "/x"))
	})
}

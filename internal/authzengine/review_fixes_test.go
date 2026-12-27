package authzengine_test

import (
	"net/http"
	"testing"

	"github.com/imleafz/containix/internal/accesssurface"
	"github.com/imleafz/containix/internal/authz"
	"github.com/imleafz/containix/internal/authzengine"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/testutil/testdb"
)

func TestCustomRolesCannotReuseBuiltinTemplateKeys(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *testdb.DB) {
		f := newFixture(t, db)
		env1 := testUUID(1)
		teamA := testUUID(30)
		f.insertEnv(env1, false)
		f.insertTeam(teamA, false)

		forgedOperator, forgedViewer, forgedAdmin, forgedTeam, builtinUnknown, validCustom :=
			testUUID(10), testUUID(11), testUUID(12), testUUID(14), testUUID(15), testUUID(16)
		for _, id := range []string{forgedOperator, forgedViewer, forgedAdmin, forgedTeam, builtinUnknown, validCustom} {
			f.insertUser(id)
		}
		opPerms, _ := authz.ExpandTemplate(authz.TemplatePlatformOperator)
		viewerPerms, _ := authz.ExpandTemplate(authz.TemplatePlatformViewer)
		teamOwnerPerms, _ := authz.ExpandTemplate(authz.TemplateTeamOwner)

		// is_builtin=0 但复用内置 template_key：视为伪造/不一致数据，整条通道 fail-closed。
		roleOpFake := testUUID(100)
		f.insertRoleWithBuiltin(roleOpFake, "", string(authz.TemplatePlatformOperator), false, opPerms)
		f.assignRole(forgedOperator, roleOpFake)
		roleViewerFake := testUUID(101)
		f.insertRoleWithBuiltin(roleViewerFake, "", string(authz.TemplatePlatformViewer), false, viewerPerms)
		f.assignRole(forgedViewer, roleViewerFake)
		roleAdminFake := testUUID(102)
		f.insertRoleWithBuiltin(roleAdminFake, "", string(authz.TemplatePlatformAdmin), false, []string{"*"})
		f.assignRole(forgedAdmin, roleAdminFake)
		roleTeamFake := testUUID(104)
		f.insertRoleWithBuiltin(roleTeamFake, teamA, string(authz.TemplateTeamOwner), false, teamOwnerPerms)
		f.assignRole(forgedTeam, roleTeamFake)
		f.insertMember(teamA, forgedTeam, "member")
		f.insertGrant(env1, "team", teamA, "environment:manage")
		roleBuiltinUnknown := testUUID(105)
		f.insertRoleWithBuiltin(roleBuiltinUnknown, "", "custom_unknown_template", true, []string{"settings:read"})
		f.assignRole(builtinUnknown, roleBuiltinUnknown)
		// 合法自定义平台角色（非内置 template_key、无 `*`）仍按普通权限求值。
		roleValid := testUUID(106)
		f.insertRoleWithBuiltin(roleValid, "", "custom_settings_reader", false, []string{"settings:read"})
		f.assignRole(validCustom, roleValid)

		settingsRead := testRoute("settings:read", httpx.MetaScopePlatform, "/api/v1/settings")
		envRead := testRoute("environment:read", httpx.MetaScopeEnvironment, "/api/v1/environments/{envId}")
		containerRead := testRoute("container:read", httpx.MetaScopeEnvironment, "/api/v1/docker/{envId}/containers")
		elevMeta := testRoute("node_file:update", httpx.MetaScopeObject, "/api/v1/environments/{envId}/files/content")
		elevMeta.Method = http.MethodPut
		elevMeta.Elevation = httpx.MetaElevationRequired
		envPath := "/api/v1/environments/" + env1
		containerPath := "/api/v1/docker/" + env1 + "/containers"

		for _, tc := range []struct {
			name string
			user string
		}{
			{"forged operator template key", forgedOperator},
			{"forged viewer template key", forgedViewer},
			{"forged admin template key", forgedAdmin},
			{"builtin flag with unknown template key", builtinUnknown},
		} {
			t.Run(tc.name, func(t *testing.T) {
				wantForbidden(t, f.authorize(sessionPrincipal(tc.user), settingsRead, "/api/v1/settings"))
				wantForbidden(t, f.authorize(sessionPrincipal(tc.user), envRead, envPath))
				decision, err := f.engine.AccessSurface(f.ctx(), nil, httpx.ScopeSelection{Kind: httpx.AccessScopePlatform}, sessionPrincipal(tc.user))
				if err != nil || decision.HasPlatformRole || decision.ScopeAllowed {
					t.Fatalf("forged role access-surface = %+v err=%v", decision, err)
				}
			})
		}
		// 伪造 platform_admin template_key 不得获得管理员或 elevation 资格。
		wantForbidden(t, f.authorize(sessionPrincipal(forgedAdmin), containerRead, containerPath))
		wantForbidden(t, f.authorize(sessionPrincipal(forgedAdmin), elevMeta, "/api/v1/environments/"+env1+"/files/content"))
		// 伪造团队内置模板键的团队角色通道 fail-closed。
		wantForbidden(t, f.authorize(sessionPrincipal(forgedTeam), containerRead, containerPath))
		// 合法自定义平台角色仍按普通权限工作。
		wantAllowed(t, f.authorize(sessionPrincipal(validCustom), settingsRead, "/api/v1/settings"))
	})
}

func TestCustomPlatformRoleWithBuiltinAdminTemplateKeyAndOrdinaryPermissionsFailsClosed(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *testdb.DB) {
		f := newFixture(t, db)
		user := testUUID(10)
		f.insertUser(user)
		role := testUUID(11)
		f.insertRoleWithBuiltin(role, "", string(authz.TemplatePlatformAdmin), false, []string{"settings:read"})
		f.assignRole(user, role)
		wantForbidden(t, f.authorize(sessionPrincipal(user), testRoute("settings:read", httpx.MetaScopePlatform, "/api/v1/settings"), "/api/v1/settings"))
		decision, err := f.engine.AccessSurface(f.ctx(), nil, httpx.ScopeSelection{Kind: httpx.AccessScopePlatform}, sessionPrincipal(user))
		if err != nil || decision.HasPlatformRole || decision.ScopeAllowed {
			t.Fatalf("forged admin template key ordinary permissions decision = %+v err=%v", decision, err)
		}
	})
}

func TestCanReferenceObjectRequiresSameTeamChannel(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *testdb.DB) {
		f := newFixture(t, db)
		env1 := testUUID(1)
		teamA, teamB := testUUID(30), testUUID(31)
		f.insertEnv(env1, false)
		f.insertTeam(teamA, false)
		f.insertTeam(teamB, false)

		user, userNoRole, other := testUUID(40), testUUID(41), testUUID(42)
		for _, id := range []string{user, userNoRole, other} {
			f.insertUser(id)
		}
		roleA, roleB := testUUID(50), testUUID(51)
		f.insertRole(roleA, teamA, "custom_ref_a", []string{"environment:read", "container:read"})
		f.insertRole(roleB, teamB, "custom_ref_b", []string{"environment:read", "container:read"})
		f.assignRole(user, roleA)
		f.assignRole(user, roleB)
		f.insertMember(teamA, user, "member")
		f.insertMember(teamB, user, "member")
		f.insertMember(teamB, userNoRole, "member")
		f.insertGrant(env1, "team", teamA, "environment:read")

		objTeamB := "obj-team-b"
		objTeamA := "obj-team-a"
		objUserOwned := "obj-user-owned"
		objSharedToUser := "obj-shared-to-user"
		f.insertOwnership(env1, "container", objTeamB, "team", teamB)
		f.insertOwnership(env1, "container", objTeamA, "team", teamA)
		f.insertOwnership(env1, "container", objUserOwned, "user", user)
		f.insertOwnership(env1, "container", objSharedToUser, "user", other)
		f.insertShare(env1, "container", objTeamB, "team", teamB)
		f.insertShare(env1, "container", objTeamA, "team", teamA)
		f.insertShare(env1, "container", objSharedToUser, "user", user)

		ref := func(principal httpx.Principal, id string) bool {
			t.Helper()
			ok, err := f.engine.CanReferenceObject(f.ctx(), principal, env1, "container", id)
			if err != nil {
				t.Fatalf("CanReferenceObject(%s): %v", id, err)
			}
			return ok
		}

		// 团队 A 有 env read，团队 B 无 grant：不得把团队 A 的范围拼接到团队 B 归属/共享。
		if ref(sessionPrincipal(user), objTeamB) {
			t.Fatal("team A env scope combined with team B ownership/share must be denied")
		}
		if !ref(sessionPrincipal(user), objTeamA) {
			t.Fatal("team A own channel scope+ownership should allow reference")
		}
		if !ref(sessionPrincipal(user), objUserOwned) || !ref(sessionPrincipal(user), objSharedToUser) {
			t.Fatal("user-level ownership/share with a single env-scope channel should allow reference")
		}
		// 团队 B 有 grant 但成员无有效角色：即使同团队有 grant 也不能引用。
		f.insertGrant(env1, "team", teamB, "environment:read")
		if ref(sessionPrincipal(userNoRole), objTeamB) {
			t.Fatal("member without valid role must not allow team reference")
		}
		// user 在团队 B 拥有有效角色且团队 B 自身有 env read -> 同一团队通道满足。
		if !ref(sessionPrincipal(user), objTeamB) {
			t.Fatal("team B own channel scope+role should allow ownership/share reference")
		}
		// 团队 API Key 仅匹配指定团队：teamA key 不能借用团队 B 的成员/共享资格。
		keyTeamA := testUUID(200)
		f.insertAPIKey(keyTeamA, "team", user, teamA, `["container:read"]`, nil, nil)
		if ref(apiKeyPrincipal(keyTeamA), objTeamB) {
			t.Fatal("team A API key must not combine team B membership/share")
		}
		if !ref(apiKeyPrincipal(keyTeamA), objTeamA) {
			t.Fatal("team A API key should reference team A owned object via own channel")
		}
	})
}

func TestSensitiveEnvironmentPathsRequireManageAcrossAuthorizeAndAccessSurface(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *testdb.DB) {
		f := newFixture(t, db)
		env1 := testUUID(1)
		teamA := testUUID(30)
		teamOwner, viewer, admin := testUUID(40), testUUID(41), testUUID(42)
		f.insertEnv(env1, false)
		f.insertTeam(teamA, false)
		for _, id := range []string{teamOwner, viewer, admin} {
			f.insertUser(id)
		}
		roleOwner := testUUID(50)
		f.insertBuiltinRole(roleOwner, teamA, authz.TemplateTeamOwner)
		f.assignRole(teamOwner, roleOwner)
		f.insertMember(teamA, teamOwner, "owner")
		f.insertGrant(env1, "team", teamA, "environment:read")
		roleViewer, roleAdmin := testUUID(51), testUUID(52)
		f.insertBuiltinRole(roleViewer, "", authz.TemplatePlatformViewer)
		f.insertBuiltinRole(roleAdmin, "", authz.TemplatePlatformAdmin)
		f.assignRole(viewer, roleViewer)
		f.assignRole(admin, roleAdmin)

		tagsMeta := testRoute("environment:read", httpx.MetaScopeEnvironment, "/api/v1/environments/{envId}/tags")
		emptySensitive := testRoute("", httpx.MetaScopeEnvironment, "/api/v1/environments/{envId}/tags")
		normalRead := testRoute("environment:read", httpx.MetaScopeEnvironment, "/api/v1/environments/{envId}")
		emptyNormal := testRoute("", httpx.MetaScopeEnvironment, "/api/v1/environments/{envId}")
		envPath := "/api/v1/environments/" + env1
		tagsPath := envPath + "/tags"

		if got := authzengine.RequiredScopeLevel(emptySensitive); got != authz.ScopeLevelManage {
			t.Fatalf("RequiredScopeLevel(empty permission sensitive path) = %q, want manage", got)
		}
		if got := httpx.EnvironmentScopeRequirement(emptySensitive); got != authz.ScopeLevelManage {
			t.Fatalf("httpx.EnvironmentScopeRequirement(empty sensitive) = %q, want manage", got)
		}
		// 团队只有 read grant：敏感页面读（含空权限敏感路径）403，普通页面读放行。
		wantForbidden(t, f.authorize(sessionPrincipal(teamOwner), tagsMeta, tagsPath))
		wantForbidden(t, f.authorize(sessionPrincipal(teamOwner), emptySensitive, tagsPath))
		wantAllowed(t, f.authorize(sessionPrincipal(teamOwner), normalRead, envPath))
		wantAllowed(t, f.authorize(sessionPrincipal(teamOwner), emptyNormal, envPath))

		// 访问面与后端共用路由级最小范围级别规则：read grant 下 tags/access 页面不在 allowed。
		reg := httpx.NewRegistry(httpx.RegistryOptions{})
		normalRoute := testRoute("environment:read", httpx.MetaScopeEnvironment, "/api/v1/environments/{envId}")
		normalRoute.ID = "api.environment.get"
		normalRoute.OperationID = "getEnvironment"
		normalRoute.Audit = []string{httpx.AuditTokenDenial}
		tagsRoute := tagsMeta
		tagsRoute.ID = "api.environment.tags.get"
		tagsRoute.OperationID = "getEnvironmentTags"
		tagsRoute.Audit = []string{httpx.AuditTokenDenial}
		emptyAccessRoute := testRoute("", httpx.MetaScopeEnvironment, "/api/v1/environments/{envId}/access")
		emptyAccessRoute.ID = "api.environment.access.get"
		emptyAccessRoute.OperationID = "getEnvironmentAccess"
		emptyAccessRoute.Surface = httpx.MetaSurfaceAPI
		emptyAccessRoute.Auth = httpx.MetaAuthSessionOrAPIKey
		emptyAccessRoute.Audit = []string{httpx.AuditTokenNone}
		for _, meta := range []httpx.RouteMeta{normalRoute, tagsRoute, emptyAccessRoute} {
			if err := meta.Validate(); err != nil {
				t.Fatalf("route meta invalid: %v (%+v)", err, meta)
			}
			if err := reg.Register(meta, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
			})); err != nil {
				t.Fatalf("register: %v", err)
			}
		}
		svc := accesssurface.Service{Registry: reg}
		sel := httpx.ScopeSelection{Kind: httpx.AccessScopeEnvironment, EnvID: env1}
		decision, err := f.engine.AccessSurface(f.ctx(), nil, sel, sessionPrincipal(teamOwner))
		if err != nil || !decision.ScopeAllowed || !containsString(decision.Permissions, "environment:read") {
			t.Fatalf("teamOwner env access-surface decision = %+v err=%v", decision, err)
		}
		if decision.PermissionLevels["environment:read"] != authz.ScopeLevelRead {
			t.Fatalf("teamOwner environment:read level = %q, want read", decision.PermissionLevels["environment:read"])
		}
		data, appErr := svc.Resolve(f.ctx(), sessionPrincipal(teamOwner), sel, decision)
		if appErr != nil {
			t.Fatal(appErr)
		}
		if !containsString(data.Allowed, "api.environment.get") {
			t.Fatalf("normal env route missing at read level: %v", data.Allowed)
		}
		if containsString(data.Allowed, "api.environment.tags.get") || containsString(data.Allowed, "api.environment.access.get") {
			t.Fatalf("sensitive env routes leaked at read level: %v", data.Allowed)
		}

		// 平台内置 read-only 角色仍按全局范围 + environment:read 动作读取敏感页面。
		viewerDecision, err := f.engine.AccessSurface(f.ctx(), nil, sel, sessionPrincipal(viewer))
		if err != nil || !viewerDecision.ScopeAllowed {
			t.Fatalf("viewer env decision = %+v err=%v", viewerDecision, err)
		}
		viewerData, appErr := svc.Resolve(f.ctx(), sessionPrincipal(viewer), sel, viewerDecision)
		if appErr != nil {
			t.Fatal(appErr)
		}
		if !containsString(viewerData.Allowed, "api.environment.tags.get") {
			t.Fatalf("platform viewer should see sensitive read pages under global scope: %v", viewerData.Allowed)
		}

		// 团队 manage 例外提升后：后端放行且访问面包含敏感页面。
		future := f.now() + 3_600_000
		f.insertException(env1, "team", teamA, "environment:manage", future, nil)
		wantAllowed(t, f.authorize(sessionPrincipal(teamOwner), tagsMeta, tagsPath))
		wantAllowed(t, f.authorize(sessionPrincipal(teamOwner), emptySensitive, tagsPath))
		decision, err = f.engine.AccessSurface(f.ctx(), nil, sel, sessionPrincipal(teamOwner))
		if err != nil || !decision.ScopeAllowed || decision.PermissionLevels["environment:read"] != authz.ScopeLevelManage {
			t.Fatalf("teamOwner manage decision = %+v err=%v", decision, err)
		}
		data, appErr = svc.Resolve(f.ctx(), sessionPrincipal(teamOwner), sel, decision)
		if appErr != nil {
			t.Fatal(appErr)
		}
		if !containsString(data.Allowed, "api.environment.tags.get") || !containsString(data.Allowed, "api.environment.access.get") {
			t.Fatalf("sensitive env routes missing at manage level: %v", data.Allowed)
		}
	})
}

func TestCustomPlatformRoleEnvironmentUseDoesNotManageAllObjects(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *testdb.DB) {
		f := newFixture(t, db)
		env1 := testUUID(1)
		customUser, other := testUUID(40), testUUID(41)
		f.insertEnv(env1, false)
		f.insertUser(customUser)
		f.insertUser(other)
		role := testUUID(50)
		f.insertRole(role, "", "custom_object_use", []string{"environment:read", "container:update", "container:share"})
		f.assignRole(customUser, role)
		f.insertGrant(env1, "user", customUser, "environment:use")

		objOther := "obj-other"
		objOwn := "obj-own"
		objUnowned := "obj-unowned"
		f.insertOwnership(env1, "container", objOther, "user", other)
		f.insertOwnership(env1, "container", objOwn, "user", customUser)

		updateMeta := testRoute("container:update", httpx.MetaScopeObject, "/api/v1/docker/{envId}/containers/{id}")
		shareMeta := testRoute("container:share", httpx.MetaScopeObject, "/api/v1/docker/{envId}/containers/{id}/shares")
		updatePath := func(id string) string { return "/api/v1/docker/" + env1 + "/containers/" + id }
		sharePath := func(id string) string { return "/api/v1/docker/" + env1 + "/containers/" + id + "/shares" }

		// environment:use 不是全对象管理者：他人对象 update/share 均 404。
		wantNotFound(t, f.authorize(sessionPrincipal(customUser), updateMeta, updatePath(objOther)))
		wantNotFound(t, f.authorize(sessionPrincipal(customUser), shareMeta, sharePath(objOther)))
		// 自己的对象与无归属对象仍可用。
		wantAllowed(t, f.authorize(sessionPrincipal(customUser), updateMeta, updatePath(objOwn)))
		wantAllowed(t, f.authorize(sessionPrincipal(customUser), shareMeta, sharePath(objOwn)))
		wantAllowed(t, f.authorize(sessionPrincipal(customUser), updateMeta, updatePath(objUnowned)))
		// 显式 environment:manage 例外才是管理者，可操作他人对象。
		future := f.now() + 3_600_000
		f.insertException(env1, "user", customUser, "environment:manage", future, nil)
		wantAllowed(t, f.authorize(sessionPrincipal(customUser), updateMeta, updatePath(objOther)))
		wantAllowed(t, f.authorize(sessionPrincipal(customUser), shareMeta, sharePath(objOther)))
	})
}

func TestPlatformReadOnlyAuditCoversExportAndCollectionsNotIDNames(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *testdb.DB) {
		f := newFixture(t, db)
		viewer := testUUID(10)
		f.insertUser(viewer)
		roleViewer := testUUID(20)
		f.insertBuiltinRole(roleViewer, "", authz.TemplatePlatformViewer)
		f.assignRole(viewer, roleViewer)

		// 真实 /api/v1/audit/export 元数据形态（路由 id 不含 .list，权限为 audit:read）。
		exportMeta := testRoute("audit:read", httpx.MetaScopePlatform, "/api/v1/audit/export")
		exportMeta.ID = "api.audit.export"
		exportMeta.OperationID = "exportAuditLogs"
		exportMeta.Audit = []string{httpx.AuditTokenDenial}
		wantAllowed(t, f.authorize(sessionPrincipal(viewer), exportMeta, "/api/v1/audit/export"))
		events := f.audit.snapshot()
		if len(events) != 1 || events[0].Outcome != "allow" || events[0].RouteID != "api.audit.export" ||
			events[0].Reason != "platform_read_only_access" {
			t.Fatalf("audit export allow audit = %+v", events)
		}

		// 任意集合/导出路径不依赖路由 id 命名也留痕。
		customCollection := testRoute("audit:read", httpx.MetaScopePlatform, "/api/v1/archive/export")
		customCollection.ID = "api.custom.get"
		customCollection.OperationID = "getArchiveExport"
		wantAllowed(t, f.authorize(sessionPrincipal(viewer), customCollection, "/api/v1/archive/export"))
		events = f.audit.snapshot()
		if len(events) != 2 || events[1].RouteID != "api.custom.get" || events[1].Outcome != "allow" {
			t.Fatalf("custom collection allow audit = %+v", events)
		}

		// 单对象详情路径不按集合访问重复留痕（避免逐对象审计洪泛）。
		detailMeta := testRoute("audit:read", httpx.MetaScopePlatform, "/api/v1/audit/{id}")
		detailMeta.ID = "api.custom.detail"
		detailMeta.OperationID = "getAuditDetail"
		wantAllowed(t, f.authorize(sessionPrincipal(viewer), detailMeta, "/api/v1/audit/019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a99"))
		if len(f.audit.snapshot()) != 2 {
			t.Fatalf("detail read should not write collection allow audit: %+v", f.audit.snapshot())
		}
	})
}

func TestObjectIdentityFailClosedAndExtendedPathCoverage(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *testdb.DB) {
		f := newFixture(t, db)
		env1 := testUUID(1)
		teamA := testUUID(30)
		user, owner, plain := testUUID(40), testUUID(41), testUUID(42)
		f.insertEnv(env1, false)
		f.insertTeam(teamA, false)
		for _, id := range []string{user, owner, plain} {
			f.insertUser(id)
		}
		role := testUUID(50)
		f.insertRole(role, teamA, "custom_identity", []string{"environment:read", "container:update", "container:read"})
		f.assignRole(user, role)
		f.insertMember(teamA, user, "member")
		f.insertGrant(env1, "team", teamA, "environment:use")

		f.insertOwnership(env1, "container", "container-other", "user", owner)
		f.insertOwnership(env1, "container", "container-user", "user", user)

		envContainerMeta := testRoute("container:update", httpx.MetaScopeObject, "/api/v1/environments/{envId}/containers/{containerId}")
		target := func(id string) string {
			return "/api/v1/environments/" + env1 + "/containers/" + id
		}
		// /environments/{envId}/containers/{containerId} 也必须识别对象身份并执行归属规则。
		wantNotFound(t, f.authorize(sessionPrincipal(user), envContainerMeta, target("container-other")))
		wantAllowed(t, f.authorize(sessionPrincipal(user), envContainerMeta, target("container-user")))
		wantAllowed(t, f.authorize(sessionPrincipal(user), envContainerMeta, target("container-unowned")))

		// 需要归属校验但无法识别对象身份：范围/动作满足后 fail-closed 404，不跳过对象层。
		unknownMeta := testRoute("container:update", httpx.MetaScopeObject, "/api/v1/environments/{envId}/widgets/{widgetId}")
		unknownTarget := "/api/v1/environments/" + env1 + "/widgets/foo"
		wantNotFound(t, f.authorize(sessionPrincipal(user), unknownMeta, unknownTarget))
		// 范围/角色动作不足仍先返回 403。
		wantForbidden(t, f.authorize(sessionPrincipal(plain), unknownMeta, unknownTarget))

		// 批处理路径不携带单对象 ID，路由层只校验范围/动作，service 必须调用 AuthorizeObjects。
		batchMeta := testRoute("container:update", httpx.MetaScopeObject, "/api/v1/docker/{envId}/containers/batch")
		wantAllowed(t, f.authorize(sessionPrincipal(user), batchMeta, "/api/v1/docker/"+env1+"/containers/batch"))
	})
}

package authzengine_test

import (
	"errors"
	"fmt"
	"net/http"
	"sync"
	"testing"

	"github.com/imleafz/containix/internal/authz"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/testutil/testdb"
)

func TestPlatformReadOnlyAllowAuditAndNoDuplicateDenial(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *testdb.DB) {
		f := newFixture(t, db)
		env1 := testUUID(1)
		f.insertEnv(env1, false)
		viewer, admin := testUUID(10), testUUID(11)
		f.insertUser(viewer)
		f.insertUser(admin)
		roleViewer, roleAdmin := testUUID(20), testUUID(21)
		f.insertBuiltinRole(roleViewer, "", authz.TemplatePlatformViewer)
		f.insertBuiltinRole(roleAdmin, "", authz.TemplatePlatformAdmin)
		f.assignRole(viewer, roleViewer)
		f.assignRole(admin, roleAdmin)

		listMeta := testRoute("container:list", httpx.MetaScopePlatform, "/api/v1/demo")
		listMeta.ID = "api.demo.list"
		listMeta.OperationID = "demoList"
		listMeta.Audit = []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}
		wantAllowed(t, f.authorize(sessionPrincipal(viewer), listMeta, "/api/v1/demo"))
		events := f.audit.snapshot()
		if len(events) != 1 || events[0].Outcome != "allow" || events[0].Reason != "platform_read_only_access" ||
			events[0].RouteID != "api.demo.list" || events[0].Principal.ActorID != viewer {
			t.Fatalf("viewer allow audit = %+v", events)
		}
		// 平台管理员不是只读通道，不写 allow 审计。
		wantAllowed(t, f.authorize(sessionPrincipal(admin), listMeta, "/api/v1/demo"))
		if len(f.audit.snapshot()) != 1 {
			t.Fatalf("admin unexpectedly wrote allow audit: %+v", f.audit.snapshot())
		}
		// Authorizer 不重复写拒绝事件（由网关按 RouteMeta.audit=["denial"] 写）。
		wantForbidden(t, f.authorize(sessionPrincipal(viewer), testRoute("container:create", httpx.MetaScopePlatform, "/api/v1/demo"), "/api/v1/demo"))
		if len(f.audit.snapshot()) != 1 {
			t.Fatalf("authorizer wrote duplicate denial event: %+v", f.audit.snapshot())
		}
		// SSE 订阅在平台只读通道下也写一条 allow 审计。
		sseMeta := httpx.RouteMeta{
			ID: "api.events.stream", OperationID: "streamEvents", Method: http.MethodGet,
			Path: "/api/v1/events/stream", Surface: httpx.MetaSurfaceSSE, Auth: httpx.MetaAuthSession,
			Scope: httpx.MetaScopeEnvironment, CSRF: httpx.MetaCSRFNone, Elevation: httpx.MetaElevationNone,
			Audit: []string{httpx.AuditTokenNone}, RateLimit: httpx.MetaRateLimitExempt,
			Concurrency: httpx.MetaConcurrencyNone, Idempotency: httpx.MetaIdempotencyNone,
		}
		wantAllowed(t, f.authorize(sessionPrincipal(viewer), sseMeta, "/api/v1/events/stream?env_id="+env1))
		events = f.audit.snapshot()
		if len(events) != 2 || events[1].Outcome != "allow" || events[1].RouteID != "api.events.stream" {
			t.Fatalf("sse allow audit = %+v", events)
		}
		// audit.list 集合访问同样留痕。
		auditList := testRoute("audit:read", httpx.MetaScopePlatform, "/api/v1/audit")
		auditList.ID = "api.audit.list"
		auditList.OperationID = "listAuditLogs"
		wantAllowed(t, f.authorize(sessionPrincipal(viewer), auditList, "/api/v1/audit"))
		if len(f.audit.snapshot()) != 3 {
			t.Fatalf("audit list allow audit = %+v", f.audit.snapshot())
		}
	})
}

func TestNoCrossRequestCacheImmediateRevocationAndRefresh(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *testdb.DB) {
		f := newFixture(t, db)
		env1 := testUUID(1)
		teamA := testUUID(30)
		user := testUUID(40)
		userViewer := testUUID(41)
		f.insertEnv(env1, false)
		f.insertTeam(teamA, false)
		f.insertUser(user)
		f.insertUser(userViewer)
		f.insertMember(teamA, user, "owner")
		roleOwner := testUUID(50)
		f.insertBuiltinRole(roleOwner, teamA, authz.TemplateTeamOwner)
		f.assignRole(user, roleOwner)
		f.insertGrant(env1, "team", teamA, "environment:read")

		envRead := testRoute("environment:read", httpx.MetaScopeEnvironment, "/api/v1/environments/{envId}")
		envPath := "/api/v1/environments/" + env1
		wantAllowed(t, f.authorize(sessionPrincipal(user), envRead, envPath))
		// 角色撤销/恢复在下一次请求立即生效。
		f.revokeRole(user, roleOwner)
		wantForbidden(t, f.authorize(sessionPrincipal(user), envRead, envPath))
		f.assignRole(user, roleOwner)
		wantAllowed(t, f.authorize(sessionPrincipal(user), envRead, envPath))
		// 移出成员/重新加入立即生效。
		f.removeMember(teamA, user)
		wantForbidden(t, f.authorize(sessionPrincipal(user), envRead, envPath))
		f.insertMember(teamA, user, "owner")
		wantAllowed(t, f.authorize(sessionPrincipal(user), envRead, envPath))
		// 授权边删除立即生效。
		f.exec(`DELETE FROM environment_grants WHERE env_id = ? AND subject_type = 'team' AND subject_id = ?`, env1, teamA)
		wantForbidden(t, f.authorize(sessionPrincipal(user), envRead, envPath))
		f.insertGrant(env1, "team", teamA, "environment:read")
		wantAllowed(t, f.authorize(sessionPrincipal(user), envRead, envPath))

		// 平台角色撤销立即生效。
		roleViewer := testUUID(51)
		f.insertBuiltinRole(roleViewer, "", authz.TemplatePlatformViewer)
		f.assignRole(userViewer, roleViewer)
		settingsRead := testRoute("settings:read", httpx.MetaScopePlatform, "/api/v1/settings")
		wantAllowed(t, f.authorize(sessionPrincipal(userViewer), settingsRead, "/api/v1/settings"))
		f.revokeRole(userViewer, roleViewer)
		wantForbidden(t, f.authorize(sessionPrincipal(userViewer), settingsRead, "/api/v1/settings"))
		f.assignRole(userViewer, roleViewer)
		wantAllowed(t, f.authorize(sessionPrincipal(userViewer), settingsRead, "/api/v1/settings"))

		// 例外过期/撤销在下一请求即时生效。
		userException := testUUID(43)
		f.insertUser(userException)
		roleCustom := testUUID(52)
		f.insertRole(roleCustom, "", "custom_exception", []string{"environment:read"})
		f.assignRole(userException, roleCustom)
		future := f.now() + 3_600_000
		f.insertException(env1, "user", userException, "environment:read", future, nil)
		wantAllowed(t, f.authorize(sessionPrincipal(userException), envRead, envPath))
		f.exec(`UPDATE environment_grant_exceptions SET expires_at = ? WHERE subject_type = 'user' AND subject_id = ?`, f.now()-1_000, userException)
		wantForbidden(t, f.authorize(sessionPrincipal(userException), envRead, envPath))

		// 用户停用/删除立即拒绝。
		f.exec(`UPDATE users SET is_active = 0 WHERE id = ?`, user)
		wantForbidden(t, f.authorize(sessionPrincipal(user), envRead, envPath))
		f.exec(`UPDATE users SET is_active = 1 WHERE id = ?`, user)
		wantAllowed(t, f.authorize(sessionPrincipal(user), envRead, envPath))
		f.exec(`UPDATE users SET deleted_at = ? WHERE id = ?`, f.now(), user)
		wantForbidden(t, f.authorize(sessionPrincipal(user), envRead, envPath))

		// 环境软删除后从放行变为 404。
		admin := testUUID(42)
		f.insertUser(admin)
		roleAdmin := testUUID(53)
		f.insertBuiltinRole(roleAdmin, "", authz.TemplatePlatformAdmin)
		f.assignRole(admin, roleAdmin)
		wantAllowed(t, f.authorize(sessionPrincipal(admin), envRead, envPath))
		f.exec(`UPDATE environments SET deleted_at = ? WHERE id = ?`, f.now(), env1)
		wantNotFound(t, f.authorize(sessionPrincipal(admin), envRead, envPath))
	})
}

func TestConcurrentAuthorizationAndContextMemoizationRace(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *testdb.DB) {
		f := newFixture(t, db)
		env1 := testUUID(1)
		teamA := testUUID(30)
		user := testUUID(40)
		f.insertEnv(env1, false)
		f.insertTeam(teamA, false)
		f.insertUser(user)
		f.insertMember(teamA, user, "member")
		role := testUUID(50)
		f.insertRole(role, teamA, "custom_concurrent", []string{
			"environment:read", "container:read", "container:update", "container:delete",
		})
		f.assignRole(user, role)
		f.insertGrant(env1, "team", teamA, "environment:use")

		// 同一请求级 Context 并发惰性读取环境/对象归属缓存（请求内 memoize）。
		ac, err := f.engine.BuildContext(f.ctx(), sessionPrincipal(user))
		if err != nil || !ac.Valid() {
			t.Fatalf("BuildContext valid=%v err=%v", ac != nil && ac.Valid(), err)
		}
		var wg sync.WaitGroup
		errCh := make(chan error, 64)
		for g := 0; g < 12; g++ {
			wg.Add(1)
			go func(g int) {
				defer wg.Done()
				for i := 0; i < 8; i++ {
					objectID := fmt.Sprintf("concurrent-%d", (g+i)%5)
					if err := ac.AuthorizeObject(f.ctx(), env1, "container", objectID, "container:update"); err != nil {
						errCh <- fmt.Errorf("shared context object: %w", err)
						return
					}
					if err := ac.AuthorizeEnvironment(f.ctx(), env1, "environment:read", authz.ScopeLevelRead); err != nil {
						errCh <- fmt.Errorf("shared context env: %w", err)
						return
					}
				}
			}(g)
		}
		for g := 0; g < 8; g++ {
			wg.Add(1)
			go func(g int) {
				defer wg.Done()
				meta := testRoute("container:read", httpx.MetaScopeEnvironment, "/api/v1/docker/{envId}/containers")
				target := "/api/v1/docker/" + env1 + "/containers"
				for i := 0; i < 6; i++ {
					if err := f.authorize(sessionPrincipal(user), meta, target); err != nil {
						errCh <- fmt.Errorf("concurrent authorize: %w", err)
						return
					}
					decision, err := f.engine.AccessSurface(f.ctx(), nil, httpx.ScopeSelection{Kind: httpx.AccessScopeEnvironment, EnvID: env1}, sessionPrincipal(user))
					if err != nil {
						errCh <- fmt.Errorf("concurrent access-surface: %w", err)
						return
					}
					if !decision.ScopeAllowed || !containsString(decision.Permissions, "container:read") {
						errCh <- fmt.Errorf("concurrent access-surface decision = %+v", decision)
						return
					}
				}
			}(g)
		}
		wg.Wait()
		close(errCh)
		for err := range errCh {
			if err != nil {
				// 允许 core 错误包装，打印原始链便于定位。
				var appErr *core.Error
				if errors.As(err, &appErr) {
					t.Fatalf("%v (code=%s)", err, appErr.Code)
				}
				t.Fatal(err)
			}
		}
	})
}

package authzengine_test

import (
	"testing"

	"github.com/imleafz/containix/internal/authz"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/testutil/testdb"
)

func TestObjectOwnershipSharesClaimAndBatch(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *testdb.DB) {
		f := newFixture(t, db)
		env1, envDel := testUUID(1), testUUID(2)
		teamA, teamB, teamC := testUUID(30), testUUID(31), testUUID(32)
		f.insertEnv(env1, false)
		f.insertEnv(envDel, true)
		f.insertTeam(teamA, false)
		f.insertTeam(teamB, false)
		f.insertTeam(teamC, false)

		owner, other := testUUID(61), testUUID(62)
		teamBUser, teamBManager := testUUID(63), testUUID(64)
		platformOperator, platformViewer, platformAdmin := testUUID(65), testUUID(66), testUUID(68)
		viewer := testUUID(67)
		for _, id := range []string{owner, other, teamBUser, teamBManager, platformOperator, platformViewer, platformAdmin, viewer} {
			f.insertUser(id)
		}

		objectPerms := []string{"environment:read", "container:read", "container:update", "container:delete", "container:exec", "container:share"}
		roleA := testUUID(70)
		roleB := testUUID(71)
		roleC := testUUID(75)
		f.insertRole(roleA, teamA, "custom_obj_a", objectPerms)
		f.insertRole(roleB, teamB, "custom_obj_b", objectPerms)
		f.insertRole(roleC, teamC, "custom_obj_c", objectPerms)
		f.assignRole(owner, roleA)
		f.assignRole(other, roleA)
		f.assignRole(teamBUser, roleB)
		f.assignRole(teamBManager, roleC)
		f.assignRole(viewer, roleA)
		f.insertMember(teamA, owner, "member")
		f.insertMember(teamA, other, "member")
		f.insertMember(teamA, viewer, "member")
		f.insertMember(teamB, teamBUser, "member")
		f.insertMember(teamC, teamBManager, "member")
		f.insertGrant(env1, "team", teamA, "environment:use")
		f.insertGrant(env1, "team", teamB, "environment:use")
		// teamBManager 在独立 teamC 拥有环境 manage 级别，可管理全部对象。
		f.insertGrant(env1, "team", teamC, "environment:manage")

		roleOperator, roleViewer, roleAdmin := testUUID(72), testUUID(73), testUUID(74)
		f.insertBuiltinRole(roleOperator, "", authz.TemplatePlatformOperator)
		f.insertBuiltinRole(roleViewer, "", authz.TemplatePlatformViewer)
		f.insertBuiltinRole(roleAdmin, "", authz.TemplatePlatformAdmin)
		f.assignRole(platformOperator, roleOperator)
		f.assignRole(platformViewer, roleViewer)
		f.assignRole(platformAdmin, roleAdmin)

		objUserOwner := "obj-user-owner"
		objTeamA := "obj-team-a"
		objUnowned := "obj-unowned"
		objOther := "obj-other"
		f.insertOwnership(env1, "container", objUserOwner, "user", owner)
		f.insertOwnership(env1, "container", objTeamA, "team", teamA)
		f.insertOwnership(env1, "container", objOther, "user", other)

		updateMeta := testRoute("container:update", httpx.MetaScopeObject, "/api/v1/docker/{envId}/containers/{id}")
		deleteMeta := testRoute("container:delete", httpx.MetaScopeObject, "/api/v1/docker/{envId}/containers/{id}")
		execMeta := testRoute("container:exec", httpx.MetaScopeObject, "/api/v1/docker/{envId}/containers/{id}/exec")
		readMeta := testRoute("container:read", httpx.MetaScopeObject, "/api/v1/docker/{envId}/containers/{id}")
		shareMeta := testRoute("container:share", httpx.MetaScopeObject, "/api/v1/docker/{envId}/containers/{id}/shares")
		claimMeta := testRoute("environment:claim", httpx.MetaScopeObject, "/api/v1/docker/{envId}/objects/{kind}/{objectId}/claim")

		pathFor := func(meta httpx.RouteMeta, envID, objectID string) string {
			switch meta.Path {
			case "/api/v1/docker/{envId}/containers/{id}":
				return "/api/v1/docker/" + envID + "/containers/" + objectID
			case "/api/v1/docker/{envId}/containers/{id}/exec":
				return "/api/v1/docker/" + envID + "/containers/" + objectID + "/exec"
			case "/api/v1/docker/{envId}/containers/{id}/shares":
				return "/api/v1/docker/" + envID + "/containers/" + objectID + "/shares"
			case "/api/v1/docker/{envId}/objects/{kind}/{objectId}/claim":
				return "/api/v1/docker/" + envID + "/objects/container/" + objectID + "/claim"
			default:
				t.Fatalf("unexpected path %q", meta.Path)
				return ""
			}
		}

		// 用户归属对象：归属者可操作/共享；同团队同范围无归属权者对象操作 404，但只读详情不隐藏。
		wantAllowed(t, f.authorize(sessionPrincipal(owner), updateMeta, pathFor(updateMeta, env1, objUserOwner)))
		wantAllowed(t, f.authorize(sessionPrincipal(owner), deleteMeta, pathFor(deleteMeta, env1, objUserOwner)))
		wantAllowed(t, f.authorize(sessionPrincipal(owner), execMeta, pathFor(execMeta, env1, objUserOwner)))
		wantAllowed(t, f.authorize(sessionPrincipal(owner), shareMeta, pathFor(shareMeta, env1, objUserOwner)))
		wantNotFound(t, f.authorize(sessionPrincipal(other), updateMeta, pathFor(updateMeta, env1, objUserOwner)))
		wantNotFound(t, f.authorize(sessionPrincipal(other), deleteMeta, pathFor(deleteMeta, env1, objUserOwner)))
		wantNotFound(t, f.authorize(sessionPrincipal(other), execMeta, pathFor(execMeta, env1, objUserOwner)))
		wantNotFound(t, f.authorize(sessionPrincipal(other), shareMeta, pathFor(shareMeta, env1, objUserOwner)))
		wantAllowed(t, f.authorize(sessionPrincipal(other), readMeta, pathFor(readMeta, env1, objUserOwner)))

		// 团队归属对象：所属团队成员可用；其他团队 use 范围 404；环境 manage 与平台通道管理者可管理全部。
		wantAllowed(t, f.authorize(sessionPrincipal(other), updateMeta, pathFor(updateMeta, env1, objTeamA)))
		wantNotFound(t, f.authorize(sessionPrincipal(teamBUser), updateMeta, pathFor(updateMeta, env1, objTeamA)))
		wantAllowed(t, f.authorize(sessionPrincipal(teamBManager), updateMeta, pathFor(updateMeta, env1, objTeamA)))
		wantAllowed(t, f.authorize(sessionPrincipal(platformOperator), updateMeta, pathFor(updateMeta, env1, objTeamA)))
		wantForbidden(t, f.authorize(sessionPrincipal(platformViewer), updateMeta, pathFor(updateMeta, env1, objTeamA)))
		wantAllowed(t, f.authorize(sessionPrincipal(platformViewer), readMeta, pathFor(readMeta, env1, objTeamA)))

		// 无归属对象可由通过环境范围与角色动作的用户使用；share 需归属行，无归属 404。
		wantAllowed(t, f.authorize(sessionPrincipal(other), updateMeta, pathFor(updateMeta, env1, objUnowned)))
		wantNotFound(t, f.authorize(sessionPrincipal(other), shareMeta, pathFor(shareMeta, env1, objUnowned)))
		// 认领 environment:claim 平台专属：平台管理员可用；团队通道即使团队管理员也 403。
		wantAllowed(t, f.authorize(sessionPrincipal(platformAdmin), claimMeta, pathFor(claimMeta, env1, objUnowned)))
		wantForbidden(t, f.authorize(sessionPrincipal(owner), claimMeta, pathFor(claimMeta, env1, objUnowned)))
		wantForbidden(t, f.authorize(sessionPrincipal(owner), testRoute("environment:claim", httpx.MetaScopeObject, "/api/v1/docker/{envId}/containers/{id}"), pathFor(updateMeta, env1, objUserOwner)))

		// object_shares 仅授予 reference，不授予 update/delete/exec/share；详情列表本就不按归属隐藏。
		f.insertShare(env1, "container", objUserOwner, "user", other)
		wantNotFound(t, f.authorize(sessionPrincipal(other), updateMeta, pathFor(updateMeta, env1, objUserOwner)))
		wantNotFound(t, f.authorize(sessionPrincipal(other), execMeta, pathFor(execMeta, env1, objUserOwner)))
		wantNotFound(t, f.authorize(sessionPrincipal(other), shareMeta, pathFor(shareMeta, env1, objUserOwner)))
		ref, err := f.engine.CanReferenceObject(f.ctx(), sessionPrincipal(other), env1, "container", objUserOwner)
		if err != nil || !ref {
			t.Fatalf("shared user reference = %v err=%v, want true", ref, err)
		}
		ref, err = f.engine.CanReferenceObject(f.ctx(), sessionPrincipal(teamBUser), env1, "container", objUserOwner)
		if err != nil || ref {
			t.Fatalf("unrelated user reference = %v err=%v, want false", ref, err)
		}
		ref, err = f.engine.CanReferenceObject(f.ctx(), sessionPrincipal(owner), env1, "container", objUserOwner)
		if err != nil || !ref {
			t.Fatalf("owner reference = %v err=%v, want true", ref, err)
		}
		// 团队 grantee 共享：所属团队成员可引用；其他团队仍不可引用。
		ref, err = f.engine.CanReferenceObject(f.ctx(), sessionPrincipal(teamBUser), env1, "container", objTeamA)
		if err != nil || ref {
			t.Fatalf("teamB user reference teamA object = %v err=%v, want false", ref, err)
		}
		f.insertShare(env1, "container", objTeamA, "team", teamB)
		ref, err = f.engine.CanReferenceObject(f.ctx(), sessionPrincipal(teamBUser), env1, "container", objTeamA)
		if err != nil || !ref {
			t.Fatalf("teamB shared reference = %v err=%v, want true", ref, err)
		}
		wantNotFound(t, f.authorize(sessionPrincipal(teamBUser), updateMeta, pathFor(updateMeta, env1, objTeamA)))

		// 批量预检：任一对象缺少对象权限整批 404（无部分执行）；全部通过返回 nil；
		// 范围/动作不足为 403；删除环境/非法 kind fail-closed 404。
		batchDelete := testRoute("container:delete", httpx.MetaScopeObject, "/api/v1/docker/{envId}/containers/batch")
		err = f.engine.AuthorizeObjects(f.ctx(), sessionPrincipal(owner), env1, "container", []string{objUserOwner, objOther}, "container:delete")
		wantNotFound(t, err)
		err = f.engine.AuthorizeObjects(f.ctx(), sessionPrincipal(owner), env1, "container", []string{objUserOwner, objUnowned}, "container:delete")
		wantAllowed(t, err)
		err = f.engine.AuthorizeObjects(f.ctx(), sessionPrincipal(other), env1, "container", []string{objUserOwner, objUnowned}, "container:delete")
		wantNotFound(t, err)
		err = f.engine.AuthorizeObjects(f.ctx(), sessionPrincipal(platformViewer), env1, "container", []string{objUserOwner}, "container:delete")
		wantForbidden(t, err)
		err = f.engine.AuthorizeObjects(f.ctx(), sessionPrincipal(owner), envDel, "container", []string{objUserOwner}, "container:delete")
		wantNotFound(t, err)
		err = f.engine.AuthorizeObjects(f.ctx(), sessionPrincipal(owner), env1, "bogus", []string{objUserOwner}, "container:delete")
		wantNotFound(t, err)

		// 路由级对象调用通过 meta 也支持批量路径（无对象 ID 时只校验范围/动作）。
		wantAllowed(t, f.authorize(sessionPrincipal(owner), batchDelete, "/api/v1/docker/"+env1+"/containers/batch"))

		// 非法 {kind}：范围/动作满足后按对象不存在 404；范围/动作不足仍 403。
		claimBadPath := "/api/v1/docker/" + env1 + "/objects/bogus/" + objUnowned + "/claim"
		wantNotFound(t, f.authorize(sessionPrincipal(platformAdmin), claimMeta, claimBadPath))
		wantForbidden(t, f.authorize(sessionPrincipal(other), claimMeta, claimBadPath))

		// 已删除环境不可访问。
		wantNotFound(t, f.authorize(sessionPrincipal(platformAdmin), updateMeta, pathFor(updateMeta, envDel, objUserOwner)))
	})
}

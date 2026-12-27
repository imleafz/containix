package authzengine_test

import (
	"reflect"
	"testing"

	"github.com/imleafz/containix/internal/testutil/testdb"
)

// TestAuthorizeObjectWithLabelsStripsReservedAndUsesOwnershipFacts 验证标签剥离与
// 归属事实源边界：不可信标签（含大小写变体/保留前缀）不能伪造归属、权限或标签策略；
// 授权只读 object_ownership 与角色/环境范围数据库事实。
func TestAuthorizeObjectWithLabelsStripsReservedAndUsesOwnershipFacts(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *testdb.DB) {
		f := newFixture(t, db)
		env1 := testUUID(1)
		teamA, teamB := testUUID(30), testUUID(31)
		f.insertEnv(env1, false)
		f.insertTeam(teamA, false)
		f.insertTeam(teamB, false)

		owner, other, noRole := testUUID(61), testUUID(62), testUUID(63)
		for _, id := range []string{owner, other, noRole} {
			f.insertUser(id)
		}
		role := testUUID(70)
		f.insertRole(role, teamA, "custom_label_test", []string{"environment:read", "container:update"})
		f.assignRole(owner, role)
		f.assignRole(other, role)
		f.insertMember(teamA, owner, "member")
		f.insertMember(teamA, other, "member")
		f.insertGrant(env1, "team", teamA, "environment:use")
		obj := "owned-object"
		f.insertOwnership(env1, "container", obj, "user", owner)

		labels := map[string]string{
			"containix.owner_id":            other,
			"Containix.Owner":               teamB,
			"COM.DOCKER.COMPOSE.project":    "forged",
			"com.docker.compose.service":    "forged-svc",
			"\tcontainix.permission":        "environment:manage",
			"app.kubernetes.io/part-of":     "keep",
			"traefik.http.routers.web":      "true",
			"containixx.owner.not-reserved": "keep-too",
		}
		original := make(map[string]string, len(labels))
		for k, v := range labels {
			original[k] = v
		}

		// 归属者可操作；返回的标签副本已剥离保留命名空间，输入不被修改。
		sanitized, err := f.engine.AuthorizeObjectWithLabels(f.ctx(), sessionPrincipal(owner), env1, "container", obj, "container:update", labels)
		wantAllowed(t, err)
		wantLabels := map[string]string{
			"app.kubernetes.io/part-of":     "keep",
			"traefik.http.routers.web":      "true",
			"containixx.owner.not-reserved": "keep-too",
		}
		if !reflect.DeepEqual(sanitized, wantLabels) {
			t.Fatalf("sanitized labels = %#v, want %#v", sanitized, wantLabels)
		}
		if !reflect.DeepEqual(labels, original) {
			t.Fatalf("input labels mutated: %#v", labels)
		}

		// 非归属者即使携带伪造成归属/权限的标签仍按对象不存在 404（不可信标签不扩权）。
		_, err = f.engine.AuthorizeObjectWithLabels(f.ctx(), sessionPrincipal(other), env1, "container", obj, "container:update", labels)
		wantNotFound(t, err)

		// 无角色用户携带伪造成管理员/权限的标签仍 403（动作/范围层拒绝）。
		noRoleLabels := map[string]string{
			"containix.role":       "platform_admin",
			"containix.permission": "container:update",
			"containix.owner_id":   owner,
		}
		_, err = f.engine.AuthorizeObjectWithLabels(f.ctx(), sessionPrincipal(noRole), env1, "container", obj, "container:update", noRoleLabels)
		wantForbidden(t, err)

		// 无归属对象（即使标签声称归属他人）按环境范围与角色动作可用：归属只认 DB。
		unowned := "unowned-object"
		_, err = f.engine.AuthorizeObjectWithLabels(f.ctx(), sessionPrincipal(other), env1, "container", unowned, "container:update", labels)
		wantAllowed(t, err)

		// 环境范围缺失仍 403，标签不能补足范围。
		env2 := testUUID(2)
		f.insertEnv(env2, false)
		f.insertOwnership(env2, "container", obj, "user", owner)
		_, err = f.engine.AuthorizeObjectWithLabels(f.ctx(), sessionPrincipal(owner), env2, "container", obj, "container:update", labels)
		wantForbidden(t, err)
	})
}

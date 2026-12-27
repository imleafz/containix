package identity_test

import (
	"slices"
	"testing"

	"github.com/imleafz/containix/internal/authz"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/identity"
)

func TestGrantableTeamAPIKeyPermissions(t *testing.T) {
	eachDialect(t, func(t *testing.T, env *testEnv) {
		seed := apiKeySeed{t: t, env: env}
		owner := seed.user("owner@example.com", testPassword)
		viewer := seed.user("viewer@example.com", testPassword)
		admin := seed.user("admin@example.com", testPassword)
		teamID := apiKeyTestUUID(701)
		seed.team(teamID, false)
		seed.builtinTeamRole(apiKeyTestUUID(702), teamID, authz.TemplateTeamOwner)
		seed.builtinTeamRole(apiKeyTestUUID(703), teamID, authz.TemplateTeamViewer)
		seed.assign(owner.User.ID, apiKeyTestUUID(702))
		seed.assign(viewer.User.ID, apiKeyTestUUID(703))
		seed.assign(admin.User.ID, env.queryString("SELECT id FROM roles WHERE team_id IS NULL AND template_key = ?", string(authz.TemplatePlatformAdmin)))
		// 平台通配符（platform_admin）签发人即使加入团队，团队密钥上限仍只取团队通道权限，
		// 不得把平台 '*' 扩展到团队密钥；此处与 owner 同属一个团队角色以便对照。
		seed.assign(admin.User.ID, apiKeyTestUUID(702))
		seed.member(teamID, owner.User.ID, "owner")
		seed.member(teamID, viewer.User.ID, "member")
		seed.member(teamID, admin.User.ID, "member")

		// 团队 owner：返回其团队通道可持有动作，不含 '*'、平台专属与 config/secret:share。
		grantable, appErr := env.svc.GrantableTeamAPIKeyPermissions(env.ctx, owner.User.ID, teamID)
		if appErr != nil {
			t.Fatalf("owner grantable: %v", appErr)
		}
		ownerPerms, err := authz.ExpandTemplate(authz.TemplateTeamOwner)
		if err != nil {
			t.Fatal(err)
		}
		want := make([]string, 0, len(ownerPerms))
		for _, p := range ownerPerms {
			info, ok := authz.LookupAction(p)
			if ok && !info.TeamForbidden {
				want = append(want, p)
			}
		}
		slices.Sort(want)
		if !slices.Equal(grantable, want) {
			t.Fatalf("owner grantable mismatch: got %v want %v", grantable, want)
		}
		for _, forbidden := range []string{"*", "environment:manage", "config:share", "secret:share", "user:list"} {
			if slices.Contains(grantable, forbidden) {
				t.Errorf("forbidden action %s granted", forbidden)
			}
		}

		// 持有平台 '*' 的团队成员：团队上限仍收敛到其团队角色集合，不泄漏 '*' 或平台专属动作。
		adminGrantable, appErr := env.svc.GrantableTeamAPIKeyPermissions(env.ctx, admin.User.ID, teamID)
		if appErr != nil {
			t.Fatalf("platform wildcard issuer grantable: %v", appErr)
		}
		if !slices.Equal(adminGrantable, want) || slices.Contains(adminGrantable, authz.Wildcard) {
			t.Fatalf("platform wildcard leaked into team grantable: %v", adminGrantable)
		}
		// 通配符签发人上限校验自身：'*' 允许任意目录动作但不写入密钥 permissions。
		if err := authz.ValidatePermissionGrant([]string{"*"}, []string{"container:list"}); err != nil {
			t.Fatalf("wildcard issuer grant check: %v", err)
		}

		// 平台管理员非团队成员：无团队通道有效权限，403（与 CreateAPIKey 一致）。
		otherTeam := apiKeyTestUUID(704)
		seed.team(otherTeam, false)
		if _, appErr := env.svc.GrantableTeamAPIKeyPermissions(env.ctx, admin.User.ID, otherTeam); appErr == nil || appErr.Code != core.CodeForbidden {
			t.Fatalf("platform admin non-member = %v, want FORBIDDEN", appErr)
		}
		// 团队 viewer 无 membership:manage：403；空 teamID：403。
		if _, appErr := env.svc.GrantableTeamAPIKeyPermissions(env.ctx, viewer.User.ID, teamID); appErr == nil || appErr.Code != core.CodeForbidden {
			t.Fatalf("team viewer = %v, want FORBIDDEN", appErr)
		}
		if _, appErr := env.svc.GrantableTeamAPIKeyPermissions(env.ctx, owner.User.ID, ""); appErr == nil || appErr.Code != core.CodeForbidden {
			t.Fatalf("empty team = %v, want FORBIDDEN", appErr)
		}
		// 与 CreateAPIKey 权限上限一致：超出上限或空/非法权限被 422 拒绝。
		for _, perms := range [][]string{nil, {"*"}, {"environment:manage"}, {"config:share"}, {"not:a:permission"}} {
			_, appErr := env.svc.CreateAPIKey(env.ctx, owner.User.ID, identity.CreateAPIKeyInput{
				Name: "bad", Scope: "team", TeamID: &teamID, Permissions: perms,
			})
			if appErr == nil || appErr.Code != core.CodeValidationError {
				t.Fatalf("CreateAPIKey perms=%v = %v, want VALIDATION_ERROR", perms, appErr)
			}
		}
	})
}

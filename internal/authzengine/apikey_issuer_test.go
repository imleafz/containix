package authzengine_test

import (
	"errors"
	"testing"

	"github.com/imleafz/containix/internal/authz"
	"github.com/imleafz/containix/internal/authzengine"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/testutil/testdb"
)

func TestAPIKeyIssuerAuthorizationAndManageableTeams(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *testdb.DB) {
		f := newFixture(t, db)
		teamA, teamB, teamDeleted, teamMissing := testUUID(301), testUUID(302), testUUID(303), testUUID(304)
		f.insertTeam(teamA, false)
		f.insertTeam(teamB, false)
		f.insertTeam(teamDeleted, true)
		admin, owner, viewer := testUUID(310), testUUID(311), testUUID(312)
		for _, id := range []string{admin, owner, viewer} {
			f.insertUser(id)
		}
		roleAdmin, roleOwner, roleViewer := testUUID(320), testUUID(321), testUUID(322)
		f.insertBuiltinRole(roleAdmin, "", authz.TemplatePlatformAdmin)
		f.insertBuiltinRole(roleOwner, teamA, authz.TemplateTeamOwner)
		f.insertBuiltinRole(roleViewer, teamB, authz.TemplateTeamViewer)
		f.assignRole(admin, roleAdmin)
		f.assignRole(owner, roleOwner)
		f.assignRole(viewer, roleViewer)
		f.insertMember(teamA, owner, "owner")
		f.insertMember(teamB, viewer, "member")

		adminP := sessionPrincipal(admin)
		ownerP := sessionPrincipal(owner)
		viewerP := sessionPrincipal(viewer)

		// AuthorizeTeamAction：平台通道或团队通道单一通道完整满足。
		if err := f.engine.AuthorizeTeamAction(f.ctx(), adminP, teamA, "membership:manage"); err != nil {
			t.Fatalf("platform admin team manage: %v", err)
		}
		if err := f.engine.AuthorizeTeamAction(f.ctx(), ownerP, teamA, "membership:manage"); err != nil {
			t.Fatalf("team owner membership:manage: %v", err)
		}
		if err := f.engine.AuthorizeTeamAction(f.ctx(), viewerP, teamA, "membership:manage"); err == nil {
			t.Fatal("viewer must not have membership:manage in teamA")
		} else if appErr, ok := core.AsError(err); !ok || appErr.Code != core.CodeForbidden {
			t.Fatalf("viewer team action error = %v", err)
		}
		if err := f.engine.AuthorizeTeamAction(f.ctx(), ownerP, teamMissing, "membership:manage"); err == nil {
			t.Fatal("missing team action allowed")
		} else if appErr, ok := core.AsError(err); !ok || appErr.Code != core.CodeNotFound {
			t.Fatalf("missing team error = %v", err)
		}
		if err := f.engine.AuthorizeTeamAction(f.ctx(), ownerP, teamDeleted, "membership:manage"); err == nil {
			t.Fatal("deleted team action allowed")
		} else if appErr, ok := core.AsError(err); !ok || appErr.Code != core.CodeNotFound {
			t.Fatalf("deleted team error = %v", err)
		}

		// EffectiveTeamPermissions：团队通道当前权限；非团队成员（含平台管理员未加入团队）拒绝。
		perms, err := f.engine.EffectiveTeamPermissions(f.ctx(), ownerP, teamA)
		if err != nil {
			t.Fatalf("owner team perms: %v", err)
		}
		permSet := map[string]bool{}
		for _, p := range perms {
			permSet[p] = true
		}
		if !permSet["membership:manage"] || !permSet["container:read"] || !permSet["team:read"] {
			t.Fatalf("owner team perms = %v", perms)
		}
		for _, p := range perms {
			if authz.IsPlatformOnly(p) || p == authz.Wildcard {
				t.Fatalf("team channel leaked platform-only permission %q", p)
			}
		}
		if _, err := f.engine.EffectiveTeamPermissions(f.ctx(), adminP, teamA); err == nil {
			t.Fatal("non-member platform admin effective team permissions must fail closed")
		} else if appErr, ok := core.AsError(err); !ok || appErr.Code != core.CodeForbidden {
			t.Fatalf("non-member admin team perms error = %v", err)
		}
		if _, err := f.engine.EffectiveTeamPermissions(f.ctx(), ownerP, teamMissing); err == nil {
			t.Fatal("missing team effective perms allowed")
		} else if appErr, ok := core.AsError(err); !ok || appErr.Code != core.CodeNotFound {
			t.Fatalf("missing team effective perms error = %v", err)
		}

		// ManageableTeamIDs：按 membership:manage 过滤未删除团队。
		adminTeams, err := f.engine.ManageableTeamIDs(f.ctx(), adminP, "membership:manage")
		if err != nil {
			t.Fatalf("admin manageable teams: %v", err)
		}
		if len(adminTeams) != 2 || adminTeams[0] != teamA || adminTeams[1] != teamB {
			t.Fatalf("admin manageable teams = %v", adminTeams)
		}
		ownerTeams, err := f.engine.ManageableTeamIDs(f.ctx(), ownerP, "membership:manage")
		if err != nil || len(ownerTeams) != 1 || ownerTeams[0] != teamA {
			t.Fatalf("owner manageable teams = %v err=%v", ownerTeams, err)
		}
		viewerTeams, err := f.engine.ManageableTeamIDs(f.ctx(), viewerP, "membership:manage")
		if err != nil || len(viewerTeams) != 0 {
			t.Fatalf("viewer manageable teams = %v err=%v", viewerTeams, err)
		}
		if _, err := f.engine.ManageableTeamIDs(f.ctx(), adminP, "not:valid"); err == nil {
			t.Fatal("invalid action manageable teams allowed")
		}
	})
}

func TestStoreAPIKeyProviderValidityParity(t *testing.T) {
	eachDialect(t, func(t *testing.T, db *testdb.DB) {
		f := newFixture(t, db)
		teamID := testUUID(401)
		owner, admin := testUUID(410), testUUID(411)
		f.insertUser(owner)
		f.insertUser(admin)
		f.insertTeam(teamID, false)
		roleOwner := testUUID(420)
		f.insertBuiltinRole(roleOwner, teamID, authz.TemplateTeamOwner)
		f.assignRole(owner, roleOwner)
		f.insertMember(teamID, owner, "owner")
		provider := authzengine.NewStoreAPIKeyProvider(f.st)
		now := f.now()
		future := now + 3_600_000
		past := now - 1_000
		keyPersonal := testUUID(430)
		keyTeam := testUUID(431)
		f.insertAPIKey(keyPersonal, "personal", admin, "", `["settings:read"]`, &future, nil)
		f.insertAPIKey(keyTeam, "team", owner, teamID, `["container:read"]`, &future, nil)

		personalFacts, err := provider.ResolveAPIKey(f.ctx(), keyPersonal)
		if err != nil || personalFacts.ID != keyPersonal || personalFacts.OwnerUserID != admin ||
			personalFacts.Scope != authz.APIKeyScopePersonal || personalFacts.TeamID != "" ||
			len(personalFacts.Permissions) != 1 || personalFacts.Permissions[0] != "settings:read" {
			t.Fatalf("personal facts = (%+v,%v)", personalFacts, err)
		}
		teamFacts, err := provider.ResolveAPIKey(f.ctx(), keyTeam)
		if err != nil || teamFacts.TeamID != teamID || teamFacts.Scope != authz.APIKeyScopeTeam {
			t.Fatalf("team facts = (%+v,%v)", teamFacts, err)
		}
		if _, err := provider.ResolveAPIKey(f.ctx(), testUUID(499)); !errors.Is(err, authzengine.ErrAPIKeyInvalid) {
			t.Fatalf("missing key err = %v, want ErrAPIKeyInvalid", err)
		}

		assertInvalid := func(label string) {
			t.Helper()
			if _, err := provider.ResolveAPIKey(f.ctx(), keyTeam); !errors.Is(err, authzengine.ErrAPIKeyInvalid) {
				t.Fatalf("%s: err=%v, want ErrAPIKeyInvalid", label, err)
			}
		}
		f.removeMember(teamID, owner)
		assertInvalid("owner removed from team")
		f.insertMember(teamID, owner, "owner")
		f.exec("UPDATE teams SET deleted_at = ? WHERE id = ?", f.now(), teamID)
		assertInvalid("team soft-deleted")
		f.exec("UPDATE teams SET deleted_at = NULL WHERE id = ?", teamID)
		f.exec("UPDATE users SET is_active = 0 WHERE id = ?", owner)
		assertInvalid("owner disabled")
		f.exec("UPDATE users SET is_active = 1, deleted_at = ? WHERE id = ?", f.now(), owner)
		assertInvalid("owner soft-deleted")
		f.exec("UPDATE users SET deleted_at = NULL WHERE id = ?", owner)
		f.exec("UPDATE api_keys SET expires_at = ? WHERE id = ?", past, keyTeam)
		assertInvalid("expired")
		f.exec("UPDATE api_keys SET expires_at = ? WHERE id = ?", future, keyTeam)
		f.exec("UPDATE api_keys SET revoked_at = ?, revoked_reason = 'user_revoked' WHERE id = ?", now, keyTeam)
		assertInvalid("revoked")
		// personal key owner disabled also invalid.
		f.exec("UPDATE users SET is_active = 0 WHERE id = ?", admin)
		if _, err := provider.ResolveAPIKey(f.ctx(), keyPersonal); !errors.Is(err, authzengine.ErrAPIKeyInvalid) {
			t.Fatalf("personal owner disabled err=%v", err)
		}
		_ = httpx.AuthMethodAPIKey
	})
}

package server_test

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/imleafz/containix/internal/authz"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/ui/page"
)

func TestAuthzUIListFilterPaginationAndXSS(t *testing.T) {
	f := newAuthzUIFixture(t)
	// q 筛选真实生效：创建两个团队后按名称过滤。
	created := authzUIDo(f.h, http.MethodPost, page.TeamsPath, f.admin, authzUIForm("name", "Alpha Team"), true, nil)
	if created.Code != http.StatusOK {
		t.Fatalf("create alpha = %d", created.Code)
	}
	created = authzUIDo(f.h, http.MethodPost, page.TeamsPath, f.admin, authzUIForm("name", "Beta Team"), true, nil)
	if created.Code != http.StatusOK {
		t.Fatalf("create beta = %d", created.Code)
	}
	filtered := authzUIDo(f.h, http.MethodGet, page.TeamsPath+"?q=alpha", f.admin, nil, false, nil)
	if filtered.Code != http.StatusOK || !strings.Contains(filtered.Body.String(), "Alpha Team") || strings.Contains(filtered.Body.String(), "Beta Team") {
		t.Fatalf("q filter failed: code=%d", filtered.Code)
	}
	// 非法 limit → 422 而非静默回退。
	badLimit := authzUIDo(f.h, http.MethodGet, page.TeamsPath+"?limit=abc", f.admin, nil, false, nil)
	if badLimit.Code != http.StatusUnprocessableEntity {
		t.Fatalf("limit=abc = %d, want 422", badLimit.Code)
	}
	// XSS 团队名称转义后详情整页 200，不触发 AssertHTMLSafe 误报。
	xss := authzUIDo(f.h, http.MethodPost, page.TeamsPath, f.admin, authzUIForm("name", `<img src=x onerror=alert(1)>`), true, nil)
	if xss.Code != http.StatusOK || !strings.Contains(xss.Body.String(), "&lt;img src=x onerror=alert(1)&gt;") {
		t.Fatalf("create xss team = %d body=%s", xss.Code, xss.Body.String())
	}
	var xssID string
	if err := f.st.QueryRow(context.Background(), "SELECT id FROM teams WHERE name = ?", `<img src=x onerror=alert(1)>`).Scan(&xssID); err != nil {
		t.Fatal(err)
	}
	detail := authzUIDo(f.h, http.MethodGet, page.TeamsAction(xssID), f.admin, nil, false, nil)
	if detail.Code != http.StatusOK || !strings.Contains(detail.Body.String(), "&lt;img src=x onerror=alert(1)&gt;") {
		t.Fatalf("xss team detail = %d body=%s", detail.Code, detail.Body.String())
	}
	if strings.Contains(detail.Body.String(), "teams.table.view") || strings.Contains(detail.Body.String(), "update|") {
		t.Fatal("raw i18n key or placeholder in rendered page")
	}
}

func TestAuthzUIObjectAccessUnownedPRGAndFallback(t *testing.T) {
	f := newAuthzUIFixture(t)
	objectID := "unowned-obj-1"
	cardURL := "/environments/" + f.envID + "/objects/container/" + objectID + "/access"
	card := authzUIDo(f.h, http.MethodGet, cardURL, f.admin, nil, false, nil)
	if card.Code != http.StatusOK || !strings.Contains(card.Body.String(), "Unclaimed") ||
		!strings.Contains(card.Body.String(), `id="object-access-container-unowned-obj-1-claim"`) ||
		strings.Contains(card.Body.String(), `id="object-access-container-unowned-obj-1-share"`) {
		t.Fatalf("unclaimed object card = %d body=%s", card.Code, card.Body.String())
	}
	// 非 htmx 422 应返回完整页面壳（非裸卡片）。
	badClaim := authzUIDo(f.h, http.MethodPost, "/partials/objects/container/"+objectID+"/claim?env_id="+f.envID,
		f.admin, authzUIForm("owner_type", "user", "owner_id", "bad-id"), false, nil)
	if badClaim.Code != http.StatusUnprocessableEntity || !strings.Contains(strings.ToLower(badClaim.Body.String()), "<!doctype html>") {
		t.Fatalf("non-htmx 422 fallback = %d", badClaim.Code)
	}
	// 非 htmx 成功 303 到整页地址，而非 /partials 裸片段。
	claim := authzUIDo(f.h, http.MethodPost, "/partials/objects/container/"+objectID+"/claim?env_id="+f.envID,
		f.admin, authzUIForm("owner_type", "user", "owner_id", f.adminID), false, nil)
	if claim.Code != http.StatusSeeOther || claim.Header().Get("Location") != cardURL {
		t.Fatalf("claim PRG = %d loc=%q, want 303 %s", claim.Code, claim.Header().Get("Location"), cardURL)
	}
	// 非规范对象种类 404 防枚举。
	unknown := authzUIDo(f.h, http.MethodGet, "/partials/objects/service/"+objectID+"/access?env_id="+f.envID, f.admin, nil, false, nil)
	if unknown.Code != http.StatusNotFound {
		t.Errorf("unknown kind = %d, want 404", unknown.Code)
	}
}

func TestAuthzUIEnvAccessCapabilitySplitAndRoleETag(t *testing.T) {
	f := newAuthzUIFixture(t)
	// 构造 team_owner 与 platform_viewer 会话（复用真实 identity.Service）。
	for _, email := range []string{"viewer@example.com", "team-owner@example.com"} {
		if _, appErr := f.identity.Register(context.Background(), identity.RegisterInput{
			Email: email, Password: authzUITestPassword, DisplayName: "Probe",
		}); appErr != nil {
			t.Fatalf("register %s: %v", email, appErr)
		}
	}
	viewer := authzNewSession(t, f, "viewer@example.com")
	teamOwner := authzNewSession(t, f, "team-owner@example.com")
	now, err := f.st.CurrentMillis(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	roleTeamOwner, roleViewer := "019bf3d0-7c8a-7b2e-9a41-000000000201", "019bf3d0-7c8a-7b2e-9a41-000000000202"
	seedAuthzRole(t, f, roleTeamOwner, f.teamID, authz.TemplateTeamOwner, now)
	var platformViewerID string
	if err := f.st.QueryRow(context.Background(), "SELECT id FROM roles WHERE team_id IS NULL AND template_key = ?", string(authz.TemplatePlatformViewer)).Scan(&platformViewerID); err != nil {
		t.Fatal(err)
	}
	_ = roleViewer
	f.seed.assign(teamOwner.userID, roleTeamOwner)
	f.seed.assign(viewer.userID, platformViewerID)
	f.seed.member(f.teamID, teamOwner.userID, "owner")
	f.seed.grant(f.envID, "team", f.teamID, "environment:manage")

	access := "/environments/" + f.envID + "/access"
	viewerPage := authzUIDo(f.h, http.MethodGet, access, viewer, nil, false, nil)
	if viewerPage.Code != http.StatusOK || strings.Contains(viewerPage.Body.String(), "env-grant-form") ||
		strings.Contains(viewerPage.Body.String(), "env-tags-form") || strings.Contains(viewerPage.Body.String(), "env-exception-form") {
		t.Fatalf("platform_viewer sees write forms: code=%d", viewerPage.Code)
	}
	teamPage := authzUIDo(f.h, http.MethodGet, access, teamOwner, nil, false, nil)
	if teamPage.Code != http.StatusOK || !strings.Contains(teamPage.Body.String(), "env-tags-form") ||
		strings.Contains(teamPage.Body.String(), "env-grant-form") || strings.Contains(teamPage.Body.String(), "env-exception-form") {
		t.Fatalf("team_owner capability split wrong: code=%d", teamPage.Code)
	}
	grantDenied := authzUIDo(f.h, http.MethodPost, access+"/grants", teamOwner,
		authzUIForm("subject_type", "user", "subject_id", f.plainID, "permission", "environment:read"), true, nil)
	if grantDenied.Code != http.StatusForbidden {
		t.Fatalf("team_owner direct grant write = %d, want 403", grantDenied.Code)
	}
	// team_owner 可管理本团队角色且保留 team_id 过滤。
	rolesPage := authzUIDo(f.h, http.MethodGet, "/admin/roles?team_id="+f.teamID, teamOwner, nil, false, nil)
	if rolesPage.Code != http.StatusOK || !strings.Contains(rolesPage.Body.String(), `id="role-create-form"`) {
		t.Fatalf("team_owner role management hidden: code=%d", rolesPage.Code)
	}

	// 角色编辑表单含 _etag，旧 ETag 返回 412。
	created := authzUIDo(f.h, http.MethodPost, "/admin/roles", f.admin,
		authzUIMultiForm("name", "ETag Role", "permissions", "team:read"), true, nil)
	if created.Code != http.StatusOK {
		t.Fatalf("create role = %d", created.Code)
	}
	var roleID string
	if err := f.st.QueryRow(context.Background(), "SELECT id FROM roles WHERE name = ?", "ETag Role").Scan(&roleID); err != nil {
		t.Fatal(err)
	}
	roles := authzUIDo(f.h, http.MethodGet, "/admin/roles", f.admin, nil, false, nil)
	idx := strings.Index(roles.Body.String(), `id="role-edit-`+cleanID(roleID)+`"`)
	if idx < 0 || !strings.Contains(roles.Body.String()[idx:idx+1600], `name="_etag"`) {
		t.Fatal("role edit form missing hidden _etag")
	}
	stale := authzUIDo(f.h, http.MethodPost, "/admin/roles/"+roleID+"/update", f.admin,
		authzUIMultiForm("_etag", `"stale"`, "name", "ETag Role", "permissions", "team:read"), true, nil)
	if stale.Code != http.StatusPreconditionFailed {
		t.Fatalf("stale role etag = %d, want 412", stale.Code)
	}
}

func TestAuthzUIMixedTeamRolesPerRowVisibility(t *testing.T) {
	f := newAuthzUIFixture(t)
	now, err := f.st.CurrentMillis(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	teamB := "019bf3d0-7c8a-7b2e-9a41-000000000301"
	roleA := "019bf3d0-7c8a-7b2e-9a41-000000000302"
	roleB := "019bf3d0-7c8a-7b2e-9a41-000000000303"
	teamOwnerA := "019bf3d0-7c8a-7b2e-9a41-000000000304"
	f.seed.team(teamB)
	f.seed.customRole(roleA, f.teamID, "custom_a", []string{"team:read", "role:list"})
	f.seed.customRole(roleB, teamB, "custom_b", []string{"team:read", "role:list"})
	f.seed.user(teamOwnerA)
	// mixed: Team A owner（team_owner） + Team B viewer（team_viewer）
	viewerTemplate, err := authz.ExpandTemplate(authz.TemplateTeamViewer)
	if err != nil {
		t.Fatal(err)
	}
	roleViewerB := "019bf3d0-7c8a-7b2e-9a41-000000000305"
	roleOwnerA := "019bf3d0-7c8a-7b2e-9a41-000000000306"
	f.seed.builtinRole(roleViewerB, teamB, authz.TemplateTeamViewer)
	f.seed.builtinRole(roleOwnerA, f.teamID, authz.TemplateTeamOwner)
	f.seed.assign(teamOwnerA, roleViewerB)
	f.seed.member(f.teamID, teamOwnerA, "owner")
	f.seed.member(teamB, teamOwnerA, "member")
	mixed := authzUISession{
		userID: teamOwnerA,
		token:  "sess:" + teamOwnerA,
		csrf:   identity.SessionCSRFToken("sess:" + teamOwnerA),
	}
	_ = viewerTemplate
	// 使用真实 identity 会话以通过 CSRF 校验。
	if _, appErr := f.identity.Register(context.Background(), identity.RegisterInput{
		Email: "mixed@example.com", Password: authzUITestPassword, DisplayName: "Mixed",
	}); appErr != nil {
		t.Fatal(appErr)
	}
	mixed = authzNewSession(t, f, "mixed@example.com")
	f.seed.assign(mixed.userID, roleViewerB)
	f.seed.assign(mixed.userID, roleOwnerA)
	f.seed.member(f.teamID, mixed.userID, "owner")
	f.seed.member(teamB, mixed.userID, "member")
	_ = now

	pageOK := authzUIDo(f.h, http.MethodGet, "/admin/roles", mixed, nil, false, nil)
	if pageOK.Code != http.StatusOK {
		t.Fatalf("mixed roles GET = %d", pageOK.Code)
	}
	body := pageOK.Body.String()
	if strings.Contains(body, `id="role-create-form"`) {
		t.Fatal("mixed user without team_id sees global role-create-form")
	}
	if !strings.Contains(body, "Select a manageable platform or team scope") {
		t.Fatal("missing create scope hint")
	}
	if !strings.Contains(body, `data-dialog-open="role-edit-`+SanitizeIDForTest(roleA)+`-dialog"`) ||
		!strings.Contains(body, `data-dialog-open="role-delete-`+SanitizeIDForTest(roleA)+`-dialog"`) {
		t.Fatalf("Team A owner cannot edit/delete Team A custom role; body=%s", body[max(0, strings.Index(body, "roles-table")):strings.Index(body, "roles-table")+1200])
	}
	if strings.Contains(body, `data-dialog-open="role-edit-`+SanitizeIDForTest(roleB)+`-dialog"`) ||
		strings.Contains(body, `data-dialog-open="role-delete-`+SanitizeIDForTest(roleB)+`-dialog"`) {
		t.Fatal("Team B viewer sees unauthorized Team B role edit/delete controls")
	}
	direct := authzUIDo(f.h, http.MethodPost, "/admin/roles/"+roleB+"/delete", mixed, authzUIForm(), true, nil)
	if direct.Code != http.StatusForbidden {
		t.Fatalf("direct delete Team B role = %d, want 403", direct.Code)
	}
	scoped := authzUIDo(f.h, http.MethodGet, "/admin/roles?team_id="+teamB, mixed, nil, false, nil)
	if scoped.Code != http.StatusOK || strings.Contains(scoped.Body.String(), `id="role-create-form"`) ||
		strings.Contains(scoped.Body.String(), `data-dialog-open="role-edit-`) {
		t.Fatal("scoped team B view wrongly shows manage controls")
	}
}

func SanitizeIDForTest(id string) string {
	var b strings.Builder
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func TestAuthzUIMemberRoleReplaceAndClear(t *testing.T) {
	f := newAuthzUIFixture(t)
	// 创建两个团队自定义角色用于多角色往返。
	created := authzUIDo(f.h, http.MethodPost, "/admin/roles", f.admin,
		authzUIMultiForm("name", "Team Role 1", "team_id", f.teamID, "permissions", "team:read"), true, nil)
	if created.Code != http.StatusOK {
		t.Fatalf("create team role 1 = %d", created.Code)
	}
	created = authzUIDo(f.h, http.MethodPost, "/admin/roles", f.admin,
		authzUIMultiForm("name", "Team Role 2", "team_id", f.teamID, "permissions", "role:list"), true, nil)
	if created.Code != http.StatusOK {
		t.Fatalf("create team role 2 = %d", created.Code)
	}
	var role1, role2 string
	if err := f.st.QueryRow(context.Background(), "SELECT id FROM roles WHERE name = ?", "Team Role 1").Scan(&role1); err != nil {
		t.Fatal(err)
	}
	if err := f.st.QueryRow(context.Background(), "SELECT id FROM roles WHERE name = ?", "Team Role 2").Scan(&role2); err != nil {
		t.Fatal(err)
	}
	teamPath := page.TeamsAction(f.teamID)
	add := authzUIDo(f.h, http.MethodPost, teamPath+"/members", f.admin,
		authzUIMultiForm("user_id", f.plainID, "role", "member", "role_ids", role1, "role_ids", role2), true, nil)
	if add.Code != http.StatusOK {
		t.Fatalf("add member with two roles = %d body=%s", add.Code, add.Body.String())
	}
	countRoles := func() int {
		var n int
		if err := f.st.QueryRow(context.Background(),
			"SELECT COUNT(*) FROM user_roles ur JOIN roles r ON r.id = ur.role_id WHERE ur.user_id = ? AND r.team_id = ?",
			f.plainID, f.teamID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if got := countRoles(); got != 2 {
		t.Fatalf("multi-role assignment count = %d, want 2", got)
	}
	// 清空所有团队角色（显式空 role_ids）→ 完整替换。
	clear := authzUIDo(f.h, http.MethodPost, teamPath+"/members/"+f.plainID+"/update", f.admin,
		authzUIMultiForm("role", "member", "role_ids", ""), true, nil)
	if clear.Code != http.StatusOK {
		t.Fatalf("clear member roles = %d body=%s", clear.Code, clear.Body.String())
	}
	if got := countRoles(); got != 0 {
		t.Fatalf("cleared role count = %d, want 0", got)
	}
	// 多选再次分配与替换回单角色。
	replace := authzUIDo(f.h, http.MethodPost, teamPath+"/members/"+f.plainID+"/update", f.admin,
		authzUIMultiForm("role", "member", "role_ids", role1, "role_ids", role2), true, nil)
	if replace.Code != http.StatusOK || countRoles() != 2 {
		t.Fatalf("replace multi roles failed: code=%d count=%d", replace.Code, countRoles())
	}
	replace = authzUIDo(f.h, http.MethodPost, teamPath+"/members/"+f.plainID+"/update", f.admin,
		authzUIMultiForm("role", "member", "role_ids", role2), true, nil)
	if replace.Code != http.StatusOK || countRoles() != 1 {
		t.Fatalf("replace to single role failed: code=%d count=%d", replace.Code, countRoles())
	}
}

func TestAuthzUIObjectShareDeleteErrorRoot(t *testing.T) {
	f := newAuthzUIFixture(t)
	objectID := "share-root-obj"
	envID := f.envID
	claim := authzUIDo(f.h, http.MethodPost, "/partials/objects/container/"+objectID+"/claim?env_id="+envID,
		f.admin, authzUIForm("owner_type", "user", "owner_id", f.adminID), true, nil)
	if claim.Code != http.StatusOK {
		t.Fatalf("claim = %d", claim.Code)
	}
	shareID := "019bf3d0-7c8a-7b2e-9a41-000000000401"
	missing := authzUIDo(f.h, http.MethodPost,
		"/partials/objects/container/"+objectID+"/shares/"+shareID+"/delete?env_id="+envID,
		f.admin, authzUIForm(), true, nil)
	wantRoot := `id="object-access-container-` + objectID + `-share-delete-` + SanitizeIDForTest(shareID) + `-errors"`
	if missing.Code == http.StatusOK || !strings.Contains(missing.Body.String(), wantRoot) {
		t.Fatalf("share delete 404 fragment root mismatch: code=%d body=%s", missing.Code, missing.Body.String())
	}
}

func authzNewSession(t *testing.T, f *authzUIFixture, email string) authzUISession {
	t.Helper()
	login, appErr := f.identity.Login(context.Background(), email, authzUITestPassword)
	if appErr != nil || login.Session == nil {
		t.Fatalf("login %s: %v", email, appErr)
	}
	return authzUISession{userID: login.User.ID, token: login.Session.Token, csrf: identity.SessionCSRFToken(login.Session.Token)}
}

func seedAuthzRole(t *testing.T, f *authzUIFixture, id, teamID string, key authz.TemplateKey, now int64) {
	t.Helper()
	perms, err := authz.ExpandTemplate(key)
	if err != nil {
		t.Fatal(err)
	}
	f.seed.exec(`INSERT INTO roles (id, team_id, template_key, name, description, is_builtin, created_at, updated_at) VALUES (?, ?, ?, ?, '', 1, ?, ?)`,
		id, teamID, string(key), string(key), now, now)
	for _, perm := range perms {
		f.seed.exec(`INSERT INTO role_permissions (role_id, permission) VALUES (?, ?)`, id, perm)
	}
}

func cleanID(id string) string {
	var b strings.Builder
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

var _ = core.CodeValidationError
var _ = url.Values{}

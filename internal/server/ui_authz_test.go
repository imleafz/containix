package server_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/imleafz/containix/internal/audit"
	"github.com/imleafz/containix/internal/authz"
	"github.com/imleafz/containix/internal/authzadmin"
	"github.com/imleafz/containix/internal/authzengine"
	"github.com/imleafz/containix/internal/config"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/crypto"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/server"
	"github.com/imleafz/containix/internal/settings"
	"github.com/imleafz/containix/internal/store"
	"github.com/imleafz/containix/internal/testutil/testdb"
	"github.com/imleafz/containix/internal/ui/page"
)

const authzUITestPassword = "correct horse battery staple"

type authzUISession struct {
	userID string
	token  string
	csrf   string
}

type authzUIFixture struct {
	t           *testing.T
	h           http.Handler
	st          *store.Store
	identity    *identity.Service
	authzAdmin  *authzadmin.Service
	auditWriter *audit.Writer
	admin       authzUISession
	plain       authzUISession
	adminID     string
	plainID     string
	teamID      string
	envID       string
	seed        *authzServerSeed
}

func newAuthzUIFixture(t *testing.T) *authzUIFixture {
	t.Helper()
	st := testdb.SQLite(t).Open(t)
	seed := &authzServerSeed{t: t, st: st}
	settingsSvc, err := settings.NewService(st)
	if err != nil {
		t.Fatal(err)
	}
	yes := true
	if _, appErr := settingsSvc.Update(context.Background(), settings.UpdateInput{
		ExpectedVersion: 1,
		Patch:           settings.Patch{RegistrationEnabled: &yes},
		ActorID:         "seed",
	}); appErr != nil {
		t.Fatalf("enable registration: %v", appErr)
	}
	suite, err := crypto.NewDefaultSuite("")
	if err != nil {
		t.Fatal(err)
	}
	identitySvc, err := identity.New(st, suite, identity.WithSecuritySettingsProvider(settingsSvc))
	if err != nil {
		t.Fatal(err)
	}
	adminReg, appErr := identitySvc.Register(context.Background(), identity.RegisterInput{
		Email: "admin@example.com", Password: authzUITestPassword, DisplayName: "Admin",
	})
	if appErr != nil || !adminReg.FirstUser {
		t.Fatalf("register admin: %v first=%v", appErr, adminReg.FirstUser)
	}
	plainReg, appErr := identitySvc.Register(context.Background(), identity.RegisterInput{
		Email: "plain@example.com", Password: authzUITestPassword, DisplayName: "Plain",
	})
	if appErr != nil || plainReg.FirstUser {
		t.Fatalf("register plain: %v", appErr)
	}
	writer, err := audit.NewWriter(st, audit.WriterOptions{ReplicaID: authzUUID(99)})
	if err != nil {
		t.Fatal(err)
	}
	sink := &audit.Sink{Writer: writer}
	engine, err := authzengine.NewEngine(st, authzengine.WithAuditSink(sink),
		authzengine.WithAPIKeyProvider(authzengine.NewStoreAPIKeyProvider(st)))
	if err != nil {
		t.Fatal(err)
	}
	adminSvc, err := authzadmin.New(st, engine,
		authzadmin.WithAuditWriter(writer),
		authzadmin.WithTeamAPIKeyRevoker(identitySvc))
	if err != nil {
		t.Fatal(err)
	}
	teamID, envID := authzUUID(102), authzUUID(103)
	seed.team(teamID)
	seed.env(envID)
	seed.member(teamID, adminReg.User.ID, "owner")

	cfg := serverTestConfig(config.RoleAll)
	cfg.PublicOrigin = "https://app.example.com"
	h, err := server.NewHandler(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)),
		server.WithAssets(testUIAssets()),
		server.WithDB(st),
		server.WithSettingsService(settingsSvc),
		server.WithIdentity(identitySvc),
		server.WithAuthorizer(engine),
		server.WithAuditSink(sink),
		server.WithAuthzAdminService(adminSvc))
	if err != nil {
		t.Fatal(err)
	}
	adminSession := authzLoginUI(t, identitySvc, "admin@example.com")
	plainSession := authzLoginUI(t, identitySvc, "plain@example.com")
	return &authzUIFixture{
		t: t, h: h, st: st, identity: identitySvc, authzAdmin: adminSvc,
		auditWriter: writer, admin: adminSession, plain: plainSession,
		adminID: adminReg.User.ID, plainID: plainReg.User.ID,
		teamID: teamID, envID: envID, seed: seed,
	}
}

func authzLoginUI(t *testing.T, svc *identity.Service, email string) authzUISession {
	t.Helper()
	login, appErr := svc.Login(context.Background(), email, authzUITestPassword)
	if appErr != nil || login.Session == nil {
		t.Fatalf("login %s: %v", email, appErr)
	}
	return authzUISession{
		userID: login.User.ID,
		token:  login.Session.Token,
		csrf:   identity.SessionCSRFToken(login.Session.Token),
	}
}

func authzUIDo(h http.Handler, method, target string, s authzUISession, form url.Values, htmx bool, extra map[string]string) *httptest.ResponseRecorder {
	var body io.Reader
	if form != nil {
		if s.csrf != "" {
			if _, present := form["_csrf"]; !present {
				form.Set("_csrf", s.csrf)
			}
		}
		body = strings.NewReader(form.Encode())
	}
	req := httptest.NewRequest(method, "https://app.example.com"+target, body)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if s.token != "" {
		req.AddCookie(&http.Cookie{Name: identity.SessionCookieName, Value: s.token})
	}
	if s.csrf != "" {
		req.AddCookie(&http.Cookie{Name: identity.CSRFCookieName, Value: s.csrf})
	}
	if htmx {
		req.Header.Set("HX-Request", "true")
		req.Header.Set("HX-Request-Type", "partial")
	}
	for k, v := range extra {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func authzUIForm(pairs ...string) url.Values {
	v := url.Values{}
	for i := 0; i+1 < len(pairs); i += 2 {
		v.Set(pairs[i], pairs[i+1])
	}
	return v
}

func authzUIMultiForm(pairs ...string) url.Values {
	v := url.Values{}
	for i := 0; i+1 < len(pairs); i += 2 {
		v.Add(pairs[i], pairs[i+1])
	}
	return v
}

func authzUIExpectHeaders(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	vary := rec.Header().Get("Vary")
	for _, want := range []string{"HX-Request", "HX-Request-Type"} {
		if !strings.Contains(vary, want) {
			t.Errorf("Vary %q missing %s", vary, want)
		}
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "'nonce-") || strings.Contains(csp, "unsafe-inline") {
		t.Errorf("unexpected CSP %q", csp)
	}
	if rec.Code >= 400 {
		for _, forbidden := range []string{"HX-Trigger", "HX-Location"} {
			if rec.Header().Get(forbidden) != "" {
				t.Errorf("non-2xx response has %s header: %q", forbidden, rec.Header().Get(forbidden))
			}
		}
		if rec.Code != http.StatusUnauthorized && rec.Header().Get("HX-Redirect") != "" {
			t.Errorf("non-2xx non-401 response has HX-Redirect")
		}
	}
}

func (f *authzUIFixture) auditCount(action string) int {
	f.t.Helper()
	var n int
	if err := f.st.QueryRow(context.Background(), "SELECT COUNT(*) FROM audit_logs WHERE action = ?", action).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

func TestAuthzUIPagesAccessSurfaceHeadersAndVisibility(t *testing.T) {
	f := newAuthzUIFixture(t)
	for _, path := range []string{page.TeamsPath, page.RolesPath} {
		rec := authzUIDo(f.h, http.MethodGet, path, f.admin, nil, false, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d body=%s", path, rec.Code, rec.Body.String())
		}
		authzUIExpectHeaders(t, rec)
		body := rec.Body.String()
		if !strings.Contains(body, "<h1>") || !strings.Contains(body, "hx-headers:inherited=") {
			t.Errorf("GET %s missing shell/h1/hx-headers: %s", path, body)
		}
		if path == page.TeamsPath && !strings.Contains(body, `href="/admin/teams"`) {
			t.Errorf("teams page missing nav link")
		}
		if path == page.RolesPath && !strings.Contains(body, "Permission catalog") {
			t.Errorf("roles page missing catalog")
		}
		// HX-Request-Type: full 必须返回整页而非片段。
		full := authzUIDo(f.h, http.MethodGet, path, f.admin, nil, true, map[string]string{"HX-Request-Type": "full"})
		if full.Code != http.StatusOK || !strings.Contains(strings.ToLower(full.Body.String()), "<!doctype html>") {
			t.Errorf("GET %s with HX-Request-Type:full not full page: %d", path, full.Code)
		}
		// 无权限用户 403（导航不暴露 Teams/Roles 入口）。
		denied := authzUIDo(f.h, http.MethodGet, path, f.plain, nil, false, nil)
		if denied.Code != http.StatusForbidden {
			t.Errorf("plain GET %s = %d, want 403", path, denied.Code)
		}
		authzUIExpectHeaders(t, denied)
		home := authzUIDo(f.h, http.MethodGet, "/", f.plain, nil, false, nil)
		if strings.Contains(home.Body.String(), `href="/admin/teams"`) || strings.Contains(home.Body.String(), `href="/admin/roles"`) {
			t.Errorf("plain user nav leaks admin links")
		}
		// 未认证整页 303、htmx 401 + HX-Redirect。
		anon := authzUIDo(f.h, http.MethodGet, path, authzUISession{}, nil, false, nil)
		if anon.Code != http.StatusSeeOther || !strings.HasPrefix(anon.Header().Get("Location"), "/login?return_to=") {
			t.Errorf("anon GET %s = %d loc=%q", path, anon.Code, anon.Header().Get("Location"))
		}
		anonHTMX := authzUIDo(f.h, http.MethodGet, path, authzUISession{}, nil, true, nil)
		if anonHTMX.Code != http.StatusUnauthorized || !strings.HasPrefix(anonHTMX.Header().Get("HX-Redirect"), "/login") {
			t.Errorf("anon htmx GET %s = %d hx-redirect=%q", path, anonHTMX.Code, anonHTMX.Header().Get("HX-Redirect"))
		}
	}
	// 写请求缺少 CSRF → 403 且无副作用。
	csrfFail := authzUIDo(f.h, http.MethodPost, page.TeamsPath, f.admin, func() url.Values { v := authzUIForm("name", "No CSRF"); v.Set("_csrf", ""); return v }(), false, nil)
	if csrfFail.Code != http.StatusForbidden {
		t.Errorf("missing CSRF = %d, want 403", csrfFail.Code)
	}
	if f.auditCount("team.created") != 0 {
		t.Errorf("CSRF failure created a team")
	}
}

func TestAuthzUITeamsMembersAndLastOwnerConflict(t *testing.T) {
	f := newAuthzUIFixture(t)
	// 422 字段错误（htmx 片段 + 非 htmx 整页回退）。
	bad := authzUIDo(f.h, http.MethodPost, page.TeamsPath, f.admin, authzUIForm("name", "", "description", ""), true, nil)
	if bad.Code != http.StatusUnprocessableEntity || !strings.Contains(bad.Body.String(), `id="team-create-form-errors"`) || !strings.Contains(bad.Body.String(), `data-field="name"`) {
		t.Fatalf("htmx 422 = %d body=%s", bad.Code, bad.Body.String())
	}
	authzUIExpectHeaders(t, bad)
	badFull := authzUIDo(f.h, http.MethodPost, page.TeamsPath, f.admin, authzUIForm("name", ""), false, nil)
	if badFull.Code != http.StatusUnprocessableEntity || !strings.Contains(badFull.Body.String(), `aria-invalid="true"`) {
		t.Errorf("full 422 missing aria-invalid: %d", badFull.Code)
	}
	// 创建团队（htmx 成功：多区域更新 + 仅 2xx HX-Trigger）。
	created := authzUIDo(f.h, http.MethodPost, page.TeamsPath, f.admin, authzUIForm("name", "Platform Team", "description", "desc"), true, nil)
	if created.Code != http.StatusOK || !strings.Contains(created.Body.String(), `<hx-partial hx-target="#teams-list"`) || created.Header().Get("HX-Trigger") == "" {
		t.Fatalf("create team htmx = %d body=%s trigger=%q", created.Code, created.Body.String(), created.Header().Get("HX-Trigger"))
	}
	authzUIExpectHeaders(t, created)
	if f.auditCount("team.created") != 1 {
		t.Errorf("team.created audit count = %d", f.auditCount("team.created"))
	}
	var teamID string
	if err := f.st.QueryRow(context.Background(), "SELECT id FROM teams WHERE name = ?", "Platform Team").Scan(&teamID); err != nil {
		t.Fatal(err)
	}
	detailPath := page.TeamsAction(teamID)
	detail := authzUIDo(f.h, http.MethodGet, detailPath, f.admin, nil, false, nil)
	if detail.Code != http.StatusOK || !strings.Contains(detail.Body.String(), "Platform Team") || strings.Contains(detail.Body.String(), `id="team-apikeys"`) {
		t.Fatalf("team detail = %d body=%s", detail.Code, detail.Body.String())
	}
	// 团队成员治理：添加成员（422 非法 UUIDv7 → 成功）。
	badMember := authzUIDo(f.h, http.MethodPost, detailPath+"/members", f.admin, authzUIForm("user_id", "bad-id", "role", "member"), true, nil)
	if badMember.Code != http.StatusUnprocessableEntity || !strings.Contains(badMember.Body.String(), `data-field="user_id"`) {
		t.Errorf("bad member = %d body=%s", badMember.Code, badMember.Body.String())
	}
	addMember := authzUIDo(f.h, http.MethodPost, detailPath+"/members", f.admin, authzUIForm("user_id", f.plainID, "role", "owner"), true, nil)
	if addMember.Code != http.StatusOK || !strings.Contains(addMember.Body.String(), `<hx-partial hx-target="#team-members"`) {
		t.Fatalf("add member = %d body=%s", addMember.Code, addMember.Body.String())
	}
	addOwner := authzUIDo(f.h, http.MethodPost, detailPath+"/members", f.admin, authzUIForm("user_id", f.adminID, "role", "owner"), true, nil)
	if addOwner.Code != http.StatusOK {
		t.Fatalf("add second owner = %d body=%s", addOwner.Code, addOwner.Body.String())
	}
	// 移除最后一位 owner 冲突（两个 owner 时先移除一个成功，再移除最后一个 409）。
	plainRemove := authzUIDo(f.h, http.MethodPost, detailPath+"/members/"+f.plainID+"/delete", f.admin, authzUIForm(), true, nil)
	if plainRemove.Code != http.StatusOK {
		t.Fatalf("remove second owner = %d body=%s", plainRemove.Code, plainRemove.Body.String())
	}
	lastOwner := authzUIDo(f.h, http.MethodPost, detailPath+"/members/"+f.adminID+"/delete", f.admin, authzUIForm(), true, nil)
	if lastOwner.Code != http.StatusConflict || !strings.Contains(lastOwner.Body.String(), "last team owner") {
		t.Errorf("last owner conflict = %d body=%s", lastOwner.Code, lastOwner.Body.String())
	}
	authzUIExpectHeaders(t, lastOwner)
	// 团队更新与删除。
	update := authzUIDo(f.h, http.MethodPost, detailPath+"/update", f.admin, authzUIForm("name", "Platform Team v2", "description", "updated"), true, nil)
	if update.Code != http.StatusOK {
		t.Errorf("update team = %d body=%s", update.Code, update.Body.String())
	}
	del := authzUIDo(f.h, http.MethodPost, detailPath+"/delete", f.admin, authzUIForm(), false, nil)
	if del.Code != http.StatusSeeOther || del.Header().Get("Location") != page.TeamsPath {
		t.Errorf("delete team PRG = %d loc=%q", del.Code, del.Header().Get("Location"))
	}
	if f.auditCount("team.deleted") != 1 {
		t.Errorf("team.deleted audit count = %d", f.auditCount("team.deleted"))
	}
}

func TestAuthzUIRolesAntiEscalationAndInUse(t *testing.T) {
	f := newAuthzUIFixture(t)
	// 防提权：团队角色包含平台专属动作（environment:manage）被静态目录拒绝（422）。
	esc := authzUIDo(f.h, http.MethodPost, page.RolesPath, f.admin,
		authzUIMultiForm("name", "Escalation", "team_id", f.teamID, "permissions", "environment:manage"), true, nil)
	if esc.Code != http.StatusUnprocessableEntity {
		t.Errorf("escalation = %d body=%s", esc.Code, esc.Body.String())
	}
	unknown := authzUIDo(f.h, http.MethodPost, page.RolesPath, f.admin,
		authzUIMultiForm("name", "Unknown", "permissions", "nope:action"), true, nil)
	if unknown.Code != http.StatusUnprocessableEntity {
		t.Errorf("unknown action = %d body=%s", unknown.Code, unknown.Body.String())
	}
	created := authzUIDo(f.h, http.MethodPost, page.RolesPath, f.admin,
		authzUIMultiForm("name", "Custom Readers", "permissions", "team:read", "permissions", "role:list"), true, nil)
	if created.Code != http.StatusOK || !strings.Contains(created.Body.String(), `<hx-partial hx-target="#roles-list"`) {
		t.Fatalf("create role = %d body=%s", created.Code, created.Body.String())
	}
	var roleID string
	if err := f.st.QueryRow(context.Background(), "SELECT id FROM roles WHERE name = ?", "Custom Readers").Scan(&roleID); err != nil {
		t.Fatal(err)
	}
	// 分配该角色后删除应返回 409 role_in_use。
	f.seed.assign(f.plainID, roleID)
	inUse := authzUIDo(f.h, http.MethodPost, page.RolesPath+"/"+roleID+"/delete", f.admin, authzUIForm(), true, nil)
	if inUse.Code != http.StatusConflict || !strings.Contains(inUse.Body.String(), "role is still assigned") {
		t.Errorf("role_in_use = %d body=%s", inUse.Code, inUse.Body.String())
	}
	authzUIExpectHeaders(t, inUse)
	if _, err := f.st.Exec(context.Background(), "DELETE FROM user_roles WHERE user_id = ? AND role_id = ?", f.plainID, roleID); err != nil {
		t.Fatal(err)
	}
	updated := authzUIDo(f.h, http.MethodPost, page.RolesPath+"/"+roleID+"/update", f.admin,
		authzUIMultiForm("name", "Custom Readers v2", "permissions", "team:read", "permissions", "role:list"), true, nil)
	if updated.Code != http.StatusOK {
		t.Errorf("update role = %d body=%s", updated.Code, updated.Body.String())
	}
	deleted := authzUIDo(f.h, http.MethodPost, page.RolesPath+"/"+roleID+"/delete", f.admin, authzUIForm(), false, nil)
	if deleted.Code != http.StatusSeeOther {
		t.Errorf("delete role = %d", deleted.Code)
	}
}

func TestAuthzUIEnvironmentAccessGrantsExceptionsAndTags(t *testing.T) {
	f := newAuthzUIFixture(t)
	access := "/environments/" + f.envID + "/access"
	pageOK := authzUIDo(f.h, http.MethodGet, access, f.admin, nil, false, nil)
	if pageOK.Code != http.StatusOK || !strings.Contains(pageOK.Body.String(), "environment:manage") {
		t.Fatalf("env access page = %d body=%s", pageOK.Code, pageOK.Body.String())
	}
	authzUIExpectHeaders(t, pageOK)
	// 无 manage 权限用户 403。
	denied := authzUIDo(f.h, http.MethodGet, access, f.plain, nil, false, nil)
	if denied.Code != http.StatusForbidden {
		t.Errorf("plain env access = %d, want 403", denied.Code)
	}
	// 授权边：422 → 成功 → 撤销。
	badGrant := authzUIDo(f.h, http.MethodPost, access+"/grants", f.admin,
		authzUIForm("subject_type", "user", "subject_id", "bad-id", "permission", "environment:read"), true, nil)
	if badGrant.Code != http.StatusUnprocessableEntity {
		t.Errorf("bad grant = %d body=%s", badGrant.Code, badGrant.Body.String())
	}
	goodGrant := authzUIDo(f.h, http.MethodPost, access+"/grants", f.admin,
		authzUIForm("subject_type", "user", "subject_id", f.plainID, "permission", "environment:read"), true, nil)
	if goodGrant.Code != http.StatusOK || !strings.Contains(goodGrant.Body.String(), `<hx-partial hx-target="#env-grants"`) {
		t.Fatalf("create grant = %d body=%s", goodGrant.Code, goodGrant.Body.String())
	}
	var grantID string
	if err := f.st.QueryRow(context.Background(), "SELECT id FROM environment_grants WHERE env_id = ? AND subject_id = ?", f.envID, f.plainID).Scan(&grantID); err != nil {
		t.Fatal(err)
	}
	// 标签 PUT：428 缺失 ETag、412 过期 ETag、成功。
	precondition := authzUIDo(f.h, http.MethodPost, access+"/tags", f.admin, authzUIForm("tags", "prod"), true, nil)
	if precondition.Code != http.StatusPreconditionRequired {
		t.Errorf("tags 428 = %d body=%s", precondition.Code, precondition.Body.String())
	}
	authzUIExpectHeaders(t, precondition)
	stale := authzUIDo(f.h, http.MethodPost, access+"/tags", f.admin, authzUIForm("tags", "prod", "_etag", `"stale"`), true, nil)
	if stale.Code != http.StatusPreconditionFailed {
		t.Errorf("tags 412 = %d body=%s", stale.Code, stale.Body.String())
	}
	_, currentETag, appErr := f.authzAdmin.GetTags(context.Background(), authzPrincipalFor(f.admin), f.envID)
	if appErr != nil {
		t.Fatal(appErr)
	}
	tagsOK := authzUIDo(f.h, http.MethodPost, access+"/tags", f.admin, authzUIForm("tags", "prod, eu-west", "_etag", currentETag), true, nil)
	if tagsOK.Code != http.StatusOK || !strings.Contains(tagsOK.Body.String(), `id="env-tags-form"`) {
		t.Fatalf("tags put = %d body=%s", tagsOK.Code, tagsOK.Body.String())
	}
	// 按标签批量授权。
	batch := authzUIDo(f.h, http.MethodPost, access+"/grants/batch", f.admin,
		authzUIForm("tags", "prod", "action", "grant", "subject_type", "team", "subject_id", f.teamID, "permission", "environment:use"), true, nil)
	if batch.Code != http.StatusOK || !strings.Contains(batch.Body.String(), "Applied to 1 of 1") {
		t.Errorf("batch grant = %d body=%s", batch.Code, batch.Body.String())
	}
	// 限时例外：缺理由 422、有效到期时间成功、撤销。
	expires := time.Now().UTC().Add(time.Hour).Format("2006-01-02T15:04:05.000Z")
	badExc := authzUIDo(f.h, http.MethodPost, access+"/exceptions", f.admin,
		authzUIForm("subject_type", "user", "subject_id", f.plainID, "permission", "environment:read", "expires_at", expires, "reason", ""), true, nil)
	if badExc.Code != http.StatusUnprocessableEntity {
		t.Errorf("bad exception = %d body=%s", badExc.Code, badExc.Body.String())
	}
	goodExc := authzUIDo(f.h, http.MethodPost, access+"/exceptions", f.admin,
		authzUIForm("subject_type", "user", "subject_id", f.plainID, "permission", "environment:read", "expires_at", expires, "reason", "incident"), true, nil)
	if goodExc.Code != http.StatusOK {
		t.Fatalf("create exception = %d body=%s", goodExc.Code, goodExc.Body.String())
	}
	var excID string
	if err := f.st.QueryRow(context.Background(), "SELECT id FROM environment_grant_exceptions WHERE env_id = ? AND reason = ?", f.envID, "incident").Scan(&excID); err != nil {
		t.Fatal(err)
	}
	revokeExc := authzUIDo(f.h, http.MethodPost, access+"/exceptions/"+excID+"/delete", f.admin, authzUIForm(), true, nil)
	if revokeExc.Code != http.StatusOK {
		t.Errorf("revoke exception = %d body=%s", revokeExc.Code, revokeExc.Body.String())
	}
	revokeGrant := authzUIDo(f.h, http.MethodPost, access+"/grants/"+grantID+"/delete", f.admin, authzUIForm(), true, nil)
	if revokeGrant.Code != http.StatusOK {
		t.Errorf("revoke grant = %d body=%s", revokeGrant.Code, revokeGrant.Body.String())
	}
	if f.auditCount("environment.grant.created") != 1 || f.auditCount("environment.grant_exception.created") != 1 || f.auditCount("environment.tags.updated") != 1 {
		t.Errorf("audit counts: grant=%d exception=%d tags=%d",
			f.auditCount("environment.grant.created"), f.auditCount("environment.grant_exception.created"), f.auditCount("environment.tags.updated"))
	}
}

func TestAuthzUIObjectAccessCardClaimAndShares(t *testing.T) {
	f := newAuthzUIFixture(t)
	seed := &authzServerSeed{t: t, st: f.st}
	objectID := "obj-container-1"
	kind, envID := "container", f.envID
	fragPath := "/partials/objects/" + kind + "/" + objectID + "/access?env_id=" + envID
	// 认领 422 → 成功。
	badClaim := authzUIDo(f.h, http.MethodPost, "/partials/objects/"+kind+"/"+objectID+"/claim?env_id="+envID, f.admin,
		authzUIForm("owner_type", "user", "owner_id", "bad-id"), true, nil)
	if badClaim.Code != http.StatusUnprocessableEntity {
		t.Errorf("bad claim = %d body=%s", badClaim.Code, badClaim.Body.String())
	}
	claim := authzUIDo(f.h, http.MethodPost, "/partials/objects/"+kind+"/"+objectID+"/claim?env_id="+envID, f.admin,
		authzUIForm("owner_type", "user", "owner_id", f.adminID), true, nil)
	if claim.Code != http.StatusOK || !strings.Contains(claim.Body.String(), `<hx-partial hx-target="#object-access-container-obj-container-1"`) {
		t.Fatalf("claim = %d body=%s", claim.Code, claim.Body.String())
	}
	// 未认领对象：管理员具备 environment:claim 与 container:share → 卡片可显示认领/共享表单。
	card := authzUIDo(f.h, http.MethodGet, fragPath, f.admin, nil, false, nil)
	if card.Code != http.StatusOK || !strings.Contains(card.Body.String(), `id="object-access-container-obj-container-1"`) ||
		!strings.Contains(card.Body.String(), "reference rights only") ||
		!strings.Contains(card.Body.String(), `name="owner_type"`) {
		t.Fatalf("object card = %d body=%s", card.Code, card.Body.String())
	}
	authzUIExpectHeaders(t, card)
	// 非规范对象种类 404 防枚举。
	unknownKind := authzUIDo(f.h, http.MethodGet, "/partials/objects/service/"+objectID+"/access?env_id="+envID, f.admin, nil, false, nil)
	if unknownKind.Code != http.StatusNotFound {
		t.Errorf("unknown kind = %d, want 404", unknownKind.Code)
	}
	var ownCount int
	if err := f.st.QueryRow(context.Background(), "SELECT COUNT(*) FROM object_ownership WHERE env_id = ? AND object_kind = ? AND object_id = ?", envID, kind, objectID).Scan(&ownCount); err != nil || ownCount != 1 {
		t.Fatalf("ownership rows = %d err=%v", ownCount, err)
	}
	// 共享：仅 reference，非 reference 422 → 成功 → 撤销。
	badShare := authzUIDo(f.h, http.MethodPost, "/partials/objects/"+kind+"/"+objectID+"/shares?env_id="+envID, f.admin,
		authzUIForm("grantee_type", "user", "grantee_id", f.plainID, "permission", "write"), true, nil)
	if badShare.Code != http.StatusUnprocessableEntity {
		t.Errorf("non-reference share = %d body=%s", badShare.Code, badShare.Body.String())
	}
	share := authzUIDo(f.h, http.MethodPost, "/partials/objects/"+kind+"/"+objectID+"/shares?env_id="+envID, f.admin,
		authzUIForm("grantee_type", "user", "grantee_id", f.plainID, "permission", "reference"), true, nil)
	if share.Code != http.StatusOK {
		t.Fatalf("share = %d body=%s", share.Code, share.Body.String())
	}
	var shareID string
	if err := f.st.QueryRow(context.Background(), "SELECT id FROM object_shares WHERE env_id = ? AND object_kind = ? AND object_id = ?", envID, kind, objectID).Scan(&shareID); err != nil {
		t.Fatal(err)
	}
	revoke := authzUIDo(f.h, http.MethodPost, "/partials/objects/"+kind+"/"+objectID+"/shares/"+shareID+"/delete?env_id="+envID, f.admin, authzUIForm(), true, nil)
	if revoke.Code != http.StatusOK {
		t.Errorf("revoke share = %d body=%s", revoke.Code, revoke.Body.String())
	}
	// config/secret 平台专属提示、无对象权限用户 404。
	seed.ownership(envID, "config", objectID, "user", f.adminID)
	configCard := authzUIDo(f.h, http.MethodGet, "/partials/objects/config/"+objectID+"/access?env_id="+envID, f.admin, nil, false, nil)
	if configCard.Code != http.StatusOK || !strings.Contains(configCard.Body.String(), "platform channel role") {
		t.Errorf("config card platform hint = %d body=%s", configCard.Code, configCard.Body.String())
	}
	seed.grant(envID, "team", f.teamID, "environment:manage")
	seed.ownership(envID, kind, "other-owned", "user", f.adminID)
	// 普通用户无 container:share 动作 → 网关 403/404 防枚举，不返回卡片。
	noAccess := authzUIDo(f.h, http.MethodGet, fragPath, f.plain, nil, false, nil)
	if noAccess.Code == http.StatusOK {
		t.Errorf("unauthorized object card returned 200")
	}
	authzUIExpectHeaders(t, noAccess)
	if f.auditCount("object.claimed") != 1 || f.auditCount("object.share.created") != 1 || f.auditCount("object.share.revoked") != 1 {
		t.Errorf("object audit counts: claim=%d create=%d delete=%d",
			f.auditCount("object.claimed"), f.auditCount("object.share.created"), f.auditCount("object.share.revoked"))
	}
}

// authzPrincipalFor 从已登录会话构造与网关一致的主体（供直接调用 service 读取权威 ETag）。
func authzPrincipalFor(s authzUISession) httpx.Principal {
	return httpx.Principal{Method: httpx.AuthMethodSession, ActorType: "user", ActorID: s.userID, PrincipalID: "session-" + s.userID}
}

var _ = core.CodeConflict
var _ = authz.TemplatePlatformAdmin

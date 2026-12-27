package server_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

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
	"github.com/imleafz/containix/internal/testutil/testdb"
	"github.com/imleafz/containix/internal/ui/page"
	"github.com/imleafz/containix/internal/web"
)

var apiKeyPlaintextPattern = regexp.MustCompile(`cnx_[A-Za-z0-9_-]{43}`)

// newAPIKeyUIFixture 在 authzUIFixture 基础上为 identity.Service 注入 audit.Writer
// 与团队通道角色（与生产组合根一致），使 API Key 页面与 JSON API 共用同一 service。
func newAPIKeyUIFixture(t *testing.T) *authzUIFixture {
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
	writer, err := audit.NewWriter(st, audit.WriterOptions{ReplicaID: authzUUID(199)})
	if err != nil {
		t.Fatal(err)
	}
	sink := &audit.Sink{Writer: writer}
	engine, err := authzengine.NewEngine(st, authzengine.WithAuditSink(sink),
		authzengine.WithAPIKeyProvider(authzengine.NewStoreAPIKeyProvider(st)))
	if err != nil {
		t.Fatal(err)
	}
	identitySvc, err := identity.New(st, suite,
		identity.WithSecuritySettingsProvider(settingsSvc),
		identity.WithAuditWriter(writer),
		identity.WithAPIKeyTeamAuthorizer(engine))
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
	adminSvc, err := authzadmin.New(st, engine,
		authzadmin.WithAuditWriter(writer),
		authzadmin.WithTeamAPIKeyRevoker(identitySvc))
	if err != nil {
		t.Fatal(err)
	}
	teamID, envID := authzUUID(202), authzUUID(203)
	seed.team(teamID)
	seed.env(envID)
	roleTeamOwner := authzUUID(204)
	seed.builtinRole(roleTeamOwner, teamID, authz.TemplateTeamOwner)
	plainRole := authzUUID(205)
	seed.customRole(plainRole, teamID, "custom", []string{"team:read"})
	seed.assign(adminReg.User.ID, roleTeamOwner)
	seed.assign(plainReg.User.ID, plainRole)
	seed.member(teamID, adminReg.User.ID, "owner")
	seed.member(teamID, plainReg.User.ID, "member")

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
	return &authzUIFixture{
		t: t, h: h, st: st, identity: identitySvc, authzAdmin: adminSvc,
		auditWriter: writer, admin: authzLoginUI(t, identitySvc, "admin@example.com"),
		plain:   authzLoginUI(t, identitySvc, "plain@example.com"),
		adminID: adminReg.User.ID, plainID: plainReg.User.ID,
		teamID: teamID, envID: envID, seed: seed,
	}
}

func apiKeyAuditDetailsCheck(t *testing.T, f *authzUIFixture, action string) {
	t.Helper()
	var details string
	err := f.st.QueryRow(context.Background(), "SELECT details FROM audit_logs WHERE action = ? ORDER BY created_at DESC LIMIT 1", action).Scan(&details)
	if err != nil {
		t.Fatalf("audit %s: %v", action, err)
	}
	if apiKeyPlaintextPattern.MatchString(details) || strings.Contains(details, "token_hash") {
		t.Fatalf("audit %s leaked secret: %s", action, details)
	}
}

func TestAPIKeyUIPersonalCreateListExpiryRevokeAndAudit(t *testing.T) {
	f := newAPIKeyUIFixture(t)

	// GET /profile：#api-keys 入口、表单、CSRF 继承头与安全头齐全，无明文/哈希残留。
	profile := authzUIDo(f.h, http.MethodGet, "/profile", f.admin, nil, false, nil)
	if profile.Code != http.StatusOK {
		t.Fatalf("GET /profile = %d", profile.Code)
	}
	authzUIExpectHeaders(t, profile)
	body := profile.Body.String()
	for _, want := range []string{
		`id="api-keys"`, `id="personal-api-key-form"`, `name="_csrf"`,
		`hx-status:422="swap:outerHTML target:#personal-api-key-form-errors"`,
		`hx-status:4xx="swap:outerHTML target:#personal-api-key-form-errors"`,
		"inherit your live permissions",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/profile missing %q", want)
		}
	}
	if apiKeyPlaintextPattern.MatchString(body) || strings.Contains(body, "token_hash") {
		t.Fatal("/profile leaked secret")
	}
	if got := profile.Header().Get("Content-Security-Policy"); !strings.Contains(got, "'nonce-") {
		t.Fatalf("CSP nonce missing: %q", got)
	}

	// 422：空名称与过期时间在过去/超过 365 天（本地化字段错误 + 不应发送 HX-Trigger）。
	for _, tc := range []struct {
		name, expires, field string
	}{
		{"   ", "", "name"},
		{"Past key", "2020-01-01T00:00", "expires_at"},
		{"Too far", core.NowMillis().Add(identity.APIKeyMaxTTL + 24*3600*1000000).Time().UTC().Format(page.APIKeyDateTimeLocalFmt), "expires_at"},
		{"Bad format", "not-a-date", "expires_at"},
	} {
		form := authzUIForm("name", tc.name)
		if tc.expires != "" {
			form.Set("expires_at", tc.expires)
		}
		rec := authzUIDo(f.h, http.MethodPost, "/profile/api-keys", f.admin, form, true, nil)
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("create %q = %d body=%s", tc.name, rec.Code, rec.Body.String())
		}
		authzUIExpectHeaders(t, rec)
		if !strings.Contains(rec.Body.String(), `id="personal-api-key-form-errors"`) ||
			!strings.Contains(rec.Body.String(), `data-field="`+tc.field+`"`) ||
			rec.Header().Get("HX-Trigger") != "" {
			t.Fatalf("422 fragment wrong for %q: %s trigger=%q", tc.field, rec.Body.String(), rec.Header().Get("HX-Trigger"))
		}
	}
	// 非 htmx 整页 422 回退保留非秘密输入并输出 aria-invalid。
	full422 := authzUIDo(f.h, http.MethodPost, "/profile/api-keys", f.admin,
		authzUIForm("name", "", "expires_at", "not-a-date"), false, nil)
	if full422.Code != http.StatusUnprocessableEntity || !strings.Contains(full422.Body.String(), `aria-invalid="true"`) ||
		!strings.Contains(full422.Body.String(), `value="not-a-date"`) {
		t.Fatalf("full 422 = %d body=%s", full422.Code, full422.Body.String())
	}

	// 成功创建：htmx 多区域 + 一次性明文 + 仅 2xx HX-Trigger + no-store。
	created := authzUIDo(f.h, http.MethodPost, "/profile/api-keys", f.admin,
		authzUIForm("name", "CI Personal Key", "permissions", "container:list"), true, nil)
	if created.Code != http.StatusOK {
		t.Fatalf("create = %d body=%s", created.Code, created.Body.String())
	}
	authzUIExpectHeaders(t, created)
	tokens := apiKeyPlaintextPattern.FindAllString(created.Body.String(), -1)
	if len(tokens) != 1 || created.Header().Get("HX-Trigger") == "" ||
		!strings.Contains(created.Body.String(), `<hx-partial hx-target="#api-keys"`) ||
		!strings.Contains(created.Body.String(), `data-copy-token`) ||
		!strings.Contains(created.Body.String(), "shown only once") {
		t.Fatalf("one-time token response wrong: tokens=%d body=%s", len(tokens), created.Body.String())
	}
	token := tokens[0]
	prefix := token[:identity.APIKeyTokenDisplayLength]
	if f.auditCount(identity.AuditActionAPIKeyCreated) != 1 {
		t.Fatal("auth.api_key.created audit missing")
	}
	apiKeyAuditDetailsCheck(t, f, identity.AuditActionAPIKeyCreated)

	// Token 本身可经 Bearer 访问 API；但不能访问仅会话的管理页/写路由（防提权）。
	version := authzUIDo(f.h, http.MethodGet, "/api/v1/auth/me", authzUISession{}, nil, false,
		map[string]string{"Authorization": "Bearer " + token})
	if version.Code != http.StatusUnauthorized {
		t.Fatalf("API key on session-only auth/me = %d", version.Code)
	}
	rec := authzUIDo(f.h, http.MethodGet, "/profile", authzUISession{}, nil, true,
		map[string]string{"Authorization": "Bearer " + token})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("Bearer htmx on /profile = %d, want 401", rec.Code)
	}
	rec = authzUIDo(f.h, http.MethodPost, "/profile/api-keys", authzUISession{},
		url.Values{"name": {"Escalate"}}, true,
		map[string]string{"Authorization": "Bearer " + token})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("Bearer POST /profile/api-keys = %d, want 401", rec.Code)
	}

	// 重新进入 /profile：明文不再出现，仅显示掩码前缀与元数据。
	after := authzUIDo(f.h, http.MethodGet, "/profile", f.admin, nil, false, nil)
	if after.Code != http.StatusOK || strings.Contains(after.Body.String(), token) ||
		!strings.Contains(after.Body.String(), prefix+"…") ||
		!strings.Contains(after.Body.String(), "CI Personal Key") ||
		!strings.Contains(after.Body.String(), "container:list") ||
		!strings.Contains(after.Body.String(), "Active") {
		t.Fatalf("profile list after create wrong: code=%d body=%s", after.Code, after.Body.String())
	}
	if strings.Contains(after.Body.String(), "token_hash") {
		t.Fatal("profile leaked token_hash")
	}

	// 缺少 CSRF 的写请求 → 403，无副作用。
	noCSRF := authzUIDo(f.h, http.MethodPost, "/profile/api-keys", authzUISession{token: f.admin.token},
		url.Values{"name": {"No CSRF"}}, true, nil)
	if noCSRF.Code != http.StatusForbidden || f.auditCount(identity.AuditActionAPIKeyCreated) != 1 {
		t.Fatalf("missing CSRF = %d audits=%d", noCSRF.Code, f.auditCount(identity.AuditActionAPIKeyCreated))
	}

	// 吊销（htmx）→ 状态变为 Revoked 且显示吊销时间；重复吊销 → 409。
	var keyID string
	if err := f.st.QueryRow(context.Background(), "SELECT id FROM api_keys WHERE token_prefix = ?", prefix).Scan(&keyID); err != nil {
		t.Fatal(err)
	}
	revokePath := "/profile/api-keys/" + keyID + "/revoke"
	revoked := authzUIDo(f.h, http.MethodPost, revokePath, f.admin, url.Values{}, true, nil)
	if revoked.Code != http.StatusOK || !strings.Contains(revoked.Body.String(), "Revoked") ||
		strings.Contains(revoked.Body.String(), token) || revoked.Header().Get("HX-Trigger") == "" {
		t.Fatalf("revoke = %d body=%s", revoked.Code, revoked.Body.String())
	}
	authzUIExpectHeaders(t, revoked)
	if f.auditCount(identity.AuditActionAPIKeyRevoked) != 1 {
		t.Fatal("auth.api_key.revoked audit missing")
	}
	apiKeyAuditDetailsCheck(t, f, identity.AuditActionAPIKeyRevoked)
	conflict := authzUIDo(f.h, http.MethodPost, revokePath, f.admin, url.Values{}, true, nil)
	if conflict.Code != http.StatusConflict ||
		!strings.Contains(conflict.Body.String(), `id="apikeys-revoke-`+page.SanitizeID(keyID)+`-dialog-form-errors"`) ||
		conflict.Header().Get("HX-Trigger") != "" {
		t.Fatalf("repeat revoke = %d body=%s", conflict.Code, conflict.Body.String())
	}
	notFound := authzUIDo(f.h, http.MethodPost, "/profile/api-keys/"+f.teamID+"/revoke", f.admin, url.Values{}, true, nil)
	if notFound.Code != http.StatusNotFound {
		t.Fatalf("revoke nonexistent = %d", notFound.Code)
	}
}

func TestAPIKeyUITeamVisibilityPermissionsRevokeAndDenials(t *testing.T) {
	f := newAPIKeyUIFixture(t)
	detailPath := page.TeamsAction(f.teamID)

	// 团队 owner 可见团队 API Key 表单与权限上限禁用项。
	detail := authzUIDo(f.h, http.MethodGet, detailPath, f.admin, nil, false, nil)
	if detail.Code != http.StatusOK {
		t.Fatalf("team detail = %d", detail.Code)
	}
	body := detail.Body.String()
	for _, want := range []string{
		`id="team-apikeys"`, `id="team-api-key-form"`, `name="team_id"`,
		`hx-status:422="swap:outerHTML target:#team-api-key-form-errors"`,
		`id="team-api-key-form-perm-containerlist"`,
		`id="team-api-key-form-perm-environmentmanage"`,
		`id="team-api-key-form-perm-configshare"`,
		`id="team-api-key-form-perm-secretshare"`,
		"Wildcard *, platform-only actions",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("team detail missing %q", want)
		}
	}
	if !strings.Contains(body, `value="config:share" disabled`) ||
		!strings.Contains(body, `value="secret:share" disabled`) ||
		!strings.Contains(body, `value="environment:manage" disabled`) ||
		!strings.Contains(body, `value="user:list" disabled`) {
		t.Fatal("team forbidden actions not disabled")
	}
	if strings.Contains(body, `id="team-api-key-form-perm-containerlist" disabled`) {
		t.Fatal("grantable team action incorrectly disabled")
	}

	// 非 manager：团队详情页隐藏管理区，直写创建/吊销 403。
	plainDetail := authzUIDo(f.h, http.MethodGet, detailPath, f.plain, nil, false, nil)
	if plainDetail.Code == http.StatusOK && (strings.Contains(plainDetail.Body.String(), `id="team-api-key-form"`) ||
		strings.Contains(plainDetail.Body.String(), `id="team-apikeys"`)) {
		t.Fatal("non-manager sees team api key management")
	}
	denied := authzUIDo(f.h, http.MethodPost, detailPath+"/api-keys", f.plain,
		authzUIForm("name", "Bad Key", "team_id", f.teamID, "permissions", "container:list"), true, nil)
	if denied.Code != http.StatusForbidden || denied.Header().Get("HX-Trigger") != "" {
		t.Fatalf("non-manager create = %d trigger=%q", denied.Code, denied.Header().Get("HX-Trigger"))
	}

	// 422：空权限、平台专属动作、通配符、过期时间非法。
	for _, form := range []url.Values{
		authzUIForm("name", "No perms", "team_id", f.teamID),
		authzUIForm("name", "Platform", "team_id", f.teamID, "permissions", "environment:manage"),
		authzUIForm("name", "Wildcard", "team_id", f.teamID, "permissions", "*"),
		authzUIForm("name", "Share", "team_id", f.teamID, "permissions", "config:share"),
		authzUIForm("name", "Past", "team_id", f.teamID, "permissions", "container:list", "expires_at", "2020-01-01T00:00"),
		authzUIForm("name", "Mismatch", "team_id", f.teamID+"0", "permissions", "container:list"),
	} {
		rec := authzUIDo(f.h, http.MethodPost, detailPath+"/api-keys", f.admin, form, true, nil)
		if rec.Code != http.StatusUnprocessableEntity || rec.Header().Get("HX-Trigger") != "" {
			t.Fatalf("team 422 expected for %v, got %d body=%s", form, rec.Code, rec.Body.String())
		}
	}

	// 成功创建团队密钥：明文仅一次、列表仅掩码与元数据、审计写成功。
	created := authzUIDo(f.h, http.MethodPost, detailPath+"/api-keys", f.admin,
		authzUIForm("name", "CI Team Key", "team_id", f.teamID, "permissions", "container:list"), true, nil)
	if created.Code != http.StatusOK || !strings.Contains(created.Body.String(), `<hx-partial hx-target="#team-apikeys"`) {
		t.Fatalf("team create = %d body=%s", created.Code, created.Body.String())
	}
	authzUIExpectHeaders(t, created)
	tokens := apiKeyPlaintextPattern.FindAllString(created.Body.String(), -1)
	if len(tokens) != 1 || created.Header().Get("HX-Trigger") == "" {
		t.Fatalf("team one-time token wrong: tokens=%d", len(tokens))
	}
	token := tokens[0]
	prefix := token[:identity.APIKeyTokenDisplayLength]
	if f.auditCount(identity.AuditActionAPIKeyCreated) != 1 {
		t.Fatal("team key creation audit missing")
	}
	apiKeyAuditDetailsCheck(t, f, identity.AuditActionAPIKeyCreated)

	after := authzUIDo(f.h, http.MethodGet, detailPath, f.admin, nil, false, nil)
	if after.Code != http.StatusOK || strings.Contains(after.Body.String(), token) ||
		!strings.Contains(after.Body.String(), prefix+"…") || !strings.Contains(after.Body.String(), "CI Team Key") {
		t.Fatalf("team detail after create wrong: %d", after.Code)
	}
	// 团队密钥凭据访问平台级管理页仍被拒绝（仅会话）。
	bearer := authzUIDo(f.h, http.MethodGet, "/profile", authzUISession{}, nil, true,
		map[string]string{"Authorization": "Bearer " + token})
	if bearer.Code != http.StatusUnauthorized {
		t.Fatalf("team bearer htmx on /profile = %d", bearer.Code)
	}
	bearerPost := authzUIDo(f.h, http.MethodPost, detailPath+"/api-keys", authzUISession{},
		url.Values{"name": {"Escalate"}}, false,
		map[string]string{"Authorization": "Bearer " + token})
	if bearerPost.Code != http.StatusUnauthorized {
		t.Fatalf("team bearer POST create = %d, want 401", bearerPost.Code)
	}

	var keyID string
	if err := f.st.QueryRow(context.Background(), "SELECT id FROM api_keys WHERE token_prefix = ?", prefix).Scan(&keyID); err != nil {
		t.Fatal(err)
	}
	revokePath := detailPath + "/api-keys/" + keyID + "/revoke"
	deniedRevoke := authzUIDo(f.h, http.MethodPost, revokePath, f.plain, url.Values{}, true, nil)
	if deniedRevoke.Code != http.StatusForbidden {
		t.Fatalf("non-manager revoke = %d", deniedRevoke.Code)
	}
	revoked := authzUIDo(f.h, http.MethodPost, revokePath, f.admin, url.Values{}, true, nil)
	if revoked.Code != http.StatusOK || !strings.Contains(revoked.Body.String(), "Revoked") ||
		!strings.Contains(revoked.Body.String(), `<hx-partial hx-target="#team-apikeys"`) {
		t.Fatalf("team revoke = %d body=%s", revoked.Code, revoked.Body.String())
	}
	if f.auditCount(identity.AuditActionAPIKeyRevoked) != 1 {
		t.Fatal("team revoke audit missing")
	}
	apiKeyAuditDetailsCheck(t, f, identity.AuditActionAPIKeyRevoked)

	// 团队路由不能吊销个人密钥（路径绑定 404）。
	personalCreate := authzUIDo(f.h, http.MethodPost, "/profile/api-keys", f.admin,
		authzUIForm("name", "Personal"), true, nil)
	if personalCreate.Code != http.StatusOK {
		t.Fatalf("personal create = %d", personalCreate.Code)
	}
	var personalID string
	tokens = apiKeyPlaintextPattern.FindAllString(personalCreate.Body.String(), -1)
	if len(tokens) != 1 {
		t.Fatal("personal token missing")
	}
	if err := f.st.QueryRow(context.Background(), "SELECT id FROM api_keys WHERE token_prefix = ?", tokens[0][:12]).Scan(&personalID); err != nil {
		t.Fatal(err)
	}
	crossRevoke := authzUIDo(f.h, http.MethodPost, detailPath+"/api-keys/"+personalID+"/revoke", f.admin, url.Values{}, true, nil)
	if crossRevoke.Code != http.StatusNotFound {
		t.Fatalf("cross-scope revoke = %d, want 404", crossRevoke.Code)
	}
}

// authzUIDoWithOneTimeCookie 在指定会话 Cookie 之外附带一次性签名 Cookie（模拟同浏览器跨用户/跨会话）。
func authzUIDoWithOneTimeCookie(h http.Handler, target string, s authzUISession, onceValue string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "https://app.example.com"+target, nil)
	if s.token != "" {
		req.AddCookie(&http.Cookie{Name: identity.SessionCookieName, Value: s.token})
	}
	if s.csrf != "" {
		req.AddCookie(&http.Cookie{Name: identity.CSRFCookieName, Value: s.csrf})
	}
	req.AddCookie(&http.Cookie{Name: identity.OneTimeAPIKeyCookieName, Value: onceValue})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func assertOneTimeCookie(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	for _, line := range rec.Header().Values("Set-Cookie") {
		if strings.HasPrefix(line, identity.OneTimeAPIKeyCookieName+"=") {
			if !strings.Contains(line, "HttpOnly") || !strings.Contains(line, "Secure") ||
				!strings.Contains(line, "SameSite=Lax") || !strings.Contains(line, "Max-Age=60") ||
				!strings.Contains(line, "; Path=/;") || strings.Contains(line, "Domain=") {
				t.Fatalf("one-time cookie attributes wrong: %s", line)
			}
			start := len(identity.OneTimeAPIKeyCookieName) + 1
			end := strings.Index(line, ";")
			value := line[start:end]
			parts := strings.Split(value, ".")
			if len(parts) != 2 || !httpx.IsValidAPIKeyToken(parts[0]) || len(parts[1]) != 64 {
				t.Fatalf("one-time cookie must be token.HMAC-SHA256: %q", value)
			}
			return value
		}
	}
	t.Fatalf("missing one-time cookie in %v", rec.Header().Values("Set-Cookie"))
	return ""
}

func assertClearedOneTimeCookie(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	found := false
	for _, line := range rec.Header().Values("Set-Cookie") {
		if strings.HasPrefix(line, identity.OneTimeAPIKeyCookieName+"=") &&
			strings.Contains(line, "Max-Age=0") &&
			strings.Contains(line, "Expires=Thu, 01 Jan 1970 00:00:01 GMT") {
			found = true
		}
	}
	if !found {
		t.Fatalf("one-time cookie not cleared with Max-Age=0 + 1970 Expires in %v", rec.Header().Values("Set-Cookie"))
	}
}

func keyCount(t *testing.T, f *authzUIFixture) int {
	t.Helper()
	var n int
	if err := f.st.QueryRow(context.Background(), "SELECT COUNT(*) FROM api_keys").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestAPIKeyUIPersonalPRGMixedTableAndPermissions422(t *testing.T) {
	f := newAPIKeyUIFixture(t)

	// permissions 422（htmx + 整页）：锚点目标存在、fieldset 与复选框 aria-invalid/describedby/内联错误齐全。
	badHTMX := authzUIDo(f.h, http.MethodPost, "/profile/api-keys", f.admin,
		authzUIForm("name", "Bad Perms", "permissions", "*"), true, nil)
	if badHTMX.Code != http.StatusUnprocessableEntity ||
		!strings.Contains(badHTMX.Body.String(), `data-field="permissions"`) ||
		!strings.Contains(badHTMX.Body.String(), `href="#personal-api-key-form-permissions"`) {
		t.Fatalf("personal permissions htmx 422 = %d body=%s", badHTMX.Code, badHTMX.Body.String())
	}
	badFull := authzUIDo(f.h, http.MethodPost, "/profile/api-keys", f.admin,
		authzUIForm("name", "Bad Perms", "permissions", "unknown:action"), false, nil)
	for _, want := range []string{
		`id="personal-api-key-form-permissions"`,
		`id="personal-api-key-form-permissions-error"`,
		`href="#personal-api-key-form-permissions"`,
		`aria-invalid="true"`,
		`aria-describedby="personal-api-key-form-permissions-help personal-api-key-form-permissions-error"`,
		`data-field="permissions"`,
	} {
		if !strings.Contains(badFull.Body.String(), want) {
			t.Errorf("personal full 422 missing %q", want)
		}
	}
	if badFull.Code != http.StatusUnprocessableEntity {
		t.Fatalf("personal full 422 = %d", badFull.Code)
	}
	if strings.Count(badFull.Body.String(), `aria-invalid="true"`) < 2 {
		t.Fatal("permissions fieldset and checkboxes must both carry aria-invalid")
	}

	// 非 htmx 创建成功 → 303 PRG + 一次性 Cookie，POST 响应不得含明文；刷新 GET 不重复创建。
	post := authzUIDo(f.h, http.MethodPost, "/profile/api-keys", f.admin,
		authzUIForm("name", "PRG Personal Key", "permissions", "container:list"), false, nil)
	if post.Code != http.StatusSeeOther || post.Header().Get("Location") != "/profile#api-keys" ||
		post.Header().Get("Cache-Control") != "no-store" ||
		len(apiKeyPlaintextPattern.FindAllString(post.Body.String(), -1)) != 0 {
		t.Fatalf("personal PRG = %d loc=%q body tokens=%d", post.Code, post.Header().Get("Location"),
			len(apiKeyPlaintextPattern.FindAllString(post.Body.String(), -1)))
	}
	onceValue := assertOneTimeCookie(t, post)
	onceToken := strings.SplitN(onceValue, ".", 2)[0]
	if keyCount(t, f) != 1 || f.auditCount(identity.AuditActionAPIKeyCreated) != 1 {
		t.Fatal("PRG created duplicate keys or audit rows")
	}
	apiKeyAuditDetailsCheck(t, f, identity.AuditActionAPIKeyCreated)

	follow := authzUIDoWithOneTimeCookie(f.h, "/profile", f.admin, onceValue)
	if follow.Code != http.StatusOK || follow.Header().Get("Cache-Control") != "no-store" ||
		len(apiKeyPlaintextPattern.FindAllString(follow.Body.String(), -1)) != 1 ||
		!strings.Contains(follow.Body.String(), onceToken) ||
		strings.Contains(follow.Body.String(), onceValue) {
		t.Fatal("PRG follow-up GET must display the token exactly once")
	}
	assertClearedOneTimeCookie(t, follow)
	again := authzUIDo(f.h, http.MethodGet, "/profile", f.admin, nil, false, nil)
	if again.Code != http.StatusOK || strings.Contains(again.Body.String(), onceToken) ||
		!strings.Contains(again.Body.String(), "PRG Personal Key") ||
		!strings.Contains(again.Body.String(), onceToken[:12]+"…") ||
		keyCount(t, f) != 1 || f.auditCount(identity.AuditActionAPIKeyCreated) != 1 {
		t.Fatal("reload after PRG leaked token or recreated key")
	}

	// 混合状态（活跃 + 已吊销）列表：表头与每行 td 数一致，吊销时间用 <time datetime> 输出。
	second := authzUIDo(f.h, http.MethodPost, "/profile/api-keys", f.admin,
		authzUIForm("name", "Second Active", "permissions", "container:list"), true, nil)
	secondTokens := apiKeyPlaintextPattern.FindAllString(second.Body.String(), -1)
	if len(secondTokens) != 1 {
		t.Fatal("second active key missing")
	}
	var firstID string
	if err := f.st.QueryRow(context.Background(), "SELECT id FROM api_keys WHERE token_prefix = ?", onceToken[:12]).Scan(&firstID); err != nil {
		t.Fatal(err)
	}
	revoke := authzUIDo(f.h, http.MethodPost, "/profile/api-keys/"+firstID+"/revoke", f.admin, url.Values{}, true, nil)
	if revoke.Code != http.StatusOK {
		t.Fatalf("revoke = %d", revoke.Code)
	}
	mixed := authzUIDo(f.h, http.MethodGet, "/profile", f.admin, nil, false, nil).Body.String()
	tableStart := strings.Index(mixed, `id="personal-api-key-list"`)
	table := mixed[tableStart:]
	thead := table[strings.Index(table, "<thead>"):strings.Index(table, "</thead>")]
	tbody := table[strings.Index(table, "<tbody>"):strings.Index(table, "</tbody>")]
	wantCols := strings.Count(thead, "<th ")
	for _, row := range strings.Split(tbody, "<tr ")[1:] {
		if got := strings.Count(row, "<td"); got != wantCols {
			t.Fatalf("mixed row td count = %d, want %d", got, wantCols)
		}
	}
	if !strings.Contains(tbody, `<time datetime="`) || !strings.Contains(tbody, "Revoked") ||
		!strings.Contains(tbody, "Active") || !strings.Contains(tbody, "Second Active") {
		t.Fatal("mixed-state table or revoked <time> missing")
	}
}

func TestAPIKeyUITeamPRGPermissions422AndAdminNonMemberHidden(t *testing.T) {
	f := newAPIKeyUIFixture(t)
	detailPath := page.TeamsAction(f.teamID)

	// 团队 empty permissions 422：htmx 与整页均关联 permissions 字段。
	htmx422 := authzUIDo(f.h, http.MethodPost, detailPath+"/api-keys", f.admin,
		authzUIForm("name", "No Perms", "team_id", f.teamID), true, nil)
	if htmx422.Code != http.StatusUnprocessableEntity ||
		!strings.Contains(htmx422.Body.String(), `data-field="permissions"`) ||
		!strings.Contains(htmx422.Body.String(), `href="#team-api-key-form-permissions"`) {
		t.Fatalf("team permissions htmx 422 = %d", htmx422.Code)
	}
	full422 := authzUIDo(f.h, http.MethodPost, detailPath+"/api-keys", f.admin,
		authzUIForm("name", "No Perms", "team_id", f.teamID), false, nil)
	if full422.Code != http.StatusUnprocessableEntity {
		t.Fatalf("team permissions full 422 = %d", full422.Code)
	}
	for _, want := range []string{
		`id="team-api-key-form-permissions"`,
		`id="team-api-key-form-permissions-error"`,
		`aria-invalid="true"`,
		`aria-describedby="team-api-key-form-permissions-help team-api-key-form-permissions-error"`,
	} {
		if !strings.Contains(full422.Body.String(), want) {
			t.Errorf("team full 422 missing %q", want)
		}
	}

	// 非 htmx 团队创建 → 303 PRG + 一次性 Cookie，跟随 GET 仅展示一次，刷新不重复创建。
	post := authzUIDo(f.h, http.MethodPost, detailPath+"/api-keys", f.admin,
		authzUIForm("name", "PRG Team Key", "team_id", f.teamID, "permissions", "container:list"), false, nil)
	if post.Code != http.StatusSeeOther || post.Header().Get("Location") != web.TeamAPIKeyRedirectPath(f.teamID) ||
		len(apiKeyPlaintextPattern.FindAllString(post.Body.String(), -1)) != 0 {
		t.Fatalf("team PRG = %d loc=%q", post.Code, post.Header().Get("Location"))
	}
	onceValue := assertOneTimeCookie(t, post)
	onceToken := strings.SplitN(onceValue, ".", 2)[0]
	if keyCount(t, f) != 1 || f.auditCount(identity.AuditActionAPIKeyCreated) != 1 {
		t.Fatal("team PRG duplicate creation")
	}
	follow := authzUIDoWithOneTimeCookie(f.h, detailPath, f.admin, onceValue)
	if follow.Code != http.StatusOK || len(apiKeyPlaintextPattern.FindAllString(follow.Body.String(), -1)) != 1 ||
		!strings.Contains(follow.Body.String(), onceToken) || strings.Contains(follow.Body.String(), onceValue) {
		t.Fatal("team PRG follow-up GET must display token exactly once")
	}
	assertClearedOneTimeCookie(t, follow)
	again := authzUIDo(f.h, http.MethodGet, detailPath, f.admin, nil, false, nil)
	if strings.Contains(again.Body.String(), onceToken) || !strings.Contains(again.Body.String(), "PRG Team Key") ||
		keyCount(t, f) != 1 {
		t.Fatal("team reload leaked token or recreated key")
	}

	// 平台管理员非团队成员：访问面允许但服务层 403，团队密钥区整块隐藏（不展示空表单/空列表）。
	otherTeam := authzUUID(207)
	f.seed.team(otherTeam)
	otherDetailPath := page.TeamsAction(otherTeam)
	detail := authzUIDo(f.h, http.MethodGet, otherDetailPath, f.admin, nil, false, nil)
	if detail.Code == http.StatusOK && strings.Contains(detail.Body.String(), `id="team-apikeys"`) {
		t.Fatal("platform admin non-member must not see empty team key section")
	}
	denied := authzUIDo(f.h, http.MethodPost, otherDetailPath+"/api-keys", f.admin,
		authzUIForm("name", "Denied", "team_id", otherTeam, "permissions", "container:list"), true, nil)
	if denied.Code != http.StatusForbidden {
		t.Fatalf("platform admin non-member direct create = %d, want 403", denied.Code)
	}
}

func TestAPIKeyUIPRGOneTimeCookieSessionBindingAndClearing(t *testing.T) {
	f := newAPIKeyUIFixture(t)
	// 用户 A 非 htmx 创建个人密钥（303 PRG 设置会话绑定的一次性 Cookie，保留不跟随 GET）。
	post := authzUIDo(f.h, http.MethodPost, "/profile/api-keys", f.admin,
		authzUIForm("name", "Bound Key", "permissions", "container:list"), false, nil)
	if post.Code != http.StatusSeeOther {
		t.Fatalf("PRG = %d", post.Code)
	}
	onceValue := assertOneTimeCookie(t, post)
	token := strings.SplitN(onceValue, ".", 2)[0]

	// 同浏览器用户 B 带 A 的 Cookie 访问 /profile 与团队详情：不得展示 token，Cookie 一律清除。
	for _, path := range []string{"/profile", page.TeamsAction(f.teamID)} {
		rec := authzUIDoWithOneTimeCookie(f.h, path, f.plain, onceValue)
		if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), token) ||
			strings.Contains(rec.Body.String(), "data-token-value") {
			t.Fatalf("cross-user once cookie leaked token on %s", path)
		}
		assertClearedOneTimeCookie(t, rec)
	}

	// 同用户另一会话：绑定不匹配，不得展示且清除。
	secondAdmin := authzLoginUI(t, f.identity, "admin@example.com")
	rec := authzUIDoWithOneTimeCookie(f.h, "/profile", secondAdmin, onceValue)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), token) {
		t.Fatal("cross-session once cookie leaked token")
	}
	assertClearedOneTimeCookie(t, rec)

	// 篡改签名（保证翻转末位十六进制字符，避免末位本为 0 时篡改值仍是合法 Cookie）
	// 与非法格式 Cookie：一律不展示且清除。
	tampered := onceValue[:len(onceValue)-1] + "0"
	if tampered == onceValue {
		tampered = onceValue[:len(onceValue)-1] + "1"
	}
	for _, bad := range []string{
		tampered,
		token, // 无 HMAC 签名
		"garbage",
	} {
		rec := authzUIDoWithOneTimeCookie(f.h, "/profile", f.admin, bad)
		if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), token) {
			t.Fatalf("invalid once cookie %q leaked token", bad)
		}
		assertClearedOneTimeCookie(t, rec)
	}

	// 原用户原会话持有合法绑定 Cookie：仅 GET 一次展示明文，随后清除；再次 GET 无明文。
	rec = authzUIDoWithOneTimeCookie(f.h, "/profile", f.admin, onceValue)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), token) ||
		strings.Contains(rec.Body.String(), onceValue) {
		t.Fatal("bound once cookie failed to display token once")
	}
	assertClearedOneTimeCookie(t, rec)
	if again := authzUIDo(f.h, http.MethodGet, "/profile", f.admin, nil, false, nil); strings.Contains(again.Body.String(), token) {
		t.Fatal("token persisted on second GET")
	}

	// 登出路径同步清除一次性 Cookie。
	post = authzUIDo(f.h, http.MethodPost, "/profile/api-keys", f.admin,
		authzUIForm("name", "Logout Key", "permissions", "container:list"), false, nil)
	logoutOnce := assertOneTimeCookie(t, post)
	logoutReq := httptest.NewRequest(http.MethodPost, "https://app.example.com/logout", strings.NewReader(url.Values{"_csrf": {f.admin.csrf}}.Encode()))
	logoutReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	logoutReq.AddCookie(&http.Cookie{Name: identity.SessionCookieName, Value: f.admin.token})
	logoutReq.AddCookie(&http.Cookie{Name: identity.CSRFCookieName, Value: f.admin.csrf})
	logoutReq.AddCookie(&http.Cookie{Name: identity.OneTimeAPIKeyCookieName, Value: logoutOnce})
	logoutRec := httptest.NewRecorder()
	f.h.ServeHTTP(logoutRec, logoutReq)
	assertClearedOneTimeCookie(t, logoutRec)

	// 登录与会话轮换路径同样清除残留一次性 Cookie。
	loginReq := httptest.NewRequest(http.MethodPost, "https://app.example.com/api/v1/auth/login", nil)
	loginReq.AddCookie(&http.Cookie{Name: identity.OneTimeAPIKeyCookieName, Value: logoutOnce})
	loginRec := httptest.NewRecorder()
	if _, appErr := f.identity.ApplyLoginResult(loginRec, loginReq,
		identity.LoginResult{Session: &identity.Session{Token: "cnxs_" + strings.Repeat("l", 43)}}); appErr != nil {
		t.Fatal(appErr)
	}
	assertClearedOneTimeCookie(t, loginRec)

	rotateReq := httptest.NewRequest(http.MethodPost, "https://app.example.com/totp/enable", nil)
	rotateReq.AddCookie(&http.Cookie{Name: identity.OneTimeAPIKeyCookieName, Value: logoutOnce})
	rotateRec := httptest.NewRecorder()
	f.identity.ApplySessionRotation(rotateRec, rotateReq,
		identity.Session{Token: "cnxs_" + strings.Repeat("r", 43)})
	assertClearedOneTimeCookie(t, rotateRec)
}

func TestAPIKeyUIUnauthenticatedAndNonHTMXFallback(t *testing.T) {
	f := newAPIKeyUIFixture(t)
	// 非 htmx GET 未认证 → 303 登录。
	rec := authzUIDo(f.h, http.MethodGet, "/profile", authzUISession{}, nil, false, nil)
	if rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "/login?return_to=") {
		t.Fatalf("unauth GET /profile = %d loc=%q", rec.Code, rec.Header().Get("Location"))
	}
	// htmx 未认证 → 401 + HX-Redirect。
	rec = authzUIDo(f.h, http.MethodPost, "/profile/api-keys", authzUISession{},
		url.Values{"name": {"x"}}, true, nil)
	if rec.Code != http.StatusUnauthorized || rec.Header().Get("HX-Redirect") == "" || rec.Header().Get("HX-Trigger") != "" {
		t.Fatalf("unauth htmx = %d redirect=%q", rec.Code, rec.Header().Get("HX-Redirect"))
	}
	// API Key Bearer 访问管理页：非 htmx GET 遵循页面中间件 303 登录跳转；
	// htmx GET 与管理写路由（无论 htmx）均为 401，防提权。
	created := authzUIDo(f.h, http.MethodPost, "/profile/api-keys", f.admin,
		authzUIForm("name", "Bearer Probe"), true, nil)
	tokens := apiKeyPlaintextPattern.FindAllString(created.Body.String(), -1)
	if len(tokens) != 1 {
		t.Fatal("bearer probe token missing")
	}
	bearer := "Bearer " + tokens[0]
	for _, tc := range []struct {
		method, path string
		htmx         bool
		want         int
	}{
		{http.MethodGet, "/profile", false, http.StatusSeeOther},
		{http.MethodGet, "/profile", true, http.StatusUnauthorized},
		{http.MethodPost, "/profile/api-keys", false, http.StatusUnauthorized},
		{http.MethodPost, "/profile/api-keys", true, http.StatusUnauthorized},
		{http.MethodPost, page.TeamsAction(f.teamID) + "/api-keys", true, http.StatusUnauthorized},
	} {
		rec := authzUIDo(f.h, tc.method, tc.path, authzUISession{},
			url.Values{"name": {"Escalate"}}, tc.htmx, map[string]string{"Authorization": bearer})
		if rec.Code != tc.want {
			t.Errorf("Bearer %s %s htmx=%v = %d, want %d", tc.method, tc.path, tc.htmx, rec.Code, tc.want)
		}
	}
}

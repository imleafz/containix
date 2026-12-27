package server_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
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
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/server"
	"github.com/imleafz/containix/internal/settings"
	"github.com/imleafz/containix/internal/testutil/testdb"
	"github.com/imleafz/containix/internal/ui/page"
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
	seed.assign(adminReg.User.ID, roleTeamOwner)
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
	// 非 htmx 成功创建 → 200 整页一次性明文，刷新后消失。
	full := authzUIDo(f.h, http.MethodPost, "/profile/api-keys", f.admin,
		authzUIForm("name", "NonHTMX Key"), false, nil)
	if full.Code != http.StatusOK || full.Header().Get("Cache-Control") != "no-store" ||
		len(apiKeyPlaintextPattern.FindAllString(full.Body.String(), -1)) != 1 ||
		full.Header().Get("Location") != "" {
		t.Fatalf("non-htmx create = %d body tokens=%d", full.Code, len(apiKeyPlaintextPattern.FindAllString(full.Body.String(), -1)))
	}
	if got := authzUIDo(f.h, http.MethodGet, "/profile", f.admin, nil, false, nil); strings.Contains(got.Body.String(), "NonHTMX Key") && len(apiKeyPlaintextPattern.FindAllString(got.Body.String(), -1)) != 0 {
		t.Fatal("token persisted on reload")
	}
}

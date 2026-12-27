package identity_test

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/imleafz/containix/internal/audit"
	"github.com/imleafz/containix/internal/authz"
	"github.com/imleafz/containix/internal/authzengine"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/store"
)

func apiKeyTestUUID(n int) string {
	return "019bf3d0-7c8a-7b2e-9a41-" + leftPad12(n)
}

func leftPad12(n int) string {
	const digits = "0123456789abcdef"
	var buf [12]byte
	for i := 11; i >= 0; i-- {
		buf[i] = digits[n&0xf]
		n >>= 4
	}
	return string(buf[:])
}

type apiKeySeed struct {
	t   *testing.T
	env *testEnv
}

func (s apiKeySeed) user(email, password string) identity.RegisterResult {
	if s.env.queryInt("SELECT COUNT(*) FROM users") > 0 {
		s.env.writeSettings(`{"security":{"registration_enabled":true}}`)
	}
	return s.env.mustRegister(email, password, "User "+email)
}

func (s apiKeySeed) team(teamID string, deleted bool) {
	s.t.Helper()
	now := s.env.nowMillis()
	var deletedAt any
	if deleted {
		deletedAt = now
	}
	s.env.exec(`INSERT INTO teams (id, name, description, created_at, updated_at, deleted_at)
		VALUES (?, ?, '', ?, ?, ?)`, teamID, "team-"+teamID, now, now, deletedAt)
}

func (s apiKeySeed) builtinTeamRole(roleID, teamID string, key authz.TemplateKey) {
	s.t.Helper()
	perms, err := authz.ExpandTemplate(key)
	if err != nil {
		s.t.Fatal(err)
	}
	s.role(roleID, teamID, string(key), true, perms)
}

func (s apiKeySeed) customTeamRole(roleID, teamID string, perms []string) {
	s.t.Helper()
	s.role(roleID, teamID, "custom", false, perms)
}

func (s apiKeySeed) role(roleID, teamID, templateKey string, builtin bool, perms []string) {
	s.t.Helper()
	now := s.env.nowMillis()
	var teamArg any
	if teamID != "" {
		teamArg = teamID
	}
	flag := 0
	if builtin {
		flag = 1
	}
	s.env.exec(`INSERT INTO roles (id, team_id, template_key, name, description, is_builtin, created_at, updated_at)
		VALUES (?, ?, ?, ?, '', ?, ?, ?)`, roleID, teamArg, templateKey, templateKey, flag, now, now)
	for _, perm := range perms {
		s.env.exec(`INSERT INTO role_permissions (role_id, permission) VALUES (?, ?)`, roleID, perm)
	}
}

func (s apiKeySeed) assign(userID, roleID string) {
	s.t.Helper()
	s.env.exec(`INSERT INTO user_roles (user_id, role_id, assigned_by, created_at) VALUES (?, ?, NULL, ?)`,
		userID, roleID, s.env.nowMillis())
}

func (s apiKeySeed) member(teamID, userID, role string) {
	s.t.Helper()
	now := s.env.nowMillis()
	s.env.exec(`INSERT INTO team_members (team_id, user_id, role, source, identity_provider_id, created_at, updated_at)
		VALUES (?, ?, ?, 'manual', NULL, ?, ?)`, teamID, userID, role, now, now)
}

func requireFieldError(t *testing.T, appErr *core.Error, field string, code core.FieldErrorCode) {
	t.Helper()
	if appErr == nil || appErr.Code != core.CodeValidationError {
		t.Fatalf("error = %+v, want VALIDATION_ERROR", appErr)
	}
	for _, fe := range appErr.Fields {
		if fe.Field == field && fe.Code == code {
			return
		}
	}
	t.Fatalf("fields = %+v, want %s/%s", appErr.Fields, field, code)
}

func TestAPIKeyTokenFormatHashPrefixAndSecrecy(t *testing.T) {
	eachDialect(t, func(t *testing.T, env *testEnv) {
		seed := apiKeySeed{t: t, env: env}
		admin := seed.user("admin@example.com", testPassword)
		created, appErr := env.svc.CreateAPIKey(env.ctx, admin.User.ID, identity.CreateAPIKeyInput{
			Name: "  CI key  ", Permissions: []string{"container:list", "container:read"},
		})
		if appErr != nil {
			t.Fatalf("CreateAPIKey: %v", appErr)
		}
		if len(created.Token) != 47 || !strings.HasPrefix(created.Token, "cnx_") {
			t.Fatalf("token format len=%d token=%q", len(created.Token), created.Token)
		}
		raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(created.Token, "cnx_"))
		if err != nil || len(raw) != 32 {
			t.Fatalf("token payload decode = len=%d err=%v", len(raw), err)
		}
		if strings.ContainsAny(strings.TrimPrefix(created.Token, "cnx_"), "+/=") {
			t.Fatalf("token not raw url base64url: %q", created.Token)
		}
		if created.TokenPrefix != created.Token[:12] || len(created.TokenPrefix) != 12 {
			t.Fatalf("token_prefix=%q token=%q", created.TokenPrefix, created.Token)
		}
		if created.Name != "CI key" || created.Scope != authz.APIKeyScopePersonal || created.TeamID != nil {
			t.Fatalf("created metadata = %+v", created)
		}
		if strings.Join(created.Permissions, ",") != "container:list,container:read" {
			t.Fatalf("permissions = %v", created.Permissions)
		}
		if created.Token == created.TokenPrefix || len(created.Token) == 12 {
			t.Fatal("token prefix must not equal or contain full token")
		}
		// DB 只存前缀与 SHA-256 小写 hex 哈希，不存明文。
		var prefix, hash, perms string
		if err := env.st.QueryRow(env.ctx,
			"SELECT token_prefix, token_hash, permissions FROM api_keys WHERE id = ?", created.ID).
			Scan(&prefix, &hash, &perms); err != nil {
			t.Fatal(err)
		}
		if prefix != created.Token[:12] {
			t.Fatalf("stored prefix=%q want %q", prefix, created.Token[:12])
		}
		if hash != identity.HashToken(created.Token) || len(hash) != 64 || strings.ToLower(hash) != hash {
			t.Fatalf("stored hash=%q", hash)
		}
		if perms != `["container:list","container:read"]` {
			t.Fatalf("stored permissions=%q", perms)
		}
		if strings.Contains(hash, created.Token) || strings.Contains(prefix, created.Token) {
			t.Fatal("stored columns leaked plaintext token")
		}
		// 列表/详情/创建后再次读取均不再返回明文或 hash。
		listed, appErr := env.svc.ListAPIKeys(env.ctx, admin.User.ID, identity.ListAPIKeysInput{})
		if appErr != nil || len(listed.Items) != 1 {
			t.Fatalf("ListAPIKeys = %+v err=%v", listed, appErr)
		}
		rawList, _ := json.Marshal(listed)
		if strings.Contains(string(rawList), created.Token) || strings.Contains(string(rawList), hash) || strings.Contains(string(rawList), `"token"`) {
			t.Fatalf("list response leaked secret: %s", rawList)
		}
		single, appErr := env.svc.APIKeyByID(env.ctx, created.ID)
		if appErr != nil {
			t.Fatalf("APIKeyByID: %v", appErr)
		}
		rawSingle, _ := json.Marshal(single)
		if strings.Contains(string(rawSingle), created.Token) || strings.Contains(string(rawSingle), hash) || strings.Contains(string(rawSingle), "token_hash") {
			t.Fatalf("detail leaked secret: %s", rawSingle)
		}
		// 创建审计同事务落库，含 token_prefix 而非明文/hash。
		if err := verifyAPIKeyAuditRow(t, env, identity.AuditActionAPIKeyCreated, created.ID, admin.User.ID, "",
			map[string]any{
				"scope":        "personal",
				"token_prefix": created.Token[:12],
				"team_id":      nil,
			}, created.Token, hash); err != nil {
			t.Fatalf("create audit: %v", err)
		}
	})
}

func TestAPIKeyCreateValidationAndRandomFailure(t *testing.T) {
	eachDialect(t, func(t *testing.T, env *testEnv) {
		seed := apiKeySeed{t: t, env: env}
		admin := seed.user("admin@example.com", testPassword)
		teamID := apiKeyTestUUID(30)
		seed.team(teamID, false)
		seed.builtinTeamRole(apiKeyTestUUID(40), teamID, authz.TemplateTeamOwner)
		seed.assign(admin.User.ID, apiKeyTestUUID(40))
		seed.member(teamID, admin.User.ID, "owner")

		cases := []struct {
			name  string
			in    identity.CreateAPIKeyInput
			field string
			code  core.FieldErrorCode
		}{
			{"empty name", identity.CreateAPIKeyInput{Name: "   "}, "name", core.FieldRequired},
			{"long name", identity.CreateAPIKeyInput{Name: strings.Repeat("a", 101)}, "name", core.FieldTooLong},
			{"control name", identity.CreateAPIKeyInput{Name: "bad\x00name"}, "name", core.FieldInvalidFormat},
			{"bad scope", identity.CreateAPIKeyInput{Name: "k", Scope: "global"}, "scope", core.FieldUnsupportedValue},
			{"personal with team", identity.CreateAPIKeyInput{Name: "k", Scope: "personal", TeamID: &teamID}, "team_id", core.FieldNotAllowed},
			{"team missing team", identity.CreateAPIKeyInput{Name: "k", Scope: "team", Permissions: []string{"container:read"}}, "team_id", core.FieldRequired},
			{"team bad team id", identity.CreateAPIKeyInput{Name: "k", Scope: "team", TeamID: strPtr("team-1"), Permissions: []string{"container:read"}}, "team_id", core.FieldInvalidFormat},
			{"personal wildcard", identity.CreateAPIKeyInput{Name: "k", Permissions: []string{"*"}}, "permissions", core.FieldNotAllowed},
			{"personal unknown", identity.CreateAPIKeyInput{Name: "k", Permissions: []string{"nope:action"}}, "permissions", core.FieldUnsupportedValue},
			{"personal duplicate", identity.CreateAPIKeyInput{Name: "k", Permissions: []string{"container:read", "container:read"}}, "permissions", core.FieldDuplicate},
			{"team empty permissions", identity.CreateAPIKeyInput{Name: "k", Scope: "team", TeamID: &teamID}, "permissions", core.FieldRequired},
			{"team platform-only", identity.CreateAPIKeyInput{Name: "k", Scope: "team", TeamID: &teamID, Permissions: []string{"settings:read"}}, "permissions", core.FieldNotAllowed},
			{"team wildcard", identity.CreateAPIKeyInput{Name: "k", Scope: "team", TeamID: &teamID, Permissions: []string{"*"}}, "permissions", core.FieldNotAllowed},
			{"team config share", identity.CreateAPIKeyInput{Name: "k", Scope: "team", TeamID: &teamID, Permissions: []string{"config:share"}}, "permissions", core.FieldNotAllowed},
			{"team secret share", identity.CreateAPIKeyInput{Name: "k", Scope: "team", TeamID: &teamID, Permissions: []string{"secret:share"}}, "permissions", core.FieldNotAllowed},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, appErr := env.svc.CreateAPIKey(env.ctx, admin.User.ID, tc.in)
				requireFieldError(t, appErr, tc.field, tc.code)
			})
		}

		// 过期时间：默认 90 天；过去/超 365 天 422；边界内接受。
		now := env.nowMillis()
		createdDefault, appErr := env.svc.CreateAPIKey(env.ctx, admin.User.ID, identity.CreateAPIKeyInput{Name: "default expiry"})
		if appErr != nil {
			t.Fatalf("default expiry create: %v", appErr)
		}
		wantMin := now + identity.APIKeyDefaultTTL.Milliseconds() - 2000
		wantMax := env.nowMillis() + identity.APIKeyDefaultTTL.Milliseconds() + 2000
		if got := int64(createdDefault.ExpiresAt); got < wantMin || got > wantMax {
			t.Fatalf("default expires_at = %d, want within [%d,%d]", got, wantMin, wantMax)
		}
		explicit := core.Millis(env.nowMillis() + (10 * 24 * time.Hour).Milliseconds())
		createdExplicit, appErr := env.svc.CreateAPIKey(env.ctx, admin.User.ID, identity.CreateAPIKeyInput{
			Name: "explicit expiry", ExpiresAt: &explicit,
		})
		if appErr != nil || createdExplicit.ExpiresAt != explicit {
			t.Fatalf("explicit expiry = (%+v,%v)", createdExplicit, appErr)
		}
		past := core.Millis(env.nowMillis() - 1000)
		_, appErr = env.svc.CreateAPIKey(env.ctx, admin.User.ID, identity.CreateAPIKeyInput{Name: "past", ExpiresAt: &past})
		requireFieldError(t, appErr, "expires_at", core.FieldOutOfRange)
		tooFar := core.Millis(env.nowMillis() + identity.APIKeyMaxTTL.Milliseconds() + 60_000)
		_, appErr = env.svc.CreateAPIKey(env.ctx, admin.User.ID, identity.CreateAPIKeyInput{Name: "far", ExpiresAt: &tooFar})
		requireFieldError(t, appErr, "expires_at", core.FieldOutOfRange)

		// 随机源失败 fail-closed（不插入行、不写创建审计）。
		failEnv := newTestEnv(t, env.st, identity.WithRandomBytes(func(int) ([]byte, error) {
			return nil, errors.New("csprng unavailable")
		}))
		before := env.queryInt("SELECT COUNT(*) FROM api_keys")
		auditCount := env.queryInt("SELECT COUNT(*) FROM audit_logs WHERE action = ?", identity.AuditActionAPIKeyCreated)
		_, appErr = failEnv.svc.CreateAPIKey(env.ctx, admin.User.ID, identity.CreateAPIKeyInput{Name: "random fail"})
		if appErr == nil || appErr.Code != core.CodeInternalError {
			t.Fatalf("random failure = %+v, want INTERNAL_ERROR", appErr)
		}
		if got := env.queryInt("SELECT COUNT(*) FROM api_keys"); got != before {
			t.Fatalf("random failure inserted row: before=%d after=%d", before, got)
		}
		if got := env.queryInt("SELECT COUNT(*) FROM audit_logs WHERE action = ?", identity.AuditActionAPIKeyCreated); got != auditCount {
			t.Fatalf("random failure wrote create audit: before=%d after=%d", auditCount, got)
		}
	})
}

func strPtr(s string) *string { return &s }

func TestAPIKeyTeamPermissionsIssuerCeilingAndMembershipManage(t *testing.T) {
	eachDialect(t, func(t *testing.T, env *testEnv) {
		seed := apiKeySeed{t: t, env: env}
		owner := seed.user("owner@example.com", testPassword)
		viewer := seed.user("viewer@example.com", testPassword)
		custom := seed.user("custom@example.com", testPassword)
		teamID := apiKeyTestUUID(31)
		seed.team(teamID, false)
		ownerRole := apiKeyTestUUID(41)
		viewerRole := apiKeyTestUUID(42)
		customRole := apiKeyTestUUID(43)
		seed.builtinTeamRole(ownerRole, teamID, authz.TemplateTeamOwner)
		seed.builtinTeamRole(viewerRole, teamID, authz.TemplateTeamViewer)
		seed.customTeamRole(customRole, teamID, []string{"membership:manage", "container:list"})
		seed.assign(owner.User.ID, ownerRole)
		seed.assign(viewer.User.ID, viewerRole)
		seed.assign(custom.User.ID, customRole)
		seed.member(teamID, owner.User.ID, "owner")
		seed.member(teamID, viewer.User.ID, "member")
		seed.member(teamID, custom.User.ID, "member")

		// 团队 owner 具备 membership:manage，可创建团队密钥并规范化排序。
		created, appErr := env.svc.CreateAPIKey(env.ctx, owner.User.ID, identity.CreateAPIKeyInput{
			Name: "team key", Scope: "team", TeamID: &teamID,
			Permissions: []string{"team:read", "container:read"},
		})
		if appErr != nil {
			t.Fatalf("owner team key: %v", appErr)
		}
		if created.Scope != authz.APIKeyScopeTeam || created.TeamID == nil || *created.TeamID != teamID {
			t.Fatalf("created team key = %+v", created)
		}
		if strings.Join(created.Permissions, ",") != "container:read,team:read" {
			t.Fatalf("normalized team perms = %v", created.Permissions)
		}
		// 团队 viewer 无 membership:manage -> 403（即使权限本身合法）。
		_, appErr = env.svc.CreateAPIKey(env.ctx, viewer.User.ID, identity.CreateAPIKeyInput{
			Name: "viewer key", Scope: "team", TeamID: &teamID, Permissions: []string{"container:read"},
		})
		requireCode(t, appErr, core.CodeForbidden)
		// 自定义角色有 membership:manage 但只有 container:list，请求 container:read 超出签发人上限 -> 422。
		_, appErr = env.svc.CreateAPIKey(env.ctx, custom.User.ID, identity.CreateAPIKeyInput{
			Name: "escalate", Scope: "team", TeamID: &teamID, Permissions: []string{"container:read"},
		})
		requireFieldError(t, appErr, "permissions", core.FieldNotAllowed)
		if _, appErr = env.svc.CreateAPIKey(env.ctx, custom.User.ID, identity.CreateAPIKeyInput{
			Name: "within", Scope: "team", TeamID: &teamID, Permissions: []string{"container:list"},
		}); appErr != nil {
			t.Fatalf("custom within ceiling: %v", appErr)
		}
		// 不存在的团队 / 软删除团队 -> 404。
		missing := apiKeyTestUUID(32)
		_, appErr = env.svc.CreateAPIKey(env.ctx, owner.User.ID, identity.CreateAPIKeyInput{
			Name: "missing team", Scope: "team", TeamID: &missing, Permissions: []string{"container:read"},
		})
		requireCode(t, appErr, core.CodeNotFound)
		deletedTeam := apiKeyTestUUID(33)
		seed.team(deletedTeam, true)
		seed.member(deletedTeam, owner.User.ID, "owner")
		_, appErr = env.svc.CreateAPIKey(env.ctx, owner.User.ID, identity.CreateAPIKeyInput{
			Name: "deleted team", Scope: "team", TeamID: &deletedTeam, Permissions: []string{"container:read"},
		})
		requireCode(t, appErr, core.CodeNotFound)
	})
}

func TestAPIKeyAuthenticatorValidAndInvalidCases(t *testing.T) {
	eachDialect(t, func(t *testing.T, env *testEnv) {
		seed := apiKeySeed{t: t, env: env}
		owner := seed.user("owner@example.com", testPassword)
		teamID := apiKeyTestUUID(34)
		seed.team(teamID, false)
		ownerRole := apiKeyTestUUID(44)
		seed.builtinTeamRole(ownerRole, teamID, authz.TemplateTeamOwner)
		seed.assign(owner.User.ID, ownerRole)
		seed.member(teamID, owner.User.ID, "owner")

		personal, appErr := env.svc.CreateAPIKey(env.ctx, owner.User.ID, identity.CreateAPIKeyInput{Name: "personal"})
		if appErr != nil {
			t.Fatal(appErr)
		}
		team, appErr := env.svc.CreateAPIKey(env.ctx, owner.User.ID, identity.CreateAPIKeyInput{
			Name: "team", Scope: "team", TeamID: &teamID, Permissions: []string{"container:read"},
		})
		if appErr != nil {
			t.Fatal(appErr)
		}
		auth := identity.NewAPIKeyAuthenticator(env.svc)
		authenticate := func(req *http.Request) (httpx.Principal, error) {
			return auth.Authenticate(env.ctx, req, httpx.RouteMeta{}, httpx.AuthMethodAPIKey)
		}
		bearerReq := func(token string) *http.Request {
			r := httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/settings", nil)
			r.Header.Set("Authorization", "Bearer "+token)
			return r
		}

		// 成功：Principal 为 key ID（不是 owner 用户 ID），Method=api_key。
		for _, tc := range []struct {
			token string
			keyID string
		}{{personal.Token, personal.ID}, {team.Token, team.ID}} {
			p, err := authenticate(bearerReq(tc.token))
			if err != nil {
				t.Fatalf("authenticate valid key: %v", err)
			}
			if p.Method != httpx.AuthMethodAPIKey || p.ActorType != "api_key" || p.ActorID != tc.keyID || p.PrincipalID != tc.keyID {
				t.Fatalf("principal = %+v, want key id %s", p, tc.keyID)
			}
			if p.ActorID == owner.User.ID || p.PrincipalID == owner.User.ID {
				t.Fatalf("API key principal must be key ID, not owner ID: %+v", p)
			}
		}
		// scheme 大小写不敏感、单空格；token 区分大小写（改动大小写后哈希不匹配）。
		req := bearerReq(personal.Token)
		req.Header.Set("Authorization", "bEaReR "+personal.Token)
		if _, err := authenticate(req); err != nil {
			t.Fatalf("case-insensitive bearer scheme: %v", err)
		}
		// 缺失/畸形载体（不进入 DB 校验）：全部未认证。
		badRequests := []*http.Request{
			httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/settings", nil),
			httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/settings?token="+personal.Token, nil),
			httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/settings", nil),
			httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/settings", nil),
			httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/settings", nil),
			httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/settings", nil),
			httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/settings", nil),
			httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/settings", nil),
		}
		badRequests[2].Header.Set("Authorization", "Basic "+personal.Token)
		badRequests[3].Header.Set("Authorization", "Bearer  "+personal.Token)
		badRequests[4].Header.Set("Authorization", "Bearer "+personal.Token+" extra")
		badRequests[5].Header.Set("Authorization", "Bearer cnx_short")
		badRequests[6].Header.Set("Authorization", "Bearer "+strings.Replace(personal.Token, "cnx_", "cnxs_", 1))
		badRequests[7].Header.Set("X-API-Key", personal.Token)
		badRequests[7].AddCookie(&http.Cookie{Name: "__Host-containix_session", Value: "unused"})
		for i, r := range badRequests {
			if _, err := authenticate(r); err == nil {
				t.Fatalf("bad request %d unexpectedly authenticated", i)
			}
		}
		// 重复 Authorization 头拒绝。
		dup := bearerReq(personal.Token)
		dup.Header.Add("Authorization", "Bearer "+personal.Token)
		if _, err := authenticate(dup); err == nil {
			t.Fatal("duplicate Authorization header authenticated")
		}
		// 格式合法但未知 token（hash 不存在）拒绝。
		unknown := "cnx_" + strings.Repeat("A", 43)
		if _, err := authenticate(bearerReq(unknown)); err == nil {
			t.Fatal("unknown token authenticated")
		}
		// 过期 / 吊销 / owner 停用 / owner 软删除 / 团队移除 / 团队软删除均 401（校验失败）。
		now := env.nowMillis()
		env.exec("UPDATE api_keys SET expires_at = ? WHERE id = ?", now-1000, personal.ID)
		if _, err := authenticate(bearerReq(personal.Token)); err == nil {
			t.Fatal("expired key authenticated")
		}
		env.exec("UPDATE api_keys SET expires_at = ? WHERE id = ?", now+3_600_000, personal.ID)
		if _, err := authenticate(bearerReq(personal.Token)); err != nil {
			t.Fatalf("restored unexpired key: %v", err)
		}
		if appErr := env.svc.RevokeAPIKey(env.ctx, owner.User.ID, personal.ID); appErr != nil {
			t.Fatalf("revoke personal: %v", appErr)
		}
		if _, err := authenticate(bearerReq(personal.Token)); err == nil {
			t.Fatal("revoked key authenticated")
		}
		env.exec("UPDATE users SET is_active = 0 WHERE id = ?", owner.User.ID)
		if _, err := authenticate(bearerReq(team.Token)); err == nil {
			t.Fatal("owner disabled key authenticated")
		}
		env.exec("UPDATE users SET is_active = 1, deleted_at = ? WHERE id = ?", now, owner.User.ID)
		if _, err := authenticate(bearerReq(team.Token)); err == nil {
			t.Fatal("owner soft-deleted key authenticated")
		}
		env.exec("UPDATE users SET deleted_at = NULL WHERE id = ?", owner.User.ID)
		if _, err := authenticate(bearerReq(team.Token)); err != nil {
			t.Fatalf("restored owner: %v", err)
		}
		env.exec("DELETE FROM team_members WHERE team_id = ? AND user_id = ?", teamID, owner.User.ID)
		if _, err := authenticate(bearerReq(team.Token)); err == nil {
			t.Fatal("team key authenticated after owner removed from team")
		}
		seed.member(teamID, owner.User.ID, "owner")
		if _, err := authenticate(bearerReq(team.Token)); err != nil {
			t.Fatalf("team key after re-add member: %v", err)
		}
		env.exec("UPDATE teams SET deleted_at = ? WHERE id = ?", env.nowMillis(), teamID)
		if _, err := authenticate(bearerReq(team.Token)); err == nil {
			t.Fatal("team key authenticated after team soft-deleted")
		}
	})
}

func TestAPIKeyLastUsedThrottleAndRevokeHistory(t *testing.T) {
	eachDialect(t, func(t *testing.T, env *testEnv) {
		seed := apiKeySeed{t: t, env: env}
		owner := seed.user("owner@example.com", testPassword)
		other := seed.user("other@example.com", testPassword)
		created, appErr := env.svc.CreateAPIKey(env.ctx, owner.User.ID, identity.CreateAPIKeyInput{Name: "throttle"})
		if appErr != nil {
			t.Fatal(appErr)
		}
		auth := identity.NewAPIKeyAuthenticator(env.svc)
		req := func() *http.Request {
			r := httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/settings", nil)
			r.Header.Set("Authorization", "Bearer "+created.Token)
			return r
		}
		if _, err := auth.Authenticate(env.ctx, req(), httpx.RouteMeta{}, httpx.AuthMethodAPIKey); err != nil {
			t.Fatalf("auth: %v", err)
		}
		firstUsed := env.queryInt("SELECT last_used_at FROM api_keys WHERE id = ?", created.ID)
		if firstUsed == 0 {
			t.Fatal("last_used_at not written on first auth")
		}
		// 30 秒内再次认证不写（最多每 60 秒一次）。
		env.exec("UPDATE api_keys SET last_used_at = ? WHERE id = ?", env.nowMillis()-30_000, created.ID)
		pinned := env.queryInt("SELECT last_used_at FROM api_keys WHERE id = ?", created.ID)
		if _, err := auth.Authenticate(env.ctx, req(), httpx.RouteMeta{}, httpx.AuthMethodAPIKey); err != nil {
			t.Fatalf("auth within throttle: %v", err)
		}
		if got := env.queryInt("SELECT last_used_at FROM api_keys WHERE id = ?", created.ID); got != pinned {
			t.Fatalf("last_used_at updated within 60s: got=%d pinned=%d", got, pinned)
		}
		// 超过 60 秒后再次认证更新。
		env.exec("UPDATE api_keys SET last_used_at = ? WHERE id = ?", env.nowMillis()-61_000, created.ID)
		old := env.queryInt("SELECT last_used_at FROM api_keys WHERE id = ?", created.ID)
		if _, err := auth.Authenticate(env.ctx, req(), httpx.RouteMeta{}, httpx.AuthMethodAPIKey); err != nil {
			t.Fatalf("auth after throttle: %v", err)
		}
		if got := env.queryInt("SELECT last_used_at FROM api_keys WHERE id = ?", created.ID); got <= old {
			t.Fatalf("last_used_at not updated after 60s: old=%d got=%d", old, got)
		}

		// 他人不能吊销/看到个人密钥；重复吊销 409；历史行保留。
		if appErr := env.svc.RevokeAPIKey(env.ctx, other.User.ID, created.ID); appErr == nil || appErr.Code != core.CodeNotFound {
			t.Fatalf("other revoke = %+v, want 404", appErr)
		}
		if listed, appErr := env.svc.ListAPIKeys(env.ctx, other.User.ID, identity.ListAPIKeysInput{}); appErr != nil || len(listed.Items) != 0 {
			t.Fatalf("other list = %+v err=%v", listed, appErr)
		}
		if appErr := env.svc.RevokeAPIKey(env.ctx, owner.User.ID, created.ID); appErr != nil {
			t.Fatalf("revoke: %v", appErr)
		}
		if appErr := env.svc.RevokeAPIKey(env.ctx, owner.User.ID, created.ID); appErr == nil || appErr.Code != core.CodeConflict {
			t.Fatalf("second revoke = %+v, want 409", appErr)
		}
		if n := env.queryInt("SELECT COUNT(*) FROM api_keys WHERE id = ?", created.ID); n != 1 {
			t.Fatalf("history row removed: count=%d", n)
		}
		reason := env.queryString("SELECT revoked_reason FROM api_keys WHERE id = ?", created.ID)
		if reason != identity.APIKeyRevokeReasonUser {
			t.Fatalf("revoked_reason=%q", reason)
		}
		listed, appErr := env.svc.ListAPIKeys(env.ctx, owner.User.ID, identity.ListAPIKeysInput{})
		if appErr != nil || len(listed.Items) != 1 || listed.Items[0].RevokedAt.IsZero() ||
			listed.Items[0].RevokedReason == nil || *listed.Items[0].RevokedReason != identity.APIKeyRevokeReasonUser {
			t.Fatalf("listed revoked key = %+v err=%v", listed, appErr)
		}
		if err := verifyAPIKeyAuditRow(t, env, identity.AuditActionAPIKeyRevoked, created.ID, owner.User.ID, "",
			map[string]any{
				"scope":          "personal",
				"token_prefix":   created.TokenPrefix,
				"revoked_reason": identity.APIKeyRevokeReasonUser,
				"team_id":        nil,
			}, created.Token, identity.HashToken(created.Token)); err != nil {
			t.Fatalf("revoked audit: %v", err)
		}
		if got := env.queryInt("SELECT COUNT(*) FROM audit_logs WHERE action = ? AND resource_id = ?",
			identity.AuditActionAPIKeyRevoked, created.ID); got != 1 {
			t.Fatalf("revoked audit count = %d, want 1", got)
		}
	})
}

func TestAPIKeyTeamDeletionBulkRevocationAndAudit(t *testing.T) {
	eachDialect(t, func(t *testing.T, env *testEnv) {
		seed := apiKeySeed{t: t, env: env}
		owner := seed.user("owner@example.com", testPassword)
		teamID := apiKeyTestUUID(35)
		otherTeam := apiKeyTestUUID(36)
		seed.team(teamID, false)
		seed.team(otherTeam, false)
		roleID := apiKeyTestUUID(45)
		seed.builtinTeamRole(roleID, teamID, authz.TemplateTeamOwner)
		seed.assign(owner.User.ID, roleID)
		seed.member(teamID, owner.User.ID, "owner")
		otherRole := apiKeyTestUUID(46)
		seed.builtinTeamRole(otherRole, otherTeam, authz.TemplateTeamOwner)
		seed.assign(owner.User.ID, otherRole)
		seed.member(otherTeam, owner.User.ID, "owner")

		writer, err := audit.NewWriter(env.st, audit.WriterOptions{ReplicaID: "apikey-team-test"})
		if err != nil {
			t.Fatal(err)
		}
		svc := env.serviceWith(identity.WithAuditWriter(writer))

		teamKey1, appErr := svc.CreateAPIKey(env.ctx, owner.User.ID, identity.CreateAPIKeyInput{
			Name: "team-1", Scope: "team", TeamID: &teamID, Permissions: []string{"container:read"},
		})
		if appErr != nil {
			t.Fatal(appErr)
		}
		teamKey2, appErr := svc.CreateAPIKey(env.ctx, owner.User.ID, identity.CreateAPIKeyInput{
			Name: "team-2", Scope: "team", TeamID: &teamID, Permissions: []string{"container:list"},
		})
		if appErr != nil {
			t.Fatal(appErr)
		}
		otherTeamKey, appErr := svc.CreateAPIKey(env.ctx, owner.User.ID, identity.CreateAPIKeyInput{
			Name: "other-team", Scope: "team", TeamID: &otherTeam, Permissions: []string{"container:read"},
		})
		if appErr != nil {
			t.Fatal(appErr)
		}
		personalKey, appErr := svc.CreateAPIKey(env.ctx, owner.User.ID, identity.CreateAPIKeyInput{Name: "personal"})
		if appErr != nil {
			t.Fatal(appErr)
		}

		// 模拟 #59 团队删除同事务：吊销团队密钥 + 逐条批量吊销审计在同一事务提交。
		now := env.nowMillis()
		tx, err := env.st.Begin(env.ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		revoked, err := svc.RevokeTeamAPIKeysWithAuditTx(env.ctx, tx, owner.User.ID, teamID, now)
		if err != nil {
			_ = tx.Rollback(env.ctx)
			t.Fatal(err)
		}
		if len(revoked) != 2 {
			_ = tx.Rollback(env.ctx)
			t.Fatalf("revoked keys = %d, want 2", len(revoked))
		}
		if _, err := tx.Exec(env.ctx, "UPDATE teams SET deleted_at = ?, updated_at = ? WHERE id = ?", now, now, teamID); err != nil {
			_ = tx.Rollback(env.ctx)
			t.Fatal(err)
		}
		if err := writer.Commit(env.ctx, tx); err != nil {
			t.Fatal(err)
		}
		for _, key := range []identity.APIKeyCreated{teamKey1, teamKey2} {
			if n := env.queryInt("SELECT COUNT(*) FROM api_keys WHERE id = ? AND revoked_reason = 'team_deleted' AND revoked_at IS NOT NULL", key.ID); n != 1 {
				t.Fatalf("team key %s not revoked with team_deleted", key.ID)
			}
		}
		for _, key := range []identity.APIKeyCreated{otherTeamKey, personalKey} {
			if n := env.queryInt("SELECT COUNT(*) FROM api_keys WHERE id = ? AND revoked_at IS NULL", key.ID); n != 1 {
				t.Fatalf("unrelated key %s was revoked", key.ID)
			}
		}

		type batchRow struct {
			actorType, resourceType, teamID, details string
			actorID, resourceID                      *string
		}
		rows, err := env.st.Query(env.ctx,
			`SELECT actor_type, actor_id, resource_type, resource_id, team_id, details
			 FROM audit_logs WHERE action = ? ORDER BY chain_seq`, identity.AuditActionAPIKeyBatchRevoked)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rows.Close() }()
		batch := make([]batchRow, 0, 2)
		for rows.Next() {
			var r batchRow
			var teamColumn *string
			if err := rows.Scan(&r.actorType, &r.actorID, &r.resourceType, &r.resourceID, &teamColumn, &r.details); err != nil {
				t.Fatal(err)
			}
			if teamColumn != nil {
				r.teamID = *teamColumn
			}
			batch = append(batch, r)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		if len(batch) != 2 {
			t.Fatalf("batch_revoked audit count=%d (%+v)", len(batch), batch)
		}
		seen := map[string]bool{}
		for _, r := range batch {
			if r.actorType != "user" || r.actorID == nil || *r.actorID != owner.User.ID || r.resourceType != "api_key" ||
				r.resourceID == nil || r.teamID != teamID {
				t.Fatalf("batch audit row = %+v", r)
			}
			var details map[string]any
			if err := json.Unmarshal([]byte(r.details), &details); err != nil {
				t.Fatal(err)
			}
			if details["team_id"] != teamID || details["revoked_reason"] != identity.APIKeyRevokeReasonTeamDeleted ||
				details["scope"] != "team" || details["batch_size"] != float64(2) {
				t.Fatalf("batch audit details = %s", r.details)
			}
			seen[*r.resourceID] = true
			if strings.Contains(r.details, teamKey1.Token) || strings.Contains(r.details, teamKey2.Token) {
				t.Fatalf("batch audit leaked token: %s", r.details)
			}
		}
		if !seen[teamKey1.ID] || !seen[teamKey2.ID] {
			t.Fatalf("batch audit resource ids = %v", seen)
		}

		// 独立 RevokeTeamKeys 入口同样吊销并同事务写审计；团队不存在 404。
		count, appErr := svc.RevokeTeamKeys(env.ctx, owner.User.ID, otherTeam)
		if appErr != nil || count != 1 {
			t.Fatalf("RevokeTeamKeys = (%d,%v), want (1,nil)", count, appErr)
		}
		if n := env.queryInt("SELECT COUNT(*) FROM api_keys WHERE id = ? AND revoked_reason = 'team_deleted'", otherTeamKey.ID); n != 1 {
			t.Fatal("otherTeamKey not revoked by RevokeTeamKeys")
		}
		if n := env.queryInt("SELECT COUNT(*) FROM audit_logs WHERE action = ? AND resource_id = ? AND actor_id = ?",
			identity.AuditActionAPIKeyBatchRevoked, otherTeamKey.ID, owner.User.ID); n != 1 {
			t.Fatalf("RevokeTeamKeys audit rows = %d, want 1", n)
		}
		if _, appErr := svc.RevokeTeamKeys(env.ctx, owner.User.ID, apiKeyTestUUID(99)); appErr == nil || appErr.Code != core.CodeNotFound {
			t.Fatalf("RevokeTeamKeys missing = %+v, want 404", appErr)
		}
	})
}

func TestAPIKeyListPaginationFilterAndAuthorization(t *testing.T) {
	eachDialect(t, func(t *testing.T, env *testEnv) {
		seed := apiKeySeed{t: t, env: env}
		owner := seed.user("owner@example.com", testPassword)
		viewer := seed.user("viewer@example.com", testPassword)
		teamID := apiKeyTestUUID(37)
		seed.team(teamID, false)
		ownerRole := apiKeyTestUUID(47)
		viewerRole := apiKeyTestUUID(48)
		seed.builtinTeamRole(ownerRole, teamID, authz.TemplateTeamOwner)
		seed.builtinTeamRole(viewerRole, teamID, authz.TemplateTeamViewer)
		seed.assign(owner.User.ID, ownerRole)
		seed.assign(viewer.User.ID, viewerRole)
		seed.member(teamID, owner.User.ID, "owner")
		seed.member(teamID, viewer.User.ID, "member")

		for i := 0; i < 3; i++ {
			if _, appErr := env.svc.CreateAPIKey(env.ctx, owner.User.ID, identity.CreateAPIKeyInput{Name: "personal-" + string(rune('a'+i))}); appErr != nil {
				t.Fatal(appErr)
			}
		}
		teamKey, appErr := env.svc.CreateAPIKey(env.ctx, owner.User.ID, identity.CreateAPIKeyInput{
			Name: "team-key", Scope: "team", TeamID: &teamID, Permissions: []string{"container:read"},
		})
		if appErr != nil {
			t.Fatal(appErr)
		}
		// 默认列表：个人 3 + 可管理团队 1。
		all, appErr := env.svc.ListAPIKeys(env.ctx, owner.User.ID, identity.ListAPIKeysInput{})
		if appErr != nil || len(all.Items) != 4 || all.Pagination.Total != 4 || all.Pagination.HasMore {
			t.Fatalf("owner all list = %+v err=%v", all, appErr)
		}
		// 分页：limit=2 offset=2 返回 2 项，total=4。
		page, appErr := env.svc.ListAPIKeys(env.ctx, owner.User.ID, identity.ListAPIKeysInput{Limit: 2, Offset: 2})
		if appErr != nil || len(page.Items) != 2 || page.Pagination.Total != 4 || page.Pagination.Limit != 2 || page.Pagination.Offset != 2 {
			t.Fatalf("page list = %+v err=%v", page, appErr)
		}
		// 过滤 scope=personal / team_id / scope=team。
		personalOnly, appErr := env.svc.ListAPIKeys(env.ctx, owner.User.ID, identity.ListAPIKeysInput{Scope: "personal"})
		if appErr != nil || len(personalOnly.Items) != 3 {
			t.Fatalf("personal list = %+v err=%v", personalOnly, appErr)
		}
		teamOnly, appErr := env.svc.ListAPIKeys(env.ctx, owner.User.ID, identity.ListAPIKeysInput{TeamID: teamID})
		if appErr != nil || len(teamOnly.Items) != 1 || teamOnly.Items[0].ID != teamKey.ID || teamOnly.Items[0].TeamID == nil {
			t.Fatalf("team list = %+v err=%v", teamOnly, appErr)
		}
		allTeam, appErr := env.svc.ListAPIKeys(env.ctx, owner.User.ID, identity.ListAPIKeysInput{Scope: "team"})
		if appErr != nil || len(allTeam.Items) != 1 {
			t.Fatalf("scope team list = %+v err=%v", allTeam, appErr)
		}
		// viewer 无 membership:manage：不能按 team_id 过滤团队密钥，默认列表只看自己的个人密钥。
		if _, appErr := env.svc.ListAPIKeys(env.ctx, viewer.User.ID, identity.ListAPIKeysInput{TeamID: teamID}); appErr == nil || appErr.Code != core.CodeForbidden {
			t.Fatalf("viewer team list = %+v, want 403", appErr)
		}
		viewerList, appErr := env.svc.ListAPIKeys(env.ctx, viewer.User.ID, identity.ListAPIKeysInput{})
		if appErr != nil || len(viewerList.Items) != 0 {
			t.Fatalf("viewer default list = %+v err=%v", viewerList, appErr)
		}
		// 422 校验：坏 scope/team_id/limit/offset/冲突。
		requireFieldError(t, func() *core.Error {
			_, e := env.svc.ListAPIKeys(env.ctx, owner.User.ID, identity.ListAPIKeysInput{Scope: "bad"})
			return e
		}(), "scope", core.FieldUnsupportedValue)
		requireFieldError(t, func() *core.Error {
			_, e := env.svc.ListAPIKeys(env.ctx, owner.User.ID, identity.ListAPIKeysInput{TeamID: "team-1"})
			return e
		}(), "team_id", core.FieldInvalidFormat)
		requireFieldError(t, func() *core.Error {
			_, e := env.svc.ListAPIKeys(env.ctx, owner.User.ID, identity.ListAPIKeysInput{Limit: 500})
			return e
		}(), "limit", core.FieldOutOfRange)
		requireFieldError(t, func() *core.Error {
			_, e := env.svc.ListAPIKeys(env.ctx, owner.User.ID, identity.ListAPIKeysInput{Scope: "personal", TeamID: teamID})
			return e
		}(), "team_id", core.FieldConflict)
		// viewer 不能吊销团队密钥（403）。
		if appErr := env.svc.RevokeAPIKey(env.ctx, viewer.User.ID, teamKey.ID); appErr == nil || appErr.Code != core.CodeForbidden {
			t.Fatalf("viewer revoke team key = %+v, want 403", appErr)
		}
		// owner 可吊销团队密钥。
		if appErr := env.svc.RevokeAPIKey(env.ctx, owner.User.ID, teamKey.ID); appErr != nil {
			t.Fatalf("owner revoke team key: %v", appErr)
		}
	})
}

func TestAPIKeyPersonalNarrowingAndTeamEffectiveAuthorization(t *testing.T) {
	eachDialect(t, func(t *testing.T, env *testEnv) {
		seed := apiKeySeed{t: t, env: env}
		admin := seed.user("admin@example.com", testPassword) // first user -> platform_admin
		owner := seed.user("owner@example.com", testPassword)
		teamID := apiKeyTestUUID(38)
		seed.team(teamID, false)
		ownerRole := apiKeyTestUUID(49)
		seed.builtinTeamRole(ownerRole, teamID, authz.TemplateTeamOwner)
		seed.assign(owner.User.ID, ownerRole)
		seed.member(teamID, owner.User.ID, "owner")

		engine, err := authzengine.NewEngine(env.st)
		if err != nil {
			t.Fatal(err)
		}
		authorize := func(principal httpx.Principal, meta httpx.RouteMeta, method, target string) error {
			req := httptest.NewRequest(method, "http://example.test"+target, nil)
			return engine.Authorize(env.ctx, req, meta, principal)
		}
		platformRoute := func(perm string) httpx.RouteMeta {
			return httpx.RouteMeta{
				ID: "api.test.platform", OperationID: "testPlatform", Method: http.MethodGet, Path: "/api/v1/settings",
				Surface: httpx.MetaSurfaceAPI, Auth: httpx.MetaAuthSessionOrAPIKey, Permission: perm,
				Scope: httpx.MetaScopePlatform, CSRF: httpx.MetaCSRFNone, Elevation: httpx.MetaElevationNone,
				Audit: []string{httpx.AuditTokenDenial}, RateLimit: httpx.MetaRateLimitAPIDefault,
				Concurrency: httpx.MetaConcurrencyNone, Idempotency: httpx.MetaIdempotencyNone,
			}
		}
		teamRoute := func(perm string) httpx.RouteMeta {
			return httpx.RouteMeta{
				ID: "api.test.team", OperationID: "testTeam", Method: http.MethodGet, Path: "/api/v1/teams/{id}",
				Surface: httpx.MetaSurfaceAPI, Auth: httpx.MetaAuthSessionOrAPIKey, Permission: perm,
				Scope: httpx.MetaScopeTeam, CSRF: httpx.MetaCSRFNone, Elevation: httpx.MetaElevationNone,
				Audit: []string{httpx.AuditTokenDenial}, RateLimit: httpx.MetaRateLimitAPIDefault,
				Concurrency: httpx.MetaConcurrencyNone, Idempotency: httpx.MetaIdempotencyNone,
			}
		}
		keyPrincipal := func(keyID string) httpx.Principal {
			return httpx.Principal{Method: httpx.AuthMethodAPIKey, ActorType: "api_key", ActorID: keyID, PrincipalID: keyID}
		}

		// 个人空 permissions 不额外收窄；非空与 owner 实时权限取交集。
		wide, appErr := env.svc.CreateAPIKey(env.ctx, admin.User.ID, identity.CreateAPIKeyInput{Name: "wide"})
		if appErr != nil {
			t.Fatal(appErr)
		}
		narrow, appErr := env.svc.CreateAPIKey(env.ctx, admin.User.ID, identity.CreateAPIKeyInput{
			Name: "narrow", Permissions: []string{"settings:read"},
		})
		if appErr != nil {
			t.Fatal(appErr)
		}
		if err := authorize(keyPrincipal(wide.ID), platformRoute("audit:read"), http.MethodGet, "/api/v1/settings"); err != nil {
			t.Fatalf("wide personal key audit:read: %v", err)
		}
		if err := authorize(keyPrincipal(narrow.ID), platformRoute("settings:read"), http.MethodGet, "/api/v1/settings"); err != nil {
			t.Fatalf("narrow personal key settings:read: %v", err)
		}
		if err := authorize(keyPrincipal(narrow.ID), platformRoute("audit:read"), http.MethodGet, "/api/v1/settings"); err == nil {
			t.Fatal("narrow personal key must not gain audit:read")
		} else if appErr, ok := core.AsError(err); !ok || appErr.Code != core.CodeForbidden {
			t.Fatalf("narrow personal forbidden code: %v", err)
		}

		// 团队密钥：仅团队通道；平台资源 403；有效权限 = key perms ∩ owner 团队当前权限。
		teamKey, appErr := env.svc.CreateAPIKey(env.ctx, owner.User.ID, identity.CreateAPIKeyInput{
			Name: "team", Scope: "team", TeamID: &teamID, Permissions: []string{"container:read", "container:list", "team:read"},
		})
		if appErr != nil {
			t.Fatal(appErr)
		}
		teamMeta := teamRoute("team:read")
		ownerTeamPath := "/api/v1/teams/" + teamID
		if err := authorize(keyPrincipal(teamKey.ID), teamMeta, http.MethodGet, ownerTeamPath); err != nil {
			t.Fatalf("team key team:read: %v", err)
		}
		if err := authorize(keyPrincipal(teamKey.ID), platformRoute("settings:read"), http.MethodGet, "/api/v1/settings"); err == nil {
			t.Fatal("team key must be 403 on platform resource")
		} else if appErr, ok := core.AsError(err); !ok || appErr.Code != core.CodeForbidden {
			t.Fatalf("team key platform code: %v", err)
		}
		// 签发人团队权限被收回（移除角色分配）后，团队密钥有效权限即时收窄拒绝。
		env.exec("DELETE FROM user_roles WHERE user_id = ? AND role_id = ?", owner.User.ID, ownerRole)
		if err := authorize(keyPrincipal(teamKey.ID), teamMeta, http.MethodGet, ownerTeamPath); err == nil {
			t.Fatal("team key still allowed after issuer team role removed")
		}
	})
}

func TestAPIKeyConcurrentRevokeCreateAndAuth(t *testing.T) {
	eachDialect(t, func(t *testing.T, env *testEnv) {
		seed := apiKeySeed{t: t, env: env}
		owner := seed.user("owner@example.com", testPassword)
		key, appErr := env.svc.CreateAPIKey(env.ctx, owner.User.ID, identity.CreateAPIKeyInput{Name: "race-revoke"})
		if appErr != nil {
			t.Fatal(appErr)
		}
		const workers = 8
		var wg sync.WaitGroup
		results := make([]*core.Error, workers)
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				results[i] = env.svc.RevokeAPIKey(env.ctx, owner.User.ID, key.ID)
			}(i)
		}
		wg.Wait()
		successes, conflicts := 0, 0
		for _, err := range results {
			if err == nil {
				successes++
			} else if err.Code == core.CodeConflict {
				conflicts++
			} else {
				t.Fatalf("unexpected revoke error: %+v", err)
			}
		}
		if successes != 1 || conflicts != workers-1 {
			t.Fatalf("concurrent revoke successes=%d conflicts=%d", successes, conflicts)
		}

		// 并发创建令牌唯一，审计逐条记录。
		const creations = 8
		tokens := make([]string, creations)
		ids := make([]string, creations)
		createErrs := make([]*core.Error, creations)
		for i := 0; i < creations; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				created, err := env.svc.CreateAPIKey(env.ctx, owner.User.ID, identity.CreateAPIKeyInput{Name: "race-create"})
				if err == nil {
					tokens[i] = created.Token
					ids[i] = created.ID
				}
				createErrs[i] = err
			}(i)
		}
		wg.Wait()
		seen := map[string]bool{}
		for i := 0; i < creations; i++ {
			if createErrs[i] != nil {
				t.Fatalf("concurrent create %d: %v", i, createErrs[i])
			}
			if seen[tokens[i]] {
				t.Fatalf("duplicate token generated: %q", tokens[i])
			}
			seen[tokens[i]] = true
		}
		// 并发认证 + last_used_at 尽力更新无竞态。
		auth := identity.NewAPIKeyAuthenticator(env.svc)
		for i := 0; i < creations; i++ {
			wg.Add(1)
			go func(token string) {
				defer wg.Done()
				req := httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/settings", nil)
				req.Header.Set("Authorization", "Bearer "+token)
				if _, err := auth.Authenticate(env.ctx, req, httpx.RouteMeta{}, httpx.AuthMethodAPIKey); err != nil {
					t.Errorf("concurrent auth: %v", err)
				}
			}(tokens[i])
		}
		wg.Wait()
	})
}

func TestAPIKeyTeamIssuerListWithPlatformAdmin(t *testing.T) {
	eachDialect(t, func(t *testing.T, env *testEnv) {
		seed := apiKeySeed{t: t, env: env}
		admin := seed.user("admin@example.com", testPassword) // platform_admin
		teamA := apiKeyTestUUID(50)
		teamDeleted := apiKeyTestUUID(51)
		seed.team(teamA, false)
		seed.team(teamDeleted, true)
		// 平台管理员通过平台通道具备 membership:manage：可列出所有未删除团队，
		// 但创建团队密钥仍需作为团队成员（否则密钥无法使用）-> 403。
		listed, appErr := env.svc.ListAPIKeys(env.ctx, admin.User.ID, identity.ListAPIKeysInput{Scope: "team"})
		if appErr != nil || len(listed.Items) != 0 {
			t.Fatalf("admin team list empty = %+v err=%v", listed, appErr)
		}
		_, appErr = env.svc.CreateAPIKey(env.ctx, admin.User.ID, identity.CreateAPIKeyInput{
			Name: "admin team key", Scope: "team", TeamID: &teamA, Permissions: []string{"container:read"},
		})
		requireCode(t, appErr, core.CodeForbidden)
		// 平台管理员可读取已存在团队密钥（membership:manage 平台通道）。
		owner := seed.user("owner@example.com", testPassword)
		roleID := apiKeyTestUUID(52)
		seed.builtinTeamRole(roleID, teamA, authz.TemplateTeamOwner)
		seed.assign(owner.User.ID, roleID)
		seed.member(teamA, owner.User.ID, "owner")
		if _, appErr := env.svc.CreateAPIKey(env.ctx, owner.User.ID, identity.CreateAPIKeyInput{
			Name: "team key", Scope: "team", TeamID: &teamA, Permissions: []string{"container:read"},
		}); appErr != nil {
			t.Fatal(appErr)
		}
		adminList, appErr := env.svc.ListAPIKeys(env.ctx, admin.User.ID, identity.ListAPIKeysInput{TeamID: teamA})
		if appErr != nil || len(adminList.Items) != 1 {
			t.Fatalf("admin team filter list = %+v err=%v", adminList, appErr)
		}
		// 验证 store。Store 类型引用（保持测试覆盖双方言 store 抽象）。
		var _ store.DB = env.st
	})
}

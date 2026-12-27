package server_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/imleafz/containix/internal/audit"
	"github.com/imleafz/containix/internal/authz"
	"github.com/imleafz/containix/internal/config"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/crypto"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/ratelimit"
	"github.com/imleafz/containix/internal/server"
	"github.com/imleafz/containix/internal/store"
	"github.com/imleafz/containix/internal/testutil/testdb"
)

type apiKeyFailingSink struct {
	events []httpx.AuditEvent
}

func (s *apiKeyFailingSink) Record(_ context.Context, ev httpx.AuditEvent) {
	s.events = append(s.events, ev)
}

func (s *apiKeyFailingSink) RecordWithError(ctx context.Context, ev httpx.AuditEvent) error {
	s.Record(ctx, ev)
	return errors.New("audit storage down")
}

type apiKeyServerFixture struct {
	t       *testing.T
	ctx     context.Context
	st      *store.Store
	svc     *identity.Service
	writer  *audit.Writer
	handler http.Handler
}

func newAPIKeyServerFixture(t *testing.T, extraOpts ...server.Option) *apiKeyServerFixture {
	t.Helper()
	st := testdb.SQLite(t).Open(t)
	suite, err := crypto.NewDefaultSuite("")
	if err != nil {
		t.Fatal(err)
	}
	writer, err := audit.NewWriter(st, audit.WriterOptions{ReplicaID: "server-apikey-test"})
	if err != nil {
		t.Fatalf("audit writer: %v", err)
	}
	sink := &audit.Sink{Writer: writer}
	svc, err := identity.New(st, suite,
		identity.WithAuditWriter(writer),
		identity.WithAuditSink(&identity.IdentityEventSink{Writer: writer}),
	)
	if err != nil {
		t.Fatalf("identity.New: %v", err)
	}
	cfg := serverTestConfig(config.RoleAll)
	cfg.PublicOrigin = "https://app.example.com"
	opts := []server.Option{
		server.WithAssets(testUIAssets()),
		server.WithIdentity(svc),
		server.WithAuditSink(sink),
		server.WithAuthorizer(testAuthorizer{}),
		server.WithRouteSetup(func(reg *httpx.Registry) error {
			return reg.Register(httpx.RouteMeta{
				ID: "api.test.apikey.echo", OperationID: "getAPIKeyEcho", Method: http.MethodGet,
				Path: "/api/v1/apikey-echo", Surface: httpx.MetaSurfaceAPI,
				Auth: httpx.MetaAuthSessionOrAPIKey, Module: "", Permission: "", Scope: httpx.MetaScopeNone,
				CSRF: httpx.MetaCSRFNone, Elevation: httpx.MetaElevationNone,
				Audit: []string{httpx.AuditTokenDenial}, RateLimit: httpx.MetaRateLimitAPIDefault,
				Concurrency: httpx.MetaConcurrencyNone, Idempotency: httpx.MetaIdempotencyNone,
			}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				p, _ := httpx.PrincipalFromContext(r.Context())
				w.Header().Set("X-Test-Principal", string(p.Method)+"|"+p.ActorID+"|"+p.PrincipalID)
				w.WriteHeader(http.StatusOK)
			}))
		}),
	}
	opts = append(opts, extraOpts...)
	h, err := server.NewHandler(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), opts...)
	if err != nil {
		t.Fatalf("server.NewHandler: %v", err)
	}
	return &apiKeyServerFixture{t: t, ctx: context.Background(), st: st, svc: svc, writer: writer, handler: h}
}

func (f *apiKeyServerFixture) exec(query string, args ...any) {
	f.t.Helper()
	if _, err := f.st.Exec(f.ctx, query, args...); err != nil {
		f.t.Fatalf("exec %q: %v", query, err)
	}
}

func (f *apiKeyServerFixture) now() int64 {
	f.t.Helper()
	ms, err := f.st.CurrentMillis(f.ctx)
	if err != nil {
		f.t.Fatal(err)
	}
	return ms
}

func (f *apiKeyServerFixture) user(id, email string) {
	f.t.Helper()
	now := f.now()
	f.exec(`INSERT INTO users (id, email, display_name, password_hash, session_generation, is_active, created_at, updated_at)
		VALUES (?, ?, 'User', '', 1, 1, ?, ?)`, id, email, now, now)
}

func (f *apiKeyServerFixture) team(id string) {
	f.t.Helper()
	now := f.now()
	f.exec(`INSERT INTO teams (id, name, description, created_at, updated_at) VALUES (?, ?, '', ?, ?)`,
		id, "team-"+id, now, now)
}

func (f *apiKeyServerFixture) grantTeamOwner(teamID, userID, roleID string) {
	f.t.Helper()
	perms, err := authz.ExpandTemplate(authz.TemplateTeamOwner)
	if err != nil {
		f.t.Fatal(err)
	}
	now := f.now()
	f.exec(`INSERT INTO roles (id, team_id, template_key, name, description, is_builtin, created_at, updated_at)
		VALUES (?, ?, 'team_owner', 'team_owner', '', 1, ?, ?)`, roleID, teamID, now, now)
	for _, perm := range perms {
		f.exec(`INSERT INTO role_permissions (role_id, permission) VALUES (?, ?)`, roleID, perm)
	}
	f.exec(`INSERT INTO user_roles (user_id, role_id, assigned_by, created_at) VALUES (?, ?, NULL, ?)`, userID, roleID, now)
	f.exec(`INSERT INTO team_members (team_id, user_id, role, source, identity_provider_id, created_at, updated_at)
		VALUES (?, ?, 'owner', 'manual', NULL, ?, ?)`, teamID, userID, now, now)
}

func (f *apiKeyServerFixture) auditRows(action string) []audit.LogDTO {
	f.t.Helper()
	signer, err := audit.NewCursorSigner(nil)
	if err != nil {
		f.t.Fatalf("audit signer: %v", err)
	}
	svc := &audit.Service{DB: f.st, CursorSigner: signer}
	filter, fieldErrs, parseErr := audit.ParseQuery(map[string][]string{"action": {action}, "limit": {"100"}}, false)
	if parseErr != nil || len(fieldErrs) > 0 {
		f.t.Fatalf("audit query %s: err=%v fields=%+v", action, parseErr, fieldErrs)
	}
	data, appErr := svc.List(f.ctx, filter, httpx.Principal{})
	if appErr != nil {
		f.t.Fatalf("audit list %s: %v", action, appErr)
	}
	// 同毫秒 occurred_at 下默认排序按 id 升序，测试以链序升序返回（最后一条最新）。
	sort.Slice(data.Items, func(i, j int) bool { return data.Items[i].ChainSeq < data.Items[j].ChainSeq })
	return data.Items
}

func (f *apiKeyServerFixture) do(target, authHeader string, extra map[string]string) *httptest.ResponseRecorder {
	f.t.Helper()
	req := httptest.NewRequest(http.MethodGet, "https://app.example.com"+target, nil)
	if authHeader != "" {
		req.Header.Set("Authorization", authHeader)
	}
	for k, v := range extra {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	return rec
}

func validUnknownAPIKeyToken() string {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(0x80 + i)
	}
	return "cnx_" + base64.RawURLEncoding.EncodeToString(raw)
}

func TestServerAPIKeyAuthenticatorWiringAndFailureAudits(t *testing.T) {
	f := newAPIKeyServerFixture(t)
	userID := "019bf3d0-7c8a-7b2e-9a41-000000000201"
	teamID := "019bf3d0-7c8a-7b2e-9a41-000000000202"
	f.user(userID, "user@example.com")
	f.team(teamID)
	f.grantTeamOwner(teamID, userID, "019bf3d0-7c8a-7b2e-9a41-000000000203")
	personal, appErr := f.svc.CreateAPIKey(f.ctx, userID, identity.CreateAPIKeyInput{Name: "personal"})
	if appErr != nil {
		t.Fatalf("CreateAPIKey personal: %v", appErr)
	}
	teamKey, appErr := f.svc.CreateAPIKey(f.ctx, userID, identity.CreateAPIKeyInput{
		Name: "team", Scope: "team", TeamID: &teamID, Permissions: []string{"container:read"},
	})
	if appErr != nil {
		t.Fatalf("CreateAPIKey team: %v", appErr)
	}
	// server.WithIdentity 默认组合 identity session + ApiKeyAuthenticator（按 mode 分发）。
	rec := f.do("/api/v1/apikey-echo", "Bearer "+personal.Token, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("personal key auth = %d body=%s", rec.Code, rec.Body.String())
	}
	if got, want := rec.Header().Get("X-Test-Principal"), "api_key|"+personal.ID+"|"+personal.ID; got != want {
		t.Fatalf("principal header = %q, want %q", got, want)
	}
	if strings.Contains(rec.Header().Get("X-Test-Principal"), userID) {
		t.Fatal("principal must be key ID, not owner user ID")
	}
	rec = f.do("/api/v1/apikey-echo", "Bearer "+teamKey.Token, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("team key auth = %d body=%s", rec.Code, rec.Body.String())
	}
	// 创建审计已通过组合根 identity sink 落库。
	if rows := f.auditRows("auth.api_key.created"); len(rows) != 2 {
		t.Fatalf("created audit rows = %d, want 2", len(rows))
	}

	// 缺失/畸形 Bearer：401 + Bearer challenge，不写逐次失败审计。
	before := len(f.auditRows("auth.api_key.failed"))
	for _, hdr := range []string{"", "Bearer short", "Basic " + personal.Token, "Bearer  " + personal.Token} {
		rec = f.do("/api/v1/apikey-echo", hdr, nil)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("malformed auth %q = %d body=%s", hdr, rec.Code, rec.Body.String())
		}
		if rec.Header().Get("WWW-Authenticate") != `Bearer realm="containix"` {
			t.Fatalf("malformed auth %q missing challenge: %v", hdr, rec.Header())
		}
	}
	// 重复 Authorization 头同样不写审计。
	req := httptest.NewRequest(http.MethodGet, "https://app.example.com/api/v1/apikey-echo", nil)
	req.Header.Add("Authorization", "Bearer "+validUnknownAPIKeyToken())
	req.Header.Add("Authorization", "Bearer "+validUnknownAPIKeyToken())
	rec = httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("duplicate auth header = %d", rec.Code)
	}
	if got := len(f.auditRows("auth.api_key.failed")); got != before {
		t.Fatalf("malformed auth wrote audit: before=%d after=%d", before, got)
	}

	// 格式合法未知 token：每次失败逐条写 auth.api_key.failed，不去重。
	unknownToken := validUnknownAPIKeyToken()
	for i := 0; i < 2; i++ {
		rec = f.do("/api/v1/apikey-echo", "Bearer "+unknownToken, nil)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("unknown attempt %d = %d", i, rec.Code)
		}
	}
	rows := f.auditRows("auth.api_key.failed")
	if len(rows) != before+2 {
		t.Fatalf("unknown token audits = %d, want %d", len(rows), before+2)
	}
	for _, row := range rows[len(rows)-2:] {
		if row.Action != "auth.api_key.failed" || row.ActorType != "anonymous" || row.ActorID != nil ||
			row.ResourceType != "" || row.ResourceID != "" || row.Severity != "warning" || row.Outcome != "failure" {
			t.Fatalf("failure audit row = %+v", row)
		}
		detailsJSON, _ := json.Marshal(row.Details)
		if row.Details["token_prefix"] != unknownToken[:12] || row.Details["reason"] != "invalid_api_key" ||
			row.Details["credential_kind"] != "api_key" {
			t.Fatalf("failure audit details = %s", detailsJSON)
		}
		if strings.Contains(string(detailsJSON), unknownToken) || strings.Contains(string(detailsJSON), identity.HashToken(unknownToken)) {
			t.Fatalf("failure audit leaked token/hash: %s", detailsJSON)
		}
		if len(row.Details["token_prefix"].(string)) != 12 {
			t.Fatalf("token_prefix not 12 chars: %v", row.Details["token_prefix"])
		}
	}

	// 混合凭据（任意无效会话 Cookie + 格式合法 Bearer）-> 401 + mixed_credentials，仅前缀。
	mixedReq := httptest.NewRequest(http.MethodGet, "https://app.example.com/api/v1/apikey-echo", nil)
	mixedReq.Header.Set("Authorization", "Bearer "+unknownToken)
	mixedReq.AddCookie(&http.Cookie{Name: "__Host-containix_session", Value: "cnxs_" + strings.Repeat("A", 43)})
	rec = httptest.NewRecorder()
	f.handler.ServeHTTP(rec, mixedReq)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("mixed credentials = %d", rec.Code)
	}
	rows = f.auditRows("auth.api_key.failed")
	last := rows[len(rows)-1]
	if last.Details["reason"] != "mixed_credentials" || last.Details["token_prefix"] != unknownToken[:12] ||
		last.ActorType != "anonymous" || last.ResourceType != "" || last.ResourceID != "" {
		t.Fatalf("mixed credentials audit = %+v", last)
	}

	// 过期 / 吊销 / 移出团队 / 团队软删除 / owner 停用/软删除：统一 401 且逐次写审计。
	assertFailureAudits := func(label, token string, wantDelta int) {
		t.Helper()
		pre := len(f.auditRows("auth.api_key.failed"))
		rec := f.do("/api/v1/apikey-echo", "Bearer "+token, nil)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s = %d body=%s", label, rec.Code, rec.Body.String())
		}
		post := len(f.auditRows("auth.api_key.failed"))
		if post-pre != wantDelta {
			t.Fatalf("%s audit delta = %d, want %d", label, post-pre, wantDelta)
		}
		if post > pre {
			row := f.auditRows("auth.api_key.failed")[post-1]
			if row.Details["token_prefix"] != token[:12] || row.Details["reason"] != "invalid_api_key" {
				t.Fatalf("%s audit = %+v", label, row)
			}
		}
	}
	f.exec("UPDATE api_keys SET expires_at = ? WHERE id = ?", f.now()-1000, personal.ID)
	assertFailureAudits("expired key", personal.Token, 1)
	f.exec("UPDATE api_keys SET expires_at = ? WHERE id = ?", f.now()+3_600_000, personal.ID)
	if appErr := f.svc.RevokeAPIKey(f.ctx, userID, personal.ID); appErr != nil {
		t.Fatalf("revoke personal: %v", appErr)
	}
	assertFailureAudits("revoked key", personal.Token, 1)
	if rows := f.auditRows("auth.api_key.revoked"); len(rows) != 1 {
		t.Fatalf("revoked audit rows = %d, want 1", len(rows))
	}
	f.exec("DELETE FROM team_members WHERE team_id = ? AND user_id = ?", teamID, userID)
	assertFailureAudits("owner removed from team", teamKey.Token, 1)
	now := f.now()
	f.exec(`INSERT INTO team_members (team_id, user_id, role, source, identity_provider_id, created_at, updated_at)
		VALUES (?, ?, 'owner', 'manual', NULL, ?, ?)`, teamID, userID, now, now)
	f.exec("UPDATE users SET is_active = 0 WHERE id = ?", userID)
	assertFailureAudits("owner disabled", teamKey.Token, 1)
	f.exec("UPDATE users SET is_active = 1, deleted_at = ? WHERE id = ?", f.now(), userID)
	assertFailureAudits("owner deleted", teamKey.Token, 1)
	f.exec("UPDATE users SET deleted_at = NULL WHERE id = ?", userID)
	f.exec("UPDATE teams SET deleted_at = ? WHERE id = ?", f.now(), teamID)
	assertFailureAudits("team deleted", teamKey.Token, 1)
}

func TestServerAPIKeyFailureAuditFailClosedAndRateLimitByKeyID(t *testing.T) {
	f := newAPIKeyServerFixture(t)
	userID := "019bf3d0-7c8a-7b2e-9a41-000000000211"
	f.user(userID, "ratelimit@example.com")
	key1, appErr := f.svc.CreateAPIKey(f.ctx, userID, identity.CreateAPIKeyInput{Name: "key-1"})
	if appErr != nil {
		t.Fatal(appErr)
	}
	key2, appErr := f.svc.CreateAPIKey(f.ctx, userID, identity.CreateAPIKeyInput{Name: "key-2"})
	if appErr != nil {
		t.Fatal(appErr)
	}

	// 注入真实两阶段限流器：API 默认档 burst=1；用不同客户端 IP 隔离阶段一桶，
	// 验证阶段二按 API Key ID（而非 owner 用户 ID）计数，超限 429 + Retry-After 且不写审计。
	fixed := time.Unix(1_700_000_000, 0)
	limiter, err := ratelimit.New(ratelimit.Options{
		Now:    func() time.Time { return fixed },
		Limits: ratelimit.Limits{APIDefault: ratelimit.TierLimit{PerMinute: 1, Burst: 1}},
	})
	if err != nil {
		t.Fatalf("ratelimit.New: %v", err)
	}
	cfg := serverTestConfig(config.RoleAll)
	cfg.PublicOrigin = "https://app.example.com"
	h, err := server.NewHandler(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)),
		server.WithAssets(testUIAssets()),
		server.WithIdentity(f.svc),
		server.WithAuthorizer(testAuthorizer{}),
		server.WithRateLimiter(limiter),
		server.WithClock(func() time.Time { return fixed }),
		server.WithRouteSetup(func(reg *httpx.Registry) error {
			return reg.Register(httpx.RouteMeta{
				ID: "api.test.apikey.rl", OperationID: "getAPIKeyRL", Method: http.MethodGet,
				Path: "/api/v1/apikey-rl", Surface: httpx.MetaSurfaceAPI,
				Auth: httpx.MetaAuthSessionOrAPIKey, Module: "", Permission: "", Scope: httpx.MetaScopeNone,
				CSRF: httpx.MetaCSRFNone, Elevation: httpx.MetaElevationNone,
				Audit: []string{httpx.AuditTokenDenial}, RateLimit: httpx.MetaRateLimitAPIDefault,
				Concurrency: httpx.MetaConcurrencyNone, Idempotency: httpx.MetaIdempotencyNone,
			}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
		}),
	)
	if err != nil {
		t.Fatalf("NewHandler rate limit: %v", err)
	}
	doFrom := func(token, ip string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "https://app.example.com/api/v1/apikey-rl", nil)
		req.RemoteAddr = ip + ":12345"
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	if rec := doFrom(key1.Token, "203.0.113.11"); rec.Code != http.StatusOK {
		t.Fatalf("key1 first request = %d body=%s", rec.Code, rec.Body.String())
	}
	rec := doFrom(key1.Token, "203.0.113.12")
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("key1 second request = %d Retry-After=%q body=%s", rec.Code, rec.Header().Get("Retry-After"), rec.Body.String())
	}
	if env := decodeServerEnvelope(t, rec); env.Code != core.CodeRateLimitExceeded {
		t.Fatalf("429 envelope = %+v", env)
	}
	// 同一 owner 的第二把 key 拥有独立主体桶（若误按 owner 用户 ID 计数会被连带限流）。
	if rec := doFrom(key2.Token, "203.0.113.13"); rec.Code != http.StatusOK {
		t.Fatalf("key2 first request = %d body=%s", rec.Code, rec.Body.String())
	}
	if rows := f.auditRows("auth.api_key.failed"); len(rows) != 0 {
		t.Fatalf("rate limit wrote auth failure audit: %+v", rows)
	}

	// 审计 sink 失败 fail-closed：格式合法失败的网关审计写入失败返回 503。
	failSink := &apiKeyFailingSink{}
	hFail, err := server.NewHandler(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)),
		server.WithAssets(testUIAssets()),
		server.WithIdentity(f.svc),
		server.WithAuthorizer(testAuthorizer{}),
		server.WithAuditSink(failSink),
		server.WithRouteSetup(func(reg *httpx.Registry) error {
			return reg.Register(httpx.RouteMeta{
				ID: "api.test.apikey.failclosed", OperationID: "getAPIKeyFailClosed", Method: http.MethodGet,
				Path: "/api/v1/apikey-failclosed", Surface: httpx.MetaSurfaceAPI,
				Auth: httpx.MetaAuthSessionOrAPIKey, Module: "", Permission: "", Scope: httpx.MetaScopeNone,
				CSRF: httpx.MetaCSRFNone, Elevation: httpx.MetaElevationNone,
				Audit: []string{httpx.AuditTokenDenial}, RateLimit: httpx.MetaRateLimitAPIDefault,
				Concurrency: httpx.MetaConcurrencyNone, Idempotency: httpx.MetaIdempotencyNone,
			}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
		}),
	)
	if err != nil {
		t.Fatalf("NewHandler failclosed: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "https://app.example.com/api/v1/apikey-failclosed", nil)
	req.Header.Set("Authorization", "Bearer "+validUnknownAPIKeyToken())
	rec = httptest.NewRecorder()
	hFail.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("audit sink fail-closed = %d body=%s", rec.Code, rec.Body.String())
	}
	if len(failSink.events) != 1 || failSink.events[0].Reason != "invalid_api_key" {
		t.Fatalf("fail sink events = %+v", failSink.events)
	}
}

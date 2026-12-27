package api_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/imleafz/containix/internal/api"
	"github.com/imleafz/containix/internal/audit"
	"github.com/imleafz/containix/internal/authzadmin"
	"github.com/imleafz/containix/internal/authzengine"
	"github.com/imleafz/containix/internal/contract"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/crypto"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/settings"
	"github.com/imleafz/containix/internal/store"
	"github.com/imleafz/containix/internal/testutil/testdb"
)

const coreTestOrigin = "http://app.example.com"

// coreRateLimiter 模拟两阶段限流器；可按需拒绝以覆盖 429 与审计/不写审计语义。
type coreRateLimiter struct {
	mu        sync.Mutex
	deny      bool
	retry     int
	preCalls  int
	principal int
}

func (l *coreRateLimiter) AllowPreAuth(context.Context, *http.Request, httpx.RouteMeta, httpx.ClientInfo) httpx.RateLimitResult {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.preCalls++
	if l.deny {
		return httpx.RateLimitResult{Allowed: false, RetryAfter: l.retry}
	}
	return httpx.RateLimitResult{Allowed: true}
}

func (l *coreRateLimiter) AllowPrincipal(context.Context, *http.Request, httpx.RouteMeta, httpx.Principal) httpx.RateLimitResult {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.principal++
	if l.deny {
		return httpx.RateLimitResult{Allowed: false, RetryAfter: l.retry}
	}
	return httpx.RateLimitResult{Allowed: true}
}

func (l *coreRateLimiter) setDeny(deny bool, retryAfter int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.deny = deny
	l.retry = retryAfter
}

// coreCompositeAuth 按路由 auth 模式分发 Cookie 会话与 API Key Bearer 认证器。
type coreCompositeAuth struct {
	session httpx.Authenticator
	apiKey  httpx.Authenticator
}

func (a coreCompositeAuth) Authenticate(ctx context.Context, r *http.Request, meta httpx.RouteMeta, mode httpx.AuthMethod) (httpx.Principal, error) {
	switch mode {
	case httpx.AuthMethodSession:
		return a.session.Authenticate(ctx, r, meta, mode)
	case httpx.AuthMethodAPIKey:
		return a.apiKey.Authenticate(ctx, r, meta, mode)
	default:
		return httpx.Principal{}, httpx.ErrUnauthenticated
	}
}

// coreSettingsAudit 与 app.settingsAuditRecorder 同口径：将 settings.Service 强制审计
// 映射为 #66 闭集 settings.updated 并与业务更新同事务写入。
type coreSettingsAudit struct {
	writer *audit.Writer
}

func (r coreSettingsAudit) RecordSettingsUpdate(ctx context.Context, tx store.Tx, ev settings.AuditEvent) error {
	var actorID *string
	if id := strings.TrimSpace(ev.ActorID); id != "" {
		actorID = &id
	}
	_, err := r.writer.AppendTx(ctx, tx, audit.Entry{
		Action:       string(audit.ActionSettingsUpdated),
		Outcome:      audit.OutcomeSuccess,
		ActorType:    ev.ActorType,
		ActorID:      actorID,
		ResourceType: string(audit.ResourceSettings),
		ResourceID:   settings.AuditResourceIDSystemSettings,
		Details: map[string]any{
			"route_id": ev.RouteID,
			"reason":   ev.Reason,
			"changes":  ev.Changes,
			"version":  ev.Version,
		},
		RequestID: ev.RequestID,
	})
	return err
}

type coreTestServer struct {
	t           *testing.T
	ctx         context.Context
	st          *store.Store
	svc         *identity.Service
	settingsSvc *settings.Service
	authzSvc    *authzadmin.Service
	writer      *audit.Writer
	auditSvc    *audit.Service
	reg         *httpx.Registry
	handler     http.Handler
	doc         *contract.Document
	limiter     *coreRateLimiter
}

func newCoreTestServer(t *testing.T, db *testdb.DB) *coreTestServer {
	t.Helper()
	st := db.Open(t)
	suite, err := crypto.NewDefaultSuite("")
	if err != nil {
		t.Fatalf("crypto.NewDefaultSuite: %v", err)
	}
	writer, err := audit.NewWriter(st, audit.WriterOptions{ReplicaID: "core-api-contract-test"})
	if err != nil {
		t.Fatalf("audit.NewWriter: %v", err)
	}
	settingsSvc, err := settings.NewService(st,
		settings.WithAuditRecorder(coreSettingsAudit{writer: writer}),
		settings.WithCommitHook(writer.Commit),
	)
	if err != nil {
		t.Fatalf("settings.NewService: %v", err)
	}
	provider := authzengine.NewStoreAPIKeyProvider(st)
	sink := &audit.Sink{Writer: writer}
	engine, err := authzengine.NewEngine(st,
		authzengine.WithAuditSink(sink),
		authzengine.WithAPIKeyProvider(provider),
	)
	if err != nil {
		t.Fatalf("authzengine.NewEngine: %v", err)
	}
	svc, err := identity.New(st, suite,
		identity.WithSecuritySettingsProvider(settingsSvc),
		identity.WithBuiltinTOTPVerifier(),
		identity.WithAuditWriter(writer),
		identity.WithAuditSink(&identity.IdentityEventSink{Writer: writer}),
		identity.WithAPIKeyProvider(provider),
		identity.WithAPIKeyTeamAuthorizer(engine),
	)
	if err != nil {
		t.Fatalf("identity.New: %v", err)
	}
	authzAdminSvc, err := authzadmin.New(st, engine,
		authzadmin.WithAuditWriter(writer),
		authzadmin.WithTeamAPIKeyRevoker(svc),
	)
	if err != nil {
		t.Fatalf("authzadmin.New: %v", err)
	}
	signer, err := audit.NewCursorSigner(nil)
	if err != nil {
		t.Fatalf("audit.NewCursorSigner: %v", err)
	}
	auditSvc := &audit.Service{DB: st, CursorSigner: signer}
	limiter := &coreRateLimiter{}
	reg := httpx.NewRegistry(httpx.RegistryOptions{
		Services: httpx.GateServices{
			Authenticator: coreCompositeAuth{
				session: svc,
				apiKey:  identity.NewAPIKeyAuthenticator(svc),
			},
			Authorizer:    engine,
			ModuleGate:    settingsSvc,
			CSRFValidator: identity.CSRFValidator{},
			AuditSink:     sink,
			RateLimiter:   limiter,
		},
	})
	if err := api.RegisterWithServices(reg, svc, settingsSvc,
		api.WithAuditService(auditSvc),
		api.WithAuthzAdminService(authzAdminSvc),
	); err != nil {
		t.Fatalf("api.RegisterWithServices: %v", err)
	}
	doc, err := contract.DocumentOf(reg.Snapshot())
	if err != nil {
		t.Fatalf("contract.DocumentOf: %v", err)
	}
	handler := httpx.New(httpx.Options{LogSampleRate: 0}).Wrap(reg)
	return &coreTestServer{
		t: t, ctx: context.Background(), st: st, svc: svc, settingsSvc: settingsSvc,
		authzSvc: authzAdminSvc, writer: writer, auditSvc: auditSvc,
		reg: reg, handler: handler, doc: doc, limiter: limiter,
	}
}

type coreRequest struct {
	body        string
	contentType string
	cookies     []*http.Cookie
	csrf        string
	origin      string
	headers     map[string]string
	bearer      string
}

func (s *coreTestServer) do(method, path string, opts coreRequest) *httptest.ResponseRecorder {
	s.t.Helper()
	var body io.Reader
	if opts.body != "" {
		body = strings.NewReader(opts.body)
	}
	req := httptest.NewRequest(method, coreTestOrigin+path, body)
	if opts.contentType != "" {
		req.Header.Set("Content-Type", opts.contentType)
	}
	for _, c := range opts.cookies {
		req.AddCookie(c)
	}
	if opts.csrf != "" {
		req.Header.Set(identity.CSRFHeaderName, opts.csrf)
	}
	if opts.origin != "" {
		req.Header.Set("Origin", opts.origin)
	}
	if opts.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+opts.bearer)
	}
	for k, v := range opts.headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	s.handler.ServeHTTP(rec, req)
	return rec
}

func (s *coreTestServer) validate(method, path string, rec *httptest.ResponseRecorder) {
	s.t.Helper()
	cleanPath := path
	if idx := strings.IndexByte(cleanPath, '?'); idx >= 0 {
		cleanPath = cleanPath[:idx]
	}
	if err := s.doc.ValidateResponse(contract.ResponseInput{
		Method: method, Path: cleanPath, Status: rec.Code,
		ContentType: rec.Header().Get("Content-Type"),
		Body:        rec.Body.Bytes(), Headers: rec.Header(),
	}); err != nil {
		s.t.Fatalf("%s %s -> %d violates OpenAPI contract: %v body=%s", method, path, rec.Code, err, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != core.CacheControlNoStore {
		s.t.Fatalf("%s %s -> %d Cache-Control = %q, want no-store", method, path, rec.Code, rec.Header().Get("Cache-Control"))
	}
}

func (s *coreTestServer) expect(method, path string, opts coreRequest, wantStatus int) (*httptest.ResponseRecorder, core.Envelope) {
	s.t.Helper()
	rec := s.do(method, path, opts)
	if rec.Code != wantStatus {
		s.t.Fatalf("%s %s status = %d, want %d body=%s", method, path, rec.Code, wantStatus, rec.Body.String())
	}
	s.validate(method, path, rec)
	var env core.Envelope
	if len(rec.Body.Bytes()) > 0 {
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
			s.t.Fatalf("%s %s decode envelope: %v body=%s", method, path, err, rec.Body.String())
		}
		if err := env.Validate(); err != nil {
			s.t.Fatalf("%s %s envelope invalid: %v env=%+v body=%s", method, path, err, env, rec.Body.String())
		}
	}
	return rec, env
}

func decodeCoreData(t *testing.T, env core.Envelope, dst any) {
	t.Helper()
	if err := json.Unmarshal(env.Data, dst); err != nil {
		t.Fatalf("decode response data: %v data=%s", err, env.Data)
	}
}

func coreSessionCookies(sessionToken string) ([]*http.Cookie, string) {
	csrf := identity.SessionCSRFToken(sessionToken)
	return []*http.Cookie{
		{Name: identity.SessionCookieName, Value: sessionToken},
		{Name: identity.CSRFCookieName, Value: csrf},
	}, csrf
}

func coreSessionGet(sessionToken string) coreRequest {
	return coreRequest{cookies: []*http.Cookie{{Name: identity.SessionCookieName, Value: sessionToken}}}
}

func coreSessionWrite(sessionToken, csrf string) coreRequest {
	cookies, _ := coreSessionCookies(sessionToken)
	return coreRequest{cookies: cookies, csrf: csrf, origin: coreTestOrigin}
}

func coreJSONWrite(sessionToken, csrf, body string) coreRequest {
	opts := coreSessionWrite(sessionToken, csrf)
	opts.body = body
	opts.contentType = "application/json"
	return opts
}

func (s *coreTestServer) auditCount(action string) int {
	s.t.Helper()
	var n int
	if err := s.st.QueryRow(s.ctx, "SELECT COUNT(*) FROM audit_logs WHERE action = ?", action).Scan(&n); err != nil {
		s.t.Fatalf("count audit action %q: %v", action, err)
	}
	return n
}

func (s *coreTestServer) totalAuditRows() int {
	s.t.Helper()
	var n int
	if err := s.st.QueryRow(s.ctx, "SELECT COUNT(*) FROM audit_logs").Scan(&n); err != nil {
		s.t.Fatalf("count audit rows: %v", err)
	}
	return n
}

func (s *coreTestServer) seedEnvironment(name string) string {
	s.t.Helper()
	id := core.MustUUIDv7().String()
	now, err := s.st.CurrentMillis(s.ctx)
	if err != nil {
		s.t.Fatalf("CurrentMillis: %v", err)
	}
	if _, err := s.st.Exec(s.ctx,
		"INSERT INTO environments (id, name, mode, created_at, updated_at) VALUES (?, ?, 'agent', ?, ?)",
		id, name, now, now); err != nil {
		s.t.Fatalf("seed environment %s: %v", name, err)
	}
	return id
}

func (s *coreTestServer) lastPageID(t *testing.T, env core.Envelope) (id string, hasMore bool, next string) {
	t.Helper()
	var page struct {
		Items      []audit.LogDTO        `json:"items"`
		Pagination core.CursorPagination `json:"pagination"`
	}
	decodeCoreData(t, env, &page)
	if len(page.Items) == 0 {
		t.Fatalf("cursor page returned no items: %s", env.Data)
	}
	if page.Pagination.NextCursor != nil {
		next = *page.Pagination.NextCursor
	}
	return page.Items[0].ID, page.Pagination.HasMore, next
}

// TestCorePlatformResourceAPIContractDualDialect 是 #64 的核心资源 API 契约与集成回归套件：
// 在 SQLite（以及设置 CONTAINIX_TEST_POSTGRES_DSN 时的 PostgreSQL 独立 schema）上使用真实
// identity/settings/authzadmin/authzengine/audit 服务与真实网关中间件，逐请求校验实际响应
// 符合生成的 OpenAPI 3.2 契约，并覆盖错误家族、分页/过滤/排序/游标、ETag/If-Match、批量、
// 认证/授权/审计真相与页面/API 共用 service 的数据一致性。
func TestCorePlatformResourceAPIContractDualDialect(t *testing.T) {
	testdb.EachDialect(t, func(t *testing.T, db *testdb.DB) {
		s := newCoreTestServer(t, db)
		if problems := contract.Default.CheckRouteCoverage(s.reg.Snapshot()); len(problems) != 0 {
			t.Fatalf("route/descriptor coverage problems: %v", problems)
		}

		// ---- 1. 公开认证、会话、个人资料与系统设置 ----
		preCSRF := identity.SessionCSRFToken("core-api-contract-preauth")
		preCookies := []*http.Cookie{{Name: identity.CSRFCookieName, Value: preCSRF}}
		publicWrite := func(body string) coreRequest {
			return coreRequest{
				body: body, contentType: "application/json",
				cookies: preCookies, csrf: preCSRF, origin: coreTestOrigin,
			}
		}
		adminPassword := "correct horse battery staple"
		_, env := s.expect(http.MethodPost, "/api/v1/auth/register", publicWrite(
			`{"email":"core-admin@example.com","password":"`+adminPassword+`","display_name":"Core Admin"}`), http.StatusCreated)
		var admin struct {
			ID string `json:"id"`
		}
		decodeCoreData(t, env, &admin)
		if admin.ID == "" {
			t.Fatal("register response missing user id")
		}
		// 非法 JSON 400、未知字段 422、重复邮箱 409。
		_, _ = s.expect(http.MethodPost, "/api/v1/auth/register", coreRequest{
			body: `{`, contentType: "application/json", cookies: preCookies, csrf: preCSRF, origin: coreTestOrigin,
		}, http.StatusBadRequest)
		_, _ = s.expect(http.MethodPost, "/api/v1/auth/register", publicWrite(
			`{"email":"x@example.com","password":"`+adminPassword+`","bogus":1}`), http.StatusUnprocessableEntity)
		// 未认证 401（会话路由无 Bearer 挑战）。
		_, _ = s.expect(http.MethodGet, "/api/v1/auth/me", coreRequest{}, http.StatusUnauthorized)

		loginRec, loginEnv := s.expect(http.MethodPost, "/api/v1/auth/login", publicWrite(
			`{"email":"core-admin@example.com","password":"`+adminPassword+`"}`), http.StatusOK)
		_ = loginEnv
		loginCookies := cookiesFrom(loginRec)
		adminSession := loginCookies[identity.SessionCookieName]
		adminCSRFCookie := loginCookies[identity.CSRFCookieName]
		if adminSession == nil || adminCSRFCookie == nil {
			t.Fatalf("admin login cookies missing: %v", loginCookies)
		}
		adminSessionToken := adminSession.Value
		adminCookies, adminCSRF := coreSessionCookies(adminSessionToken)
		_ = adminCookies
		adminGet := func(path string) (*httptest.ResponseRecorder, core.Envelope) {
			return s.expect(http.MethodGet, path, coreSessionGet(adminSessionToken), http.StatusOK)
		}

		// GET /auth/me 返回 ETag；PATCH /profile 校验 If-Match 与严格 JSON。
		meRec, _ := adminGet("/api/v1/auth/me")
		meETag := meRec.Header().Get("ETag")
		if meETag == "" {
			t.Fatal("/auth/me missing strong ETag")
		}
		_, env = s.expect(http.MethodPatch, "/api/v1/profile",
			coreJSONWrite(adminSessionToken, adminCSRF, `{"phone":"123"}`), http.StatusUnprocessableEntity)
		if fields := envelopeFields(t, env); len(fields) != 1 || fields[0].Field != "phone" || fields[0].Code != core.FieldUnknownField {
			t.Fatalf("profile unknown field errors = %+v", fields)
		}
		profileRec, _ := s.expect(http.MethodPatch, "/api/v1/profile",
			func() coreRequest {
				opts := coreJSONWrite(adminSessionToken, adminCSRF, `{"display_name":"Core Admin Two"}`)
				opts.headers = map[string]string{"If-Match": meETag}
				return opts
			}(), http.StatusOK)
		profileETag := profileRec.Header().Get("ETag")
		if profileETag == "" || profileETag == meETag {
			t.Fatalf("profile PATCH ETag = %q (previous %q)", profileETag, meETag)
		}
		staleProfile := coreJSONWrite(adminSessionToken, adminCSRF, `{"display_name":"Stale"}`)
		staleProfile.headers = map[string]string{"If-Match": meETag}
		_, _ = s.expect(http.MethodPatch, "/api/v1/profile", staleProfile, http.StatusPreconditionFailed)

		// 设置：GET ETag -> 缺失 If-Match 428、弱/非法 412、错版本 409、正确 200、过期 409。
		settingsRec, _ := adminGet("/api/v1/settings")
		settingsETag := settingsRec.Header().Get("ETag")
		if settingsETag == "" {
			t.Fatal("GET /settings missing ETag")
		}
		patchSettings := func(ifMatch, body string) coreRequest {
			opts := coreJSONWrite(adminSessionToken, adminCSRF, body)
			if ifMatch != "" {
				opts.headers = map[string]string{"If-Match": ifMatch}
			}
			return opts
		}
		_, _ = s.expect(http.MethodPatch, "/api/v1/settings",
			patchSettings("", `{"system_name":"Core API"}`), http.StatusPreconditionRequired)
		_, _ = s.expect(http.MethodPatch, "/api/v1/settings",
			patchSettings(`W/"1"`, `{"system_name":"Core API"}`), http.StatusPreconditionFailed)
		_, _ = s.expect(http.MethodPatch, "/api/v1/settings",
			patchSettings(`"9"`, `{"system_name":"Core API"}`), http.StatusConflict)
		settingsPatchRec, _ := s.expect(http.MethodPatch, "/api/v1/settings",
			patchSettings(settingsETag, `{"system_name":"Core API"}`), http.StatusOK)
		newSettingsETag := settingsPatchRec.Header().Get("ETag")
		if newSettingsETag == "" || newSettingsETag == settingsETag {
			t.Fatalf("settings PATCH ETag = %q (previous %q)", newSettingsETag, settingsETag)
		}
		_, _ = s.expect(http.MethodPatch, "/api/v1/settings",
			patchSettings(settingsETag, `{"system_name":"Stale"}`), http.StatusConflict)
		settingsAfter, _ := adminGet("/api/v1/settings")
		if settingsAfter.Header().Get("ETag") != newSettingsETag ||
			!strings.Contains(settingsAfter.Body.String(), `"system_name":"Core API"`) {
			t.Fatalf("settings GET after PATCH did not reflect update: %s", settingsAfter.Body.String())
		}
		pubRec, pubEnv := s.expect(http.MethodGet, "/api/v1/settings/public", coreRequest{}, http.StatusOK)
		_ = pubRec
		var publicData map[string]json.RawMessage
		decodeCoreData(t, pubEnv, &publicData)
		if len(publicData) != 6 {
			t.Fatalf("public settings keys = %d, want 6: %s", len(publicData), pubEnv.Data)
		}
		for _, forbidden := range []string{"modules", "security", "agent", "updated_by", "logo_path", "background_path"} {
			if strings.Contains(string(pubEnv.Data), `"`+forbidden+`"`) {
				t.Fatalf("public settings leaked %q: %s", forbidden, pubEnv.Data)
			}
		}

		// ---- 2. 管理后台用户：分页/过滤/排序、ETag、启停与重置密码 ----
		memberPassword := "core member password phrase"
		memberCreateBody := fmt.Sprintf(`{"email":"core-member@example.com","password":%q,"display_name":"Core Member"}`, memberPassword)
		memberCreateRec, memberCreateEnv := s.expect(http.MethodPost, "/api/v1/users",
			coreJSONWrite(adminSessionToken, adminCSRF, memberCreateBody), http.StatusCreated)
		if memberCreateRec.Header().Get("ETag") == "" || memberCreateRec.Header().Get("Location") == "" {
			t.Fatalf("POST /users missing ETag/Location headers: %v", memberCreateRec.Header())
		}
		if strings.Contains(memberCreateRec.Body.String(), memberPassword) || strings.Contains(memberCreateRec.Body.String(), "password_hash") {
			t.Fatalf("POST /users leaked secret material: %s", memberCreateRec.Body.String())
		}
		var member struct {
			ID string `json:"id"`
		}
		decodeCoreData(t, memberCreateEnv, &member)
		if member.ID == "" {
			t.Fatal("created member missing id")
		}
		_, _ = s.expect(http.MethodPost, "/api/v1/users",
			coreJSONWrite(adminSessionToken, adminCSRF, memberCreateBody), http.StatusConflict)
		// 415/400/422 错误家族。
		noCT := coreSessionWrite(adminSessionToken, adminCSRF)
		noCT.body = `{}`
		_, _ = s.expect(http.MethodPost, "/api/v1/users", noCT, http.StatusUnsupportedMediaType)
		_, _ = s.expect(http.MethodPost, "/api/v1/users",
			coreJSONWrite(adminSessionToken, adminCSRF, `{`), http.StatusBadRequest)
		_, _ = s.expect(http.MethodPost, "/api/v1/users",
			coreJSONWrite(adminSessionToken, adminCSRF, `{"email":"bad","password":"short","bogus":1}`), http.StatusUnprocessableEntity)

		usersRec, usersEnv := adminGet("/api/v1/users?limit=1&offset=0&sort=email&status=active&q=example")
		_ = usersRec
		var usersPage struct {
			Items      []json.RawMessage     `json:"items"`
			Pagination core.OffsetPagination `json:"pagination"`
		}
		decodeCoreData(t, usersEnv, &usersPage)
		if usersPage.Pagination.Mode != core.PaginationModeOffset || usersPage.Pagination.Limit != 1 ||
			len(usersPage.Items) != 1 || usersPage.Pagination.Total < 2 || !usersPage.Pagination.HasMore {
			t.Fatalf("users pagination = %+v items=%d", usersPage.Pagination, len(usersPage.Items))
		}
		for _, badPath := range []string{
			"/api/v1/users?limit=1&offset=10000",
			"/api/v1/users?sort=-id",
			"/api/v1/users?bogus=1",
		} {
			rec, badEnv := s.do(http.MethodGet, badPath, coreSessionGet(adminSessionToken)), core.Envelope{}
			if rec.Code != http.StatusUnprocessableEntity {
				t.Fatalf("GET %s = %d body=%s", badPath, rec.Code, rec.Body.String())
			}
			s.validate(http.MethodGet, badPath, rec)
			if err := json.Unmarshal(rec.Body.Bytes(), &badEnv); err != nil || badEnv.Code != core.CodeValidationError {
				t.Fatalf("GET %s envelope = %+v err=%v", badPath, badEnv, err)
			}
		}
		memberDetailRec, _ := adminGet("/api/v1/users/" + member.ID)
		memberETag := memberDetailRec.Header().Get("ETag")
		if memberETag == "" {
			t.Fatal("GET /users/{id} missing ETag")
		}
		_, notFoundEnv := s.expect(http.MethodGet, "/api/v1/users/"+core.MustUUIDv7().String(),
			coreSessionGet(adminSessionToken), http.StatusNotFound)
		if notFoundEnv.Code != core.CodeNotFound || notFoundEnv.Message != "Not found." || len(notFoundEnv.Data) != 0 {
			t.Fatalf("404 anti-enumeration envelope = %+v", notFoundEnv)
		}
		badPatch := coreJSONWrite(adminSessionToken, adminCSRF, `{"display_name":"Member Two"}`)
		badPatch.headers = map[string]string{"If-Match": `"wrong"`}
		_, _ = s.expect(http.MethodPatch, "/api/v1/users/"+member.ID, badPatch, http.StatusPreconditionFailed)
		memberPatchRec, _ := s.expect(http.MethodPatch, "/api/v1/users/"+member.ID,
			func() coreRequest {
				opts := coreJSONWrite(adminSessionToken, adminCSRF, `{"display_name":"Member Two"}`)
				opts.headers = map[string]string{"If-Match": memberETag}
				return opts
			}(), http.StatusOK)
		if memberPatchRec.Header().Get("ETag") == "" || memberPatchRec.Header().Get("ETag") == memberETag {
			t.Fatalf("PATCH /users/{id} ETag = %q previous %q", memberPatchRec.Header().Get("ETag"), memberETag)
		}

		// 普通用户登录：无平台角色访问管理列表 403（并产生 authorization.denied 审计）。
		memberLoginRec, _ := s.expect(http.MethodPost, "/api/v1/auth/login", publicWrite(
			`{"email":"core-member@example.com","password":"`+memberPassword+`"}`), http.StatusOK)
		memberSession := cookiesFrom(memberLoginRec)[identity.SessionCookieName]
		if memberSession == nil {
			t.Fatal("member login missing session cookie")
		}
		_, _ = s.expect(http.MethodGet, "/api/v1/users",
			coreSessionGet(memberSession.Value), http.StatusForbidden)

		// CSRF 缺失 403（无副作用），密码重置后旧会话即时失效。
		noCSRF := coreSessionWrite(adminSessionToken, adminCSRF)
		noCSRF.csrf = ""
		noCSRF.body = `{"name":"No CSRF Team"}`
		noCSRF.contentType = "application/json"
		_, _ = s.expect(http.MethodPost, "/api/v1/teams", noCSRF, http.StatusForbidden)

		_, _ = s.expect(http.MethodPost, "/api/v1/users/"+member.ID+"/disable",
			coreSessionWrite(adminSessionToken, adminCSRF), http.StatusOK)
		_, _ = s.expect(http.MethodGet, "/api/v1/auth/me",
			coreSessionGet(memberSession.Value), http.StatusUnauthorized)
		_, _ = s.expect(http.MethodPost, "/api/v1/users/"+member.ID+"/enable",
			coreSessionWrite(adminSessionToken, adminCSRF), http.StatusOK)
		_, _ = s.expect(http.MethodGet, "/api/v1/auth/me",
			coreSessionGet(memberSession.Value), http.StatusUnauthorized)
		newMemberPassword := "core member password reset by admin"
		_, _ = s.expect(http.MethodPost, "/api/v1/users/"+member.ID+"/reset-password",
			coreJSONWrite(adminSessionToken, adminCSRF, fmt.Sprintf(`{"new_password":%q}`, newMemberPassword)),
			http.StatusNoContent)

		// ---- 3. 团队、成员与角色 ----
		noTeamCT := coreSessionWrite(adminSessionToken, adminCSRF)
		noTeamCT.body = `{"name":"Core Team"}`
		_, _ = s.expect(http.MethodPost, "/api/v1/teams", noTeamCT, http.StatusUnsupportedMediaType)
		_, _ = s.expect(http.MethodPost, "/api/v1/teams",
			coreJSONWrite(adminSessionToken, adminCSRF, `{`), http.StatusBadRequest)
		_, _ = s.expect(http.MethodPost, "/api/v1/teams",
			coreJSONWrite(adminSessionToken, adminCSRF, `{"name":"Core Team","bogus":true}`), http.StatusUnprocessableEntity)
		teamCreateRec, teamCreateEnv := s.expect(http.MethodPost, "/api/v1/teams",
			coreJSONWrite(adminSessionToken, adminCSRF, `{"name":"Core Team","description":"core"}`), http.StatusCreated)
		if teamCreateRec.Header().Get("ETag") == "" || !strings.HasPrefix(teamCreateRec.Header().Get("Location"), "/api/v1/teams/") {
			t.Fatalf("POST /teams headers = %v", teamCreateRec.Header())
		}
		var team struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		}
		decodeCoreData(t, teamCreateEnv, &team)
		if team.ID == "" {
			t.Fatal("team missing id")
		}
		teamID := team.ID
		_, _ = s.expect(http.MethodPost, "/api/v1/teams",
			coreJSONWrite(adminSessionToken, adminCSRF, `{"name":"Core Team"}`), http.StatusConflict)

		_, teamsEnv := adminGet("/api/v1/teams?limit=10&offset=0")
		var teamsPage struct {
			Items      []json.RawMessage     `json:"items"`
			Pagination core.OffsetPagination `json:"pagination"`
		}
		decodeCoreData(t, teamsEnv, &teamsPage)
		if teamsPage.Pagination.Mode != core.PaginationModeOffset || len(teamsPage.Items) != 1 {
			t.Fatalf("teams pagination = %+v items=%d", teamsPage.Pagination, len(teamsPage.Items))
		}
		_, _ = s.expect(http.MethodGet, "/api/v1/teams?limit=10&bogus=1",
			coreSessionGet(adminSessionToken), http.StatusUnprocessableEntity)
		teamGetRec, _ := adminGet("/api/v1/teams/" + teamID)
		teamETag := teamGetRec.Header().Get("ETag")
		if teamETag == "" {
			t.Fatal("GET /teams/{id} missing ETag")
		}
		badTeamPatch := coreJSONWrite(adminSessionToken, adminCSRF, `{"description":"stale"}`)
		badTeamPatch.headers = map[string]string{"If-Match": `"stale"`}
		_, _ = s.expect(http.MethodPatch, "/api/v1/teams/"+teamID, badTeamPatch, http.StatusPreconditionFailed)
		teamPatch := coreJSONWrite(adminSessionToken, adminCSRF, `{"description":"updated"}`)
		teamPatch.headers = map[string]string{"If-Match": teamETag}
		teamPatchRec, _ := s.expect(http.MethodPatch, "/api/v1/teams/"+teamID, teamPatch, http.StatusOK)
		if teamPatchRec.Header().Get("ETag") == "" || teamPatchRec.Header().Get("ETag") == teamETag {
			t.Fatalf("PATCH /teams/{id} ETag = %q previous %q", teamPatchRec.Header().Get("ETag"), teamETag)
		}
		_, _ = s.expect(http.MethodGet, "/api/v1/teams/"+core.MustUUIDv7().String(),
			coreSessionGet(adminSessionToken), http.StatusNotFound)

		_, _ = s.expect(http.MethodPost, "/api/v1/teams/"+teamID+"/members",
			coreJSONWrite(adminSessionToken, adminCSRF, fmt.Sprintf(`{"user_id":%q,"role":"owner"}`, admin.ID)),
			http.StatusCreated)
		_, _ = s.expect(http.MethodPost, "/api/v1/teams/"+teamID+"/members",
			coreJSONWrite(adminSessionToken, adminCSRF, fmt.Sprintf(`{"user_id":%q}`, member.ID)),
			http.StatusCreated)

		roleCreateRec, roleCreateEnv := s.expect(http.MethodPost, "/api/v1/roles",
			coreJSONWrite(adminSessionToken, adminCSRF,
				`{"name":"Core Reader","description":"reader","permissions":["settings:read"]}`), http.StatusCreated)
		if roleCreateRec.Header().Get("ETag") == "" || roleCreateRec.Header().Get("Location") == "" {
			t.Fatalf("POST /roles headers = %v", roleCreateRec.Header())
		}
		var role struct {
			ID string `json:"id"`
		}
		decodeCoreData(t, roleCreateEnv, &role)
		if role.ID == "" {
			t.Fatal("role missing id")
		}
		roleID := role.ID
		_, _ = s.expect(http.MethodPost, "/api/v1/roles",
			coreJSONWrite(adminSessionToken, adminCSRF, `{"name":"Bad Role","permissions":["bogus:action"]}`),
			http.StatusUnprocessableEntity)
		_, rolesEnv := adminGet("/api/v1/roles?limit=10&offset=0")
		var rolesPage struct {
			Items      []json.RawMessage     `json:"items"`
			Pagination core.OffsetPagination `json:"pagination"`
		}
		decodeCoreData(t, rolesEnv, &rolesPage)
		if rolesPage.Pagination.Mode != core.PaginationModeOffset || len(rolesPage.Items) == 0 {
			t.Fatalf("roles pagination = %+v items=%d", rolesPage.Pagination, len(rolesPage.Items))
		}
		roleGetRec, _ := adminGet("/api/v1/roles/" + roleID)
		roleETag := roleGetRec.Header().Get("ETag")
		if roleETag == "" {
			t.Fatal("GET /roles/{id} missing ETag")
		}
		badRolePatch := coreJSONWrite(adminSessionToken, adminCSRF, `{"description":"nope"}`)
		badRolePatch.headers = map[string]string{"If-Match": `"wrong"`}
		_, _ = s.expect(http.MethodPatch, "/api/v1/roles/"+roleID, badRolePatch, http.StatusPreconditionFailed)
		rolePatch := coreJSONWrite(adminSessionToken, adminCSRF, `{"description":"reader updated"}`)
		rolePatch.headers = map[string]string{"If-Match": roleETag}
		rolePatchRec, _ := s.expect(http.MethodPatch, "/api/v1/roles/"+roleID, rolePatch, http.StatusOK)
		roleETag = rolePatchRec.Header().Get("ETag")
		if roleETag == "" {
			t.Fatal("PATCH /roles/{id} missing ETag")
		}
		badRoleDelete := coreSessionWrite(adminSessionToken, adminCSRF)
		badRoleDelete.headers = map[string]string{"If-Match": `"wrong"`}
		_, _ = s.expect(http.MethodDelete, "/api/v1/roles/"+roleID, badRoleDelete, http.StatusPreconditionFailed)
		roleDelete := coreSessionWrite(adminSessionToken, adminCSRF)
		roleDelete.headers = map[string]string{"If-Match": roleETag}
		_, _ = s.expect(http.MethodDelete, "/api/v1/roles/"+roleID, roleDelete, http.StatusNoContent)
		_, _ = s.expect(http.MethodGet, "/api/v1/roles/"+roleID,
			coreSessionGet(adminSessionToken), http.StatusNotFound)

		// ---- 4. 环境标签、授权边、限时例外、标签批量授权与对象归属/共享 ----
		env1 := s.seedEnvironment("core-env-1")
		env2 := s.seedEnvironment("core-env-2")
		tagsGetRec, tagsGetEnv := adminGet("/api/v1/environments/" + env1 + "/tags")
		tagsETag := tagsGetRec.Header().Get("ETag")
		if tagsETag == "" || !strings.Contains(string(tagsGetEnv.Data), `"tags":[]`) {
			t.Fatalf("GET env tags = etag %q data %s", tagsETag, tagsGetEnv.Data)
		}
		putTags := func(ifMatch, body string) coreRequest {
			opts := coreJSONWrite(adminSessionToken, adminCSRF, body)
			if ifMatch != "" {
				opts.headers = map[string]string{"If-Match": ifMatch}
			}
			return opts
		}
		_, _ = s.expect(http.MethodPut, "/api/v1/environments/"+env1+"/tags",
			putTags("", `{"tags":["Prod","EU"]}`), http.StatusPreconditionRequired)
		_, _ = s.expect(http.MethodPut, "/api/v1/environments/"+env1+"/tags",
			putTags(`"wrong"`, `{"tags":["Prod","EU"]}`), http.StatusPreconditionFailed)
		putTagsRec, _ := s.expect(http.MethodPut, "/api/v1/environments/"+env1+"/tags",
			putTags(tagsETag, `{"tags":["Prod","EU"]}`), http.StatusOK)
		newTagsETag := putTagsRec.Header().Get("ETag")
		if newTagsETag == "" || newTagsETag == tagsETag ||
			!strings.Contains(putTagsRec.Body.String(), `"tags":["eu","prod"]`) {
			t.Fatalf("PUT env tags = etag %q body=%s", newTagsETag, putTagsRec.Body.String())
		}
		_, _ = s.expect(http.MethodPut, "/api/v1/environments/"+env1+"/tags",
			putTags(tagsETag, `{"tags":["stale"]}`), http.StatusPreconditionFailed)
		env2TagsRec, _ := adminGet("/api/v1/environments/" + env2 + "/tags")
		_, _ = s.expect(http.MethodPut, "/api/v1/environments/"+env2+"/tags",
			putTags(env2TagsRec.Header().Get("ETag"), `{"tags":["prod"]}`), http.StatusOK)

		grantBody := fmt.Sprintf(`{"subject_type":"team","subject_id":%q,"permission":"environment:read"}`, teamID)
		grantCreateRec, grantCreateEnv := s.expect(http.MethodPost, "/api/v1/environments/"+env1+"/grants",
			coreJSONWrite(adminSessionToken, adminCSRF, grantBody), http.StatusCreated)
		if grantCreateRec.Header().Get("Location") == "" {
			t.Fatalf("POST grant missing Location: %v", grantCreateRec.Header())
		}
		var grant struct {
			ID string `json:"id"`
		}
		decodeCoreData(t, grantCreateEnv, &grant)
		_, _ = s.expect(http.MethodPost, "/api/v1/environments/"+env1+"/grants",
			coreJSONWrite(adminSessionToken, adminCSRF, grantBody), http.StatusConflict)
		_, _ = s.expect(http.MethodPost, "/api/v1/environments/"+env1+"/grants",
			coreJSONWrite(adminSessionToken, adminCSRF,
				fmt.Sprintf(`{"subject_type":"team","subject_id":%q,"permission":"environment:bogus"}`, teamID)),
			http.StatusUnprocessableEntity)
		_, grantsEnv := adminGet("/api/v1/environments/" + env1 + "/grants?limit=1&offset=0")
		var grantsPage struct {
			Items      []json.RawMessage     `json:"items"`
			Pagination core.OffsetPagination `json:"pagination"`
		}
		decodeCoreData(t, grantsEnv, &grantsPage)
		if grantsPage.Pagination.Mode != core.PaginationModeOffset || len(grantsPage.Items) != 1 {
			t.Fatalf("grants pagination = %+v items=%d", grantsPage.Pagination, len(grantsPage.Items))
		}

		expires := core.Millis(core.NowMillis()).Add(time.Hour).Format()
		excBody := fmt.Sprintf(`{"subject_type":"team","subject_id":%q,"permission":"environment:read","reason":"core audit","expires_at":%q}`,
			teamID, expires)
		excCreateRec, excCreateEnv := s.expect(http.MethodPost, "/api/v1/environments/"+env1+"/exceptions",
			coreJSONWrite(adminSessionToken, adminCSRF, excBody), http.StatusCreated)
		if excCreateRec.Header().Get("Location") == "" {
			t.Fatalf("POST exception missing Location: %v", excCreateRec.Header())
		}
		var exception struct {
			ID string `json:"id"`
		}
		decodeCoreData(t, excCreateEnv, &exception)
		_, _ = s.expect(http.MethodPost, "/api/v1/environments/"+env1+"/exceptions",
			coreJSONWrite(adminSessionToken, adminCSRF,
				fmt.Sprintf(`{"subject_type":"team","subject_id":%q,"permission":"environment:read","reason":"past","expires_at":"2020-01-01T00:00:00.000Z"}`, teamID)),
			http.StatusUnprocessableEntity)
		_, exceptionsEnv := adminGet("/api/v1/environments/" + env1 + "/exceptions?limit=1&offset=0")
		var exceptionsPage struct {
			Items      []json.RawMessage     `json:"items"`
			Pagination core.OffsetPagination `json:"pagination"`
		}
		decodeCoreData(t, exceptionsEnv, &exceptionsPage)
		if exceptionsPage.Pagination.Mode != core.PaginationModeOffset || len(exceptionsPage.Items) != 1 {
			t.Fatalf("exceptions pagination = %+v items=%d", exceptionsPage.Pagination, len(exceptionsPage.Items))
		}
		_, _ = s.expect(http.MethodDelete, "/api/v1/environments/"+env1+"/exceptions/"+exception.ID,
			coreSessionWrite(adminSessionToken, adminCSRF), http.StatusNoContent)
		_, _ = s.expect(http.MethodDelete, "/api/v1/environments/"+env1+"/exceptions/"+exception.ID,
			coreSessionWrite(adminSessionToken, adminCSRF), http.StatusNoContent)

		batchBody := fmt.Sprintf(`{"tags":["prod"],"subject_type":"team","subject_id":%q,"permission":"environment:use","action":"grant"}`, teamID)
		_, batchEnv := s.expect(http.MethodPost, "/api/v1/environments/"+env1+"/grants/batch",
			coreJSONWrite(adminSessionToken, adminCSRF, batchBody), http.StatusOK)
		var batchResult struct {
			Items []struct {
				ID     string `json:"id"`
				Status string `json:"status"`
			} `json:"items"`
			Summary struct {
				Total     int `json:"total"`
				Succeeded int `json:"succeeded"`
				Failed    int `json:"failed"`
			} `json:"summary"`
		}
		decodeCoreData(t, batchEnv, &batchResult)
		if batchResult.Summary.Total != 2 || batchResult.Summary.Succeeded != 2 || batchResult.Summary.Failed != 0 {
			t.Fatalf("batch grant summary = %+v items=%+v", batchResult.Summary, batchResult.Items)
		}
		_, _ = s.expect(http.MethodPost, "/api/v1/environments/"+env1+"/grants/batch",
			coreJSONWrite(adminSessionToken, adminCSRF,
				fmt.Sprintf(`{"tags":[],"subject_type":"team","subject_id":%q,"permission":"environment:use","action":"grant"}`, teamID)),
			http.StatusUnprocessableEntity)
		revokeBatch := strings.Replace(batchBody, `"action":"grant"`, `"action":"revoke"`, 1)
		_, _ = s.expect(http.MethodPost, "/api/v1/environments/"+env1+"/grants/batch",
			coreJSONWrite(adminSessionToken, adminCSRF, revokeBatch), http.StatusOK)
		_, _ = s.expect(http.MethodDelete, "/api/v1/environments/"+env1+"/grants/"+grant.ID,
			coreSessionWrite(adminSessionToken, adminCSRF), http.StatusNoContent)
		_, _ = s.expect(http.MethodDelete, "/api/v1/environments/"+env1+"/grants/"+grant.ID,
			coreSessionWrite(adminSessionToken, adminCSRF), http.StatusNotFound)

		objectID := "core-object-1"
		claimPath := "/api/v1/docker/" + env1 + "/objects/container/" + objectID + "/claim"
		claimOpts := coreSessionWrite(adminSessionToken, adminCSRF)
		claimOpts.csrf = adminCSRF
		_, _ = s.expect(http.MethodPost, claimPath, claimOpts, http.StatusOK)
		_, sharesEnv := adminGet("/api/v1/docker/" + env1 + "/objects/container/" + objectID + "/shares?limit=1&offset=0")
		var sharesPage struct {
			Items      []json.RawMessage     `json:"items"`
			Pagination core.OffsetPagination `json:"pagination"`
		}
		decodeCoreData(t, sharesEnv, &sharesPage)
		if sharesPage.Pagination.Mode != core.PaginationModeOffset || len(sharesPage.Items) != 0 {
			t.Fatalf("shares pagination = %+v items=%d", sharesPage.Pagination, len(sharesPage.Items))
		}
		shareBody := fmt.Sprintf(`{"grantee_type":"user","grantee_id":%q,"permission":"reference"}`, member.ID)
		shareRec, shareEnv := s.expect(http.MethodPost,
			"/api/v1/docker/"+env1+"/objects/container/"+objectID+"/shares",
			coreJSONWrite(adminSessionToken, adminCSRF, shareBody), http.StatusCreated)
		if shareRec.Header().Get("Location") == "" {
			t.Fatalf("POST share missing Location: %v", shareRec.Header())
		}
		var share struct {
			ID string `json:"id"`
		}
		decodeCoreData(t, shareEnv, &share)
		_, _ = s.expect(http.MethodPost, "/api/v1/docker/"+env1+"/objects/container/"+objectID+"/shares",
			coreJSONWrite(adminSessionToken, adminCSRF, shareBody), http.StatusConflict)
		_, _ = s.expect(http.MethodDelete, "/api/v1/docker/"+env1+"/objects/container/"+objectID+"/shares/"+share.ID,
			coreSessionWrite(adminSessionToken, adminCSRF), http.StatusNoContent)
		_, _ = s.expect(http.MethodDelete, "/api/v1/docker/"+env1+"/objects/container/"+objectID+"/shares/"+share.ID,
			coreSessionWrite(adminSessionToken, adminCSRF), http.StatusNotFound)
		_, _ = s.expect(http.MethodGet, "/api/v1/docker/"+env1+"/objects/container/missing/shares",
			coreSessionGet(adminSessionToken), http.StatusNotFound)

		// ---- 5. API Key：明文仅一次、会话限定、Bearer 使用与吊销 ----
		keyCreateRec, keyCreateEnv := s.expect(http.MethodPost, "/api/v1/apikeys",
			coreJSONWrite(adminSessionToken, adminCSRF, `{"name":"core-api-key"}`), http.StatusCreated)
		if keyCreateRec.Header().Get("Cache-Control") != core.CacheControlNoStore ||
			keyCreateRec.Header().Get("Location") != "/api/v1/apikeys" {
			t.Fatalf("POST /apikeys headers = %v", keyCreateRec.Header())
		}
		var createdKey struct {
			ID    string `json:"id"`
			Token string `json:"token"`
		}
		decodeCoreData(t, keyCreateEnv, &createdKey)
		if createdKey.ID == "" || !strings.HasPrefix(createdKey.Token, "cnx_") || len(createdKey.Token) != 47 {
			t.Fatalf("created key = %+v", createdKey)
		}
		keyListRec, _ := adminGet("/api/v1/apikeys?scope=personal&limit=1&offset=0")
		if strings.Contains(keyListRec.Body.String(), createdKey.Token) ||
			strings.Contains(keyListRec.Body.String(), "token_hash") {
			t.Fatalf("GET /apikeys leaked secret: %s", keyListRec.Body.String())
		}
		_, _ = s.expect(http.MethodGet,
			"/api/v1/apikeys?scope=personal&team_id="+core.MustUUIDv7().String(),
			coreSessionGet(adminSessionToken), http.StatusUnprocessableEntity)
		// API Key 不能管理密钥（路由 auth=session 且仅接受会话 Cookie）。
		_, _ = s.expect(http.MethodGet, "/api/v1/apikeys", coreRequest{bearer: createdKey.Token}, http.StatusUnauthorized)
		// 个人密钥继承持有人实时权限，可读取设置。
		_, _ = s.expect(http.MethodGet, "/api/v1/settings", coreRequest{bearer: createdKey.Token}, http.StatusOK)
		_, _ = s.expect(http.MethodDelete, "/api/v1/apikeys/"+createdKey.ID,
			coreSessionWrite(adminSessionToken, adminCSRF), http.StatusNoContent)
		_, _ = s.expect(http.MethodGet, "/api/v1/settings", coreRequest{bearer: createdKey.Token}, http.StatusUnauthorized)
		_, _ = s.expect(http.MethodDelete, "/api/v1/apikeys/"+createdKey.ID,
			coreSessionWrite(adminSessionToken, adminCSRF), http.StatusConflict)

		// ---- 6. 审计查询：游标分页、绑定、详情、枚举、导出与审计真相 ----
		auditPageRec, auditPageEnv := adminGet("/api/v1/audit?limit=1")
		_ = auditPageRec
		firstAuditID, hasMore, nextCursor := s.lastPageID(t, auditPageEnv)
		if !hasMore || nextCursor == "" {
			t.Fatalf("audit first page did not issue next cursor: %s", auditPageEnv.Data)
		}
		_, auditPage2Env := adminGet("/api/v1/audit?limit=1&cursor=" + url.QueryEscape(nextCursor))
		secondAuditID, _, _ := s.lastPageID(t, auditPage2Env)
		if secondAuditID == firstAuditID {
			t.Fatalf("audit second page repeated first item %s", firstAuditID)
		}
		// 游标绑定 limit/过滤：复用下一页游标但改变 limit 或过滤必须 400 INVALID_CURSOR。
		for _, path := range []string{
			"/api/v1/audit?limit=2&cursor=" + url.QueryEscape(nextCursor),
			"/api/v1/audit?limit=1&action=team.created&cursor=" + url.QueryEscape(nextCursor),
			"/api/v1/audit?cursor=not+valid!",
		} {
			rec := s.do(http.MethodGet, path, coreSessionGet(adminSessionToken))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("GET %s = %d body=%s, want 400", path, rec.Code, rec.Body.String())
			}
			s.validate(http.MethodGet, path, rec)
			var badEnv core.Envelope
			if err := json.Unmarshal(rec.Body.Bytes(), &badEnv); err != nil || badEnv.Code != core.CodeInvalidCursor {
				t.Fatalf("GET %s envelope = %+v err=%v", path, badEnv, err)
			}
		}
		_, _ = s.expect(http.MethodGet, "/api/v1/audit?bogus=1",
			coreSessionGet(adminSessionToken), http.StatusUnprocessableEntity)
		detailRec, detailEnv := adminGet("/api/v1/audit/" + firstAuditID)
		_ = detailRec
		var detail audit.LogDTO
		decodeCoreData(t, detailEnv, &detail)
		if detail.ID != firstAuditID {
			t.Fatalf("audit detail id = %q, want %q", detail.ID, firstAuditID)
		}
		_, _ = s.expect(http.MethodGet, "/api/v1/audit/"+core.MustUUIDv7().String(),
			coreSessionGet(adminSessionToken), http.StatusNotFound)
		_, actionsEnv := adminGet("/api/v1/audit/actions")
		var actionsData audit.ActionsData
		decodeCoreData(t, actionsEnv, &actionsData)
		if len(actionsData.Items) == 0 {
			t.Fatal("audit actions empty")
		}
		_, resourceTypesEnv := adminGet("/api/v1/audit/resource-types")
		var resourceTypes audit.ResourceTypesData
		decodeCoreData(t, resourceTypesEnv, &resourceTypes)
		if len(resourceTypes.Items) == 0 {
			t.Fatal("audit resource types empty")
		}
		exportRec := s.do(http.MethodGet, "/api/v1/audit/export?format=json", coreSessionGet(adminSessionToken))
		if exportRec.Code != http.StatusOK {
			t.Fatalf("GET /audit/export = %d body=%s", exportRec.Code, exportRec.Body.String())
		}
		s.validate(http.MethodGet, "/api/v1/audit/export?format=json", exportRec)
		var exported []audit.LogDTO
		if err := json.Unmarshal(exportRec.Body.Bytes(), &exported); err != nil || len(exported) == 0 {
			t.Fatalf("audit export json = %v body=%s", err, exportRec.Body.String())
		}

		// 审计真相：核心资源关键事件均已落库（SQLite/PostgreSQL 同断言）。
		for _, action := range []string{
			string(audit.ActionLoginSuccess),
			string(audit.ActionUserCreated),
			string(audit.ActionUserUpdated),
			string(audit.ActionUserDisabled),
			string(audit.ActionUserEnabled),
			string(audit.ActionUserPasswordReset),
			string(audit.ActionSettingsUpdated),
			string(audit.ActionTeamCreated),
			string(audit.ActionTeamUpdated),
			string(audit.ActionTeamMemberAdded),
			string(audit.ActionRoleCreated),
			string(audit.ActionRoleUpdated),
			string(audit.ActionRoleDeleted),
			string(audit.ActionEnvironmentTagsUpdated),
			string(audit.ActionEnvironmentGrantCreated),
			string(audit.ActionEnvironmentGrantDeleted),
			string(audit.ActionEnvironmentGrantBatchApplied),
			string(audit.ActionEnvironmentExceptionCreated),
			string(audit.ActionEnvironmentExceptionRevoked),
			string(audit.ActionObjectClaimed),
			string(audit.ActionObjectShareCreated),
			string(audit.ActionObjectShareRevoked),
			string(audit.ActionAPIKeyCreated),
			string(audit.ActionAPIKeyRevoked),
			string(audit.ActionAuthorizationDenied),
		} {
			if n := s.auditCount(action); n == 0 {
				t.Errorf("missing audit action %q", action)
			}
		}
		// 审计详情不泄露 API Key 明文、口令或哈希。
		rows, err := s.st.Query(s.ctx, "SELECT details FROM audit_logs WHERE action = ?", string(audit.ActionAPIKeyCreated))
		if err != nil {
			t.Fatalf("query api key audit details: %v", err)
		}
		for rows.Next() {
			var details string
			if err := rows.Scan(&details); err != nil {
				_ = rows.Close()
				t.Fatalf("scan api key audit details: %v", err)
			}
			if strings.Contains(details, createdKey.Token) || strings.Contains(details, "token_hash") {
				_ = rows.Close()
				t.Fatalf("api key created audit leaked secret: %s", details)
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			t.Fatalf("iterate api key audit details: %v", err)
		}
		_ = rows.Close()
		if strings.Contains(string(auditPageEnv.Data), createdKey.Token) ||
			strings.Contains(string(auditPageEnv.Data), adminPassword) ||
			strings.Contains(string(auditPageEnv.Data), memberPassword) {
			t.Fatalf("audit list leaked secret: %s", auditPageEnv.Data)
		}

		// ---- 7. 429 限流：统一外壳 + Retry-After，且不新增审计行 ----
		beforeRateLimit := s.totalAuditRows()
		s.limiter.setDeny(true, 7)
		rateRec, rateEnv := s.expect(http.MethodGet, "/api/v1/teams",
			coreSessionGet(adminSessionToken), http.StatusTooManyRequests)
		if rateEnv.Code != core.CodeRateLimitExceeded || rateRec.Header().Get("Retry-After") != "7" {
			t.Fatalf("429 = code %s Retry-After %q body=%s", rateEnv.Code, rateRec.Header().Get("Retry-After"), rateRec.Body.String())
		}
		s.limiter.setDeny(false, 0)
		if after := s.totalAuditRows(); after != beforeRateLimit {
			t.Fatalf("rate-limited request wrote audit rows: %d -> %d", beforeRateLimit, after)
		}
	})
}

// TestCoreResourceAPIContractConventions 断言核心资源在生成 OpenAPI 中的分页/并发/批量/
// 幂等/请求体上限与响应头声明约定，防止后续路由切片回归。
func TestCoreResourceAPIContractConventions(t *testing.T) {
	reg := httpx.NewRegistry(httpx.RegistryOptions{})
	if err := api.Register(reg); err != nil {
		t.Fatalf("api.Register: %v", err)
	}
	if problems := contract.Default.CheckRouteCoverage(reg.Snapshot()); len(problems) != 0 {
		t.Fatalf("route/descriptor coverage problems: %v", problems)
	}
	doc, err := contract.DocumentOf(reg.Snapshot())
	if err != nil {
		t.Fatalf("contract.DocumentOf: %v", err)
	}
	op := func(method, path string) contract.OperationSpec {
		t.Helper()
		ops, ok := doc.Paths[path]
		if !ok {
			t.Fatalf("missing path %s in OpenAPI", path)
		}
		spec, ok := ops[strings.ToLower(method)]
		if !ok {
			t.Fatalf("missing operation %s %s in OpenAPI", method, path)
		}
		return spec
	}
	if spec := op(http.MethodGet, "/api/v1/users"); spec.XPagination != "offset" ||
		spec.XIdempotency != "none" || spec.XConcurrency != "none" {
		t.Fatalf("GET /users conventions = %+v", spec)
	}
	if spec := op(http.MethodGet, "/api/v1/users"); len(spec.Parameters) < 6 {
		t.Fatalf("GET /users expected pagination/filter/sort parameters, got %+v", spec.Parameters)
	}
	if spec := op(http.MethodGet, "/api/v1/audit"); spec.XPagination != "cursor" ||
		spec.XConcurrency != "none" || spec.XIdempotency != "none" {
		t.Fatalf("GET /audit conventions = %+v", spec)
	}
	if spec := op(http.MethodPost, "/api/v1/environments/{envId}/grants/batch"); spec.XBatch != "atomic" ||
		spec.XConcurrency != "none" || spec.XIdempotency != "none" {
		t.Fatalf("grants batch conventions = %+v", spec)
	}
	if spec := op(http.MethodPatch, "/api/v1/settings"); spec.XConcurrency != "version_required" ||
		spec.XCSRF != "required" || spec.XIdempotency != "none" {
		t.Fatalf("PATCH /settings conventions = %+v", spec)
	}
	if spec := op(http.MethodPut, "/api/v1/environments/{envId}/tags"); spec.XConcurrency != "etag_required" ||
		spec.XIdempotency != "none" {
		t.Fatalf("PUT env tags conventions = %+v", spec)
	}
	if spec := op(http.MethodPost, "/api/v1/apikeys"); spec.XMaxBodyBytes != 64<<10 ||
		spec.XCSRF != "required" || spec.Security[0]["cookieSession"] == nil {
		t.Fatalf("POST /apikeys conventions = %+v", spec)
	}
	// POST /users 201 响应必须声明 Location 与强 ETag。
	userCreate := op(http.MethodPost, "/api/v1/users")
	resp, ok := userCreate.Responses["201"].(contract.ResponseSpec)
	if !ok {
		t.Fatalf("POST /users 201 response type = %T", userCreate.Responses["201"])
	}
	for _, header := range []string{"Location", "ETag"} {
		if _, ok := resp.Headers[header]; !ok {
			t.Fatalf("POST /users 201 response missing %s header declaration: %+v", header, resp.Headers)
		}
	}
	// 全部核心路由必须登记幂等/并发/分页/批量扩展且不误标 idempotency_key（当前无异步任务端点）。
	for path, ops := range doc.Paths {
		for method, spec := range ops {
			if spec.XIdempotency != "none" {
				t.Errorf("%s %s unexpectedly advertises idempotency=%q", method, path, spec.XIdempotency)
			}
			if spec.XRouteID == "" || spec.XOperationID != spec.OperationID {
				t.Errorf("%s %s missing x-containix-route-id/operation-id: %+v", method, path, spec)
			}
		}
	}
}

// errorAuditService 用于在真实 handler 上触发 500/503 错误家族并校验契约响应。
type errorAuditService struct {
	code core.Code
}

func (s errorAuditService) List(context.Context, audit.QueryFilter, httpx.Principal) (audit.ListData, *core.Error) {
	return audit.ListData{}, core.New(s.code)
}

func (s errorAuditService) Get(context.Context, string) (audit.LogDTO, *core.Error) {
	return audit.LogDTO{}, core.New(s.code)
}

func (s errorAuditService) Actions() audit.ActionsData {
	return audit.ActionsData{Items: []audit.ActionInfo{}}
}

func (s errorAuditService) ResourceTypes() audit.ResourceTypesData {
	return audit.ResourceTypesData{Items: []string{}}
}

func (s errorAuditService) Export(context.Context, audit.QueryFilter, string) (audit.ExportResult, *core.Error) {
	return audit.ExportResult{}, core.New(s.code)
}

func TestCoreAPIErrorFamiliesInternalAndUnavailableContract(t *testing.T) {
	// 未注入审计查询服务时所有 AUD-01 API 路由 fail-closed 503（不 panic / 不返回 500）。
	reg := httpx.NewRegistry(httpx.RegistryOptions{Services: httpx.GateServices{
		Authenticator: validAPIKeyAuth(),
		Authorizer:    authorizerFunc{},
	}})
	if err := api.Register(reg); err != nil {
		t.Fatalf("api.Register: %v", err)
	}
	doc, err := contract.DocumentOf(reg.Snapshot())
	if err != nil {
		t.Fatalf("contract.DocumentOf: %v", err)
	}
	h := httpx.New(httpx.Options{LogSampleRate: 0}).Wrap(reg)
	for _, path := range []string{
		"/api/v1/audit",
		"/api/v1/audit/" + core.MustUUIDv7().String(),
		"/api/v1/audit/actions",
		"/api/v1/audit/resource-types",
		"/api/v1/audit/export?format=json",
	} {
		req := httptest.NewRequest(http.MethodGet, coreTestOrigin+path, nil)
		req.Header.Set("Authorization", "Bearer cnx_test")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("GET %s without audit service = %d body=%s", path, rec.Code, rec.Body.String())
		}
		cleanPath, _, _ := strings.Cut(path, "?")
		if err := doc.ValidateResponse(contract.ResponseInput{
			Method: http.MethodGet, Path: cleanPath, Status: rec.Code,
			ContentType: rec.Header().Get("Content-Type"),
			Body:        rec.Body.Bytes(), Headers: rec.Header(),
		}); err != nil {
			t.Fatalf("GET %s 503 violates contract: %v body=%s", path, err, rec.Body.String())
		}
	}

	// 服务内部错误映射 500 INTERNAL_ERROR，不泄露内部细节。
	for _, tc := range []struct {
		name   string
		code   core.Code
		status int
	}{
		{"internal", core.CodeInternalError, http.StatusInternalServerError},
		{"unavailable", core.CodeServiceUnavailable, http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reg := httpx.NewRegistry(httpx.RegistryOptions{Services: httpx.GateServices{
				Authenticator: validAPIKeyAuth(),
				Authorizer:    authorizerFunc{},
			}})
			if err := api.Register(reg, api.WithAuditService(errorAuditService{code: tc.code})); err != nil {
				t.Fatalf("api.Register: %v", err)
			}
			doc, err := contract.DocumentOf(reg.Snapshot())
			if err != nil {
				t.Fatalf("contract.DocumentOf: %v", err)
			}
			h := httpx.New(httpx.Options{LogSampleRate: 0}).Wrap(reg)
			req := httptest.NewRequest(http.MethodGet, coreTestOrigin+"/api/v1/audit", nil)
			req.Header.Set("Authorization", "Bearer cnx_test")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.status {
				t.Fatalf("GET /audit = %d, want %d body=%s", rec.Code, tc.status, rec.Body.String())
			}
			if err := doc.ValidateResponse(contract.ResponseInput{
				Method: http.MethodGet, Path: "/api/v1/audit", Status: rec.Code,
				ContentType: rec.Header().Get("Content-Type"),
				Body:        rec.Body.Bytes(), Headers: rec.Header(),
			}); err != nil {
				t.Fatalf("response violates contract: %v body=%s", err, rec.Body.String())
			}
			var env core.Envelope
			if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil || env.Code != tc.code {
				t.Fatalf("envelope = %+v err=%v body=%s", env, err, rec.Body.String())
			}
		})
	}

	// 未注入 authzadmin / settings 服务时核心写端点同样 fail-closed 503。
	reg = httpx.NewRegistry(httpx.RegistryOptions{Services: httpx.GateServices{
		Authenticator: validSessionAuth(),
		Authorizer:    authorizerFunc{},
		CSRFValidator: allowAllCSRF{},
	}})
	if err := api.Register(reg); err != nil {
		t.Fatalf("api.Register: %v", err)
	}
	doc, err = contract.DocumentOf(reg.Snapshot())
	if err != nil {
		t.Fatalf("contract.DocumentOf: %v", err)
	}
	h = httpx.New(httpx.Options{LogSampleRate: 0}).Wrap(reg)
	cases := []struct {
		method, path, body string
	}{
		{http.MethodPost, "/api/v1/teams", `{"name":"Core"}`},
		{http.MethodGet, "/api/v1/settings", ""},
		{http.MethodGet, "/api/v1/apikeys", ""},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(tc.method, coreTestOrigin+tc.path, strings.NewReader(tc.body))
		req.AddCookie(&http.Cookie{Name: identity.SessionCookieName, Value: "session-secret"})
		if tc.body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s %s without service = %d body=%s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
		if err := doc.ValidateResponse(contract.ResponseInput{
			Method: tc.method, Path: tc.path, Status: rec.Code,
			ContentType: rec.Header().Get("Content-Type"),
			Body:        rec.Body.Bytes(), Headers: rec.Header(),
		}); err != nil {
			t.Fatalf("%s %s 503 violates contract: %v body=%s", tc.method, tc.path, err, rec.Body.String())
		}
	}
}

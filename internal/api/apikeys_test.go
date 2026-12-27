package api_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/imleafz/containix/internal/api"
	"github.com/imleafz/containix/internal/audit"
	"github.com/imleafz/containix/internal/authz"
	"github.com/imleafz/containix/internal/contract"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/crypto"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/settings"
	"github.com/imleafz/containix/internal/store"
	"github.com/imleafz/containix/internal/testutil/testdb"
)

type apiKeyCompositeAuth struct {
	session httpx.Authenticator
	apiKey  httpx.Authenticator
}

func (a apiKeyCompositeAuth) Authenticate(ctx context.Context, r *http.Request, meta httpx.RouteMeta, mode httpx.AuthMethod) (httpx.Principal, error) {
	switch mode {
	case httpx.AuthMethodSession:
		return a.session.Authenticate(ctx, r, meta, mode)
	case httpx.AuthMethodAPIKey:
		return a.apiKey.Authenticate(ctx, r, meta, mode)
	default:
		return httpx.Principal{}, httpx.ErrUnauthenticated
	}
}

type apiKeyAPIServer struct {
	t       *testing.T
	ctx     context.Context
	st      *store.Store
	svc     *identity.Service
	reg     *httpx.Registry
	handler http.Handler
	audit   *profileAuditRecorder
	gwAudit *auditRecorder
}

func newAPIKeyAPIServer(t *testing.T) *apiKeyAPIServer {
	t.Helper()
	st := testdb.SQLite(t).Open(t)
	suite, err := crypto.NewDefaultSuite("")
	if err != nil {
		t.Fatal(err)
	}
	auditRec := &profileAuditRecorder{}
	writer, err := audit.NewWriter(st, audit.WriterOptions{ReplicaID: "api-apikey-test"})
	if err != nil {
		t.Fatalf("audit.NewWriter: %v", err)
	}
	svc, err := identity.New(st, suite,
		identity.WithAuditSink(auditRec),
		identity.WithAuditWriter(writer),
	)
	if err != nil {
		t.Fatalf("identity.New: %v", err)
	}
	gwAudit := &auditRecorder{}
	gates := httpx.GateServices{
		Authenticator: apiKeyCompositeAuth{
			session: svc,
			apiKey:  identity.NewAPIKeyAuthenticator(svc),
		},
		CSRFValidator: identity.CSRFValidator{},
		Authorizer:    authorizerFunc{},
		AuditSink:     gwAudit,
	}
	settingsSvc, err := settings.NewService(st)
	if err != nil {
		t.Fatalf("settings.NewService: %v", err)
	}
	reg := httpx.NewRegistry(httpx.RegistryOptions{Services: gates})
	if err := api.RegisterWithServices(reg, svc, settingsSvc); err != nil {
		t.Fatalf("api.RegisterWithServices: %v", err)
	}
	h := httpx.New(httpx.Options{LogSampleRate: 0}).Wrap(reg)
	return &apiKeyAPIServer{t: t, ctx: context.Background(), st: st, svc: svc, reg: reg, handler: h, audit: auditRec, gwAudit: gwAudit}
}

func (s *apiKeyAPIServer) exec(query string, args ...any) {
	s.t.Helper()
	if _, err := s.st.Exec(s.ctx, query, args...); err != nil {
		s.t.Fatalf("exec %q: %v", query, err)
	}
}

func (s *apiKeyAPIServer) now() int64 {
	s.t.Helper()
	ms, err := s.st.CurrentMillis(s.ctx)
	if err != nil {
		s.t.Fatal(err)
	}
	return ms
}

func (s *apiKeyAPIServer) user(id, email string) {
	s.t.Helper()
	now := s.now()
	s.exec(`INSERT INTO users (id, email, display_name, password_hash, session_generation, is_active, created_at, updated_at)
		VALUES (?, ?, 'User', '', 1, 1, ?, ?)`, id, email, now, now)
}

func (s *apiKeyAPIServer) team(id string) {
	s.t.Helper()
	now := s.now()
	s.exec(`INSERT INTO teams (id, name, description, created_at, updated_at) VALUES (?, ?, '', ?, ?)`,
		id, "team-"+id, now, now)
}

func (s *apiKeyAPIServer) role(roleID, teamID string, template authz.TemplateKey, perms []string, builtin bool) {
	s.t.Helper()
	now := s.now()
	flag := 0
	if builtin {
		flag = 1
	}
	var teamArg any
	if teamID != "" {
		teamArg = teamID
	}
	s.exec(`INSERT INTO roles (id, team_id, template_key, name, description, is_builtin, created_at, updated_at)
		VALUES (?, ?, ?, ?, '', ?, ?, ?)`, roleID, teamArg, string(template), string(template), flag, now, now)
	for _, perm := range perms {
		s.exec(`INSERT INTO role_permissions (role_id, permission) VALUES (?, ?)`, roleID, perm)
	}
}

func (s *apiKeyAPIServer) assign(userID, roleID string) {
	s.t.Helper()
	s.exec(`INSERT INTO user_roles (user_id, role_id, assigned_by, created_at) VALUES (?, ?, NULL, ?)`, userID, roleID, s.now())
}

func (s *apiKeyAPIServer) member(teamID, userID, role string) {
	s.t.Helper()
	now := s.now()
	s.exec(`INSERT INTO team_members (team_id, user_id, role, source, identity_provider_id, created_at, updated_at)
		VALUES (?, ?, ?, 'manual', NULL, ?, ?)`, teamID, userID, role, now, now)
}

func (s *apiKeyAPIServer) login(userID string) (sessionToken, csrfToken string) {
	s.t.Helper()
	session, appErr := s.svc.IssueSession(s.ctx, userID)
	if appErr != nil {
		s.t.Fatalf("IssueSession: %v", appErr)
	}
	return session.Token, identity.SessionCSRFToken(session.Token)
}

type apiKeyRequestOpts struct {
	body       string
	cookies    []*http.Cookie
	csrf       string
	authHeader string
	remoteAddr string
}

func (s *apiKeyAPIServer) do(method, path string, opts apiKeyRequestOpts) *httptest.ResponseRecorder {
	s.t.Helper()
	var req *http.Request
	if opts.body != "" {
		req = httptest.NewRequest(method, "http://app.example.com"+path, strings.NewReader(opts.body))
	} else {
		req = httptest.NewRequest(method, "http://app.example.com"+path, nil)
	}
	if opts.body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for _, c := range opts.cookies {
		req.AddCookie(c)
	}
	if opts.csrf != "" {
		req.Header.Set(identity.CSRFHeaderName, opts.csrf)
		req.Header.Set("Origin", "http://app.example.com")
	}
	if opts.authHeader != "" {
		req.Header.Set("Authorization", opts.authHeader)
	}
	if opts.remoteAddr != "" {
		req.RemoteAddr = opts.remoteAddr
	}
	rec := httptest.NewRecorder()
	s.handler.ServeHTTP(rec, req)
	return rec
}

func (s *apiKeyAPIServer) sessionCookies(sessionToken, csrfToken string) []*http.Cookie {
	return []*http.Cookie{
		{Name: identity.SessionCookieName, Value: sessionToken},
		{Name: identity.CSRFCookieName, Value: csrfToken},
	}
}

func validateAPIKeyContractResponse(t *testing.T, doc *contract.Document, method, path string, rec *httptest.ResponseRecorder) {
	t.Helper()
	if err := doc.ValidateResponse(contract.ResponseInput{
		Method: method, Path: path, Status: rec.Code,
		ContentType: rec.Header().Get("Content-Type"),
		Body:        rec.Body.Bytes(),
		Headers:     rec.Header(),
	}); err != nil {
		t.Fatalf("%s %s -> %d violates OpenAPI contract: %v body=%s", method, path, rec.Code, err, rec.Body.String())
	}
}

func TestAPIKeyRouteMetadata(t *testing.T) {
	reg := httpx.NewRegistry(httpx.RegistryOptions{})
	if err := api.Register(reg); err != nil {
		t.Fatalf("api.Register: %v", err)
	}
	cases := []struct {
		id, op, method, path string
		csrf                 httpx.MetaCSRF
		audit                []string
	}{
		{api.RouteIDAPIKeysList, api.OperationAPIKeysList, http.MethodGet, "/api/v1/apikeys", httpx.MetaCSRFNone, []string{httpx.AuditTokenDenial}},
		{api.RouteIDAPIKeysCreate, api.OperationAPIKeysCreate, http.MethodPost, "/api/v1/apikeys", httpx.MetaCSRFRequired, []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}},
		{api.RouteIDAPIKeysRevoke, api.OperationAPIKeysRevoke, http.MethodDelete, "/api/v1/apikeys/{id}", httpx.MetaCSRFRequired, []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}},
	}
	for _, tc := range cases {
		meta, ok := reg.Lookup(tc.id)
		if !ok {
			t.Fatalf("route %q not registered", tc.id)
		}
		if err := meta.Validate(); err != nil {
			t.Fatalf("route %q invalid: %v", tc.id, err)
		}
		if meta.OperationID != tc.op || meta.Method != tc.method || meta.Path != tc.path ||
			meta.Surface != httpx.MetaSurfaceAPI || meta.Auth != httpx.MetaAuthSession ||
			meta.Scope != httpx.MetaScopeSelf || meta.Permission != "" || meta.Module != "" ||
			meta.CSRF != tc.csrf || meta.Elevation != httpx.MetaElevationNone ||
			meta.RateLimit != httpx.MetaRateLimitAPIDefault || meta.Concurrency != httpx.MetaConcurrencyNone ||
			meta.Idempotency != httpx.MetaIdempotencyNone || !meta.InOpenAPI() ||
			strings.Join(meta.Audit, ",") != strings.Join(tc.audit, ",") {
			t.Fatalf("route %q metadata drifted: %+v", tc.id, meta)
		}
	}
	if problems := contract.Default.CheckRouteCoverage(reg.Snapshot()); len(problems) != 0 {
		t.Fatalf("route/descriptor coverage: %v", problems)
	}
}

func TestAPIKeyCreateListRevokeHTTPFlowAndContract(t *testing.T) {
	s := newAPIKeyAPIServer(t)
	userID := "019bf3d0-7c8a-7b2e-9a41-000000000101"
	s.user(userID, "user@example.com")
	teamID := "019bf3d0-7c8a-7b2e-9a41-000000000102"
	s.team(teamID)
	roleID := "019bf3d0-7c8a-7b2e-9a41-000000000103"
	perms, err := authz.ExpandTemplate(authz.TemplateTeamOwner)
	if err != nil {
		t.Fatal(err)
	}
	s.role(roleID, teamID, authz.TemplateTeamOwner, perms, true)
	s.assign(userID, roleID)
	s.member(teamID, userID, "owner")
	session, csrf := s.login(userID)
	cookies := s.sessionCookies(session, csrf)

	doc, err := contract.DocumentOf(s.reg.Snapshot())
	if err != nil {
		t.Fatalf("DocumentOf: %v", err)
	}

	// 未认证（无 Cookie）与 API Key Bearer 均不能管理密钥。
	rec := s.do(http.MethodGet, "/api/v1/apikeys", apiKeyRequestOpts{})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth list = %d body=%s", rec.Code, rec.Body.String())
	}
	validateAPIKeyContractResponse(t, doc, http.MethodGet, "/api/v1/apikeys", rec)
	rec = s.do(http.MethodPost, "/api/v1/apikeys", apiKeyRequestOpts{body: `{"name":"x"}`, csrf: csrf, cookies: cookies,
		authHeader: "Bearer cnx_" + strings.Repeat("A", 43)})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("mixed credentials create = %d body=%s", rec.Code, rec.Body.String())
	}
	validateAPIKeyContractResponse(t, doc, http.MethodPost, "/api/v1/apikeys", rec)

	// CSRF/Origin：会话写请求缺少 CSRF 或跨源 -> 403，且不创建。
	rec = s.do(http.MethodPost, "/api/v1/apikeys", apiKeyRequestOpts{body: `{"name":"x"}`, cookies: cookies})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("missing csrf create = %d body=%s", rec.Code, rec.Body.String())
	}
	validateAPIKeyContractResponse(t, doc, http.MethodPost, "/api/v1/apikeys", rec)

	// 输入校验矩阵（严格 JSON / 415 / 400 / 422）。
	rec2 := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "http://app.example.com/api/v1/apikeys", strings.NewReader(`{"name":"x"}`))
	for _, c := range cookies {
		req.AddCookie(c)
	}
	req.Header.Set(identity.CSRFHeaderName, csrf)
	req.Header.Set("Origin", "http://app.example.com")
	s.handler.ServeHTTP(rec2, req)
	if rec2.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("missing content-type = %d body=%s", rec2.Code, rec2.Body.String())
	}
	validateAPIKeyContractResponse(t, doc, http.MethodPost, "/api/v1/apikeys", rec2)
	rec = s.do(http.MethodPost, "/api/v1/apikeys", apiKeyRequestOpts{body: `{`, cookies: cookies, csrf: csrf})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad json = %d body=%s", rec.Code, rec.Body.String())
	}
	validateAPIKeyContractResponse(t, doc, http.MethodPost, "/api/v1/apikeys", rec)
	validationCases := []struct {
		body  string
		field string
		code  core.FieldErrorCode
	}{
		{`{"name":"x","unknown":1}`, "unknown", core.FieldUnknownField},
		{`{"name":""}`, "name", core.FieldRequired},
		{`{"name":"x","scope":"bad"}`, "scope", core.FieldUnsupportedValue},
		{`{"name":"x","permissions":["*"]}`, "permissions", core.FieldNotAllowed},
		{`{"name":"x","scope":"team","permissions":["container:read"]}`, "team_id", core.FieldRequired},
		{`{"name":"x","scope":"team","team_id":"` + teamID + `"}`, "permissions", core.FieldRequired},
		{`{"name":"x","scope":"team","team_id":"` + teamID + `","permissions":["settings:read"]}`, "permissions", core.FieldNotAllowed},
		{`{"name":"x","expires_at":"2020-01-01T00:00:00.000Z"}`, "expires_at", core.FieldOutOfRange},
		{`{"name":"x","expires_at":"not-a-date"}`, "expires_at", core.FieldInvalidFormat},
	}
	for _, tc := range validationCases {
		rec = s.do(http.MethodPost, "/api/v1/apikeys", apiKeyRequestOpts{body: tc.body, cookies: cookies, csrf: csrf})
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("validation %s = %d body=%s", tc.body, rec.Code, rec.Body.String())
		}
		fields := envelopeFields(t, decodeAPIEnvelope(t, rec))
		found := false
		for _, fe := range fields {
			if fe.Field == tc.field && fe.Code == tc.code {
				found = true
			}
		}
		if !found {
			t.Fatalf("validation %s fields = %+v, want %s/%s", tc.body, fields, tc.field, tc.code)
		}
		validateAPIKeyContractResponse(t, doc, http.MethodPost, "/api/v1/apikeys", rec)
	}

	// 创建个人密钥：201 + Location + Cache-Control: no-store + 仅本响应返回明文。
	rec = s.do(http.MethodPost, "/api/v1/apikeys", apiKeyRequestOpts{
		body: `{"name":"CI personal","permissions":["container:read"]}`, cookies: cookies, csrf: csrf,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create personal = %d body=%s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Location") == "" {
		t.Fatalf("create headers = %v", rec.Header())
	}
	validateAPIKeyContractResponse(t, doc, http.MethodPost, "/api/v1/apikeys", rec)
	createdEnv := decodeAPIEnvelope(t, rec)
	var created identity.APIKeyCreated
	if err := json.Unmarshal(createdEnv.Data, &created); err != nil {
		t.Fatal(err)
	}
	if len(created.Token) != 47 || !strings.HasPrefix(created.Token, "cnx_") || created.TokenPrefix != created.Token[:12] ||
		created.Scope != authz.APIKeyScopePersonal || created.TeamID != nil || len(created.Permissions) != 1 ||
		created.ExpiresAt.IsZero() {
		t.Fatalf("created personal key = %+v", created)
	}
	if strings.Contains(rec.Body.String(), "token_hash") {
		t.Fatalf("create response leaked token_hash: %s", rec.Body.String())
	}
	tokenHash := identity.HashToken(created.Token)
	if strings.Contains(rec.Body.String(), tokenHash) {
		t.Fatalf("create response leaked token hash: %s", rec.Body.String())
	}

	// 创建团队密钥（team_id 过滤 + 权限上限）。
	rec = s.do(http.MethodPost, "/api/v1/apikeys", apiKeyRequestOpts{
		body:    `{"name":"CI team","scope":"team","team_id":"` + teamID + `","permissions":["container:read","team:read"]}`,
		cookies: cookies, csrf: csrf,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create team = %d body=%s", rec.Code, rec.Body.String())
	}
	validateAPIKeyContractResponse(t, doc, http.MethodPost, "/api/v1/apikeys", rec)
	var teamCreated identity.APIKeyCreated
	if err := json.Unmarshal(decodeAPIEnvelope(t, rec).Data, &teamCreated); err != nil {
		t.Fatal(err)
	}
	if teamCreated.Scope != authz.APIKeyScopeTeam || teamCreated.TeamID == nil || *teamCreated.TeamID != teamID {
		t.Fatalf("created team key = %+v", teamCreated)
	}

	// 列表：不返回明文/hash；分页/过滤；未知查询/冲突 422；契约响应。
	rec = s.do(http.MethodGet, "/api/v1/apikeys", apiKeyRequestOpts{cookies: cookies})
	if rec.Code != http.StatusOK {
		t.Fatalf("list = %d body=%s", rec.Code, rec.Body.String())
	}
	validateAPIKeyContractResponse(t, doc, http.MethodGet, "/api/v1/apikeys", rec)
	if strings.Contains(rec.Body.String(), created.Token) || strings.Contains(rec.Body.String(), teamCreated.Token) ||
		strings.Contains(rec.Body.String(), tokenHash) || strings.Contains(rec.Body.String(), `"token":`) {
		t.Fatalf("list leaked secret: %s", rec.Body.String())
	}
	var listed identity.APIKeyListData
	if err := json.Unmarshal(decodeAPIEnvelope(t, rec).Data, &listed); err != nil {
		t.Fatal(err)
	}
	if len(listed.Items) != 2 || listed.Pagination.Mode != core.PaginationModeOffset || listed.Pagination.Total != 2 {
		t.Fatalf("list data = %+v", listed)
	}
	rec = s.do(http.MethodGet, "/api/v1/apikeys?limit=1&offset=0&scope=team&team_id="+teamID, apiKeyRequestOpts{cookies: cookies})
	if rec.Code != http.StatusOK {
		t.Fatalf("filtered list = %d body=%s", rec.Code, rec.Body.String())
	}
	validateAPIKeyContractResponse(t, doc, http.MethodGet, "/api/v1/apikeys", rec)
	listJSON := rec.Body.String()
	if !strings.Contains(listJSON, teamCreated.ID) || strings.Contains(listJSON, created.ID) {
		t.Fatalf("team filter list = %s", listJSON)
	}
	if strings.Contains(listJSON, `"token"`) || strings.Contains(listJSON, teamCreated.Token) {
		t.Fatalf("filtered list leaked token: %s", listJSON)
	}
	for _, q := range []string{"?bogus=1", "?scope=bad", "?team_id=bad", "?scope=personal&team_id=" + teamID, "?limit=500"} {
		rec = s.do(http.MethodGet, "/api/v1/apikeys"+q, apiKeyRequestOpts{cookies: cookies})
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("list query %s = %d body=%s", q, rec.Code, rec.Body.String())
		}
		validateAPIKeyContractResponse(t, doc, http.MethodGet, "/api/v1/apikeys", rec)
	}

	// 吊销：204 无体、Cache-Control: no-store；历史行保留；重复吊销 409；无效 id 404。
	rec = s.do(http.MethodDelete, "/api/v1/apikeys/"+created.ID, apiKeyRequestOpts{cookies: cookies})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("revoke missing csrf = %d body=%s", rec.Code, rec.Body.String())
	}
	validateAPIKeyContractResponse(t, doc, http.MethodDelete, "/api/v1/apikeys/{id}", rec)
	rec = s.do(http.MethodDelete, "/api/v1/apikeys/"+created.ID, apiKeyRequestOpts{cookies: cookies, csrf: csrf})
	if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("revoke = %d body=%q headers=%v", rec.Code, rec.Body.String(), rec.Header())
	}
	validateAPIKeyContractResponse(t, doc, http.MethodDelete, "/api/v1/apikeys/{id}", rec)
	rec = s.do(http.MethodDelete, "/api/v1/apikeys/"+created.ID, apiKeyRequestOpts{cookies: cookies, csrf: csrf})
	if rec.Code != http.StatusConflict {
		t.Fatalf("second revoke = %d body=%s", rec.Code, rec.Body.String())
	}
	validateAPIKeyContractResponse(t, doc, http.MethodDelete, "/api/v1/apikeys/{id}", rec)
	rec = s.do(http.MethodDelete, "/api/v1/apikeys/not-a-uuid", apiKeyRequestOpts{cookies: cookies, csrf: csrf})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("revoke invalid id = %d body=%s", rec.Code, rec.Body.String())
	}
	validateAPIKeyContractResponse(t, doc, http.MethodDelete, "/api/v1/apikeys/{id}", rec)
	// 列表包含吊销历史元数据。
	rec = s.do(http.MethodGet, "/api/v1/apikeys?scope=personal", apiKeyRequestOpts{cookies: cookies})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"revoked_reason":"`+identity.APIKeyRevokeReasonUser+`"`) {
		t.Fatalf("list revoked history = %d body=%s", rec.Code, rec.Body.String())
	}
	// 生命周期审计事件同事务落库（audit_logs）：create/revoke，无明文/hash。
	rows, err := s.st.Query(s.ctx,
		`SELECT action, details FROM audit_logs WHERE action IN (?, ?)`,
		identity.AuditActionAPIKeyCreated, identity.AuditActionAPIKeyRevoked)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	actions := map[string]int{}
	for rows.Next() {
		var action, details string
		if err := rows.Scan(&action, &details); err != nil {
			t.Fatal(err)
		}
		actions[action]++
		if strings.Contains(details, created.Token) || strings.Contains(details, teamCreated.Token) ||
			strings.Contains(details, tokenHash) {
			t.Fatalf("audit leaked secret: %s", details)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if actions[identity.AuditActionAPIKeyCreated] != 2 || actions[identity.AuditActionAPIKeyRevoked] != 1 {
		t.Fatalf("audit actions = %v", actions)
	}
}

func TestAPIKeyOtherUserCannotRevokeAndAPIKeyAuthAudit(t *testing.T) {
	s := newAPIKeyAPIServer(t)
	alice := "019bf3d0-7c8a-7b2e-9a41-000000000111"
	bob := "019bf3d0-7c8a-7b2e-9a41-000000000112"
	s.user(alice, "alice@example.com")
	s.user(bob, "bob@example.com")
	aliceSession, aliceCSRF := s.login(alice)
	bobSession, bobCSRF := s.login(bob)
	aliceCookies := s.sessionCookies(aliceSession, aliceCSRF)
	bobCookies := s.sessionCookies(bobSession, bobCSRF)

	rec := s.do(http.MethodPost, "/api/v1/apikeys", apiKeyRequestOpts{body: `{"name":"alice"}`, cookies: aliceCookies, csrf: aliceCSRF})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create alice = %d body=%s", rec.Code, rec.Body.String())
	}
	var created identity.APIKeyCreated
	if err := json.Unmarshal(decodeAPIEnvelope(t, rec).Data, &created); err != nil {
		t.Fatal(err)
	}
	// bob 看不到也吊销不了 alice 的个人密钥（404 防枚举）。
	rec = s.do(http.MethodGet, "/api/v1/apikeys", apiKeyRequestOpts{cookies: bobCookies})
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), created.ID) {
		t.Fatalf("bob list = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = s.do(http.MethodDelete, "/api/v1/apikeys/"+created.ID, apiKeyRequestOpts{cookies: bobCookies, csrf: bobCSRF})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("bob revoke alice = %d body=%s", rec.Code, rec.Body.String())
	}

	// API Key 认证：通过 /api/v1/settings（session_or_api_key + audit denial）验证正反例与逐次失败审计。
	s.gwAudit.events = nil
	rec = s.do(http.MethodGet, "/api/v1/settings", apiKeyRequestOpts{authHeader: "Bearer " + created.Token})
	if rec.Code != http.StatusOK {
		t.Fatalf("api key settings = %d body=%s", rec.Code, rec.Body.String())
	}
	if len(s.gwAudit.events) != 0 {
		t.Fatalf("read success must not write per-request auth audit: %+v", s.gwAudit.events)
	}
	// 缺失/畸形不写审计。
	malformed := []apiKeyRequestOpts{
		{},
		{authHeader: "Bearer short"},
		{authHeader: "Basic " + created.Token},
		{authHeader: "Bearer  " + created.Token},
		{authHeader: "Bearer cnx_" + strings.Repeat("A", 41)},
	}
	for i, opts := range malformed {
		s.gwAudit.events = nil
		rec = s.do(http.MethodGet, "/api/v1/settings", opts)
		if rec.Code != http.StatusUnauthorized || len(s.gwAudit.events) != 0 {
			t.Fatalf("malformed %d = %d audit=%+v", i, rec.Code, s.gwAudit.events)
		}
		if rec.Header().Get("WWW-Authenticate") != `Bearer realm="containix"` {
			t.Fatalf("malformed %d missing bearer challenge: %v", i, rec.Header())
		}
	}
	// 格式合法未知/吊销/过期每失败一次写一条审计（不去重），仅前 12 字符前缀。
	rawUnknown := make([]byte, 32)
	for i := range rawUnknown {
		rawUnknown[i] = byte(i + 1)
	}
	unknownToken := "cnx_" + base64.RawURLEncoding.EncodeToString(rawUnknown)
	for i := 0; i < 2; i++ {
		s.gwAudit.events = nil
		rec = s.do(http.MethodGet, "/api/v1/settings", apiKeyRequestOpts{authHeader: "Bearer " + unknownToken})
		if rec.Code != http.StatusUnauthorized || len(s.gwAudit.events) != 1 {
			t.Fatalf("unknown token attempt %d = %d audit=%+v", i, rec.Code, s.gwAudit.events)
		}
		ev := s.gwAudit.events[0]
		if ev.Outcome != "auth_failed" || ev.Reason != "invalid_api_key" || ev.CredentialKind != "api_key" ||
			ev.TokenPrefix != unknownToken[:12] || ev.Principal.Authenticated() {
			t.Fatalf("unknown token audit = %+v", ev)
		}
	}
	// 吊销后 401 + 审计；混合凭据（会话 Cookie + 格式合法 Bearer）401 + mixed_credentials 审计。
	rec = s.do(http.MethodDelete, "/api/v1/apikeys/"+created.ID, apiKeyRequestOpts{cookies: aliceCookies, csrf: aliceCSRF})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("revoke alice = %d body=%s", rec.Code, rec.Body.String())
	}
	s.gwAudit.events = nil
	rec = s.do(http.MethodGet, "/api/v1/settings", apiKeyRequestOpts{authHeader: "Bearer " + created.Token})
	if rec.Code != http.StatusUnauthorized || len(s.gwAudit.events) != 1 || s.gwAudit.events[0].Reason != "invalid_api_key" ||
		s.gwAudit.events[0].TokenPrefix != created.Token[:12] {
		t.Fatalf("revoked token auth = %d audit=%+v", rec.Code, s.gwAudit.events)
	}
	s.gwAudit.events = nil
	rec = s.do(http.MethodGet, "/api/v1/settings", apiKeyRequestOpts{
		cookies: aliceCookies, authHeader: "Bearer " + unknownToken,
	})
	if rec.Code != http.StatusUnauthorized || len(s.gwAudit.events) != 1 || s.gwAudit.events[0].Reason != "mixed_credentials" ||
		s.gwAudit.events[0].CredentialKind != "api_key" || s.gwAudit.events[0].TokenPrefix != unknownToken[:12] {
		t.Fatalf("mixed credentials = %d audit=%+v", rec.Code, s.gwAudit.events)
	}
}

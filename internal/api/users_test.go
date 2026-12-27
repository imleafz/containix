package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/imleafz/containix/internal/api"
	"github.com/imleafz/containix/internal/audit"
	"github.com/imleafz/containix/internal/contract"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/crypto"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/store"
	"github.com/imleafz/containix/internal/testutil/testdb"
)

const usersAPIPassword = "correct horse battery staple"

type userAPITestServer struct {
	t       *testing.T
	ctx     context.Context
	st      *store.Store
	svc     *identity.Service
	reg     *httpx.Registry
	handler http.Handler
	audit   *profileAuditRecorder
	gwAudit *auditRecorder
}

func newUserAPITestServer(t *testing.T, gates httpx.GateServices, idOpts ...identity.Option) *userAPITestServer {
	t.Helper()
	st := testdb.SQLite(t).Open(t)
	return newUserAPITestServerWithStore(t, st, gates, idOpts...)
}

func newUserAPITestServerWithStore(t *testing.T, st *store.Store, gates httpx.GateServices, idOpts ...identity.Option) *userAPITestServer {
	t.Helper()
	suite, err := crypto.NewDefaultSuite("")
	if err != nil {
		t.Fatalf("NewDefaultSuite: %v", err)
	}
	auditRec := &profileAuditRecorder{}
	gwAudit := &auditRecorder{}
	opts := append([]identity.Option{identity.WithAuditSink(auditRec)}, idOpts...)
	svc, err := identity.New(st, suite, opts...)
	if err != nil {
		t.Fatalf("identity.New: %v", err)
	}
	if gates.Authenticator == nil {
		gates.Authenticator = svc
	}
	if gates.CSRFValidator == nil {
		gates.CSRFValidator = identity.CSRFValidator{}
	}
	if gates.Authorizer == nil {
		gates.Authorizer = allowAuthorizer()
	}
	if gates.AuditSink == nil {
		gates.AuditSink = gwAudit
	}
	reg := httpx.NewRegistry(httpx.RegistryOptions{Services: gates})
	if err := api.RegisterWithIdentity(reg, svc); err != nil {
		t.Fatalf("api.RegisterWithIdentity: %v", err)
	}
	handler := httpx.New(httpx.Options{LogSampleRate: 0}).Wrap(reg)
	return &userAPITestServer{
		t: t, ctx: context.Background(), st: st, svc: svc, reg: reg, handler: handler,
		audit: auditRec, gwAudit: gwAudit,
	}
}

func (s *userAPITestServer) exec(query string, args ...any) {
	s.t.Helper()
	if _, err := s.st.Exec(s.ctx, query, args...); err != nil {
		s.t.Fatalf("exec(%q): %v", query, err)
	}
}

func (s *userAPITestServer) queryInt(query string, args ...any) int64 {
	s.t.Helper()
	var n int64
	if err := s.st.QueryRow(s.ctx, query, args...).Scan(&n); err != nil {
		s.t.Fatalf("queryInt(%q): %v", query, err)
	}
	return n
}

func (s *userAPITestServer) queryString(query string, args ...any) string {
	s.t.Helper()
	var v string
	if err := s.st.QueryRow(s.ctx, query, args...).Scan(&v); err != nil {
		s.t.Fatalf("queryString(%q): %v", query, err)
	}
	return v
}

func (s *userAPITestServer) createPlatformRole(key string, permissions []string) string {
	s.t.Helper()
	id := core.MustUUIDv7().String()
	now := time.Now().UnixMilli()
	s.exec("INSERT INTO roles (id, team_id, template_key, name, description, is_builtin, created_at, updated_at) VALUES (?, NULL, ?, ?, '', 0, ?, ?)",
		id, key, strings.ReplaceAll(key, "_", " "), now, now)
	for _, perm := range permissions {
		s.exec("INSERT INTO role_permissions (role_id, permission) VALUES (?, ?)", id, perm)
	}
	return id
}

func (s *userAPITestServer) platformAdminRoleID() string {
	s.t.Helper()
	return s.queryString("SELECT id FROM roles WHERE team_id IS NULL AND template_key = 'platform_admin'")
}

func (s *userAPITestServer) registerAndLogin(email, password string) (identity.User, identity.Session) {
	s.t.Helper()
	reg, appErr := s.svc.Register(s.ctx, identity.RegisterInput{Email: email, Password: password, DisplayName: "Admin"})
	if appErr != nil {
		s.t.Fatalf("Register(%s): %v", email, appErr)
	}
	login, appErr := s.svc.Login(s.ctx, email, password)
	if appErr != nil || login.Session == nil {
		s.t.Fatalf("Login(%s): %+v err=%v", email, login, appErr)
	}
	return reg.User, *login.Session
}

func (s *userAPITestServer) do(method, path, body string, cookies []*http.Cookie, csrf string) *httptest.ResponseRecorder {
	s.t.Helper()
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, "http://app.example.com"+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, "http://app.example.com"+path, nil)
	}
	if csrf != "" {
		req.Header.Set(identity.CSRFHeaderName, csrf)
	}
	req.Header.Set("Origin", "http://app.example.com")
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	s.handler.ServeHTTP(rec, req)
	return rec
}

func (s *userAPITestServer) userContractDoc() *contract.Document {
	s.t.Helper()
	if problems := contract.Default.CheckRouteCoverage(s.reg.Snapshot()); len(problems) != 0 {
		s.t.Fatalf("route/descriptor coverage problems: %v", problems)
	}
	doc, err := contract.DocumentOf(s.reg.Snapshot())
	if err != nil {
		s.t.Fatalf("contract.DocumentOf: %v", err)
	}
	return doc
}

func validateUserContractResponse(t *testing.T, doc *contract.Document, method, path string, rec *httptest.ResponseRecorder) {
	t.Helper()
	cleanPath := path
	if idx := strings.IndexByte(cleanPath, '?'); idx >= 0 {
		cleanPath = cleanPath[:idx]
	}
	if err := doc.ValidateResponse(contract.ResponseInput{
		Method: method, Path: cleanPath, Status: rec.Code,
		ContentType: rec.Header().Get("Content-Type"),
		Body:        rec.Body.Bytes(), Headers: rec.Header(),
	}); err != nil {
		t.Fatalf("%s %s -> %d violates OpenAPI contract: %v body=%s", method, path, rec.Code, err, rec.Body.String())
	}
}

func TestUsersRouteMetadata(t *testing.T) {
	reg := httpx.NewRegistry(httpx.RegistryOptions{})
	if err := api.Register(reg); err != nil {
		t.Fatalf("api.Register: %v", err)
	}
	cases := []struct {
		id          string
		op          string
		method      string
		path        string
		permission  string
		csrf        httpx.MetaCSRF
		audit       []string
		rate        httpx.MetaRateLimit
		concurrency httpx.MetaConcurrency
	}{
		{api.RouteIDUsersList, api.OperationUsersList, http.MethodGet, "/api/v1/users", "user:list", httpx.MetaCSRFNone, []string{httpx.AuditTokenDenial}, httpx.MetaRateLimitAPIDefault, httpx.MetaConcurrencyNone},
		{api.RouteIDUsersCreate, api.OperationUsersCreate, http.MethodPost, "/api/v1/users", "user:create", httpx.MetaCSRFRequired, []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}, httpx.MetaRateLimitAPIDefault, httpx.MetaConcurrencyNone},
		{api.RouteIDUsersGet, api.OperationUsersGet, http.MethodGet, "/api/v1/users/{id}", "user:read", httpx.MetaCSRFNone, []string{httpx.AuditTokenDenial}, httpx.MetaRateLimitAPIDefault, httpx.MetaConcurrencyNone},
		{api.RouteIDUsersUpdate, api.OperationUsersUpdate, http.MethodPatch, "/api/v1/users/{id}", "user:update", httpx.MetaCSRFRequired, []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}, httpx.MetaRateLimitAPIDefault, httpx.MetaConcurrencyETagOptional},
		{api.RouteIDUsersDelete, api.OperationUsersDelete, http.MethodDelete, "/api/v1/users/{id}", "user:delete", httpx.MetaCSRFRequired, []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}, httpx.MetaRateLimitAPIDefault, httpx.MetaConcurrencyETagOptional},
		{api.RouteIDUsersEnable, api.OperationUsersEnable, http.MethodPost, "/api/v1/users/{id}/enable", "user:update", httpx.MetaCSRFRequired, []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}, httpx.MetaRateLimitAPIDefault, httpx.MetaConcurrencyNone},
		{api.RouteIDUsersDisable, api.OperationUsersDisable, http.MethodPost, "/api/v1/users/{id}/disable", "user:update", httpx.MetaCSRFRequired, []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}, httpx.MetaRateLimitAPIDefault, httpx.MetaConcurrencyNone},
		{api.RouteIDUsersPasswordReset, api.OperationUsersPasswordReset, http.MethodPost, "/api/v1/users/{id}/reset-password", "user:update", httpx.MetaCSRFRequired, []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}, httpx.MetaRateLimitAuth, httpx.MetaConcurrencyNone},
		{api.RouteIDUsersRolesAssign, api.OperationUsersRolesAssign, http.MethodPost, "/api/v1/users/{id}/roles", "user:update", httpx.MetaCSRFRequired, []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}, httpx.MetaRateLimitAPIDefault, httpx.MetaConcurrencyNone},
		{api.RouteIDUsersRolesRevoke, api.OperationUsersRolesRevoke, http.MethodDelete, "/api/v1/users/{id}/roles/{roleId}", "user:update", httpx.MetaCSRFRequired, []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}, httpx.MetaRateLimitAPIDefault, httpx.MetaConcurrencyNone},
		{api.RouteIDUsersTeamsList, api.OperationUsersTeamsList, http.MethodGet, "/api/v1/users/{id}/teams", "user:read", httpx.MetaCSRFNone, []string{httpx.AuditTokenDenial}, httpx.MetaRateLimitAPIDefault, httpx.MetaConcurrencyNone},
	}
	for _, tc := range cases {
		meta, ok := reg.Lookup(tc.id)
		if !ok {
			t.Fatalf("route %q not registered", tc.id)
		}
		if err := meta.Validate(); err != nil {
			t.Fatalf("route %q invalid meta: %v", tc.id, err)
		}
		if meta.OperationID != tc.op || meta.Method != tc.method || meta.Path != tc.path ||
			meta.Surface != httpx.MetaSurfaceAPI || meta.Auth != httpx.MetaAuthSession ||
			meta.Module != "" || meta.Permission != tc.permission || meta.Scope != httpx.MetaScopePlatform ||
			meta.CSRF != tc.csrf || meta.Elevation != httpx.MetaElevationNone ||
			strings.Join(meta.Audit, ",") != strings.Join(tc.audit, ",") || meta.RateLimit != tc.rate ||
			meta.Concurrency != tc.concurrency || meta.Idempotency != httpx.MetaIdempotencyNone ||
			!meta.InOpenAPI() {
			t.Fatalf("route %q metadata drifted: %+v", tc.id, meta)
		}
	}
}

func TestUsersAPIFullWorkflowAndContract(t *testing.T) {
	s := newUserAPITestServer(t, httpx.GateServices{})
	doc := s.userContractDoc()
	admin, adminSession := s.registerAndLogin("root@example.com", usersAPIPassword)
	adminCookies, adminCSRF := sessionAuthCookies(adminSession)
	viewerRole := s.createPlatformRole("settings_viewer", []string{"settings:read"})
	teamID := core.MustUUIDv7().String()
	teamRoleID := core.MustUUIDv7().String()
	now := time.Now().UnixMilli()
	s.exec("INSERT INTO teams (id, name, description, created_at, updated_at) VALUES (?, ?, '', ?, ?)",
		teamID, "Ops Team", now, now)
	s.exec("INSERT INTO roles (id, team_id, template_key, name, description, is_builtin, created_at, updated_at) VALUES (?, ?, 'team_viewer', 'Team Viewer', '', 0, ?, ?)",
		teamRoleID, teamID, now, now)
	s.exec("INSERT INTO role_permissions (role_id, permission) VALUES (?, 'environment:read')", teamRoleID)

	// GET /users（认证 + 权限 + 契约）。
	rec := s.do(http.MethodGet, "/api/v1/users", "", adminCookies, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("list users = %d body=%s", rec.Code, rec.Body.String())
	}
	validateUserContractResponse(t, doc, http.MethodGet, "/api/v1/users", rec)
	var listData identity.AdminUserListData
	if err := json.Unmarshal(decodeAPIEnvelope(t, rec).Data, &listData); err != nil ||
		listData.Pagination.Total != 1 || len(listData.Items) != 1 || listData.Items[0].ID != admin.ID {
		t.Fatalf("list data = %+v err=%v", listData, err)
	}
	if strings.Contains(rec.Body.String(), "password_hash") || strings.Contains(rec.Body.String(), "secret_encrypted") {
		t.Fatalf("list leaked secret: %s", rec.Body.String())
	}
	for _, badQuery := range []string{"/api/v1/users?foo=1", "/api/v1/users?limit=abc", "/api/v1/users?sort=-id", "/api/v1/users?status=bogus"} {
		rec = s.do(http.MethodGet, badQuery, "", adminCookies, "")
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("GET %s = %d body=%s", badQuery, rec.Code, rec.Body.String())
		}
		validateUserContractResponse(t, doc, http.MethodGet, badQuery, rec)
	}
	// 未认证 / 无权限（服务层拒绝，即使网关 stub Authorizer 放行）。
	rec = s.do(http.MethodGet, "/api/v1/users", "", nil, "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous list = %d", rec.Code)
	}
	validateUserContractResponse(t, doc, http.MethodGet, "/api/v1/users", rec)

	// POST /users：CSRF/Origin/媒体类型/严格 JSON/未知字段/字段校验。
	rec = s.do(http.MethodPost, "/api/v1/users", `{"email":"csrf@example.com","password":"`+usersAPIPassword+`"}`, adminCookies, "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("create without csrf = %d body=%s", rec.Code, rec.Body.String())
	}
	validateUserContractResponse(t, doc, http.MethodPost, "/api/v1/users", rec)
	reqNoCT := httptest.NewRequest(http.MethodPost, "http://app.example.com/api/v1/users", strings.NewReader(`{}`))
	reqNoCT.Header.Set(identity.CSRFHeaderName, adminCSRF)
	reqNoCT.AddCookie(&http.Cookie{Name: identity.SessionCookieName, Value: adminSession.Token})
	reqNoCT.AddCookie(&http.Cookie{Name: identity.CSRFCookieName, Value: adminCSRF})
	rec = httptest.NewRecorder()
	s.handler.ServeHTTP(rec, reqNoCT)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("create missing content-type = %d body=%s", rec.Code, rec.Body.String())
	}
	validateUserContractResponse(t, doc, http.MethodPost, "/api/v1/users", rec)
	for _, body := range []string{
		`{"email":"x@example.com","password":"` + usersAPIPassword + `","unknown":1}`,
		`{"email":"bad","password":"short"}`,
		`{`,
		`[]`,
	} {
		rec = s.do(http.MethodPost, "/api/v1/users", body, adminCookies, adminCSRF)
		want := http.StatusUnprocessableEntity
		if body == `{` {
			want = http.StatusBadRequest
		}
		if rec.Code != want {
			t.Fatalf("create body %q = %d want %d body=%s", body, rec.Code, want, rec.Body.String())
		}
		validateUserContractResponse(t, doc, http.MethodPost, "/api/v1/users", rec)
	}
	// 超过 64 KiB 请求体 413。
	largeBody := `{"email":"big@example.com","password":"` + usersAPIPassword + `","display_name":"` + strings.Repeat("x", 70<<10) + `"}`
	rec = s.do(http.MethodPost, "/api/v1/users", largeBody, adminCookies, adminCSRF)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized create = %d body=%s", rec.Code, rec.Body.String())
	}
	validateUserContractResponse(t, doc, http.MethodPost, "/api/v1/users", rec)

	// 创建成功 201 + Location + ETag。
	rec = s.do(http.MethodPost, "/api/v1/users",
		`{"email":" Alice@Example.COM ","password":"`+usersAPIPassword+`","display_name":" Alice ","role_ids":[]}`,
		adminCookies, adminCSRF)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d body=%s", rec.Code, rec.Body.String())
	}
	validateUserContractResponse(t, doc, http.MethodPost, "/api/v1/users", rec)
	var alice identity.AdminUserDetail
	if err := json.Unmarshal(decodeAPIEnvelope(t, rec).Data, &alice); err != nil {
		t.Fatalf("decode created: %v", err)
	}
	aliceETag := rec.Header().Get("ETag")
	if alice.Email != "alice@example.com" || alice.DisplayName != "Alice" || !alice.IsActive ||
		len(alice.Roles) != 0 || alice.Roles == nil || len(alice.Teams) != 0 || alice.Teams == nil ||
		aliceETag == "" || rec.Header().Get("Location") != "/api/v1/users/"+alice.ID {
		t.Fatalf("created = %+v location=%q etag=%q", alice, rec.Header().Get("Location"), aliceETag)
	}
	if strings.Contains(rec.Body.String(), "password_hash") || strings.Contains(rec.Body.String(), usersAPIPassword) {
		t.Fatalf("create leaked secret: %s", rec.Body.String())
	}
	// 重复邮箱（大小写不敏感）409。
	rec = s.do(http.MethodPost, "/api/v1/users",
		`{"email":"ALICE@example.com","password":"`+usersAPIPassword+`"}`, adminCookies, adminCSRF)
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate create = %d body=%s", rec.Code, rec.Body.String())
	}
	validateUserContractResponse(t, doc, http.MethodPost, "/api/v1/users", rec)

	// GET /users/{id} + ETag + 团队关系；不存在/非法 ID 404。
	rec = s.do(http.MethodGet, "/api/v1/users/"+alice.ID, "", adminCookies, "")
	if rec.Code != http.StatusOK || rec.Header().Get("ETag") != aliceETag {
		t.Fatalf("get detail = %d etag=%q want=%q body=%s", rec.Code, rec.Header().Get("ETag"), aliceETag, rec.Body.String())
	}
	validateUserContractResponse(t, doc, http.MethodGet, "/api/v1/users/{id}", rec)
	for _, missing := range []string{core.MustUUIDv7().String(), "not-a-uuid"} {
		rec = s.do(http.MethodGet, "/api/v1/users/"+missing, "", adminCookies, "")
		if rec.Code != http.StatusNotFound {
			t.Fatalf("missing get %s = %d body=%s", missing, rec.Code, rec.Body.String())
		}
		validateUserContractResponse(t, doc, http.MethodGet, "/api/v1/users/{id}", rec)
	}
	rec = s.do(http.MethodGet, "/api/v1/users/"+alice.ID+"?x=1", "", adminCookies, "")
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("get detail unknown query = %d", rec.Code)
	}
	validateUserContractResponse(t, doc, http.MethodGet, "/api/v1/users/{id}", rec)

	// 团队查询（含团队角色）。
	s.exec("INSERT INTO team_members (team_id, user_id, role, source, identity_provider_id, created_at, updated_at) VALUES (?, ?, 'member', 'manual', NULL, ?, ?)",
		teamID, alice.ID, now, now)
	s.exec("INSERT INTO user_roles (user_id, role_id, assigned_by, created_at) VALUES (?, ?, ?, ?)",
		alice.ID, teamRoleID, admin.ID, now)
	rec = s.do(http.MethodGet, "/api/v1/users/"+alice.ID+"/teams", "", adminCookies, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("teams = %d body=%s", rec.Code, rec.Body.String())
	}
	validateUserContractResponse(t, doc, http.MethodGet, "/api/v1/users/{id}/teams", rec)
	var teamsData identity.UserTeamsData
	if err := json.Unmarshal(decodeAPIEnvelope(t, rec).Data, &teamsData); err != nil ||
		len(teamsData.Items) != 1 || teamsData.Items[0].ID != teamID || len(teamsData.Items[0].Roles) != 1 ||
		teamsData.Items[0].Roles[0].ID != teamRoleID {
		t.Fatalf("teams data = %+v err=%v", teamsData, err)
	}
	rec = s.do(http.MethodGet, "/api/v1/users/"+core.MustUUIDv7().String()+"/teams", "", adminCookies, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing teams = %d", rec.Code)
	}
	validateUserContractResponse(t, doc, http.MethodGet, "/api/v1/users/{id}/teams", rec)

	// PATCH /users/{id}：If-Match 412/成功、null 422、冲突 409。
	patchWithIfMatch := func(ifMatch, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPatch, "http://app.example.com/api/v1/users/"+alice.ID,
			strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(identity.CSRFHeaderName, adminCSRF)
		req.Header.Set("If-Match", ifMatch)
		req.Header.Set("Origin", "http://app.example.com")
		req.AddCookie(&http.Cookie{Name: identity.SessionCookieName, Value: adminSession.Token})
		req.AddCookie(&http.Cookie{Name: identity.CSRFCookieName, Value: adminCSRF})
		rec := httptest.NewRecorder()
		s.handler.ServeHTTP(rec, req)
		return rec
	}
	// 团队关系/团队角色变化已改变详情 ETag：旧 ETag 的 If-Match 必须 412。
	if rec = patchWithIfMatch(aliceETag, `{"display_name":"Alice Two"}`); rec.Code != http.StatusPreconditionFailed {
		t.Fatalf("patch with stale create etag = %d body=%s", rec.Code, rec.Body.String())
	}
	validateUserContractResponse(t, doc, http.MethodPatch, "/api/v1/users/{id}", rec)
	rec = s.do(http.MethodGet, "/api/v1/users/"+alice.ID, "", adminCookies, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("get detail before patch = %d", rec.Code)
	}
	currentETag := rec.Header().Get("ETag")
	if currentETag == "" || currentETag == aliceETag {
		t.Fatalf("detail ETag did not change after team changes: %q -> %q", aliceETag, currentETag)
	}
	rec = patchWithIfMatch(currentETag, `{"display_name":"Alice Two"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("patch = %d body=%s", rec.Code, rec.Body.String())
	}
	validateUserContractResponse(t, doc, http.MethodPatch, "/api/v1/users/{id}", rec)
	var updated identity.AdminUserDetail
	if err := json.Unmarshal(decodeAPIEnvelope(t, rec).Data, &updated); err != nil || updated.DisplayName != "Alice Two" {
		t.Fatalf("updated = %+v err=%v", updated, err)
	}
	newETag := rec.Header().Get("ETag")
	if newETag == "" || newETag == currentETag {
		t.Fatalf("updated etag = %q old=%q", newETag, currentETag)
	}
	aliceETag = newETag
	rec = s.do(http.MethodPatch, "/api/v1/users/"+alice.ID, `{"display_name":null}`, adminCookies, adminCSRF)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("patch null = %d body=%s", rec.Code, rec.Body.String())
	}
	validateUserContractResponse(t, doc, http.MethodPatch, "/api/v1/users/{id}", rec)
	rec = s.do(http.MethodPatch, "/api/v1/users/"+alice.ID, `{"email":"ALICE@example.com"}`, adminCookies, adminCSRF)
	if rec.Code != http.StatusOK {
		// 与自身当前邮箱相同视为无变化；改成别的用户邮箱才冲突。用 root 邮箱测试冲突。
		t.Fatalf("patch same email = %d", rec.Code)
	}
	rec = s.do(http.MethodPatch, "/api/v1/users/"+alice.ID, `{"email":"ROOT@example.com"}`, adminCookies, adminCSRF)
	if rec.Code != http.StatusConflict {
		t.Fatalf("patch conflict = %d body=%s", rec.Code, rec.Body.String())
	}
	validateUserContractResponse(t, doc, http.MethodPatch, "/api/v1/users/{id}", rec)
	rec = s.do(http.MethodPatch, "/api/v1/users/"+alice.ID, `{"email":"bad"}`, adminCookies, adminCSRF)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("patch invalid = %d body=%s", rec.Code, rec.Body.String())
	}
	validateUserContractResponse(t, doc, http.MethodPatch, "/api/v1/users/{id}", rec)

	// 角色分配/重复/移除/不存在；团队角色 422。
	rec = s.do(http.MethodPost, "/api/v1/users/"+alice.ID+"/roles", `{"role_id":"`+viewerRole+`"}`, adminCookies, adminCSRF)
	if rec.Code != http.StatusOK {
		t.Fatalf("assign role = %d body=%s", rec.Code, rec.Body.String())
	}
	validateUserContractResponse(t, doc, http.MethodPost, "/api/v1/users/{id}/roles", rec)
	var withRole identity.AdminUserDetail
	if err := json.Unmarshal(decodeAPIEnvelope(t, rec).Data, &withRole); err != nil || len(withRole.Roles) != 1 ||
		withRole.Roles[0].ID != viewerRole {
		t.Fatalf("assigned roles = %+v err=%v", withRole, err)
	}
	roleETag := rec.Header().Get("ETag")
	if roleETag == "" || roleETag == aliceETag {
		t.Fatalf("role assignment did not change detail ETag: %q -> %q", aliceETag, roleETag)
	}
	// 详情状态变化后旧 ETag 的 If-Match 必须 412。
	rec = patchWithIfMatch(aliceETag, `{"display_name":"Stale ETag"}`)
	if rec.Code != http.StatusPreconditionFailed {
		t.Fatalf("stale detail etag patch = %d body=%s", rec.Code, rec.Body.String())
	}
	validateUserContractResponse(t, doc, http.MethodPatch, "/api/v1/users/{id}", rec)
	rec = s.do(http.MethodPost, "/api/v1/users/"+alice.ID+"/roles", `{"role_id":"bad"}`, adminCookies, adminCSRF)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("malformed role_id = %d body=%s", rec.Code, rec.Body.String())
	}
	validateUserContractResponse(t, doc, http.MethodPost, "/api/v1/users/{id}/roles", rec)
	if fields := envelopeFields(t, decodeAPIEnvelope(t, rec)); len(fields) != 1 ||
		fields[0].Field != "role_id" || fields[0].Code != core.FieldInvalidFormat {
		t.Fatalf("malformed role_id fields = %+v", fields)
	}
	wildcardRole := s.createPlatformRole("probe_wildcard", []string{"*"})
	s.audit.reset()
	rec = s.do(http.MethodPost, "/api/v1/users/"+alice.ID+"/roles", `{"role_id":"`+wildcardRole+`"}`, adminCookies, adminCSRF)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("corrupted wildcard role assign = %d body=%s", rec.Code, rec.Body.String())
	}
	validateUserContractResponse(t, doc, http.MethodPost, "/api/v1/users/{id}/roles", rec)
	if fields := envelopeFields(t, decodeAPIEnvelope(t, rec)); len(fields) != 1 ||
		fields[0].Field != "role_id" || fields[0].Code != core.FieldNotAllowed {
		t.Fatalf("corrupted wildcard role fields = %+v", fields)
	}
	foundInvalidRoleDeny := false
	for _, ev := range s.audit.snapshot() {
		if ev.Action == identity.AuditActionAuthorizationDeny && ev.Outcome == "denied" &&
			ev.Details["reason"] == "invalid_role_definition" {
			foundInvalidRoleDeny = true
		}
	}
	if !foundInvalidRoleDeny {
		t.Fatalf("missing invalid_role_definition denial audit: %+v", s.audit.snapshot())
	}
	rec = s.do(http.MethodPost, "/api/v1/users",
		`{"email":"corrupt-create@example.com","password":"`+usersAPIPassword+`","role_ids":["`+wildcardRole+`"]}`,
		adminCookies, adminCSRF)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("corrupted wildcard role create = %d body=%s", rec.Code, rec.Body.String())
	}
	validateUserContractResponse(t, doc, http.MethodPost, "/api/v1/users", rec)
	rec = s.do(http.MethodPost, "/api/v1/users/"+alice.ID+"/roles", `{"role_id":"`+viewerRole+`"}`, adminCookies, adminCSRF)
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate assign = %d body=%s", rec.Code, rec.Body.String())
	}
	validateUserContractResponse(t, doc, http.MethodPost, "/api/v1/users/{id}/roles", rec)
	rec = s.do(http.MethodPost, "/api/v1/users/"+alice.ID+"/roles", `{"role_id":"`+teamRoleID+`"}`, adminCookies, adminCSRF)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("team role assign = %d body=%s", rec.Code, rec.Body.String())
	}
	validateUserContractResponse(t, doc, http.MethodPost, "/api/v1/users/{id}/roles", rec)
	rec = s.do(http.MethodPost, "/api/v1/users/"+alice.ID+"/roles", `{"role_id":"`+core.MustUUIDv7().String()+`"}`, adminCookies, adminCSRF)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown role assign = %d body=%s", rec.Code, rec.Body.String())
	}
	validateUserContractResponse(t, doc, http.MethodPost, "/api/v1/users/{id}/roles", rec)
	rec = s.do(http.MethodPost, "/api/v1/users/"+alice.ID+"/roles", `{}`, adminCookies, adminCSRF)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("missing role_id = %d body=%s", rec.Code, rec.Body.String())
	}
	validateUserContractResponse(t, doc, http.MethodPost, "/api/v1/users/{id}/roles", rec)
	rec = s.do(http.MethodDelete, "/api/v1/users/"+alice.ID+"/roles/"+viewerRole, "", adminCookies, adminCSRF)
	if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
		t.Fatalf("revoke role = %d body=%q", rec.Code, rec.Body.String())
	}
	validateUserContractResponse(t, doc, http.MethodDelete, "/api/v1/users/{id}/roles/{roleId}", rec)
	rec = s.do(http.MethodDelete, "/api/v1/users/"+alice.ID+"/roles/"+viewerRole, "", adminCookies, adminCSRF)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("revoke role twice = %d", rec.Code)
	}
	validateUserContractResponse(t, doc, http.MethodDelete, "/api/v1/users/{id}/roles/{roleId}", rec)

	// 停用/启用：旧会话即时失效，旧 Cookie 访问 /auth/me 401。
	aliceLogin, appErr := s.svc.Login(s.ctx, "alice@example.com", usersAPIPassword)
	if appErr != nil || aliceLogin.Session == nil {
		t.Fatalf("alice login: %+v %v", aliceLogin, appErr)
	}
	aliceCookies, _ := sessionAuthCookies(*aliceLogin.Session)
	rec = s.do(http.MethodPost, "/api/v1/users/"+alice.ID+"/disable", "", adminCookies, adminCSRF)
	if rec.Code != http.StatusOK {
		t.Fatalf("disable = %d body=%s", rec.Code, rec.Body.String())
	}
	validateUserContractResponse(t, doc, http.MethodPost, "/api/v1/users/{id}/disable", rec)
	if rec.Header().Get("Clear-Site-Data") != "" {
		t.Fatalf("disable other cleared actor cookies: %q", rec.Header().Get("Clear-Site-Data"))
	}
	rec = s.do(http.MethodGet, "/api/v1/auth/me", "", aliceCookies, "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("disabled session /auth/me = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = s.do(http.MethodPost, "/api/v1/users/"+alice.ID+"/enable", "", adminCookies, adminCSRF)
	if rec.Code != http.StatusOK {
		t.Fatalf("enable = %d body=%s", rec.Code, rec.Body.String())
	}
	validateUserContractResponse(t, doc, http.MethodPost, "/api/v1/users/{id}/enable", rec)
	rec = s.do(http.MethodGet, "/api/v1/auth/me", "", aliceCookies, "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("old session after enable = %d body=%s", rec.Code, rec.Body.String())
	}

	// 重置密码：422/404/204；旧口令失效、新口令可登录、不签发新会话。
	rec = s.do(http.MethodPost, "/api/v1/users/"+alice.ID+"/reset-password", `{"new_password":"short"}`, adminCookies, adminCSRF)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("reset short = %d body=%s", rec.Code, rec.Body.String())
	}
	validateUserContractResponse(t, doc, http.MethodPost, "/api/v1/users/{id}/reset-password", rec)
	rec = s.do(http.MethodPost, "/api/v1/users/"+core.MustUUIDv7().String()+"/reset-password",
		`{"new_password":"`+usersAPIPassword+`"}`, adminCookies, adminCSRF)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("reset missing = %d body=%s", rec.Code, rec.Body.String())
	}
	validateUserContractResponse(t, doc, http.MethodPost, "/api/v1/users/{id}/reset-password", rec)
	newPassword := "admin reset api passphrase"
	rec = s.do(http.MethodPost, "/api/v1/users/"+alice.ID+"/reset-password",
		`{"new_password":"`+newPassword+`"}`, adminCookies, adminCSRF)
	if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
		t.Fatalf("reset password = %d body=%q", rec.Code, rec.Body.String())
	}
	validateUserContractResponse(t, doc, http.MethodPost, "/api/v1/users/{id}/reset-password", rec)
	if _, appErr := s.svc.Login(s.ctx, "alice@example.com", usersAPIPassword); appErr == nil || appErr.Code != core.CodeUnauthenticated {
		t.Fatalf("old password after reset err=%+v", appErr)
	}
	if relogin, appErr := s.svc.Login(s.ctx, "alice@example.com", newPassword); appErr != nil || relogin.Session == nil {
		t.Fatalf("new password login = %+v err=%v", relogin, appErr)
	}

	// DELETE：If-Match 412 -> 204 -> 404。
	rec = s.do(http.MethodDelete, "/api/v1/users/"+alice.ID, "", adminCookies, adminCSRF)
	if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
		t.Fatalf("delete = %d body=%q", rec.Code, rec.Body.String())
	}
	validateUserContractResponse(t, doc, http.MethodDelete, "/api/v1/users/{id}", rec)
	rec = s.do(http.MethodGet, "/api/v1/users/"+alice.ID, "", adminCookies, "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("deleted get = %d", rec.Code)
	}
	rec = s.do(http.MethodDelete, "/api/v1/users/"+alice.ID, "", adminCookies, adminCSRF)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("delete twice = %d", rec.Code)
	}
	validateUserContractResponse(t, doc, http.MethodDelete, "/api/v1/users/{id}", rec)

	// 服务层拒绝审计：创建无权限普通用户并登录后调用列表 403。
	rec = s.do(http.MethodPost, "/api/v1/users",
		`{"email":"plain@example.com","password":"`+usersAPIPassword+`"}`, adminCookies, adminCSRF)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create plain = %d body=%s", rec.Code, rec.Body.String())
	}
	plainLogin, appErr := s.svc.Login(s.ctx, "plain@example.com", usersAPIPassword)
	if appErr != nil || plainLogin.Session == nil {
		t.Fatalf("plain login: %+v %v", plainLogin, appErr)
	}
	plainCookies, _ := sessionAuthCookies(*plainLogin.Session)
	s.audit.reset()
	rec = s.do(http.MethodGet, "/api/v1/users", "", plainCookies, "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("plain list = %d body=%s", rec.Code, rec.Body.String())
	}
	validateUserContractResponse(t, doc, http.MethodGet, "/api/v1/users", rec)
	foundDenied := false
	for _, ev := range s.audit.snapshot() {
		if ev.Action == identity.AuditActionAuthorizationDeny && ev.Outcome == "denied" &&
			ev.Details["reason"] == "permission_denied" {
			foundDenied = true
		}
	}
	if !foundDenied {
		t.Fatalf("missing service denial audit: %+v", s.audit.snapshot())
	}
}

func TestUsersAPIProtectionCookieClearingAndLastAdmin(t *testing.T) {
	s := newUserAPITestServer(t, httpx.GateServices{})
	doc := s.userContractDoc()
	_, adminSession := s.registerAndLogin("root@example.com", usersAPIPassword)
	adminCookies, adminCSRF := sessionAuthCookies(adminSession)
	adminRoleID := s.platformAdminRoleID()

	// 创建第二个管理员并登录。
	rec := s.do(http.MethodPost, "/api/v1/users",
		`{"email":"admin2@example.com","password":"`+usersAPIPassword+`","role_ids":["`+adminRoleID+`"]}`,
		adminCookies, adminCSRF)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create admin2 = %d body=%s", rec.Code, rec.Body.String())
	}
	var admin2 identity.AdminUserDetail
	if err := json.Unmarshal(decodeAPIEnvelope(t, rec).Data, &admin2); err != nil {
		t.Fatal(err)
	}
	admin2Login, appErr := s.svc.Login(s.ctx, "admin2@example.com", usersAPIPassword)
	if appErr != nil || admin2Login.Session == nil {
		t.Fatalf("admin2 login: %+v %v", admin2Login, appErr)
	}
	admin2Cookies, admin2CSRF := sessionAuthCookies(*admin2Login.Session)

	assertCleared := func(rec *httptest.ResponseRecorder) {
		t.Helper()
		if !strings.Contains(rec.Header().Get("Clear-Site-Data"), `"cookies"`) {
			t.Fatalf("missing Clear-Site-Data cookies: %q", rec.Header().Get("Clear-Site-Data"))
		}
		cookies := rec.Result().Cookies()
		cleared := map[string]bool{}
		for _, c := range cookies {
			if c.MaxAge < 0 && c.Value == "" {
				cleared[c.Name] = true
			}
		}
		for _, name := range []string{identity.SessionCookieName, identity.CSRFCookieName} {
			if !cleared[name] {
				t.Fatalf("cookie %s not cleared: %v", name, cookies)
			}
		}
	}

	// 自停用（存在另一活跃管理员）：清除当前 Cookie，旧会话失效。
	rec = s.do(http.MethodPost, "/api/v1/users/"+admin2.ID+"/disable", "", admin2Cookies, admin2CSRF)
	if rec.Code != http.StatusOK {
		t.Fatalf("self disable = %d body=%s", rec.Code, rec.Body.String())
	}
	validateUserContractResponse(t, doc, http.MethodPost, "/api/v1/users/{id}/disable", rec)
	assertCleared(rec)
	if rec = s.do(http.MethodGet, "/api/v1/auth/me", "", admin2Cookies, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("self-disabled session = %d", rec.Code)
	}
	// 管理员重新启用 admin2 后可登录；自重置密码清除 Cookie 且旧会话失效。
	rec = s.do(http.MethodPost, "/api/v1/users/"+admin2.ID+"/enable", "", adminCookies, adminCSRF)
	if rec.Code != http.StatusOK {
		t.Fatalf("enable admin2 = %d body=%s", rec.Code, rec.Body.String())
	}
	admin2Login2, appErr := s.svc.Login(s.ctx, "admin2@example.com", usersAPIPassword)
	if appErr != nil || admin2Login2.Session == nil {
		t.Fatalf("admin2 relogin: %+v %v", admin2Login2, appErr)
	}
	admin2Cookies, admin2CSRF = sessionAuthCookies(*admin2Login2.Session)
	newPassword := "admin2 self reset passphrase"
	rec = s.do(http.MethodPost, "/api/v1/users/"+admin2.ID+"/reset-password",
		`{"new_password":"`+newPassword+`"}`, admin2Cookies, admin2CSRF)
	if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
		t.Fatalf("self reset = %d body=%q", rec.Code, rec.Body.String())
	}
	validateUserContractResponse(t, doc, http.MethodPost, "/api/v1/users/{id}/reset-password", rec)
	assertCleared(rec)
	if rec = s.do(http.MethodGet, "/api/v1/auth/me", "", admin2Cookies, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("self-reset session = %d", rec.Code)
	}
	// 自删：使用新口令重新登录后删除自身，清除 Cookie；随后只剩 root 一个活跃管理员。
	admin2Login3, appErr := s.svc.Login(s.ctx, "admin2@example.com", newPassword)
	if appErr != nil || admin2Login3.Session == nil {
		t.Fatalf("admin2 login after reset: %+v %v", admin2Login3, appErr)
	}
	admin2Cookies, admin2CSRF = sessionAuthCookies(*admin2Login3.Session)
	rec = s.do(http.MethodDelete, "/api/v1/users/"+admin2.ID, "", admin2Cookies, admin2CSRF)
	if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
		t.Fatalf("self delete = %d body=%q", rec.Code, rec.Body.String())
	}
	validateUserContractResponse(t, doc, http.MethodDelete, "/api/v1/users/{id}", rec)
	assertCleared(rec)

	// 最后活跃平台管理员保护：停用/删除/降级均 409 + data.reason=last_platform_admin。
	rootID := s.queryString("SELECT id FROM users WHERE email = 'root@example.com'")
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/api/v1/users/" + rootID + "/disable", ""},
		{http.MethodDelete, "/api/v1/users/" + rootID, ""},
		{http.MethodDelete, "/api/v1/users/" + rootID + "/roles/" + adminRoleID, ""},
	} {
		rec = s.do(tc.method, tc.path, tc.body, adminCookies, adminCSRF)
		if rec.Code != http.StatusConflict {
			t.Fatalf("%s %s = %d body=%s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
		env := decodeAPIEnvelope(t, rec)
		var reason core.ReasonData
		if err := json.Unmarshal(env.Data, &reason); err != nil || reason.Reason != identity.ReasonLastPlatformAdmin {
			t.Fatalf("%s %s data=%s err=%v", tc.method, tc.path, env.Data, err)
		}
		validateUserContractResponse(t, doc, tc.method, tc.path, rec)
	}
	// 写操作缺 CSRF 不产生副作用（403 CSRF_FAILED）。
	rec = s.do(http.MethodPost, "/api/v1/users/"+rootID+"/disable", "", adminCookies, "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("disable without csrf = %d", rec.Code)
	}
	env := decodeAPIEnvelope(t, rec)
	if env.Code != core.CodeCSRFailed {
		t.Fatalf("disable without csrf code=%s", env.Code)
	}
	validateUserContractResponse(t, doc, http.MethodPost, "/api/v1/users/{id}/disable", rec)
}

func TestUsersAPIAuditWriterPersistsResetPassword(t *testing.T) {
	st := testdb.SQLite(t).Open(t)
	writer, err := audit.NewWriter(st, audit.WriterOptions{ReplicaID: "users-api-audit"})
	if err != nil {
		t.Fatal(err)
	}
	s := newUserAPITestServerWithStore(t, st, httpx.GateServices{}, identity.WithAuditWriter(writer))
	_, adminSession := s.registerAndLogin("audit-root@example.com", usersAPIPassword)
	adminCookies, adminCSRF := sessionAuthCookies(adminSession)
	rec := s.do(http.MethodPost, "/api/v1/users",
		`{"email":"audit-target@example.com","password":"`+usersAPIPassword+`"}`, adminCookies, adminCSRF)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create target = %d body=%s", rec.Code, rec.Body.String())
	}
	var target identity.AdminUserDetail
	if err := json.Unmarshal(decodeAPIEnvelope(t, rec).Data, &target); err != nil {
		t.Fatal(err)
	}
	targetLogin, appErr := s.svc.Login(s.ctx, "audit-target@example.com", usersAPIPassword)
	if appErr != nil || targetLogin.Session == nil {
		t.Fatalf("target login: %+v %v", targetLogin, appErr)
	}
	newPassword := "audit writer reset passphrase"
	rec = s.do(http.MethodPost, "/api/v1/users/"+target.ID+"/reset-password",
		`{"new_password":"`+newPassword+`"}`, adminCookies, adminCSRF)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("reset = %d body=%s", rec.Code, rec.Body.String())
	}
	var action, outcome, resourceType, resourceID, details string
	if err := st.QueryRow(s.ctx,
		"SELECT action, outcome, resource_type, resource_id, details FROM audit_logs ORDER BY chain_seq DESC LIMIT 1").
		Scan(&action, &outcome, &resourceType, &resourceID, &details); err != nil {
		t.Fatalf("query audit_logs: %v", err)
	}
	if action != identity.AuditActionUserPasswordReset || outcome != "success" || resourceType != "user" ||
		resourceID != target.ID || !audit.ValidAction(action) {
		t.Fatalf("audit row = %s/%s/%s/%s details=%s", action, outcome, resourceType, resourceID, details)
	}
	if strings.Contains(details, newPassword) || strings.Contains(details, usersAPIPassword) {
		t.Fatalf("audit details leaked password: %s", details)
	}
	if n := s.queryInt("SELECT COUNT(*) FROM user_sessions WHERE user_id = ? AND revoked_at IS NULL", target.ID); n != 0 {
		t.Fatalf("active sessions after reset = %d", n)
	}
	if reason := s.queryString("SELECT revoked_reason FROM user_sessions WHERE id = ?", targetLogin.Session.ID); reason != "admin_reset" {
		t.Fatalf("revoked_reason = %q", reason)
	}
}

func TestUsersAPIPostgreSQLSmoke(t *testing.T) {
	db := testdb.Postgres(t)
	st := db.Open(t)
	s := newUserAPITestServerWithStore(t, st, httpx.GateServices{})
	doc := s.userContractDoc()
	_, adminSession := s.registerAndLogin("pg-root@example.com", usersAPIPassword)
	adminCookies, adminCSRF := sessionAuthCookies(adminSession)
	rec := s.do(http.MethodPost, "/api/v1/users",
		`{"email":"pg-user@example.com","password":"`+usersAPIPassword+`"}`, adminCookies, adminCSRF)
	if rec.Code != http.StatusCreated {
		t.Fatalf("pg create = %d body=%s", rec.Code, rec.Body.String())
	}
	validateUserContractResponse(t, doc, http.MethodPost, "/api/v1/users", rec)
	rec = s.do(http.MethodGet, "/api/v1/users?status=active&sort=email", "", adminCookies, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("pg list = %d body=%s", rec.Code, rec.Body.String())
	}
	validateUserContractResponse(t, doc, http.MethodGet, "/api/v1/users", rec)
	rootID := s.queryString("SELECT id FROM users WHERE email = 'pg-root@example.com'")
	rec = s.do(http.MethodPost, "/api/v1/users/"+rootID+"/disable", "", adminCookies, adminCSRF)
	if rec.Code != http.StatusConflict {
		t.Fatalf("pg last admin disable = %d body=%s", rec.Code, rec.Body.String())
	}
	validateUserContractResponse(t, doc, http.MethodPost, "/api/v1/users/{id}/disable", rec)
}

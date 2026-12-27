package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/imleafz/containix/internal/api"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/crypto"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/store"
	"github.com/imleafz/containix/internal/testutil/testdb"
)

func TestAuthRouteMetadata(t *testing.T) {
	reg := httpx.NewRegistry(httpx.RegistryOptions{})
	if err := api.Register(reg); err != nil {
		t.Fatalf("api.Register: %v", err)
	}
	cases := []struct {
		id     string
		op     string
		method string
		path   string
		auth   httpx.MetaAuth
		csrf   httpx.MetaCSRF
		rate   httpx.MetaRateLimit
		audit  []string
	}{
		{api.RouteIDAuthRegister, api.OperationAuthRegister, http.MethodPost, "/api/v1/auth/register", httpx.MetaAuthPublic, httpx.MetaCSRFRequired, httpx.MetaRateLimitAuth, []string{httpx.AuditTokenAuth}},
		{api.RouteIDAuthLogin, api.OperationAuthLogin, http.MethodPost, "/api/v1/auth/login", httpx.MetaAuthPublic, httpx.MetaCSRFRequired, httpx.MetaRateLimitAuth, []string{httpx.AuditTokenAuth}},
		{api.RouteIDAuthCSRF, api.OperationAuthCSRF, http.MethodGet, "/api/v1/auth/csrf", httpx.MetaAuthPublic, httpx.MetaCSRFNone, httpx.MetaRateLimitAuth, []string{httpx.AuditTokenNone}},
		{api.RouteIDAuthMe, api.OperationAuthMe, http.MethodGet, "/api/v1/auth/me", httpx.MetaAuthSession, httpx.MetaCSRFNone, httpx.MetaRateLimitAPIDefault, []string{httpx.AuditTokenAuth}},
		{api.RouteIDAuthLogout, api.OperationAuthLogout, http.MethodPost, "/api/v1/auth/logout", httpx.MetaAuthPublic, httpx.MetaCSRFRequired, httpx.MetaRateLimitAuth, []string{httpx.AuditTokenAuth}},
		{api.RouteIDAuthLogoutAll, api.OperationAuthLogoutAll, http.MethodPost, "/api/v1/auth/logout-all", httpx.MetaAuthPublic, httpx.MetaCSRFRequired, httpx.MetaRateLimitAuth, []string{httpx.AuditTokenAuth}},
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
			meta.Surface != httpx.MetaSurfaceAPI || meta.Auth != tc.auth || meta.CSRF != tc.csrf ||
			meta.RateLimit != tc.rate || meta.Scope != httpx.MetaScopeSelf || meta.Module != "" ||
			meta.Permission != "" || meta.Elevation != httpx.MetaElevationNone ||
			meta.Concurrency != httpx.MetaConcurrencyNone || meta.Idempotency != httpx.MetaIdempotencyNone ||
			strings.Join(meta.Audit, ",") != strings.Join(tc.audit, ",") || !meta.InOpenAPI() {
			t.Fatalf("route %q metadata drifted: %+v", tc.id, meta)
		}
	}
}

type authTestServer struct {
	t       *testing.T
	st      *store.Store
	svc     *identity.Service
	handler http.Handler
	reg     *httpx.Registry
	audit   *auditRecorder
}

func newAuthTestServer(t *testing.T, opts ...identity.Option) *authTestServer {
	t.Helper()
	db := testdb.SQLite(t)
	st := db.Open(t)
	suite, err := crypto.NewDefaultSuite("")
	if err != nil {
		t.Fatal(err)
	}
	svc, err := identity.New(st, suite, opts...)
	if err != nil {
		t.Fatalf("identity.New: %v", err)
	}
	audit := &auditRecorder{}
	reg := httpx.NewRegistry(httpx.RegistryOptions{
		Services: httpx.GateServices{
			Authenticator: svc,
			CSRFValidator: identity.CSRFValidator{},
			AuditSink:     audit,
		},
	})
	if err := api.RegisterWithIdentity(reg, svc); err != nil {
		t.Fatalf("api.RegisterWithIdentity: %v", err)
	}
	h := httpx.New(httpx.Options{LogSampleRate: 0}).Wrap(reg)
	return &authTestServer{t: t, st: st, svc: svc, handler: h, reg: reg, audit: audit}
}

func (s *authTestServer) writeSettings(doc string) {
	s.t.Helper()
	now := store.CurrentMillisExpr(s.st.Dialect())
	if _, err := s.st.Exec(context.Background(), "INSERT INTO system_settings (id, version, document, updated_by, created_at, updated_at) VALUES (1, 1, ?, 'test', "+now+", "+now+") ON CONFLICT(id) DO UPDATE SET document=excluded.document", doc); err != nil {
		s.t.Fatalf("write settings: %v", err)
	}
}

type authRequestOptions struct {
	body        string
	contentType string
	cookies     []*http.Cookie
	csrfHeader  string
	origin      string
	header      map[string]string
}

func (s *authTestServer) do(method, path string, opts authRequestOptions) *httptest.ResponseRecorder {
	s.t.Helper()
	var req *http.Request
	if opts.body != "" {
		req = httptest.NewRequest(method, "http://app.example.com"+path, strings.NewReader(opts.body))
	} else {
		req = httptest.NewRequest(method, "http://app.example.com"+path, nil)
	}
	if opts.contentType != "" {
		req.Header.Set("Content-Type", opts.contentType)
	}
	for _, c := range opts.cookies {
		req.AddCookie(c)
	}
	if opts.csrfHeader != "" {
		req.Header.Set(identity.CSRFHeaderName, opts.csrfHeader)
	}
	if opts.origin != "" {
		req.Header.Set("Origin", opts.origin)
	}
	for k, v := range opts.header {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	s.handler.ServeHTTP(rec, req)
	return rec
}

func preAuthCSRF() string {
	return identity.SessionCSRFToken("api-test-preauth-seed")
}

func cookiesFrom(rec *httptest.ResponseRecorder) map[string]*http.Cookie {
	out := map[string]*http.Cookie{}
	for _, c := range rec.Result().Cookies() {
		out[c.Name] = c
	}
	return out
}

func assertClearedSessionCookie(t *testing.T, c *http.Cookie) {
	t.Helper()
	if c == nil || c.Value != "" || c.MaxAge >= 0 || c.Expires.IsZero() || !c.Expires.Before(time.Now()) ||
		!c.Secure || c.Path != "/" || c.Domain != "" || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode {
		t.Fatalf("session cookie not cleared with persistent-fallback semantics: %+v", c)
	}
}

func TestAuthRegisterLoginMeLogoutFlow(t *testing.T) {
	s := newAuthTestServer(t)
	csrf := preAuthCSRF()
	preCookies := []*http.Cookie{{Name: identity.CSRFCookieName, Value: csrf}}

	// Content-Type 缺失 -> 415；未知字段 -> 422 unknown_field；非法 JSON -> 400。
	rec := s.do(http.MethodPost, "/api/v1/auth/register", authRequestOptions{
		body: `{"email":"a@example.com","password":"correct horse battery staple"}`, cookies: preCookies, csrfHeader: csrf,
	})
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("missing content-type = %d body=%s", rec.Code, rec.Body.String())
	}
	if env := decodeAPIEnvelope(t, rec); env.Code != core.CodeUnsupportedMediaType {
		t.Fatalf("missing content-type envelope = %+v", env)
	}
	rec = s.do(http.MethodPost, "/api/v1/auth/register", authRequestOptions{
		contentType: "application/json", body: `{"email":"a@example.com","password":"correct horse battery staple","extra":1}`,
		cookies: preCookies, csrfHeader: csrf,
	})
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unknown field = %d body=%s", rec.Code, rec.Body.String())
	}
	if fields := envelopeFields(t, decodeAPIEnvelope(t, rec)); len(fields) != 1 || fields[0].Field != "extra" || fields[0].Code != core.FieldUnknownField {
		t.Fatalf("unknown field errors = %+v", fields)
	}
	rec = s.do(http.MethodPost, "/api/v1/auth/register", authRequestOptions{
		contentType: "application/json", body: `{"email":`, cookies: preCookies, csrfHeader: csrf,
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad json = %d", rec.Code)
	}
	if env := decodeAPIEnvelope(t, rec); env.Code != core.CodeInvalidRequest {
		t.Fatalf("bad json envelope = %+v", env)
	}
	// 未知查询参数 -> 422 unknown_parameter。
	rec = s.do(http.MethodPost, "/api/v1/auth/register?foo=1", authRequestOptions{
		contentType: "application/json", body: `{"email":"a@example.com","password":"correct horse battery staple"}`,
		cookies: preCookies, csrfHeader: csrf,
	})
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("unknown query = %d", rec.Code)
	}
	if fields := envelopeFields(t, decodeAPIEnvelope(t, rec)); len(fields) != 1 || fields[0].Field != "foo" || fields[0].Code != core.FieldUnknownParameter {
		t.Fatalf("unknown query fields = %+v", fields)
	}

	// CSRF/Origin：缺失/不匹配/跨源均 403 且不写库。
	for name, opts := range map[string]authRequestOptions{
		"missing csrf": {contentType: "application/json", body: `{"email":"a@example.com","password":"correct horse battery staple"}`},
		"wrong header": {contentType: "application/json", body: `{"email":"a@example.com","password":"correct horse battery staple"}`,
			cookies: preCookies, csrfHeader: identity.SessionCSRFToken("other")},
		"wrong cookie": {contentType: "application/json", body: `{"email":"a@example.com","password":"correct horse battery staple"}`,
			cookies: []*http.Cookie{{Name: identity.CSRFCookieName, Value: identity.SessionCSRFToken("other")}}, csrfHeader: csrf},
		"cross origin": {contentType: "application/json", body: `{"email":"a@example.com","password":"correct horse battery staple"}`,
			cookies: preCookies, csrfHeader: csrf, origin: "https://evil.example.com"},
		"null origin": {contentType: "application/json", body: `{"email":"a@example.com","password":"correct horse battery staple"}`,
			cookies: preCookies, csrfHeader: csrf, origin: "null"},
	} {
		rec = s.do(http.MethodPost, "/api/v1/auth/register", opts)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s = %d body=%s", name, rec.Code, rec.Body.String())
		}
		if env := decodeAPIEnvelope(t, rec); env.Code != core.CodeCSRFailed {
			t.Fatalf("%s envelope = %+v", name, env)
		}
	}
	var userCount int64
	if err := s.st.QueryRow(context.Background(), "SELECT COUNT(*) FROM users").Scan(&userCount); err != nil || userCount != 0 {
		t.Fatalf("users after rejected requests = %d err=%v", userCount, err)
	}

	// 首管理员注册：201 + Location + 用户 JSON（无秘密），不签发会话。
	rec = s.do(http.MethodPost, "/api/v1/auth/register", authRequestOptions{
		contentType: "application/json", body: `{"email":"  Admin@Example.COM ","password":"correct horse battery staple","display_name":" Admin "}`,
		cookies: preCookies, csrfHeader: csrf,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("register = %d body=%s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Location") != "/api/v1/auth/me" {
		t.Fatalf("register Location = %q", rec.Header().Get("Location"))
	}
	if len(rec.Result().Cookies()) != 0 {
		t.Fatalf("register unexpectedly set cookies: %v", rec.Result().Cookies())
	}
	env := decodeAPIEnvelope(t, rec)
	var registered struct {
		ID          string `json:"id"`
		Email       string `json:"email"`
		DisplayName string `json:"display_name"`
		IsActive    bool   `json:"is_active"`
	}
	if err := json.Unmarshal(env.Data, &registered); err != nil {
		t.Fatalf("decode register data: %v data=%s", err, env.Data)
	}
	if !core.ValidateUUIDv7(registered.ID) || registered.Email != "admin@example.com" ||
		registered.DisplayName != "Admin" || !registered.IsActive {
		t.Fatalf("registered = %+v", registered)
	}
	if strings.Contains(rec.Body.String(), "password_hash") || strings.Contains(rec.Body.String(), "correct horse") {
		t.Fatalf("register response leaked secrets: %s", rec.Body.String())
	}

	// 注册关闭时再注册 -> 403 FEATURE_DISABLED；打开后成功。
	rec = s.do(http.MethodPost, "/api/v1/auth/register", authRequestOptions{
		contentType: "application/json", body: `{"email":"second@example.com","password":"correct horse battery staple"}`,
		cookies: preCookies, csrfHeader: csrf,
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("closed register = %d", rec.Code)
	}
	if env := decodeAPIEnvelope(t, rec); env.Code != core.CodeFeatureDisabled {
		t.Fatalf("closed register envelope = %+v", env)
	}
	s.writeSettings(`{"security":{"registration_enabled":true}}`)
	rec = s.do(http.MethodPost, "/api/v1/auth/register", authRequestOptions{
		contentType: "application/json", body: `{"email":"second@example.com","password":"correct horse battery staple"}`,
		cookies: preCookies, csrfHeader: csrf,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("open register = %d body=%s", rec.Code, rec.Body.String())
	}

	// 登录失败统一 401（无 WWW-Authenticate、无 Cookie），不泄露账户状态。
	wrongRec := s.do(http.MethodPost, "/api/v1/auth/login", authRequestOptions{
		contentType: "application/json", body: `{"email":"admin@example.com","password":"wrong password value"}`,
		cookies: preCookies, csrfHeader: csrf,
	})
	if wrongRec.Code != http.StatusUnauthorized || wrongRec.Header().Get("WWW-Authenticate") != "" || len(wrongRec.Result().Cookies()) != 0 {
		t.Fatalf("wrong login = %d headers=%v cookies=%v", wrongRec.Code, wrongRec.Header(), wrongRec.Result().Cookies())
	}
	wrongEnv := decodeAPIEnvelope(t, wrongRec)
	unknownRec := s.do(http.MethodPost, "/api/v1/auth/login", authRequestOptions{
		contentType: "application/json", body: `{"email":"nobody@example.com","password":"wrong password value"}`,
		cookies: preCookies, csrfHeader: csrf,
	})
	unknownEnv := decodeAPIEnvelope(t, unknownRec)
	if unknownRec.Code != http.StatusUnauthorized || unknownEnv.Code != core.CodeUnauthenticated ||
		wrongEnv.Code != core.CodeUnauthenticated || unknownEnv.Message != wrongEnv.Message {
		t.Fatalf("enumeration responses differ: wrong=%d/%+v unknown=%d/%+v", wrongRec.Code, wrongEnv, unknownRec.Code, unknownEnv)
	}

	// 成功登录：设置会话与派生 CSRF Cookie；响应体不含会话令牌与口令。
	rec = s.do(http.MethodPost, "/api/v1/auth/login", authRequestOptions{
		contentType: "application/json", body: `{"email":"admin@example.com","password":"correct horse battery staple"}`,
		cookies: preCookies, csrfHeader: csrf,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("login = %d body=%s", rec.Code, rec.Body.String())
	}
	loginEnv := decodeAPIEnvelope(t, rec)
	if !loginEnv.Success || loginEnv.Code != core.CodeOK {
		t.Fatalf("login envelope = %+v", loginEnv)
	}
	cookies := cookiesFrom(rec)
	sessionCookie := cookies[identity.SessionCookieName]
	csrfCookie := cookies[identity.CSRFCookieName]
	if sessionCookie == nil || csrfCookie == nil {
		t.Fatalf("login did not set cookies: %v", cookies)
	}
	if !httpx.IsValidSessionToken(sessionCookie.Value) || !sessionCookie.Secure || !sessionCookie.HttpOnly ||
		sessionCookie.SameSite != http.SameSiteLaxMode || sessionCookie.Path != "/" || sessionCookie.Domain != "" || sessionCookie.MaxAge != 0 {
		t.Fatalf("session cookie attrs = %+v", sessionCookie)
	}
	if csrfCookie.Value != identity.SessionCSRFToken(sessionCookie.Value) || csrfCookie.HttpOnly || !csrfCookie.Secure ||
		csrfCookie.SameSite != http.SameSiteLaxMode || csrfCookie.Path != "/" || csrfCookie.Domain != "" {
		t.Fatalf("csrf cookie attrs = %+v", csrfCookie)
	}
	loginBody := rec.Body.String()
	for _, secret := range []string{sessionCookie.Value, "correct horse battery staple", "password_hash"} {
		if strings.Contains(loginBody, secret) {
			t.Fatalf("login response leaked %q: %s", secret, loginBody)
		}
	}
	var loginData struct {
		MFARequired bool `json:"mfa_required"`
		User        struct {
			ID    string `json:"id"`
			Email string `json:"email"`
		} `json:"user"`
	}
	if err := json.Unmarshal(loginEnv.Data, &loginData); err != nil || loginData.MFARequired || loginData.User.Email != "admin@example.com" {
		t.Fatalf("login data = %s err=%v", loginEnv.Data, err)
	}

	// GET /auth/me：携带会话 Cookie 返回用户；未认证 401 无挑战；无效会话 401 并清除 Cookie。
	rec = s.do(http.MethodGet, "/api/v1/auth/me", authRequestOptions{
		cookies: []*http.Cookie{{Name: identity.SessionCookieName, Value: sessionCookie.Value}},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("me = %d body=%s", rec.Code, rec.Body.String())
	}
	meEnv := decodeAPIEnvelope(t, rec)
	var meData struct {
		ID    string `json:"id"`
		Email string `json:"email"`
	}
	if err := json.Unmarshal(meEnv.Data, &meData); err != nil || meData.Email != "admin@example.com" || meData.ID != registered.ID {
		t.Fatalf("me data = %s err=%v", meEnv.Data, err)
	}
	rec = s.do(http.MethodGet, "/api/v1/auth/me", authRequestOptions{})
	if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") != "" {
		t.Fatalf("anonymous me = %d headers=%v", rec.Code, rec.Header())
	}
	if env := decodeAPIEnvelope(t, rec); env.Code != core.CodeUnauthenticated {
		t.Fatalf("anonymous me envelope = %+v", env)
	}
	expiredToken := "cnxs_" + strings.Repeat("A", 43)
	rec = s.do(http.MethodGet, "/api/v1/auth/me", authRequestOptions{
		cookies: []*http.Cookie{{Name: identity.SessionCookieName, Value: expiredToken}},
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("invalid session me = %d", rec.Code)
	}
	cleared := cookiesFrom(rec)
	if c := cleared[identity.SessionCookieName]; c == nil || c.MaxAge >= 0 || c.Value != "" {
		t.Fatalf("invalid session did not clear session cookie: %v", cleared)
	}
	if c := cleared[identity.CSRFCookieName]; c == nil {
		t.Fatalf("invalid session did not clear csrf cookie: %v", cleared)
	}
	// 混合凭据一律 401。
	rec = s.do(http.MethodGet, "/api/v1/auth/me", authRequestOptions{
		cookies: []*http.Cookie{{Name: identity.SessionCookieName, Value: sessionCookie.Value}},
		header:  map[string]string{"Authorization": "Bearer cnx_test"},
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("mixed credentials = %d", rec.Code)
	}

	// 有效会话登出缺少 CSRF -> 403 且不吊销；携带派生 CSRF -> 204 + Clear-Site-Data + 清除 Cookie。
	sessionCookies := []*http.Cookie{
		{Name: identity.SessionCookieName, Value: sessionCookie.Value},
		{Name: identity.CSRFCookieName, Value: csrfCookie.Value},
	}
	rec = s.do(http.MethodPost, "/api/v1/auth/logout", authRequestOptions{cookies: sessionCookies})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("logout without csrf = %d", rec.Code)
	}
	if env := decodeAPIEnvelope(t, rec); env.Code != core.CodeCSRFailed {
		t.Fatalf("logout without csrf envelope = %+v", env)
	}
	rec = s.do(http.MethodGet, "/api/v1/auth/me", authRequestOptions{
		cookies: []*http.Cookie{{Name: identity.SessionCookieName, Value: sessionCookie.Value}},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("session revoked by CSRF failure: %d", rec.Code)
	}
	// 有效会话登出跨源/错误 Referer 同样 403 且不吊销会话。
	for _, opts := range []authRequestOptions{
		{cookies: sessionCookies, csrfHeader: csrfCookie.Value, origin: "https://evil.example"},
		{cookies: sessionCookies, csrfHeader: csrfCookie.Value, header: map[string]string{"Referer": "https://evil.example/page"}},
		{cookies: sessionCookies, csrfHeader: csrfCookie.Value, header: map[string]string{"Sec-Fetch-Site": "cross-site"}},
	} {
		rec = s.do(http.MethodPost, "/api/v1/auth/logout", opts)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("logout cross-origin/csrf failure = %d body=%s", rec.Code, rec.Body.String())
		}
		if env := decodeAPIEnvelope(t, rec); env.Code != core.CodeCSRFailed {
			t.Fatalf("logout cross-origin envelope = %+v", env)
		}
		rec = s.do(http.MethodGet, "/api/v1/auth/me", authRequestOptions{
			cookies: []*http.Cookie{{Name: identity.SessionCookieName, Value: sessionCookie.Value}},
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("session revoked by failed cross-origin logout: %d", rec.Code)
		}
	}
	rec = s.do(http.MethodPost, "/api/v1/auth/logout", authRequestOptions{
		cookies: sessionCookies, csrfHeader: csrfCookie.Value,
	})
	if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
		t.Fatalf("logout = %d body=%q", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Clear-Site-Data") != identity.ClearSiteDataValue || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("logout headers = %v", rec.Header())
	}
	if len(rec.Result().Cookies()) != 4 {
		t.Fatalf("logout cleared cookies=%d", len(rec.Result().Cookies()))
	}
	rec = s.do(http.MethodGet, "/api/v1/auth/me", authRequestOptions{
		cookies: []*http.Cookie{{Name: identity.SessionCookieName, Value: sessionCookie.Value}},
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("logged-out session still valid: %d", rec.Code)
	}
	// 无有效会话登出幂等 204（不要求 CSRF）并清除残留 Cookie。
	for _, cookie := range [][]*http.Cookie{nil, {{Name: identity.SessionCookieName, Value: expiredToken}}} {
		rec = s.do(http.MethodPost, "/api/v1/auth/logout", authRequestOptions{cookies: cookie})
		if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 || rec.Header().Get("Clear-Site-Data") != identity.ClearSiteDataValue {
			t.Fatalf("idempotent logout = %d headers=%v", rec.Code, rec.Header())
		}
		clearedIdempotent := cookiesFrom(rec)
		for _, name := range []string{identity.SessionCookieName, identity.CSRFCookieName, identity.PreAuthCookieName, identity.OneTimeAPIKeyCookieName} {
			c := clearedIdempotent[name]
			if c == nil || c.MaxAge >= 0 || c.Value != "" {
				t.Fatalf("idempotent logout did not clear %s: %v", name, clearedIdempotent)
			}
		}
	}

	// logout-all：吊销全部会话并返回 204；无有效会话幂等 204。
	loginRec := s.do(http.MethodPost, "/api/v1/auth/login", authRequestOptions{
		contentType: "application/json", body: `{"email":"admin@example.com","password":"correct horse battery staple"}`,
		cookies: preCookies, csrfHeader: csrf,
	})
	loginCookies := cookiesFrom(loginRec)
	if loginRec.Code != http.StatusOK || loginCookies[identity.SessionCookieName] == nil {
		t.Fatalf("second login failed: %d", loginRec.Code)
	}
	allCookies := []*http.Cookie{
		{Name: identity.SessionCookieName, Value: loginCookies[identity.SessionCookieName].Value},
		{Name: identity.CSRFCookieName, Value: loginCookies[identity.CSRFCookieName].Value},
	}
	rec = s.do(http.MethodPost, "/api/v1/auth/logout-all", authRequestOptions{
		cookies: allCookies, csrfHeader: loginCookies[identity.CSRFCookieName].Value,
	})
	if rec.Code != http.StatusNoContent || rec.Header().Get("Clear-Site-Data") != identity.ClearSiteDataValue {
		t.Fatalf("logout-all = %d headers=%v", rec.Code, rec.Header())
	}
	rec = s.do(http.MethodGet, "/api/v1/auth/me", authRequestOptions{
		cookies: []*http.Cookie{{Name: identity.SessionCookieName, Value: loginCookies[identity.SessionCookieName].Value}},
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("logout-all left session valid: %d", rec.Code)
	}
	rec = s.do(http.MethodPost, "/api/v1/auth/logout-all", authRequestOptions{})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("idempotent logout-all = %d", rec.Code)
	}

	// MFA 登录分支：返回 mfa_login 挑战与预认证 Cookie，不签发会话。
	if _, err := s.st.Exec(context.Background(), "INSERT INTO user_totp (user_id, secret_encrypted, enabled, confirmed_at, last_used_at, created_at, updated_at) VALUES (?, '{\"v\":1}', 1, 1, NULL, 1, 1)", registered.ID); err != nil {
		t.Fatalf("insert user_totp: %v", err)
	}
	s.writeSettings(`{"security":{"registration_enabled":true,"otp_enabled":true}}`)
	rec = s.do(http.MethodPost, "/api/v1/auth/login", authRequestOptions{
		contentType: "application/json", body: `{"email":"admin@example.com","password":"correct horse battery staple"}`,
		cookies: preCookies, csrfHeader: csrf,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("mfa login = %d body=%s", rec.Code, rec.Body.String())
	}
	mfaEnv := decodeAPIEnvelope(t, rec)
	var mfaData struct {
		MFARequired    bool   `json:"mfa_required"`
		ChallengeToken string `json:"challenge_token"`
	}
	if err := json.Unmarshal(mfaEnv.Data, &mfaData); err != nil || !mfaData.MFARequired ||
		!strings.HasPrefix(mfaData.ChallengeToken, "cnxc_") || len(mfaData.ChallengeToken) != 48 {
		t.Fatalf("mfa login data = %s err=%v", mfaEnv.Data, err)
	}
	mfaCookies := cookiesFrom(rec)
	assertClearedSessionCookie(t, mfaCookies[identity.SessionCookieName])
	pre := mfaCookies[identity.PreAuthCookieName]
	if pre == nil || pre.Value != mfaData.ChallengeToken || !pre.HttpOnly || !pre.Secure ||
		pre.SameSite != http.SameSiteLaxMode || pre.Path != "/" || pre.MaxAge != 300 {
		t.Fatalf("preauth cookie attrs = %+v", pre)
	}
}

func TestAuthCSRFTokenEndpointAndRotation(t *testing.T) {
	s := newAuthTestServer(t)

	// 公开预令牌端点：返回 43 字符随机 token 并设置 __Host- CSRF Cookie。
	rec := s.do(http.MethodGet, "/api/v1/auth/csrf", authRequestOptions{})
	if rec.Code != http.StatusOK {
		t.Fatalf("GET auth/csrf = %d body=%s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("auth/csrf headers = %v", rec.Header())
	}
	env := decodeAPIEnvelope(t, rec)
	var data struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(env.Data, &data); err != nil {
		t.Fatalf("decode csrf data: %v data=%s", err, env.Data)
	}
	if !identity.ValidCSRFTokenFormat(data.CSRFToken) || len(data.CSRFToken) != 43 {
		t.Fatalf("invalid csrf_token %q", data.CSRFToken)
	}
	cookies := cookiesFrom(rec)
	csrfCookie := cookies[identity.CSRFCookieName]
	if csrfCookie == nil || csrfCookie.Value != data.CSRFToken || !csrfCookie.Secure || csrfCookie.HttpOnly ||
		csrfCookie.SameSite != http.SameSiteLaxMode || csrfCookie.Path != "/" || csrfCookie.Domain != "" || csrfCookie.MaxAge != 0 {
		t.Fatalf("csrf cookie = %+v", csrfCookie)
	}
	preCookies := []*http.Cookie{{Name: identity.CSRFCookieName, Value: data.CSRFToken}}
	origin := "http://app.example.com"

	// 使用预令牌完成首次注册与登录。
	rec = s.do(http.MethodPost, "/api/v1/auth/register", authRequestOptions{
		contentType: "application/json",
		body:        `{"email":"csrf@example.com","password":"correct horse battery staple"}`,
		cookies:     preCookies, csrfHeader: data.CSRFToken, origin: origin,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("register with pre-token = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = s.do(http.MethodPost, "/api/v1/auth/login", authRequestOptions{
		contentType: "application/json",
		body:        `{"email":"csrf@example.com","password":"correct horse battery staple"}`,
		cookies:     preCookies, csrfHeader: data.CSRFToken, origin: origin,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("login with pre-token = %d body=%s", rec.Code, rec.Body.String())
	}
	loginCookies := cookiesFrom(rec)
	session := loginCookies[identity.SessionCookieName]
	sessionCSRF := loginCookies[identity.CSRFCookieName]
	if session == nil || sessionCSRF == nil {
		t.Fatalf("login cookies missing: %v", loginCookies)
	}
	if sessionCSRF.Value == data.CSRFToken {
		t.Fatal("login did not rotate CSRF token from pre-auth token")
	}
	wantDerived := identity.SessionCSRFToken(session.Value)
	if sessionCSRF.Value != wantDerived {
		t.Fatalf("login csrf cookie = %q, want derived %q", sessionCSRF.Value, wantDerived)
	}

	// 已认证会话访问 /auth/csrf 返回会话派生 token（不返回会话明文）；缺 Cookie 时补齐 Cookie。
	rec = s.do(http.MethodGet, "/api/v1/auth/csrf", authRequestOptions{
		cookies: []*http.Cookie{{Name: identity.SessionCookieName, Value: session.Value}},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("authenticated auth/csrf = %d body=%s", rec.Code, rec.Body.String())
	}
	env = decodeAPIEnvelope(t, rec)
	if err := json.Unmarshal(env.Data, &data); err != nil {
		t.Fatal(err)
	}
	if data.CSRFToken != wantDerived {
		t.Fatalf("authenticated csrf_token = %q, want %q", data.CSRFToken, wantDerived)
	}
	if strings.Contains(rec.Body.String(), session.Value) {
		t.Fatal("auth/csrf leaked session token")
	}
	if c := cookiesFrom(rec)[identity.CSRFCookieName]; c == nil || c.Value != wantDerived {
		t.Fatalf("auth/csrf did not set derived csrf cookie: %v", cookiesFrom(rec))
	}
	// 未知查询参数 422。
	rec = s.do(http.MethodGet, "/api/v1/auth/csrf?foo=1", authRequestOptions{})
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("auth/csrf unknown query = %d body=%s", rec.Code, rec.Body.String())
	}

	// MFA 登录分支：签发预认证 Cookie 并轮换预认证 CSRF Cookie，不设置会话 Cookie。
	rec = s.do(http.MethodGet, "/api/v1/auth/csrf", authRequestOptions{})
	env = decodeAPIEnvelope(t, rec)
	if err := json.Unmarshal(env.Data, &data); err != nil {
		t.Fatal(err)
	}
	preCSRF := data.CSRFToken
	preCookie := []*http.Cookie{{Name: identity.CSRFCookieName, Value: preCSRF}}
	var userID string
	if err := s.st.QueryRow(context.Background(), "SELECT id FROM users WHERE email = 'csrf@example.com'").Scan(&userID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.st.Exec(context.Background(), "INSERT INTO user_totp (user_id, secret_encrypted, enabled, confirmed_at, last_used_at, created_at, updated_at) VALUES (?, '{\"v\":1}', 1, 1, NULL, 1, 1)", userID); err != nil {
		t.Fatal(err)
	}
	s.writeSettings(`{"security":{"otp_enabled":true}}`)
	rec = s.do(http.MethodPost, "/api/v1/auth/login", authRequestOptions{
		contentType: "application/json",
		body:        `{"email":"csrf@example.com","password":"correct horse battery staple"}`,
		cookies:     preCookie, csrfHeader: preCSRF, origin: origin,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("mfa login = %d body=%s", rec.Code, rec.Body.String())
	}
	var mfaData struct {
		MFARequired bool `json:"mfa_required"`
	}
	env = decodeAPIEnvelope(t, rec)
	if err := json.Unmarshal(env.Data, &mfaData); err != nil || !mfaData.MFARequired {
		t.Fatalf("mfa login data = %s err=%v", env.Data, err)
	}
	mfaCookies := cookiesFrom(rec)
	assertClearedSessionCookie(t, mfaCookies[identity.SessionCookieName])
	if mfaCookies[identity.PreAuthCookieName] == nil {
		t.Fatalf("mfa login missing preauth cookie: %v", mfaCookies)
	}
	if c := mfaCookies[identity.CSRFCookieName]; c == nil || c.Value == preCSRF || !identity.ValidCSRFTokenFormat(c.Value) {
		t.Fatalf("mfa login did not rotate preauth csrf cookie: %+v", c)
	}
}

func TestAuthCSRFOriginMatrix(t *testing.T) {
	s := newAuthTestServer(t)
	rec := s.do(http.MethodGet, "/api/v1/auth/csrf", authRequestOptions{})
	if rec.Code != http.StatusOK {
		t.Fatalf("GET auth/csrf = %d", rec.Code)
	}
	env := decodeAPIEnvelope(t, rec)
	var data struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(env.Data, &data); err != nil {
		t.Fatal(err)
	}
	csrf := data.CSRFToken
	preCookies := []*http.Cookie{{Name: identity.CSRFCookieName, Value: csrf}}
	invalidBody := `{"email":"bad","password":"short"}`

	cases := []struct {
		name       string
		headers    map[string]string
		origin     string
		csrfHeader string
		cookies    []*http.Cookie
		wantStatus int
	}{
		{"matching origin passes to handler validation", map[string]string{}, "http://app.example.com", csrf, preCookies, http.StatusUnprocessableEntity},
		{"matching origin default port normalized", map[string]string{}, "http://app.example.com:80", csrf, preCookies, http.StatusUnprocessableEntity},
		{"matching referer fallback", map[string]string{"Referer": "http://app.example.com/login"}, "", csrf, preCookies, http.StatusUnprocessableEntity},
		{"both origin and referer absent accepted with csrf", map[string]string{}, "", csrf, preCookies, http.StatusUnprocessableEntity},
		{"cross origin rejected", map[string]string{}, "https://evil.example", csrf, preCookies, http.StatusForbidden},
		{"null origin rejected", map[string]string{}, "null", csrf, preCookies, http.StatusForbidden},
		{"origin suffix rejected", map[string]string{}, "http://app.example.com.evil.example", csrf, preCookies, http.StatusForbidden},
		{"origin prefix rejected", map[string]string{}, "http://evil-app.example.com", csrf, preCookies, http.StatusForbidden},
		{"wrong scheme rejected", map[string]string{}, "https://app.example.com", csrf, preCookies, http.StatusForbidden},
		{"cross origin takes precedence over good referer", map[string]string{"Referer": "http://app.example.com/login"}, "https://evil.example", csrf, preCookies, http.StatusForbidden},
		{"bad referer rejected", map[string]string{"Referer": "https://evil.example/login"}, "", csrf, preCookies, http.StatusForbidden},
		{"both absent invalid csrf rejected", map[string]string{}, "", "wrong", preCookies, http.StatusForbidden},
		{"fetch metadata same-origin accepted", map[string]string{"Sec-Fetch-Site": "same-origin"}, "", csrf, preCookies, http.StatusUnprocessableEntity},
		{"fetch metadata none accepted", map[string]string{"Sec-Fetch-Site": "none"}, "", csrf, preCookies, http.StatusUnprocessableEntity},
		{"fetch metadata cross-site rejected", map[string]string{"Sec-Fetch-Site": "cross-site"}, "http://app.example.com", csrf, preCookies, http.StatusForbidden},
		{"fetch metadata cross-site rejected with matching origin", map[string]string{"Sec-Fetch-Site": "cross-site"}, "http://app.example.com", csrf, preCookies, http.StatusForbidden},
		{"fetch metadata same-site rejected", map[string]string{"Sec-Fetch-Site": "same-site"}, "http://app.example.com", csrf, preCookies, http.StatusForbidden},
		{"good origin but invalid csrf rejected", map[string]string{}, "http://app.example.com", "wrong", preCookies, http.StatusForbidden},
		{"missing csrf cookie rejected", map[string]string{}, "http://app.example.com", csrf, nil, http.StatusForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := s.do(http.MethodPost, "/api/v1/auth/register", authRequestOptions{
				contentType: "application/json", body: invalidBody,
				cookies: tc.cookies, csrfHeader: tc.csrfHeader, origin: tc.origin, header: tc.headers,
			})
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d body=%s", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if tc.wantStatus == http.StatusForbidden {
				if env := decodeAPIEnvelope(t, rec); env.Code != core.CodeCSRFailed {
					t.Fatalf("envelope = %+v", env)
				}
			}
		})
	}
	// 多 Origin 头拒绝。
	req := httptest.NewRequest(http.MethodPost, "http://app.example.com/api/v1/auth/register", strings.NewReader(invalidBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Add("Origin", "http://app.example.com")
	req.Header.Add("Origin", "https://evil.example")
	req.Header.Set(identity.CSRFHeaderName, csrf)
	req.AddCookie(preCookies[0])
	multiRec := httptest.NewRecorder()
	s.handler.ServeHTTP(multiRec, req)
	if multiRec.Code != http.StatusForbidden {
		t.Fatalf("multiple Origin headers = %d body=%s", multiRec.Code, multiRec.Body.String())
	}

	// 表单字段 _csrf 同样被接受（公开表单路径）：通过 CSRF 后因非 JSON Content-Type 返回 415。
	formReq := httptest.NewRequest(http.MethodPost, "http://app.example.com/api/v1/auth/register",
		strings.NewReader("_csrf="+csrf+"&email=bad&password=short"))
	formReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	formReq.Header.Set("Origin", "http://app.example.com")
	formReq.AddCookie(preCookies[0])
	formRec := httptest.NewRecorder()
	s.handler.ServeHTTP(formRec, formReq)
	if formRec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("form _csrf token = %d body=%s", formRec.Code, formRec.Body.String())
	}
	// 表单缺少 token -> 403。
	badForm := strings.NewReader("email=bad&password=short")
	formReq = httptest.NewRequest(http.MethodPost, "http://app.example.com/api/v1/auth/register", badForm)
	formReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	formReq.Header.Set("Origin", "http://app.example.com")
	formReq.AddCookie(preCookies[0])
	formRec = httptest.NewRecorder()
	s.handler.ServeHTTP(formRec, formReq)
	if formRec.Code != http.StatusForbidden {
		t.Fatalf("form missing token = %d body=%s", formRec.Code, formRec.Body.String())
	}
}

func TestAuthCSRFTokenRandomSourceFailureFailsClosed(t *testing.T) {
	s := newAuthTestServer(t, identity.WithRandomBytes(func(int) ([]byte, error) {
		return nil, errors.New("rng unavailable")
	}))
	rec := s.do(http.MethodGet, "/api/v1/auth/csrf", authRequestOptions{})
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("GET auth/csrf with failing random = %d body=%s", rec.Code, rec.Body.String())
	}
	if env := decodeAPIEnvelope(t, rec); env.Code != core.CodeInternalError {
		t.Fatalf("failing random envelope = %+v", env)
	}
	if len(rec.Result().Cookies()) != 0 {
		t.Fatalf("failing random wrote cookies: %v", rec.Result().Cookies())
	}
	// 已存在合法 CSRF Cookie 时无需随机源，可直接复用并返回 200。
	existing := preAuthCSRF()
	rec = s.do(http.MethodGet, "/api/v1/auth/csrf", authRequestOptions{
		cookies: []*http.Cookie{{Name: identity.CSRFCookieName, Value: existing}},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("existing cookie reuse = %d body=%s", rec.Code, rec.Body.String())
	}
	env := decodeAPIEnvelope(t, rec)
	var data struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(env.Data, &data); err != nil || data.CSRFToken != existing {
		t.Fatalf("existing cookie reuse data = %s err=%v", env.Data, err)
	}
}

func TestAuthMFALoginRandomSourceFailureWritesNoCookies(t *testing.T) {
	var calls int
	s := newAuthTestServer(t, identity.WithRandomBytes(func(n int) ([]byte, error) {
		calls++
		if calls == 1 {
			return bytes.Repeat([]byte{1}, 32), nil
		}
		return nil, errors.New("rng failed")
	}))
	csrf := preAuthCSRF()
	preCookies := []*http.Cookie{{Name: identity.CSRFCookieName, Value: csrf}}
	origin := "http://app.example.com"
	rec := s.do(http.MethodPost, "/api/v1/auth/register", authRequestOptions{
		contentType: "application/json",
		body:        `{"email":"mfa-rng@example.com","password":"correct horse battery staple"}`,
		cookies:     preCookies, csrfHeader: csrf, origin: origin,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("register = %d body=%s", rec.Code, rec.Body.String())
	}
	var userID string
	if err := s.st.QueryRow(context.Background(), "SELECT id FROM users WHERE email = 'mfa-rng@example.com'").Scan(&userID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.st.Exec(context.Background(), "INSERT INTO user_totp (user_id, secret_encrypted, enabled, confirmed_at, last_used_at, created_at, updated_at) VALUES (?, '{\"v\":1}', 1, 1, NULL, 1, 1)", userID); err != nil {
		t.Fatal(err)
	}
	s.writeSettings(`{"security":{"otp_enabled":true}}`)
	rec = s.do(http.MethodPost, "/api/v1/auth/login", authRequestOptions{
		contentType: "application/json",
		body:        `{"email":"mfa-rng@example.com","password":"correct horse battery staple"}`,
		cookies:     preCookies, csrfHeader: csrf, origin: origin,
	})
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("mfa login with failing random = %d body=%s", rec.Code, rec.Body.String())
	}
	if env := decodeAPIEnvelope(t, rec); env.Code != core.CodeInternalError {
		t.Fatalf("mfa login failing random envelope = %+v", env)
	}
	if len(rec.Result().Cookies()) != 0 {
		t.Fatalf("mfa login failing random wrote cookies: %v", rec.Result().Cookies())
	}
	if calls != 2 {
		t.Fatalf("random source calls = %d, want 2 (challenge token + preauth csrf)", calls)
	}
}

func TestAuthMeInvalidSessionAuditsAuthFailure(t *testing.T) {
	s := newAuthTestServer(t)
	rec := s.do(http.MethodGet, "/api/v1/auth/me", authRequestOptions{
		cookies: []*http.Cookie{{Name: identity.SessionCookieName, Value: "cnxs_" + strings.Repeat("A", 43)}},
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("invalid session me = %d", rec.Code)
	}
	events := s.audit.events
	if len(events) != 1 || events[0].RouteID != api.RouteIDAuthMe || events[0].Outcome != "auth_failed" ||
		events[0].Reason != "invalid_session" {
		t.Fatalf("gateway auth failure audit = %+v", events)
	}
}

package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/imleafz/containix/internal/api"
	"github.com/imleafz/containix/internal/contract"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/crypto"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/store"
	"github.com/imleafz/containix/internal/testutil/testdb"
	"github.com/imleafz/containix/internal/testutil/testkeys"
)

const totpTestPassword = "correct horse battery staple"

type totpAPITestServer struct {
	t       *testing.T
	ctx     context.Context
	st      *store.Store
	suite   *crypto.Suite
	svc     *identity.Service
	reg     *httpx.Registry
	handler http.Handler
	audit   *profileAuditRecorder
	gwAudit *auditRecorder
}

func newTOTPAPITestServer(t *testing.T, gates httpx.GateServices, opts ...identity.Option) *totpAPITestServer {
	t.Helper()
	st := testdb.SQLite(t).Open(t)
	suite := testkeys.Suite(t)
	return newTOTPAPITestServerWithStore(t, st, suite, gates, opts...)
}

func newTOTPAPITestServerWithStore(t *testing.T, st *store.Store, suite *crypto.Suite, gates httpx.GateServices, opts ...identity.Option) *totpAPITestServer {
	t.Helper()
	if suite == nil {
		var err error
		suite, err = crypto.NewDefaultSuite("")
		if err != nil {
			t.Fatalf("crypto.NewDefaultSuite: %v", err)
		}
	}
	audit := &profileAuditRecorder{}
	gwAudit := &auditRecorder{}
	allOpts := append([]identity.Option{
		identity.WithAuditSink(audit),
		identity.WithBuiltinTOTPVerifier(),
	}, opts...)
	svc, err := identity.New(st, suite, allOpts...)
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
	h := httpx.New(httpx.Options{LogSampleRate: 0}).Wrap(reg)
	return &totpAPITestServer{
		t: t, ctx: context.Background(), st: st, suite: suite, svc: svc,
		reg: reg, handler: h, audit: audit, gwAudit: gwAudit,
	}
}

func (s *totpAPITestServer) writeSettings(document string) {
	s.t.Helper()
	now := store.CurrentMillisExpr(s.st.Dialect())
	if _, err := s.st.Exec(s.ctx,
		"INSERT INTO system_settings (id, version, document, updated_by, created_at, updated_at) VALUES (1, 1, ?, 'test', "+now+", "+now+") ON CONFLICT(id) DO UPDATE SET document=excluded.document",
		document); err != nil {
		s.t.Fatalf("write settings: %v", err)
	}
}

func (s *totpAPITestServer) exec(query string, args ...any) {
	s.t.Helper()
	if _, err := s.st.Exec(s.ctx, query, args...); err != nil {
		s.t.Fatalf("exec(%q): %v", query, err)
	}
}

func (s *totpAPITestServer) queryInt(query string, args ...any) int64 {
	s.t.Helper()
	var n int64
	if err := s.st.QueryRow(s.ctx, query, args...).Scan(&n); err != nil {
		s.t.Fatalf("queryInt(%q): %v", query, err)
	}
	return n
}

func (s *totpAPITestServer) queryString(query string, args ...any) string {
	s.t.Helper()
	var v string
	if err := s.st.QueryRow(s.ctx, query, args...).Scan(&v); err != nil {
		s.t.Fatalf("queryString(%q): %v", query, err)
	}
	return v
}

func (s *totpAPITestServer) do(method, path, body string, cookies []*http.Cookie, csrf string) *httptest.ResponseRecorder {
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

func (s *totpAPITestServer) registerAndLogin(email string) (identity.User, identity.Session) {
	s.t.Helper()
	reg, appErr := s.svc.Register(s.ctx, identity.RegisterInput{Email: email, Password: totpTestPassword, DisplayName: "TOTP"})
	if appErr != nil {
		s.t.Fatalf("Register(%s): %v", email, appErr)
	}
	login, appErr := s.svc.Login(s.ctx, email, totpTestPassword)
	if appErr != nil || login.Session == nil {
		s.t.Fatalf("Login(%s): %+v err=%v", email, login, appErr)
	}
	return reg.User, *login.Session
}

func (s *totpAPITestServer) contractDoc() *contract.Document {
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

func validateTOTPContractResponse(t *testing.T, doc *contract.Document, method, path string, rec *httptest.ResponseRecorder) {
	t.Helper()
	if err := doc.ValidateResponse(contract.ResponseInput{
		Method: method, Path: path, Status: rec.Code,
		ContentType: rec.Header().Get("Content-Type"),
		Body:        rec.Body.Bytes(), Headers: rec.Header(),
	}); err != nil {
		t.Fatalf("%s %s -> %d violates OpenAPI contract: %v body=%s", method, path, rec.Code, err, rec.Body.String())
	}
}

type rejectRateLimiter struct{}

func (rejectRateLimiter) AllowPreAuth(context.Context, *http.Request, httpx.RouteMeta, httpx.ClientInfo) httpx.RateLimitResult {
	return httpx.RateLimitResult{Allowed: false, RetryAfter: 1}
}

func (rejectRateLimiter) AllowPrincipal(context.Context, *http.Request, httpx.RouteMeta, httpx.Principal) httpx.RateLimitResult {
	return httpx.RateLimitResult{Allowed: true}
}

func totpAPICode(t *testing.T, secret string, offset time.Duration) string {
	t.Helper()
	code, err := identity.GenerateTOTPCode(secret, time.Now().Add(offset))
	if err != nil {
		t.Fatalf("GenerateTOTPCode: %v", err)
	}
	return code
}

func totpAPIWrongCode(t *testing.T, secret string, offset time.Duration) string {
	t.Helper()
	actual := totpAPICode(t, secret, offset)
	other := "000000"
	if actual == other {
		other = "111111"
	}
	return other
}

func TestTOTPRouteMetadata(t *testing.T) {
	reg := httpx.NewRegistry(httpx.RegistryOptions{})
	if err := api.Register(reg); err != nil {
		t.Fatalf("api.Register: %v", err)
	}
	cases := []struct {
		id         string
		op         string
		method     string
		path       string
		auth       httpx.MetaAuth
		permission string
		scope      httpx.MetaScope
		csrf       httpx.MetaCSRF
		rate       httpx.MetaRateLimit
		audit      []string
	}{
		{api.RouteIDTOTPSetup, api.OperationTOTPSetup, http.MethodPost, "/api/v1/totp/setup", httpx.MetaAuthSession, "", httpx.MetaScopeSelf, httpx.MetaCSRFRequired, httpx.MetaRateLimitAPIDefault, []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}},
		{api.RouteIDTOTPVerify, api.OperationTOTPVerify, http.MethodPost, "/api/v1/totp/verify", httpx.MetaAuthSession, "", httpx.MetaScopeSelf, httpx.MetaCSRFRequired, httpx.MetaRateLimitAuth, []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}},
		{api.RouteIDTOTPEnable, api.OperationTOTPEnable, http.MethodPost, "/api/v1/totp/enable", httpx.MetaAuthSession, "", httpx.MetaScopeSelf, httpx.MetaCSRFRequired, httpx.MetaRateLimitAuth, []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}},
		{api.RouteIDTOTPDisable, api.OperationTOTPDisable, http.MethodPost, "/api/v1/totp/disable", httpx.MetaAuthSession, "", httpx.MetaScopeSelf, httpx.MetaCSRFRequired, httpx.MetaRateLimitAuth, []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}},
		{api.RouteIDAuthVerifyMFA, api.OperationAuthVerifyMFA, http.MethodPost, "/api/v1/auth/verify-mfa", httpx.MetaAuthPublic, "", httpx.MetaScopeSelf, httpx.MetaCSRFRequired, httpx.MetaRateLimitAuth, []string{httpx.AuditTokenAuth}},
		{api.RouteIDUserTOTPDelete, api.OperationUserTOTPDelete, http.MethodDelete, "/api/v1/users/{id}/totp", httpx.MetaAuthSession, "user:update", httpx.MetaScopePlatform, httpx.MetaCSRFRequired, httpx.MetaRateLimitAPIDefault, []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}},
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
			meta.Surface != httpx.MetaSurfaceAPI || meta.Auth != tc.auth || meta.Permission != tc.permission ||
			meta.Scope != tc.scope || meta.CSRF != tc.csrf || meta.RateLimit != tc.rate ||
			meta.Module != "" || meta.Elevation != httpx.MetaElevationNone ||
			meta.Concurrency != httpx.MetaConcurrencyNone || meta.Idempotency != httpx.MetaIdempotencyNone ||
			strings.Join(meta.Audit, ",") != strings.Join(tc.audit, ",") || !meta.InOpenAPI() {
			t.Fatalf("route %q metadata drifted: %+v", tc.id, meta)
		}
	}
}

func TestTOTPDisabledFeatureAndKeyringFailClosedAPI(t *testing.T) {
	noKeyring, err := crypto.NewDefaultSuite("")
	if err != nil {
		t.Fatal(err)
	}
	st := testdb.SQLite(t).Open(t)
	s := newTOTPAPITestServerWithStore(t, st, noKeyring, httpx.GateServices{})
	s.writeSettings(`{"security":{"registration_enabled":true}}`)
	user, session := s.registerAndLogin("keyring@example.com")
	cookies, csrf := sessionAuthCookies(session)
	doc := s.contractDoc()

	// 默认 otp_enabled=false：四个自助端点 403 FEATURE_DISABLED（按契约校验错误外壳）。
	for _, tc := range []struct {
		path string
		body string
	}{
		{"/api/v1/totp/setup", ""},
		{"/api/v1/totp/verify", `{"totp_code":"123456"}`},
		{"/api/v1/totp/enable", `{"totp_code":"123456"}`},
		{"/api/v1/totp/disable", `{"current_password":"` + totpTestPassword + `","totp_code":"123456"}`},
	} {
		rec := s.do(http.MethodPost, tc.path, tc.body, cookies, csrf)
		if rec.Code != http.StatusForbidden || decodeAPIEnvelope(t, rec).Code != core.CodeFeatureDisabled {
			t.Fatalf("%s when otp_enabled=false = %d body=%s", tc.path, rec.Code, rec.Body.String())
		}
		validateTOTPContractResponse(t, doc, http.MethodPost, tc.path, rec)
	}
	if s.queryInt("SELECT COUNT(*) FROM user_totp") != 0 {
		t.Fatal("disabled feature wrote user_totp")
	}
	// verify-mfa 在 otp_enabled=false 时拒绝。
	preCSRF := preAuthCSRF()
	preAuthCookie := &http.Cookie{Name: identity.PreAuthCookieName, Value: "cnxc_" + strings.Repeat("A", 43)}
	rec := s.do(http.MethodPost, "/api/v1/auth/verify-mfa", `{"totp_code":"123456"}`,
		[]*http.Cookie{preAuthCookie, {Name: identity.CSRFCookieName, Value: preCSRF}}, preCSRF)
	if rec.Code != http.StatusForbidden || decodeAPIEnvelope(t, rec).Code != core.CodeFeatureDisabled {
		t.Fatalf("verify-mfa when otp_enabled=false = %d body=%s", rec.Code, rec.Body.String())
	}
	assertPreAuthCookieCleared(t, rec)
	validateTOTPContractResponse(t, doc, http.MethodPost, "/api/v1/auth/verify-mfa", rec)

	// otp_enabled=true 但密钥环缺失：setup 503 fail-closed 且不写行。
	s.writeSettings(`{"security":{"otp_enabled":true}}`)
	rec = s.do(http.MethodPost, "/api/v1/totp/setup", "", cookies, csrf)
	if rec.Code != http.StatusServiceUnavailable || decodeAPIEnvelope(t, rec).Code != core.CodeServiceUnavailable {
		t.Fatalf("setup without keyring = %d body=%s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("setup failure cache-control = %q", rec.Header().Get("Cache-Control"))
	}
	validateTOTPContractResponse(t, doc, http.MethodPost, "/api/v1/totp/setup", rec)
	if s.queryInt("SELECT COUNT(*) FROM user_totp WHERE user_id = ?", user.ID) != 0 {
		t.Fatal("missing keyring wrote user_totp")
	}
}

func TestTOTPSetupVerifyEnableDisableAPI(t *testing.T) {
	s := newTOTPAPITestServer(t, httpx.GateServices{})
	s.writeSettings(`{"security":{"registration_enabled":true,"otp_enabled":true,"single_session":false}}`)
	user, session := s.registerAndLogin("totp-api@example.com")
	cookies, csrf := sessionAuthCookies(session)
	doc := s.contractDoc()

	// 缺少 CSRF -> 403 且不写库。
	rec := s.do(http.MethodPost, "/api/v1/totp/setup", "", cookies, "")
	if rec.Code != http.StatusForbidden || decodeAPIEnvelope(t, rec).Code != core.CodeCSRFailed {
		t.Fatalf("setup without csrf = %d body=%s", rec.Code, rec.Body.String())
	}
	if s.queryInt("SELECT COUNT(*) FROM user_totp") != 0 {
		t.Fatal("CSRF failure wrote user_totp")
	}
	// 未认证 -> 401。
	rec = s.do(http.MethodPost, "/api/v1/totp/setup", "", nil, csrf)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("setup unauthenticated = %d", rec.Code)
	}

	// setup 200：返回 secret/URI/二维码一次，Cache-Control no-store；信封上下文正确且不含明文。
	rec = s.do(http.MethodPost, "/api/v1/totp/setup", "", cookies, csrf)
	if rec.Code != http.StatusOK {
		t.Fatalf("setup = %d body=%s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("setup Cache-Control = %q", rec.Header().Get("Cache-Control"))
	}
	validateTOTPContractResponse(t, doc, http.MethodPost, "/api/v1/totp/setup", rec)
	var setupData struct {
		Secret     string `json:"secret"`
		OTPAuthURI string `json:"otpauth_uri"`
		QRCode     string `json:"qr_code"`
	}
	if err := json.Unmarshal(decodeAPIEnvelope(t, rec).Data, &setupData); err != nil {
		t.Fatalf("setup data: %v body=%s", err, rec.Body.String())
	}
	if len(setupData.Secret) != 32 || !strings.HasPrefix(setupData.OTPAuthURI, "otpauth://totp/Containix:totp-api@example.com?secret=") ||
		!strings.Contains(setupData.OTPAuthURI, "&issuer=Containix&algorithm=SHA1&digits=6&period=30") ||
		!strings.HasPrefix(setupData.QRCode, "data:image/png;base64,") {
		t.Fatalf("setup payload = %+v", setupData)
	}
	encrypted := s.queryString("SELECT secret_encrypted FROM user_totp WHERE user_id = ?", user.ID)
	if strings.Contains(rec.Body.String(), encrypted) || strings.Contains(encrypted, setupData.Secret) {
		t.Fatal("setup response leaked ciphertext or envelope leaked plaintext")
	}
	var envJSON map[string]any
	if err := json.Unmarshal([]byte(encrypted), &envJSON); err != nil {
		t.Fatal(err)
	}
	if envJSON["context"] != "containix:v1:user_totp.secret_encrypted:"+user.ID {
		t.Fatalf("envelope context = %v", envJSON["context"])
	}
	rawSecret := testkeys.Decrypt(t, s.suite, encrypted, "user_totp", "secret_encrypted", user.ID)
	if got, _ := identity.DecodeTOTPSecret(setupData.Secret); string(got) != string(rawSecret) {
		t.Fatal("setup secret does not match encrypted secret")
	}

	// 待确认时再次 setup 覆盖 secret 并清空 confirmed_at。
	s.exec("UPDATE user_totp SET confirmed_at = 1, last_used_at = 1 WHERE user_id = ?", user.ID)
	rec = s.do(http.MethodPost, "/api/v1/totp/setup", "", cookies, csrf)
	if rec.Code != http.StatusOK {
		t.Fatalf("second setup = %d body=%s", rec.Code, rec.Body.String())
	}
	validateTOTPContractResponse(t, doc, http.MethodPost, "/api/v1/totp/setup", rec)
	setupData = struct {
		Secret     string `json:"secret"`
		OTPAuthURI string `json:"otpauth_uri"`
		QRCode     string `json:"qr_code"`
	}{}
	if err := json.Unmarshal(decodeAPIEnvelope(t, rec).Data, &setupData); err != nil {
		t.Fatal(err)
	}
	if s.queryInt("SELECT COUNT(*) FROM user_totp WHERE user_id = ? AND confirmed_at IS NULL AND last_used_at IS NULL", user.ID) != 1 {
		t.Fatal("re-setup did not clear confirmed_at/last_used_at")
	}
	secret := setupData.Secret

	// verify：错误码 401；格式错误 422；正确 200 返回状态。
	rec = s.do(http.MethodPost, "/api/v1/totp/verify", `{"totp_code":"`+totpAPIWrongCode(t, secret, 0)+`"}`, cookies, csrf)
	if rec.Code != http.StatusUnauthorized || decodeAPIEnvelope(t, rec).Code != core.CodeUnauthenticated {
		t.Fatalf("verify wrong code = %d body=%s", rec.Code, rec.Body.String())
	}
	validateTOTPContractResponse(t, doc, http.MethodPost, "/api/v1/totp/verify", rec)
	rec = s.do(http.MethodPost, "/api/v1/totp/verify", `{"totp_code":"12ab"}`, cookies, csrf)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("verify malformed = %d body=%s", rec.Code, rec.Body.String())
	}
	validateTOTPContractResponse(t, doc, http.MethodPost, "/api/v1/totp/verify", rec)
	rec = s.do(http.MethodPost, "/api/v1/totp/verify", `{"totp_code":"`+totpAPICode(t, secret, 0)+`"}`, cookies, csrf)
	if rec.Code != http.StatusOK {
		t.Fatalf("verify valid = %d body=%s", rec.Code, rec.Body.String())
	}
	validateTOTPContractResponse(t, doc, http.MethodPost, "/api/v1/totp/verify", rec)
	var verifyData struct {
		Valid       bool    `json:"valid"`
		Enabled     bool    `json:"enabled"`
		ConfirmedAt *string `json:"confirmed_at"`
	}
	if err := json.Unmarshal(decodeAPIEnvelope(t, rec).Data, &verifyData); err != nil ||
		!verifyData.Valid || verifyData.Enabled || verifyData.ConfirmedAt != nil {
		t.Fatalf("verify data = %s err=%v", rec.Body.String(), err)
	}

	// enable：有效验证码 200，轮换会话与 CSRF，旧会话失效；审计 auth.totp.enabled。
	s.audit.reset()
	enableCode := totpAPICode(t, secret, 0)
	rec = s.do(http.MethodPost, "/api/v1/totp/enable", `{"totp_code":"`+enableCode+`"}`, cookies, csrf)
	if rec.Code != http.StatusOK {
		t.Fatalf("enable = %d body=%s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("enable Cache-Control = %q", rec.Header().Get("Cache-Control"))
	}
	validateTOTPContractResponse(t, doc, http.MethodPost, "/api/v1/totp/enable", rec)
	var status struct {
		Enabled     bool    `json:"enabled"`
		ConfirmedAt *string `json:"confirmed_at"`
	}
	if err := json.Unmarshal(decodeAPIEnvelope(t, rec).Data, &status); err != nil ||
		!status.Enabled || status.ConfirmedAt == nil {
		t.Fatalf("enable status = %s err=%v", rec.Body.String(), err)
	}
	enableCookies := cookiesFrom(rec)
	newSession := enableCookies[identity.SessionCookieName]
	newCSRF := enableCookies[identity.CSRFCookieName]
	if newSession == nil || newCSRF == nil || newSession.Value == session.Token ||
		newCSRF.Value != identity.SessionCSRFToken(newSession.Value) || newCSRF.Value == csrf {
		t.Fatalf("enable did not rotate session/csrf cookies: session=%+v csrf=%+v", newSession, newCSRF)
	}
	// 旧会话失效，新会话有效。
	rec = s.do(http.MethodGet, "/api/v1/auth/me", "", []*http.Cookie{{Name: identity.SessionCookieName, Value: session.Token}}, "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("old session after enable = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = s.do(http.MethodGet, "/api/v1/auth/me", "", []*http.Cookie{{Name: identity.SessionCookieName, Value: newSession.Value}}, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("new session after enable = %d body=%s", rec.Code, rec.Body.String())
	}
	events := s.audit.snapshot()
	if len(events) != 1 || events[0].Action != identity.AuditActionTOTPEnabled || events[0].Outcome != "success" ||
		events[0].ActorID != user.ID || events[0].ResourceID != user.ID {
		t.Fatalf("enable audit = %+v", events)
	}
	rawAudit, _ := json.Marshal(events)
	for _, leaked := range []string{secret, enableCode, totpTestPassword, encrypted} {
		if strings.Contains(string(rawAudit), leaked) {
			t.Fatalf("enable audit leaked %q", leaked)
		}
	}
	// 已启用重复 setup / enable -> 409 TOTP_ALREADY_ENABLED。
	newCookies := []*http.Cookie{
		{Name: identity.SessionCookieName, Value: newSession.Value},
		{Name: identity.CSRFCookieName, Value: newCSRF.Value},
	}
	rec = s.do(http.MethodPost, "/api/v1/totp/setup", "", newCookies, newCSRF.Value)
	if rec.Code != http.StatusConflict || decodeAPIEnvelope(t, rec).Code != core.CodeTOTPAlreadyEnabled {
		t.Fatalf("repeat setup enabled = %d body=%s", rec.Code, rec.Body.String())
	}
	validateTOTPContractResponse(t, doc, http.MethodPost, "/api/v1/totp/setup", rec)
	rec = s.do(http.MethodPost, "/api/v1/totp/enable", `{"totp_code":"`+enableCode+`"}`, newCookies, newCSRF.Value)
	if rec.Code != http.StatusConflict || decodeAPIEnvelope(t, rec).Code != core.CodeTOTPAlreadyEnabled {
		t.Fatalf("repeat enable = %d body=%s", rec.Code, rec.Body.String())
	}

	// disable：错误口令/错误验证码 401；正确口令+下一时间步验证码 200 并轮换会话。
	nextCode := totpAPICode(t, secret, 30*time.Second)
	rec = s.do(http.MethodPost, "/api/v1/totp/disable",
		`{"current_password":"wrong password value","totp_code":"`+nextCode+`"}`, newCookies, newCSRF.Value)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("disable wrong password = %d body=%s", rec.Code, rec.Body.String())
	}
	validateTOTPContractResponse(t, doc, http.MethodPost, "/api/v1/totp/disable", rec)
	rec = s.do(http.MethodPost, "/api/v1/totp/disable",
		`{"current_password":"`+totpTestPassword+`","totp_code":"`+totpAPIWrongCode(t, secret, 30*time.Second)+`"}`, newCookies, newCSRF.Value)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("disable wrong code = %d body=%s", rec.Code, rec.Body.String())
	}
	if s.queryInt("SELECT COUNT(*) FROM user_totp WHERE user_id = ? AND enabled = 1", user.ID) != 1 {
		t.Fatal("failed disable mutated TOTP state")
	}
	s.audit.reset()
	rec = s.do(http.MethodPost, "/api/v1/totp/disable",
		`{"current_password":"`+totpTestPassword+`","totp_code":"`+nextCode+`"}`, newCookies, newCSRF.Value)
	if rec.Code != http.StatusOK {
		t.Fatalf("disable = %d body=%s", rec.Code, rec.Body.String())
	}
	validateTOTPContractResponse(t, doc, http.MethodPost, "/api/v1/totp/disable", rec)
	if err := json.Unmarshal(decodeAPIEnvelope(t, rec).Data, &status); err != nil || status.Enabled || status.ConfirmedAt != nil {
		t.Fatalf("disable status = %s err=%v", rec.Body.String(), err)
	}
	disableCookies := cookiesFrom(rec)
	disabledSession := disableCookies[identity.SessionCookieName]
	disabledCSRF := disableCookies[identity.CSRFCookieName]
	if disabledSession == nil || disabledCSRF == nil || disabledSession.Value == newSession.Value ||
		disabledCSRF.Value != identity.SessionCSRFToken(disabledSession.Value) {
		t.Fatalf("disable did not rotate session/csrf cookies: %+v / %+v", disabledSession, disabledCSRF)
	}
	if s.queryInt("SELECT COUNT(*) FROM user_totp WHERE user_id = ?", user.ID) != 0 {
		t.Fatal("disable left user_totp row")
	}
	rec = s.do(http.MethodGet, "/api/v1/auth/me", "", []*http.Cookie{{Name: identity.SessionCookieName, Value: newSession.Value}}, "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("old session after disable = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = s.do(http.MethodGet, "/api/v1/auth/me", "", []*http.Cookie{{Name: identity.SessionCookieName, Value: disabledSession.Value}}, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("new session after disable = %d body=%s", rec.Code, rec.Body.String())
	}
	events = s.audit.snapshot()
	if len(events) != 1 || events[0].Action != identity.AuditActionTOTPDisabled || events[0].Outcome != "success" {
		t.Fatalf("disable audit = %+v", events)
	}
}

func TestAdminTOTPUnbindPermissionsAuditAndFeatureGateAPI(t *testing.T) {
	s := newTOTPAPITestServer(t, httpx.GateServices{})
	s.writeSettings(`{"security":{"registration_enabled":true,"otp_enabled":true}}`)
	admin, adminSession := s.registerAndLogin("admin-api@example.com")
	target, targetSession := s.registerAndLogin("target-api@example.com")
	// 为目标启用 TOTP（直接经服务，验证管理员解绑的路由/授权/审计）。
	_ = targetSession
	setup, appErr := s.svc.SetupTOTP(s.ctx, target.ID)
	if appErr != nil {
		t.Fatalf("SetupTOTP: %v", appErr)
	}
	preLogin, appErr := s.svc.Login(s.ctx, "target-api@example.com", totpTestPassword)
	if appErr != nil || preLogin.Session == nil {
		t.Fatalf("target pre-enable login: %+v %v", preLogin, appErr)
	}
	enabled, appErr := s.svc.EnableTOTP(s.ctx, target.ID, preLogin.Session.ID, totpAPICode(t, setup.Secret, 0))
	if appErr != nil {
		t.Fatalf("EnableTOTP: %v", appErr)
	}
	adminCookies, adminCSRF := sessionAuthCookies(adminSession)
	doc := s.contractDoc()

	// 未认证 401、缺少 CSRF 403、非法/未知目标 404。
	rec := s.do(http.MethodDelete, "/api/v1/users/"+target.ID+"/totp", "", nil, "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("admin unbind unauthenticated = %d", rec.Code)
	}
	rec = s.do(http.MethodDelete, "/api/v1/users/"+target.ID+"/totp", "", adminCookies, "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("admin unbind without csrf = %d", rec.Code)
	}
	rec = s.do(http.MethodDelete, "/api/v1/users/"+core.MustUUIDv7().String()+"/totp", "", adminCookies, adminCSRF)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("admin unbind unknown target = %d body=%s", rec.Code, rec.Body.String())
	}
	validateTOTPContractResponse(t, doc, http.MethodDelete, "/api/v1/users/{id}/totp", rec)

	// 即使 otp_enabled=false，管理员解绑仍可清理并审计。
	s.writeSettings(`{"security":{"registration_enabled":true,"otp_enabled":false}}`)
	s.audit.reset()
	rec = s.do(http.MethodDelete, "/api/v1/users/"+target.ID+"/totp", "", adminCookies, adminCSRF)
	if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("admin unbind = %d headers=%v body=%s", rec.Code, rec.Header(), rec.Body.String())
	}
	validateTOTPContractResponse(t, doc, http.MethodDelete, "/api/v1/users/{id}/totp", rec)
	if s.queryInt("SELECT COUNT(*) FROM user_totp WHERE user_id = ?", target.ID) != 0 {
		t.Fatal("admin unbind left user_totp row")
	}
	if s.queryInt("SELECT COUNT(*) FROM user_sessions WHERE user_id = ? AND revoked_at IS NOT NULL AND revoked_reason = 'totp_admin_reset'", target.ID) != 1 {
		t.Fatal("admin unbind did not revoke active target session")
	}
	if _, err := s.svc.ValidateSession(s.ctx, enabled.Session.Token); err == nil {
		t.Fatal("admin unbind left target session valid")
	}
	events := s.audit.snapshot()
	if len(events) != 1 || events[0].Action != identity.AuditActionTOTPAdminReset || events[0].Outcome != "success" ||
		events[0].ActorID != admin.ID || events[0].ResourceID != target.ID {
		t.Fatalf("admin unbind audit = %+v", events)
	}
	// 重复解绑幂等 204（无状态变化/无新审计）。
	rec = s.do(http.MethodDelete, "/api/v1/users/"+target.ID+"/totp", "", adminCookies, adminCSRF)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("repeat admin unbind = %d", rec.Code)
	}
	if len(s.audit.snapshot()) != 1 {
		t.Fatalf("idempotent admin unbind wrote audit: %+v", s.audit.snapshot())
	}

	// 无 user:update 权限（授权器拒绝）-> 403，服务不执行/不写 admin_reset 审计。
	s2 := newTOTPAPITestServer(t, httpx.GateServices{
		Authorizer: authorizerFunc{authorize: func(context.Context, *http.Request, httpx.RouteMeta, httpx.Principal) error {
			return core.New(core.CodeForbidden)
		}},
	})
	s2.writeSettings(`{"security":{"registration_enabled":true,"otp_enabled":true}}`)
	admin2, admin2Session := s2.registerAndLogin("admin-deny@example.com")
	target2, _ := s2.registerAndLogin("target-deny@example.com")
	if _, appErr := s2.svc.SetupTOTP(s2.ctx, target2.ID); appErr != nil {
		t.Fatalf("SetupTOTP target2: %v", appErr)
	}
	denyCookies, denyCSRF := sessionAuthCookies(admin2Session)
	_ = admin2
	s2.audit.reset()
	rec = s2.do(http.MethodDelete, "/api/v1/users/"+target2.ID+"/totp", "", denyCookies, denyCSRF)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("denied admin unbind = %d body=%s", rec.Code, rec.Body.String())
	}
	if s2.queryInt("SELECT COUNT(*) FROM user_totp WHERE user_id = ?", target2.ID) != 1 {
		t.Fatal("denied admin unbind mutated user_totp")
	}
	if len(s2.audit.snapshot()) != 0 {
		t.Fatalf("denied admin unbind wrote service audit: %+v", s2.audit.snapshot())
	}
	if len(s2.gwAudit.events) == 0 {
		t.Fatal("denied admin unbind missing gateway denial audit")
	}
}

func assertPreAuthCookieCleared(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	c := cookiesFrom(rec)[identity.PreAuthCookieName]
	if c == nil || c.Value != "" || c.MaxAge >= 0 || c.Expires.IsZero() || !c.Expires.Before(time.Now()) ||
		!c.Secure || c.Path != "/" || c.Domain != "" || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode {
		t.Fatalf("pre-auth cookie not cleared with secure deletion attributes: %+v (Set-Cookie=%v)", c, rec.Header().Values("Set-Cookie"))
	}
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("WWW-Authenticate") != "" {
		t.Fatalf("failure response headers = Cache-Control:%q WWW-Authenticate:%q", rec.Header().Get("Cache-Control"), rec.Header().Get("WWW-Authenticate"))
	}
}

// TestVerifyMFAClearsPreAuthCookieOnAllFailurePathsAPI 固化安全基线 §2.1/§2.4：
// verify-mfa 的成功、失败（含输入校验 400/415/422、认证/挑战 401、特性/CSRF 403、
// 限流 429）与过期场景均清除 __Host-containix_preauth，且保留 no-store/无挑战头。
func TestVerifyMFAClearsPreAuthCookieOnAllFailurePathsAPI(t *testing.T) {
	s := newTOTPAPITestServer(t, httpx.GateServices{})
	s.writeSettings(`{"security":{"registration_enabled":true,"otp_enabled":true}}`)
	user, _ := s.registerAndLogin("mfa-cookie-clear@example.com")
	setup, appErr := s.svc.SetupTOTP(s.ctx, user.ID)
	if appErr != nil {
		t.Fatalf("SetupTOTP: %v", appErr)
	}
	preLogin, appErr := s.svc.Login(s.ctx, "mfa-cookie-clear@example.com", totpTestPassword)
	if appErr != nil || preLogin.Session == nil {
		t.Fatalf("pre-enable login: %+v %v", preLogin, appErr)
	}
	if _, appErr := s.svc.EnableTOTP(s.ctx, user.ID, preLogin.Session.ID, totpAPICode(t, setup.Secret, 0)); appErr != nil {
		t.Fatalf("EnableTOTP: %v", appErr)
	}
	secret := setup.Secret
	origin := "http://app.example.com"

	newChallenge := func() (string, []*http.Cookie, string) {
		t.Helper()
		s.exec("UPDATE user_totp SET last_used_at = NULL WHERE user_id = ?", user.ID)
		login, appErr := s.svc.Login(s.ctx, "mfa-cookie-clear@example.com", totpTestPassword)
		if appErr != nil || !login.MFARequired || login.ChallengeToken == "" {
			t.Fatalf("MFA login: %+v %v", login, appErr)
		}
		csrf := preAuthCSRF()
		cookies := []*http.Cookie{
			{Name: identity.PreAuthCookieName, Value: login.ChallengeToken},
			{Name: identity.CSRFCookieName, Value: csrf},
		}
		return login.ChallengeToken, cookies, csrf
	}
	doRaw := func(contentType, body, csrfHeader string, cookies []*http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, origin+"/api/v1/auth/verify-mfa", strings.NewReader(body))
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		if csrfHeader != "" {
			req.Header.Set(identity.CSRFHeaderName, csrfHeader)
		}
		req.Header.Set("Origin", origin)
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		s.handler.ServeHTTP(rec, req)
		return rec
	}

	// 415 缺少 Content-Type。
	_, cookies, csrf := newChallenge()
	rec := doRaw("", `{"totp_code":"123456"}`, csrf, cookies)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("verify-mfa missing content-type = %d body=%s", rec.Code, rec.Body.String())
	}
	assertPreAuthCookieCleared(t, rec)

	// 400 非法 JSON。
	rec = doRaw("application/json", `{"totp_code":`, csrf, cookies)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("verify-mfa malformed json = %d body=%s", rec.Code, rec.Body.String())
	}
	assertPreAuthCookieCleared(t, rec)

	// 422 服务层/字段校验失败（非 6 位数字）。
	rec = doRaw("application/json", `{"totp_code":"12ab"}`, csrf, cookies)
	if rec.Code != http.StatusUnprocessableEntity || decodeAPIEnvelope(t, rec).Code != core.CodeValidationError {
		t.Fatalf("verify-mfa invalid code format = %d body=%s", rec.Code, rec.Body.String())
	}
	assertPreAuthCookieCleared(t, rec)
	// 422 未知查询参数。
	req := httptest.NewRequest(http.MethodPost, origin+"/api/v1/auth/verify-mfa?foo=1", strings.NewReader(`{"totp_code":"123456"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(identity.CSRFHeaderName, csrf)
	req.Header.Set("Origin", origin)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec = httptest.NewRecorder()
	s.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("verify-mfa unknown query = %d body=%s", rec.Code, rec.Body.String())
	}
	assertPreAuthCookieCleared(t, rec)

	// 403 网关 CSRF/Origin 失败（未到 handler）。
	rec = doRaw("application/json", `{"totp_code":"123456"}`, "", cookies)
	if rec.Code != http.StatusForbidden || decodeAPIEnvelope(t, rec).Code != core.CodeCSRFailed {
		t.Fatalf("verify-mfa missing csrf = %d body=%s", rec.Code, rec.Body.String())
	}
	assertPreAuthCookieCleared(t, rec)

	// 403 特性关闭（handler 返回）。
	s.writeSettings(`{"security":{"registration_enabled":true,"otp_enabled":false}}`)
	rec = doRaw("application/json", `{"totp_code":"123456"}`, csrf, cookies)
	if rec.Code != http.StatusForbidden || decodeAPIEnvelope(t, rec).Code != core.CodeFeatureDisabled {
		t.Fatalf("verify-mfa feature disabled = %d body=%s", rec.Code, rec.Body.String())
	}
	assertPreAuthCookieCleared(t, rec)
	s.writeSettings(`{"security":{"registration_enabled":true,"otp_enabled":true}}`)

	// 401 挑战过期：清除预认证 Cookie。
	expiredToken, expiredCookies, expiredCSRF := newChallenge()
	nowExpr := store.CurrentMillisExpr(s.st.Dialect())
	s.exec("UPDATE auth_challenges SET expires_at = ("+nowExpr+") - 1000 WHERE token_hash = ?", identity.HashToken(expiredToken))
	rec = doRaw("application/json", `{"totp_code":"`+totpAPICode(t, secret, 0)+`"}`, expiredCSRF, expiredCookies)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("verify-mfa expired challenge = %d body=%s", rec.Code, rec.Body.String())
	}
	assertPreAuthCookieCleared(t, rec)

	// 成功：清除预认证 Cookie，写入新会话/CSRF Cookie。
	token, successCookies, successCSRF := newChallenge()
	rec = doRaw("application/json", `{"totp_code":"`+totpAPICode(t, secret, 0)+`"}`, successCSRF, successCookies)
	if rec.Code != http.StatusOK {
		t.Fatalf("verify-mfa success = %d body=%s", rec.Code, rec.Body.String())
	}
	assertPreAuthCookieCleared(t, rec)
	if cookiesFrom(rec)[identity.SessionCookieName] == nil || cookiesFrom(rec)[identity.CSRFCookieName] == nil {
		t.Fatalf("verify-mfa success missing rotated cookies: %v", rec.Result().Cookies())
	}
	if got := s.queryInt("SELECT COUNT(*) FROM auth_challenges WHERE token_hash = ? AND consumed_at IS NOT NULL", identity.HashToken(token)); got != 1 {
		t.Fatal("verify-mfa success did not consume challenge")
	}

	// 429 网关限流：同样清除预授权 Cookie 并带 Retry-After。
	rl := newTOTPAPITestServer(t, httpx.GateServices{RateLimiter: rejectRateLimiter{}})
	oauth := preAuthCSRF()
	req = httptest.NewRequest(http.MethodPost, origin+"/api/v1/auth/verify-mfa", strings.NewReader(`{"totp_code":"123456"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(identity.CSRFHeaderName, oauth)
	req.Header.Set("Origin", origin)
	req.AddCookie(&http.Cookie{Name: identity.PreAuthCookieName, Value: "cnxc_" + strings.Repeat("B", 43)})
	req.AddCookie(&http.Cookie{Name: identity.CSRFCookieName, Value: oauth})
	rec = httptest.NewRecorder()
	rl.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("verify-mfa rate limited = %d headers=%v body=%s", rec.Code, rec.Header(), rec.Body.String())
	}
	assertPreAuthCookieCleared(t, rec)
}

func TestVerifyMFAAPIFlowAttemptsCookiesConcurrency(t *testing.T) {
	s := newTOTPAPITestServer(t, httpx.GateServices{})
	s.writeSettings(`{"security":{"registration_enabled":true,"otp_enabled":true,"single_session":true}}`)
	user, _ := s.registerAndLogin("verify-api@example.com")
	secretSetup, appErr := s.svc.SetupTOTP(s.ctx, user.ID)
	if appErr != nil {
		t.Fatalf("SetupTOTP: %v", appErr)
	}
	preLogin, appErr := s.svc.Login(s.ctx, "verify-api@example.com", totpTestPassword)
	if appErr != nil || preLogin.Session == nil {
		t.Fatalf("pre-enable login: %+v %v", preLogin, appErr)
	}
	enabled, appErr := s.svc.EnableTOTP(s.ctx, user.ID, preLogin.Session.ID, totpAPICode(t, secretSetup.Secret, 0))
	if appErr != nil {
		t.Fatalf("EnableTOTP: %v", appErr)
	}
	secret := secretSetup.Secret
	doc := s.contractDoc()

	origin := "http://app.example.com"
	startMFA := func() (challenge string, preCookies []*http.Cookie, preCSRF string) {
		t.Helper()
		get := httptest.NewRequest(http.MethodGet, origin+"/api/v1/auth/csrf", nil)
		getRec := httptest.NewRecorder()
		s.handler.ServeHTTP(getRec, get)
		if getRec.Code != http.StatusOK {
			t.Fatalf("GET auth/csrf = %d", getRec.Code)
		}
		var csrfData struct {
			CSRFToken string `json:"csrf_token"`
		}
		if err := json.Unmarshal(decodeAPIEnvelope(t, getRec).Data, &csrfData); err != nil {
			t.Fatal(err)
		}
		loginReq := httptest.NewRequest(http.MethodPost, origin+"/api/v1/auth/login",
			strings.NewReader(`{"email":"verify-api@example.com","password":"`+totpTestPassword+`"}`))
		loginReq.Header.Set("Content-Type", "application/json")
		loginReq.Header.Set(identity.CSRFHeaderName, csrfData.CSRFToken)
		loginReq.Header.Set("Origin", origin)
		loginReq.AddCookie(&http.Cookie{Name: identity.CSRFCookieName, Value: csrfData.CSRFToken})
		loginRec := httptest.NewRecorder()
		s.handler.ServeHTTP(loginRec, loginReq)
		if loginRec.Code != http.StatusOK || !strings.Contains(loginRec.Body.String(), `"mfa_required":true`) {
			t.Fatalf("MFA login = %d body=%s", loginRec.Code, loginRec.Body.String())
		}
		var data struct {
			MFARequired    bool   `json:"mfa_required"`
			ChallengeToken string `json:"challenge_token"`
		}
		if err := json.Unmarshal(decodeAPIEnvelope(t, loginRec).Data, &data); err != nil || !data.MFARequired || data.ChallengeToken == "" {
			t.Fatalf("MFA login data = %s err=%v", loginRec.Body.String(), err)
		}
		loginCookies := cookiesFrom(loginRec)
		pre := loginCookies[identity.PreAuthCookieName]
		rotatedCSRF := loginCookies[identity.CSRFCookieName]
		if pre == nil || pre.Value != data.ChallengeToken || rotatedCSRF == nil || !identity.ValidCSRFTokenFormat(rotatedCSRF.Value) {
			t.Fatalf("MFA login cookies = %+v", loginCookies)
		}
		if cleared := loginCookies[identity.SessionCookieName]; cleared == nil || cleared.MaxAge >= 0 || cleared.Value != "" {
			t.Fatalf("MFA login did not clear session cookie: %+v", cleared)
		}
		preCookies = []*http.Cookie{
			{Name: identity.PreAuthCookieName, Value: data.ChallengeToken},
			{Name: identity.CSRFCookieName, Value: rotatedCSRF.Value},
		}
		return data.ChallengeToken, preCookies, rotatedCSRF.Value
	}

	postVerify := func(challengeField, code, csrfHeader string, cookies []*http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		body := `{"totp_code":"` + code + `"}`
		if challengeField != "" {
			body = `{"challenge_token":"` + challengeField + `","totp_code":"` + code + `"}`
		}
		req := httptest.NewRequest(http.MethodPost, origin+"/api/v1/auth/verify-mfa", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(identity.CSRFHeaderName, csrfHeader)
		req.Header.Set("Origin", origin)
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		s.handler.ServeHTTP(rec, req)
		return rec
	}

	// 错误验证码：401，不消耗挑战但 attempts+1，清除预认证 Cookie；响应符合契约。
	s.exec("UPDATE user_totp SET last_used_at = NULL WHERE user_id = ?", user.ID)
	challenge, cook, preCSRF := startMFA()
	rec := postVerify("", totpAPIWrongCode(t, secret, 0), preCSRF, cook)
	if rec.Code != http.StatusUnauthorized || decodeAPIEnvelope(t, rec).Code != core.CodeUnauthenticated {
		t.Fatalf("verify-mfa wrong code = %d body=%s", rec.Code, rec.Body.String())
	}
	validateTOTPContractResponse(t, doc, http.MethodPost, "/api/v1/auth/verify-mfa", rec)
	if s.queryInt("SELECT attempts FROM auth_challenges WHERE token_hash = ?", identity.HashToken(challenge)) != 1 ||
		s.queryInt("SELECT COUNT(*) FROM auth_challenges WHERE token_hash = ? AND consumed_at IS NULL", identity.HashToken(challenge)) != 1 {
		t.Fatal("wrong TOTP did not increment attempts without consuming")
	}
	if c := cookiesFrom(rec)[identity.PreAuthCookieName]; c == nil || c.Value != "" || c.MaxAge >= 0 {
		t.Fatalf("verify-mfa failure did not clear preauth cookie: %+v", c)
	}

	// 字段提交 challenge_token + 正确验证码：200，新会话/CSRF Cookie，清除预认证 Cookie，旧会话被 single_session 吊销。
	s.audit.reset()
	csrfCookie := &http.Cookie{Name: identity.CSRFCookieName, Value: preCSRF}
	rec = postVerify(challenge, totpAPICode(t, secret, 0), preCSRF, []*http.Cookie{csrfCookie})
	if rec.Code != http.StatusOK {
		t.Fatalf("verify-mfa success = %d body=%s", rec.Code, rec.Body.String())
	}
	validateTOTPContractResponse(t, doc, http.MethodPost, "/api/v1/auth/verify-mfa", rec)
	var verifyData struct {
		User identity.User `json:"user"`
	}
	if err := json.Unmarshal(decodeAPIEnvelope(t, rec).Data, &verifyData); err != nil || verifyData.User.ID != user.ID {
		t.Fatalf("verify-mfa data = %s err=%v", rec.Body.String(), err)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("verify-mfa Cache-Control = %q", rec.Header().Get("Cache-Control"))
	}
	verifyCookies := cookiesFrom(rec)
	newSession := verifyCookies[identity.SessionCookieName]
	newCSRF := verifyCookies[identity.CSRFCookieName]
	if newSession == nil || newCSRF == nil || !httpx.IsValidSessionToken(newSession.Value) ||
		newCSRF.Value != identity.SessionCSRFToken(newSession.Value) {
		t.Fatalf("verify-mfa did not rotate session/csrf cookies: %+v", verifyCookies)
	}
	if c := verifyCookies[identity.PreAuthCookieName]; c == nil || c.Value != "" || c.MaxAge >= 0 {
		t.Fatalf("verify-mfa did not clear preauth cookie: %+v", c)
	}
	if _, err := s.svc.ValidateSession(s.ctx, enabled.Session.Token); err == nil {
		t.Fatal("verify-mfa single_session left old session valid")
	}
	if got := s.queryInt("SELECT COUNT(*) FROM auth_challenges WHERE token_hash = ? AND consumed_at IS NOT NULL", identity.HashToken(challenge)); got != 1 {
		t.Fatal("verify-mfa did not consume challenge")
	}
	events := s.audit.snapshot()
	if len(events) != 1 || events[0].Action != identity.AuditActionMFAVerified || events[0].Outcome != "success" ||
		events[0].ActorID != user.ID {
		t.Fatalf("verify-mfa audit = %+v", events)
	}
	// 新会话可访问 /auth/me；挑战不可复用。
	rec = s.do(http.MethodGet, "/api/v1/auth/me", "", []*http.Cookie{{Name: identity.SessionCookieName, Value: newSession.Value}}, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("new session /auth/me = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = postVerify(challenge, totpAPICode(t, secret, 0), preCSRF, []*http.Cookie{csrfCookie})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("reused challenge = %d body=%s", rec.Code, rec.Body.String())
	}

	// 活跃会话 Cookie 调用 verify-mfa（即使 CSRF 为会话派生）按跨会话复用拒绝 401。
	sessionCookies := []*http.Cookie{
		{Name: identity.SessionCookieName, Value: newSession.Value},
		{Name: identity.CSRFCookieName, Value: newCSRF.Value},
	}
	rec = postVerify(challenge, totpAPICode(t, secret, 0), newCSRF.Value, sessionCookies)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("verify-mfa with active session = %d body=%s", rec.Code, rec.Body.String())
	}

	// 并发 verify-mfa：同一挑战/验证码并发请求至多一个 200。
	s.exec("UPDATE user_totp SET last_used_at = NULL WHERE user_id = ?", user.ID)
	challenge2, cook2, preCSRF2 := startMFA()
	code2 := totpAPICode(t, secret, 0)
	const workers = 6
	start := make(chan struct{})
	var wg sync.WaitGroup
	var mu sync.Mutex
	statuses := map[int]int{}
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			rec := postVerify("", code2, preCSRF2, cook2)
			mu.Lock()
			statuses[rec.Code]++
			mu.Unlock()
		}()
	}
	close(start)
	wg.Wait()
	if statuses[http.StatusOK] != 1 || statuses[http.StatusUnauthorized] != workers-1 {
		t.Fatalf("concurrent verify-mfa statuses = %v, want 1x200 + %dx401", statuses, workers-1)
	}
	if s.queryInt("SELECT COUNT(*) FROM auth_challenges WHERE token_hash = ? AND consumed_at IS NOT NULL", identity.HashToken(challenge2)) != 1 {
		t.Fatal("concurrent verify-mfa consumed challenge more than once")
	}
	// 仅一个活跃会话（single_session）。
	if got := s.queryInt("SELECT COUNT(*) FROM user_sessions WHERE user_id = ? AND revoked_at IS NULL", user.ID); got != 1 {
		t.Fatalf("active sessions after concurrent verify-mfa = %d, want 1", got)
	}
}

func TestAdminSelfUnbindClearsAuthCookiesAPI(t *testing.T) {
	s := newTOTPAPITestServer(t, httpx.GateServices{})
	s.writeSettings(`{"security":{"registration_enabled":true,"otp_enabled":true}}`)
	user, _ := s.registerAndLogin("self-unbind@example.com")
	setup, appErr := s.svc.SetupTOTP(s.ctx, user.ID)
	if appErr != nil {
		t.Fatalf("SetupTOTP: %v", appErr)
	}
	preLogin, appErr := s.svc.Login(s.ctx, "self-unbind@example.com", totpTestPassword)
	if appErr != nil || preLogin.Session == nil {
		t.Fatalf("pre-enable login: %+v %v", preLogin, appErr)
	}
	enabled, appErr := s.svc.EnableTOTP(s.ctx, user.ID, preLogin.Session.ID, totpAPICode(t, setup.Secret, 0))
	if appErr != nil {
		t.Fatalf("EnableTOTP: %v", appErr)
	}
	cookies, csrf := sessionAuthCookies(enabled.Session)
	s.audit.reset()
	rec := s.do(http.MethodDelete, "/api/v1/users/"+user.ID+"/totp", "", cookies, csrf)
	if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
		t.Fatalf("self admin unbind = %d body=%s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Clear-Site-Data") != identity.ClearSiteDataValue || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("self admin unbind headers = %v", rec.Header())
	}
	cleared := cookiesFrom(rec)
	for _, name := range []string{identity.SessionCookieName, identity.CSRFCookieName, identity.PreAuthCookieName} {
		c := cleared[name]
		if c == nil || c.Value != "" || c.MaxAge >= 0 || c.Expires.IsZero() || !c.Expires.Before(time.Now()) ||
			!c.Secure || c.Path != "/" || c.Domain != "" || c.SameSite != http.SameSiteLaxMode {
			t.Fatalf("self admin unbind did not clear cookie %s: %+v", name, c)
		}
	}
	if cleared[identity.SessionCookieName].HttpOnly != true || cleared[identity.CSRFCookieName].HttpOnly != false ||
		cleared[identity.PreAuthCookieName].HttpOnly != true {
		t.Fatalf("self admin unbind cookie HttpOnly flags drifted: %+v", cleared)
	}
	if s.queryInt("SELECT COUNT(*) FROM user_totp WHERE user_id = ?", user.ID) != 0 {
		t.Fatal("self admin unbind left user_totp row")
	}
	if _, err := s.svc.ValidateSession(s.ctx, enabled.Session.Token); err == nil {
		t.Fatal("self admin unbind left old session valid")
	}
	events := s.audit.snapshot()
	if len(events) != 1 || events[0].Action != identity.AuditActionTOTPAdminReset ||
		events[0].ActorID != user.ID || events[0].ResourceID != user.ID {
		t.Fatalf("self admin unbind audit = %+v", events)
	}
}

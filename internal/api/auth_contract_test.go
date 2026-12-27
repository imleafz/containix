package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/imleafz/containix/internal/contract"
	"github.com/imleafz/containix/internal/identity"
)

func validateAuthContractResponse(t *testing.T, doc *contract.Document, method, path string, rec *httptest.ResponseRecorder) {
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

// TestAuthRoutesRespectOpenAPIContract 验证 AUTH-01 五条路由与契约描述符双向一致，
// 并用实际 handler 响应校验生成的 OpenAPI 3.2 文档（含 201/200/204、MFA 条件字段与错误外壳）。
func TestAuthRoutesRespectOpenAPIContract(t *testing.T) {
	s := newAuthTestServer(t)
	if problems := contract.Default.CheckRouteCoverage(s.reg.Snapshot()); len(problems) != 0 {
		t.Fatalf("route/descriptor coverage problems: %v", problems)
	}
	doc, err := contract.DocumentOf(s.reg.Snapshot())
	if err != nil {
		t.Fatalf("DocumentOf: %v", err)
	}
	// logout/logout-all 的 204 成功响应不得声明响应体。
	for _, path := range []string{"/api/v1/auth/logout", "/api/v1/auth/logout-all"} {
		op, ok := doc.Paths[path]["post"]
		if !ok {
			t.Fatalf("missing operation %s", path)
		}
		resp, ok := op.Responses["204"].(contract.ResponseSpec)
		if !ok || len(resp.Content) != 0 {
			t.Fatalf("%s 204 response must have no content: %+v", path, op.Responses["204"])
		}
	}
	// auth 路由不得暴露 Bearer 安全方案（Cookie 会话除外）。
	if got := doc.Paths["/api/v1/auth/me"]["get"].Security; len(got) != 1 || len(got[0]["cookieSession"]) != 0 || len(got[0]) != 1 {
		t.Fatalf("auth/me security = %v, want cookieSession only", got)
	}
	for _, path := range []string{"/api/v1/auth/register", "/api/v1/auth/login", "/api/v1/auth/logout", "/api/v1/auth/logout-all"} {
		if op := doc.Paths[path]["post"]; len(op.Security) != 0 {
			t.Fatalf("%s security = %v, want public []", path, op.Security)
		}
	}
	if op, ok := doc.Paths["/api/v1/auth/csrf"]["get"]; !ok || len(op.Security) != 0 {
		t.Fatalf("/api/v1/auth/csrf missing or non-public: %+v ok=%v", op, ok)
	}

	// 公开 CSRF 预令牌端点响应符合 AuthCSRFData 契约。
	rec := s.do(http.MethodGet, "/api/v1/auth/csrf", authRequestOptions{})
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/auth/csrf = %d body=%s", rec.Code, rec.Body.String())
	}
	validateAuthContractResponse(t, doc, http.MethodGet, "/api/v1/auth/csrf", rec)
	var csrfData struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(decodeAPIEnvelope(t, rec).Data, &csrfData); err != nil || !identity.ValidCSRFTokenFormat(csrfData.CSRFToken) {
		t.Fatalf("auth/csrf data = %s err=%v", rec.Body.String(), err)
	}
	csrf := csrfData.CSRFToken
	preCookies := []*http.Cookie{{Name: identity.CSRFCookieName, Value: csrf}}

	// 400 / 403 / 415 / 422 / 409 错误外壳按契约校验。
	rec = s.do(http.MethodPost, "/api/v1/auth/register", authRequestOptions{
		body:    `{"email":"x@example.com","password":"correct horse battery staple"}`,
		cookies: preCookies, csrfHeader: csrf,
	})
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("register missing content-type = %d", rec.Code)
	}
	validateAuthContractResponse(t, doc, http.MethodPost, "/api/v1/auth/register", rec)
	rec = s.do(http.MethodPost, "/api/v1/auth/register", authRequestOptions{
		contentType: "application/json", body: `{"email":"x@example.com","password":"correct horse battery staple"}`,
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("register missing csrf = %d", rec.Code)
	}
	validateAuthContractResponse(t, doc, http.MethodPost, "/api/v1/auth/register", rec)
	rec = s.do(http.MethodPost, "/api/v1/auth/register", authRequestOptions{
		contentType: "application/json", body: `{"email":`, cookies: preCookies, csrfHeader: csrf,
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("register bad json = %d", rec.Code)
	}
	validateAuthContractResponse(t, doc, http.MethodPost, "/api/v1/auth/register", rec)
	rec = s.do(http.MethodPost, "/api/v1/auth/register", authRequestOptions{
		contentType: "application/json", body: `{"email":"bad","password":"short"}`,
		cookies: preCookies, csrfHeader: csrf,
	})
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("register validation = %d", rec.Code)
	}
	validateAuthContractResponse(t, doc, http.MethodPost, "/api/v1/auth/register", rec)

	// 首管理员注册 201 + Location + AuthUser。
	rec = s.do(http.MethodPost, "/api/v1/auth/register", authRequestOptions{
		contentType: "application/json",
		body:        `{"email":"contract@example.com","password":"correct horse battery staple","display_name":"Contract"}`, cookies: preCookies, csrfHeader: csrf,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("register = %d body=%s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Location") != "/api/v1/auth/me" {
		t.Fatalf("register Location = %q", rec.Header().Get("Location"))
	}
	validateAuthContractResponse(t, doc, http.MethodPost, "/api/v1/auth/register", rec)
	var registered struct {
		ID    string `json:"id"`
		Email string `json:"email"`
	}
	if err := json.Unmarshal(decodeAPIEnvelope(t, rec).Data, &registered); err != nil || registered.Email != "contract@example.com" {
		t.Fatalf("register data = %s err=%v", rec.Body.String(), err)
	}
	// 重复邮箱 409（打开注册开关后第二个注册才进入唯一约束冲突分支）。
	s.writeSettings(`{"security":{"registration_enabled":true}}`)
	rec = s.do(http.MethodPost, "/api/v1/auth/register", authRequestOptions{
		contentType: "application/json",
		body:        `{"email":"CONTRACT@example.com","password":"correct horse battery staple"}`, cookies: preCookies, csrfHeader: csrf,
	})
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate register = %d", rec.Code)
	}
	validateAuthContractResponse(t, doc, http.MethodPost, "/api/v1/auth/register", rec)

	// 登录失败 401。
	rec = s.do(http.MethodPost, "/api/v1/auth/login", authRequestOptions{
		contentType: "application/json", body: `{"email":"contract@example.com","password":"wrong password value"}`,
		cookies: preCookies, csrfHeader: csrf,
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong login = %d", rec.Code)
	}
	validateAuthContractResponse(t, doc, http.MethodPost, "/api/v1/auth/login", rec)

	// 普通登录 200（AuthLoginData + AuthUser）。
	login := func() *httptest.ResponseRecorder {
		return s.do(http.MethodPost, "/api/v1/auth/login", authRequestOptions{
			contentType: "application/json", body: `{"email":"contract@example.com","password":"correct horse battery staple"}`,
			cookies: preCookies, csrfHeader: csrf,
		})
	}
	rec = login()
	if rec.Code != http.StatusOK {
		t.Fatalf("login = %d body=%s", rec.Code, rec.Body.String())
	}
	validateAuthContractResponse(t, doc, http.MethodPost, "/api/v1/auth/login", rec)
	loginCookies := cookiesFrom(rec)
	session := loginCookies[identity.SessionCookieName]
	csrfCookie := loginCookies[identity.CSRFCookieName]
	if session == nil || csrfCookie == nil {
		t.Fatalf("login cookies missing: %v", loginCookies)
	}

	// GET /auth/me 200（AuthUser）与无效会话 401。
	rec = s.do(http.MethodGet, "/api/v1/auth/me", authRequestOptions{
		cookies: []*http.Cookie{{Name: identity.SessionCookieName, Value: session.Value}},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("me = %d body=%s", rec.Code, rec.Body.String())
	}
	validateAuthContractResponse(t, doc, http.MethodGet, "/api/v1/auth/me", rec)
	rec = s.do(http.MethodGet, "/api/v1/auth/me", authRequestOptions{
		cookies: []*http.Cookie{{Name: identity.SessionCookieName, Value: "cnxs_" + strings.Repeat("A", 43)}},
	})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("invalid session me = %d", rec.Code)
	}
	validateAuthContractResponse(t, doc, http.MethodGet, "/api/v1/auth/me", rec)

	// 有效会话登出缺少 CSRF -> 403；正确 CSRF -> 204 无体。
	validCookies := []*http.Cookie{
		{Name: identity.SessionCookieName, Value: session.Value},
		{Name: identity.CSRFCookieName, Value: csrfCookie.Value},
	}
	rec = s.do(http.MethodPost, "/api/v1/auth/logout", authRequestOptions{cookies: validCookies})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("logout without csrf = %d", rec.Code)
	}
	validateAuthContractResponse(t, doc, http.MethodPost, "/api/v1/auth/logout", rec)
	rec = s.do(http.MethodPost, "/api/v1/auth/logout", authRequestOptions{
		cookies: validCookies, csrfHeader: csrfCookie.Value,
	})
	if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
		t.Fatalf("logout = %d body=%q", rec.Code, rec.Body.String())
	}
	validateAuthContractResponse(t, doc, http.MethodPost, "/api/v1/auth/logout", rec)
	// 无有效会话登出幂等 204（无 CSRF，无响应体）。
	rec = s.do(http.MethodPost, "/api/v1/auth/logout", authRequestOptions{})
	if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
		t.Fatalf("idempotent logout = %d body=%q", rec.Code, rec.Body.String())
	}
	validateAuthContractResponse(t, doc, http.MethodPost, "/api/v1/auth/logout", rec)

	// logout-all 204 无体。
	rec = login()
	if rec.Code != http.StatusOK {
		t.Fatalf("second login = %d", rec.Code)
	}
	c2 := cookiesFrom(rec)
	rec = s.do(http.MethodPost, "/api/v1/auth/logout-all", authRequestOptions{
		cookies: []*http.Cookie{
			{Name: identity.SessionCookieName, Value: c2[identity.SessionCookieName].Value},
			{Name: identity.CSRFCookieName, Value: c2[identity.CSRFCookieName].Value},
		},
		csrfHeader: c2[identity.CSRFCookieName].Value,
	})
	if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
		t.Fatalf("logout-all = %d body=%q", rec.Code, rec.Body.String())
	}
	validateAuthContractResponse(t, doc, http.MethodPost, "/api/v1/auth/logout-all", rec)
	rec = s.do(http.MethodPost, "/api/v1/auth/logout-all", authRequestOptions{})
	if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
		t.Fatalf("idempotent logout-all = %d body=%q", rec.Code, rec.Body.String())
	}
	validateAuthContractResponse(t, doc, http.MethodPost, "/api/v1/auth/logout-all", rec)

	// MFA 登录分支 200（AuthLoginData 条件字段 challenge_token/challenge_expires_at）。
	if _, err := s.st.Exec(context.Background(),
		`INSERT INTO user_totp (user_id, secret_encrypted, enabled, confirmed_at, last_used_at, created_at, updated_at)
		 VALUES (?, '{"v":1}', 1, 1, NULL, 1, 1)`, registered.ID); err != nil {
		t.Fatalf("insert user_totp: %v", err)
	}
	s.writeSettings(`{"security":{"registration_enabled":true,"otp_enabled":true}}`)
	rec = login()
	if rec.Code != http.StatusOK {
		t.Fatalf("mfa login = %d body=%s", rec.Code, rec.Body.String())
	}
	validateAuthContractResponse(t, doc, http.MethodPost, "/api/v1/auth/login", rec)
	var mfaData struct {
		MFARequired    bool   `json:"mfa_required"`
		ChallengeToken string `json:"challenge_token"`
	}
	if err := json.Unmarshal(decodeAPIEnvelope(t, rec).Data, &mfaData); err != nil || !mfaData.MFARequired ||
		!strings.HasPrefix(mfaData.ChallengeToken, "cnxc_") {
		t.Fatalf("mfa login data = %s err=%v", rec.Body.String(), err)
	}
}

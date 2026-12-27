package server_test

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/imleafz/containix/internal/config"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/crypto"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/server"
	"github.com/imleafz/containix/internal/testutil/testdb"
)

func TestServerDefaultIdentityWiringAuthFlow(t *testing.T) {
	db := testdb.SQLite(t)
	st := db.Open(t)
	suite, err := crypto.NewDefaultSuite("")
	if err != nil {
		t.Fatal(err)
	}
	svc, err := identity.New(st, suite)
	if err != nil {
		t.Fatalf("identity.New: %v", err)
	}
	cfg := serverTestConfig(config.RoleAll)
	cfg.PublicOrigin = "https://app.example.com"
	h, err := server.NewHandler(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)),
		server.WithAssets(testUIAssets()), server.WithIdentity(svc))
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	csrf := identity.SessionCSRFToken("server-default-csrf-seed")
	origin := "https://app.example.com"

	post := func(path, body string, cookies []*http.Cookie, csrfHeader string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, origin+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", origin)
		if csrfHeader != "" {
			req.Header.Set(identity.CSRFHeaderName, csrfHeader)
		}
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	preCookies := []*http.Cookie{{Name: identity.CSRFCookieName, Value: csrf}}

	// 默认注入 identity service 作为 Authenticator 与认证路由服务，并启用认证域 CSRF 校验。
	rec := post("/api/v1/auth/register",
		`{"email":"admin@example.com","password":"correct horse battery staple","display_name":"Admin"}`,
		preCookies, csrf)
	if rec.Code != http.StatusCreated {
		t.Fatalf("server register = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = post("/api/v1/auth/login",
		`{"email":"admin@example.com","password":"correct horse battery staple"}`, preCookies, csrf)
	if rec.Code != http.StatusOK {
		t.Fatalf("server login = %d body=%s", rec.Code, rec.Body.String())
	}
	var env core.Envelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil || !env.Success {
		t.Fatalf("login envelope = %s err=%v", rec.Body.String(), err)
	}
	cookies := map[string]*http.Cookie{}
	for _, c := range rec.Result().Cookies() {
		cookies[c.Name] = c
	}
	session := cookies[identity.SessionCookieName]
	csrfCookie := cookies[identity.CSRFCookieName]
	if session == nil || csrfCookie == nil || csrfCookie.Value != identity.SessionCSRFToken(session.Value) {
		t.Fatalf("login cookies = %v", cookies)
	}

	// 会话 Cookie 经默认 serverAuthenticator → identity.Service 校验后访问 /auth/me。
	req := httptest.NewRequest(http.MethodGet, origin+"/api/v1/auth/me", nil)
	req.AddCookie(&http.Cookie{Name: identity.SessionCookieName, Value: session.Value})
	meRec := httptest.NewRecorder()
	h.ServeHTTP(meRec, req)
	if meRec.Code != http.StatusOK || !strings.Contains(meRec.Body.String(), `"email":"admin@example.com"`) {
		t.Fatalf("server me = %d body=%s", meRec.Code, meRec.Body.String())
	}

	// 回归：有效会话 Cookie 访问 ops_token 探针（未带 Bearer）返回 401 但不得误清
	// session/csrf Cookie；同一会话随后访问 /auth/me 仍须成功。
	for _, probePath := range []string{"/metrics", "/debug/pprof/"} {
		req := httptest.NewRequest(http.MethodGet, origin+probePath, nil)
		req.AddCookie(&http.Cookie{Name: identity.SessionCookieName, Value: session.Value})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("probe %s with session cookie = %d body=%s", probePath, rec.Code, rec.Body.String())
		}
		if got := rec.Header().Values("Set-Cookie"); len(got) != 0 || len(rec.Result().Cookies()) != 0 {
			t.Fatalf("probe %s with session cookie cleared cookies: Set-Cookie=%v cookies=%v", probePath, got, rec.Result().Cookies())
		}
	}
	req = httptest.NewRequest(http.MethodGet, origin+"/api/v1/auth/me", nil)
	req.AddCookie(&http.Cookie{Name: identity.SessionCookieName, Value: session.Value})
	meAfterProbe := httptest.NewRecorder()
	h.ServeHTTP(meAfterProbe, req)
	if meAfterProbe.Code != http.StatusOK {
		t.Fatalf("server me after probe = %d body=%s", meAfterProbe.Code, meAfterProbe.Body.String())
	}

	// 登出（有效会话 + 派生 CSRF）。
	sessionCookies := []*http.Cookie{
		{Name: identity.SessionCookieName, Value: session.Value},
		{Name: identity.CSRFCookieName, Value: csrfCookie.Value},
	}
	rec = post("/api/v1/auth/logout", "", sessionCookies, csrfCookie.Value)
	if rec.Code != http.StatusNoContent || rec.Header().Get("Clear-Site-Data") != identity.ClearSiteDataValue {
		t.Fatalf("server logout = %d headers=%v", rec.Code, rec.Header())
	}
	req = httptest.NewRequest(http.MethodGet, origin+"/api/v1/auth/me", nil)
	req.AddCookie(&http.Cookie{Name: identity.SessionCookieName, Value: session.Value})
	meRec = httptest.NewRecorder()
	h.ServeHTTP(meRec, req)
	if meRec.Code != http.StatusUnauthorized {
		t.Fatalf("server me after logout = %d", meRec.Code)
	}
	clearedSession := false
	for _, c := range meRec.Result().Cookies() {
		if c.Name == identity.SessionCookieName && c.MaxAge < 0 {
			clearedSession = true
		}
	}
	if !clearedSession {
		t.Fatalf("server invalid session did not clear session cookie: %v", meRec.Result().Cookies())
	}

	// 未注入 identity 服务时认证路由处理器 fail-closed 返回 503。
	hNoSvc, err := server.NewHandler(serverTestConfig(config.RoleAll), slog.New(slog.NewTextHandler(io.Discard, nil)),
		server.WithAssets(testUIAssets()))
	if err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest(http.MethodPost, "http://app.example.com/api/v1/auth/register",
		strings.NewReader(`{"email":"a@example.com","password":"correct horse battery staple"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "http://app.example.com")
	req.Header.Set(identity.CSRFHeaderName, csrf)
	req.AddCookie(preCookies[0])
	rec = httptest.NewRecorder()
	hNoSvc.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("register without identity service = %d body=%s", rec.Code, rec.Body.String())
	}
	if env := decodeServerEnvelope(t, rec); env.Code != core.CodeServiceUnavailable {
		t.Fatalf("register without service envelope = %+v", env)
	}
}

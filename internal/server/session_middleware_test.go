package server_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/imleafz/containix/internal/config"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/crypto"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/server"
	"github.com/imleafz/containix/internal/store"
	"github.com/imleafz/containix/internal/testutil/testdb"
)

const testPassword = "correct horse battery staple"

type protectedFixture struct {
	t    *testing.T
	st   *store.Store
	svc  *identity.Service
	h    http.Handler
	user identity.User
}

func newProtectedFixture(t *testing.T, configure func(*config.Config), identityOpts ...identity.Option) *protectedFixture {
	t.Helper()
	st := testdb.SQLite(t).Open(t)
	suite, err := crypto.NewDefaultSuite("")
	if err != nil {
		t.Fatal(err)
	}
	svc, err := identity.New(st, suite, identityOpts...)
	if err != nil {
		t.Fatalf("identity.New: %v", err)
	}
	cfg := serverTestConfig(config.RoleAll)
	cfg.PublicOrigin = "https://app.example.com"
	if configure != nil {
		configure(&cfg)
	}
	pageMeta := httpx.RouteMeta{
		ID: "page.test.protected", Method: http.MethodGet, Path: "/protected",
		Surface: httpx.MetaSurfacePage, Auth: httpx.MetaAuthSession, Scope: httpx.MetaScopeNone,
		CSRF: httpx.MetaCSRFNone, Elevation: httpx.MetaElevationNone, Audit: []string{httpx.AuditTokenNone},
		RateLimit: httpx.MetaRateLimitExempt, Concurrency: httpx.MetaConcurrencyNone, Idempotency: httpx.MetaIdempotencyNone,
	}
	fragmentMeta := httpx.RouteMeta{
		ID: "fragment.test.protected", Method: http.MethodGet, Path: "/partials/protected",
		Surface: httpx.MetaSurfaceFragment, Auth: httpx.MetaAuthSession, Scope: httpx.MetaScopeNone,
		CSRF: httpx.MetaCSRFNone, Elevation: httpx.MetaElevationNone, Audit: []string{httpx.AuditTokenNone},
		RateLimit: httpx.MetaRateLimitExempt, Concurrency: httpx.MetaConcurrencyNone, Idempotency: httpx.MetaIdempotencyNone,
	}
	protectedHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := httpx.PrincipalFromContext(r.Context()); !ok {
			t.Error("protected handler called without principal")
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<p>protected-ok</p>"))
	})
	verifyMFAMeta := httpx.RouteMeta{
		ID: "api.auth.verify_mfa_test", OperationID: "verifyMfaTest", Method: http.MethodPost, Path: "/api/v1/auth/verify-mfa",
		Surface: httpx.MetaSurfaceAPI, Auth: httpx.MetaAuthPublic, Scope: httpx.MetaScopeSelf,
		CSRF: httpx.MetaCSRFRequired, Elevation: httpx.MetaElevationNone, Audit: []string{httpx.AuditTokenAuth},
		RateLimit: httpx.MetaRateLimitAuth, Concurrency: httpx.MetaConcurrencyNone, Idempotency: httpx.MetaIdempotencyNone,
	}
	verifyMFAHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p, ok := httpx.PrincipalFromContext(r.Context()); ok && p.Authenticated() {
			t.Errorf("verify-mfa placeholder must be anonymous, got principal %+v", p)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	h, err := server.NewHandler(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)),
		server.WithAssets(testUIAssets()), server.WithIdentity(svc),
		server.WithRouteSetup(func(reg *httpx.Registry) error {
			if err := reg.Register(pageMeta, protectedHandler); err != nil {
				return err
			}
			if err := reg.Register(fragmentMeta, protectedHandler); err != nil {
				return err
			}
			return reg.Register(verifyMFAMeta, verifyMFAHandler)
		}))
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	reg, appErr := svc.Register(context.Background(), identity.RegisterInput{
		Email: "session@example.com", Password: testPassword, DisplayName: "Session",
	})
	if appErr != nil {
		t.Fatalf("Register: %v", appErr)
	}
	return &protectedFixture{t: t, st: st, svc: svc, h: h, user: reg.User}
}

func (f *protectedFixture) login() string {
	f.t.Helper()
	res, appErr := f.svc.Login(context.Background(), "session@example.com", testPassword)
	if appErr != nil || res.Session == nil {
		f.t.Fatalf("Login: %+v %v", res, appErr)
	}
	return res.Session.Token
}

func serverDo(h http.Handler, method, target string, headers map[string]string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, nil)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	for _, c := range cookies {
		req.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value})
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func assertClearedAuthCookies(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	cleared := map[string]*http.Cookie{}
	for _, c := range rec.Result().Cookies() {
		cleared[c.Name] = c
	}
	for _, name := range []string{identity.SessionCookieName, identity.CSRFCookieName} {
		c := cleared[name]
		if c == nil || c.MaxAge >= 0 || c.Value != "" || !c.Secure || c.Path != "/" || c.Domain != "" {
			t.Fatalf("cookie %s not cleared with __Host- attrs: %+v (all=%v)", name, c, rec.Result().Cookies())
		}
	}
}

func TestSessionMiddlewareHTMLReturnToAndHTMX401(t *testing.T) {
	f := newProtectedFixture(t, nil)
	origin := "https://app.example.com"

	// 非 htmx 整页 GET 未认证：303 到登录页，return_to 严格校验并编码；无挑战/无 HX-Redirect。
	rec := serverDo(f.h, http.MethodGet, origin+"/protected?tab=1", nil)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login?return_to=%2Fprotected%3Ftab%3D1" {
		t.Fatalf("page GET unauth = %d Location=%q body=%s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("WWW-Authenticate") != "" ||
		rec.Header().Get("HX-Redirect") != "" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("page 303 headers = %v", rec.Header())
	}
	// 非法 return_to（编码控制字符/CRLF）校验失败回退 "/"。
	rec = serverDo(f.h, http.MethodGet, origin+"/protected?next=%0d%0aSet-Cookie:x", nil)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login?return_to=%2F" {
		t.Fatalf("page GET malicious return_to = %d Location=%q", rec.Code, rec.Header().Get("Location"))
	}
	// 片段路由非 htmx GET：401 HTML 整页，无 Location/HX-Redirect/挑战。
	rec = serverDo(f.h, http.MethodGet, origin+"/partials/protected", nil)
	vary := rec.Header().Get("Vary")
	if rec.Code != http.StatusUnauthorized || rec.Header().Get("Location") != "" ||
		rec.Header().Get("HX-Redirect") != "" || rec.Header().Get("WWW-Authenticate") != "" ||
		!strings.Contains(vary, "HX-Request") || !strings.Contains(vary, "HX-Request-Type") {
		t.Fatalf("fragment GET unauth = %d headers=%v", rec.Code, rec.Header())
	}
	if !strings.Contains(rec.Body.String(), "<!doctype html>") {
		t.Fatalf("fragment GET should render full 401 page: %.120s", rec.Body.String())
	}
	// htmx 片段请求：401 片段 + HX-Redirect + Vary，无挑战。
	for _, path := range []string{"/protected", "/partials/protected"} {
		reqHeaders := map[string]string{"HX-Request": "true", "HX-Request-Type": "partial", "Origin": origin}
		rec = serverDo(f.h, http.MethodGet, origin+path, reqHeaders)
		wantRedirect := "/login?return_to=" + strings.ReplaceAll(path, "/", "%2F")
		vary := rec.Header().Get("Vary")
		if rec.Code != http.StatusUnauthorized || rec.Header().Get("HX-Redirect") != wantRedirect ||
			!strings.Contains(vary, "HX-Request") || !strings.Contains(vary, "HX-Request-Type") ||
			rec.Header().Get("WWW-Authenticate") != "" || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("htmx %s 401 = %d headers=%v", path, rec.Code, rec.Header())
		}
		if strings.Contains(rec.Body.String(), "<!doctype html>") {
			t.Fatalf("htmx %s returned full page instead of fragment", path)
		}
	}
	// API 未认证：401 JSON 外壳、无 Bearer 挑战（Cookie 会话路由）。
	rec = serverDo(f.h, http.MethodGet, origin+"/api/v1/auth/me", nil)
	if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") != "" {
		t.Fatalf("api me unauth = %d headers=%v", rec.Code, rec.Header())
	}
	if env := decodeServerEnvelope(t, rec); env.Code != core.CodeUnauthenticated {
		t.Fatalf("api me unauth envelope = %+v", env)
	}

	// 有效会话：页面 200；畸形 Cookie 303 并清除 Cookie。
	token := f.login()
	sessionCookie := &http.Cookie{Name: identity.SessionCookieName, Value: token}
	rec = serverDo(f.h, http.MethodGet, origin+"/protected", nil, sessionCookie)
	if rec.Code != http.StatusOK || rec.Body.String() != "<p>protected-ok</p>" {
		t.Fatalf("protected page with session = %d body=%s", rec.Code, rec.Body.String())
	}
	badCookie := &http.Cookie{Name: identity.SessionCookieName, Value: "cnxs_bad"}
	rec = serverDo(f.h, http.MethodGet, origin+"/protected", nil, badCookie)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login?return_to=%2Fprotected" {
		t.Fatalf("protected page invalid session = %d Location=%q", rec.Code, rec.Header().Get("Location"))
	}
	assertClearedAuthCookies(t, rec)
}

func TestSessionFailureModesUnified401(t *testing.T) {
	f := newProtectedFixture(t, nil)
	origin := "https://app.example.com"
	ctx := context.Background()

	failures := []struct {
		name   string
		mutate func(token string)
	}{
		{
			name: "absolute expiry",
			mutate: func(token string) {
				if _, err := f.st.Exec(ctx, "UPDATE user_sessions SET expires_at = 1 WHERE token_hash = ?", identity.HashToken(token)); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "idle timeout with last_seen_at",
			mutate: func(token string) {
				if _, err := f.st.Exec(ctx, "UPDATE user_sessions SET last_seen_at = 1 WHERE token_hash = ?", identity.HashToken(token)); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "idle timeout NULL last_seen falls back to created_at",
			mutate: func(token string) {
				if _, err := f.st.Exec(ctx, "UPDATE user_sessions SET created_at = 1, last_seen_at = NULL WHERE token_hash = ?", identity.HashToken(token)); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "revoked session",
			mutate: func(token string) {
				if _, err := f.st.Exec(ctx, "UPDATE user_sessions SET revoked_at = 1, revoked_reason = 'logout' WHERE token_hash = ?", identity.HashToken(token)); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "session generation mismatch",
			mutate: func(string) {
				if _, err := f.st.Exec(ctx, "UPDATE users SET session_generation = session_generation + 1 WHERE id = ?", f.user.ID); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "disabled user",
			mutate: func(string) {
				if _, err := f.st.Exec(ctx, "UPDATE users SET is_active = 0 WHERE id = ?", f.user.ID); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					_, _ = f.st.Exec(ctx, "UPDATE users SET is_active = 1 WHERE id = ?", f.user.ID)
				})
			},
		},
	}
	for _, tc := range failures {
		t.Run(tc.name, func(t *testing.T) {
			token := f.login()
			tc.mutate(token)
			sessionCookie := &http.Cookie{Name: identity.SessionCookieName, Value: token}

			// API：统一 401 UNAUTHENTICATED，清除会话与 CSRF Cookie，不发 Bearer 挑战。
			rec := serverDo(f.h, http.MethodGet, origin+"/api/v1/auth/me", nil, sessionCookie)
			if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") != "" {
				t.Fatalf("api invalid session = %d headers=%v body=%s", rec.Code, rec.Header(), rec.Body.String())
			}
			if env := decodeServerEnvelope(t, rec); env.Code != core.CodeUnauthenticated {
				t.Fatalf("api invalid session envelope = %+v", env)
			}
			assertClearedAuthCookies(t, rec)

			// HTML 整页 GET：303 到登录页（不泄露失败细节）并清除 Cookie。
			rec = serverDo(f.h, http.MethodGet, origin+"/protected?x=1", nil, sessionCookie)
			if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login?return_to=%2Fprotected%3Fx%3D1" {
				t.Fatalf("page invalid session = %d Location=%q", rec.Code, rec.Header().Get("Location"))
			}
			assertClearedAuthCookies(t, rec)
		})
	}
}

func TestServerCSRFFailureSurfaces(t *testing.T) {
	h := newTestHandler(t, uiConfig())
	_, csrf := uiSession(t, h)

	// 非 htmx 表单：403 整页 HTML，无 HX-Redirect/HX-Trigger/挑战。
	rec := uiPost(t, h, "/demo/form", "wrong", url.Values{}, nil)
	if rec.Code != http.StatusForbidden || rec.Header().Get("HX-Redirect") != "" ||
		rec.Header().Get("HX-Trigger") != "" || rec.Header().Get("WWW-Authenticate") != "" ||
		rec.Header().Get("Cache-Control") != "no-store" ||
		!strings.Contains(rec.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("full-page CSRF 403 = %d headers=%v", rec.Code, rec.Header())
	}
	// htmx 片段：403 错误片段 + Vary，无重定向/触发器。
	rec = uiPost(t, h, "/demo/form", "wrong", url.Values{}, map[string]string{
		"HX-Request": "true", "HX-Request-Type": "partial",
	})
	if rec.Code != http.StatusForbidden || rec.Header().Get("HX-Redirect") != "" ||
		rec.Header().Get("HX-Trigger") != "" || rec.Header().Get("WWW-Authenticate") != "" ||
		!strings.Contains(rec.Header().Get("Vary"), "HX-Request") {
		t.Fatalf("htmx CSRF 403 = %d headers=%v body=%s", rec.Code, rec.Header(), rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "<!doctype html>") {
		t.Fatalf("htmx CSRF 403 returned full page: %s", rec.Body.String())
	}
	// 跨源 Origin 即使 token 正确也 403。
	values := url.Values{"theme": {"dark"}, "return_to": {"/"}}
	rec = uiPost(t, h, "/preferences/theme", csrf, values,
		map[string]string{"Origin": "https://evil.example"})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin form = %d body=%s", rec.Code, rec.Body.String())
	}
	// 同源 Origin + 正确 token + 表单字段通过（非 htmx 表单 PRG 303）。
	rec = uiPost(t, h, "/preferences/theme", csrf, values,
		map[string]string{"Origin": "http://example.com"})
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/" {
		t.Fatalf("valid same-origin form = %d Location=%q body=%s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
}

func TestMFALoginClearsExistingSessionAndUsesPreAuthCSRF(t *testing.T) {
	f := newProtectedFixture(t, nil)
	origin := "https://app.example.com"
	oldSession := f.login()
	oldCSRF := identity.SessionCSRFToken(oldSession)
	ctx := context.Background()
	if _, err := f.st.Exec(ctx,
		`INSERT INTO user_totp (user_id, secret_encrypted, enabled, confirmed_at, last_used_at, created_at, updated_at)
		 VALUES (?, '{"v":1}', 1, 1, NULL, 1, 1)`, f.user.ID); err != nil {
		t.Fatalf("insert user_totp: %v", err)
	}
	if _, err := f.st.Exec(ctx,
		`INSERT INTO system_settings (id, version, document, updated_by, created_at, updated_at)
		 VALUES (1, 1, '{"security":{"otp_enabled":true}}', 'test', 1, 1)
		 ON CONFLICT(id) DO UPDATE SET document=excluded.document`); err != nil {
		t.Fatalf("write settings: %v", err)
	}
	doPost := func(path, body, csrfHeader string, cookies []*http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, origin+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", origin)
		req.Header.Set(identity.CSRFHeaderName, csrfHeader)
		for _, c := range cookies {
			req.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value})
		}
		rec := httptest.NewRecorder()
		f.h.ServeHTTP(rec, req)
		return rec
	}
	// 已登录用户再次登录进入 MFA 分支：清除旧会话 Cookie，写入预认证 Cookie 并轮换随机 CSRF。
	rec := doPost("/api/v1/auth/login",
		`{"email":"session@example.com","password":"`+testPassword+`"}`,
		oldCSRF,
		[]*http.Cookie{
			{Name: identity.SessionCookieName, Value: oldSession},
			{Name: identity.CSRFCookieName, Value: oldCSRF},
		})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"mfa_required":true`) {
		t.Fatalf("MFA re-login = %d body=%s", rec.Code, rec.Body.String())
	}
	var clearedSession, preauth, newCSRF *http.Cookie
	var nextCookies []*http.Cookie
	for _, c := range rec.Result().Cookies() {
		switch c.Name {
		case identity.SessionCookieName:
			clearedSession = c
		case identity.PreAuthCookieName:
			preauth = c
		case identity.CSRFCookieName:
			newCSRF = c
		}
		if c.Name != identity.SessionCookieName && c.MaxAge >= 0 {
			nextCookies = append(nextCookies, &http.Cookie{Name: c.Name, Value: c.Value})
		}
	}
	if clearedSession == nil || clearedSession.Value != "" || clearedSession.MaxAge >= 0 ||
		clearedSession.Expires.IsZero() || !clearedSession.Expires.Before(time.Now()) ||
		!clearedSession.Secure || clearedSession.Path != "/" || clearedSession.Domain != "" ||
		!clearedSession.HttpOnly || clearedSession.SameSite != http.SameSiteLaxMode {
		t.Fatalf("MFA branch did not clear existing persistent session cookie: %+v", clearedSession)
	}
	if preauth == nil || preauth.Value == "" || preauth.MaxAge != 300 {
		t.Fatalf("MFA branch preauth cookie = %+v", preauth)
	}
	if newCSRF == nil || newCSRF.Value == oldCSRF || !identity.ValidCSRFTokenFormat(newCSRF.Value) {
		t.Fatalf("MFA branch did not rotate preauth CSRF: %+v", newCSRF)
	}
	// 清除后的 Cookie 集合（无会话、含新预认证 CSRF）访问公开 verify-mfa：按 double-submit 通过。
	rec = doPost("/api/v1/auth/verify-mfa", `{"code":"123456"}`, newCSRF.Value, nextCookies)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("verify-mfa with cleared session + new preauth CSRF = %d body=%s", rec.Code, rec.Body.String())
	}
	// 若仍携带旧会话 Cookie，同一新预认证 CSRF 会被旧会话按派生 HMAC 校验而拒绝（回归确认冲突场景）。
	rec = doPost("/api/v1/auth/verify-mfa", `{"code":"123456"}`, newCSRF.Value,
		append(nextCookies, &http.Cookie{Name: identity.SessionCookieName, Value: oldSession}))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("verify-mfa with stale session cookie = %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestHomePageCSRFResolverFailureFailsClosed(t *testing.T) {
	f := newProtectedFixture(t, nil, identity.WithRandomBytes(func(int) ([]byte, error) {
		return nil, errors.New("rng unavailable")
	}))
	rec := serverDo(f.h, http.MethodGet, "https://app.example.com/", nil)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("home page with failing random = %d body=%s", rec.Code, rec.Body.String())
	}
	if len(rec.Result().Cookies()) != 0 {
		t.Fatalf("home page failing random wrote cookies: %v", rec.Result().Cookies())
	}
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("home page 500 headers = %v", rec.Header())
	}
	// 错误页同样 fail-closed：随机源失败时返回 500（而非原 404）且不写 Cookie。
	rec = serverDo(f.h, http.MethodGet, "https://app.example.com/not-found-with-failing-rng", nil)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("error page with failing random = %d body=%s", rec.Code, rec.Body.String())
	}
	if len(rec.Result().Cookies()) != 0 {
		t.Fatalf("error page failing random wrote cookies: %v", rec.Result().Cookies())
	}
}

func TestHomeAndUnauthenticatedPageReturnToCostBounded(t *testing.T) {
	f := newProtectedFixture(t, nil)
	origin := "https://app.example.com"
	nested := "%" + strings.Repeat("25", 1000) + "2F"
	huge := strings.Repeat("a", 64*1024)
	cases := []struct {
		name     string
		target   string
		wantCode int
		wantLoc  string
	}{
		{name: "home deep nested query", target: origin + "/?q=" + nested, wantCode: http.StatusOK},
		{name: "protected deep nested return_to", target: origin + "/protected?next=" + nested, wantCode: http.StatusSeeOther, wantLoc: "/login?return_to=%2F"},
		{name: "protected oversized return_to", target: origin + "/protected?next=" + huge, wantCode: http.StatusSeeOther, wantLoc: "/login?return_to=%2F"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			rec := serverDo(f.h, http.MethodGet, tc.target, nil)
			if elapsed := time.Since(start); elapsed > 2*time.Second {
				t.Fatalf("%s took %s", tc.name, elapsed)
			}
			if rec.Code != tc.wantCode {
				t.Fatalf("%s = %d, want %d (body %.120s)", tc.name, rec.Code, tc.wantCode, rec.Body.String())
			}
			if tc.wantLoc != "" && rec.Header().Get("Location") != tc.wantLoc {
				t.Fatalf("%s Location = %q, want %q", tc.name, rec.Header().Get("Location"), tc.wantLoc)
			}
		})
	}
}

func TestServerTrustedProxyOriginAndClientInfo(t *testing.T) {
	_, trusted, err := net.ParseCIDR("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	f := newProtectedFixture(t, func(cfg *config.Config) {
		cfg.PublicOrigin = ""
		cfg.TrustedProxies = []*net.IPNet{trusted}
	})
	// 取预认证 CSRF token。
	rec := serverDo(f.h, http.MethodGet, "http://internal.local:8090/api/v1/auth/csrf", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("csrf = %d body=%s", rec.Code, rec.Body.String())
	}
	httpCookie := rec.Result().Cookies()
	if len(httpCookie) == 0 {
		t.Fatal("missing csrf cookie")
	}
	var csrf string
	for _, c := range httpCookie {
		if c.Name == identity.CSRFCookieName {
			csrf = c.Value
		}
	}
	if csrf == "" {
		t.Fatal("missing csrf token cookie")
	}

	// 非受信直连伪造 X-Forwarded-Proto/Host：期望源仍是内部 Host http -> Origin 不匹配 403。
	req := httptest.NewRequest(http.MethodPost, "http://internal.local:8090/api/v1/auth/register",
		strings.NewReader(`{"email":"bad","password":"short"}`))
	req.RemoteAddr = "203.0.113.9:1234"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(identity.CSRFHeaderName, csrf)
	req.AddCookie(&http.Cookie{Name: identity.CSRFCookieName, Value: csrf})
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Host", "public.example.com")
	req.Header.Set("Origin", "https://public.example.com")
	rec = httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("untrusted forwarded headers = %d body=%s", rec.Code, rec.Body.String())
	}

	// 受信代理提供 https/host：期望源为外部公开源，Origin 匹配 -> 通过 CSRF 到校验 422。
	req = httptest.NewRequest(http.MethodPost, "http://internal.local:8090/api/v1/auth/register",
		strings.NewReader(`{"email":"bad","password":"short"}`))
	req.RemoteAddr = "10.0.0.5:1234"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(identity.CSRFHeaderName, csrf)
	req.AddCookie(&http.Cookie{Name: identity.CSRFCookieName, Value: csrf})
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Host", "public.example.com")
	req.Header.Set("Origin", "https://public.example.com")
	rec = httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("trusted forwarded headers = %d body=%s", rec.Code, rec.Body.String())
	}
	// 响应为 HTTPS 语义：HSTS 存在（仅在受信 proto=https 下）。
	if rec.Header().Get("Strict-Transport-Security") != httpx.HSTSValue {
		t.Fatalf("trusted https response missing HSTS: %v", rec.Header())
	}
	// 422 外壳仍为 JSON 校验错误。
	var env core.Envelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil || env.Code != core.CodeValidationError {
		t.Fatalf("validation envelope = %s err=%v", rec.Body.String(), err)
	}
}

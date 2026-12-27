package web_test

import (
	"bytes"
	"context"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/imleafz/containix/internal/config"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/server"
	"github.com/imleafz/containix/internal/settings"
	filestore "github.com/imleafz/containix/internal/storage"
	"github.com/imleafz/containix/internal/store"
	"github.com/imleafz/containix/internal/testutil/testdb"
	"github.com/imleafz/containix/internal/testutil/testkeys"
	"github.com/imleafz/containix/internal/ui"
	"github.com/imleafz/containix/internal/web"
)

type testClient struct {
	t       *testing.T
	handler http.Handler
	cookies map[string]string
}

func newTestClient(t *testing.T, h http.Handler) *testClient {
	return &testClient{t: t, handler: h, cookies: map[string]string{}}
}

func (c *testClient) do(method, target string, body io.Reader, contentType string, headers map[string]string) *httptest.ResponseRecorder {
	c.t.Helper()
	req := httptest.NewRequest(method, "http://containix.test"+target, body)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("Accept-Language", "zh-CN")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	for name, value := range c.cookies {
		req.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	rec := httptest.NewRecorder()
	c.handler.ServeHTTP(rec, req)
	for _, set := range rec.Result().Cookies() {
		if set.MaxAge < 0 {
			delete(c.cookies, set.Name)
		} else {
			c.cookies[set.Name] = set.Value
		}
	}
	return rec
}

func (c *testClient) csrf() string { return c.cookies[identity.CSRFCookieName] }

func (c *testClient) form(target string, values url.Values, partial bool) *httptest.ResponseRecorder {
	c.t.Helper()
	values.Set("_csrf", c.csrf())
	headers := map[string]string{}
	if partial {
		headers["HX-Request"] = "true"
		headers["HX-Request-Type"] = "partial"
	}
	return c.do(http.MethodPost, target, strings.NewReader(values.Encode()), "application/x-www-form-urlencoded", headers)
}

const testPassword = "correct horse battery staple"

func newAuthTestServer(t *testing.T, limiter httpx.RateLimiter) (http.Handler, *identity.Service, *settings.Service, *store.Store) {
	t.Helper()
	st := testdb.SQLite(t).Open(t)
	settingsSvc, err := settings.NewService(st)
	if err != nil {
		t.Fatal(err)
	}
	suite := testkeys.Suite(t)
	avatarStore, err := filestore.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = avatarStore.Close() })
	identitySvc, err := identity.New(st, suite,
		identity.WithSecuritySettingsProvider(settingsSvc),
		identity.WithBuiltinTOTPVerifier(),
		identity.WithAvatarStore(avatarStore),
	)
	if err != nil {
		t.Fatal(err)
	}
	assets := ui.Assets{
		JS:  "/static/generated/app-0123456789abcdef.js",
		CSS: "/static/generated/app-abcdef012345.css",
		Islands: map[string]string{
			"chart": "/static/generated/chart-0123456789ab.js", "upload": "/static/generated/upload-0123456789cd.js",
			"yaml-editor": "/static/generated/yaml-editor-abcdef012345.js",
		},
	}
	h, err := server.NewHandler(config.Config{Role: config.RoleAll, PublicOrigin: "http://containix.test"},
		slog.New(slog.NewTextHandler(io.Discard, nil)),
		server.WithDB(st), server.WithIdentity(identitySvc), server.WithSettingsService(settingsSvc),
		server.WithAssets(assets),
		server.WithGateServices(httpx.GateServices{RateLimiter: limiter}),
	)
	if err != nil {
		t.Fatal(err)
	}
	return h, identitySvc, settingsSvc, st
}

func updateSecurity(t *testing.T, svc *settings.Service, registration, otp bool) {
	t.Helper()
	_, appErr := svc.Update(context.Background(), settings.UpdateInput{
		ExpectedVersion: 1,
		Patch: settings.Patch{
			RegistrationEnabled: &registration,
			Security:            &settings.SecurityPatch{RegistrationEnabled: &registration, OTPEnabled: &otp},
		},
	})
	if appErr != nil {
		// 若首次调用已插入 system_settings 行，版本已递增；按当前版本重试。
		view, getErr := svc.Get(context.Background())
		if getErr != nil {
			t.Fatal(getErr)
		}
		_, appErr = svc.Update(context.Background(), settings.UpdateInput{
			ExpectedVersion: view.Version,
			Patch: settings.Patch{
				RegistrationEnabled: &registration,
				Security:            &settings.SecurityPatch{RegistrationEnabled: &registration, OTPEnabled: &otp},
			},
		})
		if appErr != nil {
			t.Fatal(appErr)
		}
	}
}

func assertNoForbiddenConstructs(t *testing.T, body string) {
	t.Helper()
	for _, bad := range []string{`style="`, "hx-on", "<script>", "<style", "javascript:"} {
		if strings.Contains(body, bad) {
			t.Fatalf("forbidden construct %q in HTML: %s", bad, body)
		}
	}
}

func TestAuthPagesFirstUserRegisterAndLogin(t *testing.T) {
	h, _, _, _ := newAuthTestServer(t, nil)
	c := newTestClient(t, h)

	rec := c.do(http.MethodGet, "/register", nil, "", nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "首个账号将成为平台管理员") || c.csrf() == "" {
		t.Fatalf("GET /register = %d csrf=%q body=%s", rec.Code, c.csrf(), rec.Body.String())
	}
	assertNoForbiddenConstructs(t, rec.Body.String())
	if rec.Header().Get("Cache-Control") != "no-store" || !strings.Contains(rec.Header().Get("Vary"), "HX-Request-Type") {
		t.Fatalf("register headers = %v", rec.Header())
	}

	// CSRF 失败：403，不创建用户。
	bad := httptest.NewRequest(http.MethodPost, "http://containix.test/register", strings.NewReader(url.Values{
		"email": {"admin@example.com"}, "password": {testPassword}, "display_name": {"Admin"},
	}.Encode()))
	bad.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, bad)
	if badRec.Code != 403 {
		t.Fatalf("register without CSRF = %d, want 403", badRec.Code)
	}

	// 422 校验片段（与 API 同源字段集合）。
	rec = c.form("/register", url.Values{"email": {"not-an-email"}, "password": {"short"}, "display_name": {"A"}}, true)
	if rec.Code != 422 || !strings.Contains(rec.Body.String(), `data-field="email"`) ||
		!strings.Contains(rec.Body.String(), `id="register-form-errors"`) || rec.Header().Get("HX-Trigger") != "" ||
		rec.Header().Get("HX-Redirect") != "" {
		t.Fatalf("register 422 = %d headers=%v body=%s", rec.Code, rec.Header(), rec.Body.String())
	}

	rec = c.form("/register", url.Values{
		"email": {"admin@example.com"}, "password": {testPassword}, "display_name": {"Admin"},
	}, false)
	if rec.Code != 303 || rec.Header().Get("Location") != "/login?notice=registered" {
		t.Fatalf("register success = %d location=%q body=%s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}

	// 登录页 return_to 严格校验、notice 展示。
	rec = c.do(http.MethodGet, "/login?notice=registered&return_to=//evil.example", nil, "", nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "注册成功，请登录") ||
		!strings.Contains(rec.Body.String(), `name="return_to" value="/"`) {
		t.Fatalf("GET /login = %d body=%s", rec.Code, rec.Body.String())
	}
	assertNoForbiddenConstructs(t, rec.Body.String())

	// 统一 401 错误，不泄露账户存在性。
	rec = c.form("/login", url.Values{"email": {"admin@example.com"}, "password": {"wrong"}, "return_to": {"/profile"}}, true)
	if rec.Code != 401 || !strings.Contains(rec.Body.String(), "邮箱或口令错误") || c.cookies[identity.SessionCookieName] != "" {
		t.Fatalf("login failure = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = c.form("/login", url.Values{"email": {"missing@example.com"}, "password": {"wrong"}, "return_to": {"/profile"}}, true)
	if rec.Code != 401 || !strings.Contains(rec.Body.String(), "邮箱或口令错误") {
		t.Fatalf("unknown user failure = %d body=%s", rec.Code, rec.Body.String())
	}

	// 成功登录并遵循安全 return_to。
	rec = c.form("/login", url.Values{"email": {"admin@example.com"}, "password": {testPassword}, "return_to": {"/profile"}}, false)
	if rec.Code != 303 || rec.Header().Get("Location") != "/profile" || c.cookies[identity.SessionCookieName] == "" {
		t.Fatalf("login success = %d location=%q cookies=%v", rec.Code, rec.Header().Get("Location"), c.cookies)
	}

	rec = c.do(http.MethodGet, "/profile", nil, "", nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "admin@example.com") ||
		!strings.Contains(rec.Body.String(), `href="/profile"`) {
		t.Fatalf("GET /profile = %d body=%s", rec.Code, rec.Body.String())
	}
	assertNoForbiddenConstructs(t, rec.Body.String())

	// 未认证页面 GET 303 + return_to。
	anon := newTestClient(t, h)
	rec = anon.do(http.MethodGet, "/profile?tab=security", nil, "", nil)
	if rec.Code != 303 || rec.Header().Get("Location") != "/login?return_to=%2Fprofile%3Ftab%3Dsecurity" {
		t.Fatalf("anon GET /profile = %d location=%q", rec.Code, rec.Header().Get("Location"))
	}
	// htmx 片段未认证 401 + HX-Redirect。
	rec = anon.do(http.MethodGet, "/totp", nil, "", map[string]string{"HX-Request": "true"})
	if rec.Code != 401 || !strings.HasPrefix(rec.Header().Get("HX-Redirect"), "/login?return_to=") {
		t.Fatalf("htmx anon GET /totp = %d headers=%v", rec.Code, rec.Header())
	}

	rec = c.form("/logout", url.Values{}, false)
	if rec.Code != 303 || rec.Header().Get("Location") != "/login" ||
		rec.Header().Get("Clear-Site-Data") == "" || c.cookies[identity.SessionCookieName] != "" {
		t.Fatalf("logout = %d headers=%v cookies=%v", rec.Code, rec.Header(), c.cookies)
	}
}

type rejectingLimiter struct{ retryAfter int }

func (l rejectingLimiter) AllowPreAuth(context.Context, *http.Request, httpx.RouteMeta, httpx.ClientInfo) httpx.RateLimitResult {
	return httpx.RateLimitResult{Allowed: false, RetryAfter: l.retryAfter}
}
func (l rejectingLimiter) AllowPrincipal(context.Context, *http.Request, httpx.RouteMeta, httpx.Principal) httpx.RateLimitResult {
	return httpx.RateLimitResult{Allowed: true}
}

func TestAuthPagesRateLimitAndFeatureDisabled(t *testing.T) {
	h, _, _, _ := newAuthTestServer(t, rejectingLimiter{retryAfter: 7})
	c := newTestClient(t, h)
	rec := c.do(http.MethodGet, "/login", nil, "", nil)
	if rec.Code != 200 {
		t.Fatalf("GET /login with limiter (exempt) = %d", rec.Code)
	}
	rec = c.do(http.MethodPost, "/login", strings.NewReader(url.Values{"email": {"a@example.com"}, "password": {testPassword}, "_csrf": {c.csrf()}}.Encode()),
		"application/x-www-form-urlencoded", map[string]string{"HX-Request": "true", "HX-Request-Type": "partial", "Accept-Language": "en"})
	if rec.Code != 429 || rec.Header().Get("Retry-After") != "7" || !strings.Contains(rec.Body.String(), "Try again in 7 seconds") {
		t.Fatalf("429 login = %d headers=%v body=%s", rec.Code, rec.Header(), rec.Body.String())
	}
	if rec.Header().Get("HX-Trigger") != "" || rec.Header().Get("HX-Redirect") != "" {
		t.Fatalf("429 must not carry HX-Trigger/HX-Redirect: %v", rec.Header())
	}

	h2, _, _, _ := newAuthTestServer(t, nil)
	c2 := newTestClient(t, h2)
	c2.do(http.MethodGet, "/register", nil, "", nil)
	c2.form("/register", url.Values{"email": {"admin@example.com"}, "password": {testPassword}, "display_name": {"Admin"}}, false)
	c2.form("/login", url.Values{"email": {"admin@example.com"}, "password": {testPassword}}, false)
	rec = c2.do(http.MethodGet, "/totp", nil, "", nil)
	if rec.Code != 403 || !strings.Contains(rec.Body.String(), "security.otp_enabled = false") {
		t.Fatalf("GET /totp disabled = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = c2.do(http.MethodPost, "/totp/setup", strings.NewReader(url.Values{"_csrf": {c2.csrf()}}.Encode()),
		"application/x-www-form-urlencoded", map[string]string{"HX-Request": "true", "HX-Request-Type": "partial", "Accept-Language": "en"})
	if rec.Code != 403 || !strings.Contains(rec.Body.String(), "TOTP is disabled by the administrator") {
		t.Fatalf("POST /totp/setup disabled = %d body=%s", rec.Code, rec.Body.String())
	}
}

func validPNGBytes(t *testing.T) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 8, 8))
	for y := 0; y < 8; y++ {
		for x := 0; x < 8; x++ {
			img.Set(x, y, color.RGBA{R: 32, G: 64, B: 128, A: 255})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func multipartAvatar(t *testing.T, csrf, field, filename string, data []byte) (*bytes.Buffer, string) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("_csrf", csrf)
	fw, err := mw.CreateFormFile(field, filename)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	return &buf, mw.FormDataContentType()
}

func TestAuthPagesTOTPMFAAndProfile(t *testing.T) {
	h, _, settingsSvc, st := newAuthTestServer(t, nil)
	updateSecurity(t, settingsSvc, true, true)
	c := newTestClient(t, h)

	c.do(http.MethodGet, "/register", nil, "", nil)
	c.form("/register", url.Values{"email": {"admin@example.com"}, "password": {testPassword}, "display_name": {"Admin"}}, false)
	c.form("/login", url.Values{"email": {"admin@example.com"}, "password": {testPassword}, "return_to": {"/profile"}}, false)

	// TOTP setup：secret/URI/QR 仅一次、no-store。
	rec := c.form("/totp/setup", url.Values{}, true)
	if rec.Code != 200 || rec.Header().Get("Cache-Control") != "no-store" ||
		!strings.Contains(rec.Body.String(), `id="totp-setup"`) || !strings.Contains(rec.Body.String(), `<svg class="cx-totp-qr"`) {
		t.Fatalf("POST /totp/setup = %d headers=%v body=%s", rec.Code, rec.Header(), rec.Body.String())
	}
	secret := extractSecret(t, rec.Body.String(), "密钥")
	code, err := identity.GenerateTOTPCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	rec = c.form("/totp/enable", url.Values{"totp_code": {code}}, false)
	if rec.Code != 303 || rec.Header().Get("Location") != "/totp?notice=totp_enabled" || c.cookies[identity.SessionCookieName] == "" {
		t.Fatalf("POST /totp/enable = %d location=%q body=%s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	rec = c.do(http.MethodGet, "/totp", nil, "", nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "您的账号已启用 TOTP") {
		t.Fatalf("GET /totp enabled = %d body=%s", rec.Code, rec.Body.String())
	}

	// 登出后采用 MFA 两段式登录。
	c.form("/logout", url.Values{}, false)
	c.do(http.MethodGet, "/login", nil, "", nil)
	rec = c.form("/login", url.Values{"email": {"admin@example.com"}, "password": {testPassword}, "return_to": {"/profile"}}, true)
	if rec.Code != 200 || rec.Header().Get("HX-Redirect") != "/login?mfa=1&return_to=/profile" ||
		c.cookies[identity.SessionCookieName] != "" || c.cookies[identity.PreAuthCookieName] == "" {
		t.Fatalf("MFA redirect = %d headers=%v cookies=%v", rec.Code, rec.Header(), c.cookies)
	}
	rec = c.do(http.MethodGet, "/login?mfa=1&return_to=/profile", nil, "", nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `hx-post="/login/verify-mfa"`) ||
		!strings.Contains(rec.Body.String(), `name="challenge_token"`) ||
		!strings.Contains(rec.Body.String(), c.csrf()) {
		t.Fatalf("MFA step = %d cookies=%v body=%s", rec.Code, c.cookies, rec.Body.String())
	}
	challenge := c.cookies[identity.PreAuthCookieName]
	rec = c.form("/login/verify-mfa", url.Values{"challenge_token": {challenge}, "totp_code": {"000000"}, "return_to": {"/profile"}}, true)
	if rec.Code != 401 || !strings.Contains(rec.Body.String(), "验证码错误或挑战已过期") {
		t.Fatalf("MFA wrong code = %d body=%s", rec.Code, rec.Body.String())
	}
	// 清除失败后的预认证 Cookie，但表单隐藏字段仍可携带挑战重试。
	delete(c.cookies, identity.PreAuthCookieName)
	// 模拟进入下一个 30 秒 TOTP 时间步（清除启用时的 last_used_at 重放标记）。
	if _, err := st.Exec(context.Background(), "UPDATE user_totp SET last_used_at = NULL"); err != nil {
		t.Fatal(err)
	}
	code, err = identity.GenerateTOTPCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	rec = c.form("/login/verify-mfa", url.Values{"challenge_token": {challenge}, "totp_code": {code}, "return_to": {"/profile"}}, false)
	if rec.Code != 303 || rec.Header().Get("Location") != "/profile" || c.cookies[identity.SessionCookieName] == "" {
		t.Fatalf("MFA success = %d location=%q body=%s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	// 资料编辑：ETag 条件写、422 与 409。
	rec = c.do(http.MethodGet, "/profile", nil, "", nil)
	if rec.Code != 200 {
		t.Fatalf("GET /profile = %d", rec.Code)
	}
	etag := extractHidden(t, rec.Body.String(), "_etag")
	rec = c.form("/profile", url.Values{"display_name": {"New Name"}, "email": {"new@example.com"}, "_etag": {`"stale"`}}, true)
	if rec.Code != 412 || !strings.Contains(rec.Body.String(), "页面数据已过期") {
		t.Fatalf("stale profile = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = c.form("/profile", url.Values{"display_name": {"A"}, "email": {"bad"}, "_etag": {etag}}, true)
	if rec.Code != 422 || !strings.Contains(rec.Body.String(), `data-field="email"`) {
		t.Fatalf("profile 422 = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = c.form("/profile", url.Values{"display_name": {"New Name"}, "email": {"new@example.com"}, "_etag": {etag}}, true)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "new@example.com") || rec.Header().Get("HX-Trigger") == "" {
		t.Fatalf("profile update = %d headers=%v body=%s", rec.Code, rec.Header(), rec.Body.String())
	}
	newETag := extractHidden(t, rec.Body.String(), "_etag")

	// 头像上传：422 与成功/读取。
	badBody, badCT := multipartAvatar(t, c.csrf(), "avatar", "a.txt", []byte("not an image"))
	rec = c.do(http.MethodPost, "/profile/avatar", badBody, badCT, map[string]string{"HX-Request": "true", "HX-Request-Type": "partial"})
	if rec.Code != 422 || !strings.Contains(rec.Body.String(), "PNG 或 JPEG") {
		t.Fatalf("avatar invalid = %d body=%s", rec.Code, rec.Body.String())
	}
	goodBody, goodCT := multipartAvatar(t, c.csrf(), "avatar", "a.png", validPNGBytes(t))
	rec = c.do(http.MethodPost, "/profile/avatar", goodBody, goodCT, map[string]string{"HX-Request": "true", "HX-Request-Type": "partial"})
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "/files/avatars/") {
		t.Fatalf("avatar upload = %d body=%s", rec.Code, rec.Body.String())
	}
	avatarURL := extractAvatarURL(t, rec.Body.String())
	avatarETag := extractHidden(t, rec.Body.String(), "_etag")
	rec = c.do(http.MethodGet, avatarURL, nil, "", nil)
	if rec.Code != 200 || !strings.HasPrefix(rec.Header().Get("Content-Type"), "image/png") {
		t.Fatalf("GET avatar = %d headers=%v", rec.Code, rec.Header())
	}
	rec = c.form("/profile/avatar/delete", url.Values{"_etag": {avatarETag}}, false)
	if rec.Code != 303 || rec.Header().Get("Location") != "/profile" {
		t.Fatalf("avatar delete = %d location=%q body=%s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	_ = newETag

	// 自助改密（启用 TOTP 需要验证码）后全部会话吊销。
	newPassword := "a completely new password"
	rec = c.form("/profile/password", url.Values{
		"current_password": {testPassword}, "new_password": {newPassword}, "totp_code": {"000000"},
	}, true)
	if rec.Code != 401 || !strings.Contains(rec.Body.String(), "当前口令或验证码错误") {
		t.Fatalf("password bad totp = %d body=%s", rec.Code, rec.Body.String())
	}
	if _, err := st.Exec(context.Background(), "UPDATE user_totp SET last_used_at = NULL"); err != nil {
		t.Fatal(err)
	}
	code, err = identity.GenerateTOTPCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	rec = c.form("/profile/password", url.Values{
		"current_password": {testPassword}, "new_password": {newPassword}, "totp_code": {code},
	}, false)
	if rec.Code != 303 || rec.Header().Get("Location") != "/login?notice=password_changed" ||
		c.cookies[identity.SessionCookieName] != "" || rec.Header().Get("Clear-Site-Data") == "" {
		t.Fatalf("password change = %d location=%q headers=%v", rec.Code, rec.Header().Get("Location"), rec.Header())
	}
	c.do(http.MethodGet, "/login", nil, "", nil)
	rec = c.form("/login", url.Values{"email": {"new@example.com"}, "password": {newPassword}}, false)
	if rec.Code != 303 || rec.Header().Get("Location") != "/login?mfa=1" {
		t.Fatalf("relogin after password change = %d location=%q body=%s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	rec = c.do(http.MethodGet, "/login?mfa=1", nil, "", nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `hx-post="/login/verify-mfa"`) {
		t.Fatalf("MFA step after password change = %d body=%s", rec.Code, rec.Body.String())
	}
}

func extractHidden(t *testing.T, body, name string) string {
	t.Helper()
	needle := `name="` + name + `" value="`
	idx := strings.Index(body, needle)
	if idx < 0 {
		t.Fatalf("hidden field %q not found", name)
	}
	rest := body[idx+len(needle):]
	end := strings.IndexByte(rest, '"')
	if end < 0 {
		t.Fatalf("hidden field %q malformed", name)
	}
	return htmlUnescape(rest[:end])
}

func htmlUnescape(s string) string {
	return strings.NewReplacer("&#34;", `"`, "&amp;", "&", "&lt;", "<", "&gt;", ">").Replace(s)
}

func extractSecret(t *testing.T, body, label string) string {
	t.Helper()
	// <dt>密钥</dt><dd><code>BASE32</code></dd>
	idx := strings.Index(body, "<dt>"+label+"</dt>")
	if idx < 0 {
		t.Fatalf("totp secret label %q not found in body", label)
	}
	start := strings.Index(body[idx:], "<code>")
	if start < 0 {
		t.Fatal("totp secret code tag missing")
	}
	rest := body[idx+start+len("<code>"):]
	end := strings.Index(rest, "</code>")
	if end < 0 {
		t.Fatal("totp secret closing tag missing")
	}
	return rest[:end]
}

func extractAvatarURL(t *testing.T, body string) string {
	t.Helper()
	idx := strings.Index(body, `src="/files/avatars/`)
	if idx < 0 {
		t.Fatalf("avatar URL missing in body: %s", body)
	}
	rest := body[idx+len(`src="`):]
	end := strings.IndexByte(rest, '"')
	if end < 0 {
		t.Fatal("avatar URL malformed")
	}
	return rest[:end]
}

func TestAuthPagesIdentityServiceExposesStatusHelpers(t *testing.T) {
	_, svc, _, _ := newAuthTestServer(t, nil)
	sec, err := svc.SecuritySettings(context.Background())
	if err != nil || sec.OTPEnabled || sec.RegistrationEnabled {
		t.Fatalf("default security settings = %+v err=%v", sec, err)
	}
	hasUsers, err := svc.HasUsers(context.Background())
	if err != nil || hasUsers {
		t.Fatalf("default HasUsers = %v err=%v", hasUsers, err)
	}
	status, appErr := svc.TOTPStatus(context.Background(), "missing")
	if appErr != nil || status.Enabled || status.Configured {
		t.Fatalf("TOTPStatus missing = %+v err=%v", status, appErr)
	}
	_ = json.Valid
	_ = web.RouteIDLoginGet
}

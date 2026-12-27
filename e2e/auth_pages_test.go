package e2e

import (
	"context"
	"image"
	"image/color"
	"image/png"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"

	"github.com/imleafz/containix/internal/authzengine"
	"github.com/imleafz/containix/internal/config"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/i18n"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/server"
	"github.com/imleafz/containix/internal/settings"
	filestore "github.com/imleafz/containix/internal/storage"
	"github.com/imleafz/containix/internal/store"
	"github.com/imleafz/containix/internal/testutil/testdb"
	"github.com/imleafz/containix/internal/testutil/testkeys"
	"github.com/imleafz/containix/internal/ui"
)

const e2ePassword = "correct horse battery staple"

// authLimiter 仅对携带指定测试邮箱的认证表单限流，用于确定性验证 429 + Retry-After 提示。
type authLimiter struct{}

func (authLimiter) AllowPreAuth(_ context.Context, r *http.Request, meta httpx.RouteMeta, _ httpx.ClientInfo) httpx.RateLimitResult {
	if meta.RateLimit == httpx.MetaRateLimitAuth && r.Method == http.MethodPost &&
		strings.Contains(r.PostFormValue("email"), "ratelimit@example.com") {
		return httpx.RateLimitResult{Allowed: false, RetryAfter: 5}
	}
	return httpx.RateLimitResult{Allowed: true}
}

func (authLimiter) AllowPrincipal(context.Context, *http.Request, httpx.RouteMeta, httpx.Principal) httpx.RateLimitResult {
	return httpx.RateLimitResult{Allowed: true}
}

type authFixture struct {
	URL      string
	Store    *store.Store
	Settings *settings.Service
	Identity *identity.Service
}

func newAuthFixture(t testing.TB) *authFixture {
	t.Helper()
	requireUIAssets(t)
	st := testdb.SQLite(t).Open(t)
	settingsSvc, err := settings.NewService(st)
	if err != nil {
		t.Fatal(err)
	}
	suite := testkeys.Suite(t)
	storageDir := filepath.Join(t.TempDir(), "storage")
	avatarStore, err := filestore.New(storageDir)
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
	assets, err := ui.ManifestAssets()
	if err != nil {
		t.Fatal(err)
	}
	// 注入真实授权引擎以验证访问面驱动的侧边栏（含无平台角色用户）。
	engine, err := authzengine.NewEngine(st)
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	h, err := server.NewHandler(config.Config{Role: config.RoleAll}, logger,
		server.WithDB(st), server.WithIdentity(identitySvc), server.WithSettingsService(settingsSvc),
		server.WithAuthorizer(engine), server.WithAssets(assets),
		server.WithGateServices(httpx.GateServices{RateLimiter: authLimiter{}}),
	)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return &authFixture{URL: srv.URL, Store: st, Settings: settingsSvc, Identity: identitySvc}
}

func (f *authFixture) enableSecurity(t testing.TB, registration, otp bool) {
	t.Helper()
	view, appErr := f.Settings.Get(context.Background())
	if appErr != nil {
		t.Fatal(appErr)
	}
	_, appErr = f.Settings.Update(context.Background(), settings.UpdateInput{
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

// clearTOTPReplay 模拟进入下一个 30 秒验证码时间步，避免同一测试内复用步边界触发重放拒绝。
func (f *authFixture) clearTOTPReplay(t testing.TB) {
	t.Helper()
	if _, err := f.Store.Exec(context.Background(), "UPDATE user_totp SET last_used_at = NULL"); err != nil {
		t.Fatal(err)
	}
}

// setEnglishLocale 通过 CDP 注入受支持的 locale Cookie，使断言与界面语言一致。
func setEnglishLocale(b *Browser) {
	b.Do(chromedp.Func(func(ctx context.Context, target *chromedp.Target) error {
		secure, httpOnly := true, true
		_, err := cdp.Call(ctx, target, network.SetCookie, network.SetCookieParams{
			Name: i18n.CookieName, Value: "en", URL: "http://127.0.0.1",
			Path: "/", Secure: &secure, HTTPOnly: &httpOnly,
			SameSite: network.CookieSameSiteLax,
		})
		return err
	}))
}

func writeTestAvatar(t testing.TB) string {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 16, 16))
	for y := 0; y < 16; y++ {
		for x := 0; x < 16; x++ {
			img.Set(x, y, color.RGBA{R: 40, G: 90, B: 160, A: 255})
		}
	}
	path := filepath.Join(t.TempDir(), "avatar.png")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	if err := png.Encode(file, img); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestAuthPagesE2E 用真实 Chrome 覆盖 #55 关键浏览器流程：
// 首用户注册→登录失败/422/429→登录→资料/头像/改密→TOTP 启用/登出/MFA 登录→
// CSRF 403、严格 CSP 零违规与零控制台错误。
func TestAuthPagesE2E(t *testing.T) {
	requireE2E(t)
	f := newAuthFixture(t)
	b := NewBrowser(t, WithBrowserExecAllocatorOptions(chromedp.Flag("lang", "en-US")))
	avatarPath := writeTestAvatar(t)

	// 1. 首次管理员引导注册，含首页/登录注册入口、422 校验片段与焦点/ARIA 关联。
	setEnglishLocale(b)
	b.Navigate(f.URL + "/")
	b.WaitVisible("a[href='/register']")
	if !strings.Contains(b.Text("main"), "first account becomes the Platform Administrator") {
		t.Fatalf("fresh home missing first-admin notice: %q", b.Text("main"))
	}
	b.Navigate(f.URL + "/login")
	b.WaitVisible("a[href='/register']")
	b.Navigate(f.URL + "/register")
	b.WaitVisible("#register-form")
	b.WaitPredicate(`document.documentElement.dataset.uiReady === 'true'`)
	if !strings.Contains(b.Text("#register-mode-notice"), "first account becomes the Platform Administrator") {
		t.Fatalf("first admin notice missing: %q", b.Text("#register-mode-notice"))
	}
	// 浏览器原生 email 校验通过后由服务端返回 422（显示名过短、口令过短）。
	b.SetValue("#register-form-email", "admin@example.com")
	b.SetValue("#register-form-display_name", "A")
	b.SetValue("#register-form-password", "short")
	b.Click(`#register-form button[type="submit"]`)
	b.WaitPredicate(`document.querySelectorAll('#register-form-errors [data-field]').length > 0`)
	invalidAttr := b.EvalString(`document.querySelector('#register-form-password')?.getAttribute('aria-invalid') || ''`)
	focusedID := b.EvalString(`document.activeElement?.id || ''`)
	t.Logf("register 422 a11y: aria-invalid=%q focus=%q", invalidAttr, focusedID)
	if invalidAttr != "true" || focusedID != "register-form-errors" {
		t.Fatal("register 422 did not set aria-invalid / focus")
	}
	b.SetValue("#register-form-email", "admin@example.com")
	b.SetValue("#register-form-display_name", "Admin")
	b.SetValue("#register-form-password", e2ePassword)
	b.Click(`#register-form button[type="submit"]`)
	b.WaitPredicate(`document.location.pathname === '/login' && document.location.search.includes('notice=registered')`)
	b.WaitPredicate(`!!document.querySelector('#login-form')`)
	if !strings.Contains(b.Text("#login-notice"), "Account created") {
		t.Fatalf("register success notice missing: %q", b.Text("#login-notice"))
	}

	// 2. 统一 401 错误、422 片段、429 限流 Retry-After 提示。
	b.SetValue("#login-form-email", "admin@example.com")
	b.SetValue("#login-form-password", "wrong password")
	b.Click(`#login-form button[type="submit"]`)
	b.WaitPredicate(`document.querySelector('#login-form .cx-alert-danger')?.textContent.includes('Invalid email or password') === true`)
	b.SetValue("#login-form-email", "admin@example.com")
	b.SetValue("#login-form-password", strings.Repeat("x", 1100))
	b.Click(`#login-form button[type="submit"]`)
	b.WaitPredicate(`document.querySelectorAll('#login-form-errors [data-field="password"]').length > 0`)
	b.SetValue("#login-form-email", "ratelimit@example.com")
	b.SetValue("#login-form-password", e2ePassword)
	b.Click(`#login-form button[type="submit"]`)
	b.WaitPredicate(`document.querySelector('#error-fragment')?.textContent.includes('Try again in 5 seconds') === true`)

	// 3. 成功登录（HX-Redirect）与个人中心导航/安全头。
	b.Navigate(f.URL + "/login?return_to=%2Fprofile")
	b.WaitVisible("#login-form")
	b.SetValue("#login-form-email", "admin@example.com")
	b.SetValue("#login-form-password", e2ePassword)
	b.Click(`#login-form button[type="submit"]`)
	b.WaitPredicate(`document.location.pathname === '/profile'`)
	b.WaitVisible("#profile-form")
	if !b.EvalBool(`!!document.querySelector('a[href="/profile"]') && !!document.querySelector('a[href="/totp"]')`) ||
		!b.EvalBool(`document.body.hasAttribute('hx-headers:inherited')`) ||
		b.EvalBool(`Array.from(document.querySelectorAll('[style]')).length > 0`) ||
		b.EvalString(`document.querySelector('script[nonce]')?.nonce || ''`) == "" {
		t.Fatal("profile page missing nav/csrf/nonce or contains inline style")
	}

	// 4. 资料编辑（htmx 200 + 2xx HX-Trigger Toast）。
	b.SetValue("#profile-form-display_name", "Alice Admin")
	b.Click(`#profile-form button[type="submit"]`)
	b.WaitPredicate(`document.querySelector('#toast-region')?.textContent.includes('Profile saved') === true`)
	if b.EvalString(`document.querySelector('#profile-form-display_name')?.value || ''`) != "Alice Admin" {
		t.Fatal("profile form did not retain updated display name")
	}

	// 5. 头像上传与删除。
	b.Do(chromedp.SetUploadFiles(chromedp.CSS("#avatar-form-avatar"), []string{avatarPath}))
	b.Click(`#avatar-form button[type="submit"]`)
	b.WaitVisible("img.cx-avatar")
	if !b.EvalBool(`(document.querySelector('img.cx-avatar')?.getAttribute('src') || '').startsWith('/files/avatars/')`) {
		t.Fatalf("avatar src wrong: %q", b.EvalString(`document.querySelector('img.cx-avatar')?.getAttribute('src') || ''`))
	}
	b.Click(`#avatar-delete-form button[type="submit"]`)
	b.WaitPredicate(`!document.querySelector('img.cx-avatar')`)

	// 6. 启用 TOTP：开启安全开关 → 二维码 SVG/仅一次 secret → 启用成功。
	f.enableSecurity(t, true, true)
	b.Navigate(f.URL + "/totp")
	b.WaitVisible("#totp-setup-form button[type='submit']")
	b.Click(`#totp-setup-form button[type="submit"]`)
	b.WaitVisible("#totp-setup")
	if !b.EvalBool(`!!document.querySelector('svg.cx-totp-qr rect')`) {
		t.Fatal("TOTP QR SVG missing")
	}
	secret := b.EvalString(`(() => {
		const dts = Array.from(document.querySelectorAll('#totp-setup dt'));
		const dt = dts.find((el) => el.textContent.trim() === 'Secret key' || el.textContent.trim() === '密钥');
		return dt?.nextElementSibling?.textContent?.trim() || '';
	})()`)
	if secret == "" {
		t.Fatal("TOTP secret missing from setup response")
	}
	// 错误验证码：htmx 片段必须显示 Alert 与 aria-invalid（评审阻塞项 1）。
	b.SetValue("#totp-enable-form-totp_code", "000000")
	b.Click(`#totp-enable-form button[type="submit"]`)
	b.WaitPredicate(`!!document.querySelector('#totp-enable-form-errors[role="alert"]') &&
		document.querySelector('#totp-enable-form-errors')?.textContent.includes('Invalid or replayed verification code') === true &&
		document.querySelector('#totp-enable-form-totp_code')?.getAttribute('aria-invalid') === 'true'`)

	f.clearTOTPReplay(t)
	code, err := identity.GenerateTOTPCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	b.SetValue("#totp-enable-form-totp_code", code)
	b.Click(`#totp-enable-form button[type="submit"]`)
	b.WaitPredicate(`document.location.pathname === '/totp' && document.location.search.includes('notice=totp_enabled')`)
	b.WaitVisible("#totp-disable-form")

	// 认证状态变化后必须重新读取 CSRF token（由新会话派生）。
	csrfNow := b.EvalString(`(() => {
		const m = (document.body.getAttribute('hx-headers:inherited') || '').match(/"X-CSRF-Token":"([^"]+)"/);
		return m ? m[1] : '';
	})()`)
	if csrfNow == "" {
		t.Fatal("rotated CSRF token missing after enabling TOTP")
	}

	// 7. 登出 → MFA 两段式登录。
	b.Navigate(f.URL + "/profile")
	b.WaitVisible("#profile-content")
	b.Click(`#profile-content form[action="/logout"] button[type="submit"]`)
	b.WaitPredicate(`document.location.pathname === '/login'`)
	// 登出 Clear-Site-Data 会清除 locale cookie，重新固定英文以便断言。
	setEnglishLocale(b)
	b.Navigate(f.URL + "/login?return_to=%2Fprofile")
	b.WaitVisible("#login-form")
	b.SetValue("#login-form-email", "admin@example.com")
	b.SetValue("#login-form-password", e2ePassword)
	b.Click(`#login-form button[type="submit"]`)
	b.WaitPredicate(`document.location.pathname === '/login' && document.location.search.includes('mfa=1') && document.location.search.includes('return_to=/profile')`)
	b.WaitPredicate(`!!document.querySelector('form[action="/login/verify-mfa"]')`)
	challenge := b.EvalString(`document.querySelector('#login-form input[name="challenge_token"]')?.value || ''`)
	if challenge == "" {
		t.Fatal("MFA challenge hidden field missing")
	}
	f.clearTOTPReplay(t)
	code, err = identity.GenerateTOTPCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	b.SetValue("#login-form-totp_code", code)
	b.Click(`#login-form button[type="submit"]`)
	b.WaitPredicate(`document.location.pathname === '/profile'`)
	b.WaitVisible("#profile-form")

	// 8. CSRF 拒绝：无 token 的 POST 必须 403，且页面不发生非预期跳转。
	b.EvalBool(`(() => {
		window.__csrfStatus = 0;
		fetch('/profile', {method:'POST', credentials:'same-origin',
			headers:{'Content-Type':'application/x-www-form-urlencoded'},
			body:new URLSearchParams({display_name:'x',email:'x@example.com'})})
			.then((r) => { window.__csrfStatus = r.status; });
		return true;
	})()`)
	b.WaitPredicate(`window.__csrfStatus === 403`)

	// 9. 自助改密（TOTP 校验）后全部会话吊销并提示重新登录。
	f.clearTOTPReplay(t)
	code, err = identity.GenerateTOTPCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	newPassword := "another correct horse battery"
	b.SetValue("#password-form-current_password", e2ePassword)
	b.SetValue("#password-form-new_password", newPassword)
	b.SetValue("#password-form-totp_code", code)
	b.Click(`#password-form button[type="submit"]`)
	b.WaitPredicate(`document.location.pathname === '/login' && document.location.search.includes('notice=password_changed')`)
	setEnglishLocale(b)
	b.Navigate(f.URL + "/login?notice=password_changed&return_to=%2Fprofile")
	b.WaitVisible("#login-form")
	if !strings.Contains(b.Text("#login-notice"), "All sessions have been revoked") {
		t.Fatalf("password changed notice missing: %q", b.Text("#login-notice"))
	}

	// 10. 新口令重登（MFA）→ 关闭 TOTP → 回到个人中心。
	b.SetValue("#login-form-email", "admin@example.com")
	b.SetValue("#login-form-password", newPassword)
	b.Click(`#login-form button[type="submit"]`)
	b.WaitPredicate(`document.location.pathname === '/login' && document.location.search.includes('mfa=1')`)
	b.WaitPredicate(`!!document.querySelector('form[action="/login/verify-mfa"]')`)
	f.clearTOTPReplay(t)
	code, err = identity.GenerateTOTPCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	b.SetValue("#login-form-totp_code", code)
	b.Click(`#login-form button[type="submit"]`)
	b.WaitPredicate(`document.location.pathname === '/profile'`)
	b.Navigate(f.URL + "/totp")
	b.WaitVisible("#totp-disable-form")
	f.clearTOTPReplay(t)
	code, err = identity.GenerateTOTPCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	b.SetValue("#totp-disable-form-current_password", newPassword)
	b.SetValue("#totp-disable-form-totp_code", code)
	b.Click(`#totp-disable-form button[type="submit"]`)
	b.WaitPredicate(`document.location.pathname === '/totp' && document.location.search.includes('notice=totp_disabled')`)

	// 11. 无平台角色用户侧边栏仍含 /profile 与 /totp（真实 Authorizer 访问面验证）。
	var adminID string
	if err := f.Store.QueryRow(context.Background(), "SELECT id FROM users WHERE email = ?", "admin@example.com").Scan(&adminID); err != nil {
		t.Fatal(err)
	}
	if _, appErr := f.Identity.CreateUser(context.Background(), adminID, identity.CreateUserInput{
		Email: "plain@example.com", Password: e2ePassword, DisplayName: "Plain",
	}); appErr != nil {
		t.Fatal(appErr)
	}
	setEnglishLocale(b)
	b.Navigate(f.URL + "/profile")
	b.WaitVisible(`#profile-content form[action="/logout"] button[type="submit"]`)
	b.Click(`#profile-content form[action="/logout"] button[type="submit"]`)
	b.WaitPredicate(`document.location.pathname === '/login'`)
	setEnglishLocale(b)
	b.Navigate(f.URL + "/login?return_to=%2Fprofile")
	b.WaitVisible("#login-form")
	b.SetValue("#login-form-email", "plain@example.com")
	b.SetValue("#login-form-password", e2ePassword)
	b.Click(`#login-form button[type="submit"]`)
	b.WaitPredicate(`document.location.pathname === '/profile'`)
	b.WaitVisible("aside a[href='/profile']")
	if !b.EvalBool(`!!document.querySelector("aside a[href='/profile']") && !!document.querySelector("aside a[href='/totp']") &&
		!document.querySelector("aside a[href='/admin/settings']") && !document.querySelector("aside a[href='/audit-logs']")`) {
		t.Fatalf("plain user sidebar wrong: %q", b.Text("aside"))
	}

	// 12. 无 JS 整页 422 服务端 ARIA（纯 HTTP 探针，不经浏览器 JS 补写）。
	noJSFullPage422Probe(t, f)

	b.Screenshot("auth-pages")
	b.AssertNoProblems()
}

func noJSFullPage422Probe(t *testing.T, f *authFixture) {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Jar: jar}
	get := func(path string) string {
		resp, err := client.Get(f.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		raw, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	page := get("/register")
	idx := strings.Index(page, `name="_csrf" value="`)
	if idx < 0 {
		t.Fatal("no CSRF hidden field in /register")
	}
	rest := page[idx+len(`name="_csrf" value="`):]
	csrf := rest[:strings.IndexByte(rest, '"')]
	form := url.Values{
		"_csrf": {csrf}, "email": {"admin@example.com"}, "display_name": {"A"}, "password": {"short"},
	}
	resp, err := client.PostForm(f.URL+"/register", form)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	body := string(raw)
	if resp.StatusCode != http.StatusUnprocessableEntity ||
		!strings.Contains(body, `id="register-form-password"`) ||
		!strings.Contains(body, `aria-invalid="true"`) ||
		!strings.Contains(body, `aria-describedby="register-form-password-help register-form-password-error"`) {
		t.Fatalf("no-JS full-page 422 missing server-side ARIA: status=%d body=%s", resp.StatusCode, body)
	}
}

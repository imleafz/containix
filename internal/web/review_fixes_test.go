package web_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"hash/crc32"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/imleafz/containix/internal/authzengine"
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

type allowAllCSRF struct{}

func (allowAllCSRF) Validate(context.Context, *http.Request, httpx.Principal) bool { return true }

func TestAuthReviewFixesTOTPFeedbackInHTMX(t *testing.T) {
	h, _, settingsSvc, st := newAuthTestServer(t, nil)
	updateSecurity(t, settingsSvc, true, true)
	c := newTestClient(t, h)
	c.do(http.MethodGet, "/register", nil, "", nil)
	c.form("/register", url.Values{"email": {"admin@example.com"}, "password": {testPassword}, "display_name": {"Admin"}}, false)
	c.form("/login", url.Values{"email": {"admin@example.com"}, "password": {testPassword}}, false)

	rec := c.form("/totp/setup", url.Values{}, true)
	if rec.Code != 200 {
		t.Fatalf("setup = %d body=%s", rec.Code, rec.Body.String())
	}
	secret := extractSecret(t, rec.Body.String(), "密钥")

	// htmx 错误验证码：必须返回带 Alert 与 role=alert 的 #totp-enable-form 片段。
	rec = c.form("/totp/enable", url.Values{"totp_code": {"000000"}}, true)
	if rec.Code != 401 || !strings.Contains(rec.Body.String(), `id="totp-enable-form"`) ||
		!strings.Contains(rec.Body.String(), "role=\"alert\"") ||
		!strings.Contains(rec.Body.String(), "验证码错误或已被使用") ||
		!strings.Contains(rec.Body.String(), `aria-invalid="true"`) {
		t.Fatalf("htmx totp enable error feedback = %d body=%s", rec.Code, rec.Body.String())
	}

	code, err := identity.GenerateTOTPCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	rec = c.form("/totp/enable", url.Values{"totp_code": {code}}, false)
	if rec.Code != 303 {
		t.Fatalf("enable = %d location=%q body=%s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}

	// htmx 禁用：错误口令与错误验证码均须渲染 #totp-disable-form + Alert。
	rec = c.form("/totp/disable", url.Values{"current_password": {"wrong"}, "totp_code": {"000000"}}, true)
	if rec.Code != 401 || !strings.Contains(rec.Body.String(), `id="totp-disable-form"`) ||
		!strings.Contains(rec.Body.String(), "当前口令或验证码错误") ||
		!strings.Contains(rec.Body.String(), `role="alert"`) {
		t.Fatalf("htmx totp disable error = %d body=%s", rec.Code, rec.Body.String())
	}

	// 403 FEATURE_DISABLED：片段内保留 FEATURE_DISABLED 说明而非无提示表单。
	updateSecurity(t, settingsSvc, true, false)
	rec = c.form("/totp/disable", url.Values{"current_password": {testPassword}, "totp_code": {"000000"}}, true)
	if rec.Code != 403 || !strings.Contains(rec.Body.String(), `id="totp-disable-form"`) ||
		!strings.Contains(rec.Body.String(), "security.otp_enabled = false") {
		t.Fatalf("htmx totp disable 403 = %d body=%s", rec.Code, rec.Body.String())
	}

	// 409 冲突（未启用 TOTP 时 disable 返回 409）：片段内保留本地化说明。
	updateSecurity(t, settingsSvc, true, true)
	if _, err := st.Exec(context.Background(), "DELETE FROM user_totp"); err != nil {
		t.Fatal(err)
	}
	rec = c.form("/totp/disable", url.Values{"current_password": {testPassword}, "totp_code": {"000000"}}, true)
	if rec.Code != 409 || !strings.Contains(rec.Body.String(), `id="totp-disable-form"`) ||
		!strings.Contains(rec.Body.String(), "尚未开始 TOTP 设置") {
		t.Fatalf("htmx totp disable 409 = %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestAuthReviewFixesMFAPreAuthCookieClearedOnGatewayErrors(t *testing.T) {
	h, _, settingsSvc, _ := newAuthTestServer(t, nil)
	updateSecurity(t, settingsSvc, true, true)
	c := newTestClient(t, h)
	c.do(http.MethodGet, "/register", nil, "", nil)
	c.form("/register", url.Values{"email": {"admin@example.com"}, "password": {testPassword}, "display_name": {"Admin"}}, false)

	// 建立 TOTP 以便登录返回 MFA 分支。
	c.form("/login", url.Values{"email": {"admin@example.com"}, "password": {testPassword}}, false)
	rec := c.form("/totp/setup", url.Values{}, true)
	secret := extractSecret(t, rec.Body.String(), "密钥")
	code, err := identity.GenerateTOTPCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	c.form("/totp/enable", url.Values{"totp_code": {code}}, false)
	c.form("/logout", url.Values{}, false)
	c.do(http.MethodGet, "/login", nil, "", nil)
	rec = c.form("/login", url.Values{"email": {"admin@example.com"}, "password": {testPassword}}, false)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login?mfa=1" ||
		c.cookies[identity.PreAuthCookieName] == "" {
		t.Fatalf("MFA redirect = %d headers=%v", rec.Code, rec.Header())
	}

	// 页面 MFA 路由 CSRF 403 必须清除预认证 Cookie。
	missing := url.Values{"challenge_token": {c.cookies[identity.PreAuthCookieName]}, "totp_code": {"000000"}}
	req := httptest.NewRequest(http.MethodPost, "http://containix.test/login/verify-mfa", strings.NewReader(missing.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: identity.PreAuthCookieName, Value: c.cookies[identity.PreAuthCookieName]})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("MFA CSRF 403 = %d body=%s", rec.Code, rec.Body.String())
	}
	foundDelete := false
	for _, set := range rec.Result().Cookies() {
		if set.Name == identity.PreAuthCookieName && set.MaxAge < 0 {
			foundDelete = true
		}
	}
	if !foundDelete {
		t.Fatalf("MFA CSRF 403 did not clear preauth cookie: %v", rec.Header().Values("Set-Cookie"))
	}

	// 页面 MFA 路由 429 限流同样必须清除预认证 Cookie。
	rateLimited := rejectingLimiter{retryAfter: 4}
	h2, _, settingsSvc2, _ := newAuthTestServer(t, rateLimited)
	updateSecurity(t, settingsSvc2, true, false)
	c2 := newTestClient(t, h2)
	rec = c2.form("/login/verify-mfa", url.Values{"challenge_token": {"cnxc_" + strings.Repeat("a", 43)}, "totp_code": {"000000"}}, true)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("MFA 429 = %d body=%s", rec.Code, rec.Body.String())
	}
	foundDelete = false
	for _, set := range rec.Result().Cookies() {
		if set.Name == identity.PreAuthCookieName && set.MaxAge < 0 {
			foundDelete = true
		}
	}
	if !foundDelete {
		t.Fatalf("MFA 429 did not clear preauth cookie: %v", rec.Header().Values("Set-Cookie"))
	}
}

func TestAuthReviewFixesInvalidSessionCSRFRotation(t *testing.T) {
	h, _, _, _ := newAuthTestServer(t, nil)
	invalidSession := "cnxs_" + strings.Repeat("a", 43)
	for _, path := range []string{"/login", "/register"} {
		c := newTestClient(t, h)
		c.cookies[identity.SessionCookieName] = invalidSession
		c.cookies[identity.CSRFCookieName] = "stale_csrf_token"
		rec := c.do(http.MethodGet, path, nil, "", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s with invalid session = %d body=%s", path, rec.Code, rec.Body.String())
		}
		csrfCookie := ""
		for _, set := range rec.Result().Cookies() {
			if set.Name == identity.CSRFCookieName && set.Value != "" && set.MaxAge >= 0 {
				csrfCookie = set.Value
			}
		}
		field := extractHidden(t, rec.Body.String(), "_csrf")
		if csrfCookie == "" || field != csrfCookie {
			t.Fatalf("GET %s rotated CSRF mismatch: cookie=%q field=%q", path, csrfCookie, field)
		}
		c.cookies[identity.CSRFCookieName] = csrfCookie
		delete(c.cookies, identity.SessionCookieName)
		if path == "/login" {
			rec = c.form("/login", url.Values{"email": {"wrong@example.com"}, "password": {"wrong"}}, true)
			if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "邮箱或口令错误") {
				t.Fatalf("login 401 after rotated csrf = %d body=%s", rec.Code, rec.Body.String())
			}
			rec = c.form("/login", url.Values{"email": {"new@example.com"}, "password": {testPassword}}, true)
			if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "邮箱或口令错误") {
				t.Fatalf("login retry after 401 = %d body=%s", rec.Code, rec.Body.String())
			}
		} else {
			rec = c.form("/register", url.Values{"email": {"admin@example.com"}, "password": {testPassword}, "display_name": {"Admin"}}, false)
			if rec.Code != http.StatusSeeOther {
				t.Fatalf("register after rotated csrf = %d body=%s", rec.Code, rec.Body.String())
			}
		}
	}
}

// paddedPNG 在合法 PNG 中插入可忽略的 tEXt 块，使原始上传接近 1 MiB；
// service 重编码会剥离该块，从而验证“原始体积接近上限但重编码后通过”。
func paddedPNG(t *testing.T, target int) []byte {
	t.Helper()
	base := validPNGBytes(t)
	const keyword = "Comment\x00"
	payloadLen := target - len(base) - 12 - len(keyword)
	if payloadLen < 0 {
		t.Fatal("target too small")
	}
	data := append([]byte(keyword), bytes.Repeat([]byte("A"), payloadLen)...)
	var chunk bytes.Buffer
	_ = binary.Write(&chunk, binary.BigEndian, uint32(len(data)))
	chunk.WriteString("tEXt")
	chunk.Write(data)
	_ = binary.Write(&chunk, binary.BigEndian, crc32.ChecksumIEEE(chunk.Bytes()[4:]))
	out := make([]byte, 0, len(base)+chunk.Len())
	out = append(out, base[:len(base)-12]...)
	out = append(out, chunk.Bytes()...)
	out = append(out, base[len(base)-12:]...)
	return out
}

func TestAuthReviewFixesAvatarLimitsAndResponseSurface(t *testing.T) {
	h, _, settingsSvc, _ := newAuthTestServer(t, nil)
	updateSecurity(t, settingsSvc, false, false)
	c := newTestClient(t, h)
	c.do(http.MethodGet, "/register", nil, "", nil)
	c.form("/register", url.Values{"email": {"admin@example.com"}, "password": {testPassword}, "display_name": {"Admin"}}, false)
	c.form("/login", url.Values{"email": {"admin@example.com"}, "password": {testPassword}}, false)

	// 近 1 MiB 合法 PNG（multipart 额外 ~400 字节，超过全局 1 MiB 但端点上限允许）。
	nearLimit := paddedPNG(t, int(identity.MaxAvatarUploadBytes-600))
	if int64(len(nearLimit)) > identity.MaxAvatarUploadBytes {
		t.Fatalf("padded PNG exceeds raw limit: %d", len(nearLimit))
	}
	body, ct := multipartAvatar(t, c.csrf(), "avatar", "near.png", nearLimit)
	rec := c.do(http.MethodPost, "/profile/avatar", body, ct, map[string]string{"HX-Request": "true", "HX-Request-Type": "partial"})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `id="avatar-card"`) ||
		!strings.Contains(rec.Body.String(), `name="_csrf" value="`+c.csrf()+`"`) {
		t.Fatalf("near-1MiB avatar upload = %d body=%s", rec.Code, rec.Body.String())
	}

	// 超限原始文件：htmx 返回本地化头像卡片片段（413 + profile.avatar_too_large）。
	overLimit := paddedPNG(t, int(identity.MaxAvatarUploadBytes+200))
	body, ct = multipartAvatar(t, c.csrf(), "avatar", "over.png", overLimit)
	rec = c.do(http.MethodPost, "/profile/avatar", body, ct, map[string]string{"HX-Request": "true", "HX-Request-Type": "partial"})
	if rec.Code != http.StatusRequestEntityTooLarge || !strings.Contains(rec.Body.String(), `id="avatar-card"`) ||
		!strings.Contains(rec.Body.String(), "头像文件超过 1 MiB 限制") || !strings.Contains(rec.Body.String(), `name="_csrf"`) {
		t.Fatalf("htmx avatar 413 = %d body=%s", rec.Code, rec.Body.String())
	}
	body, ct = multipartAvatar(t, c.csrf(), "avatar", "over.png", overLimit)
	rec = c.do(http.MethodPost, "/profile/avatar", body, ct, nil)
	if rec.Code != http.StatusRequestEntityTooLarge || !strings.Contains(rec.Body.String(), "头像文件超过 1 MiB 限制") {
		t.Fatalf("non-htmx avatar 413 = %d body=%s", rec.Code, rec.Body.String())
	}

	// 无效头像：422 片段含 data-field="avatar"（与 API 字段集合一致）与 hx-status:422 声明。
	badBody, badCT := multipartAvatar(t, c.csrf(), "avatar", "a.txt", []byte("not an image"))
	rec = c.do(http.MethodPost, "/profile/avatar", badBody, badCT, map[string]string{"HX-Request": "true", "HX-Request-Type": "partial"})
	if rec.Code != http.StatusUnprocessableEntity ||
		!strings.Contains(rec.Body.String(), `id="avatar-card"`) ||
		!strings.Contains(rec.Body.String(), `data-field="avatar"`) ||
		!strings.Contains(rec.Body.String(), `name="_csrf"`) {
		t.Fatalf("htmx avatar 422 = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = c.do(http.MethodGet, "/profile", nil, "", nil)
	if !strings.Contains(rec.Body.String(), `hx-status:422="swap:outerHTML target:#avatar-card"`) {
		t.Fatal("avatar form missing hx-status:422 declaration")
	}
	etag := extractHidden(t, rec.Body.String(), "_etag")
	rec = c.form("/profile/avatar/delete", url.Values{"_etag": {etag}}, true)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `name="_csrf" value="`+c.csrf()+`"`) {
		t.Fatalf("avatar delete fragment missing CSRF: %d body=%s", rec.Code, rec.Body.String())
	}

	// 其它路由仍保持全局 1 MiB 上限。
	big := strings.NewReader(url.Values{"display_name": {strings.Repeat("x", 1<<20+100)}, "email": {"a@example.com"}, "_csrf": {c.csrf()}}.Encode())
	rec = c.do(http.MethodPost, "/profile", big, "application/x-www-form-urlencoded", nil)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("global body limit on /profile = %d, want 413", rec.Code)
	}
}

func TestAuthReviewFixesAvatarOversizeNativeForm(t *testing.T) {
	h, _, settingsSvc, _ := newAuthTestServer(t, nil)
	updateSecurity(t, settingsSvc, false, false)
	c := newTestClient(t, h)
	c.do(http.MethodGet, "/register", nil, "", nil)
	c.form("/register", url.Values{"email": {"admin@example.com"}, "password": {testPassword}, "display_name": {"Admin"}}, false)
	c.form("/login", url.Values{"email": {"admin@example.com"}, "password": {testPassword}}, false)

	doMultipart := func(data []byte, headers map[string]string, noContentLength bool) *httptest.ResponseRecorder {
		t.Helper()
		body, ct := multipartAvatar(t, c.csrf(), "avatar", "big.png", data)
		raw := body.Bytes()
		req := httptest.NewRequest(http.MethodPost, "http://containix.test/profile/avatar", bytes.NewReader(raw))
		if noContentLength {
			req.ContentLength = -1
			req.Body = io.NopCloser(bytes.NewReader(raw))
		}
		req.Header.Set("Content-Type", ct)
		req.AddCookie(&http.Cookie{Name: identity.CSRFCookieName, Value: c.csrf()})
		req.AddCookie(&http.Cookie{Name: identity.SessionCookieName, Value: c.cookies[identity.SessionCookieName]})
		for name, value := range headers {
			req.Header.Set(name, value)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	assertLocalized413 := func(rec *httptest.ResponseRecorder, label string) {
		t.Helper()
		body := rec.Body.String()
		if rec.Code != http.StatusRequestEntityTooLarge ||
			!strings.Contains(body, "The avatar file exceeds the 1 MiB limit") ||
			!strings.Contains(body, `name="_csrf"`) ||
			!strings.Contains(body, `data-field="avatar"`) ||
			!strings.Contains(body, `aria-invalid="true"`) ||
			!strings.Contains(body, `aria-describedby="avatar-form-avatar-help avatar-form-avatar-error"`) {
			t.Fatalf("%s: 413 localized avatar response wrong: status=%d body=%s", label, rec.Code, body)
		}
		if strings.Contains(body, "拒绝访问") || strings.Contains(body, "CSRF_FAILED") {
			t.Fatalf("%s: oversized multipart was misclassified as CSRF: %s", label, body)
		}
	}

	// 1.1 MiB 原始 PNG + multipart 包装，超过 AvatarFormMaxBodyBytes（1 MiB + 64 KiB）。
	big := paddedPNG(t, int(identity.MaxAvatarUploadBytes)+100<<10)
	if int64(len(big)) <= identity.MaxAvatarUploadBytes {
		t.Fatal("test payload must exceed raw avatar limit")
	}
	// 非 htmx 原生表单（仅隐藏 _csrf，无 X-CSRF-Token 头）。
	rec := doMultipart(big, nil, false)
	assertLocalized413(rec, "native multipart 1.1MiB")

	// htmx 片段仅隐藏字段 token（无 X-CSRF-Token 头）。
	rec = doMultipart(big, map[string]string{"HX-Request": "true", "HX-Request-Type": "partial"}, false)
	assertLocalized413(rec, "htmx field token only")

	// htmx 带 X-CSRF-Token 头、更大超限体。
	huge := paddedPNG(t, int(identity.MaxAvatarUploadBytes)+200<<10)
	rec = doMultipart(huge, map[string]string{
		"HX-Request": "true", "HX-Request-Type": "partial", identity.CSRFHeaderName: c.csrf(),
	}, false)
	assertLocalized413(rec, "htmx header token 1.2MiB")

	// 显式 Content-Length 超限与流式无 Content-Length 超限。
	rec = doMultipart(big, nil, false)
	assertLocalized413(rec, "Content-Length oversize")
	rec = doMultipart(big, nil, true)
	assertLocalized413(rec, "streaming without Content-Length")

	// 1 MiB 合法边界：原始文件 ≤1 MiB、multipart 在专属余量内，成功返回头像卡片。
	ok := paddedPNG(t, int(identity.MaxAvatarUploadBytes-600))
	rec = doMultipart(ok, map[string]string{"HX-Request": "true", "HX-Request-Type": "partial"}, false)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `name="_csrf"`) ||
		!strings.Contains(rec.Body.String(), `src="/files/avatars/`) {
		t.Fatalf("valid near-1MiB avatar boundary failed: %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestAuthReviewFixesFirstAdminAndDisabledRegister(t *testing.T) {
	h, _, settingsSvc, _ := newAuthTestServer(t, nil)
	c := newTestClient(t, h)
	rec := c.do(http.MethodGet, "/", nil, "", nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `href="/register"`) ||
		!strings.Contains(rec.Body.String(), "首个账号将成为平台管理员") {
		t.Fatalf("fresh home missing first-admin entry: %d body=%s", rec.Code, rec.Body.String())
	}
	rec = c.do(http.MethodGet, "/login", nil, "", nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `href="/register"`) {
		t.Fatalf("fresh login missing register link: %d body=%s", rec.Code, rec.Body.String())
	}
	c.form("/register", url.Values{"email": {"admin@example.com"}, "password": {testPassword}, "display_name": {"Admin"}}, false)

	// 已有用户且关闭注册：GET /register 不渲染可提交表单；POST 亦只返回关闭说明。
	rec = c.do(http.MethodGet, "/register", nil, "", nil)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `data-registration-disabled="true"`) ||
		strings.Contains(rec.Body.String(), `id="register-form" method="post"`) {
		t.Fatalf("disabled register GET = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = c.form("/register", url.Values{"email": {"other@example.com"}, "password": {testPassword}, "display_name": {"Other"}}, false)
	if rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), `id="register-form" method="post"`) {
		t.Fatalf("disabled register POST = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = c.do(http.MethodGet, "/login", nil, "", nil)
	if rec.Code != 200 || strings.Contains(rec.Body.String(), `href="/register"`) {
		t.Fatalf("login with users & disabled registration should not show register link: %d", rec.Code)
	}

	// 已登录访问 /login、/register 明确重定向个人中心。
	c.form("/login", url.Values{"email": {"admin@example.com"}, "password": {testPassword}}, false)
	for _, path := range []string{"/login", "/register"} {
		rec = c.do(http.MethodGet, path, nil, "", nil)
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/profile" {
			t.Fatalf("authenticated GET %s = %d location=%q", path, rec.Code, rec.Header().Get("Location"))
		}
	}

	// 开启注册后 /login 重新显示注册入口。
	updateSecurity(t, settingsSvc, true, false)
	rec = c.do(http.MethodGet, "/login", nil, "", nil)
	if rec.Code == 200 && !strings.Contains(rec.Body.String(), `href="/register"`) {
		t.Fatal("enabled registration must show register link on login")
	}
}

func TestAuthReviewFixesFullPage422ServerSideARIA(t *testing.T) {
	h, _, _, _ := newAuthTestServer(t, nil)
	c := newTestClient(t, h)
	c.do(http.MethodGet, "/register", nil, "", nil)
	rec := c.form("/register", url.Values{"email": {"bad"}, "password": {"short"}, "display_name": {"A"}}, false)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("full page register 422 = %d", rec.Code)
	}
	for _, field := range []string{"email", "display_name", "password"} {
		prefix := `id="register-form-` + field + `"`
		idx := strings.Index(rec.Body.String(), prefix)
		if idx < 0 {
			t.Fatalf("missing field %q", field)
		}
		segment := rec.Body.String()[idx : idx+700]
		if !strings.Contains(segment, `aria-invalid="true"`) || !strings.Contains(segment, `aria-describedby=`) {
			t.Fatalf("field %q missing server-side aria-invalid/describedby: %s", field, segment)
		}
	}
	c.form("/register", url.Values{"email": {"admin@example.com"}, "password": {testPassword}, "display_name": {"Admin"}}, false)
	c.do(http.MethodGet, "/login", nil, "", nil)
	rec = c.form("/login", url.Values{"email": {"admin@example.com"}, "password": {strings.Repeat("x", 1100)}}, false)
	if rec.Code != http.StatusUnprocessableEntity ||
		!strings.Contains(rec.Body.String(), `id="login-form-password"`) ||
		!strings.Contains(rec.Body.String(), `aria-invalid="true"`) {
		t.Fatalf("full page login 422 missing aria: %d body=%s", rec.Code, rec.Body.String())
	}
}

func mustSettings(t *testing.T, st *store.Store) *settings.Service {
	t.Helper()
	svc, err := settings.NewService(st)
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

func newAuthzEnabledTestServer(t *testing.T) (http.Handler, *identity.Service, *store.Store) {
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
	engine, err := authzengine.NewEngine(st)
	if err != nil {
		t.Fatal(err)
	}
	assets := ui.Assets{
		JS: "/static/generated/app-0123456789abcdef.js", CSS: "/static/generated/app-abcdef012345.css",
		Islands: map[string]string{
			"chart": "/static/generated/chart-0123456789ab.js", "upload": "/static/generated/upload-0123456789cd.js",
			"yaml-editor": "/static/generated/yaml-editor-abcdef012345.js",
		},
	}
	h, err := server.NewHandler(config.Config{Role: config.RoleAll},
		slog.New(slog.NewTextHandler(io.Discard, nil)),
		server.WithDB(st), server.WithIdentity(identitySvc), server.WithSettingsService(settingsSvc),
		server.WithAuthorizer(engine), server.WithAssets(assets))
	if err != nil {
		t.Fatal(err)
	}
	return h, identitySvc, st
}

func TestAuthReviewFixesNoPlatformRoleSelfNavAndAuthz(t *testing.T) {
	h2, svc, st := newAuthzEnabledTestServer(t)
	cAdmin := newTestClient(t, h2)
	cAdmin.do(http.MethodGet, "/register", nil, "", nil)
	cAdmin.form("/register", url.Values{"email": {"admin@example.com"}, "password": {testPassword}, "display_name": {"Admin"}}, false)
	cAdmin.form("/login", url.Values{"email": {"admin@example.com"}, "password": {testPassword}}, false)
	rec := cAdmin.do(http.MethodGet, "/profile", nil, "", nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `href="/profile"`) ||
		!strings.Contains(rec.Body.String(), `href="/totp"`) ||
		!strings.Contains(rec.Body.String(), `href="/admin/settings"`) ||
		!strings.Contains(rec.Body.String(), `href="/audit-logs"`) {
		t.Fatalf("admin sidebar incomplete: %d body=%s", rec.Code, rec.Body.String())
	}

	// 创建无平台角色普通用户并登录。
	var adminID string
	if err := st.QueryRow(context.Background(), "SELECT id FROM users WHERE email = ?", "admin@example.com").Scan(&adminID); err != nil {
		t.Fatal(err)
	}
	_, appErr := svc.CreateUser(context.Background(), adminID, identity.CreateUserInput{
		Email: "plain@example.com", Password: testPassword, DisplayName: "Plain",
	})
	if appErr != nil {
		t.Fatal(appErr)
	}
	cPlain := newTestClient(t, h2)
	cPlain.do(http.MethodGet, "/login", nil, "", nil)
	rec = cPlain.form("/login", url.Values{"email": {"plain@example.com"}, "password": {testPassword}}, false)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("plain login = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = cPlain.do(http.MethodGet, "/profile", nil, "", nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `href="/profile"`) ||
		!strings.Contains(rec.Body.String(), `href="/totp"`) ||
		strings.Contains(rec.Body.String(), `href="/admin/settings"`) ||
		strings.Contains(rec.Body.String(), `href="/audit-logs"`) {
		t.Fatalf("no-platform-role sidebar wrong: %d body=%s", rec.Code, rec.Body.String())
	}
	rec = cPlain.do(http.MethodGet, "/profile/totp", nil, "", nil)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/totp" {
		t.Fatalf("GET /profile/totp = %d location=%q", rec.Code, rec.Header().Get("Location"))
	}
	// 开启 TOTP 开关后，无平台角色用户仍可访问 /totp（scope=self）。
	view, appErr := mustSettings(t, st).Get(context.Background())
	if appErr != nil {
		t.Fatal(appErr)
	}
	trueVal := true
	_, appErr = mustSettings(t, st).Update(context.Background(), settings.UpdateInput{
		ExpectedVersion: view.Version,
		Patch:           settings.Patch{Security: &settings.SecurityPatch{OTPEnabled: &trueVal}},
	})
	if appErr != nil {
		t.Fatal(appErr)
	}
	rec = cPlain.do(http.MethodGet, "/totp", nil, "", nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `href="/totp"`) {
		t.Fatalf("no-platform-role GET /totp = %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestAuthReviewFixesLogoutIdempotentAndNilIdentityMFA(t *testing.T) {
	h, _, _, _ := newAuthTestServer(t, nil)
	c := newTestClient(t, h)
	c.do(http.MethodGet, "/login", nil, "", nil)
	rec := c.form("/logout", url.Values{}, false)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" ||
		rec.Header().Get("Clear-Site-Data") == "" {
		t.Fatalf("logout without session = %d headers=%v body=%s", rec.Code, rec.Header(), rec.Body.String())
	}

	// nil Identity 的 MFA handler 必须 503 fail-closed，不 panic。
	reg := httpx.NewRegistry(httpx.RegistryOptions{
		Services: httpx.GateServices{CSRFValidator: allowAllCSRF{}},
	})
	if err := web.RegisterRoutes(reg, web.Deps{}); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "http://containix.test/login/verify-mfa",
		strings.NewReader(url.Values{"challenge_token": {"cnxc_" + strings.Repeat("a", 43)}, "totp_code": {"000000"}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	reg.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("nil identity MFA POST = %d body=%s, want 503", rec.Code, rec.Body.String())
	}
}

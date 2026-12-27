package identity

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"strings"
	"time"

	"github.com/imleafz/containix/internal/httpx"
)

// HashToken 计算高熵令牌的 SHA-256 小写十六进制摘要（64 字符），
// 用于 user_sessions.token_hash 与 auth_challenges.token_hash。
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hexLower(sum[:])
}

const hexDigits = "0123456789abcdef"

func hexLower(b []byte) string {
	out := make([]byte, len(b)*2)
	for i, v := range b {
		out[i*2] = hexDigits[v>>4]
		out[i*2+1] = hexDigits[v&0x0f]
	}
	return string(out)
}

// SessionCSRFToken 由会话明文令牌派生 CSRF token：
// base64url(HMAC-SHA256(key=session_token, msg="containix-csrf-v1"))，无填充（43 字符）。
func SessionCSRFToken(sessionToken string) string {
	mac := hmac.New(sha256.New, []byte(sessionToken))
	_, _ = mac.Write([]byte(CSRFHMACMessage))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// SessionCookie 构造 __Host-containix_session Cookie：
// HttpOnly; Secure; SameSite=Lax; Path=/；无 Domain；非持久化（不设 Max-Age/Expires）。
func SessionCookie(token string) *http.Cookie {
	return &http.Cookie{
		Name:     SessionCookieName,
		Value:    token,
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	}
}

// CSRFSetCookie 构造 __Host-containix_csrf Cookie：Secure; SameSite=Lax; Path=/；
// 无 Domain；非 HttpOnly（供模板与 htmx 读取）；非持久化。
func CSRFSetCookie(token string) *http.Cookie {
	return &http.Cookie{
		Name:     CSRFCookieName,
		Value:    token,
		Path:     "/",
		Secure:   true,
		HttpOnly: false,
		SameSite: http.SameSiteLaxMode,
	}
}

// SetSessionCookies 写入新建会话的 Session Cookie 与由会话令牌派生的 CSRF Cookie，
// 返回写入的 CSRF token（不记录日志）。
func SetSessionCookies(w http.ResponseWriter, sessionToken string) string {
	csrf := SessionCSRFToken(sessionToken)
	http.SetCookie(w, SessionCookie(sessionToken))
	http.SetCookie(w, CSRFSetCookie(csrf))
	return csrf
}

// SetPreAuthCookie 写入 mfa_login 预认证挑战 Cookie：HttpOnly; Secure; SameSite=Lax;
// Path=/；无 Domain；Max-Age=300。
func SetPreAuthCookie(w http.ResponseWriter, challengeToken string) {
	http.SetCookie(w, &http.Cookie{
		Name:     PreAuthCookieName,
		Value:    challengeToken,
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(MFAChallengeTTL / time.Second),
	})
}

// ClearCookie 写出删除指定 Cookie 的 Set-Cookie（保持 __Host- 所需 Secure/Path=/ 无 Domain）。
func ClearCookie(w http.ResponseWriter, name string, httpOnly bool) {
	if w == nil {
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     "/",
		Secure:   true,
		HttpOnly: httpOnly,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
		Expires:  time.Unix(1, 0).UTC(),
	})
}

// ClearSessionCookies 清除会话与 CSRF Cookie（无效会话/过期会话清理使用）。
func ClearSessionCookies(w http.ResponseWriter) {
	ClearCookie(w, SessionCookieName, true)
	ClearCookie(w, CSRFCookieName, false)
}

// ClearAuthCookies 清除会话、CSRF 与预认证挑战 Cookie（登出/全部登出/认证状态变化）。
func ClearAuthCookies(w http.ResponseWriter) {
	ClearSessionCookies(w)
	ClearCookie(w, PreAuthCookieName, true)
}

// ClearSiteDataValue 是登出/会话吊销响应的 Clear-Site-Data 固定值。
const ClearSiteDataValue = `"cache", "cookies", "storage"`

// CSRFValidator 实现 httpx.CSRFValidator，负责 /api/v1/auth/* 的 CSRF token 校验：
//   - 已认证会话：Cookie 与提交值都必须等于由当前会话明文令牌派生的 HMAC token；
//   - 预认证公开表单：随机 32 字节 base64url double-submit，Cookie 与提交值常量时间相等。
//
// Validate 实现 httpx.CSRFValidator，负责 /api/v1/auth/* 与 /api/v1/profile/*
// 路由的 CSRF token 校验：
//   - 已认证会话：Cookie 与提交值都必须等于由当前会话明文令牌派生的 HMAC token；
//   - 预认证公开表单：随机 32 字节 base64url double-submit，Cookie 与提交值常量时间相等。
//
// #50 落地完整会话/页面 CSRF 中间件后由组合根组合或替换；其它路由返回 false（fail-closed）。
type CSRFValidator struct{}

// Validate 实现 httpx.CSRFValidator。
func (CSRFValidator) Validate(ctx context.Context, r *http.Request, principal httpx.Principal) bool {
	if r == nil {
		return false
	}
	meta, ok := httpx.RouteMetaFromContext(ctx)
	if !ok || (!strings.HasPrefix(meta.ID, "api.auth.") && !strings.HasPrefix(meta.ID, "api.profile.")) {
		return false
	}
	cookie, err := r.Cookie(CSRFCookieName)
	if err != nil || cookie == nil {
		return false
	}
	submitted := submittedCSRFToken(r)
	if submitted == "" {
		return false
	}
	if principal.Method == httpx.AuthMethodSession {
		sessionCookie, err := r.Cookie(SessionCookieName)
		if err != nil || !httpx.IsValidSessionToken(sessionCookie.Value) {
			return false
		}
		expected := SessionCSRFToken(sessionCookie.Value)
		return constantTimeTokenEqual(cookie.Value, expected) && constantTimeTokenEqual(submitted, expected)
	}
	if !validCSRFTokenFormat(cookie.Value) || !validCSRFTokenFormat(submitted) {
		return false
	}
	return constantTimeTokenEqual(cookie.Value, submitted)
}

func submittedCSRFToken(r *http.Request) string {
	values := r.Header.Values(CSRFHeaderName)
	if len(values) > 0 {
		if len(values) != 1 {
			return ""
		}
		return values[0]
	}
	return r.PostFormValue(CSRFFieldName)
}

func validCSRFTokenFormat(token string) bool {
	if len(token) != 43 {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(raw) != 32 {
		return false
	}
	return base64.RawURLEncoding.EncodeToString(raw) == token
}

func constantTimeTokenEqual(got, want string) bool {
	if got == "" || want == "" || len(got) != len(want) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

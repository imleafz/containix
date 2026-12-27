package identity

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"time"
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

// OneTimeAPIKeyCookieName 是非 htmx 303 PRG 后一次性明文令牌展示 Cookie：
// __Host- 前缀要求 Secure、Path=/ 且无 Domain；绑定当前用户与会话，读取即清除。
const OneTimeAPIKeyCookieName = "__Host-containix_apikey_once"

// ClearOneTimeAPIKeyCookieIfPresent 在登录/会话轮换等认证状态变化时清除残留的一次性令牌 Cookie。
func ClearOneTimeAPIKeyCookieIfPresent(w http.ResponseWriter, r *http.Request) {
	if r != nil {
		if _, err := r.Cookie(OneTimeAPIKeyCookieName); err != nil {
			return
		}
	}
	ClearCookie(w, OneTimeAPIKeyCookieName, true)
}

// ClearSessionCookies 清除会话、CSRF 与一次性 API Key 令牌 Cookie（无效/过期会话清理使用）。
func ClearSessionCookies(w http.ResponseWriter) {
	ClearCookie(w, SessionCookieName, true)
	ClearCookie(w, CSRFCookieName, false)
	ClearCookie(w, OneTimeAPIKeyCookieName, true)
}

// ClearAuthCookies 清除会话、CSRF 与预认证挑战 Cookie（登出/全部登出/认证状态变化）。
func ClearAuthCookies(w http.ResponseWriter) {
	ClearSessionCookies(w)
	ClearCookie(w, PreAuthCookieName, true)
}

// ClearSiteDataValue 是登出/会话吊销响应的 Clear-Site-Data 固定值。
const ClearSiteDataValue = `"cache", "cookies", "storage"`

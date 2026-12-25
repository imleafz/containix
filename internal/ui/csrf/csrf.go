// Package csrf 为 #45 基础页面（ locale/主题切换与示例表单）提供过渡期公开表单
// double-submit CSRF 校验；#50/#55 落地会话后由会话令牌派生的 HMAC 校验器替换。
// 该校验器仅放行本 issue 注册的公开页面动作，其余路由默认 fail-closed。
package csrf

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"strings"

	"github.com/imleafz/containix/internal/httpx"
)

const (
	CookieName = "__Host-containix_csrf"
	FieldName  = "_csrf"
	HeaderName = "X-CSRF-Token"
)

// Validator 实现 httpx.CSRFValidator。
type Validator struct{}

// Ensure 读取或生成符合安全基线 2.3 的 32 字节随机 base64url CSRF token，
// 并设置 __Host-containix_csrf Cookie（Secure; SameSite=Lax; Path=/；无 Domain）。
func Ensure(w http.ResponseWriter, r *http.Request) string {
	if tok := cookieToken(r); tok != "" {
		return tok
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return ""
	}
	tok := base64.RawURLEncoding.EncodeToString(raw)
	http.SetCookie(w, &http.Cookie{
		Name:     CookieName,
		Value:    tok,
		Path:     "/",
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
	return tok
}

func cookieToken(r *http.Request) string {
	if r == nil {
		return ""
	}
	c, err := r.Cookie(CookieName)
	if err != nil {
		return ""
	}
	if !validFormat(c.Value) {
		return ""
	}
	return c.Value
}

func validFormat(tok string) bool {
	if len(tok) != 43 {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(tok)
	return err == nil && len(raw) == 32
}

// Validate 仅放行本 issue 的公开页面动作，使用表单 _csrf 或 X-CSRF-Token 头
// 与 Cookie 常量时间比对；其余路由不在此校验器职责内，返回 false（fail-closed）。
func (Validator) Validate(ctx context.Context, r *http.Request, _ httpx.Principal) bool {
	meta, ok := httpx.RouteMetaFromContext(ctx)
	if !ok || meta.Auth != httpx.MetaAuthPublic || !isScopedRoute(meta.ID) {
		return false
	}
	cookie := cookieToken(r)
	if cookie == "" {
		return false
	}
	got := strings.TrimSpace(r.Header.Get(HeaderName))
	if got == "" {
		got = strings.TrimSpace(r.PostFormValue(FieldName))
	}
	if !validFormat(got) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(cookie)) == 1
}

func isScopedRoute(id string) bool {
	return strings.HasPrefix(id, "page.preferences.") || strings.HasPrefix(id, "page.demo.")
}

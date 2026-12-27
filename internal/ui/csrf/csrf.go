// Package csrf 提供页面模板与错误页渲染所需的 CSRF token 获取入口。
// 完整校验（会话派生 HMAC 与预认证 double-submit）已由 #50 统一收敛到
// internal/identity.CSRFValidator；本包仅保留 #45 页面使用的 Cookie 初始化辅助。
package csrf

import (
	"net/http"

	"github.com/imleafz/containix/internal/identity"
)

const (
	// CookieName 是 CSRF Cookie 名（__Host- 前缀）。
	CookieName = identity.CSRFCookieName
	// FieldName 是表单字段名。
	FieldName = identity.CSRFFieldName
	// HeaderName 是 htmx/请求头名。
	HeaderName = identity.CSRFHeaderName
)

// Ensure 返回当前请求应使用的 CSRF token，并在缺失/过期时写入
// __Host-containix_csrf Cookie：已认证会话使用会话令牌派生的 HMAC token，
// 匿名/预认证会话复用合法 Cookie 或生成新的 32 字节随机 double-submit token。
func Ensure(w http.ResponseWriter, r *http.Request) string {
	return identity.EnsureCSRFToken(w, r)
}

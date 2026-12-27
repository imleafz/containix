package identity

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/http"

	"github.com/imleafz/containix/internal/crypto"
	"github.com/imleafz/containix/internal/httpx"
)

const csrfRandomBytes = 32

var errCSRFRandomUnavailable = errors.New("identity: csrf random source unavailable")

// CSRFResolver 使用注入随机源生成/解析预认证 double-submit CSRF token。
// 生产路径统一来自 identity.Service 的 CryptoSuite.RandomBytes（或 WithRandomBytes 测试注入）；
// 随机源失败或返回错误长度时 fail-closed（返回空串/错误，绝不写 Cookie）。
type CSRFResolver struct {
	random func(int) ([]byte, error)
}

// NewCSRFResolver 使用给定随机源构造 CSRF token 解析器；random 为 nil 返回错误。
func NewCSRFResolver(random func(int) ([]byte, error)) (*CSRFResolver, error) {
	if random == nil {
		return nil, errCSRFRandomUnavailable
	}
	return &CSRFResolver{random: random}, nil
}

// NewDefaultCSRFResolver 使用标准 CryptoSuite 随机源构造解析器（仅用于未注入
// identity.Service 的装配/测试路径；生产组合根始终经 identity.Service 注入）。
func NewDefaultCSRFResolver() (*CSRFResolver, error) {
	suite, err := crypto.NewDefaultSuite("")
	if err != nil {
		return nil, err
	}
	return NewCSRFResolver(suite.RandomBytes)
}

// PreAuthCSRFToken 生成预认证阶段的随机 double-submit CSRF token：
// 32 字节 CryptoSuite 随机值（无填充 base64url，43 字符）；失败/长度异常返回错误。
func (c *CSRFResolver) PreAuthCSRFToken() (string, error) {
	if c == nil || c.random == nil {
		return "", errCSRFRandomUnavailable
	}
	raw, err := c.random(csrfRandomBytes)
	if err != nil {
		return "", err
	}
	if len(raw) != csrfRandomBytes {
		return "", errors.New("identity: csrf random source returned wrong length")
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// ResolveCSRFToken 返回当前请求应使用的 CSRF token（不写响应 Cookie）：
//   - 已认证会话（上下文 principal 为 Cookie 会话）：SessionCSRFToken(session_token)；
//   - 匿名/预认证：已有合法格式的 __Host-containix_csrf Cookie 或新生成的 32 字节随机 token；
//   - 随机源失败返回空串（调用方 fail-closed，不写 Cookie）。
func (c *CSRFResolver) ResolveCSRFToken(r *http.Request) string {
	if r == nil {
		return ""
	}
	if p, ok := httpx.PrincipalFromContext(r.Context()); ok && p.Method == httpx.AuthMethodSession {
		if sc, err := r.Cookie(SessionCookieName); err == nil && httpx.IsValidSessionToken(sc.Value) {
			return SessionCSRFToken(sc.Value)
		}
	}
	if cc, err := r.Cookie(CSRFCookieName); err == nil && validCSRFTokenFormat(cc.Value) {
		return cc.Value
	}
	token, err := c.PreAuthCSRFToken()
	if err != nil {
		return ""
	}
	return token
}

// EnsureCSRFToken 返回当前请求应使用的 CSRF token，并在 Cookie 缺失或不匹配时写入/刷新
// __Host-containix_csrf Cookie（规则见 ResolveCSRFToken）。随机源失败返回空串且不写 Cookie。
func (c *CSRFResolver) EnsureCSRFToken(w http.ResponseWriter, r *http.Request) string {
	token := c.ResolveCSRFToken(r)
	if token == "" {
		return ""
	}
	if cc, err := r.Cookie(CSRFCookieName); err != nil || cc.Value != token {
		SetCSRFCookie(w, token)
	}
	return token
}

// RotatePreAuthCSRFCookie 在认证状态变化（如登录签发 MFA 预认证挑战）时轮换预认证
// double-submit CSRF Cookie，返回新 token；随机源失败时不写 Cookie 并返回空串。
func (c *CSRFResolver) RotatePreAuthCSRFCookie(w http.ResponseWriter) string {
	token, err := c.PreAuthCSRFToken()
	if err != nil {
		return ""
	}
	SetCSRFCookie(w, token)
	return token
}

// CSRFResolver 返回共享该 Service CryptoSuite/可注入随机源的 CSRF token 解析器
// （供页面渲染与错误页 CSRF token 初始化复用同一随机源）。
func (s *Service) CSRFResolver() *CSRFResolver {
	if s == nil {
		return nil
	}
	return s.csrf
}

// PreAuthCSRFToken 使用所属 Service 的 CryptoSuite/可注入随机源生成预认证 CSRF token。
func (s *Service) PreAuthCSRFToken() (string, error) {
	if s == nil || s.csrf == nil {
		return "", errCSRFRandomUnavailable
	}
	return s.csrf.PreAuthCSRFToken()
}

// ResolveCSRFToken 使用所属 Service 的随机源解析当前请求应使用的 CSRF token。
func (s *Service) ResolveCSRFToken(r *http.Request) string {
	if s == nil || s.csrf == nil {
		return ""
	}
	return s.csrf.ResolveCSRFToken(r)
}

// EnsureCSRFToken 使用所属 Service 的随机源解析/初始化当前请求 CSRF token 与 Cookie。
func (s *Service) EnsureCSRFToken(w http.ResponseWriter, r *http.Request) string {
	if s == nil || s.csrf == nil {
		return ""
	}
	return s.csrf.EnsureCSRFToken(w, r)
}

// RotatePreAuthCSRFCookie 使用所属 Service 的随机源轮换预认证 CSRF Cookie。
func (s *Service) RotatePreAuthCSRFCookie(w http.ResponseWriter) string {
	if s == nil || s.csrf == nil {
		return ""
	}
	return s.csrf.RotatePreAuthCSRFCookie(w)
}

// SetCSRFCookie 写入 __Host-containix_csrf Cookie（Secure; SameSite=Lax; Path=/；
// 无 Domain、非 HttpOnly；由调用方保证 token 为合法 43 字符格式）。
func SetCSRFCookie(w http.ResponseWriter, token string) {
	if w == nil {
		return
	}
	http.SetCookie(w, CSRFSetCookie(token))
}

// ClearPreAuthCookieIfPresent 在存在残留预认证 Cookie 时写出删除指令。
func ClearPreAuthCookieIfPresent(w http.ResponseWriter, r *http.Request) {
	if w == nil || r == nil {
		return
	}
	if _, err := r.Cookie(PreAuthCookieName); err == nil {
		ClearCookie(w, PreAuthCookieName, true)
	}
}

// CSRFValidator 实现 httpx.CSRFValidator，按安全基线 §2.3 对所有声明 csrf=required
// 的 Cookie 会话与公开表单非安全方法校验 CSRF token（#50 替换 #49 过渡实现）：
//   - 已认证会话（principal.Method=session）：__Host-containix_csrf Cookie 与提交值
//     （X-CSRF-Token 头或表单字段 _csrf）都必须等于由当前会话明文令牌派生的
//     HMAC-SHA256(session_token, "containix-csrf-v1")；
//   - 预认证/公开表单：32 字节随机 double-submit，Cookie 与提交值均须为合法 43 字符
//     base64url 并在常量时间内相等；
//   - 所有比较常量时间；任何缺失/畸形/多值/不匹配均返回 false（网关映射 403 CSRF_FAILED）。
type CSRFValidator struct{}

var _ httpx.CSRFValidator = CSRFValidator{}

// Validate 实现 httpx.CSRFValidator；路由元数据必须存在且声明 csrf=required。
func (CSRFValidator) Validate(ctx context.Context, r *http.Request, principal httpx.Principal) bool {
	if r == nil {
		return false
	}
	meta, ok := httpx.RouteMetaFromContext(ctx)
	if !ok || meta.CSRF != httpx.MetaCSRFRequired || !httpx.IsUnsafeMethod(meta.Method) {
		return false
	}
	// API Key/机器/内部凭据由网关跳过 CSRF；直接调用一律 fail-closed。
	if principal.Method != "" && principal.Method != httpx.AuthMethodSession {
		return false
	}
	cookie, ok := singleCookieValue(r, CSRFCookieName)
	if !ok {
		return false
	}
	submitted := submittedCSRFToken(r)
	if submitted == "" {
		return false
	}
	if principal.Method == httpx.AuthMethodSession {
		sessionCookie, ok := singleCookieValue(r, SessionCookieName)
		if !ok || !httpx.IsValidSessionToken(sessionCookie) {
			return false
		}
		expected := SessionCSRFToken(sessionCookie)
		return constantTimeTokenEqual(cookie, expected) && constantTimeTokenEqual(submitted, expected)
	}
	if !validCSRFTokenFormat(cookie) || !validCSRFTokenFormat(submitted) {
		return false
	}
	return constantTimeTokenEqual(cookie, submitted)
}

// singleCookieValue 严格要求指定 Cookie 恰好出现一次且非空。
func singleCookieValue(r *http.Request, name string) (string, bool) {
	if r == nil {
		return "", false
	}
	found := ""
	count := 0
	for _, c := range r.Cookies() {
		if c.Name != name {
			continue
		}
		count++
		found = c.Value
	}
	if count != 1 || found == "" {
		return "", false
	}
	return found, true
}

// submittedCSRFToken 读取单一 X-CSRF-Token 请求头或表单字段 _csrf（优先请求头；不读查询串）。
// 请求头存在但为空/多值，或表单字段多值均视为无效（不静默回退到另一来源）。
func submittedCSRFToken(r *http.Request) string {
	if r == nil {
		return ""
	}
	if values := r.Header.Values(CSRFHeaderName); len(values) > 0 {
		if len(values) != 1 {
			return ""
		}
		return values[0]
	}
	// 仅 POST 表单体；GET/HEAD 等无表单字段。显式解析以区分“请求体超限”与“CSRF token 缺失”。
	// MaxBytesReader 超限错误标记到 RequestState，使网关交由端点渲染本地化 413 而非误报 403。
	if err := r.ParseMultipartForm(32 << 20); err != nil && !errors.Is(err, http.ErrNotMultipart) {
		if httpx.MaxBytesError(err) {
			if st := httpx.StateFromContext(r.Context()); st != nil {
				st.MarkRequestBodyTooLarge()
			}
		}
		return ""
	}
	values := r.PostForm[CSRFFieldName]
	if len(values) != 1 {
		return ""
	}
	return values[0]
}

func validCSRFTokenFormat(token string) bool {
	if len(token) != 43 {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(raw) != csrfRandomBytes {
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

// ValidCSRFTokenFormat 报告 token 是否严格为 32 字节无填充 base64url（43 字符）。
func ValidCSRFTokenFormat(token string) bool { return validCSRFTokenFormat(token) }

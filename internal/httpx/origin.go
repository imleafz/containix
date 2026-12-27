package httpx

import (
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/imleafz/containix/internal/core"
)

// OriginCheck 是 Origin/Referer 校验结果。
type OriginCheck uint8

const (
	// OriginMissing 表示 Origin 与 Referer 均缺失；需结合 CSRF token 校验决定。
	OriginMissing OriginCheck = iota
	// OriginOK 表示 Origin（或缺失时的 Referer）与期望源严格匹配。
	OriginOK
	// OriginMismatch 表示跨源、null、前后缀/畸形或不匹配。
	OriginMismatch
)

// OriginPolicy 封装期望源推导与 Origin/Referer 校验（供 #43/#54 CSRF 中间件复用）。
// 设置 CONTAINIX_PUBLIC_ORIGIN 时以其为唯一期望源；未设置时按可信请求的
// 有效 scheme 与 Host 推导（Host 仅来自直连 Host 或受信代理 X-Forwarded-Host）。
type OriginPolicy struct {
	PublicOrigin string
}

// ExpectedOrigin 返回规范化后的期望源；Host/配置非法时返回空串（fail-closed）。
func (p OriginPolicy) ExpectedOrigin(r *http.Request) string {
	if p.PublicOrigin != "" {
		origin, ok := NormalizeOrigin(strings.TrimSuffix(p.PublicOrigin, "/"))
		if !ok {
			return ""
		}
		return origin
	}
	if r == nil {
		return ""
	}
	scheme := EffectiveScheme(r)
	host := r.Host
	if info, ok := ClientInfoFromContext(r.Context()); ok && info.Host != "" {
		host = info.Host
	}
	origin, ok := NormalizeOrigin(scheme + "://" + host)
	if !ok {
		return ""
	}
	return origin
}

// Check 校验请求的 Origin；缺失时回退校验 Referer；两者均缺失返回 OriginMissing。
// Origin: null、多值、跨源、前后缀匹配与畸形值一律 OriginMismatch。
func (p OriginPolicy) Check(r *http.Request) OriginCheck {
	return CheckOrigin(r, p.ExpectedOrigin(r))
}

// CheckOrigin 使用给定期望源校验请求 Origin/Referer。
func CheckOrigin(r *http.Request, expected string) OriginCheck {
	if r == nil || expected == "" {
		return OriginMismatch
	}
	origins := r.Header.Values("Origin")
	if len(origins) > 0 {
		if len(origins) != 1 {
			return OriginMismatch
		}
		got, ok := NormalizeOrigin(origins[0])
		if !ok || got != expected {
			return OriginMismatch
		}
		return OriginOK
	}
	referers := r.Header.Values("Referer")
	if len(referers) > 0 {
		if len(referers) != 1 {
			return OriginMismatch
		}
		refererOrigin, ok := OriginFromURL(referers[0])
		if !ok || refererOrigin != expected {
			return OriginMismatch
		}
		return OriginOK
	}
	return OriginMissing
}

// OriginFromURL 从 Referer/绝对 URL 提取规范化源。
func OriginFromURL(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", false
	}
	return NormalizeOrigin(u.Scheme + "://" + u.Host)
}

// NormalizeOrigin 规范化 http(s) 源：小写 scheme/host、去除默认端口、拒绝 userinfo、
// path/query/fragment、空白/控制字符/null 与非法主机/端口。
func NormalizeOrigin(raw string) (string, bool) {
	if raw == "" || strings.TrimSpace(raw) != raw || strings.EqualFold(raw, "null") {
		return "", false
	}
	for _, r := range raw {
		if r <= 0x20 || r == 0x7f {
			return "", false
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", false
	}
	if u.Host == "" || u.Hostname() == "" || u.User != nil || u.Opaque != "" ||
		u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery ||
		strings.HasSuffix(u.Host, ":") || strings.Contains(u.Host, "%") {
		return "", false
	}
	host := strings.ToLower(u.Hostname())
	if strings.ContainsAny(host, " \t\r\n/@?#\\") {
		return "", false
	}
	port := u.Port()
	if port != "" {
		if !validPort(port) {
			return "", false
		}
		if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
			port = ""
		}
	}
	hostPart := host
	if strings.Contains(host, ":") {
		if net.ParseIP(host) == nil {
			return "", false
		}
		hostPart = "[" + host + "]"
	}
	if port != "" {
		hostPart = net.JoinHostPort(host, port)
		if !strings.HasPrefix(hostPart, "[") && strings.Contains(host, ":") {
			hostPart = "[" + host + "]:" + strconv.Itoa(mustPort(port))
		}
	}
	return scheme + "://" + hostPart, true
}

func mustPort(port string) int {
	p, _ := strconv.Atoi(port)
	return p
}

// FetchMetadataSameOrigin 按 Fetch Metadata 规范校验 Sec-Fetch-Site：
// 缺失时返回 true（交由 Origin/CSRF 校验决定）；存在时必须恰好一个值且为
// same-origin 或 none；same-site/cross-site/多值/其他值一律 false。
func FetchMetadataSameOrigin(r *http.Request) bool {
	if r == nil {
		return false
	}
	values := r.Header.Values("Sec-Fetch-Site")
	if len(values) == 0 {
		return true
	}
	if len(values) != 1 {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(values[0])) {
	case "same-origin", "none":
		return true
	default:
		return false
	}
}

// OriginGuardMiddleware 是供 #43/#54 接入的基础 Origin 校验接口：对非安全方法，
// 当请求携带 Origin/Referer 且与期望源不匹配，或 Sec-Fetch-Site 非 same-origin/none
// 时返回 403 CSRF_FAILED；Origin/Referer 均缺失放行给后续 CSRF token 校验（若路由要求）。
// 未携带任何跨源头部的同源/非浏览器客户端不受影响；不替代 CSRF token 校验。
func OriginGuardMiddleware(opts Options) func(http.Handler) http.Handler {
	env := newMiddlewareEnv(opts)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Method {
			case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
				next.ServeHTTP(w, r)
				return
			}
			policy := OriginPolicy{PublicOrigin: env.opts.PublicOrigin}
			if policy.Check(r) == OriginMismatch || !FetchMetadataSameOrigin(r) {
				if state := StateFromContext(r.Context()); state != nil {
					state.SetOutcome("denied")
					state.SetErrorCode(string(core.CodeCSRFailed))
					state.MarkNonRoutine()
				}
				WriteError(w, r, core.New(core.CodeCSRFailed), RequestID(r.Context()))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

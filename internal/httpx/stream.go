package httpx

import (
	"net/http"
	"strings"

	"github.com/imleafz/containix/internal/core"
)

// SSE 与用户 WebSocket 握手校验（安全基线 §2.3/§5.6/§8.2，API 契约 §6.4）。
//
//   - SSE：仅同源 Cookie 会话；Origin/Referer 若存在必须严格匹配期望源，Sec-Fetch-Site
//     仅允许 same-origin/none；必须使用安全传输（HTTPS 或受信代理 proto=https，本地开发
//     回环地址例外）；不输出任何 CORS 允许头。
//   - 用户 WebSocket：必须携带单一且严格匹配期望源的 Origin（缺失/null/多值/跨源均拒绝），
//     且为 Cookie 会话；同样要求安全传输与 Fetch Metadata。
//   - 机器端点例外（meta.Surface=ws 且 meta.Auth=machine_token，例如后续注册的
//     /api/v1/agent/tunnel 必须声明 surface=ws + auth=machine_token）：不要求 Origin，
//     出现 Origin 也不参与认证；仍拒绝 Cookie 凭据/混合凭据，凭据只来自 Authorization Bearer。
//
// 网关在认证与 CSRF/Origin 之后自动对 surface=sse/ws 路由执行该校验；本文件同时导出
// 可复用校验函数与中间件，供后续 SSE/WS 端点（#75/#78/#82/#92/#114）在独立装配时使用。

const (
	streamReasonMetaInvalid      = "stream_meta_invalid"
	streamReasonSessionRequired  = "stream_session_required"
	streamReasonMachineRequired  = "stream_machine_token_required"
	streamReasonMixedCredentials = "mixed_credentials"
	streamReasonCookieForbidden  = "stream_cookie_not_allowed"
	streamReasonInsecure         = "insecure_transport"
	streamReasonOriginMismatch   = "origin_mismatch"
	streamReasonFetchMetadata    = "fetch_metadata_cross_origin"
)

// ValidateSSEHandshake 校验当前请求是否满足 SSE 同源 Cookie 会话握手语义。
// 读取上下文中的 RouteMeta/Principal 与 OriginPolicy；失败返回 *core.Error。
func ValidateSSEHandshake(r *http.Request) error {
	meta, ok := RouteMetaFromContext(r.Context())
	if !ok {
		return core.New(core.CodeCSRFailed)
	}
	principal, _ := PrincipalFromContext(r.Context())
	appErr, _ := validateSSEHandshake(r, meta, principal)
	if appErr != nil {
		return appErr
	}
	return nil
}

// ValidateWebSocketHandshake 校验当前请求是否满足用户/机器 WebSocket 握手语义。
func ValidateWebSocketHandshake(r *http.Request) error {
	meta, ok := RouteMetaFromContext(r.Context())
	if !ok {
		return core.New(core.CodeCSRFailed)
	}
	principal, _ := PrincipalFromContext(r.Context())
	appErr, _ := validateWSHandshake(r, meta, principal)
	if appErr != nil {
		return appErr
	}
	return nil
}

// SSEHandshakeMiddleware 是可复用的 SSE 握手校验中间件；失败按请求响应面写出
// 401 UNAUTHENTICATED / 403 CSRF_FAILED，不执行业务 handler。
func SSEHandshakeMiddleware(next http.Handler) http.Handler {
	return streamHandshakeMiddleware(next, MetaSurfaceSSE)
}

// WebSocketHandshakeMiddleware 是可复用的 WebSocket 握手校验中间件。
func WebSocketHandshakeMiddleware(next http.Handler) http.Handler {
	return streamHandshakeMiddleware(next, MetaSurfaceWS)
}

func streamHandshakeMiddleware(next http.Handler, want MetaSurface) http.Handler {
	if next == nil {
		next = http.NotFoundHandler()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		meta, ok := RouteMetaFromContext(r.Context())
		if !ok || meta.Surface != want {
			writeStreamHandshakeError(w, r, core.New(core.CodeCSRFailed), "denied")
			return
		}
		principal, _ := PrincipalFromContext(r.Context())
		var appErr *core.Error
		if want == MetaSurfaceSSE {
			appErr, _ = validateSSEHandshake(r, meta, principal)
		} else {
			appErr, _ = validateWSHandshake(r, meta, principal)
		}
		if appErr != nil {
			outcome := "denied"
			if appErr.Code == core.CodeUnauthenticated {
				outcome = "auth_failed"
			}
			writeStreamHandshakeError(w, r, appErr, outcome)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeStreamHandshakeError(w http.ResponseWriter, r *http.Request, appErr *core.Error, outcome string) {
	if st := StateFromContext(r.Context()); st != nil {
		if outcome != "" {
			st.SetOutcome(outcome)
		}
		st.SetErrorCode(string(appErr.Code))
		st.MarkNonRoutine()
	}
	WriteError(w, r, appErr, RequestID(r.Context()))
}

func validateSSEHandshake(r *http.Request, meta RouteMeta, principal Principal) (*core.Error, string) {
	if r == nil || meta.Surface != MetaSurfaceSSE || meta.Auth != MetaAuthSession {
		return core.New(core.CodeCSRFailed), streamReasonMetaInvalid
	}
	if principal.Method != AuthMethodSession || !principal.Authenticated() {
		return core.New(core.CodeUnauthenticated), streamReasonSessionRequired
	}
	if !IsSecureRequest(r) {
		return core.New(core.CodeCSRFailed), streamReasonInsecure
	}
	policy := OriginPolicyFromContext(r.Context())
	if policy.Check(r) == OriginMismatch {
		return core.New(core.CodeCSRFailed), streamReasonOriginMismatch
	}
	if !FetchMetadataSameOrigin(r) {
		return core.New(core.CodeCSRFailed), streamReasonFetchMetadata
	}
	return nil, ""
}

func validateWSHandshake(r *http.Request, meta RouteMeta, principal Principal) (*core.Error, string) {
	if r == nil || meta.Surface != MetaSurfaceWS {
		return core.New(core.CodeCSRFailed), streamReasonMetaInvalid
	}
	if hasMixedCredentials(r) {
		return core.New(core.CodeUnauthenticated), streamReasonMixedCredentials
	}
	if !IsSecureRequest(r) {
		return core.New(core.CodeCSRFailed), streamReasonInsecure
	}
	switch meta.Auth {
	case MetaAuthMachineToken:
		// 机器端点例外：不要求 Origin，Origin 不参与认证；Cookie 不得作为凭据或混用。
		if hasSessionCookie(r) {
			return core.New(core.CodeUnauthenticated), streamReasonCookieForbidden
		}
		if principal.Method != AuthMethodMachineToken || !principal.Authenticated() {
			return core.New(core.CodeUnauthenticated), streamReasonMachineRequired
		}
		return nil, ""
	case MetaAuthSession:
		// 只接受 Cookie 会话（混合凭据已在上方拒绝）。
		if !hasSessionCookie(r) || principal.Method != AuthMethodSession || !principal.Authenticated() {
			return core.New(core.CodeUnauthenticated), streamReasonSessionRequired
		}
		if !originHeaderMatches(r) {
			return core.New(core.CodeCSRFailed), streamReasonOriginMismatch
		}
		if !FetchMetadataSameOrigin(r) {
			return core.New(core.CodeCSRFailed), streamReasonFetchMetadata
		}
		return nil, ""
	default:
		return core.New(core.CodeCSRFailed), streamReasonMetaInvalid
	}
}

// originHeaderMatches 要求请求带单一 Origin 头且严格等于期望源（不回退 Referer）。
func originHeaderMatches(r *http.Request) bool {
	if r == nil {
		return false
	}
	values := r.Header.Values("Origin")
	if len(values) != 1 {
		return false
	}
	expected := OriginPolicyFromContext(r.Context()).ExpectedOrigin(r)
	if expected == "" {
		return false
	}
	got, ok := NormalizeOrigin(values[0])
	return ok && got == expected
}

// NormalizeWebSocketProtocolTokens 规范化 Sec-WebSocket-Protocol 列表（逗号分隔、去空白），
// 供下游 WS 端点校验子协议时复用；不把子协议视为凭据载体。
func NormalizeWebSocketProtocolTokens(values []string) []string {
	var out []string
	for _, raw := range values {
		for _, part := range strings.Split(raw, ",") {
			token := strings.TrimSpace(part)
			if token != "" {
				out = append(out, token)
			}
		}
	}
	return out
}

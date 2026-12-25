package core

import (
	"net/http"
	"strconv"
	"strings"
)

const (
	// HTMLVaryHeader 是双表示页面/片段与 401/422 响应的 Vary 值（API 契约 §6）。
	HTMLVaryHeader = "HX-Request, HX-Request-Type"
)

// HTMLError 是页面/htmx 片段响应所需的统一错误映射结构（纯类型，不含 templ 组件）。
// 与 JSON 外壳共享 Error 的 Code/HTTP 状态/字段错误集合，保证同一校验失败在
// API 返回 422 VALIDATION_ERROR + data.fields，在 htmx 返回 422 + 同一字段集合。
type HTMLError struct {
	Status        int
	Code          Code
	Message       string
	Fields        []FieldError
	RequestID     string
	LoginRedirect string // 仅 401 htmx 片段使用；同源 /login?return_to=...
	Allow         []string
	RetryAfter    int
}

// HTMLMappingOf 将领域错误映射为 HTML/片段渲染所需结构。
// 未知/成功码归一化 INTERNAL_ERROR；字段错误来源与 API 外壳统一（ErrorFields），
// 404 清空 fields/data 并使用统一 message 防枚举。
func HTMLMappingOf(err error, requestID string) HTMLError {
	appErr, ok := AsError(err)
	if !ok {
		appErr = New(CodeInternalError)
	}
	code := appErr.Code
	if !code.IsKnown() || code.IsSuccess() {
		code = CodeInternalError
	}
	status := code.HTTPStatus()
	msg := appErr.Message
	if appErr.Code != code || strings.TrimSpace(msg) == "" {
		msg = code.DefaultMessage()
	}
	out := HTMLError{
		Status:     status,
		Code:       code,
		Message:    msg,
		Fields:     []FieldError{},
		RequestID:  requestID,
		Allow:      append([]string(nil), appErr.Allow...),
		RetryAfter: appErr.RetryAfter,
	}
	if code == CodeNotFound {
		out.Message = CodeNotFound.DefaultMessage()
		return out
	}
	if fields := ErrorFields(appErr); len(fields) > 0 || hasFieldsData(code) {
		out.Fields = fields
	}
	return out
}

// SetLoginRedirect 为 401 htmx 片段设置安全的同源登录跳转目标。
func (e *HTMLError) SetLoginRedirect(returnTo string) {
	if e.Status == http.StatusUnauthorized {
		e.LoginRedirect = LoginRedirectPath(returnTo)
	}
}

// Headers 返回 HTML/片段错误响应头。
// 非 2xx 响应绝不携带 HX-Trigger（htmx 4.0.2 在 finally 处理该头，API 契约 §6.3）。
func (e HTMLError) Headers() http.Header {
	h := make(http.Header)
	h.Set("Vary", HTMLVaryHeader)
	h.Set("Cache-Control", CacheControlNoStore)
	if e.LoginRedirect != "" && e.Status == http.StatusUnauthorized {
		h.Set("HX-Redirect", e.LoginRedirect)
	}
	if e.Status == http.StatusMethodNotAllowed && len(e.Allow) > 0 {
		h.Set("Allow", strings.Join(e.Allow, ", "))
	}
	if e.RetryAfter >= 1 {
		h.Set("Retry-After", strconv.Itoa(e.RetryAfter))
	}
	// 仅 Bearer API/机器端点使用 401 WWW-Authenticate；Cookie 页面/片段不发挑战。
	return h
}

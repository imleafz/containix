package core

import (
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
)

const (
	// MaxFieldErrors 是单个 422 响应 data.fields 允许的最大条数。
	MaxFieldErrors = 100
	// BearerChallenge 是 401 响应仅对 Bearer API/机器端点发送的挑战头。
	BearerChallenge = `Bearer realm="containix"`
)

// FieldError 是 422 校验错误 data.fields 的单个元素（API 契约 §3.3）。
// Field 使用相对请求路径（顶层字段 endpoint、嵌套 security.allow_privileged、
// 数组 items[0].id、查询参数 limit、请求头 If-Match），不使用 JSON Pointer。
type FieldError struct {
	Field   string         `json:"field"`
	Code    FieldErrorCode `json:"code"`
	Message string         `json:"message"` // 非契约，不得包含秘密/原始密文
}

// Error 是 service 层返回的统一类型化领域错误。
// JSON 外壳与 HTML/片段渲染共享其 Code、Status、Fields 与 Data，保证分类一致。
// Error() 只返回安全诊断文案，绝不拼接 Cause 文本以免泄露 SQL/堆栈/秘密。
type Error struct {
	Code            Code
	Message         string
	Cause           error
	Fields          []FieldError
	Data            any
	RetryAfter      int  // 整数秒，>=1（429/503 必须，其它按端点契约）
	BearerChallenge bool // 仅接受 Bearer 认证的 API/机器端点 401 时置真
	Allow           []string
}

// Option 配置领域错误的可选结构化细节。
type Option func(*Error)

// WithMessage 覆盖默认安全诊断文案（不得包含秘密或内部路径）。
func WithMessage(msg string) Option { return func(e *Error) { e.Message = msg } }

// WithCause 记录内部原因，供服务端日志与 errors.Unwrap 使用；不进入 API 响应。
func WithCause(cause error) Option { return func(e *Error) { e.Cause = cause } }

// WithFields 附加校验字段错误（自动去重/排序/截断到 MaxFieldErrors）。
func WithFields(fields ...FieldError) Option {
	return func(e *Error) { e.Fields = NormalizeFieldErrors(fields) }
}

// WithData 附加该错误码允许的结构化 data 细节。
func WithData(data any) Option { return func(e *Error) { e.Data = data } }

// WithRetryAfter 设置整数秒 Retry-After（<1 的值被忽略）。
func WithRetryAfter(seconds int) Option {
	return func(e *Error) {
		if seconds >= 1 {
			e.RetryAfter = seconds
		}
	}
}

// WithBearerChallenge 标记 401 响应携带 WWW-Authenticate: Bearer realm="containix"。
// SSE（仅同源 Cookie 会话）、Cookie 页面与 htmx 片段不得使用。
func WithBearerChallenge() Option { return func(e *Error) { e.BearerChallenge = true } }

// WithAllow 设置 405 响应的 Allow 方法列表。
func WithAllow(methods ...string) Option {
	return func(e *Error) { e.Allow = append([]string(nil), methods...) }
}

// New 构造稳定错误码的领域错误；未知码按 INTERNAL_ERROR fail-closed。
func New(code Code, opts ...Option) *Error {
	if !code.IsKnown() || code.IsSuccess() {
		code = CodeInternalError
	}
	e := &Error{Code: code, Message: code.DefaultMessage()}
	for _, opt := range opts {
		if opt != nil {
			opt(e)
		}
	}
	if strings.TrimSpace(e.Message) == "" {
		e.Message = code.DefaultMessage()
	}
	if code == CodeValidationError && e.Fields == nil {
		e.Fields = []FieldError{}
	}
	if code == CodeNotFound {
		// 404 防枚举：统一 message、无 data、无 fields。
		e.Message = CodeNotFound.DefaultMessage()
		e.Data = nil
		e.Fields = nil
	}
	return e
}

// Wrap 构造携带内部 Cause 的领域错误，调用方仍可用 errors.Is/As 判定。
func Wrap(code Code, cause error, opts ...Option) *Error {
	return New(code, append([]Option{WithCause(cause)}, opts...)...)
}

// ValidationError 构造 422 VALIDATION_ERROR 并规范化字段错误。
func ValidationError(fields ...FieldError) *Error {
	return New(CodeValidationError, WithFields(fields...))
}

// Error 返回安全诊断文案；不暴露内部 Cause。
func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	if e.Message == "" {
		return e.Code.DefaultMessage()
	}
	return e.Message
}

// Unwrap 返回内部 Cause，供 errors.Is/As 穿透。
func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

// Is 支持 errors.Is(err, CodeNotFound) 与 errors.Is(err, &Error{Code: ...})。
func (e *Error) Is(target error) bool {
	if e == nil || target == nil {
		return false
	}
	switch t := target.(type) {
	case Code:
		return e.Code == t
	case *Error:
		return t != nil && e.Code == t.Code
	default:
		return false
	}
}

// StatusCode 返回 HTTP 状态码；nil 接收者按 500 INTERNAL_ERROR fail-closed。
func (e *Error) StatusCode() int {
	if e == nil {
		return CodeInternalError.HTTPStatus()
	}
	return e.Code.HTTPStatus()
}

// Headers 返回该错误必须附带的 HTTP 响应头（不含安全头与 Content-Type）。
func (e *Error) Headers() http.Header {
	h := make(http.Header)
	if e == nil {
		return h
	}
	if e.StatusCode() == http.StatusUnauthorized && e.BearerChallenge {
		h.Set("WWW-Authenticate", BearerChallenge)
	}
	if e.StatusCode() == http.StatusMethodNotAllowed && len(e.Allow) > 0 {
		h.Set("Allow", strings.Join(e.Allow, ", "))
	}
	if e.RetryAfter >= 1 {
		h.Set("Retry-After", fmt.Sprintf("%d", e.RetryAfter))
	}
	return h
}

// NormalizeFieldErrors 按 field 升序、code 升序稳定排序并截断到 MaxFieldErrors。
func NormalizeFieldErrors(fields []FieldError) []FieldError {
	if len(fields) == 0 {
		return []FieldError{}
	}
	out := append([]FieldError(nil), fields...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Field != out[j].Field {
			return out[i].Field < out[j].Field
		}
		return out[i].Code < out[j].Code
	})
	if len(out) > MaxFieldErrors {
		out = out[:MaxFieldErrors]
	}
	return out
}

// AsError 从错误链中取出非 nil 的 *Error；非领域错误或 typed-nil *Error 返回 false。
func AsError(err error) (*Error, bool) {
	var appErr *Error
	if errors.As(err, &appErr) && appErr != nil {
		return appErr, true
	}
	return nil, false
}

// CodeOf 返回错误链中的稳定错误码；nil 返回 CodeOK，
// typed-nil *Error 与非领域错误返回 CodeInternalError。
func CodeOf(err error) Code {
	if err == nil {
		return CodeOK
	}
	if appErr, ok := AsError(err); ok {
		return appErr.Code
	}
	return CodeInternalError
}

// HTTPStatusOf 返回错误链对应的 HTTP 状态码。
func HTTPStatusOf(err error) int { return CodeOf(err).HTTPStatus() }

// ErrorFields 统一提取并归一化字段错误来源（Error.Fields 与 ValidationData.Fields），
// 保证 API 外壳与 HTML 片段渲染得到完全一致的字段集合与顺序。
func ErrorFields(e *Error) []FieldError {
	if e == nil {
		return nil
	}
	fields := append([]FieldError(nil), e.Fields...)
	switch d := e.Data.(type) {
	case ValidationData:
		fields = append(fields, d.Fields...)
	case *ValidationData:
		if d != nil {
			fields = append(fields, d.Fields...)
		}
	}
	if len(fields) == 0 {
		return nil
	}
	return NormalizeFieldErrors(fields)
}

// FieldErrorsOf 返回错误链中的字段错误（非校验错误或 404 返回 nil）。
func FieldErrorsOf(err error) []FieldError {
	if appErr, ok := AsError(err); ok && appErr.Code == CodeValidationError {
		return ErrorFields(appErr)
	}
	return nil
}

// 固定结构化 data 细节类型（API 契约 §3.3/§3.4/§3.5）。
// 其余错误码默认省略 data；端点专属稳定细节由 #62 OpenAPI schema 声明。

type ValidationData struct {
	Fields []FieldError `json:"fields"`
}

type RestrictionData struct {
	Restriction string `json:"restriction"`
}

type ReasonData struct {
	Reason string `json:"reason"`
}

type ModuleData struct {
	Module string `json:"module,omitempty"`
}

type CurrentVersionData struct {
	CurrentVersion any `json:"current_version,omitempty"`
}

type MaxBytesData struct {
	MaxBytes int64 `json:"max_bytes"`
}

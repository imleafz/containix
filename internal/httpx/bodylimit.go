package httpx

import (
	"errors"
	"net/http"

	"github.com/imleafz/containix/internal/core"
)

// MaxBytesError 报告读取错误是否来自请求体超过上限。
func MaxBytesError(err error) bool {
	var maxErr *http.MaxBytesError
	return errors.As(err, &maxErr)
}

// BodyLimitMiddleware 执行请求体上限（默认 1 MiB；路由可在 #43 以后按端点声明
// 更低或更高上限并替换/前置本中间件）：Content-Length 超限立即返回 413；
// 否则用 http.MaxBytesReader 包装请求体，读取超限返回 *http.MaxBytesError 供
// handler 通过 MaxBytesError/WriteBodyLimitError 转为 413 PAYLOAD_TOO_LARGE。
func BodyLimitMiddleware(opts Options) Middleware {
	return bodyLimit(newMiddlewareEnv(opts))
}

func bodyLimit(env *middlewareEnv) Middleware {
	limit := env.opts.MaxBodyBytes
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.ContentLength > limit {
				if state := StateFromContext(r.Context()); state != nil {
					state.SetOutcome("rejected")
					state.SetErrorCode(string(core.CodePayloadTooLarge))
				}
				appErr := core.New(core.CodePayloadTooLarge, core.WithData(core.MaxBytesData{MaxBytes: limit}))
				WriteError(w, r, appErr, RequestID(r.Context()))
				return
			}
			if r.Body != nil {
				r.Body = http.MaxBytesReader(w, r.Body, limit)
			}
			next.ServeHTTP(w, r)
		})
	}
}

// WriteBodyLimitError 供 handler 在读取请求体遇到 MaxBytesError 时写出
// 413 PAYLOAD_TOO_LARGE（含 max_bytes 细节）并返回 true。
func WriteBodyLimitError(w http.ResponseWriter, r *http.Request, err error, limit int64) bool {
	if !MaxBytesError(err) {
		return false
	}
	if state := StateFromContext(r.Context()); state != nil {
		state.SetOutcome("rejected")
		state.SetErrorCode(string(core.CodePayloadTooLarge))
	}
	appErr := core.New(core.CodePayloadTooLarge, core.WithData(core.MaxBytesData{MaxBytes: limit}))
	WriteError(w, r, appErr, RequestID(r.Context()))
	return true
}

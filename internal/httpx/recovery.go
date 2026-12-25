package httpx

import (
	"fmt"
	"net/http"
	"runtime/debug"

	"github.com/imleafz/containix/internal/core"
)

// RecoveryMiddleware 捕获 handler panic：记录不含 panic 值/绝对路径的脱敏堆栈日志，
// 返回不泄露内部细节的 500（API 统一外壳 / 探针纯文本 / HTML 页面或 htmx 片段）。
// 若响应已开始写出则记录日志后以 http.ErrAbortHandler 中止连接（避免截断响应被
// 当作完整响应或连接复用），外层 AccessLog/Metrics 的 defer 仍会记录统计。
func RecoveryMiddleware(opts Options) Middleware {
	return recovery(newMiddlewareEnv(opts))
}

func recovery(env *middlewareEnv) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			state := StateFromContext(r.Context())
			capture := &responseCapture{ResponseWriter: w}
			defer func() {
				recovered := recover()
				if recovered == nil {
					return
				}
				if recovered == http.ErrAbortHandler {
					panic(recovered)
				}
				requestID := RequestID(r.Context())
				routeID := normalizeLogRouteID(state.RouteID())
				panicType := fmt.Sprintf("%T", recovered)
				stack := SanitizeStack(debug.Stack(), 8192)
				log := env.opts.Logger
				if requestID != "" {
					log = log.With("request_id", requestID)
				}
				log.Error("panic recovered",
					"event", "http.panic",
					"panic_type", panicType,
					"method", SanitizeText(r.Method, 16),
					"route_id", routeID,
					"stack", stack,
				)
				if state != nil {
					state.SetOutcome("panic")
					state.SetErrorCode(string(core.CodeInternalError))
					state.MarkNonRoutine()
				}
				if capture.Written() {
					// 响应已开始写/可能已提交：不得正常返回伪装成完整响应，
					// 以 http.ErrAbortHandler 中止连接（HTTP/2 reset stream，HTTP/1.1 关闭连接）。
					panic(http.ErrAbortHandler)
				}
				WriteError(capture, r, core.New(core.CodeInternalError), requestID)
			}()
			next.ServeHTTP(capture, r)
		})
	}
}

package httpx

import (
	"net/http"
)

// RequestIDMiddleware 为每个外部请求生成新的 UUIDv7 请求 ID：忽略并覆盖客户端传入的
// X-Request-Id，写入响应头、请求上下文与后续日志/外壳；CSPRNG 失败时使用安全回退值并
// 记录 WARN 与计数指标。内部转发透传须在令牌校验通过后调用 AdoptInboundRequestID。
func RequestIDMiddleware(opts Options) Middleware {
	return requestID(newMiddlewareEnv(opts))
}

func requestID(env *middlewareEnv) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id, err := env.generateRequestID()
			if err != nil {
				id = FallbackRequestID
				env.opts.Logger.Warn("request id generation failed; using fallback",
					"event", "http.request_id_fallback",
					"error_class", "csprng_unavailable",
				)
				if env.opts.Metrics != nil {
					env.opts.Metrics.RequestIDFallbacks.Inc()
				}
			}
			state := newRequestState(id, DetectSurface(r))
			w.Header().Set(RequestIDHeader, id)
			ctx := withRequestState(r.Context(), state, id)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

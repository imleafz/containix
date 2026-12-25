package httpx

import "net/http"

// Middleware 是标准 http.Handler 中间件函数类型。
type Middleware func(http.Handler) http.Handler

// Chain 按从外到内的顺序组合中间件：Chain(h, mw1, mw2) 等价 mw1(mw2(h))。
func Chain(next http.Handler, middlewares ...Middleware) http.Handler {
	if next == nil {
		next = http.NotFoundHandler()
	}
	for i := len(middlewares) - 1; i >= 0; i-- {
		if middlewares[i] != nil {
			next = middlewares[i](next)
		}
	}
	return next
}

// Stack 共享随机源/时钟配置并构建固定顺序的基础中间件链。
type Stack struct {
	env *middlewareEnv
}

// New 构造中间件栈（不绑定路由）。
func New(opts Options) *Stack {
	return &Stack{env: newMiddlewareEnv(opts)}
}

// Options 返回补全默认值后的配置。
func (s *Stack) Options() Options { return s.env.opts }

// Wrap 按固定契约顺序包裹 handler：
//
//	RequestID → ClientInfo → AccessLog → Metrics → Recovery → SecurityHeaders → BodyLimit → next
//
// 顺序保证：请求 ID 在恢复/日志之前可用；可信代理在安全头（HSTS）之前解析；
// 访问日志/指标包裹恢复中间件以记录 panic 的 500 响应；安全头在 panic 前已写入
// 响应头映射，恢复写出 500 时仍携带安全头/Cache-Control；BodyLimit 的 413 仍经
// 过安全头与日志/指标。
func (s *Stack) Wrap(next http.Handler) http.Handler {
	if next == nil {
		next = http.NotFoundHandler()
	}
	env := s.env
	h := next
	h = bodyLimit(env)(h)
	h = securityHeaders(env)(h)
	h = recovery(env)(h)
	h = metricsMiddleware(env)(h)
	h = accessLog(env)(h)
	h = clientInfo(env)(h)
	h = requestID(env)(h)
	return h
}

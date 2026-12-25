package httpx

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/imleafz/containix/internal/metrics"
)

// MetricsMiddleware 记录非豁免 HTTP 请求计数、时延直方图与在途仪表。
// 标签严格低基数：method 归一化为标准方法或 OTHER，route 取注册路由 ID（未匹配为
// unmatched），status 为数值状态码；禁止原始路径/查询串/IP/请求 ID 进入标签。
func MetricsMiddleware(opts Options) Middleware {
	return metricsMiddleware(newMiddlewareEnv(opts))
}

func metricsMiddleware(env *middlewareEnv) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			state := StateFromContext(r.Context())
			if env.opts.Metrics == nil || isMetricsExcludedPath(r.URL.Path) ||
				state.skipMetricsValue() || state.streamingValue() {
				next.ServeHTTP(w, r)
				return
			}
			start := env.now()
			env.opts.Metrics.HTTPInFlight.Inc()
			defer env.opts.Metrics.HTTPInFlight.Dec()
			capture := &responseCapture{ResponseWriter: w}
			next.ServeHTTP(capture, r)
			status := capture.Status()
			if state.skipMetricsValue() || state.streamingValue() || status == http.StatusSwitchingProtocols {
				return
			}
			if strings.HasPrefix(strings.ToLower(capture.Header().Get("Content-Type")), "text/event-stream") {
				return
			}
			method := metrics.MethodLabel(r.Method)
			route := metrics.NormalizeRouteLabel(state.RouteID())
			duration := env.now().Sub(start)
			env.opts.Metrics.HTTPRequests.Inc(method, route, strconv.Itoa(status))
			env.opts.Metrics.HTTPDuration.Observe([]string{method, route}, duration.Seconds())
		})
	}
}

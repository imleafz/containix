// Package httpx 提供可组合的 HTTP 基础中间件：请求 ID、可信代理/客户端 IP、
// 脱敏结构化访问日志、Prometheus 指标、panic 恢复、安全响应头/CSP/HSTS、
// 同源/CORS 约束基础与请求体上限。
//
// 路由元数据与注册表（RouteMeta）由 #43 在本包之上接入；下游 handler 可通过
// RequestState 设置路由 ID、访问面、结果与豁免标志，中间件不读取原始未匹配路径
// 作为日志或指标标签。
package httpx

import (
	"crypto/rand"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/metrics"
)

const (
	// DefaultMaxBodyBytes 是未声明更低/更高上限端点的默认请求体上限（1 MiB）。
	DefaultMaxBodyBytes int64 = 1 << 20
	// DefaultSlowRequestThreshold 超过该耗时的常规成功请求以 WARN 记录且不采样。
	DefaultSlowRequestThreshold = 2 * time.Second
)

// Options 配置中间件栈。由组合根从 config.Config 映射，测试可按需覆盖。
type Options struct {
	Logger  *slog.Logger
	Metrics *metrics.Baseline

	// LogSampleRate 仅作用于常规成功（2xx/3xx）访问 INFO 日志；0 表示不采样成功日志。
	LogSampleRate        float64
	SlowRequestThreshold time.Duration

	TrustedProxies []*net.IPNet
	PublicOrigin   string

	// Random 用于请求 ID 与 CSP nonce 生成；nil 时使用 crypto/rand.Reader。
	Random io.Reader
	// Now 用于日志耗时与请求 ID 时间戳；nil 时使用 time.Now。
	Now func() time.Time

	// MaxBodyBytes <= 0 时使用 DefaultMaxBodyBytes。
	MaxBodyBytes int64
	// BodyLimitFor 按请求返回端点专属请求体上限；返回 >0 时覆盖 MaxBodyBytes，
	// 且跳过外侧 Content-Length 提前 413（交由端点 handler 渲染本地化错误表示）。
	// 其他路由维持全局 1 MiB 默认上限。
	BodyLimitFor func(*http.Request) int64

	// HTMLErrorRenderer 可选覆盖 HTML/htmx 错误页渲染（#45 templ 布局接入）；
	// 未设置时保持原有的最小安全 HTML 渲染，不改变既有中间件语义。
	HTMLErrorRenderer HTMLErrorRenderer
}

func (o Options) withDefaults() Options {
	if o.Logger == nil {
		o.Logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	if o.Random == nil {
		o.Random = rand.Reader
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.SlowRequestThreshold <= 0 {
		o.SlowRequestThreshold = DefaultSlowRequestThreshold
	}
	if o.MaxBodyBytes <= 0 {
		o.MaxBodyBytes = DefaultMaxBodyBytes
	}
	if o.LogSampleRate < 0 {
		o.LogSampleRate = 0
	}
	if o.LogSampleRate > 1 {
		o.LogSampleRate = 1
	}
	return o
}

type lockedReader struct {
	mu sync.Mutex
	r  io.Reader
}

func (l *lockedReader) Read(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.r.Read(p)
}

type middlewareEnv struct {
	opts Options
	rand *lockedReader
	gen  *core.Generator
}

func newMiddlewareEnv(opts Options) *middlewareEnv {
	opts = opts.withDefaults()
	lr := &lockedReader{r: opts.Random}
	clock := func() int64 { return opts.Now().UnixMilli() }
	return &middlewareEnv{
		opts: opts,
		rand: lr,
		gen:  core.NewGenerator(clock, lr),
	}
}

func (e *middlewareEnv) now() time.Time { return e.opts.Now() }

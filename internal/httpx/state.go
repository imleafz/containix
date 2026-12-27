package httpx

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"strings"
	"sync"

	"github.com/imleafz/containix/internal/core"
)

// RequestIDHeader 是请求/响应携带请求 ID 的固定头名。
const RequestIDHeader = "X-Request-Id"

// FallbackRequestID 仅在 CSPRNG 失败时作为安全回退（保持 UUIDv7 格式），
// 调用方必须记录 WARN 与指标；正常请求绝不使用该回退值。
const FallbackRequestID = "00000000-0000-7000-8000-000000000000"

// Surface 标识响应格式与安全头/CSP 适配面。
type Surface uint8

const (
	SurfaceUnknown Surface = iota
	SurfaceAPI             // /api/v1、/internal/*：JSON 统一错误外壳
	SurfaceHTML            // 页面/htmx 片段：HTML 错误页/片段
	SurfaceProbe           // /health、/ready、/metrics、/debug/pprof/* 与静态资源：纯文本
)

type ctxKey uint8

const (
	ctxKeyState ctxKey = iota
	ctxKeyRequestID
	ctxKeyNonce
	ctxKeyHTMLErrorRenderer
)

// RequestState 是一次请求的可变元数据，供中间件与下游（#43 路由元数据/处理器）
// 通过上下文安全地共享，避免使用原始路径或查询串作为日志/指标标签。
type RequestState struct {
	mu sync.RWMutex

	requestID string
	surface   Surface
	routeID   string
	routePath string
	outcome   string
	errorCode string
	actorType string
	actorID   string
	module    string

	skipAccessLog     bool
	skipMetrics       bool
	streaming         bool
	nonRoutine        bool
	bodyLimitOverride bool
	bodyTooLarge      bool

	inFlightRelease func()
}

func newRequestState(requestID string, surface Surface) *RequestState {
	return &RequestState{requestID: requestID, surface: surface}
}

func withRequestState(ctx context.Context, state *RequestState, id string) context.Context {
	ctx = context.WithValue(ctx, ctxKeyState, state)
	return context.WithValue(ctx, ctxKeyRequestID, id)
}

// StateFromContext 返回请求状态；未经过中间件时为 nil。
func StateFromContext(ctx context.Context) *RequestState {
	if ctx == nil {
		return nil
	}
	st, _ := ctx.Value(ctxKeyState).(*RequestState)
	return st
}

// SetSurface 设置响应面（#43 在路由匹配后调用可用于覆盖默认检测）。
func (s *RequestState) SetSurface(surface Surface) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.surface = surface
	s.mu.Unlock()
}

// Surface 返回当前响应面。
func (s *RequestState) Surface() Surface {
	if s == nil {
		return SurfaceUnknown
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.surface
}

// SetRoute 设置已注册路由 ID 与路径模板；不得传入未匹配的原始请求路径。
func (s *RequestState) SetRoute(id, pathTemplate string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.routeID = id
	s.routePath = pathTemplate
	s.mu.Unlock()
}

// RouteID 返回注册路由 ID（未设置时为空）。
func (s *RequestState) RouteID() string {
	if s == nil {
		return ""
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.routeID
}

// RoutePath 返回路由模板（未设置时为空）。
func (s *RequestState) RoutePath() string {
	if s == nil {
		return ""
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.routePath
}

// SetOutcome 设置固定小集合结果（如 success/denied/rate_limited/panic）。
func (s *RequestState) SetOutcome(outcome string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.outcome = outcome
	s.mu.Unlock()
}

func (s *RequestState) outcomeValue() string {
	if s == nil {
		return ""
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.outcome
}

// SetErrorCode 设置稳定错误码（不得包含内部错误文案/堆栈/SQL）。
func (s *RequestState) SetErrorCode(code string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.errorCode = code
	s.mu.Unlock()
}

func (s *RequestState) errorCodeValue() string {
	if s == nil {
		return ""
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.errorCode
}

// SetActor 设置 actor 摘要字段（仅内部 ID，禁止邮箱/令牌等秘密）。
func (s *RequestState) SetActor(actorType, actorID string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.actorType = actorType
	s.actorID = actorID
	s.mu.Unlock()
}

func (s *RequestState) actorValues() (string, string) {
	if s == nil {
		return "", ""
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.actorType, s.actorID
}

// SetModule 设置模块键（modules.*，若适用）。
func (s *RequestState) SetModule(module string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.module = module
	s.mu.Unlock()
}

func (s *RequestState) moduleValue() string {
	if s == nil {
		return ""
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.module
}

// SetSkipAccessLog 跳过常规成功访问 INFO 日志（失败仍会记录 WARN/ERROR）。
func (s *RequestState) SetSkipAccessLog(skip bool) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.skipAccessLog = skip
	s.mu.Unlock()
}

func (s *RequestState) skipAccessLogValue() bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.skipAccessLog
}

// SetSkipMetrics 将请求排除出 HTTP 指标（探针、静态资源、SSE/WS/日志流等）。
// 置 true 时同步释放已计入的在途请求数（幂等）。
func (s *RequestState) SetSkipMetrics(skip bool) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.skipMetrics = skip
	s.mu.Unlock()
	if skip {
		s.releaseInFlight()
	}
}

func (s *RequestState) skipMetricsValue() bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.skipMetrics
}

// SetStreaming 标记长连接（SSE/WS/日志流）：不计请求计数/时延/在途指标。
// 置 true 时立即幂等释放在途计数，确保长连接阻塞期间 gauge 不保持为 1。
func (s *RequestState) SetStreaming(streaming bool) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.streaming = streaming
	s.mu.Unlock()
	if streaming {
		s.releaseInFlight()
	}
}

// attachInFlight 记录释放回调（由 Metrics 中间件在 Inc 后登记）。
func (s *RequestState) attachInFlight(release func()) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.inFlightRelease = release
	s.mu.Unlock()
}

// releaseInFlight 幂等释放已计入的在途请求计数。
func (s *RequestState) releaseInFlight() {
	if s == nil {
		return
	}
	s.mu.Lock()
	fn := s.inFlightRelease
	s.inFlightRelease = nil
	s.mu.Unlock()
	if fn != nil {
		fn()
	}
}

func (s *RequestState) streamingValue() bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.streaming
}

// MarkBodyLimitOverride 标记当前路由声明了独立请求体上限（例如头像 multipart）。
func (s *RequestState) MarkBodyLimitOverride() {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.bodyLimitOverride = true
	s.mu.Unlock()
}

func (s *RequestState) bodyLimitOverrideValue() bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.bodyLimitOverride
}

// MarkRequestBodyTooLarge 标记表单解析过程中遇到请求体超限（MaxBytesError）。
// 网关据此把超限从 CSRF 403 中分离，交由端点渲染本地化 413 响应面。
func (s *RequestState) MarkRequestBodyTooLarge() {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.bodyTooLarge = true
	s.mu.Unlock()
}

// BodyLimitOverridden 报告当前路由是否声明了独立请求体上限。
func BodyLimitOverridden(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	return StateFromContext(ctx).bodyLimitOverrideValue()
}

// RequestBodyTooLarge 报告当前请求已检测到请求体超限。
func RequestBodyTooLarge(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	st := StateFromContext(ctx)
	if st == nil {
		return false
	}
	st.mu.RLock()
	defer st.mu.RUnlock()
	return st.bodyTooLarge
}

// MarkNonRoutine 标记安全/失败/降级等非例行结果，访问日志永不采样。
func (s *RequestState) MarkNonRoutine() {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.nonRoutine = true
	s.mu.Unlock()
}

func (s *RequestState) nonRoutineValue() bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.nonRoutine
}

func (s *RequestState) setRequestID(id string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.requestID = id
	s.mu.Unlock()
}

func (s *RequestState) currentRequestID() string {
	if s == nil {
		return ""
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.requestID
}

// RequestID 返回当前请求的 UUIDv7 请求 ID；未经过中间件时为空。
func RequestID(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	if st, _ := ctx.Value(ctxKeyState).(*RequestState); st != nil {
		return st.currentRequestID()
	}
	id, _ := ctx.Value(ctxKeyRequestID).(string)
	return id
}

// NewRequestID 生成新的 UUIDv7 请求 ID；随机源失败时返回 FallbackRequestID。
func NewRequestID() string {
	id, err := core.NewUUIDv7()
	if err != nil {
		return FallbackRequestID
	}
	return id.String()
}

func (e *middlewareEnv) generateRequestID() (string, error) {
	id, err := e.gen.Generate()
	if err != nil {
		return "", err
	}
	return id.String(), nil
}

// AdoptInboundRequestID 供内部转发在内部令牌校验通过后调用：合法 UUIDv7 的
// X-Request-Id 被透传保留，非法/缺失值重新生成；同步更新响应头与请求状态。
// 外部请求绝不调用本函数（默认忽略客户端传入头并覆盖）。
func AdoptInboundRequestID(w http.ResponseWriter, r *http.Request) (string, bool) {
	raw := ""
	if r != nil {
		raw = r.Header.Get(RequestIDHeader)
	}
	adopted := false
	id := ""
	if core.ValidateUUIDv7(raw) {
		id = raw
		adopted = true
	} else {
		if genID, err := core.NewUUIDv7(); err == nil {
			id = genID.String()
		} else {
			id = FallbackRequestID
		}
	}
	if r != nil {
		if st := StateFromContext(r.Context()); st != nil {
			st.setRequestID(id)
		}
	}
	if w != nil {
		w.Header().Set(RequestIDHeader, id)
	}
	return id, adopted
}

type nonceReader interface {
	Read([]byte) (int, error)
}

func newNonce(reader nonceReader) (string, error) {
	var b [16]byte
	if _, err := io.ReadFull(reader, b[:]); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b[:]), nil
}

// DetectSurface 在 #43 路由元数据可用前按路径前缀推导响应面。
// /api/v1 与 /internal/* 为 API 外壳；探针/指标/pprof/静态为纯文本；其余为 HTML。
func DetectSurface(r *http.Request) Surface {
	if r == nil || r.URL == nil {
		return SurfaceHTML
	}
	p := r.URL.Path
	switch {
	case p == "/health" || p == "/ready" || p == "/metrics",
		p == "/debug/pprof" || strings.HasPrefix(p, "/debug/pprof/"),
		p == "/static" || strings.HasPrefix(p, "/static/"):
		return SurfaceProbe
	case strings.HasPrefix(p, "/api/"), strings.HasPrefix(p, "/internal/"),
		p == "/files", strings.HasPrefix(p, "/files/"):
		return SurfaceAPI
	default:
		return SurfaceHTML
	}
}

func surfaceOf(r *http.Request) Surface {
	if r != nil {
		if st := StateFromContext(r.Context()); st != nil {
			if s := st.Surface(); s != SurfaceUnknown {
				return s
			}
		}
	}
	return DetectSurface(r)
}

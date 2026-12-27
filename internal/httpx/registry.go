package httpx

import (
	"bufio"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"

	"github.com/imleafz/containix/internal/core"
)

// RegistryOptions 配置路由注册表与路由网关。
type RegistryOptions struct {
	Logger       *slog.Logger
	PublicOrigin string
	Services     GateServices
}

// Registry 是 #43 统一的只读路由注册表与请求分发器：
//   - 唯一业务路由注册入口：Register/RegisterEnabled 仅接受通过 Validate 的 RouteMeta，
//     重复 id/operation_id/(method, 路径模板形状) 或非法元数据立即返回错误（启动 fail-closed）；
//   - 路由匹配优先按路径特异性（字面段优先于单段参数），在匹配路径中再按方法选择；
//     未显式注册 HEAD 的 GET 路由隐式服务 HEAD（/metrics 与 /debug/pprof/ 等
//     ops_token 探针保持既有 405 语义），显式 HEAD 优先；
//   - 路由匹配后按固定顺序执行：模块门控 → 阶段一限流 → 认证 → CSRF/Origin →
//     阶段二限流 → 授权 → elevation → handler；
//   - Snapshot/Lookup 暴露只读元数据供 /access-surface、测试、OpenAPI 生成与文档使用。
type Registry struct {
	env *gateEnv

	mu            sync.RWMutex
	routes        []*routeEntry
	byID          map[string]*routeEntry
	byOp          map[string]*routeEntry
	byMethodShape map[string]*routeEntry
}

type pathSegment struct {
	literal string
	param   string
}

type routeEntry struct {
	meta    RouteMeta
	handler http.Handler
	enabled func(*http.Request) bool

	segments []pathSegment
	isPrefix bool
	prefix   string
}

// NewRegistry 构造空注册表；opts.Services 默认全部未注入（认证/授权/模块门控 fail-closed）。
func NewRegistry(opts RegistryOptions) *Registry {
	return &Registry{
		env:           newGateEnv(opts),
		byID:          map[string]*routeEntry{},
		byOp:          map[string]*routeEntry{},
		byMethodShape: map[string]*routeEntry{},
	}
}

// Register 校验并注册一条路由；任何元数据非法、重复或 handler 为空都返回错误。
func (r *Registry) Register(meta RouteMeta, handler http.Handler) error {
	return r.register(meta, nil, handler)
}

// RegisterEnabled 注册带启用谓词的路由。enabled 返回 false 的条目按未注册路由
// 处理（404，在认证/限流之前），用于未配置令牌或默认关闭的运维端点。
func (r *Registry) RegisterEnabled(meta RouteMeta, enabled func(*http.Request) bool, handler http.Handler) error {
	if enabled == nil {
		return fmt.Errorf("%w: %s: enabled predicate must not be nil", ErrInvalidRouteMeta, meta.ID)
	}
	return r.register(meta, enabled, handler)
}

func (r *Registry) register(meta RouteMeta, enabled func(*http.Request) bool, handler http.Handler) error {
	if r == nil {
		return errors.New("httpx: nil registry")
	}
	if err := meta.Validate(); err != nil {
		return err
	}
	if handler == nil {
		return fmt.Errorf("%w: %s: handler must not be nil", ErrInvalidRouteMeta, meta.ID)
	}
	segments, isPrefix, prefix, err := compilePath(meta)
	if err != nil {
		return err
	}
	metaCopy := meta.Clone()

	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.byID[metaCopy.ID]; exists {
		return fmt.Errorf("%w: duplicate route id %q", ErrDuplicateRouteMeta, metaCopy.ID)
	}
	if metaCopy.OperationID != "" {
		if _, exists := r.byOp[metaCopy.OperationID]; exists {
			return fmt.Errorf("%w: duplicate operation_id %q", ErrDuplicateRouteMeta, metaCopy.OperationID)
		}
	}
	// 同一方法 + 归一化路径形状（{id} 与 {itemId} 视为同一路径模板）冲突拒绝；
	// 字面段与参数段形状不同，允许共存并优先匹配更具体的字面路径。
	shapeKey := metaCopy.Method + " " + NormalizePathTemplate(metaCopy.Path)
	if _, exists := r.byMethodShape[shapeKey]; exists {
		return fmt.Errorf("%w: duplicate or conflicting method+path template %q", ErrDuplicateRouteMeta, shapeKey)
	}
	entry := &routeEntry{
		meta:     metaCopy,
		handler:  handler,
		enabled:  enabled,
		segments: segments,
		isPrefix: isPrefix,
		prefix:   prefix,
	}
	r.routes = append(r.routes, entry)
	r.byID[metaCopy.ID] = entry
	if metaCopy.OperationID != "" {
		r.byOp[metaCopy.OperationID] = entry
	}
	r.byMethodShape[shapeKey] = entry
	return nil
}

// NormalizePathTemplate 将路径模板中的参数段归一化为 {}，用于冲突检测与
// OpenAPI 操作（method + 归一化路径模板）双向一致性校验（API 契约 §7.2 条件 3）。
func NormalizePathTemplate(path string) string {
	if path == "/" || path == "/debug/pprof/" {
		return path
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for i, part := range parts {
		if strings.HasPrefix(part, "{") && strings.HasSuffix(part, "}") {
			parts[i] = "{}"
		}
	}
	return "/" + strings.Join(parts, "/")
}

func compilePath(meta RouteMeta) ([]pathSegment, bool, string, error) {
	if meta.Path == "/" {
		return nil, false, "", nil
	}
	if meta.Path == "/debug/pprof/" {
		return nil, true, meta.Path, nil
	}
	raw := strings.TrimPrefix(meta.Path, "/")
	parts := strings.Split(raw, "/")
	segments := make([]pathSegment, 0, len(parts))
	for _, part := range parts {
		if strings.HasPrefix(part, "{") && strings.HasSuffix(part, "}") {
			segments = append(segments, pathSegment{param: part[1 : len(part)-1]})
		} else {
			segments = append(segments, pathSegment{literal: part})
		}
	}
	return segments, false, "", nil
}

// Snapshot 返回按 id 排序的只读路由元数据深拷贝。
func (r *Registry) Snapshot() []RouteMeta {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]RouteMeta, 0, len(r.routes))
	for _, entry := range r.routes {
		out = append(out, entry.meta.Clone())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Lookup 按路由 id 返回元数据拷贝。
func (r *Registry) Lookup(id string) (RouteMeta, bool) {
	if r == nil {
		return RouteMeta{}, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	entry, ok := r.byID[id]
	if !ok {
		return RouteMeta{}, false
	}
	return entry.meta.Clone(), true
}

// LookupOperation 按 operation_id 返回元数据拷贝。
func (r *Registry) LookupOperation(operationID string) (RouteMeta, bool) {
	if r == nil || operationID == "" {
		return RouteMeta{}, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	entry, ok := r.byOp[operationID]
	if !ok {
		return RouteMeta{}, false
	}
	return entry.meta.Clone(), true
}

// Len 返回已注册路由数量。
func (r *Registry) Len() int {
	if r == nil {
		return 0
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.routes)
}

type pathMatch struct {
	entry       *routeEntry
	params      map[string]string
	specificity int
}

// ServeHTTP 匹配路径/方法并执行路由网关链；未注册路径/方法返回 404/405。
func (r *Registry) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if r == nil {
		WriteError(w, req, core.New(core.CodeNotFound), RequestID(req.Context()))
		return
	}
	pathMatches := r.matchPath(req)
	if len(pathMatches) == 0 {
		WriteError(w, req, core.New(core.CodeNotFound), RequestID(req.Context()))
		return
	}

	// 先过滤启用谓词：禁用条目按未注册路由处理（404，而非 405）。
	active := make([]pathMatch, 0, len(pathMatches))
	for _, m := range pathMatches {
		if m.entry.enabled != nil && !m.entry.enabled(req) {
			continue
		}
		active = append(active, m)
	}
	if len(active) == 0 {
		WriteError(w, req, core.New(core.CodeNotFound), RequestID(req.Context()))
		return
	}
	// active 已按路径特异性降序、id 升序排序。

	var chosen *pathMatch
	if req.Method == http.MethodHead {
		// 显式 HEAD 优先。
		for i := range active {
			if active[i].entry.meta.Method == http.MethodHead {
				chosen = &active[i]
				break
			}
		}
		// 未显式注册 HEAD 时映射到同路径 GET（ops_token 探针 /metrics 与 pprof 除外）。
		if chosen == nil {
			for i := range active {
				if active[i].entry.meta.Method == http.MethodGet && implicitHeadAllowed(active[i].entry.meta) {
					chosen = &active[i]
					break
				}
			}
		}
	} else {
		for i := range active {
			if active[i].entry.meta.Method == req.Method {
				chosen = &active[i]
				break
			}
		}
	}
	if chosen == nil {
		methods := collectAllowedMethods(active)
		// 405 响应面取最具体路径的首个元数据，保证与已注册路径一致。
		meta := active[0].entry.meta
		setMatchedState(req, meta)
		WriteError(w, req, core.New(core.CodeMethodNotAllowed, core.WithAllow(methods...)), RequestID(req.Context()))
		return
	}

	meta := chosen.entry.meta
	setMatchedState(req, meta)
	if st := StateFromContext(req.Context()); st != nil {
		st.SetSurface(meta.ResponseSurface())
	}
	ctx := contextWithRouteMeta(req.Context(), meta)
	ctx = contextWithServices(ctx, r.env.services)
	ctx = contextWithOriginPolicy(ctx, r.env.origin)
	req = req.WithContext(ctx)
	for name, value := range chosen.params {
		req.SetPathValue(name, value)
	}
	wrapped := w
	if req.Method == http.MethodHead {
		wrapped = &headResponseWriter{ResponseWriter: w}
	}
	r.env.serve(wrapped, req, meta, chosen.entry.handler)
}

func implicitHeadAllowed(meta RouteMeta) bool {
	if meta.Method != http.MethodGet {
		return false
	}
	// /metrics 与 /debug/pprof/* 等 ops_token 探针保持仅 GET 的既有 405 Allow 语义。
	return meta.Surface != MetaSurfaceProbe || meta.Auth != MetaAuthOpsToken
}

func collectAllowedMethods(active []pathMatch) []string {
	seen := map[string]bool{}
	methods := make([]string, 0, len(active)+1)
	add := func(method string) {
		if !seen[method] {
			seen[method] = true
			methods = append(methods, method)
		}
	}
	for _, m := range active {
		meta := m.entry.meta
		add(meta.Method)
		if implicitHeadAllowed(meta) {
			add(http.MethodHead)
		}
	}
	sort.Slice(methods, func(i, j int) bool { return methodOrder(methods[i]) < methodOrder(methods[j]) })
	return methods
}

// headResponseWriter 为隐式 HEAD 请求丢弃响应体，同时保留状态码与响应头。
type headResponseWriter struct {
	http.ResponseWriter
	wroteHeader bool
}

func (w *headResponseWriter) WriteHeader(code int) {
	if w.wroteHeader {
		return
	}
	w.wroteHeader = true
	w.ResponseWriter.WriteHeader(code)
}

func (w *headResponseWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return len(p), nil
}

func (w *headResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *headResponseWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *headResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := w.ResponseWriter.(http.Hijacker); ok {
		return h.Hijack()
	}
	return nil, nil, http.ErrNotSupported
}

func (w *headResponseWriter) Push(target string, opts *http.PushOptions) error {
	if p, ok := w.ResponseWriter.(http.Pusher); ok {
		return p.Push(target, opts)
	}
	return http.ErrNotSupported
}

func setMatchedState(req *http.Request, meta RouteMeta) {
	st := StateFromContext(req.Context())
	if st == nil {
		return
	}
	st.SetSurface(meta.ResponseSurface())
	st.SetRoute(meta.ID, meta.Path)
	st.SetModule(meta.Module)
}

func methodOrder(method string) int {
	switch method {
	case http.MethodGet:
		return 0
	case http.MethodHead:
		return 1
	case http.MethodPost:
		return 2
	case http.MethodPut:
		return 3
	case http.MethodPatch:
		return 4
	case http.MethodDelete:
		return 5
	default:
		return 99
	}
}

func (r *Registry) matchPath(req *http.Request) []pathMatch {
	path := req.URL.Path
	r.mu.RLock()
	defer r.mu.RUnlock()
	matches := make([]pathMatch, 0, len(r.routes))
	for _, entry := range r.routes {
		params, spec, ok := matchEntry(entry, path)
		if !ok {
			continue
		}
		matches = append(matches, pathMatch{entry: entry, params: params, specificity: spec})
	}
	// 路径特异性优先（字面段多者优先），其次按 id 稳定排序。
	sort.Slice(matches, func(i, j int) bool {
		if matches[i].specificity != matches[j].specificity {
			return matches[i].specificity > matches[j].specificity
		}
		return matches[i].entry.meta.ID < matches[j].entry.meta.ID
	})
	return matches
}

func matchEntry(entry *routeEntry, path string) (map[string]string, int, bool) {
	if entry.isPrefix {
		if strings.HasPrefix(path, entry.prefix) {
			return nil, 0, true
		}
		return nil, 0, false
	}
	if len(entry.segments) == 0 {
		if path == "/" {
			return nil, 0, true
		}
		return nil, 0, false
	}
	if path == "/" || !strings.HasPrefix(path, "/") {
		return nil, 0, false
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if len(parts) != len(entry.segments) {
		return nil, 0, false
	}
	var params map[string]string
	spec := 0
	for i, seg := range entry.segments {
		part := parts[i]
		if seg.param != "" {
			if part == "" {
				return nil, 0, false
			}
			if params == nil {
				params = map[string]string{}
			}
			params[seg.param] = part
			continue
		}
		if part != seg.literal {
			return nil, 0, false
		}
		spec++
	}
	return params, spec, true
}

func asCoreError(err error, fallback *core.Error) *core.Error {
	if appErr, ok := core.AsError(err); ok {
		return appErr
	}
	if fallback == nil {
		return core.New(core.CodeForbidden)
	}
	return fallback
}

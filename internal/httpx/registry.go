package httpx

import (
	"errors"
	"fmt"
	"log/slog"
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
//     重复 id/operation_id/(method,path) 或非法元数据立即返回错误（启动 fail-closed）；
//   - 路由匹配后按固定顺序执行：模块门控 → 阶段一限流 → 认证 → CSRF/Origin →
//     阶段二限流 → 授权 → elevation → handler；
//   - Snapshot/Lookup 暴露只读元数据供 /access-surface、测试、OpenAPI 生成与文档使用。
type Registry struct {
	env *gateEnv

	mu           sync.RWMutex
	routes       []*routeEntry
	byID         map[string]*routeEntry
	byOp         map[string]*routeEntry
	byMethodPath map[string]*routeEntry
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
		env:          newGateEnv(opts),
		byID:         map[string]*routeEntry{},
		byOp:         map[string]*routeEntry{},
		byMethodPath: map[string]*routeEntry{},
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
	methodPathKey := metaCopy.Method + " " + metaCopy.Path
	if _, exists := r.byMethodPath[methodPathKey]; exists {
		return fmt.Errorf("%w: duplicate method+path %q", ErrDuplicateRouteMeta, methodPathKey)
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
	r.byMethodPath[methodPathKey] = entry
	return nil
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

	var chosen *pathMatch
	for i := range active {
		if active[i].entry.meta.Method == req.Method {
			chosen = &active[i]
			break
		}
	}
	if chosen == nil {
		methods := make([]string, 0, len(active))
		seen := map[string]bool{}
		for _, m := range active {
			method := m.entry.meta.Method
			if !seen[method] {
				seen[method] = true
				methods = append(methods, method)
			}
		}
		sort.Slice(methods, func(i, j int) bool {
			return methodOrder(methods[i]) < methodOrder(methods[j])
		})
		// 405 响应面取该路径首个方法元数据的访问面，保证与已注册路径一致。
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
	r.env.serve(w, req, meta, chosen.entry.handler)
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
	var best []pathMatch
	maxSpec := -1
	entries := r.routes
	// 先按 id 排序副本保证匹配确定性（同特异性路径冲突时稳定选择）。
	ordered := make([]*routeEntry, len(entries))
	copy(ordered, entries)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].meta.ID < ordered[j].meta.ID })
	for _, entry := range ordered {
		params, spec, ok := matchEntry(entry, path)
		if !ok {
			continue
		}
		if spec > maxSpec {
			maxSpec = spec
			best = best[:0]
		}
		if spec == maxSpec {
			best = append(best, pathMatch{entry: entry, params: params, specificity: spec})
		}
	}
	return best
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

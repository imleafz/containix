package fakek8s

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	maxAuditBody        = 1 << 20
	maxRequestBodyBytes = 4 << 20
)

type resourceDef struct {
	Group      string
	Version    string
	Resource   string
	Singular   string
	Kind       string
	ListKind   string
	Namespaced bool
	HasStatus  bool
	HasScale   bool
}

func (d *resourceDef) apiVersion() string {
	if d.Group == "" {
		return d.Version
	}
	return d.Group + "/" + d.Version
}

func (d *resourceDef) key() string {
	return d.Group + "|" + d.Version + "|" + d.Resource
}

func (d *resourceDef) qualifiedResource() string {
	if d.Group == "" {
		return d.Resource
	}
	return d.Resource + "." + d.Group
}

func (d *resourceDef) gvk() string {
	return d.apiVersion() + "/" + d.Kind
}

type groupInfo struct {
	Group    string
	Versions []string
}

type catalog struct {
	byGV   map[string][]*resourceDef // "v1" / "apps/v1"
	byKey  map[string]*resourceDef   // group|version|resource
	byGVK  map[string]*resourceDef
	groups []groupInfo
}

func buildCatalog() *catalog {
	c := &catalog{
		byGV:  map[string][]*resourceDef{},
		byKey: map[string]*resourceDef{},
		byGVK: map[string]*resourceDef{},
	}
	add := func(group, version, resource, singular, kind, listKind string, namespaced, status, scale bool) {
		d := &resourceDef{
			Group: group, Version: version, Resource: resource, Singular: singular,
			Kind: kind, ListKind: listKind, Namespaced: namespaced, HasStatus: status, HasScale: scale,
		}
		gv := d.apiVersion()
		c.byGV[gv] = append(c.byGV[gv], d)
		c.byKey[d.key()] = d
		c.byGVK[d.gvk()] = d
	}
	// core v1
	add("", "v1", "namespaces", "namespace", "Namespace", "NamespaceList", false, true, false)
	add("", "v1", "pods", "pod", "Pod", "PodList", true, true, false)
	add("", "v1", "services", "service", "Service", "ServiceList", true, true, false)
	add("", "v1", "configmaps", "configmap", "ConfigMap", "ConfigMapList", true, false, false)
	add("", "v1", "secrets", "secret", "Secret", "SecretList", true, false, false)
	add("", "v1", "serviceaccounts", "serviceaccount", "ServiceAccount", "ServiceAccountList", true, false, false)
	add("", "v1", "persistentvolumes", "persistentvolume", "PersistentVolume", "PersistentVolumeList", false, true, false)
	add("", "v1", "persistentvolumeclaims", "persistentvolumeclaim", "PersistentVolumeClaim", "PersistentVolumeClaimList", true, true, false)
	// apps/v1
	add("apps", "v1", "deployments", "deployment", "Deployment", "DeploymentList", true, true, true)
	add("apps", "v1", "statefulsets", "statefulset", "StatefulSet", "StatefulSetList", true, true, true)
	add("apps", "v1", "daemonsets", "daemonset", "DaemonSet", "DaemonSetList", true, true, false)
	add("apps", "v1", "replicasets", "replicaset", "ReplicaSet", "ReplicaSetList", true, true, true)
	// batch/v1
	add("batch", "v1", "jobs", "job", "Job", "JobList", true, true, false)
	add("batch", "v1", "cronjobs", "cronjob", "CronJob", "CronJobList", true, true, false)
	// networking.k8s.io/v1
	add("networking.k8s.io", "v1", "ingresses", "ingress", "Ingress", "IngressList", true, true, false)
	// rbac.authorization.k8s.io/v1
	add("rbac.authorization.k8s.io", "v1", "roles", "role", "Role", "RoleList", true, false, false)
	add("rbac.authorization.k8s.io", "v1", "rolebindings", "rolebinding", "RoleBinding", "RoleBindingList", true, false, false)
	add("rbac.authorization.k8s.io", "v1", "clusterroles", "clusterrole", "ClusterRole", "ClusterRoleList", false, false, false)
	add("rbac.authorization.k8s.io", "v1", "clusterrolebindings", "clusterrolebinding", "ClusterRoleBinding", "ClusterRoleBindingList", false, false, false)
	c.groups = []groupInfo{
		{Group: "apps", Versions: []string{"v1"}},
		{Group: "batch", Versions: []string{"v1"}},
		{Group: "networking.k8s.io", Versions: []string{"v1"}},
		{Group: "rbac.authorization.k8s.io", Versions: []string{"v1"}},
	}
	sort.Slice(c.groups, func(i, j int) bool { return c.groups[i].Group < c.groups[j].Group })
	return c
}

var defaultCatalog = buildCatalog()

type objectRef struct {
	def       *resourceDef
	namespace string
	name      string
}

type watchRecord struct {
	rv        int64
	ref       objectRef
	typ       string
	object    map[string]any
	oldObject map[string]any // MODIFIED 前的对象快照（用于按 resourceVersion 重建选择器状态）
}

type watcher struct {
	def           *resourceDef
	namespace     string
	labelSelector string
	fieldSelector string
	label         func(map[string]any) bool
	field         func(map[string]any) bool
	// matched 跟踪带选择器 watcher 当前已匹配对象（受 Server.mu 保护），
	// 用于对象变为不匹配时合成 DELETED 事件。
	matched map[objectRef]map[string]any
	ch      chan watchRecord
	done    chan struct{}
	once    sync.Once
}

func (w *watcher) stop() {
	w.once.Do(func() { close(w.done) })
}

type podLogLine struct {
	text string
	at   time.Time
}

type podLogState struct {
	lines    []podLogLine
	previous []podLogLine
}

type config struct {
	version        string
	now            func() time.Time
	token          string
	objects        []map[string]any
	execEcho       bool
	execGreeting   []byte
	execMaxMessage int
	noDefaultNS    bool
}

// Option 配置假 Kubernetes API server。
type Option func(*config)

// WithVersion 设置 /version 的 gitVersion（默认 v1.35.0）。
func WithVersion(v string) Option {
	return func(c *config) { c.version = v }
}

// WithClock 注入时间源。
func WithClock(now func() time.Time) Option {
	return func(c *config) {
		if now != nil {
			c.now = now
		}
	}
}

// WithToken 要求所有 API 请求携带 Authorization: Bearer <token>（默认不鉴权）。
func WithToken(token string) Option {
	return func(c *config) { c.token = token }
}

// WithObjects 预置对象（按 apiVersion/kind/metadata.name/namespace 推断资源）。
func WithObjects(objs ...map[string]any) Option {
	return func(c *config) { c.objects = append(c.objects, objs...) }
}

// WithoutDefaultNamespaces 不预置 default/kube-system 命名空间。
func WithoutDefaultNamespaces() Option {
	return func(c *config) { c.noDefaultNS = true }
}

// WithExecEcho 控制 pod exec WebSocket 是否把 stdin 回显到 stdout（默认 true）。
func WithExecEcho(v bool) Option {
	return func(c *config) { c.execEcho = v }
}

// WithExecGreeting 设置 exec 连接建立后通过 stdout 发送的初始数据。
func WithExecGreeting(s string) Option {
	return func(c *config) { c.execGreeting = []byte(s) }
}

// WithExecMaxMessageBytes 设置 exec WebSocket 单条完整消息（含跨分片重组）
// 最大字节数（默认 4 MiB）；超过时发送 1009 关闭帧并断开。
func WithExecMaxMessageBytes(n int) Option {
	return func(c *config) {
		if n > 0 {
			c.execMaxMessage = n
		}
	}
}

// Server 是线程安全的假 Kubernetes API server。
type Server struct {
	defs           *catalog
	version        string
	major          string
	minor          string
	now            func() time.Time
	token          string
	execEcho       bool
	execGreeting   []byte
	execMaxMessage int

	mu           sync.Mutex
	objects      map[objectRef]map[string]any
	rv           int64
	seq          int64
	watchers     map[*watcher]struct{}
	history      []watchRecord
	logs         map[string]*podLogState
	logWaiters   map[string]chan struct{}
	requests     []RequestRecord
	faults       []*faultState
	customRoutes []customRoute
	hijacked     map[net.Conn]struct{}
	closed       bool
	closeCh      chan struct{}
	closeOnce    sync.Once
}

// New 构造假 Kubernetes API server。
func New(opts ...Option) *Server {
	cfg := config{
		version:        "v1.35.0",
		now:            time.Now,
		execEcho:       true,
		execMaxMessage: 4 << 20,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.version == "" {
		cfg.version = "v1.35.0"
	}
	major, minor := parseKubeVersion(cfg.version)
	s := &Server{
		defs:           defaultCatalog,
		version:        cfg.version,
		major:          major,
		minor:          minor,
		now:            cfg.now,
		token:          cfg.token,
		execEcho:       cfg.execEcho,
		execGreeting:   cfg.execGreeting,
		execMaxMessage: cfg.execMaxMessage,
		objects:        map[objectRef]map[string]any{},
		watchers:       map[*watcher]struct{}{},
		logs:           map[string]*podLogState{},
		logWaiters:     map[string]chan struct{}{},
		hijacked:       map[net.Conn]struct{}{},
		closeCh:        make(chan struct{}),
	}
	if !cfg.noDefaultNS {
		for _, ns := range []string{"default", "kube-system"} {
			obj := map[string]any{
				"apiVersion": "v1",
				"kind":       "Namespace",
				"metadata": map[string]any{
					"name": ns,
					"labels": map[string]any{
						"kubernetes.io/metadata.name": ns,
					},
				},
				"spec":   map[string]any{},
				"status": map[string]any{"phase": "Active"},
			}
			if err := s.seedObject(obj); err != nil {
				panic("fakek8s: seed default namespace: " + err.Error())
			}
		}
	}
	for _, obj := range cfg.objects {
		if err := s.seedObject(cloneMap(obj)); err != nil {
			panic("fakek8s: seed object: " + err.Error())
		}
	}
	return s
}

func parseKubeVersion(v string) (major, minor string) {
	trimmed := strings.TrimPrefix(strings.TrimSpace(v), "v")
	parts := strings.Split(trimmed, ".")
	if len(parts) >= 2 {
		return parts[0], strings.TrimRight(parts[1], "+")
	}
	return "1", "35"
}

// seedObject 在构造阶段直接写入对象（不要求 resourceVersion，不产生 watch 事件）；
// 对象缺少的 metadata 会被补全。
func (s *Server) seedObject(obj map[string]any) error {
	if obj == nil {
		return fmt.Errorf("nil object")
	}
	apiVersion, _ := obj["apiVersion"].(string)
	kind, _ := obj["kind"].(string)
	def := s.defs.byGVK[apiVersion+"/"+kind]
	if def == nil {
		return fmt.Errorf("unknown apiVersion/kind %q/%q", apiVersion, kind)
	}
	meta := ensureMap(obj, "metadata")
	name, _ := meta["name"].(string)
	if name == "" {
		name = fmt.Sprintf("seed-%d", s.seq+1)
		meta["name"] = name
	}
	ns := ""
	if def.Namespaced {
		ns, _ = meta["namespace"].(string)
		if ns == "" {
			ns = "default"
			meta["namespace"] = ns
		}
	} else {
		delete(meta, "namespace")
	}
	if meta["uid"] == nil {
		meta["uid"] = s.newUIDLocked()
	}
	if meta["creationTimestamp"] == nil {
		meta["creationTimestamp"] = s.now().UTC().Format(time.RFC3339)
	}
	if s.rv == 0 {
		s.rv = 1
	}
	meta["resourceVersion"] = strconv.FormatInt(s.nextRVLocked(), 10)
	ref := objectRef{def: def, namespace: ns, name: name}
	s.objects[ref] = cloneMap(obj)
	return nil
}

// Seed 预置对象（在测试运行期也可调用；不产生 watch 事件，已有同名对象被覆盖）。
func (s *Server) Seed(objs ...map[string]any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, obj := range objs {
		if err := s.seedObject(cloneMap(obj)); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) nextRVLocked() int64 {
	s.rv++
	return s.rv
}

func (s *Server) newUIDLocked() string {
	s.seq++
	sum := sha256.Sum256([]byte(fmt.Sprintf("fakek8s-uid-%d", s.seq)))
	h := hex.EncodeToString(sum[:16])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

func (s *Server) newSuffixLocked() string {
	s.seq++
	sum := sha256.Sum256([]byte(fmt.Sprintf("fakek8s-suffix-%d", s.seq)))
	return hex.EncodeToString(sum[:3])[:5]
}

func cloneValue(v any) any {
	switch val := v.(type) {
	case map[string]any:
		return cloneMap(val)
	case []any:
		out := make([]any, len(val))
		for i := range val {
			out[i] = cloneValue(val[i])
		}
		return out
	default:
		return val
	}
}

func cloneMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = cloneValue(v)
	}
	return out
}

func ensureMap(parent map[string]any, key string) map[string]any {
	if existing, ok := parent[key].(map[string]any); ok {
		return existing
	}
	created := map[string]any{}
	parent[key] = created
	return created
}

// Handler 返回可挂载的 HTTP handler。
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(s.serveHTTP)
}

// Handle 注册自定义路由（在鉴权、审计、故障注入之后执行；先注册先匹配）。
// pattern 形如 "GET /custom/path" 或前缀 "/custom/"。
func (s *Server) Handle(pattern string, h http.Handler) {
	method := ""
	prefix := pattern
	if idx := strings.IndexByte(pattern, ' '); idx > 0 {
		method = pattern[:idx]
		prefix = strings.TrimSpace(pattern[idx+1:])
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.customRoutes = append(s.customRoutes, customRoute{method: method, prefix: prefix, handler: h})
}

// HandleFunc 是 Handle 的便捷包装。
func (s *Server) HandleFunc(pattern string, h http.HandlerFunc) {
	s.Handle(pattern, h)
}

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	body, tooLarge, readErr := readBoundedBody(r.Body, maxRequestBodyBytes)
	r.Body = io.NopCloser(bytes.NewReader(body))
	auditBody := body
	truncated := tooLarge
	if len(auditBody) > maxAuditBody {
		auditBody = auditBody[:maxAuditBody]
		truncated = true
	}
	rec := RequestRecord{
		Time:          s.now(),
		Method:        r.Method,
		Path:          r.URL.Path,
		RawQuery:      r.URL.RawQuery,
		Headers:       r.Header.Clone(),
		Body:          append([]byte(nil), auditBody...),
		BodyTruncated: truncated,
	}
	s.mu.Lock()
	s.requests = append(s.requests, rec)
	s.mu.Unlock()

	if s.applyFault(w, r) {
		return
	}
	if s.token != "" && !s.authorized(r) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeStatusError(w, http.StatusUnauthorized, "Unauthorized", "Unauthorized")
		return
	}
	if readErr != nil {
		writeStatusError(w, http.StatusBadRequest, "BadRequest", "failed to read request body")
		return
	}
	if tooLarge {
		writeStatusError(w, http.StatusRequestEntityTooLarge, "RequestEntityTooLarge", "request body too large")
		return
	}
	s.dispatch(w, r)
}

// readBoundedBody 读取至多 limit+1 字节并丢弃超出部分，避免无界请求体占用内存；
// 返回的数据最多为 limit 字节，tooLarge 表示实际请求体超过上限。
func readBoundedBody(rc io.ReadCloser, limit int) (data []byte, tooLarge bool, err error) {
	if rc == nil {
		return nil, false, nil
	}
	defer func() { _ = rc.Close() }()
	data, err = io.ReadAll(io.LimitReader(rc, int64(limit)+1))
	if err != nil {
		return data, false, err
	}
	if len(data) > limit {
		return data[:limit], true, nil
	}
	return data, false, nil
}

func (s *Server) authorized(r *http.Request) bool {
	header := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if len(header) <= len(prefix) || !strings.EqualFold(header[:len(prefix)], prefix) {
		return false
	}
	got := header[len(prefix):]
	return subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) == 1
}

func (s *Server) applyFault(w http.ResponseWriter, r *http.Request) bool {
	// Match 回调在锁外执行，避免用户谓词回调 Server 方法时重入死锁。
	s.mu.Lock()
	snap := append([]*faultState(nil), s.faults...)
	s.mu.Unlock()
	var chosen *faultState
	for _, candidate := range snap {
		if !faultMatches(candidate.fault, r) {
			continue
		}
		s.mu.Lock()
		if candidate.gone {
			s.mu.Unlock()
			continue
		}
		if candidate.remaining > 0 {
			candidate.remaining--
			if candidate.remaining == 0 {
				candidate.gone = true
				for i, cur := range s.faults {
					if cur == candidate {
						s.faults = append(s.faults[:i], s.faults[i+1:]...)
						break
					}
				}
			}
		}
		chosen = candidate
		s.mu.Unlock()
		break
	}
	if chosen == nil {
		return false
	}
	f := chosen.fault
	if f.Delay > 0 {
		timer := time.NewTimer(f.Delay)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-r.Context().Done():
			return true
		}
	}
	if f.Drop {
		panic(http.ErrAbortHandler)
	}
	if f.Status != 0 {
		for k, v := range f.Headers {
			w.Header().Set(k, v)
		}
		ct := f.ContentType
		if ct == "" {
			ct = "application/json"
		}
		w.Header().Set("Content-Type", ct)
		w.WriteHeader(f.Status)
		if f.Body != "" {
			_, _ = io.WriteString(w, f.Body)
			return true
		}
		reason := f.Reason
		if reason == "" {
			reason = "InjectedFailure"
		}
		message := f.Message
		if message == "" {
			message = http.StatusText(f.Status)
		}
		data, _ := json.Marshal(statusObject(f.Status, reason, message, ""))
		_, _ = w.Write(data)
		return true
	}
	return false
}

func faultMatches(f Fault, r *http.Request) bool {
	if f.Method != "" && !strings.EqualFold(f.Method, r.Method) {
		return false
	}
	if f.PathPrefix != "" && !strings.HasPrefix(r.URL.Path, f.PathPrefix) {
		return false
	}
	if f.Match != nil && !f.Match(r) {
		return false
	}
	return true
}

// Inject 追加故障规则（Times=0 视为 1；负数无限次）。
func (s *Server) Inject(f Fault) {
	times := f.Times
	if times == 0 {
		times = 1
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.faults = append(s.faults, &faultState{fault: f, remaining: times})
}

// FailNext 让接下来 n 次匹配请求返回 status 的标准 Kubernetes Status 错误。
func (s *Server) FailNext(method, pathPrefix string, n, status int, reason, message string) {
	s.Inject(Fault{Method: method, PathPrefix: pathPrefix, Status: status, Reason: reason, Message: message, Times: n})
}

// DelayNext 让接下来 n 次匹配请求延迟 d 后继续处理。
func (s *Server) DelayNext(method, pathPrefix string, n int, d time.Duration) {
	s.Inject(Fault{Method: method, PathPrefix: pathPrefix, Delay: d, Times: n})
}

// DropNext 让接下来 n 次匹配请求直接断开连接。
func (s *Server) DropNext(method, pathPrefix string, n int) {
	s.Inject(Fault{Method: method, PathPrefix: pathPrefix, Drop: true, Times: n})
}

// ClearFaults 清空故障规则。
func (s *Server) ClearFaults() {
	s.mu.Lock()
	for _, f := range s.faults {
		f.gone = true
	}
	s.faults = nil
	s.mu.Unlock()
}

// Requests 返回请求审计副本。
func (s *Server) Requests() []RequestRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]RequestRecord, len(s.requests))
	for i, rec := range s.requests {
		rec.Headers = rec.Headers.Clone()
		rec.Body = append([]byte(nil), rec.Body...)
		out[i] = rec
	}
	return out
}

// ResetRequests 清空审计记录。
func (s *Server) ResetRequests() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests = nil
}

func (s *Server) dispatch(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	routes := append([]customRoute(nil), s.customRoutes...)
	s.mu.Unlock()
	for _, route := range routes {
		if route.method != "" && !strings.EqualFold(route.method, r.Method) {
			continue
		}
		if customRouteMatches(route.prefix, r.URL.Path) {
			route.handler.ServeHTTP(w, r)
			return
		}
	}
	path := r.URL.Path
	switch path {
	case "/version":
		s.handleVersion(w, r)
		return
	case "/api":
		s.handleAPIVersions(w, r)
		return
	case "/api/v1":
		s.handleAPIResourceList(w, r, "", "v1")
		return
	case "/apis":
		s.handleAPIGroupList(w, r)
		return
	case "/openapi/v2":
		s.handleOpenAPIV2(w, r)
		return
	case "/openapi/v3":
		s.handleOpenAPIV3(w, r)
		return
	case "/healthz", "/livez", "/readyz":
		s.handleHealth(w, r)
		return
	}
	if strings.HasPrefix(path, "/apis/") {
		parts := splitPath(strings.TrimPrefix(path, "/apis/"))
		if len(parts) == 0 {
			writeStatusError(w, http.StatusNotFound, "NotFound", "the server could not find the requested resource")
			return
		}
		group := parts[0]
		if !s.groupExists(group) {
			writeStatusError(w, http.StatusNotFound, "NotFound", "the server could not find the requested resource")
			return
		}
		if len(parts) == 1 {
			s.handleAPIGroup(w, r, group)
			return
		}
		version := parts[1]
		if _, ok := s.defs.byGV[group+"/"+version]; !ok {
			writeStatusError(w, http.StatusNotFound, "NotFound", "the server could not find the requested resource")
			return
		}
		if len(parts) == 2 {
			s.handleAPIResourceList(w, r, group, version)
			return
		}
		s.handleGroupResource(w, r, group, version, parts[2:])
		return
	}
	if strings.HasPrefix(path, "/api/v1/") {
		parts := splitPath(strings.TrimPrefix(path, "/api/v1/"))
		// pod log / exec 子资源先行分流。
		if len(parts) == 5 && parts[0] == "namespaces" && parts[2] == "pods" {
			switch parts[4] {
			case "log":
				s.handlePodLog(w, r, parts[1], parts[3])
				return
			case "exec":
				s.handlePodExec(w, r, parts[1], parts[3])
				return
			}
		}
		s.handleGroupResource(w, r, "", "v1", parts)
		return
	}
	writeStatusError(w, http.StatusNotFound, "NotFound", "the server could not find the requested resource")
}

func splitPath(rest string) []string {
	rest = strings.Trim(rest, "/")
	if rest == "" {
		return nil
	}
	return strings.Split(rest, "/")
}

func customRouteMatches(prefix, path string) bool {
	if prefix == "" || prefix == "/" {
		return true
	}
	if strings.HasSuffix(prefix, "/") {
		return strings.HasPrefix(path, prefix)
	}
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}

func (s *Server) groupExists(group string) bool {
	for _, g := range s.defs.groups {
		if g.Group == group {
			return true
		}
	}
	return false
}

// ---------------- discovery / version ----------------

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeStatusError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "the server does not allow this method on the requested resource")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, "ok")
	}
}

func (s *Server) handleVersion(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeStatusError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "the server does not allow this method on the requested resource")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"major":        s.major,
		"minor":        s.minor,
		"gitVersion":   s.version,
		"gitCommit":    "0000000000000000000000000000000000000000",
		"gitTreeState": "clean",
		"buildDate":    "2026-01-01T00:00:00Z",
		"goVersion":    "go1.27.5",
		"compiler":     "gc",
		"platform":     "linux/amd64",
	})
}

func (s *Server) handleAPIVersions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeStatusError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "the server does not allow this method on the requested resource")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"kind":     "APIVersions",
		"versions": []string{"v1"},
		"serverAddressByClientCIDRs": []map[string]any{
			{"clientCIDR": "0.0.0.0/0", "serverAddress": r.Host},
		},
	})
}

func (s *Server) handleAPIGroupList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeStatusError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "the server does not allow this method on the requested resource")
		return
	}
	groups := make([]map[string]any, 0, len(s.defs.groups))
	for _, g := range s.defs.groups {
		versions := make([]map[string]any, 0, len(g.Versions))
		for _, v := range g.Versions {
			versions = append(versions, map[string]any{"groupVersion": g.Group + "/" + v, "version": v})
		}
		groups = append(groups, map[string]any{
			"name":             g.Group,
			"versions":         versions,
			"preferredVersion": map[string]any{"groupVersion": g.Group + "/" + g.Versions[0], "version": g.Versions[0]},
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"kind": "APIGroupList", "apiVersion": "v1", "groups": groups})
}

func (s *Server) handleAPIGroup(w http.ResponseWriter, r *http.Request, group string) {
	if r.Method != http.MethodGet {
		writeStatusError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "the server does not allow this method on the requested resource")
		return
	}
	for _, g := range s.defs.groups {
		if g.Group != group {
			continue
		}
		versions := make([]map[string]any, 0, len(g.Versions))
		for _, v := range g.Versions {
			versions = append(versions, map[string]any{"groupVersion": g.Group + "/" + v, "version": v})
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"kind":             "APIGroup",
			"apiVersion":       "v1",
			"name":             g.Group,
			"versions":         versions,
			"preferredVersion": map[string]any{"groupVersion": g.Group + "/" + g.Versions[0], "version": g.Versions[0]},
		})
		return
	}
	writeStatusError(w, http.StatusNotFound, "NotFound", "the server could not find the requested resource")
}

func (s *Server) handleAPIResourceList(w http.ResponseWriter, r *http.Request, group, version string) {
	if r.Method != http.MethodGet {
		writeStatusError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "the server does not allow this method on the requested resource")
		return
	}
	gv := version
	if group != "" {
		gv = group + "/" + version
	}
	defs := s.defs.byGV[gv]
	resources := make([]map[string]any, 0, len(defs)+4)
	allVerbs := []string{"create", "delete", "deletecollection", "get", "list", "patch", "update", "watch"}
	for _, d := range defs {
		resources = append(resources, map[string]any{
			"name":         d.Resource,
			"singularName": d.Singular,
			"namespaced":   d.Namespaced,
			"kind":         d.Kind,
			"verbs":        allVerbs,
		})
		if d.HasStatus {
			resources = append(resources, map[string]any{
				"name":         d.Resource + "/status",
				"singularName": "",
				"namespaced":   d.Namespaced,
				"kind":         d.Kind,
				"verbs":        []string{"get", "patch", "update"},
			})
		}
		if d.HasScale {
			resources = append(resources, map[string]any{
				"name":         d.Resource + "/scale",
				"singularName": "",
				"namespaced":   d.Namespaced,
				"kind":         "Scale",
				"group":        "autoscaling",
				"version":      "v1",
				"verbs":        []string{"get", "patch", "update"},
			})
		}
		if d.Group == "" && d.Resource == "pods" {
			resources = append(resources,
				map[string]any{"name": "pods/log", "singularName": "", "namespaced": true, "kind": "Pod", "verbs": []string{"get"}},
				map[string]any{"name": "pods/exec", "singularName": "", "namespaced": true, "kind": "PodExecOptions", "verbs": []string{"create", "get"}},
			)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"kind":         "APIResourceList",
		"apiVersion":   "v1",
		"groupVersion": gv,
		"resources":    resources,
	})
}

func (s *Server) handleOpenAPIV2(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeStatusError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "the server does not allow this method on the requested resource")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"swagger":     "2.0",
		"info":        map[string]any{"title": "Kubernetes", "version": s.version},
		"paths":       map[string]any{},
		"definitions": map[string]any{},
	})
}

func (s *Server) handleOpenAPIV3(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeStatusError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "the server does not allow this method on the requested resource")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"paths": map[string]any{}})
}

// ---------------- JSON / status helpers ----------------

func writeJSON(w http.ResponseWriter, status int, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		writeStatusError(w, http.StatusInternalServerError, "InternalError", "failed to encode response")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

func statusObject(status int, reason, message, detailsName string) map[string]any {
	obj := map[string]any{
		"kind":       "Status",
		"apiVersion": "v1",
		"metadata":   map[string]any{},
		"status":     "Failure",
		"message":    message,
		"reason":     reason,
		"code":       status,
	}
	if detailsName != "" {
		obj["details"] = map[string]any{"name": detailsName}
	}
	return obj
}

func writeStatusError(w http.ResponseWriter, status int, reason, message string) {
	writeJSON(w, status, statusObject(status, reason, message, ""))
}

func writeSuccessStatus(w http.ResponseWriter) {
	writeJSON(w, http.StatusOK, map[string]any{
		"kind":       "Status",
		"apiVersion": "v1",
		"metadata":   map[string]any{},
		"status":     "Success",
		"code":       http.StatusOK,
	})
}

func methodNotAllowed(w http.ResponseWriter) {
	writeStatusError(w, http.StatusMethodNotAllowed, "MethodNotAllowed", "the server does not allow this method on the requested resource")
}

func notFound(w http.ResponseWriter, def *resourceDef, name string) {
	writeStatusError(w, http.StatusNotFound, "NotFound", fmt.Sprintf("%s %q not found", def.qualifiedResource(), name))
}

func alreadyExists(w http.ResponseWriter, def *resourceDef, name string) {
	writeStatusError(w, http.StatusConflict, "AlreadyExists", fmt.Sprintf("%s %q already exists", def.qualifiedResource(), name))
}

func conflictError(w http.ResponseWriter, def *resourceDef, name string) {
	writeStatusError(w, http.StatusConflict, "Conflict", fmt.Sprintf("Operation cannot be fulfilled on %s %q: the object has been modified; please apply your changes to the latest version and try again", def.qualifiedResource(), name))
}

func reviewResourceNotFound(w http.ResponseWriter) {
	writeStatusError(w, http.StatusNotFound, "NotFound", "the server could not find the requested resource")
}

// ---------------- server lifecycle / watch helpers ----------------

// Close 关闭活跃 watch、日志跟随等待与被劫持连接；可重复调用。
func (s *Server) Close() {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		close(s.closeCh)
		for w := range s.watchers {
			w.stop()
		}
		for key, ch := range s.logWaiters {
			close(ch)
			delete(s.logWaiters, key)
		}
		for conn := range s.hijacked {
			_ = conn.Close()
		}
		s.mu.Unlock()
	})
}

// WatcherCount 返回当前活跃 watch 流数量。
func (s *Server) WatcherCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.watchers)
}

// WaitWatchers 等待至少 n 个活跃 watch 流或 ctx 结束。
func (s *Server) WaitWatchers(ctx context.Context, n int) error {
	ticker := time.NewTicker(2 * time.Millisecond)
	defer ticker.Stop()
	for {
		if s.WatcherCount() >= n {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// DisconnectWatches 断开当前全部 watch 流（模拟 apiserver 断线/重启）。
func (s *Server) DisconnectWatches() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for w := range s.watchers {
		w.stop()
	}
}

// ServeTCP 在 httptest TCP 端口上提供假 apiserver；测试结束时自动 Close。
func (s *Server) ServeTCP(t testing.TB) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(func() {
		s.Close()
		srv.Close()
	})
	return srv
}

// ServeTLS 在 httptest TLS 端口上提供假 apiserver（自签证书）。
// 调用方可用 CACertPEM(srv) 获取 CA PEM 写入 kubeconfig。
func (s *Server) ServeTLS(t testing.TB) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(s.Handler())
	srv.StartTLS()
	t.Cleanup(func() {
		s.Close()
		srv.Close()
	})
	return srv
}

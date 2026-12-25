package fakedocker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	maxAuditBody        = 1 << 20 // 审计体中最多保留 1 MiB
	maxRequestBodyBytes = 4 << 20 // 请求体读取上限（超出返回 413）
)

type config struct {
	apiVersion    string
	minAPIVersion string
	serverVersion string
	osType        string
	experimental  bool
	autoEvents    bool
	execEcho      bool
	execGreeting  []byte
	now           func() time.Time
	containers    []Container
	images        []Image
	networks      []Network
	volumes       []Volume
}

// Option 配置假 Docker 服务器。
type Option func(*config)

// WithAPIVersion 设置支持的 Engine API 版本（默认 1.47，如 "1.47"）。
func WithAPIVersion(v string) Option {
	return func(c *config) { c.apiVersion = v }
}

// WithMinAPIVersion 设置支持的最低 Engine API 版本（默认 1.24）。
func WithMinAPIVersion(v string) Option {
	return func(c *config) { c.minAPIVersion = v }
}

// WithServerVersion 设置 /version 返回的 daemon 版本（默认 27.5.1）。
func WithServerVersion(v string) Option {
	return func(c *config) { c.serverVersion = v }
}

// WithOSType 设置 OSType 头与 /version、/info 的 Os 字段（默认 linux）。
func WithOSType(v string) Option {
	return func(c *config) { c.osType = v }
}

// WithExperimental 设置 Docker-Experimental 头与 /version 的 Experimental 字段。
func WithExperimental(v bool) Option {
	return func(c *config) { c.experimental = v }
}

// WithAutoEvents 控制 CRUD 操作是否自动向 /events 发布事件（默认 true）。
func WithAutoEvents(v bool) Option {
	return func(c *config) { c.autoEvents = v }
}

// WithClock 注入时间源（事件时间、容器/镜像创建时间等）。
func WithClock(now func() time.Time) Option {
	return func(c *config) { c.now = now }
}

// WithContainers 预置容器（含日志/挂载/网络）。
func WithContainers(containers ...Container) Option {
	return func(c *config) { c.containers = append(c.containers, containers...) }
}

// WithImages 预置镜像。
func WithImages(images ...Image) Option {
	return func(c *config) { c.images = append(c.images, images...) }
}

// WithNetworks 预置网络。
func WithNetworks(networks ...Network) Option {
	return func(c *config) { c.networks = append(c.networks, networks...) }
}

// WithVolumes 预置卷。
func WithVolumes(volumes ...Volume) Option {
	return func(c *config) { c.volumes = append(c.volumes, volumes...) }
}

// WithExecEcho 控制 exec/attach hijack 是否回显输入（默认 true）。
func WithExecEcho(v bool) Option {
	return func(c *config) { c.execEcho = v }
}

// WithExecGreeting 设置 exec 启动后、回显前发送的初始数据。
func WithExecGreeting(data string) Option {
	return func(c *config) { c.execGreeting = []byte(data) }
}

type eventSub struct {
	events chan Event
	done   chan struct{}
	once   sync.Once
}

func (s *eventSub) stop() {
	s.once.Do(func() { close(s.done) })
}

// Server 是线程安全的假 Docker Engine API 服务器。
type Server struct {
	apiVersion    string
	minAPIVersion string
	serverVersion string
	osType        string
	experimental  bool
	autoEvents    bool
	execEcho      bool
	execGreeting  []byte
	now           func() time.Time

	mu             sync.Mutex
	containers     map[string]*Container
	containerNames map[string]string
	images         map[string]*Image
	networks       map[string]*Network
	volumes        map[string]*Volume
	execs          map[string]*execState
	seq            uint64
	requests       []RequestRecord
	faults         []*faultState
	customRoutes   []customRoute
	eventSubs      map[*eventSub]struct{}
	eventHistory   []Event
	logWaiters     map[string]chan struct{}
	hijacked       map[net.Conn]struct{}
	closed         bool
	closeCh        chan struct{}
	closeOnce      sync.Once
}

// New 构造假 Docker 服务器（空状态，可使用 With* 种子）。
func New(opts ...Option) *Server {
	cfg := config{
		apiVersion:    "1.47",
		minAPIVersion: "1.24",
		serverVersion: "27.5.1",
		osType:        "linux",
		autoEvents:    true,
		execEcho:      true,
		now:           time.Now,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.apiVersion == "" {
		cfg.apiVersion = "1.47"
	}
	if cfg.minAPIVersion == "" {
		cfg.minAPIVersion = "1.24"
	}
	if cfg.serverVersion == "" {
		cfg.serverVersion = "27.5.1"
	}
	if cfg.osType == "" {
		cfg.osType = "linux"
	}
	if cfg.now == nil {
		cfg.now = time.Now
	}
	s := &Server{
		apiVersion:     cfg.apiVersion,
		minAPIVersion:  cfg.minAPIVersion,
		serverVersion:  cfg.serverVersion,
		osType:         cfg.osType,
		experimental:   cfg.experimental,
		autoEvents:     cfg.autoEvents,
		execEcho:       cfg.execEcho,
		execGreeting:   cfg.execGreeting,
		now:            cfg.now,
		containers:     map[string]*Container{},
		containerNames: map[string]string{},
		images:         map[string]*Image{},
		networks:       map[string]*Network{},
		volumes:        map[string]*Volume{},
		execs:          map[string]*execState{},
		eventSubs:      map[*eventSub]struct{}{},
		logWaiters:     map[string]chan struct{}{},
		hijacked:       map[net.Conn]struct{}{},
		closeCh:        make(chan struct{}),
	}
	s.seedImages(cfg.images)
	s.seedContainers(cfg.containers)
	s.seedNetworks(cfg.networks)
	s.seedVolumes(cfg.volumes)
	return s
}

func (s *Server) seedImages(images []Image) {
	for _, img := range images {
		cp := cloneImage(img)
		if cp.ID == "" {
			cp.ID = "sha256:" + s.nextHexLocked("image")
		}
		if cp.CreatedAt.IsZero() {
			cp.CreatedAt = s.now().UTC()
		}
		if cp.RepoTags == nil {
			cp.RepoTags = []string{}
		}
		if cp.RepoDigests == nil {
			cp.RepoDigests = []string{}
		}
		if cp.Labels == nil {
			cp.Labels = map[string]string{}
		}
		s.images[cp.ID] = &cp
	}
}

func (s *Server) seedContainers(containers []Container) {
	for _, c := range containers {
		cp := cloneContainer(c)
		if cp.ID == "" {
			cp.ID = s.nextHexLocked("container")
		}
		if cp.Name == "" {
			cp.Name = s.uniqueContainerNameLocked(fmt.Sprintf("container-%d", s.seq))
		}
		cp.Name = strings.TrimPrefix(cp.Name, "/")
		if cp.CreatedAt.IsZero() {
			cp.CreatedAt = s.now().UTC()
		}
		if cp.ImageID == "" && cp.Image != "" {
			if img := s.resolveImageLocked(cp.Image); img != nil {
				cp.ImageID = img.ID
			}
		}
		if cp.Labels == nil {
			cp.Labels = map[string]string{}
		}
		if cp.Networks == nil {
			cp.Networks = []string{"bridge"}
		}
		s.containers[cp.ID] = &cp
		s.containerNames[cp.Name] = cp.ID
	}
}

func (s *Server) seedNetworks(networks []Network) {
	for _, n := range networks {
		cp := cloneNetwork(n)
		if cp.ID == "" {
			cp.ID = s.nextHexLocked("network")
		}
		if cp.Name == "" {
			cp.Name = "network-" + strconv.FormatUint(s.seq, 10)
		}
		if cp.Driver == "" {
			cp.Driver = "bridge"
		}
		if cp.Scope == "" {
			cp.Scope = "local"
		}
		if cp.CreatedAt.IsZero() {
			cp.CreatedAt = s.now().UTC()
		}
		if cp.Labels == nil {
			cp.Labels = map[string]string{}
		}
		if cp.Options == nil {
			cp.Options = map[string]string{}
		}
		if cp.Containers == nil {
			cp.Containers = map[string]Endpoint{}
		}
		s.networks[cp.ID] = &cp
	}
}

func (s *Server) seedVolumes(volumes []Volume) {
	for _, v := range volumes {
		cp := cloneVolume(v)
		if cp.Name == "" {
			cp.Name = "volume-" + strconv.FormatUint(s.seq, 10)
		}
		if cp.Driver == "" {
			cp.Driver = "local"
		}
		if cp.Scope == "" {
			cp.Scope = "local"
		}
		if cp.Mountpoint == "" {
			cp.Mountpoint = "/var/lib/docker/volumes/" + cp.Name + "/_data"
		}
		if cp.CreatedAt.IsZero() {
			cp.CreatedAt = s.now().UTC()
		}
		if cp.Labels == nil {
			cp.Labels = map[string]string{}
		}
		if cp.Options == nil {
			cp.Options = map[string]string{}
		}
		s.volumes[cp.Name] = &cp
	}
}

func cloneContainer(c Container) Container {
	out := c
	out.Cmd = append([]string(nil), c.Cmd...)
	out.Env = append([]string(nil), c.Env...)
	out.Labels = cloneStringMap(c.Labels)
	out.Mounts = append([]Mount(nil), c.Mounts...)
	out.Networks = append([]string(nil), c.Networks...)
	out.Logs = append([]LogLine(nil), c.Logs...)
	out.Entrypoint = append([]string(nil), c.Entrypoint...)
	out.HostConfig = cloneAnyMap(c.HostConfig)
	return out
}

func cloneAnyMap(in map[string]any) map[string]any {
	if in == nil {
		return map[string]any{}
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func cloneImage(img Image) Image {
	out := img
	out.RepoTags = append([]string(nil), img.RepoTags...)
	out.RepoDigests = append([]string(nil), img.RepoDigests...)
	out.Labels = cloneStringMap(img.Labels)
	out.Tar = append([]byte(nil), img.Tar...)
	return out
}

func cloneNetwork(n Network) Network {
	out := n
	out.Labels = cloneStringMap(n.Labels)
	out.Options = cloneStringMap(n.Options)
	out.Containers = make(map[string]Endpoint, len(n.Containers))
	for k, v := range n.Containers {
		out.Containers[k] = v
	}
	return out
}

func cloneVolume(v Volume) Volume {
	out := v
	out.Labels = cloneStringMap(v.Labels)
	out.Options = cloneStringMap(v.Options)
	return out
}

func cloneStringMap(in map[string]string) map[string]string {
	if in == nil {
		return map[string]string{}
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func (s *Server) nextHexLocked(label string) string {
	s.seq++
	sum := sha256.Sum256([]byte(fmt.Sprintf("fakedocker-%s-%d", label, s.seq)))
	return hex.EncodeToString(sum[:])
}

func (s *Server) uniqueContainerNameLocked(candidate string) string {
	candidate = strings.TrimPrefix(candidate, "/")
	if _, exists := s.containerNames[candidate]; !exists {
		return candidate
	}
	for i := 1; ; i++ {
		name := fmt.Sprintf("%s-%d", candidate, i)
		if _, exists := s.containerNames[name]; !exists {
			return name
		}
	}
}

// Handler 返回可直接挂载的 HTTP handler（含版本协商、审计、故障注入与路由）。
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(s.serveHTTP)
}

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	body, tooLarge, readErr := readBoundedBody(r.Body, maxRequestBodyBytes)
	r.Body = io.NopCloser(bytes.NewReader(body))
	rawPath := r.URL.Path
	version, normalized, versionErr := s.parseAPIPath(rawPath)
	auditBody := body
	truncated := tooLarge
	if len(auditBody) > maxAuditBody {
		auditBody = auditBody[:maxAuditBody]
		truncated = true
	}
	rec := RequestRecord{
		Time:          s.now(),
		Method:        r.Method,
		Path:          normalized,
		RawPath:       rawPath,
		RawQuery:      r.URL.RawQuery,
		APIVersion:    version,
		Headers:       r.Header.Clone(),
		Body:          append([]byte(nil), auditBody...),
		BodyTruncated: truncated,
	}
	s.mu.Lock()
	s.requests = append(s.requests, rec)
	s.mu.Unlock()

	w.Header().Set("Api-Version", s.apiVersion)
	w.Header().Set("Docker-Experimental", strconv.FormatBool(s.experimental))
	w.Header().Set("OSType", s.osType)
	w.Header().Set("Server", "Docker/"+s.serverVersion+" ("+s.osType+")")

	if versionErr != nil {
		writeError(w, http.StatusBadRequest, versionErr.Error())
		return
	}
	if normalized != rawPath {
		cloned := *r.URL
		cloned.Path = normalized
		cloned.RawPath = ""
		r2 := r.Clone(r.Context())
		r2.URL = &cloned
		r = r2
	}
	if s.applyFault(w, r) {
		return
	}
	if readErr != nil {
		writeError(w, http.StatusBadRequest, "failed to read request body")
		return
	}
	if tooLarge {
		writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
		return
	}
	s.dispatch(w, r)
}

// readBoundedBody 读取至多 limit+1 字节并丢弃超出部分，避免无界请求体占用内存。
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

func (s *Server) parseAPIPath(raw string) (version, normalized string, err error) {
	if !strings.HasPrefix(raw, "/v") {
		return "", raw, nil
	}
	rest := raw[2:]
	token := rest
	suffix := "/"
	if idx := strings.IndexByte(rest, '/'); idx >= 0 {
		token = rest[:idx]
		suffix = rest[idx:]
	}
	if token == "" || strings.HasPrefix(token, ".") {
		return "", raw, nil
	}
	parts := strings.Split(token, ".")
	if len(parts) != 2 || !allDigits(parts[0]) || !allDigits(parts[1]) {
		// 非版本前缀路径（如 /version、/v2/...）按普通路径处理。
		return "", raw, nil
	}
	major, _ := strconv.Atoi(parts[0])
	minor, _ := strconv.Atoi(parts[1])
	ver := fmt.Sprintf("%d.%d", major, minor)
	serverMajor, serverMinor, ok := parseVersionString(s.apiVersion)
	if !ok {
		return ver, "", fmt.Errorf("invalid server API version %q", s.apiVersion)
	}
	minMajor, minMinor, ok := parseVersionString(s.minAPIVersion)
	if !ok {
		return ver, "", fmt.Errorf("invalid minimum API version %q", s.minAPIVersion)
	}
	if major > serverMajor || (major == serverMajor && minor > serverMinor) {
		return ver, "", fmt.Errorf("client version %s is too new. Maximum supported API version is %s", ver, s.apiVersion)
	}
	if major < minMajor || (major == minMajor && minor < minMinor) {
		return ver, "", fmt.Errorf("client version %s is too old. Minimum supported API version is %s, please upgrade your client to a newer version", ver, s.minAPIVersion)
	}
	if suffix == "" {
		suffix = "/"
	}
	return ver, suffix, nil
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func parseVersionString(v string) (major, minor int, ok bool) {
	parts := strings.Split(strings.TrimSpace(v), ".")
	if len(parts) < 2 || !allDigits(parts[0]) || !allDigits(parts[1]) {
		return 0, 0, false
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	return major, minor, true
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
		body := f.Body
		if body == "" {
			body = http.StatusText(f.Status)
		}
		_, _ = io.WriteString(w, body)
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

// Inject 追加一条故障规则（按注册顺序匹配；Times=0 视作 1，Times<0 无限次）。
func (s *Server) Inject(f Fault) {
	times := f.Times
	if times == 0 {
		times = 1
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.faults = append(s.faults, &faultState{fault: f, remaining: times})
}

// FailNext 让接下来的 n 次匹配 method/pathPrefix 的请求返回 status 与 Docker
// 错误 JSON（message 为空时使用 status text）。
func (s *Server) FailNext(method, pathPrefix string, n, status int, message string) {
	if message == "" {
		message = http.StatusText(status)
	}
	body := fmt.Sprintf("{\"message\":%q}\n", message)
	s.Inject(Fault{Method: method, PathPrefix: pathPrefix, Status: status, Body: body, Times: n})
}

// DelayNext 让接下来的 n 次匹配请求延迟 d 后继续正常处理（尊重请求取消）。
func (s *Server) DelayNext(method, pathPrefix string, n int, d time.Duration) {
	s.Inject(Fault{Method: method, PathPrefix: pathPrefix, Delay: d, Times: n})
}

// DropNext 让接下来的 n 次匹配请求直接断开连接（不返回响应）。
func (s *Server) DropNext(method, pathPrefix string, n int) {
	s.Inject(Fault{Method: method, PathPrefix: pathPrefix, Drop: true, Times: n})
}

// ClearFaults 清空全部待生效故障规则。
func (s *Server) ClearFaults() {
	s.mu.Lock()
	for _, f := range s.faults {
		f.gone = true
	}
	s.faults = nil
	s.mu.Unlock()
}

// Requests 返回请求审计副本（按到达顺序）。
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

// ResetRequests 清空请求审计记录。
func (s *Server) ResetRequests() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests = nil
}

// Emit 向所有活跃 /events 订阅者广播事件（并写入事件历史供 since 回放）。
func (s *Server) Emit(ev Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.emitLocked(ev)
}

func (s *Server) emitLocked(ev Event) {
	if s.closed {
		return
	}
	now := s.now()
	if ev.Time == 0 {
		ev.Time = now.Unix()
	}
	if ev.TimeNano == 0 {
		ev.TimeNano = now.UnixNano()
	}
	if ev.Type == "" {
		ev.Type = "container"
	}
	if ev.Action == "" {
		ev.Action = "emit"
	}
	if ev.Scope == "" {
		ev.Scope = "local"
	}
	if ev.Status == "" {
		ev.Status = ev.Action
	}
	if ev.ID == "" {
		ev.ID = ev.Actor.ID
	}
	s.eventHistory = append(s.eventHistory, ev)
	for sub := range s.eventSubs {
		select {
		case sub.events <- ev:
		default:
			// 慢订阅者丢弃事件，不阻塞 daemon。
		}
	}
}

func (s *Server) emitContainerLocked(action, id, image, name string, extra map[string]string) {
	if !s.autoEvents {
		return
	}
	attrs := map[string]string{}
	if image != "" {
		attrs["image"] = image
	}
	if name != "" {
		attrs["name"] = name
	}
	for k, v := range extra {
		attrs[k] = v
	}
	s.emitLocked(Event{
		Type:   "container",
		Action: action,
		Actor:  Actor{ID: id, Attributes: attrs},
	})
}

// AppendLog 向容器追加一条日志并唤醒日志跟随者。
func (s *Server) AppendLog(ref string, stream int, text string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return fmt.Errorf("server closed")
	}
	c := s.resolveContainerLocked(ref)
	if c == nil {
		return fmt.Errorf("no such container: %s", ref)
	}
	c.Logs = append(c.Logs, LogLine{Stream: stream, Text: text, Time: s.now().UTC()})
	s.notifyLogLocked(c.ID)
	return nil
}

// closedWaitCh 是 Close 后 logWaitLocked 返回的永久已关闭通道，不会写入 logWaiters。
var closedWaitCh = func() chan struct{} {
	ch := make(chan struct{})
	close(ch)
	return ch
}()

func (s *Server) notifyLogLocked(id string) {
	if s.closed {
		return
	}
	if ch, ok := s.logWaiters[id]; ok {
		close(ch)
	}
	s.logWaiters[id] = make(chan struct{})
}

// dropLogWaiterLocked 在容器删除时关闭并移除等待通道，避免 logWaiters 泄漏。
func (s *Server) dropLogWaiterLocked(id string) {
	if ch, ok := s.logWaiters[id]; ok {
		close(ch)
		delete(s.logWaiters, id)
	}
}

func (s *Server) logWaitLocked(id string) <-chan struct{} {
	if s.closed {
		return closedWaitCh
	}
	ch, ok := s.logWaiters[id]
	if !ok {
		ch = make(chan struct{})
		s.logWaiters[id] = ch
	}
	return ch
}

// Close 关闭活跃事件订阅、日志跟随等待与被劫持连接；可重复调用。
func (s *Server) Close() {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		close(s.closeCh)
		for sub := range s.eventSubs {
			sub.stop()
		}
		for id, ch := range s.logWaiters {
			close(ch)
			delete(s.logWaiters, id)
		}
		for conn := range s.hijacked {
			_ = conn.Close()
		}
		s.mu.Unlock()
	})
}

// SubscriberCount 返回当前 /events 订阅者数量。
func (s *Server) SubscriberCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.eventSubs)
}

// WaitSubscribers 等待至少 n 个 /events 订阅者建立或 ctx 结束。
func (s *Server) WaitSubscribers(ctx context.Context, n int) error {
	ticker := time.NewTicker(2 * time.Millisecond)
	defer ticker.Stop()
	for {
		if s.SubscriberCount() >= n {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// CloseSubscribers 断开当前所有 /events 流（模拟 daemon 事件流断线）。
func (s *Server) CloseSubscribers() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for sub := range s.eventSubs {
		sub.stop()
	}
}

// ServeTCP 在 httptest TCP 端口上提供假 daemon；测试结束时自动 Close。
func (s *Server) ServeTCP(t testing.TB) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(func() {
		s.Close()
		srv.Close()
	})
	return srv
}

// UnixServer 是监听 Unix socket 的假 daemon。
type UnixServer struct {
	// Path 是 unix socket 路径；URL 为 "unix://"+Path；HTTPURL 是 HTTP 客户端基址。
	Path    string
	URL     string
	HTTPURL string

	srv        *http.Server
	ln         net.Listener
	dir        string
	client     *http.Client
	closeOnce  sync.Once
	closedChan chan struct{}
}

// ServeUnix 在短临时目录创建 Unix socket 并启动 HTTP 服务；测试结束时自动清理。
func (s *Server) ServeUnix(t testing.TB) *UnixServer {
	t.Helper()
	dir, err := os.MkdirTemp("", "cxd-")
	if err != nil {
		t.Fatalf("fakedocker: create socket temp dir: %v", err)
	}
	sock := filepath.Join(dir, "d.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		_ = os.RemoveAll(dir)
		t.Fatalf("fakedocker: listen unix socket %s: %v", sock, err)
	}
	srv := &http.Server{Handler: s.Handler()}
	u := &UnixServer{
		Path:       sock,
		URL:        "unix://" + sock,
		HTTPURL:    "http://docker",
		srv:        srv,
		ln:         ln,
		dir:        dir,
		closedChan: make(chan struct{}),
	}
	u.client = &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		},
		DisableKeepAlives: true,
	}}
	go func() {
		_ = srv.Serve(ln)
		close(u.closedChan)
	}()
	t.Cleanup(func() {
		s.Close()
		u.Close()
	})
	return u
}

// Client 返回通过该 Unix socket 通信的 HTTP 客户端（请求 URL 使用 HTTPURL）。
func (u *UnixServer) Client() *http.Client { return u.client }

// Close 关闭 Unix socket 服务与临时目录；可重复调用。
func (u *UnixServer) Close() {
	u.closeOnce.Do(func() {
		if u.client != nil {
			u.client.CloseIdleConnections()
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = u.srv.Shutdown(ctx)
		_ = u.srv.Close()
		_ = u.ln.Close()
		select {
		case <-u.closedChan:
		case <-time.After(2 * time.Second):
		}
		_ = os.RemoveAll(u.dir)
	})
}

// Handle 注册自定义路由（在版本协商、审计与故障注入之后执行）。
// pattern 形如 "GET /custom/path"（method 可省略）或前缀 "/custom/"；先注册先匹配。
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

func (s *Server) dispatch(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	routes := append([]customRoute(nil), s.customRoutes...)
	s.mu.Unlock()
	for _, route := range routes {
		if route.method != "" && !strings.EqualFold(route.method, r.Method) {
			continue
		}
		if customMatches(route.prefix, r.URL.Path) {
			route.handler.ServeHTTP(w, r)
			return
		}
	}
	path := r.URL.Path
	switch {
	case path == "/_ping":
		s.handlePing(w, r)
	case path == "/version":
		s.handleVersion(w, r)
	case path == "/info":
		s.handleInfo(w, r)
	case path == "/events":
		s.handleEvents(w, r)
	case isPrefixPath(path, "/containers"):
		s.handleContainers(w, r)
	case isPrefixPath(path, "/exec"):
		s.handleExec(w, r)
	case isPrefixPath(path, "/images"):
		s.handleImages(w, r)
	case isPrefixPath(path, "/networks"):
		s.handleNetworks(w, r)
	case isPrefixPath(path, "/volumes"):
		s.handleVolumes(w, r)
	default:
		writeError(w, http.StatusNotFound, "page not found")
	}
}

func customMatches(prefix, path string) bool {
	if prefix == "" || prefix == "/" {
		return true
	}
	if strings.HasSuffix(prefix, "/") {
		return strings.HasPrefix(path, prefix)
	}
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}

func isPrefixPath(path, prefix string) bool {
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}

func (s *Server) handlePing(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Builder-Version", "2")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, "OK")
	}
}

func (s *Server) handleVersion(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"Platform": map[string]any{"Name": "Docker Engine - Fake"},
		"Components": []map[string]any{
			{"Name": "Engine", "Version": s.serverVersion, "Details": map[string]any{"ApiVersion": s.apiVersion, "MinAPIVersion": s.minAPIVersion, "Os": s.osType, "Experimental": s.experimental}},
		},
		"Version":       s.serverVersion,
		"ApiVersion":    s.apiVersion,
		"MinAPIVersion": s.minAPIVersion,
		"GitCommit":     "0000000",
		"GoVersion":     "go1.27.5",
		"Os":            s.osType,
		"Arch":          "amd64",
		"KernelVersion": "6.8.0-fake",
		"Experimental":  s.experimental,
		"BuildTime":     "2026-01-01T00:00:00.000000000+00:00",
	})
}

func (s *Server) handleInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	s.mu.Lock()
	containers := len(s.containers)
	running := 0
	for _, c := range s.containers {
		if c.Running {
			running++
		}
	}
	images := len(s.images)
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"ID":                "FAKE:DOCKER:ENGINE",
		"Containers":        containers,
		"ContainersRunning": running,
		"ContainersPaused":  0,
		"ContainersStopped": containers - running,
		"Images":            images,
		"Driver":            "overlay2",
		"OperatingSystem":   "Fake Linux",
		"OSType":            s.osType,
		"Architecture":      "x86_64",
		"NCPU":              4,
		"MemTotal":          8 << 30,
		"ServerVersion":     s.serverVersion,
		"KernelVersion":     "6.8.0-fake",
		"Labels":            []string{},
		"ExperimentalBuild": s.experimental,
		"Swarm":             map[string]any{"LocalNodeState": "inactive", "ControlAvailable": false},
		"Name":              "fake-docker",
		"Plugins":           map[string]any{"Volume": []string{"local"}, "Network": []string{"bridge", "host", "null", "overlay"}, "Authorization": nil, "Log": []string{"json-file"}},
		"RegistryConfig":    map[string]any{"IndexConfigs": map[string]any{}},
		"Warnings":          []string{},
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	data, err := marshalJSON(v)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to encode response")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

func writeError(w http.ResponseWriter, status int, message string) {
	data, _ := marshalJSON(map[string]string{"message": message})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

func marshalJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := newJSONEncoder(&buf)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

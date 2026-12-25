// Package server 组装按角色划分的 HTTP 监听、可观测性中间件与运维端点。
//
// 本包负责组合根阶段的启动、探针/指标/pprof 保护、安全中间件装配与优雅排空；
// 业务路由与 RouteMeta 注册表由 #43 接入，本包仅保留固定探针路由处理。
package server

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/http/pprof"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/imleafz/containix/internal/api"
	"github.com/imleafz/containix/internal/config"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/metrics"
	"github.com/imleafz/containix/internal/opsbaseline"
	"github.com/imleafz/containix/internal/ui"
	"github.com/imleafz/containix/internal/version"
)

const securityRealm = `Bearer realm="containix"`

const metricsContentType = "text/plain; version=0.0.4; charset=utf-8"

var hashedStaticName = regexp.MustCompile(`(?:^|[-.])[0-9a-f]{8,64}\.[A-Za-z0-9]+$`)

// serverOptions 收集组合根/测试可注入的可选依赖。
type serverOptions struct {
	db           Pinger
	storageProbe StorageProbeFunc
	now          func() time.Time
	baseline     *metrics.Baseline
}

// Option 配置 Server/Handler 构造。
type Option func(*serverOptions)

// WithDB 注入 /ready 数据库连通性探测依赖（internal/store.DB 满足 Pinger）。
func WithDB(db Pinger) Option {
	return func(o *serverOptions) { o.db = db }
}

// WithStorageProbe 覆盖 /ready 共享存储写探测实现（测试/平台适配使用）。
func WithStorageProbe(fn StorageProbeFunc) Option {
	return func(o *serverOptions) { o.storageProbe = fn }
}

// WithClock 注入时间源（测试就绪缓存/日志耗时使用）。
func WithClock(now func() time.Time) Option {
	return func(o *serverOptions) { o.now = now }
}

// WithMetrics 注入共享指标基线（默认按构建版本/角色构造新实例）。
func WithMetrics(b *metrics.Baseline) Option {
	return func(o *serverOptions) { o.baseline = b }
}

type runtimeDeps struct {
	cfg     config.Config
	log     *slog.Logger
	handler http.Handler
	ready   *readinessChecker
	metrics *metrics.Baseline
}

// Server 是按角色绑定的单一 HTTP 监听器：api/all 绑定主监听，worker 仅绑定运维监听。
type Server struct {
	cfg     config.Config
	log     *slog.Logger
	http    *http.Server
	errCh   chan error
	ready   *readinessChecker
	metrics *metrics.Baseline

	mu        sync.Mutex
	ln        net.Listener
	started   bool
	lnOnce    sync.Once
	serveDone chan struct{}
	drainOnce sync.Once
}

// New 构造按角色配置的 HTTP 服务端，不绑定端口。
func New(cfg config.Config, log *slog.Logger, opts ...Option) (*Server, error) {
	rt, err := newRuntime(cfg, log, opts...)
	if err != nil {
		return nil, err
	}
	httpSrv := &http.Server{
		Handler:           rt.handler,
		ReadHeaderTimeout: opsbaseline.DefaultReadHeaderTimeout,
		ReadTimeout:       opsbaseline.DefaultReadTimeout,
		IdleTimeout:       opsbaseline.DefaultIdleTimeout,
		MaxHeaderBytes:    opsbaseline.DefaultMaxHeaderBytes,
		// WriteTimeout 保持 0：SSE/WS/日志流为长连接，不设绝对总时长。
	}
	return &Server{
		cfg:       cfg,
		log:       rt.log,
		http:      httpSrv,
		errCh:     make(chan error, 1),
		ready:     rt.ready,
		metrics:   rt.metrics,
		serveDone: make(chan struct{}),
	}, nil
}

// NewHandler 构造按角色配置的完整 HTTP handler（含基础中间件与运维路由）。
func NewHandler(cfg config.Config, log *slog.Logger, opts ...Option) (http.Handler, error) {
	rt, err := newRuntime(cfg, log, opts...)
	if err != nil {
		return nil, err
	}
	return rt.handler, nil
}

// Metrics 返回服务端使用的指标基线（供组合根/测试读取或注入后续组件）。
func (s *Server) Metrics() *metrics.Baseline {
	if s == nil {
		return nil
	}
	return s.metrics
}

func newRuntime(cfg config.Config, log *slog.Logger, opts ...Option) (*runtimeDeps, error) {
	if cfg.Role == "" {
		return nil, errors.New("server: empty role")
	}
	if log == nil {
		log = slog.New(slog.NewJSONHandler(discardWriter{}, nil))
	}
	so := serverOptions{}
	for _, opt := range opts {
		if opt != nil {
			opt(&so)
		}
	}
	baseline := so.baseline
	if baseline == nil {
		baseline = metrics.NewBaseline(version.Version, string(cfg.Role), runtimeVersion())
	}
	ready := newReadinessChecker(readinessOptions{
		db:           so.db,
		storageDir:   cfg.StorageDir,
		storageProbe: so.storageProbe,
		metrics:      baseline,
		logger:       log,
		now:          so.now,
		timeout:      opsbaseline.DefaultReadyProbeTimeout,
		cacheTTL:     opsbaseline.DefaultReadyCacheTTL,
	})
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+opsbaseline.PathHealth, healthHandler())
	mux.HandleFunc("GET "+opsbaseline.PathReady, readyHandler(ready))

	// 禁用/未配置令牌时不注册有效处理方法，统一以与未注册路由一致的 404 兜底；
	// 同时显式注册无尾斜杠的 /debug/pprof，抑制 ServeMux 对前缀子树的 301/307 重定向。
	pprofNoSlash := strings.TrimSuffix(opsbaseline.PathPprofPrefix, "/")
	if cfg.MetricsEnabled && cfg.MetricsToken.Value() != "" {
		mux.HandleFunc(opsbaseline.PathMetrics, metricsHandler(cfg, baseline))
	} else {
		mux.HandleFunc(opsbaseline.PathMetrics, notFound)
	}
	if cfg.PprofEnabled && cfg.PprofToken.Value() != "" {
		mux.HandleFunc(pprofNoSlash, notFound)
		mux.HandleFunc(opsbaseline.PathPprofPrefix, pprofHandler(cfg))
	} else {
		mux.HandleFunc(pprofNoSlash, notFound)
		mux.HandleFunc(opsbaseline.PathPprofPrefix, notFound)
	}

	if cfg.Role.ServesUsers() {
		staticFS, err := fs.Sub(ui.Static, "static")
		if err != nil {
			return nil, err
		}
		mux.Handle("GET /static/", staticHandler(staticFS))
		api.Register(mux)
		mux.HandleFunc("/", homeHandler(log))
	}

	stack := httpx.New(httpx.Options{
		Logger:               log,
		Metrics:              baseline,
		LogSampleRate:        cfg.LogRequestSampleRate,
		SlowRequestThreshold: opsbaseline.DefaultAccessLogSlowThreshold,
		TrustedProxies:       cfg.TrustedProxies,
		PublicOrigin:         cfg.PublicOrigin,
		Now:                  so.now,
		MaxBodyBytes:         opsbaseline.DefaultMaxBodyBytes,
	})
	return &runtimeDeps{
		cfg:     cfg,
		log:     log,
		handler: stack.Wrap(mux),
		ready:   ready,
		metrics: baseline,
	}, nil
}

type discardWriter struct{}

func (discardWriter) Write(p []byte) (int, error) { return len(p), nil }

func healthHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		markRoute(r, "probe.health.get", opsbaseline.PathHealth)
		writePlain(w, http.StatusOK, "ok\n")
	}
}

func readyHandler(ready *readinessChecker) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		markRoute(r, "probe.ready.get", opsbaseline.PathReady)
		if ready.Check(r.Context()) {
			writePlain(w, http.StatusOK, "ready\n")
			return
		}
		writePlain(w, http.StatusServiceUnavailable, "not ready\n")
	}
}

func markRoute(r *http.Request, id, pathTemplate string) {
	if st := httpx.StateFromContext(r.Context()); st != nil {
		st.SetRoute(id, pathTemplate)
	}
}

func metricsHandler(cfg config.Config, baseline *metrics.Baseline) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		markRoute(r, "probe.metrics.get", opsbaseline.PathMetrics)
		if !cfg.MetricsEnabled || cfg.MetricsToken.Value() == "" {
			notFound(w, r)
			return
		}
		if r.Method != http.MethodGet {
			methodNotAllowed(w)
			return
		}
		if !requireOpsToken(w, r, cfg.MetricsToken) {
			return
		}
		body := baseline.Registry.Expose()
		w.Header().Set("Content-Type", metricsContentType)
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(body))
	}
}

func pprofHandler(cfg config.Config) http.HandlerFunc {
	allowed := make(map[string]bool, len(opsbaseline.PprofNamedProfiles))
	for _, name := range opsbaseline.PprofNamedProfiles {
		allowed[name] = true
	}
	return func(w http.ResponseWriter, r *http.Request) {
		markRoute(r, "probe.pprof.index.get", opsbaseline.PathPprofPrefix)
		if !cfg.PprofEnabled || cfg.PprofToken.Value() == "" {
			notFound(w, r)
			return
		}
		if r.Method != http.MethodGet {
			methodNotAllowed(w)
			return
		}
		if !requireOpsToken(w, r, cfg.PprofToken) {
			return
		}
		name := strings.TrimPrefix(r.URL.Path, opsbaseline.PathPprofPrefix)
		w.Header().Set("Cache-Control", "no-store")
		switch name {
		case "":
			pprof.Index(w, r)
		case "cmdline":
			pprof.Cmdline(w, r)
		case "profile":
			pprof.Profile(w, r)
		case "symbol":
			pprof.Symbol(w, r)
		case "trace":
			pprof.Trace(w, r)
		default:
			if !allowed[name] {
				notFound(w, r)
				return
			}
			pprof.Handler(name).ServeHTTP(w, r)
		}
	}
}

func homeHandler(log *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			notFound(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			methodNotAllowed(w)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		if err := ui.Page("Containix", ui.Home()).Render(r.Context(), w); err != nil {
			log.Error("render home page failed", "event", "page.render_failed", "error_class", "render_failed")
		}
	}
}

func staticHandler(staticFS fs.FS) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			methodNotAllowed(w)
			return
		}
		name := strings.TrimPrefix(r.URL.Path, "/static/")
		clean := path.Clean("/" + name)
		clean = strings.TrimPrefix(clean, "/")
		if clean == "" || clean == "." || strings.Contains(name, "..") {
			notFound(w, r)
			return
		}
		data, err := fs.ReadFile(staticFS, clean)
		if err != nil {
			notFound(w, r)
			return
		}
		sum := sha256.Sum256(data)
		etag := `"` + hex.EncodeToString(sum[:]) + `"`
		cacheControl := "public, max-age=3600"
		if hashedStaticName.MatchString(clean) {
			cacheControl = "public, max-age=31536000, immutable"
		}
		w.Header().Set("ETag", etag)
		w.Header().Set("Cache-Control", cacheControl)
		if notModified(r.Header.Get("If-None-Match"), etag) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		contentType := mime.TypeByExtension(filepath.Ext(clean))
		if contentType == "" {
			contentType = "application/octet-stream"
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		_, _ = w.Write(data)
	})
}

func notModified(ifNoneMatch, etag string) bool {
	if ifNoneMatch == "" {
		return false
	}
	for _, part := range strings.Split(ifNoneMatch, ",") {
		if strings.TrimSpace(part) == etag {
			return true
		}
	}
	return false
}

// Start 绑定监听并开始服务；绑定失败时不会留下半启动状态。
func (s *Server) Start() error {
	tlsCfg, err := s.cfg.TLSConfig()
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", s.cfg.ListenAddr())
	if err != nil {
		return fmt.Errorf("listen %s: %w", s.cfg.ListenAddr(), err)
	}
	if tlsCfg != nil {
		ln = tls.NewListener(ln, tlsCfg)
	}
	s.mu.Lock()
	s.ln = ln
	s.started = true
	s.mu.Unlock()

	go func() {
		defer close(s.serveDone)
		err := s.http.Serve(ln)
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		s.errCh <- err
	}()
	return nil
}

// Addr 返回实际绑定的监听地址（端口 0 时可用于测试）。
func (s *Server) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln == nil {
		return ""
	}
	return s.ln.Addr().String()
}

// Done 返回服务结束信号通道（nil 表示优雅停机完成，非 nil 表示异常）。
func (s *Server) Done() <-chan error { return s.errCh }

// Wait 等待服务异常退出或优雅停机完成。
func (s *Server) Wait() error { return <-s.errCh }

// Shutdown 标记排空（/ready 立即 503）、停止受理新请求并在 ctx 上限内等待在途请求完成。
// http.Server.Serve 异步登记监听器：Shutdown 返回后显式关闭底层 listener，确保不再
// 接受新连接。
func (s *Server) Shutdown(ctx context.Context) error {
	if s.ready != nil {
		s.drainOnce.Do(func() {
			if s.ready.SetDraining(true) {
				s.log.Info("replica draining", "event", "server.draining")
			}
		})
	}
	s.mu.Lock()
	ln, started := s.ln, s.started
	s.mu.Unlock()

	err := s.http.Shutdown(ctx)
	if ln != nil {
		s.lnOnce.Do(func() { _ = ln.Close() })
	}
	if started {
		// 等待 Serve goroutine 退出以释放内部状态；超时场景受 ctx 约束，避免阻塞停机返回。
		select {
		case <-s.serveDone:
		case <-ctx.Done():
			if err == nil {
				err = ctx.Err()
			}
		}
	}
	return err
}

// Run 启动服务并等待 ctx 取消后按 cfg.ShutdownTimeout 优雅停机。
func (s *Server) Run(ctx context.Context) error {
	if err := s.Start(); err != nil {
		return err
	}
	select {
	case err := <-s.errCh:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), s.cfg.ShutdownTimeout)
		defer cancel()
		return s.Shutdown(shutdownCtx)
	}
}

func writePlain(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

func notFound(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	http.NotFound(w, r)
}

func methodNotAllowed(w http.ResponseWriter) {
	w.Header().Set("Allow", http.MethodGet)
	writePlain(w, http.StatusMethodNotAllowed, "method not allowed\n")
}

func requireOpsToken(w http.ResponseWriter, r *http.Request, token config.Secret) bool {
	const prefix = "Bearer "
	// 空令牌一律拒绝，避免直接调用 NewHandler/pprofHandler 绕过配置时 "Bearer " 通过。
	if token.Value() == "" {
		unauthorized(w)
		return false
	}
	values := r.Header.Values("Authorization")
	if len(values) != 1 || !strings.HasPrefix(values[0], prefix) {
		unauthorized(w)
		return false
	}
	got := strings.TrimPrefix(values[0], prefix)
	if !httpx.BearerTokenEqual(got, token.Value()) {
		unauthorized(w)
		return false
	}
	return true
}

func unauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", securityRealm)
	writePlain(w, http.StatusUnauthorized, "unauthorized\n")
}

func runtimeVersion() string { return strings.TrimPrefix(runtime.Version(), "go") }

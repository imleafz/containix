// 包 server 组装按角色划分的 HTTP 监听与最小运维端点。
//
// 本包只负责组合根阶段的启动骨架与最小探针/保护端点；完整的请求 ID 中间件、
// 脱敏日志、指标采集、/ready 真实依赖探测与安全头由 #42/#43/#122 实现。
package server

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/http/pprof"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/imleafz/containix/internal/api"
	"github.com/imleafz/containix/internal/config"
	"github.com/imleafz/containix/internal/opsbaseline"
	"github.com/imleafz/containix/internal/ui"
	"github.com/imleafz/containix/internal/version"
)

const securityRealm = `Bearer realm="containix"`

// Server 是按角色绑定的单一 HTTP 监听器：api/all 绑定主监听，worker 仅绑定运维监听。
type Server struct {
	cfg   config.Config
	log   *slog.Logger
	http  *http.Server
	errCh chan error

	mu        sync.Mutex
	ln        net.Listener
	started   bool
	lnOnce    sync.Once
	serveDone chan struct{}
}

// New 构造按角色配置的 HTTP 服务端，不绑定端口。
func New(cfg config.Config, log *slog.Logger) (*Server, error) {
	handler, err := NewHandler(cfg, log)
	if err != nil {
		return nil, err
	}
	return &Server{
		cfg: cfg,
		log: log,
		http: &http.Server{
			Handler:           handler,
			ReadHeaderTimeout: 5 * time.Second,
		},
		errCh:     make(chan error, 1),
		serveDone: make(chan struct{}),
	}, nil
}

// NewHandler 构造按角色配置的路由（供组合根与集成测试使用）。
func NewHandler(cfg config.Config, log *slog.Logger) (http.Handler, error) {
	if cfg.Role == "" {
		return nil, errors.New("server: empty role")
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+opsbaseline.PathHealth, func(w http.ResponseWriter, _ *http.Request) {
		writePlain(w, http.StatusOK, "ok\n")
	})
	// store 尚未接入，明确返回未就绪（禁止假就绪）；真实数据库与存储写探测由 #42/#122 实现。
	mux.HandleFunc("GET "+opsbaseline.PathReady, func(w http.ResponseWriter, _ *http.Request) {
		writePlain(w, http.StatusServiceUnavailable, "not ready\n")
	})
	// 禁用/未配置令牌时不注册有效处理方法，统一以与未注册路由一致的 404 兜底；
	// 同时显式注册无尾斜杠的 /debug/pprof，抑制 ServeMux 对前缀子树的 301/307 重定向。
	pprofNoSlash := strings.TrimSuffix(opsbaseline.PathPprofPrefix, "/")
	if cfg.MetricsEnabled && cfg.MetricsToken.Value() != "" {
		mux.HandleFunc(opsbaseline.PathMetrics, metricsHandler(cfg))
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
		mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(staticFS))))
		api.Register(mux)
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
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
				log.Error("render home page", "error", err)
			}
		})
	}
	return requestIDMiddleware(mux), nil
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

// Shutdown 停止受理新请求并在 ctx 上限内等待在途请求完成。
// http.Server.Serve 异步登记监听器：若 Start 后立即 Shutdown，Serve 可能尚未
// 调用 trackListener；因此这里在 http.Shutdown（置位 inShutdown）之后显式同步
// 关闭底层 listener，确保 Shutdown 返回后不再接受新连接。
// Serve 的结束信号写入带缓冲的 errCh，由 Wait 读取；此处不重复消费。
func (s *Server) Shutdown(ctx context.Context) error {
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
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(header, prefix) {
		unauthorized(w)
		return false
	}
	got := strings.TrimPrefix(header, prefix)
	if got == "" || subtle.ConstantTimeCompare([]byte(got), []byte(token.Value())) != 1 {
		unauthorized(w)
		return false
	}
	return true
}

func unauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", securityRealm)
	writePlain(w, http.StatusUnauthorized, "unauthorized\n")
}

func metricsHandler(cfg config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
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
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, "# HELP containix_build_info Build information.\n"+
			"# TYPE containix_build_info gauge\n"+
			"containix_build_info{version=%q,role=%q,go_version=%q} 1\n",
			escapeLabel(version.Version), escapeLabel(string(cfg.Role)), escapeLabel(runtimeVersion()))
	}
}

func pprofHandler(cfg config.Config) http.HandlerFunc {
	allowed := make(map[string]bool, len(opsbaseline.PprofNamedProfiles))
	for _, name := range opsbaseline.PprofNamedProfiles {
		allowed[name] = true
	}
	return func(w http.ResponseWriter, r *http.Request) {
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

func escapeLabel(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s)
}

func runtimeVersion() string { return strings.TrimPrefix(runtime.Version(), "go") }

// requestIDMiddleware 是 #42 完整中间件的组合根接缝：生成 UUIDv7、覆盖客户端头并注入上下文。
func requestIDMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := NewRequestID()
		w.Header().Set("X-Request-Id", id)
		next.ServeHTTP(w, r.WithContext(withRequestID(r.Context(), id)))
	})
}

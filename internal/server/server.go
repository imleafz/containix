// Package server 组装按角色划分的 HTTP 监听、可观测性中间件、运维端点与业务路由。
//
// 本包负责组合根阶段的启动、探针/指标/pprof 保护、安全中间件装配与优雅排空；
// 路由元数据注册表、访问面与固定网关顺序由 internal/httpx 提供（#43），
// 本包把固定探针、首页、静态资源与 API 路由挂到同一注册表/请求链。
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
	"net"
	"net/http"
	"net/http/pprof"
	"path"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/imleafz/containix/internal/api"
	"github.com/imleafz/containix/internal/authzadmin"
	"github.com/imleafz/containix/internal/config"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/metrics"
	"github.com/imleafz/containix/internal/opsbaseline"
	"github.com/imleafz/containix/internal/ratelimit"
	"github.com/imleafz/containix/internal/settings"
	"github.com/imleafz/containix/internal/ui"
	"github.com/imleafz/containix/internal/ui/layout"
	"github.com/imleafz/containix/internal/version"
	"github.com/imleafz/containix/internal/web"
)

const metricsContentType = "text/plain; version=0.0.4; charset=utf-8"

// serverOptions 收集组合根/测试可注入的可选依赖。
type serverOptions struct {
	db           Pinger
	storageProbe StorageProbeFunc
	now          func() time.Time
	baseline     *metrics.Baseline
	gates        httpx.GateServices
	authorizer   httpx.Authorizer
	identity     *identity.Service
	settings     *settings.Service
	auditSvc     api.AuditService
	auditSink    httpx.AuditSink
	apiKeyAuth   httpx.Authenticator
	authzAdmin   *authzadmin.Service
	routeSetup   func(*httpx.Registry) error
	assets       *ui.Assets
	rateLimiter  httpx.RateLimiter
	rateLimSet   bool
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

// WithGateServices 注入路由网关的认证/授权/模块门控/限流/CSRF/审计服务；
// 未注入的认证、授权与模块门控按 fail-closed 处理。GateServices.RateLimiter 为
// 普通 nil 接口字段时按未提供处理，由组合根默认注入真实 internal/ratelimit 实现；
// 传入 typed-nil RateLimiter（接口非 nil 但动态值 nil）时启动 fail-closed。
func WithGateServices(gs httpx.GateServices) Option {
	return func(o *serverOptions) { o.gates = gs }
}

// WithRateLimiter 注入自定义限流器（测试或平台适配）；覆盖 WithGateServices 中的
// RateLimiter。调用 WithRateLimiter(nil) 或传入 typed nil 时构造启动 fail-closed
// （#54 起生产默认注入真实按副本本地令牌桶限流器）。
func WithRateLimiter(limiter httpx.RateLimiter) Option {
	return func(o *serverOptions) {
		o.rateLimiter = limiter
		o.rateLimSet = true
	}
}

// WithAuthorizer 注入路由授权引擎（#58 逐请求判定引擎）；未显式通过
// WithGateServices.Authorizer 注入时使用。授权器未注入按 fail-closed 403。
func WithAuthorizer(a httpx.Authorizer) Option {
	return func(o *serverOptions) {
		if a != nil {
			o.authorizer = a
		}
	}
}

// WithIdentity 注入本地认证服务（AUTH-01）：作为默认 httpx.Authenticator（session 模式）、
// Cookie 失效清理器与 /api/v1/auth/* 服务实现。app.NewWithStore 组合根自动注入。
func WithIdentity(svc *identity.Service) Option {
	return func(o *serverOptions) { o.identity = svc }
}

// WithSettingsService 注入系统设置 service（页面/API 共用），并在未显式注入
// ModuleGate 时作为默认 httpx.ModuleGate 接入网关（认证/限流前 fail-closed 404）。
func WithSettingsService(svc *settings.Service) Option {
	return func(o *serverOptions) { o.settings = svc }
}

// WithAuditService 注入 AUD-01 页面/API 共用的审计查询服务；未注入时默认 fail-closed。
func WithAuditService(svc api.AuditService) Option {
	return func(o *serverOptions) { o.auditSvc = svc }
}

// WithAuditSink 注入网关拒绝/认证失败/CSRF/API Key 失败等安全事件的默认审计 sink
// （#66 audit.Sink，实现 httpx.ErrorAuditSink 以支持写入失败 fail-closed 503）。
// 显式 WithGateServices 已设置 AuditSink 时以显式注入为准（不覆盖测试/平台适配）。
func WithAuditSink(sink httpx.AuditSink) Option {
	return func(o *serverOptions) { o.auditSink = sink }
}

// WithAPIKeyAuthenticator 注入 API Key Bearer 认证器（AuthMethodAPIKey 模式）；
// 未显式提供且注入 identity.Service 时默认使用 identity.NewAPIKeyAuthenticator。
func WithAPIKeyAuthenticator(a httpx.Authenticator) Option {
	return func(o *serverOptions) { o.apiKeyAuth = a }
}

// WithAuthzAdminService 注入 #59 团队/角色/环境授权/对象归属共用服务；
// 未注入时相关 API 路由处理器 fail-closed 返回 503。
func WithAuthzAdminService(svc *authzadmin.Service) Option {
	return func(o *serverOptions) { o.authzAdmin = svc }
}

// WithRouteSetup 允许测试/下游在默认路由注册后追加经 RouteMeta 校验的路由。
func WithRouteSetup(fn func(*httpx.Registry) error) Option {
	return func(o *serverOptions) { o.routeSetup = fn }
}

// WithAssets 注入页面/静态服务使用的资源清单（测试夹具或组合根注入）。
// 未注入时严格读取嵌入二进制中的 manifest.json；缺失/非法即启动失败（fail-closed）。
func WithAssets(a ui.Assets) Option {
	return func(o *serverOptions) {
		copied := a
		o.assets = &copied
	}
}

type runtimeDeps struct {
	cfg      config.Config
	log      *slog.Logger
	handler  http.Handler
	ready    *readinessChecker
	metrics  *metrics.Baseline
	registry *httpx.Registry
}

// Server 是按角色绑定的单一 HTTP 监听器：api/all 绑定主监听，worker 仅绑定运维监听。
type Server struct {
	cfg      config.Config
	log      *slog.Logger
	http     *http.Server
	errCh    chan error
	ready    *readinessChecker
	metrics  *metrics.Baseline
	registry *httpx.Registry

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
		registry:  rt.registry,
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

// Registry 返回服务端路由注册表（只读元数据快照；供测试/文档/后续组件读取）。
func (s *Server) Registry() *httpx.Registry {
	if s == nil {
		return nil
	}
	return s.registry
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

	gateServices := so.gates
	if gateServices.ModuleGate == nil && so.settings != nil {
		gateServices.ModuleGate = so.settings
	}
	// #54：生产组合根默认注入真实两阶段限流器，避免生产环境无上限流；低层
	// httpx.NewRegistry 仅保留 nil 供单元测试装配。显式 WithRateLimiter(nil)/typed nil
	// 与 GateServices 中的 typed-nil 接口启动 fail-closed；GateServices.RateLimiter 为
	// 普通 nil 接口字段时按未提供处理并默认注入真实限流器。
	if so.rateLimSet {
		if isNilRateLimiter(so.rateLimiter) {
			return nil, errors.New("server: rate limiter must not be nil")
		}
		gateServices.RateLimiter = so.rateLimiter
	}
	if gateServices.RateLimiter != nil && isNilRateLimiter(gateServices.RateLimiter) {
		return nil, errors.New("server: rate limiter must not be nil")
	}
	if gateServices.RateLimiter == nil {
		limiter, err := ratelimit.New(ratelimit.Options{Metrics: baseline, Now: so.now})
		if err != nil {
			return nil, fmt.Errorf("server: rate limiter: %w", err)
		}
		gateServices.RateLimiter = limiter
	}
	if isNilRateLimiter(gateServices.RateLimiter) {
		return nil, errors.New("server: rate limiter must not be nil")
	}
	if gateServices.AuditSink == nil && so.auditSink != nil {
		gateServices.AuditSink = so.auditSink
	}
	if gateServices.Authorizer == nil && so.authorizer != nil {
		gateServices.Authorizer = so.authorizer
	}
	if gateServices.Authenticator == nil && so.identity != nil {
		gateServices.Authenticator = so.identity
	}
	apiKeyAuth := so.apiKeyAuth
	if apiKeyAuth == nil && so.identity != nil {
		apiKeyAuth = identity.NewAPIKeyAuthenticator(so.identity)
	}
	gateServices.Authenticator = serverAuthenticator{cfg: cfg, next: gateServices.Authenticator, apiKey: apiKeyAuth}
	// 完整 CSRF 校验器（#50）：会话派生 HMAC 与预认证 double-submit 统一覆盖
	// /api/v1 认证路由、受保护 API 与页面/htmx 表单请求（替换 #45 过渡校验器）。
	if gateServices.CSRFValidator == nil {
		gateServices.CSRFValidator = identity.CSRFValidator{}
	}
	assets := ui.Assets{}
	if so.assets != nil {
		assets = *so.assets
		if err := assets.Validate(); err != nil {
			return nil, fmt.Errorf("server: invalid ui assets: %w", err)
		}
	} else {
		loaded, err := ui.DefaultAssets()
		if err != nil {
			return nil, fmt.Errorf("server: load embedded ui assets: %w", err)
		}
		assets = loaded
	}
	var csrfResolver *identity.CSRFResolver
	if so.identity != nil {
		csrfResolver = so.identity.CSRFResolver()
	}
	if csrfResolver == nil {
		// 未注入 identity.Service 的装配/测试路径使用标准 CryptoSuite 随机源；
		// 生产组合根（app.NewWithStore）始终注入 identity.Service 并共享其 CryptoSuite。
		resolver, err := identity.NewDefaultCSRFResolver()
		if err != nil {
			return nil, fmt.Errorf("server: csrf resolver: %w", err)
		}
		csrfResolver = resolver
	}
	brand := layout.ValidateBrand(layout.BrandProps{SystemName: "Containix"})
	webDeps := web.Deps{
		Brand:        brand,
		Assets:       assets,
		CSRFResolver: csrfResolver,
		Identity:     so.identity,
		Settings:     so.settings,
		AuthzAdmin:   so.authzAdmin,
		Logger:       log,
	}
	uiDeps := uiDeps{
		brand:        brand,
		assets:       assets,
		csrfResolver: csrfResolver,
		settings:     so.settings,
		identity:     so.identity,
		webDeps:      webDeps,
		authzAdmin:   so.authzAdmin,
	}
	reg := httpx.NewRegistry(httpx.RegistryOptions{
		Logger:       log,
		PublicOrigin: cfg.PublicOrigin,
		Services:     gateServices,
	})
	uiDeps.registry = reg
	// #55 页面与外部首页/审计页共用同一访问面驱动导航构建器；#56 管理用户页复用同一
	// 访问面结果决定操作按钮显隐（fail-closed，直写仍由网关逐请求拒绝）。
	uiDeps.webDeps.NavSections = uiDeps.navSectionsFor
	uiDeps.webDeps.AllowedRoutes = uiDeps.allowedRoutes
	for _, ep := range opsbaseline.OpsEndpoints {
		meta := probeRouteMeta(ep)
		var regErr error
		switch ep.ID {
		case "probe.health.get":
			regErr = reg.Register(meta, healthHandler())
		case "probe.ready.get":
			regErr = reg.Register(meta, readyHandler(ready))
		case "probe.metrics.get":
			enabled := func(*http.Request) bool {
				return cfg.MetricsEnabled && cfg.MetricsToken.Value() != ""
			}
			regErr = reg.RegisterEnabled(meta, enabled, metricsHandler(cfg, baseline))
		case "probe.pprof.index.get":
			enabled := func(*http.Request) bool {
				return cfg.PprofEnabled && cfg.PprofToken.Value() != ""
			}
			regErr = reg.RegisterEnabled(meta, enabled, pprofHandler(cfg))
		default:
			return nil, fmt.Errorf("server: unknown ops baseline endpoint %q", ep.ID)
		}
		if regErr != nil {
			return nil, regErr
		}
	}

	var routes http.Handler = reg
	if cfg.Role.ServesUsers() {
		if err := registerAPIRoutes(reg, so.identity, so.settings, api.WithAuditService(so.auditSvc), api.WithAuthzAdminService(so.authzAdmin)); err != nil {
			return nil, err
		}
		if err := registerUIRoutes(reg, uiDeps, so.settings, so.auditSvc, log); err != nil {
			return nil, err
		}
		staticFS, err := fs.Sub(ui.Static, "static")
		if err != nil {
			return nil, err
		}
		static := staticHandler(staticFS, assets)
		routes = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// 静态资源显式豁免 RouteMeta（surface 枚举无 static、固定前缀不入库）；
			// 仍经过基础中间件获得安全头/缓存/ETag/HEAD，并保持未注册路径统一 404。
			if r.URL.Path == "/static" || strings.HasPrefix(r.URL.Path, "/static/") {
				static.ServeHTTP(w, r)
				return
			}
			reg.ServeHTTP(w, r)
		})
	}
	if so.routeSetup != nil {
		if err := so.routeSetup(reg); err != nil {
			return nil, err
		}
	}
	if err := validateRegisteredRouteCoverage(reg, cfg.Role.ServesUsers()); err != nil {
		return nil, err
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
		BodyLimitFor: func(r *http.Request) int64 {
			// #55 头像表单 multipart 需要 1 MiB 文件 + 包装余量；其余路由保持全局 1 MiB。
			if r.Method == http.MethodPost && r.URL.Path == "/profile/avatar" {
				return web.AvatarFormMaxBodyBytes
			}
			return 0
		},
		HTMLErrorRenderer: uiDeps.errorRenderer(),
	})
	return &runtimeDeps{
		cfg:      cfg,
		log:      log,
		handler:  stack.Wrap(routes),
		ready:    ready,
		metrics:  baseline,
		registry: reg,
	}, nil
}

// RegisterAPIRoutes 注册全部进入公开 OpenAPI 契约的业务路由（api/sse/ws/machine）。
// newRuntime 与 #62 的 tools/openapigen、tools/openapicheck 共用这一入口，避免维护
// 第二份路由清单；下游新增 API 路由须同时调用 contract.MustRegister 注册契约描述符。
// 认证/设置路由以 nil 服务注册（供契约生成/校验读取完整 RouteMeta）；生产组合根通过
// registerAPIRoutes 注入 identity.Service、settings.Service 与可选审计服务。
func RegisterAPIRoutes(reg *httpx.Registry, opts ...api.Option) error {
	return api.Register(reg, opts...)
}

func registerAPIRoutes(reg *httpx.Registry, identitySvc *identity.Service, settingsSvc *settings.Service, opts ...api.Option) error {
	return api.RegisterWithServices(reg, identitySvc, settingsSvc, opts...)
}

// RegisterAPIRoutesWithSettings 在测试/工具中只注入 settings.Service 注册公开 API 路由。
func RegisterAPIRoutesWithSettings(reg *httpx.Registry, settingsSvc *settings.Service, opts ...api.Option) error {
	return api.RegisterWithServices(reg, nil, settingsSvc, opts...)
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
			methodNotAllowed(w, r)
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
			methodNotAllowed(w, r)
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

type staticAssetEntry struct {
	path        string
	contentType string
	immutable   bool
	sha256      string
}

// staticHandler 仅按清单索引解析 `/static/generated/<hashed>` 资产（及历史占位文件），
// 未列出/旧固定名/清单/路径穿越一律 404；显式 Content-Type、强 ETag 与缓存头；
// HEAD 无响应体，非 GET/HEAD 返回 405 Allow GET。
func staticHandler(staticFS fs.FS, assets ui.Assets) http.Handler {
	entries := map[string]staticAssetEntry{
		"/static/placeholder.txt": {
			path:        "placeholder.txt",
			contentType: "text/plain; charset=utf-8",
		},
	}
	for publicURL, asset := range assets.Files {
		name := asset.File
		if !strings.HasPrefix(publicURL, ui.GeneratedDir) || name == "" || path.Base(name) != name || strings.ContainsAny(name, "/\\") {
			continue
		}
		contentType := "application/octet-stream"
		switch path.Ext(name) {
		case ".js":
			contentType = "text/javascript; charset=utf-8"
		case ".css":
			contentType = "text/css; charset=utf-8"
		}
		entries[publicURL] = staticAssetEntry{
			path:        "generated/" + name,
			contentType: contentType,
			immutable:   true,
			sha256:      asset.SHA256,
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			httpx.WriteError(w, r, core.New(core.CodeMethodNotAllowed, core.WithAllow(http.MethodGet, http.MethodHead)), httpx.RequestID(r.Context()))
			return
		}
		entry, ok := entries[r.URL.Path]
		if !ok {
			notFound(w, r)
			return
		}
		data, err := fs.ReadFile(staticFS, entry.path)
		if err != nil {
			notFound(w, r)
			return
		}
		sum := sha256.Sum256(data)
		digest := hex.EncodeToString(sum[:])
		if entry.sha256 != "" && digest != entry.sha256 {
			// 嵌入文件与清单不一致时 fail-closed，不提供被篡改内容。
			notFound(w, r)
			return
		}
		etag := `"` + digest + `"`
		cacheControl := "public, max-age=3600"
		if entry.immutable {
			cacheControl = "public, max-age=31536000, immutable"
		}
		w.Header().Set("ETag", etag)
		w.Header().Set("Cache-Control", cacheControl)
		if notModified(r.Header.Get("If-None-Match"), etag) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Content-Type", entry.contentType)
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodHead {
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
	httpx.WriteError(w, r, core.New(core.CodeNotFound), httpx.RequestID(r.Context()))
}

func methodNotAllowed(w http.ResponseWriter, r *http.Request) {
	appErr := core.New(core.CodeMethodNotAllowed, core.WithAllow(http.MethodGet))
	httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
}

func requireOpsToken(w http.ResponseWriter, r *http.Request, token config.Secret) bool {
	// 空令牌一律拒绝，避免直接调用 NewHandler/pprofHandler 绕过配置时 "Bearer " 通过。
	if token.Value() == "" {
		unauthorized(w, r)
		return false
	}
	got, ok := httpx.ParseBearerToken(r)
	if !ok || !httpx.BearerTokenEqual(got, token.Value()) {
		unauthorized(w, r)
		return false
	}
	return true
}

func unauthorized(w http.ResponseWriter, r *http.Request) {
	appErr := core.New(core.CodeUnauthenticated, core.WithBearerChallenge())
	httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
}

// serverAuthenticator 在内置探针/内部令牌认证之上委托下游认证实现（#49/#57/#63）：
// API Key 模式与 session 模式按 mode 分发（未注入专用 API Key 认证器时回退 next，
// 兼容直接注入自定义 GateServices.Authenticator 的测试/装配）。
type serverAuthenticator struct {
	cfg    config.Config
	next   httpx.Authenticator
	apiKey httpx.Authenticator
}

func (a serverAuthenticator) Authenticate(ctx context.Context, r *http.Request, meta httpx.RouteMeta, mode httpx.AuthMethod) (httpx.Principal, error) {
	switch mode {
	case httpx.AuthMethodAPIKey:
		if a.apiKey != nil {
			return a.apiKey.Authenticate(ctx, r, meta, mode)
		}
		if a.next == nil {
			return httpx.Principal{}, httpx.ErrUnauthenticated
		}
		return a.next.Authenticate(ctx, r, meta, mode)
	case httpx.AuthMethodOpsToken:
		var token string
		switch meta.ID {
		case "probe.metrics.get":
			token = a.cfg.MetricsToken.Value()
		case "probe.pprof.index.get":
			token = a.cfg.PprofToken.Value()
		default:
			return httpx.Principal{}, httpx.ErrUnauthenticated
		}
		if token == "" || !bearerMatches(r, token) {
			return httpx.Principal{}, httpx.ErrUnauthenticated
		}
		return httpx.Principal{Method: httpx.AuthMethodOpsToken, ActorType: "ops", ActorID: "ops"}, nil
	case httpx.AuthMethodInternalToken:
		token := a.cfg.InternalToken.Value()
		if token == "" {
			return httpx.Principal{}, httpx.ErrUnauthenticated
		}
		values := r.Header.Values("X-Containix-Internal-Token")
		if len(values) != 1 || !httpx.BearerTokenEqual(values[0], token) {
			return httpx.Principal{}, httpx.ErrUnauthenticated
		}
		return httpx.Principal{Method: httpx.AuthMethodInternalToken, ActorType: "internal", ActorID: "internal"}, nil
	default:
		if a.next == nil {
			return httpx.Principal{}, httpx.ErrUnauthenticated
		}
		return a.next.Authenticate(ctx, r, meta, mode)
	}
}

func bearerMatches(r *http.Request, token string) bool {
	if token == "" || r == nil {
		return false
	}
	got, ok := httpx.ParseBearerToken(r)
	return ok && httpx.BearerTokenEqual(got, token)
}

// ClearSessionCookie 将 Cookie 清理能力透传给下游 Authenticator（例如 identity.Service），
// 保证网关在会话无效/过期/吊销时能够清除 __Host- 会话 Cookie。
func (a serverAuthenticator) ClearSessionCookie(w http.ResponseWriter, r *http.Request) {
	if cleaner, ok := a.next.(httpx.SessionCookieCleaner); ok && cleaner != nil {
		cleaner.ClearSessionCookie(w, r)
	}
}

func probeRouteMeta(ep opsbaseline.Endpoint) httpx.RouteMeta {
	return httpx.RouteMeta{
		ID:          ep.ID,
		OperationID: ep.OperationID,
		Method:      ep.Method,
		Path:        ep.Path,
		Surface:     httpx.MetaSurface(ep.Surface),
		Auth:        httpx.MetaAuth(ep.Auth),
		Module:      "",
		Permission:  "",
		Scope:       httpx.MetaScopeNone,
		CSRF:        httpx.MetaCSRFNone,
		Elevation:   httpx.MetaElevationNone,
		Audit:       []string{httpx.AuditTokenNone},
		RateLimit:   httpx.MetaRateLimitExempt,
		Concurrency: httpx.MetaConcurrencyNone,
		Idempotency: httpx.MetaIdempotencyNone,
	}
}

var homeRouteMeta = httpx.RouteMeta{
	ID:          "page.home",
	OperationID: "",
	Method:      http.MethodGet,
	Path:        "/",
	Surface:     httpx.MetaSurfacePage,
	Auth:        httpx.MetaAuthPublic,
	Module:      "",
	Permission:  "",
	Scope:       httpx.MetaScopeNone,
	CSRF:        httpx.MetaCSRFNone,
	Elevation:   httpx.MetaElevationNone,
	Audit:       []string{httpx.AuditTokenNone},
	RateLimit:   httpx.MetaRateLimitExempt,
	Concurrency: httpx.MetaConcurrencyNone,
	Idempotency: httpx.MetaIdempotencyNone,
}

func runtimeVersion() string { return strings.TrimPrefix(runtime.Version(), "go") }

func isNilRateLimiter(limiter httpx.RateLimiter) bool {
	if limiter == nil {
		return true
	}
	v := reflect.ValueOf(limiter)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	default:
		return false
	}
}

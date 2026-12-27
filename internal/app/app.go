package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"runtime"
	"strings"
	"sync"

	"github.com/imleafz/containix/internal/audit"
	"github.com/imleafz/containix/internal/authzadmin"
	"github.com/imleafz/containix/internal/authzengine"
	"github.com/imleafz/containix/internal/config"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/crypto"
	"github.com/imleafz/containix/internal/events"
	"github.com/imleafz/containix/internal/ha"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/metrics"
	"github.com/imleafz/containix/internal/server"
	"github.com/imleafz/containix/internal/settings"
	filestore "github.com/imleafz/containix/internal/storage"
	"github.com/imleafz/containix/internal/store"
	"github.com/imleafz/containix/internal/version"
	"github.com/imleafz/containix/internal/worker"
)

// App 持有组合根装配的依赖与生命周期。
type App struct {
	cfg         config.Config
	log         *slog.Logger
	srv         *server.Server
	cryptoSuite *crypto.Suite
	identity    *identity.Service
	settings    *settings.Service
	avatarStore *filestore.Store
	runtime     *runtimeState
	ownsStore   bool
	closeOnce   sync.Once
}

// New 构造组合根；不产生任何 IO 副作用或监听。
// 标准 provider 与只读密钥环在此按配置构造：密钥环缺失时允许无密钥单进程启动
// （加密等写操作 fail-closed 返回 ErrKeyringMissing）；密钥环非法/不受支持时失败。
// 该构造不打开 Store 或启动 worker/outbox 后台运行时（保留给测试/最小启动）；
// 需要完整服务端组合根时使用 NewWithStore 或 RunFromEnv。
func New(cfg config.Config, log *slog.Logger, opts ...server.Option) (*App, error) {
	cryptoSuite, err := crypto.NewDefaultSuite(cfg.KeyringFile)
	if err != nil {
		return nil, err
	}
	srv, err := server.New(cfg, log, opts...)
	if err != nil {
		return nil, err
	}
	return &App{cfg: cfg, log: log, srv: srv, cryptoSuite: cryptoSuite}, nil
}

// NewWithStore 构造带数据库运行时的组合根（App 接管 Store 生命周期并在停机时关闭）。
// 自动注入 Store 给 /ready 数据库连通性探测，并按 ROLE 装配 outbox、副本心跳、
// 选主与 worker：api 不运行 worker/leader；worker/all 运行任务与 leader；所有角色
// 运行 outbox 监听/分发。构造本身不产生 IO/监听；Start 时注册副本并启动后台组件。
func NewWithStore(cfg config.Config, log *slog.Logger, st *store.Store, opts ...server.Option) (*App, error) {
	if st == nil {
		return nil, errors.New("app: nil store")
	}
	cryptoSuite, err := crypto.NewDefaultSuite(cfg.KeyringFile)
	if err != nil {
		return nil, err
	}
	var avatarStore *filestore.Store
	if cfg.Role.ServesUsers() {
		opened, openErr := filestore.New(cfg.StorageDir)
		if openErr != nil {
			return nil, openErr
		}
		avatarStore = opened
	}
	closeAvatar := func() {
		if avatarStore != nil {
			_ = avatarStore.Close()
		}
	}
	// 统一副本 ID：审计链、副本注册与 worker/leader 口径一致；生成失败启动 fail-closed。
	replicaUUID, err := core.NewUUIDv7()
	if err != nil {
		closeAvatar()
		return nil, fmt.Errorf("app: generate replica id: %w", err)
	}
	replicaID := replicaUUID.String()
	baseline := metrics.NewBaseline(version.Version, string(cfg.Role), strings.TrimPrefix(runtime.Version(), "go"))
	// #66 审计写入器：管理员用户管理/重置密码、API Key 生命周期（创建/吊销/团队批量吊销）
	// 与 settings.updated 同事务落库；同一 Writer/Sink 同时注入 settings.Service、identity
	// （AuditWriter + 其余认证/资料事件 AuditSink）、authzengine 与网关 GateServices.AuditSink
	// （拒绝/CSRF/认证失败落库）。
	auditWriter, err := audit.NewWriter(st, audit.WriterOptions{
		ReplicaID: replicaID,
		Logger:    log,
		Metrics:   baseline,
	})
	if err != nil {
		closeAvatar()
		return nil, err
	}
	auditSink := &audit.Sink{Writer: auditWriter, Logger: log, Metrics: baseline}
	identityAuditSink := &identity.IdentityEventSink{Writer: auditWriter}
	apiKeyProvider := authzengine.NewStoreAPIKeyProvider(st)
	// #70 系统设置页面与 JSON API 共用 settings.Service 校验/版本并发/审计钩子。
	settingsSvc, err := settings.NewService(st,
		settings.WithAuditRecorder(settingsAuditRecorder{writer: auditWriter}),
		settings.WithCommitHook(auditWriter.Commit),
	)
	if err != nil {
		closeAvatar()
		return nil, err
	}
	authzSvc, err := authzengine.NewEngine(st,
		authzengine.WithAuditSink(auditSink),
		authzengine.WithAPIKeyProvider(apiKeyProvider),
	)
	if err != nil {
		closeAvatar()
		return nil, err
	}
	// 认证服务通过 settings.Service 读取并校验 security.* 开关（单一事实源；
	// 缺失行默认全 false，读取失败/损坏文档 fail-closed 503）；头像存储未注入时
	// 头像端点 503 fail-closed；API Key provider 与 authzengine 共用同一实例/语义。
	identityOpts := []identity.Option{
		identity.WithSecuritySettingsProvider(settingsSvc),
		identity.WithBuiltinTOTPVerifier(),
		identity.WithAuditWriter(auditWriter),
		identity.WithAuditSink(identityAuditSink),
		identity.WithAPIKeyProvider(apiKeyProvider),
		identity.WithAPIKeyTeamAuthorizer(authzSvc),
	}
	if avatarStore != nil {
		identityOpts = append(identityOpts, identity.WithAvatarStore(avatarStore))
	}
	identitySvc, err := identity.New(st, cryptoSuite, identityOpts...)
	if err != nil {
		closeAvatar()
		return nil, err
	}
	apiKeyAuthenticator := identity.NewAPIKeyAuthenticator(identitySvc)
	authzAdminSvc, err := authzadmin.New(st, authzSvc,
		authzadmin.WithAuditWriter(auditWriter),
		authzadmin.WithTeamAPIKeyRevoker(identitySvc),
	)
	if err != nil {
		closeAvatar()
		return nil, err
	}
	// #64 核心只读审计查询服务与页面共用同一 internal/audit.Service；密钥环配置了
	// cursor 主用密钥时使用密钥环（跨副本/重启稳定验签），否则退化为进程内临时密钥。
	auditCursorSigner, err := newAuditCursorSigner(cfg, cryptoSuite)
	if err != nil {
		closeAvatar()
		return nil, err
	}
	auditQuerySvc := &audit.Service{DB: st, CursorSigner: auditCursorSigner}
	srvOpts := append([]server.Option{
		server.WithDB(st),
		server.WithMetrics(baseline),
		server.WithIdentity(identitySvc),
		server.WithAPIKeyAuthenticator(apiKeyAuthenticator),
		server.WithSettingsService(settingsSvc),
		server.WithAuthorizer(authzSvc),
		server.WithAuditSink(auditSink),
		server.WithAuditService(auditQuerySvc),
		server.WithAuthzAdminService(authzAdminSvc),
	}, opts...)
	srv, err := server.New(cfg, log, srvOpts...)
	if err != nil {
		closeAvatar()
		return nil, err
	}
	rt, err := newRuntimeState(cfg, log, st, srv.Metrics(), replicaID)
	if err != nil {
		closeAvatar()
		return nil, err
	}
	return &App{
		cfg: cfg, log: log, srv: srv, cryptoSuite: cryptoSuite,
		identity: identitySvc, settings: settingsSvc, avatarStore: avatarStore,
		runtime: rt, ownsStore: true,
	}, nil
}

// newAuditCursorSigner 为审计查询游标选择签名密钥：密钥环包含 cursor 用途 primary
// 密钥时复用该密钥（支持跨副本/重启验签），否则使用进程内临时 32 字节随机密钥。
func newAuditCursorSigner(cfg config.Config, suite *crypto.Suite) (*audit.CursorSigner, error) {
	if cfg.KeyringFile != "" && suite != nil {
		for _, status := range suite.KeyStatus() {
			if status.Purpose == crypto.PurposeCursor && status.State == crypto.KeyStatePrimary {
				return audit.NewCursorSigner(suite)
			}
		}
	}
	return audit.NewCursorSigner(nil)
}

// Settings 返回组合根构造的系统设置 service（未注入 Store 时为 nil）。
func (a *App) Settings() *settings.Service {
	if a == nil {
		return nil
	}
	return a.settings
}

// CryptoSuite 返回组合根构造的密码门面（已含 provider 与只读密钥环）。
func (a *App) CryptoSuite() crypto.CryptoSuite { return a.cryptoSuite }

// Identity 返回组合根构造的本地认证/会话服务（未注入 Store 时为 nil）。
func (a *App) Identity() *identity.Service { return a.identity }

// Store 返回组合根持有的 Store（未注入时为 nil）。
func (a *App) Store() *store.Store {
	if a.runtime == nil {
		return nil
	}
	return a.runtime.store
}

// Outbox 返回运行时事件 outbox（未注入 Store 时为 nil）。
func (a *App) Outbox() *events.Outbox {
	if a.runtime == nil {
		return nil
	}
	return a.runtime.outbox
}

// Queue 返回任务队列访问层（未注入 Store 时为 nil）。
func (a *App) Queue() *worker.Queue {
	if a.runtime == nil {
		return nil
	}
	return a.runtime.queue
}

// Worker 返回 worker 运行时（api 角色或未注入 Store 时为 nil）。
func (a *App) Worker() *worker.Worker {
	if a.runtime == nil {
		return nil
	}
	return a.runtime.worker
}

// Leader 返回 leader 管理器（api 角色或未注入 Store 时为 nil）。
func (a *App) Leader() *ha.LeaderManager {
	if a.runtime == nil {
		return nil
	}
	return a.runtime.leader
}

// RegisterTaskHandler 注册任务处理器（必须在 Start 前调用；api 角色不可用）。
func (a *App) RegisterTaskHandler(taskType string, handler worker.Handler) error {
	if a.runtime == nil {
		return errors.New("app: runtime not configured")
	}
	return a.runtime.RegisterHandler(taskType, handler)
}

// Start 启动运行时与角色对应的 HTTP 服务（worker 仅绑定运维监听）。
func (a *App) Start() error {
	if a.runtime != nil {
		if err := a.runtime.Start(); err != nil {
			a.closeResources()
			return err
		}
	}
	if err := a.srv.Start(); err != nil {
		if a.runtime != nil {
			ctx, cancel := context.WithTimeout(context.Background(), shutdownCleanupGrace)
			_ = a.runtime.Shutdown(ctx)
			cancel()
		}
		a.closeResources()
		return err
	}
	if a.cfg.Role.RunsWorker() {
		a.log.Info("worker lifecycle started", "event", "worker.start")
	}
	algorithms := make([]string, 0, 8)
	for _, alg := range a.cryptoSuite.Algorithms() {
		algorithms = append(algorithms, alg.ID)
	}
	// 仅输出 provider id、算法列表与密钥状态摘要（key_id/用途/状态），绝不输出材料。
	a.log.Info("crypto initialized",
		"event", "crypto.initialized",
		"provider", a.cryptoSuite.ProviderID(),
		"algorithms", algorithms,
		"keys", a.cryptoSuite.KeyStatus(),
	)
	fields := []any{
		"event", "server.started",
		"addr", a.srv.Addr(),
		"tls", a.cfg.TLSEnabled,
		"ha", a.cfg.HAEnabled,
	}
	if a.cfg.Role == config.RoleWorker {
		fields = append(fields, "listener", "worker_ops")
	} else {
		fields = append(fields, "listener", "main")
	}
	a.log.Info("service started", fields...)
	return nil
}

// Addr 返回实际绑定的监听地址。
func (a *App) Addr() string { return a.srv.Addr() }

// Wait 等待服务异常退出或 ctx 取消后按 SHUTDOWN_TIMEOUT 优雅停机，并释放配置锁与 Store。
func (a *App) Wait(ctx context.Context) error {
	defer a.closeResources()
	select {
	case err := <-a.srv.Done():
		if a.runtime != nil {
			shutdownCtx, cancel := context.WithTimeout(context.Background(), a.cfg.ShutdownTimeout)
			_ = a.runtime.Shutdown(shutdownCtx)
			cancel()
		}
		return err
	case <-ctx.Done():
		a.log.Info("service shutting down", "event", "server.shutdown_start", "timeout", a.cfg.ShutdownTimeout.String())
		if a.cfg.Role.RunsWorker() {
			a.log.Info("worker lifecycle stopping", "event", "worker.shutdown")
		}
		shutdownCtx, cancel := context.WithTimeout(context.Background(), a.cfg.ShutdownTimeout)
		defer cancel()
		var (
			serverErr  error
			runtimeErr error
			wg         sync.WaitGroup
		)
		if a.runtime != nil {
			wg.Add(1)
			go func() {
				defer wg.Done()
				runtimeErr = a.runtime.Shutdown(shutdownCtx)
			}()
		}
		serverErr = a.srv.Shutdown(shutdownCtx)
		wg.Wait()
		if runtimeErr != nil {
			a.log.Warn("worker runtime shutdown incomplete", "event", "runtime.shutdown_error", "error_class", "shutdown_error")
		}
		if serverErr != nil {
			a.log.Warn("graceful shutdown failed", "event", "server.shutdown_error", "error", serverErr)
		} else {
			a.log.Info("service stopped", "event", "server.shutdown_complete")
		}
		if serverErr != nil {
			return serverErr
		}
		return runtimeErr
	}
}

func (a *App) closeResources() {
	a.closeOnce.Do(func() {
		if a.runtime != nil {
			a.runtime.Close()
		}
		if a.ownsStore && a.runtime != nil && a.runtime.store != nil {
			if err := a.runtime.store.Close(); err != nil {
				a.log.Warn("release store failed", "event", "store.close_error", "error", err)
			}
		}
		if a.avatarStore != nil {
			if err := a.avatarStore.Close(); err != nil {
				a.log.Warn("release avatar storage failed", "event", "storage.close_error", "error", err)
			}
		}
		if err := a.cfg.Close(); err != nil {
			a.log.Warn("release config resources failed", "event", "config.close_error", "error", err)
		}
	})
}

// Run 启动角色生命周期直到 ctx 取消或异常退出，并释放配置与 Store 资源。
func (a *App) Run(ctx context.Context) error {
	if err := a.Start(); err != nil {
		a.closeResources()
		return err
	}
	return a.Wait(ctx)
}

// RunFromEnv 从进程环境加载配置、打开并初始化 Store、构造日志与运行时，返回退出错误。
// 可选 server.Option 供测试/组合根注入资产或依赖。
func RunFromEnv(ctx context.Context, opts ...server.Option) error {
	// 初始 logger 仅含固定字段，日志级别在配置加载后应用。
	boot := NewLogger(os.Stdout, slog.LevelInfo, "")
	cfg, err := config.Load()
	if err != nil {
		boot.Error("configuration invalid", "event", "config.invalid", "error", err)
		return err
	}
	log := NewLogger(os.Stdout, cfg.LogLevel, cfg.Role)
	st, err := openStore(ctx, cfg)
	if err != nil {
		log.Error("data store initialization failed", "event", "data.init_failed", "error_class", "store_init_failed")
		_ = cfg.Close()
		return err
	}
	a, err := NewWithStore(cfg, log, st, opts...)
	if err != nil {
		_ = st.Close()
		_ = cfg.Close()
		log.Error("composition root failed", "event", "app.init_failed", "error", err)
		return err
	}
	if err := a.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
		log.Error("service exited with error", "event", "app.failed", "error", err)
		return err
	}
	return nil
}

func openStore(ctx context.Context, cfg config.Config) (*store.Store, error) {
	var (
		st  *store.Store
		err error
	)
	switch cfg.DBDriver {
	case "postgres":
		st, err = store.Open(ctx, store.DialectPostgres, cfg.DatabaseURL.Value())
	case "sqlite":
		st, err = store.Open(ctx, store.DialectSQLite, store.SQLiteDatabasePath(cfg.DataDir),
			store.WithHeldLockFile(cfg.SQLiteLockFile()))
	default:
		return nil, errors.New("app: unsupported database driver")
	}
	if err != nil {
		return nil, err
	}
	if err := st.Initialize(ctx); err != nil {
		_ = st.Close()
		return nil, err
	}
	return st, nil
}

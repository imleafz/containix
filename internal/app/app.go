package app

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"sync"

	"github.com/imleafz/containix/internal/config"
	"github.com/imleafz/containix/internal/crypto"
	"github.com/imleafz/containix/internal/server"
)

// App 持有组合根装配的依赖与生命周期。
type App struct {
	cfg         config.Config
	log         *slog.Logger
	srv         *server.Server
	cryptoSuite *crypto.Suite
	closeOnce   sync.Once
}

// New 构造组合根；不产生任何 IO 副作用或监听。
// 标准 provider 与只读密钥环在此按配置构造：密钥环缺失时允许无密钥单进程启动
// （加密等写操作 fail-closed 返回 ErrKeyringMissing）；密钥环非法/不受支持时失败。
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

// CryptoSuite 返回组合根构造的密码门面（已含 provider 与只读密钥环）。
func (a *App) CryptoSuite() crypto.CryptoSuite { return a.cryptoSuite }

// Start 绑定监听并启动角色对应的 HTTP 服务（worker 仅绑定运维监听）。
func (a *App) Start() error {
	if err := a.srv.Start(); err != nil {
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

// Wait 等待服务异常退出或 ctx 取消后按 SHUTDOWN_TIMEOUT 优雅停机，并释放配置锁。
func (a *App) Wait(ctx context.Context) error {
	defer a.closeConfig()
	select {
	case err := <-a.srv.Done():
		return err
	case <-ctx.Done():
		a.log.Info("service shutting down", "event", "server.shutdown_start", "timeout", a.cfg.ShutdownTimeout.String())
		if a.cfg.Role.RunsWorker() {
			a.log.Info("worker lifecycle stopping", "event", "worker.shutdown")
		}
		shutdownCtx, cancel := context.WithTimeout(context.Background(), a.cfg.ShutdownTimeout)
		defer cancel()
		err := a.srv.Shutdown(shutdownCtx)
		if err != nil {
			a.log.Warn("graceful shutdown failed", "event", "server.shutdown_error", "error", err)
		} else {
			a.log.Info("service stopped", "event", "server.shutdown_complete")
		}
		return err
	}
}

func (a *App) closeConfig() {
	a.closeOnce.Do(func() {
		if err := a.cfg.Close(); err != nil {
			a.log.Warn("release config resources failed", "event", "config.close_error", "error", err)
		}
	})
}

// Run 启动角色生命周期直到 ctx 取消或异常退出，并释放配置持有的锁资源。
func (a *App) Run(ctx context.Context) error {
	defer a.closeConfig()
	if err := a.Start(); err != nil {
		return err
	}
	return a.Wait(ctx)
}

// RunFromEnv 从进程环境加载配置、构造日志并运行服务端，返回退出错误。
func RunFromEnv(ctx context.Context) error {
	// 初始 logger 仅含固定字段，日志级别在配置加载后应用。
	boot := NewLogger(os.Stdout, slog.LevelInfo, "")
	cfg, err := config.Load()
	if err != nil {
		boot.Error("configuration invalid", "event", "config.invalid", "error", err)
		return err
	}
	log := NewLogger(os.Stdout, cfg.LogLevel, cfg.Role)
	a, err := New(cfg, log)
	if err != nil {
		log.Error("composition root failed", "event", "app.init_failed", "error", err)
		return err
	}
	if err := a.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
		log.Error("service exited with error", "event", "app.failed", "error", err)
		return err
	}
	return nil
}

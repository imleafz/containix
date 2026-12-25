package app_test

import (
	"context"
	"io"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/imleafz/containix/internal/app"
	"github.com/imleafz/containix/internal/config"
	"github.com/imleafz/containix/internal/opsbaseline"
	"github.com/imleafz/containix/internal/server"
	"github.com/imleafz/containix/internal/store"
)

func TestAppCompositionRootInjectsStoreForReadiness(t *testing.T) {
	dataDir := t.TempDir()
	cfg, err := config.LoadFromEnviron([]string{
		opsbaseline.EnvDataDir + "=" + dataDir,
		opsbaseline.EnvAddr + "=127.0.0.1:0",
		opsbaseline.EnvWorkerAddr + "=127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	ctx := context.Background()
	st, err := store.Open(ctx, store.DialectSQLite, filepath.Join(dataDir, store.SQLiteDatabaseFileName),
		store.WithHeldLockFile(cfg.SQLiteLockFile()))
	if err != nil {
		_ = cfg.Close()
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = st.Close() }()
	if err := st.Initialize(ctx); err != nil {
		_ = cfg.Close()
		t.Fatalf("initialize store: %v", err)
	}
	log := app.NewLogger(io.Discard, cfg.LogLevel, cfg.Role)
	a, err := app.New(cfg, log, append([]server.Option{server.WithDB(st)}, appTestOptions()...)...)
	if err != nil {
		_ = cfg.Close()
		t.Fatalf("new app: %v", err)
	}
	if err := a.Start(); err != nil {
		_ = cfg.Close()
		t.Fatalf("start app: %v", err)
	}
	runCtx, cancel := context.WithCancel(context.Background())
	waitCh := make(chan error, 1)
	go func() { waitCh <- a.Wait(runCtx) }()
	base := "http://" + a.Addr()
	resp, err := (&http.Client{Timeout: 3 * time.Second}).Get(base + "/ready")
	if err != nil {
		cancel()
		t.Fatalf("GET /ready: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "ready\n" {
		cancel()
		t.Fatalf("/ready = %d %q", resp.StatusCode, string(body))
	}
	resp, err = (&http.Client{Timeout: 3 * time.Second}).Get(base + "/health")
	if err != nil {
		cancel()
		t.Fatalf("GET /health: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		cancel()
		t.Fatalf("/health = %d", resp.StatusCode)
	}
	cancel()
	select {
	case err := <-waitCh:
		if err != nil {
			t.Fatalf("wait: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("app did not shut down")
	}
}

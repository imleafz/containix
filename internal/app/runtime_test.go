package app_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/imleafz/containix/internal/app"
	"github.com/imleafz/containix/internal/config"
	"github.com/imleafz/containix/internal/events"
	"github.com/imleafz/containix/internal/ha"
	"github.com/imleafz/containix/internal/opsbaseline"
	"github.com/imleafz/containix/internal/store"
	"github.com/imleafz/containix/internal/testutil/testdb"
	"github.com/imleafz/containix/internal/worker"
)

func waitUntil(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("condition not satisfied within %s", timeout)
}

func sqliteAppConfig(t *testing.T, extra map[string]string) (config.Config, string) {
	t.Helper()
	dataDir := t.TempDir()
	env := map[string]string{
		opsbaseline.EnvDataDir:    dataDir,
		opsbaseline.EnvAddr:       "127.0.0.1:0",
		opsbaseline.EnvWorkerAddr: "127.0.0.1:0",
	}
	for k, v := range extra {
		env[k] = v
	}
	vars := make([]string, 0, len(env))
	for k, v := range env {
		vars = append(vars, k+"="+v)
	}
	cfg, err := config.LoadFromEnviron(vars)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	return cfg, dataDir
}

func openAppStore(t *testing.T, cfg config.Config) *store.Store {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, store.DialectSQLite, store.SQLiteDatabasePath(cfg.DataDir),
		store.WithHeldLockFile(cfg.SQLiteLockFile()))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	if err := st.Initialize(ctx); err != nil {
		_ = st.Close()
		t.Fatalf("initialize store: %v", err)
	}
	return st
}

func TestAppSQLiteRuntimeTaskOutboxAndShutdown(t *testing.T) {
	cfg, _ := sqliteAppConfig(t, nil)
	st := openAppStore(t, cfg)
	buf := &syncBuffer{}
	log := app.NewLogger(buf, cfg.LogLevel, cfg.Role)
	a, err := app.NewWithStore(cfg, log, st, appTestOptions()...)
	if err != nil {
		_ = st.Close()
		_ = cfg.Close()
		t.Fatalf("NewWithStore: %v", err)
	}
	if a.Settings() == nil {
		t.Fatal("NewWithStore did not construct the system settings service")
	}
	var mu sync.Mutex
	var seenPayload string
	started := make(chan struct{})
	if err := a.RegisterTaskHandler("work", worker.HandlerFunc(func(ctx context.Context, exec *worker.Execution) (json.RawMessage, error) {
		mu.Lock()
		seenPayload = string(exec.Payload())
		mu.Unlock()
		select {
		case <-started:
		default:
			close(started)
		}
		return json.RawMessage(`{"ok":true,"password":"hunter2"}`), nil
	})); err != nil {
		t.Fatalf("RegisterTaskHandler: %v", err)
	}
	if err := a.Start(); err != nil {
		_ = st.Close()
		_ = cfg.Close()
		t.Fatalf("Start: %v", err)
	}
	runCtx, cancel := context.WithCancel(context.Background())
	waitCh := make(chan error, 1)
	go func() { waitCh <- a.Wait(runCtx) }()

	resp, err := (&http.Client{Timeout: 3 * time.Second}).Get("http://" + a.Addr() + "/ready")
	if err != nil {
		cancel()
		t.Fatalf("GET /ready: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		cancel()
		t.Fatalf("/ready=%d, want 200", resp.StatusCode)
	}
	if a.Outbox() == nil || a.Queue() == nil || a.Worker() == nil || a.Leader() == nil {
		cancel()
		t.Fatal("runtime components not assembled for role all")
	}
	waitUntil(t, 2*time.Second, func() bool { return a.Leader().IsLeader() })

	// 事务 outbox 提交后进程内广播唤醒。
	subCtx, subCancel := context.WithCancel(context.Background())
	defer subCancel()
	sub, err := a.Outbox().Subscribe(subCtx, events.SubscribeOptions{StartAtHead: true, Buffer: 8})
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	ev, err := a.Outbox().Append(runCtx, events.EventInput{
		Topic: "activity", EventType: "app.started", Payload: json.RawMessage(`{"token":"secret-token","ok":true}`),
	})
	if err != nil {
		cancel()
		t.Fatalf("Outbox.Append: %v", err)
	}
	select {
	case got := <-sub.Events():
		if got.ID != ev.ID || strings.Contains(string(got.Payload), "secret-token") {
			cancel()
			t.Fatalf("unexpected event: %+v", got)
		}
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("outbox subscriber did not receive event")
	}
	sub.Close()

	// worker 认领并执行任务：保留键对处理器不可见，结果脱敏。
	key := "idem:v1:app"
	task, err := a.Queue().Enqueue(runCtx, worker.EnqueueInput{
		TaskType: "work", IdempotencyKey: &key,
		Payload: json.RawMessage(`{"job":"x","_containix_idempotency":{"version":1},"token":"hidden"}`),
	})
	if err != nil {
		cancel()
		t.Fatalf("Enqueue: %v", err)
	}
	waitUntil(t, 3*time.Second, func() bool {
		got, err := a.Queue().Get(runCtx, task.ID)
		return err == nil && got.State == worker.TaskSucceeded
	})
	got, err := a.Queue().Get(runCtx, task.ID)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	if strings.Contains(string(got.Result), "hunter2") || !strings.Contains(string(got.Result), "[REDACTED]") {
		cancel()
		t.Fatalf("result not redacted: %s", got.Result)
	}
	mu.Lock()
	payload := seenPayload
	mu.Unlock()
	if strings.Contains(payload, "_containix_idempotency") || strings.Contains(payload, "hidden") ||
		!strings.Contains(payload, `"job":"x"`) {
		cancel()
		t.Fatalf("handler payload not stripped/redacted: %s", payload)
	}
	if !a.Leader().IsLeader() {
		cancel()
		t.Fatal("local sqlite leader should be held while running")
	}

	// 优雅停机：释放本地 leader、停止 worker/outbox、关闭 store 与配置锁。
	cancel()
	select {
	case err := <-waitCh:
		if err != nil {
			t.Fatalf("Wait: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("app did not shut down")
	}
	if a.Leader().IsLeader() {
		t.Fatal("leader still held after shutdown")
	}
	if err := st.Ping(context.Background()); !errors.Is(err, store.ErrClosed) {
		t.Fatalf("store not closed after shutdown: %v", err)
	}
	// 配置锁已释放：可再次加载同一 DATA_DIR。
	probe, err := config.LoadFromEnviron([]string{opsbaseline.EnvDataDir + "=" + cfg.DataDir})
	if err != nil {
		t.Fatalf("config lock not released: %v", err)
	}
	_ = probe.Close()
	logs := buf.String()
	for _, forbidden := range []string{"secret-token", "hunter2", "hidden"} {
		if strings.Contains(logs, forbidden) {
			t.Fatalf("logs leaked %q: %s", forbidden, logs)
		}
	}
	if strings.Contains(logs, `"event":"worker.start"`) == false || strings.Contains(logs, `"event":"server.shutdown_complete"`) == false {
		t.Fatalf("missing lifecycle logs: %s", logs)
	}
}

func TestAppSQLiteForcedShutdownRequeuesTask(t *testing.T) {
	cfg, dataDir := sqliteAppConfig(t, map[string]string{opsbaseline.EnvShutdownTimeout: "1s"})
	st := openAppStore(t, cfg)
	log := app.NewLogger(io.Discard, cfg.LogLevel, cfg.Role)
	a, err := app.NewWithStore(cfg, log, st, appTestOptions()...)
	if err != nil {
		_ = st.Close()
		_ = cfg.Close()
		t.Fatal(err)
	}
	started := make(chan struct{})
	if err := a.RegisterTaskHandler("block", worker.HandlerFunc(func(ctx context.Context, exec *worker.Execution) (json.RawMessage, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	})); err != nil {
		_ = st.Close()
		_ = cfg.Close()
		t.Fatal(err)
	}
	if err := a.Start(); err != nil {
		_ = st.Close()
		_ = cfg.Close()
		t.Fatal(err)
	}
	runCtx, cancel := context.WithCancel(context.Background())
	waitCh := make(chan error, 1)
	go func() { waitCh <- a.Wait(runCtx) }()
	task, err := a.Queue().Enqueue(context.Background(), worker.EnqueueInput{TaskType: "block", Payload: json.RawMessage(`{}`)})
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		cancel()
		t.Fatal("task handler not started")
	}
	cancel()
	select {
	case err := <-waitCh:
		if err != nil {
			t.Fatalf("Wait: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("app did not shut down within timeout")
	}
	// App 已关闭 store；重新打开 SQLite 文件验证任务被回队（attempts 已计）。
	ctx := context.Background()
	reopened, err := store.Open(ctx, store.DialectSQLite, filepath.Join(dataDir, store.SQLiteDatabaseFileName))
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer func() { _ = reopened.Close() }()
	if err := reopened.VerifySchema(ctx); err != nil {
		t.Fatalf("verify schema: %v", err)
	}
	q, err := worker.NewQueue(reopened)
	if err != nil {
		t.Fatal(err)
	}
	got, err := q.Get(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != worker.TaskQueued || got.Attempts != 1 || got.LastError == nil || *got.LastError != "worker_shutdown" ||
		got.LeaseOwner != nil || !got.FinishedAt.IsZero() {
		t.Fatalf("task after forced shutdown=%+v", got)
	}
}

func pgSplitEnv(t *testing.T, dsn, role string) map[string]string {
	t.Helper()
	return map[string]string{
		opsbaseline.EnvRole:            role,
		opsbaseline.EnvDBDriver:        "postgres",
		opsbaseline.EnvDatabaseURL:     dsn,
		opsbaseline.EnvDataDir:         t.TempDir(),
		opsbaseline.EnvStorageDir:      filepath.Join(t.TempDir(), "shared"),
		opsbaseline.EnvKeyringFile:     writeKeyring(t),
		opsbaseline.EnvAddr:            "127.0.0.1:0",
		opsbaseline.EnvWorkerAddr:      "127.0.0.1:0",
		opsbaseline.EnvShutdownTimeout: "5s",
	}
}

func loadEnvConfig(t *testing.T, env map[string]string) config.Config {
	t.Helper()
	vars := make([]string, 0, len(env))
	for k, v := range env {
		vars = append(vars, k+"="+v)
	}
	cfg, err := config.LoadFromEnviron(vars)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	return cfg
}

func TestAppPostgresRoleSplitAPIAndWorker(t *testing.T) {
	t.Run("api role does not claim tasks or run leader", func(t *testing.T) {
		db := testdb.Postgres(t)
		st := db.Open(t)
		cfg := loadEnvConfig(t, pgSplitEnv(t, db.DSN(), "api"))
		a, err := app.NewWithStore(cfg, app.NewLogger(io.Discard, cfg.LogLevel, cfg.Role), st, appTestOptions()...)
		if err != nil {
			_ = cfg.Close()
			t.Fatal(err)
		}
		if err := a.Start(); err != nil {
			_ = cfg.Close()
			t.Fatal(err)
		}
		if a.Worker() != nil || a.Leader() != nil {
			t.Fatal("api role must not run worker/leader")
		}
		// 注册副本 + 启动 outbox。
		waitUntil(t, 3*time.Second, func() bool {
			var role string
			var state string
			err := st.QueryRow(context.Background(), "SELECT role, state FROM replicas LIMIT 1").Scan(&role, &state)
			return err == nil && role == "api" && state == "active"
		})
		task, err := a.Queue().Enqueue(context.Background(), worker.EnqueueInput{TaskType: "work"})
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(150 * time.Millisecond)
		got, err := a.Queue().Get(context.Background(), task.ID)
		if err != nil || got.State != worker.TaskQueued || got.Attempts != 0 {
			t.Fatalf("api role claimed task: %+v err=%v", got, err)
		}
		var leases int64
		if err := st.QueryRow(context.Background(), "SELECT COUNT(*) FROM leader_leases").Scan(&leases); err != nil || leases != 0 {
			t.Fatalf("api role created leader lease: count=%d err=%v", leases, err)
		}
		runCtx, cancel := context.WithCancel(context.Background())
		waitCh := make(chan error, 1)
		go func() { waitCh <- a.Wait(runCtx) }()
		cancel()
		select {
		case err := <-waitCh:
			if err != nil {
				t.Fatalf("Wait: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("app did not shut down")
		}
		st2 := db.Open(t)
		var state string
		var leftAt *int64
		if err := st2.QueryRow(context.Background(), "SELECT state, left_at FROM replicas LIMIT 1").Scan(&state, &leftAt); err != nil {
			t.Fatalf("read replica after shutdown: %v", err)
		}
		if state != ha.ReplicaLeft || leftAt == nil {
			t.Fatalf("replica after shutdown state=%q left_at=%v", state, leftAt)
		}
	})

	t.Run("worker role runs tasks and leader then drains", func(t *testing.T) {
		db := testdb.Postgres(t)
		st := db.Open(t)
		cfg := loadEnvConfig(t, pgSplitEnv(t, db.DSN(), "worker"))
		a, err := app.NewWithStore(cfg, app.NewLogger(io.Discard, cfg.LogLevel, cfg.Role), st, appTestOptions()...)
		if err != nil {
			_ = cfg.Close()
			t.Fatal(err)
		}
		var ran atomic.Bool
		if err := a.RegisterTaskHandler("work", worker.HandlerFunc(func(ctx context.Context, exec *worker.Execution) (json.RawMessage, error) {
			ran.Store(true)
			return json.RawMessage(`{"ok":true}`), nil
		})); err != nil {
			_ = cfg.Close()
			t.Fatal(err)
		}
		if err := a.Start(); err != nil {
			_ = cfg.Close()
			t.Fatal(err)
		}
		if a.Worker() == nil || a.Leader() == nil {
			t.Fatal("worker role runtime missing")
		}
		runCtx, cancel := context.WithCancel(context.Background())
		waitCh := make(chan error, 1)
		go func() { waitCh <- a.Wait(runCtx) }()
		waitUntil(t, 4*time.Second, func() bool { return a.Leader().IsLeader() })
		lease, ok := a.Leader().Status()
		if !ok || lease.Term < 1 {
			t.Fatalf("worker leader status=%+v ok=%v", lease, ok)
		}
		waitUntil(t, 3*time.Second, func() bool {
			var role, state string
			err := st.QueryRow(context.Background(), "SELECT role, state FROM replicas LIMIT 1").Scan(&role, &state)
			return err == nil && role == "worker" && state == "active"
		})
		task, err := a.Queue().Enqueue(runCtx, worker.EnqueueInput{TaskType: "work"})
		if err != nil {
			t.Fatal(err)
		}
		waitUntil(t, 4*time.Second, func() bool {
			got, err := a.Queue().Get(runCtx, task.ID)
			return err == nil && got.State == worker.TaskSucceeded
		})
		if !ran.Load() {
			t.Fatal("worker handler did not run")
		}
		cancel()
		select {
		case err := <-waitCh:
			if err != nil {
				t.Fatalf("Wait: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("app did not shut down")
		}
		// 重新打开连接验证副本 left 与 leader 租约已释放（可被其他副本立即接管）。
		st2 := db.Open(t)
		var state string
		if err := st2.QueryRow(context.Background(), "SELECT state FROM replicas LIMIT 1").Scan(&state); err != nil || state != ha.ReplicaLeft {
			t.Fatalf("replica state=%q err=%v, want left", state, err)
		}
		ls, err := ha.NewLeaseStore(st2)
		if err != nil {
			t.Fatal(err)
		}
		next, err := ls.Acquire(context.Background(), ha.DefaultLeaseName, "other-replica", 5*time.Second)
		if err != nil {
			t.Fatalf("leader lease not released for takeover: %v", err)
		}
		if next.Term <= lease.Term {
			t.Fatalf("takeover term=%d, want > %d", next.Term, lease.Term)
		}
		if err := ls.Release(context.Background(), next); err != nil {
			t.Fatal(err)
		}
	})
}

func TestRunFromEnvSQLiteInitializesStoreAndStops(t *testing.T) {
	dataDir := t.TempDir()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	t.Setenv(opsbaseline.EnvDataDir, dataDir)
	t.Setenv(opsbaseline.EnvAddr, addr)
	t.Setenv(opsbaseline.EnvWorkerAddr, "127.0.0.1:0")
	t.Setenv(opsbaseline.EnvShutdownTimeout, "1s")
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- app.RunFromEnv(ctx, appTestOptions()...) }()
	dbPath := filepath.Join(dataDir, store.SQLiteDatabaseFileName)
	waitUntil(t, 5*time.Second, func() bool {
		resp, err := (&http.Client{Timeout: 500 * time.Millisecond}).Get("http://" + addr + "/ready")
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	})
	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("RunFromEnv: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("RunFromEnv did not stop")
	}
	// 验证 schema 已初始化且锁已释放。
	probe, err := config.LoadFromEnviron([]string{opsbaseline.EnvDataDir + "=" + dataDir})
	if err != nil {
		t.Fatalf("reload config: %v", err)
	}
	defer func() { _ = probe.Close() }()
	st, err := store.OpenSQLite(context.Background(), dbPath, store.WithHeldLockFile(probe.SQLiteLockFile()))
	if err != nil {
		t.Fatalf("open sqlite after shutdown: %v", err)
	}
	defer func() { _ = st.Close() }()
	if err := st.VerifySchema(context.Background()); err != nil {
		t.Fatalf("schema not initialized: %v", err)
	}
}

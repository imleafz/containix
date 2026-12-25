package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/imleafz/containix/internal/config"
	"github.com/imleafz/containix/internal/metrics"
)

type fakePinger struct {
	mu        sync.Mutex
	err       error
	calls     int
	delay     time.Duration
	started   chan struct{}
	startOnce sync.Once
}

func (p *fakePinger) Ping(ctx context.Context) error {
	p.mu.Lock()
	p.calls++
	err := p.err
	delay := p.delay
	started := p.started
	p.mu.Unlock()
	if started != nil {
		p.startOnce.Do(func() { close(started) })
	}
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return err
}

func (p *fakePinger) SetDelay(delay time.Duration) {
	p.mu.Lock()
	p.delay = delay
	p.mu.Unlock()
}

func (p *fakePinger) Calls() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls
}

func (p *fakePinger) SetErr(err error) {
	p.mu.Lock()
	p.err = err
	p.mu.Unlock()
}

func newReadinessForTest(t *testing.T, pinger *fakePinger, storageDir string, now *time.Time, base *metrics.Baseline) *readinessChecker {
	t.Helper()
	if base == nil {
		base = metrics.NewBaseline("test", "all", "go")
	}
	return newReadinessChecker(readinessOptions{
		db:         pinger,
		storageDir: storageDir,
		metrics:    base,
		logger:     slog.New(slog.NewJSONHandler(io.Discard, nil)),
		now:        func() time.Time { return *now },
	})
}

func TestReadinessCacheSuccessFailureAndRecovery(t *testing.T) {
	dir := t.TempDir()
	pinger := &fakePinger{}
	now := time.Unix(1700000000, 0).UTC()
	base := metrics.NewBaseline("test", "all", "go")
	checker := newReadinessForTest(t, pinger, dir, &now, base)

	if !checker.Check(context.Background()) {
		t.Fatal("expected ready")
	}
	if pinger.Calls() != 1 {
		t.Fatalf("ping calls = %d, want 1", pinger.Calls())
	}
	if base.Ready.Value() != 1 || base.DBUp.Value() != 1 {
		t.Fatalf("gauges ready=%v db_up=%v", base.Ready.Value(), base.DBUp.Value())
	}
	if base.ReadyProbeDuration.Count("database") != 1 || base.ReadyProbeDuration.Count("storage") != 1 {
		t.Fatalf("probe duration observations = db:%d storage:%d",
			base.ReadyProbeDuration.Count("database"), base.ReadyProbeDuration.Count("storage"))
	}
	// 缓存命中不重复探测（含 duration 计数不增）。
	now = now.Add(4*time.Second + 999*time.Millisecond)
	if !checker.Check(context.Background()) {
		t.Fatal("expected cached ready")
	}
	if pinger.Calls() != 1 || base.ReadyProbeDuration.Count("database") != 1 || base.ReadyProbeDuration.Count("storage") != 1 {
		t.Fatalf("cache hit re-probed: pings=%d durations db=%d storage=%d",
			pinger.Calls(), base.ReadyProbeDuration.Count("database"), base.ReadyProbeDuration.Count("storage"))
	}

	// 过期 + 数据库失败。
	pinger.SetErr(errors.New("db down: /secret/path password=leak"))
	now = now.Add(time.Second)
	if checker.Check(context.Background()) {
		t.Fatal("expected not ready after db failure")
	}
	if pinger.Calls() != 2 {
		t.Fatalf("ping calls = %d, want 2 after cache expiry", pinger.Calls())
	}
	if base.Ready.Value() != 0 || base.DBUp.Value() != 0 {
		t.Fatalf("gauges after failure ready=%v db_up=%v", base.Ready.Value(), base.DBUp.Value())
	}
	if base.ReadyProbeFailures.Value("database") != 1 || base.ReadyProbeFailures.Value("storage") != 0 {
		t.Fatalf("failure counters db=%v storage=%v",
			base.ReadyProbeFailures.Value("database"), base.ReadyProbeFailures.Value("storage"))
	}
	if base.DBErrors.Value("ping") != 1 {
		t.Fatalf("db ping error counter = %v, want 1", base.DBErrors.Value("ping"))
	}
	// 失败结果缓存不超过 5s。
	now = now.Add(4 * time.Second)
	if checker.Check(context.Background()) {
		t.Fatal("expected cached failure")
	}
	if pinger.Calls() != 2 || base.ReadyProbeFailures.Value("database") != 1 {
		t.Fatalf("failure cache re-probed: pings=%d failures=%v", pinger.Calls(), base.ReadyProbeFailures.Value("database"))
	}
	// 过期后恢复。
	pinger.SetErr(nil)
	now = now.Add(time.Second)
	if !checker.Check(context.Background()) {
		t.Fatal("expected recovery after cache expiry")
	}
	if pinger.Calls() != 3 || base.Ready.Value() != 1 || base.DBUp.Value() != 1 {
		t.Fatalf("recovery state pings=%d ready=%v db_up=%v", pinger.Calls(), base.Ready.Value(), base.DBUp.Value())
	}
}

func TestReadinessStorageFailureAndNoDetails(t *testing.T) {
	pinger := &fakePinger{}
	now := time.Unix(1700000000, 0).UTC()
	base := metrics.NewBaseline("test", "all", "go")
	secretPath := "/var/lib/containix/secret-storage"
	checker := newReadinessChecker(readinessOptions{
		db:         pinger,
		storageDir: secretPath,
		storageProbe: func(ctx context.Context, dir string) error {
			return errors.New("permission denied: " + dir)
		},
		metrics: base,
		logger:  slog.New(slog.NewJSONHandler(io.Discard, nil)),
		now:     func() time.Time { return now },
	})
	if checker.Check(context.Background()) {
		t.Fatal("expected not ready on storage failure")
	}
	if base.ReplicaDraining.Value() != 0 || base.Ready.Value() != 0 || base.DBUp.Value() != 1 {
		t.Fatalf("unexpected gauges ready=%v db=%v", base.Ready.Value(), base.DBUp.Value())
	}
	if base.ReadyProbeFailures.Value("storage") != 1 || base.ReadyProbeFailures.Value("database") != 0 {
		t.Fatalf("unexpected failure counters: storage=%v database=%v",
			base.ReadyProbeFailures.Value("storage"), base.ReadyProbeFailures.Value("database"))
	}
}

func TestReadinessProbeTimeout(t *testing.T) {
	dir := t.TempDir()
	pinger := &fakePinger{delay: 100 * time.Millisecond}
	now := time.Unix(1700000000, 0).UTC()
	base := metrics.NewBaseline("test", "all", "go")
	checker := newReadinessChecker(readinessOptions{
		db:         pinger,
		storageDir: dir,
		metrics:    base,
		logger:     slog.New(slog.NewJSONHandler(io.Discard, nil)),
		now:        func() time.Time { return now },
		timeout:    5 * time.Millisecond,
	})
	start := time.Now()
	if checker.Check(context.Background()) {
		t.Fatal("expected timeout to fail readiness")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("timeout not enforced, elapsed=%v", elapsed)
	}
	if base.ReadyProbeFailures.Value("database") != 1 {
		t.Fatalf("timeout failure not counted: %v", base.ReadyProbeFailures.Value("database"))
	}
}

func TestReadinessDrainingImmediateInvalidation(t *testing.T) {
	dir := t.TempDir()
	pinger := &fakePinger{}
	now := time.Unix(1700000000, 0).UTC()
	base := metrics.NewBaseline("test", "all", "go")
	checker := newReadinessForTest(t, pinger, dir, &now, base)
	if !checker.Check(context.Background()) {
		t.Fatal("expected ready")
	}
	if changed := checker.SetDraining(true); !changed {
		t.Fatal("SetDraining should report changed")
	}
	if checker.draining.Load() != true || base.ReplicaDraining.Value() != 1 || base.Ready.Value() != 0 {
		t.Fatalf("draining state/metrics wrong: draining=%v gauge=%v ready=%v",
			checker.draining.Load(), base.ReplicaDraining.Value(), base.Ready.Value())
	}
	before := pinger.Calls()
	if checker.Check(context.Background()) {
		t.Fatal("draining replica must not be ready")
	}
	if pinger.Calls() != before {
		t.Fatalf("draining check performed database probe: calls %d -> %d", before, pinger.Calls())
	}
	if checker.SetDraining(true) {
		t.Fatal("second SetDraining(true) should not report changed")
	}
	if !checker.SetDraining(false) || base.ReplicaDraining.Value() != 0 {
		t.Fatal("clearing drain failed")
	}
	if !checker.Check(context.Background()) {
		t.Fatal("expected ready after clearing drain")
	}
}

func TestReadinessStorageProbeCleansUpAndDetectsUnwritable(t *testing.T) {
	dir := t.TempDir()
	if err := probeStorageDir(context.Background(), dir); err != nil {
		t.Fatalf("probeStorageDir: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("probe left files behind: %v", entries)
	}
	// 只读目录在非 root 下失败；root 下无法可靠模拟，改用不存在目录。
	missing := filepath.Join(dir, "does-not-exist")
	if err := probeStorageDir(context.Background(), missing); err == nil {
		t.Fatal("probe on missing directory should fail")
	}
	if err := probeStorageDir(context.Background(), ""); err == nil {
		t.Fatal("probe with empty dir should fail")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := probeStorageDir(ctx, dir); err == nil {
		t.Fatal("probe with canceled context should fail")
	}
}

func TestReadinessProbeDoesNotOverwriteBusinessFiles(t *testing.T) {
	dir := t.TempDir()
	business := filepath.Join(dir, "business.txt")
	if err := os.WriteFile(business, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		if err := probeStorageDir(context.Background(), dir); err != nil {
			t.Fatalf("probe %d: %v", i, err)
		}
	}
	got, err := os.ReadFile(business)
	if err != nil || string(got) != "keep" {
		t.Fatalf("business file altered: %q err=%v", got, err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 || entries[0].Name() != "business.txt" {
		t.Fatalf("unexpected leftover files: %v", entries)
	}
}

func TestClassifyProbeErrorNeverLeaksRawText(t *testing.T) {
	if got := classifyProbeError(context.DeadlineExceeded); got != "timeout" {
		t.Fatalf("deadline = %q", got)
	}
	if got := classifyProbeError(context.Canceled); got != "canceled" {
		t.Fatalf("canceled = %q", got)
	}
	if got := classifyProbeError(errors.New("secret /path SQL")); got != "probe_failed" || strings.Contains(got, "secret") {
		t.Fatalf("raw error leaked: %q", got)
	}
}

func TestServerShutdownDrainsReadinessImmediately(t *testing.T) {
	base := metrics.NewBaseline("test", "all", "go")
	now := time.Unix(1700000000, 0).UTC()
	pinger := &fakePinger{}
	cfg := config.Config{Role: config.RoleAll, StorageDir: t.TempDir(), Addr: "127.0.0.1:0", ShutdownTimeout: time.Second}
	s, err := New(cfg, slog.New(slog.NewJSONHandler(io.Discard, nil)),
		WithDB(pinger), WithMetrics(base), WithClock(func() time.Time { return now }), WithAssets(internalTestAssets()))
	if err != nil {
		t.Fatal(err)
	}
	if !s.ready.Check(context.Background()) {
		t.Fatal("expected ready before shutdown")
	}
	if err := s.Shutdown(context.Background()); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
	if s.ready.Check(context.Background()) {
		t.Fatal("draining server must report not ready")
	}
	if base.ReplicaDraining.Value() != 1 || base.Ready.Value() != 0 {
		t.Fatalf("draining metrics ready=%v draining=%v", base.Ready.Value(), base.ReplicaDraining.Value())
	}
	if s.http.ReadHeaderTimeout == 0 || s.http.ReadTimeout == 0 || s.http.IdleTimeout == 0 || s.http.MaxHeaderBytes == 0 {
		t.Fatalf("server timeouts not configured: %+v", s.http)
	}
}

func TestReadinessCallerCanceledDoesNotCacheFailure(t *testing.T) {
	dir := t.TempDir()
	started := make(chan struct{})
	pinger := &fakePinger{delay: time.Second, started: started}
	now := time.Unix(1700000000, 0).UTC()
	base := metrics.NewBaseline("test", "all", "go")
	checker := newReadinessChecker(readinessOptions{
		db:         pinger,
		storageDir: dir,
		metrics:    base,
		logger:     slog.New(slog.NewJSONHandler(io.Discard, nil)),
		now:        func() time.Time { return now },
	})
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-started
		cancel()
	}()
	if checker.Check(ctx) {
		t.Fatal("canceled caller must not report ready")
	}
	if base.ReadyProbeFailures.Value("database") != 0 || base.ReadyProbeFailures.Value("storage") != 0 {
		t.Fatalf("canceled caller counted as failure: db=%v storage=%v",
			base.ReadyProbeFailures.Value("database"), base.ReadyProbeFailures.Value("storage"))
	}
	checker.mu.Lock()
	cached := checker.cached
	checker.mu.Unlock()
	if cached != nil {
		t.Fatalf("canceled probe wrote cache: %+v", cached)
	}
	pinger.SetDelay(0)
	if !checker.Check(context.Background()) {
		t.Fatal("canceled caller poisoned readiness cache")
	}
	if base.Ready.Value() != 1 || base.DBUp.Value() != 1 {
		t.Fatalf("recovery gauges ready=%v db_up=%v", base.Ready.Value(), base.DBUp.Value())
	}
}

func TestProbeStorageDirCanceledCleansUp(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := probeStorageDir(ctx, dir); !errors.Is(err, context.Canceled) {
		t.Fatalf("probeStorageDir canceled err = %v, want context.Canceled", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("canceled probe left files: %v", entries)
	}
}

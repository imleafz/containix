package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/metrics"
	"github.com/imleafz/containix/internal/opsbaseline"
)

// Pinger 是 /ready 数据库连通性检查依赖（internal/store.DB 满足该接口）。
type Pinger interface {
	Ping(ctx context.Context) error
}

// StorageProbeFunc 执行共享存储写探测；nil 时使用内置真实写探测。
type StorageProbeFunc func(ctx context.Context, dir string) error

type readinessOptions struct {
	db           Pinger
	storageDir   string
	storageProbe StorageProbeFunc
	metrics      *metrics.Baseline
	logger       *slog.Logger
	now          func() time.Time
	timeout      time.Duration
	cacheTTL     time.Duration
}

type readyResult struct {
	ready     bool
	checkedAt time.Time
}

type readinessChecker struct {
	opts readinessOptions

	mu       sync.Mutex
	cached   *readyResult
	draining atomic.Bool

	probeMu sync.Mutex
}

func newReadinessChecker(opts readinessOptions) *readinessChecker {
	if opts.now == nil {
		opts.now = time.Now
	}
	if opts.timeout <= 0 {
		opts.timeout = opsbaseline.DefaultReadyProbeTimeout
	}
	if opts.cacheTTL <= 0 {
		opts.cacheTTL = opsbaseline.DefaultReadyCacheTTL
	}
	if opts.logger == nil {
		opts.logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	return &readinessChecker{opts: opts}
}

// SetDraining 标记副本进入排空：立即失效缓存并使后续 /ready 返回 503。
// 不等待正在执行的探测，确保排空开始即返回 503。
func (r *readinessChecker) SetDraining(draining bool) bool {
	if r == nil {
		return false
	}
	changed := r.draining.Swap(draining) != draining
	r.mu.Lock()
	r.cached = nil
	if r.opts.metrics != nil {
		if draining {
			r.opts.metrics.ReplicaDraining.Set(1)
			r.opts.metrics.Ready.Set(0)
		} else {
			r.opts.metrics.ReplicaDraining.Set(0)
		}
	}
	r.mu.Unlock()
	return changed
}

// Check 返回就绪判定：结果（含失败）缓存 5s；draining 时恒为 false 且不探测。
// 首次请求执行真实数据库/存储探测；探测失败不触发进程重启。调用方主动取消
// （context.Canceled/父上下文结束）不写入失败缓存也不计入失败指标，与探测自身
// 2s 超时（context.DeadlineExceeded）明确区分。
func (r *readinessChecker) Check(ctx context.Context) bool {
	if r == nil {
		return false
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if r.draining.Load() {
		if r.opts.metrics != nil {
			r.opts.metrics.Ready.Set(0)
		}
		return false
	}
	if ctx.Err() != nil {
		return false
	}
	if ready, ok := r.cache(r.opts.now()); ok {
		return ready
	}

	r.probeMu.Lock()
	defer r.probeMu.Unlock()
	if r.draining.Load() {
		if r.opts.metrics != nil {
			r.opts.metrics.Ready.Set(0)
		}
		return false
	}
	if ctx.Err() != nil {
		return false
	}
	if ready, ok := r.cache(r.opts.now()); ok {
		return ready
	}

	dbOK, dbAborted := r.probeDatabase(ctx)
	if dbAborted {
		return false
	}
	storageOK, storageAborted := r.probeStorage(ctx)
	if storageAborted {
		return false
	}
	ready := dbOK && storageOK
	r.mu.Lock()
	if r.draining.Load() {
		if r.opts.metrics != nil {
			r.opts.metrics.Ready.Set(0)
		}
		r.mu.Unlock()
		return false
	}
	if ctx.Err() != nil {
		r.mu.Unlock()
		return false
	}
	r.cached = &readyResult{ready: ready, checkedAt: r.opts.now()}
	if r.opts.metrics != nil {
		if ready {
			r.opts.metrics.Ready.Set(1)
		} else {
			r.opts.metrics.Ready.Set(0)
		}
	}
	r.mu.Unlock()
	return ready
}

func (r *readinessChecker) cache(now time.Time) (bool, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cached == nil {
		return false, false
	}
	age := now.Sub(r.cached.checkedAt)
	if age < 0 || age >= r.opts.cacheTTL {
		return false, false
	}
	return r.cached.ready, true
}

func (r *readinessChecker) probeDatabase(ctx context.Context) (bool, bool) {
	start := r.opts.now()
	if ctx.Err() != nil {
		return false, true
	}
	if r.opts.db == nil {
		if r.opts.metrics != nil {
			r.opts.metrics.ReadyProbeFailures.Inc("database")
			r.opts.metrics.DBUp.Set(0)
		}
		r.logProbeFailure(ctx, "database", "not_configured", 0)
		return false, false
	}
	probeCtx, cancel := context.WithTimeout(ctx, r.opts.timeout)
	err := r.opts.db.Ping(probeCtx)
	cancel()
	elapsed := r.opts.now().Sub(start)
	if ctx.Err() != nil {
		return false, true
	}
	if r.opts.metrics != nil {
		r.opts.metrics.ReadyProbeDuration.Observe([]string{"database"}, elapsed.Seconds())
	}
	if err != nil {
		if r.opts.metrics != nil {
			r.opts.metrics.ReadyProbeFailures.Inc("database")
			r.opts.metrics.DBUp.Set(0)
			r.opts.metrics.DBErrors.Inc("ping")
		}
		r.logProbeFailure(ctx, "database", classifyProbeError(err), elapsed)
		return false, false
	}
	if r.opts.metrics != nil {
		r.opts.metrics.DBUp.Set(1)
	}
	return true, false
}

func (r *readinessChecker) probeStorage(ctx context.Context) (bool, bool) {
	start := r.opts.now()
	if ctx.Err() != nil {
		return false, true
	}
	probe := r.opts.storageProbe
	if probe == nil {
		probe = probeStorageDir
	}
	probeCtx, cancel := context.WithTimeout(ctx, r.opts.timeout)
	err := probe(probeCtx, r.opts.storageDir)
	cancel()
	elapsed := r.opts.now().Sub(start)
	if ctx.Err() != nil {
		return false, true
	}
	if r.opts.metrics != nil {
		r.opts.metrics.ReadyProbeDuration.Observe([]string{"storage"}, elapsed.Seconds())
	}
	if err != nil {
		if r.opts.metrics != nil {
			r.opts.metrics.ReadyProbeFailures.Inc("storage")
		}
		r.logProbeFailure(ctx, "storage", classifyProbeError(err), elapsed)
		return false, false
	}
	return true, false
}

func (r *readinessChecker) logProbeFailure(ctx context.Context, check, reason string, elapsed time.Duration) {
	// 不记录内部路径、SQL、主机名或错误原文；仅固定 check/reason、请求 ID 与耗时。
	args := []any{"event", "ready.probe_failed", "check", check, "reason", reason}
	if id := httpx.RequestID(ctx); id != "" {
		args = append(args, "request_id", id)
	}
	if elapsed > 0 {
		args = append(args, "duration_ms", float64(elapsed)/float64(time.Millisecond))
	}
	r.opts.logger.Warn("readiness probe failed", args...)
}

func classifyProbeError(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	default:
		return "probe_failed"
	}
}

// probeStorageDir 在 dir 下创建唯一临时文件、写入并 fsync、读回校验、删除；
// 不覆盖业务文件，任何失败/取消路径都清理临时文件；通过步骤间 ctx 检查实现
// 可取消探测，不遗留后台 goroutine 或临时文件。
func probeStorageDir(ctx context.Context, dir string) error {
	if dir == "" {
		return errors.New("storage dir is empty")
	}
	return writeReadDeleteProbe(ctx, dir)
}

func writeReadDeleteProbe(ctx context.Context, dir string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".containix-ready-*")
	if err != nil {
		return err
	}
	name := f.Name()
	closed := false
	removed := false
	defer func() {
		if !closed {
			_ = f.Close()
		}
		if !removed {
			_ = os.Remove(name)
		}
	}()
	if err := ctx.Err(); err != nil {
		return err
	}
	payload := []byte("containix-ready-probe\n")
	if _, err := f.Write(payload); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		closed = true
		return err
	}
	closed = true
	if err := ctx.Err(); err != nil {
		return err
	}
	got, err := os.ReadFile(name)
	if err != nil {
		return err
	}
	if string(got) != string(payload) {
		return errors.New("storage probe read-back mismatch")
	}
	if err := os.Remove(name); err != nil {
		return err
	}
	removed = true
	return nil
}

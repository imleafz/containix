package worker

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/payload"
	"github.com/imleafz/containix/internal/store"
)

// 取消原因（context.Cause）。
var (
	errTaskCancelRequested = errors.New("worker: task cancel requested")
	errTaskShutdown        = errors.New("worker: shutdown")
	errTaskLeaseLost       = errors.New("worker: lease lost")
	errTaskPanic           = errors.New("worker: handler panic")
)

const (
	// shutdownCleanupBudget 是 Shutdown ctx 到期时为强制取消/并行回收任务预留的
	// 总预算上限（从宽限等待中预先扣除，避免超过调用方 SHUTDOWN_TIMEOUT）。
	shutdownCleanupBudget = time.Second
	// succeedRetryAttempts 是结果落库瞬时错误的重试次数（持久失败按可重试失败回队）。
	succeedRetryAttempts = 3
)

// Handler 处理指定 task_type 的任务；必须幂等或可检查点续作，并尊重 ctx 取消。
// 返回的 result 会经脱敏/限长后写入 tasks.result。
type Handler interface {
	Handle(ctx context.Context, exec *Execution) (json.RawMessage, error)
}

// HandlerFunc 适配函数为 Handler。
type HandlerFunc func(ctx context.Context, exec *Execution) (json.RawMessage, error)

// Handle 实现 Handler。
func (f HandlerFunc) Handle(ctx context.Context, exec *Execution) (json.RawMessage, error) {
	return f(ctx, exec)
}

// Execution 是处理器可见的任务上下文。
type Execution struct {
	queue   *Queue
	task    Task
	payload json.RawMessage
	lease   TaskLease
}

// Task 返回任务记录快照（包含完整原始 payload，仅供审计/服务层读取）。
func (e *Execution) Task() Task { return e.task }

// TaskID 返回任务 ID。
func (e *Execution) TaskID() string { return e.task.ID }

// TaskType 返回任务类型。
func (e *Execution) TaskType() string { return e.task.TaskType }

// EnvID 返回可选环境 ID。
func (e *Execution) EnvID() *string { return e.task.EnvID }

// Payload 返回移除顶层 `_containix_*` 保留键后的业务负载。
func (e *Execution) Payload() json.RawMessage { return e.payload }

// Attempt 返回当前已计入的尝试次数（从 1 开始）。
func (e *Execution) Attempt() int64 { return e.task.Attempts }

// MaxAttempts 返回最大尝试次数。
func (e *Execution) MaxAttempts() int64 { return e.task.MaxAttempts }

// Lease 返回当前租约围栏。
func (e *Execution) Lease() TaskLease { return e.lease }

// Queue 返回任务队列访问层（供领域处理器组合事务/查询）。
func (e *Execution) Queue() *Queue { return e.queue }

// Checkpoint 延长租约并检查取消请求/围栏；取消请求返回 ErrTaskCancelRequested，
// 租约丢失返回 ErrLeaseLost。处理器应在长操作的检查点调用并尊重 ctx。
func (e *Execution) Checkpoint(ctx context.Context) error {
	return e.queue.Checkpoint(ctx, e.lease)
}

// WorkerOption 配置 Worker。
type WorkerOption func(*Worker)

// WithWorkerID 设置 worker/副本标识（默认生成 UUIDv7；应与 replicas.id 一致）。
func WithWorkerID(id string) WorkerOption {
	return func(w *Worker) {
		if id != "" {
			w.owner = id
		}
	}
}

// WithConcurrency 设置并发执行槽位（默认 4）。
func WithConcurrency(n int) WorkerOption {
	return func(w *Worker) {
		if n > 0 {
			w.concurrency = n
		}
	}
}

// WithClaimPollInterval 设置无任务时的认领轮询间隔（默认 500ms）。
func WithClaimPollInterval(d time.Duration) WorkerOption {
	return func(w *Worker) {
		if d > 0 {
			w.claimPoll = d
		}
	}
}

// WithRenewInterval 设置任务心跳续约间隔（默认 20s）。
func WithRenewInterval(d time.Duration) WorkerOption {
	return func(w *Worker) {
		if d > 0 {
			w.renewInterval = d
		}
	}
}

// WithWorkerLogger 注入结构化日志器。
func WithWorkerLogger(l *slog.Logger) WorkerOption {
	return func(w *Worker) {
		if l != nil {
			w.logger = l
		}
	}
}

// Worker 是任务认领、心跳续约、执行、取消与优雅排空的运行时。
type Worker struct {
	queue         *Queue
	owner         string
	concurrency   int
	claimPoll     time.Duration
	renewInterval time.Duration
	logger        *slog.Logger

	handlersMu sync.RWMutex
	handlers   map[string]Handler

	lifecycleMu sync.Mutex
	spawnMu     sync.Mutex
	started     bool
	stopping    bool
	stopped     bool
	claimCancel context.CancelFunc
	claimWG     sync.WaitGroup
	execWG      sync.WaitGroup
	execCtx     context.Context
	execCancel  context.CancelCauseFunc
	stoppedCh   chan struct{}
	slots       chan struct{}

	draining atomic.Bool

	// 强制关停时序参数（零值使用生产默认：shutdownCleanupBudget 与清理预算一半）。
	// 仅供测试注入更宽裕的清理窗口/更短的协作等待，默认行为不变。
	shutdownCleanupCap time.Duration
	shutdownCoopWait   time.Duration

	inflightMu sync.Mutex
	inflight   map[*taskExec]struct{}
}

type taskExec struct {
	lease  TaskLease
	cancel context.CancelCauseFunc
	done   chan struct{}
}

// NewWorker 构造 Worker（不启动 goroutine、不产生 IO）。
func NewWorker(queue *Queue, opts ...WorkerOption) (*Worker, error) {
	if queue == nil {
		return nil, errors.New("worker: nil queue")
	}
	w := &Worker{
		queue:         queue,
		concurrency:   DefaultConcurrency,
		claimPoll:     DefaultClaimPollInterval,
		renewInterval: DefaultRenewInterval,
		logger:        slog.New(slog.NewJSONHandler(io.Discard, nil)),
		handlers:      make(map[string]Handler),
		inflight:      make(map[*taskExec]struct{}),
		// 默认强制清理预算上限与协作等待沿用生产常量（见 Shutdown）。
		shutdownCleanupCap: shutdownCleanupBudget,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(w)
		}
	}
	if w.owner == "" {
		u, err := core.NewUUIDv7()
		if err != nil {
			return nil, err
		}
		w.owner = u.String()
	}
	if !validLabel(w.owner, 128) {
		return nil, ErrInvalidTask
	}
	if w.concurrency <= 0 {
		w.concurrency = DefaultConcurrency
	}
	if w.renewInterval >= queue.LeaseDuration() {
		// 心跳间隔必须明显短于租约，避免未续约先过期。
		w.renewInterval = queue.LeaseDuration() / 3
		if w.renewInterval <= 0 {
			w.renewInterval = time.Millisecond
		}
	}
	return w, nil
}

// Owner 返回 worker 持有者标识。
func (w *Worker) Owner() string { return w.owner }

// Queue 返回任务队列访问层。
func (w *Worker) Queue() *Queue { return w.queue }

// Register 注册任务类型处理器；重复或空类型/空处理器失败。需在 Start 前调用。
func (w *Worker) Register(taskType string, handler Handler) error {
	if !validLabel(taskType, 128) || handler == nil {
		return ErrInvalidHandler
	}
	w.lifecycleMu.Lock()
	if w.started {
		w.lifecycleMu.Unlock()
		return ErrInvalidHandler
	}
	w.lifecycleMu.Unlock()
	w.handlersMu.Lock()
	defer w.handlersMu.Unlock()
	if _, exists := w.handlers[taskType]; exists {
		return ErrDuplicateHandler
	}
	w.handlers[taskType] = handler
	return nil
}

// RegisterFunc 注册函数处理器。
func (w *Worker) RegisterFunc(taskType string, fn HandlerFunc) error {
	if fn == nil {
		return ErrInvalidHandler
	}
	return w.Register(taskType, fn)
}

func (w *Worker) handler(taskType string) Handler {
	w.handlersMu.RLock()
	defer w.handlersMu.RUnlock()
	return w.handlers[taskType]
}

func (w *Worker) taskTypes() []string {
	w.handlersMu.RLock()
	defer w.handlersMu.RUnlock()
	types := make([]string, 0, len(w.handlers))
	for taskType := range w.handlers {
		types = append(types, taskType)
	}
	return types
}

// Start 启动认领/执行循环。SQLite 方言下先回收上一实例遗留的 running 行
// （未达上限回队，否则 failed/worker_crash）。
func (w *Worker) Start(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	w.lifecycleMu.Lock()
	defer w.lifecycleMu.Unlock()
	if w.stopped || w.stopping {
		return ErrWorkerClosed
	}
	if w.started {
		return nil
	}
	if w.queue.db.Dialect() == store.DialectSQLite {
		if _, err := w.queue.RecoverOwnedRunning(ctx, "worker_crash"); err != nil {
			return err
		}
	}
	w.started = true
	w.stoppedCh = make(chan struct{})
	w.slots = make(chan struct{}, w.concurrency)
	claimCtx, cancel := context.WithCancel(ctx)
	w.claimCancel = cancel
	w.execCtx, w.execCancel = context.WithCancelCause(context.Background())
	// Start 传入的 ctx 取消时传播到执行任务（以 shutdown 原因取消并回队/失败）；
	// 正常排空由 Shutdown 控制，不能因运行时根 ctx 暂未取消而遗漏任务取消。
	go w.watchStartContext(ctx, w.stoppedCh)
	_ = w.queue.RefreshMetrics(ctx)
	for i := 0; i < w.concurrency; i++ {
		w.claimWG.Add(1)
		go func() {
			defer w.claimWG.Done()
			w.claimLoop(claimCtx)
		}()
	}
	return nil
}

func (w *Worker) watchStartContext(ctx context.Context, stopped <-chan struct{}) {
	select {
	case <-ctx.Done():
		if w.execCancel != nil {
			w.execCancel(errTaskShutdown)
		}
	case <-stopped:
	}
}

func (w *Worker) claimLoop(ctx context.Context) {
	for {
		if w.draining.Load() || ctx.Err() != nil {
			return
		}
		select {
		case w.slots <- struct{}{}:
		case <-ctx.Done():
			return
		}
		types := w.taskTypes()
		if len(types) == 0 {
			<-w.slots
			if !waitWithCtx(ctx, w.claimPoll) {
				return
			}
			continue
		}
		task, err := w.queue.Claim(ctx, w.owner, types...)
		if err != nil {
			<-w.slots
			if ctx.Err() != nil {
				return
			}
			if !errors.Is(err, ErrNoTask) {
				w.logger.Warn("worker claim failed", "event", "worker.claim_failed", "error_class", "claim_failed")
			}
			if !waitWithCtx(ctx, w.claimPoll) {
				return
			}
			continue
		}
		w.spawnMu.Lock()
		if w.stopping || w.draining.Load() || ctx.Err() != nil {
			w.spawnMu.Unlock()
			<-w.slots
			bg, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_, _ = w.queue.RequeueOnShutdown(bg, task.Lease(), "worker_shutdown")
			cancel()
			return
		}
		w.execWG.Add(1)
		w.spawnMu.Unlock()
		go func(task Task) {
			defer w.execWG.Done()
			defer func() { <-w.slots }()
			w.runTask(task)
		}(task)
	}
}

func waitWithCtx(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (w *Worker) runTask(task Task) {
	lease := task.Lease()
	taskCtx, cancelTask := context.WithCancelCause(w.execCtx)
	state := &taskExec{lease: lease, cancel: cancelTask, done: make(chan struct{})}
	w.inflightMu.Lock()
	w.inflight[state] = struct{}{}
	w.inflightMu.Unlock()
	defer func() {
		w.inflightMu.Lock()
		delete(w.inflight, state)
		w.inflightMu.Unlock()
		cancelTask(nil)
		close(state.done)
	}()

	go w.heartbeatLoop(state)

	businessPayload, err := payload.StripReserved(task.Payload)
	if err != nil {
		businessPayload = []byte("{}")
	}
	exec := &Execution{queue: w.queue, task: task, payload: businessPayload, lease: lease}
	w.logger.Info("task started", "event", "worker.task_started",
		"task_id", task.ID, "task_type", task.TaskType, "attempt", task.Attempts)

	handler := w.handler(task.TaskType)
	if handler == nil {
		w.finishFailure(lease, "handler_missing", true)
		return
	}
	result, herr := w.invokeHandler(handler, taskCtx, exec)
	cause := context.Cause(taskCtx)

	switch {
	case errors.Is(cause, errTaskLeaseLost):
		w.logger.Warn("task lease lost", "event", "worker.task_lease_lost", "task_id", task.ID, "task_type", task.TaskType)
		return
	case errors.Is(cause, errTaskCancelRequested) || errors.Is(herr, ErrTaskCancelRequested):
		w.finishCanceled(lease, task)
		return
	case errors.Is(cause, errTaskShutdown):
		w.finishShutdown(lease, task)
		return
	case herr != nil:
		if errors.Is(herr, errTaskPanic) {
			w.finishFailure(lease, "worker_panic", false)
			return
		}
		permanent := IsPermanent(herr)
		w.finishFailure(lease, herr.Error(), permanent)
		return
	default:
		w.finishSuccess(lease, task, result)
	}
}

func (w *Worker) invokeHandler(handler Handler, ctx context.Context, exec *Execution) (result json.RawMessage, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			stack := httpx.SanitizeStack(debug.Stack(), 2048)
			w.logger.Error("task handler panicked", "event", "worker.task_panic",
				"task_id", exec.task.ID, "task_type", exec.task.TaskType, "stack", stack)
			result = nil
			err = errTaskPanic
		}
	}()
	return handler.Handle(ctx, exec)
}

func (w *Worker) heartbeatLoop(state *taskExec) {
	leaseDuration := w.queue.LeaseDuration()
	deadline := time.AfterFunc(leaseDuration, func() {
		state.cancel(errTaskLeaseLost)
	})
	defer deadline.Stop()
	ticker := time.NewTicker(w.renewInterval)
	defer ticker.Stop()
	for {
		select {
		case <-state.done:
			return
		case <-w.execCtx.Done():
			return
		case <-ticker.C:
			if w.execCtx.Err() != nil {
				return
			}
			renewCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			canceled, _, err := w.queue.RenewLease(renewCtx, state.lease)
			cancel()
			if err != nil {
				state.cancel(errTaskLeaseLost)
				return
			}
			if canceled {
				state.cancel(errTaskCancelRequested)
				return
			}
			deadline.Reset(leaseDuration)
		}
	}
}

func (w *Worker) finishSuccess(lease TaskLease, task Task, result json.RawMessage) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var err error
	for attempt := 0; attempt < succeedRetryAttempts; attempt++ {
		attemptCtx, attemptCancel := context.WithTimeout(context.Background(), 2*time.Second)
		err = w.queue.Succeed(attemptCtx, lease, result)
		attemptCancel()
		if err == nil {
			break
		}
		if errors.Is(err, ErrLeaseLost) {
			// 处理期间取消请求到达、取消请求竞争或租约丢失：尝试按取消收敛；若确实失锁则忽略。
			_ = w.queue.CancelOwned(ctx, lease, "canceled")
			w.logger.Info("task not marked succeeded (cancel or lease lost)", "event", "worker.task_not_succeeded",
				"task_id", task.ID, "task_type", task.TaskType, "error_class", "lease_lost")
			return
		}
		if errors.Is(err, payload.ErrTooLarge) || errors.Is(err, payload.ErrInvalidJSON) {
			// 仅真正的结果负载校验失败属于永久 invalid_result。
			w.finishFailure(lease, "invalid_result", true)
			return
		}
		if attempt+1 < succeedRetryAttempts {
			timer := time.NewTimer(time.Duration(attempt+1) * 50 * time.Millisecond)
			select {
			case <-timer.C:
			case <-ctx.Done():
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				attempt = succeedRetryAttempts
			}
		}
	}
	if err == nil {
		w.logger.Info("task succeeded", "event", "worker.task_succeeded",
			"task_id", task.ID, "task_type", task.TaskType, "attempt", task.Attempts)
		return
	}
	// 数据库/上下文等瞬时错误不能把已成功且结果合法的任务永久标记为 invalid_result；
	// 有限重试后仍失败时按可重试失败（permanent=false）回队，由租约围栏与退避兜底。
	w.logger.Warn("task result not recorded; scheduling retry", "event", "worker.task_result_record_failed",
		"task_id", task.ID, "task_type", task.TaskType, "error_class", "transient")
	w.finishFailure(lease, "result_record_failed", false)
}

func (w *Worker) finishFailure(lease TaskLease, message string, permanent bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	task, err := w.queue.RecordFailure(ctx, lease, message, permanent)
	if err != nil {
		if errors.Is(err, ErrLeaseLost) {
			w.logger.Warn("task failure not recorded (lease lost)", "event", "worker.task_lease_lost",
				"task_id", lease.TaskID, "error_class", "lease_lost")
		} else {
			w.logger.Warn("task failure not recorded", "event", "worker.task_failure_record_failed",
				"task_id", lease.TaskID, "error_class", "record_failed")
		}
		return
	}
	switch task.State {
	case TaskQueued:
		w.logger.Info("task retry scheduled", "event", "worker.task_retry",
			"task_id", task.ID, "task_type", task.TaskType, "attempt", task.Attempts)
	case TaskCanceled:
		w.logger.Info("task canceled", "event", "worker.task_canceled", "task_id", task.ID, "task_type", task.TaskType)
	default:
		w.logger.Info("task failed", "event", "worker.task_failed",
			"task_id", task.ID, "task_type", task.TaskType, "attempt", task.Attempts,
			"error_class", failureClass(permanent))
	}
}

func failureClass(permanent bool) string {
	if permanent {
		return "permanent"
	}
	return "retryable"
}

func (w *Worker) finishCanceled(lease TaskLease, task Task) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := w.queue.CancelOwned(ctx, lease, "canceled"); err != nil {
		if errors.Is(err, ErrLeaseLost) {
			w.logger.Warn("task cancel not recorded (lease lost)", "event", "worker.task_lease_lost",
				"task_id", task.ID, "error_class", "lease_lost")
		} else {
			w.logger.Warn("task cancel not recorded", "event", "worker.task_cancel_record_failed",
				"task_id", task.ID, "error_class", "record_failed")
		}
		return
	}
	w.logger.Info("task canceled", "event", "worker.task_canceled", "task_id", task.ID, "task_type", task.TaskType)
}

func (w *Worker) finishShutdown(lease TaskLease, task Task) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	updated, err := w.queue.RequeueOnShutdown(ctx, lease, "worker_shutdown")
	if err != nil {
		if errors.Is(err, ErrLeaseLost) {
			w.logger.Warn("task shutdown requeue skipped (lease lost)", "event", "worker.task_lease_lost",
				"task_id", task.ID, "error_class", "lease_lost")
		} else {
			w.logger.Warn("task shutdown requeue failed", "event", "worker.task_requeue_failed",
				"task_id", task.ID, "error_class", "requeue_failed")
		}
		return
	}
	w.logger.Info("task requeued on shutdown", "event", "worker.task_requeued",
		"task_id", updated.ID, "task_type", updated.TaskType, "state", string(updated.State))
}

// Shutdown 停止认领新任务并排空在途任务：宽限期内等待任务完成；ctx 预算内预留
// 强制清理窗口，到期取消执行上下文，并并行/受控总预算地对未退出任务按围栏条件回队
// （未达尝试上限）或 failed（worker_shutdown）并释放租约。幂等、并发安全。
func (w *Worker) Shutdown(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	w.lifecycleMu.Lock()
	if !w.started {
		w.lifecycleMu.Unlock()
		return nil
	}
	if w.stopping || w.stopped {
		ch := w.stoppedCh
		w.lifecycleMu.Unlock()
		if ch == nil {
			return nil
		}
		select {
		case <-ch:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	w.spawnMu.Lock()
	w.stopping = true
	w.draining.Store(true)
	w.spawnMu.Unlock()
	cancelClaim := w.claimCancel
	ch := w.stoppedCh
	w.lifecycleMu.Unlock()

	if cancelClaim != nil {
		cancelClaim()
	}
	claimDone := make(chan struct{})
	go func() {
		w.claimWG.Wait()
		close(claimDone)
	}()

	idle := make(chan struct{})
	go func() {
		w.execWG.Wait()
		close(idle)
	}()

	// 从调用方 Shutdown 预算中预留强制清理窗口，避免宽限期耗尽后再额外拖延。
	cleanupCap := w.shutdownCleanupCap
	if cleanupCap <= 0 {
		cleanupCap = shutdownCleanupBudget
	}
	cleanupBudget := cleanupCap
	graceDeadline := time.Time{}
	hasGraceDeadline := false
	if deadline, ok := ctx.Deadline(); ok {
		total := time.Until(deadline)
		reserve := total / 3
		if reserve > cleanupCap {
			reserve = cleanupCap
		}
		if reserve < 50*time.Millisecond {
			reserve = 50 * time.Millisecond
		}
		cleanupBudget = reserve
		graceDeadline = deadline.Add(-reserve)
		hasGraceDeadline = true
	}

	forced := false
	if hasGraceDeadline {
		if wait := time.Until(graceDeadline); wait > 0 {
			timer := time.NewTimer(wait)
			select {
			case <-idle:
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
			case <-timer.C:
				forced = true
			case <-ctx.Done():
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				forced = true
			}
		} else {
			select {
			case <-idle:
			default:
				forced = true
			}
		}
	} else {
		select {
		case <-idle:
		case <-ctx.Done():
			forced = true
		}
	}

	if forced {
		w.logger.Warn("worker graceful shutdown timeout; canceling tasks", "event", "worker.shutdown_forced")
		if w.execCancel != nil {
			w.execCancel(errTaskShutdown)
		}
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), cleanupBudget)
		defer cleanupCancel()
		// 一半预算等待协作取消的处理器走正常终态收敛；剩余预算并行回收仍未退出的任务。
		coopBudget := cleanupBudget / 2
		if coopBudget < 10*time.Millisecond {
			coopBudget = cleanupBudget
		}
		if w.shutdownCoopWait > 0 {
			coopBudget = w.shutdownCoopWait
			if coopBudget > cleanupBudget {
				coopBudget = cleanupBudget
			}
		}
		coopTimer := time.NewTimer(coopBudget)
		cooperativeDone := false
		select {
		case <-idle:
			cooperativeDone = true
			if !coopTimer.Stop() {
				select {
				case <-coopTimer.C:
				default:
				}
			}
		case <-cleanupCtx.Done():
			if !coopTimer.Stop() {
				select {
				case <-coopTimer.C:
				default:
				}
			}
		case <-coopTimer.C:
		}
		if !cooperativeDone {
			w.inflightMu.Lock()
			remaining := make([]*taskExec, 0, len(w.inflight))
			for state := range w.inflight {
				remaining = append(remaining, state)
			}
			w.inflightMu.Unlock()
			var requeueWG sync.WaitGroup
			for _, state := range remaining {
				state := state
				requeueWG.Add(1)
				go func() {
					defer requeueWG.Done()
					if _, err := w.queue.RequeueOnShutdown(cleanupCtx, state.lease, "worker_shutdown"); err != nil && !errors.Is(err, ErrLeaseLost) &&
						!errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled) {
						w.logger.Warn("forced task requeue failed", "event", "worker.task_requeue_failed",
							"task_id", state.lease.TaskID, "error_class", "requeue_failed")
					}
				}()
			}
			done := make(chan struct{})
			go func() {
				requeueWG.Wait()
				close(done)
			}()
			select {
			case <-done:
			case <-cleanupCtx.Done():
				w.logger.Warn("forced task cleanup budget exhausted", "event", "worker.shutdown_cleanup_incomplete")
			}
		}
	}
	select {
	case <-claimDone:
	case <-time.After(50 * time.Millisecond):
	}

	w.lifecycleMu.Lock()
	w.stopped = true
	if w.execCancel != nil && !forced {
		w.execCancel(nil)
	}
	close(ch)
	w.lifecycleMu.Unlock()
	return nil
}

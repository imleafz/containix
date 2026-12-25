package worker

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/metrics"
	"github.com/imleafz/containix/internal/payload"
	"github.com/imleafz/containix/internal/store"
)

const taskColumns = `id, task_type, env_id, state, priority, payload, result, attempts, max_attempts,
	available_at, lease_owner, lease_id, lease_expires_at, idempotency_key, cancel_requested,
	cancel_reason, last_error, created_by, created_at, updated_at, started_at, finished_at`

// QueueOption 配置 Queue。
type QueueOption func(*Queue)

// WithQueueClock 注入测试时钟；未注入时使用数据库时间。
func WithQueueClock(now func() time.Time) QueueOption {
	return func(q *Queue) { q.clock = now }
}

// WithLeaseDuration 设置任务租约时长（默认 60s）。
func WithLeaseDuration(d time.Duration) QueueOption {
	return func(q *Queue) {
		if d > 0 {
			q.leaseDuration = d
		}
	}
}

// WithDefaultMaxAttempts 设置默认最大尝试次数（默认 3）。
func WithDefaultMaxAttempts(n int64) QueueOption {
	return func(q *Queue) {
		if n > 0 {
			q.defaultMaxAttempts = n
		}
	}
}

// WithBackoff 设置重试退避基数/封顶/抖动（默认 2s / 5m / 0.2）。
func WithBackoff(base, max time.Duration, jitter float64) QueueOption {
	return func(q *Queue) {
		if base > 0 {
			q.backoffBase = base
		}
		if max > 0 {
			q.backoffMax = max
		}
		if jitter >= 0 && jitter <= 1 {
			q.jitter = jitter
		}
	}
}

// WithRandFloat 注入 [0,1) 随机源（测试确定性抖动）。
func WithRandFloat(fn func() float64) QueueOption {
	return func(q *Queue) { q.randFloat = fn }
}

// WithQueueLogger 注入结构化日志器。
func WithQueueLogger(l *slog.Logger) QueueOption {
	return func(q *Queue) {
		if l != nil {
			q.logger = l
		}
	}
}

// WithQueueMetrics 注入共享指标基线。
func WithQueueMetrics(b *metrics.Baseline) QueueOption {
	return func(q *Queue) { q.metrics = b }
}

// WithQueueMaxPayloadBytes 设置任务负载/结果上限（默认 64 KiB）。
func WithQueueMaxPayloadBytes(n int) QueueOption {
	return func(q *Queue) {
		if n > 0 {
			q.maxPayloadBytes = n
		}
	}
}

// Queue 是 tasks 表的双方言访问与状态机实现。
type Queue struct {
	db                 store.DB
	clock              func() time.Time
	leaseDuration      time.Duration
	defaultMaxAttempts int64
	backoffBase        time.Duration
	backoffMax         time.Duration
	jitter             float64
	randFloat          func() float64
	maxPayloadBytes    int
	logger             *slog.Logger
	metrics            *metrics.Baseline
	claimMu            sync.Mutex // SQLite 单进程认领互斥
}

// NewQueue 构造任务队列访问层（不产生 IO）。
func NewQueue(db store.DB, opts ...QueueOption) (*Queue, error) {
	if db == nil {
		return nil, errors.New("worker: nil database")
	}
	d := db.Dialect()
	if d != store.DialectSQLite && d != store.DialectPostgres {
		return nil, errors.New("worker: unsupported dialect")
	}
	q := &Queue{
		db:                 db,
		leaseDuration:      DefaultLeaseDuration,
		defaultMaxAttempts: DefaultMaxAttempts,
		backoffBase:        DefaultBackoffBase,
		backoffMax:         DefaultBackoffCap,
		jitter:             DefaultBackoffJitter,
		maxPayloadBytes:    payload.DefaultMaxBytes,
		logger:             slog.New(slog.NewJSONHandler(io.Discard, nil)),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(q)
		}
	}
	return q, nil
}

// DB 返回底层数据库抽象。
func (q *Queue) DB() store.DB { return q.db }

// LeaseDuration 返回任务租约时长。
func (q *Queue) LeaseDuration() time.Duration { return q.leaseDuration }

// DefaultMaxAttempts 返回默认最大尝试次数。
func (q *Queue) DefaultMaxAttempts() int64 { return q.defaultMaxAttempts }

// Backoff 计算第 attempt 次失败后的重试延迟。
func (q *Queue) Backoff(attempt int64) time.Duration {
	return CalculateBackoff(attempt, q.backoffBase, q.backoffMax, q.jitter, q.randFloat)
}

type queryRower interface {
	QueryRow(ctx context.Context, query string, args ...any) store.Row
}

func (q *Queue) nowMillis(ctx context.Context, qr queryRower) (int64, error) {
	if q.clock != nil {
		return q.clock().UTC().UnixMilli(), nil
	}
	var now int64
	if err := qr.QueryRow(ctx, "SELECT "+store.CurrentMillisExpr(q.db.Dialect())).Scan(&now); err != nil {
		return 0, err
	}
	return now, nil
}

func validLabel(s string, max int) bool {
	if s == "" || len(s) > max {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

// Enqueue 在独立事务中创建 queued 任务。
func (q *Queue) Enqueue(ctx context.Context, in EnqueueInput) (Task, error) {
	tx, err := q.db.Begin(ctx, nil)
	if err != nil {
		return Task{}, err
	}
	task, err := q.EnqueueTx(ctx, tx, in)
	if err != nil {
		_ = tx.Rollback(context.Background())
		return Task{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Task{}, err
	}
	q.refreshMetrics(ctx)
	return task, nil
}

// EnqueueTx 在调用方事务内创建 queued 任务（与领域状态变更/outbox 同事务提交）。
// 幂等键唯一冲突返回 store.ErrUniqueViolation，由上层幂等服务比较持久化指纹后决定
// 重放或 409。
func (q *Queue) EnqueueTx(ctx context.Context, tx store.Tx, in EnqueueInput) (Task, error) {
	if tx == nil {
		return Task{}, ErrInvalidTask
	}
	if !validLabel(in.TaskType, 128) {
		return Task{}, ErrInvalidTask
	}
	if in.EnvID != nil && !validLabel(*in.EnvID, 128) {
		return Task{}, ErrInvalidTask
	}
	if in.MaxAttempts < 0 || in.MaxAttempts > 1_000_000 {
		return Task{}, ErrInvalidTask
	}
	if in.CreatedBy != nil && *in.CreatedBy != "" && !validLabel(*in.CreatedBy, 128) {
		return Task{}, ErrInvalidTask
	}
	var idempotencyKey any
	if in.IdempotencyKey != nil {
		if !validLabel(*in.IdempotencyKey, 512) {
			return Task{}, ErrInvalidTask
		}
		idempotencyKey = *in.IdempotencyKey
	}
	if in.ID != "" && !core.ValidateUUIDv7(in.ID) {
		return Task{}, ErrInvalidTask
	}
	sanitized, err := payload.Sanitize(in.Payload, q.maxPayloadBytes)
	if err != nil {
		return Task{}, err
	}
	id := in.ID
	if id == "" {
		u, genErr := core.NewUUIDv7()
		if genErr != nil {
			return Task{}, genErr
		}
		id = u.String()
	}
	maxAttempts := in.MaxAttempts
	if maxAttempts == 0 {
		maxAttempts = q.defaultMaxAttempts
	}
	nowMs, err := q.nowMillis(ctx, tx)
	if err != nil {
		return Task{}, err
	}
	availableAt := nowMs
	if in.AvailableAt > 0 {
		availableAt = int64(in.AvailableAt)
	}
	var envID any
	if in.EnvID != nil {
		envID = *in.EnvID
	}
	var createdBy any
	if in.CreatedBy != nil && *in.CreatedBy != "" {
		createdBy = *in.CreatedBy
	}
	row := tx.QueryRow(ctx, `INSERT INTO tasks
		(id, task_type, env_id, state, priority, payload, max_attempts, available_at,
		 idempotency_key, created_by, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		RETURNING `+taskColumns,
		id, in.TaskType, envID, string(TaskQueued), in.Priority, string(sanitized), maxAttempts,
		availableAt, idempotencyKey, createdBy, nowMs, nowMs)
	return scanTask(row)
}

// Get 按 id 读取任务；不存在返回 ErrTaskNotFound。
func (q *Queue) Get(ctx context.Context, id string) (Task, error) {
	task, err := scanTask(q.db.QueryRow(ctx, `SELECT `+taskColumns+` FROM tasks WHERE id = ?`, id))
	if errors.Is(err, store.ErrNoRows) {
		return Task{}, ErrTaskNotFound
	}
	return task, err
}

// GetByIdempotencyKey 按幂等键读取任务；不存在返回 ErrTaskNotFound。
func (q *Queue) GetByIdempotencyKey(ctx context.Context, key string) (Task, error) {
	task, err := scanTask(q.db.QueryRow(ctx, `SELECT `+taskColumns+` FROM tasks WHERE idempotency_key = ?`, key))
	if errors.Is(err, store.ErrNoRows) {
		return Task{}, ErrTaskNotFound
	}
	return task, err
}

// Claim 认领一个就绪任务：PostgreSQL 使用 FOR UPDATE SKIP LOCKED，SQLite 使用
// BEGIN IMMEDIATE + 进程内互斥。无任务返回 ErrNoTask。owner 为 worker/副本标识，
// lease_id 每次认领新生成（围栏），attempts 递增并设置 60s（可配置）租约。
func (q *Queue) Claim(ctx context.Context, owner string, taskTypes ...string) (Task, error) {
	if !validLabel(owner, 128) {
		return Task{}, ErrInvalidTask
	}
	if len(taskTypes) == 0 {
		return Task{}, ErrNoTask
	}
	for _, tt := range taskTypes {
		if !validLabel(tt, 128) {
			return Task{}, ErrInvalidTask
		}
	}
	u, err := core.NewUUIDv7()
	if err != nil {
		return Task{}, err
	}
	leaseID := u.String()
	if q.db.Dialect() == store.DialectSQLite {
		q.claimMu.Lock()
		defer q.claimMu.Unlock()
	}
	task, err := q.claim(ctx, owner, leaseID, taskTypes)
	if err != nil {
		return Task{}, err
	}
	q.refreshMetrics(ctx)
	return task, nil
}

func (q *Queue) claim(ctx context.Context, owner, leaseID string, taskTypes []string) (Task, error) {
	tx, err := q.db.Begin(ctx, nil)
	if err != nil {
		return Task{}, err
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(context.Background())
		}
	}()
	nowMs, err := q.nowMillis(ctx, tx)
	if err != nil {
		return Task{}, err
	}
	expires := nowMs + q.leaseDuration.Milliseconds()
	typePlaceholders := make([]string, len(taskTypes))
	for i := range taskTypes {
		typePlaceholders[i] = "?"
	}
	typeClause := " AND task_type IN (" + strings.Join(typePlaceholders, ", ") + ")"
	var task Task
	if q.db.Dialect() == store.DialectPostgres {
		args := make([]any, 0, 8+len(taskTypes)+7)
		query := `WITH candidate AS (
			SELECT id FROM tasks
			WHERE state = ? AND available_at <= ? AND attempts < max_attempts AND cancel_requested = 0` +
			typeClause + `
			ORDER BY priority DESC, available_at ASC, created_at ASC, id ASC
			LIMIT 1
			FOR UPDATE SKIP LOCKED
		)
		UPDATE tasks
		SET state = ?, lease_owner = ?, lease_id = ?, lease_expires_at = ?,
		    attempts = attempts + 1, started_at = COALESCE(started_at, ?), updated_at = ?, finished_at = NULL
		WHERE id = (SELECT id FROM candidate)
		RETURNING ` + taskColumns
		args = append(args, string(TaskQueued), nowMs)
		for _, tt := range taskTypes {
			args = append(args, tt)
		}
		args = append(args, string(TaskRunning), owner, leaseID, expires, nowMs, nowMs)
		task, err = scanTask(tx.QueryRow(ctx, query, args...))
		if errors.Is(err, store.ErrNoRows) {
			return Task{}, ErrNoTask
		}
		if err != nil {
			return Task{}, err
		}
	} else {
		selectQuery := `SELECT id FROM tasks
			WHERE state = ? AND available_at <= ? AND attempts < max_attempts AND cancel_requested = 0` +
			typeClause + `
			ORDER BY priority DESC, available_at ASC, created_at ASC, id ASC
			LIMIT 1`
		selArgs := make([]any, 0, 2+len(taskTypes))
		selArgs = append(selArgs, string(TaskQueued), nowMs)
		for _, tt := range taskTypes {
			selArgs = append(selArgs, tt)
		}
		var taskID string
		if err := tx.QueryRow(ctx, selectQuery, selArgs...).Scan(&taskID); err != nil {
			if errors.Is(err, store.ErrNoRows) {
				return Task{}, ErrNoTask
			}
			return Task{}, err
		}
		updateQuery := `UPDATE tasks
			SET state = ?, lease_owner = ?, lease_id = ?, lease_expires_at = ?,
			    attempts = attempts + 1, started_at = COALESCE(started_at, ?), updated_at = ?, finished_at = NULL
			WHERE id = ? AND state = ?
			RETURNING ` + taskColumns
		task, err = scanTask(tx.QueryRow(ctx, updateQuery,
			string(TaskRunning), owner, leaseID, expires, nowMs, nowMs, taskID, string(TaskQueued)))
		if errors.Is(err, store.ErrNoRows) {
			return Task{}, ErrNoTask
		}
		if err != nil {
			return Task{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return Task{}, err
	}
	committed = true
	return task, nil
}

// RenewLease 续约运行中任务并返回是否收到取消请求（0 行即 ErrLeaseLost）。
func (q *Queue) RenewLease(ctx context.Context, lease TaskLease) (bool, string, error) {
	if !validLabel(lease.TaskID, 128) || !validLabel(lease.Owner, 128) || !validLabel(lease.LeaseID, 128) {
		return false, "", ErrLeaseLost
	}
	nowMs, err := q.nowMillis(ctx, q.db)
	if err != nil {
		return false, "", err
	}
	expires := nowMs + q.leaseDuration.Milliseconds()
	var cancel int64
	var reason sql.NullString
	err = q.db.QueryRow(ctx, `UPDATE tasks
		SET lease_expires_at = ?, updated_at = ?
		WHERE id = ? AND state = ? AND lease_owner = ? AND lease_id = ? AND lease_expires_at > ?
		RETURNING cancel_requested, cancel_reason`,
		expires, nowMs, lease.TaskID, string(TaskRunning), lease.Owner, lease.LeaseID, nowMs).Scan(&cancel, &reason)
	if errors.Is(err, store.ErrNoRows) {
		return false, "", ErrLeaseLost
	}
	if err != nil {
		return false, "", err
	}
	if reason.Valid {
		return cancel != 0, reason.String, nil
	}
	return cancel != 0, "", nil
}

// Checkpoint 延长租约并检查取消/围栏；收到取消返回 ErrTaskCancelRequested，
// 租约丢失返回 ErrLeaseLost。
func (q *Queue) Checkpoint(ctx context.Context, lease TaskLease) error {
	canceled, _, err := q.RenewLease(ctx, lease)
	if err != nil {
		return err
	}
	if canceled {
		return ErrTaskCancelRequested
	}
	return nil
}

// Succeed 以围栏条件将运行中任务标记为 succeeded 并写入结果（脱敏/限长）。
// 若取消已被请求或租约丢失，条件更新影响 0 行并返回 ErrLeaseLost。
func (q *Queue) Succeed(ctx context.Context, lease TaskLease, result json.RawMessage) error {
	if !validLabel(lease.TaskID, 128) || !validLabel(lease.Owner, 128) || !validLabel(lease.LeaseID, 128) {
		return ErrLeaseLost
	}
	var resultArg any
	if trimmed := strings.TrimSpace(string(result)); trimmed != "" {
		sanitized, err := payload.Sanitize(result, q.maxPayloadBytes)
		if err != nil {
			return err
		}
		resultArg = string(sanitized)
	}
	nowMs, err := q.nowMillis(ctx, q.db)
	if err != nil {
		return err
	}
	res, err := q.db.Exec(ctx, `UPDATE tasks
		SET state = ?, result = ?, last_error = NULL, finished_at = ?, updated_at = ?,
		    lease_owner = NULL, lease_id = NULL, lease_expires_at = NULL
		WHERE id = ? AND state = ? AND lease_owner = ? AND lease_id = ? AND lease_expires_at > ? AND cancel_requested = 0`,
		string(TaskSucceeded), resultArg, nowMs, nowMs,
		lease.TaskID, string(TaskRunning), lease.Owner, lease.LeaseID, nowMs)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrLeaseLost
	}
	q.refreshMetrics(ctx)
	return nil
}

// RecordFailure 记录处理器失败：永久错误或达到最大尝试次数 -> failed；否则按
// 退避回 queued。若取消已被请求，则收敛为 canceled。所有更新带租约围栏。
func (q *Queue) RecordFailure(ctx context.Context, lease TaskLease, message string, permanent bool) (Task, error) {
	if !validLabel(lease.TaskID, 128) || !validLabel(lease.Owner, 128) || !validLabel(lease.LeaseID, 128) {
		return Task{}, ErrLeaseLost
	}
	cleanMessage := strings.TrimSpace(payload.RedactString(message, 1024))
	if cleanMessage == "" {
		cleanMessage = "task failed"
	}
	tx, err := q.db.Begin(ctx, nil)
	if err != nil {
		return Task{}, err
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(context.Background())
		}
	}()
	nowMs, err := q.nowMillis(ctx, tx)
	if err != nil {
		return Task{}, err
	}
	lock := ""
	if q.db.Dialect() == store.DialectPostgres {
		lock = " FOR UPDATE"
	}
	var attempts, maxAttempts, cancelRequested int64
	var cancelReason sql.NullString
	err = tx.QueryRow(ctx, `SELECT attempts, max_attempts, cancel_requested, cancel_reason
		FROM tasks WHERE id = ? AND state = ? AND lease_owner = ? AND lease_id = ? AND lease_expires_at > ?`+lock,
		lease.TaskID, string(TaskRunning), lease.Owner, lease.LeaseID, nowMs).Scan(
		&attempts, &maxAttempts, &cancelRequested, &cancelReason)
	if errors.Is(err, store.ErrNoRows) {
		return Task{}, ErrLeaseLost
	}
	if err != nil {
		return Task{}, err
	}
	var task Task
	if cancelRequested != 0 {
		reason := "canceled"
		if cancelReason.Valid && cancelReason.String != "" {
			reason = cancelReason.String
		}
		task, err = scanTask(tx.QueryRow(ctx, `UPDATE tasks
			SET state = ?, cancel_requested = 1, cancel_reason = ?, finished_at = ?, updated_at = ?,
			    lease_owner = NULL, lease_id = NULL, lease_expires_at = NULL
			WHERE id = ? AND state = ? AND lease_owner = ? AND lease_id = ? AND lease_expires_at > ?
			RETURNING `+taskColumns,
			string(TaskCanceled), reason, nowMs, nowMs,
			lease.TaskID, string(TaskRunning), lease.Owner, lease.LeaseID, nowMs))
	} else if permanent || attempts >= maxAttempts {
		task, err = scanTask(tx.QueryRow(ctx, `UPDATE tasks
			SET state = ?, result = NULL, last_error = ?, finished_at = ?, updated_at = ?,
			    lease_owner = NULL, lease_id = NULL, lease_expires_at = NULL
			WHERE id = ? AND state = ? AND lease_owner = ? AND lease_id = ? AND lease_expires_at > ? AND cancel_requested = 0
			RETURNING `+taskColumns,
			string(TaskFailed), cleanMessage, nowMs, nowMs,
			lease.TaskID, string(TaskRunning), lease.Owner, lease.LeaseID, nowMs))
	} else {
		delay := CalculateBackoff(attempts, q.backoffBase, q.backoffMax, q.jitter, q.randFloat)
		availableAt := nowMs + delay.Milliseconds()
		task, err = scanTask(tx.QueryRow(ctx, `UPDATE tasks
			SET state = ?, result = NULL, last_error = ?, available_at = ?, finished_at = NULL, updated_at = ?,
			    lease_owner = NULL, lease_id = NULL, lease_expires_at = NULL
			WHERE id = ? AND state = ? AND lease_owner = ? AND lease_id = ? AND lease_expires_at > ? AND cancel_requested = 0
			RETURNING `+taskColumns,
			string(TaskQueued), cleanMessage, availableAt, nowMs,
			lease.TaskID, string(TaskRunning), lease.Owner, lease.LeaseID, nowMs))
	}
	if errors.Is(err, store.ErrNoRows) {
		return Task{}, ErrLeaseLost
	}
	if err != nil {
		return Task{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Task{}, err
	}
	committed = true
	q.refreshMetrics(ctx)
	return task, nil
}

// Cancel 请求取消任务：queued 直接转 canceled；running 写入 cancel_requested 标记；
// 已 canceled 幂等返回；succeeded/failed 终态不可逆返回 ErrTaskNotCancelable。
func (q *Queue) Cancel(ctx context.Context, taskID, reason string) (Task, error) {
	if !validLabel(taskID, 128) {
		return Task{}, ErrInvalidTask
	}
	cleanReason := strings.TrimSpace(payload.RedactString(reason, 256))
	if cleanReason == "" {
		cleanReason = "canceled"
	}
	tx, err := q.db.Begin(ctx, nil)
	if err != nil {
		return Task{}, err
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(context.Background())
		}
	}()
	nowMs, err := q.nowMillis(ctx, tx)
	if err != nil {
		return Task{}, err
	}
	lock := ""
	if q.db.Dialect() == store.DialectPostgres {
		lock = " FOR UPDATE"
	}
	task, err := scanTask(tx.QueryRow(ctx, `SELECT `+taskColumns+` FROM tasks WHERE id = ?`+lock, taskID))
	if errors.Is(err, store.ErrNoRows) {
		return Task{}, ErrTaskNotFound
	}
	if err != nil {
		return Task{}, err
	}
	switch task.State {
	case TaskCanceled:
		if err := tx.Commit(ctx); err != nil {
			return Task{}, err
		}
		committed = true
		return task, nil
	case TaskSucceeded, TaskFailed:
		return Task{}, ErrTaskNotCancelable
	case TaskQueued:
		task, err = scanTask(tx.QueryRow(ctx, `UPDATE tasks
			SET state = ?, cancel_requested = 1, cancel_reason = ?, finished_at = ?, updated_at = ?
			WHERE id = ? AND state = ?
			RETURNING `+taskColumns,
			string(TaskCanceled), cleanReason, nowMs, nowMs, taskID, string(TaskQueued)))
	case TaskRunning:
		if task.CancelRequested {
			if err := tx.Commit(ctx); err != nil {
				return Task{}, err
			}
			committed = true
			return task, nil
		}
		task, err = scanTask(tx.QueryRow(ctx, `UPDATE tasks
			SET cancel_requested = 1, cancel_reason = ?, updated_at = ?
			WHERE id = ? AND state = ?
			RETURNING `+taskColumns,
			cleanReason, nowMs, taskID, string(TaskRunning)))
	default:
		return Task{}, ErrTaskNotCancelable
	}
	if errors.Is(err, store.ErrNoRows) {
		return Task{}, ErrLeaseLost
	}
	if err != nil {
		return Task{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Task{}, err
	}
	committed = true
	q.refreshMetrics(ctx)
	return task, nil
}

// CancelOwned 在观察到 cancel_requested 后由持有租约的 worker 将任务收敛为
// canceled；围栏或 cancel_requested 条件不满足返回 ErrLeaseLost。
func (q *Queue) CancelOwned(ctx context.Context, lease TaskLease, reason string) error {
	if !validLabel(lease.TaskID, 128) || !validLabel(lease.Owner, 128) || !validLabel(lease.LeaseID, 128) {
		return ErrLeaseLost
	}
	cleanReason := strings.TrimSpace(payload.RedactString(reason, 256))
	if cleanReason == "" {
		cleanReason = "canceled"
	}
	nowMs, err := q.nowMillis(ctx, q.db)
	if err != nil {
		return err
	}
	res, err := q.db.Exec(ctx, `UPDATE tasks
		SET state = ?, cancel_requested = 1,
		    cancel_reason = CASE WHEN cancel_reason IS NOT NULL AND cancel_reason <> '' THEN cancel_reason ELSE ? END,
		    finished_at = ?, updated_at = ?,
		    result = NULL, lease_owner = NULL, lease_id = NULL, lease_expires_at = NULL
		WHERE id = ? AND state = ? AND lease_owner = ? AND lease_id = ? AND lease_expires_at > ? AND cancel_requested = 1`,
		string(TaskCanceled), cleanReason, nowMs, nowMs,
		lease.TaskID, string(TaskRunning), lease.Owner, lease.LeaseID, nowMs)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrLeaseLost
	}
	q.refreshMetrics(ctx)
	return nil
}

// RequeueOnShutdown 处理停机宽限到期/关停取消的任务：未达最大尝试次数回 queued，
// 否则 failed（last_error=reason）；若期间用户取消已请求则收敛为 canceled。
func (q *Queue) RequeueOnShutdown(ctx context.Context, lease TaskLease, reason string) (Task, error) {
	if !validLabel(lease.TaskID, 128) || !validLabel(lease.Owner, 128) || !validLabel(lease.LeaseID, 128) {
		return Task{}, ErrLeaseLost
	}
	cleanReason := strings.TrimSpace(payload.RedactString(reason, 256))
	if cleanReason == "" {
		cleanReason = "worker_shutdown"
	}
	tx, err := q.db.Begin(ctx, nil)
	if err != nil {
		return Task{}, err
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(context.Background())
		}
	}()
	nowMs, err := q.nowMillis(ctx, tx)
	if err != nil {
		return Task{}, err
	}
	lock := ""
	if q.db.Dialect() == store.DialectPostgres {
		lock = " FOR UPDATE"
	}
	var attempts, maxAttempts, cancelRequested int64
	var cancelReason sql.NullString
	err = tx.QueryRow(ctx, `SELECT attempts, max_attempts, cancel_requested, cancel_reason
		FROM tasks WHERE id = ? AND state = ? AND lease_owner = ? AND lease_id = ? AND lease_expires_at > ?`+lock,
		lease.TaskID, string(TaskRunning), lease.Owner, lease.LeaseID, nowMs).Scan(
		&attempts, &maxAttempts, &cancelRequested, &cancelReason)
	if errors.Is(err, store.ErrNoRows) {
		return Task{}, ErrLeaseLost
	}
	if err != nil {
		return Task{}, err
	}
	var task Task
	switch {
	case cancelRequested != 0:
		reasonValue := "canceled"
		if cancelReason.Valid && cancelReason.String != "" {
			reasonValue = cancelReason.String
		}
		task, err = scanTask(tx.QueryRow(ctx, `UPDATE tasks
			SET state = ?, cancel_requested = 1, cancel_reason = ?, finished_at = ?, updated_at = ?,
			    lease_owner = NULL, lease_id = NULL, lease_expires_at = NULL
			WHERE id = ? AND state = ? AND lease_owner = ? AND lease_id = ? AND lease_expires_at > ?
			RETURNING `+taskColumns,
			string(TaskCanceled), reasonValue, nowMs, nowMs,
			lease.TaskID, string(TaskRunning), lease.Owner, lease.LeaseID, nowMs))
	case attempts < maxAttempts:
		task, err = scanTask(tx.QueryRow(ctx, `UPDATE tasks
			SET state = ?, last_error = ?, available_at = ?, finished_at = NULL, updated_at = ?,
			    lease_owner = NULL, lease_id = NULL, lease_expires_at = NULL
			WHERE id = ? AND state = ? AND lease_owner = ? AND lease_id = ? AND lease_expires_at > ?
			RETURNING `+taskColumns,
			string(TaskQueued), cleanReason, nowMs, nowMs,
			lease.TaskID, string(TaskRunning), lease.Owner, lease.LeaseID, nowMs))
	default:
		task, err = scanTask(tx.QueryRow(ctx, `UPDATE tasks
			SET state = ?, last_error = ?, finished_at = ?, updated_at = ?,
			    lease_owner = NULL, lease_id = NULL, lease_expires_at = NULL
			WHERE id = ? AND state = ? AND lease_owner = ? AND lease_id = ? AND lease_expires_at > ?
			RETURNING `+taskColumns,
			string(TaskFailed), cleanReason, nowMs, nowMs,
			lease.TaskID, string(TaskRunning), lease.Owner, lease.LeaseID, nowMs))
	}
	if errors.Is(err, store.ErrNoRows) {
		return Task{}, ErrLeaseLost
	}
	if err != nil {
		return Task{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Task{}, err
	}
	committed = true
	q.refreshMetrics(ctx)
	return task, nil
}

// RecoverExpired 回收租约过期的 running 任务：未达最大尝试次数回 queued（立即可用，
// attempts 已计），否则 failed；错误码 lease_expired。条件更新避免并发重复。
func (q *Queue) RecoverExpired(ctx context.Context) (RecoverResult, error) {
	return q.recover(ctx, "lease_expired", true)
}

// RecoverOwnedRunning 回收本数据目录上一实例遗留的 running 行（SQLite 启动时）；
// 错误码如 worker_crash。attempts 已计：未达上限回 queued，否则 failed。
func (q *Queue) RecoverOwnedRunning(ctx context.Context, reason string) (RecoverResult, error) {
	cleanReason := strings.TrimSpace(payload.RedactString(reason, 256))
	if cleanReason == "" {
		cleanReason = "worker_crash"
	}
	return q.recover(ctx, cleanReason, false)
}

func (q *Queue) recover(ctx context.Context, reason string, onlyExpired bool) (RecoverResult, error) {
	tx, err := q.db.Begin(ctx, nil)
	if err != nil {
		return RecoverResult{}, err
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(context.Background())
		}
	}()
	nowMs, err := q.nowMillis(ctx, tx)
	if err != nil {
		return RecoverResult{}, err
	}
	expiryClause := ""
	if onlyExpired {
		expiryClause = " AND lease_expires_at <= ?"
	}
	cancelArgs := []any{string(TaskCanceled), nowMs, nowMs, string(TaskRunning)}
	if onlyExpired {
		cancelArgs = append(cancelArgs, nowMs)
	}
	cancelQuery := `UPDATE tasks
		SET state = ?, lease_owner = NULL, lease_id = NULL, lease_expires_at = NULL,
		    finished_at = ?, updated_at = ?, result = NULL
		WHERE state = ? AND cancel_requested = 1` + expiryClause
	if _, err := tx.Exec(ctx, cancelQuery, cancelArgs...); err != nil {
		return RecoverResult{}, err
	}
	requeueArgs := []any{string(TaskQueued), reason, nowMs, nowMs, string(TaskRunning)}
	if onlyExpired {
		requeueArgs = append(requeueArgs, nowMs)
	}
	requeueQuery := `UPDATE tasks
		SET state = ?, lease_owner = NULL, lease_id = NULL, lease_expires_at = NULL,
		    last_error = ?, available_at = ?, updated_at = ?, finished_at = NULL, result = NULL
		WHERE state = ? AND cancel_requested = 0 AND attempts < max_attempts` + expiryClause
	res, err := tx.Exec(ctx, requeueQuery, requeueArgs...)
	if err != nil {
		return RecoverResult{}, err
	}
	requeued, err := res.RowsAffected()
	if err != nil {
		return RecoverResult{}, err
	}
	failArgs := []any{string(TaskFailed), reason, nowMs, nowMs, string(TaskRunning)}
	if onlyExpired {
		failArgs = append(failArgs, nowMs)
	}
	failQuery := `UPDATE tasks
		SET state = ?, lease_owner = NULL, lease_id = NULL, lease_expires_at = NULL,
		    last_error = ?, finished_at = ?, updated_at = ?
		WHERE state = ? AND cancel_requested = 0 AND attempts >= max_attempts` + expiryClause
	res, err = tx.Exec(ctx, failQuery, failArgs...)
	if err != nil {
		return RecoverResult{}, err
	}
	failed, err := res.RowsAffected()
	if err != nil {
		return RecoverResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return RecoverResult{}, err
	}
	committed = true
	q.refreshMetrics(ctx)
	return RecoverResult{Requeued: requeued, Failed: failed}, nil
}

// PruneFinished 删除超过保留期的终态任务（默认 7 天，由调用方传入保留期），
// 同时释放其幂等键（唯一索引随行删除）。
func (q *Queue) PruneFinished(ctx context.Context, retention time.Duration) (int64, error) {
	if retention <= 0 {
		retention = DefaultTaskRetention
	}
	nowMs, err := q.nowMillis(ctx, q.db)
	if err != nil {
		return 0, err
	}
	threshold := nowMs - retention.Milliseconds()
	res, err := q.db.Exec(ctx, `DELETE FROM tasks
		WHERE state IN (?, ?, ?) AND finished_at IS NOT NULL AND finished_at <= ?`,
		string(TaskSucceeded), string(TaskFailed), string(TaskCanceled), threshold)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// RefreshMetrics 查询 queued/running 计数并更新 containix_tasks 仪表。
func (q *Queue) RefreshMetrics(ctx context.Context) error {
	if q.metrics == nil {
		return nil
	}
	rows, err := q.db.Query(ctx, `SELECT state, COUNT(*) FROM tasks WHERE state IN (?, ?) GROUP BY state`,
		string(TaskQueued), string(TaskRunning))
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	counts := map[TaskState]int64{TaskQueued: 0, TaskRunning: 0}
	for rows.Next() {
		var state string
		var count int64
		if err := rows.Scan(&state, &count); err != nil {
			return err
		}
		counts[TaskState(state)] = count
	}
	if err := rows.Err(); err != nil {
		return err
	}
	q.metrics.Tasks.Set(float64(counts[TaskQueued]), string(TaskQueued))
	q.metrics.Tasks.Set(float64(counts[TaskRunning]), string(TaskRunning))
	return nil
}

func (q *Queue) refreshMetrics(ctx context.Context) {
	if q.metrics == nil {
		return
	}
	_ = q.RefreshMetrics(ctx)
}

type taskScanner interface {
	Scan(dest ...any) error
}

func scanTask(row taskScanner) (Task, error) {
	var t Task
	var envID, leaseOwner, leaseID, idemKey, cancelReason, lastError, createdBy sql.NullString
	var state, payloadStr string
	var result sql.NullString
	var leaseExpiresAt, startedAt, finishedAt sql.NullInt64
	var cancelRequested int64
	if err := row.Scan(
		&t.ID, &t.TaskType, &envID, &state, &t.Priority, &payloadStr, &result, &t.Attempts, &t.MaxAttempts,
		&t.AvailableAt, &leaseOwner, &leaseID, &leaseExpiresAt, &idemKey, &cancelRequested,
		&cancelReason, &lastError, &createdBy, &t.CreatedAt, &t.UpdatedAt, &startedAt, &finishedAt,
	); err != nil {
		return Task{}, err
	}
	t.State = TaskState(state)
	if envID.Valid {
		v := envID.String
		t.EnvID = &v
	}
	t.Payload = json.RawMessage(payloadStr)
	if result.Valid {
		t.Result = json.RawMessage(result.String)
	}
	if leaseOwner.Valid {
		v := leaseOwner.String
		t.LeaseOwner = &v
	}
	if leaseID.Valid {
		v := leaseID.String
		t.LeaseID = &v
	}
	if leaseExpiresAt.Valid {
		t.LeaseExpiresAt = core.Millis(leaseExpiresAt.Int64)
	}
	if idemKey.Valid {
		v := idemKey.String
		t.IdempotencyKey = &v
	}
	t.CancelRequested = cancelRequested != 0
	if cancelReason.Valid {
		v := cancelReason.String
		t.CancelReason = &v
	}
	if lastError.Valid {
		v := lastError.String
		t.LastError = &v
	}
	if createdBy.Valid {
		v := createdBy.String
		t.CreatedBy = &v
	}
	if startedAt.Valid {
		t.StartedAt = core.Millis(startedAt.Int64)
	}
	if finishedAt.Valid {
		t.FinishedAt = core.Millis(finishedAt.Int64)
	}
	return t, nil
}

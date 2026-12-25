package worker

import (
	"encoding/json"
	"errors"

	"github.com/imleafz/containix/internal/core"
)

// TaskState 是 tasks.state 枚举值。
type TaskState string

const (
	TaskQueued    TaskState = "queued"
	TaskRunning   TaskState = "running"
	TaskSucceeded TaskState = "succeeded"
	TaskFailed    TaskState = "failed"
	TaskCanceled  TaskState = "canceled"
)

// 任务哨兵错误。
var (
	ErrNoTask              = errors.New("worker: no ready task")
	ErrLeaseLost           = errors.New("worker: task lease lost")
	ErrTaskNotFound        = errors.New("worker: task not found")
	ErrTaskNotCancelable   = errors.New("worker: task cannot be canceled")
	ErrTaskCancelRequested = errors.New("worker: task cancel requested")
	ErrInvalidTask         = errors.New("worker: invalid task input")
	ErrDuplicateHandler    = errors.New("worker: duplicate task handler")
	ErrInvalidHandler      = errors.New("worker: invalid task handler")
	ErrWorkerClosed        = errors.New("worker: closed")
)

// PermanentError 标记不可重试错误：处理器返回后任务直接 failed，不进入重试回队。
type PermanentError struct {
	Err error
}

func (e *PermanentError) Error() string {
	if e == nil || e.Err == nil {
		return "permanent error"
	}
	return e.Err.Error()
}

func (e *PermanentError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// Permanent 包装永久错误。
func Permanent(err error) error {
	if err == nil {
		return nil
	}
	return &PermanentError{Err: err}
}

// IsPermanent 报告错误链中是否有永久错误标记。
func IsPermanent(err error) bool {
	var pe *PermanentError
	return errors.As(err, &pe)
}

// Task 是 tasks 表的一行。
type Task struct {
	ID              string          `json:"id"`
	TaskType        string          `json:"task_type"`
	EnvID           *string         `json:"env_id"`
	State           TaskState       `json:"state"`
	Priority        int64           `json:"priority"`
	Payload         json.RawMessage `json:"payload"`
	Result          json.RawMessage `json:"result"`
	Attempts        int64           `json:"attempts"`
	MaxAttempts     int64           `json:"max_attempts"`
	AvailableAt     core.Millis     `json:"available_at"`
	LeaseOwner      *string         `json:"lease_owner"`
	LeaseID         *string         `json:"lease_id"`
	LeaseExpiresAt  core.Millis     `json:"lease_expires_at"`
	IdempotencyKey  *string         `json:"idempotency_key"`
	CancelRequested bool            `json:"cancel_requested"`
	CancelReason    *string         `json:"cancel_reason"`
	LastError       *string         `json:"last_error"`
	CreatedBy       *string         `json:"created_by"`
	CreatedAt       core.Millis     `json:"created_at"`
	UpdatedAt       core.Millis     `json:"updated_at"`
	StartedAt       core.Millis     `json:"started_at"`
	FinishedAt      core.Millis     `json:"finished_at"`
}

// TaskLease 是认领围栏三元组。
type TaskLease struct {
	TaskID  string
	Owner   string
	LeaseID string
}

// Lease 从任务记录提取围栏（仅 running 状态有效）。
func (t Task) Lease() TaskLease {
	lease := TaskLease{TaskID: t.ID}
	if t.LeaseOwner != nil {
		lease.Owner = *t.LeaseOwner
	}
	if t.LeaseID != nil {
		lease.LeaseID = *t.LeaseID
	}
	return lease
}

// EnqueueInput 是创建任务输入。
type EnqueueInput struct {
	ID             string
	TaskType       string
	EnvID          *string
	Priority       int64
	Payload        json.RawMessage
	MaxAttempts    int64
	AvailableAt    core.Millis
	IdempotencyKey *string
	CreatedBy      *string
}

// RecoverResult 是任务租约回收统计。
type RecoverResult struct {
	Requeued int64
	Failed   int64
}

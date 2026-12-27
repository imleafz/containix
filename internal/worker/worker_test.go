package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/events"
	"github.com/imleafz/containix/internal/metrics"
	"github.com/imleafz/containix/internal/store"
	"github.com/imleafz/containix/internal/testutil/testdb"
)

func discardLogger() *slog.Logger { return slog.New(slog.NewJSONHandler(io.Discard, nil)) }

func waitFor(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("condition not satisfied within %s", timeout)
}

func TestCalculateBackoff(t *testing.T) {
	half := func() float64 { return 0.5 }
	low := func() float64 { return 0 }
	high := func() float64 { return 1 }
	if got := CalculateBackoff(1, 2*time.Second, 5*time.Minute, 0.2, half); got != 2*time.Second {
		t.Fatalf("attempt1 mid jitter = %s", got)
	}
	if got := CalculateBackoff(1, 2*time.Second, 5*time.Minute, 0.2, low); got != 1600*time.Millisecond {
		t.Fatalf("attempt1 low jitter = %s", got)
	}
	if got := CalculateBackoff(1, 2*time.Second, 5*time.Minute, 0.2, high); got != 2400*time.Millisecond {
		t.Fatalf("attempt1 high jitter = %s", got)
	}
	if got := CalculateBackoff(2, 2*time.Second, 5*time.Minute, 0, half); got != 4*time.Second {
		t.Fatalf("attempt2 = %s", got)
	}
	if got := CalculateBackoff(9, 2*time.Second, 5*time.Minute, 0, half); got != 5*time.Minute {
		t.Fatalf("attempt capped = %s, want 5m", got)
	}
	if got := CalculateBackoff(100, 2*time.Second, 5*time.Minute, 0.2, low); got != 4*time.Minute {
		t.Fatalf("capped low jitter = %s", got)
	}
	if got := CalculateBackoff(100, 2*time.Second, 5*time.Minute, 0.2, high); got != 6*time.Minute {
		t.Fatalf("capped high jitter = %s", got)
	}
	if got := CalculateBackoff(1, 0, time.Minute, 0.2, half); got != 0 {
		t.Fatalf("zero base = %s", got)
	}
	if got := CalculateBackoff(0, time.Second, time.Minute, 0, half); got != time.Second {
		t.Fatalf("attempt<1 = %s", got)
	}
}

func TestQueueEnqueuePayloadIdempotencyAndMetrics(t *testing.T) {
	testdb.EachDialect(t, func(t *testing.T, db *testdb.DB) {
		st := db.Open(t)
		now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
		baseline := metrics.NewBaseline("test", "all", "go")
		q, err := NewQueue(st, WithQueueClock(func() time.Time { return now }), WithQueueMetrics(baseline), WithQueueLogger(discardLogger()))
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		key := "idem:v1:abc"
		in := EnqueueInput{
			TaskType:       "image.pull",
			Priority:       5,
			IdempotencyKey: &key,
			Payload: json.RawMessage(`{
				"image":"nginx:latest",
				"password":"hunter2",
				"_containix_idempotency":{"version":1,"key_hash":"kh","fingerprint":"fp","canonical_version":1}
			}`),
		}
		task, err := q.Enqueue(ctx, in)
		if err != nil {
			t.Fatalf("Enqueue: %v", err)
		}
		if !core.ValidateUUIDv7(task.ID) {
			t.Fatalf("task id not UUIDv7: %q", task.ID)
		}
		if task.State != TaskQueued || task.Attempts != 0 || task.MaxAttempts != DefaultMaxAttempts ||
			task.Priority != 5 || int64(task.AvailableAt) != now.UnixMilli() ||
			int64(task.CreatedAt) != now.UnixMilli() || int64(task.UpdatedAt) != now.UnixMilli() {
			t.Fatalf("unexpected task fields: %+v", task)
		}
		if task.IdempotencyKey == nil || *task.IdempotencyKey != key {
			t.Fatalf("idempotency key not stored: %+v", task.IdempotencyKey)
		}
		if !strings.Contains(string(task.Payload), `"_containix_idempotency"`) ||
			!strings.Contains(string(task.Payload), `"password":"[REDACTED]"`) ||
			strings.Contains(string(task.Payload), "hunter2") {
			t.Fatalf("payload sanitization/reserved key failed: %s", task.Payload)
		}
		if _, err := q.Enqueue(ctx, in); !errors.Is(err, store.ErrUniqueViolation) {
			t.Fatalf("duplicate idempotency key error=%v, want ErrUniqueViolation", err)
		}
		existing, err := q.GetByIdempotencyKey(ctx, key)
		if err != nil || existing.ID != task.ID {
			t.Fatalf("GetByIdempotencyKey=%+v err=%v", existing, err)
		}
		if _, err := q.Get(ctx, "missing"); !errors.Is(err, ErrTaskNotFound) {
			t.Fatalf("Get missing error=%v", err)
		}
		if _, err := q.GetByIdempotencyKey(ctx, "missing"); !errors.Is(err, ErrTaskNotFound) {
			t.Fatalf("GetByIdempotencyKey missing error=%v", err)
		}
		// 无幂等键可重复入队。
		t2, err := q.Enqueue(ctx, EnqueueInput{TaskType: "work", Payload: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		t3, err := q.Enqueue(ctx, EnqueueInput{TaskType: "work", Payload: json.RawMessage(`{}`)})
		if err != nil || t3.ID == t2.ID {
			t.Fatalf("duplicate without key: %v", err)
		}
		if got := baseline.Tasks.Value(string(TaskQueued)); got != 3 {
			t.Fatalf("queued metric=%v, want 3", got)
		}
		if got := baseline.Tasks.Value(string(TaskRunning)); got != 0 {
			t.Fatalf("running metric=%v, want 0", got)
		}
		// 显式任务 ID 必须为合法 UUIDv7（与 outbox 一致）。
		explicitID := core.MustUUIDv7().String()
		explicitTask, err := q.Enqueue(ctx, EnqueueInput{ID: explicitID, TaskType: "work"})
		if err != nil || explicitTask.ID != explicitID {
			t.Fatalf("explicit UUIDv7 task id: %+v err=%v", explicitTask, err)
		}
		if got := baseline.Tasks.Value(string(TaskQueued)); got != 4 {
			t.Fatalf("queued metric after explicit id=%v, want 4", got)
		}
		// 负载/类型/ID 校验失败不入队。
		for _, bad := range []EnqueueInput{
			{TaskType: ""},
			{TaskType: "bad type"},
			{TaskType: "work", Payload: json.RawMessage(`{bad`)},
			{TaskType: "work", Payload: json.RawMessage(`{"x":"` + strings.Repeat("a", DefaultMaxBytesForTest+10) + `"}`)},
			{TaskType: "work", MaxAttempts: -1},
			{TaskType: "work", IdempotencyKey: strPtr("")},
			{ID: "not-a-uuid", TaskType: "work"},
		} {
			if _, err := q.Enqueue(ctx, bad); err == nil {
				t.Fatalf("invalid enqueue accepted: %+v", bad)
			}
		}
	})
}

const DefaultMaxBytesForTest = 64 * 1024

func strPtr(s string) *string { return &s }

func TestQueueEnqueueWithOutboxSameTransaction(t *testing.T) {
	testdb.EachDialect(t, func(t *testing.T, db *testdb.DB) {
		st := db.Open(t)
		now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
		clk := func() time.Time { return now }
		q, err := NewQueue(st, WithQueueClock(clk))
		if err != nil {
			t.Fatal(err)
		}
		ob, err := events.NewOutbox(st, events.WithClock(clk))
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		tx, err := ob.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Insert(ctx, events.EventInput{Topic: "activity", EventType: "task.created", Payload: json.RawMessage(`{"n":1}`)}); err != nil {
			t.Fatal(err)
		}
		if _, err := q.EnqueueTx(ctx, tx, EnqueueInput{TaskType: "work", Payload: json.RawMessage(`{"a":1}`)}); err != nil {
			t.Fatal(err)
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if eventsList, err := ob.ReadAfter(ctx, 0, 10); err != nil || len(eventsList) != 0 {
			t.Fatalf("outbox after rollback len=%d err=%v", len(eventsList), err)
		}
		var count int64
		if err := st.QueryRow(ctx, "SELECT COUNT(*) FROM tasks").Scan(&count); err != nil || count != 0 {
			t.Fatalf("tasks after rollback count=%d err=%v", count, err)
		}

		tx, err = ob.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Insert(ctx, events.EventInput{Topic: "activity", EventType: "task.created", Payload: json.RawMessage(`{"n":2}`)}); err != nil {
			t.Fatal(err)
		}
		created, err := q.EnqueueTx(ctx, tx, EnqueueInput{TaskType: "work", Payload: json.RawMessage(`{"a":2}`)})
		if err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if eventsList, err := ob.ReadAfter(ctx, 0, 10); err != nil || len(eventsList) != 1 {
			t.Fatalf("outbox after commit len=%d err=%v", len(eventsList), err)
		}
		if got, err := q.Get(ctx, created.ID); err != nil || got.State != TaskQueued {
			t.Fatalf("task after commit=%+v err=%v", got, err)
		}
	})
}

func TestQueueClaimConcurrencyAndOrdering(t *testing.T) {
	testdb.EachDialect(t, func(t *testing.T, db *testdb.DB) {
		st := db.Open(t)
		now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
		q, err := NewQueue(st, WithQueueClock(func() time.Time { return now }))
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		// 排序：priority 高先；未到 available_at 不可认领；task_type 过滤。
		if _, err := q.Enqueue(ctx, EnqueueInput{TaskType: "work", Priority: 1, Payload: json.RawMessage(`{"n":"low"}`)}); err != nil {
			t.Fatal(err)
		}
		high, err := q.Enqueue(ctx, EnqueueInput{TaskType: "work", Priority: 10, Payload: json.RawMessage(`{"n":"high"}`)})
		if err != nil {
			t.Fatal(err)
		}
		future, err := q.Enqueue(ctx, EnqueueInput{TaskType: "work", AvailableAt: core.Millis(now.Add(time.Hour).UnixMilli())})
		if err != nil {
			t.Fatal(err)
		}
		other, err := q.Enqueue(ctx, EnqueueInput{TaskType: "other"})
		if err != nil {
			t.Fatal(err)
		}
		claimed, err := q.Claim(ctx, "w1", "work")
		if err != nil {
			t.Fatalf("Claim: %v", err)
		}
		if claimed.ID != high.ID || claimed.State != TaskRunning || claimed.Attempts != 1 ||
			claimed.LeaseOwner == nil || *claimed.LeaseOwner != "w1" ||
			claimed.LeaseID == nil || !core.ValidateUUIDv7(*claimed.LeaseID) ||
			int64(claimed.LeaseExpiresAt) != now.Add(DefaultLeaseDuration).UnixMilli() ||
			int64(claimed.StartedAt) != now.UnixMilli() {
			t.Fatalf("unexpected claimed task: %+v", claimed)
		}
		otherClaimed, err := q.Claim(ctx, "w1", "other")
		if err != nil || otherClaimed.ID != other.ID {
			t.Fatalf("claim other type=%+v err=%v", otherClaimed, err)
		}
		lowTask, err := q.Claim(ctx, "w1", "work")
		if err != nil {
			t.Fatalf("claim low error=%v", err)
		}
		if lowTask.ID == high.ID || lowTask.Priority != 1 {
			t.Fatalf("claim low unexpected: %+v", lowTask)
		}
		if _, err := q.Claim(ctx, "w1", "work"); !errors.Is(err, ErrNoTask) {
			t.Fatalf("claim when none ready error=%v, want ErrNoTask", err)
		}
		if _, err := q.Claim(ctx, "w1", "unknown-type"); !errors.Is(err, ErrNoTask) {
			t.Fatalf("claim unknown type error=%v, want ErrNoTask", err)
		}
		_ = future
		// 清理后并发认领测试。
		if _, err := st.Exec(ctx, "DELETE FROM tasks"); err != nil {
			t.Fatal(err)
		}
		const total = 12
		ids := make(map[string]bool, total)
		for i := 0; i < total; i++ {
			task, err := q.Enqueue(ctx, EnqueueInput{TaskType: "work", Priority: int64(i)})
			if err != nil {
				t.Fatal(err)
			}
			ids[task.ID] = true
		}
		start := make(chan struct{})
		var wg sync.WaitGroup
		claimedIDs := make(chan string, total)
		claimErrCh := make(chan error, total)
		for i := 0; i < total+4; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				task, err := q.Claim(ctx, "w-"+string(rune('a'+i)), "work")
				if err != nil {
					if !errors.Is(err, ErrNoTask) {
						claimErrCh <- err
					}
					return
				}
				claimedIDs <- task.ID + "|" + *task.LeaseID
			}(i)
		}
		close(start)
		wg.Wait()
		close(claimedIDs)
		close(claimErrCh)
		for err := range claimErrCh {
			t.Fatalf("concurrent claim error: %v", err)
		}
		seenIDs := make(map[string]bool)
		seenLeases := make(map[string]bool)
		count := 0
		for entry := range claimedIDs {
			count++
			parts := strings.SplitN(entry, "|", 2)
			if seenIDs[parts[0]] {
				t.Fatalf("task %s claimed twice", parts[0])
			}
			if !ids[parts[0]] {
				t.Fatalf("unknown task claimed: %s", parts[0])
			}
			if seenLeases[parts[1]] {
				t.Fatalf("duplicate lease id %s", parts[1])
			}
			seenIDs[parts[0]] = true
			seenLeases[parts[1]] = true
		}
		if count != total {
			t.Fatalf("claimed %d tasks, want %d", count, total)
		}
		if _, err := q.Claim(ctx, "w", "work"); !errors.Is(err, ErrNoTask) {
			t.Fatalf("claim after all claimed error=%v", err)
		}
	})
}

func TestQueueLeaseRenewFenceAndRecovery(t *testing.T) {
	testdb.EachDialect(t, func(t *testing.T, db *testdb.DB) {
		st := db.Open(t)
		var mu sync.Mutex
		now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
		advance := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }
		q, err := NewQueue(st, WithQueueClock(func() time.Time { mu.Lock(); defer mu.Unlock(); return now }),
			WithLeaseDuration(10*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		task, err := q.Enqueue(ctx, EnqueueInput{TaskType: "work", Payload: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		claimed, err := q.Claim(ctx, "w1", "work")
		if err != nil || claimed.ID != task.ID {
			t.Fatalf("Claim=%+v err=%v", claimed, err)
		}
		lease := claimed.Lease()
		advance(5 * time.Second)
		canceled, _, err := q.RenewLease(ctx, lease)
		if err != nil || canceled {
			t.Fatalf("RenewLease canceled=%v err=%v", canceled, err)
		}
		if err := q.Checkpoint(ctx, lease); err != nil {
			t.Fatalf("Checkpoint: %v", err)
		}
		badLease := lease
		badLease.LeaseID = "wrong-lease"
		if _, _, err := q.RenewLease(ctx, badLease); !errors.Is(err, ErrLeaseLost) {
			t.Fatalf("wrong lease renew error=%v, want ErrLeaseLost", err)
		}
		// 过期后旧持有者不得续约/写结果/记录失败。
		advance(20 * time.Second)
		if _, _, err := q.RenewLease(ctx, lease); !errors.Is(err, ErrLeaseLost) {
			t.Fatalf("expired renew error=%v", err)
		}
		if err := q.Succeed(ctx, lease, json.RawMessage(`{"ok":true}`)); !errors.Is(err, ErrLeaseLost) {
			t.Fatalf("expired succeed error=%v", err)
		}
		if _, err := q.RecordFailure(ctx, lease, "boom", false); !errors.Is(err, ErrLeaseLost) {
			t.Fatalf("expired failure error=%v", err)
		}
		if err := q.Checkpoint(ctx, lease); !errors.Is(err, ErrLeaseLost) {
			t.Fatalf("expired checkpoint error=%v", err)
		}
		res, err := q.RecoverExpired(ctx)
		if err != nil || res.Requeued != 1 || res.Failed != 0 {
			t.Fatalf("RecoverExpired=%+v err=%v", res, err)
		}
		got, err := q.Get(ctx, task.ID)
		if err != nil || got.State != TaskQueued || got.Attempts != 1 || got.LeaseOwner != nil || got.LeaseID != nil ||
			got.LeaseExpiresAt != 0 || got.LastError == nil || *got.LastError != "lease_expired" ||
			int64(got.AvailableAt) != now.UnixMilli() {
			t.Fatalf("recovered task=%+v err=%v", got, err)
		}
		// 第二次与第三次尝试：达到 max_attempts=3 后回收为 failed。
		for attempt := int64(2); attempt <= 3; attempt++ {
			claimed, err = q.Claim(ctx, "w"+string(rune('0'+attempt)), "work")
			if err != nil || claimed.Attempts != attempt {
				t.Fatalf("claim attempt %d: %+v err=%v", attempt, claimed, err)
			}
			advance(15 * time.Second)
			res, err = q.RecoverExpired(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if attempt < 3 && (res.Requeued != 1 || res.Failed != 0) {
				t.Fatalf("recover attempt %d=%+v", attempt, res)
			}
			if attempt == 3 && (res.Requeued != 0 || res.Failed != 1) {
				t.Fatalf("recover final=%+v", res)
			}
		}
		final, err := q.Get(ctx, task.ID)
		if err != nil || final.State != TaskFailed || final.Attempts != 3 || final.FinishedAt.IsZero() ||
			final.LastError == nil || *final.LastError != "lease_expired" {
			t.Fatalf("final task=%+v err=%v", final, err)
		}
		if _, err := q.Claim(ctx, "w4", "work"); !errors.Is(err, ErrNoTask) {
			t.Fatalf("claim terminal error=%v", err)
		}
		// 回收幂等：无过期行不改变状态。
		res, err = q.RecoverExpired(ctx)
		if err != nil || res.Requeued != 0 || res.Failed != 0 {
			t.Fatalf("idempotent recover=%+v err=%v", res, err)
		}
	})
}

func TestQueueFailureRetryBackoffPermanentAndRedaction(t *testing.T) {
	testdb.EachDialect(t, func(t *testing.T, db *testdb.DB) {
		st := db.Open(t)
		var mu sync.Mutex
		now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
		advance := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }
		q, err := NewQueue(st,
			WithQueueClock(func() time.Time { mu.Lock(); defer mu.Unlock(); return now }),
			WithBackoff(2*time.Second, 5*time.Minute, 0.2),
			WithRandFloat(func() float64 { return 0.5 }),
		)
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		task, err := q.Enqueue(ctx, EnqueueInput{TaskType: "work", Payload: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		claimed, err := q.Claim(ctx, "w1", "work")
		if err != nil {
			t.Fatal(err)
		}
		if claimed.Attempts != 1 {
			t.Fatalf("attempts=%d", claimed.Attempts)
		}
		retried, err := q.RecordFailure(ctx, claimed.Lease(), "boom cnx_abcdefghijklmnopqrstuvwxyz user@example.com", false)
		if err != nil {
			t.Fatalf("RecordFailure: %v", err)
		}
		if retried.State != TaskQueued || int64(retried.AvailableAt) != now.Add(2*time.Second).UnixMilli() ||
			retried.LastError == nil || strings.Contains(*retried.LastError, "cnx_") ||
			strings.Contains(*retried.LastError, "user@example.com") || !strings.Contains(*retried.LastError, "[REDACTED]") ||
			retried.LeaseOwner != nil || !retried.FinishedAt.IsZero() {
			t.Fatalf("retried task=%+v", retried)
		}
		if _, err := q.Claim(ctx, "w1", "work"); !errors.Is(err, ErrNoTask) {
			t.Fatalf("claim before available error=%v, want ErrNoTask", err)
		}
		advance(2 * time.Second)
		claimed, err = q.Claim(ctx, "w2", "work")
		if err != nil || claimed.Attempts != 2 {
			t.Fatalf("second claim=%+v err=%v", claimed, err)
		}
		retried, err = q.RecordFailure(ctx, claimed.Lease(), "second failure", false)
		if err != nil || retried.State != TaskQueued || int64(retried.AvailableAt) != now.Add(4*time.Second).UnixMilli() {
			t.Fatalf("second retry=%+v err=%v", retried, err)
		}
		advance(4 * time.Second)
		claimed, err = q.Claim(ctx, "w3", "work")
		if err != nil || claimed.Attempts != 3 {
			t.Fatalf("third claim=%+v err=%v", claimed, err)
		}
		failed, err := q.RecordFailure(ctx, claimed.Lease(), "final failure", false)
		if err != nil || failed.State != TaskFailed || failed.FinishedAt.IsZero() ||
			failed.LastError == nil || *failed.LastError != "final failure" {
			t.Fatalf("final failure=%+v err=%v", failed, err)
		}
		if failed.ID != task.ID {
			t.Fatalf("wrong task id")
		}

		// 永久错误直接 failed，不重试。
		perm, err := q.Enqueue(ctx, EnqueueInput{TaskType: "work", Payload: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		claimedPerm, err := q.Claim(ctx, "w4", "work")
		if err != nil || claimedPerm.ID != perm.ID {
			t.Fatalf("claim perm=%+v err=%v", claimedPerm, err)
		}
		failedPerm, err := q.RecordFailure(ctx, claimedPerm.Lease(), "bad input token=secretvalue", true)
		if err != nil || failedPerm.State != TaskFailed || failedPerm.Attempts != 1 || failedPerm.FinishedAt.IsZero() {
			t.Fatalf("permanent failure=%+v err=%v", failedPerm, err)
		}
		// 成功结果同样脱敏。
		okTask, err := q.Enqueue(ctx, EnqueueInput{TaskType: "work"})
		if err != nil {
			t.Fatal(err)
		}
		claimedOK, err := q.Claim(ctx, "w5", "work")
		if err != nil || claimedOK.ID != okTask.ID {
			t.Fatalf("claim ok=%+v err=%v", claimedOK, err)
		}
		if err := q.Succeed(ctx, claimedOK.Lease(), json.RawMessage(`{"ok":true,"password":"hunter2"}`)); err != nil {
			t.Fatalf("Succeed: %v", err)
		}
		done, err := q.Get(ctx, okTask.ID)
		if err != nil || done.State != TaskSucceeded || strings.Contains(string(done.Result), "hunter2") ||
			!strings.Contains(string(done.Result), "[REDACTED]") || done.LastError != nil || done.FinishedAt.IsZero() {
			t.Fatalf("succeeded task=%+v err=%v", done, err)
		}
	})
}

func TestQueueCancelQueuedRunningAndTerminal(t *testing.T) {
	testdb.EachDialect(t, func(t *testing.T, db *testdb.DB) {
		st := db.Open(t)
		now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
		q, err := NewQueue(st, WithQueueClock(func() time.Time { return now }), WithLeaseDuration(10*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		queued, err := q.Enqueue(ctx, EnqueueInput{TaskType: "work"})
		if err != nil {
			t.Fatal(err)
		}
		canceled, err := q.Cancel(ctx, queued.ID, "user cancel")
		if err != nil {
			t.Fatalf("Cancel queued: %v", err)
		}
		if canceled.State != TaskCanceled || !canceled.CancelRequested || canceled.CancelReason == nil ||
			*canceled.CancelReason != "user cancel" || canceled.FinishedAt.IsZero() || canceled.LeaseOwner != nil {
			t.Fatalf("canceled queued=%+v", canceled)
		}
		again, err := q.Cancel(ctx, queued.ID, "other")
		if err != nil || again.State != TaskCanceled || *again.CancelReason != "user cancel" {
			t.Fatalf("idempotent cancel=%+v err=%v", again, err)
		}
		if _, err := q.Cancel(ctx, "missing", "x"); !errors.Is(err, ErrTaskNotFound) {
			t.Fatalf("cancel missing error=%v", err)
		}

		running, err := q.Enqueue(ctx, EnqueueInput{TaskType: "work"})
		if err != nil {
			t.Fatal(err)
		}
		claimed, err := q.Claim(ctx, "w1", "work")
		if err != nil {
			t.Fatal(err)
		}
		lease := claimed.Lease()
		req, err := q.Cancel(ctx, running.ID, "stop now")
		if err != nil {
			t.Fatalf("Cancel running: %v", err)
		}
		if req.State != TaskRunning || !req.CancelRequested || req.CancelReason == nil || *req.CancelReason != "stop now" {
			t.Fatalf("running cancel request=%+v", req)
		}
		canceledNow, reason, err := q.RenewLease(ctx, lease)
		if err != nil || !canceledNow || reason != "stop now" {
			t.Fatalf("RenewLease after cancel: canceled=%v reason=%q err=%v", canceledNow, reason, err)
		}
		if err := q.Checkpoint(ctx, lease); !errors.Is(err, ErrTaskCancelRequested) {
			t.Fatalf("Checkpoint canceled error=%v", err)
		}
		if err := q.Succeed(ctx, lease, json.RawMessage(`{"ok":true}`)); !errors.Is(err, ErrLeaseLost) {
			t.Fatalf("Succeed canceled task error=%v", err)
		}
		if err := q.CancelOwned(ctx, lease, "canceled"); err != nil {
			t.Fatalf("CancelOwned: %v", err)
		}
		final, err := q.Get(ctx, running.ID)
		if err != nil || final.State != TaskCanceled || final.Result != nil || final.LeaseOwner != nil ||
			final.CancelReason == nil || *final.CancelReason != "stop now" || final.FinishedAt.IsZero() {
			t.Fatalf("final canceled=%+v err=%v", final, err)
		}
		if err := q.Succeed(ctx, lease, json.RawMessage(`{"ok":true}`)); !errors.Is(err, ErrLeaseLost) {
			t.Fatalf("Succeed after cancel error=%v", err)
		}

		// 终态不可取消。
		succeededTask, err := q.Enqueue(ctx, EnqueueInput{TaskType: "work"})
		if err != nil {
			t.Fatal(err)
		}
		claimed, err = q.Claim(ctx, "w1", "work")
		if err != nil || claimed.ID != succeededTask.ID {
			t.Fatalf("claim succeededTask=%+v err=%v", claimed, err)
		}
		if err := q.Succeed(ctx, claimed.Lease(), nil); err != nil {
			t.Fatal(err)
		}
		if _, err := q.Cancel(ctx, succeededTask.ID, "x"); !errors.Is(err, ErrTaskNotCancelable) {
			t.Fatalf("cancel succeeded error=%v, want ErrTaskNotCancelable", err)
		}
		failedTask, err := q.Enqueue(ctx, EnqueueInput{TaskType: "work"})
		if err != nil {
			t.Fatal(err)
		}
		claimed, err = q.Claim(ctx, "w1", "work")
		if err != nil || claimed.ID != failedTask.ID {
			t.Fatalf("claim failedTask=%+v err=%v", claimed, err)
		}
		if _, err := q.RecordFailure(ctx, claimed.Lease(), "x", true); err != nil {
			t.Fatal(err)
		}
		if _, err := q.Cancel(ctx, failedTask.ID, "x"); !errors.Is(err, ErrTaskNotCancelable) {
			t.Fatalf("cancel failed error=%v, want ErrTaskNotCancelable", err)
		}
	})
}

func TestQueueRecoverOwnedRunningAndPruneFinished(t *testing.T) {
	testdb.EachDialect(t, func(t *testing.T, db *testdb.DB) {
		st := db.Open(t)
		var mu sync.Mutex
		now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
		advance := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }
		q, err := NewQueue(st, WithQueueClock(func() time.Time { mu.Lock(); defer mu.Unlock(); return now }))
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		normal, err := q.Enqueue(ctx, EnqueueInput{TaskType: "work"})
		if err != nil {
			t.Fatal(err)
		}
		maxOne, err := q.Enqueue(ctx, EnqueueInput{TaskType: "work", MaxAttempts: 1})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := q.Claim(ctx, "old", "work"); err != nil {
			t.Fatal(err)
		}
		if _, err := q.Claim(ctx, "old", "work"); err != nil {
			t.Fatal(err)
		}
		res, err := q.RecoverOwnedRunning(ctx, "worker_crash")
		if err != nil || res.Requeued != 1 || res.Failed != 1 {
			t.Fatalf("RecoverOwnedRunning=%+v err=%v", res, err)
		}
		gotNormal, err := q.Get(ctx, normal.ID)
		if err != nil || gotNormal.State != TaskQueued || gotNormal.Attempts != 1 || gotNormal.LeaseOwner != nil ||
			gotNormal.LastError == nil || *gotNormal.LastError != "worker_crash" || int64(gotNormal.AvailableAt) != now.UnixMilli() {
			t.Fatalf("recovered normal=%+v err=%v", gotNormal, err)
		}
		gotMax, err := q.Get(ctx, maxOne.ID)
		if err != nil || gotMax.State != TaskFailed || gotMax.LastError == nil || *gotMax.LastError != "worker_crash" ||
			gotMax.FinishedAt.IsZero() || gotMax.LeaseOwner != nil {
			t.Fatalf("recovered maxOne=%+v err=%v", gotMax, err)
		}
		// 回收后的普通任务可被重新认领并成功完成。
		claimedNormal, err := q.Claim(ctx, "w", "work")
		if err != nil || claimedNormal.ID != normal.ID || claimedNormal.Attempts != 2 {
			t.Fatalf("claim recovered normal=%+v err=%v", claimedNormal, err)
		}
		if err := q.Succeed(ctx, claimedNormal.Lease(), nil); err != nil {
			t.Fatal(err)
		}

		// 终态保留清理：默认 7 天，幂等键随行删除后可复用。
		key := "idem:v1:prune"
		pruneTask, err := q.Enqueue(ctx, EnqueueInput{TaskType: "work", IdempotencyKey: &key})
		if err != nil {
			t.Fatal(err)
		}
		claimed, err := q.Claim(ctx, "w", "work")
		if err != nil || claimed.ID != pruneTask.ID {
			t.Fatalf("claim pruneTask=%+v err=%v", claimed, err)
		}
		if err := q.Succeed(ctx, claimed.Lease(), nil); err != nil {
			t.Fatal(err)
		}
		advance(8 * 24 * time.Hour)
		deleted, err := q.PruneFinished(ctx, DefaultTaskRetention)
		if err != nil || deleted != 3 { // maxOne(failed) + normal(succeeded) + pruneTask(succeeded)
			t.Fatalf("PruneFinished=%d err=%v, want 3", deleted, err)
		}
		if _, err := q.Get(ctx, pruneTask.ID); !errors.Is(err, ErrTaskNotFound) {
			t.Fatalf("pruned task still present: %v", err)
		}
		if _, err := q.Enqueue(ctx, EnqueueInput{TaskType: "work", IdempotencyKey: &key}); err != nil {
			t.Fatalf("idempotency key not reusable after prune: %v", err)
		}
	})
}

// ---- Worker runtime tests ----

func newTestQueue(t *testing.T, db *testdb.DB, opts ...QueueOption) *Queue {
	t.Helper()
	st := db.Open(t)
	q, err := NewQueue(st, append([]QueueOption{WithQueueLogger(discardLogger())}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	return q
}

func newTestWorker(t *testing.T, q *Queue, opts ...WorkerOption) *Worker {
	t.Helper()
	base := []WorkerOption{WithWorkerID("replica-1"), WithClaimPollInterval(5 * time.Millisecond), WithRenewInterval(20 * time.Millisecond), WithWorkerLogger(discardLogger())}
	w, err := NewWorker(q, append(base, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func TestWorkerExecutesTasksResultRedactionReservedKeysAndUnknownType(t *testing.T) {
	q := newTestQueue(t, testdb.SQLite(t), WithLeaseDuration(2*time.Second))
	baseline := metrics.NewBaseline("test", "all", "go")
	q.metrics = baseline
	w := newTestWorker(t, q, WithConcurrency(2))
	var mu sync.Mutex
	seenPayloads := make(map[string]string)
	started := make(chan string, 4)
	release := make(chan struct{})
	if err := w.RegisterFunc("work", func(ctx context.Context, exec *Execution) (json.RawMessage, error) {
		started <- exec.TaskID()
		mu.Lock()
		seenPayloads[exec.TaskID()] = string(exec.Payload())
		mu.Unlock()
		<-release
		return json.RawMessage(`{"ok":true,"password":"hunter2"}`), nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := w.RegisterFunc("work", func(context.Context, *Execution) (json.RawMessage, error) { return nil, nil }); !errors.Is(err, ErrDuplicateHandler) {
		t.Fatalf("duplicate handler error=%v", err)
	}
	if err := w.RegisterFunc("", func(context.Context, *Execution) (json.RawMessage, error) { return nil, nil }); !errors.Is(err, ErrInvalidHandler) {
		t.Fatalf("empty handler error=%v", err)
	}
	ctx := context.Background()
	if err := w.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t1, err := q.Enqueue(ctx, EnqueueInput{
		TaskType: "work", IdempotencyKey: strPtr("idem:v1:key1"),
		Payload: json.RawMessage(`{"business":"a","_containix_idempotency":{"version":1,"key_hash":"kh","fingerprint":"fp"},"token":"secret"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	t2, err := q.Enqueue(ctx, EnqueueInput{TaskType: "work", Payload: json.RawMessage(`{"business":"b"}`)})
	if err != nil {
		t.Fatal(err)
	}
	unknown, err := q.Enqueue(ctx, EnqueueInput{TaskType: "unknown", Payload: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	// 并发槽位：两个任务同时进入 handler。
	a := <-started
	b := <-started
	if a == b {
		t.Fatal("concurrent tasks not started")
	}
	close(release)
	waitFor(t, 3*time.Second, func() bool {
		g1, err1 := q.Get(ctx, t1.ID)
		g2, err2 := q.Get(ctx, t2.ID)
		return err1 == nil && err2 == nil && g1.State == TaskSucceeded && g2.State == TaskSucceeded
	})
	for _, id := range []string{t1.ID, t2.ID} {
		task, err := q.Get(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if task.Attempts != 1 || task.LeaseOwner != nil || task.LeaseID != nil || task.LeaseExpiresAt != 0 ||
			task.FinishedAt.IsZero() || strings.Contains(string(task.Result), "hunter2") ||
			!strings.Contains(string(task.Result), "[REDACTED]") {
			t.Fatalf("task after success=%+v", task)
		}
		mu.Lock()
		payload := seenPayloads[id]
		mu.Unlock()
		if strings.Contains(payload, "_containix_idempotency") || strings.Contains(payload, "secret") {
			t.Fatalf("handler saw reserved/secret payload: %s", payload)
		}
		if !strings.Contains(payload, `"business"`) {
			t.Fatalf("handler payload missing business field: %s", payload)
		}
	}
	unknownTask, err := q.Get(ctx, unknown.ID)
	if err != nil || unknownTask.State != TaskQueued {
		t.Fatalf("unknown task type should stay queued: %+v err=%v", unknownTask, err)
	}
	if got := baseline.Tasks.Value(string(TaskQueued)); got != 1 {
		t.Fatalf("queued metric=%v, want 1 (unknown type)", got)
	}
	if got := baseline.Tasks.Value(string(TaskRunning)); got != 0 {
		t.Fatalf("running metric=%v, want 0", got)
	}
	stopCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := w.Shutdown(stopCtx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
}

func TestWorkerRetriesPermanentFailurePanicAndLogRedaction(t *testing.T) {
	q := newTestQueue(t, testdb.SQLite(t), WithLeaseDuration(2*time.Second), WithBackoff(15*time.Millisecond, 50*time.Millisecond, 0))
	var logBuf syncBuffer
	w := newTestWorker(t, q, WithConcurrency(1), WithWorkerLogger(slog.New(slog.NewJSONHandler(&logBuf, nil))))
	var retryCount atomic.Int64
	if err := w.RegisterFunc("retry", func(ctx context.Context, exec *Execution) (json.RawMessage, error) {
		if retryCount.Add(1) == 1 {
			return nil, errors.New("temporary error cnx_abcdefghijklmnopqrstuvwxyz user@example.com")
		}
		return json.RawMessage(`{"ok":true}`), nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := w.RegisterFunc("permanent", func(context.Context, *Execution) (json.RawMessage, error) {
		return nil, Permanent(errors.New("bad request password=hunter2"))
	}); err != nil {
		t.Fatal(err)
	}
	var panicCount atomic.Int64
	if err := w.RegisterFunc("panic", func(context.Context, *Execution) (json.RawMessage, error) {
		panicCount.Add(1)
		panic("secret panic cnx_abcdefghijklmnopqrstuvwxyz")
	}); err != nil {
		t.Fatal(err)
	}
	var okRan atomic.Bool
	if err := w.RegisterFunc("ok", func(context.Context, *Execution) (json.RawMessage, error) {
		okRan.Store(true)
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := w.Start(ctx); err != nil {
		t.Fatal(err)
	}
	retryTask, _ := q.Enqueue(ctx, EnqueueInput{TaskType: "retry", MaxAttempts: 3})
	permTask, _ := q.Enqueue(ctx, EnqueueInput{TaskType: "permanent"})
	panicTask, _ := q.Enqueue(ctx, EnqueueInput{TaskType: "panic", MaxAttempts: 2})
	waitFor(t, 4*time.Second, func() bool {
		r, _ := q.Get(ctx, retryTask.ID)
		p, _ := q.Get(ctx, permTask.ID)
		pa, _ := q.Get(ctx, panicTask.ID)
		return r.State == TaskSucceeded && p.State == TaskFailed && pa.State == TaskFailed
	})
	okTask, _ := q.Enqueue(ctx, EnqueueInput{TaskType: "ok"})
	waitFor(t, 2*time.Second, func() bool {
		o, _ := q.Get(ctx, okTask.ID)
		return o.State == TaskSucceeded && okRan.Load()
	})
	r, _ := q.Get(ctx, retryTask.ID)
	if r.Attempts != 2 || retryCount.Load() != 2 || r.LastError != nil {
		t.Fatalf("retry task=%+v count=%d", r, retryCount.Load())
	}
	p, _ := q.Get(ctx, permTask.ID)
	if p.Attempts != 1 || p.LastError == nil || strings.Contains(*p.LastError, "hunter2") || !strings.Contains(*p.LastError, "[REDACTED]") {
		t.Fatalf("permanent task=%+v", p)
	}
	pa, _ := q.Get(ctx, panicTask.ID)
	if pa.Attempts != 2 || panicCount.Load() != 2 || pa.LastError == nil || *pa.LastError != "worker_panic" {
		t.Fatalf("panic task=%+v count=%d", pa, panicCount.Load())
	}
	logs := logBuf.String()
	for _, forbidden := range []string{"cnx_abcdefghijklmnopqrstuvwxyz", "user@example.com", "hunter2", "secret panic"} {
		if strings.Contains(logs, forbidden) {
			t.Fatalf("logs leaked %q: %s", forbidden, logs)
		}
	}
	if !strings.Contains(logs, `"event":"worker.task_panic"`) {
		t.Fatalf("missing panic log: %s", logs)
	}
	stopCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := w.Shutdown(stopCtx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestWorkerCancelRunningAndLeaseLossFence(t *testing.T) {
	testdb.EachDialect(t, func(t *testing.T, db *testdb.DB) {
		t.Run("cancel running", func(t *testing.T) {
			q := newTestQueue(t, db, WithLeaseDuration(2*time.Second))
			w := newTestWorker(t, q, WithConcurrency(1))
			started := make(chan struct{})
			ctxDone := make(chan struct{})
			if err := w.RegisterFunc("wait", func(ctx context.Context, exec *Execution) (json.RawMessage, error) {
				close(started)
				<-ctx.Done()
				close(ctxDone)
				return nil, ctx.Err()
			}); err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			if err := w.Start(ctx); err != nil {
				t.Fatal(err)
			}
			task, _ := q.Enqueue(ctx, EnqueueInput{TaskType: "wait"})
			select {
			case <-started:
			case <-time.After(2 * time.Second):
				t.Fatal("handler not started")
			}
			if _, err := q.Cancel(ctx, task.ID, "user requested"); err != nil {
				t.Fatalf("Cancel: %v", err)
			}
			select {
			case <-ctxDone:
			case <-time.After(2 * time.Second):
				t.Fatal("handler context not canceled after cancel request")
			}
			waitFor(t, 3*time.Second, func() bool {
				got, err := q.Get(ctx, task.ID)
				return err == nil && got.State == TaskCanceled
			})
			got, _ := q.Get(ctx, task.ID)
			if got.CancelReason == nil || *got.CancelReason != "user requested" || got.Result != nil || got.LeaseOwner != nil || got.FinishedAt.IsZero() {
				t.Fatalf("canceled task=%+v", got)
			}
			stopCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			if err := w.Shutdown(stopCtx); err != nil {
				t.Fatal(err)
			}
		})

		t.Run("lease lost self-fence", func(t *testing.T) {
			q := newTestQueue(t, db, WithLeaseDuration(5*time.Second))
			w := newTestWorker(t, q, WithConcurrency(1))
			started := make(chan struct{})
			handlerDone := make(chan struct{})
			if err := w.RegisterFunc("wait", func(ctx context.Context, exec *Execution) (json.RawMessage, error) {
				close(started)
				<-ctx.Done()
				close(handlerDone)
				return json.RawMessage(`{"should":"not-write"}`), nil
			}); err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			if err := w.Start(ctx); err != nil {
				t.Fatal(err)
			}
			task, _ := q.Enqueue(ctx, EnqueueInput{TaskType: "wait"})
			select {
			case <-started:
			case <-time.After(2 * time.Second):
				t.Fatal("handler not started")
			}
			// 模拟租约被他人接管/围栏变化：下一次心跳 RenewLease 影响 0 行并取消任务 ctx。
			if _, err := q.DB().Exec(ctx, `UPDATE tasks SET lease_id = ? WHERE id = ?`, "stolen-lease", task.ID); err != nil {
				t.Fatal(err)
			}
			select {
			case <-handlerDone:
			case <-time.After(2 * time.Second):
				t.Fatal("handler ctx not canceled on lease loss")
			}
			time.Sleep(50 * time.Millisecond)
			got, err := q.Get(ctx, task.ID)
			if err != nil {
				t.Fatal(err)
			}
			if got.State != TaskRunning || got.Result != nil || got.LeaseID == nil || *got.LeaseID != "stolen-lease" {
				t.Fatalf("old worker wrote state after lease loss: %+v", got)
			}
			stopCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			if err := w.Shutdown(stopCtx); err != nil {
				t.Fatal(err)
			}
		})
	})
}

type flakyExecDB struct {
	store.DB
	mu        sync.Mutex
	remaining int
	match     func(string) bool
	failures  int
}

func (d *flakyExecDB) Exec(ctx context.Context, query string, args ...any) (store.Result, error) {
	if d.match != nil && d.match(query) {
		d.mu.Lock()
		if d.remaining > 0 {
			d.remaining--
			d.failures++
			d.mu.Unlock()
			return nil, errors.New("connection reset by peer")
		}
		d.mu.Unlock()
	}
	return d.DB.Exec(ctx, query, args...)
}

func (d *flakyExecDB) failureCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.failures
}

func TestWorkerTransientResultSaveErrorDoesNotPermanentlyFail(t *testing.T) {
	matchSucceed := func(query string) bool {
		return strings.Contains(query, "last_error = NULL") && strings.Contains(query, "result = ?")
	}
	t.Run("single transient error retried to success", func(t *testing.T) {
		st := testdb.SQLite(t).Open(t)
		flaky := &flakyExecDB{DB: st, remaining: 1, match: matchSucceed}
		q, err := NewQueue(flaky, WithLeaseDuration(2*time.Second), WithQueueLogger(discardLogger()))
		if err != nil {
			t.Fatal(err)
		}
		w := newTestWorker(t, q, WithConcurrency(1))
		var runs atomic.Int64
		if err := w.RegisterFunc("ok", func(ctx context.Context, exec *Execution) (json.RawMessage, error) {
			runs.Add(1)
			return json.RawMessage(`{"ok":true}`), nil
		}); err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		if err := w.Start(ctx); err != nil {
			t.Fatal(err)
		}
		task, err := q.Enqueue(ctx, EnqueueInput{TaskType: "ok"})
		if err != nil {
			t.Fatal(err)
		}
		waitFor(t, 3*time.Second, func() bool {
			got, err := q.Get(ctx, task.ID)
			return err == nil && got.State == TaskSucceeded
		})
		got, _ := q.Get(ctx, task.ID)
		if got.Attempts != 1 || runs.Load() != 1 || strings.Contains(string(got.Result), "ok") == false || flaky.failureCount() != 1 {
			t.Fatalf("task=%+v runs=%d failures=%d", got, runs.Load(), flaky.failureCount())
		}
		stopCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		if err := w.Shutdown(stopCtx); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("exhausted retries requeue instead of permanent invalid_result", func(t *testing.T) {
		st := testdb.SQLite(t).Open(t)
		flaky := &flakyExecDB{DB: st, remaining: 3, match: matchSucceed}
		q, err := NewQueue(flaky, WithLeaseDuration(2*time.Second),
			WithBackoff(10*time.Millisecond, 50*time.Millisecond, 0), WithQueueLogger(discardLogger()))
		if err != nil {
			t.Fatal(err)
		}
		w := newTestWorker(t, q, WithConcurrency(1))
		var runs atomic.Int64
		if err := w.RegisterFunc("ok", func(ctx context.Context, exec *Execution) (json.RawMessage, error) {
			runs.Add(1)
			return json.RawMessage(`{"ok":true}`), nil
		}); err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		if err := w.Start(ctx); err != nil {
			t.Fatal(err)
		}
		task, err := q.Enqueue(ctx, EnqueueInput{TaskType: "ok"})
		if err != nil {
			t.Fatal(err)
		}
		waitFor(t, 4*time.Second, func() bool {
			got, err := q.Get(ctx, task.ID)
			return err == nil && got.State == TaskSucceeded
		})
		got, _ := q.Get(ctx, task.ID)
		if got.Attempts != 2 || runs.Load() != 2 || flaky.failureCount() != 3 || got.Result == nil {
			t.Fatalf("task=%+v runs=%d failures=%d", got, runs.Load(), flaky.failureCount())
		}
		stopCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		if err := w.Shutdown(stopCtx); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("invalid result payload remains permanent invalid_result", func(t *testing.T) {
		q := newTestQueue(t, testdb.SQLite(t), WithLeaseDuration(2*time.Second))
		w := newTestWorker(t, q, WithConcurrency(1))
		if err := w.RegisterFunc("badresult", func(ctx context.Context, exec *Execution) (json.RawMessage, error) {
			return json.RawMessage(`{not-json`), nil
		}); err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		if err := w.Start(ctx); err != nil {
			t.Fatal(err)
		}
		task, _ := q.Enqueue(ctx, EnqueueInput{TaskType: "badresult"})
		waitFor(t, 3*time.Second, func() bool {
			got, err := q.Get(ctx, task.ID)
			return err == nil && got.State == TaskFailed
		})
		got, _ := q.Get(ctx, task.ID)
		if got.Attempts != 1 || got.LastError == nil || *got.LastError != "invalid_result" {
			t.Fatalf("bad result task=%+v", got)
		}
		stopCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		if err := w.Shutdown(stopCtx); err != nil {
			t.Fatal(err)
		}
	})
}

func TestWorkerStartContextCancellationPropagates(t *testing.T) {
	q := newTestQueue(t, testdb.SQLite(t), WithLeaseDuration(2*time.Second))
	w := newTestWorker(t, q, WithConcurrency(1))
	started := make(chan struct{})
	canceled := make(chan struct{})
	if err := w.RegisterFunc("wait", func(ctx context.Context, exec *Execution) (json.RawMessage, error) {
		close(started)
		<-ctx.Done()
		close(canceled)
		return nil, ctx.Err()
	}); err != nil {
		t.Fatal(err)
	}
	runCtx, cancelRun := context.WithCancel(context.Background())
	if err := w.Start(runCtx); err != nil {
		t.Fatal(err)
	}
	task, err := q.Enqueue(context.Background(), EnqueueInput{TaskType: "wait"})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("handler not started")
	}
	cancelRun()
	select {
	case <-canceled:
	case <-time.After(2 * time.Second):
		t.Fatal("handler context not canceled when Start ctx canceled")
	}
	waitFor(t, 3*time.Second, func() bool {
		got, err := q.Get(context.Background(), task.ID)
		return err == nil && got.State == TaskQueued && got.LastError != nil && *got.LastError == "worker_shutdown"
	})
	stopCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := w.Shutdown(stopCtx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
}

func TestWorkerGracefulAndForcedShutdown(t *testing.T) {
	t.Run("graceful drain waits and stops claiming", func(t *testing.T) {
		q := newTestQueue(t, testdb.SQLite(t), WithLeaseDuration(2*time.Second))
		w := newTestWorker(t, q, WithConcurrency(1))
		started := make(chan struct{})
		release := make(chan struct{})
		if err := w.RegisterFunc("slow", func(ctx context.Context, exec *Execution) (json.RawMessage, error) {
			close(started)
			<-release
			return json.RawMessage(`{"done":true}`), nil
		}); err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		if err := w.Start(ctx); err != nil {
			t.Fatal(err)
		}
		first, _ := q.Enqueue(ctx, EnqueueInput{TaskType: "slow"})
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("handler not started")
		}
		drainCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		shutdownCh := make(chan error, 1)
		go func() { shutdownCh <- w.Shutdown(drainCtx) }()
		select {
		case err := <-shutdownCh:
			t.Fatalf("shutdown returned before handler finished: %v", err)
		case <-time.After(50 * time.Millisecond):
		}
		second, _ := q.Enqueue(ctx, EnqueueInput{TaskType: "slow"})
		close(release)
		if err := <-shutdownCh; err != nil {
			t.Fatalf("Shutdown: %v", err)
		}
		gotFirst, _ := q.Get(ctx, first.ID)
		if gotFirst.State != TaskSucceeded {
			t.Fatalf("first task after graceful shutdown=%+v", gotFirst)
		}
		gotSecond, _ := q.Get(ctx, second.ID)
		if gotSecond.State != TaskQueued || gotSecond.Attempts != 0 {
			t.Fatalf("second task should remain queued after drain: %+v", gotSecond)
		}
	})

	t.Run("forced shutdown requeues", func(t *testing.T) {
		q := newTestQueue(t, testdb.SQLite(t), WithLeaseDuration(5*time.Second))
		w := newTestWorker(t, q, WithConcurrency(1))
		started := make(chan struct{}, 2)
		if err := w.RegisterFunc("block", func(ctx context.Context, exec *Execution) (json.RawMessage, error) {
			started <- struct{}{}
			<-ctx.Done()
			return nil, ctx.Err()
		}); err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		if err := w.Start(ctx); err != nil {
			t.Fatal(err)
		}
		requeueTask, _ := q.Enqueue(ctx, EnqueueInput{TaskType: "block", MaxAttempts: 3})
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("handler not started")
		}
		forceCtx, cancel := context.WithTimeout(ctx, 30*time.Millisecond)
		defer cancel()
		if err := w.Shutdown(forceCtx); err != nil {
			t.Fatalf("forced Shutdown: %v", err)
		}
		got, _ := q.Get(ctx, requeueTask.ID)
		if got.State != TaskQueued || got.Attempts != 1 || got.LastError == nil || *got.LastError != "worker_shutdown" ||
			got.LeaseOwner != nil || int64(got.AvailableAt) > time.Now().UnixMilli()+1000 {
			t.Fatalf("requeued task=%+v", got)
		}
	})

	t.Run("forced shutdown at max attempts fails", func(t *testing.T) {
		q := newTestQueue(t, testdb.SQLite(t), WithLeaseDuration(5*time.Second))
		w := newTestWorker(t, q, WithConcurrency(1))
		started := make(chan struct{}, 1)
		if err := w.RegisterFunc("block", func(ctx context.Context, exec *Execution) (json.RawMessage, error) {
			started <- struct{}{}
			<-ctx.Done()
			return nil, ctx.Err()
		}); err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		if err := w.Start(ctx); err != nil {
			t.Fatal(err)
		}
		task, _ := q.Enqueue(ctx, EnqueueInput{TaskType: "block", MaxAttempts: 1})
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("handler not started")
		}
		forceCtx, cancel := context.WithTimeout(ctx, 30*time.Millisecond)
		defer cancel()
		if err := w.Shutdown(forceCtx); err != nil {
			t.Fatalf("forced Shutdown: %v", err)
		}
		got, _ := q.Get(ctx, task.ID)
		if got.State != TaskFailed || got.LastError == nil || *got.LastError != "worker_shutdown" ||
			got.LeaseOwner != nil || got.FinishedAt.IsZero() {
			t.Fatalf("failed shutdown task=%+v", got)
		}
	})
}

func TestWorkerForcedShutdownParallelWithinBudget(t *testing.T) {
	q := newTestQueue(t, testdb.SQLite(t), WithLeaseDuration(30*time.Second))
	w := newTestWorker(t, q, WithConcurrency(3))
	// 强制清理阶段需并行回队 3 条任务；显式给出宽裕的清理预算并缩短协作等待，
	// 通过“带期限且预先取消”的 Shutdown ctx 确定性进入强制路径，不依赖宽限期计时。
	const cleanupBudget = 5 * time.Second
	const coopWait = 20 * time.Millisecond
	w.shutdownCleanupCap = cleanupBudget
	w.shutdownCoopWait = coopWait
	started := make(chan struct{}, 3)
	release := make(chan struct{})
	handlerDone := make(chan struct{}, 3)
	if err := w.RegisterFunc("block", func(ctx context.Context, exec *Execution) (json.RawMessage, error) {
		started <- struct{}{}
		<-release // 忽略 ctx 取消，验证强制清理预算与并行回队
		handlerDone <- struct{}{}
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := w.Start(ctx); err != nil {
		t.Fatal(err)
	}
	var tasks []Task
	for i := 0; i < 3; i++ {
		task, err := q.Enqueue(ctx, EnqueueInput{TaskType: "block", MaxAttempts: 3})
		if err != nil {
			t.Fatal(err)
		}
		tasks = append(tasks, task)
	}
	for i := 0; i < 3; i++ {
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("handler not started")
		}
	}
	shutdownCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	cancel() // 保留期限用于预算预留，立即取消以确定性触发强制关停
	start := time.Now()
	if err := w.Shutdown(shutdownCtx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if elapsed := time.Since(start); elapsed > cleanupBudget {
		t.Fatalf("forced shutdown took %s; exceeded explicit cleanup budget %s", elapsed, cleanupBudget)
	}
	for _, original := range tasks {
		got, err := q.Get(ctx, original.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.State != TaskQueued || got.Attempts != 1 || got.LastError == nil || *got.LastError != "worker_shutdown" ||
			got.LeaseOwner != nil || got.LeaseID != nil || got.LeaseExpiresAt != 0 {
			t.Fatalf("task after parallel forced cleanup=%+v", got)
		}
	}
	close(release)
	for i := 0; i < 3; i++ {
		select {
		case <-handlerDone:
		case <-time.After(time.Second):
			t.Fatal("stuck handlers did not exit after release")
		}
	}
	waitFor(t, time.Second, func() bool {
		w.inflightMu.Lock()
		defer w.inflightMu.Unlock()
		return len(w.inflight) == 0
	})
}

func TestWorkerSQLiteStartupRecovery(t *testing.T) {
	q := newTestQueue(t, testdb.SQLite(t), WithLeaseDuration(5*time.Second))
	st := q.DB()
	ctx := context.Background()
	recoverable, err := q.Enqueue(ctx, EnqueueInput{TaskType: "work"})
	if err != nil {
		t.Fatal(err)
	}
	maxOne, err := q.Enqueue(ctx, EnqueueInput{TaskType: "work", MaxAttempts: 1})
	if err != nil {
		t.Fatal(err)
	}
	// 模拟上一实例崩溃遗留 running 行。
	if _, err := q.Claim(ctx, "old-instance", "work"); err != nil {
		t.Fatal(err)
	}
	if _, err := q.Claim(ctx, "old-instance", "work"); err != nil {
		t.Fatal(err)
	}
	w := newTestWorker(t, q, WithConcurrency(1))
	var ran atomic.Int64
	if err := w.RegisterFunc("work", func(ctx context.Context, exec *Execution) (json.RawMessage, error) {
		ran.Add(1)
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := w.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	waitFor(t, 3*time.Second, func() bool {
		r, err1 := q.Get(ctx, recoverable.ID)
		m, err2 := q.Get(ctx, maxOne.ID)
		return err1 == nil && err2 == nil && r.State == TaskSucceeded && m.State == TaskFailed
	})
	gotR, _ := q.Get(ctx, recoverable.ID)
	if gotR.Attempts != 2 || ran.Load() != 1 {
		t.Fatalf("startup recovered task=%+v ran=%d", gotR, ran.Load())
	}
	gotM, _ := q.Get(ctx, maxOne.ID)
	if gotM.LastError == nil || *gotM.LastError != "worker_crash" || gotM.Attempts != 1 {
		t.Fatalf("startup maxAttempts task=%+v", gotM)
	}
	_ = st
	stopCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := w.Shutdown(stopCtx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
}

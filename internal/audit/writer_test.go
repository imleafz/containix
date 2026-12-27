package audit

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/crypto"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/metrics"
	"github.com/imleafz/containix/internal/store"
	"github.com/imleafz/containix/internal/testutil/testdb"
)

func newTestWriter(t *testing.T, st store.DB) (*Writer, *metrics.Baseline) {
	t.Helper()
	base := metrics.NewBaseline("test", "all", "1.27.5")
	w, err := NewWriter(st, WriterOptions{
		ReplicaID: "replica-test-1",
		Metrics:   base,
		Now:       func() core.Millis { return core.Millis(1766000000000) },
	})
	if err != nil {
		t.Fatal(err)
	}
	return w, base
}

func ptr(s string) *string { return &s }

func TestWriterAppendTxAndChainDualDialect(t *testing.T) {
	testdb.EachDialect(t, func(t *testing.T, d *testdb.DB) {
		ctx := context.Background()
		st := d.Open(t)
		w, base := newTestWriter(t, st)

		// 事务内写入，回滚后审计行与链序号同步回滚（fail-closed 原子性）。
		tx, err := st.Begin(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		rolledID, err := w.AppendTx(ctx, tx, Entry{
			Action:    string(ActionAPIKeyCreated),
			ActorType: ActorUser, ActorID: ptr("019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a12"),
			ResourceType: string(ResourceAPIKey), ResourceID: "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a13",
			Details:   map[string]any{"scope": "personal", "token": "cnx_" + strings.Repeat("C", 43)},
			RequestID: "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a14",
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		var count int
		if err := st.QueryRow(ctx, `SELECT COUNT(*) FROM audit_logs`).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 0 {
			t.Fatalf("rolled-back transaction leaked %d audit rows", count)
		}
		if base.AuditWrites.Value("success") != 0 {
			t.Fatalf("rolled-back AppendTx counted success: %v", base.AuditWrites.Value("success"))
		}
		if rolledID == "" {
			t.Fatal("missing appended id")
		}

		// 提交 3 条记录并验证哈希链、无 NULL 目标资源与脱敏。
		entries := []Entry{
			{
				Action: string(ActionAPIKeyFailed), ActorType: ActorAnonymous,
				Details: map[string]any{"reason": "invalid_api_key", "token_prefix": "cnx_12345678"},
			},
			{
				Action:    string(ActionSettingsUpdated),
				ActorType: ActorUser, ActorID: ptr("019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a12"),
				ResourceType: string(ResourceSettings), ResourceID: "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a15",
				TeamID:  ptr("019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a16"),
				Details: map[string]any{"password": "do-not-leak"},
			},
			{
				Action: string(ActionObjectDenied), ActorType: ActorAPIKey,
				ActorID: ptr("019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a17"),
				Details: map[string]any{"reason": "object_denied"},
			},
		}
		ids := make([]string, 0, len(entries))
		for _, entry := range entries {
			id, err := w.Record(ctx, entry)
			if err != nil {
				t.Fatal(err)
			}
			ids = append(ids, id)
		}
		svc := &Service{DB: st, CursorSigner: mustSigner(t, nil)}
		prevHash := GenesisPrevHash
		for i, id := range ids {
			row, appErr := svc.Get(ctx, id)
			if appErr != nil {
				t.Fatal(appErr)
			}
			if row.ChainID != w.ChainID() || row.ChainSeq != int64(i+1) {
				t.Fatalf("row %d chain = %s/%d", i, row.ChainID, row.ChainSeq)
			}
			if row.PrevHash != prevHash {
				t.Fatalf("row %d prev_hash = %s, want %s", i, row.PrevHash, prevHash)
			}
			if len(row.RowHash) != 64 || row.RowHash == prevHash || !VerifyRowHash(row) {
				t.Fatalf("row %d invalid row_hash %q", i, row.RowHash)
			}
			// id 篡改必须破坏行哈希（ADR 0013 规范串覆盖 id）。
			tampered := row
			tampered.ID = "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a99"
			if VerifyRowHash(tampered) {
				t.Fatalf("row %d row_hash does not cover id", i)
			}
			if row.ResourceType == "" && row.ResourceID != "" {
				t.Fatalf("row %d has resource_id without type", i)
			}
			prevHash = row.RowHash
		}
		if base.AuditWrites.Value("success") != 3 {
			t.Fatalf("3 Record calls must count success=3, got %v", base.AuditWrites.Value("success"))
		}
		// 校验无目标资源时持久化为空字符串而非 NULL。
		var rt, rid string
		var actorID any
		if err := st.QueryRow(ctx, `SELECT resource_type, resource_id, actor_id FROM audit_logs WHERE id = ?`, ids[0]).Scan(&rt, &rid, &actorID); err != nil {
			t.Fatal(err)
		}
		if rt != "" || rid != "" || actorID != nil {
			t.Fatalf("anonymous failed api key row = type:%q id:%q actor:%v", rt, rid, actorID)
		}
		// details 脱敏。
		row2, appErr := svc.Get(ctx, ids[1])
		if appErr != nil {
			t.Fatal(appErr)
		}
		if strings.Contains(fmtDetails(row2.Details), "do-not-leak") {
			t.Fatal("details leaked password")
		}
		if base.AuditWrites.Value("success") < 3 {
			t.Fatalf("success metric = %v", base.AuditWrites.Value("success"))
		}
	})
}

func fmtDetails(d map[string]any) string {
	b, _ := json.Marshal(d)
	return string(b)
}

func mustSigner(t *testing.T, suite crypto.CryptoSuite) *CursorSigner {
	t.Helper()
	s, err := NewCursorSigner(suite)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestWriterInvalidEntryAndSinkFailClosed(t *testing.T) {
	testdb.EachDialect(t, func(t *testing.T, d *testdb.DB) {
		ctx := context.Background()
		st := d.Open(t)
		w, base := newTestWriter(t, st)
		invalid := []Entry{
			{Action: "made.up.event"},
			{Action: string(ActionLoginFailed), Severity: "trace"},
			{Action: string(ActionLoginFailed), Outcome: "maybe"},
			{Action: string(ActionLoginFailed), ActorType: "robot"},
			{Action: string(ActionLoginFailed), ResourceType: "not_a_type"},
			{Action: string(ActionLoginFailed), ResourceType: "", ResourceID: "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a12"},
		}
		for _, e := range invalid {
			if _, err := w.Record(ctx, e); !errors.Is(err, ErrInvalidEntry) {
				t.Fatalf("expected ErrInvalidEntry for %+v, got %v", e, err)
			}
		}
		if base.AuditDropped.Value("invalid_entry") != float64(len(invalid)) {
			t.Fatalf("invalid_entry drops = %v", base.AuditDropped.Value("invalid_entry"))
		}

		// 网关 Sink 对数据库故障 fail-closed，不静默成功。
		closedStore := &failingDB{}
		failingWriter, _ := NewWriter(closedStore, WriterOptions{ReplicaID: "r2", Metrics: base})
		sink := &Sink{Writer: failingWriter}
		err := sink.RecordWithError(ctx, httpx.AuditEvent{
			Outcome: "auth_failed", Reason: "invalid_api_key",
			ClientIP: "192.0.2.20", RouteID: "api.version.get",
		})
		if err == nil {
			t.Fatal("sink must fail closed on storage error")
		}
		if base.AuditWrites.Value("failure") < 1 {
			t.Fatalf("failure metric = %v", base.AuditWrites.Value("failure"))
		}
		nilSink := &Sink{Metrics: base}
		if nilSink.RecordWithError(ctx, httpx.AuditEvent{}) != ErrSinkUnavailable ||
			base.AuditDropped.Value("sink_unavailable") != 1 {
			t.Fatal("nil writer must return ErrSinkUnavailable and increment sink_unavailable")
		}
	})
}

func TestSinkMappingAndBoundedDropPolicy(t *testing.T) {
	testdb.EachDialect(t, func(t *testing.T, d *testdb.DB) {
		ctx := context.Background()
		st := d.Open(t)
		w, base := newTestWriter(t, st)
		w.denialRate = 2
		w.denialBurst = 2
		w.denialTokens = 2
		sink := &Sink{Writer: w}

		// API Key 失败认证逐次写审计（不限流/不丢弃）。
		for i := 0; i < 4; i++ {
			if err := sink.RecordWithError(ctx, httpx.AuditEvent{
				Outcome: "auth_failed", Reason: "invalid_api_key",
				RequestID: "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a11",
				RouteID:   "api.version.get", OperationID: "getVersion",
				ClientIP: "203.0.113.7",
			}); err != nil {
				t.Fatal(err)
			}
		}
		// 对象层 404 审计按有界速率丢弃并计入 dropped 指标。
		for i := 0; i < 6; i++ {
			if err := sink.RecordWithError(ctx, httpx.AuditEvent{
				Outcome: "denied", Reason: "object_denied",
				Principal: httpx.Principal{Method: httpx.AuthMethodAPIKey, ActorType: "api_key", ActorID: "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a12"},
			}); err != nil {
				t.Fatal(err)
			}
		}
		if base.AuditDropped.Value("object_denial_flood") != 4 {
			t.Fatalf("object_denial_flood drops = %v, want 4", base.AuditDropped.Value("object_denial_flood"))
		}
		var total int
		if err := st.QueryRow(ctx, `SELECT COUNT(*) FROM audit_logs`).Scan(&total); err != nil {
			t.Fatal(err)
		}
		if total != 6 {
			t.Fatalf("rows = %d, want 6 (4 auth failures + 2 object denials)", total)
		}
	})
}

func TestWriterConcurrentAppendsDualDialect(t *testing.T) {
	testdb.EachDialect(t, func(t *testing.T, d *testdb.DB) {
		ctx := context.Background()
		st := d.Open(t)
		w, _ := newTestWriter(t, st)
		const workers = 16
		var wg sync.WaitGroup
		errs := make(chan error, workers)
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, err := w.Record(ctx, Entry{Action: string(ActionLoginFailed), Details: map[string]any{"reason": "bad_password"}})
				errs <- err
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatalf("concurrent append: %v", err)
			}
		}
		rows, err := st.Query(ctx, `SELECT chain_seq, prev_hash, row_hash FROM audit_logs WHERE chain_id = ? ORDER BY chain_seq`, w.ChainID())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rows.Close() }()
		prev := GenesisPrevHash
		seq := int64(0)
		for rows.Next() {
			var curSeq int64
			var curPrev, curHash string
			if err := rows.Scan(&curSeq, &curPrev, &curHash); err != nil {
				t.Fatal(err)
			}
			seq++
			if curSeq != seq || curPrev != prev || len(curHash) != 64 {
				t.Fatalf("chain broken at seq=%d prev=%s", curSeq, curPrev)
			}
			prev = curHash
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		if seq != workers {
			t.Fatalf("rows = %d, want %d", seq, workers)
		}
	})
}

func TestDefaultObjectDenialDropPolicyDualDialect(t *testing.T) {
	testdb.EachDialect(t, func(t *testing.T, d *testdb.DB) {
		ctx := context.Background()
		st := d.Open(t)
		base := metrics.NewBaseline("test", "all", "1.27.5")
		now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
		w, err := NewWriter(st, WriterOptions{
			ReplicaID:       "replica-drop-default",
			Metrics:         base,
			ObjectDenialNow: func() time.Time { return now },
		})
		if err != nil {
			t.Fatal(err)
		}
		if w.denialRate != DefaultObjectDenialMaxRate || w.denialBurst != DefaultObjectDenialBurst {
			t.Fatalf("default drop policy = %v/%v, want %d/%d", w.denialRate, w.denialBurst, DefaultObjectDenialMaxRate, DefaultObjectDenialBurst)
		}
		// 冻结时钟制造超突发：突发 100 条落库，其余 60 条在同一时间窗内必须丢弃。
		// 不再依赖 SQLite/PostgreSQL 写入耗时 <0.6s，慢 runner 上也不会因补充令牌漏丢。
		const burst = DefaultObjectDenialBurst
		const excess = 60
		persistedObjectDenied := 0
		for i := 0; i < burst+excess; i++ {
			id, err := w.Record(ctx, Entry{Action: string(ActionObjectDenied), Details: map[string]any{"reason": "object_denied"}})
			if err != nil {
				t.Fatalf("bounded drop must not fail-closed: %v", err)
			}
			if id != "" {
				persistedObjectDenied++
			}
		}
		if persistedObjectDenied != burst {
			t.Fatalf("persisted object_denied in frozen burst = %d, want %d", persistedObjectDenied, burst)
		}
		if got := base.AuditDropped.Value("object_denial_flood"); got != excess {
			t.Fatalf("object_denial_flood drops = %v, want %d", got, excess)
		}
		// 令牌耗尽时 auth.api_key.failed 不受对象层丢弃策略影响，逐条落库。
		for i := 0; i < 5; i++ {
			id, err := w.Record(ctx, Entry{
				Action:  string(ActionAPIKeyFailed),
				Details: map[string]any{"reason": "invalid_api_key", "token_prefix": "cnx_12345678"},
			})
			if err != nil {
				t.Fatalf("auth.api_key.failed must not fail: %v", err)
			}
			if id == "" {
				t.Fatal("auth.api_key.failed must not be dropped by object denial policy")
			}
		}
		if got := base.AuditDropped.Value("object_denial_flood"); got != excess {
			t.Fatalf("auth.api_key.failed changed object denial drop count: %v", got)
		}
		// 同一冻结时间窗内对象层 404 继续丢弃。
		if id, err := w.Record(ctx, Entry{Action: string(ActionObjectDenied)}); err != nil || id != "" {
			t.Fatalf("object_denied at exhausted burst = id:%q err:%v", id, err)
		}
		// 受控推进 10ms 按 100/s 恰好补充 1 个令牌：下一条落库，再下一条丢弃。
		now = now.Add(10 * time.Millisecond)
		if id, err := w.Record(ctx, Entry{Action: string(ActionObjectDenied)}); err != nil || id == "" {
			t.Fatalf("object_denied after 10ms refill must persist: id:%q err:%v", id, err)
		}
		if id, err := w.Record(ctx, Entry{Action: string(ActionObjectDenied)}); err != nil || id != "" {
			t.Fatalf("object_denied beyond refilled token must drop: id:%q err:%v", id, err)
		}
		if got := base.AuditDropped.Value("object_denial_flood"); got != excess+2 {
			t.Fatalf("object_denial_flood drops = %v, want %d", got, excess+2)
		}

		var objectRows, apiKeyRows int
		if err := st.QueryRow(ctx, `SELECT COUNT(*) FROM audit_logs WHERE action = ?`, string(ActionObjectDenied)).Scan(&objectRows); err != nil {
			t.Fatal(err)
		}
		if err := st.QueryRow(ctx, `SELECT COUNT(*) FROM audit_logs WHERE action = ?`, string(ActionAPIKeyFailed)).Scan(&apiKeyRows); err != nil {
			t.Fatal(err)
		}
		if objectRows != burst+1 {
			t.Fatalf("persisted object_denied = %d, want %d", objectRows, burst+1)
		}
		if apiKeyRows != 5 {
			t.Fatalf("persisted auth.api_key.failed = %d, want 5", apiKeyRows)
		}

		// 显式关闭开关时不丢弃：160 条对象层 404 全部落库。
		base2 := metrics.NewBaseline("test", "all", "1.27.5")
		w2, err := NewWriter(st, WriterOptions{ReplicaID: "replica-drop-off", Metrics: base2, DisableObjectDenialDrop: true})
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < burst+excess; i++ {
			id, err := w2.Record(ctx, Entry{Action: string(ActionObjectDenied), Details: map[string]any{"reason": "object_denied"}})
			if err != nil {
				t.Fatal(err)
			}
			if id == "" {
				t.Fatal("disabled drop policy dropped an event")
			}
		}
		if base2.AuditDropped.Value("object_denial_flood") != 0 {
			t.Fatal("disabled drop policy still dropped events")
		}
		var afterDisabled int
		if err := st.QueryRow(ctx, `SELECT COUNT(*) FROM audit_logs WHERE action = ?`, string(ActionObjectDenied)).Scan(&afterDisabled); err != nil {
			t.Fatal(err)
		}
		if afterDisabled != objectRows+burst+excess {
			t.Fatalf("object_denied after disabled policy = %d, want %d", afterDisabled, objectRows+burst+excess)
		}
	})
}

func TestObjectDenialTokenBucketControlledClock(t *testing.T) {
	base := metrics.NewBaseline("test", "all", "1.27.5")
	defaultWriter, err := NewWriter(&failingDB{}, WriterOptions{ReplicaID: "replica-default-clock"})
	if err != nil {
		t.Fatal(err)
	}
	if defaultWriter.denialRate != DefaultObjectDenialMaxRate || defaultWriter.denialBurst != DefaultObjectDenialBurst || defaultWriter.denialNow == nil {
		t.Fatalf("default writer policy/clock not initialized: rate=%v burst=%v clockNil=%v",
			defaultWriter.denialRate, defaultWriter.denialBurst, defaultWriter.denialNow == nil)
	}

	t0 := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	now := t0
	w, err := NewWriter(&failingDB{}, WriterOptions{
		ReplicaID:       "replica-bucket-clock",
		Metrics:         base,
		ObjectDenialNow: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	denied := Entry{Action: string(ActionObjectDenied)}
	for i := 0; i < DefaultObjectDenialBurst; i++ {
		if dropped, err := w.checkDrop(denied); err != nil || dropped {
			t.Fatalf("burst token %d: dropped=%v err=%v", i, dropped, err)
		}
	}
	if dropped, err := w.checkDrop(denied); err != nil || !dropped {
		t.Fatalf("exhausted burst: dropped=%v err=%v", dropped, err)
	}
	if dropped, err := w.checkDrop(Entry{Action: string(ActionAPIKeyFailed)}); err != nil || dropped {
		t.Fatalf("non-object-denied action: dropped=%v err=%v", dropped, err)
	}
	if got := base.AuditDropped.Value("object_denial_flood"); got != 1 {
		t.Fatalf("object_denial_flood drops = %v, want 1", got)
	}
	// 时钟倒退不补充令牌。
	now = t0.Add(-time.Second)
	if dropped, err := w.checkDrop(denied); err != nil || !dropped {
		t.Fatalf("clock rollback must not refill: dropped=%v err=%v", dropped, err)
	}
	// 100/s：10ms 仅补充 1 个令牌。
	now = t0.Add(10 * time.Millisecond)
	if dropped, err := w.checkDrop(denied); err != nil || dropped {
		t.Fatalf("10ms refill token: dropped=%v err=%v", dropped, err)
	}
	if dropped, err := w.checkDrop(denied); err != nil || !dropped {
		t.Fatalf("beyond 10ms refill token: dropped=%v err=%v", dropped, err)
	}
	// 长时间推进后令牌桶封顶突发 100，不会无限累积。
	now = t0.Add(2 * time.Second)
	for i := 0; i < DefaultObjectDenialBurst; i++ {
		if dropped, err := w.checkDrop(denied); err != nil || dropped {
			t.Fatalf("capped burst token %d: dropped=%v err=%v", i, dropped, err)
		}
	}
	if dropped, err := w.checkDrop(denied); err != nil || !dropped {
		t.Fatalf("beyond capped burst: dropped=%v err=%v", dropped, err)
	}
	if got := base.AuditDropped.Value("object_denial_flood"); got != 4 {
		t.Fatalf("object_denial_flood drops = %v, want 4", got)
	}
}

func TestWriterCommitMetricsAndRollbackDualDialect(t *testing.T) {
	testdb.EachDialect(t, func(t *testing.T, d *testdb.DB) {
		ctx := context.Background()
		st := d.Open(t)
		w, base := newTestWriter(t, st)

		tx, err := st.Begin(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.AppendTx(ctx, tx, Entry{Action: string(ActionLoginFailed)}); err != nil {
			t.Fatal(err)
		}
		if err := w.Commit(ctx, tx); err != nil {
			t.Fatal(err)
		}
		if base.AuditWrites.Value("success") != 1 {
			t.Fatalf("single committed AppendTx must count success=1, got %v", base.AuditWrites.Value("success"))
		}

		// 回滚不计 success。
		tx2, err := st.Begin(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.AppendTx(ctx, tx2, Entry{Action: string(ActionLoginFailed)}); err != nil {
			t.Fatal(err)
		}
		_ = tx2.Rollback(ctx)
		if base.AuditWrites.Value("success") != 1 {
			t.Fatalf("rolled-back AppendTx counted success: %v", base.AuditWrites.Value("success"))
		}

		// WithTx 回调错误时回滚不计 success。
		callErr := errors.New("business failure")
		if err := w.WithTx(ctx, func(appendFn func(Entry) (string, error)) error {
			if _, err := appendFn(Entry{Action: string(ActionLoginFailed)}); err != nil {
				return err
			}
			return callErr
		}); !errors.Is(err, callErr) {
			t.Fatalf("WithTx error = %v", err)
		}
		if base.AuditWrites.Value("success") != 1 {
			t.Fatalf("WithTx rollback counted success: %v", base.AuditWrites.Value("success"))
		}

		// 单次 Record 只计一次 success。
		if _, err := w.Record(ctx, Entry{Action: string(ActionLoginFailed)}); err != nil {
			t.Fatal(err)
		}
		if base.AuditWrites.Value("success") != 2 {
			t.Fatalf("Record must count success once: %v", base.AuditWrites.Value("success"))
		}

		// 提交失败只计 failure，不计 success。
		failingWriter, _ := NewWriter(failingDB{}, WriterOptions{ReplicaID: "r-fail", Metrics: base})
		badTx := &failingCommitTx{}
		if err := failingWriter.Commit(ctx, badTx); err == nil {
			t.Fatal("expected commit failure")
		}
		if base.AuditWrites.Value("success") != 2 || base.AuditWrites.Value("failure") < 1 {
			t.Fatalf("commit failure metrics success=%v failure=%v", base.AuditWrites.Value("success"), base.AuditWrites.Value("failure"))
		}
	})
}

func TestPostgresConcurrentAppendTxNoDeadlock(t *testing.T) {
	d := testdb.Postgres(t)
	ctx := context.Background()
	st := d.Open(t)
	base := metrics.NewBaseline("test", "all", "1.27.5")
	// 共享同一 chain_id，强制并发事务竞争同一 audit_chains 行锁；
	// 若进程内 mutex 与行锁顺序冲突会复现死锁超时。
	chainID := "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a90"
	w, err := NewWriter(st, WriterOptions{ChainID: chainID, ReplicaID: "replica-pg-concurrent", Metrics: base})
	if err != nil {
		t.Fatal(err)
	}
	const goroutines = 8
	const perTx = 3
	started := make(chan struct{}, goroutines)
	release := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, goroutines)
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tx, err := st.Begin(ctx, nil)
			if err != nil {
				errs <- err
				return
			}
			started <- struct{}{}
			<-release // 让多个事务同时持有/等待审计链行锁后再继续
			for i := 0; i < perTx; i++ {
				if _, err := w.AppendTx(ctx, tx, Entry{Action: string(ActionLoginFailed)}); err != nil {
					_ = tx.Rollback(ctx)
					errs <- err
					return
				}
			}
			if err := w.Commit(ctx, tx); err != nil {
				errs <- err
				return
			}
			errs <- nil
		}()
	}
	for i := 0; i < goroutines; i++ {
		<-started
	}
	close(release)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent AppendTx failed (possible deadlock): %v", err)
		}
	}
	rows, err := st.Query(ctx, `SELECT chain_seq, prev_hash, row_hash FROM audit_logs WHERE chain_id = ? ORDER BY chain_seq`, chainID)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	prev := GenesisPrevHash
	seq := int64(0)
	for rows.Next() {
		var curSeq int64
		var curPrev, curHash string
		if err := rows.Scan(&curSeq, &curPrev, &curHash); err != nil {
			t.Fatal(err)
		}
		seq++
		if curSeq != seq || curPrev != prev || len(curHash) != 64 {
			t.Fatalf("chain broken at seq=%d prev=%s", curSeq, curPrev)
		}
		prev = curHash
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if seq != goroutines*perTx {
		t.Fatalf("rows = %d, want %d", seq, goroutines*perTx)
	}
}

type failingCommitTx struct{}

func (failingCommitTx) Exec(context.Context, string, ...any) (store.Result, error) {
	return nil, errors.New("commit failed")
}
func (failingCommitTx) Query(context.Context, string, ...any) (store.Rows, error) {
	return nil, errors.New("commit failed")
}
func (failingCommitTx) QueryRow(context.Context, string, ...any) store.Row {
	return failingRow{}
}
func (failingCommitTx) Commit(context.Context) error   { return errors.New("commit failed") }
func (failingCommitTx) Rollback(context.Context) error { return nil }

type failingDB struct{}

func (failingDB) Dialect() store.Dialect { return store.DialectSQLite }
func (failingDB) Exec(context.Context, string, ...any) (store.Result, error) {
	return nil, errors.New("storage unavailable")
}
func (failingDB) Query(context.Context, string, ...any) (store.Rows, error) {
	return nil, errors.New("storage unavailable")
}
func (failingDB) QueryRow(context.Context, string, ...any) store.Row {
	return failingRow{}
}
func (failingDB) Begin(context.Context, *store.TxOptions) (store.Tx, error) {
	return nil, errors.New("storage unavailable")
}
func (failingDB) Ping(context.Context) error { return errors.New("storage unavailable") }
func (failingDB) Close() error               { return nil }

type failingRow struct{}

func (failingRow) Scan(...any) error { return sql.ErrNoRows }

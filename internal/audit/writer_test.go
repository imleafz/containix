package audit

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"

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
			if len(row.RowHash) != 64 || row.RowHash == prevHash {
				t.Fatalf("row %d invalid row_hash %q", i, row.RowHash)
			}
			if row.ResourceType == "" && row.ResourceID != "" {
				t.Fatalf("row %d has resource_id without type", i)
			}
			prevHash = row.RowHash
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

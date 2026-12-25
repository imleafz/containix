package events

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/store"
	"github.com/imleafz/containix/internal/testutil/testdb"
)

func fixedClock(t *time.Time) func() time.Time {
	return func() time.Time { return *t }
}

func TestEventSerializationSchemaVersion(t *testing.T) {
	id := core.MustUUIDv7().String()
	ev := Event{
		Version: EventSchemaVersion, Seq: 7, ID: id, Topic: "activity", EventType: "stack.deployed",
		Payload: json.RawMessage(`{"ok":true}`), CreatedAt: core.Millis(1000), ExpiresAt: core.Millis(2000),
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded["version"] != float64(1) || decoded["seq"] != float64(7) || decoded["topic"] != "activity" ||
		decoded["event_type"] != "stack.deployed" {
		t.Fatalf("unexpected event JSON: %s", raw)
	}
	if !strings.Contains(string(raw), `"payload":{"ok":true}`) {
		t.Fatalf("payload must be embedded JSON: %s", raw)
	}
	if decoded["created_at"] != "1970-01-01T00:00:01.000Z" {
		t.Fatalf("created_at format: %v", decoded["created_at"])
	}
}

func TestOutboxTransactionalWriteAndVisibility(t *testing.T) {
	testdb.EachDialect(t, func(t *testing.T, db *testdb.DB) {
		st := db.Open(t)
		now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
		ob, err := NewOutbox(st, WithClock(fixedClock(&now)), WithRetention(time.Hour))
		if err != nil {
			t.Fatalf("NewOutbox: %v", err)
		}
		ctx := context.Background()

		// 回滚不产生事件。
		tx, err := ob.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Insert(ctx, EventInput{
			Topic: "activity", EventType: "test.rolled_back",
			Payload: json.RawMessage(`{"secret_token":"cnx_abcdefghijklmnopqrstuvwxyz","action":"x"}`),
		}); err != nil {
			t.Fatalf("insert in tx: %v", err)
		}
		if st.Dialect() == store.DialectPostgres {
			// 未提交事件对池中其他连接不可见。
			events, err := ob.ReadAfter(ctx, 0, 10)
			if err != nil || len(events) != 0 {
				t.Fatalf("uncommitted events visible: %v, %v", events, err)
			}
		} else {
			var count int64
			if err := tx.QueryRow(ctx, "SELECT COUNT(*) FROM event_outbox").Scan(&count); err != nil || count != 1 {
				t.Fatalf("uncommitted row not visible inside tx: count=%d err=%v", count, err)
			}
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatalf("rollback: %v", err)
		}
		if events, err := ob.ReadAfter(ctx, 0, 10); err != nil || len(events) != 0 {
			t.Fatalf("after rollback: len=%d err=%v", len(events), err)
		}

		// 提交后可见并完成负载脱敏/上限/ID/时间。
		tx, err = ob.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		ev1, err := tx.Insert(ctx, EventInput{
			Topic: "activity", EventType: "image.pulled",
			Payload: json.RawMessage(`{"image":"nginx","password":"hunter2","note":"user@example.com"}`),
		})
		if err != nil {
			t.Fatalf("insert ev1: %v", err)
		}
		ev2, err := tx.Insert(ctx, EventInput{
			Topic: "system", EventType: "task.queued",
			Payload: json.RawMessage(`{"task_id":"t1"}`),
		})
		if err != nil {
			t.Fatalf("insert ev2: %v", err)
		}
		if ev1.Seq >= ev2.Seq || ev1.Seq <= 0 {
			t.Fatalf("seq not monotonic: %d %d", ev1.Seq, ev2.Seq)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatalf("commit: %v", err)
		}
		events, err := ob.ReadAfter(ctx, 0, 10)
		if err != nil || len(events) != 2 {
			t.Fatalf("ReadAfter after commit: len=%d err=%v", len(events), err)
		}
		if events[0].ID != ev1.ID || events[1].ID != ev2.ID {
			t.Fatalf("unexpected ids: %+v", events)
		}
		if !core.ValidateUUIDv7(ev1.ID) {
			t.Fatalf("id is not UUIDv7: %q", ev1.ID)
		}
		if events[0].Version != 1 {
			t.Fatalf("event version=%d, want 1", events[0].Version)
		}
		if !strings.Contains(string(events[0].Payload), `"password":"[REDACTED]"`) ||
			strings.Contains(string(events[0].Payload), "hunter2") ||
			strings.Contains(string(events[0].Payload), "user@example.com") {
			t.Fatalf("payload not sanitized: %s", events[0].Payload)
		}
		if int64(events[0].CreatedAt) != now.UnixMilli() ||
			int64(events[0].ExpiresAt) != now.Add(time.Hour).UnixMilli() {
			t.Fatalf("timestamps = %d/%d", events[0].CreatedAt, events[0].ExpiresAt)
		}

		// 游标增量读取与主题过滤。
		page, err := ob.ReadAfter(ctx, ev1.Seq, 10)
		if err != nil || len(page) != 1 || page[0].Seq != ev2.Seq {
			t.Fatalf("ReadAfter cursor: %+v, %v", page, err)
		}
		onlyActivity, err := ob.ReadAfter(ctx, 0, 10, "activity")
		if err != nil || len(onlyActivity) != 1 || onlyActivity[0].Topic != "activity" {
			t.Fatalf("topic filter: %+v, %v", onlyActivity, err)
		}
		latest, err := ob.LatestSeq(ctx)
		if err != nil || latest != ev2.Seq {
			t.Fatalf("LatestSeq=%d err=%v", latest, err)
		}

		// Append 便捷事务与校验失败（超限/非法 JSON/非法主题）不落行。
		ev3, err := ob.Append(ctx, EventInput{Topic: "activity", EventType: "task.done", Payload: json.RawMessage(`{"ok":true}`)})
		if err != nil || ev3.Seq <= ev2.Seq {
			t.Fatalf("Append ev3=%+v err=%v", ev3, err)
		}
		if _, err := ob.Append(ctx, EventInput{Topic: "activity", EventType: "bad.json", Payload: json.RawMessage(`{bad`)}); !errors.Is(err, ErrInvalidPayload) {
			t.Fatalf("invalid JSON error=%v, want ErrInvalidPayload", err)
		}
		if _, err := ob.Append(ctx, EventInput{Topic: "activity", EventType: "too.big", Payload: json.RawMessage(`{"x":"` + strings.Repeat("a", DefaultMaxPayloadBytes+10) + `"}`)}); !errors.Is(err, ErrPayloadTooLarge) {
			t.Fatalf("oversize error=%v, want ErrPayloadTooLarge", err)
		}
		if _, err := ob.Append(ctx, EventInput{Topic: "bad topic", EventType: "x", Payload: json.RawMessage(`{}`)}); !errors.Is(err, ErrInvalidEvent) {
			t.Fatalf("invalid topic error=%v, want ErrInvalidEvent", err)
		}
		if latest2, _ := ob.LatestSeq(ctx); latest2 != ev3.Seq {
			t.Fatalf("failed appends changed latest: %d vs %d", latest2, ev3.Seq)
		}
	})
}

func TestOutboxSubscriptionsMultiTopicCancelAndBackpressure(t *testing.T) {
	testdb.EachDialect(t, func(t *testing.T, db *testdb.DB) {
		st := db.Open(t)
		ob, err := NewOutbox(st, WithPollInterval(20*time.Millisecond), WithListenerEnabled(false))
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		if err := ob.Start(ctx); err != nil {
			t.Fatal(err)
		}
		defer func() { cancel(); ob.Stop() }()

		subAll, err := ob.Subscribe(ctx, SubscribeOptions{AfterSeq: 0, Buffer: 16})
		if err != nil {
			t.Fatal(err)
		}
		defer subAll.Close()
		subTopic, err := ob.Subscribe(ctx, SubscribeOptions{AfterSeq: 0, Buffer: 16, Topics: []string{"activity"}})
		if err != nil {
			t.Fatal(err)
		}
		// 先插入一条事件，再从头部订阅：StartAtHead 只接收之后的事件。
		first, err := ob.Append(ctx, EventInput{Topic: "system", EventType: "e1", Payload: json.RawMessage(`{"n":1}`)})
		if err != nil {
			t.Fatal(err)
		}
		subHead, err := ob.Subscribe(ctx, SubscribeOptions{StartAtHead: true, Buffer: 16})
		if err != nil {
			t.Fatal(err)
		}
		second, err := ob.Append(ctx, EventInput{Topic: "activity", EventType: "e2", Payload: json.RawMessage(`{"n":2}`)})
		if err != nil {
			t.Fatal(err)
		}

		all := collect(t, subAll.Events(), 2, 3*time.Second)
		if len(all) != 2 || all[0].ID != first.ID || all[1].ID != second.ID {
			t.Fatalf("subAll events=%+v", all)
		}
		topicEv := collect(t, subTopic.Events(), 1, 3*time.Second)
		if len(topicEv) != 1 || topicEv[0].ID != second.ID {
			t.Fatalf("topic sub events=%+v", topicEv)
		}
		headEv := collect(t, subHead.Events(), 1, 3*time.Second)
		if len(headEv) != 1 || headEv[0].ID != second.ID {
			t.Fatalf("head sub events=%+v", headEv)
		}

		// 取消订阅后不再收到新事件且通道关闭。
		subTopic.Close()
		select {
		case <-subTopic.Done():
		case <-time.After(time.Second):
			t.Fatal("subscription not closed")
		}
		if _, err := ob.Append(ctx, EventInput{Topic: "activity", EventType: "e3", Payload: json.RawMessage(`{"n":3}`)}); err != nil {
			t.Fatal(err)
		}
		ev := collect(t, subAll.Events(), 1, 3*time.Second)
		if len(ev) != 1 || ev[0].EventType != "e3" {
			t.Fatalf("subAll did not get e3: %+v", ev)
		}
		select {
		case _, ok := <-subTopic.Events():
			if ok {
				t.Fatal("closed subscription delivered event")
			}
		case <-time.After(time.Second):
			t.Fatal("closed subscription channel not closed")
		}

		// 背压：慢订阅者 buffer=2 收到 5 条事件时溢出，ErrBackpressure；快订阅者全部收到且有序。
		slow, err := ob.Subscribe(ctx, SubscribeOptions{AfterSeq: 0, Buffer: 2})
		if err != nil {
			t.Fatal(err)
		}
		fast, err := ob.Subscribe(ctx, SubscribeOptions{AfterSeq: 0, Buffer: 16})
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 5; i++ {
			if _, err := ob.Append(ctx, EventInput{Topic: "activity", EventType: "burst", Payload: json.RawMessage(`{"i":1}`)}); err != nil {
				t.Fatal(err)
			}
		}
		select {
		case err := <-slow.Err():
			if !errors.Is(err, ErrBackpressure) {
				t.Fatalf("slow error=%v, want ErrBackpressure", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("slow subscriber did not overflow")
		}
		select {
		case <-slow.Done():
		case <-time.After(time.Second):
			t.Fatal("slow subscriber not closed after overflow")
		}
		fastEv := collect(t, fast.Events(), 8, 3*time.Second) // 1 first + 1 second + 1 e3 + 5 burst
		if len(fastEv) != 8 {
			t.Fatalf("fast sub got %d events, want 8", len(fastEv))
		}
		for i := 1; i < len(fastEv); i++ {
			if fastEv[i].Seq <= fastEv[i-1].Seq {
				t.Fatalf("events out of order: %+v", fastEv)
			}
		}
		fast.Close()

		// 订阅 ctx 取消自动关闭。
		subCtx, subCancel := context.WithCancel(context.Background())
		autoSub, err := ob.Subscribe(subCtx, SubscribeOptions{StartAtHead: true, Buffer: 4})
		if err != nil {
			t.Fatal(err)
		}
		subCancel()
		select {
		case <-autoSub.Done():
		case <-time.After(time.Second):
			t.Fatal("context cancel did not close subscription")
		}
	})
}

func collect(t *testing.T, ch <-chan Event, n int, timeout time.Duration) []Event {
	t.Helper()
	out := make([]Event, 0, n)
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for len(out) < n {
		select {
		case ev, ok := <-ch:
			if !ok {
				return out
			}
			out = append(out, ev)
		case <-timer.C:
			t.Fatalf("timed out waiting for %d events (got %d)", n, len(out))
		}
	}
	return out
}

func TestOutboxPruneWatermarkAndConcurrentSafety(t *testing.T) {
	testdb.EachDialect(t, func(t *testing.T, db *testdb.DB) {
		st := db.Open(t)
		var clockMu sync.Mutex
		now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
		clock := func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return now
		}
		advance := func(d time.Duration) {
			clockMu.Lock()
			now = now.Add(d)
			clockMu.Unlock()
		}
		ob, err := NewOutbox(st, WithClock(clock), WithRetention(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()

		e1, err := ob.Append(ctx, EventInput{Topic: "activity", EventType: "e1", Payload: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		e2, err := ob.Append(ctx, EventInput{Topic: "activity", EventType: "e2", Payload: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		longExpiry := core.Millis(now.Add(3 * time.Hour).UnixMilli())
		e3, err := ob.Append(ctx, EventInput{Topic: "activity", EventType: "e3", Payload: json.RawMessage(`{}`), ExpiresAt: longExpiry})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ob.Append(ctx, EventInput{Topic: "activity", EventType: "e4", Payload: json.RawMessage(`{}`), ExpiresAt: core.Millis(now.Add(-time.Second).UnixMilli())}); !errors.Is(err, ErrInvalidEvent) {
			t.Fatalf("expired-at-insert error=%v, want ErrInvalidEvent", err)
		}

		advance(2 * time.Hour)
		res, err := ob.Prune(ctx)
		if err != nil {
			t.Fatalf("Prune: %v", err)
		}
		if res.Deleted != 2 || res.PrunedThroughSeq != e2.Seq {
			t.Fatalf("first prune=%+v, want deleted=2 watermark=%d", res, e2.Seq)
		}
		// 未过期事件不丢，水位不越过仍保留事件。
		if _, err := ob.Get(ctx, e3.Seq); err != nil {
			t.Fatalf("long-lived event lost: %v", err)
		}
		wm, err := ob.PrunedThroughSeq(ctx)
		if err != nil || wm != e2.Seq {
			t.Fatalf("watermark=%d err=%v", wm, err)
		}

		advance(2 * time.Hour)
		res, err = ob.Prune(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if res.Deleted != 1 || res.PrunedThroughSeq != e3.Seq {
			t.Fatalf("second prune=%+v, want deleted=1 watermark=%d", res, e3.Seq)
		}
		res, err = ob.Prune(ctx)
		if err != nil || res.Deleted != 0 || res.PrunedThroughSeq != e3.Seq {
			t.Fatalf("idempotent prune=%+v err=%v", res, err)
		}
		_ = e1

		// 并发清理：多次 Prune 并发仅删除一次，全部过期行被清理且水位单调推进。
		const total = 12
		var maxSeq int64
		for i := 0; i < total; i++ {
			ev, err := ob.Append(ctx, EventInput{Topic: "activity", EventType: "bulk", Payload: json.RawMessage(`{}`)})
			if err != nil {
				t.Fatal(err)
			}
			maxSeq = ev.Seq
		}
		advance(3 * time.Hour)
		var wg sync.WaitGroup
		var deleted atomic.Int64
		errCh := make(chan error, 4)
		for i := 0; i < 4; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				r, err := ob.Prune(ctx)
				if err != nil {
					errCh <- err
					return
				}
				deleted.Add(r.Deleted)
			}()
		}
		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatalf("concurrent prune: %v", err)
		}
		if deleted.Load() != total {
			t.Fatalf("concurrent prune deleted=%d, want %d", deleted.Load(), total)
		}
		wm, err = ob.PrunedThroughSeq(ctx)
		if err != nil || wm != maxSeq {
			t.Fatalf("final watermark=%d, want %d (err=%v)", wm, maxSeq, err)
		}
	})
}

func TestOutboxConcurrentPublishAndSubscribe(t *testing.T) {
	testdb.EachDialect(t, func(t *testing.T, db *testdb.DB) {
		st := db.Open(t)
		ob, err := NewOutbox(st, WithPollInterval(20*time.Millisecond), WithListenerEnabled(false), WithDefaultSubscriberBuffer(256))
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		if err := ob.Start(ctx); err != nil {
			t.Fatal(err)
		}
		defer func() { cancel(); ob.Stop() }()
		sub, err := ob.Subscribe(ctx, SubscribeOptions{AfterSeq: 0, Buffer: 256})
		if err != nil {
			t.Fatal(err)
		}
		defer sub.Close()

		const workers, perWorker = 6, 5
		var wg sync.WaitGroup
		errCh := make(chan error, workers)
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < perWorker; i++ {
					if _, err := ob.Append(ctx, EventInput{Topic: "activity", EventType: "concurrent", Payload: json.RawMessage(`{"ok":true}`)}); err != nil {
						errCh <- err
						return
					}
				}
			}()
		}
		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatalf("append: %v", err)
		}
		events := collect(t, sub.Events(), workers*perWorker, 5*time.Second)
		if len(events) != workers*perWorker {
			t.Fatalf("got %d events, want %d", len(events), workers*perWorker)
		}
		seen := make(map[int64]bool, len(events))
		for i, ev := range events {
			if seen[ev.Seq] {
				t.Fatalf("duplicate seq %d", ev.Seq)
			}
			seen[ev.Seq] = true
			if i > 0 && ev.Seq <= events[i-1].Seq {
				t.Fatalf("out-of-order seq: %d after %d", ev.Seq, events[i-1].Seq)
			}
		}
	})
}

type failingNotifier struct{ calls atomic.Int64 }

func (f *failingNotifier) NotifyPostgres(context.Context, string, string) error {
	f.calls.Add(1)
	return errors.New("notify unavailable")
}

type reconnectListener struct {
	mu        sync.Mutex
	calls     int
	failures  int
	listening chan struct{}
	once      sync.Once
}

func (l *reconnectListener) ListenPostgres(ctx context.Context, _ string, ready func(), _ func(string)) error {
	l.mu.Lock()
	l.calls++
	call := l.calls
	l.mu.Unlock()
	if call <= l.failures {
		return errors.New("boom")
	}
	ready()
	l.once.Do(func() { close(l.listening) })
	<-ctx.Done()
	return nil
}

func (l *reconnectListener) Calls() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.calls
}

func TestOutboxRejectsEmptyTopicFilterAndExpiredTimestamp(t *testing.T) {
	testdb.EachDialect(t, func(t *testing.T, db *testdb.DB) {
		st := db.Open(t)
		ob, err := NewOutbox(st)
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		if _, err := ob.Subscribe(ctx, SubscribeOptions{Topics: []string{""}}); !errors.Is(err, ErrInvalidSubscription) {
			t.Fatalf("empty topic filter error=%v, want ErrInvalidSubscription", err)
		}
		if _, err := ob.Subscribe(ctx, SubscribeOptions{Topics: []string{"activity", ""}}); !errors.Is(err, ErrInvalidSubscription) {
			t.Fatalf("mixed empty topic filter error=%v, want ErrInvalidSubscription", err)
		}
		past := core.Millis(time.Now().Add(-time.Hour).UnixMilli())
		if _, err := ob.Append(ctx, EventInput{
			Topic: "activity", EventType: "expired", Payload: json.RawMessage(`{}`), ExpiresAt: past,
		}); !errors.Is(err, ErrInvalidEvent) {
			t.Fatalf("expired explicit ExpiresAt error=%v, want ErrInvalidEvent", err)
		}
		if latest, err := ob.LatestSeq(ctx); err != nil || latest != 0 {
			t.Fatalf("expired event left row: latest=%d err=%v", latest, err)
		}
	})
}

func TestOutboxSQLiteRawCommitSafetyPoll(t *testing.T) {
	db := testdb.SQLite(t)
	st := db.Open(t)
	ob, err := NewOutbox(st, WithPollInterval(20*time.Millisecond), WithListenerEnabled(false))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := ob.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer ob.Stop()
	sub, err := ob.Subscribe(ctx, SubscribeOptions{AfterSeq: 0, Buffer: 8})
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	// 原始事务提交且未调用 NotifyAfterCommit（模拟绕过 helper）：安全轮询仍应唤醒。
	tx, err := st.Begin(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	ev, err := ob.AppendTx(ctx, tx, EventInput{Topic: "activity", EventType: "raw.commit", Payload: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	events := collect(t, sub.Events(), 1, 2*time.Second)
	if len(events) != 1 || events[0].ID != ev.ID {
		t.Fatalf("raw commit event not delivered by safety poll: %+v", events)
	}
}

type failOnceReadDB struct {
	store.DB
	mu     sync.Mutex
	failed bool
}

func (d *failOnceReadDB) Query(ctx context.Context, query string, args ...any) (store.Rows, error) {
	d.mu.Lock()
	if !d.failed && strings.Contains(query, "FROM event_outbox WHERE seq >") {
		d.failed = true
		d.mu.Unlock()
		return nil, errors.New("transient read failure")
	}
	d.mu.Unlock()
	return d.DB.Query(ctx, query, args...)
}

func (d *failOnceReadDB) Failed() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.failed
}

func TestOutboxDispatchRetriesTransientReadError(t *testing.T) {
	db := testdb.SQLite(t)
	st := db.Open(t)
	flaky := &failOnceReadDB{DB: st}
	ob, err := NewOutbox(flaky, WithPollInterval(time.Hour),
		WithDispatchRetryDelay(10*time.Millisecond), WithListenerEnabled(false))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := ob.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer ob.Stop()
	sub, err := ob.Subscribe(ctx, SubscribeOptions{AfterSeq: 0, Buffer: 8})
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	ev, err := ob.Append(ctx, EventInput{Topic: "activity", EventType: "retry.read", Payload: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	events := collect(t, sub.Events(), 1, 2*time.Second)
	if !flaky.Failed() {
		t.Fatal("transient read failure was not injected")
	}
	if len(events) != 1 || events[0].ID != ev.ID {
		t.Fatalf("event not delivered after retry: %+v", events)
	}
}

func TestOutboxPGAdvisoryLockCommitOrdering(t *testing.T) {
	db := testdb.Postgres(t)
	st := db.Open(t)
	now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	ob, err := NewOutbox(st, WithPollInterval(20*time.Millisecond), WithListenerEnabled(false), WithClock(fixedClock(&now)))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := ob.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer ob.Stop()
	sub, err := ob.Subscribe(ctx, SubscribeOptions{AfterSeq: 0, Buffer: 8})
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()

	// 低 seq 事务先插入并持有事务级 advisory lock，但延迟提交。
	txLow, err := ob.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	lowEv, err := txLow.Insert(ctx, EventInput{Topic: "activity", EventType: "low", Payload: json.RawMessage(`{"order":"low"}`)})
	if err != nil {
		t.Fatal(err)
	}
	highStarted := make(chan struct{})
	highDone := make(chan struct{})
	var highEv Event
	var highErr error
	go func() {
		close(highStarted)
		highEv, highErr = ob.Append(ctx, EventInput{Topic: "activity", EventType: "high", Payload: json.RawMessage(`{"order":"high"}`)})
		close(highDone)
	}()
	<-highStarted
	select {
	case <-highDone:
		t.Fatalf("high-seq append was not blocked by outbox advisory lock: ev=%+v err=%v", highEv, highErr)
	case <-time.After(200 * time.Millisecond):
	}
	select {
	case ev := <-sub.Events():
		t.Fatalf("event delivered before low-seq commit: %+v", ev)
	default:
	}
	if err := txLow.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case <-highDone:
		if highErr != nil {
			t.Fatalf("high append: %v", highErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("high append did not proceed after low commit")
	}
	if highEv.Seq <= lowEv.Seq {
		t.Fatalf("seq order violated: low=%d high=%d", lowEv.Seq, highEv.Seq)
	}
	events := collect(t, sub.Events(), 2, 3*time.Second)
	if len(events) != 2 || events[0].ID != lowEv.ID || events[1].ID != highEv.ID {
		t.Fatalf("subscriber order/skip mismatch: %+v", events)
	}
}

func TestOutboxDefaultDatabaseTimeInsertAndPrune(t *testing.T) {
	testdb.EachDialect(t, func(t *testing.T, db *testdb.DB) {
		st := db.Open(t)
		ob, err := NewOutbox(st, WithRetention(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		ev, err := ob.Append(ctx, EventInput{Topic: "activity", EventType: "db.time", Payload: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatalf("Append with DB time: %v", err)
		}
		if ev.CreatedAt.IsZero() || ev.ExpiresAt <= ev.CreatedAt {
			t.Fatalf("unexpected DB timestamps: %+v", ev)
		}
		// 将过期时间置为已到期（等于 created_at 且数据库当前时间必然 >= 它）。
		if _, err := st.Exec(ctx, `UPDATE event_outbox SET expires_at = created_at WHERE seq = ?`, ev.Seq); err != nil {
			t.Fatalf("expire row: %v", err)
		}
		res, err := ob.Prune(ctx)
		if err != nil || res.Deleted != 1 || res.PrunedThroughSeq != ev.Seq {
			t.Fatalf("DB-time prune=%+v err=%v", res, err)
		}
		wm, err := ob.PrunedThroughSeq(ctx)
		if err != nil || wm != ev.Seq {
			t.Fatalf("watermark=%d err=%v", wm, err)
		}
	})
}

func TestOutboxPGListenerReconnectAndNotifyFailure(t *testing.T) {
	db := testdb.Postgres(t)
	st := db.Open(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// LISTEN 断线重连（前两次失败后进入 ready）。
	listener := &reconnectListener{failures: 2, listening: make(chan struct{})}
	ob, err := NewOutbox(st, WithListenerBackoff(10*time.Millisecond, 20*time.Millisecond),
		WithPollInterval(time.Hour), WithPGListener(listener))
	if err != nil {
		t.Fatal(err)
	}
	if err := ob.Start(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case <-listener.listening:
	case <-time.After(3 * time.Second):
		t.Fatal("listener did not reconnect")
	}
	if got := listener.Calls(); got < 3 {
		t.Fatalf("listener calls=%d, want >=3", got)
	}
	cancel()
	ob.Stop()
}

type readyPGListener struct {
	inner PostgresListener
	ready chan struct{}
	once  sync.Once
}

func (l *readyPGListener) ListenPostgres(ctx context.Context, channel string, ready func(), handler func(payload string)) error {
	return l.inner.ListenPostgres(ctx, channel, func() {
		l.once.Do(func() { close(l.ready) })
		if ready != nil {
			ready()
		}
	}, handler)
}

func TestOutboxPGNotifyWakeAndPollFallback(t *testing.T) {
	db := testdb.Postgres(t)
	st := db.Open(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	channel := "containix_t_outbox_" + strings.ReplaceAll(strings.ToLower(db.SchemaName()), "-", "_")
	if len(channel) > 63 {
		channel = channel[:63]
	}

	t.Run("listen notify wake without poll", func(t *testing.T) {
		now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
		readyListener := &readyPGListener{inner: st, ready: make(chan struct{})}
		ob, err := NewOutbox(st, WithPGChannel(channel), WithPollInterval(time.Hour), WithClock(fixedClock(&now)), WithPGListener(readyListener))
		if err != nil {
			t.Fatal(err)
		}
		runCtx, stop := context.WithCancel(ctx)
		if err := ob.Start(runCtx); err != nil {
			t.Fatal(err)
		}
		defer func() { stop(); ob.Stop() }()
		sub, err := ob.Subscribe(runCtx, SubscribeOptions{AfterSeq: 0, Buffer: 8})
		if err != nil {
			t.Fatal(err)
		}
		defer sub.Close()
		select {
		case <-readyListener.ready:
		case <-time.After(2 * time.Second):
			t.Fatal("LISTEN connection not ready")
		}
		start := time.Now()
		if _, err := ob.Append(runCtx, EventInput{Topic: "activity", EventType: "pg.notify", Payload: json.RawMessage(`{}`)}); err != nil {
			t.Fatal(err)
		}
		ev := collect(t, sub.Events(), 1, 2*time.Second)
		if len(ev) != 1 || ev[0].EventType != "pg.notify" {
			t.Fatalf("events=%+v", ev)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("notify wake took %s", elapsed)
		}
	})

	t.Run("poll fallback when listener disabled and notify skipped", func(t *testing.T) {
		now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
		ob, err := NewOutbox(st, WithPGChannel(channel), WithListenerEnabled(false),
			WithPollInterval(20*time.Millisecond), WithClock(fixedClock(&now)))
		if err != nil {
			t.Fatal(err)
		}
		runCtx, stop := context.WithCancel(ctx)
		if err := ob.Start(runCtx); err != nil {
			t.Fatal(err)
		}
		defer func() { stop(); ob.Stop() }()
		sub, err := ob.Subscribe(runCtx, SubscribeOptions{StartAtHead: true, Buffer: 8})
		if err != nil {
			t.Fatal(err)
		}
		defer sub.Close()
		// 直接提交原始事务（不调用 NotifyAfterCommit，也不经包装 Tx），模拟通知丢失：
		// 只能由 2s 兜底轮询（测试缩短为 20ms）发现新行。
		tx, err := st.Begin(runCtx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ob.AppendTx(runCtx, tx, EventInput{Topic: "activity", EventType: "pg.poll", Payload: json.RawMessage(`{}`)}); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(runCtx); err != nil {
			t.Fatal(err)
		}
		ev := collect(t, sub.Events(), 1, 2*time.Second)
		if len(ev) != 1 || ev[0].EventType != "pg.poll" {
			t.Fatalf("events=%+v", ev)
		}
	})

	t.Run("notify failure does not fail commit and local wake still delivers", func(t *testing.T) {
		now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
		notifier := &failingNotifier{}
		ob, err := NewOutbox(st, WithPGChannel(channel), WithListenerEnabled(false),
			WithPollInterval(time.Hour), WithClock(fixedClock(&now)), WithPGNotifier(notifier))
		if err != nil {
			t.Fatal(err)
		}
		runCtx, stop := context.WithCancel(ctx)
		if err := ob.Start(runCtx); err != nil {
			t.Fatal(err)
		}
		defer func() { stop(); ob.Stop() }()
		sub, err := ob.Subscribe(runCtx, SubscribeOptions{StartAtHead: true, Buffer: 8})
		if err != nil {
			t.Fatal(err)
		}
		defer sub.Close()
		if _, err := ob.Append(runCtx, EventInput{Topic: "activity", EventType: "pg.notify_fail", Payload: json.RawMessage(`{}`)}); err != nil {
			t.Fatalf("Append despite notify failure: %v", err)
		}
		if notifier.calls.Load() == 0 {
			t.Fatal("notifier not called")
		}
		ev := collect(t, sub.Events(), 1, 2*time.Second)
		if len(ev) != 1 || ev[0].EventType != "pg.notify_fail" {
			t.Fatalf("events=%+v", ev)
		}
	})
}

// Package events 实现事务 outbox、事件读取/保留清理与事件总线订阅。
//
// 约定（ADR 0009 与 ADR 0027）：
//   - 领域状态变更与 outbox 行在同一数据库事务提交；Outbox.Begin 返回的 Tx 包装
//     store.Tx，插入事件只在 Commit 成功后触发唤醒，回滚不产生事件也不广播。
//   - 持久事实源是 event_outbox 表；seq 全局单调（允许回滚空洞）。PostgreSQL 使用
//     提交后尽力 pg_notify('containix_events', '<seq>') 仅作唤醒提示，并由专用 LISTEN
//     连接（1s..30s 指数退避重连）与默认 2s 轮询兜底；SQLite 使用进程内广播唤醒。
//   - 负载统一经 internal/payload 校验/脱敏，默认上限 64 KiB；事件信封 schema 版本为 1。
//   - 至少一次投递：订阅者按 seq 游标读取并去重；每订阅者有界缓冲（默认 256），溢出
//     以 ErrBackpressure 断开，由调用方凭最后 seq 重连。
//   - 保留清理只删除 expires_at <= 当前时间的行，并按连续前缀单调推进
//     event_outbox_state.pruned_through_seq，不覆盖仍保留事件。
package events

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/payload"
	"github.com/imleafz/containix/internal/store"
)

const (
	// EventSchemaVersion 是事件信封/序列化 schema 版本。
	EventSchemaVersion = 1
	// DefaultMaxPayloadBytes 是事件负载默认上限（64 KiB）。
	DefaultMaxPayloadBytes = payload.DefaultMaxBytes
	// DefaultRetention 是 outbox 默认保留窗口（24h）。
	DefaultRetention = 24 * time.Hour
	// DefaultPollInterval 是兜底轮询间隔（2s；PG 亦由 LISTEN/NOTIFY 唤醒，SQLite 兼作
	// 未走 Outbox.Begin/NotifyAfterCommit 的原始提交安全网）。
	DefaultPollInterval = 2 * time.Second
	// DefaultDispatchRetryDelay 是分发器读取失败后的短退避重试间隔。
	DefaultDispatchRetryDelay = 100 * time.Millisecond
	// DefaultSubscriberBuffer 是每订阅者默认有界缓冲事件数（256）。
	DefaultSubscriberBuffer = 256
	// DefaultReadLimit 是单次增量读取默认条数。
	DefaultReadLimit = 100
	// MaxReadLimit 是单次增量读取上限。
	MaxReadLimit = 1000
	// DefaultPGChannel 是 PostgreSQL 通知通道名。
	DefaultPGChannel = "containix_events"
	// ListenerMinBackoff / ListenerMaxBackoff 是 LISTEN 断线重连退避范围。
	ListenerMinBackoff = time.Second
	ListenerMaxBackoff = 30 * time.Second

	defaultDispatchBatch = 128
)

// 哨兵错误。
var (
	ErrInvalidEvent        = errors.New("events: invalid event")
	ErrPayloadTooLarge     = payload.ErrTooLarge
	ErrInvalidPayload      = payload.ErrInvalidJSON
	ErrBackpressure        = errors.New("events: subscriber buffer overflow")
	ErrSubscriptionDone    = errors.New("events: subscription closed")
	ErrInvalidSubscription = errors.New("events: invalid subscription options")
	ErrClosed              = errors.New("events: outbox stopped")
	ErrUnsupported         = errors.New("events: unsupported dialect")
)

// Event 是 outbox 中的持久事件信封（schema 版本 1）。
type Event struct {
	Version   int             `json:"version"`
	Seq       int64           `json:"seq"`
	ID        string          `json:"id"`
	Topic     string          `json:"topic"`
	EventType string          `json:"event_type"`
	EnvID     *string         `json:"env_id"`
	Payload   json.RawMessage `json:"payload"`
	CreatedAt core.Millis     `json:"created_at"`
	ExpiresAt core.Millis     `json:"expires_at"`
}

// EventInput 是写入 outbox 的业务事件输入。
type EventInput struct {
	ID        string
	Topic     string
	EventType string
	EnvID     *string
	Payload   json.RawMessage
	// ExpiresAt 可选；为零时使用创建时间 + outbox 保留窗口。
	ExpiresAt core.Millis
}

// PruneResult 描述一次保留清理的结果。
type PruneResult struct {
	Deleted          int64
	PrunedThroughSeq int64
}

// PostgresListener 抽象专用 LISTEN 连接（*store.Store 满足）。
type PostgresListener interface {
	ListenPostgres(ctx context.Context, channel string, ready func(), handler func(payload string)) error
}

// PostgresNotifier 抽象提交后通知（*store.Store 满足）。
type PostgresNotifier interface {
	NotifyPostgres(ctx context.Context, channel, payload string) error
}

// Option 配置 Outbox。
type Option func(*Outbox)

// WithClock 注入测试时钟；未注入时使用数据库时间表达式。
func WithClock(now func() time.Time) Option {
	return func(o *Outbox) { o.clock = now }
}

// WithRetention 设置保留窗口（默认 24h）。
func WithRetention(d time.Duration) Option {
	return func(o *Outbox) {
		if d > 0 {
			o.retention = d
		}
	}
}

// WithMaxPayloadBytes 设置单事件负载上限（默认 64 KiB）。
func WithMaxPayloadBytes(n int) Option {
	return func(o *Outbox) {
		if n > 0 {
			o.maxPayloadBytes = n
		}
	}
}

// WithPollInterval 设置兜底轮询间隔（默认 2s；两种方言均生效）。
func WithPollInterval(d time.Duration) Option {
	return func(o *Outbox) {
		if d > 0 {
			o.pollInterval = d
		}
	}
}

// WithDispatchRetryDelay 设置分发器读取失败后的短退避重试间隔（默认 100ms）。
func WithDispatchRetryDelay(d time.Duration) Option {
	return func(o *Outbox) {
		if d > 0 {
			o.retryDelay = d
		}
	}
}

// WithLogger 注入结构化日志器。
func WithLogger(l *slog.Logger) Option {
	return func(o *Outbox) {
		if l != nil {
			o.logger = l
		}
	}
}

// WithPGChannel 设置 PostgreSQL NOTIFY 通道名（默认 containix_events）。
func WithPGChannel(channel string) Option {
	return func(o *Outbox) { o.pgChannel = channel }
}

// WithListenerEnabled 控制是否启动 PostgreSQL LISTEN 连接（默认启用；测试轮询兜底时关闭）。
func WithListenerEnabled(enabled bool) Option {
	return func(o *Outbox) { o.listenerEnabled = enabled }
}

// WithListenerBackoff 设置 LISTEN 断线重连退避最小/最大值（测试可缩短）。
func WithListenerBackoff(min, max time.Duration) Option {
	return func(o *Outbox) {
		if min > 0 {
			o.listenerMin = min
		}
		if max > 0 {
			o.listenerMax = max
		}
	}
}

// WithPGListener 注入 LISTEN 实现（测试/适配使用）。
func WithPGListener(l PostgresListener) Option {
	return func(o *Outbox) { o.listener = l }
}

// WithPGNotifier 注入通知发送实现（测试/适配使用）。
func WithPGNotifier(n PostgresNotifier) Option {
	return func(o *Outbox) { o.notifier = n }
}

// WithDefaultSubscriberBuffer 设置订阅默认缓冲条数（默认 256）。
func WithDefaultSubscriberBuffer(n int) Option {
	return func(o *Outbox) {
		if n > 0 {
			o.defaultSubBuf = n
		}
	}
}

// Outbox 是事务 outbox 与本地事件分发器。
type Outbox struct {
	db              store.DB
	retention       time.Duration
	maxPayloadBytes int
	clock           func() time.Time
	logger          *slog.Logger
	pollInterval    time.Duration
	retryDelay      time.Duration
	pgChannel       string
	listenerEnabled bool
	listener        PostgresListener
	notifier        PostgresNotifier
	listenerMin     time.Duration
	listenerMax     time.Duration
	defaultSubBuf   int

	wakeCh chan struct{}

	subsMu sync.Mutex
	subs   map[*Subscription]struct{}

	lifecycleMu sync.Mutex
	started     bool
	stopped     bool
	cancel      context.CancelFunc
	wg          sync.WaitGroup
}

// NewOutbox 构造 Outbox（不启动后台 goroutine，不产生 IO）。
func NewOutbox(db store.DB, opts ...Option) (*Outbox, error) {
	if db == nil {
		return nil, errors.New("events: nil database")
	}
	d := db.Dialect()
	if d != store.DialectSQLite && d != store.DialectPostgres {
		return nil, ErrUnsupported
	}
	o := &Outbox{
		db:              db,
		retention:       DefaultRetention,
		maxPayloadBytes: DefaultMaxPayloadBytes,
		logger:          slog.New(slog.NewJSONHandler(io.Discard, nil)),
		pollInterval:    DefaultPollInterval,
		retryDelay:      DefaultDispatchRetryDelay,
		pgChannel:       DefaultPGChannel,
		listenerEnabled: true,
		listenerMin:     ListenerMinBackoff,
		listenerMax:     ListenerMaxBackoff,
		defaultSubBuf:   DefaultSubscriberBuffer,
		wakeCh:          make(chan struct{}, 1),
		subs:            make(map[*Subscription]struct{}),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(o)
		}
	}
	if o.listener == nil {
		if l, ok := db.(PostgresListener); ok {
			o.listener = l
		}
	}
	if o.notifier == nil {
		if n, ok := db.(PostgresNotifier); ok {
			o.notifier = n
		}
	}
	if o.pgChannel != "" {
		if err := store.ValidateNotifyChannel(o.pgChannel); err != nil {
			o.pgChannel = DefaultPGChannel
		}
	}
	return o, nil
}

// DB 返回底层数据库抽象。
func (o *Outbox) DB() store.DB { return o.db }

// Retention 返回当前保留窗口。
func (o *Outbox) Retention() time.Duration { return o.retention }

// Start 启动本地分发器（以及 PostgreSQL 专用 LISTEN 连接）。幂等。
func (o *Outbox) Start(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	o.lifecycleMu.Lock()
	defer o.lifecycleMu.Unlock()
	if o.stopped {
		return ErrClosed
	}
	if o.started {
		return nil
	}
	runCtx, cancel := context.WithCancel(ctx)
	o.cancel = cancel
	o.started = true
	o.wg.Add(1)
	go func() {
		defer o.wg.Done()
		o.dispatchLoop(runCtx)
	}()
	if o.db.Dialect() == store.DialectPostgres {
		if o.listenerEnabled && o.listener != nil {
			o.wg.Add(1)
			go func() {
				defer o.wg.Done()
				o.listenLoop(runCtx)
			}()
		}
	}
	return nil
}

// Stop 停止分发器/LISTEN 并以 ErrClosed 关闭全部订阅。幂等。
func (o *Outbox) Stop() {
	o.lifecycleMu.Lock()
	if o.stopped {
		o.lifecycleMu.Unlock()
		return
	}
	o.stopped = true
	cancel := o.cancel
	o.lifecycleMu.Unlock()
	if cancel != nil {
		cancel()
	}
	o.wg.Wait()

	o.subsMu.Lock()
	for sub := range o.subs {
		o.removeSubLocked(sub, ErrClosed)
	}
	o.subsMu.Unlock()
}

// Close 是 Stop 的别名。
func (o *Outbox) Close() { o.Stop() }

// Begin 开启一个经 Outbox 包装的事务：通过返回的 Tx.Insert 写入事件，Commit 成功后
// 才触发提交后通知/广播；回滚不产生事件与通知。
func (o *Outbox) Begin(ctx context.Context) (*Tx, error) {
	tx, err := o.db.Begin(ctx, nil)
	if err != nil {
		return nil, err
	}
	return &Tx{Tx: tx, outbox: o}, nil
}

// Tx 包装 store.Tx 并跟踪本次事务写入的最大 outbox seq，仅在 Commit 成功后唤醒。
type Tx struct {
	store.Tx
	outbox *Outbox
	maxSeq int64
}

// Insert 在当前事务内写入一条 outbox 事件。
func (t *Tx) Insert(ctx context.Context, in EventInput) (Event, error) {
	ev, err := t.outbox.AppendTx(ctx, t.Tx, in)
	if err == nil && ev.Seq > t.maxSeq {
		t.maxSeq = ev.Seq
	}
	return ev, err
}

// Commit 提交事务；成功后才触发通知/进程内广播（不参与业务事务提交成败）。
func (t *Tx) Commit(ctx context.Context) error {
	if err := t.Tx.Commit(ctx); err != nil {
		return err
	}
	if t.maxSeq > 0 {
		t.outbox.afterCommit(ctx, t.maxSeq)
	}
	return nil
}

// Append 在独立事务中写入一条事件并在提交后唤醒订阅者。
func (o *Outbox) Append(ctx context.Context, in EventInput) (Event, error) {
	tx, err := o.Begin(ctx)
	if err != nil {
		return Event{}, err
	}
	ev, err := tx.Insert(ctx, in)
	if err != nil {
		_ = tx.Rollback(context.Background())
		return Event{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Event{}, err
	}
	return ev, nil
}

// AppendTx 在调用方事务内写入事件。调用方提交事务后应调用 NotifyAfterCommit
// （或使用 Outbox.Begin 返回的 Tx 包装自动完成）；否则将仅由轮询兜底。
func (o *Outbox) AppendTx(ctx context.Context, tx store.Tx, in EventInput) (Event, error) {
	if tx == nil {
		return Event{}, errors.New("events: nil transaction")
	}
	if err := validateEventInput(&in); err != nil {
		return Event{}, err
	}
	sanitized, err := payload.Sanitize(in.Payload, o.maxPayloadBytes)
	if err != nil {
		return Event{}, err
	}
	id := in.ID
	if id == "" {
		u, genErr := core.NewUUIDv7()
		if genErr != nil {
			return Event{}, genErr
		}
		id = u.String()
	} else if !core.ValidateUUIDv7(id) {
		return Event{}, ErrInvalidEvent
	}
	nowMs, err := o.nowMillis(ctx, tx)
	if err != nil {
		return Event{}, err
	}
	expiresMs := nowMs + o.retention.Milliseconds()
	if in.ExpiresAt > 0 {
		if int64(in.ExpiresAt) < nowMs {
			return Event{}, ErrInvalidEvent
		}
		expiresMs = int64(in.ExpiresAt)
	}
	// PostgreSQL 序列值在 INSERT 时分配、提交顺序可能不同。事务级 advisory lock 串行化
	// 同一 schema 的 outbox 插入直到提交，保证 seq 顺序与可见/提交顺序一致，避免实时
	// 尾随游标越过尚未提交的较低 seq 而漏事件（回滚仍留下合法空洞）。
	//
	// 调用约定：事务内先完成领域/业务写入，最后再写 outbox，尽量缩短该跨副本串行锁的
	// 持有时间；若数据库返回 store.Error.Retryable()（40001/40P01/55P03，含与业务锁
	// 交叉时的死锁 40P01），调用方应回滚并重试整个事务。
	if o.db.Dialect() == store.DialectPostgres {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('containix-event-outbox:' || current_database() || ':' || COALESCE(current_schema(), ''), 0))`); err != nil {
			return Event{}, err
		}
	}
	envID := any(nil)
	if in.EnvID != nil {
		envID = *in.EnvID
	}
	var ev Event
	var env sql.NullString
	var payloadStr string
	var createdMs, storedExpiresMs int64
	query := `INSERT INTO event_outbox (id, topic, event_type, env_id, payload, created_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		RETURNING seq, id, topic, event_type, env_id, payload, created_at, expires_at`
	if err := tx.QueryRow(ctx, query, id, in.Topic, in.EventType, envID, string(sanitized), nowMs, expiresMs).Scan(
		&ev.Seq, &ev.ID, &ev.Topic, &ev.EventType, &env, &payloadStr, &createdMs, &storedExpiresMs,
	); err != nil {
		return Event{}, err
	}
	ev.Version = EventSchemaVersion
	if env.Valid {
		v := env.String
		ev.EnvID = &v
	}
	ev.Payload = json.RawMessage(payloadStr)
	ev.CreatedAt = core.Millis(createdMs)
	ev.ExpiresAt = core.Millis(storedExpiresMs)
	return ev, nil
}

type rowQuerier interface {
	QueryRow(ctx context.Context, query string, args ...any) store.Row
}

func (o *Outbox) nowMillis(ctx context.Context, q rowQuerier) (int64, error) {
	if o.clock != nil {
		return o.clock().UTC().UnixMilli(), nil
	}
	var now int64
	if err := q.QueryRow(ctx, "SELECT "+store.CurrentMillisExpr(o.db.Dialect())).Scan(&now); err != nil {
		return 0, err
	}
	return now, nil
}

// NotifyAfterCommit 在调用方已提交事务后尽力唤醒订阅者；失败只影响延迟并记录日志。
func (o *Outbox) NotifyAfterCommit(ctx context.Context, seq int64) {
	if seq <= 0 {
		return
	}
	o.afterCommit(ctx, seq)
}

func (o *Outbox) afterCommit(ctx context.Context, seq int64) {
	if o.db.Dialect() == store.DialectPostgres {
		if o.notifier == nil {
			o.wake()
			return
		}
		notifyCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		err := o.notifier.NotifyPostgres(notifyCtx, o.pgChannel, strconv.FormatInt(seq, 10))
		cancel()
		if err != nil && ctx.Err() == nil {
			o.logger.Warn("outbox notify failed", "event", "outbox.notify_failed", "error_class", "notify_failed")
		}
	}
	o.wake()
}

func (o *Outbox) wake() {
	select {
	case o.wakeCh <- struct{}{}:
	default:
	}
}

// Get 按 seq 读取单条事件；不存在返回 store.ErrNoRows。
func (o *Outbox) Get(ctx context.Context, seq int64) (Event, error) {
	row := o.db.QueryRow(ctx, `SELECT seq, id, topic, event_type, env_id, payload, created_at, expires_at
		FROM event_outbox WHERE seq = ?`, seq)
	return scanEventRow(row)
}

// ReadAfter 返回 seq 大于 afterSeq 的事件（按 seq 升序，最多 limit 条）。
// topics 非空时只返回这些 topic 的事件。
func (o *Outbox) ReadAfter(ctx context.Context, afterSeq int64, limit int, topics ...string) ([]Event, error) {
	if limit <= 0 {
		limit = DefaultReadLimit
	}
	if limit > MaxReadLimit {
		limit = MaxReadLimit
	}
	query := `SELECT seq, id, topic, event_type, env_id, payload, created_at, expires_at
		FROM event_outbox WHERE seq > ?`
	args := []any{afterSeq}
	if len(topics) > 0 {
		placeholders := make([]string, len(topics))
		for i, topic := range topics {
			placeholders[i] = "?"
			args = append(args, topic)
		}
		query += " AND topic IN (" + strings.Join(placeholders, ", ") + ")"
	}
	query += " ORDER BY seq ASC LIMIT ?"
	args = append(args, limit)
	rows, err := o.db.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]Event, 0, 8)
	for rows.Next() {
		ev, err := scanEventRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// LatestSeq 返回 outbox 当前最大 seq（空表返回 0）。
func (o *Outbox) LatestSeq(ctx context.Context) (int64, error) {
	var seq int64
	if err := o.db.QueryRow(ctx, `SELECT COALESCE(MAX(seq), 0) FROM event_outbox`).Scan(&seq); err != nil {
		return 0, err
	}
	return seq, nil
}

// PrunedThroughSeq 返回 outbox 已裁剪水位（尚未清理时为 0）。
func (o *Outbox) PrunedThroughSeq(ctx context.Context) (int64, error) {
	var watermark int64
	err := o.db.QueryRow(ctx, `SELECT pruned_through_seq FROM event_outbox_state WHERE id = 1`).Scan(&watermark)
	if errors.Is(err, store.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return watermark, nil
}

// Prune 删除过期（expires_at <= now）的 outbox 行并单调推进裁剪水位。
// 删除与水位推进在同一写事务内完成；并发清理由状态行锁（PG）/BEGIN IMMEDIATE
// （SQLite）串行化。水位只推进到仍保留事件之前的连续前缀。
func (o *Outbox) Prune(ctx context.Context) (PruneResult, error) {
	tx, err := o.db.Begin(ctx, nil)
	if err != nil {
		return PruneResult{}, err
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(context.Background())
		}
	}()

	// 确保单行水位表存在。
	insertQuery := `INSERT INTO event_outbox_state (id, pruned_through_seq, updated_at)
		VALUES (1, 0, ` + o.nowSQL() + `) ON CONFLICT (id) DO NOTHING`
	if _, err := tx.Exec(ctx, insertQuery, o.nowArgs()...); err != nil {
		return PruneResult{}, err
	}
	lockQuery := `SELECT pruned_through_seq FROM event_outbox_state WHERE id = 1`
	if o.db.Dialect() == store.DialectPostgres {
		lockQuery += " FOR UPDATE"
	}
	var watermark int64
	if err := tx.QueryRow(ctx, lockQuery).Scan(&watermark); err != nil {
		return PruneResult{}, err
	}

	var maxBefore int64
	if err := tx.QueryRow(ctx, `SELECT COALESCE(MAX(seq), 0) FROM event_outbox`).Scan(&maxBefore); err != nil {
		return PruneResult{}, err
	}
	deleteQuery := `DELETE FROM event_outbox WHERE expires_at <= ` + o.nowSQL()
	res, err := tx.Exec(ctx, deleteQuery, o.nowArgs()...)
	if err != nil {
		return PruneResult{}, err
	}
	deleted, err := res.RowsAffected()
	if err != nil {
		return PruneResult{}, err
	}
	if deleted == 0 {
		if err := tx.Commit(ctx); err != nil {
			return PruneResult{}, err
		}
		committed = true
		return PruneResult{Deleted: 0, PrunedThroughSeq: watermark}, nil
	}

	var minRemaining int64
	if err := tx.QueryRow(ctx, `SELECT COALESCE(MIN(seq), 0) FROM event_outbox`).Scan(&minRemaining); err != nil {
		return PruneResult{}, err
	}
	candidate := maxBefore
	if minRemaining > 0 {
		candidate = minRemaining - 1
	}
	newWatermark := watermark
	if candidate > newWatermark {
		newWatermark = candidate
	}
	if newWatermark > watermark {
		updateQuery := `UPDATE event_outbox_state SET pruned_through_seq = ?, updated_at = ` + o.nowSQL() +
			` WHERE id = 1 AND pruned_through_seq = ?`
		updateArgs := append([]any{newWatermark}, o.nowArgs()...)
		updateArgs = append(updateArgs, watermark)
		res, err := tx.Exec(ctx, updateQuery, updateArgs...)
		if err != nil {
			return PruneResult{}, err
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return PruneResult{}, err
		}
		if affected == 0 {
			newWatermark = watermark
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return PruneResult{}, err
	}
	committed = true
	return PruneResult{Deleted: deleted, PrunedThroughSeq: newWatermark}, nil
}

// nowSQL 返回当前时间 SQL 片段（注入时钟时为 ?，否则为数据库时间表达式）。
func (o *Outbox) nowSQL() string {
	if o.clock != nil {
		return "?"
	}
	return store.CurrentMillisExpr(o.db.Dialect())
}

func (o *Outbox) nowArgs() []any {
	if o.clock != nil {
		return []any{o.clock().UTC().UnixMilli()}
	}
	return nil
}

func validateEventInput(in *EventInput) error {
	if !validName(in.Topic) || !validName(in.EventType) {
		return ErrInvalidEvent
	}
	if len(in.Topic) > 128 || len(in.EventType) > 128 {
		return ErrInvalidEvent
	}
	if in.EnvID != nil && (*in.EnvID == "" || len(*in.EnvID) > 128) {
		return ErrInvalidEvent
	}
	return nil
}

func validName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '_' || c == '.' || c == ':' || c == '-' {
			continue
		}
		return false
	}
	return true
}

type scanner interface {
	Scan(dest ...any) error
}

func scanEventRow(row scanner) (Event, error) {
	var ev Event
	var env sql.NullString
	var payloadStr string
	var createdAt, expiresAt int64
	if err := row.Scan(&ev.Seq, &ev.ID, &ev.Topic, &ev.EventType, &env, &payloadStr, &createdAt, &expiresAt); err != nil {
		return Event{}, err
	}
	ev.Version = EventSchemaVersion
	if env.Valid {
		v := env.String
		ev.EnvID = &v
	}
	ev.Payload = json.RawMessage(payloadStr)
	ev.CreatedAt = core.Millis(createdAt)
	ev.ExpiresAt = core.Millis(expiresAt)
	return ev, nil
}

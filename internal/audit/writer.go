package audit

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/metrics"
	"github.com/imleafz/containix/internal/store"
)

// GenesisPrevHash 是 ADR 0013 规定的创世前驱（全零 SHA-256 十六进制）。
const GenesisPrevHash = "0000000000000000000000000000000000000000000000000000000000000000"

// DefaultObjectDenialMaxRate/Burst 是安全基线 §11.1 规定的对象层 404 内部审计默认有界丢弃速率。
const (
	DefaultObjectDenialMaxRate = 100
	DefaultObjectDenialBurst   = 100
)

var (
	// ErrInvalidEntry 表示审计 Entry 未通过写入前校验（动作/严重度/结果/主体非法）。
	ErrInvalidEntry = errors.New("audit: invalid entry")
	// ErrChainConflict 表示按副本链 CAS 追加时序号冲突（并发写入竞争）。
	ErrChainConflict = errors.New("audit: chain sequence conflict")
	// ErrAuditDropped 表示事件按有界丢弃策略被显式丢弃（仅对象层 404 洪泛）。
	ErrAuditDropped = errors.New("audit: event dropped under bounded policy")
)

// Entry 是统一审计写入契约；与 schema audit_logs 列一一对应。
// ResourceType/ResourceID 无目标资源时必须为空字符串 ""（禁止写 NULL）；
// ActorID 对匿名主体为 nil（SQL NULL），对认证主体为内部 ID（用户/API Key/Agent）。
type Entry struct {
	Action       string
	Severity     string
	Outcome      string
	ActorType    string
	ActorID      *string
	TeamID       *string
	EnvID        *string
	ResourceType string
	ResourceID   string
	Details      map[string]any
	RequestID    string
	OccurredAt   core.Millis
}

// WriterOptions 配置 Writer 的链身份、时钟、指标与有界丢弃策略。
type WriterOptions struct {
	ChainID                 string
	ReplicaID               string
	Now                     func() core.Millis
	Metrics                 *metrics.Baseline
	Logger                  *slog.Logger
	ObjectDenialMaxRate     float64          // <=0 时默认 100/s（安全基线 §11.1）
	ObjectDenialBurst       float64          // <=0 时取速率值（默认 100）
	ObjectDenialNow         func() time.Time // 可选：有界丢弃令牌桶时钟；nil 时使用 time.Now
	DisableObjectDenialDrop bool             // 显式关闭有界丢弃（不推荐，仅测试/特殊部署）
}

// Writer 是按副本单链追加器。串行化由数据库行锁完成：每次追加先取得
// audit_chains 对应行的排他锁（PostgreSQL SELECT ... FOR UPDATE；SQLite 由
// BEGIN IMMEDIATE 写事务串行化），再按 CAS 条件更新 last_seq 并插入审计行。
// 进程内互斥锁仅保护有界丢弃令牌桶，绝不跨越数据库调用，避免“持 mutex 等行锁”
// 与“持行锁等 mutex”的锁反转死锁（同一业务事务多条 AppendTx 与并发事务均安全）。
type Writer struct {
	db           store.DB
	chainID      string
	replicaID    string
	now          func() core.Millis
	metrics      *metrics.Baseline
	logger       *slog.Logger
	denialRate   float64
	denialBurst  float64
	denialNow    func() time.Time
	denialMu     sync.Mutex
	denialTokens float64
	denialAt     time.Time
}

// NewWriter 构造审计写入器；未指定 ChainID 时生成 UUIDv7，ReplicaID 不得为空。
func NewWriter(db store.DB, opts WriterOptions) (*Writer, error) {
	if db == nil {
		return nil, errors.New("audit: nil db")
	}
	replicaID := strings.TrimSpace(opts.ReplicaID)
	if replicaID == "" {
		return nil, errors.New("audit: empty replica id")
	}
	chainID := strings.TrimSpace(opts.ChainID)
	if chainID == "" {
		u, err := core.NewUUIDv7()
		if err != nil {
			return nil, fmt.Errorf("audit: generate chain id: %w", err)
		}
		chainID = u.String()
	}
	now := opts.Now
	if now == nil {
		now = core.NowMillis
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(discardWriter{}, nil))
	}
	rate := opts.ObjectDenialMaxRate
	if rate <= 0 && !opts.DisableObjectDenialDrop {
		rate = DefaultObjectDenialMaxRate
	}
	burst := opts.ObjectDenialBurst
	if rate > 0 && burst <= 0 {
		burst = rate
	}
	denialNow := opts.ObjectDenialNow
	if denialNow == nil {
		denialNow = time.Now
	}
	return &Writer{
		db:           db,
		chainID:      chainID,
		replicaID:    replicaID,
		now:          now,
		metrics:      opts.Metrics,
		logger:       logger,
		denialRate:   rate,
		denialBurst:  burst,
		denialNow:    denialNow,
		denialTokens: burst,
		denialAt:     denialNow(),
	}, nil
}

type discardWriter struct{}

func (discardWriter) Write(p []byte) (int, error) { return len(p), nil }

// ChainID 返回本写入器注册的链标识。
func (w *Writer) ChainID() string { return w.chainID }

// ReplicaID 返回本写入器的副本标识。
func (w *Writer) ReplicaID() string { return w.replicaID }

// AppendTx 在调用方已有的数据库事务中追加一条审计行（与业务变更同事务、同提交/回滚）。
// 本方法不记成功指标；事务真正提交成功后由 Writer.Commit（或调用方提交后显式
// RecordCommitted）计数，回滚与提交失败绝不计 success（fail-closed）。
func (w *Writer) AppendTx(ctx context.Context, tx store.Tx, entry Entry) (string, error) {
	if tx == nil {
		return "", ErrInvalidEntry
	}
	return w.append(ctx, tx, entry)
}

// Commit 提交包含 AppendTx 业务审计的事务，并仅在提交成功后记一次 success 指标；
// 提交失败记一次 failure 指标并返回原始错误。业务调用方应以本方法替代直接 tx.Commit。
func (w *Writer) Commit(ctx context.Context, tx store.Tx) error {
	if tx == nil {
		return errors.New("audit: nil transaction")
	}
	if err := tx.Commit(ctx); err != nil {
		if w.metrics != nil {
			w.metrics.AuditWrites.Inc("failure")
		}
		w.logger.Error("audit transaction commit failed",
			"event", "audit.write_failed", "phase", "commit",
			"error_class", errorClass(err), "chain_id", w.chainID,
		)
		return err
	}
	if w.metrics != nil {
		w.metrics.AuditWrites.Inc("success")
	}
	return nil
}

// WithTx 在单一事务中执行 fn 提供的 AppendTx 写入，成功提交后记一次 success，
// fn 返回错误或提交失败时回滚且不记 success。
func (w *Writer) WithTx(ctx context.Context, fn func(append func(Entry) (string, error)) error) error {
	if w == nil || w.db == nil {
		return ErrInvalidEntry
	}
	tx, err := w.db.Begin(ctx, nil)
	if err != nil {
		w.recordFailure(Entry{}, "begin", err)
		return err
	}
	appendFn := func(entry Entry) (string, error) {
		return w.AppendTx(ctx, tx, entry)
	}
	if err := fn(appendFn); err != nil {
		_ = tx.Rollback(ctx)
		return err
	}
	return w.Commit(ctx, tx)
}

// Record 以独立事务同步写入一条安全事件。
// 成功指标仅在事务提交成功后增加一次；失败返回错误（网关据此 fail-closed 返回 503），
// 并记不可采样 ERROR 日志与 failure 指标。
func (w *Writer) Record(ctx context.Context, entry Entry) (string, error) {
	if w == nil || w.db == nil {
		if w != nil && w.metrics != nil {
			w.metrics.AuditDropped.Inc("sink_unavailable")
		}
		return "", ErrInvalidEntry
	}
	if dropped, err := w.checkDrop(entry); err != nil {
		return "", err
	} else if dropped {
		return "", nil // 按有界丢弃策略显式丢弃，不视为写入失败
	}
	tx, err := w.db.Begin(ctx, nil)
	if err != nil {
		w.recordFailure(entry, "begin", err)
		return "", err
	}
	id, appendErr := w.append(ctx, tx, entry)
	if appendErr != nil {
		_ = tx.Rollback(ctx)
		w.recordFailure(entry, "append", appendErr)
		return "", appendErr
	}
	if commitErr := tx.Commit(ctx); commitErr != nil {
		w.recordFailure(entry, "commit", commitErr)
		return "", commitErr
	}
	if w.metrics != nil {
		w.metrics.AuditWrites.Inc("success")
	}
	return id, nil
}

// RecordSecurityEvent 将网关安全事件映射并同步落库；返回行 ID。
func (w *Writer) RecordSecurityEvent(ctx context.Context, ev httpx.AuditEvent, info httpx.ClientInfo) (string, error) {
	return w.Record(ctx, MapGateEvent(ev, info))
}

func (w *Writer) checkDrop(entry Entry) (bool, error) {
	if w.denialRate <= 0 || entry.Action != string(ActionObjectDenied) {
		return false, nil
	}
	w.denialMu.Lock()
	defer w.denialMu.Unlock()
	now := w.denialNow()
	elapsed := now.Sub(w.denialAt).Seconds()
	if elapsed > 0 {
		w.denialTokens = min(w.denialBurst, w.denialTokens+elapsed*w.denialRate)
		w.denialAt = now
	}
	if w.denialTokens < 1 {
		if w.metrics != nil {
			w.metrics.AuditDropped.Inc("object_denial_flood")
		}
		return true, nil
	}
	w.denialTokens--
	return false, nil
}

func (w *Writer) recordFailure(entry Entry, phase string, err error) {
	if w.metrics != nil {
		w.metrics.AuditWrites.Inc("failure")
	}
	w.logger.Error("audit write failed; failing closed",
		"event", "audit.write_failed",
		"phase", phase,
		"error_class", errorClass(err),
		"action", entry.Action,
		"chain_id", w.chainID,
	)
}

func errorClass(err error) string {
	switch {
	case errors.Is(err, ErrChainConflict):
		return "chain_conflict"
	case errors.Is(err, ErrInvalidEntry):
		return "invalid_entry"
	case errors.Is(err, store.ErrNoRows), errors.Is(err, sql.ErrNoRows):
		return "chain_missing"
	default:
		return "storage_error"
	}
}

// append 仅在事务内写审计行，不触碰成功指标，也不持有进程内链互斥锁。
// 数据库行锁顺序固定为 audit_chains(chain_id) → audit_logs(chain_id, chain_seq)，
// 保证同一事务多次追加与并发事务不会锁反转。
func (w *Writer) append(ctx context.Context, tx store.Tx, entry Entry) (string, error) {
	clean, err := w.prepare(entry)
	if err != nil {
		if w.metrics != nil {
			w.metrics.AuditDropped.Inc("invalid_entry")
		}
		return "", err
	}

	if err := w.ensureChain(ctx, tx, clean.createdAt); err != nil {
		return "", err
	}
	lockSuffix := ""
	if w.db.Dialect() == store.DialectPostgres {
		lockSuffix = " FOR UPDATE"
	}
	var lastSeq int64
	if err := tx.QueryRow(ctx,
		`SELECT last_seq FROM audit_chains WHERE chain_id = ?`+lockSuffix, w.chainID,
	).Scan(&lastSeq); err != nil {
		return "", fmt.Errorf("audit: lock chain seq: %w", err)
	}
	seq := lastSeq + 1
	prevHash := GenesisPrevHash
	if lastSeq > 0 {
		if err := tx.QueryRow(ctx,
			`SELECT row_hash FROM audit_logs WHERE chain_id = ? AND chain_seq = ?`, w.chainID, lastSeq,
		).Scan(&prevHash); err != nil {
			return "", fmt.Errorf("audit: load previous row hash: %w", err)
		}
	}

	res, err := tx.Exec(ctx,
		`UPDATE audit_chains SET last_seq = ?, updated_at = ? WHERE chain_id = ? AND last_seq = ?`,
		seq, clean.createdAt, w.chainID, lastSeq,
	)
	if err != nil {
		return "", fmt.Errorf("audit: advance chain seq: %w", err)
	}
	if affected, err := res.RowsAffected(); err != nil || affected != 1 {
		return "", ErrChainConflict
	}

	rowHash := computeRowHash(clean.id, w.chainID, seq, prevHash, clean)
	_, err = tx.Exec(ctx,
		`INSERT INTO audit_logs (
			id, chain_id, chain_seq, prev_hash, row_hash,
			occurred_at, created_at, action, severity, outcome,
			actor_type, actor_id, team_id, env_id,
			resource_type, resource_id, details, request_id
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		clean.id, w.chainID, seq, prevHash, rowHash,
		clean.occurredAt, clean.createdAt, clean.action, clean.severity, clean.outcome,
		clean.actorType, clean.actorID, clean.teamID, clean.envID,
		clean.resourceType, clean.resourceID, clean.details, clean.requestID,
	)
	if err != nil {
		return "", fmt.Errorf("audit: insert log row: %w", err)
	}
	return clean.id, nil
}

type preparedEntry struct {
	id           string
	occurredAt   int64
	createdAt    int64
	action       string
	severity     string
	outcome      string
	actorType    string
	actorID      any
	teamID       any
	envID        any
	resourceType string
	resourceID   string
	details      string
	requestID    string
}

func (w *Writer) prepare(entry Entry) (preparedEntry, error) {
	if !ValidAction(entry.Action) {
		return preparedEntry{}, fmt.Errorf("%w: unknown action", ErrInvalidEntry)
	}
	meta := actionMetaByAction[Action(entry.Action)]
	severity := entry.Severity
	if severity == "" {
		severity = meta.Severity
	}
	if !validSeverity(severity) {
		return preparedEntry{}, fmt.Errorf("%w: invalid severity", ErrInvalidEntry)
	}
	outcome := entry.Outcome
	if outcome == "" {
		outcome = meta.Outcome
	}
	if !validOutcome(outcome) {
		return preparedEntry{}, fmt.Errorf("%w: invalid outcome", ErrInvalidEntry)
	}
	actorType := entry.ActorType
	if actorType == "" {
		actorType = ActorAnonymous
	}
	if !validActorType(actorType) {
		return preparedEntry{}, fmt.Errorf("%w: invalid actor_type", ErrInvalidEntry)
	}
	resourceType := entry.ResourceType
	if resourceType == "" {
		resourceType = string(meta.ResourceType)
	}
	if !ValidResourceType(resourceType) {
		return preparedEntry{}, fmt.Errorf("%w: invalid resource_type", ErrInvalidEntry)
	}
	resourceID := entry.ResourceID
	if resourceType == "" && resourceID != "" {
		return preparedEntry{}, fmt.Errorf("%w: resource_id without resource_type", ErrInvalidEntry)
	}
	details, err := MarshalDetails(entry.Details)
	if err != nil {
		return preparedEntry{}, fmt.Errorf("%w: details", ErrInvalidEntry)
	}
	u, err := core.NewUUIDv7()
	if err != nil {
		return preparedEntry{}, fmt.Errorf("audit: generate id: %w", err)
	}
	id := u.String()
	now := int64(w.now())
	occurredAt := int64(entry.OccurredAt)
	if occurredAt <= 0 {
		occurredAt = now
	}
	requestID := SanitizeString(entry.RequestID)
	if len(requestID) > 128 {
		requestID = requestID[:128]
	}
	return preparedEntry{
		id:           id,
		occurredAt:   occurredAt,
		createdAt:    now,
		action:       entry.Action,
		severity:     severity,
		outcome:      outcome,
		actorType:    actorType,
		actorID:      nullableString(entry.ActorID),
		teamID:       nullableString(entry.TeamID),
		envID:        nullableString(entry.EnvID),
		resourceType: resourceType,
		resourceID:   resourceID,
		details:      details,
		requestID:    requestID,
	}, nil
}

func nullableString(p *string) any {
	if p == nil || *p == "" {
		return nil
	}
	return strings.TrimSpace(*p)
}

func (w *Writer) ensureChain(ctx context.Context, tx store.Tx, now int64) error {
	_, err := tx.Exec(ctx,
		`INSERT INTO audit_chains (chain_id, replica_id, last_seq, pruned_through_seq, created_at, updated_at)
		 VALUES (?, ?, 0, 0, ?, ?) ON CONFLICT (chain_id) DO NOTHING`,
		w.chainID, w.replicaID, now, now,
	)
	if err != nil {
		return fmt.Errorf("audit: ensure chain: %w", err)
	}
	return nil
}

// computeRowHash 按 ADR 0013 计算规范行哈希：
// SHA-256(规范字段长度前缀串联（含 id）+ "\x00" + prev_hash) 的小写十六进制。
// 字段按固定顺序以长度前缀编码，避免分隔符歧义；id 纳入覆盖以检测主键篡改。
func computeRowHash(id, chainID string, seq int64, prevHash string, p preparedEntry) string {
	var b strings.Builder
	fields := []string{
		id, chainID, fmt.Sprintf("%d", seq),
		fmt.Sprintf("%d", p.occurredAt), fmt.Sprintf("%d", p.createdAt),
		p.action, p.severity, p.outcome, p.actorType,
		stringOrEmpty(p.actorID), stringOrEmpty(p.teamID), stringOrEmpty(p.envID),
		p.resourceType, p.resourceID, p.details, p.requestID,
	}
	for _, f := range fields {
		fmt.Fprintf(&b, "%d:%s|", len(f), f)
	}
	b.WriteByte(0)
	b.WriteString(prevHash)
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

// VerifyRowHash 按 ADR 0013 规范串重算给定审计行的 row_hash（供完整性校验与测试使用）。
func VerifyRowHash(item LogDTO) bool {
	details, err := MarshalDetails(item.Details)
	if err != nil {
		return false
	}
	p := preparedEntry{
		id:           item.ID,
		occurredAt:   int64(item.OccurredAt),
		createdAt:    int64(item.CreatedAt),
		action:       item.Action,
		severity:     item.Severity,
		outcome:      item.Outcome,
		actorType:    item.ActorType,
		actorID:      nullableString(item.ActorID),
		teamID:       nullableString(item.TeamID),
		envID:        nullableString(item.EnvID),
		resourceType: item.ResourceType,
		resourceID:   item.ResourceID,
		details:      details,
		requestID:    item.RequestID,
	}
	return computeRowHash(item.ID, item.ChainID, item.ChainSeq, item.PrevHash, p) == item.RowHash
}

func stringOrEmpty(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func validSeverity(s string) bool {
	switch s {
	case SeverityDebug, SeverityInfo, SeverityWarning, SeverityError, SeverityCritical:
		return true
	default:
		return false
	}
}

func validOutcome(s string) bool {
	switch s {
	case OutcomeSuccess, OutcomeFailure, OutcomeDenied, OutcomeError:
		return true
	default:
		return false
	}
}

func validActorType(s string) bool {
	switch s {
	case ActorUser, ActorAPIKey, ActorAgent, ActorSystem, ActorAnonymous:
		return true
	default:
		return false
	}
}

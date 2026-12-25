// Package ha 实现数据库租约选主（leader_leases）与副本心跳登记（replicas）。
//
// 约定（ADR 0007/0008/0015/0027）：
//   - PostgreSQL 上使用 leader_leases 与递增 term 围栏；获取/续约/释放均为事务内
//     条件更新，比较与时间戳默认使用数据库时间（store.CurrentMillisExpr）。
//   - 仅 worker/all 且副本登记存活（心跳未超过 15s、非 draining/left）的进程参选；
//     无 leader 时单例维护暂停；续约失败立即取消维护上下文并让位。
//   - SQLite 单进程不竞争多副本租约：本地单实例逻辑始终为 leader（term=1），不写
//     leader_leases；存在 HA/角色拆分信号时构造 fail-closed（ErrHAUnsupportedOnSQLite）。
//   - replicas 每 5s 心跳、15s 未更新视为失联；时间比较使用数据库时间。
package ha

import (
	"context"
	"errors"
	"time"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/store"
)

// 常用默认值与哨兵错误。
const (
	DefaultLeaseName       = "maintenance"
	DefaultLeaseTTL        = 30 * time.Second
	DefaultRenewInterval   = 10 * time.Second
	DefaultAcquireInterval = time.Second
)

var (
	ErrLeaseHeld           = errors.New("ha: lease held by another holder")
	ErrLeaseLost           = errors.New("ha: lease lost")
	ErrInvalidLease        = errors.New("ha: invalid lease")
	ErrHAUnsupportedSQLite = errors.New("ha: HA leader election is not supported on SQLite")
	ErrReplicaGone         = errors.New("ha: replica not found or left")
)

// Lease 是 leader_leases 中的一条数据库租约。
type Lease struct {
	Name       string
	HolderID   string
	Term       int64
	AcquiredAt core.Millis
	RenewedAt  core.Millis
	ExpiresAt  core.Millis
}

// LeaseOption 配置 LeaseStore。
type LeaseOption func(*LeaseStore)

// WithLeaseClock 注入测试时钟；未注入时使用数据库时间。
func WithLeaseClock(now func() time.Time) LeaseOption {
	return func(s *LeaseStore) { s.clock = now }
}

// LeaseStore 是 leader_leases 的双方言读写实现（业务选主策略见 Manager）。
type LeaseStore struct {
	db    store.DB
	clock func() time.Time
}

// NewLeaseStore 构造保存数据库租约原语的 LeaseStore。
func NewLeaseStore(db store.DB, opts ...LeaseOption) (*LeaseStore, error) {
	if db == nil {
		return nil, errors.New("ha: nil database")
	}
	d := db.Dialect()
	if d != store.DialectSQLite && d != store.DialectPostgres {
		return nil, ErrHAUnsupportedSQLite
	}
	s := &LeaseStore{db: db}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s, nil
}

type queryRower interface {
	QueryRow(ctx context.Context, query string, args ...any) store.Row
}

func (s *LeaseStore) now(ctx context.Context, q queryRower) (int64, error) {
	if s.clock != nil {
		return s.clock().UTC().UnixMilli(), nil
	}
	var now int64
	if err := q.QueryRow(ctx, "SELECT "+store.CurrentMillisExpr(s.db.Dialect())).Scan(&now); err != nil {
		return 0, err
	}
	return now, nil
}

func validLeaseIdent(s string) bool {
	if s == "" || len(s) > 128 {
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

// Acquire 尝试获取租约。租约空闲/过期时取得并返回租约；过期接管会递增 term；
// 同一持有者持有效租约时返回现有 term；被其他持有者占用返回 ErrLeaseHeld。
func (s *LeaseStore) Acquire(ctx context.Context, name, holderID string, ttl time.Duration) (Lease, error) {
	if !validLeaseIdent(name) || !validLeaseIdent(holderID) || ttl <= 0 {
		return Lease{}, ErrInvalidLease
	}
	var lastErr error
	for attempt := 0; attempt < 8; attempt++ {
		lease, err := s.acquireOnce(ctx, name, holderID, ttl)
		if err == nil {
			return lease, nil
		}
		if !errors.Is(err, errRetryAcquire) {
			return Lease{}, err
		}
		lastErr = err
	}
	if lastErr != nil {
		return Lease{}, ErrLeaseHeld
	}
	return Lease{}, ErrLeaseHeld
}

var errRetryAcquire = errors.New("ha: retry lease acquire")

func (s *LeaseStore) acquireOnce(ctx context.Context, name, holderID string, ttl time.Duration) (Lease, error) {
	tx, err := s.db.Begin(ctx, nil)
	if err != nil {
		return Lease{}, err
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(context.Background())
		}
	}()
	nowMs, err := s.now(ctx, tx)
	if err != nil {
		return Lease{}, err
	}
	selectQuery := `SELECT holder_id, term, acquired_at, renewed_at, expires_at FROM leader_leases WHERE name = ?`
	if s.db.Dialect() == store.DialectPostgres {
		selectQuery += " FOR UPDATE"
	}
	var current Lease
	current.Name = name
	err = tx.QueryRow(ctx, selectQuery, name).Scan(&current.HolderID, &current.Term, &current.AcquiredAt, &current.RenewedAt, &current.ExpiresAt)
	expiresMs := core.Millis(nowMs + ttl.Milliseconds())
	if errors.Is(err, store.ErrNoRows) {
		var acquired, renewed, expires int64
		err := tx.QueryRow(ctx, `INSERT INTO leader_leases
			(name, holder_id, term, acquired_at, renewed_at, expires_at, created_at, updated_at)
			VALUES (?, ?, 1, ?, ?, ?, ?, ?)
			ON CONFLICT (name) DO NOTHING
			RETURNING acquired_at, renewed_at, expires_at`,
			name, holderID, nowMs, nowMs, int64(expiresMs), nowMs, nowMs,
		).Scan(&acquired, &renewed, &expires)
		if errors.Is(err, store.ErrNoRows) {
			return Lease{}, errRetryAcquire
		}
		if err != nil {
			return Lease{}, err
		}
		if err := tx.Commit(ctx); err != nil {
			return Lease{}, err
		}
		committed = true
		return Lease{
			Name: name, HolderID: holderID, Term: 1,
			AcquiredAt: core.Millis(acquired), RenewedAt: core.Millis(renewed), ExpiresAt: core.Millis(expires),
		}, nil
	}
	if err != nil {
		return Lease{}, err
	}
	if int64(current.ExpiresAt) > nowMs {
		if current.HolderID == holderID {
			if err := tx.Rollback(ctx); err != nil {
				return Lease{}, err
			}
			committed = true
			return current, nil
		}
		return Lease{}, ErrLeaseHeld
	}
	newTerm := current.Term + 1
	var acquired, renewed, expires int64
	if err := tx.QueryRow(ctx, `UPDATE leader_leases
		SET holder_id = ?, term = ?, acquired_at = ?, renewed_at = ?, expires_at = ?, updated_at = ?
		WHERE name = ?
		RETURNING acquired_at, renewed_at, expires_at`,
		holderID, newTerm, nowMs, nowMs, int64(expiresMs), nowMs, name,
	).Scan(&acquired, &renewed, &expires); err != nil {
		return Lease{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Lease{}, err
	}
	committed = true
	return Lease{
		Name: name, HolderID: holderID, Term: newTerm,
		AcquiredAt: core.Millis(acquired), RenewedAt: core.Millis(renewed), ExpiresAt: core.Millis(expires),
	}, nil
}

// Renew 以 (name, holder_id, term) 条件续约；租约已过期/被接管返回 ErrLeaseLost。
func (s *LeaseStore) Renew(ctx context.Context, lease Lease, ttl time.Duration) (Lease, error) {
	if !validLeaseIdent(lease.Name) || !validLeaseIdent(lease.HolderID) || lease.Term < 1 || ttl <= 0 {
		return Lease{}, ErrInvalidLease
	}
	nowMs, err := s.now(ctx, s.db)
	if err != nil {
		return Lease{}, err
	}
	expiresMs := nowMs + ttl.Milliseconds()
	res, err := s.db.Exec(ctx, `UPDATE leader_leases
		SET renewed_at = ?, expires_at = ?, updated_at = ?
		WHERE name = ? AND holder_id = ? AND term = ? AND expires_at > ?`,
		nowMs, expiresMs, nowMs, lease.Name, lease.HolderID, lease.Term, nowMs)
	if err != nil {
		return Lease{}, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return Lease{}, err
	}
	if affected == 0 {
		return Lease{}, ErrLeaseLost
	}
	lease.RenewedAt = core.Millis(nowMs)
	lease.ExpiresAt = core.Millis(expiresMs)
	return lease, nil
}

// Release 以 (name, holder_id, term) 条件释放租约：将 expires_at 置为当前时间并
// 保留行与 term，使下一次获取递增 term（优雅让位，接管无需等待 TTL）。
func (s *LeaseStore) Release(ctx context.Context, lease Lease) error {
	if !validLeaseIdent(lease.Name) || !validLeaseIdent(lease.HolderID) || lease.Term < 1 {
		return ErrInvalidLease
	}
	nowMs, err := s.now(ctx, s.db)
	if err != nil {
		return err
	}
	res, err := s.db.Exec(ctx, `UPDATE leader_leases
		SET renewed_at = ?, expires_at = ?, updated_at = ?
		WHERE name = ? AND holder_id = ? AND term = ? AND expires_at > ?`,
		nowMs, nowMs, nowMs, lease.Name, lease.HolderID, lease.Term, nowMs)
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
	return nil
}

// Get 读取当前租约；不存在返回 store.ErrNoRows。
func (s *LeaseStore) Get(ctx context.Context, name string) (Lease, error) {
	var lease Lease
	err := s.db.QueryRow(ctx, `SELECT name, holder_id, term, acquired_at, renewed_at, expires_at
		FROM leader_leases WHERE name = ?`, name).Scan(
		&lease.Name, &lease.HolderID, &lease.Term, &lease.AcquiredAt, &lease.RenewedAt, &lease.ExpiresAt,
	)
	if err != nil {
		return Lease{}, err
	}
	return lease, nil
}

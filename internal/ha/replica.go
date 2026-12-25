package ha

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/imleafz/containix/internal/config"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/store"
)

const (
	// ReplicaHeartbeatInterval 是副本心跳间隔（5s）。
	ReplicaHeartbeatInterval = 5 * time.Second
	// ReplicaStaleAfter 是副本失联阈值（15s）。
	ReplicaStaleAfter = 15 * time.Second
)

const (
	ReplicaActive   = "active"
	ReplicaDraining = "draining"
	ReplicaLeft     = "left"
)

// Replica 是 replicas 表中的副本登记与心跳状态。
type Replica struct {
	ID          string
	Role        config.Role
	InternalURL string
	State       string
	StartedAt   core.Millis
	HeartbeatAt core.Millis
	DrainingAt  core.Millis
	LeftAt      core.Millis
	CreatedAt   core.Millis
	UpdatedAt   core.Millis
}

// RegisterInput 是副本注册输入；ID 为空时生成 UUIDv7。
type RegisterInput struct {
	ID          string
	Role        config.Role
	InternalURL string
}

// ReplicaOption 配置 ReplicaRegistry。
type ReplicaOption func(*ReplicaRegistry)

// WithReplicaClock 注入测试时钟；未注入时使用数据库时间。
func WithReplicaClock(now func() time.Time) ReplicaOption {
	return func(r *ReplicaRegistry) { r.clock = now }
}

// WithReplicaStaleAfter 覆盖失联阈值（默认 15s，测试可缩短）。
func WithReplicaStaleAfter(d time.Duration) ReplicaOption {
	return func(r *ReplicaRegistry) {
		if d > 0 {
			r.staleAfter = d
		}
	}
}

// ReplicaRegistry 管理 replicas 表登记、心跳、排空/离开状态与失联回收。
type ReplicaRegistry struct {
	db         store.DB
	clock      func() time.Time
	staleAfter time.Duration
}

// NewReplicaRegistry 构造副本登记表访问层。
func NewReplicaRegistry(db store.DB, opts ...ReplicaOption) (*ReplicaRegistry, error) {
	if db == nil {
		return nil, errors.New("ha: nil database")
	}
	d := db.Dialect()
	if d != store.DialectSQLite && d != store.DialectPostgres {
		return nil, ErrHAUnsupportedSQLite
	}
	r := &ReplicaRegistry{db: db, staleAfter: ReplicaStaleAfter}
	for _, opt := range opts {
		if opt != nil {
			opt(r)
		}
	}
	return r, nil
}

func (r *ReplicaRegistry) now(ctx context.Context, q queryRower) (int64, error) {
	if r.clock != nil {
		return r.clock().UTC().UnixMilli(), nil
	}
	var now int64
	if err := q.QueryRow(ctx, "SELECT "+store.CurrentMillisExpr(r.db.Dialect())).Scan(&now); err != nil {
		return 0, err
	}
	return now, nil
}

// Register 登记新副本为 active 并写入初始心跳。
func (r *ReplicaRegistry) Register(ctx context.Context, in RegisterInput) (Replica, error) {
	if in.Role != config.RoleAPI && in.Role != config.RoleWorker && in.Role != config.RoleAll {
		return Replica{}, errors.New("ha: invalid replica role")
	}
	if len(in.InternalURL) > 2048 {
		return Replica{}, errors.New("ha: internal_url too long")
	}
	id := in.ID
	if id == "" {
		u, err := core.NewUUIDv7()
		if err != nil {
			return Replica{}, err
		}
		id = u.String()
	} else if !core.ValidateUUIDv7(id) {
		return Replica{}, errors.New("ha: invalid replica id")
	}
	nowMs, err := r.now(ctx, r.db)
	if err != nil {
		return Replica{}, err
	}
	row := r.db.QueryRow(ctx, `INSERT INTO replicas
		(id, role, internal_url, state, started_at, heartbeat_at, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		RETURNING id, role, internal_url, state, started_at, heartbeat_at, draining_at, left_at, created_at, updated_at`,
		id, string(in.Role), in.InternalURL, ReplicaActive, nowMs, nowMs, nowMs, nowMs)
	return scanReplica(row)
}

// Heartbeat 刷新存活心跳；副本不存在或已 left 返回 ErrReplicaGone。
func (r *ReplicaRegistry) Heartbeat(ctx context.Context, id string) (Replica, error) {
	nowMs, err := r.now(ctx, r.db)
	if err != nil {
		return Replica{}, err
	}
	row := r.db.QueryRow(ctx, `UPDATE replicas
		SET heartbeat_at = ?, updated_at = ?
		WHERE id = ? AND state <> ?
		RETURNING id, role, internal_url, state, started_at, heartbeat_at, draining_at, left_at, created_at, updated_at`,
		nowMs, nowMs, id, ReplicaLeft)
	rep, err := scanReplica(row)
	if errors.Is(err, store.ErrNoRows) {
		return Replica{}, ErrReplicaGone
	}
	return rep, err
}

// MarkDraining 将副本标记为 draining（保留心跳与 draining_at），幂等。
func (r *ReplicaRegistry) MarkDraining(ctx context.Context, id string) (Replica, error) {
	nowMs, err := r.now(ctx, r.db)
	if err != nil {
		return Replica{}, err
	}
	row := r.db.QueryRow(ctx, `UPDATE replicas
		SET state = ?, draining_at = COALESCE(draining_at, ?), heartbeat_at = ?, updated_at = ?
		WHERE id = ? AND state IN (?, ?)
		RETURNING id, role, internal_url, state, started_at, heartbeat_at, draining_at, left_at, created_at, updated_at`,
		ReplicaDraining, nowMs, nowMs, nowMs, id, ReplicaActive, ReplicaDraining)
	rep, err := scanReplica(row)
	if errors.Is(err, store.ErrNoRows) {
		return Replica{}, ErrReplicaGone
	}
	return rep, err
}

// MarkLeft 将副本标记为 left（保留行供审计/观测），幂等。
func (r *ReplicaRegistry) MarkLeft(ctx context.Context, id string) (Replica, error) {
	nowMs, err := r.now(ctx, r.db)
	if err != nil {
		return Replica{}, err
	}
	row := r.db.QueryRow(ctx, `UPDATE replicas
		SET state = ?, left_at = COALESCE(left_at, ?), updated_at = ?
		WHERE id = ?
		RETURNING id, role, internal_url, state, started_at, heartbeat_at, draining_at, left_at, created_at, updated_at`,
		ReplicaLeft, nowMs, nowMs, id)
	rep, err := scanReplica(row)
	if errors.Is(err, store.ErrNoRows) {
		return Replica{}, ErrReplicaGone
	}
	return rep, err
}

// Get 读取单副本登记。
func (r *ReplicaRegistry) Get(ctx context.Context, id string) (Replica, error) {
	row := r.db.QueryRow(ctx, `SELECT id, role, internal_url, state, started_at, heartbeat_at, draining_at, left_at, created_at, updated_at
		FROM replicas WHERE id = ?`, id)
	return scanReplica(row)
}

// Rejoin 将已被失联回收为 left 的本副本重新激活为 active（清除 draining_at/left_at
// 并刷新心跳），供心跳循环在 ErrReplicaGone 时自愈；行不存在或非 left 返回 ErrReplicaGone。
func (r *ReplicaRegistry) Rejoin(ctx context.Context, id string) (Replica, error) {
	nowMs, err := r.now(ctx, r.db)
	if err != nil {
		return Replica{}, err
	}
	row := r.db.QueryRow(ctx, `UPDATE replicas
		SET state = ?, draining_at = NULL, left_at = NULL, heartbeat_at = ?, updated_at = ?
		WHERE id = ? AND state = ?
		RETURNING id, role, internal_url, state, started_at, heartbeat_at, draining_at, left_at, created_at, updated_at`,
		ReplicaActive, nowMs, nowMs, id, ReplicaLeft)
	rep, err := scanReplica(row)
	if errors.Is(err, store.ErrNoRows) {
		return Replica{}, ErrReplicaGone
	}
	return rep, err
}

// IsAlive 报告副本是否处于 active 且心跳未超过失联阈值。
func (r *ReplicaRegistry) IsAlive(ctx context.Context, id string) (bool, error) {
	nowMs, err := r.now(ctx, r.db)
	if err != nil {
		return false, err
	}
	var count int64
	err = r.db.QueryRow(ctx, `SELECT COUNT(*) FROM replicas
		WHERE id = ? AND state = ? AND heartbeat_at > ?`,
		id, ReplicaActive, nowMs-r.staleAfter.Milliseconds()).Scan(&count)
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

// ListAlive 返回存活且 active 的副本（按 id 升序）。
func (r *ReplicaRegistry) ListAlive(ctx context.Context) ([]Replica, error) {
	nowMs, err := r.now(ctx, r.db)
	if err != nil {
		return nil, err
	}
	rows, err := r.db.Query(ctx, `SELECT id, role, internal_url, state, started_at, heartbeat_at, draining_at, left_at, created_at, updated_at
		FROM replicas WHERE state = ? AND heartbeat_at > ? ORDER BY id ASC`,
		ReplicaActive, nowMs-r.staleAfter.Milliseconds())
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Replica
	for rows.Next() {
		rep, err := scanReplica(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rep)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// ReapStale 将心跳过期的 active/draining 副本标记为 left，返回回收行数。
func (r *ReplicaRegistry) ReapStale(ctx context.Context) (int64, error) {
	nowMs, err := r.now(ctx, r.db)
	if err != nil {
		return 0, err
	}
	res, err := r.db.Exec(ctx, `UPDATE replicas
		SET state = ?, left_at = COALESCE(left_at, ?), updated_at = ?
		WHERE state IN (?, ?) AND heartbeat_at <= ?`,
		ReplicaLeft, nowMs, nowMs, ReplicaActive, ReplicaDraining, nowMs-r.staleAfter.Milliseconds())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// RunReplicaHeartbeat 周期刷新副本心跳，直到 ctx 取消；心跳遇 ErrReplicaGone
// （例如长暂停期间被 leader 回收为 left）时尝试 Rejoin 自愈，失败或其他错误通过
// onError 报告并继续。interval<=0 时使用 ReplicaHeartbeatInterval（5s）。
func (r *ReplicaRegistry) RunReplicaHeartbeat(ctx context.Context, id string, interval time.Duration, onError func(error)) {
	if interval <= 0 {
		interval = ReplicaHeartbeatInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := r.Heartbeat(ctx, id); err != nil && ctx.Err() == nil {
				if errors.Is(err, ErrReplicaGone) {
					if _, rejoinErr := r.Rejoin(ctx, id); rejoinErr == nil {
						continue
					}
				}
				if onError != nil {
					onError(err)
				}
			}
		}
	}
}

type replicaScanner interface {
	Scan(dest ...any) error
}

func scanReplica(row replicaScanner) (Replica, error) {
	var rep Replica
	var role, state string
	var id, internalURL string
	var started, heartbeat, created, updated int64
	var draining, left sql.NullInt64
	if err := row.Scan(&id, &role, &internalURL, &state, &started, &heartbeat, &draining, &left, &created, &updated); err != nil {
		return Replica{}, err
	}
	rep.ID = id
	rep.Role = config.Role(role)
	rep.InternalURL = internalURL
	rep.State = state
	rep.StartedAt = core.Millis(started)
	rep.HeartbeatAt = core.Millis(heartbeat)
	if draining.Valid {
		rep.DrainingAt = core.Millis(draining.Int64)
	}
	if left.Valid {
		rep.LeftAt = core.Millis(left.Int64)
	}
	rep.CreatedAt = core.Millis(created)
	rep.UpdatedAt = core.Millis(updated)
	return rep, nil
}

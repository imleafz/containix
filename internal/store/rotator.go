package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"

	"github.com/imleafz/containix/internal/crypto"
)

var rotationIdentifierPattern = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

// StoreRotationBackend 使用 store.DB 实现 crypto.RotationBackend：
// 每行在单行事务内读取当前信封并以旧信封字符串做 CAS 条件更新。
type StoreRotationBackend struct {
	db DB
}

var _ crypto.RotationBackend = (*StoreRotationBackend)(nil)

// NewStoreRotationBackend 构造基于 store.DB 的重加密后端。
func NewStoreRotationBackend(db DB) *StoreRotationBackend {
	return &StoreRotationBackend{db: db}
}

// NewRotator 构造使用 store.DB 的重加密器（未指定 targets 时覆盖全部可写
// *_encrypted 列；只读 stacks.git_auth 不在默认目标内）。
func NewRotator(db DB, suite *crypto.Suite, targets ...crypto.RotationTarget) (*crypto.EnvelopeRotator, error) {
	if db == nil {
		return nil, errors.New("store: rotation database is required")
	}
	return crypto.NewEnvelopeRotator(suite, NewStoreRotationBackend(db), targets...)
}

func validateSQLRotationTarget(target crypto.RotationTarget) error {
	if !rotationIdentifierPattern.MatchString(target.Table) ||
		!rotationIdentifierPattern.MatchString(target.Column) ||
		!rotationIdentifierPattern.MatchString(target.PrimaryKey) {
		return errors.New("store: rotation target identifiers must be lowercase snake_case")
	}
	if crypto.IsReadOnlyEncryptedColumn(target.Table, target.Column) || target.ReadOnly {
		return fmt.Errorf("store: rotation target %s.%s is read-only", target.Table, target.Column)
	}
	return nil
}

func (b *StoreRotationBackend) ensureReady() error {
	if b == nil || b.db == nil {
		return errors.New("store: rotation backend is not configured")
	}
	return nil
}

// ListBatch 按主键升序读取 pk > afterPK 且加密列非 NULL 的至多 limit 行。
func (b *StoreRotationBackend) ListBatch(ctx context.Context, target crypto.RotationTarget, afterPK string, limit int) ([]crypto.RotationRow, error) {
	if err := b.ensureReady(); err != nil {
		return nil, err
	}
	if err := validateSQLRotationTarget(target); err != nil {
		return nil, err
	}
	if limit <= 0 {
		return nil, errors.New("store: rotation batch limit must be positive")
	}
	query := "SELECT " + target.PrimaryKey + ", " + target.Column +
		" FROM " + target.Table +
		" WHERE " + target.Column + " IS NOT NULL AND " + target.PrimaryKey + " > ?" +
		" ORDER BY " + target.PrimaryKey + " ASC LIMIT ?"
	rows, err := b.db.Query(ctx, query, afterPK, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]crypto.RotationRow, 0, limit)
	for rows.Next() {
		var pk, envelope string
		if err := rows.Scan(&pk, &envelope); err != nil {
			return nil, err
		}
		out = append(out, crypto.RotationRow{PrimaryKey: pk, Envelope: envelope})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	return out, nil
}

// WithRow 在单行事务内读取当前值并执行回调；写路径以旧信封字符串做 CAS
// UPDATE ... WHERE pk=? AND column=?，影响 1 行提交，0 行返回 RotationRowConflict
// 并回滚，绝不用旧明文覆盖新值。
func (b *StoreRotationBackend) WithRow(ctx context.Context, target crypto.RotationTarget, pk string, readOnly bool, fn func(current string, found bool) (newEnvelope string, write bool, err error)) (crypto.RotationRowResult, error) {
	if err := b.ensureReady(); err != nil {
		return crypto.RotationRowUnchanged, err
	}
	if err := validateSQLRotationTarget(target); err != nil {
		return crypto.RotationRowUnchanged, err
	}
	if fn == nil {
		return crypto.RotationRowUnchanged, errors.New("store: rotation row callback is required")
	}
	tx, err := b.db.Begin(ctx, &TxOptions{ReadOnly: readOnly})
	if err != nil {
		return crypto.RotationRowUnchanged, err
	}
	defer func() { _ = tx.Rollback(context.Background()) }()

	selectSQL := "SELECT " + target.Column + " FROM " + target.Table + " WHERE " + target.PrimaryKey + " = ?"
	if !readOnly && b.db.Dialect() == DialectPostgres {
		selectSQL += " FOR UPDATE"
	}
	var value sql.NullString
	found := true
	if err := tx.QueryRow(ctx, selectSQL, pk).Scan(&value); err != nil {
		if errors.Is(err, ErrNoRows) {
			found = false
		} else {
			return crypto.RotationRowUnchanged, err
		}
	}
	current := ""
	if found {
		if !value.Valid {
			found = false
		} else {
			current = value.String
		}
	}
	newEnvelope, write, err := fn(current, found)
	if err != nil {
		return crypto.RotationRowUnchanged, err
	}
	if !write {
		return crypto.RotationRowUnchanged, nil
	}
	if readOnly {
		return crypto.RotationRowUnchanged, errors.New("store: cannot write envelope during read-only rotation")
	}
	if !found {
		return crypto.RotationRowUnchanged, errors.New("store: rotation row disappeared before update")
	}
	updateSQL := "UPDATE " + target.Table + " SET " + target.Column + " = ? WHERE " + target.PrimaryKey + " = ? AND " + target.Column + " = ?"
	res, err := tx.Exec(ctx, updateSQL, newEnvelope, pk, current)
	if err != nil {
		return crypto.RotationRowUnchanged, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return crypto.RotationRowUnchanged, err
	}
	switch affected {
	case 0:
		// 并发修改/已被其他任务重加密：回滚并交由上层重试，不覆盖新值。
		return crypto.RotationRowConflict, nil
	case 1:
		if err := tx.Commit(ctx); err != nil {
			return crypto.RotationRowUnchanged, err
		}
		return crypto.RotationRowUpdated, nil
	default:
		return crypto.RotationRowUnchanged, fmt.Errorf("store: unexpected rotation update row count %d", affected)
	}
}

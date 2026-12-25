package store

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Dialect 标识 Store 使用的数据库方言。
type Dialect string

const (
	DialectSQLite   Dialect = "sqlite"
	DialectPostgres Dialect = "postgres"
)

// 哨兵错误用于稳定区分生命周期、模式初始化与查询语义失败。
var (
	ErrClosed               = errors.New("store: closed")
	ErrTxDone               = errors.New("store: transaction already committed or rolled back")
	ErrNoRows               = errors.New("store: no rows in result set")
	ErrUnsupportedDialect   = errors.New("store: unsupported dialect")
	ErrSQLiteMemoryDatabase = errors.New("store: sqlite database must be a file, not :memory: or an in-memory URI")
	ErrProcessLocked        = errors.New("store: database directory lock is already held")
	ErrInvalidPostgresDSN   = errors.New("store: invalid postgres DSN")
	ErrUnknownTables        = errors.New("store: database contains unknown tables or objects")
	ErrSchemaMetaMissing    = errors.New("store: schema_meta is missing")
	ErrSchemaMetaInvalid    = errors.New("store: schema_meta is invalid")
	ErrSchemaIncomplete     = errors.New("store: schema is incomplete")
	ErrSchemaMismatch       = errors.New("store: schema fingerprint does not match the embedded initial schema")
	ErrSQLiteConfiguration  = errors.New("store: sqlite required PRAGMA configuration was not applied")
	ErrPostgresOnly         = errors.New("store: operation requires PostgreSQL")
)

// ErrorKind 是跨方言归一化后的数据库错误类别。
type ErrorKind string

const (
	KindUniqueViolation     ErrorKind = "unique_violation"
	KindForeignKeyViolation ErrorKind = "foreign_key_violation"
	KindCheckViolation      ErrorKind = "check_violation"
	KindNotNullViolation    ErrorKind = "not_null_violation"
	KindConstraintViolation ErrorKind = "constraint_violation"
	KindConflict            ErrorKind = "conflict"
	KindUnavailable         ErrorKind = "unavailable"
	KindOther               ErrorKind = "other"
)

// Error 是归一化后的数据库错误；Error() 不包含原始 SQL、参数值或驱动消息，
// 只包含类别与 schema 元数据（表/列/约束名），Cause 保留给内部日志与 errors.Unwrap。
type Error struct {
	Kind       ErrorKind
	Code       string
	Table      string
	Column     string
	Constraint string
	Cause      error
}

// 归一化错误哨兵；可用 errors.Is(err, ErrUniqueViolation) 等判断。
var (
	ErrUniqueViolation     error = &Error{Kind: KindUniqueViolation}
	ErrForeignKeyViolation error = &Error{Kind: KindForeignKeyViolation}
	ErrCheckViolation      error = &Error{Kind: KindCheckViolation}
	ErrNotNullViolation    error = &Error{Kind: KindNotNullViolation}
	ErrConstraintViolation error = &Error{Kind: KindConstraintViolation}
	ErrConflict            error = &Error{Kind: KindConflict}
	ErrUnavailable         error = &Error{Kind: KindUnavailable}
)

func (e *Error) Error() string {
	if e == nil {
		return "<nil>"
	}
	kind := e.Kind
	if kind == "" {
		kind = KindOther
	}
	msg := "store: " + string(kind)
	var parts []string
	if e.Table != "" {
		parts = append(parts, "table="+e.Table)
	}
	if e.Column != "" {
		parts = append(parts, "column="+e.Column)
	}
	if e.Constraint != "" {
		parts = append(parts, "constraint="+e.Constraint)
	}
	if e.Code != "" {
		parts = append(parts, "code="+e.Code)
	}
	if len(parts) > 0 {
		msg += " (" + strings.Join(parts, ", ") + ")"
	}
	return msg
}

// Unwrap 返回底层驱动错误，供内部日志/诊断使用；不得直接作为 API 响应。
func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

// Is 使错误可与类别哨兵（如 ErrUniqueViolation）比较。
func (e *Error) Is(target error) bool {
	if e == nil || target == nil {
		return false
	}
	t, ok := target.(*Error)
	if !ok || t == nil {
		return false
	}
	if e.Kind != t.Kind {
		return false
	}
	if t.Code == "" && t.Table == "" && t.Column == "" && t.Constraint == "" {
		return true
	}
	return e.Code == t.Code && e.Table == t.Table && e.Column == t.Column && e.Constraint == t.Constraint
}

// Retryable 报告该错误是否属于可重试的并发冲突（序列化失败/死锁/锁不可用）。
func (e *Error) Retryable() bool {
	return e != nil && e.Kind == KindConflict
}

// ErrorKindOf 返回错误链中的归一化类别；非归一化错误返回空字符串。
func ErrorKindOf(err error) ErrorKind {
	var e *Error
	if errors.As(err, &e) && e != nil {
		return e.Kind
	}
	return ""
}

// AsError 从错误链中取出归一化错误。
func AsError(err error) (*Error, bool) {
	var e *Error
	if errors.As(err, &e) && e != nil {
		return e, true
	}
	return nil, false
}

func isKnownError(err error) bool {
	if err == nil {
		return true
	}
	var e *Error
	if errors.As(err, &e) && e != nil {
		return true
	}
	for _, sentinel := range []error{
		ErrClosed, ErrTxDone, ErrNoRows, ErrUnsupportedDialect, ErrSQLiteMemoryDatabase,
		ErrProcessLocked, ErrInvalidPostgresDSN, ErrUnknownTables, ErrSchemaMetaMissing,
		ErrSchemaMetaInvalid, ErrSchemaIncomplete, ErrSchemaMismatch, ErrSQLiteConfiguration,
		ErrPostgresOnly,
	} {
		if errors.Is(err, sentinel) {
			return true
		}
	}
	return false
}

func normalizeCommonError(err error) error {
	if err == nil {
		return nil
	}
	if isKnownError(err) {
		return err
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	if errors.Is(err, sql.ErrNoRows) || errors.Is(err, pgx.ErrNoRows) {
		return ErrNoRows
	}
	if errors.Is(err, sql.ErrTxDone) || errors.Is(err, pgx.ErrTxClosed) {
		return ErrTxDone
	}
	return nil
}

func normalizeSQLiteError(err error) error {
	if err == nil {
		return nil
	}
	if common := normalizeCommonError(err); common != nil {
		return common
	}
	e := classifySQLiteError(err)
	if e != nil {
		return e
	}
	return &Error{Kind: KindOther, Cause: err}
}

func normalizePostgresError(err error) error {
	if err == nil {
		return nil
	}
	if common := normalizeCommonError(err); common != nil {
		return common
	}
	if e := classifyPostgresError(err); e != nil {
		return e
	}
	var connectErr *pgconn.ConnectError
	var connectionErr *pgconn.ConnectionError
	var netErr net.Error
	if errors.As(err, &connectErr) || errors.As(err, &connectionErr) || errors.As(err, &netErr) {
		return &Error{Kind: KindUnavailable, Cause: err}
	}
	return &Error{Kind: KindOther, Cause: err}
}

// classifyPostgresError maps PostgreSQL SQLSTATE and constraint metadata.
// Exposed internally for unit tests of conflict/unavailable mapping.
func classifyPostgresError(err error) *Error {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr == nil {
		return nil
	}
	e := &Error{
		Code:       pgErr.Code,
		Table:      pgErr.TableName,
		Column:     pgErr.ColumnName,
		Constraint: pgErr.ConstraintName,
		Cause:      err,
	}
	switch pgErr.Code {
	case "23505":
		e.Kind = KindUniqueViolation
	case "23503":
		e.Kind = KindForeignKeyViolation
	case "23514":
		e.Kind = KindCheckViolation
	case "23502":
		e.Kind = KindNotNullViolation
	case "40001", "40P01", "55P03":
		e.Kind = KindConflict
	case "08000", "08003", "08006", "08001", "08004", "57P01", "57P02", "57P03":
		e.Kind = KindUnavailable
	default:
		if strings.HasPrefix(pgErr.Code, "23") {
			e.Kind = KindConstraintViolation
		} else {
			e.Kind = KindOther
		}
	}
	return e
}

// SQLite extended result codes (https://www.sqlite.org/rescode.html).
const (
	sqliteBusy                 = 5
	sqliteLocked               = 6
	sqliteConstraint           = 19
	sqliteConstraintNotNull    = 19 | (5 << 8)
	sqliteConstraintPrimary    = 19 | (6 << 8)
	sqliteConstraintUnique     = 19 | (8 << 8)
	sqliteConstraintRowID      = 19 | (9 << 8)
	sqliteConstraintCheck      = 19 | (1 << 8)
	sqliteConstraintForeignKey = 19 | (3 << 8)
)

func classifySQLiteError(err error) *Error {
	code, ok := sqliteErrorCode(err)
	if !ok {
		return nil
	}
	e := &Error{Code: strconv.Itoa(code), Cause: err}
	switch code {
	case sqliteConstraintUnique, sqliteConstraintPrimary, sqliteConstraintRowID:
		e.Kind = KindUniqueViolation
		if constraint, table, column := parseSQLiteConstraintTarget(err.Error()); constraint != "" {
			e.Constraint, e.Table, e.Column = constraint, table, column
		}
	case sqliteConstraintForeignKey:
		e.Kind = KindForeignKeyViolation
	case sqliteConstraintCheck:
		e.Kind = KindCheckViolation
	case sqliteConstraintNotNull:
		e.Kind = KindNotNullViolation
		if constraint, table, column := parseSQLiteConstraintTarget(err.Error()); constraint != "" {
			e.Constraint, e.Table, e.Column = constraint, table, column
		}
	case sqliteBusy, sqliteLocked:
		e.Kind = KindConflict
	case sqliteConstraint:
		e.Kind = KindConstraintViolation
	default:
		e.Kind = KindOther
	}
	return e
}

func parseSQLiteConstraintTarget(msg string) (constraint, table, column string) {
	const markers = "constraint failed: "
	idx := strings.Index(msg, markers)
	if idx < 0 {
		return "", "", ""
	}
	rest := msg[idx+len(markers):]
	// Strip trailing " (NNNN)" code suffix.
	if suffix := strings.LastIndex(rest, " ("); suffix >= 0 && strings.HasSuffix(rest, ")") {
		rest = rest[:suffix]
	}
	for _, prefix := range []string{
		"UNIQUE constraint failed: ",
		"PRIMARY KEY constraint failed: ",
		"NOT NULL constraint failed: ",
	} {
		if strings.HasPrefix(rest, prefix) {
			target := strings.TrimSpace(strings.TrimPrefix(rest, prefix))
			if target == "" {
				return "", "", ""
			}
			target = strings.TrimSuffix(target, ".")
			// 复合目标（如 "t.a, t.b"）保留完整 Constraint 字符串；仅单个 table.column 时填 Table/Column。
			if strings.Contains(target, ",") {
				return target, "", ""
			}
			dot := strings.IndexByte(target, '.')
			if dot <= 0 || dot == len(target)-1 || strings.Contains(target[dot+1:], ".") {
				return target, "", ""
			}
			return target, target[:dot], target[dot+1:]
		}
	}
	return "", "", ""
}

func sqliteErrorCode(err error) (int, bool) {
	type coded interface{ Code() int }
	var c coded
	if errors.As(err, &c) && c != nil {
		return c.Code(), true
	}
	return 0, false
}

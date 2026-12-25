package store

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/imleafz/containix/schema"
)

// InitialSchemaName 是单初始 schema 在 schema_meta.schema_name 中的固定标识。
const InitialSchemaName = schema.InitialSchemaName

// Dialect 返回 Store 使用的数据库方言。
func (s *Store) Dialect() Dialect {
	if s == nil {
		return ""
	}
	return s.dialect
}

// DB 是业务包与后台组件使用的双方言数据库抽象。
// SQL 参数占位符统一写作 '?'（PostgreSQL 实现会绑定为 $1..$n）。
type DB interface {
	Dialect() Dialect
	Exec(ctx context.Context, query string, args ...any) (Result, error)
	Query(ctx context.Context, query string, args ...any) (Rows, error)
	QueryRow(ctx context.Context, query string, args ...any) Row
	Begin(ctx context.Context, opts *TxOptions) (Tx, error)
	Ping(ctx context.Context) error
	Close() error
}

// TxOptions 控制事务属性；默认读写事务。
// SQLite 读写事务使用 BEGIN IMMEDIATE，只读事务使用延迟 BEGIN。
type TxOptions struct {
	ReadOnly bool
}

// Tx 是数据库事务；Commit/Rollback 后再次操作返回 ErrTxDone。
type Tx interface {
	Exec(ctx context.Context, query string, args ...any) (Result, error)
	Query(ctx context.Context, query string, args ...any) (Rows, error)
	QueryRow(ctx context.Context, query string, args ...any) Row
	Commit(ctx context.Context) error
	Rollback(ctx context.Context) error
}

// Result 是 Exec 的结果。
type Result interface {
	RowsAffected() (int64, error)
}

// Rows 是查询结果游标；调用方必须读取完毕后 Close。
type Rows interface {
	Next() bool
	Scan(dest ...any) error
	Err() error
	Close() error
	Columns() ([]string, error)
}

// Row 是单行查询结果。
type Row interface {
	Scan(dest ...any) error
}

// 常用数据库文件/锁文件名，与部署基线一致。
const (
	SQLiteDatabaseFileName = "containix.db"
	SQLiteLockFileName     = "containix.lock"
)

// SQLiteDatabasePath 返回 <DATA_DIR>/containix.db。
func SQLiteDatabasePath(dataDir string) string {
	return filepath.Join(dataDir, SQLiteDatabaseFileName)
}

// Store 是 DB 的双方言实现，同时提供单初始 schema 初始化与指纹校验。
type Store struct {
	dialect Dialect

	db   *sql.DB
	pool *pgxpool.Pool

	closed    atomic.Bool
	closeOnce sync.Once
	closeErr  error

	lockFile    *os.File
	ownsLock    bool
	registryKey string
}

// Open 按方言打开 Store。
// SQLite 的 target 是本地数据库文件路径；PostgreSQL 的 target 是 postgres:// DSN。
func Open(ctx context.Context, dialect Dialect, target string, opts ...Option) (*Store, error) {
	switch dialect {
	case DialectSQLite:
		return OpenSQLite(ctx, target, opts...)
	case DialectPostgres:
		return OpenPostgres(ctx, target, opts...)
	default:
		return nil, ErrUnsupportedDialect
	}
}

func (s *Store) ensureOpen() error {
	if s == nil || s.closed.Load() {
		return ErrClosed
	}
	return nil
}

// Exec 执行不返回行的语句。
func (s *Store) Exec(ctx context.Context, query string, args ...any) (Result, error) {
	if err := s.ensureOpen(); err != nil {
		return nil, err
	}
	if s.dialect == DialectSQLite {
		return s.sqliteExec(ctx, query, args...)
	}
	return s.postgresExec(ctx, query, args...)
}

// Query 执行查询并返回游标。
func (s *Store) Query(ctx context.Context, query string, args ...any) (Rows, error) {
	if err := s.ensureOpen(); err != nil {
		return nil, err
	}
	if s.dialect == DialectSQLite {
		return s.sqliteQuery(ctx, query, args...)
	}
	return s.postgresQuery(ctx, query, args...)
}

// QueryRow 执行返回至多一行的查询；无行时 Scan 返回 ErrNoRows。
func (s *Store) QueryRow(ctx context.Context, query string, args ...any) Row {
	if err := s.ensureOpen(); err != nil {
		return errorRow{err: err}
	}
	if s.dialect == DialectSQLite {
		return s.sqliteQueryRow(ctx, query, args...)
	}
	return s.postgresQueryRow(ctx, query, args...)
}

// Begin 开启事务。写事务必须通过 Commit/Rollback 结束。
func (s *Store) Begin(ctx context.Context, opts *TxOptions) (Tx, error) {
	if err := s.ensureOpen(); err != nil {
		return nil, err
	}
	if s.dialect == DialectSQLite {
		return s.sqliteBegin(ctx, opts)
	}
	return s.postgresBegin(ctx, opts)
}

// Ping 检查数据库连通性。
func (s *Store) Ping(ctx context.Context) error {
	if err := s.ensureOpen(); err != nil {
		return err
	}
	if s.dialect == DialectSQLite {
		if err := s.db.PingContext(ctx); err != nil {
			return normalizeSQLiteError(err)
		}
		return nil
	}
	if err := s.pool.Ping(ctx); err != nil {
		return normalizePostgresError(err)
	}
	return nil
}

// Close 关闭连接池/数据库并释放进程锁与进程内注册；重复调用是幂等的。
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	s.closed.Store(true)
	s.closeOnce.Do(func() {
		var firstErr error
		if s.db != nil {
			if err := s.db.Close(); err != nil {
				firstErr = err
			}
		}
		if s.pool != nil {
			s.pool.Close()
		}
		if s.ownsLock && s.lockFile != nil {
			if err := releaseLockFile(s.lockFile); err != nil && firstErr == nil {
				firstErr = err
			}
			s.lockFile = nil
		}
		if s.registryKey != "" {
			unregisterLockKey(s.registryKey)
		}
		s.closeErr = firstErr
	})
	return s.closeErr
}

// Option 配置 Store 打开参数。
type Option func(*openOptions) error

type errorRow struct {
	err error
}

func (r errorRow) Scan(_ ...any) error { return r.err }

var _ DB = (*Store)(nil)

type openOptions struct {
	lockFile       *os.File
	maxConns       int32
	minConns       int32
	connectTimeout time.Duration
	pingTimeout    time.Duration
}

const (
	defaultMaxConns       = 10
	defaultConnectTimeout = 5 * time.Second
	defaultPingTimeout    = 5 * time.Second
)

func defaultOpenOptions() openOptions {
	return openOptions{
		maxConns:       defaultMaxConns,
		minConns:       0,
		connectTimeout: defaultConnectTimeout,
		pingTimeout:    defaultPingTimeout,
	}
}

func resolveOptions(opts []Option) (openOptions, error) {
	o := defaultOpenOptions()
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if err := opt(&o); err != nil {
			return openOptions{}, err
		}
	}
	if o.maxConns <= 0 {
		return openOptions{}, optionError("max connections must be positive")
	}
	if o.minConns < 0 || o.minConns > o.maxConns {
		return openOptions{}, optionError("min connections must be between 0 and max connections")
	}
	if o.connectTimeout <= 0 || o.pingTimeout <= 0 {
		return openOptions{}, optionError("timeouts must be positive")
	}
	return o, nil
}

type optionError string

func (e optionError) Error() string { return "store: invalid option: " + string(e) }

// WithHeldLockFile 声明调用方已持有与 SQLite 数据目录相同的进程锁（#38 配置锁交接）。
// Store 不会释放该文件描述符。
func WithHeldLockFile(f *os.File) Option {
	return func(o *openOptions) error {
		if f == nil {
			return optionError("held lock file must not be nil")
		}
		o.lockFile = f
		return nil
	}
}

// WithMaxConns 设置 PostgreSQL 连接池最大连接数（默认 10）。
func WithMaxConns(n int32) Option {
	return func(o *openOptions) error { o.maxConns = n; return nil }
}

// WithMinConns 设置 PostgreSQL 连接池最小连接数（默认 0）。
func WithMinConns(n int32) Option {
	return func(o *openOptions) error { o.minConns = n; return nil }
}

// WithConnectTimeout 设置 PostgreSQL 连接超时与 SQLite 打开探活超时（默认 5s）。
func WithConnectTimeout(d time.Duration) Option {
	return func(o *openOptions) error { o.connectTimeout = d; return nil }
}

// WithPingTimeout 设置打开阶段 Ping 与连接池健康检查超时（默认 5s）。
func WithPingTimeout(d time.Duration) Option {
	return func(o *openOptions) error { o.pingTimeout = d; return nil }
}

package store

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	postgresMaxConnLifetime = time.Hour
	postgresMaxConnIdleTime = 30 * time.Minute
	postgresHealthPeriod    = time.Minute
)

func validatePostgresDSN(dsn string) error {
	if strings.TrimSpace(dsn) == "" {
		return fmt.Errorf("%w: connection string is empty", ErrInvalidPostgresDSN)
	}
	u, err := url.Parse(dsn)
	if err != nil || u.Opaque != "" || (u.Scheme != "postgres" && u.Scheme != "postgresql") || u.Host == "" {
		return fmt.Errorf("%w: must be a postgres:// or postgresql:// URL", ErrInvalidPostgresDSN)
	}
	return nil
}

// OpenPostgres 解析 CONTAINIX_DATABASE_URL DSN，按超时与连接池上限建立 pgxpool，
// 并在打开阶段执行带超时的 Ping；错误信息不回显 DSN 或口令。
func OpenPostgres(ctx context.Context, dsn string, opts ...Option) (*Store, error) {
	o, err := resolveOptions(opts)
	if err != nil {
		return nil, err
	}
	if err := validatePostgresDSN(dsn); err != nil {
		return nil, err
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot parse connection string", ErrInvalidPostgresDSN)
	}
	cfg.MaxConns = o.maxConns
	cfg.MinConns = o.minConns
	cfg.MaxConnLifetime = postgresMaxConnLifetime
	cfg.MaxConnIdleTime = postgresMaxConnIdleTime
	cfg.HealthCheckPeriod = postgresHealthPeriod
	cfg.PingTimeout = o.pingTimeout
	cfg.ConnConfig.ConnectTimeout = o.connectTimeout
	if cfg.ConnConfig.RuntimeParams == nil {
		cfg.ConnConfig.RuntimeParams = make(map[string]string)
	}
	if _, exists := cfg.ConnConfig.RuntimeParams["application_name"]; !exists {
		cfg.ConnConfig.RuntimeParams["application_name"] = "containix"
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, normalizePostgresError(err)
	}
	pingCtx, cancel := context.WithTimeout(ctx, o.pingTimeout)
	defer cancel()
	if err := pool.Ping(pingCtx); err != nil {
		pool.Close()
		return nil, normalizePostgresError(err)
	}
	return &Store{dialect: DialectPostgres, pool: pool}, nil
}

func (s *Store) postgresExec(ctx context.Context, query string, args ...any) (Result, error) {
	tag, err := s.pool.Exec(ctx, rebind(query), args...)
	if err != nil {
		return nil, normalizePostgresError(err)
	}
	return pgResult{tag: tag}, nil
}

func (s *Store) postgresQuery(ctx context.Context, query string, args ...any) (Rows, error) {
	rows, err := s.pool.Query(ctx, rebind(query), args...)
	if err != nil {
		return nil, normalizePostgresError(err)
	}
	return &pgRows{rows: rows}, nil
}

func (s *Store) postgresQueryRow(ctx context.Context, query string, args ...any) Row {
	return pgRow{row: s.pool.QueryRow(ctx, rebind(query), args...)}
}

func (s *Store) postgresBegin(ctx context.Context, opts *TxOptions) (Tx, error) {
	txOpts := pgx.TxOptions{}
	if opts != nil && opts.ReadOnly {
		txOpts.AccessMode = pgx.ReadOnly
	}
	tx, err := s.pool.BeginTx(ctx, txOpts)
	if err != nil {
		return nil, normalizePostgresError(err)
	}
	return &pgTx{tx: tx}, nil
}

type pgResult struct {
	tag pgconn.CommandTag
}

func (r pgResult) RowsAffected() (int64, error) {
	return r.tag.RowsAffected(), nil
}

type pgRow struct {
	row pgx.Row
}

func (r pgRow) Scan(dest ...any) error {
	if err := r.row.Scan(dest...); err != nil {
		return normalizePostgresError(err)
	}
	return nil
}

type pgRows struct {
	rows pgx.Rows
}

func (r *pgRows) Next() bool { return r.rows.Next() }

func (r *pgRows) Scan(dest ...any) error {
	if err := r.rows.Scan(dest...); err != nil {
		return normalizePostgresError(err)
	}
	return nil
}

func (r *pgRows) Err() error { return normalizePostgresError(r.rows.Err()) }

func (r *pgRows) Close() error {
	r.rows.Close()
	return nil
}

func (r *pgRows) Columns() ([]string, error) {
	fds := r.rows.FieldDescriptions()
	cols := make([]string, len(fds))
	for i, fd := range fds {
		cols[i] = fd.Name
	}
	return cols, nil
}

type pgTx struct {
	tx pgx.Tx
}

func (tx *pgTx) Exec(ctx context.Context, query string, args ...any) (Result, error) {
	tag, err := tx.tx.Exec(ctx, rebind(query), args...)
	if err != nil {
		return nil, normalizePostgresError(err)
	}
	return pgResult{tag: tag}, nil
}

func (tx *pgTx) Query(ctx context.Context, query string, args ...any) (Rows, error) {
	rows, err := tx.tx.Query(ctx, rebind(query), args...)
	if err != nil {
		return nil, normalizePostgresError(err)
	}
	return &pgRows{rows: rows}, nil
}

func (tx *pgTx) QueryRow(ctx context.Context, query string, args ...any) Row {
	return pgRow{row: tx.tx.QueryRow(ctx, rebind(query), args...)}
}

func (tx *pgTx) Commit(ctx context.Context) error {
	return normalizePostgresError(tx.tx.Commit(ctx))
}

func (tx *pgTx) Rollback(ctx context.Context) error {
	return normalizePostgresError(tx.tx.Rollback(ctx))
}

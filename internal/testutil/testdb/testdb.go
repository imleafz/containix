// Package testdb 为双方言测试提供隔离的 SQLite 临时文件库与 PostgreSQL
// 独立 schema 辅助（PostgreSQL 需要 CONTAINIX_TEST_POSTGRES_DSN；未设置时跳过）。
//
// 约定：
//   - SQLite 始终使用 t.TempDir() 下的临时文件路径（禁止 :memory:），保持 WAL、
//     共享内存与进程锁语义与生产一致；测试结束由 testing 包清理目录。
//   - PostgreSQL 每个测试在独立随机 schema 内运行（search_path 绑定），清理时
//     DROP SCHEMA ... CASCADE；并发测试互不共享表状态。
//   - 每个辅助都通过 testing.TB 注册清理，不泄漏连接或 schema。
package testdb

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/imleafz/containix/internal/store"
)

var errInvalidPostgresDSN = errors.New("invalid postgres DSN")

// PostgresDSNEnv 是 PostgreSQL 测试连接串的环境变量名。
const PostgresDSNEnv = "CONTAINIX_TEST_POSTGRES_DSN"

// TestSchemaPrefix 是测试创建 PostgreSQL schema 的固定前缀，便于清理与识别。
const TestSchemaPrefix = "containix_test_"

// DB 描述一个隔离测试数据库目标。
type DB struct {
	Dialect    store.Dialect
	SQLitePath string

	pgAdminDSN string
	pgSchema   string
	pgDSN      string
}

// PostgresConfigured 报告是否设置了 PostgreSQL 测试 DSN。
func PostgresConfigured() bool {
	return strings.TrimSpace(os.Getenv(PostgresDSNEnv)) != ""
}

// SQLite 创建 t.TempDir() 下的临时文件库（禁止 :memory:）。
func SQLite(t testing.TB) *DB {
	t.Helper()
	return &DB{
		Dialect:    store.DialectSQLite,
		SQLitePath: filepath.Join(t.TempDir(), "containix.db"),
	}
}

// Postgres 在 CONTAINIX_TEST_POSTGRES_DSN 指向的 PostgreSQL 上创建独立随机 schema；
// 未设置环境变量时跳过当前测试并在清理时 DROP SCHEMA CASCADE。
func Postgres(t testing.TB) *DB {
	t.Helper()
	base := strings.TrimSpace(os.Getenv(PostgresDSNEnv))
	if base == "" {
		t.Skipf("%s not set; run `mise run db-up` and export the DSN (see docs/zh-CN/dev/testing.md)", PostgresDSNEnv)
	}
	u, err := parsePostgresDSN(base)
	if err != nil {
		t.Fatalf("%s is not a valid postgres:// URL", PostgresDSNEnv)
	}
	schema := TestSchemaPrefix + randomSuffix(t)
	adminCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	conn, err := pgx.Connect(adminCtx, base)
	if err != nil {
		t.Fatalf("connect PostgreSQL for test schema setup: %v", err)
	}
	if _, err := conn.Exec(adminCtx, "CREATE SCHEMA "+pgx.Identifier{schema}.Sanitize()); err != nil {
		_ = conn.Close(adminCtx)
		t.Fatalf("create test schema: %v", err)
	}
	_ = conn.Close(adminCtx)
	scoped := *u
	q := scoped.Query()
	q.Set("search_path", schema)
	scoped.RawQuery = q.Encode()
	db := &DB{
		Dialect:    store.DialectPostgres,
		pgAdminDSN: base,
		pgSchema:   schema,
		pgDSN:      scoped.String(),
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		c, err := pgx.Connect(ctx, base)
		if err != nil {
			t.Errorf("cleanup connect PostgreSQL: %v", err)
			return
		}
		defer func() { _ = c.Close(ctx) }()
		if _, err := c.Exec(ctx, "DROP SCHEMA IF EXISTS "+pgx.Identifier{schema}.Sanitize()+" CASCADE"); err != nil {
			t.Errorf("cleanup drop schema %s: %v", schema, err)
		}
	})
	return db
}

func parsePostgresDSN(base string) (*url.URL, error) {
	raw := strings.TrimSpace(base)
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || u.Host == "" {
		if err != nil {
			return nil, err
		}
		return nil, &url.Error{Op: "parse", URL: raw, Err: errInvalidPostgresDSN}
	}
	// 测试隔离依赖独立 schema；必须显式指定非空数据库名（路径段），避免连到默认库。
	if strings.Trim(u.Path, "/") == "" && strings.TrimSpace(u.Query().Get("dbname")) == "" {
		return nil, &url.Error{Op: "parse", URL: raw, Err: errInvalidPostgresDSN}
	}
	return u, nil
}

func randomSuffix(t testing.TB) string {
	t.Helper()
	var random [6]byte
	if _, err := rand.Read(random[:]); err != nil {
		t.Fatalf("random schema name: %v", err)
	}
	return hex.EncodeToString(random[:])
}

// EachDialect 在 SQLite 与 PostgreSQL 上分别运行子测试（PG 未配置时跳过）。
func EachDialect(t *testing.T, fn func(t *testing.T, db *DB)) {
	t.Helper()
	t.Run("sqlite", func(t *testing.T) { fn(t, SQLite(t)) })
	t.Run("postgres", func(t *testing.T) { fn(t, Postgres(t)) })
}

// Open 打开并初始化 schema（Initialize），并在测试结束时关闭 Store。
func (d *DB) Open(t testing.TB, opts ...store.Option) *store.Store {
	t.Helper()
	ctx := context.Background()
	var (
		st  *store.Store
		err error
	)
	switch d.Dialect {
	case store.DialectSQLite:
		st, err = store.OpenSQLite(ctx, d.SQLitePath, opts...)
	case store.DialectPostgres:
		st, err = store.OpenPostgres(ctx, d.pgDSN, opts...)
	default:
		t.Fatalf("unsupported dialect %q", d.Dialect)
	}
	if err != nil {
		t.Fatalf("open %s store: %v", d.Dialect, err)
	}
	if err := st.Initialize(ctx); err != nil {
		_ = st.Close()
		t.Fatalf("initialize %s schema: %v", d.Dialect, err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

// SchemaName 返回已创建的 PostgreSQL schema 名（SQLite 为空）。
func (d *DB) SchemaName() string { return d.pgSchema }

// DSN 返回带 search_path 的 PostgreSQL 测试连接串（SQLite 为空）。
func (d *DB) DSN() string {
	if d.Dialect == store.DialectPostgres {
		return d.pgDSN
	}
	return d.SQLitePath
}

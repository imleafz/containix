package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

const testPostgresDSNEnv = "CONTAINIX_TEST_POSTGRES_DSN"

type testDB struct {
	dialect    Dialect
	sqlitePath string
	pgAdminDSN string
	pgSchema   string
	pgDSN      string
}

func newSQLiteTestDB(t *testing.T) *testDB {
	t.Helper()
	// 显式使用临时文件库，禁止 :memory: 以保持 WAL/锁/共享内存语义一致。
	path := filepath.Join(t.TempDir(), "containix.db")
	return &testDB{dialect: DialectSQLite, sqlitePath: path}
}

func newPostgresTestDB(t *testing.T) *testDB {
	t.Helper()
	base := strings.TrimSpace(os.Getenv(testPostgresDSNEnv))
	if base == "" {
		t.Skipf("%s not set; run `mise run db-up` and export the DSN (see docs/zh-CN/dev/testing.md)", testPostgresDSNEnv)
	}
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || u.Host == "" {
		t.Fatalf("%s is not a valid postgres:// URL", testPostgresDSNEnv)
	}
	var random [6]byte
	if _, err := rand.Read(random[:]); err != nil {
		t.Fatalf("random schema name: %v", err)
	}
	schema := "containix_store_" + hex.EncodeToString(random[:])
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

	db := &testDB{
		dialect:    DialectPostgres,
		pgAdminDSN: base,
		pgSchema:   schema,
	}
	scoped := *u
	q := scoped.Query()
	q.Set("search_path", schema)
	scoped.RawQuery = q.Encode()
	db.pgDSN = scoped.String()

	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		c, err := pgx.Connect(ctx, base)
		if err != nil {
			t.Logf("cleanup connect PostgreSQL: %v", err)
			return
		}
		defer func() { _ = c.Close(ctx) }()
		if _, err := c.Exec(ctx, "DROP SCHEMA IF EXISTS "+pgx.Identifier{schema}.Sanitize()+" CASCADE"); err != nil {
			t.Logf("cleanup drop schema %s: %v", schema, err)
		}
	})
	return db
}

func newTestDB(t *testing.T, dialect Dialect) *testDB {
	t.Helper()
	switch dialect {
	case DialectSQLite:
		return newSQLiteTestDB(t)
	case DialectPostgres:
		return newPostgresTestDB(t)
	default:
		t.Fatalf("unsupported dialect %q", dialect)
		return nil
	}
}

func (db *testDB) open(t *testing.T, opts ...Option) *Store {
	t.Helper()
	ctx := context.Background()
	var (
		store *Store
		err   error
	)
	if db.dialect == DialectSQLite {
		store, err = OpenSQLite(ctx, db.sqlitePath, opts...)
	} else {
		store, err = OpenPostgres(ctx, db.pgDSN, opts...)
	}
	if err != nil {
		t.Fatalf("open %s store: %v", db.dialect, err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func (db *testDB) init(t *testing.T, opts ...Option) *Store {
	t.Helper()
	s := db.open(t, opts...)
	if err := s.Initialize(context.Background()); err != nil {
		t.Fatalf("initialize %s schema: %v", db.dialect, err)
	}
	return s
}

func eachDialect(t *testing.T, fn func(t *testing.T, dialect Dialect)) {
	t.Helper()
	for _, dialect := range []Dialect{DialectSQLite, DialectPostgres} {
		dialect := dialect
		t.Run(string(dialect), func(t *testing.T) {
			fn(t, dialect)
		})
	}
}

func queryInt(t *testing.T, s *Store, query string, args ...any) int64 {
	t.Helper()
	var n int64
	if err := s.QueryRow(context.Background(), query, args...).Scan(&n); err != nil {
		t.Fatalf("query %q: %v", query, err)
	}
	return n
}

func tableExists(t *testing.T, s *Store, name string) bool {
	t.Helper()
	var n int64
	if s.dialect == DialectSQLite {
		n = queryInt(t, s, "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?", name)
	} else {
		n = queryInt(t, s, `SELECT count(*) FROM pg_class c
			JOIN pg_namespace ns ON ns.oid = c.relnamespace
			WHERE ns.nspname = current_schema() AND c.relkind = 'r' AND c.relname = ?`, name)
	}
	return n > 0
}

func indexExists(t *testing.T, s *Store, name string) bool {
	t.Helper()
	var n int64
	if s.dialect == DialectSQLite {
		n = queryInt(t, s, "SELECT count(*) FROM sqlite_master WHERE type = 'index' AND name = ?", name)
	} else {
		n = queryInt(t, s, `SELECT count(*) FROM pg_indexes WHERE schemaname = current_schema() AND indexname = ?`, name)
	}
	return n > 0
}

func explicitTableCount(t *testing.T, s *Store) int64 {
	t.Helper()
	if s.dialect == DialectSQLite {
		return queryInt(t, s, "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")
	}
	return queryInt(t, s, `SELECT count(*) FROM pg_class c
		JOIN pg_namespace ns ON ns.oid = c.relnamespace
		WHERE ns.nspname = current_schema() AND c.relkind = 'r'`)
}

func explicitIndexCount(t *testing.T, s *Store) int64 {
	t.Helper()
	if s.dialect == DialectSQLite {
		return queryInt(t, s, "SELECT count(*) FROM sqlite_master WHERE type = 'index' AND sql IS NOT NULL AND name NOT LIKE 'sqlite_%'")
	}
	return queryInt(t, s, `SELECT count(*) FROM pg_index ix
		JOIN pg_class rel ON rel.oid = ix.indrelid
		JOIN pg_namespace ns ON ns.oid = rel.relnamespace
		WHERE ns.nspname = current_schema() AND rel.relkind = 'r'
		  AND NOT ix.indisprimary
		  AND NOT EXISTS (SELECT 1 FROM pg_constraint c WHERE c.conindid = ix.indexrelid)`)
}

func mustExec(t *testing.T, s *Store, query string, args ...any) Result {
	t.Helper()
	res, err := s.Exec(context.Background(), query, args...)
	if err != nil {
		t.Fatalf("exec %q: %v", query, err)
	}
	return res
}

func mustRollback(t *testing.T, tx Tx) {
	t.Helper()
	if err := tx.Rollback(context.Background()); err != nil {
		t.Fatalf("rollback: %v", err)
	}
}

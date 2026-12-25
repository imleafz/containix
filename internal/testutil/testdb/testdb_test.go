package testdb

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/imleafz/containix/internal/store"
)

func TestParsePostgresDSN(t *testing.T) {
	for _, raw := range []string{
		"postgres://containix:containix@127.0.0.1:55432/containix_test?sslmode=disable",
		"postgresql://user@localhost/db",
		"postgres://user@localhost?dbname=containix_test&sslmode=disable",
	} {
		u, err := parsePostgresDSN(raw)
		if err != nil || u.Host == "" {
			t.Fatalf("parsePostgresDSN(%q) = %v, %v", raw, u, err)
		}
	}
	for _, raw := range []string{"", "mysql://localhost/db", "postgres:///db", "postgres://localhost", "postgres://localhost/", "::bad"} {
		if _, err := parsePostgresDSN(raw); err == nil {
			t.Fatalf("parsePostgresDSN(%q) succeeded, want error", raw)
		}
	}
}

func TestSQLiteUsesIsolatedTempFiles(t *testing.T) {
	first := SQLite(t)
	second := SQLite(t)
	if first.SQLitePath == second.SQLitePath {
		t.Fatalf("two SQLite fixtures share path %q", first.SQLitePath)
	}
	for _, db := range []*DB{first, second} {
		if db.Dialect != store.DialectSQLite {
			t.Fatalf("dialect = %q", db.Dialect)
		}
		if db.SQLitePath == ":memory:" || strings.Contains(db.SQLitePath, "file::memory:") {
			t.Fatalf("SQLite fixture must use temp file, got %q", db.SQLitePath)
		}
		if filepath.Base(db.SQLitePath) != "containix.db" {
			t.Fatalf("unexpected SQLite path %q", db.SQLitePath)
		}
		if db.SchemaName() != "" || db.DSN() != db.SQLitePath {
			t.Fatalf("unexpected sqlite accessors: schema=%q dsn=%q", db.SchemaName(), db.DSN())
		}
		st := db.Open(t)
		if st == nil {
			t.Fatal("Open returned nil store")
		}
		info, err := os.Stat(db.SQLitePath)
		if err != nil || !info.Mode().IsRegular() {
			t.Fatalf("SQLite file %q not regular: %v", db.SQLitePath, err)
		}
		if _, err := os.Stat(db.SQLitePath + "-wal"); err != nil {
			t.Fatalf("SQLite WAL file missing for %q: %v", db.SQLitePath, err)
		}
	}
}

func TestSQLiteTempDirCleanedOnSubtestEnd(t *testing.T) {
	var path string
	t.Run("open", func(t *testing.T) {
		db := SQLite(t)
		path = db.SQLitePath
		db.Open(t)
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("db file missing while test runs: %v", err)
		}
	})
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("temp db file %q still exists after subtest cleanup: %v", path, err)
	}
	if _, err := os.Stat(filepath.Dir(path)); !os.IsNotExist(err) {
		t.Fatalf("temp db dir %q still exists after subtest cleanup: %v", filepath.Dir(path), err)
	}
}

func TestPostgresSkipsWhenDSNMissing(t *testing.T) {
	t.Setenv(PostgresDSNEnv, "  ")
	if PostgresConfigured() {
		t.Fatal("PostgresConfigured() = true with blank DSN")
	}
	if !t.Run("skipped", func(t *testing.T) {
		db := Postgres(t)
		t.Fatalf("Postgres returned %+v without skip", db)
	}) {
		t.Fatal("Postgres with empty DSN must skip, not fail")
	}
}

func TestPostgresInvalidDSNIsRejected(t *testing.T) {
	t.Setenv(PostgresDSNEnv, "not-a-postgres-url")
	if !PostgresConfigured() {
		t.Fatal("PostgresConfigured() should report non-blank DSN present")
	}
	if _, err := parsePostgresDSN(os.Getenv(PostgresDSNEnv)); err == nil {
		t.Fatal("invalid DSN parsed successfully")
	}
}

// TestPostgresIsolationCleanupAndConcurrency 验证并行测试各自获得独立 schema、
// 同名表互不冲突、当前 schema 绑定正确，并在测试完成后全部 DROP。
func TestPostgresIsolationCleanupAndConcurrency(t *testing.T) {
	if !PostgresConfigured() {
		t.Skipf("%s not set; PostgreSQL isolation test skipped", PostgresDSNEnv)
	}
	base := strings.TrimSpace(os.Getenv(PostgresDSNEnv))
	var (
		mu      sync.Mutex
		schemas []string
	)
	t.Cleanup(func() {
		mu.Lock()
		names := append([]string(nil), schemas...)
		mu.Unlock()
		if len(names) == 0 {
			t.Error("no schemas recorded")
			return
		}
		seen := make(map[string]bool, len(names))
		for _, name := range names {
			if seen[name] {
				t.Errorf("duplicate schema name %q", name)
			}
			seen[name] = true
			if !strings.HasPrefix(name, TestSchemaPrefix) {
				t.Errorf("schema %q missing prefix %q", name, TestSchemaPrefix)
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		conn, err := pgx.Connect(ctx, base)
		if err != nil {
			t.Errorf("connect admin for cleanup verification: %v", err)
			return
		}
		defer func() { _ = conn.Close(ctx) }()
		var remaining int
		if err := conn.QueryRow(ctx, "SELECT count(*) FROM pg_namespace WHERE nspname = ANY($1)", names).Scan(&remaining); err != nil {
			t.Errorf("query pg_namespace: %v", err)
			return
		}
		if remaining != 0 {
			t.Errorf("schemas not dropped by cleanup: %d remaining of %v", remaining, names)
		}
	})

	const workers = 4
	for i := 0; i < workers; i++ {
		i := i
		t.Run(fmt.Sprintf("parallel-%d", i), func(t *testing.T) {
			t.Parallel()
			db := Postgres(t)
			if db.Dialect != store.DialectPostgres {
				t.Fatalf("dialect = %q", db.Dialect)
			}
			mu.Lock()
			schemas = append(schemas, db.SchemaName())
			mu.Unlock()

			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			// 先初始化完整 store（要求 schema 干净），再验证同 schema 内的读写隔离。
			st := db.Open(t)
			conn, err := pgx.Connect(ctx, db.DSN())
			if err != nil {
				t.Fatalf("connect isolated schema: %v", err)
			}
			defer func() { _ = conn.Close(ctx) }()
			var current string
			if err := conn.QueryRow(ctx, "SELECT current_schema()").Scan(&current); err != nil {
				t.Fatalf("current_schema: %v", err)
			}
			if current != db.SchemaName() {
				t.Fatalf("current_schema = %q, want %q", current, db.SchemaName())
			}
			// 两个连接复用同一隔离 schema：store 连接与原始 pgx 连接看到同一数据库。
			var probe int
			if err := conn.QueryRow(ctx, "SELECT 1").Scan(&probe); err != nil || probe != 1 {
				t.Fatalf("probe on isolated schema: probe=%d err=%v", probe, err)
			}
			if _, err := conn.Exec(ctx, "CREATE TABLE isolation_marker(id integer PRIMARY KEY, worker integer NOT NULL)"); err != nil {
				t.Fatalf("create marker in own schema: %v", err)
			}
			if _, err := conn.Exec(ctx, "INSERT INTO isolation_marker VALUES (1, $1)", i); err != nil {
				t.Fatalf("insert marker: %v", err)
			}
			var got int
			if err := conn.QueryRow(ctx, "SELECT worker FROM isolation_marker WHERE id = 1").Scan(&got); err != nil {
				t.Fatalf("select marker: %v", err)
			}
			if got != i {
				t.Fatalf("marker worker = %d, want %d", got, i)
			}
			var count int
			if err := conn.QueryRow(ctx, "SELECT count(*) FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = 'isolation_marker'").Scan(&count); err != nil || count != 1 {
				t.Fatalf("marker visibility in current schema: count=%d err=%v", count, err)
			}
			// 主 schema（search_path 之外的 public）不得看到隔离 schema 的表。
			var publicCount int
			if err := conn.QueryRow(ctx, "SELECT count(*) FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'isolation_marker'").Scan(&publicCount); err != nil {
				t.Fatalf("public marker visibility: %v", err)
			}
			if publicCount != 0 {
				t.Fatalf("marker leaked into public schema: %d", publicCount)
			}
			if st == nil {
				t.Fatal("store Open returned nil")
			}
		})
	}
}

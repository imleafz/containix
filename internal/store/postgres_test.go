package store

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestOpenPostgresValidationAndSanitizedErrors(t *testing.T) {
	ctx := context.Background()
	for _, dsn := range []string{
		"",
		"mysql://user:pass@127.0.0.1:3306/db",
		"postgres://",
		"not-a-url",
	} {
		if _, err := OpenPostgres(ctx, dsn); !errors.Is(err, ErrInvalidPostgresDSN) {
			t.Errorf("OpenPostgres(%q) error=%v, want ErrInvalidPostgresDSN", dsn, err)
		}
	}

	for _, opts := range [][]Option{
		{WithMaxConns(0)},
		{WithMinConns(-1)},
		{WithMaxConns(1), WithMinConns(2)},
		{WithPingTimeout(0)},
		{WithConnectTimeout(-time.Second)},
	} {
		_, err := OpenPostgres(ctx, "postgres://user:pass@127.0.0.1:1/db?sslmode=disable", opts...)
		if err == nil || !strings.Contains(err.Error(), "invalid option") {
			t.Errorf("expected invalid option error for %v, got %v", opts, err)
		}
	}

	dsn := "postgres://user:supersecret@127.0.0.1:1/containix_test?sslmode=disable"
	start := time.Now()
	_, err := OpenPostgres(ctx, dsn, WithConnectTimeout(200*time.Millisecond), WithPingTimeout(500*time.Millisecond))
	if err == nil {
		t.Fatal("expected connection failure for unreachable PostgreSQL")
	}
	if strings.Contains(err.Error(), "supersecret") || strings.Contains(err.Error(), "user:") || strings.Contains(err.Error(), "postgres://") {
		t.Fatalf("error leaked DSN/secret: %v", err)
	}
	if errors.Is(err, ErrInvalidPostgresDSN) {
		t.Fatalf("connection failure misclassified as invalid DSN: %v", err)
	}
	if ErrorKindOf(err) != KindUnavailable {
		t.Fatalf("unreachable database kind=%q err=%v, want unavailable", ErrorKindOf(err), err)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("open timeout not honored: %s", time.Since(start))
	}
}

func TestPostgresPoolSettingsAndDSNIsolation(t *testing.T) {
	db := newPostgresTestDB(t)
	s := db.init(t)
	ctx := context.Background()

	var schemaName, appName string
	if err := s.QueryRow(ctx, "SELECT current_schema()").Scan(&schemaName); err != nil {
		t.Fatalf("current_schema: %v", err)
	}
	if schemaName != db.pgSchema {
		t.Fatalf("current_schema=%q, want isolated schema %q", schemaName, db.pgSchema)
	}
	if err := s.QueryRow(ctx, "SELECT current_setting('application_name')").Scan(&appName); err != nil {
		t.Fatalf("application_name: %v", err)
	}
	if appName != "containix" {
		t.Fatalf("application_name=%q, want containix", appName)
	}

	// 独立 schema 的测试数据库互不共享对象。
	other := newPostgresTestDB(t)
	otherStore := other.open(t)
	if err := otherStore.VerifySchema(ctx); !errors.Is(err, ErrSchemaMetaMissing) {
		t.Fatalf("fresh schema VerifySchema error=%v, want ErrSchemaMetaMissing", err)
	}
	if got := explicitTableCount(t, otherStore); got != 0 {
		t.Fatalf("fresh schema table count=%d, want 0", got)
	}
	if err := otherStore.Initialize(ctx); err != nil {
		t.Fatalf("initialize second schema: %v", err)
	}
	if got := queryInt(t, s, "SELECT count(*) FROM schema_meta"); got != 1 {
		t.Fatalf("first schema schema_meta count=%d, want 1", got)
	}
	if got := queryInt(t, otherStore, "SELECT count(*) FROM schema_meta"); got != 1 {
		t.Fatalf("second schema schema_meta count=%d, want 1", got)
	}
}

func TestPostgresPingContextCanceled(t *testing.T) {
	db := newPostgresTestDB(t)
	s := db.open(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.Ping(ctx); err == nil || !errors.Is(err, context.Canceled) {
		// pgx may wrap context.Canceled; errors.Is must still match.
		t.Fatalf("Ping canceled context error=%v", err)
	}
}

func assertSchemaMismatchRejected(t *testing.T, s *Store) {
	t.Helper()
	ctx := context.Background()
	if err := s.VerifySchema(ctx); !errors.Is(err, ErrSchemaMismatch) {
		t.Fatalf("VerifySchema error=%v, want ErrSchemaMismatch", err)
	}
	if err := s.Initialize(ctx); !errors.Is(err, ErrSchemaMismatch) {
		t.Fatalf("Initialize error=%v, want ErrSchemaMismatch", err)
	}
}

func TestPostgresTypeDriftRejected(t *testing.T) {
	cases := []struct {
		name       string
		tamper     string
		column     string
		wantFormat string
	}{
		{
			name:       "bigint to integer keeps integer family",
			tamper:     "ALTER TABLE users ALTER COLUMN session_generation TYPE INTEGER",
			column:     "session_generation",
			wantFormat: "integer",
		},
		{
			name:       "text to varchar keeps text family",
			tamper:     "ALTER TABLE users ALTER COLUMN display_name TYPE VARCHAR(4)",
			column:     "display_name",
			wantFormat: "character varying(4)",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := newPostgresTestDB(t)
			s := db.init(t)
			mustExec(t, s, tc.tamper)
			assertSchemaMismatchRejected(t, s)

			var format string
			if err := s.QueryRow(context.Background(), `SELECT format_type(a.atttypid, a.atttypmod)
				FROM pg_attribute a
				JOIN pg_class c ON c.oid = a.attrelid
				JOIN pg_namespace n ON n.oid = c.relnamespace
				WHERE n.nspname = current_schema() AND c.relname = 'users' AND a.attname = ?`, tc.column).Scan(&format); err != nil {
				t.Fatalf("read tampered column type: %v", err)
			}
			if format != tc.wantFormat {
				t.Fatalf("tampered type was modified to %q, want it left as %q", format, tc.wantFormat)
			}
		})
	}
}

func TestPostgresRejectsUnknownObjects(t *testing.T) {
	cases := []struct {
		name   string
		setup  []string
		expect string
	}{
		{
			name: "function and trigger",
			setup: []string{
				`CREATE FUNCTION alien_trigger_fn() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$`,
				`CREATE TRIGGER alien_trigger BEFORE INSERT ON users FOR EACH ROW EXECUTE FUNCTION alien_trigger_fn()`,
			},
			expect: "trigger:users.alien_trigger",
		},
		{
			name:   "standalone function",
			setup:  []string{`CREATE FUNCTION alien_only() RETURNS integer LANGUAGE sql AS 'SELECT 1'`},
			expect: "function:alien_only",
		},
		{
			name:   "extra sequence",
			setup:  []string{`CREATE SEQUENCE alien_seq`},
			expect: "sequence:alien_seq",
		},
		{
			name:   "extra enum type",
			setup:  []string{`CREATE TYPE alien_enum AS ENUM ('a', 'b')`},
			expect: "type:e:alien_enum",
		},
		{
			name:   "extra composite type",
			setup:  []string{`CREATE TYPE alien_pair AS (a integer, b integer)`},
			expect: "type:c:alien_pair",
		},
		{
			name:   "extra view",
			setup:  []string{`CREATE VIEW alien_view AS SELECT 1 AS one`},
			expect: "relkind:v:alien_view",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := newPostgresTestDB(t)
			s := db.init(t)
			for _, stmt := range tc.setup {
				mustExec(t, s, stmt)
			}
			ctx := context.Background()
			for _, call := range []struct {
				name string
				fn   func() error
			}{
				{"VerifySchema", func() error { return s.VerifySchema(ctx) }},
				{"Initialize", func() error { return s.Initialize(ctx) }},
			} {
				err := call.fn()
				if !errors.Is(err, ErrUnknownTables) {
					t.Fatalf("%s error=%v, want ErrUnknownTables", call.name, err)
				}
				if !strings.Contains(err.Error(), tc.expect) {
					t.Fatalf("%s error=%q, want object %q in error", call.name, err, tc.expect)
				}
			}
		})
	}
}

func TestPostgresConcurrentInitialize(t *testing.T) {
	db := newPostgresTestDB(t)
	const workers = 4
	stores := make([]*Store, workers)
	for i := range stores {
		stores[i] = db.open(t)
	}
	start := make(chan struct{})
	errCh := make(chan error, workers)
	var wg sync.WaitGroup
	for i := range stores {
		wg.Add(1)
		go func(s *Store) {
			defer wg.Done()
			<-start
			errCh <- s.Initialize(context.Background())
		}(stores[i])
	}
	close(start)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatalf("concurrent Initialize: %v", err)
		}
	}
	ctx := context.Background()
	for i, s := range stores {
		if err := s.VerifySchema(ctx); err != nil {
			t.Fatalf("store %d VerifySchema after concurrent initialize: %v", i, err)
		}
		if got := queryInt(t, s, "SELECT count(*) FROM schema_meta"); got != 1 {
			t.Fatalf("store %d schema_meta count=%d, want 1", i, got)
		}
	}
}

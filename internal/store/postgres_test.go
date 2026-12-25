package store

import (
	"context"
	"errors"
	"strings"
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

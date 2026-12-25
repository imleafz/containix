package store

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestInitialSchemaFingerprintParity(t *testing.T) {
	sqliteFP, err := InitialSchemaFingerprint(DialectSQLite)
	if err != nil {
		t.Fatalf("sqlite fingerprint: %v", err)
	}
	pgFP, err := InitialSchemaFingerprint(DialectPostgres)
	if err != nil {
		t.Fatalf("postgres fingerprint: %v", err)
	}
	if sqliteFP != pgFP {
		t.Fatalf("embedded dialect fingerprints differ: sqlite=%s postgres=%s", sqliteFP, pgFP)
	}
	again, err := InitialSchemaFingerprint(DialectSQLite)
	if err != nil || again != sqliteFP {
		t.Fatalf("fingerprint not deterministic: %q %v", again, err)
	}
	if _, err := InitialSchemaFingerprint(Dialect("mysql")); !errors.Is(err, ErrUnsupportedDialect) {
		t.Fatalf("expected unsupported dialect error, got %v", err)
	}
}

func TestInitializeSchemaLifecycle(t *testing.T) {
	eachDialect(t, func(t *testing.T, dialect Dialect) {
		db := newTestDB(t, dialect)
		s := db.open(t)

		if err := s.Ping(context.Background()); err != nil {
			t.Fatalf("ping: %v", err)
		}
		if err := s.VerifySchema(context.Background()); err == nil {
			t.Fatal("expected VerifySchema to fail on an uninitialized database")
		}

		expected, expectedFP, err := expectedSchemaFor(dialect)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Initialize(context.Background()); err != nil {
			t.Fatalf("initialize: %v", err)
		}
		if err := s.VerifySchema(context.Background()); err != nil {
			t.Fatalf("verify after initialize: %v", err)
		}
		if got := explicitTableCount(t, s); got != int64(len(expected.Tables)) {
			t.Fatalf("applied table count=%d, expected=%d", got, len(expected.Tables))
		}
		if got := explicitIndexCount(t, s); got != int64(len(expected.Indexes)) {
			t.Fatalf("applied index count=%d, expected=%d", got, len(expected.Indexes))
		}
		if got := queryInt(t, s, "SELECT count(*) FROM schema_meta"); got != 1 {
			t.Fatalf("schema_meta row count=%d, want 1", got)
		}
		var schemaName string
		var appliedAt int64
		if err := s.QueryRow(context.Background(), "SELECT schema_name, applied_at FROM schema_meta WHERE id = 1").Scan(&schemaName, &appliedAt); err != nil {
			t.Fatalf("read schema_meta: %v", err)
		}
		if schemaName != InitialSchemaName {
			t.Fatalf("schema_name=%q want %q", schemaName, InitialSchemaName)
		}
		if appliedAt <= 0 || appliedAt > time.Now().Add(time.Minute).UnixMilli() {
			t.Fatalf("unexpected applied_at=%d", appliedAt)
		}
		actualFP, err := s.SchemaFingerprint(context.Background())
		if err != nil {
			t.Fatalf("schema fingerprint: %v", err)
		}
		if actualFP != expectedFP {
			t.Fatalf("actual fingerprint=%s want %s", actualFP, expectedFP)
		}

		// 重复初始化必须幂等：不改写 applied_at、不产生重复行/结构。
		if err := s.Initialize(context.Background()); err != nil {
			t.Fatalf("repeat initialize: %v", err)
		}
		var appliedAgain int64
		if err := s.QueryRow(context.Background(), "SELECT applied_at FROM schema_meta WHERE id = 1").Scan(&appliedAgain); err != nil {
			t.Fatalf("read schema_meta after repeat: %v", err)
		}
		if appliedAgain != appliedAt {
			t.Fatalf("repeat initialize changed applied_at: %d -> %d", appliedAt, appliedAgain)
		}
		if got := queryInt(t, s, "SELECT count(*) FROM schema_meta"); got != 1 {
			t.Fatalf("schema_meta row count after repeat=%d, want 1", got)
		}
	})
}

func TestClosePingAndClosedErrors(t *testing.T) {
	eachDialect(t, func(t *testing.T, dialect Dialect) {
		db := newTestDB(t, dialect)
		s := db.open(t)
		if err := s.Ping(context.Background()); err != nil {
			t.Fatalf("ping: %v", err)
		}
		if err := s.Close(); err != nil {
			t.Fatalf("close: %v", err)
		}
		if err := s.Close(); err != nil {
			t.Fatalf("second close must be idempotent: %v", err)
		}
		if err := s.Ping(context.Background()); !errors.Is(err, ErrClosed) {
			t.Fatalf("ping after close=%v, want ErrClosed", err)
		}
		if _, err := s.Exec(context.Background(), "SELECT 1"); !errors.Is(err, ErrClosed) {
			t.Fatalf("exec after close=%v, want ErrClosed", err)
		}
		if _, err := s.Query(context.Background(), "SELECT 1"); !errors.Is(err, ErrClosed) {
			t.Fatalf("query after close=%v, want ErrClosed", err)
		}
		if err := s.QueryRow(context.Background(), "SELECT 1").Scan(new(int)); !errors.Is(err, ErrClosed) {
			t.Fatalf("query row after close=%v, want ErrClosed", err)
		}
		if _, err := s.Begin(context.Background(), nil); !errors.Is(err, ErrClosed) {
			t.Fatalf("begin after close=%v, want ErrClosed", err)
		}
	})
}

func TestTransactionsPlaceholdersAndNoRows(t *testing.T) {
	eachDialect(t, func(t *testing.T, dialect Dialect) {
		db := newTestDB(t, dialect)
		s := db.init(t)
		ctx := context.Background()

		res, err := s.Exec(ctx, "INSERT INTO teams (id, name, created_at, updated_at) VALUES (?, ?, ?, ?)",
			"team-1", "Platform", int64(100), int64(100))
		if err != nil {
			t.Fatalf("insert team: %v", err)
		}
		n, err := res.RowsAffected()
		if err != nil || n != 1 {
			t.Fatalf("rows affected=%d err=%v", n, err)
		}

		var name string
		var createdAt int64
		if err := s.QueryRow(ctx, "SELECT name, created_at FROM teams WHERE id = ?", "team-1").Scan(&name, &createdAt); err != nil {
			t.Fatalf("query team: %v", err)
		}
		if name != "Platform" || createdAt != 100 {
			t.Fatalf("unexpected team row: %q %d", name, createdAt)
		}

		if err := s.QueryRow(ctx, "SELECT name FROM teams WHERE id = ?", "missing").Scan(&name); !errors.Is(err, ErrNoRows) {
			t.Fatalf("expected ErrNoRows, got %v", err)
		}

		rows, err := s.Query(ctx, "SELECT id, name FROM teams WHERE id = ?", "team-1")
		if err != nil {
			t.Fatalf("query rows: %v", err)
		}
		cols, err := rows.Columns()
		if err != nil || len(cols) != 2 || cols[0] != "id" || cols[1] != "name" {
			t.Fatalf("columns=%v err=%v", cols, err)
		}
		count := 0
		for rows.Next() {
			var id, rowName string
			if err := rows.Scan(&id, &rowName); err != nil {
				t.Fatalf("scan rows: %v", err)
			}
			count++
		}
		if err := rows.Err(); err != nil {
			t.Fatalf("rows err: %v", err)
		}
		if err := rows.Close(); err != nil {
			t.Fatalf("rows close: %v", err)
		}
		if count != 1 {
			t.Fatalf("row count=%d, want 1", count)
		}

		// 问号占位符转换不得改写字符串字面量/标识符/注释内的问号。
		var literal string
		var arg int64
		if err := s.QueryRow(ctx, `SELECT CAST('a?b' AS TEXT), CAST(? AS BIGINT)`, int64(7)).Scan(&literal, &arg); err != nil {
			t.Fatalf("query placeholder quoting: %v", err)
		}
		if literal != "a?b" || arg != 7 {
			t.Fatalf("unexpected literal/arg: %q %d", literal, arg)
		}

		// 回滚事务不留下数据。
		tx, err := s.Begin(ctx, nil)
		if err != nil {
			t.Fatalf("begin rollback tx: %v", err)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO teams (id, name, created_at, updated_at) VALUES (?, ?, ?, ?)",
			"team-rb", "Rollback", int64(101), int64(101)); err != nil {
			t.Fatalf("tx insert: %v", err)
		}
		mustRollback(t, tx)
		if got := queryInt(t, s, "SELECT count(*) FROM teams WHERE id = ?", "team-rb"); got != 0 {
			t.Fatalf("rolled back row count=%d, want 0", got)
		}
		if err := tx.Commit(ctx); !errors.Is(err, ErrTxDone) {
			t.Fatalf("commit after rollback=%v, want ErrTxDone", err)
		}

		// 提交事务持久化；重复提交/回滚返回 ErrTxDone。
		tx2, err := s.Begin(ctx, &TxOptions{ReadOnly: true})
		if err != nil {
			t.Fatalf("begin read-only tx: %v", err)
		}
		var one int
		if err := tx2.QueryRow(ctx, "SELECT 1").Scan(&one); err != nil || one != 1 {
			t.Fatalf("read-only query: %d %v", one, err)
		}
		if err := tx2.Rollback(ctx); err != nil {
			t.Fatalf("read-only rollback: %v", err)
		}

		tx3, err := s.Begin(ctx, nil)
		if err != nil {
			t.Fatalf("begin commit tx: %v", err)
		}
		res, err = tx3.Exec(ctx, "INSERT INTO teams (id, name, created_at, updated_at) VALUES (?, ?, ?, ?)",
			"team-commit", "Commit", int64(102), int64(102))
		if err != nil {
			t.Fatalf("tx commit insert: %v", err)
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			t.Fatalf("tx rows affected=%d err=%v", n, err)
		}
		if err := tx3.Commit(ctx); err != nil {
			t.Fatalf("commit: %v", err)
		}
		if err := tx3.Commit(ctx); !errors.Is(err, ErrTxDone) {
			t.Fatalf("second commit=%v, want ErrTxDone", err)
		}
		if err := tx3.Rollback(ctx); !errors.Is(err, ErrTxDone) {
			t.Fatalf("rollback after commit=%v, want ErrTxDone", err)
		}
		if got := queryInt(t, s, "SELECT count(*) FROM teams WHERE id = ?", "team-commit"); got != 1 {
			t.Fatalf("committed row count=%d, want 1", got)
		}
	})
}

func TestErrorMappingBothDialects(t *testing.T) {
	eachDialect(t, func(t *testing.T, dialect Dialect) {
		db := newTestDB(t, dialect)
		s := db.init(t)
		ctx := context.Background()

		mustExec(t, s, "INSERT INTO teams (id, name, created_at, updated_at) VALUES (?, ?, ?, ?)",
			"team-a", "Alpha", int64(1), int64(1))

		_, err := s.Exec(ctx, "INSERT INTO teams (id, name, created_at, updated_at) VALUES (?, ?, ?, ?)",
			"team-b", "Alpha", int64(1), int64(1))
		if !errors.Is(err, ErrUniqueViolation) || ErrorKindOf(err) != KindUniqueViolation {
			t.Fatalf("duplicate team name error=%v kind=%q, want unique violation", err, ErrorKindOf(err))
		}
		dbErr, ok := AsError(err)
		if !ok || dbErr.Kind != KindUniqueViolation {
			t.Fatalf("expected normalized *Error, got %T %v", err, err)
		}
		if strings.Contains(err.Error(), "INSERT") || strings.Contains(err.Error(), "Alpha") {
			t.Fatalf("sanitized error leaked SQL/value: %v", err)
		}

		_, err = s.Exec(ctx, `INSERT INTO user_sessions (id, user_id, token_hash, created_at, expires_at)
			VALUES (?, ?, ?, ?, ?)`, "sess-1", "missing-user", "hash-1", int64(1), int64(2))
		if !errors.Is(err, ErrForeignKeyViolation) || ErrorKindOf(err) != KindForeignKeyViolation {
			t.Fatalf("fk violation error=%v kind=%q", err, ErrorKindOf(err))
		}

		_, err = s.Exec(ctx, "INSERT INTO users (id, email, created_at, updated_at) VALUES (?, ?, ?, ?)",
			"user-upper", "UPPER@EXAMPLE.COM", int64(1), int64(1))
		if !errors.Is(err, ErrCheckViolation) || ErrorKindOf(err) != KindCheckViolation {
			t.Fatalf("check violation error=%v kind=%q", err, ErrorKindOf(err))
		}
		if strings.Contains(err.Error(), "UPPER@EXAMPLE.COM") {
			t.Fatalf("check error leaked value: %v", err)
		}

		_, err = s.Exec(ctx, "INSERT INTO users (id, email, created_at, updated_at) VALUES (?, ?, ?, ?)",
			"user-null", nil, int64(1), int64(1))
		if !errors.Is(err, ErrNotNullViolation) || ErrorKindOf(err) != KindNotNullViolation {
			t.Fatalf("not null violation error=%v kind=%q", err, ErrorKindOf(err))
		}

		// 部分唯一索引（幂等键）冲突映射为唯一约束违反。
		mustExec(t, s, `INSERT INTO tasks (id, task_type, state, available_at, idempotency_key, created_at, updated_at)
			VALUES (?, ?, 'queued', ?, ?, ?, ?)`, "task-1", "test", int64(1), "same-key", int64(1), int64(1))
		_, err = s.Exec(ctx, `INSERT INTO tasks (id, task_type, state, available_at, idempotency_key, created_at, updated_at)
			VALUES (?, ?, 'queued', ?, ?, ?, ?)`, "task-2", "test", int64(1), "same-key", int64(1), int64(1))
		if !errors.Is(err, ErrUniqueViolation) {
			t.Fatalf("idempotency unique violation=%v, want ErrUniqueViolation", err)
		}

		var value int
		err = s.QueryRow(ctx, "SELECT 1 WHERE 1 = 0").Scan(&value)
		if !errors.Is(err, ErrNoRows) {
			t.Fatalf("empty query error=%v, want ErrNoRows", err)
		}
	})
}

func TestClassifyErrors(t *testing.T) {
	pgCases := []struct {
		code string
		want ErrorKind
	}{
		{"23505", KindUniqueViolation},
		{"23503", KindForeignKeyViolation},
		{"23514", KindCheckViolation},
		{"23502", KindNotNullViolation},
		{"23001", KindConstraintViolation},
		{"40001", KindConflict},
		{"40P01", KindConflict},
		{"55P03", KindConflict},
		{"08006", KindUnavailable},
		{"57014", KindOther},
	}
	for _, tc := range pgCases {
		err := classifyPostgresError(&pgconn.PgError{Code: tc.code, ConstraintName: "c", TableName: "t", ColumnName: "col"})
		if err == nil || err.Kind != tc.want {
			t.Errorf("SQLSTATE %s classified=%v, want %s", tc.code, err, tc.want)
		}
	}
	conflict := classifyPostgresError(&pgconn.PgError{Code: "40001"})
	if !conflict.Retryable() {
		t.Fatal("serialization failure must be retryable")
	}
	if normalizePostgresError(&pgconn.PgError{Code: "23505"}) == nil {
		t.Fatal("expected normalized error")
	}

	sqliteCases := []struct {
		code int
		want ErrorKind
	}{
		{sqliteConstraintUnique, KindUniqueViolation},
		{sqliteConstraintPrimary, KindUniqueViolation},
		{sqliteConstraintForeignKey, KindForeignKeyViolation},
		{sqliteConstraintCheck, KindCheckViolation},
		{sqliteConstraintNotNull, KindNotNullViolation},
		{sqliteConstraint, KindConstraintViolation},
		{sqliteBusy, KindConflict},
		{sqliteLocked, KindConflict},
	}
	for _, tc := range sqliteCases {
		err := classifySQLiteError(fakeSQLiteError{code: tc.code, msg: "constraint failed: UNIQUE constraint failed: users.email (2067)"})
		if err == nil || err.Kind != tc.want {
			t.Errorf("SQLite code %d classified=%v, want %s", tc.code, err, tc.want)
		}
	}
	uniqueErr := classifySQLiteError(fakeSQLiteError{code: sqliteConstraintUnique, msg: "constraint failed: UNIQUE constraint failed: users.email (2067)"})
	if uniqueErr.Constraint != "users.email" || uniqueErr.Table != "users" || uniqueErr.Column != "email" {
		t.Fatalf("unexpected SQLite constraint metadata: %+v", uniqueErr)
	}
	compositeUnique := classifySQLiteError(fakeSQLiteError{
		code: sqliteConstraintUnique,
		msg:  "constraint failed: UNIQUE constraint failed: tasks.team_id, tasks.slug (2067)",
	})
	if compositeUnique.Kind != KindUniqueViolation || compositeUnique.Constraint != "tasks.team_id, tasks.slug" ||
		compositeUnique.Table != "" || compositeUnique.Column != "" {
		t.Fatalf("unexpected composite unique metadata: %+v", compositeUnique)
	}
	compositePrimary := classifySQLiteError(fakeSQLiteError{
		code: sqliteConstraintPrimary,
		msg:  "constraint failed: PRIMARY KEY constraint failed: team_members.team_id, team_members.user_id (1555)",
	})
	if compositePrimary.Kind != KindUniqueViolation || compositePrimary.Constraint != "team_members.team_id, team_members.user_id" ||
		compositePrimary.Table != "" || compositePrimary.Column != "" {
		t.Fatalf("unexpected composite primary-key metadata: %+v", compositePrimary)
	}
}

type fakeSQLiteError struct {
	code int
	msg  string
}

func (e fakeSQLiteError) Error() string { return e.msg }
func (e fakeSQLiteError) Code() int     { return e.code }

func TestRebindPlaceholders(t *testing.T) {
	cases := map[string]string{
		"SELECT ?, ?, ?":                 `SELECT $1, $2, $3`,
		"SELECT '?', ?":                  `SELECT '?', $1`,
		`SELECT "?", ?`:                  `SELECT "?", $1`,
		"SELECT 'it''s ?', ?":            `SELECT 'it''s ?', $1`,
		"SELECT 1 -- ?\nWHERE a = ?":     "SELECT 1 -- ?\nWHERE a = $1",
		"SELECT /* ? */ ?":               "SELECT /* ? */ $1",
		"SELECT /* outer /* ? */ ? */ ?": "SELECT /* outer /* ? */ ? */ $1",
		"SELECT $tag$ ? $tag$, ?":        "SELECT $tag$ ? $tag$, $1",
		"SELECT $1, ?":                   "SELECT $1, $1",
		`SELECT E'it\'s ?', ?`:           `SELECT E'it\'s ?', $1`,
		`SELECT e'it\'s ?', ?`:           `SELECT e'it\'s ?', $1`,
		`SELECT data ?| array['a'], ?`:   `SELECT data ?| array['a'], $1`,
		`SELECT data ?& array['a'], ?`:   `SELECT data ?& array['a'], $1`,
	}
	for input, want := range cases {
		if got := rebind(input); got != want {
			t.Errorf("rebind(%q)=%q want %q", input, got, want)
		}
	}
}

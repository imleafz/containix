package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/imleafz/containix/internal/config"
)

func TestSQLiteRejectsMemoryDatabases(t *testing.T) {
	for _, path := range []string{
		":memory:",
		"file::memory:?cache=shared",
		"file:memdb1?mode=memory&cache=shared",
		"file:whatever?mode=MEMORY",
	} {
		if _, err := OpenSQLite(context.Background(), path); !errors.Is(err, ErrSQLiteMemoryDatabase) {
			t.Errorf("OpenSQLite(%q) error=%v, want ErrSQLiteMemoryDatabase", path, err)
		}
	}
	if _, err := OpenSQLite(context.Background(), "file:/tmp/containix.db"); err == nil {
		t.Fatal("expected file: URI path to be rejected")
	}
}

func TestSQLitePragmasPoolConcurrencyAndLock(t *testing.T) {
	db := newSQLiteTestDB(t)
	s := db.open(t)
	ctx := context.Background()

	info, err := os.Stat(db.sqlitePath)
	if err != nil || !info.Mode().IsRegular() {
		t.Fatalf("expected regular database file at temp path: %v", err)
	}
	if s.db.Stats().MaxOpenConnections != 1 {
		t.Fatalf("max open conns=%d, want 1", s.db.Stats().MaxOpenConnections)
	}

	var journalMode string
	if err := s.QueryRow(ctx, "PRAGMA journal_mode").Scan(&journalMode); err != nil {
		t.Fatalf("journal_mode: %v", err)
	}
	if journalMode != "wal" {
		t.Fatalf("journal_mode=%q, want wal", journalMode)
	}
	if got := queryInt(t, s, "PRAGMA busy_timeout"); got != sqliteBusyTimeoutMS {
		t.Fatalf("busy_timeout=%d, want %d", got, sqliteBusyTimeoutMS)
	}
	if got := queryInt(t, s, "PRAGMA foreign_keys"); got != 1 {
		t.Fatalf("foreign_keys=%d, want 1", got)
	}
	if got := queryInt(t, s, "PRAGMA synchronous"); got != 2 {
		t.Fatalf("synchronous=%d, want 2 (FULL)", got)
	}
	if err := s.Initialize(ctx); err != nil {
		t.Fatalf("initialize: %v", err)
	}

	// 并发写入在单连接池上串行成功，不产生 SQLITE_BUSY 错误。
	const writers = 8
	var wg sync.WaitGroup
	errCh := make(chan error, writers)
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := s.Exec(ctx, "INSERT INTO teams (id, name, created_at, updated_at) VALUES (?, ?, ?, ?)",
				"concurrent-"+string(rune('a'+i)), "Team "+string(rune('A'+i)), int64(i+1), int64(i+1))
			if err != nil {
				errCh <- err
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent write failed: %v", err)
	}
	if got := queryInt(t, s, "SELECT count(*) FROM teams"); got != writers {
		t.Fatalf("teams count=%d, want %d", got, writers)
	}

	// 单写约束：第一个写事务持有连接时，第二个 Begin 必须等待直至提交。
	tx1, err := s.Begin(ctx, nil)
	if err != nil {
		t.Fatalf("begin tx1: %v", err)
	}
	if _, err := tx1.Exec(ctx, "INSERT INTO teams (id, name, created_at, updated_at) VALUES (?, ?, ?, ?)",
		"serialized", "Serialized", int64(100), int64(100)); err != nil {
		t.Fatalf("tx1 insert: %v", err)
	}
	type beginResult struct {
		tx  Tx
		err error
	}
	beginCh := make(chan beginResult, 1)
	go func() {
		tx2, err := s.Begin(context.Background(), nil)
		beginCh <- beginResult{tx: tx2, err: err}
	}()
	select {
	case res := <-beginCh:
		if res.tx != nil {
			_ = res.tx.Rollback(context.Background())
		}
		t.Fatalf("second write transaction started while first held the single connection: err=%v", res.err)
	case <-time.After(150 * time.Millisecond):
	}
	if err := tx1.Commit(ctx); err != nil {
		t.Fatalf("commit tx1: %v", err)
	}
	select {
	case res := <-beginCh:
		if res.err != nil {
			t.Fatalf("second begin failed after commit: %v", res.err)
		}
		if err := res.tx.Rollback(ctx); err != nil {
			t.Fatalf("rollback tx2: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("second transaction did not start after first committed")
	}

	// 同目录第二个打开请求在进程锁/注册表层面 fail-closed。
	if _, err := OpenSQLite(ctx, db.sqlitePath); !errors.Is(err, ErrProcessLocked) {
		t.Fatalf("second open error=%v, want ErrProcessLocked", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	reopened := db.open(t)
	if err := reopened.Ping(ctx); err != nil {
		t.Fatalf("reopen ping: %v", err)
	}
	if err := reopened.VerifySchema(ctx); err != nil {
		t.Fatalf("reopen verify schema: %v", err)
	}
}

func TestSQLiteConfigLockHandoff(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	cfg, err := config.Parse(map[string]string{"CONTAINIX_DATA_DIR": dir})
	if err != nil {
		t.Fatalf("config.Parse: %v", err)
	}
	if err := cfg.Prepare(); err != nil {
		t.Fatalf("config.Prepare: %v", err)
	}
	cfgClosed := false
	defer func() {
		if !cfgClosed {
			_ = cfg.Close()
		}
	}()
	if cfg.SQLiteLockFile() == nil {
		t.Fatal("expected Config.SQLiteLockFile after Prepare in sqlite mode")
	}
	path := SQLiteDatabasePath(cfg.DataDir)
	if path != filepath.Join(dir, "containix.db") {
		t.Fatalf("unexpected sqlite path %q", path)
	}

	// 未交接配置锁时必须检测到同名锁已被持有。
	if _, err := OpenSQLite(ctx, path); !errors.Is(err, ErrProcessLocked) {
		t.Fatalf("open without held lock error=%v, want ErrProcessLocked", err)
	}

	held := dbWithHeldLock{t: t, path: path, lock: cfg.SQLiteLockFile()}
	s := held.open(t)
	if err := s.Initialize(ctx); err != nil {
		t.Fatalf("initialize with held config lock: %v", err)
	}
	if _, err := OpenSQLite(ctx, path, WithHeldLockFile(cfg.SQLiteLockFile())); !errors.Is(err, ErrProcessLocked) {
		t.Fatalf("second held-lock open error=%v, want ErrProcessLocked", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("close held-lock store: %v", err)
	}
	// Store 不拥有配置锁，关闭 store 后配置仍持有；配置 Close 后可以重新打开。
	if _, err := OpenSQLite(ctx, path); !errors.Is(err, ErrProcessLocked) {
		t.Fatalf("open while config lock held error=%v, want ErrProcessLocked", err)
	}
	if err := cfg.Close(); err != nil {
		t.Fatalf("cfg.Close: %v", err)
	}
	cfgClosed = true
	reopened, err := OpenSQLite(ctx, path)
	if err != nil {
		t.Fatalf("open after config lock release: %v", err)
	}
	defer func() { _ = reopened.Close() }()
	if err := reopened.VerifySchema(ctx); err != nil {
		t.Fatalf("verify schema after lock handoff: %v", err)
	}
}

type dbWithHeldLock struct {
	t    *testing.T
	path string
	lock *os.File
}

func (h dbWithHeldLock) open(t *testing.T) *Store {
	t.Helper()
	s, err := OpenSQLite(context.Background(), h.path, WithHeldLockFile(h.lock))
	if err != nil {
		t.Fatalf("OpenSQLite with held lock: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func rawSQLiteConnection(t *testing.T, path string, busyMS int) *sql.Conn {
	t.Helper()
	abs, err := filepath.Abs(path)
	if err != nil {
		t.Fatalf("abs sqlite path: %v", err)
	}
	q := url.Values{}
	q.Add("_pragma", fmt.Sprintf("busy_timeout(%d)", busyMS))
	q.Add("_pragma", "foreign_keys(1)")
	dsn := (&url.URL{Scheme: "file", Path: abs, RawQuery: q.Encode()}).String()
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	conn, err := db.Conn(context.Background())
	if err != nil {
		t.Fatalf("raw sqlite conn: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func TestSQLiteImmediateTransactionLockSemantics(t *testing.T) {
	ctx := context.Background()
	db := newSQLiteTestDB(t)
	s := db.init(t)

	parsed, err := url.Parse(sqliteDSN(db.sqlitePath))
	if err != nil {
		t.Fatalf("parse sqlite DSN: %v", err)
	}
	if got := parsed.Query().Get("_txlock"); got != "immediate" {
		t.Fatalf("sqlite DSN _txlock=%q, want immediate", got)
	}

	rawConn := rawSQLiteConnection(t, db.sqlitePath, 100)
	tx1, err := s.Begin(ctx, nil)
	if err != nil {
		t.Fatalf("begin store write tx: %v", err)
	}
	// No SQL has executed on tx1 yet: BEGIN IMMEDIATE must already hold the
	// SQLite write lock, so an independent raw connection trying BEGIN IMMEDIATE
	// (or a write) must fail with SQLITE_BUSY instead of succeeding.
	_, err = rawConn.ExecContext(ctx, "BEGIN IMMEDIATE")
	if err == nil {
		_, _ = rawConn.ExecContext(ctx, "ROLLBACK")
		t.Fatal("raw BEGIN IMMEDIATE succeeded while store write tx active; expected SQLITE_BUSY from BEGIN IMMEDIATE")
	}
	lower := strings.ToLower(err.Error())
	if !strings.Contains(lower, "locked") && !strings.Contains(lower, "busy") {
		t.Fatalf("unexpected raw BEGIN IMMEDIATE error while store tx active: %v", err)
	}
	_, err = rawConn.ExecContext(ctx, "INSERT INTO teams (id, name, created_at, updated_at) VALUES ('raw', 'Raw', 1, 1)")
	if err == nil {
		t.Fatal("raw write succeeded while store BEGIN IMMEDIATE tx active")
	}
	if err := tx1.Commit(ctx); err != nil {
		t.Fatalf("commit store write tx: %v", err)
	}
	if _, err := rawConn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		t.Fatalf("raw BEGIN IMMEDIATE after store commit: %v", err)
	}
	if _, err := rawConn.ExecContext(ctx, "ROLLBACK"); err != nil {
		t.Fatalf("raw rollback: %v", err)
	}
}

func TestSQLiteDatabaseFilePermissions(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "containix.db")
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatalf("precreate db file: %v", err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatalf("chmod precreated db: %v", err)
	}
	lockPath := filepath.Join(dir, SQLiteLockFileName)
	if err := os.WriteFile(lockPath, nil, 0o644); err != nil {
		t.Fatalf("precreate lock file: %v", err)
	}
	if err := os.Chmod(lockPath, 0o644); err != nil {
		t.Fatalf("chmod precreated lock: %v", err)
	}
	s, err := OpenSQLite(ctx, path)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if err := s.Initialize(ctx); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	if _, err := s.Exec(ctx, "INSERT INTO teams (id, name, created_at, updated_at) VALUES (?, ?, ?, ?)",
		"perm-team", "Permissions", int64(1), int64(1)); err != nil {
		t.Fatalf("write after init: %v", err)
	}

	for _, candidate := range []string{
		path,
		lockPath,
		path + "-wal",
		path + "-shm",
	} {
		info, err := os.Stat(candidate)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			t.Fatalf("stat %s: %v", filepath.Base(candidate), err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Errorf("%s mode=%04o, want 0600", filepath.Base(candidate), perm)
		}
	}
}

func TestSQLiteTypeDriftRejected(t *testing.T) {
	cases := []struct {
		name            string
		startedAtType   string
		internalURLType string
	}{
		{name: "bigint keeps integer family", startedAtType: "BIGINT", internalURLType: "TEXT"},
		{name: "varchar keeps text family", startedAtType: "INTEGER", internalURLType: "VARCHAR(4)"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := newSQLiteTestDB(t)
			s := db.init(t)
			ctx := context.Background()
			mustExec(t, s, "DROP INDEX replicas_state_idx")
			mustExec(t, s, "DROP TABLE replicas")
			mustExec(t, s, fmt.Sprintf(`CREATE TABLE replicas (
				id TEXT NOT NULL PRIMARY KEY,
				role TEXT NOT NULL CHECK (role IN ('api', 'worker', 'all')),
				internal_url %s NOT NULL DEFAULT '',
				state TEXT NOT NULL CHECK (state IN ('active', 'draining', 'left')),
				started_at %s NOT NULL,
				heartbeat_at INTEGER NOT NULL,
				draining_at INTEGER,
				left_at INTEGER,
				created_at INTEGER NOT NULL,
				updated_at INTEGER NOT NULL
			)`, tc.internalURLType, tc.startedAtType))
			mustExec(t, s, "CREATE INDEX replicas_state_idx ON replicas (state, heartbeat_at)")

			if err := s.VerifySchema(ctx); !errors.Is(err, ErrSchemaMismatch) {
				t.Fatalf("VerifySchema error=%v, want ErrSchemaMismatch", err)
			}
			if err := s.Initialize(ctx); !errors.Is(err, ErrSchemaMismatch) {
				t.Fatalf("Initialize error=%v, want ErrSchemaMismatch", err)
			}
			var startedAt, internalURL string
			if err := s.QueryRow(ctx, "SELECT type FROM pragma_table_info('replicas') WHERE name = 'started_at'").Scan(&startedAt); err != nil {
				t.Fatalf("read tampered started_at type: %v", err)
			}
			if err := s.QueryRow(ctx, "SELECT type FROM pragma_table_info('replicas') WHERE name = 'internal_url'").Scan(&internalURL); err != nil {
				t.Fatalf("read tampered internal_url type: %v", err)
			}
			if startedAt != tc.startedAtType || internalURL != tc.internalURLType {
				t.Fatalf("tampered types changed to %q/%q, want %q/%q", startedAt, internalURL, tc.startedAtType, tc.internalURLType)
			}
		})
	}
}

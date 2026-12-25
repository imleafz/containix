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
	"syscall"

	_ "modernc.org/sqlite"
)

const (
	sqliteBusyTimeoutMS = 5000
	sqliteJournalMode   = "WAL"
	sqliteSynchronous   = "FULL"
	sqliteMaxOpenConns  = 1
)

var (
	lockRegistryMu sync.Mutex
	lockRegistry   = make(map[string]struct{})
)

func registerLockKey(key string) error {
	lockRegistryMu.Lock()
	defer lockRegistryMu.Unlock()
	if _, exists := lockRegistry[key]; exists {
		return ErrProcessLocked
	}
	lockRegistry[key] = struct{}{}
	return nil
}

func unregisterLockKey(key string) {
	if key == "" {
		return
	}
	lockRegistryMu.Lock()
	delete(lockRegistry, key)
	lockRegistryMu.Unlock()
}

func acquireSQLiteLock(lockPath string, held *os.File) (*os.File, bool, error) {
	if held != nil {
		info, err := os.Stat(lockPath)
		if err != nil || info.IsDir() {
			return nil, false, errors.New("store: sqlite lock file is unavailable")
		}
		heldInfo, err := held.Stat()
		if err != nil || !os.SameFile(info, heldInfo) {
			return nil, false, errors.New("store: held lock file does not match the sqlite data directory")
		}
		if err := os.Chmod(lockPath, 0o600); err != nil {
			return nil, false, errors.New("store: cannot secure sqlite process lock")
		}
		if err := registerLockKey(lockPath); err != nil {
			return nil, false, err
		}
		return held, false, nil
	}

	if err := registerLockKey(lockPath); err != nil {
		return nil, false, err
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		unregisterLockKey(lockPath)
		return nil, false, errors.New("store: cannot open sqlite process lock")
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		unregisterLockKey(lockPath)
		return nil, false, errors.New("store: cannot secure sqlite process lock")
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		unregisterLockKey(lockPath)
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, false, ErrProcessLocked
		}
		return nil, false, errors.New("store: cannot lock sqlite process lock")
	}
	return f, true, nil
}

func releaseLockFile(f *os.File) error {
	if f == nil {
		return nil
	}
	unlockErr := syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	closeErr := f.Close()
	if unlockErr != nil {
		return unlockErr
	}
	return closeErr
}

func validateSQLitePath(path string) (absPath, lockPath string, err error) {
	raw := strings.TrimSpace(path)
	lower := strings.ToLower(raw)
	if raw == "" {
		return "", "", ErrSQLiteMemoryDatabase
	}
	if lower == ":memory:" || strings.Contains(lower, ":memory:") || strings.Contains(lower, "mode=memory") {
		return "", "", ErrSQLiteMemoryDatabase
	}
	if strings.HasPrefix(lower, "file:") || strings.Contains(raw, "?") || strings.ContainsAny(raw, "\x00\r\n") {
		return "", "", errors.New("store: sqlite path must be a plain filesystem path")
	}
	absPath, err = filepath.Abs(raw)
	if err != nil {
		return "", "", errors.New("store: invalid sqlite path")
	}
	absPath = filepath.Clean(absPath)
	if absPath == string(filepath.Separator) {
		return "", "", errors.New("store: invalid sqlite path")
	}
	if info, statErr := os.Stat(absPath); statErr == nil && info.IsDir() {
		return "", "", errors.New("store: sqlite path is a directory")
	}
	parent := filepath.Dir(absPath)
	if info, statErr := os.Stat(parent); statErr != nil || !info.IsDir() {
		return "", "", errors.New("store: sqlite parent directory is unavailable")
	}
	lockPath = filepath.Join(parent, SQLiteLockFileName)
	return absPath, lockPath, nil
}

func prepareSQLiteFile(absPath string) error {
	if info, err := os.Lstat(absPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return errors.New("store: sqlite path must not be a symlink")
		}
		if info.IsDir() {
			return errors.New("store: sqlite path is a directory")
		}
	} else if !os.IsNotExist(err) {
		return errors.New("store: cannot inspect sqlite path")
	}
	f, err := os.OpenFile(absPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return errors.New("store: cannot create or open sqlite database file")
	}
	if err := f.Close(); err != nil {
		return errors.New("store: cannot prepare sqlite database file")
	}
	if err := os.Chmod(absPath, 0o600); err != nil {
		return errors.New("store: cannot set sqlite database file permissions")
	}
	return nil
}

func sqliteDSN(absPath string) string {
	q := url.Values{}
	q.Add("_pragma", fmt.Sprintf("busy_timeout(%d)", sqliteBusyTimeoutMS))
	q.Add("_pragma", "journal_mode("+sqliteJournalMode+")")
	q.Add("_pragma", "foreign_keys(1)")
	q.Add("_pragma", "synchronous("+sqliteSynchronous+")")
	q.Set("_txlock", "immediate")
	u := &url.URL{Scheme: "file", Path: absPath, RawQuery: q.Encode()}
	return u.String()
}

// OpenSQLite 打开本地 SQLite 文件数据库（拒绝 :memory: 与内存 URI），启用
// WAL、busy_timeout=5000、foreign_keys=ON、synchronous=FULL、BEGIN IMMEDIATE，
// 并通过 <DATA_DIR>/containix.lock 的独占 flock 与连接池单连接约束 fail-closed。
// 数据库文件在打开前创建/收紧为 0600；目录权限（DATA_DIR 通常 0750 或更严格）
// 仍是保护 WAL/SHM/锁文件与防止其他用户进入目录的第一层边界。
func OpenSQLite(ctx context.Context, path string, opts ...Option) (*Store, error) {
	o, err := resolveOptions(opts)
	if err != nil {
		return nil, err
	}
	absPath, lockPath, err := validateSQLitePath(path)
	if err != nil {
		return nil, err
	}
	lockFile, ownsLock, err := acquireSQLiteLock(lockPath, o.lockFile)
	if err != nil {
		return nil, err
	}
	success := false
	defer func() {
		if success {
			return
		}
		if ownsLock && lockFile != nil {
			_ = releaseLockFile(lockFile)
		}
		unregisterLockKey(lockPath)
	}()
	if err := prepareSQLiteFile(absPath); err != nil {
		return nil, err
	}

	db, err := sql.Open("sqlite", sqliteDSN(absPath))
	if err != nil {
		return nil, normalizeSQLiteError(err)
	}
	db.SetMaxOpenConns(sqliteMaxOpenConns)
	db.SetMaxIdleConns(sqliteMaxOpenConns)
	db.SetConnMaxLifetime(0)
	db.SetConnMaxIdleTime(0)

	openCtx, cancel := context.WithTimeout(ctx, o.connectTimeout)
	defer cancel()
	if err := db.PingContext(openCtx); err != nil {
		_ = db.Close()
		return nil, normalizeSQLiteError(err)
	}
	if err := verifySQLitePragmas(openCtx, db); err != nil {
		_ = db.Close()
		return nil, err
	}
	success = true
	return &Store{
		dialect:     DialectSQLite,
		db:          db,
		lockFile:    lockFile,
		ownsLock:    ownsLock,
		registryKey: lockPath,
	}, nil
}

func verifySQLitePragmas(ctx context.Context, db *sql.DB) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return normalizeSQLiteError(err)
	}
	defer func() { _ = conn.Close() }()

	var mode string
	if err := conn.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode); err != nil {
		return fmt.Errorf("%w: journal_mode query failed", ErrSQLiteConfiguration)
	}
	if !strings.EqualFold(mode, sqliteJournalMode) {
		return fmt.Errorf("%w: journal_mode=%q", ErrSQLiteConfiguration, mode)
	}
	var busyTimeout int64
	if err := conn.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&busyTimeout); err != nil {
		return fmt.Errorf("%w: busy_timeout query failed", ErrSQLiteConfiguration)
	}
	if busyTimeout != sqliteBusyTimeoutMS {
		return fmt.Errorf("%w: busy_timeout=%d", ErrSQLiteConfiguration, busyTimeout)
	}
	var foreignKeys int64
	if err := conn.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&foreignKeys); err != nil {
		return fmt.Errorf("%w: foreign_keys query failed", ErrSQLiteConfiguration)
	}
	if foreignKeys != 1 {
		return fmt.Errorf("%w: foreign_keys=%d", ErrSQLiteConfiguration, foreignKeys)
	}
	var synchronous int64
	if err := conn.QueryRowContext(ctx, "PRAGMA synchronous").Scan(&synchronous); err != nil {
		return fmt.Errorf("%w: synchronous query failed", ErrSQLiteConfiguration)
	}
	if synchronous != 2 {
		return fmt.Errorf("%w: synchronous=%d", ErrSQLiteConfiguration, synchronous)
	}
	return nil
}

func (s *Store) sqliteExec(ctx context.Context, query string, args ...any) (Result, error) {
	res, err := s.db.ExecContext(ctx, query, args...)
	if err != nil {
		return nil, normalizeSQLiteError(err)
	}
	return sqliteResult{res: res}, nil
}

func (s *Store) sqliteQuery(ctx context.Context, query string, args ...any) (Rows, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, normalizeSQLiteError(err)
	}
	return &sqlRows{rows: rows}, nil
}

func (s *Store) sqliteQueryRow(ctx context.Context, query string, args ...any) Row {
	return sqliteRow{row: s.db.QueryRowContext(ctx, query, args...)}
}

func (s *Store) sqliteBegin(ctx context.Context, opts *TxOptions) (Tx, error) {
	readOnly := opts != nil && opts.ReadOnly
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: readOnly})
	if err != nil {
		return nil, normalizeSQLiteError(err)
	}
	return &sqliteTx{tx: tx}, nil
}

type sqliteResult struct {
	res sql.Result
}

func (r sqliteResult) RowsAffected() (int64, error) {
	n, err := r.res.RowsAffected()
	if err != nil {
		return 0, normalizeSQLiteError(err)
	}
	return n, nil
}

type sqliteRow struct {
	row *sql.Row
}

func (r sqliteRow) Scan(dest ...any) error {
	if err := r.row.Scan(dest...); err != nil {
		return normalizeSQLiteError(err)
	}
	return nil
}

type sqlRows struct {
	rows *sql.Rows
}

func (r *sqlRows) Next() bool { return r.rows.Next() }

func (r *sqlRows) Scan(dest ...any) error {
	if err := r.rows.Scan(dest...); err != nil {
		return normalizeSQLiteError(err)
	}
	return nil
}

func (r *sqlRows) Err() error { return normalizeSQLiteError(r.rows.Err()) }

func (r *sqlRows) Close() error {
	if err := r.rows.Close(); err != nil {
		return normalizeSQLiteError(err)
	}
	return nil
}

func (r *sqlRows) Columns() ([]string, error) {
	cols, err := r.rows.Columns()
	if err != nil {
		return nil, normalizeSQLiteError(err)
	}
	return cols, nil
}

type sqliteTx struct {
	tx *sql.Tx
}

func (tx *sqliteTx) Exec(ctx context.Context, query string, args ...any) (Result, error) {
	res, err := tx.tx.ExecContext(ctx, query, args...)
	if err != nil {
		return nil, normalizeSQLiteError(err)
	}
	return sqliteResult{res: res}, nil
}

func (tx *sqliteTx) Query(ctx context.Context, query string, args ...any) (Rows, error) {
	rows, err := tx.tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, normalizeSQLiteError(err)
	}
	return &sqlRows{rows: rows}, nil
}

func (tx *sqliteTx) QueryRow(ctx context.Context, query string, args ...any) Row {
	return sqliteRow{row: tx.tx.QueryRowContext(ctx, query, args...)}
}

func (tx *sqliteTx) Commit(_ context.Context) error {
	return normalizeSQLiteError(tx.tx.Commit())
}

func (tx *sqliteTx) Rollback(_ context.Context) error {
	return normalizeSQLiteError(tx.tx.Rollback())
}

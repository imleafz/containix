# ADR 0026: Store dual-dialect drivers and single-initial-schema structural fingerprinting

[简体中文](../../zh-CN/adr/0026-store-dual-dialect-drivers-and-schema-fingerprint.md)

> Status: Draft (pending review)

## Background

Before v1.0.0 only one single initial DDL is kept per dialect ([ADR 0002](./0002-schema-and-migration.md)): SQLite is the default single-process fail-closed mode ([ADR 0008](./0008-sqlite-fail-closed.md)) and PostgreSQL is required for multiple replicas. Until now the repository only contained `schema/sqlite.sql`, `schema/pg.sql` and a static shape check; there were no runtime drivers, DDL execution, structural validation or tests. Downstream services and background components need one pure-Go database abstraction, and #40 requires: SQLite tests must use temporary file databases (never `:memory:`), PostgreSQL must execute initialization via `CONTAINIX_TEST_POSTGRES_DSN`, and structural fingerprinting, `schema_meta` validation and error mapping must behave identically across dialects.

## Decision

- **Drivers and pinned versions**:
  - SQLite uses `modernc.org/sqlite v1.64.0` (embedded SQLite 3.54.1, transpiled pure Go, BSD-3-Clause). Its `go.mod` requires `modernc.org/libc v1.80.1`; this repository pins the exact same version as required by the driver docs. No CGo is introduced. Official sources: https://pkg.go.dev/modernc.org/sqlite@v1.64.0 , https://gitlab.com/cznic/sqlite , https://www.sqlite.org/docs.html (checked 2026-12-25).
  - PostgreSQL uses `github.com/jackc/pgx/v5 v5.14.0` (MIT, pure Go, `pgxpool`). Official sources: https://pkg.go.dev/github.com/jackc/pgx/v5@v5.14.0 , https://github.com/jackc/pgx/releases/tag/v5.14.0 (checked 2026-12-25).
  - Both are direct `require`s in `go.mod`, tracked by Renovate `gomod`; upgrading a driver requires updating this ADR, official sources and dual-dialect tests.
- **Store abstraction (`internal/store`)**:
  - Exposes `Dialect` (`sqlite`/`postgres`), `DB` (`Exec`/`Query`/`QueryRow`/`Begin`/`Ping`/`Close`), `Tx`, `Rows`, `Row`, `Result` and `TxOptions`. SQL placeholders are always written as `?`; PostgreSQL rebinds them to `$1..$n` while skipping strings/identifiers/comments/dollar-quoted strings.
  - No business table CRUD, outbox, worker, leader election, migration framework or HTTP wiring; service-layer business semantics and mapping to `internal/core` error codes belong to downstream issues (#44/#49+).
- **SQLite opening constraints**:
  - Only plain filesystem paths are accepted; `:memory:`, DSNs containing `:memory:`/`mode=memory`, and `file:` URIs are rejected to preserve WAL/shared-memory/locking semantics.
  - Per connection DSN sets `busy_timeout=5000`, `journal_mode=WAL`, `foreign_keys=ON`, `synchronous=FULL` and `_txlock=immediate`; immediately after opening, the actual `PRAGMA` values are verified; failure closes the database and returns `ErrSQLiteConfiguration` (fail-closed).
  - The pool is fixed to `MaxOpenConns=1`/`MaxIdleConns=1` (single-connection serialized semantics): write transactions use `BEGIN IMMEDIATE`, read-only transactions use deferred `BEGIN`, avoiding SQLite lock upgrades and concurrent write conflicts; WAL stays enabled. Splitting into read/write pools later requires a new ADR and tests.
  - The process lock remains `<DATA_DIR>/containix.lock` (same path and `flock` semantics as #38 `Config.Prepare`); `OpenSQLite` acquires `LOCK_EX|LOCK_NB` by default. When #38 already holds the lock, `Config.SQLiteLockFile()` + `store.WithHeldLockFile` hand it off; Store verifies file identity without closing the caller's handle, and an in-process registry prevents double-opening the same path.
- **PostgreSQL opening constraints**:
  - Accepts only valid `postgres://`/`postgresql://` URLs; parses with `pgxpool.ParseConfig` and never echoes the DSN or password. Defaults: `MaxConns=10`, `MinConns=0`, connect timeout 5s, ping timeout 5s, max lifetime 1h, max idle 30m, health check 1m, `application_name=containix`; options override pool limits and timeouts.
  - Runs a timeout-bounded `Ping` during open; failures close the pool and normalize errors. `Begin`'s `ReadOnly` maps to `pgx.TxOptions.AccessMode=pgx.ReadOnly`.
- **Single initial schema initialization and structural fingerprinting**:
  - The `schema` package embeds `sqlite.sql` and `pg.sql` via `//go:embed`, never depending on the working directory at runtime; a test verifies embedded content equals repository files.
  - Shape parsing, validation and fingerprinting live in `internal/schemashape` (`tools/schemacheck` is a thin CLI wrapper), sharing the ADR/#31 shape rules.
  - `Store.Initialize` executes embedded DDL in a transaction (SQLite skips `PRAGMA` statements because connection settings are applied and verified at open), then inserts the single `schema_meta` row: `id=1`, `schema_name='containix-initial'`, `applied_at` UTC milliseconds. It preserves the three-column shape finalized by #31, adding no version/fingerprint columns or migration table.
  - Repeated `Initialize` on an empty/initialized database is idempotent (does not update `applied_at`). When already initialized, `Initialize`/`VerifySchema` check: current schema objects are exactly the expected tables with no unknown tables/views; `schema_meta` is exactly one valid row with expected name/time; actual database structure is fingerprinted canonically and compared with embedded DDL. Unknown objects, missing/tampered metadata, partial schemas or fingerprint mismatch fail closed without auto-repair.
  - Structural fingerprint: table/column order independent (columns sorted by name), normalized type families (SQLite/PG differences normalized), nullability/defaults/auto-increment/primary-key order/unique set/foreign-key set/CHECK set/index shape included; CHECKs merge column-level and table-level and SQL expressions are canonically normalized (`IN` vs `= ANY (ARRAY[...])`, `BETWEEN` vs range conjunction, redundant parentheses, PG implicit `::text`/`::bigint` casts, `!=`/`<>`). PostgreSQL actual structure comes from `pg_class`/`pg_attribute`/`pg_constraint`/`pg_index` catalog queries with `pg_get_expr` normalized; SQLite re-parses DDL from `sqlite_master`. Both dialect embeddings produce the same `sha256:<hex>` fingerprint with the `containix-schema-shape-v1` domain prefix.
  - Verification scope is PostgreSQL `current_schema()` and SQLite main-database objects; tests isolate via unique schemas to avoid shared database global state.
- **Error normalization**:
  - Always returns `*store.Error{Kind, Code, Table, Column, Constraint, Cause}` with kinds unique, foreign key, CHECK, NOT NULL, other constraint, conflict (retryable), unavailable and other; exposes `errors.Is` sentinels such as `ErrUniqueViolation`; `Error()` contains no SQL, argument values or raw driver messages, while `Unwrap` keeps causes for internal diagnostics.
  - PostgreSQL maps SQLSTATE `23505`/`23503`/`23514`/`23502`, conflicts `40001`/`40P01`/`55P03`, connection classes `08xxx`/`57P01`–`57P03`; SQLite maps extended codes UNIQUE/PRIMARYKEY/ROWID, FOREIGNKEY, CHECK, NOTNULL, BUSY/LOCKED.
- **Tests**:
  - SQLite tests always use temporary file databases under `t.TempDir()`, never `:memory:`; they cover WAL/PRAGMAs/single connection/serialized write transactions, process lock and #38 config-lock handoff, and concurrent writes.
  - PostgreSQL tests read `CONTAINIX_TEST_POSTGRES_DSN` (skip when absent); each test creates a unique schema, isolates via DSN `search_path`, and drops it with `DROP SCHEMA ... CASCADE`, relying on no shared table state. The CI `go` job and nightly provide a `postgres:18-alpine` service; locally use `mise run db-up` and export the DSN.
  - Coverage: repeated initialization, unknown tables/views, missing/tampered/version-mismatched `schema_meta`, fingerprint mismatch (dropped index/extra column), incomplete schema, transaction commit/rollback, `ErrNoRows`/`ErrTxDone`/`ErrClosed`, error mapping, and schema-verifiable unique/FK/CHECK/cascade constraints from Data Model section 6.
  - Service-layer cross-table environment consistency and "must not remove the last owner" validation from Data Model section 6 are **not** implemented by Store: Store tests only verify schema-level FK/unique/CHECK/cascade (including identity-provider deletion reclaiming only synced members), and explicitly hand off service-transaction validation tests to #99/#100/#101/#140/#125/#129 without claiming they are implemented.
- **mise tasks**: add `test-store`; `db-reset` recreates dev PostgreSQL and also removes the default SQLite dev database files under `.tmp/data` (stop the service first); `fmt`/`fmt-check` include the `schema` Go package.

## Alternatives

- **`github.com/mattn/go-sqlite3`**: mature but requires CGo, violating `CGO_ENABLED=0`, static binary and public-build constraints; rejected.
- **`github.com/ncruces/go-sqlite3 v0.39.0`**: evaluated as pure Go (wazero WASM) as well, but adds a WASM runtime layer and is still v0.x; `modernc.org/sqlite` matches this repo's `database/sql`/DSN `_pragma` usage directly and is chosen for now; any future switch requires new evaluation and ADR.
- **`database/sql` wrapper over `pgx/v5/stdlib` only**: feasible but gives up native `pgxpool` pooling and PostgreSQL error details; using `pgxpool` directly behind Store interfaces is clearer; rejected.
- **SQLite `:memory:` tests**: cannot cover WAL, `-shm` shared memory or file locking and are explicitly forbidden by #40; rejected.
- **PostgreSQL fingerprint by replaying DDL in a temporary schema**: requires extra `CREATE` schema privilege and performs DDL at startup with side-effect risk; rejected in favor of catalog introspection plus shared expression normalization.
- **Storing fingerprint/version in new `schema_meta` columns or a migration table**: violates #31's finalized shape and the "no migration chain/version table before v1.0.0" gate; rejected; fingerprint is deterministically recomputed from embedded DDL and live structure.
- **Separate SQLite read/write pools**: single-connection serialized semantics is chosen for #40 fail-closed foundation; read scaling is deferred to a future ADR with benchmarks and lock tests; rejected for now.

## Consequences

- Both dialects keep `CGO_ENABLED=0` with no local C toolchain; however `modernc.org/sqlite`/`modernc.org/libc` add binary/dependency footprint and `modernc.org/libc` must match the driver's pinned version.
- SQLite single connection serializes concurrent requests (lower throughput) but avoids lock upgrades/double-writer risks; WAL is enabled and future scaling needs concurrency/lock tests.
- PostgreSQL fingerprinting relies on the expression normalizer covering current schema expression shapes; adding new schema expression types or upgrading drivers will fail dual-dialect fingerprint tests first, requiring synchronized normalization/ADR/test updates.
- `schema_meta` remains three columns and is not a migration ledger; pre-v1.0.0 schema changes still edit both DDLs, update the Data Model and rebuild dev data; versioned migrations and upgrade tests remain #160–#162.
- Store implements no business CRUD/outbox/worker/#41 crypto; downstream must use the `DB`/`Tx` abstraction and enforce cross-table environment consistency, last-owner protection etc. in service transactions.

## Sources

- modernc.org/sqlite v1.64.0 docs and module: https://pkg.go.dev/modernc.org/sqlite@v1.64.0 · https://gitlab.com/cznic/sqlite · BSD-3-Clause license (https://gitlab.com/cznic/sqlite/-/raw/v1.64.0/LICENSE)
- pgx v5.14.0 docs and repository: https://pkg.go.dev/github.com/jackc/pgx/v5@v5.14.0 · https://github.com/jackc/pgx/releases/tag/v5.14.0 · MIT license (https://github.com/jackc/pgx/blob/v5.14.0/LICENSE)
- SQLite file format/PRAGMA/URI/locking: https://www.sqlite.org/wal.html · https://www.sqlite.org/pragma.html · https://www.sqlite.org/uri.html · https://www.sqlite.org/lang_transaction.html
- PostgreSQL catalogs and functions: https://www.postgresql.org/docs/18/catalog-pg-class.html · https://www.postgresql.org/docs/18/catalog-pg-attribute.html · https://www.postgresql.org/docs/18/catalog-pg-constraint.html · https://www.postgresql.org/docs/18/catalog-pg-index.html · https://www.postgresql.org/docs/18/functions-info.html · https://www.postgresql.org/docs/18/errcodes-appendix.html
- PostgreSQL 18 baseline: https://www.postgresql.org/docs/18/ (checked 2026-12-25)
- pgxpool configuration and transaction API: https://pkg.go.dev/github.com/jackc/pgx/v5@v5.14.0/pgxpool · https://pkg.go.dev/github.com/jackc/pgx/v5@v5.14.0#TxOptions
- Related decisions: [ADR 0002](./0002-schema-and-migration.md), [ADR 0008](./0008-sqlite-fail-closed.md), [ADR 0015](./0015-task-queue-worker-lifecycle.md), [Data Model](../data-model.md)

# ADR 0008: SQLite single-process mode and fail-closed boundaries

[简体中文](../../zh-CN/adr/0008-sqlite-fail-closed.md)

> Status: Draft (pending review)

## Context

SQLite suits lightweight single-node deployments, but WAL relies on same-host shared memory and allows only one writer, so it cannot safely support multi-process/multi-replica. The legacy implementation and matrix require SQLite to fail closed when cross-process primitives are needed; we must define which configurations are rejected and the single-process substitutes.

## Decision

- SQLite mode allows only `CONTAINIX_DB_DRIVER=sqlite` + `CONTAINIX_ROLE=all` + no HA/multi-process signal (`HA_ENABLED=false`, empty `INTERNAL_URL`/`INTERNAL_TOKEN`, unsplit role) + empty `CONTAINIX_DATABASE_URL`. Any violation exits non-zero at startup without listening.
- At startup, an exclusive non-blocking lock (`LOCK_EX|LOCK_NB`) on `<DATA_DIR>/containix.lock` ensures only one server process per data directory; failure fails closed.
- Database connections must enable and confirm `journal_mode=WAL`, `busy_timeout=5000`, `foreign_keys=ON`, `synchronous=FULL`; keep write transactions short and use `BEGIN IMMEDIATE` for read-modify-write to avoid lock-upgrade conflicts. `DATA_DIR` must be on a local filesystem; WAL does not work on network filesystems.
- Single-process semantics: outbox rows still persist for SSE replay and restart recovery, but post-commit wake-up uses in-process broadcast; tasks use single-process transactional claiming; the leader maintainer is this process; `/internal/*` returns 404.
- On startup, reclaim/adopt leases left by the previous instance (Agent ownership, task `running` rows, etc. per ADR 0011/0015); leftover leases must not be treated as another active replica.
- Any runtime path needing cross-process primitives must be disabled by config or return an explicit error; silently degrading to "best-effort multi-replica" is forbidden.

## Alternatives

- Allowing multiple processes to share one SQLite file (for example `ROLE=api` + `ROLE=worker`): WAL permits concurrent readers but still has one writer and relies on same-host shared memory; lock contention and consistency risks are high and it cannot scale to cross-host HA; fail-closed is clearer, rejected.
- Auto-falling back to single process when SQLite is configured with HA: hides deployment errors and causes replica state divergence; rejected.
- Defaulting to PostgreSQL: increases local development and single-node deployment cost; keeping SQLite as the default fits the lightweight positioning; rejected.

## Consequences

- SQLite has no HA; host failure requires downtime and restore from backup; no horizontal scaling.
- Accidentally starting a second process on the same directory fails during startup with a clear log instead of risking data corruption.
- Tests cover the config combination matrix, lock-file conflict, WAL/pragma assertions and startup recovery (`internal/config`, `internal/store`).

## Sources

- https://www.sqlite.org/wal.html
- https://www.sqlite.org/lang_transaction.html
- https://www.sqlite.org/pragma.html

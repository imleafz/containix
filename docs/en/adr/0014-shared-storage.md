# ADR 0014: Shared storage constraints and readiness write probe

[简体中文](../../zh-CN/adr/0014-shared-storage.md)

> Status: Draft (pending review)

## Context

Brand logos/login backgrounds, avatars, audit export artifacts and similar files must be readable by any replica; per-replica local volumes cause 404s after upload on other replicas. Matrix BRAND-02/AUTH-12 requires default `<DATA_DIR>/storage`, a non-default shared volume in multi-replica, fail-closed only for detectable mismatches at startup, and operator configuration plus a `/ready` write probe for the rest (downstream #122). We need executable decision and probe semantics.

## Decision

- Default `CONTAINIX_STORAGE_DIR=<DATA_DIR>/storage`, valid only in single-process mode.
- With an HA/multi-process signal, `STORAGE_DIR` must be explicitly set to an absolute path that is not the same path as the default `<DATA_DIR>/storage` (compared after abs/clean); unset, relative or same-as-default fails closed at startup (non-zero exit, no listener). When set to another path, sharedness cannot be verified in-process and relies on the operator-provided shared volume (NFS/PVC RWX, etc.) and the write probe.
- Startup verifies the storage directory can be created and written, failing closed otherwise. `DATA_DIR` stays on a local filesystem; SQLite DB/WAL/lock must not be placed on shared/network filesystems (WAL relies on same-host shared memory).
- The database stores relative object keys, not host absolute paths; persistent files include brand/avatars, audit export artifacts and cross-replica task attachments. Write order: unique object key to same-directory temp file → fsync → atomic `rename` → database transaction commits reference; if the DB commit fails, best-effort delete the orphan; concurrent uploads use unique keys; reads locate by DB reference, missing files return a stable 404/error with logs (public reads never leak paths).
- `/ready` write probe: write a unique probe file in `STORAGE_DIR`, fsync, read back and verify, delete; timeout 2s, result cached 5s; failure returns 503 without leaking internal paths; `/health` remains a liveness check returning 200.
- Backup/restore requires the database and `STORAGE_DIR` together; SQLite requires stopping the service and copying the data directory including WAL/lock; PostgreSQL uses native backups plus synchronized shared-storage backup.
- Undetectable sharedness mismatch (writable but not shared) cannot be proven in-process; docs state it as an operator responsibility and known risk without faking a detection result.

## Alternatives

- Cross-replica read/write probe files to verify sharing: requires knowing the expected replica count and adds cross-replica coordination/timing issues; the matrix only requires fail-closed for detectable mismatches; rejected as a startup gate, kept as operator responsibility plus write probe.
- Storing files as database BLOBs: bloats database size and backup/copy cost; SQLite bloat hurts WAL/recovery; rejected.
- Introducing object storage (S3/OSS) dependencies: adds external dependencies and deployment complexity, outside v0.1.0 scope; rejected.
- Always requiring explicit `STORAGE_DIR` (no default): raises single-node usage cost; keeping the default with HA-signal fail-closed suffices; rejected.

## Consequences

- Multi-replica deployments must mount a shared volume and explicitly configure `STORAGE_DIR`; single-node default remains zero-config.
- A failed write probe removes the replica from readiness (`/ready` 503), requiring operations monitoring and capacity alerts.
- Tests cover path decision combinations, atomic write and probe failure (`internal/storage`, `internal/config`, `/ready` integration).

## Sources

- https://www.sqlite.org/wal.html
- https://www.postgresql.org/docs/current/explicit-locking.html

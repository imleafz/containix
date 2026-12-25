# ADR 0007: PostgreSQL leader election and database leases

[简体中文](../../zh-CN/adr/0007-postgres-leader-election.md)

> Status: Draft (pending review)

## Context

Multi-replica deployments need singleton maintenance (cleanup, GC, periodic sealing, expired-task recovery, etc.) and a replica liveness view. Process-local flags or file locks are unacceptable, and introducing a new coordination service for leadership is undesirable.

## Decision

- Use a database lease table `leader_leases` (columns finalized by #31) with at least `name`, `holder_id`, monotonic `term`, `acquired_at`, `renewed_at`, `expires_at`. Acquire, renew and release are conditional updates/atomic transactions; `term` increments on every leadership change.
- Default lease TTL 30s, renewal interval 10s; only processes with role `worker`/`all` and a live replica registration (heartbeat within 15s, not `draining`/`left`) are candidates.
- The replica registry `replicas` records instance ID, role, `internal_url`, heartbeat and state; heartbeat every 5s, lost after 15s without update. Use database time to avoid replica clock skew.
- The leader runs singleton maintenance (for example outbox/task retention cleanup, stale replica GC, periodic audit sealing, task lease recovery); every singleton side effect must verify/carry `term` or be idempotent; failed renewal stops side effects immediately and steps down.
- Without a leader, singleton maintenance pauses and logs/metrics are recorded; falling back to "every replica runs it" is forbidden. Graceful shutdown releases the lease; takeover takes at most the TTL.
- SQLite single-process mode uses the sole process as maintainer without creating/competing for multi-replica leases; SQLite with any HA signal fails closed at startup.

## Alternatives

- PostgreSQL session-level advisory locks: auto-release on disconnect is convenient, but there is no persisted `term` fence, pool/reconnect semantics are tricky and observability/testing are harder; not used as the source of truth, may be added only as an optimization.
- etcd/Redis leader election: adds infrastructure and failure domains and conflicts with ADR 0001/0005 dependency policy; rejected.
- File locks or process-local singleton flags: single-host only, cannot serve multi-replica; rejected.
- Random backoff/periodic jobs on every replica: duplicate side effects; rejected.

## Consequences

- Failover window is about one lease TTL (30s); brief overlap is possible during partitions, and singleton side effects rely on `term` fencing and idempotency to converge.
- Deployments with only `api` replicas and no `worker`/`all` will not run background maintenance or tasks; this is an operator configuration error and must be documented.
- Tests must cover single winner under concurrent acquisition, takeover after expiry/release, self-fencing on lost renewal and monotonic `term` (`internal/store`, `internal/ha`).

## Sources

- https://www.postgresql.org/docs/current/explicit-locking.html
- https://www.postgresql.org/docs/current/sql-select.html#SQL-FOR-UPDATE-SHARE

# ADR 0006: Multi-replica and high-availability topology

[简体中文](../../zh-CN/adr/0006-multi-replica-ha.md)

> Status: Draft (pending review)

## Context

Containix needs both lightweight single-node deployment and multi-replica high availability. Existing docs say SQLite for single-process and PostgreSQL for multi-replica, but role semantics, stateless sessions, failover windows and default configuration have not been turned into executable decisions.

## Decision

- The default mode is single-process `ROLE=all` + SQLite + local `DATA_DIR` + default `STORAGE_DIR`, with no HA guarantee.
- Multi-replica requires PostgreSQL, `CONTAINIX_HA_ENABLED=true`, a shared `STORAGE_DIR` visible to all replicas and an internal forwarding token; `api` replicas require no sticky sessions and any replica can serve any request.
- Roles: `api` only serves HTTP (pages, API, SSE/WS, Agent tunnel, `/internal/*`) and neither claims tasks nor competes for leadership; `worker` serves no user HTTP entry point (health/metrics listeners finalized by #36), consumes tasks and competes for leadership; `all` does both. Invalid roles fail startup.
- The database and shared storage are the only sources of truth; in-process caches may only be bounded, non-authoritative optimizations. Authentication, authorization, sessions, ownership, tasks and event state all follow the database.
- Failover: after API replica loss clients reconnect to any replica; SSE resumes by cursor; Agents reconnect after lease release/expiry; worker tasks and leader singleton maintenance take over per their lease TTLs (see ADR 0007/0011/0015).
- No Redis, etcd or message broker is introduced; exact global rate limiting is delegated to the ingress reverse proxy (ADR 0012). Default TTLs and configuration are in the [Non-Functional Capability Decision Table](../specs/non-functional-decisions.md).
- Any HA/multi-process signal with SQLite fails closed at startup (ADR 0008); HA config missing an internal token or with a shared-storage mismatch also fails closed at startup (ADR 0011/0014).

## Alternatives

- SQLite multi-process sharing a data directory: WAL relies on same-host shared memory and a single writer, cannot provide cross-host HA; rejected.
- Relying on Redis/etcd for sessions, locks and broadcast: adds new infrastructure and failure domains, conflicts with stdlib-first and the existing dependency policy; rejected.
- Sticky sessions and authoritative in-process state: replica loss loses state and conflicts with the stateless API goal; rejected.
- Single-node-only shape: fails multi-replica and rolling-upgrade requirements; rejected.

## Consequences

- Multi-replica deployments need PostgreSQL, a shared volume and an internal token; deployment/operations docs are updated accordingly.
- Multi-replica rate limiting is an approximate global quota; SSE/WS and Agent tunnels reconnect from the client/Agent when their replica drops, with no connection migration guarantee.
- Failover has a worst-case window of about one lease TTL, relying on database leases and fencing to prevent dual leaders; tests need two-replica and real-Agent integration environments (#47/#78/#81).

## Sources

- https://www.postgresql.org/docs/current/explicit-locking.html
- https://www.sqlite.org/wal.html
- https://www.sqlite.org/lang_transaction.html

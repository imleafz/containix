# Data Model

[简体中文](../zh-CN/data-model.md)

Before v1.0.0 the repository keeps one initial DDL per dialect: `schema/sqlite.sql` and `schema/pg.sql`. There is no migration chain; changing the schema during development rebuilds local data.

## Invariants checklist

The redesigned schema must preserve or explicitly drop each of these behaviors:

- UUIDv7 ids and UTC millisecond timestamps
- User sessions, token generation, revocation reasons and API key hashes
- Teams, roles, environment grants, object ownership and sharing
- Audit logs, hash-chain anchors, outbox tables and retention rules
- Agent ownership leases, replica heartbeats and upgrade orchestration
- Team quota reservations, identity bindings and notification delivery state
- Image scan results and deploy gating decisions

## Non-functional data invariants

Behavioral requirements on the schema from the [Non-Functional Capability Decision Table](./specs/non-functional-decisions.md) and ADR 0006–0015 (table/column names and indexes finalized by #31):

- Replicas and maintenance: `replicas` records instance ID, role, `internal_url`, heartbeat and state; `leader_leases` is unique by name with monotonic `term` and expiry; leader and replica clocks use database time.
- Event outbox: globally monotonic `seq` (rollback gaps allowed), UUIDv7 `id`, topic/type, optional `env_id`, redacted JSON payload, expiry, plus the pruning watermark `pruned_through_seq` for SSE truncation detection (advanced monotonically in the cleanup transaction).
- Ownership and tasks: `agent_ownership` is keyed by node with a single holder and lease fence/expiry; the task table stores state, attempts, available time, owner, `lease_id` fence, lease expiry and an optional unique idempotency key; state updates are guarded by the fence condition.
- Audit chain: log rows carry `chain_id`, `chain_seq`, `prev_hash`, `row_hash`; a chain registry records replicas and ranges; the anchor table stores contiguous `from_seq..to_seq`, `head_hash`, `key_id`, HMAC and previous-anchor MAC, and supports `kind=prune` markers; signing key material is never stored in business tables.
- Delivery isolation: event streaming, audit forwarding and notification delivery use independent outbox/delivery tables, all with at-least-once delivery and idempotency/dedupe fields.

Shape parity between SQLite and PostgreSQL is checked by tests described in [gates](./dev/gates.md). From v1.0.0 onward, versioned migrations become mandatory.

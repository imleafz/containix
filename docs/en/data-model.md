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

Shape parity between SQLite and PostgreSQL is checked by tests described in [gates](./dev/gates.md). From v1.0.0 onward, versioned migrations become mandatory.

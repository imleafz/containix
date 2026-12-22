# Operations

[简体中文](../zh-CN/operations.md)

## Health and observability

`/health` and `/ready` are unauthenticated; `/ready` checks real dependencies. Structured JSON logs include request IDs. Prometheus metrics are exposed on a protected endpoint.

## Storage and backup

SQLite mode: stop the process and copy the data directory. PostgreSQL mode: use native backup tooling. Shared file storage must be visible to every replica when multi-replica is enabled.

## Upgrades

Pre-v1 releases do not guarantee database compatibility; rebuild data when the initial schema changes. From v1.0.0 onward, use the migration mechanism and the published upgrade notes.

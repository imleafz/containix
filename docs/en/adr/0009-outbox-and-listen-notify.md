# ADR 0009: Transactional outbox and LISTEN/NOTIFY

[简体中文](../../zh-CN/adr/0009-outbox-and-listen-notify.md)

> Status: Draft (pending review)

## Context

Pages and the API need a unified activity/event stream shared across replicas. An in-process event bus loses events across replicas; relying directly on PostgreSQL notifications couples delivery semantics to a non-durable mechanism. We need an event foundation with transactional consistency and low-latency wake-up.

## Decision

- All domain state changes and their outbox rows commit in the same database transaction; rollback produces no event. An outbox row has at least globally monotonic `seq` (rollback gaps allowed), UUIDv7 `id`, topic/type, optional `env_id` pre-filter hint, redacted JSON payload, created/expiry times; default payload cap 64 KiB, secrets and plaintext credentials forbidden.
- Event payloads carry no authorization facts; delivery filters by the subscriber's current database facts (environment visibility + object ownership).
- PostgreSQL: business transactions only insert outbox rows; after commit, best-effort `pg_notify('containix_events', '<seq>')` acts as a wake-up hint and never decides business transaction success. Each replica uses a dedicated LISTEN connection (not the request pool), reconnecting with exponential backoff 1s..30s; regardless of notifications, poll the outbox every 2s by default as fallback.
- SQLite: broadcast in-process after commit while still reading persisted outbox rows by `seq` for SSE replay and restart recovery; no cross-process notification.
- Retention and watermark: default 24h (`CONTAINIX_EVENT_RETENTION`, range 1h..7d); the cleanup transaction deletes expired rows and monotonically advances the `pruned_through_seq` watermark for SSE truncation detection.
- At-least-once delivery: consumers dedupe by event `id`/`seq`; each subscriber has a bounded buffer defaulting to 256 events, disconnecting on overflow and reconnecting by cursor.
- Audit forwarding and notification delivery use their own outbox/delivery tables (AUD-03/NTF-02), decoupled from the event outbox.

## Alternatives

- In-process event bus only: loses events across replicas and on process crash; rejected.
- Treating `NOTIFY` as the durable source of truth or requiring guaranteed notifications: notifications are non-durable and may coalesce/drop, and a full notification queue can fail commits; rejected.
- Outbox polling only: simple but latency bounded by the poll interval; polling is retained as fallback, not the sole mechanism.
- External brokers such as Kafka/NATS: add operational dependencies and deployment cost, violating dependency policy; rejected.

## Consequences

- Event delivery is at-least-once; front ends/consumers must be idempotent by cursor or event ID; polling adds a fixed database read load.
- Lost notifications or LISTEN disconnects affect latency only, not eventual visibility; `NOTIFY` payload stays tiny (only `seq`), avoiding the default 8000-byte limit and queue pressure.
- Needs outbox table, cleanup job and watermark table/column (finalized by #31), plus transactional atomicity, reconnect and retention tests.

## Sources

- https://www.postgresql.org/docs/current/sql-notify.html
- https://www.postgresql.org/docs/current/sql-listen.html
- https://www.sqlite.org/wal.html

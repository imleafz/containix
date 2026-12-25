# ADR 0015: Task queue and worker lifecycle

[简体中文](../../zh-CN/adr/0015-task-queue-worker-lifecycle.md)

> Status: Draft (pending review)

## Context

Image pull/build, image scanning, audit exports, notification delivery, deploy sagas and similar need durable background tasks safely distributed across worker replicas with crash recovery and graceful shutdown. No in-process queue or external message middleware is acceptable; we need explicit state machine, claim fencing, retry, cancellation and drain semantics (downstream #44).

## Decision

- Tasks persist in a database task table (columns finalized by #31); states `queued → running → succeeded | failed | canceled`, and an unclaimed `queued` task may transition directly to `canceled`; terminal states irreversible; retryable failures return to `queued` and increment attempts. Default max 3 attempts (including the first), backoff base 2s, exponential ×2, cap 5m, ±20% jitter; permanent errors go directly to `failed`.
- Enqueue commits in the same transaction as the triggering domain state change; failure rolls back the whole transaction (fail-closed); an optional unique idempotency key is supported (task-backed async endpoints use the `Idempotency-Key` request header; semantics in [ADR 0019](./0019-api-contract-and-route-conventions.md)/the API contract spec: same key+fingerprint returns `202` + existing task snapshot + `Idempotent-Replayed: true`, different fingerprint `409 IDEMPOTENCY_KEY_REUSED`, keys namespaced by principal + endpoint into `tasks.idempotency_key`); no local in-memory queue.
- PostgreSQL claim: in a short transaction `SELECT ... FROM tasks WHERE state='queued' AND available_at <= now ORDER BY ... LIMIT 1 FOR UPDATE SKIP LOCKED`, writing `lease_owner`, `lease_id` (fence), `lease_expires_at=now+60s` and incrementing `attempts=attempts+1`; heartbeat renews every 20s while running; all progress/result/state updates are conditional on `(id, lease_owner, lease_id)`, and an old holder affecting 0 rows fails and stops. A worker reaching its local lease deadline without renewal must self-cancel its context.
- SQLite single-process claim: `BEGIN IMMEDIATE` + in-process mutex, no `SKIP LOCKED`; on startup recover `running` rows left by the previous instance in this data directory (attempts already counted; requeue if below cap, otherwise `failed` such as `worker_crash`); the single-process lock guarantees no concurrent owner.
- Recovery: the leader every 10s (and on startup) recovers `running` tasks with expired leases using conditional updates; requeue if below max attempts, otherwise `failed` (such as `lease_expired`).
- Cancellation: an unclaimed `queued` task may be canceled directly to `canceled` by the user; for a running task, user cancellation writes a cancel-request marker, the worker observes it on heartbeat/checkpoints and cancels cooperatively, ending `canceled`; operations that cannot be canceled stop at the next checkpoint; shutdown-induced cancellation is not user cancellation and requeues if below cap.
- Worker lifecycle: only `worker`/`all` claim tasks; start registers replica heartbeat; on SIGINT/SIGTERM immediately stop claiming new tasks and mark `draining`, keep heartbeating running tasks until completion or `CONTAINIX_SHUTDOWN_TIMEOUT` (default 30s); at deadline cancel execution and requeue unfinished tasks when below the attempt cap, releasing leases; forced exit is covered by lease expiry. `api` executes no tasks.
- Delivery semantics: at least once; handlers must be idempotent or checkpoint-resumable; progress and terminal events are written to the outbox in the same transaction (activity center); terminal tasks are retained 7 days by default before cleanup (domain may override).
- Failure semantics: when the database is unavailable, neither claim nor fall back to a local queue; reconnect with backoff; enqueue failure returns an error to the caller; after lease loss the old worker must not write state/results; cancellation/failure must never fake a success terminal state.

## Alternatives

- In-process goroutine queue: loses tasks on process restart/replica failure and cannot distribute across replicas; rejected.
- External queues such as Redis/Kafka: add new dependencies and operational failure domains, violating dependency policy; rejected.
- Using PostgreSQL LISTEN/NOTIFY directly as the task queue: notifications are non-durable and may be lost, so cannot be the task source of truth; only usable as a wake-up hint combined with polling.
- Only the leader executing all tasks serially: long tasks block others and worker capacity cannot scale; rejected.

## Consequences

- At-least-once delivery requires idempotent/checkpointable handlers; duplicate side effects are contained by domain logic and fenced conditional updates.
- Failure recovery has a task lease window of up to about 60s; unfinished tasks requeue within the default 30s shutdown grace, consuming attempts.
- Tests cover state machine, backoff, concurrent claiming, lease recovery, fence rejection, cancellation and drain (`internal/worker`, `internal/store`).

## Sources

- https://www.postgresql.org/docs/current/sql-select.html#SQL-FOR-UPDATE-SHARE
- https://www.postgresql.org/docs/current/sql-notify.html
- https://www.sqlite.org/lang_transaction.html

# Operations

[简体中文](../zh-CN/operations.md)

## Health and observability

`/health` and `/ready` are unauthenticated; `/ready` checks real dependencies (database and `STORAGE_DIR` write probe, cached 5s) and returns 503 without leaking internal paths on failure. Structured JSON logs include request IDs. Prometheus metrics are exposed on a protected endpoint.

## Storage and backup

- SQLite mode: stop the process and copy the entire data directory including WAL/lock files; `DATA_DIR` must be on a local filesystem.
- PostgreSQL mode: use native backup tooling and back up shared `STORAGE_DIR` in sync.
- With multi-replica, `STORAGE_DIR` must be explicitly configured to a non-default path visible to all replicas; the process can only run a write probe and cannot verify sharedness, which relies on deployment discipline and storage alerts.

## Leases, draining and failover

- On SIGINT/SIGTERM a replica drains: stop new connections/forwarding, release leader/Agent leases, close long-lived connections, and wait for in-flight requests and worker tasks up to `CONTAINIX_SHUTDOWN_TIMEOUT` (default 30s), then force exit.
- After abnormal exit, heartbeat and lease TTLs drive takeover: leader ~30s, Agent ownership ~30s, tasks ~60s; SSE clients reconnect by cursor and refresh snapshots on `reset`.
- Agent tunnel disconnect/reconnect, node credential rotation/revocation and internal forwarding error semantics are in [Agent and Tunnel Protocol v1](./specs/agent-tunnel-protocol-v1.md) (draft, pending review); drain notifies Agent via `drain` control message and closes with `1001`, and after lease release Agent reconnects to a healthy replica with jittered backoff.
- At least one `worker` or `all` replica must run for background tasks and singleton maintenance.

## Rate limiting

Application rate limiting is a per-replica local in-memory token bucket: counters reset on restart and multi-replica totals scale approximately; configure exact global quotas at the ingress reverse proxy. Over limit returns 429 with `Retry-After`.

## Upgrades

Pre-v1 releases do not guarantee database compatibility; rebuild data when the initial schema changes. From v1.0.0 onward, use the migration mechanism and the published upgrade notes.

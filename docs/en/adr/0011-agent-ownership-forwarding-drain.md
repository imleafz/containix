# ADR 0011: Agent ownership leases, internal forwarding and draining

[简体中文](../../zh-CN/adr/0011-agent-ownership-forwarding-drain.md)

> Status: Draft (pending review)

## Context

Agents are outbound-only and keep a long tunnel to the control plane; in multi-replica deployments the tunnel lives only in one `api`/`all` replica's memory. Any replica receiving a request for that Agent must safely locate the holder and forward, avoiding dual holders, leaked connections on disconnect and lost requests on shutdown. The matrix requires SQLite to fail closed for cross-process primitives and fixes "refresh once on ownership change" and drain release.

## Decision

- Ownership leases live in `agent_ownership` (columns finalized by #31), keyed by node with `owner_id`, lease identifier/fence, acquire/renew/expiry times; at most one valid holder per node at a time. Default TTL 30s, renew 10s.
- Tunnels are established and held only by the `api`/`all` replica holding the lease, renewed continuously; a new connection must not steal an unexpired lease and gets a stable conflict response (`409 AGENT_OWNERSHIP_CONFLICT` or `503 AGENT_UNAVAILABLE` + `Retry-After` and `503 INTERNAL_FORWARD_UNAVAILABLE` + `Retry-After`, finalized by [ADR 0019](./0019-api-contract-and-route-conventions.md)), with Agent retry/backoff; takeover is allowed after the holder becomes `draining`/`left` or the lease expires.
- On failed renewal, fence mismatch or loss of database connectivity, immediately self-fence: stop new forwarding, cancel in-flight proxied operations and close the tunnel; never serve under the old lease.
- Replica registry `replicas` records instance ID, role, `internal_url` and heartbeat state; heartbeat every 5s, lost after 15s; routing only selects live `active` holders.
- Internal forwarding: the entry replica handles authentication, authorization and user audit; when the tunnel is on another live replica, call `/internal/*` via its registered `internal_url`, propagating request ID and necessary analysis context; the forwarding hop trusts only the internal token and performs transport without repeating user authorization or duplicate user audit.
- Internal token: `/internal/*` verifies `CONTAINIX_INTERNAL_TOKEN` (constant-time comparison, never logged) in the fixed header `X-Containix-Internal-Token` ([ADR 0019](./0019-api-contract-and-route-conventions.md) and the API contract spec); when internal forwarding is not enabled, `/internal/*` returns 404; HA/internal forwarding enabled with a missing or shorter-than-32-byte token fails closed at startup; invalid/missing token returns `401 UNAUTHENTICATED`.
- Ownership-change retry: the stale holder returns `409 AGENT_OWNERSHIP_CONFLICT` before executing side effects; the entry replica refreshes ownership from the database and retries at most once, only if the request body was not sent/no side effect occurred or failure was definitely pre-connect; once streaming started or outcome is ambiguous, do not retry; return a stable 503 `INTERNAL_FORWARD_UNAVAILABLE` + `Retry-After` (or `AGENT_UNAVAILABLE`) and let the client decide.
- No live owner, Agent offline or forwarding unreachable: fail closed with `503 AGENT_UNAVAILABLE` or `503 INTERNAL_FORWARD_UNAVAILABLE` + `Retry-After`; bypassing the lease to dial the Agent directly or falling back to a stale owner is forbidden.
- Drain (SIGINT/SIGTERM): within 1s mark `draining`, stop new user connections/internal forwards, release the leader lease, stop claiming new tasks; close SSE/WS/log long connections; stop new tunnel operations, close this replica's Agent tunnels and release ownership leases after closing; wait for non-tunnel in-flight requests and worker tasks up to `CONTAINIX_SHUTDOWN_TIMEOUT` (default 30s), force-cancel and exit at deadline; if the database is unavailable, close locally and rely on TTL expiry.
- Abnormal exit has no graceful marker; recovery relies on heartbeat (15s), leader lease (30s), Agent ownership lease (30s) and task lease (60s) expiry.

## Alternatives

- Sticky load balancing pinning a node's requests to the tunnel-holding replica: still fails on Agent reconnect and replica loss, and an external LB cannot see tunnel ownership; rejected.
- PostgreSQL session advisory locks as ownership: pool/disconnect behavior and the lack of a persisted lease fence are less clear than a table lease, and it is not dialect-neutral; rejected.
- Entry replica dialing a second connection directly to the Agent: Agents are outbound-only and owned by one replica; dual tunnels cause state split; rejected.
- Retrying every request unconditionally after ownership change: non-idempotent Docker operations may duplicate side effects; rejected; only a single refresh-and-retry before side effects is allowed.

## Consequences

- Failover/reconnect has a lease window of up to about 30s; drain releasing leases lets Agents reconnect to other replicas quickly.
- Tunnel-bound requests take one extra internal hop, requiring internal token and network reachability; streaming requests break when the holding replica fails and clients must reconnect.
- Needs two-replica + real-Agent integration tests covering ownership races, single 409 retry, token validation, drain and failover (#47/#78/#81).

## Sources

- https://www.postgresql.org/docs/current/explicit-locking.html
- https://www.postgresql.org/docs/current/sql-select.html#SQL-FOR-UPDATE-SHARE
- https://www.sqlite.org/wal.html

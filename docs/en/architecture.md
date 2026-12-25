# Architecture

[简体中文](../zh-CN/architecture.md)

## Shape

One Go module produces two binaries:

- `containix`: server with roles `api`, `worker`, `all`; serves Web pages, JSON API, SSE and WebSockets on one port.
- `containix-agent`: outbound-only node agent; tunnels data-plane traffic back to the local daemon or apiserver.

The runtime image contains the static Go binaries and required external tools (Helm, scanner hooks). It does not contain Node, Next.js or nginx.

## Request chain

Authentication → module gates → authorization → handler/service → audit → response. Authorization is evaluated per request from database facts; tokens never carry authorization.

Web pages and the API call the same service layer. HTML routes must declare authentication, permissions, CSRF and audit metadata in the route registry.

## State and HA

Multi-replica behavior is decided in the [Non-Functional Capability Decision Table](./specs/non-functional-decisions.md) and ADR 0006–0015:

- The default is single-process SQLite `ROLE=all`; SQLite fails closed at startup on any HA/multi-process signal (ADR 0006/0008). Multi-replica uses PostgreSQL, a shared `STORAGE_DIR` and an internal forwarding token; `api` replicas need no sticky sessions.
- PostgreSQL leader election uses a database lease table with a monotonic fence (ADR 0007); Agent tunnels are pinned to their owner replica by node ownership leases, other replicas forward via `/internal/*`, and drain releases leases (ADR 0011); background tasks are distributed via a database task table and leases (ADR 0015).
- Domain state and outbox rows commit in one transaction; PostgreSQL `LISTEN/NOTIFY` is only a wake-up hint with polling fallback, while SQLite uses in-process broadcast (ADR 0009). The SSE event stream resumes by monotonic cursor and sends `reset` first on truncation (ADR 0010).
- Persistent files live in shared `STORAGE_DIR`; multi-replica requires an explicit non-default path and relies on the shared volume and `/ready` write probe (ADR 0014); rate limiting is a per-replica local token bucket (ADR 0012); audit uses per-replica hash chains + HMAC-SHA256 anchors (ADR 0013).

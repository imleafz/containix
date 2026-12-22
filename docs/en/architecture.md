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

Phase 1 ADRs decide multi-replica behavior. The intended defaults are: SQLite for single-process use, PostgreSQL for multi-replica, database-backed leader election, outbox events and ownership leases. SQLite modes that require cross-process primitives fail closed.

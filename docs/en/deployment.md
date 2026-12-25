# Deployment

[简体中文](../zh-CN/deployment.md)

## Artifacts

- Server image: static Go binary, embedded UI assets, pinned Helm CLI and scanner hooks.
- Agent image and Helm chart: deployed on managed nodes.
- Compose example: `deploy/docker-compose.yml`; development-only Postgres: `deploy/docker-compose.dev.yml`.

## Modes

- Default single-process mode: `CONTAINIX_ROLE=all` + SQLite + local data volume (including `DATA_DIR` and default `STORAGE_DIR=<DATA_DIR>/storage`), no HA.
- Multi-replica mode: PostgreSQL + `CONTAINIX_HA_ENABLED=true` + at least two server processes (for example two `api` replicas and one `worker` replica, or two `all` replicas) + a shared `STORAGE_DIR` visible to all replicas (explicit absolute path and not the same path as the default `<DATA_DIR>/storage`) + internal token `CONTAINIX_INTERNAL_TOKEN` and each `api`/`all` replica's `CONTAINIX_INTERNAL_URL`. `api` replicas need no sticky sessions.
- SQLite with any HA/multi-process signal, or the default/relative `STORAGE_DIR` with multi-replica, fails closed at startup. `STORAGE_DIR` must not be the same path as the default `<DATA_DIR>/storage`; `DATA_DIR` must use a local volume. `STORAGE_DIR` should mount a shared volume (for example NFS/PVC RWX).
- Background tasks and leader singleton maintenance are owned by `worker`/`all` roles; deploying only `api` means tasks never run.
- Exact global rate limiting across replicas must be configured at the ingress reverse proxy/gateway; application rate limiting is a per-replica local token bucket (see the [Non-Functional Capability Decision Table](./specs/non-functional-decisions.md) and [ADR 0012](./adr/0012-rate-limit-scope.md)).

TLS and reverse proxying are external; configure trusted-proxy headers before relying on client IP or secure cookies. SSE/WS proxies must disable response buffering and allow long-lived connections.

The server listens on one port and serves pages, API, SSE and WebSockets. See [operations](./operations.md) for health checks, storage and backup notes.

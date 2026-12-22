# Deployment

[简体中文](../zh-CN/deployment.md)

## Artifacts

- Server image: static Go binary, embedded UI assets, pinned Helm CLI and scanner hooks.
- Agent image and Helm chart: deployed on managed nodes.
- Compose example: `deploy/docker-compose.yml`; development-only Postgres: `deploy/docker-compose.dev.yml`.

## Modes

SQLite is a single-process mode with a local volume. PostgreSQL supports multi-replica deployments. TLS and reverse proxying are external; configure trusted-proxy headers before relying on client IP or secure cookies.

The server listens on one port and serves pages, API, SSE and WebSockets. See [operations](./operations.md) for health checks, storage and backup notes.

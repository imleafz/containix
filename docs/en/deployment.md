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

TLS and reverse proxying are external; the application defaults to `__Host-` Secure cookies (localhost development exception) and assumes external HTTPS. Configure trusted-proxy CIDRs before relying on client IP, Origin or forwarded-proto headers (variable names aggregated by #36/#38; direct `RemoteAddr` only by default), otherwise Origin/CSRF, HSTS and IP-dimension rate limiting are unreliable. HSTS is sent only on trusted HTTPS requests. SSE/WS proxies must disable response buffering and allow long-lived connections; the Agent tunnel (`/api/v1/agent/tunnel`) and user exec WebSocket share the same port, so the reverse proxy must support HTTP/1.1 WebSocket Upgrade, pass `Authorization`/`Sec-WebSocket-Protocol`, disable response buffering, have idle timeout ≥60s and no total connection duration limit. Production Agents use only `wss://` (TLS 1.2+ certificate/hostname verification; plaintext only for loopback development); TLS may terminate at the reverse proxy or in the application. SSRF, upload/path, CSP/security headers/CORS and log redaction policy are in the [Security Baseline](./specs/security-baseline.md) and [ADR 0016–0018](./adr/README.md); tunnel protocol and policy are in [Agent and Tunnel Protocol v1](./specs/agent-tunnel-protocol-v1.md) and ADR 0021/0022 (draft, pending review).

The server listens on one port and serves pages, API, SSE and WebSockets. See [operations](./operations.md) for health checks, storage and backup notes.

# Architecture

[简体中文](../zh-CN/architecture.md)

## Shape

One Go module produces two binaries:

- `containix`: server with roles `api`, `worker`, `all`; `api`/`all` serve Web pages, JSON API, SSE, WebSockets, Agent tunnel, internal forwarding and probes/ops endpoints on the single port `CONTAINIX_ADDR` (default `:8090`); `worker` serves no user ingress and exposes only `/health`, `/ready`, `/metrics` and pprof on `CONTAINIX_WORKER_ADDR` (default `:8091`).
- `containix-agent`: outbound-only node agent; tunnels data-plane traffic back to the local daemon or apiserver and listens on no port.

The runtime image is multi-stage built with static binaries on distroless/static as non-root (`65532:65532`), a read-only root filesystem and a minimal writable whitelist, and bundles pinned external tools (Helm `4.3.3`, Trivy `0.77.0`); it contains no Node, Next.js, nginx or shell. The complete topology/configuration/logging/metrics/TLS/trusted-proxy/external-tool/backup/image baseline is in the [Deployment, Observability and External Tooling Baseline](./specs/deployment-observability-baseline.md) and [ADR 0023/0024](./adr/README.md) (draft, pending review; a baseline rather than implemented until #153/#154 etc. land).

## Request chain

Request ID/recovery/security headers → route match and metadata → module gate (disabled or unreadable settings return 404 before authentication, anti-enumeration) → phase-one pre-auth rate limit (IP fallback + bounded account identifier pre-extraction on public auth endpoints) → authentication (mixed credentials 401) → CSRF/Origin (cookie and public-form unsafe methods) → phase-two principal rate limit (after auth, before authorization) → authorization → handler/service → audit → response. Authorization is evaluated per request from database facts; tokens and API keys never carry authorization and authorization results are not cached across requests.

Web pages and the API call the same service layer. HTML/fragment/API/machine routes must declare authentication, permissions, CSRF, module gate, audit, rate-limit, concurrency and idempotency metadata in the route registry; `/access-surface` shares one source with menus/route guards/backend denials. The security baseline (cookie sessions, API keys, permission catalog and access surface, SSRF/upload/path, CSP/security headers/CORS/redaction) is in the [Security Baseline](./specs/security-baseline.md) and [ADR 0016–0018](./adr/README.md).

JSON API versioning, response envelope, error codes, pagination/filtering, idempotency/concurrency/batch, OpenAPI 3.2.1 generation and validation gate, route metadata and htmx 4 response conventions are in the [API Contract, Error Model and Route Conventions](./specs/api-contract.md) and [ADR 0019](./adr/0019-api-contract-and-route-conventions.md) (draft, pending review); the contract is generated from Go source/route descriptors into `docs/openapi/openapi-v1.json` and compared against the implementation in CI.

Web pages are rendered by a layered templ component library (primitive/layout/feature/page); pages and htmx fragments share services, authorization and error translation. HTML/fragment responses follow explicit attribute inheritance, `HX-Request-Type`, `hx-status:422` error fragments, `<hx-partial>`/`HX-Trigger` and the SSE fragment stream; JS is limited to a closed list of interaction islands, and static assets are built by esbuild/Tailwind into content-hashed files embedded via `go:embed` (no CDN). Theme/white-label tokens, locale, copy, accessibility and browser matrix are in the [Web UI Engineering Conventions](./specs/web-ui-conventions.md) and [ADR 0020](./adr/0020-web-ui-engineering-conventions.md) (draft, pending review).

The Agent is outbound-only and connects via the server's single port at `GET /api/v1/agent/tunnel` (WebSocket subprotocol `containix.tunnel.v1` + yamux); the control stream carries register/heartbeat/capabilities/drain/revoke, data streams carry a `CNXS` prelude and route to fixed virtual targets (Docker daemon/apiserver reverse proxy, node file TLV channel, controlled TCP relay); user terminal WS unifies `containix.exec.binary.v1` while keeping legacy text compatibility. Protocol details, yamux config, close codes, policy filtering and internal forwarding contract are in [Agent and Tunnel Protocol v1](./specs/agent-tunnel-protocol-v1.md), [ADR 0021](./adr/0021-agent-tunnel-protocol-v1.md) and [ADR 0022](./adr/0022-agent-runtime-policy-and-version-compatibility.md) (draft, pending review).

## State and HA

Multi-replica behavior is decided in the [Non-Functional Capability Decision Table](./specs/non-functional-decisions.md) and ADR 0006–0015:

- The default is single-process SQLite `ROLE=all`; SQLite fails closed at startup on any HA/multi-process signal (ADR 0006/0008). Multi-replica uses PostgreSQL, a shared `STORAGE_DIR` and an internal forwarding token; `api` replicas need no sticky sessions. Configuration variables, ports/probe responsibilities, TLS/trusted proxies, log/metric protection and backup/recovery baselines are in the [Deployment, Observability and External Tooling Baseline](./specs/deployment-observability-baseline.md) (ADR 0023/0024, draft pending review).
- PostgreSQL leader election uses a database lease table with a monotonic fence (ADR 0007); Agent tunnels are pinned to their owner replica by node ownership leases, other replicas forward via `/internal/*`, and drain releases leases (ADR 0011); background tasks are distributed via a database task table and leases (ADR 0015).
- Domain state and outbox rows commit in one transaction; PostgreSQL `LISTEN/NOTIFY` is only a wake-up hint with polling fallback, while SQLite uses in-process broadcast (ADR 0009). The SSE event stream resumes by monotonic cursor and sends `reset` first on truncation (ADR 0010).
- Persistent files live in shared `STORAGE_DIR`; multi-replica requires an explicit non-default path and relies on the shared volume and `/ready` write probe (ADR 0014); rate limiting is a per-replica local token bucket (ADR 0012); audit uses per-replica hash chains + HMAC-SHA256 anchors (ADR 0013).

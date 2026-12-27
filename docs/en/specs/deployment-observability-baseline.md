# Deployment, Observability and External Tooling Baseline (Draft)

[简体中文](../../zh-CN/specs/deployment-observability-baseline.md)

> Status: **draft, pending review** (issue #36). This document fixes the baseline for deployment topology, configuration, observability, TLS/trusted proxies, external tools, backup/recovery and image constraints. It **does not mean these capabilities are implemented in runtime code or have passed review**. Decisions and alternatives are recorded in [ADR 0023](../adr/0023-deployment-config-observability-baseline.md) and [ADR 0024](../adr/0024-operations-tooling-image-baseline.md).
>
> Implementation boundaries: #38 lands configuration loading, the composition root, SQLite/HA fail-closed behavior and `.env.example`; #40 lands the `internal/store` dual-dialect drivers (`modernc.org/sqlite` and `pgx/v5`, pure Go), SQLite WAL/PRAGMAs/single connection/lock handoff, PostgreSQL pool/timeouts, embedded-DDL `schema_meta` initialization and structural fingerprinting ([ADR 0026](../adr/0026-store-dual-dialect-drivers-and-schema-fingerprint.md), draft pending review), without wiring the app root/`/ready` or business CRUD; #42 landed request IDs, redacted logs, metrics, `/health`, `/ready`, pprof and security-header middleware; #122 continues shared-storage path checks (the write probe landed in #42); #37 delivered the keyring format/CryptoSuite contract draft and `tools/cryptocheck` checks ([ADR 0025](../adr/0025-crypto-suite-private-assembly-and-key-rotation.md), [CryptoSuite, Private Assembly and Keyring Specification](./crypto-suite-and-keyring.md), pending review), while #41 landed the standard provider, v1 envelope encryption/decryption, strict keyring loading/validation/state transitions, dual-read single-write CAS re-encryption engine and `internal/store` dual-dialect adapter/tests (Go 1.27 standard library, no new external dependency); #103/#104 land the Trivy scanner adapter; #117/#118 land the Helm backend and write path; #153 finalizes images; #154 lands deployment assets and the Helm chart; #156 lands the release pipeline, SBOM and signing; #157 lands license/desensitization checks; #155 writes the final operations guide. #38 landed the full variable parsing in `internal/config`, `_FILE` injection, SQLite/HA fail-closed and read-only keyring startup checks, the role-aware composition root and startup/graceful-shutdown skeleton in `internal/app`/`internal/server` (`/ready` stayed 503 then; #42 wired real probes and minimal `/metrics`/pprof token protection), and `.env.example`; #40 landed `internal/store`, the `schema` embed package, shared shape/fingerprint logic in `internal/schemashape` and dual-dialect tests; asset/static-binary builds in `Dockerfile` and a release workflow without Helm/Trivy or signing/SBOM remain skeletons (plus the `internal/crypto` standard implementation/contract and `tools/cryptocheck` gate). #42 landed request IDs (UUIDv7 generation/overwrite/internal-forwarding helper), redacted slog JSON access logs and sampling, standard-library Prometheus metrics (no new external dependency) with `/metrics` protection, panic recovery, security headers/CSP/HSTS/CORS, trusted-proxy/client-IP resolution, request-body limits and Origin-check helpers, `/health`, dependency-injected `/ready` real DB/`STORAGE_DIR` write probes (2s timeout/5s cache/immediate 503 when draining) and pprof protection, plus composition-root Store injection (stays 503 without a Store, never falsely ready); #69 landed `internal/storage` (`STORAGE_DIR` fixed subdirectory layout and relative object keys, atomic no-overwrite writes, symlink/TOCTOU path safety, controlled reads and image upload validation constants/helpers, with the `/ready` write probe reusing `storage.ProbeDir`); #122 continues shared-storage path checks; #43 wired the `RouteMeta` registry, fixed gateway order, probe/home/version/access-surface registration, the `/api/v1/version` envelope migration and `/api/v1/access-surface` (real authentication/authorization/rate-limit/CSRF/audit implementations remain injected downstream); the remaining image/deployment baseline items are **not yet implemented** until their issues land.
>
> This document is consistent with the [Non-Functional Capability Decision Table](./non-functional-decisions.md) (ADR 0006–0015), the [Authentication, Authorization and Security Baseline](./security-baseline.md) (ADR 0016–0018), the [API Contract Specification](./api-contract.md) (ADR 0019), the [Web UI Engineering Conventions](./web-ui-conventions.md) (ADR 0020) and [Agent and Tunnel Protocol v1](./agent-tunnel-protocol-v1.md) (ADR 0021/0022). API Contract §3.7/§8.1 and ADR 0019 were updated in sync to add the `ops_token` auth enum, fixed probe `RouteMeta`, the `/debug/pprof/` prefix exception and the `/metrics` plain-text 401 exception, so no conflict with that contract remains. Further changes require an ADR revision and synchronized updates to these documents; silent divergence is forbidden. Executable baseline constants and the endpoint contract table live in `internal/opsbaseline` (pure Go standard library, run by `mise run test`/`mise run verify`).

## 1. Scope and sources of truth

### 1.1 Sources of truth and terminology

- The only persistent sources of truth are the database (SQLite or PostgreSQL) and shared `STORAGE_DIR`; in-process caches are bounded, non-authoritative optimizations only (ADR 0006/0014).
- The application has two binaries: `containix` (server roles `api`/`worker`/`all`) and `containix-agent` (outbound-only node agent).
- An "HA/multi-process signal" follows section 2 of the [Non-Functional Capability Decision Table](./non-functional-decisions.md): any of `CONTAINIX_HA_ENABLED=true`, non-empty `CONTAINIX_INTERNAL_URL`, non-empty `CONTAINIX_INTERNAL_TOKEN`, or `CONTAINIX_ROLE` being `api`/`worker` (role split).
- "Module gate" means `system_settings.document.modules.*`; #68 landed the default all-off document and the fail-closed `httpx.ModuleGate` (missing rows, read failures, corrupt documents and unknown modules all behave as disabled), and gated routes return the same 404 as unregistered routes before authentication (ADR 0017/0019); #121 continues branding/login configuration.

### 1.2 Scope

This document covers role/port/path and probe responsibilities; configuration variables, defaults, validation and secret injection; JSON logs, Prometheus metrics, probes, pprof and the audit/operations-event boundary; built-in TLS, reverse proxy and trusted-proxy/client-IP chain; Helm, Trivy and kubectl/kubeconfig boundaries; SQLite/PostgreSQL backup and recovery, shared storage and keyring backup; image and supply-chain constraints; and downstream implementation/test acceptance targets. Capabilities outside this scope are listed in the [Feature–Page–API Alignment Matrix](./feature-page-api-matrix.md).

## 2. Topology, roles, ports and path responsibilities

### 2.1 Operating modes

| Mode | Roles and replicas | Database/storage | Ingress and probes | Notes |
| --- | --- | --- | --- | --- |
| Single-process default | `CONTAINIX_ROLE=all` (one process) | SQLite; local `DATA_DIR` volume; default `STORAGE_DIR=<DATA_DIR>/storage` | Main port `:8090` serves pages, API, SSE/WS, Agent tunnel, probes, metrics and pprof (off by default) | No HA; `/internal/*` returns 404; SQLite fails closed at startup on any HA/multi-process signal (ADR 0006/0008/0014). |
| 多副本 HA | PostgreSQL; at least two server processes: `api` + `worker`, multiple `api` + `worker`, or two or more `all` | PostgreSQL; `STORAGE_DIR` must be an explicit absolute path, not equal to the default `<DATA_DIR>/storage`, and a shared volume visible to all replicas (e.g. NFS/PVC RWX) | `api`/`all` main port `:8090` serves user/machine ingress and probes; `worker` binds only the ops port `:8091` for probes/metrics/pprof and serves no user ingress | Requires `CONTAINIX_HA_ENABLED=true`, an internal token, and `CONTAINIX_INTERNAL_URL` for `api`/`all`; `api` needs no sticky sessions; background tasks and leader singleton maintenance run only on `worker`/`all` (ADR 0006/0007/0011/0015). The single-replica `1 api + 1 worker` exception (`HA_ENABLED=false` with empty `INTERNAL_URL`/`INTERNAL_TOKEN`) is covered in the role-split note below. |
| Single-process PostgreSQL (development/migration period) | `all`, `HA_ENABLED=false` | PostgreSQL; default or explicit `STORAGE_DIR` allowed when there is no HA signal | Same single-process main port | SQLite and this mode must not be mixed; whether to use it in production is a deployment decision; HA mode is recommended for multi-replica deployments. |

Role responsibilities are fixed:

- `api`: HTTP ingress only—pages, JSON API, SSE, user WS, `GET /api/v1/agent/tunnel`, internal endpoints such as `/internal/tunnel/{nodeId}/stream`, probes/metrics/pprof. It **does not** claim tasks, participate in leader election or run singleton maintenance.
- `worker`: no user HTTP ingress; only the ops listener `CONTAINIX_WORKER_ADDR` (default `:8091`) serving `/health`, `/ready`, `/metrics`, `/debug/pprof/*` (off by default and protected); every other path returns 404; it consumes tasks and participates in leader election.
- `all`: both `api` and `worker` duties; user ingress, probes, tasks and leader duties share the main port/process; it does not bind `CONTAINIX_WORKER_ADDR`.
- Deploying only `api` without `worker`/`all` means background tasks and leader maintenance never run; this is a deployment error (documentation must warn and monitoring should alert), although `api` `/health`/`/ready` still work.
- Role split and HA semantics: `ROLE=api`/`worker` is itself an HA/multi-process signal requiring PostgreSQL, an explicit absolute non-default `STORAGE_DIR` and a keyring (shared cursor signing key). When `HA_ENABLED=false` and both `INTERNAL_URL`/`INTERNAL_TOKEN` are empty, a single-replica role split of one `api` + one `worker` is allowed (`/internal/*` returns 404, no internal forwarding, and Agent tunnels can only be held by the single `api`). Running multiple `api`/`all` replicas or needing internal forwarding requires `HA_ENABLED=true` with an internal token and each `api`/`all` replica's `INTERNAL_URL`; `HA_ENABLED=true` with missing token/`INTERNAL_URL` fails closed at startup (ADR 0006). Multi-replica deployments without `HA_ENABLED=true` are operational misconfigurations (documentation/monitoring must warn) and tunnel ownership forwarding is not guaranteed.
- Invalid `CONTAINIX_ROLE`, unknown `CONTAINIX_DB_DRIVER`, or combinations violating §3.3 fail at startup without binding any port.

### 2.2 Ports and listener responsibilities

| Listener | Variable/default | Bound roles | Endpoints | Notes |
| --- | --- | --- | --- | --- |
| Main listener | `CONTAINIX_ADDR`, default `:8090` | `api`, `all` | Pages, `/api/v1/*`, `/api/v1/events/stream`, `/api/v1/agent/tunnel`, user exec/log WS, `/internal/*`, `/health`, `/ready`, `/metrics`, `/debug/pprof/*` (when enabled) | One port provides all user/machine/ops ingress; TLS terminates via built-in TLS or a trusted reverse proxy (§5). |
| Ops listener | `CONTAINIX_WORKER_ADDR`, default `:8091` | `worker` only | Only `GET /health`, `GET /ready`, `GET /metrics`, `GET /debug/pprof/*` (when enabled) | Not user ingress; no API/pages/tunnels/internal forwarding/static assets; unregistered paths return 404; must not be exposed to the public internet. |
| Agent listener | None | N/A | Agent is outbound-only and listens on no port | All node data is carried over `containix` main port `/api/v1/agent/tunnel` (ADR 0021). |

Image metadata: the server image `EXPOSE 8090`; Helm chart/Kubernetes probes in #154 target `8090` for `api`/`all` and `8091` for `worker` (container port names are fixed by #154; `http`/`ops` recommended). Do not open separate public ports for probes/metrics/pprof.

### 2.3 Path and authentication classes

| Path | Purpose | `api`/`all` | `worker` ops listener | Authentication | Rate limit |
| --- | --- | --- | --- | --- | --- |
| `GET /health` | Liveness probe | Yes (`CONTAINIX_ADDR`) | Yes (`CONTAINIX_WORKER_ADDR`) | Anonymous | Exempt |
| `GET /ready` | Readiness probe (real dependencies) | Yes | Yes | Anonymous (no internal details) | Exempt |
| `GET /metrics` | Prometheus metrics | Yes (when enabled and token configured) | Yes (when enabled and token configured) | `Authorization: Bearer <CONTAINIX_METRICS_TOKEN>` (RouteMeta `auth=ops_token`); 404 when token unconfigured or disabled, plain-text 401 + `WWW-Authenticate` on missing/wrong token | Exempt |
| `GET /debug/pprof/*` | Runtime profiling | Only when enabled | Only when enabled | `Authorization: Bearer <CONTAINIX_PPROF_TOKEN>` (RouteMeta `auth=ops_token`); 404 when disabled (default), plain-text 401 + `WWW-Authenticate` on missing/wrong token | Exempt |
| `/api/v1/*` | Versioned JSON API, SSE, user WS, Agent machine endpoints | Yes | No (404) | Per [API Contract](./api-contract.md) route metadata (public/session/API Key/Bearer machine credential); `GET /api/v1/agent/tunnel` uses `Authorization: Bearer cnxn_...` and requires no `Origin`; `GET /api/v1/version` is anonymous read-only | Two-phase per security baseline; SSE/WS exempt |
| `/internal/*` | Replica-to-replica internal forwarding | Only when internal forwarding token configured; otherwise 404 | No (404) | `X-Containix-Internal-Token` (constant-time comparison, never logged) | Exempt |
| Pages/fragments | Web UI | Yes | No | Cookie session; CSRF/Origin on sensitive writes | Read-only Web pages/static not counted |
| `/static/*`, `/files/branding/*` | Local static assets/public branding | Yes | No | Public (cache/ETag per security baseline) | Not counted |
| `/files/avatars/*` | Avatars | Yes | No | Authenticated session | Not counted |
| Other | Unregistered paths | 404 | 404 | — | — |

- Every response (including probes, metrics, pprof, errors and streams) carries the common security headers and `Cache-Control: no-store` from security baseline section 8.1 (public branding/static caching exceptions per baseline); CORS is always same-origin and no `Access-Control-Allow-*` header is emitted.
- `/internal/*` must not be forwarded by the public ingress; the ingress must reject external access to `/internal/` (defense in depth even though an invalid token returns 401). Internal forwarding uses the registered `replicas.internal_url`, trusts only the internal token and transfers bytes without repeating user authorization/audit (ADR 0011; route/frame protocol in [Agent and Tunnel Protocol v1](./agent-tunnel-protocol-v1.md) section 10).
- The plaintext proxy-to-application hop must sit on a controlled private network/loopback or be protected by NetworkPolicy/firewall; across untrusted networks use built-in TLS or trusted-proxy/service-mesh TLS, never disabling certificate verification.

#### 2.3.1 Operations Endpoint RouteMeta Mapping (aligned with API Contract §3.7/§8.1 and ADR 0019)

Probes belong to `surface=probe`, never enter public OpenAPI, but must register fixed `RouteMeta` aligned with the API Contract and pass `RouteMeta.Validate()`; the fixed values are also pinned by `internal/opsbaseline.OpsEndpoints` tests:

| Route | `id` / `operation_id` | `surface` | `auth` | `module`/`permission`/`scope`/`csrf`/`elevation` | `audit` | `rate_limit` | Access and response semantics |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `GET /health` | `probe.health.get` / `getHealth` | `probe` | `public` | empty / empty / `none` / `none` / `none` | `["none"]` | `exempt` | Anonymous; 200 plain-text `ok\n`; no JSON envelope. |
| `GET /ready` | `probe.ready.get` / `getReady` | `probe` | `public` | empty / empty / `none` / `none` / `none` | `["none"]` | `exempt` | Anonymous; 200 `ready\n` / 503 `not ready\n` plain text without internal details. |
| `GET /metrics` | `probe.metrics.get` / `getMetrics` | `probe` | `ops_token` | empty / empty / `none` / `none` / `none` | `["none"]` | `exempt` | Requires configured `CONTAINIX_METRICS_TOKEN` (`RequiresConfiguredToken`); unconfigured/disabled 404; missing/wrong token plain-text 401 + `WWW-Authenticate: Bearer realm="containix"` (API envelope exception). |
| `GET /debug/pprof/` (sole fixed-prefix RouteMeta covering the index, fixed subpaths and named profiles) | `probe.pprof.index.get` / `getPprofIndex` | `probe` | `ops_token` | empty / empty / `none` / `none` / `none` | `["none"]` | `exempt` | Default-off 404; enabling requires configured `CONTAINIX_PPROF_TOKEN`; the handler dispatches the index and fixed subpaths `cmdline`/`profile`/`symbol`/`trace` to explicitly registered `net/http/pprof` handlers and validates the named-profile allowlist `heap`/`goroutine`/`allocs`/`block`/`mutex`/`threadcreate` (`/debug/pprof/{profile}` single segment), returning 404 for unknown profiles; trailing `/` is the sole fixed-prefix template exception. |

- All are `surface=probe`, `concurrency=none`, `idempotency=none`, excluded from `/access-surface` page menus and public OpenAPI; `operation_id` is required for `probe` and stable for logs/test lookup (probes do not enter OpenAPI operationIds but keep stable values); pprof has only this single fixed-prefix `RouteMeta`.
- `auth=ops_token` is the new API Contract enum allowed only on the fixed `/metrics` and `/debug/pprof/*` probe routes above (never on `/api/v1` or page routes); their Bearer tokens come from `CONTAINIX_METRICS_TOKEN`/`CONTAINIX_PPROF_TOKEN` respectively (≥32 bytes, constant-time compare, never logged).
- The `RouteMeta.path` rule still requires "starts with `/`, does not end with `/`, single-segment parameters"; the sole whitelist exception is the fixed prefix template `path="/debug/pprof/"` with `surface=probe` and `auth=ops_token`; `RouteMeta.Validate()` rejects other trailing-`/` or catch-all route templates, does not parse concrete profile names, and the handler dispatches fixed subpaths and validates the named-profile allowlist (`/debug/pprof/{profile}` single segment), returning 404 for unregistered named profiles.
- Authentication failures (missing/malformed/wrong token) return plain-text `401` + `WWW-Authenticate: Bearer realm="containix"` without `ErrorEnvelope` or JSON `code`/`request_id` fields, while still carrying `X-Request-Id`, security headers and `Cache-Control: no-store` (API Contract §3.7 explicit exception); unconfigured token/disabled feature/default-off pprof returns `404` identical to an unregistered route.

### 2.4 Multi-replica ingress and reverse proxy requirements

The public ingress must be an L7 reverse proxy/Ingress terminating TLS (or `api`/`all` exposing built-in TLS directly) and must:

- Support HTTP/1.1 WebSocket Upgrade, pass `Authorization`, `Sec-WebSocket-Protocol`, `Host`, `Cookie` and `X-Request-Id`; disable response buffering/transparent gzip and flush immediately for `/api/v1/agent/tunnel`, user exec WS, SSE and log streams; idle timeout ≥60s and **no total connection duration limit** (ADR 0010/0021).
- Strip/overwrite client-supplied `Forwarded`, `X-Forwarded-For`, `X-Forwarded-Proto`, `X-Forwarded-Host`, `X-Real-IP` at the edge and set real values per trusted-proxy configuration (§5.2); proxy addresses must be listed in `CONTAINIX_TRUSTED_PROXIES`, otherwise the application treats the request as direct and ignores forwarded headers.
- Use `/health` for liveness and `/ready` for readiness; remove an unready replica from load balancing without restarting its container.
- Require no sticky sessions; SSE/WS clients reconnect to any healthy replica by cursor/close code, and Agents reconnect after ownership lease release/expiry (ADR 0006/0010/0011).
- Application rate limiting is a per-replica local token bucket; configure exact global quotas at ingress if required (ADR 0012) and do not introduce Redis/etcd/counter tables.
- Never expose `/metrics`, `/debug/pprof/*` (except through a controlled ops network) or `/internal/*`; scrape metrics through the ops network/ops listener or a token-protected authoritative ingress.

## 3. Configuration baseline

### 3.1 General rules

- Server configuration variables use the `CONTAINIX_*` prefix; the Agent ENV-10 `AGENT_*` policy variables and `AGENT_TCP_ALLOWLIST` are fixed by ADR 0022/the matrix, **without** a `CONTAINIX_` prefix, and must not be renamed.
- The application reads process environment and explicit file-path variables only; it does not auto-load `.env` (loaded by `mise`/Compose/orchestrators); secrets must not be passed as command-line arguments.
- Optional variables unset or empty mean unconfigured; once enum/boolean/duration/size values are non-empty they must match strictly; invalid values fail at startup (fail-closed). Booleans accept lowercase `true`/`false`; durations use Go duration syntax (`30s`, `24h`, `5m`); byte limits are positive integers.
- **Secrets support environment or file injection**: only the following four server secret variables support derived `<VAR>_FILE` variants: `CONTAINIX_DATABASE_URL_FILE`, `CONTAINIX_INTERNAL_TOKEN_FILE`, `CONTAINIX_METRICS_TOKEN_FILE`, `CONTAINIX_PPROF_TOKEN_FILE`. Setting both non-empty `<VAR>` and `<VAR>_FILE` fails startup; `_FILE` must point to an existing readable regular file, max 64 KiB, stripping a single trailing newline (CRLF/LF); the value is used as-is (tokens must contain no whitespace). Prefer read-only Secret file mounts in containers/orchestrators (Kubernetes Secret, Docker secret); server `_FILE` does not require 0600 (Kubernetes mounts are often 0444) but 0400/0600 readable only by the service UID is recommended. `CONTAINIX_TLS_KEY_FILE` and `CONTAINIX_KEYRING_FILE` are explicit file-path variables, not derived `_FILE` variants; Agent `CONTAINIX_AGENT_TOKEN` and `CONTAINIX_AGENT_ENROLLMENT_TOKEN` **do not derive** `_FILE` variants (the Agent credential file uses `CONTAINIX_AGENT_CREDENTIAL_FILE` with strict 0600/owner checks, ADR 0022).
- All validation completes before binding listeners; error logs name only the variable and failed rule, **never the value** (especially secrets). Configuration changes take effect on restart; TLS cert/key, keyring and tokens are not hot-reloaded (rotate via graceful stop/rolling update).
- The keyring file (`CONTAINIX_KEYRING_FILE`) v1 JSON format, fields/states (primary/secondary/retired) and validation semantics were drafted by #37 (see the [CryptoSuite, Private Assembly and Keyring Specification](./crypto-suite-and-keyring.md) and [ADR 0025](../adr/0025-crypto-suite-private-assembly-and-key-rotation.md), pending review); this document fixes its purpose, fail-closed semantics when missing/corrupt, and backup requirements (§3.2, §7.4), with #41 having implemented the shared loader/validation, rotation engine and `internal/store` adapter, and #38 reusing that loader for path reading and startup validation.
- **Implementation boundary**: server variables in §3.2.1–§3.2.5, `_FILE` reading and startup validation are landed by #38 in `internal/config` and the composition root (#42 consumes log/metric/probe/pprof config, #103/#117 consume external tool config, #122 consumes storage paths, #37/#41 consume `CONTAINIX_KEYRING_FILE`). Agent process configuration in §3.2.6 is parsed by #76; #38 does not load Agent config. `.env.example` is created by #38.

### 3.2 Server configuration variables

#### 3.2.1 Runtime and listeners

| Variable | Default | Validation/failure semantics | Notes |
| --- | --- | --- | --- |
| `CONTAINIX_ROLE` | `all` | Enum `api`/`worker`/`all`; invalid fails startup | Role semantics in §2.1. |
| `CONTAINIX_ADDR` | `:8090` | Valid `host:port` (host may be empty); invalid fails startup | `api`/`all` main listener; `worker` does not bind it. |
| `CONTAINIX_WORKER_ADDR` | `:8091` | Valid `host:port`; invalid fails startup | `worker` ops listener only; `api`/`all` do not bind it. |
| `CONTAINIX_SHUTDOWN_TIMEOUT` | `30s` | Duration `1s..10m`; invalid fails startup | Drain limit for in-flight HTTP, streaming connections and worker tasks (ADR 0011/0015). |
| `CONTAINIX_DATA_DIR` | `.tmp/data` | Non-empty; created and verified writable at startup; must be a local filesystem (network/shared FS forbidden); invalid fails startup | SQLite DB/WAL/SHM, lock file, local temp and default Trivy cache root; `/data` recommended in production. |
| `CONTAINIX_STORAGE_DIR` | `<DATA_DIR>/storage` | Under any HA/multi-process signal it must be explicitly set to an absolute path and, after Abs/Clean, must not equal default `<DATA_DIR>/storage`; created/verified writable at startup; invalid fails startup | Shared file root; HA relies on a shared volume visible to all replicas (NFS/PVC RWX etc.); the process only runs a write probe (ADR 0014). |

- `STORAGE_DIR` object layout and path safety are implemented by `internal/storage` (#69): fixed subdirectories `avatars/`, `branding/`, `login-background/`, `audit-exports/`, object keys `subdir/UUIDv7.ext`, directories `0750`/files `0640`; Linux prefers `openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)` and macOS uses per-component `openat+O_NOFOLLOW`; only Linux/macOS have the root-fd + no-follow protected path (final files are opened with `O_NONBLOCK` and `fstat`-checked to reject FIFO/device/non-regular files), while non-Linux/macOS platforms provide only a compile-compatible weak `os.Root` + per-component `Lstat` fallback (no TOCTOU-elimination guarantee); writes publish atomically without overwrite and clean up failed temp files; errors leak no host paths; the `/ready` write probe calls `storage.ProbeDir`. Shared-volume visibility and paired backups remain operator-configured, checked by `/ready` and #122 constraints.

#### 3.2.2 Database, HA and shared storage

| Variable | Default | Validation/failure semantics | Notes |
| --- | --- | --- | --- |
| `CONTAINIX_DB_DRIVER` | `sqlite` | Enum `sqlite`/`postgres`; invalid fails startup | `sqlite` is allowed only with `ROLE=all` and no HA/multi-process signal (ADR 0008). |
| `CONTAINIX_DATABASE_URL` / `_FILE` | Empty | Secret; must be empty for `sqlite`; required and a valid `postgres://`/`postgresql://` DSN for `postgres`; invalid fails startup | No automatic downgrade/fallback; DSN never appears in error logs. |
| `CONTAINIX_HA_ENABLED` | `false` | Boolean; invalid fails startup | Explicit multi-replica declaration; `true` requires PostgreSQL, an internal token, `INTERNAL_URL` for `api`/`all`, and a keyring (§3.2.5); with `false`, `api`/`worker` role split allows only the single-replica one `api` + one `worker` shape (see §2.1). |
| `CONTAINIX_INTERNAL_URL` | Empty | Optional; when non-empty must be an `http://` or `https://` base URL (a single trailing `/` is accepted and normalized away; userinfo/other paths/query/fragment forbidden); non-empty is an HA/multi-process signal; required when `HA_ENABLED=true` and role is `api`/`all` | This replica's peer-reachable base URL for internal forwarding (ADR 0011); optional for `worker`. |
| `CONTAINIX_INTERNAL_TOKEN` / `_FILE` | Empty | Secret; when non-empty must be ≥32 bytes; shorter values always fail startup; required when `HA_ENABLED=true` or `INTERNAL_URL` is non-empty; non-empty is an HA/multi-process signal | Header `X-Containix-Internal-Token`; when disabled/unconfigured `/internal/*` returns 404 (ADR 0011/0019). |
| `CONTAINIX_EVENT_RETENTION` | `24h` | Duration `1h..7d`; invalid fails startup | Event outbox retention window (ADR 0009). |

#### 3.2.3 HTTP, TLS, trusted proxies and public origin

| Variable | Default | Validation/failure semantics | Notes |
| --- | --- | --- | --- |
| `CONTAINIX_PUBLIC_ORIGIN` | Empty | Optional; when set must be an exact `http(s)://host[:port]` origin (a single trailing `/` is accepted and normalized away; userinfo/path/query/fragment forbidden); invalid fails startup | Public origin for expected Origin/Referer and external links; set explicitly to `https://...` in production/HA; when unset it is derived from the trusted request scheme+Host (security baseline 2.3). **Setting this variable alone does not change the effective scheme**: HSTS and Secure cookies still depend on built-in TLS or trusted-proxy `proto=https`. |
| `CONTAINIX_TRUSTED_PROXIES` | Empty | Comma-separated IP CIDRs (e.g. `10.0.0.0/8,192.168.1.10/32`), whitespace trimmed, zones/hostnames/invalid CIDRs rejected, max 64 entries; invalid fails startup | Forwarded headers are parsed only when the direct peer belongs to this list; empty trusts no proxy and uses only `RemoteAddr` and direct TLS/Host. |
| `CONTAINIX_TLS_ENABLED` | `false` | Boolean; invalid fails startup | When `true`, both main and worker ops listeners use built-in TLS (§5.1); when `false`, TLS terminates at a trusted reverse proxy or plaintext stays on private network/loopback. |
| `CONTAINIX_TLS_CERT_FILE` | Empty | Required when `TLS_ENABLED=true`; readable PEM certificate chain (with leaf); parse failure fails startup; ignored when `TLS_ENABLED=false` | Read-only mount; never baked into images. |
| `CONTAINIX_TLS_KEY_FILE` | Empty | Required when `TLS_ENABLED=true`; readable PEM private key matching the certificate; parse failure fails startup; secret file, content never logged; ignored when `TLS_ENABLED=false` | 0400/0600 read-only mount recommended; rotate via rolling restart. |
| `CONTAINIX_TLS_MIN_VERSION` | `1.2` | Enum `1.2`/`1.3`; invalid fails startup | Minimum TLS version; `1.3` allows TLS 1.3 only; TLS 1.0/1.1 always disabled; no custom weak cipher suites (Go secure defaults; TLS 1.3 suites are not configurable). |

#### 3.2.4 Observability

| Variable | Default | Validation/failure semantics | Notes |
| --- | --- | --- | --- |
| `CONTAINIX_LOG_LEVEL` | `info` | Enum `debug`/`info`/`warn`/`error`; invalid fails startup | Structured JSON log level; `debug` is diagnostic only and must not emit sensitive values. |
| `CONTAINIX_LOG_REQUEST_SAMPLE_RATE` | `1.0` | Float `0..1`; invalid fails startup | Samples routine successful access INFO logs only; WARN/ERROR/security failures/degradation/audit are never sampled (§4.2). |
| `CONTAINIX_METRICS_ENABLED` | `true` | Boolean; invalid fails startup | When `false`, `/metrics` always returns 404 and metrics are not exported. |
| `CONTAINIX_METRICS_TOKEN` / `_FILE` | Empty | Secret; when non-empty must be ≥32 bytes, shorter fails startup; empty returns 404 for `/metrics` (fail-closed, never anonymous) | Requires `Authorization: Bearer <token>` (RouteMeta `auth=ops_token`); constant-time comparison; never logged; 404 when token unconfigured or disabled. |
| `CONTAINIX_PPROF_ENABLED` | `false` | Boolean; invalid fails startup | Off by default; when off `/debug/pprof/*` returns 404 (same as unregistered routes). |
| `CONTAINIX_PPROF_TOKEN` / `_FILE` | Empty | Secret; required and ≥32 bytes when `PPROF_ENABLED=true`, missing/short fails startup; optional when disabled | When enabled `/debug/pprof/*` requires `Authorization: Bearer <token>`; never logged; restrict to controlled ops network/ops listener. |

#### 3.2.5 Keyring, external tools and offline policy

| Variable | Default | Validation/failure semantics | Notes |
| --- | --- | --- | --- |
| `CONTAINIX_KEYRING_FILE` | Empty (may be omitted in development) | Secret file path; v1 JSON format per the [CryptoSuite, Private Assembly and Keyring Specification](./crypto-suite-and-keyring.md) (draft, pending review): ≤256 KiB, strict JSON, at most 64 entries; required under any HA/multi-process signal and validated readable/valid with a `cursor` primary key (shared cursor-signing key) at startup; any invalid/ambiguous/unsupported algorithm fails startup without listening | Holds `*_encrypted` envelope keys (`envelope` purpose; standard profile is a 32-byte AES-256-GCM key), `cursor` signing HMAC keys and optional `audit_anchor` HMAC keys; state is `primary`/`secondary`/`retired` (sole writable primary/read-only secondary/retired without material); when absent any encrypted write fails closed (`ErrKeyringMissing`, never plaintext fallback) and audit anchors report `enabled=false`; in single-process mode without a keyring, an in-process ephemeral cursor key is allowed (restart makes old cursors return `400 INVALID_CURSOR`); no hot reload or key-material env vars. |
| `CONTAINIX_SCAN_BACKEND` | `none` | Enum `none`/`trivy-cli`; invalid fails startup | Corresponds to matrix `SCAN_BACKEND`; default `none` enables no external scanner; scan routes are also gated by `modules.image_scan` (off by default). |
| `CONTAINIX_TRIVY_BIN` | `trivy` | Executable name or absolute path; lazy probe (§6.3) | Pinned Trivy CLI version `0.77.0`; missing/non-executable/version mismatch makes scans fail as `SCAN_UNAVAILABLE` without blocking startup when unused. |
| `CONTAINIX_TRIVY_TIMEOUT` | `5m` | Duration `30s..30m`; invalid fails startup | Passed to Trivy `--timeout` and used as the process context base (+30s termination grace). |
| `CONTAINIX_TRIVY_CACHE_DIR` | `<DATA_DIR>/trivy-cache` | Non-empty path; must be a local filesystem and must not live under shared `STORAGE_DIR` (Trivy local cache BoltDB single-process lock); writable when backend is `trivy-cli` | Per-replica local cache/offline DB directory; writable volume or pre-populated by initContainer; never share one cache directory across replicas. |
| `CONTAINIX_TRIVY_OFFLINE` | `false` | Boolean; invalid fails startup | When `true`, scans make no DB/check/Java DB updates or external API calls (`--offline-scan --skip-db-update --skip-check-update --skip-java-db-update`); DB must be pre-seeded (§6.3). |
| `CONTAINIX_HELM_BIN` | `helm` | Executable name or absolute path; lazy probe (§6.2) | Pinned Helm CLI version `4.3.3`; not probed/invoked when module is off; missing/mismatched version makes Helm writes/previews unavailable (`503 SERVICE_UNAVAILABLE`, no silent fallback). |
| `CONTAINIX_HELM_TIMEOUT` | `5m` | Duration `30s..30m`; invalid fails startup | Passed to Helm `--timeout`; process context is `timeout+30s`, sending SIGTERM to the process group then SIGKILL after 5s. |

#### 3.2.6 Agent configuration (semantics fixed by ADR 0022 and the protocol spec; variable names summarized here)

The table below is the Agent configuration baseline aggregated by #36. Docker/apiserver TLS material variable names are still marked draft in ADR 0022/the protocol spec; #36 adopts the same names and writes them back to ADR 0022 and the protocol spec after review confirmation. The six ENV-10 `AGENT_*` policy variables and `AGENT_TCP_ALLOWLIST` keep fixed names without the `CONTAINIX_` prefix.

| Variable | Default | Validation/secret rules | Notes |
| --- | --- | --- | --- |
| `CONTAINIX_AGENT_SERVER_URL` | Required | Must be `https://`/`wss://`; plaintext `http://`/`ws://` allowed only for loopback hosts (`localhost`/`127.0.0.1`/`::1`) in development; invalid fails startup | Server base URL; production requires WSS (TLS≥1.2, certificate/hostname verification). |
| `CONTAINIX_AGENT_CREDENTIAL_FILE` | Empty (when both this file and `CONTAINIX_AGENT_TOKEN` are set, an existing valid file wins) | Preferred secret source; opened with `O_NOFOLLOW`, `fstat` checks regular file, owner is current effective UID, `mode & 0o077 == 0` (0600); if the file exists but is invalid, startup/reload is refused and fallback to `CONTAINIX_AGENT_TOKEN` is forbidden; before first enrollment a missing file is allowed only when `CONTAINIX_AGENT_ENROLLMENT_TOKEN` is configured (on success write atomically via same-directory 0600 temp+fsync+rename), otherwise startup fails | Stores the 48-character node credential (`cnxn_`+43 base64url) after enrollment; when both this file and `CONTAINIX_AGENT_TOKEN` are set and the file is valid, the file wins (token ignored); reloaded on file change/SIGHUP, old value cleared from memory. |
| `CONTAINIX_AGENT_TOKEN` | Empty | Secret; fallback carrier only when the credential file is absent (no `_FILE` variant; when both are configured and the credential file is valid, the file wins; mind process-environment visibility; never in logs/args/crash dumps) | Environment alternative; must never bypass credential-file permission/format validation. |
| `CONTAINIX_AGENT_ENROLLMENT_TOKEN` | Empty | Secret; used only for the first `POST /api/v1/agent/register`; one-time, never persisted/logged (no `_FILE` variant); prerequisite for allowing a missing credential file before first enrollment | Paired with environment enrollment credential `cnxe_...`; never put in URLs/logs. |
| `CONTAINIX_AGENT_DOCKER_ENDPOINT` | `unix:///var/run/docker.sock` | Allows `unix://`, `tcp://`, `tls://`, `https://`; TLS mode requires CA/client cert/key and forbids `InsecureSkipVerify` | Local Docker target; dialed only from local config; tunnel meta cannot choose arbitrary host/port. |
| `CONTAINIX_AGENT_DOCKER_TLS_CA`, `_CERT`, `_KEY` | Empty | Aggregated by #36 (draft names in ADR 0022/protocol spec); required for TLS mode; unreadable files fail closed | Docker client TLS material; minimum TLS 1.2 with certificate/hostname verification. |
| `CONTAINIX_AGENT_APISERVER_ENDPOINT` | Empty (no `kubernetes` capability advertised when unset) | Optional `https://` (loopback `http://` for local tests); TLS≥1.2, certificate/hostname verification | Local Kubernetes apiserver target. |
| `CONTAINIX_AGENT_APISERVER_TLS_CA` | Empty | Aggregated by #36 (draft name in ADR 0022/protocol spec); optional private CA file; unreadable fails closed | Kubernetes client CA; verification can never be disabled. |
| `CONTAINIX_AGENT_FILES_ENABLED` | `true` | Boolean; invalid fails startup | File switch: `false` omits the `files` capability and rejects files streams (`FILE_UNSUPPORTED`); `true` advertises it and honors server gating. |
| `AGENT_TCP_ALLOWLIST` | Empty (deny all) | Comma-separated exact `host:port`; IPv6 as `[addr]:port`; rejects wildcards/CIDRs/invalid ports; metadata/link-local/reserved/transition addresses always denied; hostnames resolved once, all addresses checked and a single validated IP pinned | `tcp` capability is advertised only when non-empty; required by the Helm write path (§6.2). |
| `CONTAINIX_UPGRADE_COMMAND` | Empty | Local admin configuration only; never interpolated from tunnel input or shell-concatenated; missing marks upgrades `unsupported_upgrade` | Node-side upgrade executor command. |
| `AGENT_POLICY_MAX_BODY_BYTES` | `1048576` (1 MiB) | Integer `1..67108864`; invalid fails closed | Only for `POST /containers/create` and `POST /containers/{id}/exec`: check `Content-Length` first (declared over limit rejects immediately), then read at most limit+1 bytes; over-limit, declared/actual length mismatch, read failure (connection drop/decompression failure etc.) and decode failure all fail closed with Docker-compatible 403 `AGENT_POLICY_DENIED` and **forward no bytes to the daemon**; within limit the original body/headers are replayed; other endpoints are not buffered or limited by this value (platform layer has its own body limits). |
| `AGENT_ALLOW_PRIVILEGED` | `false` | Boolean | `false` rejects container creation with `HostConfig.Privileged=true`. |
| `AGENT_ALLOW_HOST_MOUNTS` | `true` | Boolean | `false` rejects all bind mounts; `true` still applies the denylist. |
| `AGENT_HOST_MOUNT_DENYLIST` | `/var/run/docker.sock,/run/docker.sock,/` | Comma-separated absolute paths; unset/empty uses the default; after `path.Clean` on each bind source, deny sources that are **equal to any entry or (when the entry is not `/`) an ancestor directory of that entry** (e.g. mounting `/var/run` covers `/var/run/docker.sock` and must be denied); unparseable/non-absolute source paths fail closed | Protects only `HostConfig.Binds` source and `HostConfig.Mounts[].Source` (`Type=="bind"`); lexical only, symlink-equivalent path gaps remain per ADR 0022. |
| `AGENT_EXEC_ALLOWLIST` | Empty | Empty disables the allowlist; non-empty requires non-empty `Cmd` whose `path.Base(Cmd[0])` exactly matches an entry (case-sensitive) | Exec command allowlist. |
| `AGENT_DENY_SHELL_METACHARS` | `true` | Boolean | For each exec `Cmd` element, rejects the fixed metacharacter set (semicolon, `&`, `\|`, `$`, backtick, parentheses, angle brackets, `\n`, `\r`, NUL); `false` skips it (allowlist still applies). |

### 3.3 Startup validation order and fail-closed behavior

1. Read environment and `_FILE` (mutual exclusion), parse types/enums/durations/URLs/CIDRs/paths; any invalid value or unreadable secret file logs a JSON ERROR (variable name and rule only) and exits non-zero.
2. Compute the HA/multi-process signal; validate per the [Non-Functional Capability Decision Table](./non-functional-decisions.md) and ADR 0006/0008/0011/0014: SQLite requires `ROLE=all`, no signal and empty `DATABASE_URL`; any signal requires `DB_DRIVER=postgres` and an explicit absolute non-default `STORAGE_DIR`; `HA_ENABLED=true` or non-empty `INTERNAL_URL` requires an `INTERNAL_TOKEN` (≥32 bytes); `HA_ENABLED=true` with `api`/`all` requires `INTERNAL_URL`; non-empty `INTERNAL_URL` without a token fails startup; SQLite with internal forwarding/HA fails. `ROLE=api`/`worker` with `HA_ENABLED=false` and empty `INTERNAL_URL`/`INTERNAL_TOKEN` allows the single-replica one `api` + one `worker` role split (still requires PostgreSQL, explicit absolute non-default `STORAGE_DIR` and keyring; `/internal/*` 404, no internal forwarding); multi-replica requires `HA_ENABLED=true`, where missing token/`INTERNAL_URL` fails closed; multi-replica configs without `HA_ENABLED=true` are operational errors (documentation/monitoring warn).
3. Validate that under any HA/multi-process signal the keyring exists, is readable and provides the shared signing key; `PPROF_ENABLED=true` requires a ≥32-byte `PPROF_TOKEN`; non-empty `METRICS_TOKEN` must be ≥32 bytes; `TLS_ENABLED=true` requires readable, matching cert/key.
4. Create/validate `DATA_DIR` (local, writable; SQLite takes the exclusive non-blocking `<DATA_DIR>/containix.lock` and confirms WAL/PRAGMAs per ADR 0008) and `STORAGE_DIR` (writable); failure binds no port.
5. Bind main/ops listeners only after all validation and storage/database initialization succeed; bind failure exits non-zero. No secret values enter logs or error responses during validation.
6. Runtime dependency failures never roll back configuration: database errors return 503/close streams; `/ready` write-probe failure returns 503; tool unavailability returns stable errors per §6 and never silently degrades to "zero vulnerabilities" or bypasses paths.

### 3.4 Tiered configuration examples

Environment-only examples (placeholders such as `<...>` are not real secrets); `.env.example` is landed by #38 and real secrets must never be committed.

**A. Local development (single-process SQLite, plaintext loopback only)**

```bash
CONTAINIX_ROLE=all
CONTAINIX_ADDR=127.0.0.1:8090
CONTAINIX_DB_DRIVER=sqlite
CONTAINIX_DATA_DIR=.tmp/data
CONTAINIX_STORAGE_DIR=.tmp/data/storage
CONTAINIX_LOG_LEVEL=debug
CONTAINIX_PPROF_ENABLED=false
CONTAINIX_METRICS_ENABLED=true
# Without METRICS_TOKEN, /metrics is 404; set one explicitly on loopback when debugging
```

**B. Single-node production (SQLite + external TLS reverse proxy)**

```bash
CONTAINIX_ROLE=all
CONTAINIX_ADDR=127.0.0.1:8090
CONTAINIX_DB_DRIVER=sqlite
CONTAINIX_DATA_DIR=/data
CONTAINIX_STORAGE_DIR=/data/storage
CONTAINIX_PUBLIC_ORIGIN=https://containix.example.com
CONTAINIX_TRUSTED_PROXIES=127.0.0.1/32,::1/128
CONTAINIX_TLS_ENABLED=false          # Same-host trusted proxy terminates TLS; use built-in TLS or trusted private network across hosts
CONTAINIX_LOG_LEVEL=info
CONTAINIX_LOG_REQUEST_SAMPLE_RATE=1.0
CONTAINIX_METRICS_ENABLED=true
CONTAINIX_METRICS_TOKEN_FILE=/run/secrets/containix_metrics_token
CONTAINIX_PPROF_ENABLED=false
CONTAINIX_KEYRING_FILE=/run/secrets/containix_keyring.json
CONTAINIX_SHUTDOWN_TIMEOUT=30s
```

**C. Multi-replica HA (PostgreSQL + 2×api + 1×worker or 2×all)**

```bash
# api replicas (same config on every api/all except each replica's INTERNAL_URL)
CONTAINIX_ROLE=api
CONTAINIX_ADDR=0.0.0.0:8090
CONTAINIX_DB_DRIVER=postgres
CONTAINIX_DATABASE_URL_FILE=/run/secrets/containix_database_url
CONTAINIX_HA_ENABLED=true
CONTAINIX_INTERNAL_URL=http://10.0.1.11:8090
CONTAINIX_INTERNAL_TOKEN_FILE=/run/secrets/containix_internal_token
CONTAINIX_DATA_DIR=/data                  # local volume
CONTAINIX_STORAGE_DIR=/srv/containix/storage  # shared volume visible to all replicas, explicit absolute, not /data/storage
CONTAINIX_KEYRING_FILE=/run/secrets/containix_keyring.json
CONTAINIX_PUBLIC_ORIGIN=https://containix.example.com
CONTAINIX_TRUSTED_PROXIES=10.0.2.0/24     # ingress proxy CIDR
CONTAINIX_TLS_ENABLED=false               # TLS terminates at ingress; proxy-to-app stays on controlled private network
CONTAINIX_METRICS_ENABLED=true
CONTAINIX_METRICS_TOKEN_FILE=/run/secrets/containix_metrics_token
CONTAINIX_PPROF_ENABLED=false
CONTAINIX_TRIVY_CACHE_DIR=/data/trivy-cache
CONTAINIX_TRIVY_OFFLINE=true
```

```bash
# worker replica (does not bind 8090; only 8091 ops listener)
CONTAINIX_ROLE=worker
CONTAINIX_WORKER_ADDR=0.0.0.0:8091
CONTAINIX_DB_DRIVER=postgres
CONTAINIX_DATABASE_URL_FILE=/run/secrets/containix_database_url
CONTAINIX_HA_ENABLED=true
CONTAINIX_INTERNAL_TOKEN_FILE=/run/secrets/containix_internal_token
CONTAINIX_DATA_DIR=/data
CONTAINIX_STORAGE_DIR=/srv/containix/storage
CONTAINIX_KEYRING_FILE=/run/secrets/containix_keyring.json
CONTAINIX_METRICS_TOKEN_FILE=/run/secrets/containix_metrics_token
CONTAINIX_PPROF_ENABLED=false
```

## 4. Observability baseline

### 4.1 Responsibilities of the three signal types

| Signal | Carrier | Authority/purpose | Failure and retention |
| --- | --- | --- | --- |
| Structured operations logs | stdout `slog` JSON | Diagnosis/troubleshooting and runtime events outside audit; non-authoritative, sampleable, collected by platform logging | Output failure does not affect business traffic; sensitive values redacted; retention set by deployment logging. |
| Metrics | `/metrics` Prometheus text | Aggregate trends, alerting, capacity; not per-event source of truth | Scrape failure does not affect business traffic; low-cardinality labels; no secrets/IP/user identifiers. |
| Audit log | DB `audit_logs` (+ anchors) | Security/compliance truth, per-replica hash chain/HMAC anchors; cannot be replaced by ops logs/metrics | Mandatory audit failure rolls back the business transaction (fail-closed); retention per ADR 0013/#66/#133. |
| Probes | `/health`, `/ready` | Orchestrator liveness/readiness decisions | `/ready` failure removes traffic without restart; `/health` checks no external dependency. |

### 4.2 Structured logging (`slog` JSON)

- All server and Agent logs are one UTF-8 JSON object per line, following `log/slog.NewJSONHandler` semantics, written to stdout (fatal startup validation errors also emit JSON ERROR to stdout then exit; stderr is reserved for runtime panics); no text format and no raw `error.Error()` stacks as client responses.
- Fixed fields: `time` (UTC RFC3339, millisecond or default nanosecond precision), `level` (`DEBUG`/`INFO`/`WARN`/`ERROR`), `msg`, `service` (`containix`/`containix-agent`), `version` (build version), `role` (server role; optional for Agent). Request-scoped logs must carry `request_id`; internal control/tunnel logs carry `node_id`/`session_id`/`stream_id`/`kind` where the protocol allows.
- Common request fields: `event` (stable dotted event name, e.g. `http.request`, `agent.policy_denied`), `method`, `route_id` (or route template; **never raw unmatched paths/query strings**), `status`, `duration_ms`, `outcome`, `error_code` (stable code), `client_ip` (optional effective IP resolved per §5.2; never a metric label). Never log `request body`, `response body`, raw `headers`, `Authorization`, `Cookie`, `Set-Cookie`, `X-CSRF-Token`, `X-Containix-Internal-Token` or `Proxy-Authorization`.
- Request ID: on external ingress the server generates UUIDv7 (**never trusts client `X-Request-Id`**; ignores and overwrites it), writes it to response header `X-Request-Id`, API success/error envelope `request_id`, and all log entries. Internal forwarding may use a valid UUIDv7 `X-Request-Id` from the upstream only after internal-token validation; invalid values are regenerated, preserving one ID across replicas. SSE `reset`/errors share the same ID origin as logs.
- Redaction: use redacting types/`slog.LogValuer` and field-name filtering; forbidden values per security baseline 8.3 (passwords, hashes, TOTP secrets/URIs, sessions/cookies, CSRF, API Key/node/enrollment/SCIM/internal token plaintext and hashes, OAuth/OIDC/SAML code/state/verifier/assertion, kubeconfig/credentials, key material, Webhook/HMAC/mail secrets, `stacks.git_auth`, environment enrollment secret, `Authorization` etc.). Never log full URL query strings (redact `token`/`code`/`state`/`cursor` etc.); errors log only internal error class/stable error code and `request_id`, never stacks, SQL, host absolute paths or internal addresses; sanitize untrusted strings (CR/LF/NUL/tab) and cap length (suggest ≤512 bytes per field, ≤4 KiB `msg`) to prevent log injection/amplification.
- Sampling: `CONTAINIX_LOG_REQUEST_SAMPLE_RATE` applies only to routine successful (2xx/3xx) access INFO logs, deterministically sampled by hashing `request_id`; **WARN/ERROR, 4xx/5xx, auth/authorization failures, rate limits, CSRF/Origin denials, module-gate denials, slow requests/panics, audit write failures, startup/config errors and tool unavailability are never sampled**. Rate-limit rejection logs are aggregated to at most one WARN per tier/replica per second plus metrics (ADR 0012), never keyed by plaintext tokens/IPs. Probes `/health`, `/ready`, `/metrics`, static assets and SSE heartbeats emit no routine access INFO logs (failures log WARN/ERROR + metrics only).
- #42 default HTTP server settings: `ReadHeaderTimeout=5s`, `ReadTimeout=60s`, `IdleTimeout=120s`, `MaxHeaderBytes=64 KiB`, `WriteTimeout=0` (no absolute total timeout for SSE/WS/long streams); default request-body limit `1 MiB` (413 `PAYLOAD_TOO_LARGE`, endpoints may declare lower/higher limits in their contract); slow-request threshold `2s` only logs an unsampled WARN access entry; successful `/health`, `/ready`, `/metrics`, pprof and static resources emit no routine INFO access log, while failures log WARN/ERROR plus metrics.
- Event examples: request logs carry `request_id`, `route_id`, `method`, `status`, `duration_ms`, `outcome`; auth failures carry stable `error_code`/reason class without full email/password (exact audit fields finalized by #66); tunnel/stream logs carry `node_id`, `session_id`, `stream_id`, `kind` and never stream/file/terminal bytes, credentials or host absolute paths (protocol spec 12.1).

### 4.3 Prometheus metrics

- Exposition: `GET /metrics`, `Content-Type: text/plain; version=0.0.4; charset=utf-8` (Prometheus text exposition format, UTF-8, `\n` line endings, final line ending with newline; no OpenMetrics `# EOF` required); emit `# HELP`/`# TYPE` and sample lines as appropriate, no explicit timestamps (scrape time applies); escape label values (backslash, double quote, newline). Metric names match `^[a-zA-Z_:][a-zA-Z0-9_:]*$`; label names match `^[a-zA-Z_][a-zA-Z0-9_]*$`.
- Endpoint protection: `RouteMeta auth=ops_token`, fixed `probe.metrics.get`/`getMetrics`; served only when `CONTAINIX_METRICS_ENABLED=true` and a ≥32-byte `CONTAINIX_METRICS_TOKEN` (`RequiresConfiguredToken`) is configured; otherwise 404. Authentication failure (missing/malformed/wrong token) returns plain-text `401` + `WWW-Authenticate: Bearer realm="containix"` (no API JSON envelope, no JSON `code`/`request_id`; API Contract §3.7 explicit exception); never log tokens or cache responses (`Cache-Control: no-store`), keep security headers and `X-Request-Id`; rate-limit exempt. Scrapes must not execute blocking DB queries or write probes: read atomic counters/cached last probe state.
- Naming and label rules (following Prometheus official naming/instrumentation docs):
  - All application metrics use the `containix_` namespace; lowercase snake_case; base units seconds (`_seconds`), bytes (`_bytes`), ratios `0..1`; cumulative counters end with `_total`; histograms produce `_bucket`/`_sum`/`_count` with `le` labels ordered numerically; never encode high-cardinality dimensions in names (use labels).
  - Low cardinality: forbidden labels include `request_id`, `session_id`, `node_id`, `env_id`, `team_id`, `user_id`, `api_key_id`, email, raw path, query string, raw error text and client IP; `route` is a registered route ID/template; `status` is numeric status code; `method` is standard method or `OTHER`; enum labels (`outcome`/`result`/`reason`/`kind`/`tier`/`check`/`tool`/`command`/`rule`) must use fixed small sets; `rule` is the fixed policy variable-name set; `kind` is `docker|kubernetes|files|tcp`. Any label expected to exceed 100 values must be redesigned (official instrumentation guidance suggests single-digit cardinality and avoiding high-cardinality labels).
  - Counters only increase (reset on process restart is expected); use gauges for values that go down; use histograms for aggregatable latency, **never summaries** (summary quantiles cannot aggregate across replicas). Pre-initialize zero-value families for fixed enum labels to avoid missing series; route-labeled families may appear after first request (route set is bounded).
- Minimum baseline metric families (domains may extend, but must follow naming/cardinality rules and record an ADR/spec; tunnel/file/TCP families follow [Agent and Tunnel Protocol v1](./agent-tunnel-protocol-v1.md) 12.1):

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `containix_build_info` | gauge | `version`, `role`, `go_version` | Constant 1 build/role info (fixed per scrape target). |
| `containix_http_requests_total` | counter | `method`, `route`, `status` | Non-exempt application HTTP requests (probes/metrics/pprof/static and SSE/WS/log streams excluded); `route` is registered route ID. |
| `containix_http_request_duration_seconds` | histogram | `method`, `route` | Request handling latency (SSE/WS long connections excluded from total duration; handshake/connection metrics separately); suggested buckets `0.005,0.01,0.025,0.05,0.1,0.25,0.5,1,2.5,5,10`. |
| `containix_http_in_flight_requests` | gauge | none | In-flight application requests (excluding SSE/WS long connections or counted separately). |
| `containix_ready` | gauge | none | Last readiness result (1 ready / 0 not ready). |
| `containix_ready_probe_failures_total` | counter | `check` (`database`/`storage`) | Readiness probe failures. |
| `containix_ready_probe_duration_seconds` | histogram | `check` | Readiness probe duration (cache hits excluded). |
| `containix_db_up` | gauge | none | Last database connectivity (1/0); `/metrics` scrapes never query the DB, updated by background/readiness probes. |
| `containix_db_errors_total` | counter | `operation` (fixed small set) | Database operation errors (`ping` pre-initialized for readiness probe failures). |
| `containix_http_forwarded_header_rejected_total` | counter | `header` (`forwarded`/`x_forwarded_for`/`x_forwarded_proto`/`x_forwarded_host`) | Malformed forwarding headers rejected on a trusted-proxy chain with fallback to direct peer/scheme/host (fixed header labels, pre-initialized to 0). |
| `containix_http_request_id_fallback_total` | counter | none | Request ID fallbacks after CSPRNG failure (also logs WARN). |
| `containix_audit_writes_total` | counter | `outcome` (`success`/`failure`) | Successful/failed audit writes (failure fails closed with 503 and an ERROR log, never sampled). |
| `containix_audit_dropped_total` | counter | `reason` (`object_denial_flood`/`invalid_entry`/`sink_unavailable`) | Audit events explicitly dropped under the #66 bounded policy; fixed low-cardinality labels, never IP/action/resource ID. |
| `containix_rate_limit_rejected_total` | counter | `tier` (`auth_ip`/`auth_account`/`api_default`/`tool`) | 429 rejections (ADR 0012). |
| `containix_rate_limit_buckets` | gauge | none | Current token bucket count. |
| `containix_rate_limit_evictions_total` | counter | none | LRU evictions at the bucket cap. |
| `containix_rate_limit_errors_total` | counter | none | Internal limiter errors (fail-open). |
| `containix_replica_draining` | gauge | none | 1 while this replica is draining. |
| `containix_leader_lease_held` | gauge | `lease` (fixed names, e.g. `maintenance`) | Whether this replica holds a singleton lease (1/0). |
| `containix_leader_lease_term` | gauge | `lease` | Current held lease term (0 when not held). |
| `containix_tasks` | gauge | `state` (`queued`/`running`) | Current task queue counts (use counters/domain metrics for terminal outcomes to avoid unbounded enums). |
| `containix_tool_commands_total` | counter | `tool` (`helm`/`trivy`), `command` (fixed enum), `result` (`success`/`error`/`timeout`/`version_mismatch`/`unavailable`) | External CLI invocation results. |
| `containix_tool_command_duration_seconds` | histogram | `tool`, `command` | External CLI invocation duration. |
| `containix_trivy_db_fresh` | gauge | none | Whether the last Trivy DB metadata was fresh (1/0; missing = 0, never produces zero-vulnerability results). |
| `containix_tunnel_active_connections`, `containix_tunnel_connects_total{result}`, `containix_tunnel_disconnects_total{reason}`, `containix_tunnel_streams_open{kind}`, `containix_tunnel_stream_duration_seconds{kind,outcome}`, `containix_tunnel_heartbeat_lag_seconds`, `containix_tunnel_reconnects_total{reason}`, `containix_agent_policy_denials_total{rule}`, `containix_files_ops_total{op,outcome}`, `containix_tcp_relay_total{outcome}` | Per protocol spec | Fixed enums per protocol spec | Tunnel/file/TCP metrics; label sets per protocol spec 12.1. |

- Landed implementation note (#42/#44): the currently registered `/metrics` families are `containix_build_info`, `containix_http_requests_total`, `containix_http_request_duration_seconds`, `containix_http_in_flight_requests`, `containix_ready`, `containix_ready_probe_failures_total`, `containix_ready_probe_duration_seconds`, `containix_db_up`, `containix_db_errors_total`, `containix_rate_limit_*` (fixed enums pre-initialized to 0; #54 landed the real two-phase token-bucket limiter in `internal/ratelimit`, injected by default from `server`/`app`, updating fixed low-cardinality tier/result labels without IP/account/principal), `containix_replica_draining`, `containix_leader_lease_held{lease="maintenance"}`, `containix_leader_lease_term{lease="maintenance"}`, `containix_tasks{state="queued"|"running"}` (#44 fixed enums pre-initialized to 0, refreshed on queue state changes), `containix_http_forwarded_header_rejected_total`, `containix_http_request_id_fallback_total`, `containix_audit_writes_total{outcome="success"|"failure"}` and `containix_audit_dropped_total{reason="object_denial_flood"|"invalid_entry"|"sink_unavailable"}` (#66 fixed enums pre-initialized to 0); the remaining families in the table (`containix_tool_*`, `containix_trivy_db_fresh` and tunnel/file/TCP metrics) are registered by downstream issues #75/#76/#77/#78/#81/#103/#104/#117/#118/#142 and are not emitted by `/metrics` before implementation (no fake zero values).
- Aggregation convention: the application exports local per-replica metrics only and never aggregates across replicas; Prometheus retains `instance`/`job` per scrape target and queries use e.g. `sum(rate(containix_http_requests_total[5m])) by (route)`; latency quantiles use `histogram_quantile(0.95, sum by (le, route)(rate(containix_http_request_duration_seconds_bucket[5m])))` across replicas. Do not export `replica_id` as a label (changes on restart, inflates cardinality); instance dimensions come from scrape targets.
- Recommended scrape: scrape main port on each `api`/`all`, `CONTAINIX_WORKER_ADDR` on each `worker`; interval 15s, timeout 5s, Bearer token read from `credentials_file`; never put the token in URLs, logs or plaintext config.

### 4.4 `/health` and `/ready`

| Endpoint | Semantics | Checks | Success/failure | Protection and caching |
| --- | --- | --- | --- | --- |
| `GET /health` | Liveness | Process HTTP server responsive; **does not check** DB, `STORAGE_DIR`, leader or external tools | 200 `ok\n`; no version/path/dependency details | Anonymous; rate-limit exempt; `Cache-Control: no-store` and common security headers; `GET` (Go responds to HEAD automatically). Failure usually means a hung process/listener; orchestrator restarts it. |
| `GET /ready` | Readiness | 1) DB connectivity (short timeout, suggested ≤2s); 2) real `STORAGE_DIR` write probe (unique temp file write+fsync+read-back+delete, 2s timeout, 5s result cache, per ADR 0014); 3) replica not `draining` and startup complete | 200 `ready\n`; any failure/draining/cached failure → 503 `not ready\n` **without** internal paths, SQL, hostnames or error details; detailed reasons go only to log fields/metric `check` | Anonymous; rate-limit exempt; failures not cached beyond 5s; draining invalidates cache immediately and returns 503; probe failure does not restart the process. |

- The first `/ready` request must run real probes (no stale cache); probe files never overwrite business files and temporary files are cleaned on failure; read-only or shared-volume failures return 503.
- Before database recovery/schema initialization completes (post-v1.0.0 migrations) `/ready` returns 503; SQLite lock failure or WAL verification failure fails startup without listening (ADR 0008).
- The `worker` ops listener has identical probe semantics (DB + `STORAGE_DIR` write probe); leader lease acquisition/loss **does not** fail `/ready` (avoids cascading removal) but must log ERROR/WARN and update `containix_leader_lease_held`/`term` metrics.
- Suggested Kubernetes probe defaults (#154 fixes them in the Helm chart and allows overrides; following official field semantics: `httpGet` 200–399 is success, defaults `periodSeconds=10`, `timeoutSeconds=1`, `failureThreshold=3`, `successThreshold=1`):
  - `startupProbe`: `GET /health`, `periodSeconds: 2`, `timeoutSeconds: 1`, `failureThreshold: 30` (up to ~60s startup window);
  - `livenessProbe`: `GET /health`, `periodSeconds: 10`, `timeoutSeconds: 2`, `failureThreshold: 3`;
  - `readinessProbe`: `GET /ready`, `periodSeconds: 5`, `timeoutSeconds: 5`, `failureThreshold: 3`, `successThreshold: 1` (`/ready` runs DB ≤2s + `STORAGE_DIR` write probe 2s serially, worst case ~4s, so probe timeout must be ≥4s; 5s leaves scheduling margin).
  - With built-in TLS, probes use `httpGet.scheme: HTTPS`; otherwise `HTTP`. `worker` probes target the ops port (default 8091). The application must not rely on an in-image shell/curl.

### 4.5 pprof

- `/debug/pprof/*` is off by default (`CONTAINIX_PPROF_ENABLED=false`) and returns the same 404 as unregistered routes (anti-enumeration); enabling requires and validates a ≥32-byte `CONTAINIX_PPROF_TOKEN` at startup, otherwise fail-closed. `RouteMeta` is fixed to `surface=probe`, `auth=ops_token`, `rate_limit=exempt`, `audit=["none"]` and the single fixed prefix `probe.pprof.index.get`/`getPprofIndex` (see §2.3.1, API Contract §3.7/§8.1).
- When enabled it is exposed only on ops surfaces (`api`/`all` main-port ops routes and the `worker` ops listener), requires `Authorization: Bearer <token>` (constant-time compare; missing/invalid returns plain-text 401 + `WWW-Authenticate: Bearer realm="containix"`, no API JSON envelope) and allows `GET` only; never log tokens or profile contents; restrict via NetworkPolicy/internal network and disable after troubleshooting.
- Path and route model: only a single `GET /debug/pprof/` fixed-prefix route template is registered (one `RouteMeta` covering the index, fixed subpaths `cmdline`/`profile`/`symbol`/`trace` and named profile `/debug/pprof/{profile}` requests); the handler dispatches fixed subpaths to explicitly registered `net/http/pprof` handlers and validates the named-profile allowlist `heap`/`goroutine`/`allocs`/`block`/`mutex`/`threadcreate` (single segment), returning 404 for unknown profiles. `RouteMeta.Validate()` only allows this fixed prefix template with `surface=probe` + `auth=ops_token` and rejects other trailing-`/` or catch-all route templates; it does not parse concrete profile names.
- Implementations must explicitly register `net/http/pprof` handlers (`Index`, `Handler`, `Cmdline`, `Profile`, `Symbol`, `Trace`), dispatch fixed subpaths and validate the allowlist inside the handler behind the single `/debug/pprof/` prefix RouteMeta, **never** blank-import and expose pprof on `DefaultServeMux`; Go 1.27.5 pprof paths require `GET` (CPU/trace `seconds` parameters follow the standard library). pprof is rate-limit exempt and not audited; error logs carry `request_id` without profile data.

### 4.6 Audit versus operations-event boundary

| Event class | Destination | Failure semantics |
| --- | --- | --- |
| Auth/session/API Key lifecycle and failures, authorization denials, unauthorized writes, admin settings/roles/teams/environment-policy/grant changes, credential rotation/revocation, break-glass, audit cleanup/sealing | `audit_logs` (+ `audit_anchors`; event names/fields finalized by #66, semantics in ADR 0013/0016/0017) | Audit for business mutations commits with the transaction and rolls back on failure; independent security events fail synchronously with 503 + error log, never silently succeed. |
| Rate-limit 429 rejections | Structured logs (aggregated) + metrics | Not audited (ADR 0012); record tier/count without plaintext credentials. |
| Startup/config validation failures, graceful drain start/stop, leader acquire/loss/step-down, task lease reclamation, Agent tunnel connect/disconnect/reconnect, policy denials (server-mapped `agent.policy_denied` audit finalized by #66 separately), tool version mismatch/unavailability, readiness probe failure | Structured logs + metrics | Non-blocking for the main path (readiness failure makes `/ready` 503); not an audit source of truth. |
| Hidden/sensitive operations | Must not enter stdout logs or metric labels; redact per security baseline 8.3 | — |

## 5. TLS, reverse proxy and trusted proxies

### 5.1 Termination and TLS policy

- Two termination modes are supported: **built-in TLS** (`CONTAINIX_TLS_ENABLED=true`; `containix` terminates TLS for main and worker ops listeners) or **trusted reverse-proxy/Ingress termination** (application listens on plaintext HTTP on a controlled private network/loopback; proxy-to-app traffic never exposed publicly). No public plaintext listener; with built-in TLS there is no plaintext port, and HTTP→HTTPS redirects are the reverse proxy/ingress responsibility (the app returns no 301/308).
- Minimum TLS version defaults to 1.2 (`CONTAINIX_TLS_MIN_VERSION=1.2`), may explicitly be 1.3 only; TLS 1.0/1.1 are disabled; use Go `crypto/tls` secure default cipher suites (no manual weakening; TLS 1.3 suites are not configurable); v0.1.0 does not require or support mTLS (Agent uses WSS server auth + node Bearer credential; adding mTLS requires a new ADR).
- External proxies must use trusted certificates, TLS 1.2+ (prefer 1.3), and pass `Host` and forwarded protocol headers correctly; proxy-to-app connections across untrusted networks must use TLS (built-in TLS or service mesh) with verification enabled.
- Cert/key files are injected through read-only mounts only, never baked into images/logs; rotate via restart/rolling update; restrict private-key permissions operationally.
- Agent production connections must use `wss://` (TLS≥1.2, certificate/hostname verification; plaintext only for loopback `localhost`/`127.0.0.1`/`::1` development); proxies must support WebSocket Upgrade, pass `Authorization`/`Sec-WebSocket-Protocol`, disable buffering, idle ≥60s and no total duration limit (ADR 0021/0022).

### 5.2 Trusted proxies and client-IP chain

- The direct peer comes from the TCP connection `RemoteAddr` (parsed IP; ignore headers such as `X-Real-IP`/`X-Forwarded-Port` not listed here). Forwarded headers are parsed only when the direct peer IP matches a CIDR in `CONTAINIX_TRUSTED_PROXIES`; otherwise **completely ignore** `Forwarded`, `X-Forwarded-For`, `X-Forwarded-Proto`, `X-Forwarded-Host`, with effective IP = direct peer, effective scheme = local listener TLS state, effective host = request `Host`.
- Trusted precedence: if one or more `Forwarded` headers exist (RFC 7239; multiple lines combined in order as a comma list), use `Forwarded`; otherwise use `X-Forwarded-For`/`X-Forwarded-Proto`/`X-Forwarded-Host`. **Never merge** both header families. Every proxy must strip/overwrite client-supplied values at the edge; the application applies right-to-left CIDR skipping to the trusted chain.
- Supported parameters/headers and formats:
  - `Forwarded` parameters: `for` (node IP: IPv4, quoted/bracketed IPv6, optional port; reject `unknown`/obfuscated/invalid values), `proto` (only `http`/`https`; rightmost valid value), `host` (valid Host with optional port; rightmost valid value); `by` is ignored.
  - `X-Forwarded-For`: comma-separated list where each entry must be a valid IP literal or `IP:port`/`[IPv6]:port` (no hostnames; strip port and canonicalize IP; reject empty entries/whitespace/control chars/invalid IPs/`unknown`); order is client→nearest proxy; walk right-to-left skipping trusted CIDRs to find the client IP; if all entries are trusted proxies take the leftmost; ignore entirely when peer is untrusted.
  - `X-Forwarded-Proto`: must be a single `http` or `https` (case-insensitive, trimmed); multiple/comma-separated/invalid values are malformed and ignored, falling back to local TLS state (fail-closed, no guessing).
  - `X-Forwarded-Host`: must be a single valid Host (optional port, bracketed IPv6); multiple/invalid values are ignored and fall back to `Host`.
- On any malformed/conflicting/missing required forwarded field: log WARN (no secrets; `request_id` allowed) and a metric, and fall back to direct peer/local scheme/`Host`; never derive a "more trusted" source from malformed values. If the expected origin then mismatches, return 403 (fail-closed).
- Client-IP chain uses: phase-one IP rate-limit bucket keys, optional IP in auth-failure logs/audit, HTTPS determination (HSTS/Secure cookie), Origin/CSRF expected-origin derivation. Never put plaintext IPs in metric labels or error responses; rate-limit keys use canonical IPs isolated from principal keys and are not persisted.
- SSE/WS connections: apply the same real-client-IP/Origin resolution at handshake; while connected revalidate session/permissions from database facts on each 15s heartbeat and at most every 30s, invalid SSE sends `reset` (`auth_changed`) then closes, WebSocket closes with `4401/4403/4408`; SSE/WS connections and messages are exempt from application rate limiting per ADR 0012 (so there is no SSE/WS rate-limit bucket key; their real IP is used only for logs/audit/connection diagnostics and never metric labels), while phase-one IP rate-limit bucket keys for non-exempt HTTP requests use the same resolved canonical client IP. The Agent tunnel machine endpoint requires no `Origin` (Bearer node credential auth; mixed credentials still 401).
- Deployment advice: only allow the ingress proxy network to reach the application port; list only actual proxy source addresses in `CONTAINIX_TRUSTED_PROXIES`; with multi-hop proxies ensure every hop is trusted and properly appends `Forwarded`/`X-Forwarded-For`.

### 5.3 HSTS, security headers, CSP and caching

- When effective scheme is `https` (built-in TLS or trusted-proxy `proto=https`, i.e. direct peer in `CONTAINIX_TRUSTED_PROXIES` and `Forwarded: proto=https`/`X-Forwarded-Proto: https`), send `Strict-Transport-Security: max-age=31536000; includeSubDomains` on all responses; do **not** send `preload` by default; never send HSTS on plaintext HTTP. Proxy-terminated TLS must forward trusted `proto=https`, otherwise HSTS and Secure cookies are not enabled; **setting `CONTAINIX_PUBLIC_ORIGIN=https://...` alone does not change the effective scheme**—it only resolves the Origin/Referer expected source and external links (security baseline 2.3).
- All responses (errors, probes, metrics, pprof, SSE/WS handshakes) apply the common security headers from security baseline 8.1: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, restricted `Permissions-Policy`, `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, `X-XSS-Protection: 0`, and never disclose `Server`/`X-Powered-By`. HTML uses a strict per-response random-nonce CSP (`script-src 'self' 'nonce-…' 'strict-dynamic'; script-src-attr 'none'; style-src 'self' 'nonce-…'; style-src-attr 'none'` etc.; `unsafe-inline`/`unsafe-eval`, inline event handlers and `style` attributes forbidden); non-HTML responses use `default-src 'none'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'`. Implementation by #42/#46/#150 aligns with the security baseline and [Web UI Engineering Conventions](./web-ui-conventions.md).
- Sensitive responses/auth/API/errors/exports/probes/metrics use `Cache-Control: no-store`; public branding and content-hashed static assets use `immutable` + strong ETag; avatars `private, max-age=3600` + strong ETag; downloads `Content-Disposition: attachment` + `no-store`. CORS is always same-origin: emit no `Access-Control-Allow-*`, never treat CORS as authorization; cross-origin access in the future requires a new ADR.
- Reverse proxy requirements are in §2.4; ingress should limit body sizes, strip hop-by-hop headers and pass `X-Request-Id` (or let the application generate/overwrite it).

## 6. External tool dependency baseline

### 6.1 Tool inventory and version pinning

| Tool | Baseline version | Source/license | Purpose and image location | Version check/failure semantics |
| --- | --- | --- | --- | --- |
| Helm CLI | `4.3.3` | Official release `helm-v4.3.3-linux-{amd64,arm64}.tar.gz`; Apache-2.0 | Bundled in server image (#153); Helm write/preview commands; only commands in §6.2 | Parse `helm version --short` (optional leading `v`, ignore `+g<commit>` build metadata) as SemVer `4.3.3`; mismatch/non-executable/timeout = unavailable; module off = no probe/invoke; never blocks startup when unused. |
| Trivy CLI | `0.77.0` | Official release `trivy_0.77.0_Linux-64bit.tar.gz` (multi-arch asset names per official release); Apache-2.0 | Bundled in server image (#153); scans images when `CONTAINIX_SCAN_BACKEND=trivy-cli`; only platform-visible Docker images (not K8s/Helm; matrix SCAN boundary) | Parse `trivy version -f json` `Version` exactly `0.77.0`; missing/mismatch = unavailable (scan fails `SCAN_UNAVAILABLE`), never zero vulnerabilities; module off = no probe/invoke, no startup block. |
| kubectl | **Not bundled, not a dependency** | — | Kubernetes API accessed directly by Go client/Agent `tcp` relay (#107/#117 select and record client-go version); kubeconfig parsed in-process (inline `*-data` only; `exec`/`auth-provider`/`tokenFile`/path certs rejected, security baseline 7.1) | Never execute `kubectl`; operators may use local kubectl for troubleshooting, but it is never a runtime dependency. |
| SQLite CLI | **Not bundled; not needed at runtime** | — | Only an operations/maintenance container may use `sqlite3` for online `.backup`/`VACUUM INTO` (§7.2); runtime image stays distroless without shell/CLI | Backup tooling runs outside the application process; absence affects only that backup method, not runtime. |
| PostgreSQL client/server | Verification baseline `postgres:18-alpine` (CI/dev compose) | PostgreSQL License | External service; native `pg_dump`/`pg_restore`/`pg_dumpall`/`pg_basebackup` for backup (§7.3) | Application never runs backups automatically; client major version must not be lower than the server (`pg_dump` cannot dump a newer-major server; use a client matching or newer than the server major). |

- Pinning policy: Helm/Trivy versions match `internal/opsbaseline` constants and image build args; upgrades must update constants/spec/ADR/image/tests with official release/checksum sources. Official Linux release binaries were downloaded and checked on 2026-12-25: `file` reports statically linked; #153 verifies SHA-256 checksums/digests at build time and preserves license notices (#157).
- The security baseline forbids shell concatenation for tunnel/tool input; external CLIs are always executed via `exec.CommandContext` argv arrays with a minimal sanitized environment (no host `TRIVY_*`/`HELM_*`, proxy or credential env), stdout/stderr caps (suggest 1 MiB each; `helm template` output additionally capped at 4 MiB), and per-invocation private 0700 temp dirs (under `DATA_DIR` or `/tmp`); files containing credentials/values/kubeconfig are 0600 and cleaned after invocation.
- Availability probing is lazy and cached: on first actual use check binary existence/executability/version and cache the result for the process lifetime (or short TTL; failures retried explicitly/after restart); probe/invoke logs include `request_id`, tool, command, `duration_ms`, exit code/error class without credentials/kubeconfig/values/image contents. When a module is off (`modules.helm`/`modules.image_scan`), routes return 404 before auth and **must not invoke tools or probe versions**.

### 6.2 Helm CLI adapter (#117/#118)

- Read paths do not invoke Helm CLI: release list/detail/history/values/status come from the domain service reading `sh.helm.release.v1.<release>.v<revision>` Secrets directly via the Kubernetes API (`data.release` is base64(gzip(JSON)): base64-decode, gzip-decompress and JSON-parse before validation—**not encryption/decryption**; credentials never sent to the frontend), with state based on release secrets and cluster resources (matrix HELM-02).
- Write/preview paths allow only these fixed subcommands (server-constructed arguments, validated release/namespace/chart references, no user-supplied arbitrary flags, no shell):
  - Version probe: `helm version --short` (5s timeout).
  - Preview: `helm template <release> <chart> --namespace <ns> --values <private-values.yaml>` (60s timeout, 4 MiB output cap; writes only to private temp dir/chart cache).
  - Install/upgrade: `helm upgrade --install <release> <chart> --namespace <ns> --values <private-values.yaml> --wait --timeout <CONTAINIX_HELM_TIMEOUT>` (explicit endpoint request adds `--create-namespace` when needed; no automatic retry).
  - Rollback: `helm rollback <release> <revision> --namespace <ns> --wait --timeout <CONTAINIX_HELM_TIMEOUT>`.
  - Uninstall: `helm uninstall <release> --namespace <ns> --wait --timeout <CONTAINIX_HELM_TIMEOUT>`.
  - Helm repository management (`helm repo add/update/search/show/pull` if #118 chooses CLI) must reuse the same executor/allowlist, timeouts, output caps and sanitized environment; #118 may instead parse indexes directly over HTTP, but must not implement custom chart rendering (matrix removed item).
- Execution environment: per-invocation private `HOME`/`XDG_CACHE_HOME`/`HELM_CACHE_HOME`/`HELM_CONFIG_HOME`/`HELM_DATA_HOME` and 0600 `KUBECONFIG` (decrypted environment kubeconfig written then deleted right after); never read host repository config; never pass `--kube-apiserver`/`--kube-token` or other secrets in argv; settings come only from controlled files. Agent-mode writes use the controlled TCP relay (requires Agent `tcp` capability; missing returns `503 HELM_AGENT_MODE_UNSUPPORTED` + `data.reason=agent_capability_missing`, never attempts direct dial). Direct mode uses the decrypted inline kubeconfig in the server.
- Timeouts, exit codes and output: process context is `CONTAINIX_HELM_TIMEOUT + 30s` grace; on timeout send SIGTERM to the process group then SIGKILL after 5s; any non-zero exit, signal, timeout, missing executable or version mismatch is failure. Helm 4.3.3 has no stable granular exit-code table to rely on (main uses `CommandError.ExitCode` when present and exits 1 for other errors; `--wait` failures/argument/cluster errors may all be non-zero); wrappers **must not** guess business results or retry based on exit code or stderr text, only classify stable failure categories (`timeout`/`canceled`/`exit_nonzero`/`version_mismatch`/`unavailable`) and log redacted stderr summaries. Non-idempotent writes are never retried automatically.
- Post-write verification (matrix requirement): after success or failure re-read the release Secret via the Kubernetes API to verify `releaseState`/revision/status; if disconnection/timeout/read failure prevents confirmation, report `verified=false`/`unknown`, never retry or fake success. Preview/read failures map to existing stable error codes; unavailable tool on write returns `503 SERVICE_UNAVAILABLE` (optional `Retry-After`); new domain codes require API contract review. Frontend Helm pages (#120) read backend/recheck results only via service/API and never touch Helm CLI, kubeconfig or repository credentials directly.
- Offline/restricted networks: Helm CLI never accesses public default repositories; it only accesses admin-configured repository URLs (HTTPS; private CAs explicitly trusted, verification never disabled) and the target Kubernetes apiserver/Agent TCP relay; offline deployments use internal chart repository mirrors or pre-fetched chart archives; repository caches are never auto-refreshed. Per-invocation temp/config dirs never touch shared storage, preventing cross-tenant residue.

### 6.3 Trivy CLI adapter (#103/#104)

- Backend selection: `CONTAINIX_SCAN_BACKEND=none` (default) invokes no scanner; scan triggers/execution return `503 SCAN_UNAVAILABLE` (or the route contract's unavailable semantics); `trivy-cli` uses pinned `0.77.0`. Regardless of backend, when `modules.image_scan` is off scan routes return 404 before auth, create no task and never probe/invoke Trivy.
- Version and DB probe: `trivy version -f json --cache-dir <CONTAINIX_TRIVY_CACHE_DIR> --config=""` (5s timeout; run in a per-invocation private 0700 working directory and sanitized environment; `version` reads only local cache metadata and triggers no DB update/update-check/network request), parsing:
  - `Version` must be exactly `0.77.0`;
  - `VulnerabilityDB` present with valid fields (`Version` supported trivy-db schema number, parseable `UpdatedAt`/`NextUpdate`) means DB available; missing/invalid = `db_missing`; `Now > NextUpdate` = `db_stale` (stale is not fresh; matrix requirement); compare UTC server/DB times. Results are cached and update `scan_results.scanner_version`/`db_version`/`db_updated_at` at scan start/end.
- Scan invocation (scan only Docker image archives, never pass registry credentials; domain service exports platform-visible images to private temp files and handles transport/HA internal forwarding per #103/#104; scanner never accesses Docker sockets or arbitrary URLs):
  `trivy image --input <private-image.tar> --format json --output <private-report.json> --scanners vuln --exit-code 0 --quiet --no-progress --cache-dir <cacheDir> --timeout <CONTAINIX_TRIVY_TIMEOUT> --config="" --ignorefile="" --disable-telemetry --skip-version-check`
  - **Exit codes**: explicit `--exit-code 0` keeps findings from changing the exit code; exit code indicates only tool/runtime failures; exit 0 means scan completed (JSON still parsed and validated); any non-zero (Trivy fatal error exit 1, `ExitError` specified code, signal/timeout kill) marks the scan failed (`status=failed`) and **must not** produce "0 vulnerabilities" or commit partial findings. `--exit-on-eol` is not used.
  - Offline mode (`CONTAINIX_TRIVY_OFFLINE=true`) appends `--offline-scan --skip-db-update --skip-check-update --skip-java-db-update`; online mode allows Trivy to update from configured DB repositories (official OCI defaults or internal mirror), always with telemetry/version checks disabled; online update failure without usable DB → scan failed, never zero vulnerabilities; when a usable cache exists, evaluate its DB metadata (mark `db_stale` if expired) and continue (scan policy/coverage decides blocking).
  - Isolation and output: per-invocation private 0700 work dir and sanitized env (clear host `TRIVY_*` config, `HOME`/XDG to private temp, `--config=""`/`--ignorefile=""` to prevent host config/ignore bypass); JSON output cap (suggest 64 MiB, fail if exceeded) and strict parsing: require `SchemaVersion == 2` (unknown version/missing fields/truncated/non-UTF-8 → parse failure); traverse `Results[].Vulnerabilities[]` reading `VulnerabilityID`, `PkgName`, `InstalledVersion`, `FixedVersion`, `Severity` (mapped to lowercase `unknown|low|medium|high|critical`), `Title`/`Description`, `PrimaryURL`, `Target`/`Class` etc.; non-empty `FixedVersion` means `fixable=1` else 0; count severities into `scan_results.summary`. Keep latest success + 30 days (matrix SCAN-01); failed rows never produce a zero-vulnerability summary.
  - Log redaction: log tool name, version, DB version/update time, duration, exit class, finding counts and `request_id`; never log image contents, report details, registry credentials, env vars or host paths. Truncate and redact stderr summaries.
- Offline/air-gapped DB update policy:
  - Online environments: controlled maintenance task/operator runs `trivy image --download-db-only --cache-dir <cacheDir> --disable-telemetry --skip-version-check` (must not combine with `--skip-db-update`; Trivy local cache BoltDB single-process lock allows one Trivy process per cache at a time); failures use bounded retries, not infinite loops; re-probe metadata afterward.
  - Fully offline: prepare cache directory in a connected environment using the official `trivy-db` OCI image (or the same `trivy image --download-db-only`), export and copy into **each replica's own** `CONTAINIX_TRIVY_CACHE_DIR` (Kubernetes initContainer/PVC/emptyDir pre-seed, or mount read-only pre-seeded volume and copy to writable local volume); never place the Trivy cache on shared `STORAGE_DIR` or share it concurrently across replicas (BoltDB file-lock limitation documented officially). Offline missing DB → scan fails `SCAN_UNAVAILABLE` (no download); stale DB → scan allowed but marked `db_stale`, policy/coverage per matrix SCAN-02 determines blocking.
  - With `CONTAINIX_TRIVY_OFFLINE=true` no network requests may occur: offline flags above + `--disable-telemetry --skip-version-check` + sanitized environment; image input is a local tar, never a registry reference.

### 6.4 License, SBOM and vulnerability-check alignment

- Helm 4.3.3 and Trivy 0.77.0 are Apache-2.0; when bundled in the server image their license/NOTICE must be preserved (#157 inventories third-party notices; this repository has no own LICENSE file and must not import other repositories' copyright/license texts). Bundled JS/CSS notices (htmx/xterm/CodeMirror/Tailwind etc.) are equally preserved (#157).
- SBOM/vulnerability checks (#156/#157): CI/nightly continues `go mod verify`/`pnpm audit`/`govulncheck` (existing `mise run audit-deps`/`vulncheck`, govulncheck 1.11.0); #156 generates image SBOMs (target CycloneDX JSON; tool/version recorded and pinned by #156), image digests/checksums and signatures/provenance attestations, scans bundled Helm/Trivy for vulnerabilities in the release pipeline and blocks high-severity release issues. SBOMs must not contain plaintext secrets/private addresses; release artifacts pass desensitization checks (#157).
- Tool upgrades must update `internal/opsbaseline` constants, this document §6, images and adapter tests, recording official release URLs, checksums and licenses; never silently track `latest`.

### 6.5 Module gating, unavailable and disabled behavior

| Case | Behavior |
| --- | --- |
| `modules.helm=false` (default off) | Helm routes return 404 before auth (anti-enumeration); no Helm CLI probe/invocation; `/metrics` omits tool call counts (zero or uninitialized). |
| `modules.helm=true` and Helm binary missing/mismatched/timing out | Write/preview/rollback/uninstall fail with stable `503 SERVICE_UNAVAILABLE` (optional `Retry-After`), ERROR log and `containix_tool_commands_total` (`result=unavailable` or `version_mismatch`); no fallback tool or direct Agent dial (missing Agent `tcp` capability still returns `503 HELM_AGENT_MODE_UNSUPPORTED` + `data.reason=agent_capability_missing`). Read paths read release Secrets directly and do not depend on Helm CLI. |
| `modules.image_scan=false` (default off) | Scan routes/page entries return 404 before auth; no scan task created, no Trivy probe/invocation. |
| `modules.image_scan=true` and `CONTAINIX_SCAN_BACKEND=none` | Scan trigger/execution unavailable, returns `503 SCAN_UNAVAILABLE` (no successful scan, no zero-vulnerability result). |
| `modules.image_scan=true` and Trivy missing/mismatched/DB missing | Scan task marked failed (`scan_results.status=failed`, `error_code` class such as `scanner_unavailable`/`version_mismatch`/`db_missing`/`scanner_timeout`/`parse_error`); trigger endpoint returns `503 SCAN_UNAVAILABLE` or task failure per #104 contract; never produce zero-vulnerability results. |
| `CONTAINIX_TRIVY_OFFLINE=true` | No network requests; missing DB fails, stale DB marked `db_stale`; policy blocking per SCAN-02. |
| `modules.node_files`/`node_files_write=false` (default off) | Node file routes return 404 before auth; with `files` Agent capability present the server does not dial/return the node; write switch is independent and still subject to `allow_node_file_write`/break-glass even for platform admins (#142). |
| `CONTAINIX_AGENT_FILES_ENABLED=false` | Agent omits `files` capability and replies `FILE_UNSUPPORTED` then closes on incoming files streams; the server hides/skips file operations (#142). |

## 7. Persistence, backup/recovery and operations runbook

### 7.1 Data assets and consistency boundaries

| Asset | Location | Backup ownership/method | Recovery points |
| --- | --- | --- | --- |
| SQLite database (+WAL/SHM/lock) | `<DATA_DIR>/containix.db`, `containix.db-wal`, `containix.db-shm`, `containix.lock` (local filesystem only; network FS forbidden; #40 Store tightens database/lock files to 0600 before opening, WAL/SHM follow database-file permissions, and `DATA_DIR` should stay 0750 or stricter) | The app does not auto-backup; use SQLite online backup API (§7.2) or stop-and-copy `DATA_DIR`; `containix.lock` need not be restored | Stop service to restore; delete old `-wal`/`-shm` when restoring an online snapshot; verify `PRAGMA integrity_check` and `/ready` 200. |
| PostgreSQL | External database (CI baseline 18.x) | Native `pg_dump`/`pg_dumpall` (logical) or `pg_basebackup`+WAL archiving/PITR (physical); HA replicas are not backups | Stop app writes/maintenance window; restore via `pg_restore`/PITR then start app and verify `/ready` and schema shape. |
| Shared files `STORAGE_DIR` | Shared volume (HA requires explicit absolute non-default path) | **Paired-consistent** backup with the database; must use one of: (1) a quiesced window (writes/overwrites/deletes/orphan GC paused) for paired database+storage snapshots; (2) immutable/versioned object storage with delete/GC retention strictly greater than backup time delta Δ and the recovery target window; (3) volume-level consistency snapshot/dual-write pause covering both database and storage. **Taking the database snapshot before the storage snapshot covers only the create race and does NOT prevent missing references caused by deletes/overwrites/GC** | Restore paired with the database snapshot; restore storage before starting the app; after restore verify database object keys have no missing references (`/ready` write probe and public branding/avatar reads succeed); orphan files handled by cleanup/GC. |
| Keyring `CONTAINIX_KEYRING_FILE` | Read-only mounted Secret/file, outside DB/`STORAGE_DIR`/image | **Separate** encrypted offline backup (all historical `key_id`s and keys), never in database/storage backup bundles; retain old keys across rotation; access controlled | Restore alongside but separately from database/storage; loss makes `*_encrypted` columns undecryptable (TOTP/kubeconfig/enrollment/repo/notification/forwarder credentials etc.) and anchors unverifiable; verify encryption/decryption/signature after restore. |
| Config/deployment assets (env/Secrets, TLS certs/keys, Helm/Trivy versions, charts/compose) | GitOps/Secret management/artifact registry | Versioned alongside code/releases; secrets in external secret management | Rebuild environment with fixed versions/config; restore secrets/certificates before starting. |

- `DATA_DIR` must be local (WAL needs same-host shared memory; network FS unsupported, ADR 0008/0014); `STORAGE_DIR` in HA must be a shared volume visible to all replicas; Trivy cache and Helm/tool temp dirs live on local/temp volumes, not shared storage. Backups can run online while serving, but recovery stops service/removes traffic to avoid double writes/WAL inconsistency.

### 7.2 SQLite online backup/recovery and WAL caveats

WAL caveats (SQLite official docs): all processes using a WAL database must be on the same host sharing a small amount of memory (`-shm`); WAL does not work over network filesystems; read-only media lacking the WAL index cannot be opened; POSIX file-lock semantics depend on a local filesystem. Thus `DATA_DIR` must be a local volume, and two `containix` processes must never share the same database directory (the app enforces fail-closed with `containix.lock`).

Online backup (recommended; no downtime; run from an operations/maintenance container with access to the local `DATA_DIR` volume and `sqlite3` installed—the runtime image does not ship it):

1. Choose a backup directory (another local path/volume; ensure free space ≥ database size; do not use a conflicting same-name file inside the DB directory). Record start time and `DATA_DIR`/`STORAGE_DIR` configuration.
2. Run an online backup via the SQLite Online Backup API, producing a self-contained consistent snapshot (if the source is written concurrently, the backup automatically restarts/continues until it gets a consistent snapshot):

```bash
sqlite3 /data/containix.db ".backup '/backup/containix-$(date -u +%Y%m%dT%H%M%SZ).db'"
# Or VACUUM INTO (transactionally consistent, compact copy; destination must not exist and no transaction may be open):
# sqlite3 /data/containix.db "VACUUM INTO '/backup/containix-$(date -u +%Y%m%dT%H%M%SZ).db'"
```

3. After the backup file is flushed to disk run `sqlite3 <backup.db> 'PRAGMA integrity_check;'` and require `ok`; compute SHA-256 and record it; fsync/atomically move and copy to offline/offsite storage.
4. Back up `STORAGE_DIR` using the paired-consistency flow in §7.4 (quiesced writes/deletes/GC, versioned storage with GC retention greater than Δ, or volume-level consistency snapshot/dual-write pause; taking the DB snapshot before storage alone does not prevent missing references from deletes/overwrites/GC).
5. Recovery drill: start an isolated instance from the backup copy (or run `sqlite3 <backup.db> .tables`) and verify `/health`, `/ready` and key reads.

Cold stop-and-copy backup (simplest directory-level consistency):

1. Send SIGTERM and wait for graceful drain/exit (up to `CONTAINIX_SHUTDOWN_TIMEOUT`; confirm process exited, no listeners, lock released).
2. Copy the entire `DATA_DIR` (including `containix.db`, `-wal`, `-shm`; `containix.lock` may be ignored/not copied) to the backup destination; optionally run `sqlite3 containix.db 'PRAGMA wal_checkpoint(TRUNCATE);'` after stopping before copying.
3. Copy `STORAGE_DIR`; verify SHA-256; the archive must not omit WAL/SHM (otherwise committed transactions may be lost or corrupted).

Recovery (SQLite):

1. Stop the service/remove replica traffic (HA does not apply to SQLite); confirm no `containix` process uses `DATA_DIR` (avoiding double process/lock conflict).
2. Preserve the incident copy if desired; restore `DATA_DIR`:
   - For an **online snapshot single file**: delete target `DATA_DIR/containix.db`, `containix.db-wal`, `containix.db-shm` (**old WAL/SHM must be deleted**; stale WAL cannot pair with the new snapshot), copy the snapshot as `containix.db`, chown to service UID (`65532:65532`); `containix.lock` may be deleted (flock is released with the process; a residual empty file is harmless).
   - For an **entire-directory cold backup**: replace `DATA_DIR` with the whole directory (keeping matched `-wal`/`-shm` with the DB; never mix old files); fix ownership/permissions to the service UID.
3. Run `sqlite3 <DATA_DIR>/containix.db 'PRAGMA integrity_check;'` (maintenance container) and require `ok`; the app enforces WAL mode at startup.
4. Restore the `STORAGE_DIR` snapshot paired with the DB snapshot (restore storage first, then start the service); confirm writable directory and enough space/ownership.
5. Start the service: verify no config/schema errors in logs, `/health` 200, `/ready` 200 (real write probe passes), key reads and login/encrypted-column decryption succeed; on failure preserve evidence and roll back to the previous backup.

### 7.3 PostgreSQL backup/recovery responsibility boundary

- The application never runs or schedules database physical/logical backups (no built-in backup endpoint/timer); backup is a platform/ops responsibility. HA failover (replicas/Patroni/managed service) and backup/recovery are distinct: replicas are not backups and cannot protect against accidental deletion/logical corruption/PITR operator errors.
- Logical backup (suitable for small/medium databases, cross-version migration, single-database recovery):
  - `pg_dump` exports a consistent snapshot without blocking regular reads/writes; use custom/directory archive formats for selective/parallel `pg_restore`. **Never put the DSN/password in command-line arguments**; use a 0600 read-only mounted libpq service file (`PGSERVICEFILE`, with non-secret host/port/dbname/user params, or selected via `PGSERVICE`) and a 0600 `.pgpass` (`PGPASSFILE`, or controlled file/sanitized environment variables); command lines carry only the non-secret service name:
    ```bash
    export PGSERVICEFILE=/run/secrets/containix-pg_service.conf  # 0600, defines service containix
    export PGPASSFILE=/run/secrets/containix-pgpass              # 0600; or passfile=... in the service file
    export PGSERVICE=containix
    pg_dump -Fc --no-owner -f "containix-$(date -u +%Y%m%dT%H%M%SZ).dump"
    pg_dumpall --globals-only -f "containix-globals-$(date -u +%Y%m%dT%H%M%SZ).sql"
    ```
  - Restore: stop service/remove traffic (maintenance window, no app writes), ensure target DB is empty or cleaned per maintenance process; use a separate service entry pointing at the restore target (0600, `PGSERVICEFILE`/`PGPASSFILE`, `export PGSERVICE=containix_restore`, no DSN/password on command line) restore roles/global objects first if needed, then run `pg_restore --clean --if-exists --no-owner containix-<ts>.dump`; verify schema and `schema_meta`, start the app and verify `/ready`.
  - Client version: client major version **must not be lower than** the server major; `pg_dump` cannot dump a newer-major server (use a client matching or newer than the server major, e.g. baseline PostgreSQL 18). Verify backup readability (`pg_restore --list`) and drill restores regularly.
- Physical backup and PITR (recommended for production HA/large databases): use `pg_basebackup` (or a managed PostgreSQL automated backup/PITR) plus continuous WAL archiving (`archive_mode=on`, `archive_command`/`archive_library` or streaming to object storage); recover to a target time via the official continuous-archiving/PITR procedure. Ensure the app is stopped (or recover to an isolated instance) before switching traffic to avoid rollback/replica mixing. RPO depends on WAL archive lag (near zero, seconds–minutes); RTO depends on instance/volume restore and WAL replay.
- After recovery verify: app `/ready` 200, `schema_meta` exists with the expected single initial schema, login/encrypted columns work (requires keyring), `STORAGE_DIR` references read, audit chain/anchors verify if enabled; pre-v1.0.0 has no DB compatibility guarantee, so restore backups with the matching app version/keyring (#155/#160–#162 add migration/upgrade docs later).

### 7.4 Shared storage and keyring backup

- `STORAGE_DIR` strategy: must be paired and consistent with the database snapshot; in HA the shared volume only needs one backup (from any mount or volume snapshot/consistency group), aligned to the same database snapshot time. **Taking the database snapshot (time T) then copying storage (T+Δ) does NOT guarantee no missing references**: it only covers the create race ("file written before DB reference commit"; orphan files added after T are harmless) but not deletes, overwrites or orphan GC—deleting/overwriting/GC after T can remove files referenced by the T database snapshot from the T+Δ snapshot. At least one of the following is mandatory:
  1. **Quiesced window**: complete paired database and `STORAGE_DIR` snapshots inside a maintenance window that pauses app writes, overwrites, deletes and orphan GC (stopped service or explicit read-only/maintenance mode);
  2. **Immutable/versioned storage**: object keys are never overwritten/modified in place after write, deletes are versioned/tombstoned, and physical GC retention is strictly greater than the maximum backup time delta Δ plus the recovery target window (e.g. retain ≥ backup cycle + drill recovery window), recording each snapshot pair's timestamps;
  3. **Volume-level consistency snapshot/dual-write pause**: include database and shared-storage volumes in one snapshot consistency group, or pause dual writes covering both, producing an atomic paired snapshot.
  Whichever is used, record database snapshot time, storage snapshot time/version and checksums, and verify no missing references in recovery drills.
- Restore `STORAGE_DIR` from the same backup batch as the database snapshot; verify `/ready` write probe and public branding/avatar reads; missing files return stable 404/errors without leaking paths (#122). Sharedness cannot be proven in-process (ADR 0014); confirm the shared volume is visible to all replicas during backup/recovery.
- Keyring backup:
  - Back up `CONTAINIX_KEYRING_FILE` separately (encrypted, offline/controlled custody, access audited); **do not** store it on the same accessible medium as database/storage backups; keep all historical key_ids/keys for decryption/signature verification after rotation; record backup version/creation time/checksum.
  - Losing the keyring is unrecoverable: encrypted columns (TOTP secrets, kubeconfig, enrollment secrets, identity-provider/repo/notification/forwarder secrets, OIDC PKCE) can never be decrypted and historical audit anchors with unknown `key_id` cannot verify; the database itself holds no key material (data-model rule). On restore make the keyring available first (or verify it is usable), then start the app and verify decryption/signature.
  - Rotation: add a new active key_id while retaining old keys for decrypting/verifying historical anchors; back up the full keyring after rotation; never pass ciphertext/key material in logs or backup script argv (use 0600 temp files/file descriptors and clean up).

### 7.5 Reference RPO/RTO baseline and recovery drills

These are **reference operations targets (not application guarantees)**; actual RPO/RTO depends on backup frequency, offsite storage, shared-volume snapshot speed, DB size and drills. Deployment owners must state actual commitments in operations docs (#155) and monitoring.

| Mode | Backup scheme | Reference RPO | Reference RTO | Notes |
| --- | --- | --- | --- | --- |
| Single-node SQLite | Hourly online `.backup` + daily offsite; `STORAGE_DIR` paired at the same cadence | ≤1h (offsite ≤24h) | ≤30m (depends on data/storage copy) | No HA; host failure requires stop-and-restore; generate backups on local volume then transfer offsite. |
| PostgreSQL logical backup | Scheduled daily `pg_dump -Fc` + `pg_dumpall --globals-only`; shared storage synchronized | ≤24h (backup interval) | ≤1h | Suitable for small/medium DBs; no arbitrary point-in-time recovery. |
| PostgreSQL physical + PITR | Periodic `pg_basebackup` + continuous/streaming WAL archiving (or managed PITR) | Seconds–minutes (near 0, per archive lag) | ≤30m | Verify archives and recovery drills; HA replicas are not backups. |

Minimum recovery-drill assertions: backup readable/checksum passes; SQLite `PRAGMA integrity_check=ok` or PostgreSQL `pg_restore --list`/PITR succeeds; keyring decrypts a test column; `/ready` 200 and `/health` 200; `STORAGE_DIR` restored as a pair with the database snapshot with **no missing references after recovery** (all object keys referenced by the database exist and read, public branding/avatar reads and `/ready` write probe succeed); login/key API smoke passes; record drill date, measured RPO/RTO and issues. Configure alerts for backup failures/staleness and stale DBs (metrics/logs/platform backup monitoring); never fail silently.

### 7.6 Operations runbook highlights (#155 expands into the full guide)

- Daily: monitor `/ready` (DB/storage write probe), `/health`, disk/volume capacity, backup success/verification, Trivy DB freshness (offline environments), Helm/Trivy version consistency, certificate/keyring expiry, leader lease metrics, rate-limit rejections and 5xx rate.
- Drain/rolling upgrade: SIGTERM makes a replica stop new connections/forwarding, release leader/Agent leases, close long connections, and wait up to `CONTAINIX_SHUTDOWN_TIMEOUT` (default 30s); multi-replica `api` has no sticky sessions, drain replica by replica; SQLite single-process upgrades need a stop window.
- Certificate rotation: replace reverse-proxy/built-in TLS cert/key and roll restart; beware long-lived HSTS includeSubDomains caching; never disable verification.
- Key rotation: follow the ADR 0025/CryptoSuite spec two-phase flow (distribute the new key_id as `secondary` to all replicas, promote it to `primary` and demote the old key to `secondary`, use `Rotator` dual-read single-write CAS re-encryption when needed, then retire after zero references and anchor retention ends; #41 provides the `Rotator` library API and store adapter, while the operational entry point/scheduling lands in #155); back up the new keyring; keep old keys until all historical ciphertext/anchors expire or rotation completes; rollback keeps any newly written key as `secondary` and never deletes used keys.
- External tool offline updates: pre-seed the new DB into each replica's local Trivy cache (never share BoltDB); verify `trivy version -f json` metadata; upgrade Helm via image/release notes and canary first.
- Incident recovery: isolate the failed replica first, then follow §7.2/§7.3; preserve original data/logs as evidence; after recovery verify audit chain and permissions.

## 8. Image and supply-chain constraints

### 8.1 Build and runtime contents

- **Multi-stage build**: web asset stage (Node/pnpm/esbuild/Tailwind) generates embedded static assets; Go build stage compiles `containix` and `containix-agent` with `CGO_ENABLED=0` (`-trimpath`, optional symbol stripping); runtime stage contains only build outputs, required metadata and CA certificates—no Node, npm, pnpm, Next.js, nginx, shell, package manager or compiler. The build context uses a whitelist `.dockerignore`; docs, tests, Git history and local temp files never enter the image.
- Binary constraints: server/Agent binaries are pure Go statically linked (`CGO_ENABLED=0`; public binaries contain no ShangMi/private implementation); verify with `file`/`ldd` that there is no dynamic interpreter/shared-library dependency; `mise run crypto-check` (static), `mise run build`'s `go run ./tools/cryptocheck -binary dist/containix -binary dist/containix-agent` and the Dockerfile build stage's `go run ./tools/cryptocheck -binary-only -binary /out/containix -binary /out/containix-agent` (binary build-info/dependency/string/symbol checks) verify public artifacts contain no private/SM implementation, while private builds are only allowed via the `containix_private_crypto` private overlay and never enter public images. Bundled Helm 4.3.3 and Trivy 0.77.0 use official static Linux binaries with verified SHA-256 checksums; runtime stage executes no shell scripts.
- Runtime base image: prefer `gcr.io/distroless/static` (or an equivalent static read-only-contract non-root base) with fixed UID/GID `65532:65532`; include CA certificates (for Helm/Trivy/outbound HTTPS verification; never disable verification). Runtime images contain no application private keys, config, databases, backups or user files; `/app` and `/usr/local/bin` are read-only.
- Current skeleton deviations (fixed by #153): existing `Dockerfile` copies both `containix` and `containix-agent` into the runtime image, lacks Helm/Trivy binaries, uses an unpinned runtime base image tag and has no SBOM/signing; existing `deploy/docker-compose.yml` is a basic server-only example without health checks/Agent. #153/#154 must land and update image checks per this section; this baseline does not claim they are implemented.

### 8.2 Non-root, read-only root filesystem and writable whitelist

- Containers run as non-root UID/GID `65532:65532`; privileged containers, privilege escalation and all Linux capabilities are forbidden; enable `seccompProfile: RuntimeDefault` (Kubernetes `securityContext` landed by #154); root filesystem is read-only (Kubernetes `readOnlyRootFilesystem: true` or `docker run --read-only`).
- Writable directory whitelist (only these paths may mount writable volumes/tmpfs):
  1. `CONTAINIX_DATA_DIR` (typically `/data`): local volume; SQLite DB/WAL/SHM/lock, local temp files, default Trivy cache (`<DATA_DIR>/trivy-cache`), tool temp work dirs (if on data volume);
  2. `CONTAINIX_STORAGE_DIR` (typically `/srv/containix/storage` or `/storage`): shared volume required for HA; persistent object files only;
  3. `/tmp` (or `TMPDIR` dedicated directory): `emptyDir`/tmpfs with configured size (image scan input archives/Helm temp files may need hundreds of MiB to GiB; #154 exposes configurable volume/size), clean residual temp files on startup and never persist secrets;
  4. Agent credential directory: writable in the Agent image only (atomic write/rename credential file; directory 0700, file 0600); not needed by the server image.
- Read-only mounts: `CONTAINIX_KEYRING_FILE`, TLS cert/key (separate read-only Secret volumes), config/CA certs; the server never writes these paths. Never make `/app`, `/etc`, `/usr` writable; never mount an `emptyDir` over `/` to make everything writable.
- Do not mount the Docker socket into the server by default; `socket` environments require explicit operator evaluation/configuration; prefer Agent/`tcp` mode. K8s requests/limits and ephemeral-storage are set by #154, at minimum ensuring `/tmp` and `DATA_DIR` can hold scan/temp files without silent eviction.
- Runtime writes follow §7 atomic write (temp file→fsync→rename→DB commit); under a read-only root filesystem failures are reported, never implicitly redirected elsewhere.

### 8.3 Probes, ports and image metadata

- Images `EXPOSE 8090`; the `worker` ops port 8091 is declared explicitly by the chart; images do not rely on `curl`/`wget`/shell health checks. Kubernetes uses kubelet `httpGet` probes (§4.4); Compose/Docker health checks, if needed, should use a shell-less binary self-check subcommand or external probe (#154 decides and documents; do not install a shell/curl for health checks).
- OCI labels include at least `org.opencontainers.image.source`, `org.opencontainers.image.title`, `org.opencontainers.image.version`, `org.opencontainers.image.revision` (extend existing source label; no private repos/personal paths). Multi-arch manifests include `linux/amd64` and `linux/arm64` (matching the release workflow; #156 finalizes).

### 8.4 Tags, digests, SBOM and signing

- Release tags: each release `vMAJOR.MINOR.PATCH` produces immutable version tags and multi-arch digests for server and Agent images; production deploys pin digests or immutable version tags; never publish/recommend floating `latest` for production, and never overwrite/re-push published version tags (rebuilds publish a new patch release). Release notes record image digests, Helm/Trivy versions and checksums.
- SBOM and checksums: every release generates an SBOM per image (or manifest list + each platform; target CycloneDX JSON; tool/spec version pinned and sourced by #156), image/binary/chart checksums; SBOMs are published as OCI attestations/referrers or release assets, retrievable offline; no plaintext secrets/private addresses/personal paths.
- Signing and provenance: released images/artifacts must carry signatures and build provenance (e.g. Sigstore keyless/cosign/SLSA provenance; tool/policy selected by #156 with official docs/versions recorded and an ADR/spec update); the release pipeline verifies signatures/digests before publishing; deployment docs give commands to verify digests, SBOM and signatures (e.g. via `cosign`/equivalent). The current release workflow only builds/pushes the image and creates a GitHub Release and **does not yet implement** signing, SBOM, checksums or multi-arch digest verification (#156). Do not claim signed or SBOM produced before it lands.
- Third-party licenses and desensitization: #157 inventories third-party NOTICE (Helm/Trivy Apache-2.0, bundled JS/CSS licenses, Go modules/base image licenses) and confirms no own LICENSE/CLA/copyright headers; image layers, SBOM, release notes, docs and Git history contain no keys, private addresses, internal issue links or personal paths (per release desensitization checks).

### 8.5 Image acceptance checks (#153/#156/#157)

- Static/content checks: `file`/`ldd` confirm `containix`/`containix-agent` are statically linked; runtime image has no `/bin/sh`, node, npm or nginx; `/usr/local/bin/helm` and `trivy` exist and `helm version --short`/`trivy version -f json` report pinned versions; no shell/curl (or an explicitly allowed minimal list); no keys/test files/docs/backups.
- Runtime checks: start single-process SQLite mode with a read-only root filesystem plus writable `/tmp`, `/data`, `/storage`; `/health` and `/ready` 200; `/metrics` 404 without token and Bearer 200 with token; `/debug/pprof` 404 by default; SQLite WAL/writes work under `docker run --read-only` with only whitelisted volumes; UID (read `/proc/self/status` where distroless lacks `id`) is 65532.
- Release checks: multi-arch manifest, digest, SBOM, signature/attestation and checksums exist and verify; third-party license notices complete; desensitization checks pass.

## 9. Executable baseline and downstream acceptance targets

- This issue provides `internal/opsbaseline` (pure Go standard library, no external dependencies), run by `mise run test`/`mise run verify`, pinning: default listen addresses/ports, runtime/observability/TLS defaults (`DefaultTLSEnabled=false`), default paths (`.tmp/data`, `<DATA_DIR>/storage`, `<DATA_DIR>/trivy-cache`), the health/ready/metrics/pprof endpoint table (pprof is only the single `GET /debug/pprof/` fixed prefix `probe.pprof.index.get`/`getPprofIndex`) with fixed `id`/`operation_id`, `/metrics` `RequiresConfiguredToken`/token-variable semantics, pprof default-off, the `/debug/pprof/` sole prefix template exception and `PprofNamedProfiles` relation assertions with the unique prefix route/`PathPprofNamed`, server config variable names (including the four `_FILE` secret variants) with `CONTAINIX_` prefix/uniqueness, HTTP server timeout/request-body/readiness-probe/cache defaults, pinned Helm `4.3.3`/Trivy `0.77.0`, default tool timeouts and `SCAN_BACKEND=none`. The package implements no configuration loader, routing, metric collection, CLI invocation or image build and is not a substitute for #38/#42/#43/#153 implementations.
- Downstream acceptance mapping (each must become tests and be included in `mise run verify`/CI; this document's existence is not acceptance):

| Owner | Minimum required assertions/location |
| --- | --- |
| #38 configuration and composition root | Env/four `_FILE` variant exclusivity and trimming, type/enum/duration/URL/CIDR validation (`INTERNAL_URL` single trailing `/` normalization), SQLite×role/HA/internal-variable fail-closed, `ROLE=api/worker` + `HA_ENABLED=false` single api+worker semantics vs multi-replica `HA_ENABLED=true` missing token/`INTERNAL_URL` fail-closed, HA shared-path/keyring validation (read `CONTAINIX_KEYRING_FILE`, empty/missing/invalid/unsupported algorithm fail-closed, HA/multi-process require `cursor` primary key), invalid config exits non-zero without listening, secrets absent from errors, `ROLE` startup behavior; `internal/config` table-driven tests. |
| #37/#41 CryptoSuite and keyring | `internal/crypto` contract/constant/error and v1 envelope/AAD/context/limits/strict parsing tests; keyring primary/secondary/retired and dual-read single-write/CAS re-encryption/concurrency/rollback/audit anchor/cursor integration; `tools/cryptocheck` static and binary no-SM checks, CI/Dockerfile wiring and anti-false-positive tests; #37 contract/check gates and #41 standard implementation/envelope/keyring/re-encryption engine/`internal/store` dual-dialect adapter tests landed; business-field/anchor/cursor service integration and private build remain downstream. |
| #42 observability and middleware (landed) | Request ID generation/overwrite/internal-forwarding helper, slog JSON fields and redaction field table, sampling only successful access, `/metrics` `ops_token`/text format/token protection/404 when unconfigured/plain-text 401 exception/low-cardinality labels, `/health` dependency-free, `/ready` dependencies+5s cache/immediate 503 when draining/no leaks, pprof default 404/token protection/handler dispatch of fixed subpaths and named-profile allowlist validation (unknown 404) under the single `/debug/pprof/` prefix/explicit non-`DefaultServeMux` registration, security headers/CSP/HSTS/CORS, trusted proxy/IP, request-body limits/413 and 429 error envelopes, recovery and opt-in route marking helpers; `internal/httpx`, `internal/metrics`, `internal/server`, `internal/app` tests (real SQLite temporary-file DB + storage write probe; stays 503 without injected Store). |
| #43 route registry (landed) | `RouteMeta` validation of all fields/enums/combinations/paths and fixed probes (`ops_token`, `probe.*` id/operation_id, sole `/debug/pprof/` prefix template, trailing-`/`/catch-all rejection) and `Registry` as the sole registration entry point; fixed gateway order (module gate → phase-one rate limit → authentication → CSRF/Origin → phase-two rate limit → authorization → elevation → handler; `elevation=required` routes require the authorization engine to verify `platform_admin` eligibility, failing closed 403 when no authorizer is injected, and validate elevation headers/session only after authorization succeeds) with injectable interfaces; probe/home/version/access-surface registration, `/api/v1/version` envelope migration and `/api/v1/access-surface` (mutually exclusive scope 422, same-origin checks, filtering and anti-enumeration); probes excluded from public OpenAPI and the access surface; `internal/httpx`, `internal/api`, `internal/server` coverage/order/integration tests. |
| #76/#81 Agent runtime/credentials | Credential-file `O_NOFOLLOW`/regular-file/owner/0600 checks; if the file exists but is invalid refuse startup/reload and never fall back to `CONTAINIX_AGENT_TOKEN`; when both file and token are configured and the file is valid the file wins (token ignored); a missing file before first enrollment is allowed only when `CONTAINIX_AGENT_ENROLLMENT_TOKEN` is configured, otherwise startup fails; same-directory temp 0600+fsync+rename atomic write; SIGHUP/file-change reload clears the old value; `CONTAINIX_AGENT_TOKEN`/`ENROLLMENT_TOKEN` derive no `_FILE` and never enter logs/metrics/crash dumps; ENV-10 policy (denylist ancestor rule, `Content-Length`/bounded read/403 no forwarding, etc.); Agent runtime/policy unit tests and real reverse-proxy integration. |
| #69 file storage and path-safety foundation (landed) | Fixed `STORAGE_DIR` subdirectory layout and `subdir/UUIDv7.ext` object keys, atomic no-overwrite writes with failure cleanup/permissions, rejection of `..`/absolute paths/backslashes/NUL/control characters and symlinks at every component/TOCTOU (only Linux/macOS provide the `openat2`/per-component `openat+O_NOFOLLOW` no-follow fd protected path; non-Linux/macOS is a compile-compatible weak `os.Root`+Lstat fallback with no TOCTOU-elimination guarantee; `os.OpenRoot` is only an extra defense), controlled reads with strong ETag/Content-Type, image size/type/pixel validation and re-encoding metadata stripping, `/ready` reusing `storage.ProbeDir`; `internal/storage`/`internal/server` tests. |
| #122 storage probe | HA default/relative path fail-closed, `/ready` write-probe timeout/failure 503/no path leak, shared-path checks; `internal/storage`/`internal/config`. |
| #103/#104 scan adapter | `SCAN_BACKEND=none` default, Trivy `version -f json --config=""` probe with private workdir/sanitized env/no update-check, version/DB metadata probe, `--exit-code 0` parsing and no zero vulnerabilities on failure, JSON SchemaVersion/field parsing, offline flags/no network, missing/stale DB markers, cache not shareable, timeout/process-group cleanup, fake binary tests; `internal/scan`. |
| #117/#118 Helm backend | Version probe, release Secret base64-decode+gzip-decompress+JSON-parse validation, fixed subcommands/argv/sanitized env/0600 temp kubeconfig, `--timeout`/process-group termination, non-zero exit without retry, post-write release Secret re-read verification, Agent missing `tcp` `503 HELM_AGENT_MODE_UNSUPPORTED`, module off = no probe/invoke; `internal/helm` + fake Helm binary/fake apiserver integration. |
| #153 image finalization | Multi-stage, `CGO_ENABLED=0` static, distroless/non-root 65532, read-only root and writable whitelist, no Node/nginx/shell, bundled pinned Helm/Trivy with checksums/licenses, working health checks; image build/check tests. |
| #154 deployment assets | Helm chart/K8s manifests/Compose probe ports and parameters, securityContext, read-only root and volume mounts, worker ops port, Agent DaemonSet/chart; chart rendering/policy tests. |
| #156 release pipeline | Multi-arch, immutable tag+digest, checksums, SBOM, signature/provenance, release notes recording versions; release verification scripts/tests. |
| #157 license and desensitization | Third-party NOTICE, JS/CSS notices preserved, no own LICENSE/copyright headers, image/SBOM/docs/repo desensitization scan; check task. |
| #155 operations docs | Full bilingual topology, TLS/proxy/trusted proxy, shared storage, backup/recovery, offline/online Trivy, Helm versions, upgrade steps and drills per §7; docs check. |

- Unit tests never depend on real Helm/Trivy/PostgreSQL/Chrome: CLI adapters use fake executables simulating output/exit codes/timeouts/signals; dual-dialect DB tests follow #40 conventions. Current `mise run verify` only adds running `internal/opsbaseline` tests; other runtime tests do not exist until their issues land and must not be claimed as passing.

## 10. Open items, risks and review points

- **Status**: this document and ADR 0023/0024 are draft (pending review); before review approval, do not mark them adopted or claim the baseline is implemented/verified.
- **Review points**:
  1. Strict version pinning strategy: is exact Helm `4.3.3`/Trivy `0.77.0` too strict (patch upgrades require a release sync), or allow same minor ≥patch? Offline DB `NextUpdate` staleness and whether stale scans are allowed (currently allowed but marked `db_stale`).
  2. Ports: dedicated worker ops port default `:8091` and `CONTAINIX_WORKER_ADDR` naming; whether `api`/`all` should also support a separate ops listener.
  3. Trusted header precedence (`Forwarded` over `X-Forwarded-*`; ignoring `X-Forwarded-Port`/`X-Real-IP`); whether trusted proxies need multi-value `X-Forwarded-Proto` support.
  4. Built-in TLS cert/key hot reload via SIGHUP (currently rolling restart); whether `CONTAINIX_PUBLIC_ORIGIN` should be mandatory in HA (currently recommended, derivation allowed).
  5. Keyring format/field names and single-process ephemeral cursor-key policy were drafted by #37 ([ADR 0025](../adr/0025-crypto-suite-private-assembly-and-key-rotation.md)/[CryptoSuite, Private Assembly and Keyring Specification](./crypto-suite-and-keyring.md), pending review; this document fixes missing-key fail-closed and backup rules); to confirm whether to split into separate HMAC/encryption variables.
  6. Image scanning input via a local tar archive (current baseline, avoids scanner Docker socket/registry credentials) and Trivy per-replica cache/offline DB seeding; whether Helm write path enables `--rollback-on-failure` (currently disabled; explicit rollback endpoint).
  7. SBOM format/signing tool/provenance implementation and image registry layout (#156 selects/records); PostgreSQL support matrix beyond 18.x.
- **Known risks**:
  - SQLite has no HA; WAL does not work over network filesystems, single-host failure recovery relies on backups and downtime; online backup needs extra `sqlite3` maintenance tooling/space; mixing old WAL during recovery corrupts data.
  - Sharedness of `STORAGE_DIR` cannot be proven in-process; the write probe only verifies local writability; wrong mounts cause cross-replica 404s/data divergence. Paired backups relying only on "DB snapshot before storage" lose references after deletes/overwrites/GC; use §7.4 quiesced windows, versioned retention windows or volume-level consistency snapshots and include them in recovery drills.
  - Misconfigured `CONTAINIX_TRUSTED_PROXIES` or ingress breaks Origin/CSRF/HSTS/rate-limit keys or allows forged client IPs; restrict app ports to proxies and strip forwarded headers at the edge.
  - HSTS `includeSubDomains` may affect shared parent domains (kept per security baseline, no preload); certificate rotation/expiry can cause full-site outages.
  - Keyring loss makes encrypted columns unrecoverable/audit anchors unverifiable; storing the keyring with backups increases leak impact.
  - Trivy offline DB per-replica cache bloat and BoltDB single-process lock; stale/missing DB mistaken for "0 vulnerabilities"; large-image scans consume disk/temp volume and time; Trivy/Helm version drift or supply-chain integrity.
  - Helm CLI cluster operations may end as `unknown` on timeout/network interruption; non-idempotent writes are not retried; Agent lacking `tcp` capability makes the write path unavailable.
  - Multi-replica rate limits are not globally exact; log sampling may omit routine access records (security/errors never sampled); pprof remains token-protected but can impose CPU/memory load.
  - The baseline is not implemented yet: downstream functionality depending on these configs/endpoints/tools/image constraints is unavailable until its issue lands.

## 11. Sources

The following official docs/releases and source code were checked on 2026-12-25; version upgrades must re-check and record sources.

- Helm `v4.3.3` (released 2026-12-06): https://github.com/helm/helm/releases/tag/v4.3.3 · docs https://helm.sh/docs/helm/helm/ , https://helm.sh/docs/helm/helm_version , https://helm.sh/docs/helm/helm_upgrade , https://helm.sh/docs/helm/helm_rollback , https://helm.sh/docs/helm/helm_uninstall ; entry/exit implementation `cmd/helm/helm.go` (`CommandError` exit code, otherwise `os.Exit(1)`) https://github.com/helm/helm/blob/v4.3.3/cmd/helm/helm.go ; version output `pkg/cmd/version.go` https://github.com/helm/helm/blob/v4.3.3/pkg/cmd/version.go ; release Secret encoding `pkg/storage/driver/util.go`/`secrets.go` (base64(gzip(JSON))) https://github.com/helm/helm/blob/v4.3.3/pkg/storage/driver/util.go ; license Apache-2.0.
- Trivy `v0.77.0` (released 2026-12-01): https://github.com/aquasecurity/trivy/releases/tag/v0.77.0 · docs https://github.com/aquasecurity/trivy/tree/v0.77.0/docs/guide (CLI options `.../references/configuration/cli/trivy_image.md`, `trivy_version.md`; offline/DB/cache `.../advanced/air-gap.md`, `.../configuration/db.md`, `.../configuration/cache.md`; reporting `.../configuration/reporting.md`) · source/behavior https://github.com/aquasecurity/trivy/blob/v0.77.0/cmd/trivy/main.go , `pkg/commands/operation/operation.go` (`Exit`: returns `ExitCode` when non-zero and `Failed()`, similar for `ExitOnEOL`), `pkg/commands/artifact/run.go`, `pkg/types/report.go`, `pkg/types/version.go`, `pkg/commands/app.go` (`version -f json`); `--exit-code 0` keeps findings from changing the exit code and fatal errors exit 1; offline flags `--offline-scan`/`--skip-db-update`/`--skip-check-update`/`--skip-java-db-update`; telemetry/version check `--disable-telemetry`/`--skip-version-check`; local cache BoltDB single-process lock (official cache docs); license Apache-2.0.
- Official Linux release binary static check: on 2026-12-25 downloaded Helm `helm-v4.3.3-linux-amd64.tar.gz` and Trivy `trivy_0.77.0_Linux-64bit.tar.gz`; `file` reported `statically linked` (build-constraint check only; does not change release/image implementation boundaries).
- Kubernetes probes (checked 2026-12-25): https://kubernetes.io/docs/concepts/configuration/liveness-readiness-startup-probes/ (`httpGet` 2xx/3xx success; defaults `periodSeconds` 10s, `timeoutSeconds` 1s, `successThreshold` 1, `failureThreshold` 3, `initialDelaySeconds` 0) · https://kubernetes.io/docs/tasks/configure-pod-container/configure-liveness-readiness-startup-probes/ .
- Prometheus text exposition/naming/instrumentation (checked 2026-12-25): https://prometheus.io/docs/instrumenting/exposition_formats/ (text/plain `version=0.0.4`, UTF-8, `\n`, label escaping, histogram) · https://prometheus.io/docs/practices/naming/ (namespace/base units/`_total`/label cardinality) · https://prometheus.io/docs/practices/instrumentation/ (low cardinality, histogram aggregation across instances, counters vs gauges, pre-initialized zero values).
- Go 1.27.5 standard library docs/source (checked 2026-12-25 via local `go doc`): `net/http/pprof` (GET paths, handlers, blank-import DefaultServeMux risk and explicit registration), `crypto/tls` (`Config.MinVersion` defaults 1.2, max 1.3, TLS 1.3 suites not configurable), `log/slog` (`NewJSONHandler`); https://pkg.go.dev/net/http/pprof · https://pkg.go.dev/crypto/tls · https://pkg.go.dev/log/slog .
- HTTP/proxy/security: RFC 7239 Forwarded (`for`/`proto`/`host`, list ordering, append/remove rules) https://www.rfc-editor.org/rfc/rfc7239.html · RFC 6797 HSTS https://www.rfc-editor.org/rfc/rfc6797.html · RFC 8446 TLS 1.3 https://www.rfc-editor.org/rfc/rfc8446.html · WHATWG HTML SSE `Last-Event-ID`/`retry` https://html.spec.whatwg.org/multipage/server-sent-events.html · RFC 9110 HTTP https://www.rfc-editor.org/rfc/rfc9110.html ; `X-Forwarded-*` is de facto, trusted parsing conventions in this document and MDN https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-Forwarded-For .
- SQLite (checked 2026-12-25): WAL network filesystem/same-host shared-memory limits https://www.sqlite.org/wal.html · online backup API (incremental backup, retry under concurrent writes, lock behavior) https://www.sqlite.org/backup.html · `VACUUM INTO` (transactionally consistent compact copy, destination must not exist/no open transaction) https://www.sqlite.org/lang_vacuum.html · PRAGMA https://www.sqlite.org/pragma.html .
- PostgreSQL 18 docs (checked 2026-12-25): `pg_dump` consistent snapshot/`-Fc`/parallel/compression https://www.postgresql.org/docs/18/app-pgdump.html · `pg_dumpall --globals-only` https://www.postgresql.org/docs/18/app-pg-dumpall.html · `pg_restore` https://www.postgresql.org/docs/18/app-pgrestore.html · `pg_basebackup`/WAL methods https://www.postgresql.org/docs/18/app-pgbasebackup.html · continuous archiving and PITR https://www.postgresql.org/docs/18/continuous-archiving.html · libpq service file https://www.postgresql.org/docs/18/libpq-pgservice.html · `.pgpass`/`PGPASSFILE` permissions https://www.postgresql.org/docs/18/libpq-pgpass.html .
- Docker/images (checked 2026-12-25): multi-stage builds https://docs.docker.com/build/building/multi-stage/ · Dockerfile reference (USER/HEALTHCHECK/COPY `--chown`/build secrets) https://docs.docker.com/reference/dockerfile/ · Docker Engine security (non-root/least capabilities) https://docs.docker.com/engine/security/ · Distroless `static`/`nonroot`, no shell/package manager https://github.com/GoogleContainerTools/distroless .
- Project specifications and decisions: [Non-Functional Capability Decision Table](./non-functional-decisions.md) and ADR 0006–0015; [Authentication, Authorization and Security Baseline](./security-baseline.md) and ADR 0016–0018; [API Contract Specification](./api-contract.md) and ADR 0019; [Web UI Engineering Conventions](./web-ui-conventions.md) and ADR 0020; [Agent and Tunnel Protocol v1](./agent-tunnel-protocol-v1.md) and ADR 0021/0022; [Feature–Page–API Alignment Matrix](./feature-page-api-matrix.md); [Data Model](../data-model.md); [Deployment](../deployment.md); [Operations](../operations.md).

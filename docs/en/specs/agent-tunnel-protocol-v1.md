# Agent and Tunnel Protocol v1 (Draft)

[简体中文](../../zh-CN/specs/agent-tunnel-protocol-v1.md)

> Status: **draft, pending review** (issue #35). This document is the protocol specification and source of executable constants for #35; it does not mean any server/Agent capability is implemented or approved. Implementation is covered by #75 (server tunnel), #76 (Agent runtime), #77 (enrollment and credentials), #78 (ownership leases and internal forwarding), #142 (node files), #118 (Helm TCP relay) and #92/#114 (Docker/K8s exec).
>
> Relationship: product scope in [Specification](../spec.md), architecture in [Architecture](../architecture.md), data columns/constraints in [Data Model](../data-model.md), capability/page/API paths in the [Feature–Page–API Alignment Matrix](./feature-page-api-matrix.md), non-functional decisions in the [Non-Functional Capability Decision Table](./non-functional-decisions.md), security semantics in the [Authentication, Authorization and Security Baseline](./security-baseline.md), error envelope/codes/route metadata in the [API Contract, Error Model and Route Conventions](./api-contract.md), terminal UI island in [Web UI Engineering Conventions](./web-ui-conventions.md). Decisions and rationale are in [ADR 0021](../adr/0021-agent-tunnel-protocol-v1.md) (tunnel transport and data plane) and [ADR 0022](../adr/0022-agent-runtime-policy-and-version-compatibility.md) (Agent runtime, proxy policy and version compatibility).
>
> Executable specification: protocol constants and frame codecs live in [`internal/tunnel/protocol`](../../../internal/tunnel/protocol/protocol.go) and run under `mise run test`; any divergence between this document and code is a defect and fixes must update the Chinese/English mirrors, ADRs and implementation together.

## 1. Scope, Roles and Version

### 1.1 Scope

This document fixes the v0.1.0 Agent and tunnel protocol v1, covering:

- How the outbound-only Agent establishes a WebSocket + yamux tunnel over the server's single port (shared by pages, JSON API, SSE, user WebSockets and Agent tunnels).
- Control-plane messages (register, capabilities, heartbeat, drain, revoke, error), version negotiation, reconnect backoff and node credential lifecycle.
- yamux stream multiplexing parameters, flow control, half-close/reset semantics, concurrency and backpressure limits.
- Data-plane stream preface and virtual host dialer: Docker/Kubernetes API reverse proxy (HTTP/JSON/streaming/upgrade), node file channel, controlled TCP relay.
- User terminal WebSocket frame protocol (`containix.exec.binary.v1` plus legacy text compatibility), unifying Docker container exec and Kubernetes Pod exec.
- Agent-local proxy policy filtering (ENV-10), error/timeout/retry matrices, log/audit/metric redaction and security boundaries.
- Multi-replica ownership leases, `/internal/tunnel/{nodeId}/stream` internal forwarding contract and downstream test targets.

Out of scope: enrollment join token format/issuance/management API (#77), environment security policies and RBAC evaluation (#32/#72), node batch upgrade state machine (#145; the tunnel adds no control messages for upgrades), domain API DTOs and error translation for Docker/K8s (#92/#114).

### 1.2 Roles and Trust Model

| Role | Responsibility |
| --- | --- |
| Server (entry replica) | Authenticates users/API keys, authorizes and audits, serves HTTP/SSE/WS entry points, and locates the node's ownership-holding replica when an Agent is needed. |
| Server (owner replica) | Holds the node tunnel via the `agent_ownership` lease; runs the yamux session, opens data streams, renews the lease and self-fences. |
| Agent (`containix-agent`) | Outbound-only process; connects using the node credential, accepts server-initiated streams and delivers traffic to locally configured Docker daemon, apiserver, node file roots or allowlisted TCP targets. |
| Applications/browsers | Use platform pages/API/SSE/user WS through same-origin cookie sessions; never connect to Agents directly. |

Trust boundary: the Agent trusts only its configured server URL and TLS certificate (private CAs configured explicitly); the server authenticates the Agent through TLS and the node credential. Agent-local proxy policy (Section 9) is **defense in depth**, not an authorization boundary; final authority belongs to server RBAC, environment security policy and object rules. The server never dials the Agent, and the Agent never listens for inbound connections.

### 1.3 Version and Subprotocol Names

| Item | v1 value | Notes |
| --- | --- | --- |
| Protocol version | `1` | Control envelope `version=1`; `register.protocol_version=1`; `nodes.protocol_version` stores decimal string `"1"`; integer is 1 in OpenAPI/records. |
| Tunnel subprotocol | `containix.tunnel.v1` | Agent MUST offer only this subprotocol on `GET /api/v1/agent/tunnel`; server selects and echoes it. |
| Terminal binary subprotocol | `containix.exec.binary.v1` | Optional offer on user terminal WS; when negotiated, binary frames carry a 1-byte stream ID; otherwise legacy text compatibility (Section 8). |
| Internal forwarding subprotocol | `containix.internal.v1` | Used by inter-replica `/internal/tunnel/{nodeId}/stream`; not a public API. |
| Capability names (v1 known set) | `docker`, `kubernetes`, `files`, `tcp` | Lexicographic order; unknown capability names MUST be ignored, not rejected (forward compatibility); server persists/returns only the known intersection. |

## 2. Topology and Connection

### 2.1 Single Port and Outbound Only

- The single `containix` HTTP listener serves pages, `/api/v1` JSON API, SSE, user WebSocket (exec) and machine endpoints (`/api/v1/agent/*`, `/internal/*` per deployment). Agents reach that port over HTTPS/WSS; no additional inbound port or reverse connection is required.
- Agent connection steps:
  1. **Enrollment/registration (HTTP machine endpoint, implemented by #77)**: Agent exchanges environment join token (`cnxe_`) at `POST /api/v1/agent/register` (or skips if a node credential is pre-provisioned), obtaining a node credential `cnxn_` bound to `(node_id, environment_id)` once in plaintext; Agent stores it in its credential file (Section 12.2) or uses an environment variable and keeps it in memory for handshakes. Join tokens are never persisted or logged.
  2. **Establish tunnel (WebSocket)**: `GET /api/v1/agent/tunnel`, HTTP/1.1 Upgrade with `Authorization: Bearer cnxn_<43 base64url chars>`, `Sec-WebSocket-Protocol: containix.tunnel.v1`, optional `X-Containix-Agent-Version` (diagnostics only). Passing the node credential via URL query, subprotocol or cookie is forbidden; sending both Cookie and `Authorization` is rejected as mixed credentials with `401 UNAUTHENTICATED`. The Agent is a non-browser client; the handshake does not require `Origin`, and if `Origin` is present it is not used for authentication (never bypass credential validation because of it).
  3. **Control stream registration**: After WebSocket `101 Switching Protocols`, both sides start yamux; the Agent (yamux server) immediately opens the sole control stream (lowest even stream ID `2`) and sends `register` (Section 4). The server returns `registered` after validating `register` and updating node state; only then may it accept/open data-plane streams.
- Early data: the server MUST NOT open data streams before `registered`; if the Agent receives a non-control stream before registration completes, it reads the prelude and closes the stream (FIN) and logs WARN.

### 2.2 Handshake and Upgrade

Server handling order (implementation MUST complete authentication, credential validation and ownership precheck before `101`):

1. Route match (disabled/unknown route → `404 NOT_FOUND`, same body as an unregistered route).
2. Validate `Authorization: Bearer cnxn_...`: strict format (`cnxn_` + 32 random bytes base64url, 47 chars); constant-time comparison against `node_credentials.token_hash` (SHA-256 lowercase hex); require `revoked_at IS NULL`, `expires_at` not passed (database time), `nodes.status != 'revoked'`, node/environment not deleted, and `(node_id, env_id)` matching the credential binding. Failures map per Section 2.8/2.9 and the close-code table.
3. `Sec-WebSocket-Protocol` must include exactly `containix.tunnel.v1`; missing or only other values → `400 INVALID_REQUEST` (JSON envelope, no upgrade). `Sec-WebSocket-Version` must be `13`, otherwise RFC 6455/library behavior returns `400` with `Sec-WebSocket-Version: 13` (missing `Upgrade`/`Connection` headers return `426`). These WebSocket protocol handshake errors are plain-text responses produced by the WebSocket library, not API envelopes.
4. Ownership precheck and acquisition (Section 2.8): CAS the `agent_ownership` lease keyed by node. If an unexpired lease is held by another live replica, or this replica already has a healthy tunnel for the node, return `409 AGENT_OWNERSHIP_CONFLICT` + `Retry-After: 1`; if this replica is draining, return `503 AGENT_UNAVAILABLE` + `Retry-After: 1`; database unavailable → `503 SERVICE_UNAVAILABLE` + `Retry-After: 1`. On success write/renew `lease_id` (TTL 30s).
5. Upgrade WebSocket (`101`), echoing `Sec-WebSocket-Protocol: containix.tunnel.v1`; no `Sec-WebSocket-Extensions` (permessage-deflate disabled). If upgrade fails, release the just-acquired lease best-effort (TTL 30s covers failures).
6. No valid `register` within 10s after upgrade → send `error{code:"REGISTER_TIMEOUT"}`, close with `4408`, mark node offline and release lease.

### 2.3 WebSocket Frames, Ping/Pong and Keepalive

- After upgrade, all **data messages** MUST be WebSocket binary frames (opcode `0x2`) carrying yamux frame bytes. WebSocket text data frames MUST NOT be sent. Text frames reaching the `coder/websocket` `NetConn` adapter close with `1003 Unsupported Data` (library behavior verified in v1.8.17 source); treat as protocol error, log and reconnect.
- WebSocket extensions and compression are not used; `RSV1-3` must be 0. Single binary message limit: `MaxWebSocketMessageBytes = 1 MiB + 12 = 1,048,588` bytes (corresponding to yamux max 1 MiB data body or 12-byte frame header); beyond that closes with `1009 Message Too Big`. Note: `coder/websocket` defaults to a 32,768-byte read limit and `NetConn` calls `SetReadLimit(-1)` on construction (verified in v1.8.17 source and docs); server/Agent MUST explicitly call `SetReadLimit(MaxWebSocketMessageBytes)` before starting the yamux read loop (or count messages in an adapter), otherwise oversized messages are not rejected by the library.
- **Ping/Pong (RFC 6455 §5.5.2/5.5.3)**: Ping opcode `0x9`, Pong opcode `0xA`; control frame payload ≤125 bytes and MUST NOT be fragmented; on Ping, respond with Pong as soon as practical and echo the payload byte-for-byte. Both server and Agent send a Ping every 15s; no Pong within 10s is transport failure: send `error{code:"KEEPALIVE_TIMEOUT"}` best-effort, close `4408` and reconnect. Control frames may be interleaved with fragmented messages; implementations MUST keep reading the connection to handle Ping/Pong/Close (`coder/websocket` `Reader`/`CloseRead` requirement).
- **Application heartbeat** (Section 4) is the primary basis for node liveness and lease release: Agent sends `heartbeat` every 5s; server declares offline after 15s without a valid heartbeat, sends `error{code:"HEARTBEAT_TIMEOUT"}`, closes with `4408`, sets `nodes.status='offline'` and releases the lease; Agent closes and reconnects after 15s without `heartbeat_ack`. Failure of any of the three keepalives (WS Ping/Pong, application heartbeat, yamux keepalive) triggers tunnel disconnect and reconnect, so half-open connections cannot hold leases.

### 2.4 Closing Handshake and Close Codes

Normal close follows RFC 6455 §5.5.1/§7: either side sends a Close frame (2-byte big-endian status code + optional UTF-8 reason); if the receiver has not sent Close, it MUST reply with Close; after both sent and received Close, the server closes the underlying TCP immediately and the client waits for the server (up to 5s, then closes itself). Close reason ≤123 bytes; machine-readable codes go in the preceding control `error` message or payload/error frame first; Close reason uses the stable short tokens below (diagnostics only; clients must not rely solely on it).

| Close code | Name | Use (tunnel/user WS shared) | Stable reason token |
| --- | --- | --- | --- |
| `1000` | Normal Closure | Terminal process exited normally; Agent normal shutdown without drain (user WS normal end) | `normal` |
| `1001` | Going Away | Server replica drain/shutdown (preceded by `drain`), Agent shutdown, user WS server maintenance | `going_away` |
| `1002` | Protocol Error | Invalid WS/yamux/control frame, invalid stream prelude, unknown control message, non-increasing heartbeat seq, invalid terminal frame/stream ID | `protocol_error` |
| `1003` | Unsupported Data | Text frame during tunnel data phase (library behavior); unsupported frame type in terminal binary subprotocol | `unsupported_data` |
| `1008` | Policy Violation | Proxy/security policy denial, incompatible Agent version, invalid control JSON semantics | `policy_violation` |
| `1009` | Message Too Big | Exceeds WebSocket/terminal message size limit | `message_too_big` |
| `1011` | Internal Server Error | Server/Agent internal error, upstream stream failure without a more specific code | `internal_error` |
| `4401` | Unauthenticated (private) | Credential/session invalid (tunnel credential revoked/expired after connect; user WS session invalid) | `unauthenticated` |
| `4403` | Forbidden (private) | Permission revoked/policy forbidden/node revoked (user WS permission revocation; tunnel close after `revoke`) | `forbidden` |
| `4408` | Expired / Idle Timeout (private) | Heartbeat/Ping/session timeout, register timeout, idle timeout | `timeout` |
| `4409` | Ownership Lost (private) | Lease lost/fenced/superseded by new connection for the same node (tunnel only) | `ownership_lost` |

Security Baseline §5.6 user WS close codes `4401`/`4403`/`4408` are unified with the table above; conditional wording is removed. `4409` is only for the Agent tunnel and internal forwarding. RFC 6455 forbids `1005/1006/1015` in a Close frame; implementations MUST NOT send them.

### 2.5 Reconnect Backoff and Jitter

- Reconnect uses truncated binary exponential backoff with full jitter: after the `n`-th consecutive failure (`n=0,1,2...`), wait `uniform(0, min(60s, 1s * 2^n))`; the first wait is in `[0,1s]` (within RFC 6455 §7.2.3's suggested random initial delay). A connection that remains active for 30s after `registered` is stable and resets `n=0`.
- Server `Retry-After` (integer seconds) acts as a lower bound: wait `max(backoff, min(60s, Retry-After))`. `409 AGENT_OWNERSHIP_CONFLICT`, `503 AGENT_UNAVAILABLE`, `503 INTERNAL_FORWARD_UNAVAILABLE`, network errors, `1001`/`4408`/`4409`/`1011` all use this backoff.
- Drain closes (`1001` preceded by `drain`) and post-credential-reload reconnects use `[0,1s]` short jitter (no long backoff), so the Agent reaches a healthy replica promptly.
- `401 UNAUTHENTICATED`, `403 FORBIDDEN`, `4401`/`4403` and `revoke` are credential/policy failures: the Agent stops normal reconnect and enters **wait for credential reload** — watches the credential file (or SIGHUP; if supplied by environment, only operator restart/env change) and retries slowly every 5 minutes ±20% jitter so an operator fix eventually recovers; after receiving a new credential it reconnects immediately with `[0,1s]` jitter. Log WARN with reason but never the credential.
- Backoff state is per-node singleton in the process; the Agent does not open multiple tunnels concurrently. If an active tunnel already exists locally, timers must not dial again.

### 2.6 Registration, Heartbeat and Capability Refresh Flow

1. After successful upgrade, Agent opens control stream #2 and sends `register` within 5s (`node_id`, `agent_version`, `protocol_version`, `capabilities`, optional `os`/`arch`).
2. Server verifies `node_id` matches the credential binding (mismatch → `error{code:"NODE_MISMATCH"}` + `4403`), `protocol_version == 1` (otherwise `PROTOCOL_VERSION_UNSUPPORTED` + `1002`), Agent version compatibility (Section 2.7; incompatible → `AGENT_VERSION_INCOMPATIBLE` + `1008`), and capability list validity (unknown items ignored/filtered, duplicates removed, normalized lexicographically).
3. In a transaction, the server inserts an `agent_registrations` row (`credential_id`, `agent_version`, `protocol_version="1"`, `capabilities` JSON, `registered_at`), updates `nodes` (`status='online'`, `agent_version`, `protocol_version="1"`, `capabilities`, `capabilities_updated_at`, `last_seen_at`), generates a UUIDv7 `session_id`, and replies `registered` (`session_id`, `node_id`, `environment_id`, `protocol_version:1`, `server_time`, `heartbeat_interval_ms:5000`, `heartbeat_timeout_ms:15000`, `accepted_capabilities` = lexicographic known intersection).
4. While active, Agent sends `heartbeat` every 5s (`seq` strictly increasing from 1, `sent_at` RFC 3339 UTC ms); server validates, updates `nodes.last_seen_at`/`status='online'` (writes may be throttled but the 15s timeout must not be relaxed), and replies `heartbeat_ack` (echo `seq`, `server_time`). The server renews the ownership lease independently every 10s, not driven by heartbeat messages, but renew failure self-fences immediately.
5. Capability change (Agent config hot reload) while active sends a full `capabilities` snapshot; server validates, updates `nodes.capabilities`/`capabilities_updated_at`, replies `capabilities_ack` (`accepted` = known intersection, `updated_at`). Refresh is whole-snapshot replacement, not incremental. Once `files`/`docker` etc. is removed, the server must immediately stop opening corresponding data streams to that node; in-flight streams continue or end per cancellation policy.
6. Drain and revocation are in Sections 2.8/2.9.

### 2.7 Version Negotiation and Agent Version Compatibility

- **Protocol major version** is carried by subprotocol `containix.tunnel.v1`: server accepts only v1; offering another/missing subprotocol is rejected before upgrade. Protocol v1 stays wire-compatible across 1.x; any breaking change requires a new `containix.tunnel.v2` subprotocol and a new ADR; v1 subprotocol must not be reused.
- **Agent release version** is parsed as SemVer (accept `MAJOR.MINOR.PATCH[-pre][+build]`, e.g. `0.1.0-dev`); compatibility rules (v0.x has no cross-minor compatibility promise, matching Matrix §5.3):
  - `major == 0`: Agent and Server `major.minor` must be equal (any patch; prerelease labels do not participate).
  - `major >= 1`: both sides support their current minor and the previous minor (N-1); server accepts `agent.major == server.major` and `agent.minor ∈ {server.minor, server.minor-1}`; Agent likewise accepts `server.minor ∈ {agent.minor, agent.minor-1}`. Patch versions are unrestricted. Outside the window is incompatible.
  - Server decides before `registered` (`AGENT_VERSION_INCOMPATIBLE` + `1008`), and `GET /api/v1/agent/compatibility` (ENV-08; fields finalized by #77/#79 in the API contract) returns `{compatible, protocol_version, server_version, min_agent_version, reason?}`; `GET /api/v1/environments/{envId}/nodes` shows per-node compatibility and version distribution (#79).
  - Unparseable/empty `agent_version` is incompatible (fail-closed). Upgrading servers before agents, or rolling within the N-1 window, both work.
- **Capability negotiation**: server only uses the known intersection; missing capabilities must not be dialed and fail closed per table. New capability names are forward-compatible extensions within v1 (old peers ignore unknown items); unknown capabilities must never implicitly enable dangerous features.

| Missing capability | Server behavior (no dial) | External error (mapped by domain layer) |
| --- | --- | --- |
| `docker` | No `docker` stream; environment test fails | `503 AGENT_UNAVAILABLE` (Retry-After optional; Agent upgrade needed); landed by #75/#92 |
| `kubernetes` | No `kubernetes` stream | `503 AGENT_UNAVAILABLE` (same) |
| `files` | Node file channel skips this node; not exposed | Finalized by #142 in API contract (unavailable node not returned) |
| `tcp` | No `tcp` stream; Helm Agent write path rejected | `503 HELM_AGENT_MODE_UNSUPPORTED` + `data.reason=agent_capability_missing` (Matrix HELM-02) |

### 2.8 Ownership Lease, Drain and Multi-Replica

- Ownership leases live in `agent_ownership` (columns in [Data Model](../data-model.md)), keyed by `node_id`, with `owner_id` = holding replica instance ID and `lease_id` = fence token; **TTL 30s, renew 10s** (#30/ADR 0011). At most one valid holder per node at a time; renewal uses a conditional update on `(node_id, owner_id, lease_id)` with database time; cross-replica comparisons must not use replica wall clocks (dialect expressions in Data Model §2).
- Acquire/takeover: CAS takeover allowed when no lease exists or `lease_expires_at <= database now`; unexpired lease held by another live replica → `409 AGENT_OWNERSHIP_CONFLICT`; if the holding replica is `draining`/`left` or its `replicas` heartbeat is older than 15s it is considered lost and takeover is allowed (SQL implemented by #78 per ADR 0011). Agent retry backoff in Section 2.5.
- Same-replica duplicate connection: if the existing tunnel has a valid heartbeat within 15s (healthy), the new handshake returns `409 AGENT_OWNERSHIP_CONFLICT` (preventing two Agent processes from kicking each other); if the existing tunnel's heartbeat timed out or control stream closed, the server closes the old connection with `4408`, accepts the new one and issues a new `session_id`.
- Renewal failure/fence mismatch/database disconnect: the owner replica **self-fences immediately** — stop new forwarding/streams, cancel in-flight proxy streams (close upstream/goroutines; files stream error frame or close; TCP stream RESET/close), send `error{code:"OWNERSHIP_LOST"}` best-effort and close the tunnel with `4409`; never serve under the stale lease. If Close cannot be sent (connection gone), close the underlying connection directly.
- Drain (SIGINT/SIGTERM, ADR 0011): within 1s mark the replica `draining` and stop accepting new user connections/internal forwards; for each tunnel send `drain{reason:"shutdown", grace_period_ms:1000}`, wait for `drain_ack` (up to `grace_period_ms`), close long connections/in-flight streams and close the tunnel with `1001`, then release the ownership lease conditionally on `(node_id, owner_id, lease_id)` after closing; then wait for non-tunnel in-flight requests and workers up to `CONTAINIX_SHUTDOWN_TIMEOUT` (default 30s). On `drain`, Agent enters draining state: stops initiating new unnecessary local operations (there are no Agent-initiated tunnel streams), acknowledges `drain_ack`, waits for server close and reconnects to a healthy replica with `[0,1s]` jitter. If the database is unavailable, close locally and rely on TTL expiry.
- Node batch upgrades add no tunnel messages (Matrix UPG-01): upgrades are driven by the Agent polling existing HTTP machine endpoints (`GET /agent/desired-state`, `POST /agent/upgrade-status`) and a node-side executor; the server may close tunnels/release leases during a maintenance window and Agent reconnects normally.

### 2.9 Node Credential Rotation and Revocation

- Credential format/storage follows Security Baseline §1: plaintext `cnxn_` + 32 random bytes base64url; server stores only `token_prefix` (first 12 chars) and `token_hash` (SHA-256 lowercase hex), constant-time compares, never logs. `node_credentials` binds `(node_id, env_id)` and `(node_id, env_id)` must match `nodes.env_id` (Data Model §6 service check).
- **Rotation** (management API defined by #77): within a transaction create a new `version+1` credential (plaintext returned once in the authorized response, `Cache-Control: no-store`) and mark the old version `revoked_at`, `revoked_reason='rotated'`; v1 offers no dual-credential grace window (rotation is immediately effective). The server notifies the node's active tunnel: send `revoke{reason:"credential_rotated", revoked_at}` then close `4403`; upon receipt the Agent clears the old credential from memory and waits for credential file/config update without reconnecting with the old token (a reconnect with it yields `401`, also entering wait-for-reload). Operators/automation deliver the new credential securely to the Agent credential file (0600) or environment and send SIGHUP/restart; successful connection with the new credential completes rotation.
- **Revocation**: revoking a node (`POST /api/v1/environments/{envId}/nodes/{nodeId}/revoke`, #77/#79) or a credential writes `revoked_at`/`revoked_reason` in a transaction and sets `nodes.status='revoked'` for node revocation; the server sends `revoke{reason:"node_revoked"|"credential_revoked", revoked_at}` to active tunnels and closes `4403`. Later handshakes with that credential always return `401 UNAUTHENTICATED` (no existence/revocation detail) with `WWW-Authenticate: Bearer realm="containix"`. If a node is marked revoked while its credential row was not yet revoked, handshake returns `403 FORBIDDEN` and closes (inconsistent state fails closed).
- **Environment deletion**: `nodes`/`node_credentials` cascade delete, so handshakes fail as invalid credential `401`; an active tunnel is closed by the owner replica upon cleanup/detecting deletion with `revoke{reason:"environment_deleted"}` + `4403` (#78 implements synchronization; if not yet observed, the next heartbeat/renewal/request validation closes it).
- Credential expiry: after `expires_at`, the server rejects with `401`; an active tunnel is closed upon the next check (heartbeat DB write/lease renewal cycle, at most 10s) with `revoke{reason:"credential_expired"}` + `4401`.
- Revocation/rotation must be audited (event names finalized by #66; proposed `agent.credential.rotated`/`agent.credential.revoked`/`node.revoked`); audit contains no plaintext/hash; tunnel disconnect due to revocation/rotation does not affect reconciliation of already queued tasks.

## 3. Stream Multiplexing (yamux)

### 3.1 Dependencies and Roles

- Both sides use `github.com/hashicorp/yamux` **v0.1.2** (latest stable tag 2024-09-06; protocol version 0, 12-byte big-endian frame header; MPL-2.0). #75/#76 pin this version in `go.mod` and record it in the PR/ADR; no incompatible custom multiplexer.
- WebSocket binary messages map to `net.Conn` via `github.com/coder/websocket` **v1.8.17** (released 2026-12-18; ISC; zero dependencies) `NetConn(ctx, c, websocket.MessageBinary)`; #75/#76 pin the version. Rationale in ADR 0021 (stdlib has no WebSocket; context cancellation/close handshake/concurrent safety; zero deps; passes Autobahn).
- **Fixed roles**: server runs `yamux.Client` (yamux client, opens odd stream IDs `1,3,5...`); Agent runs `yamux.Server` (yamux server, opens even stream IDs `2,4...`). The Agent may open **only the sole control stream** (first even stream ID `2`) and no other stream; the server rejects/resets any additional Agent-opened stream (`RST`/close and WARN log). All server-opened odd streams are data-plane streams carrying the Section 5 prelude. On stream ID exhaustion (`ErrStreamsExhausted`) close and reconnect the tunnel.

### 3.2 Configuration vs Official Defaults

Official `yamux.DefaultConfig()` (v0.1.2 `mux.go`) vs v1 fixed values:

| Field | Official default | v1 value | Notes |
| --- | --- | --- | --- |
| `AcceptBacklog` | `256` | `256` | Pending accept queue limit; when exceeded yamux sends `RST` for new inbound streams (`incomingStream` behavior); server treats as stream reset error and retries/degrades. |
| `EnableKeepAlive` | `true` | `true` | Enables yamux Ping/Pong keepalive. |
| `KeepAliveInterval` | `30s` | `15s` | Ping every 15s; Ping waits up to `ConnectionWriteTimeout` (10s) for ACK, so dead connections are closed by yamux in ~15–25s (`ErrKeepAliveTimeout`). |
| `ConnectionWriteTimeout` | `10s` | `10s` | "Safety valve" for underlying writes and Ping response timeout; timeout closes the session, preventing infinite blocked writes. |
| `MaxStreamWindowSize` | `256 KiB` | `1 MiB` (`1,048,576`) | Max per-stream receive window; advertised in SYN/ACK window update (protocol initial window is fixed 256 KiB, may grow). Max single-stream data frame = 1 MiB. Memory bound in 3.4. |
| `StreamOpenTimeout` | `75s` | `15s` | An opened stream waiting >15s for ACK closes the whole yamux session (library behavior); prevents stuck half-open SYNs. |
| `StreamCloseTimeout` | `5m` | `0` (disabled) | Explicitly disable half-close timeout to correctly handle TCP relay/terminal stdin EOF where the read direction may continue >5m (library force-`RST`s on timeout). Half-open leak bounded by per-session stream limit, per-service idle timeouts and tunnel heartbeat. |
| `LogOutput`/`Logger` | `os.Stderr` | structured `Logger` adapter | `VerifyConfig` requires exactly one; use a `Logger` adapter writing to `slog` (WARN/DEBUG; never payloads/credentials/file contents); no raw stderr logging. |

`yamux.VerifyConfig` additionally requires `AcceptBacklog > 0`, `KeepAliveInterval > 0`, `MaxStreamWindowSize >= 256 KiB`, and exactly one of `LogOutput`/`Logger`; invalid config fails startup (fail-closed).

### 3.3 Frame, Open/Close/Half-Close/Reset Semantics

- yamux 12-byte header: Version(8)=0, Type(8) (`0x0 Data`, `0x1 WindowUpdate`, `0x2 Ping`, `0x3 GoAway`), Flags(16) (`0x1 SYN`, `0x2 ACK`, `0x4 FIN`, `0x8 RST`), StreamID(32), Length(32), network byte order. Ping/GoAway use StreamID 0; Length is payload bytes for Data, window delta for WindowUpdate, opaque ID for Ping, error code for GoAway (`0` normal, `1` protocol error, `2` internal error).
- Opening a stream: first frame carries `SYN` (Data or WindowUpdate); peer replies `ACK` (may carry Data/WindowUpdate) or `RST` to reject. Sender may send Data before ACK; after rejection reads return `ErrConnectionReset`. After opening a stream the server immediately writes the stream prelude (Section 5); the Agent accepts and reads the prelude. If the Agent rejects (backlog full/unsupported capability etc.), yamux sends `RST`; the server maps it to a stream-level unavailable error (retryability in Section 11).
- Close and half-close: `Stream.Close()` sends `FIN`, meaning this side will write no more (half-close); it can still read; when both sides send `FIN` the stream closes and is removed from the session. The application layer has **no public per-stream `Reset`** (verified in v0.1.2 `stream.go`: no `Reset`; `RST` is only sent by the library on backlog overflow, duplicate stream, protocol error, close timeout or after GoAway). Therefore:
  - Normal end: writer sends all data then calls `Close()` (FIN); reader sees `EOF` then calls `Close()` replying FIN.
  - Error/cancel: prefer an explicit protocol error (file TLV `metadata` error frame, TCP handshake error status, Docker-compatible HTTP error response or control `error`) then close stream (FIN); never silently drop and leave the peer waiting. For a whole-tunnel hard abort (protocol violation/lease loss/drain) close the session/WebSocket (`GoAway` + close code), terminating all streams.
  - Services needing one-way end propagation: TCP relay maps `FIN` to TCP half-close (Section 7); file upload/download uses the EOF frame; HTTP proxy uses Content-Length/chunked/connection-end semantics; terminal legacy/binary modes use WebSocket close or input-end semantics.
- After `GoAway(normal)` the peer must not open new inbound streams; `GoAway(1/2)` triggers session error close. Applications may send `GoAway` before closing during drain/shutdown (#75/#76).

### 3.4 Flow Control, Concurrency Limits and Backpressure

- Flow control: per-stream initial send/receive window 256 KiB; `MaxStreamWindowSize=1 MiB`; only Data frames count; yamux sends WindowUpdate after receive-buffer consumption (library policy, below half window), giving end-to-end backpressure. No session window; slow receivers block sender `Write`; applications must not add unbounded queues.
- Concurrency limit: each tunnel allows **at most 64 concurrent server-initiated data streams** (`MaxStreamsPerTunnel`), covering all `docker`/`kubernetes`/`files`/`tcp` kinds; Agent counts the same and rejects on overflow via handshake/TLV/HTTP 503 error or relies on yamux backlog `RST`. Server checks quota before opening a stream; on exhaustion return `TOO_MANY_STREAMS` (externally `503 AGENT_UNAVAILABLE` + `Retry-After: 1`) and must not queue unbounded. Quota is released when a stream ends (both FIN or cancel completed).
- Memory bound: `64 × 1 MiB ≈ 64 MiB` receive buffers/tunnel worst case (plus headers and Go runtime overhead), plus 32 KiB fixed copy buffer per stream (`io.CopyBuffer` with 32 KiB, avoiding default allocation churn). Control message limit 64 KiB; stream prelude meta limit 64 KiB. Frame limit enforced by yamux window (Data Length > receive window triggers `ErrRecvWindowExceeded` and closes the session); WebSocket message limit 1 MiB+12 (Section 2.3).
- Backpressure and slow consumers:
  - HTTP streaming responses/file downloads: a slow reader exhausts the yamux window, blocking Agent reads from local upstream/file; write timeout (Section 11) or caller cancellation then closes the stream and cleans up the upstream connection.
  - Write deadline: set a 30s per-write deadline on yamux `Stream` and WebSocket writes (large writes split into ≤32 KiB chunks and flushed); blocked >30s is a slow consumer: cancel the stream (HTTP 503/abort, file stream error/close, TCP RESET/close, terminal sends `error{code:"SLOW_CONSUMER"}` then closes `1011`).
  - Connection level: WebSocket read loop never stops; writes are serialized by the yamux sendLoop with no unbounded goroutines.

## 4. Control-Plane Messages and Schema

### 4.1 Framing and Envelope

- On the control stream (Agent-opened even stream `2`), each message is `4-byte big-endian uint32 length L` followed by `L bytes UTF-8 JSON object`. `L` must satisfy `1 ≤ L ≤ 65536`; `L=0`, truncation, invalid UTF-8/JSON → `error{code:"MALFORMED_MESSAGE"}` (best-effort) then close `1002`. Reads must cap single-frame allocation at ≤64 KiB to prevent memory amplification.
- Envelope fixed fields (field names `lower_snake_case`, timestamps RFC 3339 UTC millisecond strings, IDs UUIDv7 strings):

```json
{
  "version": 1,
  "type": "register",
  "payload": { }
}
```

- `version` must be `1`; `type` must be one of `{register, registered, heartbeat, heartbeat_ack, capabilities, capabilities_ack, drain, drain_ack, revoke, error}`; `payload` must be a JSON object. Unknown **top-level extra fields** are ignored (forward compatibility); unknown payload fields are rejected by strict decoding (adding payload fields in v1 requires a protocol bump or optional extension after review; current rules use strict `DecodePayload`). Wrong types/missing required fields/oversize are `MALFORMED_MESSAGE` + close `1002` (semantic policy errors use `error` + the appropriate close code).

### 4.2 Message Type Overview

| `type` | Direction | Trigger/cadence | Key payload fields | Response/timeout |
| --- | --- | --- | --- | --- |
| `register` | Agent→Server | First control stream message (≤10s after upgrade) | `node_id`, `agent_version`, `protocol_version`, `capabilities[]`, optional `os`/`arch` | Wait `registered`; 10s timeout → `REGISTER_TIMEOUT` + `4408` |
| `registered` | Server→Agent | After `register` validation | `session_id`, `node_id`, `environment_id`, `protocol_version`, `server_time`, `heartbeat_interval_ms`, `heartbeat_timeout_ms`, `accepted_capabilities[]` | Agent becomes active |
| `heartbeat` | Agent→Server | Every 5s; `seq` strictly increasing from 1 per session | `seq` (uint64), `sent_at` | Server replies `heartbeat_ack`; 15s without heartbeat → offline |
| `heartbeat_ack` | Server→Agent | After valid `heartbeat` | `seq` (echo), `server_time` | Agent closes/reconnects if no ack for 15s |
| `capabilities` | Agent→Server | When capabilities change while active (full snapshot) | `capabilities[]` | Server replies `capabilities_ack` |
| `capabilities_ack` | Server→Agent | After processing `capabilities` | `accepted[]` (known intersection), `updated_at` | — |
| `drain` | Server→Agent | Before replica drain/maintenance | `reason` (`shutdown`), `grace_period_ms` | Agent replies `drain_ack`; server waits ≤grace then closes |
| `drain_ack` | Agent→Server | After entering drain state | `drained_at` | — |
| `revoke` | Server→Agent | Credential rotation/revocation, node revocation, environment deletion, expiry | `reason` (`credential_rotated`/`credential_revoked`/`credential_expired`/`node_revoked`/`environment_deleted`), `revoked_at` | No ack; server then closes `4403`/`4401` |
| `error` | Both | Protocol/policy/internal error (may carry specific `code`) | `code` (UPPER_SNAKE_CASE), `message` (diagnostic, not contract), `retryable` (bool) | Decide whether to close and which code |

### 4.3 Message JSON Examples and Field Rules

```json
{"version":1,"type":"register","payload":{"node_id":"019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a10","agent_version":"0.1.0-dev","protocol_version":1,"capabilities":["docker","files","tcp"],"os":"linux","arch":"amd64"}}
```

- `register.node_id` required and must equal the credential's bound node; `capabilities` required array (may be empty), each a string; unknown items ignored, duplicates removed, sorted lexicographically before persistence; `agent_version` required with SemVer compatibility rules in Section 2.7; `protocol_version` required integer `1`; `os`/`arch` optional, diagnostics only, never used for authorization.

```json
{"version":1,"type":"registered","payload":{"session_id":"019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9b11","node_id":"019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a10","environment_id":"019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9c12","protocol_version":1,"server_time":"2026-12-25T09:00:00.000Z","heartbeat_interval_ms":5000,"heartbeat_timeout_ms":15000,"accepted_capabilities":["docker","files","tcp"]}}
```

- `session_id` is a fresh UUIDv7 per successful upgrade/registration (never reused on reconnect); `heartbeat_interval_ms`/`heartbeat_timeout_ms` are fixed at 5000/15000 and the Agent must follow server-advertised values (if later negotiated, clients must not hardcode over them); v1 server rejects `protocol_version != 1`.

```json
{"version":1,"type":"heartbeat","payload":{"seq":1,"sent_at":"2026-12-25T09:00:05.000Z"}}
{"version":1,"type":"heartbeat_ack","payload":{"seq":1,"server_time":"2026-12-25T09:00:05.012Z"}}
{"version":1,"type":"capabilities","payload":{"capabilities":["docker","files","tcp"]}}
{"version":1,"type":"capabilities_ack","payload":{"accepted":["docker","files","tcp"],"updated_at":"2026-12-25T09:01:00.000Z"}}
{"version":1,"type":"drain","payload":{"reason":"shutdown","grace_period_ms":1000}}
{"version":1,"type":"drain_ack","payload":{"drained_at":"2026-12-25T09:02:00.000Z"}}
{"version":1,"type":"revoke","payload":{"reason":"credential_rotated","revoked_at":"2026-12-25T09:03:00.000Z"}}
{"version":1,"type":"error","payload":{"code":"OWNERSHIP_LOST","message":"ownership lease lost","retryable":true}}
```

- `heartbeat.seq` strictly increases from 1 within a tunnel session; duplicate/regression/missing → `MALFORMED_MESSAGE` + `1002`. Server echoes `seq` in ack; Agent ignores out-of-order/late acks (`ack.seq < last confirmed seq`).
- `drain.reason` fixed to `shutdown` in v1 (replica drain/maintenance; upgrades do not use tunnel messages); `grace_period_ms` defaults to 1000, range 0..10000; on receipt Agent enters drain state (stop unnecessary new local operations, reply `drain_ack`), waits for server close and reconnects quickly.
- `revoke.reason` enum: `credential_rotated`, `credential_revoked`, `credential_expired`, `node_revoked`, `environment_deleted`; close code per Section 2.9 (expiry uses `4401`, others `4403`).
- `error.code` is `UPPER_SNAKE_CASE`; `message` must not contain credentials, internal tokens, file content, host absolute paths or stacks; `retryable` only hints whether Agent should reconnect with backoff (`true`) or wait for operator/credential reload (`false`). Common control `code`s: `MALFORMED_MESSAGE`, `PROTOCOL_VERSION_UNSUPPORTED`, `AGENT_VERSION_INCOMPATIBLE`, `NODE_MISMATCH`, `REGISTER_TIMEOUT`, `HEARTBEAT_TIMEOUT`, `KEEPALIVE_TIMEOUT`, `DRAIN_ACK_TIMEOUT`, `OWNERSHIP_LOST`, `CREDENTIAL_REVOKED`, `CREDENTIAL_ROTATED`, `CREDENTIAL_EXPIRED`, `NODE_REVOKED`, `ENVIRONMENT_DELETED`, `TOO_MANY_STREAMS`, `INTERNAL_ERROR`.

### 4.4 Control Stream State Machine

`ws_connecting → ws_open → registering → active → draining → closing → closed`. Transition constraints:

- `ws_open` accepts only `register` on the Agent control stream; any other message → `MALFORMED_MESSAGE` + `1002`. After `register` and before `registered`, a second `register` is not accepted.
- `active` accepts only `heartbeat`, `capabilities`, `drain_ack`; unknown/out-of-order messages are protocol errors. `capabilities` does not reset the heartbeat timer.
- `draining` is entered after sending `drain`: ignore/reject new data-stream requests (server itself opens no more), wait for `drain_ack` or grace timeout then close (`1001`); Agent sends no `capabilities` while draining.
- On `revoke` in any state, send `error` (optional) and close `4403`/`4401`; Agent enters wait-for-credential-reload. Heartbeat timeout triggers `4408` + lease release on the server in any active state; Agent ack timeout triggers local close and reconnect.

## 5. Data-Plane Stream Prelude and Virtual Host Dialer

### 5.1 Stream Prelude (All Server-Initiated Data Streams)

For every data stream it opens (odd stream ID), the server first writes the stream prelude; subsequent bytes depend on stream kind:

```
Offset Length  Field
0      4       magic = "CNXS" (0x43 0x4E 0x58 0x53)
4      1       version = 1
5      1       kind (0x01 docker, 0x02 kubernetes, 0x03 files, 0x04 tcp)
6      2       flags = 0 (big-endian; MUST be 0 in v1, non-zero rejected)
8      4       meta_len (big-endian uint32, 1..65536)
12     meta_len  meta JSON object (UTF-8, must be a JSON object)
```

- `meta` limit 64 KiB, must be a JSON object (`{}` allowed); server may use fields: `request_id` (propagated entry request ID, string), `timeout_ms` (optional positive integer, may only tighten, never relax defaults), and per-kind fields (below). Agent MUST ignore unknown meta fields (forward compatibility) while validating known field types; invalid prelude (magic/version/kind/flags/meta length/JSON) → close stream (FIN) and log WARN; `meta_len=0` or over limit rejected.
- Agent prelude read timeout 5s from Accept; timeout closes stream so malformed/malicious streams do not hold quota. Server starts the kind protocol immediately after writing the prelude (does not wait for an ACK).
- Agent chooses local targets solely from `kind` and local config; **meta must never carry arbitrary host/port as a dial target** (`tcp` targets are also validated against the local allowlist, Section 7).

### 5.2 Virtual Host Dialer (`docker` / `kubernetes`)

At startup the Agent prepares virtual host targets from local configuration (never from tunnel data):

| Service | Local target config (draft names, aggregated by #36/#76) | Default/allowed scheme | Notes |
| --- | --- | --- | --- |
| Docker | `CONTAINIX_AGENT_DOCKER_ENDPOINT` | default `unix:///var/run/docker.sock`; allows `unix://`, `tcp://`, `tls://`/`https://` | TLS mode requires CA/client cert/key (`CONTAINIX_AGENT_DOCKER_TLS_CA`/`_CERT`/`_KEY`, draft names), minimum TLS 1.2, certificate and hostname verification, `InsecureSkipVerify` forbidden. |
| Kubernetes apiserver | `CONTAINIX_AGENT_APISERVER_ENDPOINT` (optional) | `https://host:port` (or loopback `http://` for local tests) | Agent does not advertise `kubernetes` capability when unset; TLS minimum 1.2, certificate/hostname verification (private CA via `CONTAINIX_AGENT_APISERVER_TLS_CA` draft name), no skip verification. |

- Agent advertises the corresponding capability in `register.capabilities` only when config is valid and local probe/handshake policy allows; capability changes notify via full `capabilities` snapshot. Invalid config fails Agent startup (fail-closed, error without secrets).
- On each `docker`/`kubernetes` stream, Agent connects to the configured local target (connection pools allowed, but HTTP request state must be isolated per stream—no cross-stream response mixups; hijack/upgrade streams use dedicated connections). Unix sockets via `net.Dial("unix", path)`; TCP/TLS via timed `net.Dialer` and `tls.DialWithDialer`.
- Disconnect cleanup: when the server closes/resets a stream, the WebSocket drops, or the request context cancels, Agent must cancel the upstream request, close the upstream connection (including hijacked), stop copy goroutines and release stream quota; never write back to a closed stream or retry upstream requests with side effects once started. On Agent exit close all upstream connections and yamux/WS.

### 5.3 HTTP Reverse Proxy Streams (`docker` / `kubernetes`)

- After the prelude, the server writes one standard HTTP/1.1 request on the stream (`http.Request.Write` semantics: request line + headers + blank line + body per Content-Length or chunked). Request target must be origin-form (starts with `/`, no CONNECT/absolute-form); Host header is preserved for upstream (Docker daemon/apiserver). Request header block limit 64 KiB (both sides must limit reads); `Expect: 100-continue` is not forwarded (Agent reads body directly, server does not wait for 100); `Proxy-Connection`, `Proxy-Authorization`, `Proxy-Authenticate` MUST be stripped; RFC 9110 hop-by-hop headers (those listed in `Connection`, `Keep-Alive`, `TE`, `Trailer` per implementation, `Transfer-Encoding` rebuilt by both HTTP layers) MUST NOT be forwarded verbatim; only `Connection: Upgrade` + `Upgrade: tcp|websocket` is preserved for upgrade paths. Transparent gzip decompression is disabled to preserve byte/content semantics.
- After reading the request, Agent applies policy checks (Section 9, only Docker and only matching endpoints buffer the body) and forwards the request to the local virtual target (Docker daemon or apiserver). Agent must limit request/response headers, body and time for the request (Section 11) and stream responses rather than buffering large responses in memory.
- **Normal responses**: Agent forwards the upstream HTTP/1.1 response as-is (status line, headers, body and Content-Length/chunked framing semantics); server parses and streams to the user/internal caller, flushing immediately for streaming responses (Go `httputil.ReverseProxy` flushes streaming/unknown-length responses automatically; `FlushInterval: -1` expresses this explicitly; never buffer whole responses).
- **Upgrade/hijack responses**: Docker `POST /exec/{id}/start` and `POST /containers/{id}/attach` (with optional `/vX.Y` prefix) hijack the connection for interactive TTY/non-TTY streams. Docker docs define that clients may send `Upgrade: tcp` + `Connection: Upgrade` to hint proxies, and the daemon returns `101 UPGRADED`; without it the daemon may return `200 OK` + `Content-Type: application/vnd.docker.raw-stream` (TTY) or `application/vnd.docker.multiplexed-stream` (non-TTY, 8-byte header `[stream_type,0,0,0,size_uint32_be]`) with no Content-Length/Transfer-Encoding (close-delimited raw stream). Kubernetes exec/attach uses `Upgrade: websocket` + `Sec-WebSocket-Protocol` (v5/v4 channel). Protocol rules:
  - If upstream returns `101 Switching Protocols`: Agent forwards the 101 status line and headers to the stream then enters **raw bidirectional byte passthrough** (no further HTTP framing); server, on parsing 101, bridges the underlying stream (including buffered bytes) with the user-side connection/frames and copies both directions until either side ends/cancels.
  - If upstream returns `200` to a known Docker hijack endpoint (`/exec/{id}/start`, `/containers/{id}/attach`, version prefix allowed) with `Content-Type` raw/multiplexed stream and no `Content-Length`/`Transfer-Encoding`: switch to raw bidirectional passthrough after headers by the same rule. Server must read/write the raw body rather than wait for a complete body; Go `http.ReadResponse` makes `Body` implement `io.Writer` for 101 (verified in Go 1.27.5 docs, since Go 1.12), and for close-delimited 200 reading `Body` concurrent with writing the stream works (yamux stream reads/writes are concurrent-safe).
  - Non-upgrade responses must end per HTTP semantics (Content-Length/chunked/end of chunks); on either-side cancel/close, close the upstream connection and stop copying without goroutine leaks.
- **Error mapping (Agent-synthesized responses)**: when Agent cannot deliver the request to upstream (policy denial, dial/TLS failure, timeout, response header timeout, protocol error), synthesize a Docker-compatible HTTP response: `Content-Type: application/json`, body `{"message":"<English diagnostic without sensitive details>"}`, plus internal headers `X-Containix-Tunnel-Error: <stable code>` (optional `X-Containix-Policy-Rule: <env var>`). Internal headers are only for server mapping and MUST be stripped before external responses. Status mapping:

| Condition | HTTP status | `X-Containix-Tunnel-Error` | Notes |
| --- | --- | --- | --- |
| Proxy policy denial / policy body over limit or unreadable | `403` | `AGENT_POLICY_DENIED` | Docker-compatible `{"message":...}`; rules in Section 9; server maps externally to `403 FORBIDDEN` (dedicated domain code via API contract review if UX needs it). |
| Local target dial/TLS failure, upstream unreachable | `502` | `UPSTREAM_UNAVAILABLE` | Server maps externally to `503 SERVICE_UNAVAILABLE` + `Retry-After: 1` (#33 has no generic 502 code; domain layer may add `ENVIRONMENT_UPSTREAM_UNAVAILABLE` through API contract review). |
| Upstream response header timeout/read timeout | `504` | `UPSTREAM_TIMEOUT` | Server maps externally to `503 SERVICE_UNAVAILABLE` + `Retry-After: 1`. |
| Request header/request invalid (non-canonical, header too large, invalid HTTP) | `400` / `431` | `INVALID_REQUEST` / `HEADERS_TOO_LARGE` | Server maps to `400 INVALID_REQUEST` or `413` depending on trigger. |
| Service unsupported (capability missing/unknown kind) | `503` | `SERVICE_UNSUPPORTED` | Should not happen normally (server checks capability first); defense-in-depth. |
| Stream concurrency limit/slow consumer | `503` | `TOO_MANY_STREAMS` / `SLOW_CONSUMER` | Server maps to `503 AGENT_UNAVAILABLE` + `Retry-After: 1`. |
| Internal error | `500` | `INTERNAL_ERROR` | No stack/path; server records error and request ID. |

- Any HTTP response from upstream (including Docker's own `403/404/409/500` and `{"message":...}` JSON) passes through with original status/headers/body; conversion to the platform error envelope is handled by #92/#114 domain adapters per the API contract (the tunnel layer does not rewrite upstream semantics). Docker API path version prefix (`/vX.Y`) passes through unchanged to the daemon; Docker docs specify that omitting the version uses the daemon's current version and is deprecated, so the platform should prefer an explicit prefix (selection by #71/#92).

### 5.4 Timeouts, Cancellation and Disconnect Cleanup

- Connection/response timeouts per Section 11: local target dial 5s (Unix/TCP), TLS handshake 5s, upstream response headers 30s, normal request total 5m (shortenable by caller context), streaming responses/long connections idle 5m (reset on bytes in either direction), single write block 30s. On timeout cancel the upstream request and close the stream; never auto-retry requests that may have side effects.
- On stream EOF/FIN from server (server closes write direction): normal HTTP requests finish per HTTP semantics (do not cut off response reading early); hijack/streaming maps half-close to upstream (TCP `CloseWrite`; Docker raw/multiplexed streams forward EOF/close); after upstream responds write remaining response and close stream.
- On tunnel disconnect (WebSocket close/heartbeat timeout/lease loss), server cancels all in-flight streams on that tunnel; Agent closes corresponding upstream connections, TCP streams close connections, file streams stop I/O and clean up handles; clients (user WS/SSE/HTTP) observe existing disconnect semantics (user WS closes with `1011`/`1001` etc. and prompts reconnect; non-idempotent operations are never auto-replayed).

## 6. Node File Channel (`files` Stream)

- Capability gate: dial only when Agent advertises `files` and the node is usable; `modules.node_files`/`node_files_write`, RBAC, environment policy `allow_node_file_write`, Elevation and auditing are all decided server-side first (#142); Agent only executes authenticated control-plane requests.
- Prelude kind=`0x03`; meta JSON fields: `request_id` (required string), `op` (`list`|`stat`|`read`|`write`|`mkdir`|`delete`), `root` (required, admin-configured node-local absolute root from `environment_file_roots`; admin-only configuration), `path` (required string, relative path), optional `max_entries` (`list` only, default/max 5000), optional `max_bytes` (`read` only, default/max 4 GiB = 4294967296). Unknown meta fields ignored; server must already have validated path lexically.
- After prelude both sides use TLV frames: `[type:1][length:4 big-endian][payload:length]`:
  - `0x01 metadata`: UTF-8 JSON object, ≤64 KiB. Request/response/error metadata; errors are `{"ok":false,"error":{"code":"<stable code>","message":"..."}}`.
  - `0x02 data`: raw file bytes, 1..256 KiB (`MaxFileDataBytes=262144`); only in `read` responses or `write` requests.
  - `0x03 eof`: empty payload, ends the data direction (half-close).
- Operation semantics (all single-level, non-recursive, never follow symlinks):
  - `list`: list direct children of `root/path` (`path=""` means root), sorted bytewise by name, at most `max_entries=5000` entries; excess returns first 5000 with `truncated:true`; each item has `name`, `type` (`file`/`dir`/`other`), `size`, `mode` (permission bits; JSON shape finalized by #142), `mtime` (RFC 3339 UTC ms), optional `symlink:true` (mark only, never follow; symlink entries do not read the target). Response `{"ok":true,"entries":[...],"truncated":false}` then close stream.
  - `stat`: return one metadata record `{"ok":true,"entry":{...}}`; missing/symlink/escape per error codes. Never follow symlinks (`O_NOFOLLOW`/`openat2` checks).
  - `read`: send `metadata {"ok":true,"size":N,"mode":...}` (optional; implementation may stat then stream), then `data` chunks (≤256 KiB each), end with `eof`; total bytes exceeding `max_bytes` or actual size >4 GiB returns `FILE_TOO_LARGE` (if metadata already sent, send error metadata and close stream; server must not treat partial file as success). `size=0` sends `metadata` + `eof`.
  - `write`: after request metadata `{"op":"write"}`, server sends `data` frames then `eof`; Agent opens with `O_WRONLY|O_CREAT|O_TRUNC|O_NOFOLLOW` (missing parent is not auto-created; component-wise `openat`+`O_NOFOLLOW`/`openat2` confined to root) and writes; total bytes >64 MiB (67108864) immediately returns `FILE_TOO_LARGE` and stops reading/closes stream; on success sends `metadata {"ok":true,"bytes_written":N}` and closes. `write` replaces/creates a single file only: no chmod/chown, no recursion, no batch, no rename/move/copy (Matrix FILE-02).
  - `mkdir`: create a single directory (parent must exist inside root); existing returns `FILE_EXISTS`; returns `{"ok":true}`.
  - `delete`: delete a regular file only (no recursion; deleting directories only if #142 explicitly allows empty directories; v1 deletes files); missing returns `FILE_NOT_FOUND`; symlinks themselves are rejected with `FILE_IS_SYMLINK` without following targets.
- Path safety (consistent with Security Baseline §7.3): `path` must be `/`-separated relative; empty string allowed only for `list`/`stat` meaning root; reject leading `/`, backslashes, NUL/control chars, `.`/`..` segments, empty segments (`a//b`), any symlink component and `/proc`/devices/special files (FIFO/socket/device). On Linux Agent uses `openat2(rootFd, path, RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)`; when unavailable, component-wise `openat`+`O_NOFOLLOW` (do not rely solely on `os.Root`, which permits root-internal symlinks). `root` must be absolute, existing and a directory; relative/`..` roots rejected. Errors/logs/audits contain no host absolute paths or file content; audit records relative paths/operations/outcome server-side (#142). Bind mounts/hard links inside a root remain residual risks per Security Baseline.
- Error codes (TLV metadata error object `code`): `FILE_INVALID_PATH`, `FILE_NOT_FOUND`, `FILE_PERMISSION_DENIED`, `FILE_IS_SYMLINK`, `FILE_NOT_FILE`, `FILE_NOT_DIR`, `FILE_TOO_LARGE`, `FILE_TOO_MANY_ENTRIES` (request parameter out of range only), `FILE_EXISTS`, `FILE_IO_ERROR`, `FILE_UNSUPPORTED`. Server mapping (finalized by #142 in API contract): `FILE_INVALID_PATH`→`422 VALIDATION_ERROR` (`data.fields` path) or `400`; `FILE_NOT_FOUND`→`404 NOT_FOUND`; `FILE_IS_SYMLINK`/escape→`404 NOT_FOUND` (no host info leak) or `422` (unified by #142); `FILE_TOO_LARGE`: write upload→`413 PAYLOAD_TOO_LARGE` (`data.max_bytes=67108864`), inline preview→`413 NODE_FILE_TOO_LARGE` (1 MiB enforced server-side); `FILE_IO_ERROR`→`500 INTERNAL_ERROR`/`503` (no path leak).
- Timeouts/limits: response metadata 10s after prelude; data frame idle 30s (either direction timeout cancels and closes stream); write total 64 MiB; read total 4 GiB (streaming download, no memory buffering); concurrency bounded by the 64-stream tunnel limit; slow-consumer write timeout 30s; disconnect cleanup closes file handles.

## 7. TCP Relay (`tcp` Stream)

- Use: Helm write path in Agent mode (Helm CLI reaches cluster apiserver through controlled TCP relay, Matrix HELM-02) and other admin-allowlisted TCP targets; UDP unsupported.
- Capability gate: Agent advertises `tcp` only when a non-empty TCP allowlist is configured; when missing, Helm write path returns `503 HELM_AGENT_MODE_UNSUPPORTED` + `data.reason=agent_capability_missing`. The server does not initiate TCP relay for arbitrary user input; targets come from trusted domain services (e.g. Helm) and are also validated against the Agent allowlist.
- Prelude kind=`0x04`, meta JSON: `request_id` (required string), `target` (required `host:port`), optional `timeout_ms` (tighten only). Agent validates target against the local allowlist `AGENT_TCP_ALLOWLIST` (draft name, aggregated by #36/#76) before dialing; **empty list by default = deny all**. Allowlist syntax: comma-separated `host:port` entries (host is a hostname or IP literal, port 1..65535, hostname case-insensitive; no wildcards/CIDR); resolved target must match an entry exactly. Regardless of configuration, always deny link-local/cloud metadata addresses (e.g. `169.254.169.254`, `fe80::/10`, `fd00:ec2::254`, `metadata.google.internal`); no redirects (TCP has none). For hostname targets, Agent resolves and connects only to resolved addresses while recording validation; tunnel meta must not bypass the allowlist with arbitrary `host:port`.
- Handshake: after reading the prelude, Agent validates the allowlist then dials, and sends a handshake frame `[status:1][meta_len:4 big-endian][meta JSON]`:
  - `0x00` success + `{}`: then raw bidirectional byte passthrough.
  - `0x01` failure + `{"code":"<stable code>","message":"...","retryable":false}`: then close stream; server maps to error (`TCP_TARGET_DENIED`→policy denial; `TCP_CONNECT_FAILED`/`TCP_CONNECT_TIMEOUT`→upstream unreachable/timeout; `TCP_UNSUPPORTED`→unsupported). Handshake must return within 5s after prelude (connect timeout below); handshake meta ≤64 KiB.
- Dial/timeouts: TCP connect timeout 5s; idle timeout 10 minutes (close both ends when neither direction has bytes); no absolute total limit (long-lived connections such as Helm/K8s API calls); single write block 30s; half-close propagation: when one side reads EOF, call `CloseWrite` on the other (or yamux `Close()` sending FIN) and continue copying the reverse direction until both directions end (both FIN) before releasing the stream; on error/cancel/idle timeout close both ends and the stream (server/Agent send yamux FIN where possible; whole-session anomalies are covered by tunnel close, see 3.3 no public per-stream Reset).
- Validation/logging: allowlist denial returns handshake error `TCP_TARGET_DENIED`; Agent writes local structured WARN (`rule=AGENT_TCP_ALLOWLIST`, target logs host:port only, no credentials/content); server maps externally to `403 FORBIDDEN` (Helm write path maps per domain semantics finalized by #118); connect failure/timeout maps to `503 SERVICE_UNAVAILABLE` + `Retry-After: 1` (or domain error); never log transferred content.

## 8. User Terminal WebSocket Frame Protocol (exec)

### 8.1 Entry and Negotiation

- Entry: `GET /api/v1/docker/{envId}/containers/{id}/exec` (DKR-02) and `GET /api/v1/kubernetes/{envId}/namespaces/{ns}/pods/{name}/exec` (K8S-03), both `surface=ws`, cookie-session auth, CSRF not applicable, rate limit `exempt` (#33 route metadata). Authentication, authorization (`container:exec`), object/environment scope checks and environment policy/module gating complete before upgrade; failures return the standard JSON error envelope (`401/403/404/409/503`). **WebSocket handshakes MUST strictly validate same-origin `Origin`** (missing/mismatch rejected, `403`; API keys/query parameters/subprotocol credentials not accepted), consistent with Security Baseline §2.3/§5.6. While connected, revalidate on the 15s heartbeat and at most every 30s by database facts; on invalidation send binary `error` (if upgraded) and close with `4401`/`4403`/`4408`; live streams have no replay.
- After upgrade, if the client's `Sec-WebSocket-Protocol` list includes `containix.exec.binary.v1`, server selects and echoes it and enters binary mode; otherwise no subprotocol is echoed and legacy text compatibility mode is kept. Server must not force binary frames and break old clients; no extensions/compression negotiated (`CompressionDisabled`).
- Backend bridge: server bridges Docker exec (`POST /containers/{id}/exec` create + `POST /exec/{id}/start` hijack, parsing the 8-byte multiplexed stream header into stdout/stderr/merged) or Kubernetes apiserver exec (WebSocket `v5.channel.k8s.io` preferred, `v4.channel.k8s.io` fallback; stream IDs 0 stdin/1 stdout/2 stderr/3 error/4 resize/255 close) to the user frame protocol below. **v1 unifies Docker container exec and K8s Pod exec on `containix.exec.binary.v1`**, with legacy text mode kept for both (decision in ADR 0021/0022; Matrix §5.1 pending item resolved). K8s apiserver must support remote-command WebSocket (v4/v5); otherwise return `503 SERVICE_UNAVAILABLE` (before upgrade) or close `1011` (after upgrade) with domain error context (#114).

### 8.2 Binary Mode (`containix.exec.binary.v1`)

- **Binary messages** (opcode `0x2`) layout: `[stream_id:1][data:0..65535]`, whole message ≤64 KiB (`MaxExecMessageBytes=65536`). `stream_id`:
  - `0x00` stdin: client→server only.
  - `0x01` stdout: server→client only.
  - `0x02` stderr: server→client only.
  - Any other value or wrong direction (client sends 0x01/0x02, server sends 0x00) → protocol error; receiver closes with `1002`; never forward.
  - Empty data allowed but no-op; server chunks output at ≤32 KiB (message still ≤64 KiB); client input ≤64 KiB per message, oversize closes `1009` or client splits; receiver reading an oversized message handles as `1009`.
- **Control messages** (text message opcode `0x1`) are UTF-8 JSON objects ≤4 KiB (`MaxExecControlBytes=4096`), strict fields (unknown fields/wrong types/out of range → close `1002`):
  - Client→Server `resize`: `{"type":"resize","cols":<1..65535>,"rows":<1..65535>}`; updates upstream TTY size (Docker `/exec/{id}/resize?h=&w=` or K8s resize channel); non-TTY exec may ignore resize (or error? Rule: ignore and continue, for client compatibility).
  - Server→Client `exit`: `{"type":"exit","code":<int>,"signal":"<optional>"}`; sent when process exits/upstream exit code known (0..255; signal termination `code` 128+signal or upstream semantics unified by #114, `signal` may be empty). Followed by Close `1000` (normal end).
  - Server→Client `error`: `{"type":"error","code":"<UPPER_SNAKE_CASE>","message":"<diagnostic>"}`; sent before abnormal close (e.g. upstream unavailable `AGENT_UNAVAILABLE`, slow consumer `SLOW_CONSUMER`, permission revoked `FORBIDDEN`), followed by close code (`1011`/`1008`/`4403` etc). `message` contains no internal paths/credentials/stacks.
  - Allowed control types/directions are fixed to the above three; client sending `exit`/`error` or server sending `resize` → `1002`.
- **Close sequence**: process normal exit → server flushes all stdout/stderr frames → sends `exit` control frame → Close `1000` → waits for client Close ack ≤5s → closes underlying connection. Client Close → server stops forwarding stdin, closes upstream input/connection (does not forcibly kill the process inside the container; exec process may end on its own), echoes Close and closes; no `exit` sent. Protocol error → optional `error` then close `1002`/`1003`/`1009`. Auth/permission invalidation → optional `error` + `4401`/`4403`/`4408`. Server shutdown/drain → optional `error{code:"GOING_AWAY"}` + `1001`. On receiving Close client replies per RFC 6455 and stops sending.
- K8s mapping: K8s `v5.channel.k8s.io` channels 0/1/2 map directly to stdin/stdout/stderr; channel 3 error (JSON `metav1.Status`) converts to server `error`/exit status; channel 4 resize has the same semantics as above; channel 255 close is used for stdin EOF (v5); server performs protocol translation, user clients only see this specification's frames.

### 8.3 Legacy Text Compatibility Mode (No Negotiated Subprotocol)

- Text frames (opcode `0x1`) carry UTF-8 terminal data: client→server stdin; server→client merged stdout/stderr output (upstream non-UTF-8 bytes replaced with U+FFFD before sending because WebSocket text frames must be valid UTF-8; new clients needing byte-exact/separated stderr must negotiate the binary subprotocol).
- The only recognized control frame is client→server `resize`: a text frame strictly parseable as a JSON object with exactly three fields `type`, `cols`, `rows`, `type="resize"`, width/height 1..65535 (whitespace allowed); all other text frames (near-miss with extra fields/out-of-range/other type/invalid JSON) are treated as raw stdin text to avoid corrupting terminal input. Server→client never sends JSON control frames (avoiding collision with terminal output): process exit is only Close `1000` without a separate exit code; errors/timeouts use Close codes (`1008`/`1011`/`4401`/`4403`/`4408` etc). Legacy mode has no separate stderr, no exit control message, no fine-grained `1009` (oversized text still closes `1009`).
- Binary subprotocol negotiation is client-chosen; server never forces old clients; new frontends (#148/#151) should prefer `containix.exec.binary.v1`.

## 9. Agent Proxy Policy Filtering (ENV-10, Defense in Depth)

- Position: only on Agent's Docker HTTP reverse proxy stream (kind=`docker`), applied to normalized Docker API paths; `/api/v1/...` platform APIs do not pass through this policy; Kubernetes/TCP/files are not controlled by this variable group (their policies are in Sections 6/7 and server authorization). **This policy is defense in depth, not a security boundary**: server RBAC, environment security policies (`allow_privileged`/`allow_host_mounts`/`allow_node_file_write` etc.), module gating and auditing remain authoritative; Agent policy denial reduces blast radius if the server is compromised.
- Configuration variables (names matching Matrix ENV-10; invalid config fails Agent startup fail-closed; runtime changes require restart/SIGHUP reload without dropping existing connections):

| Variable | Type/default | Effect and denial rule |
| --- | --- | --- |
| `AGENT_POLICY_MAX_BODY_BYTES` | integer, default `1048576` (1 MiB); valid range `1..67108864` (64 MiB) | Only for inspected endpoints (`POST /containers/create`, `POST /containers/{id}/exec`) request bodies: first check `Content-Length` (declared > limit rejects immediately), then stream-read at most limit+1 bytes; over limit, declared/actual mismatch, read errors (connection drop/decompression failure etc.) → **fail-closed 403** `AGENT_POLICY_DENIED`, forward no bytes to daemon. Within limit, replay the original bytes to daemon (must not alter body content/headers). Other endpoints are not buffered or limited by this value (streamed through; platform layer has its own body limits). |
| `AGENT_ALLOW_PRIVILEGED` | bool, default `false` | Only `POST /containers/create`: `HostConfig.Privileged == true` while false → 403. Missing/false allowed. Container create only; exec `Privileged`, `CapAdd` etc. uncovered (see gaps). |
| `AGENT_ALLOW_HOST_MOUNTS` | bool, default `true` | Only `POST /containers/create`: when false deny any host mount (non-empty `HostConfig.Binds` or `HostConfig.Mounts[]` with `Type=="bind"`); when true allow but still apply `AGENT_HOST_MOUNT_DENYLIST`. |
| `AGENT_HOST_MOUNT_DENYLIST` | comma-separated absolute paths; unset/empty uses default `/var/run/docker.sock,/run/docker.sock,/` | Only `POST /containers/create`: for each bind source (`source` part of each `HostConfig.Binds` entry `source:dest[:opts]`; `Source` of `HostConfig.Mounts[]` with `Type=="bind"`) after `path.Clean`: deny if equal to any entry, or (entry not `/`) is an ancestor directory of an entry (e.g. mounting `/var/run` covers `/var/run/docker.sock`); unparseable bind syntax/non-absolute source path → fail-closed deny. Lexical only; symlink-equivalent paths uncovered (gap). |
| `AGENT_EXEC_ALLOWLIST` | comma-separated executable names (basename, no `/`); default empty = check disabled | Only `POST /containers/{id}/exec`: requires `Cmd` non-empty string array; `path.Base(Cmd[0])` must equal an allowlist entry (case-sensitive). Empty/missing/non-array Cmd does not pass (when list is empty this check is disabled but `AGENT_DENY_SHELL_METACHARS` etc. still apply; missing/invalid Cmd is handled by daemon or later validation; spec requires this policy fail-closed: if allowlist enabled and Cmd invalid → deny). |
| `AGENT_DENY_SHELL_METACHARS` | bool, default `true` | Only `POST /containers/{id}/exec`: inspect every element of `Cmd` (UTF-8 strings, spaces/ordinary Unicode allowed); deny if any contains a shell metacharacter `;`, `&`, `|`, `$`, backtick, `(`, `)`, `<`, `>`, newline `\n`, CR `\r`, or NUL. When false skip this check (allowlist still applies). Heuristic defense in depth, not a shell parser; known bypass surface (quotes/backslash/globs/env expansion) not covered. |

- Inspected endpoint normalization: Agent strictly validates the request URI (rejects absolute-form/CONNECT/`*`; decodes once; rejects NUL, backslash, control chars, duplicate slashes, `.`/`..` segments, percent-encoded `/`/`\`; rejects requests where `path.Clean` differs from the original path, returning Docker-compatible `400 {"message":...}` or fail-closed `403` for policy-relevant requests); then strips at most one leading version segment `^/v[0-9]+\.[0-9]+` to get canonical path `p`: `p == "/containers/create"` uses create policy; `p` matching `^/containers/[^/]+/exec$` (single non-empty container ID/name segment) uses exec policy. Other paths (e.g. `/build`, `/services/create`, `/volumes/create`, `/networks/create`, paths beyond a `/vX.Y` prefix) are not inspected. For `POST /containers/{id}/exec`, `Cmd` and `Tty`/`Attach*` etc. are strictly decoded into a minimal structure (unknown fields ignored for new API field compatibility; `Privileged` **not inspected** to keep the legacy gap); decode/type errors → fail-closed 403 (`POLICY_DENIED`), not sent to daemon.
- Denial response and logging: any policy hit (including body over limit/unreadable/JSON decode failure/path normalization failure on a policy endpoint) returns HTTP `403`, `Content-Type: application/json`, body `{"message":"agent policy denied"}` (may include a non-sensitive rule short name diagnostic but never echoes request body/path details/internal config), plus internal headers `X-Containix-Tunnel-Error: AGENT_POLICY_DENIED` and `X-Containix-Policy-Rule: <variable name>`; also writes local structured `slog` WARN: `event=agent.policy_denied`, `rule`, `method`, `path` (canonical or redacted path only; no body/headers/credentials), `request_id` (if propagated via `X-Request-Id`). Denied requests never reach daemon; server strips internal headers and maps `403 FORBIDDEN` (server domain layer writes denial audit; Agent local logs are not audit).
- **Known uncovered gaps (keep legacy boundary; not expanded by #35)**: `/build`, `CapAdd`, `PidMode`/`IpcMode`/`NetworkMode`/`UsernsMode=host`, `Devices`, exec `Privileged`, symlink-equivalent paths, service/volume/network create, other dangerous `HostConfig` fields beyond the above, non-`POST` methods and edge cases handled by daemon on non-canonical paths. Final constraints must be server RBAC/environment security policies; this policy must not be treated as the only defense and does not promise to catch every escape.

## 10. Multi-Replica Internal Forwarding Contract (`/internal/*`)

- The entry replica performs authentication, authorization, user audit and domain validation; if the node tunnel lives on another live replica, it forwards via `replicas.internal_url` to `/internal/tunnel/{nodeId}/stream` (#78), propagating `X-Request-Id` and `X-Containix-Internal-Token`; the forwarding hop only validates the internal token and performs transport, **without repeating user authorization/audit** (ADR 0011).
- Authentication and errors (aligned with #32/#33):
  - `/internal/*` routes declare `auth=internal_token`, `rate_limit=exempt`, `audit=["none"]` in the route registry (user audit on entry).
  - When internal forwarding is disabled or `CONTAINIX_INTERNAL_TOKEN` is unconfigured (or shorter than 32 bytes), `/internal/*` returns `404 NOT_FOUND` identical to an unregistered route; with HA/internal forwarding enabled but token missing/short, startup fails closed (#38).
  - Token header fixed `X-Containix-Internal-Token`; constant-time compare; missing/invalid/malformed → `401 UNAUTHENTICATED` (no `WWW-Authenticate`, JSON envelope); never logged; no redirects; `internal_url` validated at startup (ADR 0011/security baseline).
  - Unknown node/route → `404 NOT_FOUND`; ownership changed/not held by this replica → `409 AGENT_OWNERSHIP_CONFLICT` (pre-handshake; one refresh retry below); this replica draining/not holding and no other live owner → `503 INTERNAL_FORWARD_UNAVAILABLE` or `AGENT_UNAVAILABLE` + `Retry-After: 1`; database unavailable → `503 SERVICE_UNAVAILABLE` + `Retry-After: 1`; node offline/tunnel unavailable/capability missing → `503 AGENT_UNAVAILABLE` + `Retry-After: 1`.
- Route list (v0.1.0 internal forwarding routes; additions must be registered and reviewed against the security baseline):

| Route | Method/upgrade | Purpose | Owner |
| --- | --- | --- | --- |
| `/internal/tunnel/{nodeId}/stream` | `GET` + WebSocket Upgrade (subprotocol `containix.internal.v1`) | Relay one tunnel data stream from entry replica to owner replica | #78 (protocol in this doc #35) |
| `/internal/scan/export` | `POST` | Image scan result export (existing retained item in Matrix ENV-09) | Scan domain (#103/#104 etc.) |

- `/internal/tunnel/{nodeId}/stream` details:
  - Request headers: `Authorization` not accepted; `X-Containix-Internal-Token` (required), `X-Containix-Stream-Kind` (`docker`|`kubernetes`|`files`|`tcp`, required), `X-Request-Id` (propagated), optional `X-Containix-Agent-Version` diagnostics. Owner replica validates token, path `nodeId` against its own lease/online tunnel, capability and stream quota; failures return the JSON error envelope before upgrade (`401/404/409/503`); success returns `101` echoing `containix.internal.v1` (no other subprotocol accepted).
  - Internal WebSocket binary frame: `[frame_type:1][payload]`: `0x00 DATA` (payload 1..65536 bytes carrying raw tunnel stream bytes; the first DATA must begin with a complete stream prelude `CNXS` whose kind matches `X-Containix-Stream-Kind`, which the owner validates before writing to a newly opened yamux stream), `0x01 FIN` (empty payload; propagates half-close: entry finished sending request or owner finished sending response), `0x02 RESET` (empty payload; abort both sides and cancel the yamux stream/upstream). Single message limit 64 KiB+1; text frames/unknown types → `1002`; oversize `1009`.
  - Owner replica opens a yamux stream (prelude supplied and validated from entry), copies `DATA` ↔ yamux bytes bidirectionally; on `FIN` calls `Close()` on the target stream (half-close) and continues the other direction; on `RESET` or WS close/timeout cancels the stream, closes connections and releases quota. Entry replica bridges user request/response (HTTP stream, user exec WS frames, file TLV, TCP raw bytes) to the internal stream.
  - Retry rules (ADR 0011/NF-06): when entry receives `409 AGENT_OWNERSHIP_CONFLICT` **before upgrade/any DATA sent**, it refreshes ownership from the database and retries at most once; if still conflicting/no live owner/forward unreachable, return `503 AGENT_UNAVAILABLE` or `503 INTERNAL_FORWARD_UNAVAILABLE` + `Retry-After: 1`; once upgraded and DATA sent (streaming started or side effects possible), never retry—report failure to the client directly (503 before upgrade; close code/error after). Internal forwarding requests never auto-retry non-idempotent operations.
  - Close: internal WS uses the same close codes as Section 2.4 (`4409` ownership lost/fenced, `4408` timeout, `4403`/`4401` policy/auth, `1011` internal error, `1001` drain); entry converts to external errors (HTTP mapping before upgrade; close user connection/stream after upgrade).

## 11. Error Codes, Timeout and Retry Matrix

### 11.1 Tunnel Error Codes and External Mapping

| Tunnel error code (`error.code` / `X-Containix-Tunnel-Error` / stream error) | Trigger | External/platform mapping (existing #33 codes; domain layer uses API contract) |
| --- | --- | --- |
| `INVALID_REQUEST` | Invalid handshake subprotocol/request/path/HTTP headers | `400 INVALID_REQUEST` (WS handshake protocol errors may be library plain-text 400/426) |
| `UNAUTHENTICATED` | Node credential missing/invalid/expired/revoked, mixed credentials | `401 UNAUTHENTICATED` + `WWW-Authenticate: Bearer realm="containix"` (Agent machine endpoint; no challenge on internal endpoints) |
| `FORBIDDEN` / `NODE_REVOKED` / `ENVIRONMENT_DELETED` | Valid credential but node revoked/policy denied/environment deleted (inconsistency fallback) | `403 FORBIDDEN` |
| `NOT_FOUND` | Disabled route/unknown path/unknown node | `404 NOT_FOUND` (uniform message, no data) |
| `AGENT_OWNERSHIP_CONFLICT` | Lease held by another live replica/healthy old tunnel | `409 AGENT_OWNERSHIP_CONFLICT` (internal/Agent protocol; not returned to external user APIs) |
| `AGENT_UNAVAILABLE` | No live owner/Agent offline/capability missing/stream quota exhausted/slow consumer | `503 AGENT_UNAVAILABLE` + `Retry-After: 1` |
| `INTERNAL_FORWARD_UNAVAILABLE` | Entry replica cannot reach owner replica/owner draining | `503 INTERNAL_FORWARD_UNAVAILABLE` + `Retry-After: 1` |
| `SERVICE_UNAVAILABLE` | Database unavailable/dependency unavailable | `503 SERVICE_UNAVAILABLE` + optional `Retry-After` |
| `AGENT_POLICY_DENIED` | Agent local policy denial (Docker 403) | External `403 FORBIDDEN` (no detail; dedicated domain code via #62/#92 contract review if reason display needed); Docker-compatible body stays at tunnel layer |
| `PAYLOAD_TOO_LARGE` / `BODY_TOO_LARGE` | Upload/policy body limit (policy hits handled as 403) | Node file write/upload `413 PAYLOAD_TOO_LARGE`; inline preview `413 NODE_FILE_TOO_LARGE` |
| `UPSTREAM_UNAVAILABLE` / `UPSTREAM_TIMEOUT` | Virtual host local daemon/apiserver unreachable/timeout | `503 SERVICE_UNAVAILABLE` + `Retry-After: 1` (#33 has no generic 502/504 code; domain layer may add via review) |
| `FILE_*` / `TCP_*` | File/TCP stream errors (Sections 6/7) | Mapping per those sections |
| `PROTOCOL_VERSION_UNSUPPORTED` / `MALFORMED_MESSAGE` / `MESSAGE_TOO_LARGE` / `INVALID_STREAM` | Protocol errors | Tunnel close `1002`/`1009`; Agent reconnects; operational log alert |
| `AGENT_VERSION_INCOMPATIBLE` | Outside version compatibility window | Close `1008` after register; compatibility endpoint returns `compatible=false` |
| `CAPABILITY_UNSUPPORTED` / `SERVICE_UNSUPPORTED` | Capability missing/unknown service | Capability table in Section 2.7; missing `tcp` for Helm → `503 HELM_AGENT_MODE_UNSUPPORTED` + `agent_capability_missing` |
| `OWNERSHIP_LOST` / `TOO_MANY_STREAMS` / `SLOW_CONSUMER` / `INTERNAL_ERROR` | Lease lost/concurrency/backpressure/internal error | Close `4409`/map `503 AGENT_UNAVAILABLE`/`500 INTERNAL_ERROR` (no internal detail leak) |

### 11.2 Timeout and Retry Matrix

| Stage/stream | Timeout/limit | Retry rule |
| --- | --- | --- |
| Agent→Server connect | TCP dial 10s, TLS handshake 5s, WS handshake response 10s | Failed connections back off per 2.5; never run multiple concurrent tunnels |
| Tunnel registration | `register` ≤10s (after upgrade); wait `registered` 10s | Timeout closes/reconnects; no data streams before `registered` |
| Tunnel keepalive | App heartbeat 5s/15s; WS Ping 15s/Pong 10s; yamux keepalive 15s + write timeout 10s | Any failure closes and reconnects; `4408` |
| Ownership lease | TTL 30s, renew 10s; CAS renew failure self-fences immediately | Never self-heal stale lease; close `4409` and reconnect to compete |
| Replica heartbeat (#30/#78) | Write every 5s, 15s lost | Lost replica's ownership can be taken over |
| Internal forwarding handshake | Connect/response header 10s (entry→owner) | Only `409` before DATA with refresh retry once; otherwise 503 + `Retry-After: 1` |
| Control messages | Single message ≤64 KiB; control stream idle covered by heartbeat | Protocol errors do not retry the message; drop chain and reconnect |
| yamux | AcceptBacklog 256; 64 concurrent streams; window 1 MiB; open ACK 15s; write timeout 10s | Stream failures returned per service error; session errors drop chain and reconnect |
| Docker/K8s HTTP stream | Local dial 5s, TLS 5s, response headers 30s, normal request total 5m, streaming idle 5m, write block 30s, headers 64 KiB | Pre-connect failures return errors for caller decision; **never auto-retry after request sent/possible side effects**; idempotent read-only retries handled by upper layer with backoff/caps |
| File stream | Metadata 10s, data idle 30s, write total 64 MiB, read total 4 GiB, frame 256 KiB | Never auto-retry write/delete; read retries decided by user/upper layer |
| TCP relay | Handshake 5s, connect 5s, idle 10m, write block 30s | Never auto-retry connected streams; allowlist denial not retried |
| User exec WS | Message 64 KiB, control 4 KiB, output chunks ≤32 KiB, revalidation 15s/max 30s | Live stream no replay/auto-replay; user reconnects on disconnect |
| Policy body read | At most `AGENT_POLICY_MAX_BODY_BYTES`+1; over limit/read error 403 | No retry, no partial body forwarded |

## 12. Observability, Redaction and Security Boundaries

### 12.1 Logs, Audit and Metrics

- Structured logs use `slog` JSON + `request_id` (`X-Request-Id` propagated; control/stream errors carry `node_id`, `session_id`, `stream_id`, `kind`). **Never log**: node/enrollment credential/internal token plaintext or hashes, `Authorization` headers, file content or host absolute paths, terminal stdin/stdout/stderr content, Docker/K8s request/response bodies (may contain env/secrets), policy-inspected bodies, TLS private keys. Path logs record only canonical relative paths/operation types or omit; error logs record error class and request ID, not stacks/internal addresses.
- Agent local logs are diagnostic only (policy denial WARN, connection state, reconnect reason, error class); server audit uses user/system subjects written by server domain services through the existing audit hash chain. Proposed tunnel audit event names (finalized by #66, draft): `agent.enrolled`, `agent.credential.rotated`, `agent.credential.revoked`, `agent.tunnel.connected`, `agent.tunnel.disconnected`, `agent.tunnel.auth_failed`, `agent.capabilities.updated`, `node.revoked`, `agent.policy_denied` (only server-mapped denials); audit details contain no secrets/file content/host absolute paths.
- Prometheus metrics (protected endpoint, low-cardinality labels; node_id/env_id/raw paths/error text forbidden as labels): `containix_tunnel_active_connections`, `containix_tunnel_connects_total{result}`, `containix_tunnel_disconnects_total{reason}`, `containix_tunnel_streams_open{kind}`, `containix_tunnel_stream_duration_seconds{kind,outcome}`, `containix_tunnel_heartbeat_lag_seconds`, `containix_tunnel_reconnects_total{reason}`, `containix_agent_policy_denials_total{rule}`, `containix_files_ops_total{op,outcome}`, `containix_tcp_relay_total{outcome}`. Rate-limit/denial logs contain no sensitive values.

### 12.2 Security Boundaries

- **TLS/mTLS and termination**: Agent must use `wss://`/`https://` (TLS 1.2+, verify certificate and hostname, private CA configured explicitly, `InsecureSkipVerify` forbidden); plaintext `ws://`/`http://` is allowed only for loopback hosts (`localhost`/`127.0.0.1`/`::1`) in local development; Agent fails startup for other plaintext URLs. TLS may terminate in `containix` or at a trusted reverse proxy; the proxy must support WebSocket Upgrade, pass `Authorization`/`Sec-WebSocket-Protocol`/`Host`, not buffer long connections/SSE, have idle timeout ≥60s and no total connection duration limit; proxy-to-app internal network after termination is an operational trust domain (same boundary as cookie sessions). **v1 does not require mTLS** (node credential Bearer + TLS server auth suffices; mTLS requires a new ADR and issuance/rotation mechanism); `Authorization` travels only in the HTTP header after TLS handshake, never in URLs/logs/subprotocols.
- **Credential storage**: Agent prefers `CONTAINIX_AGENT_CREDENTIAL_FILE` (draft name), requires mode `0600` (POSIX: refuse startup/reload if group/other readable, error without contents), atomic write (temp + rename); env `CONTAINIX_AGENT_TOKEN` (draft name) is an alternative with process-environment exposure caveats; supports SIGHUP/file change reload and clears old credential from memory; never written to logs, crash dumps, command-line args or metrics. Server stores only hash and display prefix (Security Baseline §1). Enrollment join token is used only for initial enrollment, shown once and not retained.
- **No shell concatenation**: server and Agent must not build shell strings from tunnel/API input; Docker/K8s APIs are forwarded as structured HTTP/JSON, terminal input only as raw byte streams/JSON `Cmd` arrays, file channel uses syscalls (`openat2`/`openat`+`O_NOFOLLOW`), TCP uses `net.Dial` directly, policy checks use JSON decoding/string scanning rather than executing a shell. Agent upgrade executor (if `CONTAINIX_UPGRADE_COMMAND` is used) comes only from local admin configuration and never interpolates tunnel input (#145/#76).
- **Untrusted input**: all control/stream meta/JSON strictly length-limited and decoded (≤64 KiB/layer; unknown fields ignored/rejected per rules); HTTP proxy rejects non-canonical targets and header injection (Go `net/http` rejects CRLF), hop-by-hop passthrough; file paths prevent escape/symlinks; TCP targets allowlisted default-deny; policy body over limit fails closed; error responses never echo internal details.
- **Idempotency and side effects**: the tunnel layer never auto-retries non-idempotent operations; ownership-change retry is single refresh only before request body sent/side effects occurred (Section 10/ADR 0011).

## 13. Test Targets and Downstream Acceptance Mapping

- This issue provides executable specification tests in `internal/tunnel/protocol` (pure Go, `CGO_ENABLED=0`, run by `mise run test`/`mise run verify`):
  - Constants: protocol version/subprotocols/capability set/timeout defaults/yamux config/close codes/stream kinds/chunk limits.
  - Control plane: 4-byte big-endian length prefix, envelope fields and Golden JSON, payload field names (including omission rules), zero length/oversize/version errors/unknown type/invalid payload/unknown top-level fields ignored/strict payload decoding.
  - Stream prelude/TCP handshake/internal frames: byte layout, magic/version/kind/flags/meta validation, length limits, Golden vectors.
  - Node file TLV: metadata/data/EOF codecs, length/type/truncation/oversize.
  - Terminal frames: binary 1-byte stream ID layout, max payload/oversize, strict control message validation (resize/exit/error), legacy resize recognition boundary (exact three fields + ranges; everything else is input).

| Acceptance area | Required assertions | Owner |
| --- | --- | --- |
| Transport/handshake | `GET /api/v1/agent/tunnel` subprotocol negotiation/echo; missing subprotocol/WS version error; Bearer credential 401 + `WWW-Authenticate` (Agent machine endpoint); mixed credentials 401; 409 ownership conflict/503 draining/DB unavailable; no extensions/compression; text frame 1003; message limit 1009; Close handshake and close codes 1000/1001/1002/1008/1009/1011/4401/4403/4408/4409 | #75/#78/#81 |
| yamux params/flow control | Config equals spec values (vs official defaults), odd/even stream IDs and roles, control stream even 2, extra Agent streams rejected, AcceptBacklog overflow RST, 64 concurrent stream limit and slow-consumer timeout, bidirectional half-close FIN, error paths without public Reset, session keepalive timeout disconnect, WebSocket message >1 MiB+12 rejected | #75/#76/#81 |
| Control plane | Control stream length prefix/64 KiB limit/invalid JSON/unknown-field rules; register→registered timeout and version/node mismatch; heartbeat 5s/15s and strictly increasing seq; capabilities snapshot/unknown ignored/missing capability no dial; drain/drain_ack and 1001; revoke reasons and 4403/4401; error.code enum | #75/#76/#77/#81 |
| Ownership/drain/reconnect | Lease TTL 30s/renew 10s CAS single holder; healthy duplicate same-replica connection 409; renew failure self-fence 4409 and cancel in-flight streams; drain stops new ops within 1s → releases lease → closes long connections; `[0,1s]` initial/exponential backoff jitter/stable reset/Retry-After lower bound; 401/403/revoke wait for credential reload; Agent full-duplex disconnect no goroutine leak | #78/#81 |
| Virtual host dialer | Docker unix/TCP/TLS target config; K8s HTTPS target; dial/TLS failure 502 synthesized body+internal headers; response header timeout 504; non-canonical path/oversize headers 400/431; normal response streaming passthrough (logs/events chunked immediate flush); Docker hijack 101/200 raw/multiplexed switch to raw bidirectional (exec start/attach) and K8s WebSocket upgrade passthrough; disconnect cleanup upstream connections | #75/#76/#92/#114/#81 |
| Node files | Prelude/TLV; list 5000 truncation and ordering; stat/read/write/mkdir/delete; 64 MiB write limit/4 GiB read limit/256 KiB chunks/1 MiB inline server limit; path rejects `..`/absolute/backslash/NUL/symlinks (openat2 or `O_NOFOLLOW` component-wise); error code mapping; disconnect cleanup handles; module/Elevation/policy/audit (server) | #142/#76/#81 |
| TCP relay | Empty allowlist default deny and exact host:port match; metadata/link-local always denied; handshake success/failure frames; connect timeout 5s/idle 10m; half-close propagation (one side EOF while other keeps writing); logs no content; Helm missing capability 503 `HELM_AGENT_MODE_UNSUPPORTED` | #76/#118/#81 |
| User exec frames | Subprotocol negotiation/no forcing old clients; binary stdin/stdout/stderr framing, direction/stream ID checks, 64 KiB limit/chunking; resize control range; exit/error/normal close sequence; legacy exact resize recognition and merged output; strict Origin/same-origin cookie; 15s/30s revalidation and 4401/4403/4408; both Docker container exec and K8s Pod exec backends; frontend terminal island browser verification | #92/#114/#148/#151/#81 |
| Proxy policy (ENV-10) | Each variable default and invalid-config startup failure; `/vX.Y` prefix normalization and non-canonical path rejection; create `Privileged` default deny/allow; bind/Mounts denylist defaults+ancestor directory+`AGENT_ALLOW_HOST_MOUNTS=false`; exec allowlist basename match; shell metachar set (default true) and toggle off; body >1 MiB/Content-Length mismatch/read error fail-closed 403 Docker-compatible body+internal headers+WARN log (no body); uncovered gaps keep legacy boundary; integration with real Agent reverse proxy | #76/#81 |
| Internal forwarding | `/internal/tunnel/{nodeId}/stream` disabled/unconfigured 404 (same as unregistered); missing/invalid token 401; non-holder 409; draining/offline 503 + Retry-After; data frames 0x00/0x01/0x02 and prelude validation; single refresh retry on 409 before DATA; no retry after DATA; streaming/half-close/cancel propagation; no duplicate user audit | #78/#81 |
| Docs and gates | This spec and ADR 0021/0022 Chinese/English mirrors, indexes and cross-references complete; `mise run docs-check` and `mise run verify` pass; no private repository names/SHAs leaked | #35 |

## 14. Open Items and Risks

- This document, ADR 0021/0022 and all new defaults are **draft, pending review**; review must confirm: yamux params (especially `StreamCloseTimeout=0`, 1 MiB window/64 concurrent stream memory tradeoff), control-plane JSON schema and version field, internal forwarding frames/route, exec frame unification vs legacy text compatibility boundary, policy defaults (`AGENT_DENY_SHELL_METACHARS=true`, `AGENT_ALLOW_HOST_MOUNTS=true`, metachar set and denylist ancestor rule), and error mapping (Agent policy denial reuses `403 FORBIDDEN` vs new domain code; upstream unreachable/timeout reuses `503 SERVICE_UNAVAILABLE` vs new domain code).
- Dependencies to be introduced and pinned by #75/#76: `github.com/coder/websocket v1.8.17` (ISC) and `github.com/hashicorp/yamux v0.1.2` (MPL-2.0); this repo currently adds no dependencies and implements no tunnel/Agent runtime.
- Behavior compatibility risks: `coder/websocket` handshake version errors return `400` + `Sec-WebSocket-Version: 13` (not RFC example 426) and `NetConn` closes text frames with `1003`, both verified against v1.8.17 source; `NetConn` disables read limit and must be reset explicitly (Section 2.3); if review requires strict 426, wrap the handshake response outside the library or change implementation.
- yamux v0.1.2 exposes no public per-stream `Reset`; stream cancellation is expressed via error frames + `Close()`/session close; half-open leaks rely on concurrency cap/timeouts/heartbeat. Future per-stream hard reset needs library upgrade/replacement evaluation and spec test updates.
- Docker older daemon behavior differences for `Upgrade: tcp` 101/200, `BasePath` version prefix strategy (Docker docs deprecate unversioned), and Kubernetes apiserver WebSocket remotecommand (v4/v5) availability need real-environment verification in #76/#92/#114/#81; older K8s versions before WebSocket exec default may need a fallback strategy or SPDY support, which is out of scope and would require a separate issue if deferred.
- Proxy policy filtering remains heuristic defense in depth; listed uncovered gaps (`/build`, `CapAdd`, host namespaces, Devices, exec `Privileged`, symlink-equivalent paths, service/volume/network create etc.) keep the legacy boundary and cannot replace server RBAC/environment security policy; docs and tests must not imply it is a security boundary.
- Memory/resource risk: worst case ~64 MiB receive window + 64 stream copy buffers per tunnel; large multi-tenant node counts need stress testing in #75/#78/#81 and possible reduction of stream count/window via token bucket (changes must sync this doc and code constants).
- Reverse proxy deployment risk: deployment/operations docs must require WebSocket Upgrade support, response buffering disabled, idle timeout ≥60s and no total connection duration limit; otherwise proxies interrupt tunnels and cause reconnect loops.
- mTLS is not enabled in v1; if compliance requires mutual certificate authentication, a new ADR, configuration and rotation mechanism are needed (node credential hash storage can coexist with TLS client certificates, but handshake flow changes).
- Node file root paths are provided by the control plane (admin-configured `environment_file_roots`); Agent trusts the authenticated control plane. An Agent-local root allowlist (defense if the control plane is compromised) would need a new configuration item and ADR; currently a documented residual risk.

## 15. Sources

- RFC 6455 The WebSocket Protocol (2011-12, checked 2026-12-25): https://www.rfc-editor.org/rfc/rfc6455.html (handshake/subprotocol/control frames/closing handshake/close codes/reconnect backoff §4.2.2, §5.5, §7.1–7.4, §11).
- RFC 9110 HTTP Semantics (checked 2026-12-25): https://www.rfc-editor.org/rfc/rfc9110.html (hop-by-hop headers, Upgrade, status semantics).
- RFC 8259 JSON (checked 2026-12-25): https://www.rfc-editor.org/rfc/rfc8259.html.
- `github.com/coder/websocket` v1.8.17 (pkg.go.dev published 2026-12-18, checked 2026-12-25 README/docs and v1.8.17 source `accept.go`/`netconn.go`): https://pkg.go.dev/github.com/coder/websocket · https://github.com/coder/websocket/tree/v1.8.17 (`Accept` default same-origin checks, default read limit 32768, `NetConn` sets `ReadLimit=-1` and unexpected message type `StatusUnsupportedData=1003`, `Close` 5s handshake/123-byte reason, `CloseStatus`, etc.).
- `github.com/hashicorp/yamux` v0.1.2 (2024-09-06, checked 2026-12-25 docs, `spec.md`, `mux.go`/`session.go`/`stream.go`/`const.go`): https://pkg.go.dev/github.com/hashicorp/yamux · https://github.com/hashicorp/yamux/tree/v0.1.2 (`DefaultConfig` defaults, `VerifyConfig`, 12-byte header and flow control, `Stream.Close` half-close/FIN, no public `Reset`, RST generation conditions, keepalive and `ConnectionWriteTimeout`, `StreamCloseTimeout` forced RST behavior).
- Docker Engine API v1.47 OpenAPI/Swagger (downloaded/checked 2026-12-25): https://docs.docker.com/reference/api/engine/version/v1.47.yaml · https://docs.docker.com/reference/api/engine/version/v1.47/ (API error body `{"message":...}`, version prefix/unversioned deprecation, `ExecConfig`/`ExecStart`/`ExecResize`, attach/exec hijack and `application/vnd.docker.raw-stream`/`multiplexed-stream` 8-byte stream header, events stream).
- Docker Engine API v1.57 documentation pages (checked 2026-12-25): https://docs.docker.com/reference/api/engine/version/v1.57/ (Errors), https://docs.docker.com/reference/api/engine/version/v1.57/operations/ContainerExec/, https://docs.docker.com/reference/api/engine/version/v1.57/operations/ContainerAttach/, https://docs.docker.com/reference/api/engine/version-history/ (attach/start/logs Content-Type and hijack notes).
- Kubernetes `client-go` / `apimachinery` v1.35.0 remotecommand source (checked 2026-12-25): https://github.com/kubernetes/kubernetes/blob/v1.35.0/staging/src/k8s.io/client-go/tools/remotecommand/websocket.go · https://github.com/kubernetes/kubernetes/blob/v1.35.0/staging/src/k8s.io/apimachinery/pkg/util/remotecommand/constants.go (`v4.channel.k8s.io`/`v5.channel.k8s.io`, stream IDs 0/1/2/3/4/255, WebSocket executor defaults to V5).
- Go 1.27.5 standard library docs (local `go doc` checked 2026-12-25): `net/http/httputil.ReverseProxy` (`FlushInterval` streaming flush/`Rewrite`/`ModifyResponse`/`ErrorHandler`), `net/http.Response` (101 `Body` implements `io.Writer`, Go 1.12+), `net/http.Hijacker`, `net/http.Transport` timeout fields.
- Linux `openat2(2)` (`RESOLVE_BENEATH`/`RESOLVE_NO_SYMLINKS`): https://man7.org/linux/man-pages/man2/openat2.2.html; [Authentication, Authorization and Security Baseline](./security-baseline.md) §7.
- Related records: [ADR 0011](../adr/0011-agent-ownership-forwarding-drain.md), [ADR 0016](../adr/0016-authentication-sessions-and-api-keys.md), [ADR 0018](../adr/0018-transport-content-and-security-headers.md), [ADR 0019](../adr/0019-api-contract-and-route-conventions.md), [ADR 0021](../adr/0021-agent-tunnel-protocol-v1.md), [ADR 0022](../adr/0022-agent-runtime-policy-and-version-compatibility.md), [Feature–Page–API Matrix](./feature-page-api-matrix.md), [Non-Functional Decision Table](./non-functional-decisions.md), [Data Model](../data-model.md).

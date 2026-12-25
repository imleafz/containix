# Non-Functional Capability Decision Table (Draft)

[简体中文](../../zh-CN/specs/non-functional-decisions.md)

> Status: **draft, pending review** (issue #30). This document records executable decisions in the target mode; it does not mean any capability has been implemented or reviewed.
>
> Relationship: product scope is in the [product specification](../spec.md); capability surfaces and compatibility dispositions are in the [Feature–Page–API Alignment Matrix](./feature-page-api-matrix.md); the architecture overview is in [Architecture](../architecture.md); data invariants are in [Data Model](../data-model.md); deployment and operations are in [Deployment](../deployment.md)/[Operations](../operations.md). Rationale and alternatives are recorded in [ADR 0006–0015](../adr/README.md); schema table/column/index shapes are finalized by #31 (see [Data Model](../data-model.md)), the error envelope/error-code set by #33, authentication and rate-limit bucket values drafted by #32 (see the [Security Baseline](./security-baseline.md) and [ADR 0016–0018](../adr/README.md)), and config aggregation by #36/#38.

## 1. Decision Summary

| ID | Domain | Defaults and rule summary | Failure semantics | Acceptance and test location | ADR |
| --- | --- | --- | --- | --- | --- |
| NF-01 | Multi-replica / HA topology | Default single-process SQLite + `ROLE=all`; multi-replica uses PostgreSQL + shared `STORAGE_DIR` + internal forwarding plane; API replicas need no sticky sessions; the database is the source of truth | Any HA/multi-process signal with SQLite fails closed at startup; unavailable PG or invalid config fails startup; runtime database failure returns 503/ends streams without falling back to local state | `U` `IT`: `internal/config` startup-matrix unit tests, `internal/ha` two-replica integration (#78/#81); `mise run test`, `mise run test-integration` | [0006](../adr/0006-multi-replica-ha.md) |
| NF-02 | PostgreSQL leader election and database leases | Database lease table + monotonic `term` fencing; leader TTL 30s / renew 10s; replica heartbeat 5s / liveness threshold 15s; only `worker`/`all` candidates | Singleton maintenance pauses without a leader (no duplicate execution); failed renewal self-fences and stops side effects immediately; no Redis/etcd/file locks | `U` `DB` `IT`: `internal/store` lease CAS and expiry takeover, `internal/ha` two-replica failover; `mise run test`, `mise run test-integration` | [0007](../adr/0007-postgres-leader-election.md) |
| NF-03 | SQLite single process and fail-closed | Only `DB_DRIVER=sqlite` + `ROLE=all` + no HA signal; `DATA_DIR` must be a local filesystem; exclusive lock file blocks a second process on the same directory; WAL + `busy_timeout=5000` + `synchronous=FULL` | Split roles, HA signals, internal forwarding config or a second process fail closed at startup (non-zero exit, no listener); runtime paths needing cross-process primitives are unsupported and never pretend to be multi-replica | `U`: `internal/config` config matrix and lock-conflict tests; `DB`: SQLite temp-file database; `mise run test` | [0008](../adr/0008-sqlite-fail-closed.md) |
| NF-04 | Transactional outbox and LISTEN/NOTIFY | Domain state and outbox row commit in one transaction; global monotonic `seq`; PG `LISTEN/NOTIFY` is only a post-commit wake-up hint with polling fallback (default 2s); SQLite uses in-process broadcast; default retention 24h | Failed write transaction rolls back the event; failed `NOTIFY` never affects a committed mutation (polling catches up); oversized payload (default 64 KiB) is rejected; database unavailable produces no in-memory fake events | `U` `DB` `IT`: `internal/events` transaction atomicity, LISTEN reconnect, polling fallback and retention watermark; `mise run test`, `mise run test-integration` | [0009](../adr/0009-outbox-and-listen-notify.md) |
| NF-05 | SSE cursor and reconnect replay | `/api/v1/events/stream` `id:` is an opaque monotonic cursor (currently decimal `seq`); `Last-Event-ID` first, then `?cursor=`, otherwise start at the current head; truncation sends `reset` first | Unauthenticated/unauthorized 401/403 closes; a cursor below the retention watermark or ahead of head receives `reset` with the current head as the new baseline; database interruption ends the stream and the client reconnects; slow consumers (256 buffer) are disconnected and reconnect | `U` `DB` `IT` `E2E`: `internal/events` cursor/filter/heartbeat/reconnect, browser activity-center reconnect; `mise run test`, `mise run test-integration`, `mise run test-e2e` | [0010](../adr/0010-sse-cursor-and-reconnect.md) |
| NF-06 | Agent ownership leases, internal forwarding and draining | One owner per node in `agent_ownership`; lease TTL 30s / renew 10s; `/internal/*` uses a shared service token; on ownership change 409 refresh and retry at most once; drain stops new operations, releases leases and closes in-flight long connections | Lease loss/failed renewal immediately stops forwarding and closes the tunnel; missing owner or missing/invalid token fails closed (401/403/503); when internal forwarding is not enabled, `/internal/*` returns 404; no retry after streaming started or side effects became ambiguous; never fall back to direct Agent connection | `U` `DB` `IT`: `internal/tunnel` ownership CAS/single retry/internal token, real two-replica + Agent drain and failover (#78/#81); `mise run test`, `mise run test-integration` | [0011](../adr/0011-agent-ownership-forwarding-drain.md) |
| NF-07 | Rate-limit scope and failure semantics | Per-replica in-memory token buckets, no database; separate auth/credential tiers (default IP 20/min burst 20, account 10/min burst 10), default API 300/min burst 60, `utils/git-test` fixed 10/min; probes, SSE/WS/log streams and `/internal/*` exempt | Over limit `429 RATE_LIMIT_EXCEEDED` + `Retry-After`; limiter internal errors fail open with logs/metrics; authentication/authorization remain fail-closed; multi-replica does not guarantee an exact global quota | `U` `IT` `C`: `internal/httpx`/`internal/ratelimit` bucket algorithm, key composition, exemptions and 429 tests; `mise run test`, `mise run test-integration` | [0012](../adr/0012-rate-limit-scope.md) |
| NF-08 | Audit hash chain and tamper-evidence anchors | Each replica start creates an independent chain; row hashes chained with SHA-256; anchors use HMAC-SHA256 + `key_id` rotation; leader seals every 5 minutes or 100 rows per chain; retention cleanup writes a signed `prune` marker before deleting rows | Mandatory audit write failure rolls back the business transaction (fail-closed); without a signing key `enabled=false` and verify returns 403 `FEATURE_DISABLED`; unknown `key_id` fails verification; whole-tail deletion and HMAC symmetry are known boundaries | `U` `DB` `IT`: `internal/audit` chain/anchor/prune/rotation tests, tamper-detection integration; `mise run test`, `mise run test-integration` | [0013](../adr/0013-audit-hash-chain.md) |
| NF-09 | Shared storage and readiness write probe | Default `STORAGE_DIR=<DATA_DIR>/storage`; with an HA signal it must be explicitly set to an absolute path and must not be the same path as the default `<DATA_DIR>/storage`; persistent files are written to a temp file + atomic rename before committing the database reference; `/ready` write probe cached 5s | Detectable mismatch (HA/multi-process + default/relative path) fails closed at startup; unwritable directory fails startup; runtime probe failure makes `/ready` 503; sharedness cannot be verified in-process and relies on the shared volume and operator configuration | `U` `IT`: `internal/storage` path decision/atomic write/probe, `internal/config` fail-closed combinations; `mise run test`, `mise run test-integration` | [0014](../adr/0014-shared-storage.md) |
| NF-10 | Task queue and worker lifecycle | Database task table; states `queued/running/succeeded/failed/canceled`; PG `FOR UPDATE SKIP LOCKED` claiming, lease 60s / heartbeat 20s; default max 3 attempts, exponential backoff starting 2s capped at 5m; SQLite single-process transaction claiming; only `worker`/`all` consume tasks | Claim/database failure never uses a local queue; after fenced lease loss the old worker must not write results; shutdown stops claiming, finishes within 30s grace or requeues; cancel execution at deadline and requeue when below attempt cap; at-least-once delivery requires idempotent handlers | `U` `DB` `IT`: `internal/worker` state machine/backoff/fencing/drain, PG concurrent claiming and SQLite startup recovery; `mise run test`, `mise run test-integration` | [0015](../adr/0015-task-queue-worker-lifecycle.md) |

## 2. Shared Configuration and Defaults

The configuration names and defaults below fix semantics in #30; #36/#38 aggregate and implement them. If downstream renames a key, the semantics and defaults must stay unchanged and this document and the ADRs must be updated together.

| Config / constant | Default | Constraints and notes |
| --- | --- | --- |
| `CONTAINIX_ROLE` | `all` | `api`, `worker`, `all`; invalid values fail closed at startup |
| `CONTAINIX_DB_DRIVER` | `sqlite` | `sqlite`, `postgres`; never auto-downgrades/falls back |
| `CONTAINIX_DATABASE_URL` | empty | Required for `postgres`; non-empty with `sqlite` fails closed at startup (avoid ambiguity) |
| `CONTAINIX_DATA_DIR` | `.tmp/data` (production recommends `/data`) | Local data directory: SQLite DB/WAL/lock files and local temp files; network filesystems are forbidden in SQLite mode |
| `CONTAINIX_STORAGE_DIR` | `<DATA_DIR>/storage` | Shared file root; with an HA signal it must be explicitly set to an absolute path not equal to the default `<DATA_DIR>/storage` |
| `CONTAINIX_HA_ENABLED` | `false` | Explicit multi-process/multi-replica declaration; combining it with SQLite fails closed at startup |
| `CONTAINIX_INTERNAL_URL` | empty | Peer-reachable base URL (`http(s)://host:port`) of this replica; non-empty is an HA signal; required when `HA_ENABLED=true` and the role is `api`/`all` |
| `CONTAINIX_INTERNAL_TOKEN` | empty | Internal service token (at least 32 random bytes); non-empty is an HA signal; required when HA or internal forwarding is enabled; when empty `/internal/*` returns 404 |
| `CONTAINIX_SHUTDOWN_TIMEOUT` | `30s` | Graceful drain deadline for HTTP requests, worker tasks and streaming connections |
| `CONTAINIX_EVENT_RETENTION` | `24h` | Event outbox retention window; allowed range 1h..7d; invalid values fail closed at startup |
| `/ready` write-probe cache | `5s` | Probe timeout 2s; failure returns 503 without leaking host absolute paths |
| Replica heartbeat | every `5s`, liveness threshold `15s` | `replicas` table, uses database time (SQLite single process uses local clock) |
| Leader lease | TTL `30s`, renew `10s` | Only `worker`/`all` candidates |
| Agent ownership lease | TTL `30s`, renew `10s` | `agent_ownership`, one holder per node |
| Task lease | TTL `60s`, heartbeat `20s` | Renewal failure or reaching local lease deadline self-cancels; max 3 attempts |
| Task backoff | base `2s`, exponential ×2, cap `5m`, ±20% jitter | Only retryable errors requeue; permanent errors fail terminally |
| SSE heartbeat / retry hint | `: ping` every `15s`; `retry: 3000` | Heartbeat comments do not advance the cursor |
| SSE authorization revalidation | On each 15s heartbeat, at latest within `30s` | Revoked session/permission sends `reset` (`auth_changed`) then closes |
| Outbox polling fallback | `2s` (PG); SQLite in-process immediate broadcast | LISTEN reconnect backoff `1s..30s` |
| Event payload cap | `64 KiB` | Oversized writes rejected; reference large objects by ID |
| Audit sealing | Every `5 minutes` or `100 rows` per chain, whichever first | Seal before stepping down on shutdown; signing key at least 32 bytes; disabled when unset |
| Default rate-limit tiers | Auth IP `20/min` burst `20`; auth account `10/min` burst `10`; API default `300/min` burst `60`; `POST /api/v1/utils/git-test` `10/min` burst `10` | #32 reviewed and kept these values, adding the auth endpoint set and key dimensions (see [Security Baseline](./security-baseline.md) Section 9); scope, exemptions, local scope and failure semantics must not change; changes must update the Security Baseline, this document and ADR 0012 |

**HA / multi-process signal** definition: `CONTAINIX_HA_ENABLED=true`, or non-empty `CONTAINIX_INTERNAL_URL`, or non-empty `CONTAINIX_INTERNAL_TOKEN`, or `CONTAINIX_ROLE` being `api`/`worker` (split processes). Any true condition triggers the fail-closed checks in ADR 0006/0008/0014.

## 3. Executable Specifications by Domain

### 3.1 NF-01 Multi-Replica and HA Topology

- The default is single-process SQLite, `ROLE=all`, local data directory and default storage directory; no HA guarantee.
- Multi-replica requires PostgreSQL + `CONTAINIX_HA_ENABLED=true` + shared `STORAGE_DIR` + internal forwarding token; `api` replicas need no sticky sessions and any replica can serve a request.
- Role semantics: `api` only serves HTTP (pages, JSON API, SSE/WS, Agent tunnel, `/internal/*`) and neither claims background tasks nor competes for leadership; `worker` serves no user HTTP entry point (admin/health listeners are finalized by #36), consumes tasks and competes for leadership; `all` does both.
- The only sources of truth are the database and shared storage; in-process caches may only be bounded, non-authoritative optimizations; cross-replica cache invalidation relies on outbox hints or short TTLs.
- Failover targets: after API replica loss clients reconnect to any replica; SSE resumes by cursor; Agents reconnect after lease release or expiry; worker tasks are recovered after lease expiry; leader singleton maintenance takes over within the lease TTL.
- Topology boundary: no new dependencies such as Redis/etcd/message brokers; exact global rate limiting across replicas is delegated to the ingress reverse proxy (see ADR 0012).

### 3.2 NF-02 PostgreSQL Leader Election and Database Leases

- Use a database lease table (`leader_leases`, columns defined in the [Data Model](../data-model.md)) with a monotonic `term` fence; acquire/renew/release all use atomic conditional updates on `(name, holder_id, term)`.
- Default TTL 30s, renew 10s; only replicas with role `worker`/`all` and a live heartbeat (not expired, not `draining`/`left`) are candidates.
- Leader responsibilities: singleton maintenance tasks (for example event/task retention cleanup, stale replica GC, periodic audit sealing, task lease recovery); singleton side effects must carry/verify `term` or be idempotent, and stop immediately on failed renewal.
- Without a leader, maintenance pauses and records metrics/logs; pausing is preferred over duplicate execution. Leadership is never decided via file locks, in-process flags or external coordinators.
- SQLite single-process mode uses the current process as the sole maintainer without creating/competing for multi-replica leases; startup fails closed when any HA signal exists.

### 3.3 NF-03 SQLite Single Process and Fail-Closed

- Startup validation order: role must be `all`; no HA/multi-process signal may exist; `CONTAINIX_DATABASE_URL` must be empty; acquiring the exclusive lock on `<DATA_DIR>/containix.lock` (`LOCK_EX|LOCK_NB`) and failing exits; ensure the data directory exists.
- After opening the database, `journal_mode=WAL` must return `wal` or startup fails closed; set `busy_timeout=5000`, `foreign_keys=ON`, `synchronous=FULL`; keep write transactions short and use `BEGIN IMMEDIATE` for read-modify-write to avoid upgrade deadlocks.
- `DATA_DIR` must be on a local filesystem; WAL does not work on network filesystems, and docs/deployment checks must state this explicitly.
- Single-process semantics: outbox uses in-process broadcast (rows still persist for SSE replay and restart recovery); tasks use single-process transactional claiming; the leader is this process; `/internal/*` returns 404.
- On startup, reclaim/adopt leases left by the previous process in this data directory (`agent_ownership`, task `running` rows and similar, per ADR 0011/0015); leases of the previous instance must not be treated as another active replica.
- Any runtime path requiring cross-process primitives (forwarding to a peer, distributed rate limiting, etc.) must return an explicit error or be disabled by config; silently degrading to "best-effort multi-replica" is forbidden.

### 3.4 NF-04 Transactional Outbox and LISTEN/NOTIFY

- Domain state changes and outbox rows commit in the same database transaction; rollback means no event; after commit the event is immediately visible to polling.
- An outbox row has at least: globally monotonic `seq` (gaps from rollbacks are allowed), UUIDv7 `id`, topic/type, optional `env_id` pre-filter hint, redacted JSON payload, created time and expiry; payload cap 64 KiB; secrets/plaintext credentials are forbidden.
- Permission hints in event payloads are not authorization facts; delivery filters by the connection user's current database facts (environment visibility + object ownership).
- PostgreSQL: after the mutation commits, best-effort `pg_notify('containix_events', '<seq>')` (or an equivalent short connection/transaction); notifications are wake-up hints only and never decide business transaction success; each replica keeps a dedicated LISTEN connection reconnecting with exponential backoff 1s..30s; a 2s poll loop always runs regardless of notifications.
- SQLite: broadcast in-process after commit; still read events from the outbox by `seq` to support replay and cursor semantics.
- Retention cleanup: default 24h (`CONTAINIX_EVENT_RETENTION`); the cleanup transaction deletes expired rows and monotonically advances the `pruned_through_seq` watermark; SSE uses it to detect truncated cursors.
- Audit forwarding and notification delivery each use their own outbox/delivery tables (AUD-03/NTF-02), decoupled from the event outbox so slow consumers/retries cannot block the event stream or audit write path.
- At-least-once delivery: consumers dedupe by event `id`/`seq`; slow subscribers have a default buffer of 256 events and are disconnected on overflow, relying on cursor reconnect.

### 3.5 NF-05 SSE Cursor and Reconnect Replay

- The resumable event stream is `/api/v1/events/stream` (JSON events and HTML fragment streams share cursor and `id:` semantics; fragment details are finalized by #34/#45). Data-plane streams such as container/Pod logs, exec and Docker events are live streams and do not reuse the outbox cursor; reconnect does not replay lost bytes.
- The cursor is an opaque string to clients; it is currently encoded as the decimal outbox global `seq`; every data event must set the SSE `id:` to that cursor.
- Cursor source precedence when connecting: non-empty `Last-Event-ID` header > `?cursor=` query parameter > no cursor (start at the current outbox head without replaying history); malformed values return 400.
- Resume decisions use the `pruned_through_seq` watermark:
  - Cursor `< pruned_through_seq`: history has been pruned; first send `event: reset` (`reason=cursor_expired` with `oldest_retained` and `latest`), then continue with the current head as the new baseline; the client must clear incremental local state and refetch authoritative snapshots.
  - Cursor `> latest`: send `reset` (`reason=cursor_ahead`) with `latest` as the new baseline.
  - Other valid cursors: replay authorized events with `seq > cursor` in ascending order, then switch seamlessly to live tailing; replay-to-live handoff dedupes by last sent `seq`; no duplicates or skipped sequence numbers within one connection (database gaps excepted).
- The `reset` event itself carries the new baseline in `id:` so browsers update `lastEventId`; heartbeats are comment lines `: ping` that do not advance the cursor; the stream starts with `retry: 3000`.
- Authentication/authorization: authenticate/authorize before establishing the stream (failure returns 401/403 without an event stream); filter each event by current database facts; while connected, revalidate session and permissions on each heartbeat (15s, at latest 30s); on revocation send `reset` (`reason=auth_changed`) and close, delivering no further events.
- Backpressure: each connection has a bounded queue defaulting to 256 events; overflow closes the connection without skipping events; clients reconnect with the last cursor; silently dropping events and resuming at an arbitrary point is forbidden.
- Replay outside the retention window is impossible; after `reset` or reconnect the client must be able to refetch page/API snapshots.

### 3.6 NF-06 Agent Ownership Leases, Internal Forwarding and Draining

- `agent_ownership` is keyed by node and records the owning replica, lease identifier/fence, acquire/renew/expiry times; at most one valid holder exists per node at a time. Default TTL 30s, renew 10s.
- Agent tunnels are established and held only by the `api`/`all` replica holding the lease; the lease is renewed while connected. A new connection must not steal an unexpired lease and receives a stable conflict response (409 or 503 + `Retry-After`, finalized by #33); the Agent retries with backoff; takeover is allowed after the owner is marked `draining`/`left` or the lease expires.
- On failed renewal, fence mismatch or loss of database connectivity, the holder must immediately self-fence: stop new forwarding, cancel in-flight proxied operations and close the tunnel; it must not keep serving under the old lease.
- The replica registry (`replicas`) records instance ID, role, `internal_url` and heartbeat state; every replica heartbeats every 5s and is considered lost after 15s without update. Ownership routing only selects live holders with `state=active`.
- Internal forwarding: the entry replica performs authentication, authorization and audit recording for the original request; if the Agent tunnel is on another live replica, it forwards through that replica's `internal_url` to `/internal/*`, propagating identity/analysis context and request ID; the forwarding hop trusts only the internal token and performs transport without repeating user authorization or duplicate user audit.
- Internal token: `/internal/*` validates `CONTAINIX_INTERNAL_TOKEN` (constant-time comparison, never logged); when internal forwarding is not enabled, `/internal/*` returns 404; HA enabled or internal forwarding configured with a missing/too-short token fails closed at startup; invalid/missing tokens return 401/403.
- Ownership-change retry: a holder that no longer owns the lease returns 409 ownership conflict before executing side effects; the entry replica refreshes ownership from the database and retries at most once, only if the request body was not sent/side effects had not occurred, or the failure was definitely before connection. Once streaming started or the outcome is ambiguous, do not retry; return a stable 502/503 code (finalized by #33) and let the client decide.
- No live owner, Agent offline or unreachable internal forwarding: fail closed with 503 (code finalized by #33); bypassing the lease to dial the Agent directly or falling back to a stale owner is forbidden.
- Drain (SIGINT/SIGTERM): within 1s mark the replica `draining` and stop accepting new user connections/internal forwards; release the leader lease if held; stop claiming new tasks; close long-lived SSE/WS/log connections; stop new tunnel operations, close this replica's Agent tunnels and release ownership leases after closing (Agents reconnect to healthy replicas promptly); wait for non-tunnel in-flight requests and worker tasks up to `CONTAINIX_SHUTDOWN_TIMEOUT` (default 30s), then force-cancel and exit; if the database is unavailable, close locally and rely on lease TTL expiry.
- Abnormal exit: heartbeat and leases expire per their TTLs, the leader takes over, Agents reconnect and acquire leases, SSE clients reconnect and resume, tasks are recovered; no manual intervention required.

### 3.7 NF-07 Rate-Limit Scope and Failure Semantics

- Accounting location: per-replica in-process in-memory token buckets, never written to the database and never coordinated across replicas; process restart resets state; the actual multi-replica global quota is roughly single-replica config × active replicas (with time-window skew); exact global quotas must be layered at the ingress reverse proxy/gateway. Do not introduce Redis/etcd/PostgreSQL counter tables for this.
- Accounting scope:
  - Authentication/credential endpoints (Web and API login/registration/MFA verification/password reset and change/SSO callbacks and exchange, etc.) use separate tiers counted on two dimensions: client IP and target account/identifier (defaults 20/min burst 20 and 10/min burst 10).
  - All non-exempt `/api/v1` routes use the default API tier, keyed by authenticated principal (session/API Key ID), or by client IP when unauthenticated (default 300/min burst 60).
  - `POST /api/v1/utils/git-test` uses a separate fixed tier of 10/min (TOOL-01).
  - Exempt (not counted): `/health`, `/ready`, `/metrics`, `/internal/*`, SSE/WS and log-stream endpoints (neither connection upgrades nor messages count); Web read-only pages and static assets are not counted by the application limiter.
- Keys and memory: use principal ID/hashes or trusted-proxy-resolved client IP; plaintext API keys/tokens must never be keys; idle buckets expire after 10 minutes, max 100k buckets per replica, overflow evicts by LRU and records a metric.
- Response: over limit returns `429`, stable error code `RATE_LIMIT_EXCEEDED`, and an integer-seconds `Retry-After` (≥1); limiter rejections do not write audit logs (avoid audit flooding), only structured logs and metrics; authentication failures are still audited per AUD-01.
- Failure semantics: the limiter is DoS mitigation, not an authorization boundary; its internal failures (state errors/eviction failures, etc.) fail open with warning/metrics and the request proceeds through authentication/authorization (still fail-closed); over-limit requests themselves are rejected (fail-closed 429).
- #32 reviewed and kept the default tiers (auth IP 20/min burst 20, account 10/min burst 10, API 300/min burst 60, tool endpoint 10/min burst 10) and added the auth endpoint set and account-dimension key; scope, exemptions, local scope and failure semantics must not change; changes must update the [Security Baseline](./security-baseline.md), this document and ADR 0012.

### 3.8 NF-08 Audit Hash Chain and Tamper-Evidence Anchors

- Chain model: each server instance registers an independent audit chain (`chain_id`) at startup and appends from `chain_seq` 1; at least `chain_id`, `chain_seq`, `prev_hash`, `row_hash`; row hash is SHA-256 over canonical serialization of the row content concatenated with `prev_hash`; genesis predecessor is all-zero hash. A single writer per replica serializes appends within its chain.
- Anchors: the leader periodically seals unanchored segments of each chain, default every 5 minutes or 100 rows per chain (whichever first); an anchor covers contiguous `from_seq..to_seq` and records `head_hash`, `key_id`, HMAC-SHA256 `mac` and the previous anchor's MAC (to detect anchor deletion/reordering); seal before stepping down on shutdown.
- Keys and rotation: signing keys come from config/keyring (exact variables and CryptoSuite seam finalized by #37), at least 32 random bytes; HMAC input includes `key_id` and uses the active key; old keys remain available to verify historical anchors; anchors with unknown `key_id` fail verification/unverifiable (never pass); keys never appear in logs/APIs/audit rows. When no signing key is configured: no anchors, `GET /audit/attestation` reports `enabled=false`, `POST /audit/attestation/verify` returns 403 `FEATURE_DISABLED`.
- Retention deletion: the cleanup transaction must write a signed `kind=prune` marker for the deleted segment (chain, pruned-through sequence and boundary hash) and advance the chain's pruned watermark before deleting expired audit rows; gaps covered by `prune` are legitimate deletions during verification. Cleanup runs only as a singleton (leader or task-queue lease) and writes forced audit `audit.retention_applied`.
- Verification endpoints: `GET /audit/attestation` returns enabled state, active/historical `key_id` (identifiers only), per-chain summaries (first/last sequence, anchored-through, pruned-through, unanchored tail length) and known limits; `POST /audit/attestation/verify` verifies retained row hashes, chain order, anchor MACs and contiguous coverage, and `prune` markers; by default it verifies all retained data, range parameters may be finalized by #33; returns `valid`, per-chain results and first failure position without leaking sensitive values.
- Write failure semantics: audit rows for mutating operations commit in the same transaction as the business change; failure rolls back the whole transaction (fail-closed); standalone security events such as authentication/denials are written synchronously, and write failure returns 503 and logs an error rather than silently succeeding.
- Known boundaries: local anchors detect row tampering, missing rows, broken chains, missing/reordered anchors; they cannot detect deletion of the entire tail (unanchored tail or with its anchors); HMAC is symmetric authentication, so anyone who can verify can also forge; third-party independent verification/external append-only witnessing requires a separate ADR.

### 3.9 NF-09 Shared Storage

- Objects in `STORAGE_DIR` are persistent file artifacts any replica may read (brand logo/login background, avatars, audit export artifacts and cross-replica task attachments, etc.); database metadata stores relative object keys, never host absolute paths.
- The default `<DATA_DIR>/storage` is only valid in single-process mode. With an HA/multi-process signal: `STORAGE_DIR` must be explicitly set to an absolute path that is not the same path as the default `<DATA_DIR>/storage` (compared after abs/clean); unset, relative or same-as-default fails closed at startup. When another path is explicitly configured, sharedness cannot be verified in-process and relies on the operator-provided shared volume (for example NFS/PVC RWX) and the `/ready` write probe.
- Startup verifies the storage directory can be created and written, failing closed (no listener) on failure; `DATA_DIR` stays on a local filesystem; SQLite database/WAL/lock must never be placed on shared/network filesystems.
- Write ordering: unique object key written to a same-directory temp file → fsync → atomic `rename` → database transaction commits the reference; if the database commit fails, best-effort delete the orphan file; reads locate by database reference and missing files return a stable 404/error with logging (public brand reads must not leak paths). Concurrent uploads use unique keys to avoid clobbering.
- `/ready` write probe: write a unique probe file in `STORAGE_DIR`, fsync, read back and verify, then delete; timeout 2s, result cached 5s; failure returns 503 without leaking internal paths; `/health` remains liveness-only (200).
- Failure semantics: detectable mismatch/unwritable fails closed; runtime probe failure rejects readiness (503); undetectable sharedness mismatch is a documented risk and not claimed provable in-process, covered by deployment checks and operations procedures.
- Backup: database and `STORAGE_DIR` must be backed up/restored together; SQLite requires stopping the service and copying the data directory including WAL/lock; PostgreSQL uses native backups plus synchronized shared-storage backup.

### 3.10 NF-10 Task Queue and Worker Lifecycle

- Tasks persist in the database task table (`tasks`, columns defined in the [Data Model](../data-model.md)); states `queued → running → succeeded | failed | canceled`, and an unclaimed `queued` task may transition directly to `canceled`; terminal states are irreversible; retryable failures return to `queued` and increment attempts; default max 3 attempts (including the first), backoff base 2s, exponential ×2, cap 5m, ±20% jitter; permanent errors go directly to `failed`.
- Enqueue: task creation commits in the same transaction as the domain state change that triggered it; failure rolls back the whole transaction (fail-closed); an optional unique idempotency key is supported, with duplicate enqueue returning the existing task snapshot (semantics finalized by #33); no local in-memory queue.
- Claim and fencing: PostgreSQL claims ready tasks with `SELECT ... FOR UPDATE SKIP LOCKED` in a short transaction, writing owner, `lease_id` (fence), `lease_expires_at=now+60s` and incrementing `attempts=attempts+1`; heartbeat renews every 20s while running; all progress/result/state updates are conditional on `(id, lease_owner, lease_id)`, and an old holder affecting 0 rows fails and stops. A worker that reaches its local lease deadline without renewal must self-cancel its context.
- SQLite single process: `BEGIN IMMEDIATE` + in-process mutex claiming, no `SKIP LOCKED`; on startup recover `running` rows left by the previous instance in this data directory (attempts already counted; requeue if below cap, otherwise `failed` with a code such as `worker_crash`); the single-process lock guarantees no concurrent owner.
- Recovery: the leader every 10s (and on startup) recovers `running` tasks with expired leases: requeue if below max attempts, otherwise `failed` (for example `lease_expired`); recovery uses conditional updates to avoid duplicate concurrent recovery.
- Cancellation: an unclaimed `queued` task may be canceled directly to `canceled` by the user; for a running task, user cancellation writes a cancel-request marker, the worker observes it on heartbeat/checkpoints and cancels cooperatively, ending `canceled`; operations that cannot be canceled stop at the next checkpoint; shutdown-induced cancellation is not a user cancellation and requeues (if below cap).
- Worker lifecycle: only `worker`/`all` claim tasks; start registers replica heartbeat; on SIGINT/SIGTERM immediately stop claiming new tasks and mark `draining`, keep heartbeating running tasks until completion or `CONTAINIX_SHUTDOWN_TIMEOUT` (default 30s); at deadline cancel execution and requeue unfinished tasks when below the attempt cap, releasing leases; forced process exit is covered by lease expiry. Leader/singleton maintenance duties follow ADR 0007; `api` executes no tasks.
- Delivery semantics: at least once; handlers must be idempotent or checkpoint-resumable; progress and terminal events are written to the outbox in the same transaction (activity center); terminal tasks are retained 7 days by default before cleanup (retention may be overridden by domain).
- Failure semantics: when the database is unavailable, neither claim nor fall back to a local queue; reconnect with backoff; enqueue failure returns an error to the caller; after lease loss the old worker must not write state/results; cancellation/failure must never fake a success terminal state.

## 4. Acceptance Methods and Test Locations

| Code | Meaning | mise task | Planned test location (landed by downstream issues) |
| --- | --- | --- | --- |
| `U` | Unit/spec tests: config matrix, state machines, token buckets, hash chain, cursor decisions, fencing logic | `mise run test` | `internal/config`, `internal/ha`, `internal/events`, `internal/worker`, `internal/tunnel`, `internal/audit`, `internal/httpx`, `internal/storage` |
| `DB` | Dual-dialect storage tests: SQLite temp-file DB + PostgreSQL; lease CAS, SKIP LOCKED, outbox polling/watermark, audit chain | `mise run test` (PostgreSQL cases started via `mise run db-up`, isolated by #40/#47) | `internal/store` dual-dialect tests |
| `IT` | Integration tests: two-replica Server + real Agent, LISTEN disconnect/reconnect, drain/failover, shared-storage write probe | `mise run test-integration` (landed by #47/#81) | `internal/ha`, `internal/tunnel`, `internal/events`, `internal/worker` integration tests |
| `E2E` | Critical browser flows: activity-center SSE reconnect, refresh after `reset`, terminal/log stream disconnect notice | `mise run test-e2e` (depends on #47/#151) | `e2e/` |
| `C` | Docs/contract checks: bilingual mirror, indexes, language links and links; rate-limit error-code/enum consistency | `mise run docs-check`, `mise run verify` | `tools/docscheck`, contract/route-registry tests (#33/#43) |

Minimum acceptance assertions per NF:

- NF-01/NF-03/NF-09: table-driven startup success/failure matrix (SQLite × role/HA/internal/storage path); `/ready` 503 on storage probe failure; startup failure on unwritable directory.
- NF-02: two replicas racing for the same lease have exactly one winner; another replica takes over within TTL after expiry/release; an old leader stops maintenance when renewal is lost; `term` increments.
- NF-04: rollback produces no event; after commit the event is visible locally/cross-replica within the poll interval; polling continues after LISTEN disconnects; cleanup advances the watermark without breaking valid-cursor replay.
- NF-05: no cursor starts at the current head; valid cursor replay has no gaps/duplicates; cursor below watermark sends `reset` with a new baseline; malformed cursor 400; authorization revocation ends the stream within 30s; slow-consumer overflow disconnects and resumes via cursor.
- NF-06: two replicas competing for one node have only one holder; ownership change 409 refreshes and retries at most once and only before side effects; bad internal token 401/403; drain releases leases and gives in-flight requests a grace period; old holder closes the tunnel when renewal fails.
- NF-07: each tier returns 429 + `Retry-After` over limit; exempt paths are not counted; different replicas count independently (proving local scope); limiter errors fail open while authentication/authorization still reject normally.
- NF-08: row tampering/missing rows/broken chain/anchor MAC errors/anchor gaps are all detected; legitimate `prune` is not tampering; missing key gives `enabled=false` and 403; after rotation old `key_id` anchors verify and unknown `key_id` fails.
- NF-10: concurrent claims never double-claim; expired leases recovered; stale `lease_id` updates rejected; cancellation and shutdown requeue semantics; SQLite startup recovers leftover `running`; backoff jitter bounds.

## 5. Consistency and Open Items

- Consistent with existing ADRs: ADR 0001 (Go 1.27/single module/stdlib preference) means no Redis/etcd/message broker; ADR 0002 keeps a single initial DDL (tables/columns finalized by #31 and defined in the [Data Model](../data-model.md); this document fixes behavioral invariants only); ADR 0003 fixes route/contract boundaries; ADR 0004 fixes server-side sessions and SSE/WS revalidation; ADR 0005 fixes dependency locking and CI gates.
- Consistent with the #29 matrix: SQLite single-process `ROLE=all` only, shared-storage default-path fail-closed, per-replica local rate limiting, audit tamper-evidence boundaries, Agent proxy defense in depth and other items in matrix section 5.3 are implemented as specified, turning "per-replica local rate limiting (candidate)" into a decision.
- Open items (finalized downstream; this document sets constraints):
  - Runtime schema initialization, dual-dialect Store drivers, SQLite temporary-file databases and structural fingerprinting (#40); migration framework and upgrade tests before v1.0.0 (#160–#162).
  - Error envelope, error-code set and range parameters (#33); config naming consolidation and `.env.example` (#36/#38). (Authentication, authorization and security baseline drafted by #32: see the [Security Baseline](./security-baseline.md) and ADR 0016–0018, still pending review.)
  - Audit signing-key configuration, keyring/rotation interface and CryptoSuite seam (#37/#41); audit verification range parameters and implementation (#33/#66).
  - Internal forwarding route list, token header name and streaming proxy details (#33/#35/#78); Agent tunnel transport protocol details (#35).
  - SSE fragment stream format, front-end presentation of `reset` and test fixtures (#34/#45/#47/#151).
- Risks:
  - Multi-replica rate limiting is not globally exact: effective quota scales with replica count and has time-window skew.
  - Lease/TTL failover has a worst-case window of about one TTL (30s/60s); brief duplicate execution is possible during partitions and is contained by fencing and idempotency.
  - Shared-storage sharedness cannot be proven in-process; mismatches rely on deployment discipline and the write probe.
  - Local audit anchors cannot prevent whole-tail deletion; HMAC symmetry limits independent third-party verification.
  - SQLite has no HA and needs downtime for host failure recovery; without a `worker`/`all` process, background tasks and leader maintenance do not run.

## 6. Sources

- SQLite WAL and network-filesystem/single-writer constraints: https://www.sqlite.org/wal.html
- SQLite transactions and `BEGIN IMMEDIATE`: https://www.sqlite.org/lang_transaction.html
- SQLite PRAGMA (`busy_timeout`, `synchronous`, `journal_mode`): https://www.sqlite.org/pragma.html
- PostgreSQL `LISTEN`: https://www.postgresql.org/docs/current/sql-listen.html
- PostgreSQL `NOTIFY` (delivery on commit, deduplication, 8000-byte default payload limit, queue behavior): https://www.postgresql.org/docs/current/sql-notify.html
- PostgreSQL `SELECT ... FOR UPDATE SKIP LOCKED`: https://www.postgresql.org/docs/current/sql-select.html#SQL-FOR-UPDATE-SHARE
- PostgreSQL explicit locking and advisory locks (evaluated, not used as the election source of truth): https://www.postgresql.org/docs/current/explicit-locking.html
- WHATWG HTML Server-sent events (`Last-Event-ID`, `id`/`retry`, 15-second comment advice): https://html.spec.whatwg.org/multipage/server-sent-events.html
- RFC 2104 HMAC: https://www.rfc-editor.org/rfc/rfc2104.html
- OWASP Logging Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html

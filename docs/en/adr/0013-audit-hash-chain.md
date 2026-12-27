# ADR 0013: Audit hash chain and tamper-evidence anchors

[简体中文](../../zh-CN/adr/0013-audit-hash-chain.md)

> Status: Draft (pending review)

## Context

Matrix AUD-05 requires per-replica hash chains + HMAC-SHA256 anchors, key rotation with historical `key_id`, retention deletion recorded as `prune` (not tampering), `enabled=false` without a signing key and verify returning 403 `FEATURE_DISABLED`, with whole-tail deletion and HMAC symmetry as known constraints. We must make chain structure, sealing cadence, pruning and verification semantics executable.

## Decision

- Chain model: each server instance registers an independent audit chain `chain_id` at startup, appending from `chain_seq` 1; rows have at least `id`, `chain_id`, `chain_seq`, `prev_hash`, `row_hash`. Row hash is SHA-256 over length-prefixed canonical row serialization in fixed field order (including `id`, chain ID, sequence, both timestamps, action, severity, outcome, actor, team/env, resource, redacted `details`, `request_id`) + `\x00` + `prev_hash`; genesis predecessor is all-zero hash (#66 implemented `internal/audit.computeRowHash`/`VerifyRowHash`). Each replica serializes appends via the `audit_chains(chain_id)` database row lock (PostgreSQL `FOR UPDATE`, SQLite `BEGIN IMMEDIATE`) with a conditional `last_seq` CAS update; in-process mutexes never span DB calls, avoiding global chain contention and lock-inversion deadlocks.
- Anchors: the leader periodically seals, default every 5 minutes or 100 rows per chain (whichever first), covering contiguous `from_seq..to_seq`, recording `head_hash`, active `key_id`, HMAC-SHA256 `mac` and the previous anchor's MAC; seal before stepping down on shutdown. Missing contiguous anchor coverage is treated as tampering or anomaly.
- Keys and rotation: signing keys come from the `audit_anchor` purpose key in `CONTAINIX_KEYRING_FILE` (format, primary/secondary/retired and two-phase rotation in the [CryptoSuite, Private Assembly and Keyring Specification](../specs/crypto-suite-and-keyring.md) and [ADR 0025](./0025-crypto-suite-private-assembly-and-key-rotation.md), draft pending review), at least 32 random bytes; the HMAC algorithm comes from the keyring entry `alg` (public standard profile: HMAC-SHA256), input includes `key_id`; new anchors use the current `primary` key, `secondary` historical keys stay available for verification (historical anchors are not re-signed); `retired`/unknown `key_id` fails verification/unverifiable and must not pass; keys never appear in logs, APIs or audit rows. With no key configured (no keyring or no `audit_anchor` purpose): no anchors, `GET /audit/attestation` returns `enabled=false`, `POST /audit/attestation/verify` returns 403 `FEATURE_DISABLED`.
- Retention cleanup: the cleanup transaction first writes a signed `kind=prune` marker (chain, pruned-through sequence, boundary hash) and advances the chain's pruned watermark, then deletes expired rows; verification treats gaps covered by `prune` as legitimate deletions. Cleanup runs as a singleton (leader or task-queue lease) and writes forced audit `audit.retention_applied`.
- Verification endpoints: `GET /audit/attestation` returns enabled state, active/historical `key_id` (identifiers only), per-chain summaries (first/last sequence, anchored-through, pruned-through, unanchored tail length) and known limits; `POST /audit/attestation/verify` verifies retained row hashes, chain order, anchor MACs/contiguous coverage and `prune` markers, by default over all retained data (range parameters finalized by #66 within [ADR 0019](./0019-api-contract-and-route-conventions.md)/the API contract spec and declared in OpenAPI), returning `valid`, per-chain results and first failure position without leaking sensitive values.
- Write failure: audit rows for mutations share the business transaction and roll back together on failure (fail-closed); standalone security events such as authentication/denials are written synchronously, and failure returns 503 with an error log instead of silently succeeding.
- Known boundaries: detects row tampering, missing rows, broken chains, missing/reordered anchors; cannot detect deletion of the entire tail (unanchored tail or with anchors); HMAC is symmetric, so verifiers can also forge; third-party independent verification/external append-only witnessing needs a separate ADR.

## Alternatives

- Single global chain: all replicas write one chain causing hotspots and lock contention, hurting write throughput; rejected in favor of per-replica chains verified via anchor coverage.
- HMAC every row directly: detects single-row tampering but lacks chain-based missing-row/reordering detection and makes every row depend on the key; chosen unkeyed row hash chain + HMAC anchors instead.
- External WORM/object-lock storage as source of truth: heavy deployment dependency and outside v0.1.0 scope; left for a future independent-verification/external-witness ADR.
- Deleting anchors together with rows during cleanup without a trace: cannot distinguish legitimate pruning from tampering; rejected; signed `prune` markers are mandatory.

## Consequences

- Retention pruning leaves `prune` markers and anchor data that must be retained long-term and backed up; verification is less costly than a single global chain but requires per-chain aggregation.
- Without a signing key there is no tamper-evidence guarantee; UI/API must clearly show the disabled state.
- Unit and integration tests must cover chain/anchor/prune/rotation/tamper detection (`internal/audit`); schema finalized by #31.

## Sources

- https://www.rfc-editor.org/rfc/rfc2104.html
- https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html

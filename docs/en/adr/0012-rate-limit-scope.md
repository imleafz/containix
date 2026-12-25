# ADR 0012: Rate-limit scope and failure semantics

[简体中文](../../zh-CN/adr/0012-rate-limit-scope.md)

> Status: Draft (pending review)

## Context

Matrix AUTH-11 requires separate buckets for authentication/credential endpoints, `429 RATE_LIMIT_EXCEEDED` + `Retry-After` over limit, exemptions for probes/SSE/WS/log streams/internal forwarding, and notes that #30/#32 decide the counting scope. The legacy implementation uses a per-replica local token bucket, flagged as an "architectural-constraint candidate" returned to this decision. We must decide whether to build exact cross-replica quotas, the exemption scope and failure semantics.

## Decision

- This is a per-replica in-process in-memory token bucket, not persisted and with no Redis/PostgreSQL counter table or cross-replica coordination. The actual multi-replica global quota is roughly single-replica config × active replicas; exact global quotas must be layered at the ingress reverse proxy/gateway. Counters reset on process restart.
- Counting scope:
  - Web and API authentication/credential endpoints (login, registration, MFA verification, password reset/change, SSO callbacks/exchange, etc.) use separate tiers counted on both client IP and target account/identifier; defaults IP 20/min burst 20, account 10/min burst 10.
  - All non-exempt `/api/v1` routes use the default tier keyed by authenticated principal (session/API Key ID), or client IP when unauthenticated; default 300/min burst 60.
  - `POST /api/v1/utils/git-test` fixed 10/min (TOOL-01).
  - Exempt (not counted): `/health`, `/ready`, `/metrics`, `/internal/*`, SSE/WS and log-stream endpoints (neither connections/upgrades nor messages count); Web read-only pages and static assets are not counted by the application limiter.
- Keys and memory: principal ID/hash or trusted-proxy-resolved client IP; plaintext tokens must never be keys; idle buckets expire after 10 minutes, max 100k buckets per replica, overflow evicts by LRU and records a metric.
- Response and audit: over limit returns 429, `RATE_LIMIT_EXCEEDED`, integer-seconds `Retry-After` (≥1); limiter rejections do not write audit logs (avoid audit flooding), only structured logs/metrics; authentication failures remain audited per AUD-01.
- Failure semantics: the limiter is DoS mitigation, not an authorization boundary; internal errors fail open (warning/metrics) and proceed to authentication/authorization (still fail-closed); over-limit requests themselves are rejected with 429; limiter failures never bypass authentication.
- #32 reviewed the default numeric tiers and confirmed them unchanged: auth IP `20/min` burst `20`, auth account `10/min` burst `10`, API default `300/min` burst `60`, `POST /api/v1/utils/git-test` fixed `10/min` burst `10`; the auth endpoint set and account-dimension key are in the [Security Baseline](../specs/security-baseline.md) Section 9. Scope, exemptions, local scope and failure semantics must not change; future changes must update the Security Baseline, decision table and this ADR.

## Alternatives

- PostgreSQL/Redis global rate limiting: adds a database/external write per request, turns database failure into auth unavailability and adds a dependency; rejected; exact global quota is delegated to the ingress gateway.
- Fully fail-closed limiter (reject on loading/storage failure): local memory failure probability is low, but a limiter bug would become a global outage, and it is not an authorization boundary; rejected.
- Account-only limiting without IP: cannot defend credential stuffing/registration abuse across many accounts; rejected.
- Uniform counting for every route (including probes and SSE): probes/streaming connections would trigger false 429s and hurt observability/realtime UX; rejected.

## Consequences

- Multi-replica totals are not exact global quotas; security and deployment docs must state this; operators needing strict quotas configure rate limiting at the reverse proxy.
- Limiter state is lost on restart, an acceptable DoS-mitigation trade-off; authentication/authorization boundaries remain enforced by database facts and credential checks.
- Tests cover bucket algorithm, key composition, exempt paths, 429 and `Retry-After`, independent per-replica counting and fail-open (`internal/httpx`, `internal/ratelimit`).

## Sources

- https://www.rfc-editor.org/rfc/rfc6585.html#section-4
- https://www.rfc-editor.org/rfc/rfc9110.html#name-retry-after
- https://cheatsheetseries.owasp.org/cheatsheets/Credential_Stuffing_Prevention_Cheat_Sheet.html

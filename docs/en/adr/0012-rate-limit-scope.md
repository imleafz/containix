# ADR 0012: Rate-limit scope and failure semantics

[简体中文](../../zh-CN/adr/0012-rate-limit-scope.md)

> Status: Draft (pending review)

## Context

Matrix AUTH-11 requires separate buckets for authentication/credential endpoints, `429 RATE_LIMIT_EXCEEDED` + `Retry-After` over limit, exemptions for probes/SSE/WS/log streams/internal forwarding, and notes that #30/#32 decide the counting scope. The legacy implementation uses a per-replica local token bucket, flagged as an "architectural-constraint candidate" returned to this decision. We must decide whether to build exact cross-replica quotas, the exemption scope and failure semantics.

## Decision

- This is a per-replica in-process in-memory token bucket, not persisted and with no Redis/PostgreSQL counter table or cross-replica coordination. The actual multi-replica global quota is roughly single-replica config × active replicas; exact global quotas must be layered at the ingress reverse proxy/gateway. Counters reset on process restart.
- Counting scope and two-phase order:
  - **Phase one (pre-auth)**: before reading the full request body or verifying credentials, enforce a client-IP fallback bucket (auth IP tier for auth endpoints, API default tier for API routes, tool tier for tool endpoints). Web and API authentication/credential endpoints (login, registration, MFA verification, TOTP verify/enable/disable, self-service password change, SSO callbacks/exchange, etc.; v0.1.0 has no public self-service password reset) are counted on both client IP and target account/identifier; defaults IP 20/min burst 20, account 10/min burst 10. Public auth endpoints perform bounded reading/parsing with a fixed cap (64 KiB) and check the account tier only when an identifier passing UTF-8/length/format validation is extracted (normalized email <=254 bytes or existing user ID); missing/overlong/non-UTF-8/malformed identifiers create no account bucket, are rejected by input validation with 400/413/422, and already consumed the IP bucket; valid-format unknown accounts count normally (no enumeration). Identifiers requiring a lookup check the account tier after bounded lookup and before credential/TOTP verification; lookup failure is bounded by the IP tier only; credential endpoints with an existing session (e.g. authenticated password change, TOTP enable/disable) may check the account tier after session authentication and before password/TOTP verification (account key = hash of session user ID), still within phase one.
  - **Phase two (after auth, before authorization)**: all non-auth/credential non-exempt `/api/v1` routes use the default tier keyed by authenticated principal (session/API key ID); auth/credential endpoints use only phase-one auth IP/account tiers and do not additionally consume the API default tier; unauthenticated API requests are bounded only by phase-one IP fallback, authenticated requests by both phase-one IP fallback and phase-two principal tier; default 300/min burst 60.
  - `POST /api/v1/utils/git-test` is fixed 10/min burst 10 (TOOL-01): phase-one IP fallback, phase-two principal tier after authentication.
  - Exempt (not counted): `/health`, `/ready`, `/metrics`, `/internal/*`, SSE/WS and log-stream endpoints (neither connections/upgrades nor messages count); Web read-only pages and static assets are not counted by the application limiter.
- Keys and memory: principal ID/hash or trusted-proxy-resolved client IP; plaintext tokens must never be keys; idle buckets expire after 10 minutes, max 100k buckets per replica, overflow evicts by LRU and records a metric.
- Response and audit: over limit returns 429, `RATE_LIMIT_EXCEEDED`, integer-seconds `Retry-After` (≥1); limiter rejections do not write audit logs (avoid audit flooding), only structured logs/metrics; authentication failures remain audited per AUD-01.
- Failure semantics: the limiter is DoS mitigation, not an authorization boundary; internal errors fail open (warning/metrics) and proceed to authentication/authorization (still fail-closed); over-limit requests themselves are rejected with 429; limiter failures never bypass authentication.
- #32 drafted (pending review) and kept the default numeric tiers: auth IP `20/min` burst `20`, auth account `10/min` burst `10`, API default `300/min` burst `60`, `POST /api/v1/utils/git-test` fixed `10/min` burst `10`; two-phase order, the auth endpoint set, account-dimension key and malformed-identifier handling are in the [Security Baseline](../specs/security-baseline.md) Section 9. Scope, exemptions, local scope and failure semantics must not change; future changes must update the Security Baseline, decision table and this ADR.

## Alternatives

- PostgreSQL/Redis global rate limiting: adds a database/external write per request, turns database failure into auth unavailability and adds a dependency; rejected; exact global quota is delegated to the ingress gateway.
- Fully fail-closed limiter (reject on loading/storage failure): local memory failure probability is low, but a limiter bug would become a global outage, and it is not an authorization boundary; rejected.
- Account-only limiting without IP: cannot defend credential stuffing/registration abuse across many accounts; rejected.
- Uniform counting for every route (including probes and SSE): probes/streaming connections would trigger false 429s and hurt observability/realtime UX; rejected.

## Consequences

- Multi-replica totals are not exact global quotas; security and deployment docs must state this; operators needing strict quotas configure rate limiting at the reverse proxy.
- Limiter state is lost on restart, an acceptable DoS-mitigation trade-off; authentication/authorization boundaries remain enforced by database facts and credential checks.
- Tests cover bucket algorithm, key composition, exempt paths, 429 and `Retry-After`, independent per-replica counting and fail-open (`internal/httpx`, `internal/ratelimit`).
- Implementation note (#54): `internal/ratelimit` implements both phases with integer-scaled token buckets (60e9 units/token, no floating-point drift; `Retry-After` exact ceiling and >=1s), a single-mutex map + LRU, and keys built from canonical client IP and SHA-256 hashes of normalized email/user ID/principal ID (fixed length, no plaintext tokens). Public auth endpoints read JSON/form `email` bounded to 64 KiB and fully restore the request body (JSON matches handler semantics of case-insensitive keys and last-write-wins duplicates; form uses the first value); only a malformed/non-UTF-8/overlong identifier itself creates no account bucket while still consuming IP (invalid UTF-8 in other fields does not skip a valid email bucket). `auth=session` + `rate_limit=auth` credential endpoints re-check the account tier (user ID hash) after auth and CSRF through optional `httpx.AuthAccountRateLimiter`, without stacking an API default tier. Buckets expire after 10 minutes idle, cap at 100k per replica with LRU eviction metrics; internal errors return `RateLimitResult.Err` for the gateway to log WARN and fail open. `server`/`app` composition roots inject the real limiter by default; `WithRateLimiter(nil)`/typed nil and a typed-nil interface in `WithGateServices` fail closed at startup, while a plain nil `GateServices.RateLimiter` field is treated as unset and receives the default real limiter. Rejections return the surface-appropriate 429 (`RATE_LIMIT_EXCEEDED` + `Retry-After`) with no audit log.

## Sources

- https://www.rfc-editor.org/rfc/rfc6585.html#section-4
- https://www.rfc-editor.org/rfc/rfc9110.html#name-retry-after
- https://cheatsheetseries.owasp.org/cheatsheets/Credential_Stuffing_Prevention_Cheat_Sheet.html

# Authentication, Authorization and Security Baseline (Draft)

[简体中文](../../zh-CN/specs/security-baseline.md)

> Status: **Draft, pending review** (issue #32). This document is the normative constant and rule table for #32; it does not mean any capability is implemented or reviewed. Rationale and decisions are in [ADR 0016](../adr/0016-authentication-sessions-and-api-keys.md), [ADR 0017](../adr/0017-authorization-access-surface-and-denial.md) and [ADR 0018](../adr/0018-transport-content-and-security-headers.md).
>
> Relationship: product scope is in the [product specification](../spec.md); capability surfaces and routes are in the [Feature–Page–API Alignment Matrix](./feature-page-api-matrix.md); non-functional decisions are in the [Non-Functional Capability Decision Table](./non-functional-decisions.md); data invariants are in the [Data Model](../data-model.md); the architecture overview is in [Architecture](../architecture.md). Implementation is carried by #49/#50/#51/#52/#53/#54/#57/#58/#60/#69/#42/#43/#121/#122/#124 and related issues. The error envelope and full wire error-code set are finalized by #33; this document defines status codes and denial semantics and only cites code names already fixed by the matrix/ADRs, leaving the rest to #33.

## 1. Token, Hash and Credential Formats

- All random tokens use `crypto/rand` to generate 32 bytes (256 bits) and encode them as unpadded base64url (`base64.RawURLEncoding`, 43 characters).
- High-entropy tokens (sessions, API keys, one-time challenges/exchange codes, node credentials, SCIM tokens) store only the lowercase hex `SHA-256(UTF-8 full plaintext string)` (64 characters), never plaintext. Columns that need a display prefix store the first 12 plaintext characters. Lookups use the unique hash index; comparisons of hashes/tokens use constant-time comparison.
- Never silently truncate, normalize or case-fold tokens; malformed formats are treated as invalid credentials.
- Passwords are not high-entropy tokens and must use Argon2id (Section 3); fast hashes such as SHA-256 are forbidden for password storage.

| Credential/purpose | Plaintext format | Storage | Display prefix | Lifetime/one-time | Notes |
| --- | --- | --- | --- | --- | --- |
| Web session cookie | `cnxs_` + 32-byte base64url (48 chars) | `user_sessions.token_hash` (SHA-256 hex) | Not stored | Absolute 12h; idle 60m; server-revocable | Cookie name `__Host-containix_session` |
| Personal/team API key | `cnx_` + 32-byte base64url (47 chars) | `api_keys.token_hash` + `token_prefix` | First 12 chars (`cnx_` + 8) | Default 90 days; max 365 days; revocable | `Authorization: Bearer <token>`, returned once only on create |
| Login MFA pre-auth challenge | `cnxc_` + 32-byte base64url | `auth_challenges.token_hash` (`purpose=mfa_login`) | Not stored | 5 minutes; one-time; max 5 attempts | Pre-auth cookie `__Host-containix_preauth` or response field `challenge_token` |
| Password reset challenge | `cnxc_` + 32-byte base64url | `auth_challenges.token_hash` (`purpose=password_reset`) | Not stored | 30 minutes; one-time; max 5 attempts | Only hash stored |
| Node credential | `cnxn_` + 32-byte base64url | `node_credentials.token_hash` + `token_prefix` | First 12 chars | Rotation increments `version`; expirable/revocable | Bound to `(node_id, env_id)` |
| Environment enrollment/join secret | `cnxe_` + 32-byte base64url | `environment_enrollment.secret_encrypted` (#41 envelope) | Not stored | Rotation increments `secret_version`; old credential invalid immediately | Plaintext returned only on authorized management responses such as create/rotate |
| SCIM bearer token | `cnxt_` + 32-byte base64url | `scim_tokens.token_hash` + `token_prefix` | First 12 chars | Rotation/revocation invalid immediately | Separate from API keys, bound to provider |
| SSO one-time exchange code | `cnxo_` + 32-byte base64url | `sso_exchange_codes.code_hash` | Not stored | 60 seconds; one-time | Callback returns only the exchange code, never creates a session directly |
| OIDC state / PKCE verifier / nonce, SAML RelayState | 32 random bytes | `state_hash`/`relay_state_hash` SHA-256; `nonce` may be plaintext; `code_verifier_encrypted` #41 envelope | Not stored | 10 minutes; one-time | Details implemented by M6 (#125–#129) |
| Internal service token | At least 32 random bytes (from config) | Not stored | Not stored | Rotated via config | Constant-time comparison, never logged; `/internal/*` 404 when unset |
| CSRF token | Pre-auth: 32 random bytes; authenticated: `base64url(HMAC-SHA256(key=session_token, msg="containix-csrf-v1"))` | Not stored; `__Host-containix_csrf` cookie | Not stored | Session lifetime; rotated on auth state change/logout | Submitted as form field `_csrf` or header `X-CSRF-Token` |

## 2. Cookie, Session and CSRF/Origin

### 2.1 Cookie Attributes

| Cookie | Purpose | Attributes | Lifetime |
| --- | --- | --- | --- |
| `__Host-containix_session` | Authenticated session | `HttpOnly; Secure; SameSite=Lax; Path=/`; no `Domain` | Session cookie (no `Max-Age`/`Expires`); server-side absolute 12h / idle 60m |
| `__Host-containix_csrf` | CSRF token (read by templates and htmx) | `Secure; SameSite=Lax; Path=/`; no `Domain`; not `HttpOnly` | Session cookie; rotated/cleared on auth state change, login and logout |
| `__Host-containix_preauth` | Login MFA pre-auth challenge | `HttpOnly; Secure; SameSite=Lax; Path=/`; no `Domain` | `Max-Age=300`; cleared on success/failure/expiry |

Deployments must provide HTTPS via an external TLS reverse proxy; local development may use `http://localhost` (browser exception for Secure cookies on localhost). Never set `SameSite=None` or `Domain`. Session cookies are non-persistent by default.

### 2.2 Session Validation, Generation and Revocation

- Validation order: parse cookie → look up `user_sessions` by `token_hash` → row exists and `revoked_at IS NULL` → under database time `expires_at > now` and idle time does not exceed 60 minutes → user exists, `is_active=1`, `deleted_at IS NULL` → `user_sessions.generation = users.session_generation`. Any failure is treated as unauthenticated and clears the cookie; database time comparisons are wrapped by #40; replica-local clocks must not decide cross-replica expiry.
- Default absolute lifetime 12 hours, idle timeout 60 minutes; `last_seen_at` writes are throttled to at most once every 5 minutes per session (non-authoritative optimization, does not affect expiry decisions). Expired rows may be cleaned by singleton maintenance, but expiry checks do not depend on cleanup running.
- After successful login a brand-new session token must be created (never promote any pre-auth identifier); when `security.single_session` is enabled, revoke the user's other active sessions in the same transaction (`revoked_reason=single_session`).
- Session generation and revocation reasons (constant strings, validated by service):

| Trigger | `session_generation` | Existing sessions | Current browser |
| --- | --- | --- | --- |
| User self password change | +1 | Revoke all (`password_changed`) | Issue a new-generation session |
| Admin password reset | +1 | Revoke all (`admin_reset`) | None; must log in again |
| Disable user | +1 | Revoke all (`user_disabled`) | Clear cookie; re-enabling does not restore old sessions |
| Enable/disable TOTP or admin unbind TOTP | +1 | Revoke all (`totp_changed` / `totp_admin_reset`) | Self-service issues a new session after re-authentication; admin unbind issues none |
| Logout `POST /api/v1/auth/logout` | Unchanged | Revoke current session (`logout`) | Clear cookie and `Clear-Site-Data` |
| Logout all `POST /api/v1/auth/logout-all` | Unchanged | Revoke all sessions of the user (`logout_all`) | Clear cookie and `Clear-Site-Data` |
| Admin/session policy revocation | Unchanged or +1 (fixed by entry point) | Revoke target session (`admin_revoke`) | Clear cookie |
| Idle/absolute expiry | Unchanged | Validation rejects; may lazily set `revoked_reason=expired` | Clear cookie |

### 2.3 CSRF and Origin Validation

- All unsafe methods (`POST`/`PUT`/`PATCH`/`DELETE`) under cookie authentication or public forms (login, registration, password reset, TOTP verification, logout, etc.) must validate a CSRF token and source origin; `GET`/`HEAD`/`OPTIONS` must never change server state.
- CSRF token validation: read form `_csrf` or header `X-CSRF-Token` (htmx injects it via `htmx:configRequest`; frontend wiring is implemented by #34/#45); it must equal both the `__Host-containix_csrf` cookie value and the server-expected value using constant-time comparison. For authenticated sessions the expected value is derived from the current plaintext session token (`HMAC-SHA256(session_token, "containix-csrf-v1")`, computed server-side from the HttpOnly session cookie); pre-auth uses a random double-submit token. Failure returns `403` (HTML/JSON mapping and error codes finalized by #33) and executes no business logic.
- Origin/Referer validation: the expected origin is the trusted configured public origin (scheme + host + port); if unset it may only be derived from the `Host` of a trusted-proxy or direct request (`X-Forwarded-Proto`/`X-Forwarded-Host` accepted only from trusted proxies). If `Origin` is present it must exactly equal the expected origin (reject `null` and prefix/suffix matching); if absent, validate the `Referer` origin; if both are absent, accept only when CSRF token validation succeeds.
- Use Go 1.25+ standard library `net/http.CrossOriginProtection` (API verified in Go 1.27.5) as an additional Fetch Metadata (`Sec-Fetch-Site`) and Origin layer with a `DenyHandler` returning a uniform 403; never add `AddInsecureBypassPattern`; `AddTrustedOrigin` may contain only the configured public origin. Cross-site requests are rejected even when they carry cookies.
- Bearer API key requests do not use cookies or CSRF tokens but must carry the `Authorization` header; if a route's metadata allows cookie-session access to unsafe JSON API methods, the same CSRF/Origin validation applies. Public unsafe methods under `/api/v1/auth/*` (login, register, MFA verification, password reset) are also protected by CSRF/Origin and auth-tier rate limits.
- WebSocket handshakes must validate same-origin `Origin` (reject missing or foreign) and use cookie sessions; API keys are not accepted via query parameters or subprotocols. SSE is same-origin cookie-session only; no CORS allow headers are sent.
- Reverse proxies must pass accurate client IP and forwarded-proto headers; the application trusts only explicitly configured trusted-proxy CIDRs and otherwise only direct `RemoteAddr` (variable names aggregated by #36/#38; semantics in ADR 0018).

### 2.4 Login, MFA and Logout Flow

1. `POST /api/v1/auth/login` (public, auth-tier rate limit, CSRF/Origin validated): normalize email to lowercase and look up the user; when absent, verify the supplied password against a precomputed dummy Argon2id hash and return the same 401 as a wrong password; disabled/deleted users or empty `password_hash` are treated as invalid credentials. Success without TOTP: set `last_login_at`, create a session and set the cookie (revoking old sessions first when `security.single_session` is enabled). Success with TOTP enabled: create **no session**; create `auth_challenges(purpose=mfa_login)` (5 minutes, max 5 attempts) and set `__Host-containix_preauth` (or return `challenge_token` in the JSON response); do not leak account information beyond the required MFA-required status.
2. `POST /api/v1/auth/verify-mfa` (public, auth-tier rate limit, CSRF/Origin validated): validate the pre-auth challenge cookie/field; atomically consume the challenge (`consumed_at IS NULL`, `expires_at > now`, `attempts < 5`); verify TOTP (or a future recovery mechanism). On failure increment `attempts` and audit the auth failure; invalidate the challenge after 5 attempts. On success set `consumed_at`, clear the pre-auth cookie, update `user_totp.last_used_at`, create a brand-new session and rotate CSRF and cookies. Challenges are never reusable across sessions.
3. Logout: only `POST /api/v1/auth/logout` and `POST /api/v1/auth/logout-all`; require CSRF/Origin, revoke the corresponding session(s), clear cookies and return `Clear-Site-Data: "cache", "cookies", "storage"`. Repeated logout is idempotent.
4. Pre-auth challenges, password reset challenges, session tokens, CSRF tokens and TOTP secrets never appear in logs, error responses or URL query parameters.

## 3. Passwords and TOTP

### 3.1 Passwords

- New password policy: 12–128 Unicode scalar values and at most 1024 UTF-8 bytes; no truncation and no leading/trailing whitespace trimming; all Unicode characters and spaces allowed; no mandatory case/digit/symbol composition rules; no forced periodic rotation; enforced consistently on registration, password change and reset. Login enforces only the maximum length bound and verifies the existing hash.
- Locked hashing parameters: Argon2id `m=65536` KiB (64 MiB), `t=3`, `p=4`, 16-byte random salt, 32-byte output; stored as PHC string `$argon2id$v=19$m=65536,t=3,p=4$<salt_b64>$<hash_b64>` (raw standard base64, no padding). Based on RFC 9106's second recommended option and stronger than the OWASP minimum (19 MiB, t=2, p=1). Go implementation uses `IDKey` from `golang.org/x/crypto/argon2` (latest official docs v0.62.0 as of 2026-12-25; the locked version is recorded in `go.mod`/`go.sum` when #49 introduces it).
- When verification succeeds but the stored parameters are below current defaults, rehash and update `password_hash` outside the login transaction. Unknown users are verified against a precomputed dummy hash with the same parameters to avoid timing enumeration. Bound concurrent password KDF operations (e.g. semaphore) so the login endpoint cannot amplify memory/CPU; auth-tier rate limits must apply simultaneously.
- Password change/reset requirements: self-service change verifies the current password (or a valid reset challenge); admin reset requires `user:update` and a mandatory audit; both increment `session_generation` and revoke sessions per Section 2.2.
- SSO accounts may have an empty `password_hash` meaning no local password; local password login always fails in that case (no blank-password bypass).

### 3.2 TOTP

- Fixed parameters: HMAC-SHA1, 6 digits, 30-second period, `T0=0` (RFC 6238 defaults); secret is 20 random bytes shown as unpadded base32; provisioning URI `otpauth://totp/Containix:<email>?secret=...&issuer=Containix&algorithm=SHA1&digits=6&period=30`; secret stored via #41 envelope in `user_totp.secret_encrypted` and returned only once in the setup response.
- Verification window: accept current step and one previous/next step (`t-1, t, t+1`, ±30 seconds), at most 3 candidates; verify with constant-time comparison and reject replay: write the accepted step boundary (`step*30000` UTC milliseconds) to `user_totp.last_used_at` using conditional update `WHERE user_id=? AND (last_used_at IS NULL OR last_used_at < ?)`; zero affected rows means replay rejection. Database conditional updates guarantee one-time use across replicas.
- Enrollment flow: authenticated `POST /api/v1/totp/setup` (CSRF required, returns secret/URI/QR once) → `POST /api/v1/totp/verify` or `POST /api/v1/totp/enable` with a valid code → set `enabled=1`, `confirmed_at`, increment session generation and rotate the current session. Disable `POST /api/v1/totp/disable` requires current password + valid TOTP; admin unbind `DELETE /api/v1/users/{id}/totp` requires `user:update` and writes an audit event.
- Admin unbind/enable/disable all increment generation, revoke sessions and write audit events per Section 2.2 (`auth.totp.enabled`, `auth.totp.disabled`, `auth.totp.admin_reset`, etc.; exact action names enumerated by #66).
- Recovery codes: the v0.1.0 schema has no recovery-code table, so **one-time recovery codes are not implemented**; recovery path is platform admin TOTP unbind (`user:update`, mandatory audit) plus password reset, or a documented operator break-glass procedure against the database. No tables/columns are added; any future recovery-code support must update the schema under ADR 0002.

## 4. API Keys and Bearer Denial Semantics

- Transport: only `Authorization: Bearer <token>` (scheme case-insensitive, token case-sensitive; a single Authorization header and a single space separator); query parameters, cookies, forms or `X-API-Key` alternatives are rejected. Missing, malformed, unknown, expired, revoked, owner disabled/deleted, or team-key owner no longer in the team: always `401` (JSON) with `WWW-Authenticate: Bearer realm="containix"`; never leak whether the token exists, why it expired, or owner status.
- Scope and effective permissions:
  - **Personal key** (`scope=personal`, `team_id IS NULL`): evaluates as `owner_user_id` across the owner's current channels (platform roles + team roles/environment grants); an empty `permissions` array adds no narrowing, a non-empty array yields effective permission = intersection of the owner's live effective permissions and the key's `permissions`. Owner disable/delete invalidates immediately.
  - **Team key** (`scope=team`, `team_id NOT NULL`): uses only the specified team channel; `permissions` must be non-empty, all in the static permission catalog, contain no platform-only actions or `*`, and at creation must not exceed the issuer's current permissions in that team; effective permission = key `permissions` ∩ issuer's live team permissions ∩ that team's current environment grants. It may access team-channel resources only; platform-level resources always `403` (valid credential, channel denied). Owner disabled, removed from the team or team deleted invalidates immediately (`401`).
  - Platform and team channels are evaluated separately with no cross-team union; object layer rules still apply (Section 6). `*` must never be written into any API key's `permissions`.
- Lifecycle: creation is allowed only from user sessions (cookie, CSRF/Origin), team keys additionally require that team's `membership:manage`; `expires_at` is optional, defaults to 90 days after creation, maximum 365 days, must be in the future, out of range returns `422`; plaintext is returned once only in the create response (`Cache-Control: no-store`); list/detail return only metadata (`token_prefix`, `scope`, `team_id`, `permissions`, `expires_at`, `last_used_at`, `revoked_at`, etc.), never `token_hash` or plaintext. Revocation (`DELETE /api/v1/apikeys/{id}`) keeps the history row, sets `revoked_at`/`revoked_reason` and takes effect immediately; API keys cannot create/revoke/rotate keys themselves. `last_used_at` is written at most once per 60 seconds (best-effort, not an authorization fact).
- Audit and rate limiting: key creation/revocation and every successful/failed API authentication event follow the #66 audit contract (`actor_type=api_key`, `actor_id=api_keys.id`; failures `anonymous`, details never include full token or hash); non-mutating requests are not audited per successful auth, mutations/denials follow route audit metadata. Rate limiting uses the ADR 0012 default API tier keyed by authenticated principal (session or API key ID), or client IP when unauthenticated; over limit `429 RATE_LIMIT_EXCEEDED` + `Retry-After`. Rate-limit rejections are not audited.

## 5. Authorization Chain, Module Gating and Access Surface

### 5.1 Middleware Order (Hard Constraint)

1. Request ID injection, panic recovery, access-log field preparation (structured `slog` JSON, redacted).
2. Security response headers and cache policy (Section 8; error responses carry security headers too).
3. Route match and route metadata lookup (unregistered routes 404).
4. **Module gate**: when the route's declared `modules.*` is disabled or `system_settings` cannot be read, return the same 404 as an unregistered route before authentication and rate limiting (anti-enumeration, fail-closed). Public whitelist routes such as `/settings/public` are not module-gated.
5. Rate limiting (ADR 0012; probes/SSE/WS/log streams/`/internal/*` exempt; over limit 429).
6. Authentication (per route `auth` kind; failure 401 or HTML GET 303 to login).
7. CSRF/Origin validation (Section 2.3; only for cookie or public-form unsafe methods; failure 403).
8. Authorization (build `AuthzContext` per request from database facts and evaluate; Sections 5.2–5.6).
9. Handler/service (thin handlers; business and object-level checks/transactions in service; never duplicate authorization rules in handlers).
10. Audit (success/denial/mandatory per route metadata and #66 contract; audit shares the business transaction or writes synchronously for standalone security events, fail-closed) and response.

### 5.2 Database Facts (Per Request)

`AuthzContext` is built per request; authorization results are not cached across requests (memoization within a request is allowed; `authz_epoch` may only be a future bounded-cache invalidation hint, never an authorization fact). Tokens/API keys carry no role or permission claims. Fact sources:

- User: `users.is_active`, `deleted_at`, `session_generation`, `email`.
- Platform channel: `user_roles` → `roles(team_id IS NULL)` → `role_permissions`.
- Team channel (per team): `team_members` (including `role`), `user_roles` → `roles(team_id = current team)` → `role_permissions`.
- Environment scope (per team/user/tag/exception independently): `environment_grants`, `environment_tags`, `environment_grant_exceptions` (valid when `revoked_at IS NULL AND expires_at > now`, using database time).
- Object layer: `object_ownership`, `object_shares` (`permission=reference` only).
- Session/credentials: `user_sessions`, `api_keys` (Sections 2/4).
- Gates: `system_settings.document.modules.*` (unreadable treated as disabled).

### 5.3 Channels and Evaluation Rules

- **Platform channel**: platform-role permissions apply at platform scope. For `platform_admin`/`platform_operator`/`platform_viewer` read permissions, all non-deleted environments may be read without an explicit environment grant (the "platform read-only/operations channel"); this is explicit platform-channel behavior, not a bypass, and collection subscriptions/cross-environment access write one allow audit per Section 5.6. Platform-channel writes still require the corresponding write permission, environment policy, module gate and break-glass (when applicable).
- **Team channel**: evaluate each team T independently: the user must be an active member of T; capabilities come from T's team roles (built-in templates or custom roles); environment scope comes from grants/tags/time-limited exceptions explicitly granted to T (direct user grants combine only with platform-channel capabilities to avoid cross-channel union). **Never union permissions, environment grants or role capabilities across multiple teams**: each candidate channel independently determines whether it satisfies the required permission and scope; any single fully-satisfying channel allows.
- **Environment grant levels**: `environment:read` < `environment:use` < `environment:manage` (higher implies lower). `environment_grants`/tags/exceptions store only these three level expressions; the `environment:manage` capability is platform-only (grant/revoke edges, exceptions, global environment governance). Environment scope failure (environment invisible/insufficient level) is a scope-layer denial returning `403`. Minimum required environment level: environment details/overview, resource list/detail, logs, event streams, node/volume file reads, scan results → `environment:read`; resource create/update/delete/start-stop/build/pull/tag/prune/deploy/scale/retry/trigger, scan trigger/cancel, exec/WS, node file writes → `environment:use` (still requiring the matching role capability plus specific policy/break-glass); environment tags/security policy/file roots and access-page reads → `environment:manage` (writing environment settings also needs `environment:update` capability; writing grants/exceptions needs the platform-only `environment:manage` capability).
- **Object layer**: `object_ownership` is the single fact source; the server strips `containix.*`/`com.docker.compose.*` labels and trusts no labels. Object visibility/operation rules:
  - Principals with platform-channel permission or environment `environment:manage` scope may view/manage all objects in the environment (platform read-only channel audited per 5.6);
  - Objects owned by the user or their teams are operated per existing permissions;
  - Objects without an ownership row are visible to environment read-scope users (usable per environment permission); claiming (`environment:claim`) is platform-only;
  - `object_shares` grants only `reference` right (referencing the object when creating/updating other resources), not detail read, exec, update or delete; owners/managers with `:share` permission manage shares; `config:share`/`secret:share` are held only by platform-channel roles, never team roles;
  - Missing, filtered-invisible or unauthorized objects uniformly return `404` (identical body to nonexistent); batch operations containing any invisible/unauthorized object return `404` for the whole batch and execute nothing.
- **Deny by default**: unknown permission expressions, missing catalog entries, unparseable role/key permissions, or missing environment/team context are always denied (fail-closed); missing data never allows.

### 5.4 Permission Catalog (Static, No Permission Table)

Expression grammar: `resource:action` (lowercase ASCII letters/digits/underscore, colon-separated) or `*` held only by `platform_admin`; no other wildcards, aliases or implicit actions. Static catalog below (expressions not listed are rejected `422` when writing roles/API keys):

| Resource | Actions | Scope/notes |
| --- | --- | --- |
| `user` | `list` `read` `create` `update` `delete` | Platform-only (including admin TOTP unbind) |
| `team` | `list` `create` `delete` | Platform-only |
| `team` | `read` `update` | Platform or own team (team governance) |
| `membership` | `manage` | Platform or own team (members/team roles/team API keys) |
| `role` | `list` | Platform or own team |
| `settings` | `read` `update` | Platform-only |
| `audit` | `read` `manage` | Platform-only |
| `identity` | `list` `read` `manage` `use` | Platform-only |
| `notification` | `read` `manage` | Platform-only |
| `environment` | `list` `read` `update` `use` | Environment scope (team/platform); `update` covers tags/security policy/file roots |
| `environment` | `create` `delete` `manage` `claim` | Platform-only |
| `node` | `list` `read` | Environment scope (Agent/Swarm node read-only) |
| `node` | `update` `manage` | Platform-only (enrollment rotation/revoke/batch upgrade) |
| `node_file` | `list` `read` | Environment scope; gated by `modules.node_files` |
| `node_file` | `update` | Platform-only and never held by team roles/keys; constrained by `modules.node_files_write`, environment policy and break-glass |
| `container` | `list` `read` `use` `create` `update` `delete` `logs` `exec` `share` | Environment/object scope; lifecycle start/stop/restart/pause/kill map to `use`, prune to `delete`; `exec` is high-risk |
| `image` | `list` `read` `create` `update` `delete` `scan` `cancel` `share` | Environment/object scope; pull/build map to `create`, tag to `update` |
| `volume` | `list` `read` `create` `delete` `use` `share` | Environment/object scope; no `update`; delete constrained by `allow_volume_delete` |
| `network` | `list` `read` `create` `delete` `use` `share` | Environment/object scope; no `update` |
| `project` | `list` `read` `create` `update` `delete` `use` `logs` | Environment/object scope (Stacks/Compose) |
| `service` | `list` `read` `create` `update` `delete` `logs` | Environment/object scope (Swarm/K8s workloads; scale/restart/trigger map to `update`) |
| `config` | `list` `read` `create` `update` `delete` `share` | Environment/object scope; `share` held only by platform-channel roles |
| `secret` | `list` `create` `update` `delete` `share` | Environment/object scope; no `read` (values never returned); `share` held only by platform-channel roles |
| `registry` | `list` `read` `create` `update` `delete` | Environment scope (Helm repos); gated by `modules.helm` |
| `*` | All | Only built-in `platform_admin`; static validation rejects other roles/keys |

### 5.5 Six Built-in Role Templates

Except `platform_admin`, templates contain no `*`; #57 implements them as built-in roles and validates they cannot be escalated. Expansion rule: labels below reference action sets in the Section 5.4 catalog.

| Template | Scope | Permission set (summary; exact expansion follows catalog) |
| --- | --- | --- |
| `platform_admin` | Platform | `*`; the only role allowed to hold `*`; undeletable, last active platform admin protected |
| `platform_operator` | Platform | All environment operational permissions except `environment:create/delete/manage/claim`; `environment:list/read/use/update`; `node:list/read/update/manage`; `node_file:list/read`; all `container`/`image`/`volume`/`network`/`project`/`service`/`config`/`secret`/`registry` actions (not `secret:share`/`config:share`); `team:list/read`, `role:list`, `settings:read`, `audit:read`; excludes `user:*`, `team:create/delete/update`, `settings:update`, `audit:manage`, `identity:*`, `notification:*`, `node_file:update`, `environment:claim`, `environment:manage` |
| `platform_viewer` | Platform | Read-only: `environment:list/read`, `node:list/read`, `node_file:list/read`, all environment resource `list`/`read`/`logs` (no `exec`, no create/update/delete/share/scan trigger/cancel), `team:list/read`, `role:list`, `settings:read`, `audit:read`; no write permissions; platform read-only channel audited per 5.6 |
| `team_owner` | Team | All non-platform-only permissions: `team:read/update`, `membership:manage`, `role:list`, `environment:list/read/update/use`, `node:list/read`, `node_file:list/read`, all environment resource actions (including `container:exec`, resource `:share` except platform-only `config:share`/`secret:share`) |
| `team_operator` | Team | `role:list`, `environment:list/read/use`, `node:list/read`, `node_file:list/read`, `container`/`image`/`volume`/`network`/`project`/`service`/`config`/`secret`/`registry` `list/read/create/update/delete/use/logs/exec/scan/cancel` (where applicable; excludes `:share`, `environment:update`, `membership:manage`, `team:*`) |
| `team_viewer` | Team | Read-only: `role:list`, `environment:list/read`, `node:list/read`, `node_file:list/read`, environment resource `list`/`read`/`logs` (no `exec`, no create/update/delete/share) |

Anti-escalation and protection: every role/team role/API key write validates expressions belong to the static catalog, are unique and contain no `*` (except built-in `platform_admin`); team roles/keys may not exceed the issuer's effective team permissions and may not contain platform-only actions; platform role assignment/disable/delete/demotion must retain at least one active `platform_admin`; removing/demoting a team owner must retain at least one team owner; self-granting roles above current permissions is rejected. Role/team/environment-grant changes take effect on the next request (no cross-request authorization cache).

### 5.6 Access Surface Metadata and Denial Semantics

- Every route (page, htmx fragment, JSON API, SSE, WS, machine endpoint, internal endpoint, probe) must declare in the route registry: `id`, `method`, `path`, `surface` (`page`/`fragment`/`api`/`sse`/`ws`/`machine`/`internal`/`probe`), `auth` (`public`/`session`/`api_key`/`session_or_api_key`/`machine_token`/`internal_token`/`none`), `module` (optional `modules.*` key), `permission` (catalog expression or empty = authenticated only), `scope` (`platform`/`team`/`environment`/`object`/`self`/`none`), `csrf` (`required`/`none`), `elevation` (optional `required`), `audit` (`none`/`success`/`denial`/`auth` etc. per #66), `rate_limit` (tier key or `exempt`). Routes without metadata must not register (test enforced).
- `GET /api/v1/access-surface` is generated from the same route registry, module gates and current `AuthzContext`: returns `allowed`, effective permissions and accessible pages/menu entries for the current scope (platform/team/environment); never returns other tenants' information or unconsumed entries; Web sidebar/button visibility, route guards and backend 403/404 use the same service/metadata. Access-surface entries without a frontend consumer must not be registered; machine/internal routes do not appear in UI access surface.
- Denial mapping (aligned with #33 error envelope):

| Situation | Status | Notes |
| --- | --- | --- |
| Unauthenticated / missing, invalid, expired, revoked credential / invalid owner | `401` | HTML full-page GET may 303 to `/login` (`return_to` allows only same-site relative paths to prevent open redirect); htmx fragments/API return 401 (htmx redirect header finalized by #34/#45); API includes `WWW-Authenticate: Bearer realm="containix"` |
| Module disabled or settings unreadable | `404` | Returned before authentication with the same body as an unregistered route |
| Authenticated but lacking permission/channel/platform-only/environment scope | `403` | Scope-layer denial; team key on platform resource `403` |
| CSRF/Origin validation failure | `403` | No business logic executed |
| break-glass required but missing/invalid | `403` | Fixed `ELEVATION_REQUIRED` |
| Object-layer invisible/no object permission/nonexistent | `404` | Same body as nonexistent object; whole batch 404; no existence leak |
| Rate limit exceeded | `429` | `RATE_LIMIT_EXCEEDED` + `Retry-After` (integer seconds >=1) |
| Module feature unavailable/dependency failure | 503 etc. | Existing matrix semantics (e.g. `SCAN_UNAVAILABLE`); no internal paths/stack traces |

- Authorization denials and denied writes follow route `audit` metadata (`outcome=denied`, with internal reason but no response leak); platform read-only channel/break-glass collection access and SSE/WS subscriptions write one allow audit per subscription, not per event. Rate-limit rejections are not audited (ADR 0012). Object 404 denials are audited internally with a uniform response.
- SSE/WS revalidation: authenticate/authorize before connect; filter each event by current database facts; revalidate session/permissions/environment visibility on each 15s heartbeat and at most every 30s while connected; on invalidation send SSE `reset` (`reason=auth_changed`) then close, or close WebSocket with private codes `4401` (unauthenticated/invalid), `4403` (permission revoked), `4408` (expired/idle timeout) (if #35 unifies frames/close codes, follow it, but never relax the 30s revalidation ceiling). Container/Pod logs, exec and Docker event streams are real-time streams without replay per matrix; subscription performs a visibility snapshot/current permission check by resource type, and platform read-only channel/break-glass subscriptions are audited as above.

## 6. break-glass Elevation and Multi-Tenant Isolation

- Compatible break-glass headers: `X-Containix-Elevation-Reason` and `X-Containix-Elevation-Seconds`. Usable only by `platform_admin` on a **user session (cookie)**; API keys, machine credentials, team keys and external login flows cannot use them. Effective only for that single request, not stored in the session, not shared across replicas, not persisted; every elevation-required request must resend them.
- Validation: `Reason` trimmed is 1–200 printable Unicode characters (control characters rejected); `Seconds` defaults to 300 when omitted and must be an integer 1–900; missing/invalid either means no valid elevation and returns `403 ELEVATION_REQUIRED`. Elevation never bypasses authentication, CSRF/Origin, module gates, environment policy (`allow_node_file_write` etc. apply to platform admins too) or authorization; it is only an additional explicit confirmation and audit context for high-risk operations (e.g. node file writes).
- Audit: every use writes an allow audit (including reason, seconds, operation, resource, request ID); missing/denied writes a failure audit (no sensitive content); `reason` is never executed as command/query text.
- Multi-tenant isolation: every query is constrained to the current scope (env/team/object), never relying on frontend hiding; resource IDs cannot cross environments/teams (service validates cross-table consistency); team API keys cannot access platform resources; object ownership/shares do not cross environments; file object keys are isolated per scope/object key; logs/audit include team/environment identifiers but never cross-tenant content; platform-channel access audited per 5.6. Cross-tenant denials return 403/404 per 5.6 without returning the other tenant's data.

## 7. SSRF, Upload and Path Safety

### 7.1 Outbound Requests and SSRF Tiers

All server outbound HTTP/connections use a dedicated client factory with environment proxy disabled (`Proxy: nil`), explicit TLS configuration (minimum TLS 1.2, certificate/hostname verification, no `InsecureSkipVerify`) and timeouts/response-size caps; hostname resolution validates both A/AAAA, rejects non-global addresses per IANA special-purpose registries and pins the connection to the validated IP (preserving Host/SNI, preventing DNS rebinding); redirects are disabled (or each hop revalidated, default 0); Go clients customize `DialContext` to check the actual dialed IP.

| Caller | Target constraints | Private/loopback | Link-local/metadata | Other |
| --- | --- | --- | --- | --- |
| `POST /api/v1/utils/git-test` | `http`/`https` only; HTTPS required with credentials; public targets | Deny | Deny | System proxy disabled, redirects forbidden, fixed 10/min limit, total timeout 10s, response body <=64 KiB, `settings:update` permission and audit |
| Notification channels (webhook/SMTP/Resend) | Scheme validated per channel type; email TLS verification cannot be disabled; `allow_private_target` defaults 0 | Deny by default; explicit `allow_private_target=1` audited | Deny by default; explicit unlock audited | Connect/total timeouts, response/error body caps, fixed recipients and 24h cap per matrix |
| Audit forwarders (webhook/Syslog) | Webhook HTTPS only; Syslog UDP/TCP only (TLS deferred); `allow_private_target` config defaults false | Deny by default; explicit unlock audited | Deny by default | At-least-once delivery in separate outbox; failures never block audit main path |
| Identity providers (OIDC/LDAP/SAML/SCIM) | Admin-configured; OIDC discovery/issuer and JWKS pinned; LDAPS/StartTLS certificate verification required; SAML metadata HTTPS | Allowed (internal IdP/directory required) | Deny metadata/link-local | Platform `identity:manage` only; timeouts/concurrency/response caps; no skip-verify |
| Helm repos | Admin-configured; HTTPS (internal self-signed requires explicit trusted CA, never disable verification) | Allowed (internal repos required) | Deny metadata/link-local | Environment authorization + `registry:*`; repo test/update audited |
| Environment endpoints / kubeconfig | Admin-configured; `socket` local socket only; `tcp` explicit by admin; kubeconfig inline `*-data` only, reject `exec`/`auth-provider`/`tokenFile`/path certs | Allowed (Docker TCP/K8s often internal/local) | Deny metadata/link-local | Platform/environment permissions; timeouts and response caps; errors never leak credentials |
| Agent tunnel/internal forwarding | Agent outbound only; server never dials Agent; internal forwarding uses registered `replicas.internal_url` and internal token only | Deployment internal network | N/A | `internal_url` validated at startup; redirects forbidden; user input never becomes forward target |

At minimum forbidden address families: `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`, `192.0.2.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/4`, `240.0.0.0/4`, `255.255.255.255/32`; IPv6 `::/128`, `::1/128`, `::ffff:0:0/96`, `64:ff9b::/96`, `64:ff9b:1::/48`, `100::/64`, `2001:db8::/32`, `fc00::/7`, `fe80::/10`, `ff00::/8`, plus metadata hostnames/IPs (`169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`). IPv4-mapped/NAT64 addresses must be canonicalized/unmapped before comparison.

### 7.2 Upload Whitelist and Validation

All uploads run after CSRF/Origin, permission, and module/environment gates; enforce rate/size limits first (`http.MaxBytesReader` + streaming count), then decode/re-encode by type; never trust client `Content-Type`, filename or extension; the server generates the object key (UUIDv7 + server-chosen extension) and never stores the original filename as a path.

| Upload | Allowed types | Size cap | Pixel/dimension cap | Other |
| --- | --- | --- | --- | --- |
| Avatar `POST /api/v1/profile/avatar` | PNG/JPEG only (magic bytes + full decode) | 1 MiB | Max side <=1024 px; total pixels <=1,048,576 | Reject APNG (`acTL`), SVG, GIF, WebP, animation; re-encode to strip metadata/ancillary chunks; 422 on failure |
| Brand logo `POST /api/v1/settings/logo` | PNG/JPEG only | 512 KiB | Max side <=2048 px; total pixels <=4,194,304 | Same as above; `settings:update` + audit |
| Login background `POST /api/v1/settings/login-background` | PNG/JPEG only | 2 MiB | Max side <=8192 px; total pixels <=40,960,000 | Reject animation; use `image.DecodeConfig` against pixel/dimension caps before decode, bound decode concurrency; same audit |
| Node file write `PUT /api/v1/environments/{envId}/files/content` | Any file bytes (controlled write) | 64 MiB | N/A | Path containment, reject symlinks, environment policy `allow_node_file_write` applies to platform admins too, `node_file:update` platform-only, `modules.node_files_write` gate, valid break-glass; no chmod/chown/recursive/batch/rename |

Image processing uses restricted Go standard library decoders with resource caps/concurrency semaphores; external ImageMagick etc. are forbidden; decode errors, truncation or over-limit files are rejected (fail-closed).

### 7.3 Path Safety

- **Shared storage object keys**: under `STORAGE_DIR` only server-generated relative object keys are used (subdirectory + UUIDv7 + extension matching fixed patterns such as `^[a-z0-9_-]+/[0-9a-f-]{36}\.(png|jpg)$`); the database stores relative keys only, never host absolute paths. Read/write goes through `os.OpenRoot(STORAGE_DIR)` (Go 1.24+, verified in Go 1.27.5) or equivalent `openat2`/`O_NOFOLLOW` containment; reject `..`, absolute paths, NUL/control characters, backslashes, symlinks (Lstat each component and reject) and `/proc`/device files; writes use same-directory temp file → `fsync` → atomic `rename` → database commit, cleaning orphans on failure; unique concurrent keys never overwrite. `/files/branding/{name}` and `/files/avatars/{name}` resolve only strict name patterns and database references, never join user paths, and errors leak no paths.
- **Node files**: only administrator-configured roots in `environment_file_roots` are allowed; URL-decode the request path once then reject NUL, control characters, absolute paths, `..`/`.` segments and symlinks (including final component); the Agent on Linux uses `openat2` with `RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS` (or equivalent per-component `openat`+`O_NOFOLLOW` to prevent TOCTOU); `os.Root` follows symlinks inside the root and alone cannot satisfy "reject symlinks"; reject cross-root/escape and write audits without host absolute paths. Bind mounts and hard links inside the root are indistinguishable from ordinary content and remain the matrix-documented residual risk (roots are admin-configured; whitelist is not tenant isolation); no chmod/chown/recursive delete/batch upload/archive download/rename/move/copy.
- **Archives/extraction**: v0.1.0 offers no server-side extraction of user uploads (except Stack build contexts bounded by #99/#100 and never extracted to arbitrary host paths); any future support must enforce zip-slip and decompression-bomb caps.

## 8. CSP, Security Headers, Cache, CORS and Redaction

### 8.1 Response Headers

| Response type | Headers and values |
| --- | --- |
| All responses | `X-Content-Type-Options: nosniff`; `X-Frame-Options: DENY`; `Referrer-Policy: strict-origin-when-cross-origin`; `Permissions-Policy: accelerometer=(), camera=(), display-capture=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), midi=(), payment=(), usb=(), xr-spatial-tracking=()`; `Cross-Origin-Opener-Policy: same-origin`; `Cross-Origin-Resource-Policy: same-origin`; `X-XSS-Protection: 0`; no `Server`/`X-Powered-By`/framework version |
| HTML pages | `Content-Security-Policy: default-src 'none'; script-src 'self' 'nonce-{nonce}'; style-src 'self' 'nonce-{nonce}'; img-src 'self' data:; font-src 'self'; connect-src 'self'; media-src 'none'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; manifest-src 'self'; worker-src 'none'` (random per-response nonce; no `unsafe-inline`/`unsafe-eval`; no inline event handlers; htmx 4/templ and local static assets aligned by #34/#46) |
| Non-HTML responses (JSON/SSE/files/errors) | `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'`; explicit `Content-Type` with `charset=utf-8` for HTML |
| HTTPS requests (trusted proxy says https) | `Strict-Transport-Security: max-age=31536000; includeSubDomains` (no preload by default; not sent over plain HTTP) |
| Sensitive responses (login/logout/MFA/session/settings/API/upload/export/errors) | `Cache-Control: no-store` (`no-cache` does not prevent storage); logout/session revocation adds `Clear-Site-Data: "cache", "cookies", "storage"` |
| Public branding assets `/files/branding/{name}` | `Cache-Control: public, max-age=31536000, immutable`; strong ETag (content hash); `Content-Type` server-recorded image/png or image/jpeg; anonymous |
| Avatars `/files/avatars/{name}` | `Cache-Control: private, max-age=3600`; strong ETag; authenticated session required; no public cache |
| Downloads (node files, audit exports) | `Content-Disposition: attachment`; `Content-Type: application/octet-stream` (or known safe type); `nosniff`; `Cache-Control: no-store` |
| Static assets `/static/*` | Local build artifacts; fingerprinted filenames use `public, max-age=31536000, immutable`, otherwise `public, max-age=3600` + ETag; no CDN |

### 8.2 CORS and Cross-Origin Boundaries

- Default and only v0.1.0 policy: same-origin access; emit no `Access-Control-Allow-Origin`/`Access-Control-Allow-Credentials`/`Access-Control-Allow-Headers`; cross-origin browser requests are not allowed (the API serves server-side automation with Bearer and needs no CORS; Web does not call JSON-only page endpoints).
- Never combine `*` with credentials, never reflect `Origin`, never allow `null`, never treat CORS as access control (every request still authenticates/authorizes independently).
- If a future ADR introduces cross-origin browser clients: HTTPS exact-origin allowlist only, `Vary: Origin`, no wildcard/prefix matching, preflight never authorizes, tokens never placed where cross-origin scripts can read them.
- SSE/WS same-origin validation: no CORS allow headers; WebSocket handshake `Origin` must exactly match the expected origin (missing rejected); SSE `Origin` if present must match, relying on SameSite cookies and absence of CORS to prevent cross-origin reads.

### 8.3 Sensitive Response and Log/Audit Redaction

- Values forbidden in logs, error responses, audit details, URLs/query strings and metric labels: passwords, `password_hash`, TOTP secret/URI, session tokens and Cookie headers, CSRF tokens, API/node/enrollment/SCIM/internal token plaintext and hashes, OAuth/OIDC/SAML code/state/verifier/assertion, kubeconfig contents and credentials, encryption key material, Webhook/HMAC/mail secrets, `stacks.git_auth`, environment enrollment secrets, `Authorization`/`Proxy-Authorization` headers, credential fields in request bodies.
- Logs: structured `slog` JSON + `request_id`; use redacting types (Stringer outputs `[REDACTED]`) and field-name filtering; never log auth request bodies, never log full URL query strings (redact keys such as `token`/`code`/`state`/`cursor`); errors log internal category + request ID only, never return stack traces/SQL/host absolute paths/internal addresses to clients.
- Responses: read/list endpoints never return encrypted column plaintext or credentials; plaintext secrets are returned once only in authorized management responses such as create/rotate with `Cache-Control: no-store`; public `/api/v1/settings/public` strictly keeps the fixed 6-field whitelist (`system_name`, `logo_url`, `default_locale`, `registration_enabled`, `theme`, `login`) and never leaks `modules`/`security`/`agent`/`updated_by`/`logo_path`/`login.background_path`.
- Audit: record success/denial/mandatory/auth events per #66 contract; `details` is redacted before writing; audit rows contain no plaintext secrets; `actor_id` uses internal user/API key IDs, never tokens; failed logins do not log passwords or sensitive values beyond #66 field conventions; audit/log retention and access follow #66/#133.

## 9. Rate-Limit Tiers (Confirming ADR 0012 Defaults)

Values match ADR 0012 and the [Non-Functional Capability Decision Table](./non-functional-decisions.md); this issue does not change them, nor scope, exemptions, per-replica local in-memory scope or failure semantics:

| Tier | Rate/burst | Key | Applies to |
| --- | --- | --- | --- |
| Auth/credential IP tier | `20/min`, burst `20` | Client IP (trusted-proxy parsed) | Web/API login, registration, MFA verification, TOTP verify/enable/disable, password change/reset, SSO callback/exchange and other public/credential endpoints |
| Auth/credential account tier | `10/min`, burst `10` | Target account/identifier (hash of normalized email or user ID; never plaintext token) | Same; unknown accounts also consume the normalized-identifier bucket (no account enumeration signal) |
| API default tier | `300/min`, burst `60` | Authenticated principal (session/API key ID), or client IP when unauthenticated | All non-exempt `/api/v1` routes (including SCIM/machine APIs unless separately declared) |
| Tool endpoint tier | `10/min`, burst `10` | Authenticated principal/client IP | `POST /api/v1/utils/git-test` fixed tier |
| Exempt | Not counted | — | `/health`, `/ready`, `/metrics`, `/internal/*`, SSE/WS and log streams (connect/upgrade and messages); Web read-only pages and static assets are not counted by the app limiter |

Over limit returns `429`, stable error code `RATE_LIMIT_EXCEEDED`, integer-second `Retry-After` (>=1); rate-limit rejections are not audited and only emit structured logs/metrics; limiter internal errors fail-open (warning/metric) and continue to authentication/authorization (still fail-closed); over-limit requests themselves are rejected with 429. Authentication failures remain audited per AUD-01.

## 10. SSO (M6) Boundaries and Invariants

- OIDC: authorization code + PKCE S256 only; `state`/`nonce` 32 random bytes stored one-time; `code_verifier` only #41 envelope ciphertext; discovery and issuer pinned; callback returns only a one-time exchange code (60s) to same-origin `POST /api/v1/auth/oidc/exchange` to establish a local session; verify `id_token` signature/JWKS/`iss`/`aud`/`exp`/`nonce` fully; no email auto-binding; unique binding in `identity_provider_bindings`.
- LDAP: LDAPS or StartTLS, certificate verification cannot be disabled, private CA explicitly configured; bind timeouts/concurrency caps; groups map only to teams (never platform permissions); directory deletion does not disable local accounts; no nested groups/built-in scheduler (deferred).
- SAML: SP-initiated only; direct assertion signature verification + time windows + bounded clock skew; `saml_assertion_replays` cross-replica unique replay prevention; one-time RelayState + exchange code; transient NameID rejected; groups map only to teams; SLO local-first best-effort.
- SCIM: independent Bearer token (`cnxt_`, prefix + hash only, rotation/revocation immediate); minimal inbound Users/Groups; delete = disable; no `/Bulk`/outbound sync; RFC 7644 error body and `application/scim+json`.
- All SSO logins end in the same opaque local session Cookie/CSRF/generation/revocation rules; identity providers only answer "who", permissions remain platform roles/team roles/environment grants/object ownership.

## 11. Executable Spec Test Targets (Downstream)

#32 delivers documented specifications and constants only and does not preempt implementation such as #38/#49; no runtime code or tests are added in this issue. Implementation issues must turn the following rules into unit/spec/integration/E2E tests included in `mise run verify`:

| Area | Required assertions | Owner |
| --- | --- | --- |
| Tokens/passwords/TOTP | Token format/prefix/hash length and uniqueness; Argon2id PHC params, rehash, dummy verification; TOTP ±1 window, replay rejection (including concurrent conditional update), challenge 5-attempt cap and one-time consumption | #49/#51 |
| Session/CSRF/Origin | Cookie attributes and `__Host-`; absolute/idle expiry and generation revocation; single session; login/logout/logout-all; CSRF/Origin rejection matrix (missing/cross-origin/`null`/Referer fallback); WebSocket Origin and SSE/WS 30s revalidation | #50/#54/#60 |
| API key | Bearer parsing; personal/team scope; immediate invalidation on owner disable/team removal; permission bound and anti-escalation; expiry/revocation/`last_used_at` throttling; 401 vs 403; audit contains no plaintext/hash | #57/#64/#60 |
| Authorization/access surface | Platform/team dual-channel golden matrix; independent env grant/tag/exception evaluation and levels; object ownership/share reference-only; batch invisible all-404; 403/404 anti-enumeration; module disabled pre-auth 404; route metadata completeness and access-surface single source | #43/#57/#58/#60 |
| break-glass | Platform-admin session only; reason/seconds validation; missing/invalid/expired 403 `ELEVATION_REQUIRED`; no bypass of environment policy/module; per-use audit | #142/#60 |
| SSRF/upload/path | Private/loopback/link-local/metadata/mapped address denial; DNS rebinding IP pinning; redirect/proxy disabled; image type/pixel/animation/re-encode; `os.Root`/`openat2` escape and symlink rejection; 64 MiB limit | #69/#121/#122/#124 |
| Headers/CSP/cache/CORS/redaction | Security headers and CSP nonce/no-inline; `no-store`/ETag/immutable; no CORS headers; log/error/audit redaction field table; log-injection newline handling | #42/#43/#150 |
| Rate limiting | Tier 429 + `Retry-After`, dual-dimension auth, exemptions, local scope and fail-open | #54 |

## 12. Sources

- OWASP Password Storage Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
- OWASP Session Management Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html
- OWASP Cross-Site Request Forgery Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html
- OWASP Server-Side Request Forgery Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html
- OWASP File Upload Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html
- OWASP Path Traversal Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Path_Traversal_Prevention_Cheat_Sheet.html
- OWASP HTTP Security Response Headers Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html
- OWASP Content Security Policy Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
- OWASP CORS Security Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/CORS_Security_Cheat_Sheet.html
- OWASP Logging Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html
- RFC 9106 Argon2: https://www.rfc-editor.org/rfc/rfc9106.html
- RFC 6238 TOTP: https://www.rfc-editor.org/rfc/rfc6238.html
- RFC 4226 HOTP: https://www.rfc-editor.org/rfc/rfc4226.html
- RFC 6750 Bearer Token Usage: https://www.rfc-editor.org/rfc/rfc6750.html
- RFC 9110 HTTP Semantics: https://www.rfc-editor.org/rfc/rfc9110.html
- RFC 9111 HTTP Caching: https://www.rfc-editor.org/rfc/rfc9111.html
- RFC 7636 PKCE: https://www.rfc-editor.org/rfc/rfc7636.html
- RFC 7643/7644 SCIM: https://www.rfc-editor.org/rfc/rfc7643.html · https://www.rfc-editor.org/rfc/rfc7644.html
- NIST SP 800-63B-4: https://pages.nist.gov/800-63-4/sp800-63b.html
- Go 1.27.5 `net/http` (`CrossOriginProtection`): https://pkg.go.dev/net/http@go1.27.5#CrossOriginProtection
- Go 1.27.5 `os.Root`: https://pkg.go.dev/os@go1.27.5#Root
- `golang.org/x/crypto/argon2` (v0.62.0 consulted 2026-12-25): https://pkg.go.dev/golang.org/x/crypto/argon2
- Fetch Metadata Request Headers: https://www.w3.org/TR/fetch-metadata/
- IANA IPv4/IPv6 Special-Purpose Address Registries: https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml · https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry.xhtml
- MDN `Set-Cookie`: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie
- MDN `Clear-Site-Data`: https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Clear-Site-Data

# ADR 0016: Authentication, Sessions and API Keys

[简体中文](../../zh-CN/adr/0016-authentication-sessions-and-api-keys.md)

> Status: Draft (pending review)

## Context

[ADR 0004](./0004-auth-and-session.md) already decided to drop browser JWT access/refresh in favor of opaque server-side cookie sessions and API keys, but matrix AUTH-01/02/03/09/11 and ENV-07/08/09 plus the data model still need #32 to fix executable session attributes, token format/hash, session generation and revocation reasons, CSRF/Origin and SSE/WS revalidation boundaries, login/TOTP flow, API key scope and denial semantics, password/TOTP/SSO boundaries, break-glass and recovery policy. These rules are also inputs to #49/#50/#51/#54/#37. The schema was finalized by #31; this ADR adds no tables/columns.

## Decision

Normative constants and rule tables are in the [Security Baseline](../specs/security-baseline.md) (draft, pending review), Sections 1–4, 6, 9 and 10. This ADR fixes:

- **Opaque sessions**: the plaintext session token is `cnxs_` + unpadded base64url of 32 random bytes; `user_sessions` stores only the lowercase hex SHA-256 hash. The cookie is `__Host-containix_session` (`HttpOnly; Secure; SameSite=Lax; Path=/`, no `Domain`, non-persistent). Default absolute lifetime 12 hours, idle timeout 60 minutes, evaluated with database time; `last_seen_at` writes at most once every 5 minutes per session. Login must create a new session token and never promote a pre-auth token; `security.single_session` revokes older sessions in the same transaction on login.
- **Session generation and revocation**: validation requires the session unrevoked and unexpired, the user active/not deleted, and `user_sessions.generation = users.session_generation`. Self password change, admin password reset, user disable, and TOTP enable/disable/admin unbind increment the generation and revoke sessions (constant reasons `password_changed`/`admin_reset`/`user_disabled`/`totp_changed`/`totp_admin_reset`); logout/logout-all use `logout`/`logout_all`. New logout routes are `POST /api/v1/auth/logout` and `POST /api/v1/auth/logout-all` (POST only, CSRF/Origin validated, clear cookies and return `Clear-Site-Data`).
- **CSRF and Origin**: unsafe methods on cookie sessions and public forms (login/registration/MFA/password reset/logout) validate both a CSRF token and Origin/Referer: pre-auth uses random double-submit; for authenticated sessions the expected token is derived as `HMAC-SHA256(session_token, "containix-csrf-v1")`, and the `__Host-containix_csrf` cookie (not HttpOnly) plus form field `_csrf` or `X-CSRF-Token` must all match. The expected origin comes from the trusted public origin (or trusted-proxy/direct Host); `Origin: null` and prefix/suffix matching are rejected. Go 1.25+ standard library `net/http.CrossOriginProtection` is an additional Fetch Metadata/Origin layer with no bypass patterns. Only cookie-session SSE/WS need same-origin checks; WebSocket requires an exact same-origin `Origin`; after connecting, SSE/WS revalidate database facts on every 15s heartbeat and at most every 30s, sending `reset` (`auth_changed`) or closing with private codes on invalidation (see [ADR 0010](./0010-sse-cursor-and-reconnect.md) and Security Baseline 5.6).
- **API keys**: only `Authorization: Bearer cnx_<43 chars>`; query parameters/cookies/`X-API-Key` are rejected. Plaintext is returned once only on create; the database stores a 12-char display prefix and SHA-256 hash. Personal keys inherit the owner's live platform/team permissions; empty `permissions` means no narrowing, non-empty is an upper-bound intersection. Team keys use only the given team channel, require non-empty permissions bounded by the issuer's live team permissions, must exclude platform-only actions and `*`, and always get 403 on platform resources. Default expiry 90 days, max 365 days, revocable with history retained; owner disable/delete or team removal invalidates immediately; `last_used_at` is written at most every 60s. Key creation/revocation is user-session only (team keys also need `membership:manage`). Invalid/expired/revoked credentials return 401, insufficient permission/channel on valid credentials 403, invisible objects 404; rate limiting and audit follow Security Baseline Sections 4/9 and [ADR 0012](./0012-rate-limit-scope.md).
- **Passwords and TOTP**: new passwords are 12–128 Unicode scalar values and <=1024 UTF-8 bytes, with no forced composition or periodic rotation; stored as Argon2id (`m=65536` KiB, `t=3`, `p=4`, 16-byte salt, 32-byte output) PHC string; rehash on login when parameters are below defaults; verify unknown users against a same-parameter dummy hash; bound concurrent KDFs. TOTP fixes HMAC-SHA1/6 digits/30s/±1 step, a 20-byte random secret encrypted via #41 envelope, and `last_used_at` recording the accepted step boundary with conditional update rejecting replay; `mfa_login` challenges live 5 minutes, max 5 attempts, one-time; admin unbind needs `user:update` and audit. v0.1.0 has no one-time recovery codes (no table); recovery path is admin unbind/password reset plus an operator emergency procedure.
- **break-glass**: keep `X-Containix-Elevation-Reason` and `X-Containix-Elevation-Seconds`, usable only on a platform-admin user session, per-request and non-persistent; `Reason` 1–200 printable characters, `Seconds` defaults to 300 and ranges 1–900; missing/invalid returns 403 `ELEVATION_REQUIRED`; never bypasses module gates, environment policy (`allow_node_file_write` applies to platform admins too), CSRF or authorization, and every use is audited. API keys or sessionless machine credentials cannot trigger it.
- **SSO boundary**: OIDC/LDAP/SAML/SCIM are implemented in M6 (#125–#129) without changing local session/CSRF/authorization models; OIDC requires authorization code + PKCE S256, one-time state/nonce, issuer/JWKS validation, callback returning only a one-time exchange code (60s); LDAP requires TLS certificate verification; SAML is SP-initiated only with signature/window/replay dedupe; SCIM uses an independent `cnxt_` token; none auto-bind by email, groups map only to teams, and SSO eventually creates an opaque local session. An empty `password_hash` disables local password login for SSO users.

## Alternatives

- Keeping JWT/self-contained tokens: no browser SPA consumer, revocation and generation need an extra blacklist and are error-prone; already rejected by ADR 0004; this ADR adds no dual-token or refresh.
- Persistent session cookies or `SameSite=Strict`: persistent cookies increase shared-terminal risk; `Strict` breaks external links and top-level OIDC callbacks; `Lax` + `__Host-` + CSRF/Origin is sufficient; rejected.
- HMAC or salted slow hashing for tokens: tokens are 256-bit random high-entropy values, SHA-256 is sufficient and index-friendly; slow hashing would burden every request; rejected.
- Argon2i/scrypt/bcrypt/PBKDF2: Argon2id is the RFC 9106/OWASP first choice; bcrypt has a 72-byte limit and is legacy, PBKDF2 only for FIPS needs; rejected.
- SHA-256 TOTP or a ±2 step window: SHA-1 is the RFC 6238 default and compatible with common authenticators; ±1 covers clock/network drift while ±2 expands replay surface; rejected.
- Server-side persistent break-glass state or a recovery-code table: requires new schema/cross-replica state despite #31's finalized single initial schema; per-request explicit headers plus admin unbind path chosen instead; new tables rejected.
- API keys via cookie/query parameter or multiple headers: expands leak surface and causes CSRF confusion; Bearer-header-only chosen.

## Consequences

- Reverse proxies must provide HTTPS, accurate client IP and forwarded-proto headers, and configured trusted-proxy CIDRs; otherwise Secure cookies, Origin checks and IP rate limiting break (deployment doc updated).
- Every request reads at least session/API key and user state (request-scoped memoization allowed, no cross-request cache), increasing database reads in exchange for immediate revocation and non-sticky replicas.
- Login uses 64 MiB Argon2id and must bound concurrency; auth-tier rate limiting plus dummy verification mitigate credential stuffing and enumeration. Losing the only admin's TOTP requires operator intervention, a documented risk.
- Downstream implementation/tests: sessions/cookies/CSRF/login/TOTP by #49/#50/#51/#54, API keys by #57/#64, SSO by #125–#129; acceptance assertions in Security Baseline Section 11 must be included in `mise run verify`.
- Open dependencies: #33 finalizes error envelope/code names; #36/#38 aggregate trusted-proxy/public-origin config names; #35/#34 unify WS frame/close codes and htmx redirect details; #41 provides envelope encryption.

## Sources

- OWASP Password Storage Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
- OWASP Session Management Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html
- OWASP Cross-Site Request Forgery Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html
- OWASP Multifactor Authentication Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html
- RFC 9106 Argon2: https://www.rfc-editor.org/rfc/rfc9106.html
- RFC 6238 TOTP: https://www.rfc-editor.org/rfc/rfc6238.html
- RFC 4226 HOTP: https://www.rfc-editor.org/rfc/rfc4226.html
- RFC 6750 Bearer Token Usage: https://www.rfc-editor.org/rfc/rfc6750.html
- RFC 7636 PKCE: https://www.rfc-editor.org/rfc/rfc7636.html
- Go 1.27.5 `net/http.CrossOriginProtection`: https://pkg.go.dev/net/http@go1.27.5#CrossOriginProtection
- `golang.org/x/crypto/argon2` (v0.62.0 consulted 2026-12-25): https://pkg.go.dev/golang.org/x/crypto/argon2
- NIST SP 800-63B-4: https://pages.nist.gov/800-63-4/sp800-63b.html

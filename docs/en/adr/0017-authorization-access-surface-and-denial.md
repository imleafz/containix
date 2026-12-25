# ADR 0017: Authorization Chain, Access Surface and Denial Semantics

[简体中文](../../zh-CN/adr/0017-authorization-access-surface-and-denial.md)

> Status: Draft (pending review)

## Context

[Architecture](../architecture.md) requires authorization to be evaluated per request from database facts with tokens carrying no authorization. Matrix AUTH-06/07/08/11, API-02, ENV-07 and the schema still need #32 to fix the permission catalog/action set, six built-in role templates, platform/team dual channels, environment grants/tags/time-limited exceptions, object ownership/share boundaries, 403/404 semantics and anti-enumeration, module gate order, access-surface metadata and multi-tenant isolation. #43/#57/#58/#60 depend on these rules for the route registry, permission catalog, engine and coverage tests.

## Decision

Normative catalog, templates, metadata fields and denial matrix are in the [Security Baseline](../specs/security-baseline.md) (draft, pending review), Sections 5–6. This ADR fixes:

- **Per-request evaluation with no authorization cache**: each request builds `AuthzContext` from database facts: user status, platform roles, per-team membership and team roles, `environment_grants`/`environment_tags`/valid `environment_grant_exceptions`, `object_ownership`/`object_shares`, session/API key status and `modules.*`; tokens and API keys carry no role/permission claims. Memoization within a request is allowed; cross-request authorization result caching is forbidden. `authz_epoch` may only be a future bounded-cache invalidation hint, never an authorization fact.
- **Middleware order**: request ID/recovery/security headers → route match and metadata → **module gate (disabled or `system_settings` unreadable returns 404 before authentication, anti-enumeration, fail-closed)** → rate limit (ADR 0012) → authentication → CSRF/Origin (cookie/public-form unsafe methods) → authorization → handler/service → audit → response. The module gate precedes authentication (implementing the matrix requirement that disabled-module endpoints return 404 before authentication); pages and APIs share services and authorization rules, handlers must not duplicate authorization.
- **Dual channels and grant levels**:
  - The platform channel uses permissions from `roles(team_id IS NULL)`. Platform-role read permissions may read all non-deleted environments without an explicit environment grant (platform read-only/operations channel), but collection subscriptions/cross-environment access are audited per Security Baseline 5.6; writes remain subject to permissions, environment policy, module gate and break-glass.
  - The team channel evaluates each team T independently: active membership in T + team role capabilities in T + environment scope granted to T (edges/tags/exceptions, levels `environment:read` < `environment:use` < `environment:manage`, higher implies lower). **Never union permissions or environment scope across teams/channels**; any single fully-satisfying channel allows. `environment:manage`, `environment:create/delete/claim` are platform-only.
  - The object layer uses `object_ownership` as the single ownership fact source; the server strips `containix.*`/`com.docker.compose.*` labels; `object_shares` grants only `reference` right (not read/use/delete); `config:share`/`secret:share` are held only by platform-channel roles. Unowned objects are visible to environment-scope users, claiming `environment:claim` is platform-only.
- **Permission catalog and role templates**: the static catalog matches exact `resource:action`; only built-in `platform_admin` may hold `*`; there is no permission table. The catalog covers every matrix resource/action (including `node_file`, `image:scan`, `:share`, `secret` without `read`) and defines six built-in templates: `platform_admin`, `platform_operator`, `platform_viewer`, `team_owner`, `team_operator`, `team_viewer`. Writing roles/team roles/API keys validates expressions are in the catalog, unique and non-escalating: team roles/team keys cannot exceed the issuer's live team permissions and cannot contain platform-only actions; self-escalation is forbidden; last platform admin and last team owner are protected.
- **Access-surface metadata**: every route (page, fragment, API, SSE, WS, machine, internal, probe) must declare in the route registry `surface`, `auth`, `module`, `permission`, `scope`, `csrf`, `elevation`, `audit`, `rate_limit`; undeclared routes must not register. `GET /api/v1/access-surface` is generated from the same metadata, module gates and current `AuthzContext`, returning `allowed`/effective permissions/pages/menu entries for the current scope for UI visibility, route guards and backend denials; entries without a consumer must not be registered, and machine/internal routes do not appear in the UI access surface.
- **401/403/404 and anti-enumeration**: unauthenticated or invalid/expired/revoked credential/owner-invalid → 401 (HTML full-page GET may 303 to login with `return_to` restricted to same-site relative paths); module disabled → 404 before authentication; authenticated but lacking permission/channel/platform-only/environment scope → 403; CSRF/Origin failure → 403; missing/invalid break-glass when required → 403 `ELEVATION_REQUIRED`; object-layer invisible/nonexistent/no-object-permission → 404 with a body identical to nonexistent, and any invisible object in a batch returns 404 for the whole batch; rate limit → 429. Denied writes/denials write `outcome=denied` audit per route metadata (response leaks no reason); rate-limit rejections are not audited; platform read-only channel/break-glass collection subscriptions write one allow audit each.
- **SSE/WS revalidation**: authenticate/authorize before connect, filter each event by current database facts; while connected revalidate session/permissions/environment visibility on every 15s heartbeat and at most every 30s; on invalidation send SSE `reset` (`auth_changed`) or close WebSocket with a private close code. Container/Pod logs, exec and Docker event streams are real-time streams without replay, checked against the subscription visibility snapshot and current resource permissions (aligned with #35).
- **Multi-tenant isolation**: every query is scope-constrained (env/team/object), never relying on frontend visibility; cross-table environment consistency is validated by service transactions; team API keys always get 403 on platform resources; object ownership/shares do not cross environments; file object keys, audit and logs never leak cross-tenant content; platform-channel access is audited per 5.6.

## Alternatives

- Embedding roles/permissions in JWTs or API keys to reduce queries: cannot react immediately to disable/team removal/permission revocation and conflicts with the hard constraint of per-request database facts; rejected.
- Long-lived in-process authorization cache (e.g. `authz_epoch` cache): multi-replica invalidation and immediate revocation are hard; no cross-request cache, `authz_epoch` only as a future bounded-cache hint; rejected for now.
- Ad-hoc `if role == ...` checks per route: easy to miss pages/fragments/APIs/machine endpoints and diverge from the access surface; unified route metadata + service engine chosen; scattered checks rejected.
- Unioning permissions/environment grants across teams: amplifies privilege (team A capability + team B grant), the matrix explicitly requires per-team evaluation without union; rejected.
- Returning 403 for object-layer denials: leaks object existence; matrix requires object-layer 404 and scope-layer 403; rejected.
- Authenticating before returning 404 for disabled modules: conflicts with matrix "404 before authentication" and anti-enumeration; rejected.
- Platform roles bypassing audit to access all environments: platform read/operations channel is needed but must be audited for ENV-07/AUD-01; unaudited bypass rejected.
- Deriving environment grants from wildcards/role capabilities automatically: weakens least privilege and explicit grant edges; rejected.

## Consequences

- Each request reads multiple authorization tables and evaluates them (request-scoped memoization allowed), increasing database reads in exchange for immediate revocation, multi-replica consistency and a simple invalidation model. Indexing/batching is allowed but must not relax fact sources or time boundaries.
- The route registry becomes a mandatory contract: #43 builds metadata and coverage tests first; #60 verifies pages/fragments/APIs/machine routes all declare permissions and no privilege leak; new routes without metadata fail tests.
- #57 implements the permission catalog/templates as static validation; catalog changes must sync the Security Baseline and tests; `*` and platform-only boundaries are pinned by tests.
- `config:share`/`secret:share` can be granted only by platform-channel roles; team owners need a platform admin. Team self-service sharing is narrower than some legacy behavior, an intentional tightening.
- Object-layer 404 internal audits may create many denial records; handle with #66 retention/drop policy; rate-limit rejections are not audited to avoid flooding.
- Downstream acceptance: #43/#57/#58/#60 cover golden matrix, 403/404, module gate order, single-source access surface and audit truth; assertions in Security Baseline Section 11.

## Sources

- OWASP Authorization Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html
- OWASP Access Control Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Access_Control_Cheat_Sheet.html
- OWASP Insecure Direct Object Reference Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html
- OWASP Multi-Tenant Security Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Multi_Tenant_Security_Cheat_Sheet.html
- OWASP Session Management Cheat Sheet (revocation/revalidation): https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html
- [Feature–Page–API Alignment Matrix](../specs/feature-page-api-matrix.md), [Data Model](../data-model.md), [Architecture](../architecture.md)

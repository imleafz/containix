# API Contract, Error Model and Route Conventions (Draft)

[简体中文](../../zh-CN/specs/api-contract.md)

> Status: **Draft, pending review** (issue #33). This document is the executable specification for #33; it does not mean any capability is implemented or reviewed. Decisions and rationale are in [ADR 0019](../adr/0019-api-contract-and-route-conventions.md).
>
> Relationship: product scope is in the [product specification](../spec.md); system structure is in [Architecture](../architecture.md); capability surfaces and canonical paths are in the [Feature–Page–API Alignment Matrix](./feature-page-api-matrix.md); non-functional decisions are in the [Non-Functional Capability Decision Table](./non-functional-decisions.md); data columns and constraints are in the [Data Model](../data-model.md); authentication, authorization and security semantics are in the [Authentication, Authorization and Security Baseline](./security-baseline.md) (ADR 0016–0018). This document finalizes the error envelope, wire error codes, pagination/filtering, the OpenAPI 3.2.1 contract gate, route metadata and htmx response conventions. Implementation is carried by #38/#39/#43/#62 and downstream domain issues; this document does not pre-empt business code.

## 1. Versioning and Surfaces

### 1.1 Version Prefix

- All JSON APIs, SSE and machine APIs use the path prefix `/api/v1`; there is no header version negotiation, query-parameter version or `Accept` media-type version. The version is determined solely by the path segment.
- Neither the legacy implementation nor the current skeleton has a root `/version`; do not add a root `/version`. The existing `GET /api/v1/version` remains an **anonymous read-only** endpoint and returns `data: {version: string}` (the build version string) in the envelope of this document; route metadata is shown in Section 8.4. #43 landed the envelope and metadata; #62 landed the OpenAPI descriptor, artifact and gate.
- No trailing slash: except for static asset prefixes and the sole `surface=probe` + `auth=ops_token` fixed `/debug/pprof/` prefix exception, route paths do not end with `/`; `/api/v1/foo/` returns `404 NOT_FOUND` without a redirect, avoiding method changes.
- OpenAPI `info.version` is the contract version (`1.0.0` for `/api/v1`) and is independent of the running build version returned by `GET /api/v1/version`; the `openapi` field is fixed to `"3.2.1"`.

### 1.2 Contract Coverage

| Route class | Example | In OpenAPI contract | Route registry `surface` |
| --- | --- | --- | --- |
| JSON API | `/api/v1/environments/{envId}` | Yes | `api` |
| SSE event stream | `/api/v1/events/stream` | Yes, `text/event-stream` + `itemSchema` | `sse` |
| WebSocket handshake | exec endpoint handshake | Yes (`101` response; frame protocol in [Agent and Tunnel Protocol v1](./agent-tunnel-protocol-v1.md) Section 8) | `ws` |
| Machine endpoints | `/api/v1/agent/*`, `/api/v1/scim/v2/*` | Yes (SCIM success/error bodies follow RFC 7644 exception, see 3.6) | `machine` |
| Pages / htmx fragments | Web pages and form submissions | No (enforced by route registry; see Section 6) | `page` / `fragment` |
| Internal endpoints | `/internal/*` | No | `internal` |
| Probes/metrics | `/health`, `/ready`, `/metrics`, pprof | No | `probe` |

- The public OpenAPI contract describes only HTTP operations under `/api/v1`; pages, fragments, internal endpoints and probes do not appear in the public contract, but all must register route metadata (Section 8).
- `/internal/*` uses a separate internal token header `X-Containix-Internal-Token` (isolated from user credentials; missing/invalid returns `401 UNAUTHENTICATED`; when internal forwarding is disabled or the token is unconfigured returns `404 NOT_FOUND` like an unregistered route); internal requests also use the error envelope of this document, and the token is never logged.

## 2. Resource and Representation Conventions

### 2.1 Paths and Resource Naming

- Canonical paths follow the [Feature–Page–API Alignment Matrix](./feature-page-api-matrix.md) and are not renamed unilaterally; resources use plural nouns (`environments`, `containers`, `images`, `teams`, `apikeys`, etc.); no new CRUD verb paths.
- Scope nesting keeps the matrix hierarchy: environment scope `/environments/{envId}/...`, `/docker/{envId}/...`, `/kubernetes/{envId}/...`, `/helm/{envId}/...`; team scope `/teams/{id}/...`; no cross-environment collection shortcuts.
- Non-CRUD state transitions use action subresources: `POST /{resource}/{id}/<verb>` (e.g. `start`, `stop`, `redeploy`, `rotate`, `verify`, `claim`). Batch operations use the dedicated batch endpoints fixed by the matrix (Section 5.4), not `?ids=`.
- Path parameters are declared in braces and keep matrix names (`{envId}`, `{id}`, `{taskId}`, `{batchId}`, `{provider_id}`, etc.); path parameter names match OpenAPI templates; only single-segment parameters are allowed, no wildcard parameters.
- Legacy compatibility fields (`stacks.git_url`/`git_branch`/`git_auth`, `allow_devices`, audit cleanup `days`) are retained per matrix Section 4; writing non-empty `git_*` returns `422 GIT_SOURCE_DEFERRED` before storage.

### 2.2 Identifiers, Field Naming and Value Formats

- Business identifiers are UUIDv7 strings (`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`); never use auto-increment integers or slugs as primary keys. A path identifier that is not a valid UUIDv7 is treated as nonexistent and returns `404 NOT_FOUND` (without leaking format details).
- JSON fields and query parameters use `lower_snake_case`; error codes use `UPPER_SNAKE_CASE`; path parameters keep matrix names.
- Timestamps are RFC 3339 UTC strings with millisecond precision (`2026-12-25T09:00:00.000Z`), derived from database UTC millisecond timestamps; request times accept the same format. Duration/second fields use integer seconds (e.g. `*_seconds`).
- Booleans use JSON `true`/`false`; integers are not encoded as strings; nullable fields return `null` or a value per schema.
- Response objects include all schema fields by default: optional fields are omitted only when the schema marks them optional; non-null fields must not use `omitempty` to hide `0`/`false`/empty strings; nullable fields use `null`. Clients must ignore unknown response fields.
- Secrets are write-only: passwords, TOTP secrets/URIs, API key plaintext, enrollment secrets, session/cookies, CSRF, kubeconfig, `*_encrypted` ciphertexts, webhook/mail secrets, etc. never appear in list/read responses, error `message`/`data`, logs or audit; plaintext is returned once only in authorized create/rotate responses with `Cache-Control: no-store`.
- Default request body limit is `1 MiB` (`1048576` bytes); endpoints may declare lower or higher limits in OpenAPI `x-containix-max-body-bytes` (uploads per security baseline: avatar 1 MiB, logo 512 KiB, login background 2 MiB, node file write 64 MiB; stack build context about 2 MiB). Exceeding returns `413 PAYLOAD_TOO_LARGE` (inline node-file preview overflow is `413 NODE_FILE_TOO_LARGE`).
- JSON request bodies use strict decoding: unknown fields (including nested) return `422 VALIDATION_ERROR` with `data.fields` pointing at the field and `code=unknown_field`; JSON syntax/encoding errors return `400 INVALID_REQUEST` (exception: the `POST /api/v1/audit/cleanup` compatibility endpoint returns `422 VALIDATION_ERROR` for empty body/invalid JSON/unknown fields/out-of-range per the matrix). Missing or unsupported `Content-Type` returns `415 UNSUPPORTED_MEDIA_TYPE` (except bodyless operations). Unknown query parameters return `422 VALIDATION_ERROR` with field error `code=unknown_parameter`.
- API returns JSON by default; only operations declaring content negotiation (K8S resources `Accept: application/x-yaml`, SSE `text/event-stream`, SCIM `application/scim+json`, file downloads) are exceptions; other `Accept` values do not alter the JSON envelope.

## 3. Response Envelope and Error Model

### 3.1 Common Envelope

The legacy envelope fields are retained and `request_id` is added (adding a field is non-breaking):

```json
{
  "success": true,
  "code": "OK",
  "message": "OK",
  "data": { "id": "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a10" },
  "request_id": "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a11",
  "timestamp": "2026-12-25T09:00:00.000Z"
}
```

| Field | Type | Presence | Description |
| --- | --- | --- | --- |
| `success` | boolean | Always | `true` for `2xx` responses; `false` for errors; `204` has no body |
| `code` | string | Always | `OK` on success (batch partial failure may use `BATCH_PARTIAL_FAILURE`); stable error code from Section 3.5 on failure |
| `message` | string | Required on failure; optional on success | Human-readable English diagnostic text, **not contractual**; security-sensitive errors use fixed default wording without internal details/stack/SQL/host paths |
| `data` | object/array | Required on success with body; optional on failure per error code | On success: resource/list/action result; on failure: code-specific structured details (e.g. `fields`, `restriction`, `reason`, `module`) |
| `request_id` | string | Always | Server-generated UUIDv7 request ID; identical to response header `X-Request-Id` and `request_id` in logs; client input is not trusted |
| `timestamp` | string | Always | Response generation time in UTC RFC 3339 milliseconds |

- Single-resource responses put the resource object in `data`; collection responses use `data: {items: [...], pagination: {...}}` with `items: []` (never `null`) for empty collections; actions document their `data` shape.
- `204 No Content` and `304` (not used by API) have no response body but still carry `X-Request-Id`, security headers and `Cache-Control: no-store`.
- All `/api/v1` responses (including errors) carry `Content-Type: application/json; charset=utf-8` (SCIM uses `application/scim+json`, SSE uses `text/event-stream`, downloads/uploads per endpoint), `Cache-Control: no-store`, and the security headers from security baseline Section 8; error responses are no exception.
- On `2xx`, a `code` other than `OK` is allowed only for batch partial failure `BATCH_PARTIAL_FAILURE` (`success=true`, `data.summary.failed > 0`); for all other non-batch operations `success=true` requires `code=OK`.
- Clients must ignore unknown response fields and handle unknown error codes generically; they must not depend on `message`.

### 3.2 Success Status Codes and `Location`

- `GET`/`HEAD`: `200`; `POST` with create semantics: `201` + `Location: /api/v1/...`; async task enqueue: `202` + `Location` (task resource where a task query endpoint exists) + task snapshot in `data`; actions/updates: `200` with result or `204` without content; `DELETE`: `204` or documented `200` (e.g. Stack delete returns `200` on success before releasing ports/ownership).
- `303 See Other` is used only for non-htmx HTML form POST-Redirect-GET (Section 6); htmx requests and JSON API do not use `3xx` for business redirects.
- API does not use `304` (all responses `no-store`); ETag/cache rules for public branding assets/static resources belong to security baseline Section 8 and are outside the JSON API envelope.

### 3.3 Failure Envelope and 422 Validation Format

Failure example:

```json
{
  "success": false,
  "code": "VALIDATION_ERROR",
  "message": "Request validation failed.",
  "data": {
    "fields": [
      { "field": "endpoint", "code": "invalid_format", "message": "must be a valid tcp://host:port endpoint" },
      { "field": "security.allow_privileged", "code": "invalid_type", "message": "must be a boolean" }
    ]
  },
  "request_id": "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a11",
  "timestamp": "2026-12-25T09:00:00.000Z"
}
```

- `data.fields` is an array of `FieldError` with fixed members: `field` (path relative to the request: top-level field `endpoint`, nested `security.allow_privileged`, array `items[0].id`, query parameter `limit`, request header `If-Match`, etc.), `code`, and `message` (non-contractual). `field` paths do not use JSON Pointer.
- Field error `code` enum: `required`, `invalid_format`, `invalid_type`, `out_of_range`, `too_short`, `too_long`, `unknown_field`, `unknown_parameter`, `not_allowed`, `unsupported_value`, `conflict`, `duplicate`.
- At most 100 field errors per response, stably sorted by `field` ascending then `code` ascending; servers should report all determinable errors rather than truncating at the first error. Error messages never contain user secrets or raw ciphertext.
- `422 VALIDATION_ERROR` is used for field/semantic validation failures, unknown request fields/query parameters, duplicate/out-of-range batch items, etc.; `data.fields` is required (an empty array is allowed only when the semantic error has no specific field, but including a field is recommended). Domain-level 422 codes (`GIT_SOURCE_DEFERRED`, `AGENT_UPGRADE_INCOMPATIBLE`, `RBAC_DANGEROUS_RULES`) may use the same `data.fields` structure.
- Permission/authentication/object denials never use `data.fields` to expose internal reasons; only documented `data` details such as `restriction`, `reason`, `module` appear.

### 3.4 Error-Code Namespace and Stability

- Error codes are `UPPER_SNAKE_CASE` strings in one global `/api/v1` namespace; generic codes are reserved for transport/request/authentication/authorization/rate-limit semantics (Section 3.5), domain codes use fixed prefixes: `AUTH_`, `AGENT_`, `AGENT_UPGRADE_`, `ENVIRONMENT_`, `NODE_FILE_`, `SCAN_`, `QUOTA_`, `IDENTITY_`, `HELM_`, `RBAC_`, `GIT_`, `TOTP_`, `STACK_`, etc.
- Published error codes are never renamed, removed or changed in meaning/status within `/api/v1`; adding codes is a non-breaking extension (clients must tolerate unknown codes). Names fixed by the matrix/ADRs are preserved verbatim (`ELEVATION_REQUIRED`, `FEATURE_DISABLED`, `OPERATION_NOT_ALLOWED`, `QUOTA_EXCEEDED`, `SCAN_POLICY_BLOCKED`, `SCAN_UNAVAILABLE`, `INSUFFICIENT_STORAGE`, `GIT_SOURCE_DEFERRED`, `HELM_AGENT_MODE_UNSUPPORTED`, `IDENTITY_PROVIDER_UNREACHABLE`, `AGENT_UPGRADE_INCOMPATIBLE`, `RBAC_DANGEROUS_RULES`, `NODE_FILE_TOO_LARGE`, `RATE_LIMIT_EXCEEDED`, `TOTP_ALREADY_ENABLED`).
- The matrix FILE-01 phrase "multiple nodes without `?node=` 422 `node_required`" is expressed in this contract as `422 VALIDATION_ERROR` with `data.fields` containing `{field: "node", code: "required"}` (#33 unifies the field-error format; no lowercase top-level code is retained).
- Fixed `data` structured detail keys:
  - `VALIDATION_ERROR` / domain 422 codes: `fields` (`FieldError[]`);
  - `OPERATION_NOT_ALLOWED`: `restriction` (the denied `allow_*` key such as `allow_host_network`, `allow_volume_delete`, `allow_node_file_write`);
  - `FEATURE_DISABLED`: optional `module` (`modules.*` key; used only for non-route feature switches; route-level module closure returns 404 per 8.3);
  - `SCAN_POLICY_BLOCKED`: `reason` enum `severity` | `missing` | `stale` | `scan_unavailable`;
  - `HELM_AGENT_MODE_UNSUPPORTED`: `reason` fixed to `agent_capability_missing`;
  - `VERSION_CONFLICT`: optional `current_version` (integer for `system_settings`; string for Kubernetes `resourceVersion`);
  - other codes omit `data` by default; if the endpoint OpenAPI schema defines additional stable details, that schema governs.

### 3.5 Complete Error-Code and HTTP Status Mapping

| HTTP | `code` | When used | Required headers / `data` |
| --- | --- | --- | --- |
| 2xx | `OK` | Success | — |
| 200 | `BATCH_PARTIAL_FAILURE` | Batch partial failure (`success=true`, `data.summary.failed > 0`) | `data` is the batch result |
| 400 | `INVALID_REQUEST` | Invalid JSON syntax/encoding/path decoding (except `/audit/cleanup`) | optional `data` |
| 400 | `INVALID_CURSOR` | Malformed list cursor, reused across endpoints/filter/sort/limit, or no longer valid | — |
| 401 | `UNAUTHENTICATED` | Unauthenticated, invalid/expired/revoked credential, invalid owner, mixed credentials; full-page HTML GET may 303 to login; logout with no valid session is the 204 exception | Only Bearer-authenticated API/machine JSON responses (API Key, SCIM, Agent) carry `WWW-Authenticate: Bearer realm="containix"`; `/metrics` and `/debug/pprof/*` `401` are plain-text protocol exceptions carrying the same `WWW-Authenticate` without the JSON envelope (see 3.7); SSE (same-origin Cookie session only) and Cookie pages/htmx fragments omit it |
| 403 | `FORBIDDEN` | Authenticated but permission/channel/environment scope insufficient (including team key on platform resources); no reason leaked | — |
| 403 | `CSRF_FAILED` | CSRF/Origin/Referer/Fetch Metadata validation failure | — |
| 403 | `ELEVATION_REQUIRED` | break-glass needed but missing/invalid/no session | — |
| 403 | `FEATURE_DISABLED` | Non-route feature switch off (e.g. TOTP self-service endpoints with `security.otp_enabled=false`, audit verification without signing key); optional `data.module` | — |
| 403 | `OPERATION_NOT_ALLOWED` | Environment security policy denial (`allow_*` applies to platform admins too) | `data.restriction` |
| 403 | `SCAN_POLICY_BLOCKED` | Scan policy blocks deploy/pull/build | `data.reason` |
| 403 | `QUOTA_EXCEEDED` | Team quota exceeded | optional endpoint-documented `data` |
| 404 | `NOT_FOUND` | Unregistered route, module gate closed/settings unreadable (pre-auth, identical body to unknown route), resource missing, cross-tenant hidden, object-level permission missing/any batch object missing | Uniform `message: "Not found."`, no `data` |
| 405 | `METHOD_NOT_ALLOWED` | Path exists but method unsupported | `Allow` header |
| 409 | `CONFLICT` | Generic business/state/uniqueness/referenced-resource conflict (including deleting referenced config/secret, degraded cleanup) | optional endpoint-documented `data.reason` |
| 409 | `VERSION_CONFLICT` | `system_settings.version` conditional-write conflict, Kubernetes `resourceVersion` conflict | optional `data.current_version` |
| 409 | `IDEMPOTENCY_KEY_REUSED` | Same `Idempotency-Key` reused with a different request payload fingerprint | — |
| 409 | `TOTP_ALREADY_ENABLED` | Repeated `POST /totp/setup` when TOTP is already enabled | — |
| 409 | `AGENT_OWNERSHIP_CONFLICT` | Internal forwarding/tunnel lease ownership changed (NF-06); not returned by external user APIs | Internal endpoints/Agent protocol |
| 412 | `PRECONDITION_FAILED` | `If-Match` malformed, weak ETag, `*`, multiple tags, or mismatch (ETag routes) | — |
| 413 | `PAYLOAD_TOO_LARGE` | Request body exceeds endpoint limit | optional `data.max_bytes` |
| 413 | `NODE_FILE_TOO_LARGE` | Inline node-file preview exceeds 1 MiB | optional `data.max_bytes` |
| 415 | `UNSUPPORTED_MEDIA_TYPE` | Missing/unsupported `Content-Type` (except bodyless operations) | — |
| 422 | `VALIDATION_ERROR` | Field/semantic validation failure, unknown field/query parameter, `RBAC_DANGEROUS_RULES`, etc. | `data.fields` |
| 422 | `GIT_SOURCE_DEFERRED` | Writing Stack Git source fields (compatibility fields) | optional `data.fields` |
| 422 | `AGENT_UPGRADE_INCOMPATIBLE` | Batch upgrade selection includes incompatible/unknown-version nodes | optional endpoint-documented `data` |
| 422 | `RBAC_DANGEROUS_RULES` | In-cluster RBAC dangerous rules lack strict set-equality confirmation | optional `data.fields` |
| 428 | `PRECONDITION_REQUIRED` | Route declares `etag_required`/`version_required` but `If-Match` is absent | — |
| 429 | `RATE_LIMIT_EXCEEDED` | Pre-auth or principal rate limit exceeded; no audit | `Retry-After` integer seconds (>=1) |
| 500 | `INTERNAL_ERROR` | Unexpected server error; no stack/SQL/internal details | — |
| 502 | `IDENTITY_PROVIDER_UNREACHABLE` | Identity provider unreachable, fail-closed | — |
| 503 | `SERVICE_UNAVAILABLE` | Database unavailable, shutdown drain, or otherwise temporarily unavailable | optional `Retry-After` |
| 503 | `AGENT_UNAVAILABLE` | No live ownership/Agent offline/tunnel unavailable (NF-06) | `Retry-After` integer seconds (>=1) |
| 503 | `INTERNAL_FORWARD_UNAVAILABLE` | Internal forward to peer replica unreachable (NF-06) | `Retry-After` integer seconds (>=1) |
| 503 | `SCAN_UNAVAILABLE` | Scanner/dependency unavailable (SCAN-02) | — |
| 503 | `HELM_AGENT_MODE_UNSUPPORTED` | Agent mode lacks `tcp` capability | `data.reason=agent_capability_missing` |
| 507 | `INSUFFICIENT_STORAGE` | Storage quota/space exhausted (SCAN-02) | — |

- **403 vs 404 boundary**: environment scope/role action/team-key platform channel insufficiency → `403 FORBIDDEN`; object-level permission missing, object nonexistent, module closed, cross-tenant hidden → `404 NOT_FOUND` with the same body as nonexistent; any object-level failure in a batch rejects the whole batch `404 NOT_FOUND` without executing. Agent tunnel/internal forwarding wire details, Agent-synthesized Docker-compatible errors (e.g. proxy policy denial `403 {"message":...}`) and platform mapping are in [Agent and Tunnel Protocol v1](./agent-tunnel-protocol-v1.md) Sections 5/9/10/11: proxy policy denial reuses external `403 FORBIDDEN`, upstream unreachable/timeout reuses `503 SERVICE_UNAVAILABLE` + `Retry-After` (dedicated domain codes require API contract review and addition; existing code semantics must not change).
- **401 vs 403 boundary**: missing/invalid/expired/revoked credential, invalid owner, mixed credentials → `401 UNAUTHENTICATED`; valid credential but insufficient permission/channel → `403 FORBIDDEN`. Login failure always returns `401 UNAUTHENTICATED` without distinguishing nonexistent/disabled user or wrong password.
- **429**: must carry integer-second `Retry-After` (>=1, rounded up); response format matches the surface (JSON envelope or HTML 429 fragment/page); rate-limit denials are not audited.
- **401 response header**: only Bearer-authenticated API/machine endpoints (API Key, SCIM, Agent node credentials) carry `WWW-Authenticate: Bearer realm="containix"` on `401`; SSE (security baseline 2.3 restricts it to same-origin Cookie sessions), Cookie pages and htmx fragments omit the Bearer challenge (Section 6). `/metrics` and `/debug/pprof/*` `ops_token` authentication failures are the exception: plain-text `401` + `WWW-Authenticate: Bearer realm="containix"` without the JSON envelope (see 3.7).
- **404 anti-enumeration**: unknown route, module closed, object missing/no permission all use `code=NOT_FOUND`, `message="Not found."` and no `data`; only `request_id`/`timestamp` differ.

### 3.6 SCIM Exception

`/api/v1/scim/v2/*` uses `application/scim+json` per RFC 7644: success responses are SCIM resources/ListResponse and errors use the RFC 7644 error body (`schemas: ["urn:ietf:params:scim:api:messages:2.0:Error"]`, `status`, optional `scimType`/`detail`) instead of the common envelope/`data.fields`. Route metadata, authentication (separate `cnxt_` bearer token), authorization, rate limiting, security headers and `Cache-Control: no-store` still follow this document and the security baseline. The OpenAPI checker exempts SCIM endpoint error responses from the common `ErrorEnvelope` and requires them to reference the RFC 7644 Error schema (see 7.2).

- **SCIM list queries**: `/api/v1/scim/v2/Users` and `/Groups` lists follow RFC 7644 parameters: `startIndex` (integer, 1-based, default 1), `count` (integer, default 100, max 200; `0` returns totals only), `filter` (minimal `eq` subset per matrix IDN-05; invalid filter returns SCIM 400 with `scimType=invalidFilter`), `sortBy`, `sortOrder` (`ascending`/`descending`), `attributes`/`excludedAttributes` (response field projection); responses are SCIM `ListResponse` (`schemas`, `totalResults`, `startIndex`, `itemsPerPage`, `Resources`), not the common envelope.
- **SCIM pagination exception**: SCIM list endpoints are **exempt from Section 4** (no `limit`/`offset`/`cursor`, `data.items`/`data.pagination`, or `INVALID_CURSOR`); OpenAPI declares `x-containix-pagination: "scim"` explicitly, with parameters/limits/error bodies validated per RFC 7644 and endpoint schemas; out-of-range or malformed `startIndex`/`count` return the SCIM 400 error body.

### 3.7 Operations Endpoint Exceptions (health / ready / metrics / pprof)

`/health`, `/ready`, `/metrics` and `/debug/pprof/*` are `surface=probe` operations endpoints; they do not enter public OpenAPI and do not use the `/api/v1` JSON envelope:

- `/health` and `/ready`: anonymous `GET` (`auth=public`); success returns `200` plain text, `/ready` failure returns `503` plain text without internal details. Responses carry `X-Request-Id`, security headers and `Cache-Control: no-store`, but no JSON `code`/`data`/`request_id` fields.
- `/metrics` and `/debug/pprof/*`: `auth=ops_token`, accepting only `Authorization: Bearer <token>` (`/metrics` uses `CONTAINIX_METRICS_TOKEN`, pprof uses `CONTAINIX_PPROF_TOKEN`, constant-time comparison); missing/malformed/wrong tokens return plain-text `401` + `WWW-Authenticate: Bearer realm="containix"` without `ErrorEnvelope` or JSON `code`/`request_id` fields; unconfigured token, disabled feature or default-off pprof returns `404` identical to an unregistered route; responses still carry `X-Request-Id`, security headers and `Cache-Control: no-store`.
- These plain-text `401/404/503` responses are explicit protocol exceptions to the unified API envelope; they do not change OpenAPI `ErrorEnvelope`, `/api/v1` routes or Bearer API/machine endpoint behavior.

## 4. Pagination, Filtering, Sorting and Field Selection

### 4.1 Pagination Modes and Boundaries

An endpoint declares exactly one mode in its OpenAPI parameters; supporting both `offset` and `cursor` on one endpoint is forbidden; endpoints must declare the default `limit` and maximum.

| Mode | Request parameters | Response `data.pagination` | Boundaries and semantics |
| --- | --- | --- | --- |
| Offset (default, bounded lists) | `limit` (integer, default 50, min 1, max 200; endpoint may declare lower default/max), `offset` (integer, default 0, min 0) | `{mode: "offset", limit, offset, total, has_more}` | `offset + limit <= 10000`; exceeding returns `422 VALIDATION_ERROR` (field `offset`, `code=out_of_range`); `total` is the exact filtered count; `has_more = offset + len(items) < total`; past-end returns empty `items`; endpoints whose dataset can exceed 10,000 rows must use cursor mode |
| Cursor (large/append-only lists) | `limit` (as above), `cursor` (server-signed opaque base64url string, `1..512` chars) | `{mode: "cursor", limit, next_cursor, has_more}` | No `total`; `next_cursor` is `null` on the last page; cursors are issued by the server and bound to principal/authorization scope/`operationId`/normalized filter and sort/`limit`/expiry (next bullet); any mismatch, expiry, tampering or malformed value returns `400 INVALID_CURSOR`; sort must include a stable unique tiebreaker (default `id` ascending appended); clients must not parse or construct cursors |

- **Cursor signature and binding**: cursors are signed by the server with HMAC-SHA256 to prevent forgery/tampering using a server-side configured/keyring random key of at least 32 bytes (never stored in the database or logged/returned, constant-time verification); the payload contains only positioning data (last sort key/`id`), binding digests and expiry, never secrets or sensitive filter values. The signature binds: stable principal (`users.id` or `api_keys.id`, never session ID/token), authorization scope (platform/`team_id`/`env_id` scope selector and visibility fingerprint), `operationId`, normalized filter/sort parameters, `limit` and expiry (default 15 minutes; endpoints may declare a shorter/longer TTL in OpenAPI, but it must be explicit and bounded). Any binding mismatch, invalid signature or expiry returns `400 INVALID_CURSOR`; every page is still re-authenticated/re-authorized from current database facts, and a valid cursor never widens permissions.
- Endpoints that must use cursor mode (at minimum): `GET /api/v1/audit`, `GET /api/v1/audit/exports`, `GET /api/v1/audit/forwarders/{id}/deliveries`, `GET /api/v1/notifications/channels/{id}/deliveries`. Other collections default to offset; new high-volume collections declare per this table. SCIM list endpoints are exempt from this section per 3.6 (RFC 7644 `startIndex`/`count` + `x-containix-pagination: "scim"`).
- `/api/v1/events/stream` SSE cursor follows ADR 0010/NF-05 (`Last-Event-ID`/`cursor`, `reset`) and does not use HTTP list pagination.
- Non-integer or out-of-range `limit`/`offset` returns `422 VALIDATION_ERROR` on the corresponding field.

### 4.2 Filtering

- Each endpoint accepts only query parameters explicitly declared in OpenAPI; scalar equality `?status=failed`; multiple values comma-separated `?status=failed,queued` (OR semantics, no repeated parameter); booleans `true`/`false`; time ranges via `<field>_from` and `<field>_to` (RFC 3339 UTC milliseconds, inclusive bounds, both optional); free-text search only when the endpoint declares `q` (1..200 chars).
- Undeclared parameters return `422 VALIDATION_ERROR` (field = parameter name, `code=unknown_parameter`); invalid value format `invalid_format`; out of range `out_of_range`; too many multi-values `too_long`.
- Arbitrary expression filters, SQL fragments and filtering/sorting on secret fields (password/token/hash/encrypted columns) are forbidden; filterable fields must be an endpoint whitelist.

### 4.3 Sorting

- `sort` is a comma-separated list where each item is `field` ascending or `-field` descending; only endpoint-declared sortable fields are accepted; the default sort is declared in OpenAPI (usually `-created_at`).
- Sorting always appends the primary identifier tiebreaker `id` ascending (unless already explicit) for stable pagination; `-id` is rejected as a sort term because it conflicts with the fixed ascending tiebreaker, and invalid field/direction returns `422 VALIDATION_ERROR` (field `sort`, `code=not_allowed`/`invalid_format`). Cursor-paginated endpoints (such as `GET /api/v1/audit`) build a lexicographic keyset predicate over all sort terms, carrying each sort column value (JSON array) in the cursor payload with an HMAC signature bound to principal/authorization scope/`operationId`/normalized filter and sort/`limit`, so multi-column sorting never drops rows.

### 4.4 Field Selection

- Endpoints that support `fields` (explicitly declared in OpenAPI) accept comma-separated top-level response field names (max 50); nested selection is unsupported; primary identifier `id` is always returned even if omitted.
- Undeclared/unknown fields return `422 VALIDATION_ERROR` (field `fields`, `code=not_allowed` or `unknown_field`); secret/never-returned fields cannot be selected; `fields` does not apply to error envelopes, action results or non-GET responses unless explicitly declared.

## 5. HTTP Methods, Idempotency and Concurrency

### 5.1 Methods and Status Codes

| Method | Semantics | Idempotent | Typical success codes |
| --- | --- | --- | --- |
| `GET`/`HEAD` | Safe read; no state change/success audit | Yes | 200 |
| `POST` | Create or action; create may return `Location`; async tasks return task snapshot | No by default; only task endpoints declaring `idempotency=idempotency_key` are idempotent per 5.2 | 201 / 202 / 200 / 204 |
| `PUT` | Full replace or set singleton/config | Yes (same representation produces same result) | 200 / 204 |
| `PATCH` | Partial update (field whitelist; cannot change read-only fields/identifiers) | No (concurrency control prevents lost updates) | 200 |
| `DELETE` | Delete resource/remove config; nonexistent returns `404 NOT_FOUND` (logout no-session exception returns 204) | Yes (repeat after delete is 404) | 204 / 200 |
| `QUERY` | Not used in v1 (htmx supports `hx-query`, but the backend registers no QUERY routes) | — | — |

- Safe methods must not change server state; writes must not be triggered via GET. All API writes validate CSRF/Origin (Cookie/public forms) or Bearer (API Key has no CSRF) per the security baseline; the module gate runs before authentication (Section 8.2).
- `405` must carry an `Allow` header listing supported methods; path matching precedes method matching.

### 5.2 Idempotency Key (Task-Backed Async Operations)

- Only `POST` endpoints whose route metadata declares `idempotency=idempotency_key` support the `Idempotency-Key` request header (typically task enqueue: image pull/build, audit export, Stack deploy async actions; OpenAPI declares the header). Endpoints must use a JSON request body (empty body treated as `null`); idempotency-key support is not promised for multipart/non-JSON bodies. Non-task create endpoints are not idempotent; clients must not retry blindly, and unique-constraint conflicts return `409 CONFLICT`.
- Format: `8..128` chars matching `^[A-Za-z0-9._:-]+$`; malformed returns `422 VALIDATION_ERROR` (field `Idempotency-Key`, `code=invalid_format`). The `Idempotency-Key` itself must not contain secrets.
- **Principal and key hash**: the principal uses a stable identity: `users.id` for Cookie sessions (`principal_kind=user`) or `api_keys.id` for Bearer API keys (`principal_kind=api_key`); **never session ID, session token, or API key plaintext/hash**. The record key is `key_hash = hex(SHA-256("containix-idempotency-key-v1\n" + principal_kind + "\n" + principal_id + "\n" + operation_id + "\n" + client_key))`, stored as `idem:v1:<key_hash>` in the existing `tasks.idempotency_key` column (existing schema column and partial unique index; no new tables/columns). The same client key is independent across principals/endpoints; after task retention purge the key may be reused (retry window equals task retention).
- **Request fingerprint and canonicalization**: compute a semantic request fingerprint (`canonical_version=1`) using the RFC 8785 JSON Canonicalization Scheme (JCS): construct canonical JSON object `{"domain":"containix-idempotency-fingerprint-v1","method":"POST","path":"<route template>","path_params":{...},"query":[[k,v],...],"body":<request body>}`, where `method` is uppercase; `path` is the normalized route template (e.g. `/api/v1/docker/{envId}/images/pull`, no trailing slash); `path_params` are actual decoded values sorted by route parameter name; `query` is decoded `[key, value]` pairs sorted ascending by key then value (empty array when no query); `body` is the strictly decoded request body JSON after rejecting unknown fields (empty body is `null`; object keys/numbers follow JCS canonicalization; duplicate keys/invalid UTF-8 are rejected during validation). Transport headers (`Authorization`, `Cookie`, `X-CSRF-Token`, `X-Request-Id`, `Accept`, `Accept-Encoding`, `User-Agent`, etc.), `Idempotency-Key` itself, `Content-Type`, and principal/`operationId`/client key do not enter the fingerprint (principal/`operationId`/client key are already bound by `key_hash`); `fingerprint = hex(SHA-256(canonical_bytes))` (UTF-8 bytes of JCS output, lowercase hex). Request validation failures (format/unknown fields/business rules) create no idempotency record.
- **Fingerprint persistence (reuse existing columns, no new columns)**: on task creation the service writes idempotency metadata into the reserved top-level member `_containix_idempotency` of the existing `tasks.payload` JSON object: `{"version":1,"key_hash":"<64 hex>","fingerprint":"<64 hex>","canonical_version":1}`. It stores no raw request snapshot, authentication headers or secrets; remaining `tasks.payload` business fields stay per task-type schema and follow data-model redaction requirements. The platform reserves top-level keys with prefix `_containix_` in `tasks.payload`: task handlers/workers **must ignore** reserved keys and read only endpoint task input fields; the idempotency service is the sole consumer of `_containix_idempotency` (replay/conflict comparison). No new columns/tables.
- Semantics and concurrency:
  - First request: after preflight/authorization/validation, create the task and outbox/audit in one transaction with `tasks.idempotency_key=idem:v1:<key_hash>` and `tasks.payload._containix_idempotency.fingerprint`, returning `202` + task snapshot + `Location: <task resource URL>`;
  - Look up any existing task by `tasks.idempotency_key` first; if present, read `tasks.payload._containix_idempotency`: when `version=1` and `fingerprint` equals the computed value → create no new task/event/audit, return `202` + current snapshot of the existing task + the same `Location` + response header `Idempotent-Replayed: true`; when `fingerprint` differs or reserved metadata is missing/corrupt/version-mismatched → `409 IDEMPOTENCY_KEY_REUSED`;
  - Concurrent same-key requests: the `tasks.idempotency_key` unique constraint guarantees at most one task is created; on insert unique violation (PostgreSQL `23505` / SQLite unique constraint), **reread the existing task and compare the persisted fingerprint** before deciding to replay (same fingerprint → `202` + same `Location` + `Idempotent-Replayed: true`) or return `409 IDEMPOTENCY_KEY_REUSED` (different fingerprint/malformed metadata); if the row was purged by retention before the read (not found), retry the insert at most once; never replay merely because of a unique conflict;
  - Replayed requests still pass authentication, authorization, module gating and request validation; idempotency skips only duplicate side effects and never relaxes auth/rate limits/audit (repeats write no success mutation audit/event; denials are still audited per rules).

### 5.3 Optimistic Concurrency (ETag/If-Match and version)

- Route metadata `concurrency` values: `none` (no concurrency precondition), `etag_optional` (honor `If-Match` when present; otherwise last-write-wins), `etag_required` (must carry a matching strong ETag), `version_required` (must carry a matching `If-Match` for a versioned resource).
- **ETag routes**: single-resource `GET` and successful write responses return a strong ETag (`ETag: "..."`, no `W/`); ETag is an opaque strong validator computed by the service from current persisted state within the same transaction/row lock (same state → same value, state change → new value; no new schema column). Collection responses return no ETag.
  - `etag_required`: missing `If-Match` → `428 PRECONDITION_REQUIRED`; mismatch, weak ETag, `*`, multiple values or malformed → `412 PRECONDITION_FAILED`;
  - `etag_optional`: validated only when `If-Match` is sent, failure is also `412 PRECONDITION_FAILED`;
  - validation and write occur in one transaction to prevent TOCTOU; failure writes no success audit event.
- **version routes** (`system_settings.version`): `GET /api/v1/settings` returns `data.version` and ETag; `PATCH /api/v1/settings` declares `concurrency=version_required`, missing `If-Match` → `428 PRECONDITION_REQUIRED`; ETag mismatch or conditional `WHERE version=?` affecting 0 rows → `409 VERSION_CONFLICT` (optional `data.current_version`); a successful update increments `version` and returns the new value. Kubernetes `resourceVersion` conflicts also return `409 VERSION_CONFLICT`.
- Routes using `etag_required`/`version_required` include at least: `PATCH /api/v1/settings` (version), `PUT /api/v1/environments/{envId}/tags`, `PUT /api/v1/environments/{envId}/security-policy`, `PUT /api/v1/environments/{envId}/file-roots`, `PUT /api/v1/environments/{envId}/scan-policy`, `DELETE /api/v1/environments/{envId}/scan-policy`, `PUT /api/v1/teams/{id}/quota`, `DELETE /api/v1/teams/{id}/quota` (etag). Other single-resource `PATCH`/`PUT`/`DELETE` default to `etag_optional`; batch endpoints use `concurrency=none`.
- **If-Match tightening and version exception**: RFC 9110 allows `If-Match: *` to match any current representation and allows multiple ETags; this API deliberately tightens writes to accept only a single strong ETag exact match (`*`, weak tags, multiple values or malformed headers return `412 PRECONDITION_FAILED`). This is an explicit contract limitation; clients must send the single strong ETag returned by responses. `version_required` routes (currently only `system_settings`) are an explicit exception: `If-Match` mismatch or conditional write `WHERE version=?` affecting 0 rows returns `409 VERSION_CONFLICT` (consistent with the data model); only missing `If-Match` returns `428 PRECONDITION_REQUIRED`.
- `If-None-Match`/`304` semantics are not required; API responses use `Cache-Control: no-store`.

### 5.4 Batch Operations

- Batch endpoints must be registered explicitly (matrix paths such as `/docker/{envId}/containers/batch`, `/environments/{envId}/grants/batch`, `/helm/{envId}/repos/batch-update`, `/helm/{envId}/releases/batch-uninstall`), not simulated with `?ids=` or repeated single-resource calls.
- Request body shape `{ "items": [ { "id": "...", ... }, ... ] }` (exact fields per endpoint schema); default maximum 100 items (endpoint may declare lower); empty array returns `422 VALIDATION_ERROR` (`items`, `code=required`/`too_short`), duplicate identifiers return `422` (`items[i].id`, `code=duplicate`), over limit returns `422` (`items`, `code=too_long`).
- **Unified preflight (all batches)**: before any side effect, authenticate and evaluate module gate/permission/object ownership and sharing/request validation for every item; insufficient scope-level permission for any item → `403 FORBIDDEN`; missing object-level permission or nonexistent object for any item → entire batch `404 NOT_FOUND` without execution; any item validation failure → entire batch `422 VALIDATION_ERROR` without execution. Never execute after a partial preflight pass.
- **Atomic database batch** (default): after preflight, apply all changes and audits in a single database transaction; any failure rolls back everything and returns the corresponding error envelope; success returns `data: {items: [{id, status: "succeeded", ...}], summary: {total, succeeded, failed: 0}}`.
- **Best-effort batch** (only when the endpoint explicitly declares `x-containix-batch: "best_effort"`, e.g. multi-repo update, multi-release uninstall with external side effects): preflight still rejects the whole batch; execution proceeds per item without rolling back completed items; returns `200`, `success=true`, `code="OK"` when all succeed or `code="BATCH_PARTIAL_FAILURE"` when some fail, with `data: {items: [{id, status: "succeeded"|"failed", code?, message?, ...}], summary: {total, succeeded, failed}}`; failed items carry a stable error code and non-sensitive message; per-item failures are audited per route metadata, with no automatic retry.
- Batch endpoints must declare `x-containix-batch: atomic|best_effort` and `BatchRequest`/`BatchResult` schemas in OpenAPI; route metadata uses `concurrency=none` and `idempotency=none`.

## 6. Page/htmx Fragment Response Conventions

Based on htmx 4.0.2 official documentation and source verification (recorded in Section 11), page/fragment responses share services and authorization with the JSON API but use different response conventions. Page/fragment URLs, templ layering, assets, theme/i18n/accessibility and the SSE HTML fragment representation are detailed in the [Web UI Engineering Conventions](./web-ui-conventions.md) and [ADR 0020](../adr/0020-web-ui-engineering-conventions.md) (draft, pending review); the general rules in this section are unchanged:

### 6.1 Detection and Basic Responses

- Page and fragment routes use `surface=page`/`fragment`; they do not enter the public JSON OpenAPI but must register route metadata. Fragment responses are complete HTML fragments (`text/html; charset=utf-8`) with a stable root/target id, never the JSON envelope.
- When one route serves both full pages and fragments, do not distinguish by `HX-Request: true` alone: every htmx request sends `HX-Request: true`, including full-page navigation (body target or `hx-select`). Use `HX-Request-Type` to select the representation: `full` for a full page, `partial` for a targeted-swap fragment; return a fragment only when `HX-Request: true` and `HX-Request-Type: partial`; `HX-Request-Type: full`, missing or unknown values always return the full page (never return a fragment based on `HX-Request` alone). Responses set `Vary: HX-Request, HX-Request-Type` (if behavior varies on `HX-Boosted` or any other request header, add it to `Vary` too); all authenticated/sensitive pages and fragments carry `Cache-Control: no-store` and the security baseline CSP/headers.
- Unauthenticated non-htmx full-page GET: `303 See Other` to `/login?return_to=<url-encoded validated same-origin relative path>`; `return_to` validation follows security baseline 2.3 (single leading `/`, rejecting `//host`, backslashes, control chars, absolute URIs).
- Successful non-htmx form POST: `303 See Other` PRG redirect to the result page; validation failure returns `422` full page or fragment preserving user input; ordinary non-htmx requests must not rely solely on `HX-*` headers for redirects.

### 6.2 Form Validation Errors: `hx-status:422`

- Forms/triggering elements declare `hx-status:422="target:#<error-target>"` in templates (the htmx 4 response-code pattern attribute; matching is exact code > two-digit wildcard > one-digit wildcard). htmx 4 swaps every response except `204`/`304` by default, so `hx-status:422` must route 422s to a dedicated error container instead of overwriting the main target. The server returns HTTP `422` with an HTML fragment containing only error blocks (field errors, form-level errors and necessary context preserving input); never a JSON envelope and never a 200 for a 422.
- The 422 fragment root id matches the target; field errors associate via `name`/field path; localized text is owned by templates; error blocks never contain secrets/raw ciphertext/stacks or unescaped user input (templ auto-escaping).
- 422 responses still carry `Vary: HX-Request, HX-Request-Type` (append `HX-Boosted` or others if behavior varies on them), `Cache-Control: no-store` and security headers; status stays 422 so htmx `htmx:response:error` remains observable and `hx-status` performs the swap.

### 6.3 Multi-Region Updates: `<hx-partial>` and `HX-Trigger`

- htmx 4.0.2 has **no** `HX-Partial` response header; multi-region server-rendered updates use `<hx-partial hx-target="#id" hx-swap="...">...</hx-partial>` elements in the response body (or `<template hx type="partial" hx-target="#id" hx-swap="...">...</template>` for template engines). Responses containing only `<hx-partial>` and no main content skip the main swap; a trigger element declaring `swapEmpty:true` clears the main target; this contract is unchanged.
- Simple one-for-one replacements may use out-of-band swaps (`hx-swap-oob`); complex multi-region/multi-top-level updates prefer `<hx-partial>`.
- **`HX-Trigger` facts and contract**: htmx 4.0.2 actually extracts `HX-*` headers on all responses in `#extractHxHeaders` and calls `#handleTriggerHeader` in the `finally` block whenever `ctx.hx?.trigger` is present—so 4xx/5xx responses also process `HX-Trigger` (even when `HX-Redirect` returned early); the official documentation only states that 3xx responses do not process response headers and recommends using it on 2xx. For deterministic and safe behavior, **this specification requires servers to send `HX-Trigger` only on 2xx responses and never send or rely on it on 3xx/4xx/5xx**; tests assert non-2xx responses carry no `HX-Trigger`. Its value is comma-separated event names or a JSON object (event name → detail/target selector) for client-owned JS island state/toasts, not for primary HTML content; htmx 4 consolidates `HX-Trigger`/`HX-Trigger-After-Swap`/`HX-Trigger-After-Settle` into a single `HX-Trigger` fired after the swap completes (if `HX-Redirect` or similar handles the response early, it still fires in `finally`).

### 6.4 Redirects and Unauthenticated Requests

- htmx does not process htmx headers on `3xx`; therefore htmx business redirects use `2xx` responses (e.g. `200`) with `HX-Redirect: <same-origin URL>` (full page reload: post-login, logout, forced refresh after permission change) or `HX-Location: <same-origin path>` (htmx in-app navigation; value may be JSON/HCON; pushes by default). Targets must be same-origin relative paths validated with `return_to` rules; open redirects are forbidden.
- On authentication expiry (401), htmx requests return a `401` HTML fragment/empty body with `HX-Redirect: /login?return_to=<safely encoded current relative path>` and (when the route serves both full pages and fragments) `Vary: HX-Request, HX-Request-Type` (htmx 4.0.2 parses `HX-Redirect` before status handling; #34/#45 must confirm in a browser test); non-htmx full-page GET uses `303` to login; **a non-htmx GET to a fragment route (`surface=fragment`) is not treated as a full-page 303 and returns a `401` HTML error page without `HX-Redirect`**; JSON API/SSE pre-connect/machine endpoints return `401 UNAUTHENTICATED` envelope (Section 3.5) without `HX-Redirect`; SSE and Cookie pages/fragments omit `WWW-Authenticate`, while `/metrics` and `/debug/pprof/*` `ops_token` authentication failures return plain-text `401` + `WWW-Authenticate` per §3.7 (no JSON envelope).
- Logout `POST /api/v1/auth/logout` and `logout-all` keep the security baseline semantics: valid session requires CSRF/Origin, success `204` + `Clear-Site-Data`; no valid session is an idempotent `204` clearing residual cookies without CSRF. htmx logout may use `HX-Redirect` or `Clear-Site-Data` followed by a full-page redirect, chosen and browser-tested by #34/#45.

## 7. OpenAPI 3.2.1 Contract Generation and Validation

### 7.1 Source of Truth and Artifact

- **Go code is the source of truth**: `internal/contract` (landed by #62) defines the response envelope, error model, pagination/batch schemas, route contract descriptors and DTO registration; the `internal/httpx` route registry (#43) holds `RouteMeta`; request/response DTOs and their schema metadata live in API packages and are registered through `internal/contract` by type (`reflect` + explicit constraint descriptors such as min/max/enum/format/required). Descriptors and routes share the same Go types/constants; no second hand-written YAML/JSON source of truth.
- **How downstream route owners register contracts**: when adding an `api`/`sse`/`ws`/`machine` route, (1) declare complete `RouteMeta` via `httpx.Registry.Register` in `internal/server.RegisterAPIRoutes`; (2) in the owning package's `init()` (or explicit setup), call `contract.MustRegisterDTO` to bind response DTOs and `contract.MustRegister(contract.OperationDescriptor{...})` for parameters, request body, success `data` schema, pagination/batch and body limit; (3) run `mise run openapi-generate` to update `docs/openapi/openapi-v1.json`. `tools/openapicheck` enforces a bidirectional 1:1 match between public registry routes and descriptors, so **an API route without a descriptor or an orphan descriptor fails the check** (fail-closed); generator/checker need no central edits. DTO response schemas default to `additionalProperties: true` (zero value allows unknown response fields; only explicit `DisallowAdditional` forbids them); SCIM `bearerScim` is derived uniformly from the `/api/v1/scim/v2/` path prefix (independent of pagination mode), `OperationDescriptor.Security` overrides must not conflict with route auth/SCIM rules, and `contract.SCIMErrorResponses` helps build RFC 7644 error overrides. Currently `GET /api/v1/version` (`VersionData`), `GET /api/v1/access-surface` (`AccessSurfaceData`/`AccessSurfaceMenuItem`), the system settings routes `GET /api/v1/settings` (`SettingsData`), `PATCH /api/v1/settings` (`SettingsPatch`→`SettingsData`), `GET /api/v1/settings/public` (`SettingsPublicData`, fixed 6-field whitelist), the six AUTH-01 auth routes (`AuthRegisterRequest`/`AuthLoginRequest`/`AuthCSRFData`/`AuthUser`/`AuthLoginData`; `POST /auth/register` 201 + `Location`/`AuthUser`, `POST /auth/login` 200 `AuthLoginData` with conditional `user` for normal login or `challenge_token`/`challenge_expires_at` for the MFA branch, `GET /auth/csrf` 200 `AuthCSRFData` whose `csrf_token` is also written to the `__Host-containix_csrf` cookie (public pre-auth double-submit or authenticated session-derived HMAC), `GET /auth/me` 200 `AuthUser` + `ETag`, `POST /auth/logout` and `POST /auth/logout-all` 204 bodyless) and the four #52 AUTH-03 profile routes are registered (`ProfileUpdateRequest`/`ProfilePasswordChangeRequest` and the extended `AuthUser` with nullable `avatar_key`/`avatar_url`; `PATCH /profile` 200 + `ETag`/`If-Match`, `POST /profile/password` 204, `POST /profile/avatar` 200 + `ETag`, `DELETE /profile/avatar` 204 + `ETag`/`If-Match`). `GET /files/avatars/{name}` is a non-`/api/v1` read-only fragment route (`auth=session`, `scope=self`, `rate_limit=exempt`) that registers `RouteMeta` only and enters neither public OpenAPI nor the page menu; unknown query parameters on that file route return 422 `unknown_parameter`, weak `If-None-Match` returns 304 per RFC 9110 weak comparison, and 401/404/422 use the API error envelope with `CSPNonHTML` (non-HTML CSP); #66 also registers the five AUD-01 audit routes (`GET /api/v1/audit` cursor pagination, `GET /api/v1/audit/{id}`, `GET /api/v1/audit/actions`, `GET /api/v1/audit/resource-types` and `GET /api/v1/audit/export` synchronous export compatibility entry).
- **Generated artifact**: `docs/openapi/openapi-v1.json` (a committed read-only generated file; never edit by hand). The generator must emit deterministic JSON (fixed field order, stable sorted schema names, two-space indentation + trailing newline, UTF-8, no timestamps) for reviewable diffs.
- Top-level fields: `openapi: "3.2.1"`, `info: {title: "Containix API", version: "1.0.0"}`, `jsonSchemaDialect: "https://spec.openapis.org/oas/3.2/dialect/2026-02-26"`, `servers: [{url: "/"}]`, `paths` using full paths (including `/api/v1`). Schemas use JSON Schema Draft 2020-12 (OpenAPI 3.2 Schema Object baseline): nullability uses `type: ["string","null"]`, never OAS 3.0 `nullable`; `$ref` uses only in-document `#/components/...` (no external files/network).
- Components: `components.schemas` includes at least `SuccessEnvelope`, `ErrorEnvelope`, `FieldError`, `ValidationErrorData`, `OffsetPagination`, `CursorPagination`, `BatchItemResult`, `BatchResult`, the SCIM RFC 7644 Error schema and resource DTOs; `components.responses` includes common error responses (400/401/403/404/405/409/412/413/415/422/428/429/500/502/503/507); `components.headers` includes `X-Request-Id`, `Retry-After`, `ETag`, `Location`, `Idempotent-Replayed`; `components.securitySchemes` includes `cookieSession` (`apiKey` in `cookie`, `__Host-containix_session`), `bearerApiKey` (`http` bearer), `bearerMachine` (Agent node credential), `bearerScim` (SCIM token); `security` maps from route metadata `auth`: `public` → `[]`, `session` → `cookieSession`, `api_key` → `bearerApiKey`, `session_or_api_key` → either of the two, `machine_token` → `bearerMachine` (SCIM uses `bearerScim`), `internal_token`/`ops_token`/`none` excluded from the public contract (similarly `surface=probe` routes never enter public OpenAPI).
- SSE endpoint `GET /api/v1/events/stream` uses OpenAPI 3.2 sequential media types: `content: {"text/event-stream": {itemSchema: {$ref: "#/components/schemas/StreamEvent"}}}` (`itemSchema` describes each parsed SSE event); WebSocket handshake endpoints describe a `101` response and note the frame protocol is defined by [Agent and Tunnel Protocol v1](./agent-tunnel-protocol-v1.md) Section 8 (subprotocol `containix.exec.binary.v1` and legacy text compatibility); SCIM uses `application/scim+json` and RFC 7644 schemas (success resources/ListResponse and Error follow RFC 7644; error responses reference the SCIM Error schema instead of `ErrorEnvelope`).
- Constraints not expressible in route metadata are recorded via Operation/Object-level specification extensions (OpenAPI 3.2 allows `x-` extensions): `x-containix-route-id`, `x-containix-operation-id`, `x-containix-surface`, `x-containix-module`, `x-containix-permission`, `x-containix-scope`, `x-containix-csrf`, `x-containix-elevation`, `x-containix-audit` (array), `x-containix-rate-limit`, `x-containix-concurrency`, `x-containix-idempotency`, `x-containix-pagination` (`none`/`offset`/`cursor`/`scim`; SCIM lists must declare `scim`), `x-containix-batch` (`none`/`atomic`/`best_effort`), `x-containix-max-body-bytes`. The checker requires these extensions to match Go route metadata/contract descriptors field by field.

### 7.2 Generator, Checker and Commands (Landed by #62)

| Tool/task | Command | Responsibility |
| --- | --- | --- |
| Generator | `go run ./tools/openapigen -write docs/openapi/openapi-v1.json` | Generate deterministic OpenAPI 3.2.1 JSON from `internal/contract` + route metadata (two-space indent, trailing newline, no timestamps) |
| Contract checker | `go run ./tools/openapicheck` | Drift comparison + structural validation + bidirectional contract/registry consistency + metadata extension consistency + common error components + handler dependency boundary checks |
| Tasks | `mise run openapi-generate` / `mise run openapi-check` | Added to `mise.toml`; `mise run openapi-check` is included in the `mise run verify` task array |
| Tests | `go test ./...` (`tools/openapicheck`, `internal/contract`, `internal/httpx`, `internal/api`) | Checker failure-condition unit tests, route metadata coverage and middleware order, envelope/error-code/pagination/batch golden tests, handler boundary check and registered-endpoint response contract tests |

The checker must fail (non-zero exit with locatable diffs) if and only if:

1. the regenerated in-memory document differs byte-for-byte from `docs/openapi/openapi-v1.json` (including missing/extra files);
2. `openapi != "3.2.1"`, `jsonSchemaDialect` is not the fixed URI above, `info.version` is invalid, `operationId` is not unique, path template parameters are undeclared or declared without a template parameter, `$ref` does not resolve, **response-bearing status codes** lack content (bodyless status codes `101`/`204`/`304` and `HEAD` responses are exempt), media types are missing/duplicated, `text/event-stream` does not use `itemSchema`, or OAS 3.0 leftovers such as `nullable` appear;
3. routes with registry `surface ∈ {api, sse, ws, machine}` and OpenAPI operations (after method + normalized path template) are not a bijection (pages/fragments/internal/probes must not appear in the public contract; missing or extra API routes both fail);
4. OpenAPI `security` and `x-containix-*` disagree with route metadata (`auth`, `module`, `permission`, `scope`, `csrf`, `elevation`, `audit`, `rate_limit`, `concurrency`, `idempotency`, etc.) or contract descriptors (pagination/batch/body limit); SCIM list operations must declare `x-containix-pagination: "scim"`;
5. except for the SCIM exception, all error responses reference the common error components and follow the Section 3 `ErrorEnvelope` schema; `ValidationErrorData` is used for `VALIDATION_ERROR`; **SCIM `/api/v1/scim/v2/*` error responses are exempt from the common envelope/`ErrorEnvelope`** but must reference the `application/scim+json` RFC 7644 Error schema and declare it in OpenAPI.

The tools use only the Go standard library (generator `encoding/json`/`reflect`; checker implements OpenAPI 3.2 structural validation and conformance checks); no new runtime dependencies, external npm/CLI validators or network access in CI. Introducing an external JSON Schema/OpenAPI validation library later requires a prior ADR with pinned version per development conventions.

### 7.3 CI Gate and Implementation Comparison

- Local and CI gate: `mise run verify` includes `openapi-check` (#62 added it to the `mise.toml` `verify` array); CI `go` job runs `mise run openapi-check`, and `ci.yml` `changes` `go` path matrix now includes `docs/openapi/`, aggregated by `ci-ok` via the `go` job (#62 landed).
- Runtime consistency: #43 provides `httpx.Registry` as the only registration entry point (production code must not call `http.ServeMux.Handle*` directly for business routes); `RouteMeta.Validate()` validates synchronously at registration and fails immediately on invalid/duplicate/missing fields (startup fail-closed); tests iterate the registry to assert coverage and metadata completeness.
- Response contract tests: #62 implements shared contract assertion helpers (checking actual JSON responses against generated schema required fields/types/enums/error codes/headers with a pure-Go minimal validator, no network); #62 adds table-driven golden tests for the envelope, pagination, error codes, batch and 409/412/428 concurrency error codes (real ETag/If-Match transactional checks, idempotency fingerprints and batch execution semantics remain with the corresponding domain route/service tests); #47/#81 integration tests validate real responses against the contract for representative endpoints (at least each error family plus pagination/batch/idempotency/concurrency); except for SCIM RFC 7644 error bodies, every `success=false` response must satisfy `ErrorEnvelope`, and every `2xx` response with a body must satisfy its success schema.
- Shared service-layer verification: #43/#60 coverage tests assert pages/fragments/API routes call the same service interfaces/authorization decisions/audit paths; `internal/api` and `internal/web` handler packages must not import `database/sql`/drivers/`internal/store` concrete implementations or duplicate SQL/authorization rules (test or `go list` dependency check + code review). Static-check failures fail the gate.

### 7.4 Versioning, Compatibility and Breaking-Change Rules

- **Allowed within `/api/v1` (non-breaking)**: new endpoints/methods; new optional request fields; new response fields (clients must ignore unknown fields); new error codes (clients must tolerate unknown codes); new response headers; new optional filter/sort fields; relaxed validation (accepting previously rejected input); documentation/examples. Adding an enum value is allowed only when the field is explicitly marked an open enum (`x-containix-open-enum: true`, clients fall back on unknown values); otherwise it is breaking.
- **Requires `/api/v2` (new ADR + new path prefix, with v1 transition period)**: removing/renaming paths, methods, resource fields or error codes; changing field types/formats/units/nullability; changing status codes or error-code semantics; tightening validation on previously accepted requests; changing authentication/CSRF/authorization semantics; changing pagination mode, defaults or sort/filter semantics; changing batch atomicity/idempotency semantics; changing the `success`/`code` envelope structure.
- During v0.x (before v1.0.0), breaking changes still require an ADR, updates to this document/matrix/changelog and preferably `/api/v2` or a compatibility window; implementation must never diverge from the contract. Strict rules apply from v1.0.0.
- Deprecation process: mark OpenAPI operations/parameters/fields `deprecated: true`; responses carry `Deprecation: @<unix-seconds>` (RFC 9745 Structured Field Date), optional `Sunset: <HTTP-date>` (RFC 8594) and `Link: <...>; rel="deprecation"`; deprecated resources keep working for at least 90 days after notice (or until the next major version, whichever is later), with migration paths documented in docs/changelog. `Deprecation`/`Sunset` are hints and do not change current response semantics.
- Contract version changes must update `docs/openapi/openapi-v1.json`, this document, ADR 0019/matrix and both language mirrors; CI checks generated artifact and Go descriptors are in sync.

## 8. Route Registry, Metadata and Shared Services

### 8.1 Route Metadata Fields (`RouteMeta`)

Every route (page, fragment, API, SSE, WS, machine, internal, probe) must declare complete metadata at registration; zero values/empty strings are invalid (undeclared routes must not register):

| Field | Type/enum | Rule |
| --- | --- | --- |
| `id` | string | Globally unique, `^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)+$` (segments may contain `_` to cover canonical examples `api.access_surface.get`/`api.node_files.content.put`, e.g. `api.users.list`, `page.environments.detail`, `api.settings.update`); stable for audit/idempotency namespaces/test lookup |
| `operation_id` | string | Required for `api`/`sse`/`ws`/`machine`/`probe`, globally unique, `^[a-z][a-zA-Z0-9]*$` (OpenAPI `operationId`; probes do not enter OpenAPI but keep stable operation_ids); optional for page/fragment but unique when provided |
| `method` | enum | `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE` (no `QUERY`/`OPTIONS` business routes in v1); `surface=sse`/`ws` allow only `GET` (protocol handshake/event stream); GET routes without an explicit `HEAD` route serve `HEAD` implicitly (empty body; the `ops_token` probes `/metrics` and `/debug/pprof/` are excluded and keep the existing 405 `Allow: GET` behavior), explicit `HEAD` takes precedence; a 405 `Allow` header includes implicitly supported `HEAD` |
| `path` | string | Starts with `/`, does not end with `/`, no query string; `{name}` parameters are single-segment; method+path unique; `/api/v1` prefix for API/SSE/WS/machine. **Only prefix-template exception**: only the fixed `path="/debug/pprof/"` prefix template with `surface=probe` and `auth=ops_token` is whitelisted by `RouteMeta.Validate()` (trailing `/` exempt; the single RouteMeta covers the pprof subtree, while fixed subpaths and named profiles are dispatched/whitelisted by the handler and no additional pprof route template is registered); all other trailing-`/` or catch-all route templates remain rejected, and `RouteMeta.Validate()` does not parse concrete profile names. Path template segments reject `.`/`..`, control characters and `%`; root `/` is allowed only as the page/fragment GET/HEAD root route; static assets `/static/*` are not registered in `RouteMeta` (there is no `static` surface and the fixed prefix violates the no-trailing-slash rule) and are explicitly exempted by the server static handler from metadata/rate-limit/audit/access-surface menu, while still passing through base middleware for security headers/CSP/cache/ETag/HEAD |
| `surface` | enum | `page`, `fragment`, `api`, `sse`, `ws`, `machine`, `internal`, `probe` |
| `auth` | enum | `public`, `session`, `api_key`, `session_or_api_key`, `machine_token`, `internal_token`, `ops_token`, `none`; `public` allows anonymous but rate-limited, `none` is used only for page/fragment routes without auth middleware (static assets are not registered; probes use `public`/`ops_token`); `machine` routes use `machine_token`, `/internal/*` uses `internal_token`; `ops_token` is only for `surface=probe` operations endpoints (`/metrics` uses `CONTAINIX_METRICS_TOKEN`, `/debug/pprof/*` uses `CONTAINIX_PPROF_TOKEN`, accepts only the Bearer header, never in public OpenAPI); `/health`/`/ready` use anonymous `public` |
| `module` | string | Empty or a `modules.*` key; allowed: `modules.docker_standalone`, `modules.docker_swarm`, `modules.kubernetes`, `modules.helm`, `modules.node_files`, `modules.node_files_write`, `modules.image_scan`, `modules.notifications`; route-level gate is evaluated before auth and returns 404 when closed or settings unreadable |
| `permission` | string | Empty (authentication only) or a security baseline 5.4 catalog expression `resource:action`; service layer still enforces object-level/environment scope; handlers must not do authorization |
| `scope` | enum | `platform`, `team`, `environment`, `object`, `self`, `none` |
| `csrf` | enum | `required`, `none`; rule: unsafe methods with `auth` carrying `session`/`session_or_api_key` or public form/Cookie endpoints must be `required`; write routes with only `api_key`/`machine_token`/`internal_token`/`ops_token` use `none` (`ops_token` allows GET only); `GET`/`HEAD` use `none`; logout/logout-all register `required` (middleware applies the ADR 0016 no-session idempotent 204 exception) |
| `elevation` | enum | `required`, `none`; `required` only for high-risk operations usable from a platform-admin user session: route authorization (`Authorizer`) must first verify `platform_admin` eligibility (an absent authorizer fails closed with `403 FORBIDDEN`; unauthorized users also get 403 without leaking details), and after authorization succeeds the break-glass reason/seconds headers and valid user session are validated; API keys/machine credentials still complete permission authorization first, then the gateway returns `403 ELEVATION_REQUIRED` (rejected even with valid headers) |
| `audit` | string[] | Non-empty array; `["none"]` or any non-empty combination of `success`/`denial`/`auth` (`none` cannot combine); event names finalized by #66, metadata tokens fixed here |
| `rate_limit` | enum | `api_default`, `auth`, `tool`, `exempt`; `auth` uses phase-one IP+account dimensions and does not add the API default tier; `exempt` covers `/health`, `/ready`, `/metrics`, `/debug/pprof/*`, `/internal/*`, SSE/WS and log streams (connect and messages not counted); Web read-only pages/static assets not counted; `RouteMeta.Validate()` requires `exempt` for `surface ∈ {probe, internal, sse, ws}` and read-only page/fragment (GET/HEAD), forbids `exempt` on non-read-only page/fragment write routes, disallows `exempt` on `api`/`machine`, allows `tool` only on POST api routes, and fails closed on undeclared/invalid combinations; phase-two principal rate limiting applies only to `/api/v1` routes (page/fragment writes only consume phase-one IP buckets); an absent rate limiter is a temporary placeholder until #54 (no counting), and after #54 the production composition root must require injection at startup and fail closed |
| `concurrency` | enum | `none`, `etag_optional`, `etag_required`, `version_required`; only PUT/PATCH/DELETE may use the latter three; non-write methods must be `none`; `version_required` only for resources with a `version` column (currently `system_settings`, so `RouteMeta.Validate()` allows only `path="/api/v1/settings"`) |
| `idempotency` | enum | `none`, `idempotency_key`; only POST async task endpoints may use `idempotency_key`, and OpenAPI must declare the header |
| `openapi` | derived | `surface ∈ {api, sse, ws, machine}` must appear in public OpenAPI; all other surfaces must not |

- `RouteMeta.Validate()` must reject unknown enums, invalid id/path, duplicate `id`/`operation_id`/`(method, path)` and entries violating the combination rules above; registration exposes only validated entry points and fails closed at startup/test time (never silently skip).
- **Fixed metadata for operations endpoints (`surface=probe`)** (executable baseline `internal/opsbaseline.OpsEndpoints`): `GET /health` → `probe.health.get` / `getHealth` / `auth=public`; `GET /ready` → `probe.ready.get` / `getReady` / `public`; `GET /metrics` → `probe.metrics.get` / `getMetrics` / `ops_token` (404 when token unconfigured or disabled, 401 on wrong token); `GET /debug/pprof/` (sole fixed-prefix RouteMeta) → `probe.pprof.index.get` / `getPprofIndex` / `ops_token`. pprof registers no separate subpath or parameterized route templates: this single prefix RouteMeta covers the index, fixed subpaths `cmdline`/`profile`/`symbol`/`trace` and named profile `/debug/pprof/{profile}` requests; the handler dispatches fixed subpaths to explicitly registered `net/http/pprof` handlers and validates the named-profile allowlist `heap`/`goroutine`/`allocs`/`block`/`mutex`/`threadcreate`, returning 404 for unknown profiles. All are `surface=probe`, empty `module`, empty `permission`, `scope=none`, `csrf=none`, `elevation=none`, `audit=["none"]`, `rate_limit=exempt`, `concurrency=none`, `idempotency=none`; `ops_token` is allowed only on these fixed probe routes and must be GET; unconfigured token/default-off/disabled returns 404, authentication failure returns plain-text 401 per §3.7. These probe routes do not enter public OpenAPI or `/access-surface` page menu entries (machine/internal/probe routes never enter the UI access surface).
- The route registry is also the sole metadata source for `/api/v1/access-surface`: the access-surface service reads the same registry + current `AuthzContext` + module gate and returns current-scope `allowed`, effective permissions and page menu items; entries without consumers must not be registered, and machine/internal routes never appear in the UI access surface. Scope parameters `team_id`/`env_id` are mutually exclusive: providing both returns `422 VALIDATION_ERROR` (field `team_id`, `code=conflict`); no platform role and no selected scope returns `422 VALIDATION_ERROR` (field `team_id`, `code=required`); the server validates the selected scope against `AuthzContext`, returning `403 FORBIDDEN` if inaccessible, and parameters never widen permissions. Response fields and filtering details are in Section 8.5.

### 8.2 Middleware Order (Immutable)

The request chain is fixed (matching security baseline 5.1):

1. Request ID (generate UUIDv7, set response `X-Request-Id` and context), panic recovery, access-log field preparation;
2. Security response headers and cache policy (errors carry security headers too);
3. Route matching and `RouteMeta` loading (unregistered route → `404 NOT_FOUND`);
4. **Module gate**: when `module != ""` and `modules.*` is closed or `system_settings` is unreadable → return the same `404 NOT_FOUND` as an unregistered route before auth/rate limiting;
5. **Phase-one pre-auth rate limit**: IP fallback by `rate_limit` tier (`auth` endpoints also have account dimension, see security baseline Section 9); over limit → `429`;
6. Authentication per `auth`; mixed credentials always `401 UNAUTHENTICATED`; failure returns 401/303/fragment by surface;
7. CSRF/Origin: only for unsafe methods with `csrf=required` on Cookie/public forms (logout no-valid-session exception); failure → `403 CSRF_FAILED`;
8. **Phase-two principal rate limit**: after auth and before authorization, for `/api/v1` routes with `rate_limit=api_default|tool` by principal; `auth`/`exempt` do not add it; over limit → `429`;
9. Authorization: route-level `permission` + environment scope/object-level/channel evaluation from per-request database facts; `elevation=required` routes also enter authorization so the engine verifies `platform_admin` eligibility (an absent authorizer fails closed with 403);
10. **Elevation** (only `elevation=required` after authorization succeeds): validate break-glass reason/seconds headers and a valid user session; API keys/machine credentials return `403 ELEVATION_REQUIRED`; never bypasses authentication/CSRF/authorization;
11. Handler: thin binding/validation and service call;
12. Service: business rules, transactions, audit writes (same transaction or synchronous security event), results/typed errors;
13. Response: unified error translation and envelope/fragment rendering, audit response fields, security headers and `Cache-Control: no-store`.

- **HEAD mapping**: a GET route without an explicit `HEAD` route serves `HEAD` implicitly (explicit `HEAD` takes precedence and the response body is empty); the `ops_token` probes `/metrics` and `/debug/pprof/` keep the existing `405 Allow: GET` behavior; paths that implicitly support HEAD include `HEAD` in their 405 `Allow`. Path priority: literal path segments take precedence over parameter segments; among matching paths the exact method match is selected first, and only when none exists returns 405 (`Allow` unions methods from matching paths).
- **Authentication failure audit**: `auth_failed` is recorded only when the request carries a syntactically valid credential that reaches credential verification, with a reason that distinguishes `invalid_api_key`/`invalid_session`/`invalid_machine_token`/`invalid_internal_token`/`mixed_credentials`; missing credentials or malformed formats (including malformed Bearer or duplicate Authorization headers) do not write per-request audit, only structured logs/metrics and the uniform 401.
- **Mixed credentials**: all routes (including probes and `auth=none`) carrying both a session Cookie and `Authorization` (or the internal-token header) return `401 UNAUTHENTICATED`; probes return plain-text 401 + `WWW-Authenticate: Bearer realm="containix"`.

### 8.3 Shared Service Between Pages/API and Handler Boundaries

- Fixed layering: `internal/web` (page/fragment handlers) and `internal/api` (JSON/SSE/WS/machine handlers) → `internal/service` (or domain service packages) → `internal/store`/external adapters. Handlers on both sides call the **same** service methods and authorization decision engine; they never duplicate business rules or authorization.
- Handlers only: bind HTTP method/path parameters, decode request bodies and validate transport-level shape (Content-Type, unknown fields, body limits), call services, hand service results/typed errors to unified renderers (JSON envelope, HTML template/422 fragment, SCIM error body, file/SSE streams), and set protocol headers. Handlers contain no SQL, transactions, business invariants, permission decisions, audit writes or secret generation.
- Services return unified typed errors (`internal/core` #39 error model: stable `code`, HTTP status mapping, optional `FieldError`/`data` details); JSON and HTML renderers share the same error classification/status mapping so the same validation failure yields `422 VALIDATION_ERROR` + `data.fields` in the API and a `422` fragment in htmx with the same field set.
- Authorization is enforced in services/the authorization engine (#58): route metadata `permission` provides the entry-level minimum, while object-level/environment scope/ownership/share rules are evaluated per request from database facts in services; handlers never duplicate authorization.
- Audits are written by services in the business transaction (or synchronous security events); pages and API share the route metadata `audit` token → event-name mapping (#66), and handlers never hand-write audits.
- Shared tests: domain service unit/integration tests cover API and page paths together; #43/#60 coverage tests assert page/API/fragment routes declare metadata and call the same service/authorization paths; #62 adds dependency-boundary checks (handler packages must not import storage drivers/concrete store implementations or duplicate authorization/SQL).

### 8.4 Representative Route Metadata Examples

| Route | `id` / `operation_id` | `surface` | `auth` | `module` | `permission` | `scope` | `csrf` | `elevation` | `audit` | `rate_limit` | `concurrency` / `idempotency` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `GET /api/v1/version` | `api.version.get` / `getVersion` | `api` | `public` | — | — | `none` | `none` | `none` | `["none"]` | `api_default` | `none` / `none` |
| `GET /api/v1/access-surface` | `api.access_surface.get` / `getAccessSurface` | `api` | `session_or_api_key` | — | — (auth only; scope validated by service) | `platform` | `none` | `none` | `["denial"]` | `api_default` | `none` / `none` |
| `GET /api/v1/settings` | `api.settings.get` / `getSettings` | `api` | `session_or_api_key` | — | `settings:read` | `platform` | `none` | `none` | `["denial"]` | `api_default` | `none` / `none` |
| `GET /api/v1/settings/public` | `api.settings.public.get` / `getPublicSettings` | `api` | `public` | — | — | `none` | `none` | `none` | `["none"]` | `api_default` | `none` / `none` |
| `PATCH /api/v1/settings` | `api.settings.update` / `updateSettings` | `api` | `session_or_api_key` | — | `settings:update` | `platform` | `required` | `none` | `["success","denial"]` | `api_default` | `version_required` / `none` |
| `POST /api/v1/auth/register` | `api.auth.register` / `register` | `api` | `public` | — | — | `self` | `required` | `none` | `["auth"]` | `auth` | `none` / `none` |
| `POST /api/v1/auth/login` | `api.auth.login` / `login` | `api` | `public` | — | — | `self` | `required` | `none` | `["auth"]` | `auth` | `none` / `none` |
| `GET /api/v1/auth/me` | `api.auth.me` / `getMe` | `api` | `session` | — | — | `self` | `none` | `none` | `["auth"]` | `api_default` | `none` / `none` |
| `POST /api/v1/auth/logout` | `api.auth.logout` / `logout` | `api` | `public` (CSRF/Origin validated when a valid session exists; no valid session is the ADR 0016 idempotent 204 exception) | — | — | `self` | `required` | `none` | `["auth"]` | `auth` | `none` / `none` |
| `POST /api/v1/auth/logout-all` | `api.auth.logout_all` / `logoutAll` | `api` | `public` (same idempotent 204 exception as logout) | — | — | `self` | `required` | `none` | `["auth"]` | `auth` | `none` / `none` |
| `PUT /api/v1/environments/{envId}/files/content` | `api.node_files.content.put` / `putNodeFileContent` | `api` | `session_or_api_key` | `modules.node_files_write` | `node_file:update` | `object` | `required` | `required` | `["success","denial"]` | `api_default` | `none` / `none` |
| `GET /api/v1/events/stream` | `api.events.stream` / `streamEvents` | `sse` | `session` | — | — | `environment` | `none` | `none` | `["none"]` | `exempt` | `none` / `none` |
| `POST /api/v1/docker/{envId}/images/pull` | `api.images.pull` / `pullImage` | `api` | `session_or_api_key` | `modules.docker_standalone` (per actual endpoint module declaration) | `image:create` | `environment` | `required` (only Cookie/session writes; middleware skips CSRF for API Key) | `none` | `["success","denial"]` | `api_default` | `none` / `idempotency_key` |
| `GET /health` | `probe.health.get` / `getHealth` | `probe` | `public` | — | — | `none` | `none` | `none` | `["none"]` | `exempt` | `none` / `none` |
| `GET /ready` | `probe.ready.get` / `getReady` | `probe` | `public` | — | — | `none` | `none` | `none` | `["none"]` | `exempt` | `none` / `none` |
| `GET /metrics` | `probe.metrics.get` / `getMetrics` | `probe` | `ops_token` | — | — | `none` | `none` | `none` | `["none"]` | `exempt` | `none` / `none` |
| `GET /debug/pprof/` (sole fixed-prefix RouteMeta covering the pprof subtree) | `probe.pprof.index.get` / `getPprofIndex` | `probe` | `ops_token` | — | — | `none` | `none` | `none` | `["none"]` | `exempt` | `none` / `none` |

> The `csrf` column registers `required` for write routes allowing both session and API Key: middleware validates CSRF/Origin only when the effective authentication is a Cookie session/public form; Bearer API Key requests do not use CSRF (security baseline 2.3/5.1).

**System settings route implementation note (#68 landed)**: `internal/settings.Service` is shared by pages and the JSON API: `GET /api/v1/settings` returns the flattened full document fields plus `version`/`updated_by`/`updated_at`/derived `logo_url` and strong `ETag: "<version>"` (a missing `system_settings` row returns the default document mode with `version=1`; GET never writes); `PATCH /api/v1/settings` strictly decodes a partial update: unknown fields 422 `unknown_field`, read-only fields (including `logo_path`/`login.background_path`) 422 `not_allowed`, invalid types/values/module keys/unpaired theme primaries/radius outside 0..32 etc. 422 `VALIDATION_ERROR`; missing `If-Match` 428 `PRECONDITION_REQUIRED`, weak/`*`/multi-valued/malformed 412 `PRECONDITION_FAILED`, valid-but-mismatched or conditional write affecting 0 rows 409 `VERSION_CONFLICT` + `data.current_version`; success increments `version`, returns the new ETag and invokes the same-transaction `settings.update` mandatory audit hook (redacted field paths; failures roll back). `GET /api/v1/settings/public` is anonymous and returns only the fixed 6 fields `system_name`/`logo_url`/`default_locale`/`registration_enabled`/`theme`/`login` (`login` has title/subtitle/footer only, no `background_path`); read/parse failures fail closed. See the `system_settings` row in the [Data Model](../data-model.md) for the full default document and field validation.

### 8.5 `/api/v1/access-surface` Contract Clarification (#43)

`GET /api/v1/access-surface` and `/api/v1/version` landed in #43 (metadata in 8.4). The access surface is a read-only projection of the route registry for the current scope; it keeps no second entry list:

- **Scope selection**: query parameters `team_id`/`env_id` are mutually exclusive and each accepts a single UUIDv7; providing both returns `422 VALIDATION_ERROR` (`data.fields` includes `team_id`, `code=conflict`); with no parameter the platform scope is selected, and callers without a platform role return `422 VALIDATION_ERROR` (field `team_id`, `code=required`); undeclared query parameters return `422 VALIDATION_ERROR` (field named after the parameter, `code=unknown_parameter`); repeated values or non-UUIDv7 values return `422 VALIDATION_ERROR` (field `team_id`/`env_id`, `code=invalid_format`). The server must validate access to the selected team/environment through `AuthzContext`; inaccessible scopes return `403 FORBIDDEN` (no existence leak), and parameters never widen permissions.
- **Authentication and same-origin**: callers authenticated by session or API Key may invoke it (unauthenticated `401 UNAUTHENTICATED`, carrying `WWW-Authenticate: Bearer realm="containix"` because Bearer API Keys are accepted too). If `Origin` or `Referer` is present it must exactly match the expected origin; if `Sec-Fetch-Site` is present only `same-origin` or `none` are accepted; any mismatch returns `403 CSRF_FAILED`. No CORS allow headers are emitted; server-side automation clients without origin headers may call it.
- **Response `data` shape** (all fields always present; empty collections use `[]`, never `null`):

```json
{
  "scope": "platform",
  "team_id": null,
  "env_id": null,
  "allowed": ["api.access_surface.get", "api.version.get", "page.home"],
  "permissions": ["settings:read"],
  "menu": [
    { "id": "page.home", "method": "GET", "path": "/", "module": "", "permission": "", "scope": "none" }
  ]
}
```

  - `scope`: `platform`/`team`/`environment`; `team_id`/`env_id` are non-`null` only when selected.
  - `permissions`: effective permission expressions for the scope, deduplicated and sorted lexicographically (may include `*`).
  - `allowed`: route `id`s accessible in the scope sorted by `id`; sourced only from registry `surface ∈ {page, fragment, api, sse, ws}`, excluding `machine`/`internal`/`probe` and static assets; entries whose module gate is closed/unreadable (fail-closed) are omitted; a non-empty `permission` must be included exactly in `permissions` (or `permissions` contains `*`); `auth` must be compatible with the effective authentication (API Key principals never receive session-only page/fragment routes); scope filtering: platform excludes `team`, team excludes `platform`, environment includes only `environment`/`object`/`self`/`none`. Entries without a consumer must not be registered.
  - `menu`: page entries with `surface=page` and `method=GET` from the filtered set, sorted by `id`, with fields `id`/`method`/`path`/`module`/`permission`/`scope` (empty strings keep their fields).
- **Permission/dependency boundary**: access-surface filtering is extracted into the reusable service `internal/accesssurface.Service.Resolve` (shared by Web and API rather than trapped in the HTTP handler); the service reads the same registry + current `AuthzContext` + module gate; when the authorization engine/module gate is not injected it fails closed (selected team/environment returns 403; default platform returns 422 `team_id required`), and real evaluation is injected by #57/#58. Denials record internal audit per route `audit=["denial"]`.

## 9. Test Landing Points and Downstream Ownership

#33 delivers documentation and specification only and adds no runtime code or tests; downstream implementation issues must turn the following assertions into `mise run test`/`mise run verify` (or corresponding `IT`/`E2E`):

| Area | Mandatory assertions | Owner |
| --- | --- | --- |
| Envelope/error codes | Success/failure envelope fields and ordering; `request_id`/`X-Request-Id` parity; full error-code/status mapping table; uniform 404 anti-enumeration body; 401 never leaks credential failure reason and only Bearer API/machine endpoints send `WWW-Authenticate: Bearer realm="containix"` (SSE/Cookie pages/fragments omit it), while `/metrics` and `/debug/pprof/*` `ops_token` authentication failures return plain-text `401` + `WWW-Authenticate: Bearer realm="containix"` per §3.7 (no JSON envelope); `data.fields` format/order/limit; unknown fields/query params 422; non-cleanup malformed JSON 400 vs `/audit/cleanup` 422 compatibility; SCIM ListResponse (`startIndex`/`count`/`filter`/`sortBy`/`sortOrder`/`attributes`), invalid-filter SCIM 400 error body and RFC 7644 Error exception | #39/#62 |
| Pagination/filter/sort/fields | `limit` out-of-range 422; offset boundary `offset+limit<=10000`; `total`/`has_more`; cursor HMAC signature/tamper/expiry/principal/authorization scope/`operationId`/filter/sort/limit mismatch all 400 `INVALID_CURSOR`; re-authorization on every page; SCIM lists exempt from Section 4 and declare `x-containix-pagination: "scim"`; sort tiebreaker; unknown filter/sort/field 422; `fields` always includes `id` | #62 |
| Idempotency/concurrency/batch | `Idempotency-Key` first 202 + `Location`; replay `202` + same `Location` + `Idempotent-Replayed: true` without duplicate task/event/audit; JCS canonical fingerprint golden vectors (method/route template/path params/sorted query/body; transport headers and principal etc. excluded); `tasks.idempotency_key=idem:v1:<key_hash>`; `tasks.payload._containix_idempotency` persistence; workers ignore `_containix_*` reserved keys; unique conflict compares persisted fingerprint before replay or 409 `IDEMPOTENCY_KEY_REUSED`; missing/corrupt metadata 409; malformed 422; stable principal (`users.id`/`api_keys.id`, not session ID/token) isolation; strong ETag, missing 428, mismatch/weak/`*`/multiple/malformed 412, `version_required` mismatch 409 `VERSION_CONFLICT` exception; `system_settings` missing 428; batch preflight rejects whole batch 404/422/403 without execution; atomic batch rollback; best-effort partial failure `BATCH_PARTIAL_FAILURE` with per-item results | #39/#43/#62/#47 |
| Route metadata/middleware | `RouteMeta.Validate()` covers all enums/combinations/duplicates/invalid paths; every registered route has complete metadata; pages/fragments/API/machine/internal/probes all registered (probes include fixed `probe.*` id/operation_id, `ops_token`, and the sole `/debug/pprof/` fixed prefix template; RouteMeta rejects other trailing-`/`/catch-all templates, while the single pprof prefix RouteMeta's handler dispatches fixed subpaths and validates the named-profile allowlist, returning 404 for unknown profiles); `ops_token` only allowed on fixed probe routes with 404 when token unconfigured/disabled and plain-text 401 + `WWW-Authenticate` on auth failure; registry ↔ OpenAPI operation bijection (probes excluded from public OpenAPI); metadata extensions match registry; middleware order (closed module 404 pre-auth identical to unknown route, mixed credentials 401, CSRF 403, 429 before/after auth phases, authorization 403/404); `/access-surface` mutually exclusive scope 422 (field `team_id`, `code=required`/`conflict`) and same-origin checks | #43/#57/#58/#60 |
| OpenAPI generation/gate | Deterministic artifact (repeated generation byte-identical); `mise run openapi-check` fails on drift/invalid OpenAPI/missing route/extra route/security-metadata mismatch; bodyless status codes (101/204/304, HEAD) exempt from content check; common 400 response component present; SCIM error responses reference RFC 7644 Error schema and are exempt from `ErrorEnvelope`; `openapi-check` wired into `verify` and CI; response contract tests cover every error family and representative endpoints; ENV/matrix codes (`GIT_SOURCE_DEFERRED`, `RBAC_DANGEROUS_RULES`, `AGENT_UPGRADE_INCOMPATIBLE`, `NODE_FILE_TOO_LARGE`, `OPERATION_NOT_ALLOWED`, `FEATURE_DISABLED`, `HELM_AGENT_MODE_UNSUPPORTED`, etc.) asserted on trigger paths | #62/#43/#47 |
| htmx pages/fragments | 422 uses `hx-status:422` to swap into the error container while keeping 422 status and non-JSON body; pure `<hx-partial>` responses skip main swap; servers **must not send `HX-Trigger` on non-2xx responses** (htmx 4.0.2 actually processes present `HX-Trigger` in `finally`; only 3xx response headers are unprocessed); `HX-Redirect`/`HX-Location` only on 2xx (except the 401 login redirect) with same-origin relative targets; htmx 401 fragment redirects to login (carrying `HX-Redirect`); non-htmx form 303 PRG; full page vs fragment selected by `HX-Request-Type: full|partial` (`HX-Request` only detects htmx), `full`/missing/unknown returns full page; dual-representation responses including 422/401 carry `Vary: HX-Request, HX-Request-Type` (append `HX-Boosted` etc. when used); CSP/security headers and `no-store` | #34/#45/#150/#151 |
| Shared service boundary | Pages/fragments/API share service/authorization/audit paths; handler packages contain no SQL/storage drivers/authorization duplication; validation errors share the same field set in API and fragments; `/api/v1/version` anonymous envelope response | #43/#60/#62 |

- Implementation order and dependencies: #38 config/composition root hosts middleware assembly; #39 provides UUIDv7/UTC milliseconds/error types/field errors/envelope primitives; #43 landed `internal/httpx` `RouteMeta`/`Registry`/fixed gate order, probe/home/version/access-surface registration, the `/api/v1/version` envelope migration and `/api/v1/access-surface` (real authentication/authorization/rate-limit/CSRF/audit implementations are still injected by #49/#54/#57/#58/#66; when absent authentication/authorization/module gate/CSRF fail closed and no rate limiter counts); #62 landed `internal/contract`, `tools/openapigen`, `tools/openapicheck`, `docs/openapi/openapi-v1.json`, `mise run openapi-generate|openapi-check`, CI/`verify` wiring, shared envelope/error/pagination/batch contract components and golden/boundary tests; #49/#54/#57/#58/#60 etc. implement domain errors per the code table and response conventions in this document.
- Documentation sync: changes to this document must update both language mirrors, [ADR 0019](../adr/0019-api-contract-and-route-conventions.md), the [spec index](./README.md) and affected matrix/security baseline/data model/architecture; `mise run docs-check` must pass.

## 10. Open Questions, Boundaries and Risks

- This document is a draft pending review and must not be marked adopted or implemented before review passes. Review must confirm error-code coverage and naming, pagination/field-selection details, idempotency fingerprint canonicalization/JCS golden vectors and the `tasks.payload._containix_idempotency` reserved member, cursor signing-key configuration (#36/#38 aggregate variables), ETag computation and concurrent transaction implementation, OpenAPI extension field names and the SCIM pagination/error-body exception.
- `GET /api/v1/version` and `GET /api/v1/access-surface` were registered with metadata by #43 and with contract descriptors plus `docs/openapi/openapi-v1.json` by #62; downstream `api`/`sse`/`ws`/`machine` routes must register descriptors per §7.1 or `openapi-check` fails.
- OpenAPI 3.2.1 is a recent specification published 2026-09-10; some third-party tools support only 3.1/3.0, so the gate uses a pure-Go self-implemented checker and does not rely on external linters as the sole validation. The #62 minimal response validator covers required fields/types/enums/error codes/headers but not the full JSON Schema keyword set (e.g. `oneOf`/`not`); complex DTOs are additionally asserted by the checker and unit tests.
- ETag computation cost and consistency depend on domain services evaluating persisted state inside transactions; if a resource cannot safely compute a strong ETag, its endpoint OpenAPI and this document must explicitly switch it to `concurrency=none` with rationale during review, never claim concurrency protection falsely.
- Event/audit names and the route `audit` token mapping are finalized by #66 in `internal/audit` and [Security Baseline §11.1](./security-baseline.md) (`success`→`authorization.access_granted`, `denial`→`authorization.denied`, `auth`→`auth.authentication.failed`); if metadata tokens are later changed, this document and ADR 0019 must be updated with tests.
- htmx 4.0.2 `hx-status:422`, `HX-Redirect` behavior on 401, pure `<hx-partial>` responses and `HX-Request-Type` full/partial semantics need real-browser verification by #34/#45; `HX-Trigger` being handled in `finally` on all responses (only 3xx response headers are unprocessed) and `HX-Request-Type`/`HX-*` extraction were checked against the 4.0.2 source. Any version discrepancy must be resolved by upgrading/pinning htmx or a supplementary ADR, never silently diverging from this contract.
- Legacy matrix wording (e.g. K8S-01 module closed 403 `FEATURE_DISABLED`, FILE-01 `node_required`) has been synchronized in the corresponding rows to align with ADR 0017/this document; unverified downstream domain error details are added in OpenAPI schema/`data` by their implementation issues and reviewed against this document.

## 11. Sources

- OpenAPI Specification v3.2.1 (published 2026-09-10, checked 2026-12-25): [https://spec.openapis.org/oas/v3.2.1.html](https://spec.openapis.org/oas/v3.2.1.html). Basis: OpenAPI Object and `jsonSchemaDialect` (§4.1), Operation Object/`operationId` (§4.10), Media Type Object/`itemSchema` and `text/event-stream` SSE conventions (§4.14.3, §4.14.4), Responses Object (§4.16), Schema Object based on JSON Schema Draft 2020-12 (§4.24), Specification Extensions `x-` (§5).
- OpenAPI 3.2 current schema/dialect iterations (checked 2026-12-25): [https://spec.openapis.org/oas/](https://spec.openapis.org/oas/), dialect fixed to `https://spec.openapis.org/oas/3.2/dialect/2026-02-26` (structural reference schema `https://spec.openapis.org/oas/3.2/schema/2026-11-12`).
- htmx 4.0.2 documentation (checked 2026-12-25):
  - Docs, response-code handling, `hx-status`, `<hx-partial>`, request/response headers, `Vary: HX-Request, HX-Request-Type`: [https://four.htmx.org/docs](https://four.htmx.org/docs) (Markdown: `https://four.htmx.org/docs.md`)
  - `HX-Trigger`: [https://four.htmx.org/reference/headers/HX-Trigger](https://four.htmx.org/reference/headers/HX-Trigger)
  - `HX-Redirect`: [https://four.htmx.org/reference/headers/HX-Redirect](https://four.htmx.org/reference/headers/HX-Redirect)
  - `hx-status`: [https://four.htmx.org/reference/attributes/hx-status](https://four.htmx.org/reference/attributes/hx-status)
  - `hx-partial`/`<hx-partial>`: [https://four.htmx.org/docs#partials-hx-partial](https://four.htmx.org/docs#partials-hx-partial)
  - Version check: `htmx.org@4.0.2` assets and `dist/htmx.js` source (checked 2026-12-25: `#extractHxHeaders` extracts `HX-*` on all responses; `#handleHeadersAndMaybeReturnEarly` handles `HX-Redirect` before status handling; `HX-Trigger` is handled whenever present in the `finally` block, including 4xx/5xx and early returns; only `3xx` response headers are unprocessed and the docs recommend 2xx).
- RFC 9110 HTTP Semantics: [https://www.rfc-editor.org/rfc/rfc9110.html](https://www.rfc-editor.org/rfc/rfc9110.html) (methods, status codes, ETag/If-Match, Retry-After, WWW-Authenticate, Allow).
- RFC 9111 HTTP Caching: [https://www.rfc-editor.org/rfc/rfc9111.html](https://www.rfc-editor.org/rfc/rfc9111.html) (`no-store` and caching semantics).
- RFC 9745 The Deprecation HTTP Response Header Field (2025-03): [https://www.rfc-editor.org/rfc/rfc9745.html](https://www.rfc-editor.org/rfc/rfc9745.html); RFC 8594 The Sunset HTTP Header Field (2019-05): [https://www.rfc-editor.org/rfc/rfc8594.html](https://www.rfc-editor.org/rfc/rfc8594.html).
- RFC 9457 Problem Details for HTTP APIs (evaluated and rejected as the envelope): [https://www.rfc-editor.org/rfc/rfc9457.html](https://www.rfc-editor.org/rfc/rfc9457.html).
- RFC 8259 JSON: [https://www.rfc-editor.org/rfc/rfc8259.html](https://www.rfc-editor.org/rfc/rfc8259.html); RFC 8785 JSON Canonicalization Scheme (JCS, 2020-06, checked 2026-12-25): [https://www.rfc-editor.org/rfc/rfc8785.html](https://www.rfc-editor.org/rfc/rfc8785.html); RFC 7643/7644 SCIM: [https://www.rfc-editor.org/rfc/rfc7643.html](https://www.rfc-editor.org/rfc/rfc7643.html) · [https://www.rfc-editor.org/rfc/rfc7644.html](https://www.rfc-editor.org/rfc/rfc7644.html).
- WHATWG HTML Server-Sent Events (`text/event-stream` parsing): [https://html.spec.whatwg.org/multipage/server-sent-events.html](https://html.spec.whatwg.org/multipage/server-sent-events.html).
- Go 1.27.5 `net/http` (`ServeMux` route patterns): [https://pkg.go.dev/net/http@go1.27.5#ServeMux](https://pkg.go.dev/net/http@go1.27.5#ServeMux).

# Specification Index

[简体中文](../../zh-CN/specs/README.md)

This index will hold behavior checklists and shared spec constants. The product-level scope is in [spec](../spec.md); non-functional decisions are recorded in [ADR](../adr/README.md).

## Documents

- [Feature–Page–API Alignment Matrix](./feature-page-api-matrix.md) (draft, pending review) — pages/routes, API resources and permissions, acceptance methods for every target capability, plus dispositions for API/API Key retention items, legacy compatibility fields and deferred/removed items.
- [Non-Functional Capability Decision Table](./non-functional-decisions.md) (draft, pending review) — defaults, failure semantics, acceptance methods and test locations for multi-replica/HA, PostgreSQL leader election, SQLite fail-closed, outbox/LISTEN, SSE cursor, Agent ownership leases/internal forwarding/drain, rate-limit scope, audit hash chain, shared storage and task queue.
- [Authentication, Authorization and Security Baseline](./security-baseline.md) (draft, pending review) — token/password/TOTP/session/CSRF/API key formats and constants, permission catalog and six role templates, access-surface metadata and denial semantics, break-glass, SSRF/upload/path rules, CSP/security headers/cache/CORS/redaction and rate-limit tiers, mapped to ADR 0016–0018 and downstream test targets.
- [API Contract, Error Model and Route Conventions](./api-contract.md) (draft, pending review) — `/api/v1` resource/versioning conventions, response envelope, stable error codes and 422 format, pagination/filtering/sorting/field selection, idempotency/concurrency/batch, htmx 4 fragment response conventions, OpenAPI 3.2.1 generation and validation gate, route registry metadata and shared page/API service boundaries, mapped to ADR 0019 and downstream test targets.
- [Web UI Engineering Conventions](./web-ui-conventions.md) (draft, pending review) — page/fragment routing and no-locale-prefix policy, htmx 4 explicit inheritance/morph/`<hx-partial>`/422/`HX-Trigger`/SSE fragment stream, templ layering and Props, JS interaction islands and strict CSP, content-hashed assets and `go:embed`, design token/theme/white-label injection boundaries (#121/#122/#123), i18n copy and missing-key checks, WCAG 2.2 AA and browser matrix, mapped to ADR 0020 and downstream #45/#46/#58/#70/#147–#152 acceptance assertions.

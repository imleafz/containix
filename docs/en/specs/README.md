# Specification Index

[简体中文](../../zh-CN/specs/README.md)

This index will hold behavior checklists and shared spec constants. The product-level scope is in [spec](../spec.md); non-functional decisions are recorded in [ADR](../adr/README.md).

## Documents

- [Feature–Page–API Alignment Matrix](./feature-page-api-matrix.md) (draft, pending review) — pages/routes, API resources and permissions, acceptance methods for every target capability, plus dispositions for API/API Key retention items, legacy compatibility fields and deferred/removed items.
- [Non-Functional Capability Decision Table](./non-functional-decisions.md) (draft, pending review) — defaults, failure semantics, acceptance methods and test locations for multi-replica/HA, PostgreSQL leader election, SQLite fail-closed, outbox/LISTEN, SSE cursor, Agent ownership leases/internal forwarding/drain, rate-limit scope, audit hash chain, shared storage and task queue.
- [Authentication, Authorization and Security Baseline](./security-baseline.md) (draft, pending review) — token/password/TOTP/session/CSRF/API key formats and constants, permission catalog and six role templates, access-surface metadata and denial semantics, break-glass, SSRF/upload/path rules, CSP/security headers/cache/CORS/redaction and rate-limit tiers, mapped to ADR 0016–0018 and downstream test targets.

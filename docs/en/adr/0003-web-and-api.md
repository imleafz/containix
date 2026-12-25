# ADR 0003: Web and API boundary

[简体中文](../../zh-CN/adr/0003-web-and-api.md)

## Context

The web UI is server-rendered, but the product includes API keys and automation. Dropping the API would remove product functionality.

## Decision

Provide both surfaces. Web routes render HTML/htmx fragments and use cookie sessions. A versioned JSON API uses API keys. Both call the same service layer, authorization engine and audit trail. The API contract is regenerated from the implementation and checked in CI.

## Alternatives

Web-only: rejected because API keys would be meaningless. SPA calling JSON API: rejected as UI state duplication.

## Consequences

Handlers stay thin; route metadata must declare permissions for both surfaces (templ layering and component contract: [Web UI Engineering Conventions](../specs/web-ui-conventions.md) and [ADR 0020](./0020-web-ui-engineering-conventions.md)).

## Sources

https://spec.openapis.org/oas/latest.html

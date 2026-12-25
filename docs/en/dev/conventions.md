# Conventions

[简体中文](../../zh-CN/dev/conventions.md)

## Go

- Go 1.27, one module, CGO disabled. Public binaries must not contain SM implementations.
- Prefer the standard library; external dependencies require an ADR with the official source and pinned version.
- No `unsafe` in public code; errors are explicit; secrets are types with redacted `String` output.
- Services own business logic; HTTP handlers only bind input, call services and render responses.
- Structured logs use `slog` JSON with request IDs; Prometheus metrics use a protected endpoint.

## Web

- `templ` components + htmx 4 fragments; no client-side data store and no JSON-only page API.
- htmx 4 inheritance is explicit: use `:inherited` on parents. Use `hx-status:422` for validation fragments.
- Prefer `<hx-partial>` or `HX-Trigger` over scattered OOB swaps; use morph swaps only where DOM state matters.
- JS is limited to small islands. Assets are built locally and embedded; no CDN at runtime.

Detailed rules (explicit inheritance allowlist, morph boundaries, 422 and SSE fragments, templ layering/Props, closed island list and lifecycle, content-hashed/embedded/cached assets, theme/white-label injection boundaries, i18n copy and missing-key checks, WCAG 2.2 AA and browser matrix) are in the [Web UI Engineering Conventions](../specs/web-ui-conventions.md) and [ADR 0020](../adr/0020-web-ui-engineering-conventions.md) (draft, pending review).

## Temporary files

Logs, screenshots, one-off scripts and downloads go to `.tmp/`. `.openchamber/`, `.playwright*`, `.worktrees/` and `.mise/` are local tool directories and are never committed.

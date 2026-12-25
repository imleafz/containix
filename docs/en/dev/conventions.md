# Conventions

[简体中文](../../zh-CN/dev/conventions.md)

## Go

- Go 1.27, one module, CGO disabled. Public binaries must not contain SM implementations.
- Prefer the standard library; external dependencies require an ADR with the official source and pinned version.
- No `unsafe` in public code; errors are explicit; secrets are types with redacted `String` output.
- Services own business logic; HTTP handlers only bind input, call services and render responses.
- Structured logs use `slog` JSON with request IDs; Prometheus metrics use a protected endpoint.
- Configuration variables use `CONTAINIX_*` (Agent ENV-10 `AGENT_*` fixed by ADR 0022), startup validation fails closed without echoing secrets; log/metric/probe endpoints and fields, TLS/trusted proxies, external tool arguments/exit codes/offline policy, backups and image constraints follow the [Deployment, Observability and External Tooling Baseline](../specs/deployment-observability-baseline.md) and [ADR 0023/0024](../adr/README.md) (draft, pending review); baseline constants and endpoint tables live in `internal/opsbaseline`. External CLIs must be invoked directly with argv arrays and a sanitized environment; shell concatenation is forbidden.
- Agent and tunnel protocol constants/frame codecs are fixed in `internal/tunnel/protocol` and verified by `mise run test`; protocol and policy defaults are in [Agent and Tunnel Protocol v1](../specs/agent-tunnel-protocol-v1.md) and [ADR 0021](../adr/0021-agent-tunnel-protocol-v1.md), [ADR 0022](../adr/0022-agent-runtime-policy-and-version-compatibility.md) (draft, pending review); shell concatenation of tunnel input is forbidden.

## Web

- `templ` components + htmx 4 fragments; no client-side data store and no JSON-only page API.
- htmx 4 inheritance is explicit: use `:inherited` on parents. Use `hx-status:422` for validation fragments.
- Prefer `<hx-partial>` or `HX-Trigger` over scattered OOB swaps; use morph swaps only where DOM state matters.
- JS is limited to small islands. Assets are built locally and embedded; no CDN at runtime.

Detailed rules (explicit inheritance allowlist, morph boundaries, 422 and SSE fragments, templ layering/Props, closed island list and lifecycle, content-hashed/embedded/cached assets, theme/white-label injection boundaries, i18n copy and missing-key checks, WCAG 2.2 AA and browser matrix) are in the [Web UI Engineering Conventions](../specs/web-ui-conventions.md) and [ADR 0020](../adr/0020-web-ui-engineering-conventions.md) (draft, pending review).

## Temporary files

Logs, screenshots, one-off scripts and downloads go to `.tmp/`. `.openchamber/`, `.playwright*`, `.worktrees/` and `.mise/` are local tool directories and are never committed.

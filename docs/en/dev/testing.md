# Testing

[简体中文](../../zh-CN/dev/testing.md)

| Layer | Command | Notes |
| --- | --- | --- |
| Unit / spec | `mise run test` | Domain rules, authorization matrix, schema shape assertions (`tools/schemacheck` pure-Go parser) and helpers |
| Dual dialect | `mise run test` / `mise run db-up` | SQLite temp file DB and PostgreSQL |
| Integration | `mise run test-integration` | Real agent and server processes (landed by #47/#81) |
| Critical E2E | `mise run test-e2e` | chromedp against the main workflows only |
| Full race | `mise run test-race` | `go test -race ./...` with CGO enabled (nightly) |
| Dependency audit | `mise run audit-deps` | `go mod download`/`verify` and `pnpm -C web audit --audit-level high --registry=https://registry.npmjs.org/` (nightly) |
| Vulnerability check | `mise run vulncheck` | pinned govulncheck (nightly) |
| Manual UI | OpenChamber Web | Optional/edge screens; screenshots in `.tmp/` |
| Docs | `mise run docs-check` | Bilingual mirror, links and indexes |
| Gate | `mise run verify` | fmt, lint, tests and docs |

The mapping between acceptance codes `U`/`DB`/`IT`/`E2E`/`C` and test locations is in section 4 of the [Non-Functional Capability Decision Table](../specs/non-functional-decisions.md); PostgreSQL cases require `mise run db-up` first.

`tools/schemacheck` runs with `mise run test` and checks table/column type families, nullability, defaults, CHECKs, primary keys, unique constraints, foreign keys and indexes across `schema/sqlite.sql` and `schema/pg.sql`, including FK/unique references, forbidden plaintext secret columns and the required table/column contract; shape rules are in [Gates](./gates.md) and [Data Model](../data-model.md).

Executable specification tests for Agent and Tunnel Protocol v1 live in `internal/tunnel/protocol` (pure Go, `CGO_ENABLED=0`) and run under `mise run test`/`mise run verify`, covering protocol constants, control-plane length prefix/envelope/payload field names, stream prelude/TCP handshake/internal forwarding frames, node file TLV and user terminal binary/control/legacy resize recognition; they implement no #75/#76 business logic. Downstream acceptance mapping is in [Agent and Tunnel Protocol v1](../specs/agent-tunnel-protocol-v1.md) Section 13: real Agent↔Server cross-process, dual-replica drain/failover/revocation/reconnect/files/TCP/Docker proxy/exec frames and policy filtering are turned into integration/browser tests by #75/#76/#77/#78/#81/#92/#114/#118/#142/#148/#151 and added to `mise run test`/`mise run test-integration`/`mise run test-e2e`.

**#40 explicit blocker**: tests that actually execute the DDL must land and pass—SQLite uses **temporary file databases (never `:memory:`)**, PostgreSQL uses `CONTAINIX_TEST_POSTGRES_DSN` from CI/nightly, both execute the single initial DDL/initialization and verify `schema_meta`; they must also cover cross-table environment consistency (`nodes`/`node_credentials`/`agent_registrations`, `agent_upgrade_batches`/`agent_upgrade_nodes`, `stacks`/`deployment_sagas`/`port_claims`) and identity-provider deletion cascade reclaiming only synced members without removing a team's last owner (details in [Data Model](../data-model.md) section 6). Store initialization is not complete until these tests pass.

The security baseline ([ADR 0016–0018](../adr/README.md) and the [Authentication, Authorization and Security Baseline](../specs/security-baseline.md), draft pending review) has no runtime code or tests landed by #32; downstream implementation issues must turn Section 11 assertions (tokens/passwords/TOTP, sessions/CSRF/Origin, API keys, authorization golden matrix and 403/404, break-glass, SSRF/upload/path, CSP/security headers/CORS/redaction, rate limiting) into unit/spec/integration/E2E tests included in `mise run verify` (details in each implementation issue and the coverage matrix).

chromedp uses an installed Chrome/Chromium binary; tests skip unless `CONTAINIX_E2E=1`. CI's `e2e` job (and nightly) first checks that Chrome/Chromium exists on the runner and prints its version, then runs it through `mise run test-e2e`, which sets `CONTAINIX_E2E=1`; environments such as Ubuntu 24.04+ with restricted unprivileged user namespaces set `CONTAINIX_E2E_NO_SANDBOX=1` to disable the test browser sandbox. The CI `go` job and nightly `test` job provide a PostgreSQL service and pass the connection string via `CONTAINIX_TEST_POSTGRES_DSN`. Optional UI checks are deliberately not part of CI.

The Web UI engineering conventions ([ADR 0020](../adr/0020-web-ui-engineering-conventions.md)) require #45/#46/#149/#150/#151/#152 to add: copy catalog missing/extra-key/placeholder checks, component rendering (empty/error/unknown states, 422 field sets, ARIA/labels), asset manifest/content-hash determinism and static rule scans (no CDN, no inline script/style/`on*`/`hx-on`/`js:`) to `mise run test`; htmx 422/`HX-Request-Type`/`<hx-partial>`/`HX-Trigger` only on 2xx/401 redirect, SSE reconnect and `reset`, CodeMirror/xterm zero CSP violations, theme/locale/white-label and accessibility keyboard/focus items to `mise run test-e2e` and the manual checklist. Pure component/dependency tests do not rely on real build artifacts; browser verification follows the [Manual UI Checklist](./manual-ui-checklist.md) and browser matrix. Detailed assertions are in [Web UI Engineering Conventions](../specs/web-ui-conventions.md) Sections 9/11; until those issues land, current `mise run verify` runs only existing checks and does not mean Web acceptance is implemented.

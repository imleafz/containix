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

`tools/schemacheck` runs with `mise run test` and checks table/column type families, nullability, defaults, CHECKs, primary keys, unique constraints, foreign keys and indexes across `schema/sqlite.sql` and `schema/pg.sql`; tests that execute DDL against SQLite temporary file databases (never `:memory:`) or PostgreSQL (`CONTAINIX_TEST_POSTGRES_DSN`) are landed by #40, with shape rules in [Gates](./gates.md) and [Data Model](../data-model.md).

chromedp uses an installed Chrome/Chromium binary; tests skip unless `CONTAINIX_E2E=1`. CI's `e2e` job (and nightly) first checks that Chrome/Chromium exists on the runner and prints its version, then runs it through `mise run test-e2e`, which sets `CONTAINIX_E2E=1`; environments such as Ubuntu 24.04+ with restricted unprivileged user namespaces set `CONTAINIX_E2E_NO_SANDBOX=1` to disable the test browser sandbox. The CI `go` job and nightly `test` job provide a PostgreSQL service and pass the connection string via `CONTAINIX_TEST_POSTGRES_DSN`. Optional UI checks are deliberately not part of CI.

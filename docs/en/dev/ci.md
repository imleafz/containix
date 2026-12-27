# CI

[简体中文](../../zh-CN/dev/ci.md)

Workflows live in `.github/workflows/`. Every check job calls the same `mise run` tasks used locally; mise and tool versions come only from `mise.toml` and `mise.lock`.

- `ci.yml`: change detection, web asset build (`web`), Go checks (`go`, including `mise run fmt-check`, `lint`, `crypto-check`, `openapi-check`, `test` and the `build` binary no-SM check), docs check (`docs`), workflow lint (`actionlint`), critical E2E (`e2e`) and the `ci-ok` aggregator.
- `release.yml`: tag-triggered `mise run verify`, migration gate, multi-arch image and release notes.
- `nightly.yml`: `mise run audit-deps` (Go module verification and pnpm audit), `mise run vulncheck` (govulncheck 1.11.0), `mise run test-race` and `mise run test-e2e`.
- Renovate updates Go modules, npm packages, mise tools, Actions and base images in grouped PRs.

## Path matrix

The `changes` job emits `go`, `web`, `docs`, `actions` and `e2e`; jobs whose paths do not match are skipped:

| Output | Matching paths | Triggered job |
| --- | --- | --- |
| `go` | `cmd/`, `internal/`, `tools/`, `e2e/`, `schema/`, `deploy/`, `docs/openapi/`, `Dockerfile`, `go.mod`, `go.sum`, `web/`, `mise.toml`, `mise.lock`, `.github/workflows/` | `go` (downloads reused web assets when `web` changed, otherwise installs deps and builds assets locally; runs `mise run openapi-check`, then builds and uploads binaries) |
| `web` | `web/`, `mise.toml`, `mise.lock`, `.github/workflows/` | `web` |
| `e2e` | `cmd/`, `internal/`, `e2e/`, `schema/`, `web/`, `go.mod`, `go.sum`, `mise.toml`, `mise.lock`, `.github/workflows/` | `e2e` |
| `docs` | `docs/`, `README*`, `AGENTS.md`, `tools/docscheck/` | `docs` |
| `actions` | `.github/workflows/`, `.github/actions/`, `renovate.json`, `.github/dependabot.yml`, `mise.toml`, `mise.lock` | `actionlint` |

`tools/docscheck/` changes match both `go` (via `tools/`) and `docs` but do not trigger `e2e`; `web/` changes match both `web` and `go` (and trigger `e2e`), ensuring Go static security scans/manifest embedding tests are never skipped for web-only changes; `mise.toml`/`mise.lock` and `.github/workflows/` changes match `go`, `web`, `e2e` and `actions`.

## Caches and artifacts

- mise download cache: `~/.cache/mise/downloads-cas`, keyed as `mise-${{ runner.os }}-${{ hashFiles('mise.lock') }}`. `jdx/mise-action@v5.7.0` runs `mise install --locked` with `cache: false`; restored downloads are verified against `mise.lock`.
- Go module and build cache: `~/go/pkg/mod` and `~/.cache/go-build`, keyed with `hashFiles('go.sum')`.
- pnpm store cache: resolved by `pnpm store path`, keyed with `hashFiles('web/pnpm-lock.yaml')`.
- `web` builds assets, runs `mise run assets-verify` to verify byte-identical double builds, and uploads `web-assets` (`internal/ui/static/generated/`: content-hashed JS/CSS/chunks, `manifest.json`, `THIRD_PARTY_NOTICES.txt`); when `web/` changes, `go` downloads it into `internal/ui/static/generated` and reuses it, otherwise the `go` job runs `pnpm -C web install --frozen-lockfile && mise run assets`; after building it uploads `containix-binaries` (`dist/`). `e2e` and nightly jobs still install web dependencies and build assets explicitly; `mise run verify` needs no generated assets on a clean checkout (fixtures/conditional tests), while `mise run build` requires an existing `manifest.json`.

## PostgreSQL and Chrome

The `go` job in CI and the `test` job in nightly start a `postgres:18-alpine` service with the health check `pg_isready -U containix -d containix_test` and expose `CONTAINIX_TEST_POSTGRES_DSN=postgres://containix:containix@localhost:55432/containix_test?sslmode=disable` to tests; `internal/store` PostgreSQL dual-dialect tests use this DSN and create/clean up an isolated schema per test, skipping locally when unset (`mise run db-up` starts the dev PostgreSQL on 55432). This image and server version are the verification baseline for the [PostgreSQL backup/recovery baseline](../specs/deployment-observability-baseline.md); CI does not install Helm/Trivy CLIs, external tool adapter tests use fake binaries, and image build/release verification is wired into CI/release by #153/#156.

`e2e` (CI and nightly) checks for `google-chrome`/`google-chrome-stable`/`chromium`/`chromium-browser` and prints its version before running `mise run test-e2e`; `ubuntu-latest` ships Chrome preinstalled, and a missing browser fails the job explicitly instead of silently skipping tests. AppArmor restrictions on Ubuntu 24.04+ require disabling the test browser sandbox, so CI sets `CONTAINIX_E2E_NO_SANDBOX=1` and the test appends `--no-sandbox` to chromedp accordingly.

Test infrastructure (#47) needs no new CI job or service: the `go` job's `mise run test` automatically runs `internal/testutil/...` (fake Docker/K8s/Helm, test keys and SQLite temp-file DB isolation) and uses that job's PostgreSQL service for `testdb` parallel schema isolation/cleanup assertions; `mise run test-testutil` is only a local convenience. `e2e`/nightly keep using the runner's Chrome and `CONTAINIX_E2E_NO_SANDBOX=1` through `mise run test-e2e`; unified harness failure artifacts write only under `.tmp/` (never uploaded or committed). Real Helm/Trivy binaries, real Kubernetes and real Docker daemon tests remain downstream with explicit gated switches; default CI does not install these external tools.

## `ci-ok` semantics

Branch protection only requires `ci-ok`. It requires `changes` to succeed; a job marked required by the path matrix must be `success`; `skipped` is only allowed when its paths did not match. Any `failure`, `cancelled` or a skipped required job (for example from a wrong condition or a failed dependency) fails `ci-ok`.

Action versions and official sources are recorded in [Tooling and official sources](./tooling.md).

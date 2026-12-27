# ADR 0005: Dependency and CI policy

[简体中文](../../zh-CN/adr/0005-dependency-and-ci.md)

## Context

The user wants newest stable dependencies, fast CI and no repeated downloads.

## Decision

Mise pins tool versions and tasks. npm packages, Go modules, Actions and base images are pinned in lockfiles and updated by Renovate. CI uses path filters, caches keyed on lockfiles, artifacts between jobs and a single `ci-ok` required check.

- `changes` emits the `go`/`web`/`docs`/`actions`/`e2e` path matrix; unmatched jobs are skipped.
- The mise download cache is keyed on `mise.lock`, the Go cache on `go.sum` and the pnpm store on `web/pnpm-lock.yaml`; Actions are pinned to the latest stable versions with recorded sources.
- `web` uploads `web-assets` for `go` to reuse, and `go` uploads `containix-binaries`; CI and nightly provide a PostgreSQL service, and E2E verifies preinstalled Chrome before running.
- `ci-ok` requires `changes` to succeed and every job in the path matrix to succeed; `skipped` is allowed only for unmatched paths, while `failure`/`cancelled` or a skipped required job fails.
- Nightly runs `govulncheck` (1.11.0), dependency audits, race tests and critical E2E.

## Alternatives

Floating tags everywhere: rejected because builds must be reproducible. Restoring the mise installs directory cache: rejected because mise documents that restored tool caches are not verified; instead cache download content verified against `mise.lock`.

## Consequences

Adding a tool requires updating `mise.toml`, `mise.lock` and the tooling index; CI config changes are checked with actionlint.

## Sources

https://mise.jdx.dev · https://mise.jdx.dev/continuous-integration.html · https://docs.github.com/actions · https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck · https://github.com/golang/vuln/releases/tag/v1.11.0

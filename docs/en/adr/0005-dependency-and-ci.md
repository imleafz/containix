# ADR 0005: Dependency and CI policy

[简体中文](../../zh-CN/adr/0005-dependency-and-ci.md)

## Context

The user wants newest stable dependencies, fast CI and no repeated downloads.

## Decision

Mise pins tool versions and tasks. npm packages, Go modules, Actions and base images are pinned in lockfiles and updated by Renovate. CI uses path filters, caches keyed on lockfiles, artifacts between jobs and a single `ci-ok` required check.

## Alternatives

Floating tags everywhere: rejected because builds must be reproducible.

## Consequences

Adding a tool requires updating `mise.toml`, `mise.lock` and the tooling index; CI config changes are checked with actionlint.

## Sources

https://mise.jdx.dev · https://docs.github.com/actions

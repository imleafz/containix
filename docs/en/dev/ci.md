# CI

[简体中文](../../zh-CN/dev/ci.md)

Workflows live in `.github/workflows/`. Jobs call the same `mise run` tasks used locally.

- `ci.yml`: change detection, Go checks, web asset build, docs check, `ci-ok` aggregator.
- `release.yml`: tag-triggered, multi-arch image build, checksums and release notes.
- `nightly.yml`: full tests, dependency audit and vulnerability checks.
- Renovate updates Go modules, npm packages, mise tools, Actions and base images in grouped PRs.

Caches are keyed on `mise.lock`, `go.sum`, `pnpm-lock.yaml` and the Playwright/Chrome version. Built binaries are passed between jobs as artifacts to avoid repeated compilation.

# Containix

[简体中文](./README.zh-CN.md) · [Agent Guide](./AGENTS.md)

Containix is a self-hosted platform for managing Docker Standalone, Docker Swarm and Kubernetes through a single control plane. This repository is a clean implementation in Go 1.27 and htmx 4.

Status: experimental development before v1.0.0. Releases before v1.0.0 do not promise database compatibility.

## Quick start

```bash
mise install
mise run setup
mise run dev
```

Other common tasks: `mise run verify`, `mise run test-e2e`, `mise run image-build`. Task definitions live in [mise.toml](./mise.toml).

Server configuration uses `CONTAINIX_*` environment variables; see [.env.example](./.env.example) for defaults, secret `_FILE` variants and role/HA fail-closed rules. The default local run is `CONTAINIX_ROLE=all` with SQLite; `/ready` explicitly returns 503 until a Store is injected, and performs real database + `STORAGE_DIR` write probes once injected (#42; shared storage path checks continue in #122).

## Documentation

- [English documentation index](./docs/en/README.md)
- [中文文档索引](./docs/zh-CN/README.md)
- [Language selector](./docs/README.md)

The web UI is server-rendered with templ and htmx 4. `/` currently serves a system overview and component-gallery page demonstrating the shared layout, locale/theme switching, CSRF, `hx-status:422` validation fragments, `<hx-partial>` multi-region updates and `HX-Trigger` conventions (#45); business pages follow in later issues. A versioned JSON API is also provided for automation and API keys; both surfaces share the same service layer.

Testing infrastructure (#47) lives in `internal/testutil` (fake Docker daemon, fake Kubernetes API server, fake Helm runner/executable, test keys, SQLite/PostgreSQL isolation) and `e2e/harness_test.go` (unified chromedp launcher, fixture/seed and problem collection); see [Testing](./docs/en/dev/testing.md) and [internal/testutil/README.md](./internal/testutil/README.md).

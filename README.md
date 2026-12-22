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

## Documentation

- [English documentation index](./docs/en/README.md)
- [中文文档索引](./docs/zh-CN/README.md)
- [Language selector](./docs/README.md)

The web UI is server-rendered with templ and htmx 4. A versioned JSON API is also provided for automation and API keys; both surfaces share the same service layer.

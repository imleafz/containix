# Changelog

[简体中文](../zh-CN/changelog.md)

## Unreleased

- Initial repository skeleton: Go 1.27 module, server and agent binaries, templ/htmx asset pipeline, single initial schema, mise tasks, CI/release workflows and bilingual documentation.
- Deployment, observability and external tooling baseline (#36, draft pending review): adds ADR 0023/0024 and the [Deployment, Observability and External Tooling Baseline](./specs/deployment-observability-baseline.md), fixing roles/ports/probes, `CONTAINIX_*` configuration and secret injection, slog logging/Prometheus metrics/pprof protection, TLS/trusted proxies and client-IP chain, Helm `4.3.3`/Trivy `0.77.0`/kubectl boundaries and offline policy, SQLite/PostgreSQL/shared-storage/keyring backup and recovery, image read-only/non-root/SBOM/signing constraints, plus the executable `internal/opsbaseline` constants/endpoint tests; runtime implementation is owned by #38/#42/#103/#117/#122/#153/#154/#155/#156/#157.
- Configuration, composition root and role startup (#38): `internal/config` implements full `CONTAINIX_*` parsing/validation, four secret `_FILE` variants, the SQLite single-process lock and HA/shared-storage/keyring fail-closed checks; `internal/app`/`internal/server` provide role-aware startup, built-in TLS, slog JSON, a request-ID seam, graceful shutdown and minimal probe/token protection (`/ready` explicitly returns 503); adds `.env.example` with unit/integration tests.

# Release

[简体中文](../../zh-CN/dev/release.md)

## Versioning

The repository starts at `v0.1.0`. One tag releases both server and agent binaries and images. Pre-v1 releases are experimental and do not promise database compatibility.

## Before the first public push

- No own LICENSE/CLA/commercial files and no copyright headers carried from other repositories.
- No secrets, private URLs, internal issue links or personal paths.
- Third-party license notices required by bundled JS/CSS are preserved.
- `mise run docs-check` and `mise run verify` pass locally.

## Migration gate

Before v1.0.0 only the single initial schema exists (`schema/sqlite.sql` and `schema/pg.sql`, see [Data Model](../data-model.md)), with no migration chain; schema changes rebuild dev data (ADR 0002). The release workflow `.github/workflows/release.yml` requires a repository-root `deploy/MIGRATIONS_READY` marker for `v1.*` tags and blocks release if missing; `v0.x` tags skip this check.

Before v1.0.0 or any version declared publicly supported, add versioned migrations, upgrade tests and upgrade notes (#160–#162), and update the release workflow and documentation accordingly; that marker must not exist until then.

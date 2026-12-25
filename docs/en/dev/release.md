# Release

[简体中文](../../zh-CN/dev/release.md)

## Versioning

The repository starts at `v0.1.0`. One tag releases both server and agent binaries and images. Pre-v1 releases are experimental and do not promise database compatibility.

## Before the first public push

- No own LICENSE/CLA/commercial files and no copyright headers carried from other repositories.
- No secrets, private URLs, internal issue links or personal paths.
- Third-party license notices required by bundled JS/CSS are preserved.
- `mise run docs-check` and `mise run verify` pass locally.

## Images, external tools and supply chain (#36 baseline, pending review)

- The server image bundles Helm CLI `4.3.3` and Trivy CLI `0.77.0` (official releases, checksums verified, license notices preserved); `kubectl` is not bundled. When modules are off, tools are neither probed nor invoked; Trivy offline DBs must be pre-seeded per replica's local cache, and failures never produce "0 vulnerabilities". Kubeconfig only allows inline `*-data`; `sqlite3` is used only by operations maintenance containers. See the [Deployment, Observability and External Tooling Baseline](../specs/deployment-observability-baseline.md) §6–§7.
- Runtime images follow multi-stage builds, `CGO_ENABLED=0` static binaries, distroless/static as non-root (`65532:65532`), read-only root filesystem with a minimal writable whitelist, and no Node/nginx/shell; releases use immutable `vX.Y.Z` tags + digests + multi-arch + SBOM (target CycloneDX JSON)/signatures/provenance and preserve third-party license notices and desensitization checks (#153/#156/#157). The current `Dockerfile` and release workflow do not yet implement these constraints or SBOM/signing; docs must not claim signed images or SBOMs were published before they land.
- Sources and versions are recorded in [Tooling and Official Sources](./tooling.md); any version upgrade updates `internal/opsbaseline` constants, baseline spec and adapter tests.
- Public release artifacts must contain no ShangMi/private cryptographic implementation: the [CryptoSuite, Private Assembly and Keyring Specification](../specs/crypto-suite-and-keyring.md) and [ADR 0025](../adr/0025-crypto-suite-private-assembly-and-key-rotation.md) (draft, pending review) require `mise run verify` to include the `mise run crypto-check` static check; `mise run build` runs full static+binary checks, while the Dockerfile build stage (containing only COPYed files) runs `go run ./tools/cryptocheck -binary-only -binary /out/containix -binary /out/containix-agent` checking build info/dependencies/`-tags`/`CGO_ENABLED=0`/strings/symbols; private builds are produced only by overlaying `containix_private_crypto` private files onto a public release commit in the internal pipeline and never enter public images/SBOMs, with private dependency licenses/SBOMs kept in the private release process (the public side of #156/#157 retains third-party notices and desensitization checks); public docs contain only the `.invalid` private placeholder prefix, and real private prefixes are configured via `-forbid-module` in private pipelines.

## Migration gate

Before v1.0.0 only the single initial schema exists (`schema/sqlite.sql` and `schema/pg.sql`, see [Data Model](../data-model.md)), with no migration chain; schema changes rebuild dev data (ADR 0002). The release workflow `.github/workflows/release.yml` requires a repository-root `deploy/MIGRATIONS_READY` marker for `v1.*` tags and blocks release if missing; `v0.x` tags skip this check.

Before v1.0.0 or any version declared publicly supported, add versioned migrations, upgrade tests and upgrade notes (#160–#162), and update the release workflow and documentation accordingly; that marker must not exist until then.

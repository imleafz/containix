# Conventions

[简体中文](../../zh-CN/dev/conventions.md)

## Go

- Go 1.27, one module, CGO disabled. Public binaries must not contain ShangMi/private implementations. Access cryptographic capabilities only through the `internal/crypto` CryptoSuite contract: default builds use standard cryptography (AES-256-GCM, HMAC-SHA256, SHA-256, HKDF-SHA256, Argon2id, etc.), private builds inject providers via a `containix_private_crypto` private overlay, and runtime switches or implicit fallback are forbidden. `*_encrypted` uses only v1 JSON envelopes (`v`/`alg`/`key_id`/`nonce`/`ciphertext`/`context`; AAD context binding/limits/error semantics in the [CryptoSuite, Private Assembly and Keyring Specification](../specs/crypto-suite-and-keyring.md) and [ADR 0025](../adr/0025-crypto-suite-private-assembly-and-key-rotation.md), draft pending review); keys come only from read-only `CONTAINIX_KEYRING_FILE` (primary/secondary/retired) and must never be hardcoded, stored in tables, logged or replaced with plaintext fallback; `mise run crypto-check` and build/image binary checks must pass.
- Prefer the standard library; external dependencies require an ADR with the official source and pinned version.
- No `unsafe` in public code (`tools/cryptocheck` rejects `unsafe` as a forbidden import); errors are explicit; secrets are types with redacted `String` output. Crypto/assembly (`.s`/`.syso`)/build-tag/crypto-dependency changes require manual review by CODEOWNERS/designated security reviewers; checker residual risks are in [Gates](./gates.md) and the [CryptoSuite, Private Assembly and Keyring Specification](../specs/crypto-suite-and-keyring.md) §7.5.
- Services own business logic; HTTP handlers only bind input, call services and render responses.
- Database access goes exclusively through the `internal/store` `DB`/`Tx` abstraction and normalized errors; drivers are pinned pure-Go `modernc.org/sqlite` and `pgx/v5` (`CGO_ENABLED=0`), SQL placeholders are written as `?` (PostgreSQL rebinds to `$1..$n`); SQLite accepts file databases only with WAL/PRAGMAs/single connection/process-lock handoff, and schema initialization/fingerprinting must use the embedded `schema` package and shared `internal/schemashape` logic rather than bypassing it ([ADR 0026](../adr/0026-store-dual-dialect-drivers-and-schema-fingerprint.md), draft pending review).
- Structured logs use `slog` JSON with request IDs; Prometheus metrics use a protected endpoint.
- Configuration variables use `CONTAINIX_*` (Agent ENV-10 `AGENT_*` fixed by ADR 0022), startup validation fails closed without echoing secrets; log/metric/probe endpoints and fields, TLS/trusted proxies, external tool arguments/exit codes/offline policy, backups and image constraints follow the [Deployment, Observability and External Tooling Baseline](../specs/deployment-observability-baseline.md) and [ADR 0023/0024](../adr/README.md) (draft, pending review); baseline constants and endpoint tables live in `internal/opsbaseline`. External CLIs must be invoked directly with argv arrays and a sanitized environment; shell concatenation is forbidden.
- Agent and tunnel protocol constants/frame codecs are fixed in `internal/tunnel/protocol` and verified by `mise run test`; protocol and policy defaults are in [Agent and Tunnel Protocol v1](../specs/agent-tunnel-protocol-v1.md) and [ADR 0021](../adr/0021-agent-tunnel-protocol-v1.md), [ADR 0022](../adr/0022-agent-runtime-policy-and-version-compatibility.md) (draft, pending review); shell concatenation of tunnel input is forbidden.

## Web

- `templ` components + htmx 4 fragments; no client-side data store and no JSON-only page API.
- htmx 4 inheritance is explicit: use `:inherited` on parents. Use `hx-status:422` for validation fragments.
- Prefer `<hx-partial>` or `HX-Trigger` over scattered OOB swaps; use morph swaps only where DOM state matters.
- JS is limited to small islands. Assets are built locally and embedded; no CDN at runtime.

Detailed rules (explicit inheritance allowlist, morph boundaries, 422 and SSE fragments, templ layering/Props, closed island list and lifecycle, content-hashed/embedded/cached assets, theme/white-label injection boundaries, i18n copy and missing-key checks, WCAG 2.2 AA and browser matrix) are in the [Web UI Engineering Conventions](../specs/web-ui-conventions.md) and [ADR 0020](../adr/0020-web-ui-engineering-conventions.md) (draft, pending review).

## Temporary files

Logs, screenshots, one-off scripts and downloads go to `.tmp/`. `.openchamber/`, `.playwright*`, `.worktrees/` and `.mise/` are local tool directories and are never committed.

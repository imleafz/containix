# Tooling and Official Sources

[简体中文](../../zh-CN/dev/tooling.md)

Before changing a dependency, framework API, configuration or action, consult the official source and record the version in the ADR or PR.

| Area | Official source | Pinned version |
| --- | --- | --- |
| Go toolchain | https://go.dev/doc/go1.27 | 1.27.5 |
| mise | https://mise.jdx.dev | 2026.x |
| htmx 4 | https://four.htmx.org/docs | 4.0.2 |
| templ | https://templ.guide | 0.3.1118 |
| Tailwind CSS | https://tailwindcss.com/docs | 4.3.5 |
| esbuild | https://esbuild.github.io/api/ | 0.28.2 |
| CodeMirror | https://codemirror.net/docs/ | 6.0.2 |
| xterm.js | https://xtermjs.org/ | 6.0.0 |
| WCAG | https://www.w3.org/TR/WCAG22/ | 2.2 (AA target) |
| chromedp | https://pkg.go.dev/github.com/chromedp/chromedp | 0.24.8 |
| TOTP QR encoding (#51) | https://pkg.go.dev/github.com/skip2/go-qrcode · https://github.com/skip2/go-qrcode | `github.com/skip2/go-qrcode` v0.0.0-20200617195104-da1b6568686e (MIT; pure Go, no transitive dependencies; verified on 2026-12-27 via pkg.go.dev `@latest` and the official repository as the latest available version (no version tags in the repo, pseudo-version only); [ADR 0016](../adr/0016-authentication-sessions-and-api-keys.md)) |
| OpenAPI | https://spec.openapis.org/oas/latest.html | 3.2.1 |
| GitHub Actions | https://docs.github.com/actions | see pinned versions below |
| govulncheck | https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck | 1.11.0 |
| Helm CLI (bundled in server image) | https://helm.sh/docs/helm/helm/ · https://github.com/helm/helm/releases/tag/v4.3.3 | 4.3.3 |
| Trivy CLI (bundled in server image) | https://github.com/aquasecurity/trivy/releases/tag/v0.77.0 · https://github.com/aquasecurity/trivy/tree/v0.77.0/docs/guide | 0.77.0 |
| PostgreSQL (CI/dev/recovery baseline) | https://www.postgresql.org/docs/18/ | 18.x (`postgres:18-alpine`) |
| Kubernetes probe semantics | https://kubernetes.io/docs/concepts/configuration/liveness-readiness-startup-probes/ | checked 2026-12-25 |
| Prometheus exposition/naming | https://prometheus.io/docs/instrumenting/exposition_formats/ · https://prometheus.io/docs/practices/naming/ | text 0.0.4; checked 2026-12-25 |
| SQLite online backup/WAL | https://www.sqlite.org/backup.html · https://www.sqlite.org/wal.html | checked 2026-12-25 |
| SQLite Go driver | https://pkg.go.dev/modernc.org/sqlite@v1.64.0 · https://gitlab.com/cznic/sqlite | `modernc.org/sqlite` 1.64.0 (SQLite 3.54.1; BSD-3-Clause; `modernc.org/libc` 1.80.1 pinned per driver go.mod; [ADR 0026](../adr/0026-store-dual-dialect-drivers-and-schema-fingerprint.md)) |
| PostgreSQL Go driver | https://pkg.go.dev/github.com/jackc/pgx/v5@v5.14.0 · https://github.com/jackc/pgx/releases/tag/v5.14.0 | `github.com/jackc/pgx/v5` 5.14.0 (MIT; pure-Go `pgxpool`; [ADR 0026](../adr/0026-store-dual-dialect-drivers-and-schema-fingerprint.md)) |
| Go build constraints, internal and plugin | https://go.dev/cmd/go · https://go.dev/doc/modules/layout · https://pkg.go.dev/plugin | Go 1.27.5; checked 2026-12-25 |
| Go standard-library crypto APIs (GCM/AES/HMAC/SHA-256/HKDF/rand/subtle) | https://pkg.go.dev/crypto/cipher · https://pkg.go.dev/crypto/aes · https://pkg.go.dev/crypto/hmac · https://pkg.go.dev/crypto/sha256 · https://pkg.go.dev/crypto/hkdf · https://pkg.go.dev/crypto/rand · https://pkg.go.dev/crypto/subtle | Go 1.27.5; verified with local `go doc` on 2026-12-25 |
| AES-GCM and key management | https://csrc.nist.gov/pubs/sp/800/38/d/final · https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final · https://cheatsheetseries.owasp.org/cheatsheets/Key_Management_Cheat_Sheet.html · https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html · https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html | NIST SP 800-38D (2007); SP 800-57 Part 1 Rev. 5 (2020); OWASP Cheat Sheets; checked 2026-12-25 |
| Public ShangMi standards (standard numbers/scope references only) | GM/T 0002-2012 SM4, GM/T 0003-2012 SM2 (Parts 1–5), GM/T 0004-2012 SM3, GM/T 0009-2012 SM2 usage; GB/T 32907-2016, GB/T 32918.1–5, GB/T 32905-2016, GB/T 35276-2017; https://www.oscca.gov.cn · http://www.gmbz.org.cn · https://niccs.org.cn/niccs/Notice/pc/content/content_1937429502295019520.html | checked 2026-12-25; no algorithm implementation |
| CryptoSuite/keyring contract and standard implementation | [ADR 0025](../adr/0025-crypto-suite-private-assembly-and-key-rotation.md) · [CryptoSuite, Private Assembly and Keyring Specification](../specs/crypto-suite-and-keyring.md) | draft, #37 contract pending review; #41 standard implementation (Go 1.27 standard library, no new external dependency); #49 wired Argon2id (pinned `golang.org/x/crypto v0.62.0`) |

## Pinned GitHub Actions versions

Versions were checked on 2026-12-25 against each action repository's latest stable release and `action.yml`:

| Action | Version | Source |
| --- | --- | --- |
| `actions/checkout` | `v7.0.1` | https://github.com/actions/checkout/releases/tag/v7.0.1 |
| `actions/cache` | `v6.1.0` | https://github.com/actions/cache/releases/tag/v6.1.0 |
| `actions/upload-artifact` | `v7.0.2` | https://github.com/actions/upload-artifact/releases/tag/v7.0.2 |
| `actions/download-artifact` | `v8.0.2` | https://github.com/actions/download-artifact/releases/tag/v8.0.2 |
| `jdx/mise-action` | `v5.7.0` | https://github.com/jdx/mise-action/releases/tag/v5.7.0 |
| `docker/setup-buildx-action` | `v4.4.1` | https://github.com/docker/setup-buildx-action/releases/tag/v4.4.1 |
| `docker/login-action` | `v4.8.0` | https://github.com/docker/login-action/releases/tag/v4.8.0 |
| `docker/build-push-action` | `v7.4.0` | https://github.com/docker/build-push-action/releases/tag/v7.4.0 |

The official mise guidance for GitHub Actions (`jdx/mise-action` and a download cache keyed on `mise.lock`) is at https://mise.jdx.dev/continuous-integration.html. govulncheck 1.11.0 (verified on 2026-12-27 as the latest stable version on pkg.go.dev and the release tag; bundles `golang.org/x/tools` v0.54.0, compatible with Go 1.27.5) is published at https://github.com/golang/vuln/releases/tag/v1.11.0.

Locally, if a personal global mise config adds extra tools, set `MISE_IGNORED_CONFIG_PATHS="$HOME/.config/mise"` before `mise install --locked`; CI runners have no such config.

Tailwind CSS 4's official browser compatibility baseline (Chrome 111, Safari 16.4, Firefox 128) is at https://tailwindcss.com/docs/compatibility; verified htmx/templ/Tailwind/esbuild behavior, CSP constraints and the browser matrix are in the [Web UI Engineering Conventions](../specs/web-ui-conventions.md) and [ADR 0020](../adr/0020-web-ui-engineering-conventions.md) (draft, pending review).

Context7 was unavailable in this environment, so library API details must still be checked against the official sources above before coding.

## Web asset build and dependency licenses (#46)

#46 adds no new npm dependency: `@xterm/xterm` 6.0.0, `codemirror` 6.0.2, `htmx.org` 4.0.2 and dev dependencies `esbuild` 0.28.2, `tailwindcss`/`@tailwindcss/cli` 4.3.5 remain pinned. `web/scripts/build-assets.mjs` uses only existing Node/esbuild/Tailwind APIs (no new bundler/framework) and generates `THIRD_PARTY_NOTICES.txt` from the LICENSE files of actually bundled packages, preserved in the embedded artifact. `@xterm/xterm` 6.0.0 is deferred and unbundled per [ADR 0028](../adr/0028-embedded-web-assets-island-runtime-and-xterm-deferral.md) because strict-CSP admission is unmet; upgrades or a future pnpm patch require renewed audit; CodeMirror passes the page nonce via `EditorView.cspNonce`. Official docs and pinned versions are in the table above; esbuild `splitting`/`entryNames`/`chunkNames`/`metafile`/`legalComments` and Tailwind `--minify`/`@source not` behavior follow official docs and local verification.

## OpenAPI contract tooling (#62)

`#62` adds no new runtime or development dependency: `internal/contract`, `tools/openapigen` and `tools/openapicheck` use only the Go 1.27.5 standard library (`encoding/json`, `reflect`, `go/parser`, `go/token`, etc.) to implement the generator, structural checker and minimal response validator against [OpenAPI 3.2.1](https://spec.openapis.org/oas/v3.2.1.html) with the fixed dialect `https://spec.openapis.org/oas/3.2/dialect/2026-02-26`; no external npm/CLI validator or network access is required. `mise run openapi-generate` / `openapi-check` and bilingual [API Contract](../specs/api-contract.md) §7 stay aligned.

## TOTP QR dependency (#51)

`#51` introduces `github.com/skip2/go-qrcode` (pinned to `v0.0.0-20200617195104-da1b6568686e`; MIT; pure Go with no transitive dependencies), used only by `internal/identity/totp.go` to generate the TOTP setup QR code: `qrcode.Encode(uri, qrcode.Medium, 256)` returns 256x256 PNG bytes, which are encoded as the `qr_code` `data:image/png;base64,...` value. On 2026-12-27 the module path, API and latest available version were verified against the official pkg.go.dev page (`@latest`; page lists License: MIT) and the official GitHub repository/README (the repository publishes no version tags, so `@latest` resolves to the pseudo-version above, published 2020-06-17); no newer release or replacement was found. The version, license and official sources are also recorded in the [ADR 0016](../adr/0016-authentication-sessions-and-api-keys.md) implementation note (#51) and changelog.

## Test infrastructure sources (#47)

`#47` adds no new dependency: fake services, test keys and DB isolation use only the Go 1.27.5 standard library (`net/http`, `net/http/httptest`, `encoding/json`, `bufio`, `crypto/sha1`, etc.), and the E2E harness reuses pinned `github.com/chromedp/chromedp` 0.24.8 and existing chromedp/cdproto packages; no Docker/Kubernetes SDK, testcontainers, envtest or goleak is added. Protocol/output sources (checked 2026-12-26; see the sources section of [ADR 0029](../adr/0029-test-infrastructure-fakes-and-chromedp-harness.md)): Docker Engine API v1.47 https://docs.docker.com/reference/api/engine/version/v1.47/ and OpenAPI https://docs.docker.com/reference/api/engine/version/v1.47.yaml ; Kubernetes API concepts https://kubernetes.io/docs/reference/using-api/api-concepts/ and v1.35 `client-go` remotecommand WebSocket https://github.com/kubernetes/kubernetes/blob/v1.35.0/staging/src/k8s.io/client-go/tools/remotecommand/websocket.go ; RFC 6455 https://www.rfc-editor.org/rfc/rfc6455.html ; Helm v4.3.3 CLI `pkg/cmd/version.go`/`status.go`/`history.go`/`list.go`/`install.go` and `internal/version/version.go` (`KubeClientVersion` derived from go.mod `k8s.io/client-go v0.37.2` → `v1.37`) sources https://github.com/helm/helm/tree/v4.3.3/pkg/cmd and https://github.com/helm/helm/blob/v4.3.3/internal/version/version.go . The fake Helm executable generator builds embedded source offline at test runtime (`CGO_ENABLED=0`, `GOPROXY=off`, `GOTOOLCHAIN=local`) and downloads no modules; build-helper tests skip when local `go` is absent. Adds mise task `test-testutil` (`go test ./internal/testutil/...`); CI and the e2e job reuse existing PostgreSQL/Chrome configuration with no new services or dependencies.

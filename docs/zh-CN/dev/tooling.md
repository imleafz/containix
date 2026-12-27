# 工具链与官方来源

[English](../../en/dev/tooling.md)

修改依赖、框架 API、配置或 Actions 前，先查官方来源，并在 ADR 或 PR 中记录版本。

| 领域 | 官方来源 | 锁定版本 |
| --- | --- | --- |
| Go 工具链 | https://go.dev/doc/go1.27 | 1.27.5 |
| mise | https://mise.jdx.dev | 2026.x |
| htmx 4 | https://four.htmx.org/docs | 4.0.2 |
| templ | https://templ.guide | 0.3.1118 |
| Tailwind CSS | https://tailwindcss.com/docs | 4.3.5 |
| esbuild | https://esbuild.github.io/api/ | 0.28.2 |
| CodeMirror | https://codemirror.net/docs/ | 6.0.2 |
| xterm.js | https://xtermjs.org/ | 6.0.0 |
| WCAG | https://www.w3.org/TR/WCAG22/ | 2.2（AA 目标） |
| chromedp | https://pkg.go.dev/github.com/chromedp/chromedp | 0.24.8 |
| TOTP 二维码编码（#51） | https://pkg.go.dev/github.com/skip2/go-qrcode · https://github.com/skip2/go-qrcode | `github.com/skip2/go-qrcode` v0.0.0-20200617195104-da1b6568686e（MIT；纯 Go、无传递依赖；2026-12-27 经 pkg.go.dev `@latest` 与官方仓库核对为最新可用版本（仓库无版本 tag，仅 pseudo-version）；[ADR 0016](../adr/0016-authentication-sessions-and-api-keys.md)） |
| OpenAPI | https://spec.openapis.org/oas/latest.html | 3.2.1 |
| GitHub Actions | https://docs.github.com/actions | 见下文锁定版本 |
| govulncheck | https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck | 1.11.0 |
| Helm CLI（服务端镜像内置） | https://helm.sh/docs/helm/helm/ · https://github.com/helm/helm/releases/tag/v4.3.3 | 4.3.3 |
| Trivy CLI（服务端镜像内置） | https://github.com/aquasecurity/trivy/releases/tag/v0.77.0 · https://github.com/aquasecurity/trivy/tree/v0.77.0/docs/guide | 0.77.0 |
| PostgreSQL（CI/开发/恢复基线） | https://www.postgresql.org/docs/18/ | 18.x（`postgres:18-alpine`） |
| Kubernetes 探针语义 | https://kubernetes.io/docs/concepts/configuration/liveness-readiness-startup-probes/ | 2026-12-25 查阅 |
| Prometheus 暴露格式/命名 | https://prometheus.io/docs/instrumenting/exposition_formats/ · https://prometheus.io/docs/practices/naming/ | text 0.0.4；2026-12-25 查阅 |
| SQLite 在线备份/WAL | https://www.sqlite.org/backup.html · https://www.sqlite.org/wal.html | 2026-12-25 查阅 |
| SQLite Go 驱动 | https://pkg.go.dev/modernc.org/sqlite@v1.64.0 · https://gitlab.com/cznic/sqlite | `modernc.org/sqlite` 1.64.0（SQLite 3.54.1；BSD-3-Clause；`modernc.org/libc` 1.80.1 按驱动 go.mod 固定；[ADR 0026](../adr/0026-store-dual-dialect-drivers-and-schema-fingerprint.md)） |
| PostgreSQL Go 驱动 | https://pkg.go.dev/github.com/jackc/pgx/v5@v5.14.0 · https://github.com/jackc/pgx/releases/tag/v5.14.0 | `github.com/jackc/pgx/v5` 5.14.0（MIT；纯 Go `pgxpool`；[ADR 0026](../adr/0026-store-dual-dialect-drivers-and-schema-fingerprint.md)） |
| Go 构建约束、internal 与 plugin | https://go.dev/cmd/go · https://go.dev/doc/modules/layout · https://pkg.go.dev/plugin | Go 1.27.5；2026-12-25 查阅 |
| Go 标准库密码 API（GCM/AES/HMAC/SHA-256/HKDF/rand/subtle） | https://pkg.go.dev/crypto/cipher · https://pkg.go.dev/crypto/aes · https://pkg.go.dev/crypto/hmac · https://pkg.go.dev/crypto/sha256 · https://pkg.go.dev/crypto/hkdf · https://pkg.go.dev/crypto/rand · https://pkg.go.dev/crypto/subtle | Go 1.27.5；2026-12-25 本机 `go doc` 核对 |
| AES-GCM 与密钥管理 | https://csrc.nist.gov/pubs/sp/800/38/d/final · https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final · https://cheatsheetseries.owasp.org/cheatsheets/Key_Management_Cheat_Sheet.html · https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html · https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html | NIST SP 800-38D（2007）；SP 800-57 Part 1 Rev. 5（2020）；OWASP Cheat Sheets；2026-12-25 查阅 |
| 国密算法公开标准（仅标准编号/范围引用） | GM/T 0002-2012 SM4、GM/T 0003-2012 SM2（第 1–5 部分）、GM/T 0004-2012 SM3、GM/T 0009-2012 SM2 使用规范；GB/T 32907-2016、GB/T 32918.1–5、GB/T 32905-2016、GB/T 35276-2017；https://www.oscca.gov.cn · http://www.gmbz.org.cn · https://niccs.org.cn/niccs/Notice/pc/content/content_1937429502295019520.html | 2026-12-25 查阅；不实现算法 |
| CryptoSuite/密钥环契约与标准实现 | [ADR 0025](../adr/0025-crypto-suite-private-assembly-and-key-rotation.md) · [密码套件、私有装配与密钥环规格](../specs/crypto-suite-and-keyring.md) | 草案，#37 契约待评审；#41 标准实现（Go 1.27 标准库，无新增外部依赖）；#49 已接入 Argon2id（锁定 `golang.org/x/crypto v0.62.0`） |

## GitHub Actions 锁定版本

版本于 2026-12-25 通过各 Action 官方仓库的最新稳定 release 与 `action.yml` 核对：

| Action | 版本 | 来源 |
| --- | --- | --- |
| `actions/checkout` | `v7.0.1` | https://github.com/actions/checkout/releases/tag/v7.0.1 |
| `actions/cache` | `v6.1.0` | https://github.com/actions/cache/releases/tag/v6.1.0 |
| `actions/upload-artifact` | `v7.0.2` | https://github.com/actions/upload-artifact/releases/tag/v7.0.2 |
| `actions/download-artifact` | `v8.0.2` | https://github.com/actions/download-artifact/releases/tag/v8.0.2 |
| `jdx/mise-action` | `v5.7.0` | https://github.com/jdx/mise-action/releases/tag/v5.7.0 |
| `docker/setup-buildx-action` | `v4.4.1` | https://github.com/docker/setup-buildx-action/releases/tag/v4.4.1 |
| `docker/login-action` | `v4.8.0` | https://github.com/docker/login-action/releases/tag/v4.8.0 |
| `docker/build-push-action` | `v7.4.0` | https://github.com/docker/build-push-action/releases/tag/v7.4.0 |

mise 在 GitHub Actions 的官方用法（`jdx/mise-action` 与按 `mise.lock` 键控下载缓存）见 https://mise.jdx.dev/continuous-integration.html。govulncheck 1.11.0（2026-12-27 核对 pkg.go.dev 最新稳定版与 release tag；内置 `golang.org/x/tools` v0.54.0，兼容 Go 1.27.5）见 https://github.com/golang/vuln/releases/tag/v1.11.0。

本机若存在个人全局 mise 配置并引入额外工具，可在 `mise install --locked` 前设置 `MISE_IGNORED_CONFIG_PATHS="$HOME/.config/mise"`；CI runner 没有该配置。

Tailwind CSS 4 的官方浏览器兼容基线（Chrome 111、Safari 16.4、Firefox 128）见 https://tailwindcss.com/docs/compatibility；htmx/templ/Tailwind/esbuild 的已验证行为、CSP 约束与浏览器矩阵见 [Web UI 工程规范](../specs/web-ui-conventions.md) 与 [ADR 0020](../adr/0020-web-ui-engineering-conventions.md)（草案，待评审）。

当前环境无法使用 Context7，因此编码前仍须以上述官方来源核对库的 API 细节。

## Web 资源构建与依赖许可（#46）

`#46` 未引入新 npm 依赖：继续锁定 `@xterm/xterm` 6.0.0、`codemirror` 6.0.2、`htmx.org` 4.0.2 与 dev 依赖 `esbuild` 0.28.2、`tailwindcss`/`@tailwindcss/cli` 4.3.5。构建脚本 `web/scripts/build-assets.mjs` 仅使用既有 Node/esbuild/Tailwind API，无新增打包器/框架；生成 `THIRD_PARTY_NOTICES.txt` 汇总实际打包依赖的 LICENSE 并随嵌入产物保留。`@xterm/xterm` 6.0.0 因严格 CSP 准入未满足按 [ADR 0028](../adr/0028-embedded-web-assets-island-runtime-and-xterm-deferral.md) 延期且不进入 bundle，升级或未来 pnpm patch 须重新审计；CodeMirror 通过 `EditorView.cspNonce` 传递页面 nonce。官方文档与锁定版本见上表；esbuild `splitting`/`entryNames`/`chunkNames`/`metafile`/`legalComments` 与 Tailwind `--minify`/`@source not` 行为以官方文档与本地实测为准。

## OpenAPI 契约工具（#62）

`#62` 未引入新运行时/开发依赖：`internal/contract`、`tools/openapigen` 与 `tools/openapicheck` 全部使用 Go 1.27.5 标准库（`encoding/json`、`reflect`、`go/parser`、`go/token` 等），按 [OpenAPI 3.2.1 规范](https://spec.openapis.org/oas/v3.2.1.html) 与固定方言 `https://spec.openapis.org/oas/3.2/dialect/2026-02-26` 自实现生成器、结构校验与最小响应校验器，不依赖 npm/CLI 外部校验器或网络；`mise run openapi-generate` / `openapi-check` 与双语 [API 契约规格](../specs/api-contract.md) §7 对齐。

## TOTP 二维码依赖（#51）

`#51` 引入 `github.com/skip2/go-qrcode`（锁定 `v0.0.0-20200617195104-da1b6568686e`；MIT；纯 Go、无传递依赖），仅用于 `internal/identity/totp.go` 的 TOTP setup 二维码生成：`qrcode.Encode(uri, qrcode.Medium, 256)` 返回 256×256 PNG 字节，再编码为 `qr_code` 的 `data:image/png;base64,...`。2026-12-27 通过官方 pkg.go.dev 页面（`@latest`，页面标注 License: MIT）与 GitHub 官方仓库/README 核对模块路径、API 与最新可用版本（仓库无版本 tag，`@latest` 解析为上述 pseudo-version，发布日期 2020-06-17）；未发现更新的版本或替代发布。版本、许可证与官方来源同时记录于 [ADR 0016](../adr/0016-authentication-sessions-and-api-keys.md) 实现注记（#51）与变更日志。

## 测试基础设施来源（#47）

`#47` 未引入新依赖：假服务与测试密钥/DB 隔离全部使用 Go 1.27.5 标准库（`net/http`、`net/http/httptest`、`encoding/json`、`bufio`、`crypto/sha1` 等），E2E harness 复用已锁定 `github.com/chromedp/chromedp` 0.24.8 与既有 chromedp/cdproto 包；不引入 Docker/Kubernetes SDK、testcontainers、envtest 或 goleak。协议与输出格式来源（2026-12-26 核对，见 [ADR 0029](../adr/0029-test-infrastructure-fakes-and-chromedp-harness.md) 来源节）：Docker Engine API v1.47 https://docs.docker.com/reference/api/engine/version/v1.47/ 与 OpenAPI https://docs.docker.com/reference/api/engine/version/v1.47.yaml ；Kubernetes API 概念 https://kubernetes.io/docs/reference/using-api/api-concepts/ 与 v1.35 `client-go` remotecommand WebSocket https://github.com/kubernetes/kubernetes/blob/v1.35.0/staging/src/k8s.io/client-go/tools/remotecommand/websocket.go ；RFC 6455 https://www.rfc-editor.org/rfc/rfc6455.html ；Helm v4.3.3 CLI `pkg/cmd/version.go`/`status.go`/`history.go`/`list.go`/`install.go` 与 `internal/version/version.go`（`KubeClientVersion` 取自 go.mod `k8s.io/client-go v0.37.2` → `v1.37`）源码 https://github.com/helm/helm/tree/v4.3.3/pkg/cmd 与 https://github.com/helm/helm/blob/v4.3.3/internal/version/version.go 。假 Helm 可执行文件生成器在测试运行期离线构建嵌入源码（`CGO_ENABLED=0`、`GOPROXY=off`、`GOTOOLCHAIN=local`），不下载模块；无本机 go 时构建辅助测试跳过。新增 mise 任务 `test-testutil`（`go test ./internal/testutil/...`）；CI 与 e2e job 复用现有 PostgreSQL/Chrome 配置，无需新增服务或依赖。

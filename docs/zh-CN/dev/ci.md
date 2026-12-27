# CI

[English](../../en/dev/ci.md)

工作流位于 `.github/workflows/`。所有检查 job 调用与本地相同的 `mise run` 任务；mise 与工具版本只来自 `mise.toml` 与 `mise.lock`。

- `ci.yml`：变更检测、Web 资源构建（`web`）、Go 检查（`go`，含 `mise run fmt-check`、`lint`、`crypto-check`、`openapi-check`、`test` 与 `build` 的二进制 no-SM 检查）、文档检查（`docs`）、工作流校验（`actionlint`）、关键 E2E（`e2e`）与 `ci-ok` 聚合 job。
- `release.yml`：tag 触发，发布前执行 `mise run verify`、迁移门禁、多架构镜像与发布说明。
- `nightly.yml`：`mise run audit-deps`（Go 模块校验与 pnpm 审计）、`mise run vulncheck`（govulncheck 1.11.0）、`mise run test-race` 与 `mise run test-e2e`。
- Renovate 分组更新 Go 模块、npm 包、mise 工具、Actions 与基础镜像。

## 路径矩阵

`changes` job 按变更文件输出 `go`、`web`、`docs`、`actions`、`e2e`；未命中的 job 跳过：

| 输出 | 匹配路径 | 触发 job |
| --- | --- | --- |
| `go` | `cmd/`、`internal/`、`tools/`、`e2e/`、`schema/`、`deploy/`、`docs/openapi/`、`Dockerfile`、`go.mod`、`go.sum`、`web/`、`mise.toml`、`mise.lock`、`.github/workflows/` | `go`（`web` 变更时下载复用 Web 资源，否则本地安装依赖并构建资产；执行 `mise run openapi-check` 后构建并上传二进制） |
| `web` | `web/`、`mise.toml`、`mise.lock`、`.github/workflows/` | `web` |
| `e2e` | `cmd/`、`internal/`、`e2e/`、`schema/`、`web/`、`go.mod`、`go.sum`、`mise.toml`、`mise.lock`、`.github/workflows/` | `e2e` |
| `docs` | `docs/`、`README*`、`AGENTS.md`、`tools/docscheck/` | `docs` |
| `actions` | `.github/workflows/`、`.github/actions/`、`renovate.json`、`.github/dependabot.yml`、`mise.toml`、`mise.lock` | `actionlint` |

`tools/docscheck/` 变更同时命中 `go`（`tools/`）与 `docs`，不触发 `e2e`；`web/` 变更同时命中 `web` 与 `go`（并触发 `e2e`），确保 Go 侧静态安全扫描/清单嵌入测试不会因仅改 Web 而跳过；`mise.toml`/`mise.lock` 与 `.github/workflows/` 变更会命中 `go`、`web`、`e2e` 与 `actions`。

## 缓存与 artifact

- mise 下载缓存：`~/.cache/mise/downloads-cas`，键为 `mise-${{ runner.os }}-${{ hashFiles('mise.lock') }}`。`jdx/mise-action@v5.7.0` 以 `cache: false` 运行 `mise install --locked`，恢复的下载按 `mise.lock` 校验。
- Go 模块与构建缓存：`~/go/pkg/mod`、`~/.cache/go-build`，键含 `hashFiles('go.sum')`。
- pnpm store 缓存：由 `pnpm store path` 解析目录，键含 `hashFiles('web/pnpm-lock.yaml')`。
- `web` 构建资源后运行 `mise run assets-verify` 校验双构建字节一致，并上传 `web-assets`（`internal/ui/static/generated/`：内容哈希 JS/CSS/chunk、`manifest.json`、`THIRD_PARTY_NOTICES.txt`）；`go` 在 `web/` 变更时下载到 `internal/ui/static/generated` 复用，否则在 `go` job 内执行 `pnpm -C web install --frozen-lockfile && mise run assets`；构建后上传 `containix-binaries`（`dist/`）。`e2e` 与 nightly job 继续显式安装 Web 依赖并构建资源；`mise run verify` 在干净检出下无需生成资产（测试夹具/条件执行），`mise run build` 要求已有 `manifest.json`。

## PostgreSQL 与 Chrome

`go`（CI）与 `nightly` 的 `test` job 启动 `postgres:18-alpine` service，健康检查为 `pg_isready -U containix -d containix_test`，并通过 `CONTAINIX_TEST_POSTGRES_DSN=postgres://containix:containix@localhost:55432/containix_test?sslmode=disable` 暴露给测试；`internal/store` 的 PostgreSQL 双方言测试读取该 DSN 并为每个测试创建/清理独立 schema，本地未设置该变量时这些用例跳过（`mise run db-up` 可启动 55432 的 dev PostgreSQL）。该镜像与服务版本是 [PostgreSQL 备份/恢复基线](../specs/deployment-observability-baseline.md) 的验证基线；CI 不安装 Helm/Trivy CLI，外挂工具适配测试使用假二进制，镜像构建/发布校验由 #153/#156 接入 CI/发布流水线。

`e2e`（CI 与 nightly）在运行 `mise run test-e2e` 前检查 `google-chrome`/`google-chrome-stable`/`chromium`/`chromium-browser` 可执行文件并输出版本；`ubuntu-latest` 预装 Chrome，缺失时 job 明确失败而不是静默跳过。Ubuntu 24.04+ 的 AppArmor 限制要求测试浏览器关闭 sandbox，因此 CI 设置 `CONTAINIX_E2E_NO_SANDBOX=1`，测试据此给 chromedp 追加 `--no-sandbox`。

测试基础设施（#47）无需新增 CI job 或服务：`go` job 的 `mise run test` 自动运行 `internal/testutil/...`（假 Docker/K8s/Helm、测试密钥与 SQLite 临时文件库隔离）并使用该 job 的 PostgreSQL service 执行 `testdb` 并行 schema 隔离/清理断言；`mise run test-testutil` 仅用于本地单独运行。`e2e`/nightly 继续通过 `mise run test-e2e` 使用 runner 的 Chrome 与 `CONTAINIX_E2E_NO_SANDBOX=1`，统一 harness 的失败产物只写 `.tmp/`（不进入 artifact/仓库）。真实 Helm/Trivy 二进制、真实 Kubernetes 与真实 Docker daemon 的测试仍由下游 issue 以显式门控开关接入，默认 CI 不安装这些外部工具。

## `ci-ok` 语义

分支保护只要求 `ci-ok`。它要求 `changes` 成功；每个 job 在路径矩阵中标记为必需时必须为 `success`，只有路径未命中时可以 `skipped`；任何 `failure`、`cancelled` 或“必需 job 被跳过”（例如条件错误或依赖失败）都会使 `ci-ok` 失败。

工作流使用的 Actions 版本与官方来源记录在[工具链与官方来源](./tooling.md)。

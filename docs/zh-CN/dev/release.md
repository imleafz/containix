# 发布

[English](../../en/dev/release.md)

## 版本

仓库从 `v0.1.0` 开始。一个 tag 同时发布服务端与 Agent 二进制和镜像。v1.0.0 前的版本均为实验版，不承诺数据库兼容。

## 首次公开推送前

- 不携带自有 LICENSE/CLA/商业文件，也不带入其他仓的版权头。
- 不含密钥、私有地址、内部 issue 链接或个人路径。
- 保留打包 JS/CSS 所要求的第三方许可证声明。
- 本地通过 `mise run docs-check` 与 `mise run verify`。

## 镜像、外挂工具与供应链（#36 基线，待评审）

- 服务端镜像固定内置 Helm CLI `4.3.3` 与 Trivy CLI `0.77.0`（官方发布、校验和、许可证声明保留）；`kubectl` 不内置。模块关闭时不探测/不调用工具；Trivy 离线 DB 需按副本本地缓存预置，失败不产出“0 漏洞”。`kubectl`/kubeconfig 仅内联 `*-data`；`sqlite3` 仅运维维护容器使用。详见[部署、可观测性与外挂工具基线](../specs/deployment-observability-baseline.md) §6–§7。
- 运行镜像遵循多阶段、`CGO_ENABLED=0` 静态二进制、distroless/静态非 root（`65532:65532`）、只读根文件系统与最小可写白名单、无 Node/nginx/shell；发布使用不可变 `vX.Y.Z` 标签 + digest + 多架构 + SBOM（目标 CycloneDX JSON）/签名/来源证明，并保留第三方许可证声明与脱敏检查（#153/#156/#157 落地）。当前 `Dockerfile` 与发布工作流尚未实现上述约束与 SBOM/签名，文档不得提前声称已发布签名镜像或 SBOM。
- 规范来源与版本记录在[工具链与官方来源](./tooling.md)；任何版本升级同步 `internal/opsbaseline` 常量、基线规格与适配器测试。
- 公开发布产物不得包含国密/私有密码实现：[密码套件、私有装配与密钥环规格](../specs/crypto-suite-and-keyring.md)与 [ADR 0025](../adr/0025-crypto-suite-private-assembly-and-key-rotation.md)（草案，待评审）固定 `mise run verify` 包含 `mise run crypto-check` 静态检查，`mise run build` 运行完整静态+二进制检查，`Dockerfile` 构建阶段（仅含 COPY 文件）运行 `go run ./tools/cryptocheck -binary-only -binary /out/containix -binary /out/containix-agent` 检查 build info/依赖/`-tags`/`CGO_ENABLED=0`/字符串/符号；公开文档只用 `.invalid` 占位私有前缀，真实私有前缀由私有流水线 `-forbid-module` 配置；私有构建仅通过公开 release commit + `containix_private_crypto` 私有叠加层在内部流水线产出，不进入公开镜像/公开 SBOM，私有依赖许可与 SBOM 保留在私有发布流程（#156/#157 的公开侧保留第三方许可与脱敏检查）。

## 迁移门禁

v1.0.0 前只保留单初始 schema（`schema/sqlite.sql` 与 `schema/pg.sql`，见[数据模型](../data-model.md)），无迁移链；schema 变更时重建开发数据（ADR 0002）。发布工作流 `.github/workflows/release.yml` 对 `v1.*` tag 检查仓库根必须存在 `deploy/MIGRATIONS_READY` 标记，缺失即阻断发布；`v0.x` 不检查该标记。

v1.0.0 或任何宣布为公开支持的版本前，必须补齐版本化迁移、升级测试与升级说明（#160–#162），并同步更新发布工作流与文档；该标记在补齐前不应存在。

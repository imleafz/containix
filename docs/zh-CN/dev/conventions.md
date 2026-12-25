# 开发规范

[English](../../en/dev/conventions.md)

## Go

- Go 1.27，单模块，禁用 CGO；公开二进制不得包含国密/私有实现。密码能力只经 `internal/crypto` 的 CryptoSuite 契约访问：默认构建使用标准密码（AES-256-GCM、HMAC-SHA256、SHA-256、HKDF-SHA256、Argon2id 等），私有构建通过 `containix_private_crypto` 私有叠加层注入 provider，禁止运行期开关或隐式回退。`*_encrypted` 仅使用 v1 JSON 信封（`v`/`alg`/`key_id`/`nonce`/`ciphertext`/`context`，AAD 上下文绑定/上限/错误语义见[密码套件、私有装配与密钥环规格](../specs/crypto-suite-and-keyring.md)与 [ADR 0025](../adr/0025-crypto-suite-private-assembly-and-key-rotation.md)，草案待评审）；密钥仅来自只读 `CONTAINIX_KEYRING_FILE`（主用/次用/退役），不得硬编码、落库、写日志或回退明文；`mise run crypto-check` 与构建/镜像二进制检查必须通过。
- 优先标准库；引入外部依赖需落 ADR，记录官方文档与锁定版本。
- 公开代码不使用 `unsafe`（`tools/cryptocheck` 将 `unsafe` 作为禁用 import 强制拒绝）；错误显式传递；秘密类型需要打码输出。密码/汇编（`.s`/`.syso`）/构建标签/密码依赖变更须经 CODEOWNERS/指定安全评审人工复核，检查器残余风险见[门禁](./gates.md)与[密码套件、私有装配与密钥环规格](../specs/crypto-suite-and-keyring.md) §7.5。
- service 层承载业务逻辑；HTTP handler 只负责绑定输入、调用 service 和渲染响应。
- 数据库访问统一经 `internal/store` 的 `DB`/`Tx` 抽象与错误归一化；驱动固定为纯 Go `modernc.org/sqlite` 与 `pgx/v5`（`CGO_ENABLED=0`），SQL 占位符统一写 `?`（PostgreSQL 自动重绑定 `$1..$n`）；SQLite 仅接受文件库、启用 WAL/PRAGMA/单连接与进程锁交接，schema 初始化/结构指纹仅通过嵌入 `schema` 包与 `internal/schemashape` 共享逻辑，不得绕过（[ADR 0026](../adr/0026-store-dual-dialect-drivers-and-schema-fingerprint.md)，草案待评审）。
- 结构化日志使用 `slog` JSON 并带请求 ID；Prometheus 指标端点受保护。
- 配置变量统一 `CONTAINIX_*`（Agent ENV-10 `AGENT_*` 由 ADR 0022 固定），启动校验 fail-closed 且错误不回显秘密；日志/指标/探针端点与字段、TLS/可信代理、外挂工具参数/退出码/离线策略、备份与镜像约束按[部署、可观测性与外挂工具基线](../specs/deployment-observability-baseline.md)与 [ADR 0023/0024](../adr/README.md)（草案，待评审）执行；基线常量与端点表见 `internal/opsbaseline`。外部 CLI 必须参数数组直调、净化环境、禁止 shell 拼接。
- Agent 与隧道协议常量/帧编解码由 `internal/tunnel/protocol` 固定并随 `mise run test` 验证；协议与策略默认值见 [Agent 与隧道协议 v1](../specs/agent-tunnel-protocol-v1.md) 与 [ADR 0021](../adr/0021-agent-tunnel-protocol-v1.md)、[ADR 0022](../adr/0022-agent-runtime-policy-and-version-compatibility.md)（草案，待评审）；禁止对隧道输入做 shell 拼接。

## Web

- 使用 `templ` 组件与 htmx 4 片段；不引入前端数据仓库，也不做只返回 JSON 的页面接口。
- htmx 4 属性继承改为显式：父元素使用 `:inherited`。校验错误用 `hx-status:422` 返回片段。
- 多区域更新优先 `<hx-partial>` 或 `HX-Trigger`；仅在需要保留 DOM 状态时使用 morph。
- JS 仅用于少量交互岛；资源本地构建并内嵌，运行时不得访问 CDN。

细则（显式继承白名单、morph 边界、422 与 SSE 片段、templ 分层/Props、交互岛封闭清单与生命周期、资源内容哈希/嵌入/缓存、主题/白标注入边界、i18n 文案与缺键检查、WCAG 2.2 AA 与浏览器矩阵）见 [Web UI 工程规范](../specs/web-ui-conventions.md) 与 [ADR 0020](../adr/0020-web-ui-engineering-conventions.md)（草案，待评审）。

## 临时文件

日志、截图、一次性脚本与下载产物放 `.tmp/`。`.openchamber/`、`.playwright*`、`.worktrees/`、`.mise/` 属于本机工具目录，永不入库。

# 测试

[English](../../en/dev/testing.md)

| 层级 | 命令 | 说明 |
| --- | --- | --- |
| 单元 / 规格 | `mise run test` | 领域规则、授权矩阵、schema 形状断言（`tools/schemacheck`/`internal/schemashape` 纯 Go 解析）与辅助逻辑 |
| 双方言 | `mise run test` / `mise run test-store`；PostgreSQL 需 `CONTAINIX_TEST_POSTGRES_DSN` | SQLite 临时文件库与 PostgreSQL；本地可用 `mise run db-up` 启动 55432 开发库后导出 DSN，CI 自动提供 |
| 集成 | `mise run test-integration` | 真实 Agent 与 Server 进程（#47/#81 落地） |
| 关键 E2E | `mise run test-e2e` | 仅覆盖主工作流的 chromedp 测试 |
| 全量 race | `mise run test-race` | 启用 CGO 运行 `go test -race ./...`（nightly） |
| 依赖审计 | `mise run audit-deps` | `go mod download`/`verify` 与 `pnpm -C web audit --audit-level high --registry=https://registry.npmjs.org/`（nightly） |
| 漏洞检查 | `mise run vulncheck` | 固定版本 govulncheck（nightly） |
| 人工界面 | OpenChamber Web | 可选/边缘页面；截图放 `.tmp/` |
| 文档 | `mise run docs-check` | 双语镜像、链接与索引 |
| 总门禁 | `mise run verify` | 格式、静态检查、测试与文档 |

验收代码 `U`/`DB`/`IT`/`E2E`/`C` 与测试位置的对应关系见[非功能能力决策表](../specs/non-functional-decisions.md)第 4 节；本地运行 PostgreSQL 用例前先 `mise run db-up`，并设置 `CONTAINIX_TEST_POSTGRES_DSN=postgres://containix:containix@127.0.0.1:55432/containix_test?sslmode=disable`（也可使用临时容器）；未设置时 PostgreSQL 子测试显式跳过，CI 的 `go`/nightly `test` job 会提供服务。`mise run test-store` 仅运行 `internal/schemashape`、`internal/store` 与 `tools/schemacheck`；`mise run db-reset` 重建开发 PostgreSQL 并删除默认 `.tmp/data` 下的 SQLite 开发库（须先停服）。

`tools/schemacheck` 随 `mise run test` 运行，校验 `schema/sqlite.sql` 与 `schema/pg.sql` 的表/列类型族、可空性、默认值、CHECK、主键、唯一约束、外键与索引形状，并检查外键/唯一约束引用、禁止的明文秘密列与必需表列契约；形状规则见[门禁](./gates.md)与[数据模型](../data-model.md)。解析/归一化/指纹逻辑统一在 `internal/schemashape`（`tools/schemacheck` 为薄 CLI），与 `internal/store` 共享；`schema` 包通过 `//go:embed` 内嵌两份 DDL 并有测试校验与仓库文件一致。`internal/store` 测试覆盖 `Initialize`/`VerifySchema`、结构指纹比对、`schema_meta` 校验与错误归一化，SQLite 临时文件库的 PRAGMA/单连接/单写事务/进程锁与 #38 配置锁交接，PostgreSQL 连接池/超时与 DSN 脱敏错误；PostgreSQL 每个测试在独立随机 schema 内运行并在清理时 `DROP SCHEMA ... CASCADE`，不依赖共享表状态。

密码契约与默认构建 no-SM 检查（#37 草案，待评审）：`internal/crypto`（纯 Go）包含 CryptoSuite/Provider/KeyringLoader/Rotator/PasswordHasher 契约接口、v1 信封与密钥环 JSON 字段常量、大小上限、错误哨兵与标准构建编译期接缝，`internal/crypto/spec_test.go` 校验契约常量/JSON/错误；当前不含任何密码算法实现，`NewDefaultProvider` 在 #41 前返回 `ErrProviderUnavailable`。`tools/cryptocheck` 及其测试固定在 `mise run crypto-check`（已纳入 `mise run verify`）与 CI `go` job，验证公开仓库模块图（含 `!x` 大小写转义）/AST import（含 `crypto-gm`/`dist`/`bin`/`.tmp`，禁用 `C`/`plugin`/`unsafe`）/严格构建约束（混合/析取/嵌套取反反例）/实际构建配置命令行（忽略注释、`GOFLAGS=-tags=`）无私有/SM 实现，并对 `mise run build` 生成的 `dist/containix`、`dist/containix-agent` 与 Dockerfile 构建产物执行二进制 build info/依赖/字符串/符号检查（`go tool nm` 无符号表跳过、其他执行错误报告）；`-binary-only` 供仅含 COPY 文件的最小 Docker build stage（测试含等价模拟与真实 Dockerfile 断言），`-local-dev` 仅在 Git 确认 `crypto-gm/` 被忽略且未跟踪时跳过，`-forbid-module` 配置真实私有前缀（公开仅写 `.invalid` 占位）；规则、禁用清单、退出码、残余风险（`.s`/`.syso`/本地手写 SM 需人工评审/CODEOWNERS）与防误报例外见[门禁](./gates.md)与[密码套件、私有装配与密钥环规格](../specs/crypto-suite-and-keyring.md) §7。标准 provider、信封加解密、密钥环加载/校验、双读单写 CAS 重加密及全部 `*_encrypted`/审计锚点/游标/Agent 凭据的下游测试由 #41/#38/#49/#51/#66/#76/#77/#107/#118/#125/#126/#132/#133/#136/#137 按规格 §9 转化为单元/双方言/集成测试并纳入 `mise run verify`；在此之前仅契约骨架与检查门禁通过，不得视为密码实现或轮换验收完成。

Agent 与隧道协议 v1 的可执行规格测试位于 `internal/tunnel/protocol`（纯 Go、`CGO_ENABLED=0`），随 `mise run test`/`mise run verify` 运行，覆盖协议与超时常量（字典序能力名 `docker, files, kubernetes, tcp`）、`CompatibleVersions` 版本兼容向量（1.5↔1.4、1.4↔1.5 兼容，1.5↔1.3 不兼容，0.x 同 minor）、节点凭据 48 字符格式校验、控制面长度前缀/信封/payload 字段名/单次写整帧与并发分帧、流前导（编码端拒绝非零 flags、`meta_len=65536` 最大边界与 65548 字节内部 DATA）、TCP 握手、内部转发帧（DATA 1..65548、空负载拒绝、FIN/RESET 空负载）、节点文件 TLV 与用户终端二进制/严格文本控制/旧文本 resize 识别；不实现 #75/#76 业务逻辑。下游验收映射见 [Agent 与隧道协议 v1](../specs/agent-tunnel-protocol-v1.md) 第 13 节：真实 Agent↔Server 跨进程、双副本排空/故障转移/吊销/重连/文件/TCP/Docker 代理、真实 yamux + 假 daemon 的 101 透传、关闭码顺序与策略过滤由 #75/#76/#77/#78/#81/#92/#114/#118/#142/#148/#151 转化为集成/浏览器测试并纳入 `mise run test`/`mise run test-integration`/`mise run test-e2e`。

**#40 显式阻塞项（已落地）**：需要实际执行 DDL 的测试已在 `internal/store` 与 `internal/schemashape` 落地并通过——SQLite 使用 **`t.TempDir()` 临时文件库（禁止 `:memory:`）**执行初始化/DDL，PostgreSQL 使用 `CONTAINIX_TEST_POSTGRES_DSN`（CI/nightly 提供；本地 `mise run db-up` 后导出）在独立 schema 执行；覆盖重复初始化幂等、未知表/视图拒绝、`schema_meta` 缺失/篡改/版本不符、指纹不一致（删索引/加列）、SQLite WAL/`busy_timeout`/`foreign_keys`/`synchronous` 与单连接并发写/单写事务串行、进程锁与 #38 配置锁交接、Close/Ping、事务与错误映射。第 6 节显式测试项的落点：`internal/store/constraints_test.go` 双方言覆盖 `nodes`/`node_credentials`/`agent_registrations`、`agent_upgrade_batches`/`agent_upgrade_nodes`、`stacks`/`deployment_sagas`/`port_claims` 的唯一/外键/CHECK/级联，以及删除 `identity_providers` 仅级联回收同步成员（手工成员保留）与 `team_members` CHECK；**跨表环境一致性错配拒绝与“最后 owner 不得移除”仍属 service 事务校验，未在本 issue 实现**，明确交接 #99/#100/#101/#140/#125/#129 编写服务层拒绝/成功路径测试（详见[数据模型](../data-model.md)第 6 节）。race 检查可用 `CGO_ENABLED=1 go test -race ./internal/store ./internal/schemashape`（nightly `mise run test-race` 覆盖全仓）。

安全基线（[ADR 0016–0018](../adr/README.md) 与[认证、授权与安全基线](../specs/security-baseline.md)，草案待评审）尚未由 #32 落地运行时代码或测试；下游实现 issue 必须按其第 11 节把令牌/口令/TOTP、会话/CSRF/Origin、API Key、授权黄金矩阵与 403/404、break-glass、SSRF/上传/路径、CSP/安全头/CORS/脱敏及限流断言转成单元/规格/集成/E2E 测试并纳入 `mise run verify`（详见对应实现 issue 与覆盖矩阵）。

部署、可观测性与外挂工具基线（[ADR 0023/0024](../adr/README.md) 与 [部署、可观测性与外挂工具基线](../specs/deployment-observability-baseline.md)，草案待评审）由 `internal/opsbaseline` 提供可执行基线常量/端点表测试（默认端口、探针/指标/pprof 保护与默认关闭、配置变量名、Helm `4.3.3`/Trivy `0.77.0` 锁定与默认超时），随 `mise run test`/`mise run verify` 运行；该包不实现配置加载、路由、指标采集、CLI 调用或镜像。#38 已落地 `internal/config`（默认值、四个 `_FILE`、类型/枚举/URL/CIDR、SQLite/HA fail-closed、密钥环只读校验与锁冲突）及 `internal/app`/`internal/server`（角色启动、`/health`/`/ready`/`/metrics`/pprof 保护与 TLS、优雅停机）的单元/集成测试；其余 #42/#103/#117/#122/#153/#154/#156/#157 按规格 §9 转化为单元/集成/镜像检查，落地前不得视为完整运维/镜像验收已实现；CLI 适配器测试必须使用假可执行文件模拟输出/退出码/超时/信号，不依赖真实 Helm/Trivy/PostgreSQL/Chrome。

chromedp 使用本机已安装的 Chrome/Chromium；未设置 `CONTAINIX_E2E=1` 时跳过。CI 的 `e2e`（以及 nightly）会先检查 runner 上是否存在 Chrome/Chromium 并输出版本，再通过 `mise run test-e2e` 设置 `CONTAINIX_E2E=1` 运行；在 Ubuntu 24.04+ 等限制非特权 user namespace 的环境设置 `CONTAINIX_E2E_NO_SANDBOX=1` 以关闭测试浏览器 sandbox。CI 的 `go` job 与 nightly 的 `test` job 提供 PostgreSQL service，连接串通过 `CONTAINIX_TEST_POSTGRES_DSN` 传递。可选界面检查刻意不进入 CI。

Web UI 工程规范（[ADR 0020](../adr/0020-web-ui-engineering-conventions.md)）要求 #45/#46/#149/#150/#151/#152 将以下检查纳入 `mise run test`、`mise run test-e2e` 与人工清单：文案目录缺键/多余键/占位符一致性、组件渲染（空/错/未知态、422 字段集合、ARIA/label）、资源 manifest/内容哈希确定性与静态规则扫描（无 CDN、无内联脚本/样式/`on*`/`hx-on`/`js:`）、htmx 422/`HX-Request-Type`/`<hx-partial>`/`HX-Trigger` 仅 2xx/401 跳转、SSE 重连与 `reset`、CodeMirror/xterm CSP 零违规、主题/locale/白标与无障碍键盘/焦点项；纯组件/依赖测试不依赖真实构建产物，浏览器验证按[人工界面验收清单](./manual-ui-checklist.md)与浏览器矩阵执行。详细断言见 [Web UI 工程规范](../specs/web-ui-conventions.md) 第 9/11 节；在这些 issue 落地前，当前 `mise run verify` 仅执行既有检查，不视为 Web 验收已实现。

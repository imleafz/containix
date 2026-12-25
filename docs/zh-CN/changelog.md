# 变更记录

[English](../en/changelog.md)

## 未发布

- 初始仓库骨架：Go 1.27 模块、服务端与 Agent 二进制、templ/htmx 资源构建、单初始 schema、mise 任务、CI/发布工作流与双语文档。
- 部署、可观测性与外挂工具基线（#36，草案待评审）：新增 ADR 0023/0024 与[部署、可观测性与外挂工具基线](./specs/deployment-observability-baseline.md)，固定角色/端口/探针、`CONTAINIX_*` 配置与秘密注入、slog 日志/Prometheus 指标/pprof 保护、TLS/可信代理与客户端 IP 链、Helm `4.3.3`/Trivy `0.77.0`/kubectl 边界与离线策略、SQLite/PostgreSQL/共享存储/密钥环备份恢复、镜像只读/非 root/SBOM/签名约束，并新增 `internal/opsbaseline` 可执行基线常量/端点测试；运行时实现由 #38/#42/#103/#117/#122/#153/#154/#155/#156/#157 承接。
- 配置、组合根与角色启动（#38）：`internal/config` 实现完整 `CONTAINIX_*` 解析/校验、四个秘密 `_FILE` 变体、SQLite 单进程锁与 HA/共享存储/密钥环 fail-closed；`internal/app`/`internal/server` 提供按角色启动、内置 TLS、slog JSON、请求 ID 接缝、优雅停机与最小探针/令牌保护（`/ready` 明确返回 503）；新增 `.env.example` 与单元/集成测试。
- 可观测性与基础 HTTP 中间件（#42）：新增 `internal/metrics`（纯 Go 标准库 Prometheus 文本登记/暴露与基线指标，无新增外部依赖）与 `internal/httpx`（UUIDv7 请求 ID 生成/覆盖/内部透传辅助、可信代理与客户端 IP 解析、panic 恢复与脱敏堆栈、安全头/CSP nonce/HSTS/CORS、脱敏 slog JSON 访问日志与按 `request_id` 稳定采样、请求体上限 413、Origin 校验基础与 429/403 错误外壳）；`internal/server`/`internal/app` 接线中间件、`/health`、`/ready`（注入 `store.DB` 时真实连通性 + `STORAGE_DIR` 写探测，2s 超时/5s 缓存/排空立即 503；未注入保持 503）、`/metrics` 令牌保护与低基数指标（抓取不查数据库）、pprof 保护、静态资源 ETag/缓存与服务器超时配置；组合根支持注入 Store；新增对应单元/集成/竞态测试。RouteMeta 注册表与业务路由仍由 #43 接入。
- Store 双方言与单初始 schema 初始化（#40）：新增 ADR 0026，引入纯 Go `modernc.org/sqlite v1.64.0`（SQLite 3.54.1，BSD-3-Clause）与 `github.com/jackc/pgx/v5 v5.14.0`（MIT）；`internal/store` 提供 `DB`/`Tx` 抽象、`?`→`$n` 重绑定（跳过引号/`E''`/嵌套块注释/美元引用/`?|`/`?&`）、错误归一化、SQLite 文件库校验/PRAGMA/单连接/0600 文件权限/进程锁与 #38 配置锁交接、PostgreSQL 连接池/超时/Ping/错误脱敏/事务级初始化 advisory lock；`schema` 嵌入两份 DDL，`internal/schemashape` 与 `tools/schemacheck` 共享形状解析/表达式规范化/结构指纹，`Initialize`/`VerifySchema` 幂等初始化 `schema_meta` 单行，叠加方言严格列类型（SQLite `INTEGER`/`TEXT`、PG `bigint`/`text`）与 PG 约束/索引元数据校验，并在未知对象（含 PG 触发器/函数/序列/类型）、缺失/篡改、部分 schema 或指纹不一致时 fail-closed；新增 `mise run test-store`，`db-reset` 清理默认 SQLite 开发库并修复 PostgreSQL 18 开发 compose tmpfs 路径，双方言测试覆盖 SQLite 临时文件库（禁止 `:memory:`）与 PostgreSQL 独立 schema（`CONTAINIX_TEST_POSTGRES_DSN`）。服务层跨表环境一致性与最后 owner 校验仍交接下游 #99/#100/#101/#140/#125/#129。

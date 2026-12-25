# 架构决策记录

[English](../../en/adr/README.md)

- [0001 Go 1.27 与 htmx 4 技术栈](./0001-go-htmx-stack.md)
- [0002 Schema 与迁移策略](./0002-schema-and-migration.md)
- [0003 Web 与 API 边界](./0003-web-and-api.md)
- [0004 认证与会话](./0004-auth-and-session.md)
- [0005 依赖与 CI 策略](./0005-dependency-and-ci.md)
- [0006 多副本与高可用拓扑](./0006-multi-replica-ha.md)（草案，待评审）
- [0007 PostgreSQL 选主与数据库租约](./0007-postgres-leader-election.md)（草案，待评审）
- [0008 SQLite 单进程与 fail-closed 边界](./0008-sqlite-fail-closed.md)（草案，待评审）
- [0009 事务 Outbox 与 LISTEN/NOTIFY](./0009-outbox-and-listen-notify.md)（草案，待评审）
- [0010 SSE 游标与断线续传](./0010-sse-cursor-and-reconnect.md)（草案，待评审）
- [0011 Agent 归属租约、内部转发与排空](./0011-agent-ownership-forwarding-drain.md)（草案，待评审）
- [0012 限流范围与失败语义](./0012-rate-limit-scope.md)（草案，待评审）
- [0013 审计哈希链与防篡改锚点](./0013-audit-hash-chain.md)（草案，待评审）
- [0014 共享存储约束与就绪写探测](./0014-shared-storage.md)（草案，待评审）
- [0015 任务队列与 worker 生命周期](./0015-task-queue-worker-lifecycle.md)（草案，待评审）
- [0016 认证、会话与 API Key](./0016-authentication-sessions-and-api-keys.md)（草案，待评审）
- [0017 授权判定链、访问面与拒绝语义](./0017-authorization-access-surface-and-denial.md)（草案，待评审）
- [0018 传输、内容与安全响应头基线](./0018-transport-content-and-security-headers.md)（草案，待评审）
- [0019 API 契约、错误模型与路由约定](./0019-api-contract-and-route-conventions.md)（草案，待评审）
- [0020 Web UI 工程规范与交互岛边界](./0020-web-ui-engineering-conventions.md)（草案，待评审）
- [0021 Agent 隧道协议 v1 与数据面](./0021-agent-tunnel-protocol-v1.md)（草案，待评审）
- [0022 Agent 运行时、代理策略与版本兼容](./0022-agent-runtime-policy-and-version-compatibility.md)（草案，待评审）
- [0023 部署拓扑、配置与可观测性基线](./0023-deployment-config-observability-baseline.md)（草案，待评审）
- [0024 持久化备份、外挂工具与镜像基线](./0024-operations-tooling-image-baseline.md)（草案，待评审）
- [0025 CryptoSuite 契约、私有装配与密钥轮换](./0025-crypto-suite-private-assembly-and-key-rotation.md)（草案，待评审）
- [0026 Store 双方言驱动与单初始 schema 结构指纹](./0026-store-dual-dialect-drivers-and-schema-fingerprint.md)（草案，待评审）
- [0027 Outbox、事件总线与 worker 运行时实现约定](./0027-outbox-events-and-worker-runtime.md)（草案，待评审）
- [0028 嵌入资源清单、JS 岛运行时与 xterm 严格 CSP 延期](./0028-embedded-web-assets-island-runtime-and-xterm-deferral.md)（草案，待评审）
- [0029 测试基础设施、假服务与 chromedp 夹具](./0029-test-infrastructure-fakes-and-chromedp-harness.md)（草案，待评审）

新记录使用 [template.md](./template.md)。ADR 只有在登记到本索引后才生效。状态使用“草案（待评审）”或“已采纳（待负责人确认）”；未评审通过的记录不得标注为已采纳。

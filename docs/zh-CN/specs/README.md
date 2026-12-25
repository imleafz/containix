# 规格索引

[English](../../en/specs/README.md)

本索引将容纳行为清单与共享规格常量。产品级范围见[规格](../spec.md)，非功能决策记录在 [ADR](../adr/README.md)。

## 文档

- [功能-页面-API 对齐矩阵](./feature-page-api-matrix.md)（草案，待评审）— 全部目标能力的页面/路由、API 资源与权限、验收方式，以及 API/API Key 保留项、旧兼容字段和延期/移出项处置。
- [非功能能力决策表](./non-functional-decisions.md)（草案，待评审）— 多副本/HA、PostgreSQL 选主、SQLite fail-closed、outbox/LISTEN、SSE 游标、Agent 归属租约/内部转发/排空、限流范围、审计哈希链、共享存储与任务队列的默认值、失败语义、验收方式与测试位置。
- [认证、授权与安全基线](./security-baseline.md)（草案，待评审）— 令牌/口令/TOTP/会话/CSRF/API Key 格式与常量、权限目录与 6 个角色模板、访问面元数据与拒绝语义、break-glass、SSRF/上传/路径、CSP/安全头/缓存/CORS/脱敏与限流档位，映射到 ADR 0016–0018 与下游测试落点。
- [API 契约、错误模型与路由约定](./api-contract.md)（草案，待评审）— `/api/v1` 资源与版本约定、响应外壳、稳定错误码与 422 格式、分页/过滤/排序/字段选择、幂等/并发/批量、htmx 4 片段响应约定、OpenAPI 3.2.1 生成与校验门禁、路由注册表元数据与页面/API 共用 service 边界，映射到 ADR 0019 与下游测试落点。

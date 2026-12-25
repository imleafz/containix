# 数据模型

[English](../en/data-model.md)

v1.0.0 之前每种方言只保留一份初始 DDL：`schema/sqlite.sql` 与 `schema/pg.sql`。没有迁移链；开发期修改 schema 时重建本地数据。

## 不变量清单

重新设计的 schema 必须保留或显式放弃以下行为：

- UUIDv7 主键与 UTC 毫秒时间戳
- 用户会话、会话代际、吊销原因与 API Key 哈希
- 团队、角色、环境授权、对象归属与共享
- 审计日志、哈希链锚点、outbox 表与保留策略
- Agent 归属租约、副本心跳与批量升级状态
- 团队配额占用、身份绑定与通知投递状态
- 镜像扫描结果与部署阻断判定

## 非功能数据不变量

[非功能能力决策表](./specs/non-functional-decisions.md)与 ADR 0006–0015 对 schema 提出的行为要求（table/column 名称与索引由 #31 定稿）：

- 副本与维护：`replicas` 记录实例 ID、角色、`internal_url`、心跳与状态；`leader_leases` 以名称唯一并带单调 `term` 与过期时间；leader 与副本时钟统一使用数据库时间。
- 事件 outbox：全局单调 `seq`（允许回滚空洞）、UUIDv7 `id`、主题/类型、可选 `env_id`、脱敏 JSON 负载、过期时间，以及供 SSE 判断截断的裁剪水位 `pruned_through_seq`（随清理事务单调推进）。
- 归属与任务：`agent_ownership` 以节点为键唯一持有者并带租约围栏与过期时间；任务表保存状态、尝试次数、可用时间、持有者、`lease_id` 围栏、租约过期时间与可空唯一幂等键；状态更新以围栏条件保护。
- 审计链：日志行携带 `chain_id`、`chain_seq`、`prev_hash`、`row_hash`；链注册表记录副本与范围；锚点表保存连续 `from_seq..to_seq`、`head_hash`、`key_id`、HMAC 与前锚 MAC，并支持 `kind=prune` 标记；签名密钥材料不落业务表。
- 投递隔离：事件流、审计转发与通知投递使用独立 outbox/投递表；均采用至少一次投递与幂等键/去重字段。

SQLite 与 PostgreSQL 的形状一致性由[门禁](./dev/gates.md)中的测试保证。从 v1.0.0 起必须提供版本化迁移。

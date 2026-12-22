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

SQLite 与 PostgreSQL 的形状一致性由[门禁](./dev/gates.md)中的测试保证。从 v1.0.0 起必须提供版本化迁移。

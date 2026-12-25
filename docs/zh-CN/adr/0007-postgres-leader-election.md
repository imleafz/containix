# ADR 0007：PostgreSQL 选主与数据库租约

[English](../../en/adr/0007-postgres-leader-election.md)

> 状态：草案（待评审）

## 背景

多副本部署中需要单例维护任务（清理、GC、周期性封锚、过期任务回收等）与副本存活视图。不能依赖进程内标志或文件锁；也不希望为选主引入新的协调服务。

## 决策

- 使用数据库租约表 `leader_leases`（列名由 #31 定稿），至少包含 `name`、`holder_id`、单调递增 `term`、`acquired_at`、`renewed_at`、`expires_at`。获取、续约、释放均为条件更新/事务原子操作；每次换主 `term` 递增。
- 默认租约 TTL 30s，续约间隔 10s；仅角色为 `worker`/`all` 且副本登记状态为存活（心跳未超过 15s、非 `draining`/`left`）的进程参选。
- 副本登记表 `replicas` 记录实例 ID、角色、`internal_url`、心跳与状态；每 5s 心跳，15s 未更新视为失联。使用数据库时间避免副本时钟偏差。
- 领导者执行单例维护职责（如 outbox/任务保留清理、过期副本 GC、审计周期性封锚、任务租约回收）；所有单例副作用必须校验/携带 `term` 或具备幂等性；续约失败立即停止副作用并主动让位。
- 无领导者时单例维护暂停并记录日志/指标；不得回退为“每个副本都跑一遍”。优雅关停时释放租约，接管时间不超过 TTL。
- SQLite 单进程形态由唯一进程充当维护者，不创建/竞争多副本租约；任何 HA 信号下使用 SQLite 启动 fail-closed。

## 备选方案

- PostgreSQL 会话级 advisory lock：断线自动释放较方便，但缺少持久化 `term` 围栏、连接池/重连语义复杂，且不便观测与测试；不作为事实源，可在实现中作为优化补充。
- etcd/Redis 选主：引入额外基础设施与故障域，且与 ADR 0001/0005 的依赖策略冲突，否决。
- 文件锁或进程内单例标志：仅单机有效，无法满足多副本，否决。
- 随机退避/定时任务在每副本执行：会重复产生副作用，否决。

## 后果

- 故障转移窗口约为一个租约 TTL（30s）；分区期间可能短暂重叠，单例副作用依赖 `term` 围栏与幂等收敛。
- 若部署只有 `api` 角色而无 `worker`/`all`，后台维护与任务不会运行，属于运维配置错误；部署文档需说明。
- 测试需覆盖并发获取仅一胜、过期/释放接管、续约丢失自围栏与 `term` 递增（`internal/store`、`internal/ha`）。

## 来源

- https://www.postgresql.org/docs/current/explicit-locking.html
- https://www.postgresql.org/docs/current/sql-select.html#SQL-FOR-UPDATE-SHARE

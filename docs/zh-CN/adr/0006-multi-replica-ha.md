# ADR 0006：多副本与高可用拓扑

[English](../../en/adr/0006-multi-replica-ha.md)

> 状态：草案（待评审）

## 背景

Containix 同时需要单机轻量部署与多副本高可用形态。既有文档约定 SQLite 用于单进程、PostgreSQL 用于多副本，但角色语义、无粘性会话、故障转移窗口与默认配置尚未形成可执行决策。

## 决策

- 默认形态为单进程 `ROLE=all` + SQLite + 本地 `DATA_DIR` + 默认 `STORAGE_DIR`，不承诺 HA。
- 多副本形态必须使用 PostgreSQL、`CONTAINIX_HA_ENABLED=true`、所有副本可见的共享 `STORAGE_DIR` 与内部转发令牌；`api` 副本不要求粘性会话，任意副本可处理任意请求。
- 角色：`api` 仅提供 HTTP 入口（页面、API、SSE/WS、Agent 隧道、`/internal/*`），不认领任务、不参选 leader；`worker` 不提供用户 HTTP 入口（健康/指标监听由 #36 定稿），消费任务并参选 leader；`all` 兼具两者。非法角色启动失败。
- 数据库与共享存储是唯一事实源；进程内缓存只能是有界、非权威优化。认证、授权、会话、归属、任务与事件状态均以数据库为准。
- 故障转移：API 副本丢失后客户端重连任意副本；SSE 按游标续传；Agent 在租约释放/过期后重连；worker 任务与 leader 单例维护按各自租约 TTL 接管（见 ADR 0007/0011/0015）。
- 不引入 Redis、etcd 或消息队列；精确全局限流由入口反向代理承担（ADR 0012）。默认 TTL 与配置见[非功能能力决策表](../specs/non-functional-decisions.md)。
- 存在任何 HA/多进程信号而使用 SQLite 时启动 fail-closed（ADR 0008）；HA 配置缺失内部令牌或共享存储错配同样启动 fail-closed（ADR 0011/0014）。

## 备选方案

- SQLite 多进程共享数据目录：WAL 依赖同机共享内存且为单写者，无法跨主机 HA，否决。
- 依赖 Redis/etcd 做会话、锁与广播：增加新基础设施与故障域，违背标准库优先与既有依赖策略，否决。
- 粘性会话与进程内权威状态：副本故障即丢状态，且与无状态 API 目标冲突，否决。
- 仅提供单机形态：不满足多副本与滚动升级需求，否决。

## 后果

- 多副本部署需要 PostgreSQL、共享卷与内部令牌；运维与部署文档需同步（已更新）。
- 多副本限流为近似全局额度；SSE/WS 与 Agent 隧道在本副本断开时由客户端/Agent 重连，不承诺连接迁移。
- 故障转移存在最长约一个租约 TTL 的窗口，依赖数据库租约与围栏保证不双主；测试需要双副本与真实 Agent 集成环境（#47/#78/#81）。

## 来源

- https://www.postgresql.org/docs/current/explicit-locking.html
- https://www.sqlite.org/wal.html
- https://www.sqlite.org/lang_transaction.html

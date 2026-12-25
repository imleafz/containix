# ADR 0009：事务 Outbox 与 LISTEN/NOTIFY

[English](../../en/adr/0009-outbox-and-listen-notify.md)

> 状态：草案（待评审）

## 背景

页面与 API 需要统一的活动/事件流，并在多副本间共享状态变更。进程内事件总线在跨副本时丢失事件；直接依赖 PostgreSQL 通知通道则会把投递语义绑定到非持久机制。需要既保证事务一致性又具备低延迟唤醒的事件基础。

## 决策

- 所有领域状态变更与其 outbox 行在同一数据库事务中提交；事务回滚不产生事件。outbox 行至少含全局单调 `seq`（允许回滚空洞）、UUIDv7 `id`、主题/类型、可选 `env_id` 预筛选提示、脱敏 JSON 负载、创建/过期时间；默认负载上限 64 KiB，禁止密钥与明文凭据。
- 事件负载不承载授权事实；投递时按订阅者当前数据库事实过滤（环境可见性 + 对象归属）。
- PostgreSQL：业务事务只负责写入 outbox 行；提交后尽力发送 `pg_notify('containix_events', '<seq>')` 作为唤醒提示，不参与业务事务提交成败。每副本使用专用 LISTEN 连接（非请求连接池），断线以 1s..30s 指数退避重连；无论是否收到通知，默认每 2s 轮询 outbox 兜底。
- SQLite：提交后在进程内广播唤醒订阅者，同时仍按 `seq` 读取持久 outbox 行以支持 SSE 重放与重启恢复；无跨进程通知。
- 保留与水位：默认保留 24h（`CONTAINIX_EVENT_RETENTION`，范围 1h..7d）；清理事务删除过期行并单调推进 `pruned_through_seq` 水位，供 SSE 判断游标截断。
- 至少一次投递：消费者按事件 `id`/`seq` 幂等；每订阅者有界缓冲默认 256 事件，溢出断开并由游标重连。
- 审计转发与通知投递使用各自独立的 outbox/投递表（AUD-03/NTF-02），与事件 outbox 解耦。

## 备选方案

- 仅进程内事件总线：多副本丢事件、进程崩溃丢事件，否决。
- 将 `NOTIFY` 作为持久事实源或要求通知必达：通知非持久、可能合并/丢失，且通知队列满可能使提交失败；否决。
- 仅轮询 outbox：简单但延迟受轮询间隔限制；保留轮询作为兜底而非唯一机制。
- 引入 Kafka/NATS 等外部消息队列：增加运维依赖与部署成本，违反依赖策略，否决。

## 后果

- 事件投递为至少一次，前端/消费者需按游标或事件 ID 幂等处理；轮询带来固定数据库读负载。
- 通知丢失或 LISTEN 断线只影响延迟，不影响最终可见性；`NOTIFY` 负载保持很小（只带 `seq`），避免默认 8000 字节限制与通知队列压力。
- 需要 outbox 表、清理任务与水位表/列（#31 定稿），以及事务原子性、重连与保留测试。

## 来源

- https://www.postgresql.org/docs/current/sql-notify.html
- https://www.postgresql.org/docs/current/sql-listen.html
- https://www.sqlite.org/wal.html

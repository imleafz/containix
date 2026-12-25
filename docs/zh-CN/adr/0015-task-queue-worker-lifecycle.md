# ADR 0015：任务队列与 worker 生命周期

[English](../../en/adr/0015-task-queue-worker-lifecycle.md)

> 状态：草案（待评审）

## 背景

镜像拉取/构建、镜像扫描、审计导出、通知投递、部署 saga 等需要持久后台任务，并在多副本 worker 间安全分配、崩溃恢复与优雅停机。不能依赖进程内队列或外部消息中间件；需要明确状态机、认领围栏、重试、取消与排空语义（下游 #44）。

## 决策

- 任务持久化在数据库任务表（列名由 #31 定稿）；状态 `queued → running → succeeded | failed | canceled`，未认领的 `queued` 可直接转为 `canceled`，终态不可逆；可重试失败回到 `queued` 并累计尝试次数。默认最多 3 次尝试（含首次），退避基数 2s、指数 ×2、封顶 5m、±20% 抖动；永久错误直接 `failed`。
- 入队与触发领域状态变更同事务提交，失败整体回滚（fail-closed）；支持可选唯一幂等键（任务型异步端点通过 `Idempotency-Key` 请求头使用，语义见 [ADR 0019](./0019-api-contract-and-route-conventions.md)/API 契约规格：同键同指纹返回 `202` + 已有任务快照 + `Idempotent-Replayed: true`，异指纹 `409 IDEMPOTENCY_KEY_REUSED`，键按主体+端点命名空间化写入 `tasks.idempotency_key`）；不使用本地内存队列。
- PostgreSQL 认领：短事务内 `SELECT ... FROM tasks WHERE state='queued' AND available_at <= now ORDER BY ... LIMIT 1 FOR UPDATE SKIP LOCKED`，写入 `lease_owner`、`lease_id`（围栏）、`lease_expires_at=now+60s` 并 `attempts=attempts+1`；运行期间每 20s 心跳续约；所有进度/结果/状态更新带 `(id, lease_owner, lease_id)` 条件，旧持有者影响 0 行即失败并停止。worker 到达本地租约期限未续约必须自取消上下文。
- SQLite 单进程认领：`BEGIN IMMEDIATE` + 进程内互斥，无 `SKIP LOCKED`；启动时回收本数据目录上一实例遗留的 `running` 行（尝试次数已计，未达上限回队，否则 `failed`，如 `worker_crash`）；单进程锁保证无并发所有者。
- 回收：leader 每 10s（及启动时）以条件更新回收租约过期的 `running` 任务；未达最大尝试次数回队，否则 `failed`（如 `lease_expired`）。
- 取消：未认领的 `queued` 任务可由用户取消直接置为 `canceled`；运行中任务由用户取消写入取消请求标记，worker 在心跳/检查点观察并协作取消，最终 `canceled`；不响应取消的操作在下一检查点停止；关停导致的取消不是用户取消，未达上限时回队。
- Worker 生命周期：仅 `worker`/`all` 认领任务；启动注册副本心跳；收到 SIGINT/SIGTERM 立即停止认领新任务并标记 `draining`，保持运行中心跳至完成或 `CONTAINIX_SHUTDOWN_TIMEOUT`（默认 30s）；到期取消执行并在未达尝试上限时回队、释放租约；强制退出由租约过期兜底。`api` 不执行任务。
- 交付语义：至少一次；处理器必须幂等或可检查点续作；进度与终态事件通过 outbox 同事务写入（活动中心）；终态任务默认保留 7 天后清理（领域可覆盖）。
- 失败语义：数据库不可用时不认领、不入本地队列，按退避重连；入队失败向调用方报错；租约丢失后旧 worker 不得写入状态/结果；取消/失败不得伪造成功终态。

## 备选方案

- 进程内 goroutine 队列：进程重启/副本故障丢任务，无法跨副本分配，否决。
- 引入 Redis/Kafka 等外部队列：增加新依赖与运维故障域，违反依赖策略，否决。
- 直接用 PostgreSQL LISTEN/NOTIFY 作为任务队列：通知非持久且可能丢失，无法承担任务事实源；仅可作为唤醒提示（结合轮询）。
- 仅由 leader 串行执行所有任务：长任务会阻塞其他任务且无法横向扩展 worker，否决。

## 后果

- 至少一次交付意味着处理器必须幂等/可检查点，重复副作用由领域逻辑与围栏条件更新控制。
- 故障恢复存在最长约 60s 的任务租约窗口；关停宽限默认 30s 内未完成任务回队，重试次数会消耗。
- 测试覆盖状态机、退避、并发认领、租约回收、围栏拒绝、取消与关停排空（`internal/worker`、`internal/store`）。

## 来源

- https://www.postgresql.org/docs/current/sql-select.html#SQL-FOR-UPDATE-SHARE
- https://www.postgresql.org/docs/current/sql-notify.html
- https://www.sqlite.org/lang_transaction.html

# ADR 0027：Outbox、事件总线与 worker 运行时实现约定

[English](../../en/adr/0027-outbox-events-and-worker-runtime.md)

> 状态：草案（待评审）

## 背景

ADR 0007/0008/0009/0010/0015 与[非功能能力决策表](../specs/non-functional-decisions.md)固定了 outbox、数据库租约、副本心跳、任务队列与 worker 生命周期的行为边界，但实现落点（`internal/events`、`internal/ha`、`internal/worker` 与 `internal/store` 扩展）、事件负载/信封版本与脱敏规则、PostgreSQL 序列化写入边界、SQLite 单进程语义、事务提交后唤醒接口、幂等键保留键协调以及指标登记仍需统一约定，避免下游 #49+ 领域各自实现不一致。

## 决策

- **包与组合根边界**：
  - `internal/events` 实现 `event_outbox`/`event_outbox_state` 事务写入、增量游标读取、保留裁剪水位、事件信封序列化、PostgreSQL `LISTEN/NOTIFY`（专用连接 + 1s..30s 指数退避重连）与 2s 轮询兜底、SQLite 进程内广播（保留 2s 安全轮询）、分发器读取错误短退避重试（默认 100ms）以及订阅/取消/背压。
  - `internal/ha` 实现 `leader_leases` 数据库租约原语与选主管理器（仅 `worker`/`all` 参选；续约失败/资格失效/停机时立即清理状态指标与维护任务上下文，再异步等待任务退出/释放租约），以及 `replicas` 登记、5s 心跳、15s 失联判定、`draining`/`left`、失联回收与 `Rejoin` 自愈。
  - `internal/worker` 实现 `tasks` 状态机、幂等入队原语、PG `FOR UPDATE SKIP LOCKED` 与 SQLite `BEGIN IMMEDIATE` + 进程内互斥认领、租约围栏、重试退避、取消、过期回收、panic 恢复、事务组合与优雅排空。
  - `internal/store` 增加数据库时间表达式 `CurrentMillisExpr`/`CurrentMillis` 与 PostgreSQL 专用连接 `ListenPostgres`/`NotifyPostgres`；不新增业务表 CRUD 或把 outbox/worker SQL 混入通用 store。
  - `internal/app` 的 `NewWithStore`/`RunFromEnv` 打开并初始化 Store、按 `ROLE` 装配运行时：`api` 仅运行 outbox 监听/分发与副本登记，不运行 worker 或 leader；`worker` 运行 outbox、worker 与 leader；`all` 全部运行。`RunFromEnv` 在监听端口前完成 Store 打开/初始化；`App` 递增暴露 `Store`/`Outbox`/`Queue`/`Worker`/`Leader`/`RegisterTaskHandler` 供下游领域挂载处理器。
- **事件信封、负载与序列化**：
  - 事件信封 schema 版本固定为 `version=1`（`Event` JSON 字段：`version`/`seq`/`id`/`topic`/`event_type`/`env_id`/`payload`/`created_at`/`expires_at`；时间为 RFC 3339 UTC 毫秒；`payload` 为内嵌 JSON）。
  - `payload` 由 `internal/payload` 统一校验 UTF-8 单个 JSON 值、紧凑序列化并限制 64 KiB（事件与任务负载共用）；敏感键（含口令/令牌/密钥/Cookie/邮箱等 `httpx.IsSensitiveKey` 集合，保留键 `_containix_*` 除外）递归替换为 `[REDACTED]`，字符串值清理控制字符并遮蔽 `cnx*` token、Bearer、邮箱与常见 `password=...` 内联凭据。
  - `EventInput.ID` 缺省生成 UUIDv7（显式值必须为合法 UUIDv7）；`expires_at` 缺省为创建时间 + `CONTAINIX_EVENT_RETENTION`（默认 24h，范围 1h..7d），显式过期时间不得早于创建时间（未注入时钟时也先查询数据库时间并在应用层返回 `ErrInvalidEvent`，不依赖表 CHECK）。
  - 任务负载顶层 `_containix_*` 前缀键为平台保留元数据（当前 `_containix_idempotency`，见 API 契约 §5.2）；入队时保留原样（仍脱敏值），worker 通过 `Execution.Payload()` 只把剥离保留键后的业务字段交给处理器。
- **事务一致性与提交后唤醒**：
  - `Outbox.Begin` 返回包装 `store.Tx` 的 `Tx`：`Tx.Insert` 写入 outbox 并跟踪最大 `seq`；仅 `Tx.Commit` 成功后才触发 `NotifyAfterCommit`，回滚不产生事件也不广播。直接使用 `AppendTx` 的调用方须在提交后调用 `NotifyAfterCommit`（或依赖轮询兜底）。
  - PostgreSQL 业务事务提交后以独立自动提交最佳努力执行 `pg_notify('containix_events', '<seq>')`（仅携带 seq 小负载，不超过 7900 字节），失败只记脱敏日志并由 2s 轮询（可测试缩短）补齐；SQLite 提交后在进程内广播唤醒本地分发器，并保留 2s 安全轮询以覆盖未走 `Outbox.Begin`/`NotifyAfterCommit` 的原始事务提交；分发器读取失败时按 100ms 短退避重试，直到成功或收到新唤醒。
  - **PostgreSQL 提交顺序**：`seq` 在 INSERT 时分配而事务提交顺序可能不同；若实时尾随游标先看到较高 seq 再看到稍后提交的较低 seq 会漏事件。`AppendTx` 在 PostgreSQL 上通过事务级 `pg_advisory_xact_lock(hashtextextended('containix-event-outbox:<db>:<schema>', 0))` 串行化同一 schema 的 outbox 插入直到提交，保证 seq 顺序与可见/提交顺序一致；回滚仍留下合法空洞。该锁只用于含 outbox 写入的事务，需保持短事务；调用约定为“事务内先完成业务写入、最后再写 outbox”，若数据库返回 `store.Error.Retryable()`（含与业务锁交叉导致的 `40P01` 死锁）调用方必须回滚并重试整个事务。
  - 订阅以 `seq > cursor` 增量读取（`AfterSeq` 或 `StartAtHead`），每订阅有界缓冲默认 256（上限 4096），溢出以 `ErrBackpressure` 关闭并由调用方用最后游标重连；至少一次投递、按 seq/ID 幂等；支持主题过滤、显式 `Close` 与 ctx 取消；空主题过滤项返回 `ErrInvalidSubscription`（绝不退化为“不过滤”）。
- **保留裁剪与水位**：
  - `Prune` 在单写事务中创建/锁定单行 `event_outbox_state(id=1)`（PG `FOR UPDATE`，SQLite `BEGIN IMMEDIATE`），删除 `expires_at <= now` 的行，并只把 `pruned_through_seq` 推进到仍保留事件之前的连续前缀（有剩余行时取最小剩余 seq-1；空表取清理前最大 seq；单调不回退）。
  - 清理不删除未过期事件；并发清理由状态行锁/单写事务串行化。leader 周期维护任务调用裁剪与终态任务保留清理（任务终态默认 7 天，幂等键随行删除后可复用）。
- **数据库时间与测试时钟**：
  - PostgreSQL 租约/副本心跳/任务可用时间与过期比较默认使用数据库时间（`floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint`），SQLite 默认使用 `CAST(unixepoch('subsec') * 1000 AS INTEGER)`；outbox 事件时间使用注入时钟（未注入时数据库时间表达式）。各组件提供 `WithClock`/`WithQueueClock`/`WithLeaseClock`/`WithReplicaClock` 等测试选项以 fake clock 确定性覆盖过期/退避，避免长时间 sleep。
- **选主与副本语义**：
  - `leader_leases` 获取/续约/释放均为条件更新或事务内原子操作：过期接管 `term+1`，同持有者持有效租约幂等返回现 term，续约要求 `(name, holder_id, term)` 且 `expires_at > now`，释放将 `expires_at=now` 并保留行与 term 使下次获取继续递增；并发首次创建用 `ON CONFLICT DO NOTHING` 重试避免唯一冲突泄漏。
  - 默认租约名 `maintenance`、TTL 30s、续约 10s、非持有者获取重试间隔 1s（实现细节，保证 TTL 内接管）；仅 `worker`/`all` 参选，应用把 `replicas.IsAlive` 作为参选资格；续约失败/资格失效/主动停机立即取消单例维护任务 ctx、清理 `Status()`/`IsLeader()`/指标（归零）并尽力释放租约，随后才等待维护任务退出（阻塞任务不得让旧 leader 状态继续可见）；无 leader 时维护暂停。
  - SQLite 单进程不写 `leader_leases`/`replicas`（本地单实例 leader term=1），构造存在 HA/角色拆分信号时返回 `ErrHAUnsupportedSQLite`（配置层已 fail-closed）。
  - `replicas` 使用数据库时间（测试可注入时钟）：每 5s 心跳，`heartbeat_at > now-15s` 且 `state=active` 视为存活；`draining` 保留心跳与 `draining_at`；`left` 停止心跳并记录 `left_at`；leader 维护任务将失联 `active`/`draining` 副本标记 `left`；心跳循环遇 `ErrReplicaGone`（例如本副本被回收为 `left`）自动调用 `Rejoin` 恢复 active 自愈，失败才上报错误。PG 角色 `api`/`worker`/`all` 均登记；停机顺序为标记 `draining`、停止认领、释放 leader、等待任务宽限、标记 `left`。
- **任务状态机、重试与取消**：
  - 状态 `queued → running → succeeded | failed | canceled`；`queued` 可直接取消为 `canceled`；终态不可逆（取消终态返回 `ErrTaskNotCancelable`）；运行中取消写入 `cancel_requested=1`/`cancel_reason`，worker 心跳/`Checkpoint` 观察后取消上下文并以围栏条件收敛为 `canceled`，取消请求与成功竞争时以取消为准，不伪造成功终态。显式任务 ID 必须为合法 UUIDv7（与 outbox 一致），缺省生成 UUIDv7。
  - 默认最多 3 次尝试（含首次）；退避 `2s` 起指数 ×2，应用抖动前封顶 `5m`，再施加 ±20% 抖动（高抖动时可至 6m），使用可注入随机源；永久错误（`worker.Permanent`）直接 `failed`；`last_error` 统一脱敏并截断至 1024 字节。处理器成功后的结果落库仅把真正的结果校验错误（`payload.ErrTooLarge`/`ErrInvalidJSON`）永久记为 `invalid_result`；数据库/上下文瞬时错误有限重试（3 次），仍失败则按可重试失败（`permanent=false`，`result_record_failed`）回队而非永久失败。
  - 认领在短事务中递增 `attempts`、生成 UUIDv7 `lease_id`、写入 `lease_owner`/`lease_expires_at=now+60s`（可配置）；心跳默认 20s 续约，续约失败/本地租约到期自取消任务上下文且旧持有者不再写状态；所有状态更新带 `(id, lease_owner, lease_id)` 与 `lease_expires_at > now` 条件。
  - leader 每 10s 及上任时回收过期 `running`：未达上限回 `queued`（立即可用，`lease_expired`），否则 `failed`；SQLite worker 启动额外回收上一实例遗留 `running`（`worker_crash`）。
  - 优雅停机立即停止认领，宽限至 `CONTAINIX_SHUTDOWN_TIMEOUT`；从调用方预算中预先预留受控强制清理窗口（上限 1s，约为剩余预算的 1/3 且不低于 50ms），到期取消执行，先给协作处理器一半清理预算收敛，再在同一预算内并行对未退出任务按围栏条件回队（否则 `failed`，`worker_shutdown`）并释放租约；`Worker.Start(ctx)` 的 ctx 取消会传播到执行任务（以 shutdown 原因取消并回队/失败）。处理器 panic 被恢复，进程继续；`last_error` 记录 `worker_panic`，日志仅记录脱敏堆栈与稳定事件字段。
  - 幂等键：`EnqueueTx` 不解析或冲突重放 `idempotency_key`/`_containix_idempotency`，唯一冲突返回 `store.ErrUniqueViolation` 供上层幂等服务重读并比较持久化指纹；提供 `GetByIdempotencyKey`。worker 只认领已注册处理器类型的任务，未知类型保持 `queued`。
- **指标与日志**：
  - `internal/metrics` 登记最低基线中的 `containix_leader_lease_held{lease="maintenance"}`、`containix_leader_lease_term{lease="maintenance"}` 与 `containix_tasks{state="queued"|"running"}`，固定枚举预初始化 0，抓取不查数据库；队列状态变更后同步刷新（忽略错误）并随 `/metrics` 导出。
  - 日志使用结构化 `slog` 固定事件名（`outbox.*`/`leader.*`/`replica.*`/`worker.task_*`），只含任务 ID/类型/尝试次数/固定错误分类/计数等低敏字段；不记录负载、结果、原始处理器错误、panic 值或秘密。`worker.task_panic` 堆栈经 `httpx.SanitizeStack` 去除宿主路径。
- **测试与实现边界**：
  - 新增 `internal/testutil/testdb` 测试辅助（SQLite 临时文件库 + PG 独立 schema `CONTAINIX_TEST_POSTGRES_DSN`，结束时 `DROP SCHEMA CASCADE`），供 `internal/events`/`internal/ha`/`internal/worker`/`internal/app` 复用；新增 `internal/payload` 单元测试、store 时间/通知原语测试及 `CGO_ENABLED=1 go test -race` 覆盖；含 PG outbox 事务级 advisory lock 提交顺序、SQLite 原始提交安全轮询、分发器读取错误重试、空主题过滤/过期时间校验、阻塞维护任务失锁即时状态指标清零与资格失效即时释放、replica 心跳 `Rejoin`、worker 结果落库瞬时 Exec 错误重试/回队、PG 取消/围栏、Start ctx 传播与并行强制清理预算回归测试。
  - 本 ADR/issue #44 不实现 `/api/v1/events/stream` SSE 端点、事件授权可见性过滤、具体领域事件类型、审计落库（#66）、限流（#63）、Agent 归属/内部转发（#78）及业务任务处理器（#88/#99/#100 等）；下游须复用本底座接口并保持状态/事件/幂等契约。

## 备选方案

- 仅进程内事件总线或 goroutine 队列：重启/多副本丢事件与任务，否决（与 ADR 0009/0015 一致）。
- PostgreSQL 通知作为事实源或同步等待 `NOTIFY` 成功：通知非持久/不参与事务，队列满可能阻塞，否决。
- 用 lookback 重读或乱序投递规避提交顺序问题：无法严格区分未提交与回滚空洞，且破坏 SSE 单调游标；采用事务级 advisory lock 串行化 outbox 写入，否决前两者。
- 释放租约直接 DELETE 行：会令下一次获取重置 `term=1`，破坏单调围栏；采用置过期保留行。
- 任务失败/取消时无租约条件直接写终态：旧 worker 可能覆盖新持有者状态；全部使用 `(id, owner, lease_id)` + 未过期条件更新。
- 使用进程内内存信号量替代数据库租约或任务认领：多副本不可见，否决。

## 后果

- PostgreSQL 上含 outbox 写入的事务串行化提交（跨副本全局），换取实时订阅不遗漏晚提交的较低 seq；业务事务应保持短小，不能把长耗时外部操作放在持有 outbox advisory lock 的事务内。轮询与 LISTEN 只是唤醒，报告/投递失败始终可由持久 outbox 补齐。
- 事件/任务负载写入前自动脱敏，调用方无法通过 outbox 落库明文秘密；脱敏替换可能改变展示字段（按敏感键规则），领域事件应避免携带凭据。
- 无 leader 时清理/回收暂停属于预期；需要至少一个 `worker`/`all` 运行。SQLite 单进程无 HA，主机故障依赖备份恢复。
- 默认退避封顶后抖动上限为 6m（5m×1.2），下游若需严格 ≤5m 应调整退避参数或评审修改本节。
- 测试可通过 fake clock 确定性覆盖过期/退避；真实 CLOCK 路径由双方言集成测试覆盖。

## 来源

- PostgreSQL 18 文档：`NOTIFY`/`LISTEN` 与负载/队列语义（https://www.postgresql.org/docs/current/sql-notify.html）、`FOR UPDATE SKIP LOCKED`（https://www.postgresql.org/docs/current/sql-select.html#SQL-FOR-UPDATE-SHARE）、显式锁/事务级 advisory lock（https://www.postgresql.org/docs/current/explicit-locking.html#ADVISORY-LOCKS）、`pg_advisory_xact_lock`（https://www.postgresql.org/docs/current/functions-admin.html#FUNCTIONS-ADVISORY-LOCKS）；2026-12-26 核对。
- SQLite 3.54 文档：RETURNING 与事务（https://www.sqlite.org/lang_returning.html、https://www.sqlite.org/lang_transaction.html）、WAL（https://www.sqlite.org/wal.html）；`modernc.org/sqlite v1.64.0` 已由 ADR 0026 锁定。
- `github.com/jackc/pgx/v5 v5.14.0`：`pgxpool.Config().ConnConfig.Copy`、`pgx.ConnectConfig` 与 `Conn.WaitForNotification`（`go doc` 2026-12-26 核对，已由 ADR 0026 锁定版本）。
- Go 1.27 标准库 `context.WithCancelCause`/`context.Cause` 与 `time.AfterFunc`（用于任务自取消与租约到期看门狗）。
- [ADR 0007](./0007-postgres-leader-election.md)、[ADR 0008](./0008-sqlite-fail-closed.md)、[ADR 0009](./0009-outbox-and-listen-notify.md)、[ADR 0010](./0010-sse-cursor-and-reconnect.md)、[ADR 0015](./0015-task-queue-worker-lifecycle.md)、[非功能能力决策表](../specs/non-functional-decisions.md)、[API 契约规格](../specs/api-contract.md) 第 5.2 节。

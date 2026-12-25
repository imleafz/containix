# 非功能能力决策表（草案）

[English](../../en/specs/non-functional-decisions.md)

> 状态：**草案，待评审**（issue #30）。本文记录目标模式下的可执行决策，不表示任何能力已实现或已评审通过。实现进展：#44 已落地 NF-02/NF-04/NF-10 底座与 NF-03 SQLite fail-closed 运行期实现（`internal/events`/`internal/ha`/`internal/worker`，见 [ADR 0027](../adr/0027-outbox-events-and-worker-runtime.md)）；其余能力与下游领域仍按各自 issue 落地。
>
> 关系：产品范围见[产品规格](../spec.md)，功能面与兼容处置见[功能-页面-API 对齐矩阵](./feature-page-api-matrix.md)，架构概览见[系统架构](../architecture.md)，数据不变量见[数据模型](../data-model.md)，部署与运维见[部署](../deployment.md)/[运维](../operations.md)。决策依据与备选方案记录在 [ADR 0006–0015](../adr/README.md)；schema 表名/列名/索引已由 #31 定稿（见[数据模型](../data-model.md)），错误外壳/错误码全集由 #33 定稿（见 [API 契约规格](./api-contract.md)与 [ADR 0019](../adr/0019-api-contract-and-route-conventions.md)，草案，待评审），认证与限流档位数值由 #32 形成草案（待评审，见[安全基线](./security-baseline.md)与 [ADR 0016–0018](../adr/README.md)），配置项汇总由 #36/#38 落地。

## 1. 决策总表

| ID | 决策域 | 默认值与规则摘要 | 失败语义 | 验收与测试位置 | ADR |
| --- | --- | --- | --- | --- | --- |
| NF-01 | 多副本 / HA 拓扑 | 默认单进程 SQLite + `ROLE=all`；多副本使用 PostgreSQL + 共享 `STORAGE_DIR` + 内部转发面；API 副本无粘性会话；状态事实源在数据库 | SQLite 叠加任何 HA/多进程信号启动 fail-closed；PG 不可用或配置非法启动失败；运行期数据库故障返回 503/断开流，不降级到本地状态 | `U` `IT`：`internal/config` 启动矩阵单测、`internal/ha` 双副本集成（#78/#81）；`mise run test`、`mise run test-integration` | [0006](../adr/0006-multi-replica-ha.md) |
| NF-02 | PostgreSQL 选主与数据库租约 | 数据库租约表 + 递增 `term` 围栏；leader TTL 30s / 续约 10s；副本心跳 5s / 存活阈值 15s；仅 `worker`/`all` 参选 | 无领导者时单例维护暂停（不重复执行）；续约失败立即自围栏并停止副作用；选主不依赖 Redis/etcd/文件锁 | `U` `DB` `IT`：`internal/store` 租约 CAS 与过期接管、`internal/ha` 双副本故障转移；`mise run test`、`mise run test-integration` | [0007](../adr/0007-postgres-leader-election.md) |
| NF-03 | SQLite 单进程与 fail-closed | 仅允许 `DB_DRIVER=sqlite` + `ROLE=all` + 无 HA 信号；`DATA_DIR` 必须本地文件系统；独占锁文件阻止同目录第二进程；WAL + `busy_timeout=5000` + `synchronous=FULL` | 角色拆分、HA 信号、内部转发配置或第二进程启动 fail-closed（非零退出，不监听端口）；运行期不支持跨进程原语，不伪装成多副本 | `U`：`internal/config` 配置矩阵与锁冲突测试；`DB`：SQLite 临时文件库；`mise run test` | [0008](../adr/0008-sqlite-fail-closed.md) |
| NF-04 | 事务 Outbox 与 LISTEN/NOTIFY | 领域状态与 outbox 行同事务提交；全局单调 `seq`；PG `LISTEN/NOTIFY` 仅作提交后唤醒提示，轮询兜底（默认 2s）；SQLite 进程内广播；默认保留 24h | 写事务失败连带回滚事件；`NOTIFY` 失败不影响已提交业务，由轮询补齐；事件体超限（默认 64 KiB）拒绝；数据库不可用时不产生内存伪事件 | `U` `DB` `IT`：`internal/events` 事务原子性、LISTEN 断线重连、轮询兜底与保留水位；`mise run test`、`mise run test-integration` | [0009](../adr/0009-outbox-and-listen-notify.md) |
| NF-05 | SSE 游标与断线续传 | `/api/v1/events/stream` 的 `id:` 为不透明单调游标（当前编码为十进制 `seq`）；优先 `Last-Event-ID`，其次 `?cursor=`，否则从当前头开始；截断先发 `reset` | 未认证/越权 401/403 关闭；游标被保留策略截断或超前发 `reset` 并以当前头为新基线；数据库中断结束流由客户端重连；慢消费者（缓冲 256）断开重连 | `U` `DB` `IT` `E2E`：`internal/events` 游标/过滤/心跳/重连、浏览器活动中心断线恢复；`mise run test`、`mise run test-integration`、`mise run test-e2e` | [0010](../adr/0010-sse-cursor-and-reconnect.md) |
| NF-06 | Agent 归属租约、内部转发与排空 | `agent_ownership` 单节点单持有者；租约 TTL 30s / 续约 10s；内部端点 `/internal/*` 使用共享服务令牌；归属变更 `409 AGENT_OWNERSHIP_CONFLICT` 时刷新后至多重试一次；排空先停新操作、释放租约并关闭在途长连接 | 租约丢失/续约失败立即停止转发并关闭隧道；无存活归属/Agent 离线/内部转发不可达 fail-closed（`503 AGENT_UNAVAILABLE` 或 `503 INTERNAL_FORWARD_UNAVAILABLE` + `Retry-After`）；归属变更 `409 AGENT_OWNERSHIP_CONFLICT`；内部令牌缺失/非法 `401 UNAUTHENTICATED`；未启用/未配置内部转发或内部令牌时 `/internal/*` 返回 `404 NOT_FOUND`；已开始传输或副作用不确定时不重试；不直接回退直连 Agent | `U` `DB` `IT`：`internal/tunnel` 归属 CAS/单次重试/内部令牌、真实双副本+Agent 排空与故障转移（#78/#81）；`mise run test`、`mise run test-integration` | [0011](../adr/0011-agent-ownership-forwarding-drain.md) |
| NF-07 | 限流范围与失败语义 | 按副本本地内存令牌桶，不落库；认证/凭据类独立档位（默认 IP 20/min 突发 20、账号 10/min 突发 10），API 默认 300/min 突发 60，`utils/git-test` 固定 10/min；探针、SSE/WS/日志流、`/internal/*` 豁免 | 超限 `429 RATE_LIMIT_EXCEEDED` + `Retry-After`；限流器自身错误 fail-open 并记日志/指标；授权/认证仍 fail-closed；多副本不保证全局精确配额 | `U` `IT` `C`：`internal/httpx`/`internal/ratelimit` 桶算法、键组成、豁免与 429 测试；`mise run test`、`mise run test-integration` | [0012](../adr/0012-rate-limit-scope.md) |
| NF-08 | 审计哈希链与防篡改锚点 | 每副本启动生成独立链；行哈希 SHA-256 串联；锚点 HMAC-SHA256 + `key_id` 密钥轮换；leader 每 5 分钟或每 100 行封锚；保留清理先写签名 `prune` 标记再删行 | 强制审计写入失败则业务事务回滚（fail-closed）；未配置签名密钥 `enabled=false` 且校验 403 `FEATURE_DISABLED`；未知 `key_id` 校验失败；尾部整段删除与 HMAC 对称性为已知边界 | `U` `DB` `IT`：`internal/audit` 链/锚/裁剪/轮换测试、篡改检测集成；`mise run test`、`mise run test-integration` | [0013](../adr/0013-audit-hash-chain.md) |
| NF-09 | 共享存储与就绪写探测 | 默认 `STORAGE_DIR=<DATA_DIR>/storage`；HA 信号下必须显式配置绝对路径且不得与默认 `<DATA_DIR>/storage` 同路径；持久文件写临时文件+原子重命名后提交数据库引用；`/ready` 写探测缓存 5s | 可检测错配（HA/多进程 + 默认/相对路径）启动 fail-closed；目录不可写启动失败；运行期写探测失败 `/ready` 503；共享性无法进程内验证，依赖共享卷与运维配置 | `U` `IT`：`internal/storage` 路径判定/原子写/探测、`internal/config` fail-closed 组合；`mise run test`、`mise run test-integration` | [0014](../adr/0014-shared-storage.md) |
| NF-10 | 任务队列与 worker 生命周期 | 数据库任务表；状态 `queued/running/succeeded/failed/canceled`；PG `FOR UPDATE SKIP LOCKED` 认领，租约 60s / 心跳 20s；默认最多 3 次尝试、指数退避 2s 起封顶 5m；SQLite 单进程事务认领；仅 `worker`/`all` 消费任务 | 认领失败/数据库不可用不入本地队列；租约丢失围栏后旧 worker 不得写结果；关停先停认领，宽限 30s 内完成或回队；到期取消执行并在未达尝试上限时回队；至少一次交付，处理器必须幂等 | `U` `DB` `IT`：`internal/worker` 状态机/退避/围栏/排空、PG 并发认领与 SQLite 启动恢复；`mise run test`、`mise run test-integration` | [0015](../adr/0015-task-queue-worker-lifecycle.md) |

## 2. 公共配置与默认值

以下配置项名称与默认值由 #30 固定语义，#36/#38 汇总落地；若下游调整命名，必须保持语义与默认值并同步本文与 ADR。完整配置基线、校验规则与秘密注入见[部署、可观测性与外挂工具基线](./deployment-observability-baseline.md)（#36，草案待评审）。

| 配置 / 常量 | 默认值 | 约束与说明 |
| --- | --- | --- |
| `CONTAINIX_ROLE` | `all` | 取值 `api`、`worker`、`all`；非法值启动 fail-closed |
| `CONTAINIX_DB_DRIVER` | `sqlite` | 取值 `sqlite`、`postgres`；不自动降级/回退 |
| `CONTAINIX_DATABASE_URL` | 空 | `postgres` 必填；`sqlite` 时非空启动 fail-closed（避免歧义） |
| `CONTAINIX_DATA_DIR` | `.tmp/data`（生产建议 `/data`） | 本地数据目录：SQLite 数据库/WAL/锁文件与本地临时文件；SQLite 模式禁止网络文件系统 |
| `CONTAINIX_STORAGE_DIR` | `<DATA_DIR>/storage` | 共享文件根；HA 信号下必须显式设置为绝对路径且不得与默认 `<DATA_DIR>/storage` 同路径 |
| `CONTAINIX_HA_ENABLED` | `false` | 显式多进程/多副本声明；与 SQLite 组合启动 fail-closed |
| `CONTAINIX_INTERNAL_URL` | 空 | 本副本对等可达基址（`http(s)://host:port`，可含单个末尾 `/` 并规范化去除）；非空视为 HA 信号；`HA_ENABLED=true` 且角色为 `api`/`all` 时必填 |
| `CONTAINIX_INTERNAL_TOKEN` | 空 | 内部服务令牌（至少 32 字节随机值）；非空视为 HA 信号；HA 启用或存在内部转发时必填；为空时 `/internal/*` 返回 404 |
| `CONTAINIX_SHUTDOWN_TIMEOUT` | `30s` | HTTP 请求、worker 任务与流式连接的优雅排空上限 |
| `CONTAINIX_EVENT_RETENTION` | `24h` | 事件 outbox 保留窗口；允许范围 1h..7d；非法值启动 fail-closed |
| `/ready` 写探测缓存 | `5s` | 探测超时 2s；失败返回 503 且不泄露宿主绝对路径 |
| 副本心跳 | 每 `5s`，存活阈值 `15s` | `replicas` 表，基于数据库时间（SQLite 单进程用本地时钟） |
| Leader 租约 | TTL `30s`，续约 `10s` | 仅 `worker`/`all` 参选 |
| Agent 归属租约 | TTL `30s`，续约 `10s` | `agent_ownership`，单节点单持有者 |
| 任务租约 | TTL `60s`，心跳 `20s` | 续约失败或到达本地租约期限即自取消；最多 3 次尝试 |
| 任务退避 | 基数 `2s`，指数 ×2，封顶 `5m`，±20% 抖动 | 仅可重试错误回队；永久错误直接终态失败 |
| SSE 心跳 / 重连提示 | `: ping` 每 `15s`；`retry: 3000` | 心跳注释不推进游标 |
| SSE 授权重校验 | 每 `15s` 心跳时，最迟不超过 `30s` | 会话/权限失效先发 `reset`（`auth_changed`）再关闭 |
| Outbox 轮询兜底 | `2s`（PG）；SQLite 进程内即时广播 | LISTEN 建连后退避重连 `1s..30s` |
| 事件负载上限 | `64 KiB` | 超限拒绝写入，丢弃大对象改为引用 ID |
| 审计封锚 | 每 `5 分钟` 或每链 `100 行`，以先到者为准 | 关停让位前封锚；签名密钥至少 32 字节，未配置则禁用 |
| 限流默认档位 | 认证 IP `20/min` 突发 `20`；认证账号 `10/min` 突发 `10`；API 默认 `300/min` 突发 `60`；`POST /api/v1/utils/git-test` `10/min` 突发 `10` | 由 #32 形成草案（待评审）复核保持上述数值并补充两阶段顺序、认证端点集合与计费维度（见[安全基线](./security-baseline.md)第 9 节）；范围、豁免、本地作用域与失败语义不可改变；调整须同步安全基线、本文与 ADR 0012 |

**HA / 多进程信号**定义：`CONTAINIX_HA_ENABLED=true`，或 `CONTAINIX_INTERNAL_URL` 非空，或 `CONTAINIX_INTERNAL_TOKEN` 非空，或 `CONTAINIX_ROLE` 为 `api`/`worker`（即拆分进程）。任一条件成立即触发 ADR 0006/0008/0014 的 fail-closed 判定。单副本角色拆分的唯一例外：`ROLE=api`/`worker` 且 `HA_ENABLED=false`、`INTERNAL_URL`/`INTERNAL_TOKEN` 均为空时允许单 `api` + 单 `worker` 启动（仍要求 PostgreSQL、显式非默认绝对 `STORAGE_DIR` 与密钥环；`/internal/*` 返回 404、不内部转发）；多副本必须 `HA_ENABLED=true`，详见部署基线 §2.1/§3.3。

## 3. 各域可执行规格

### 3.1 NF-01 多副本与高可用拓扑

- 默认形态是单进程、SQLite、`ROLE=all`、本地数据目录与默认存储目录；不承诺 HA。
- 多副本形态必须是 PostgreSQL + `CONTAINIX_HA_ENABLED=true` + 共享 `STORAGE_DIR` + 内部转发令牌；`api` 副本无粘性会话，可在任意副本处理请求。
- 角色语义：`api` 仅提供 HTTP 入口（页面、JSON API、SSE/WS、Agent 隧道、`/internal/*`），不认领后台任务、不参选 leader；`worker` 不提供用户 HTTP 入口（管理/健康监听由 #36 定稿），消费任务并参选 leader；`all` 兼具两者。
- 事实源仅为数据库与共享存储；进程内缓存只能作为有界、非权威优化；跨副本缓存失效由 outbox 提示或短 TTL 保证。
- 故障转移目标：API 副本丢失后客户端重连任意副本；SSE 按游标续传；Agent 在租约释放或过期后重连；worker 任务在租约过期后回收；leader 单例维护在租约 TTL 内接管。
- 拓扑与行为边界：不引入 Redis/etcd/消息队列等新依赖；多副本精确全局限流由入口反向代理承担（见 ADR 0012）。

### 3.2 NF-02 PostgreSQL 选主与数据库租约

- 使用数据库租约表（`leader_leases`，列名见[数据模型](../data-model.md)）与递增 `term` 围栏；获取/续约/释放均以 `(name, holder_id, term)` 条件更新原子完成。
- 默认 TTL 30s、续约 10s；只有 `worker`/`all` 且心跳存活（未过期且未 `draining`/`left`）的副本参选。
- 领导者职责：单例维护任务（例如事件/任务保留清理、过期副本 GC、审计周期性封锚、任务租约回收）；单例副作用必须携带/校验 `term` 或幂等，续约失败立即停止。
- 无领导者时维护暂停并记录指标/日志，宁可暂停不重复执行；不通过文件锁、进程内标志或外部协调服务选主。
- SQLite 单进程模式由当前进程充当唯一维护者，不创建/竞争多副本租约；存在 HA 信号时启动 fail-closed。

### 3.3 NF-03 SQLite 单进程与 fail-closed

- 启动校验顺序：角色必须为 `all`；不得存在任何 HA/多进程信号；`CONTAINIX_DATABASE_URL` 必须为空；获取 `<DATA_DIR>/containix.lock` 独占锁（`LOCK_EX|LOCK_NB`）失败即退出；确保数据目录存在。
- 数据库打开后必须确认 `journal_mode=WAL` 返回 `wal`，否则 fail-closed；设置 `busy_timeout=5000`、`foreign_keys=ON`、`synchronous=FULL`；写事务尽量短，读改写使用 `BEGIN IMMEDIATE` 避免升级死锁。
- `DATA_DIR` 必须位于本地文件系统；WAL 不支持网络文件系统，文档与部署检查必须明示。
- 单进程语义：outbox 使用进程内广播（行仍持久化以支持 SSE 重放与重启恢复）；任务使用单进程事务认领；leader 即本进程；`/internal/*` 返回 404。
- 启动时清理/接管上一进程遗留的单进程租约（`agent_ownership`、任务 `running` 行等由本进程拥有的租约按规则回收，详见 ADR 0011/0015）；不得把上一实例的租约当作其他活跃副本。
- 任何运行期路径若需要跨进程原语（转发到对等副本、分布式限流等）必须返回明确错误或被配置禁用，禁止静默降级为“尽力多副本”。

### 3.4 NF-04 事务 Outbox 与 LISTEN/NOTIFY

- 领域状态变更与 outbox 行写入同一数据库事务；事务回滚时事件不存在；提交后事件立即可被轮询读取。
- outbox 行至少含：全局单调 `seq`（允许事务回滚造成空洞）、UUIDv7 `id`、主题/类型、可选 `env_id` 预筛选提示、已脱敏 JSON 负载、创建时间、过期时间；负载上限 64 KiB，禁止包含密钥/明文凭据。
- 事件负载中的权限过滤提示不构成授权事实；投递时按用户/连接当前数据库事实过滤（环境可见性 + 对象归属）。
- PostgreSQL：突变提交后尽力发送 `pg_notify('containix_events', '<seq>')`（或等价短连接/独立事务）；通知仅为唤醒提示，不参与业务事务提交成败；每副本专用 LISTEN 连接，断线 1s..30s 指数退避重连；无论是否收到通知，每 2s 轮询兜底。
- SQLite：提交后在进程内广播唤醒订阅者；仍从 outbox 按 `seq` 读取事件以支持重放与游标语义。
- 保留清理：默认保留 24h（`CONTAINIX_EVENT_RETENTION`）；清理事务删除过期行并单调推进 `pruned_through_seq` 水位；SSE 据此判断游标是否被截断。
- 审计转发与通知投递各自使用独立 outbox/投递表（AUD-03/NTF-02），与事件 outbox 解耦，避免慢消费者/重试阻塞事件流或审计主路径。
- 至少一次投递：消费者按事件 `id`/`seq` 幂等去重；慢订阅者缓冲默认 256 条，溢出断开并依赖游标重连。

### 3.5 NF-05 SSE 游标与断线续传

- 可续传事件流为 `/api/v1/events/stream`（JSON 事件与 HTML 片段流共用游标与 `id:` 语义；HTML 片段表示、帧格式与 `reset` 前端呈现见 [Web UI 工程规范](./web-ui-conventions.md) 3.6 与 ADR 0020，草案待评审，由 #45/#47/#151 落地）。容器/Pod 日志、exec、Docker 事件等数据面流是实时流，不复用 outbox 游标，断线重连不补发丢失字节。
- 游标是对客户端不透明的字符串；当前编码为 outbox 全局 `seq` 的十进制文本；每个数据事件必须设置 SSE `id:` 为该游标。
- 建立连接时游标来源优先级：`Last-Event-ID` 请求头（非空）> `?cursor=` 查询参数 > 无游标（从当前 outbox 头开始，不重放历史）；格式非法返回 400。
- 续传判定以 `pruned_through_seq` 水位为准：
  - 游标 `< pruned_through_seq`：历史已被清理，先发送 `event: reset`（`reason=cursor_expired`，携带 `oldest_retained` 与 `latest`），并以当前头为新基线继续；客户端必须清空本地增量状态并重新拉取权威快照。
  - 游标 `> latest`：发送 `reset`（`reason=cursor_ahead`），以 `latest` 为新基线。
  - 其他合法游标：按 `seq > cursor` 升序补发授权范围内事件，再无缝切换到实时尾随；补发与实时交接按最后已发 `seq` 去重，单连接内不重复、不跳号（数据库空洞除外）。
- `reset` 事件本身也携带新基线的 `id:`，使浏览器更新 `lastEventId`；心跳为注释行 `: ping`，不推进游标；流起始发送 `retry: 3000`。
- 鉴权与授权：建连前完成认证/授权（失败直接 401/403，不建立事件流）；事件逐条按当前数据库事实过滤；连接存活期间在每个心跳周期（15s，最迟 30s）重新校验会话与权限，失效时发送 `reset`（`reason=auth_changed`）并关闭连接，不再投递后续事件。
- 背压：每连接有界队列默认 256 事件；溢出关闭连接而不跳过事件，客户端用最后游标重连；不得静默丢弃后再从任意点继续。
- 保留窗口外无法补拉；客户端收到 `reset` 或重连后须能重新获取页面/API 快照。

### 3.6 NF-06 Agent 归属租约、内部转发与排空

- `agent_ownership` 以节点为键，记录持有者副本、租约标识/围栏、获取/续约/到期时间；同一节点同一时刻至多一个有效持有者。默认 TTL 30s、续约 10s。
- Agent 隧道只在持有租约的 `api`/`all` 副本上建立与保持；租约在连接期间持续续约。新连接遇到未过期租约时不得抢占，返回稳定冲突响应（`409 AGENT_OWNERSHIP_CONFLICT` 或 `503 AGENT_UNAVAILABLE` + `Retry-After`，由 [ADR 0019](../adr/0019-api-contract-and-route-conventions.md) 定稿），Agent 退避重试；持有副本标记 `draining`/`left` 或租约过期后可被接管。
- 续约失败、围栏不匹配或副本失去数据库连接时，持有者必须立即自围栏：停止新转发、取消在途代理操作并关闭隧道；不得继续以旧租约提供服务。
- 副本登记（`replicas`）记录实例 ID、角色、`internal_url` 与心跳状态；每个副本每 5s 心跳，15s 未更新视为失联。归属路由只选择存活且 `state=active` 的持有者。
- 内部转发：入口副本完成原始请求的认证、授权与审计记录；若 Agent 隧道在另一存活副本，则通过该副本的 `internal_url` 调用 `/internal/*` 转发并在请求上下文/请求 ID 中透传身份与分析信息；转发跳只信任内部令牌并执行传输，不重复用户授权或重复写用户审计。内部转发路由清单、流帧（DATA/FIN/RESET）与流式/半关闭细节见 [Agent 与隧道协议 v1](./agent-tunnel-protocol-v1.md) 第 10 节（草案，待评审）。
- 内部令牌：`/internal/*` 使用 `CONTAINIX_INTERNAL_TOKEN` 校验（常量时间比较、不得记日志），请求头为 `X-Containix-Internal-Token`（[ADR 0019](../adr/0019-api-contract-and-route-conventions.md)）；未启用内部转发时 `/internal/*` 返回 404；HA 启用或配置了内部转发却缺少/过短令牌启动 fail-closed；非法/缺失令牌返回 `401 UNAUTHENTICATED`。
- 归属变更重试：持有者发现自身不再持有租约时，在执行副作用前返回 `409 AGENT_OWNERSHIP_CONFLICT`；入口副本从数据库刷新归属后至多重试一次，且仅限尚未发送请求体/尚未产生副作用、或明确连接前失败的情形。已开始流式传输或结果不确定时不得重试，返回 503 `INTERNAL_FORWARD_UNAVAILABLE`（或 `AGENT_UNAVAILABLE`）+ `Retry-After` 稳定错误码由客户端决定重试。
- 无存活归属、Agent 离线或内部转发不可达：fail-closed 返回 `503 AGENT_UNAVAILABLE` 或 `503 INTERNAL_FORWARD_UNAVAILABLE` + `Retry-After`（由 [ADR 0019](../adr/0019-api-contract-and-route-conventions.md) 定稿），禁止绕过租约直连 Agent 或回退旧归属。
- 排空（SIGINT/SIGTERM）：1s 内将副本标记 `draining` 并停止接受新用户连接/新内部转发；释放 leader 租约（若持有）；停止认领新任务；关闭 SSE/WS/日志等长连接；停止新隧道操作并关闭本副本 Agent 隧道、在关闭后释放归属租约（Agent 尽快重连健康副本）；等待非隧道在途请求与 worker 任务至 `CONTAINIX_SHUTDOWN_TIMEOUT`（默认 30s），到期强制取消并退出；数据库不可用时本地关闭并依赖租约 TTL 过期。
- 异常退出：心跳与租约按各自 TTL 过期，leader 接管，Agent 重新连接取得租约，SSE 客户端重连续传，任务回收；不要求人工介入。

### 3.7 NF-07 限流范围与失败语义

- 计数位置：每副本进程内内存令牌桶，不写数据库、不依赖跨副本协调；进程重启清零；多副本全局实际额度约为单副本配置 × 活跃副本数（存在时间窗偏差），需要精确全局配额时在入口反向代理/网关叠加。不得为此引入 Redis/etcd/PostgreSQL 计数表。
- 计数范围与两阶段顺序（与 ADR 0012 及[安全基线](./security-baseline.md)第 9 节一致）：
  - **阶段一（预认证）**：读取完整请求体与凭证校验前先按客户端 IP 兜底限流（认证端点用认证 IP 档、API 路由用 API 默认档、工具端点用工具档）。认证/凭据类端点（Web 与 API 的登录/注册/MFA 校验/TOTP 校验与启停/自助改密/SSO 回调与兑换等；v0.1.0 无公开自助密码重置）按客户端 IP 与目标账号/标识两个维度计数（默认 20/min 突发 20 与 10/min 突发 10）；公开认证端点以 64 KiB 上限有界读取/解析，仅对通过 UTF-8/长度/格式校验的标识（归一化邮箱 ≤254 字节或已有用户 ID）检查账号档；缺省/超长/非 UTF-8/非法格式标识不建账号桶，由输入校验返回 400/413/422 且已消耗 IP 桶；合法格式未知账号照常计数（不枚举）；需查表的标识在有界查找后、凭证/TOTP 校验前检查账号档，查找失败仅受 IP 档约束；有会话的凭据端点（如已认证用户改密、TOTP 启停）可在会话认证后、口令/TOTP 校验前补查账号档（账号键取会话用户 ID 哈希），仍属阶段一。
  - **阶段二（认证后、授权前）**：所有非认证/凭据类的 `/api/v1` 非豁免路由使用 API 默认档位，按已认证主体（会话/API Key ID）计数；认证/凭据类端点只使用阶段一认证 IP/账号档，不再叠加 API 默认档；未认证 API 仅受阶段一 IP 兜底约束，已认证请求同时受阶段一 IP 兜底与阶段二主体档约束（默认 300/min 突发 60）。
  - `POST /api/v1/utils/git-test` 使用固定档位 10/min 突发 10（TOOL-01）：阶段一 IP 兜底，阶段二认证后按主体计数。
  - 豁免不计入：`/health`、`/ready`、`/metrics`、`/internal/*`、SSE/WS 与日志流端点（升级/建连与消息均不计入）；Web 只读页面与静态资源不由应用层限流器计数。
- 键与内存：使用主体 ID/哈希或经可信代理解析的客户端 IP，禁止将明文 API Key/token 作为键；桶空闲 10 分钟过期，单副本上限 10 万桶，超限按 LRU 淘汰并记录指标。
- 响应：超限返回 `429`，稳定错误码 `RATE_LIMIT_EXCEEDED`，必须带整数秒 `Retry-After`（≥1）；限流拒绝不写审计日志（防止审计洪泛），仅记结构化日志与指标；认证失败仍按 AUD-01 审计。
- 失败语义：限流器为 DoS 缓解而非授权边界；其内部故障（状态异常/容量淘汰失败等）fail-open 并记录 warning/指标，请求继续走认证/授权（仍 fail-closed）；超限请求本身按 429 拒绝（fail-closed）。
- 数值档位由 #32 形成草案（待评审）复核保持默认（认证 IP 20/min 突发 20、账号 10/min 突发 10、API 300/min 突发 60、工具端点 10/min 突发 10），并补充两阶段顺序、认证端点集合与账号维度键；范围、豁免、本地作用域与失败语义不得改变；调整必须同步[安全基线](./security-baseline.md)、本文与 ADR 0012。

### 3.8 NF-08 审计哈希链与防篡改锚点

- 链模型：每个服务器实例启动时注册一条独立审计链（`chain_id`），在链内按 `chain_seq` 从 1 递增追加；字段至少含 `chain_id`、`chain_seq`、`prev_hash`、`row_hash`；行哈希为 SHA-256 对规范序列化行内容与 `prev_hash` 的串联；创世前驱为全零哈希。每副本单写者保证链内串行。
- 锚点：leader 周期性为各链未封段生成锚点，默认每 5 分钟或每链 100 行（先到者），锚点覆盖连续 `from_seq..to_seq` 并记录 `head_hash`、`key_id`、HMAC-SHA256 `mac` 以及前一个锚点的 MAC（用于发现锚点删除/重排）；关停让位前封锚。
- 密钥与轮换：签名密钥来自 `CONTAINIX_KEYRING_FILE` 的 `audit_anchor` 用途密钥（格式/状态/两阶段轮换与 CryptoSuite 接缝见[密码套件、私有装配与密钥环规格](./crypto-suite-and-keyring.md)与 [ADR 0025](../adr/0025-crypto-suite-private-assembly-and-key-rotation.md)，草案待评审），至少 32 字节随机密钥；HMAC 算法由密钥环条目 `alg` 决定（公开标准 profile 为 HMAC-SHA256），输入包含 `key_id` 且使用 `primary` 主用密钥；`secondary` 旧密钥保留用于校验历史锚点（不重签）；`retired`/未知 `key_id` 的锚点校验结果为失败/不可验证（不得当作通过）；密钥永不出现在日志/接口/审计行。未配置签名密钥（密钥环缺失或无 `audit_anchor` 用途）：不写锚点、`GET /audit/attestation` 返回 `enabled=false`、`POST /audit/attestation/verify` 返回 403 `FEATURE_DISABLED`。
- 保留期删除：清理事务必须为被删段写入签名 `kind=prune` 标记（记录链、删除到的序号与边界哈希）并推进链的已裁剪水位，再删除过期审计行；校验时被 `prune` 覆盖的缺口视为合法删除。清理只允许单例执行（leader 或任务队列租约），并写 `audit.retention_applied` 强制审计。
- 校验接口：`GET /audit/attestation` 返回启用状态、活跃/历史 `key_id`（仅标识）、各链摘要（首尾序号、已封锚、已裁剪、未封尾长度）与已知限制；`POST /audit/attestation/verify` 校验保留范围内行哈希、链序、锚点 MAC 与连续覆盖、`prune` 标记；默认校验全部保留数据，范围参数由 #66 在 [ADR 0019](../adr/0019-api-contract-and-route-conventions.md)/API 契约规格内定稿并在 OpenAPI 声明；返回 `valid`、逐链结果与首个失败位置（不泄露敏感值）。
- 写入失败语义：变更类操作的审计行必须与业务变更同事务写入，失败则整个事务回滚（fail-closed）；认证/拒绝等独立安全事件同步写入，写入失败返回 503 并记错误日志，不得静默成功。
- 已知边界：本地锚点可发现行篡改、缺行、断链、锚点缺失/乱序；无法发现整段尾部（未封尾或其锚点一并）删除；HMAC 为对称认证，能验签者也能伪造，第三方独立验签/外部只追加见证需另立 ADR。

### 3.9 NF-09 共享存储

- 存放在 `STORAGE_DIR` 的对象是需被任一副本读取的持久文件产物（品牌 Logo/登录背景、头像、审计导出产物及跨副本任务附件等）；数据库元数据保存相对对象键，不保存宿主绝对路径。
- 默认值 `<DATA_DIR>/storage` 仅单进程形态可用。存在 HA/多进程信号时：`STORAGE_DIR` 必须显式配置为绝对路径且不得与默认 `<DATA_DIR>/storage` 同路径（按绝对化/清理后比较）；未配置、相对路径或与默认同路径均启动 fail-closed。显式配置其他路径时，共享性无法进程内验证，依赖运维提供共享卷（如 NFS/PVC RWX）与 `/ready` 写探测。
- 启动时验证存储目录可创建且可写，失败 fail-closed 退出（不监听）；`DATA_DIR` 保持本地文件系统，SQLite 数据库/WAL/lock 不得放在共享/网络文件系统上。
- 写入顺序：唯一对象键写入同目录临时文件 → fsync → 原子 `rename` → 数据库事务提交引用；数据库提交失败时尽力删除孤儿文件；读取按数据库引用定位，缺失文件返回稳定 404/错误并记录日志（公开品牌读取不得泄露路径）。并发上传使用唯一键，避免互相覆盖。
- `/ready` 写探测：在 `STORAGE_DIR` 写入唯一探测文件、fsync、读回校验并删除；超时 2s，结果缓存 5s；失败返回 503 且响应不泄露内部路径；`/health` 保持仅存活检查（200）。
- 失败语义：可检测错配/不可写 fail-closed；运行期写探测失败拒绝就绪（503）；共享性不可检测错配属于已文档化风险，不声称进程内可证明，由部署检查与运维流程覆盖。
- 备份：数据库与 `STORAGE_DIR` 必须配套备份/恢复；SQLite 需停服并连同 WAL/锁文件一起复制数据目录；PostgreSQL 使用原生备份并同步备份共享存储。

### 3.10 NF-10 任务队列与 worker 生命周期

- 任务持久化在数据库任务表（`tasks`，列定义见[数据模型](../data-model.md)）；状态 `queued → running → succeeded | failed | canceled`，未认领的 `queued` 可直接转为 `canceled`；终态不可逆；失败可重试时回到 `queued` 并累计尝试次数；默认最多 3 次尝试（含首次），退避基数 2s、指数 ×2、封顶 5m、±20% 抖动；永久错误直接 `failed`。
- 入队：任务创建与触发它的领域状态变更同事务提交；失败则整体回滚（fail-closed）；支持可选唯一幂等键（`Idempotency-Key` 语义见 [ADR 0019](../adr/0019-api-contract-and-route-conventions.md)/API 契约规格，重复入队返回已有任务快照并带 `Idempotent-Replayed: true`）；不落本地内存队列。
- 认领与围栏：PostgreSQL 在短事务内 `SELECT ... FOR UPDATE SKIP LOCKED` 认领就绪任务，写入持有者、`lease_id`（围栏）、`lease_expires_at=now+60s` 并 `attempts=attempts+1`；运行期间每 20s 心跳续约；所有进度/结果/状态更新必须带 `(id, lease_owner, lease_id)` 条件，旧持有者更新影响 0 行即失败并停止。worker 到达本地租约期限未续约必须自取消上下文。
- SQLite 单进程：`BEGIN IMMEDIATE` + 进程内互斥认领，无 `SKIP LOCKED`；启动时回收本数据目录上一实例遗留的 `running` 行（尝试次数已计，未达上限回队，否则 `failed`，错误码如 `worker_crash`）；单进程锁保证无并发所有者。
- 恢复与回收：leader 每 10s（及启动时）回收租约过期的 `running` 任务：未达最大尝试次数回队、否则 `failed`（如 `lease_expired`）；回收使用条件更新避免并发重复。
- 取消：未认领的 `queued` 任务可由用户取消直接置为 `canceled`；运行中任务由用户取消写入取消请求标记，worker 在心跳/检查点观察并协作取消，最终 `canceled`；不响应取消的操作在下一个检查点停止；关停导致的取消不是用户取消，应回队（未达上限时）。
- Worker 生命周期：仅 `worker`/`all` 认领任务；启动注册副本心跳；收到 SIGINT/SIGTERM 立即停止认领新任务并标记 `draining`，保持运行中心跳直至完成或 `CONTAINIX_SHUTDOWN_TIMEOUT`（默认 30s）；宽限期到期取消执行，并在未达尝试上限时回队、释放租约；进程强制退出由租约过期兜底。Leader/单例维护职责按 ADR 0007 执行，`api` 不执行任务。
- 交付语义：至少一次；处理器必须幂等或可检查点续作；进度与终态事件通过 outbox 同事务写入（活动中心）；终态任务默认保留 7 天后清理（保留规则可由领域覆盖）。
- 失败语义：数据库不可用时不认领、不入本地队列，按退避重连；入队失败向调用方返回错误；租约丢失后旧 worker 不得写入状态/结果；取消/失败不得伪造成功终态。

## 4. 验收方式与测试位置

| 代码 | 含义 | mise 任务 | 计划测试位置（下游 issue 落地） |
| --- | --- | --- | --- |
| `U` | 单元/规格测试：配置矩阵、状态机、令牌桶、哈希链、游标判定、围栏逻辑 | `mise run test` | `internal/config`、`internal/ha`、`internal/events`、`internal/worker`、`internal/tunnel`（含 `internal/tunnel/protocol` 协议常量/帧编解码规格测试）、`internal/audit`、`internal/httpx`、`internal/storage` |
| `DB` | 双方言存储测试：SQLite 临时文件库 + PostgreSQL；schema 初始化/指纹/约束（#40 已落地），租约 CAS、SKIP LOCKED、outbox 轮询与水位、审计链（#44 后续补充） | `mise run test`（PostgreSQL 用例按 `mise run db-up` 启动并导出 `CONTAINIX_TEST_POSTGRES_DSN`，由 #40/#47 提供隔离） | `internal/store` 双方言测试（`internal/schemashape` 形状/指纹） |
| `IT` | 集成测试：双副本 Server + 真实 Agent、LISTEN 断线与重连、排空/故障转移、共享存储写探测 | `mise run test-integration`（#47/#81 落地） | `internal/ha`、`internal/tunnel`、`internal/events`、`internal/worker` 集成测试 |
| `E2E` | 关键浏览器流程：活动中心 SSE 断线恢复、`reset` 后刷新、终端/日志流断连提示 | `mise run test-e2e`（依赖 #47/#151） | `e2e/` |
| `C` | 文档/契约检查：双语镜像、索引、语言切换与链接；限流错误码/枚举一致性 | `mise run docs-check`、`mise run verify` | `tools/docscheck`、契约/路由注册表测试（#33/#43） |

各 NF 的最低验收断言：

- NF-01/NF-03/NF-09：配置组合矩阵（SQLite × 角色/HA/内部/存储路径）启动成功/失败表驱动测试；`STORAGE_DIR` 探测失败 `/ready` 503；不可写目录启动失败。
- NF-02：双副本并发获取同一租约仅一胜；过期/释放后另一副本在 TTL 内接管；续约丢弃时旧 leader 停止维护；`term` 递增。
- NF-04：事务回滚无事件；提交后本地/跨副本在轮询间隔内可见；LISTEN 断开后靠轮询继续；清理推进水位且不影响未过期游标补拉。
- NF-05：无游标从当前头开始；合法游标补发不漏不重；游标低于水位发 `reset` 后新基线；损坏游标 400；授权撤销 30s 内断流；慢消费者溢出断开可重连续传。
- NF-06：同一节点两个副本竞争仅一个持有；归属变更返回 `409 AGENT_OWNERSHIP_CONFLICT` 后至多一次刷新重试且仅在未产生副作用时；内部令牌缺失/非法 `401 UNAUTHENTICATED`、未启用/未配置 `404 NOT_FOUND`；无存活归属/Agent 离线/内部转发不可达 `503 AGENT_UNAVAILABLE`/`INTERNAL_FORWARD_UNAVAILABLE` + `Retry-After`；排空释放租约并在途请求受宽限；旧持有者续约失败关闭隧道。
- NF-07：各档位超限返回 429 + `Retry-After`；豁免路径不计数；不同副本独立计数（证明本地作用域）；限流器错误 fail-open 但认证/授权照常拒绝。
- NF-08：篡改行/删除行/断链/锚点 MAC 错误/锚点缺口均检出；合法 `prune` 不计篡改；未配置密钥 `enabled=false` 与 403；轮换后旧 `key_id` 锚点可验、未知 `key_id` 失败。
- NF-10：并发认领无双领；租约过期回收；旧 `lease_id` 更新被拒；取消与关停回队语义；启动恢复 SQLite 遗留 `running`；退避抖动边界。

## 5. 一致性与未决项

- 与既有 ADR 一致：ADR 0001 的 Go 1.27/单模块/标准库优先决定不引入 Redis/etcd/消息队列；ADR 0002 决定 schema 仍为单初始 DDL（表列已由 #31 定稿并见[数据模型](../data-model.md)，本文只固定行为不变量）；ADR 0003 决定路由与契约边界；ADR 0004 决定服务端会话与 SSE/WS 重校验；ADR 0005 决定依赖锁定与 CI 门禁。
- 与 #29 矩阵一致：SQLite 仅单进程 `ROLE=all`、共享存储默认路径 fail-closed、限流按副本本地、审计防篡改边界、Agent 代理纵深防御等均按矩阵第 5.3 节落实，并把“限流按副本本地（候选）”转为已决策。
- 未决项（由下游定稿，本文给出约束）：
  - schema 执行级初始化、Store 双方言驱动、SQLite 临时文件库与结构指纹已由 #40 落地（[ADR 0026](../adr/0026-store-dual-dialect-drivers-and-schema-fingerprint.md)，草案待评审）；v1.0.0 前迁移框架与升级测试由 #160–#162 承接；服务层跨表环境一致性与最后 owner 校验由下游 service 测试承接（#99/#100/#101/#140/#125/#129）。
  - 错误外壳、错误码全集与分页/并发/幂等约定已由 #33 文档化为草案（待评审）：见 [API 契约规格](./api-contract.md)与 [ADR 0019](../adr/0019-api-contract-and-route-conventions.md)，实现由 #39/#43/#62 承接；配置项命名汇总与 `.env.example`（#36/#38）。（认证、授权与安全基线由 #32 形成草案（待评审）：见[安全基线](./security-baseline.md)与 ADR 0016–0018。）
  - 审计签名密钥配置、密钥环/轮换接口与 CryptoSuite 接缝已由 #37 形成草案（[ADR 0025](../adr/0025-crypto-suite-private-assembly-and-key-rotation.md) 与[密码套件、私有装配与密钥环规格](./crypto-suite-and-keyring.md)，待评审），标准实现/加载/轮换引擎已由 #41 落地（Go 1.27 标准库，无新增外部依赖；业务字段/锚点/游标衔接仍由下游承接）；审计校验范围参数与实现（#66 在 #33 契约内定稿）。
  - 内部转发令牌头名已由 #33 定为 `X-Containix-Internal-Token`；内部转发路由清单/流式细节与 Agent 隧道承载协议已由 #35 形成草案（见 [Agent 与隧道协议 v1](./agent-tunnel-protocol-v1.md) 第 10 节与 ADR 0021/0022，待评审），实现由 #75/#76/#78 承接。
  - SSE HTML 片段流格式、`reset` 的前端呈现与测试夹具已由 #34 形成草案（[Web UI 工程规范](./web-ui-conventions.md) 3.6、ADR 0020，待评审），实现与测试由 #45/#47/#151 落地。
- 风险：
  - 多副本限流非全局精确，存在副本数倍额度与时间窗偏差。
  - 租约/TTL 机制下故障转移存在最长约 TTL（30s/60s）窗口；分区期间可能出现短暂重复执行，依赖围栏与幂等收敛。
  - 共享存储共享性无法进程内证明，错配只能靠部署规范与写探测缓解。
  - 本地审计锚点无法防尾部整段删除，HMAC 对称性限制第三方独立验签。
  - SQLite 无 HA，单机故障需停服恢复；无 `worker`/`all` 进程时后台任务与 leader 维护不会执行。

## 6. 来源

- SQLite WAL 与网络文件系统/单写者约束：https://www.sqlite.org/wal.html
- SQLite 事务与 `BEGIN IMMEDIATE`：https://www.sqlite.org/lang_transaction.html
- SQLite PRAGMA（`busy_timeout`、`synchronous`、`journal_mode`）：https://www.sqlite.org/pragma.html
- PostgreSQL `LISTEN`：https://www.postgresql.org/docs/current/sql-listen.html
- PostgreSQL `NOTIFY`（事务提交后投递、去重、8000 字节默认负载上限、队列行为）：https://www.postgresql.org/docs/current/sql-notify.html
- PostgreSQL `SELECT ... FOR UPDATE SKIP LOCKED`：https://www.postgresql.org/docs/current/sql-select.html#SQL-FOR-UPDATE-SHARE
- PostgreSQL 显式锁与 advisory locks（评估后未作为选主事实源）：https://www.postgresql.org/docs/current/explicit-locking.html
- WHATWG HTML Server-sent events（`Last-Event-ID`、`id`/`retry`、15 秒注释建议）：https://html.spec.whatwg.org/multipage/server-sent-events.html
- RFC 2104 HMAC：https://www.rfc-editor.org/rfc/rfc2104.html
- CryptoSuite/密钥环/审计锚点密钥：[ADR 0025](../adr/0025-crypto-suite-private-assembly-and-key-rotation.md)、[密码套件、私有装配与密钥环规格](./crypto-suite-and-keyring.md)、[ADR 0013](../adr/0013-audit-hash-chain.md)（草案，待评审）。
- OWASP Logging Cheat Sheet：https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html

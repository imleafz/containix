# ADR 0011：Agent 归属租约、内部转发与排空

[English](../../en/adr/0011-agent-ownership-forwarding-drain.md)

> 状态：草案（待评审）

## 背景

Agent 只出站并维持到控制面的长隧道；多副本下隧道只存在于某个 `api`/`all` 副本的内存中。任意副本收到需要该 Agent 的请求时，必须安全定位持有者并转发，同时避免双持有者、断线泄漏和关停丢请求。矩阵要求 SQLite 在需要跨进程原语时 fail-closed，并明确“归属变更单次刷新重试”与排空释放。

## 决策

- 归属租约落在 `agent_ownership` 表（列名由 #31 定稿），以节点为键记录 `owner_id`、租约标识/围栏、获取/续约/到期时间；同一节点同一时刻至多一个有效持有者。默认 TTL 30s、续约 10s。
- 隧道只在持有租约的 `api`/`all` 副本建立与保持并持续续约；新建连接遇到未过期租约不得抢占，返回稳定冲突响应（`409 AGENT_OWNERSHIP_CONFLICT` 或 `503 AGENT_UNAVAILABLE` + `Retry-After` + `503 INTERNAL_FORWARD_UNAVAILABLE` + `Retry-After`，[ADR 0019](./0019-api-contract-and-route-conventions.md) 定稿），Agent 退避重试；持有者过渡到 `draining`/`left` 或租约过期后方可接管。
- 续约失败、围栏不匹配或失去数据库连接时立即自围栏：停止新转发、取消在途代理操作、关闭隧道；不得继续以旧租约提供服务。
- 副本登记 `replicas` 记录实例 ID、角色、`internal_url`、心跳状态；每 5s 心跳，15s 视为失联；路由只选择存活且 `active` 的持有者。
- 内部转发：入口副本完成认证、授权与用户审计；隧道在另一存活副本时，按登记表 `internal_url` 调用 `/internal/*` 转发，透传请求 ID 与必要分析上下文；转发跳只信任内部令牌并执行传输，不重复用户授权或写重复用户审计。
- 内部令牌：`/internal/*` 校验 `CONTAINIX_INTERNAL_TOKEN`（常量时间比较、不记日志），请求头固定为 `X-Containix-Internal-Token`（[ADR 0019](./0019-api-contract-and-route-conventions.md) 与 API 契约规格）；未启用内部转发时 `/internal/*` 返回 404；HA/内部转发启用而令牌缺失或不足 32 字节时启动 fail-closed；非法/缺失令牌返回 `401 UNAUTHENTICATED`。
- 归属变更重试：旧持有者在执行副作用前返回 `409 AGENT_OWNERSHIP_CONFLICT` 归属冲突；入口副本从数据库刷新归属后至多重试一次，且仅限请求体尚未发送/未产生副作用或明确连接前失败；流式传输已开始或结果不确定时不得重试，返回稳定 503 `INTERNAL_FORWARD_UNAVAILABLE` + `Retry-After`（或 `AGENT_UNAVAILABLE`）由客户端决定。
- 无存活归属、Agent 离线或转发不可达：fail-closed 返回 `503 AGENT_UNAVAILABLE` 或 `503 INTERNAL_FORWARD_UNAVAILABLE` + `Retry-After`；禁止绕过租约直连 Agent 或回退旧归属。
- 排空（SIGINT/SIGTERM）：1s 内标记 `draining`，停止新用户连接/新内部转发，释放 leader 租约，停止认领新任务；关闭 SSE/WS/日志等长连接；停止新隧道操作、关闭本副本 Agent 隧道并在关闭后释放归属租约；等待非隧道在途请求与 worker 任务至 `CONTAINIX_SHUTDOWN_TIMEOUT`（默认 30s），到期强制取消退出；数据库不可用时本地关闭并依赖 TTL 过期。
- 异常退出没有优雅标记，依赖心跳（15s）、leader 租约（30s）、Agent 归属租约（30s）与任务租约（60s）过期恢复。

## 备选方案

- 粘性负载均衡把同一节点的请求都钉到持有隧道的副本：Agent 重连与副本故障时仍会失效，且外部 LB 无法感知隧道归属，否决。
- 使用 PostgreSQL 会话 advisory lock 表示归属：连接池/断线行为与无持久租约围栏不如表租约清晰，跨方言也不统一，否决。
- 入口副本直接向 Agent 建立第二条连接：Agent 仅出站且连接归属单副本，会引发双隧道与状态分裂，否决。
- 归属切换直接无条件重试所有请求：对非幂等 Docker 操作可能重复产生副作用，否决；只允许刷新后一次且无副作用前重试。

## 后果

- 故障转移/重连存在最长约 30s 的租约窗口；排空释放租约可让 Agent 快速重连其他副本。
- 隧道相关请求多一次内部跳转，需要内部令牌与网络可达；流式请求会随持有副本故障中断，客户端需重连。
- 需要双副本 + 真实 Agent 集成测试覆盖归属竞争、409 单次重试、令牌校验、排空与故障转移（#47/#78/#81）。

## 来源

- https://www.postgresql.org/docs/current/explicit-locking.html
- https://www.postgresql.org/docs/current/sql-select.html#SQL-FOR-UPDATE-SHARE
- https://www.sqlite.org/wal.html

# ADR 0010：SSE 游标与断线续传

[English](../../en/adr/0010-sse-cursor-and-reconnect.md)

> 状态：草案（待评审）

## 背景

活动中心、长任务进度与环境事件依赖单一 SSE 事件流。浏览器 `EventSource` 重连受规范约束（`Last-Event-ID`、事件 ID 语义），多副本部署下重连可能落到任意副本；页面刷新也会丢失内存游标。需要定义跨副本一致的游标、历史截断与授权重校验语义。

## 决策

- 可续传事件流固定为 `/api/v1/events/stream`（JSON 事件与 HTML 片段流共用游标与 `id:` 语义；HTML 片段表示、帧格式与 `reset` 前端呈现见 [Web UI 工程规范](../specs/web-ui-conventions.md) 3.6 与 [ADR 0020](./0020-web-ui-engineering-conventions.md)，草案待评审，由 #45 落地）。容器/Pod 日志、exec、Docker 事件等实时数据面流不复用 outbox 游标，断线不补发。
- 游标对客户端不透明，当前编码为 outbox 全局 `seq` 的十进制文本；每个数据事件设置 SSE `id:` 为该游标；`reset` 事件同样携带新基线游标。
- 游标来源优先级：非空 `Last-Event-ID` 请求头 > `?cursor=` 查询参数 > 无游标（从当前头尾随，不重放历史）；格式非法返回 400。
- 续传以 outbox 裁剪水位 `pruned_through_seq` 判定：游标低于水位先发 `event: reset`（`reason=cursor_expired`，含 `oldest_retained` 与 `latest`），再以当前头为新基线继续；游标高于最新序号发 `reset`（`reason=cursor_ahead`）并以 `latest` 为基线；合法游标补发 `seq > cursor` 的授权事件后无缝切入实时尾随，按最后已发 `seq` 去重。
- `reset` 语义：客户端必须清空本地增量状态并重新拉取权威快照（页面/API），然后从 `reset` 携带的新基线继续消费后续事件。
- 心跳每 15s 发送注释行 `: ping`（不推进游标），流起始发送 `retry: 3000`；建议客户端/代理关闭响应缓冲（部署由 #36 落地）。
- 授权：建连前认证/授权失败直接 401/403；事件逐条按当前数据库事实（环境可见性 + 对象归属）过滤；连接期间每 15s 心跳时、最迟 30s 重新校验会话与权限，失效时先发 `reset`（`reason=auth_changed`）再关闭，不再投递。
- 背压：每连接有界缓冲默认 256 事件；溢出关闭连接，不跳过事件；客户端使用最后游标重连，若已超出保留窗口则走 `reset`。
- 本端点按 ADR 0012 豁免限流计数；授权与连接数仍受服务器资源与认证约束。

## 备选方案

- 仅在进程内保留最近事件环：重连落到其他副本或进程重启即丢失，无法支持多副本，否决。
- 使用 WebSocket 承载全部事件流：需要自行实现游标、重连与回放，且浏览器自动重连语义不如 EventSource 直接，否决。
- 只做长轮询：延迟与请求开销更高，用户要求 SSE 单一事件流，否决。
- 游标使用时间戳：同毫秒事件排序不稳定且易漏事件，否决。

## 后果

- 客户端必须把游标当作不透明字符串原样回传，并实现 `reset` 后重新拉取快照；不能假设事件序号连续（数据库回滚空洞合法）。
- 超出保留窗口（默认 24h）的重连必然触发 `reset`；活动中心需要在 `reset` 时刷新数据。
- SSE 连接与游标、授权重校验、背压需要单元、双方言与集成/浏览器验证；日志类流需明确“不补发”的 UI 提示。

## 来源

- https://html.spec.whatwg.org/multipage/server-sent-events.html
- https://www.postgresql.org/docs/current/sql-notify.html

# Agent 与隧道协议 v1（草案）

[English](../../en/specs/agent-tunnel-protocol-v1.md)

> 状态：**草案，待评审**（issue #35）。本文是 #35 的协议规范与可执行常量来源，不表示任何服务端/Agent 能力已实现或已评审通过；实现分别由 #75（服务端隧道）、#76（Agent 运行时）、#77（入网与凭据）、#78（归属租约与内部转发）、#142（节点文件）、#118（Helm TCP 中继）、#92/#114（Docker/K8s exec）承接。
>
> 关系：产品范围见[产品规格](../spec.md)，系统结构见[系统架构](../architecture.md)，数据列与约束见[数据模型](../data-model.md)，功能面与规范路径见[功能-页面-API 对齐矩阵](./feature-page-api-matrix.md)，非功能决策见[非功能能力决策表](./non-functional-decisions.md)，安全语义见[认证、授权与安全基线](./security-baseline.md)，错误外壳/错误码/路由元数据见 [API 契约、错误模型与路由约定](./api-contract.md)，终端 UI 岛见 [Web UI 工程规范](./web-ui-conventions.md)。决策与理由见 [ADR 0021](../adr/0021-agent-tunnel-protocol-v1.md)（隧道传输与数据面）与 [ADR 0022](../adr/0022-agent-runtime-policy-and-version-compatibility.md)（Agent 运行时、代理策略与版本兼容）。
>
> 可执行规格：协议常量与帧编解码位于 [`internal/tunnel/protocol`](../../../internal/tunnel/protocol/protocol.go)，其测试随 `mise run test` 运行；本文任何常量与代码不一致均视为缺陷，修正必须同步中英镜像、ADR 与实现。

## 1. 范围、角色与版本

### 1.1 范围

本文固定 v0.1.0 的 Agent 与隧道协议 v1，覆盖：

- 仅出站的 Agent 如何经服务端单端口（页面/JSON API/SSE/用户 WebSocket 与 Agent 隧道共用）建立 WebSocket + yamux 隧道。
- 控制面消息（注册、能力、心跳、排空、吊销、错误）、版本协商、重连退避与节点凭据生命周期。
- yamux 流复用参数、流控、半关闭/重置语义、并发与背压上限。
- 数据面流前导与虚拟 host dialer：Docker/Kubernetes API 反向代理（HTTP/JSON/流式/升级）、节点文件通道、受控 TCP 中继。
- 用户终端 WebSocket 帧协议（`containix.exec.binary.v1` 与旧文本兼容），统一 Docker 容器 exec 与 Kubernetes Pod exec。
- Agent 本地代理策略过滤（ENV-10）、错误/超时/重试矩阵、日志/审计/指标脱敏与安全边界。
- 多副本归属租约、内部转发 `/internal/tunnel/{nodeId}/stream` 契约与下游测试落点。

不在本文范围：入网 join token 格式与签发/管理 API（#77）、环境安全策略与 RBAC 判定（#32/#72）、节点批量升级状态机（#145，隧道不为升级新增控制消息）、Docker/K8s 领域 API 的 DTO 与错误翻译实现（#92/#114）。

### 1.2 角色与信任模型

| 角色 | 职责 |
| --- | --- |
| Server（入口副本） | 认证用户/API Key、授权、审计与 HTTP/SSE/WS 入口；需要 Agent 时定位节点归属持有副本。 |
| Server（归属持有副本） | 通过 `agent_ownership` 租约持有节点隧道；运行 yamux 会话、发起数据流、续约与自围栏。 |
| Agent（`containix-agent`） | 仅出站进程；用节点凭据接入隧道，接受服务端发起的流，把流量送到本机配置的 Docker daemon、apiserver、节点文件根或白名单 TCP 目标。 |
| 应用/浏览器 | 通过同源 Cookie 会话使用平台页面/API/SSE/用户 WS；从不直接连接 Agent。 |

信任边界：Agent 只信任配置的服务端 URL 与 TLS 证书（私网 CA 显式配置）；服务端通过 TLS 与节点凭据认证 Agent；Agent 本地代理策略（第 9 节）是**纵深防御**，不是授权边界，最终权限由服务端 RBAC、环境安全策略与对象规则决定。服务端永不向 Agent 拨号，也不接受 Agent 监听入站端口。

### 1.3 版本与子协议名

| 项 | v1 值 | 说明 |
| --- | --- | --- |
| 协议版本 | `1` | 控制面信封 `version=1`；`register.protocol_version=1`；`nodes.protocol_version` 存十进制字符串 `"1"`；OpenAPI/记录中整数为 1。 |
| 隧道子协议 | `containix.tunnel.v1` | Agent 在 `GET /api/v1/agent/tunnel` 握手必须且只能 offer 该子协议；服务端选中并回显。 |
| 终端二进制子协议 | `containix.exec.binary.v1` | 用户终端 WS 可选 offer；协商成功后使用二进制帧带 1 字节流标识，未 offer 保持旧文本兼容（第 8 节）。 |
| 内部转发子协议 | `containix.internal.v1` | 副本间 `/internal/tunnel/{nodeId}/stream` 使用；不属于公开 API。 |
| 能力名（v1 已知集合） | `docker`、`files`、`kubernetes`、`tcp` | 字典序；未知能力名必须忽略而非拒绝（前向兼容）；服务端只持久化/下发已知能力交集。 |

## 2. 拓扑与连接

### 2.1 单端口与仅出站

- `containix` 的单个 HTTP 监听端口同时承载页面、`/api/v1` JSON API、SSE、用户 WebSocket（exec）与机器端点（`/api/v1/agent/*`、`/internal/*` 视部署）。Agent 通过该端口的 HTTPS/WSS 访问，不要求额外入站端口或反向连接。
- Agent 连接步骤：
  1. **入网/注册（HTTP，机器端点，由 #77 实现）**：Agent 用环境 join token（`cnxe_`）调用 `POST /api/v1/agent/register`（或环境已预置节点凭据时跳过），获得绑定 `(node_id, environment_id)` 的节点凭据 `cnxn_` 明文一次；Agent 将其存入凭据文件（第 12.2 节）或使用环境变量，内存中保留用于握手。join token 不落盘、不写日志。
  2. **建立隧道（WebSocket）**：`GET /api/v1/agent/tunnel`，HTTP/1.1 Upgrade，`Authorization: Bearer cnxn_<43 字符 base64url>`，`Sec-WebSocket-Protocol: containix.tunnel.v1`，可选 `X-Containix-Agent-Version`（仅诊断）。禁止用 URL 查询参数、子协议、Cookie 传递节点凭据；同时携带 Cookie 与 `Authorization` 按混合凭据返回 `401 UNAUTHENTICATED`。Agent 是非浏览器客户端，握手不要求 `Origin`；若出现 `Origin` 不参与认证（不得据此绕过凭证校验）。
  3. **控制流注册**：WebSocket `101 Switching Protocols` 后双方启动 yamux；Agent（yamux server）立即打开唯一控制流（最小偶数流 ID `2`）并发送 `register`（第 4 节）。服务端在 `register` 校验通过、更新节点状态后回 `registered`，此后才接受/发起数据面流。
- 早期数据：`registered` 之前服务端不得打开数据流；Agent 收到非控制流且未完成注册时按流前导读取并关闭（FIN），记录 WARN。

### 2.2 握手与升级

服务端处理顺序（实现须在 `101` 前完成认证、凭据校验与归属预检）：

1. 路由匹配（未启用/未知路由 `404 NOT_FOUND`，与未注册路由同体）。
2. 校验 `Authorization: Bearer cnxn_...`：格式严格（`cnxn_` + 43 字符无填充 base64url，共 5+43=**48 字符**，解码后必须为 32 字节；实现应复用 `protocol.ValidNodeCredentialFormat`）；按 `node_credentials.token_hash`（SHA-256 小写 hex）常量时间比较；必须满足 `revoked_at IS NULL`、`expires_at` 未过期（数据库时间）、`nodes.status != 'revoked'`、节点与环境未删除，且 `(node_id, env_id)` 与凭据绑定一致。格式不合法（含 47/49 字符、错误前缀、`=` 填充、`+`/`/` 非 URL 字符）按无效凭据处理，不进入哈希比较与数据库查找，失败按第 2.9 节与第 2.4 节映射。
3. `Sec-WebSocket-Protocol` 必须包含唯一的 `containix.tunnel.v1`；缺失或仅含其他值 → `400 INVALID_REQUEST`（JSON 外壳，不升级）。`Sec-WebSocket-Version` 必须为 `13`，否则按 RFC 6455/库行为返回 `400` 并带 `Sec-WebSocket-Version: 13`（缺失 `Upgrade`/`Connection` 头返回 `426`）。这些握手协议错误由 WebSocket 库生成纯文本响应，不套 API 外壳。
4. 归属预检与获取（第 2.8 节）：调用 `agent_ownership` 以节点为键的租约 CAS。若未过期租约由其他存活副本持有，或本副本已有同节点活跃隧道，返回 `409 AGENT_OWNERSHIP_CONFLICT` + `Retry-After: 1`；若本副本正在排空返回 `503 AGENT_UNAVAILABLE` + `Retry-After: 1`；数据库不可用返回 `503 SERVICE_UNAVAILABLE` + `Retry-After: 1`。成功则写入/续约 `lease_id`（TTL 30s）。
5. 调用 WebSocket 升级（`101`），回显 `Sec-WebSocket-Protocol: containix.tunnel.v1`；不协商任何 `Sec-WebSocket-Extensions`（禁用 permessage-deflate）。升级失败时尽力释放刚获取的租约（失败由 TTL 30s 兜底）。
6. 服务端自升级（`101`）起 10s 内未收到合法 `register` → 发送 `error{code:"REGISTER_TIMEOUT"}` 并以 `4408` 关闭，标记节点离线并释放租约。Agent 须在升级后 5s 内发送 `register`（`RegisterSendTimeout`），并自发送起 10s 内未收到 `registered` 主动关闭并按第 2.5 节退避重连（`RegisterTimeout`）。

### 2.3 WebSocket 帧、Ping/Pong 与保活

- 升级后所有**数据消息**必须为 WebSocket 二进制帧（opcode `0x2`），其载荷是 yamux 帧字节流；不得发送 WebSocket 文本数据帧。文本帧经 `coder/websocket` 的 `NetConn` 适配会以 `1003 Unsupported Data` 关闭（库行为，已核对 v1.8.17 源码），规范按协议错误记录后重连。
- 不使用 WebSocket 扩展与压缩；`RSV1-3` 必须为 0。单条二进制消息上限 `MaxWebSocketMessageBytes = 1 MiB + 12 = 1,048,588` 字节（对应 yamux 最大 1 MiB 数据体或 12 字节帧头）；超过上限按 `1009 Message Too Big` 关闭。注意：`coder/websocket` 默认读上限 32,768 字节，且 `NetConn` 构造时会调用 `SetReadLimit(-1)` 关闭上限（已核对 v1.8.17 源码与文档）；服务端/Agent 必须在启动 yamux 读循环前显式重新设置 `SetReadLimit(MaxWebSocketMessageBytes)`（或在适配层按消息计数），否则超限不会被库拒绝。
- **Ping/Pong（RFC 6455 §5.5.2/5.5.3）**：Ping opcode `0x9`、Pong opcode `0xA`，控制帧负载 ≤125 字节且不可分片；收到 Ping 必须尽快回 Pong 且负载逐字节相同；服务端与 Agent 各自每 15s 发送一次 Ping，10s 内未收到对应 Pong 视为传输失活，发送 `error{code:"KEEPALIVE_TIMEOUT"}`（尽力）并以 `4408` 关闭并进入重连。控制帧可穿插在分片消息之间；实现必须持续读取连接以处理 Ping/Pong/Close（`coder/websocket` 的 `Reader`/`CloseRead` 要求）。
- **应用心跳**（第 4 节）是节点在线状态与租约释放的主要依据：Agent 每 5s 发送 `heartbeat`；服务端 15s 未收到合法心跳判离线，发送 `error{code:"HEARTBEAT_TIMEOUT"}` 后以 `4408` 关闭、标记 `nodes.status='offline'` 并释放租约；Agent 15s 未收到 `heartbeat_ack` 主动关闭重连。三次保活（WS Ping/Pong、应用心跳、yamux keepalive）任一失败均触发隧道断开与重连，避免半开连接继续挂租约。

### 2.4 关闭握手与关闭码

正常关闭遵循 RFC 6455 §5.5.1/§7：任一方发送 Close 帧（2 字节大端状态码 + 可选 UTF-8 原因），接收方若未发送过 Close 必须回 Close；双方发送并接收 Close 后服务端立即关闭底层 TCP，客户端等待服务端关闭（最多 5s 后自行关闭）。Close 原因 ≤123 字节；机器可读错误码优先放在前一条控制面 `error` 消息或载荷/错误帧中，Close 原因使用下表的稳定短 token（仅诊断，客户端不得只依赖它）。

| 关闭码 | 名称 | 用途（隧道/用户 WS 共用） | 稳定原因 token |
| --- | --- | --- | --- |
| `1000` | Normal Closure | 终端进程正常退出；Agent 正常停机且无排空（用户 WS 正常结束） | `normal` |
| `1001` | Going Away | 服务端副本排空/关停（先发 `drain`）、Agent 关停、用户 WS 服务端维护 | `going_away` |
| `1002` | Protocol Error | 非法 WS/yamux/控制帧、非法流前导、未知控制消息、心跳 seq 非递增、非法终端帧/流标识 | `protocol_error` |
| `1003` | Unsupported Data | 隧道数据阶段收到文本帧（库行为）；终端二进制子协议收到不支持的帧类型 | `unsupported_data` |
| `1008` | Policy Violation | 代理策略/安全策略拒绝、Agent 版本不兼容、非法控制 JSON 语义 | `policy_violation` |
| `1009` | Message Too Big | 超过 WebSocket/终端消息大小上限 | `message_too_big` |
| `1011` | Internal Server Error | 服务端/Agent 内部错误、上游流异常且无法映射更具体关闭码 | `internal_error` |
| `4401` | Unauthenticated（私有） | 凭据/会话失效（隧道连接后凭据被吊销/过期；用户 WS 会话失效） | `unauthenticated` |
| `4403` | Forbidden（私有） | 权限撤销/策略禁止/节点吊销（用户 WS 权限撤销；隧道 `revoke` 后关闭） | `forbidden` |
| `4408` | Expired / Idle Timeout（私有） | 心跳/Ping/会话超时、注册超时、空闲超时 | `timeout` |
| `4409` | Ownership Lost（私有） | 租约丢失/被围栏/同节点新连接取代（仅隧道） | `ownership_lost` |

安全基线第 5.6 节用户 WS 关闭码 `4401`/`4403`/`4408` 与上表统一，不再保留条件性表述；`4409` 仅用于 Agent 隧道与内部转发。RFC 6455 禁止在 Close 帧中发送 `1005/1006/1015`；实现不得使用。

- **与 `coder/websocket.NetConn` 的关闭顺序适配（强制）**：`NetConn` 的 `Close()` 固定调用 `ws.Close(StatusNormalClosure, "")`（即先发送 `1000`，已核对 v1.8.17 `netconn.go` 源码），而 `yamux.Session.Close()` 会调用底层 `net.Conn.Close()`；若直接把 `NetConn` 交给 yamux，任何非 `1000` 关闭码（`1001`/`1002`/`1008`/`1009`/`1011`/`4401`/`4403`/`4408`/`4409`）都会先被 `1000` 抢先发出而失效。因此隧道层必须保留 `*websocket.Conn` 所有权，并用包装的 `net.Conn` 交给 yamux：包装的 `Close()` 只停止字节流适配（例如取消传给 `NetConn` 的 context 并唤醒阻塞读写）而**不发送 WebSocket Close 帧**；统一关闭函数先尽力发送控制面 `error`/`drain`/`revoke`，再在释放 yamux 前调用 `ws.Close(StatusCode(code), reason)` 发送目标关闭码并等待对端 Close（≤5s）与底层关闭；正常结束同样显式传 `1000`。禁止依赖 `NetConn.Close()`/`yamux.Session.Close()` 发送关闭码。关闭码测试必须验证非 `1000` 场景线上收到的 Close 码与要求一致。

### 2.5 重连退避与抖动

- 重连退避采用截断二进制指数退避 + 全抖动：第 `n` 次连续失败（`n=0,1,2...`）等待 `uniform(0, min(60s, 1s * 2^n))`；首次等待落在 `[0,1s]`（符合 RFC 6455 §7.2.3 建议的随机初始延迟范围）。连接成功并在 `registered` 后持续活跃 30s 视为稳定，重置 `n=0`。
- 服务端 `Retry-After`（整数秒）作为下界：等待 `max(backoff, min(60s, Retry-After))`；`429 RATE_LIMIT_EXCEEDED` 使用 `Retry-After` 下界并将封顶放宽至 300s（`max(backoff, min(300s, Retry-After))`）。`409 AGENT_OWNERSHIP_CONFLICT`、`503 AGENT_UNAVAILABLE`、`503 INTERNAL_FORWARD_UNAVAILABLE`、`500`/`502`/`503`/`504`、网络错误、`1001`/`1008`/`1011`/`4408`/`4409` 均按退避重连；`1002` 协议错误记录 WARN 后同样按退避重连（若为版本/协议不支持类，见终止态）。
- 排空关闭（`1001` 且前有 `drain`）与凭证/配置重载后的重连使用 `[0,1s]` 短抖动（不长期退避），因为应尽快落到健康副本。
- **失败分类（禁止一律退避）**：
  - **等待配置/凭据重载（wait-for-reload）**：`401 UNAUTHENTICATED`、`403 FORBIDDEN`、`4401`/`4403`、`revoke`，以及控制面错误码 `CREDENTIAL_REVOKED`/`CREDENTIAL_ROTATED`/`CREDENTIAL_EXPIRED`/`NODE_REVOKED`/`ENVIRONMENT_DELETED`/`NODE_MISMATCH`。Agent 停止常规重连，监听凭据文件变更或 SIGHUP/配置重载（环境变量提供凭据时只能由运维重启/换环境），并每 5 分钟 ±20% 抖动慢速探测一次；收到新凭据/重载后立即按 `[0,1s]` 抖动重连。日志按 WARN 记录原因但绝不含凭据。
  - **终止态（terminal，不设自动重连定时器）**：HTTP `400 INVALID_REQUEST`（含缺失/不支持子协议、非法握手）、WebSocket 版本不匹配（库 `400` + `Sec-WebSocket-Version: 13`）、`404 NOT_FOUND`（隧道端点未启用/未部署）、`405 METHOD_NOT_ALLOWED`、`426 Upgrade Required`、控制面/关闭 `AGENT_VERSION_INCOMPATIBLE`（`error` + `1008`）、`PROTOCOL_VERSION_UNSUPPORTED`（`error` + `1002`）。Agent 记录 ERROR（不泄露凭据）并停止自动重连；仅在进程重启、配置/二进制升级或显式 SIGHUP 重载配置后重新尝试一次。`429 RATE_LIMIT_EXCEEDED` 不属于终止态，按退避与 `Retry-After` 处理。
  - **退避重连（backoff）**：其余网络错误、`409`、`5xx`、`429`、未单独归类的 `1001`/`1002`/`1008`/`1011`/`4408`/`4409` 关闭及 `error{retryable:true}`。未知 `error.code` 按可重试处理并记录 WARN（前向兼容）。
- **控制流 active 态的 `error`**：`error` 允许在 `active` 态**双向**发送（面向对端的诊断/策略提示，不改变协议状态机）；接收方记录日志但不因普通 `error` 自行断开；若 `error.code` 属于上述等待重载或终止态分类，或 `retryable:false` 且发送方随后 Close，则按对应分类处理；未知 `code` 忽略其状态影响。发送方可先发 `error` 再按第 2.4 节关闭（`error` 本身不替代 Close）。
- 退避状态在进程内按节点单例维护；Agent 不并发建立多条隧道。若 Agent 本地已有活跃隧道，不得因定时器重复拨号。

### 2.6 注册、心跳与能力刷新流程

1. Agent 升级成功后打开控制流 #2，并在 5s 内发送 `register`（`RegisterSendTimeout=5s`；`node_id`、`agent_version`、`protocol_version`、`capabilities`，可选 `os`/`arch`）；自发送起 10s 未收到 `registered` 主动关闭并按第 2.5 节退避重连（`RegisterTimeout=10s`）。服务端自升级起 10s 未收到合法 `register` 发送 `REGISTER_TIMEOUT` + `4408` 并释放租约。
2. 服务端校验 `node_id` 与凭据绑定一致（不一致 → `error{code:"NODE_MISMATCH"}` + `4403`）、`protocol_version == 1`（否则 `PROTOCOL_VERSION_UNSUPPORTED` + `1002`）、Agent 版本兼容（第 2.7 节，不兼容 → `AGENT_VERSION_INCOMPATIBLE` + `1008`）、能力列表合法（未知项忽略并过滤，重复项去重，按字典序规范化）。
3. 服务端在事务内生成一个 UUIDv7 同时作为 `agent_registrations.id`（行主键）与 `registered.session_id`（控制面/日志关联 ID，不另设列），并写入 `agent_registrations` 行字段：`id`、`node_id`、`env_id`、`credential_id`（本次握手使用的凭据行）、`agent_version`、`protocol_version="1"`、`capabilities`（规范化后的已知能力 JSON 数组）、`registered_at`、`created_at`（同一 UTC 毫秒时刻）；同时更新 `nodes`（`status='online'`、`agent_version`、`protocol_version="1"`、`capabilities`、`capabilities_updated_at`、`last_seen_at`），回 `registered`（含 `session_id`（= 该行 `id`）、`node_id`、`environment_id`、`protocol_version:1`、`server_time`、`heartbeat_interval_ms:5000`、`heartbeat_timeout_ms:15000`、`accepted_capabilities` 为已知能力交集字典序）。
4. 活跃期间 Agent 每 5s 发送 `heartbeat`（`seq` 从 1 严格递增，`sent_at` RFC 3339 UTC 毫秒）；服务端校验后更新 `nodes.last_seen_at`/`status='online'`（可节流写库但不得放宽 15s 超时判定），回 `heartbeat_ack`（回显 `seq` 与 `server_time`）。服务端独立每 10s 续约归属租约，不依赖心跳消息触发，但续约失败立即自围栏。
5. 能力变更（Agent 配置热加载导致能力变化）在活跃期发送完整 `capabilities` 快照；服务端校验、更新 `nodes.capabilities`/`capabilities_updated_at`，回 `capabilities_ack`（`accepted` 为已知能力交集，`updated_at`）；能力刷新是整快照替换，不增量。`files`/`docker` 等能力被移除后，服务端必须立即停止向该节点发起相应数据流；在途流继续或按取消策略结束。
6. 排空与吊销见第 2.8/2.9 节。

### 2.7 版本协商与 Agent 版本兼容

- **协议主版本**由子协议 `containix.tunnel.v1` 承载：服务端只接受 v1；offer 其他/缺失子协议在握手前拒绝。协议 v1 在 1.x 内保持线级兼容；任何破坏性变更必须新增子协议 `containix.tunnel.v2` 并另立 ADR，不得复用 v1 子协议。
- **Agent 发行版本**按 SemVer 2.0.0 解析（`MAJOR.MINOR.PATCH[-prerelease][+build]`，如 `0.1.0-dev`；不接受 `v` 前缀/缺段/前导零数字）；兼容判定为**单一谓词** `CompatibleVersions(server_version, agent_version)`（实现见 `internal/tunnel/protocol/version.go`）：
  - `major == 0`：要求 `server.major == agent.major` 且 `server.minor == agent.minor`（patch、prerelease、build 不参与比较；与矩阵 5.3 一致，0.x 无跨 minor 兼容承诺）。
  - `major >= 1`：要求 `server.major == agent.major` 且 `|server.minor - agent.minor| <= 1`（对称 N-1 窗口：两端各自支持与自身 minor 相差不超过 1 的对方；`1.5↔1.4` 与 `1.4↔1.5` 均兼容，`1.5↔1.3` 不兼容）。patch/prerelease/build 不参与比较。
  - 服务端判定在 `registered` 前（`AGENT_VERSION_INCOMPATIBLE` + `1008`），并在 `GET /api/v1/agent/compatibility`（ENV-08，由 #77/#79 在 API 契约内定稿字段）返回 `{compatible, protocol_version, server_version, min_agent_version, reason?}`；`GET /api/v1/environments/{envId}/nodes` 展示逐节点兼容与版本分布（#79）。
  - `agent_version` 或 `server_version` 为空/无法解析按不兼容处理（fail-closed）。滚动升级两端任一先升级一 minor 均在对称窗口内；超出窗口须同步升级，或在 v1.0.0 前确保 0.x 同 `major.minor`。
- **能力协商**：服务端只使用双方已知能力交集；能力缺失时不得拨号，按下表 fail-closed。新增能力名在 v1 内为前向兼容扩展（旧端忽略未知项）；不得通过未知能力隐式启用危险功能。

| 能力缺失 | 服务端行为（不拨号） | 对外错误（由领域层映射） |
| --- | --- | --- |
| `docker` | 不发起 `docker` 流；环境测试失败 | `503 AGENT_UNAVAILABLE`（`Retry-After` 可省略，需升级 Agent）；#75/#92 落地 |
| `files` | 节点文件跳过该节点；不返回该节点文件通道（本地 `CONTAINIX_AGENT_FILES_ENABLED=false` 同样不声明） | 由 #142 在 API 契约内定稿（不返回不可用节点） |
| `kubernetes` | 不发起 `kubernetes` 流 | `503 AGENT_UNAVAILABLE`（同上） |
| `tcp` | 不发起 `tcp` 流；Helm Agent 写路径拒绝 | `503 HELM_AGENT_MODE_UNSUPPORTED` + `data.reason=agent_capability_missing`（矩阵 HELM-02） |

### 2.8 归属租约、排空与多副本

- 归属租约落在 `agent_ownership`（列名见[数据模型](../data-model.md)），以 `node_id` 为主键，`owner_id` 为持有副本实例 ID，`lease_id` 为围栏标识；**TTL 30s、续约 10s**（#30/ADR 0011）。同一节点同一时刻至多一个有效持有者；续约使用 `(node_id, owner_id, lease_id)` 条件更新并基于数据库时间；时间比较禁止使用副本本地时钟做跨副本判定（双方言表达式见数据模型第 2 节）。
- 获取/接管：无租约或 `lease_expires_at <= 数据库当前时间` 时允许 CAS 接管；未过期租约由其他存活副本持有 → `409 AGENT_OWNERSHIP_CONFLICT`；持有副本已 `draining`/`left` 或 `replicas` 心跳超 15s 视为失联可接管（具体 SQL 由 #78 按 ADR 0011 实现）。Agent 重试退避见第 2.5 节。
- 同副本重复连接：若现有隧道在 15s 内仍有合法心跳（健康），新握手返回 `409 AGENT_OWNERSHIP_CONFLICT`（避免双 Agent 进程互踢）；若现有隧道心跳已超时/控制流已断，服务端以 `4408` 关闭旧连接后接受新连接并生成新 `session_id`。
- 续约失败/围栏不匹配/数据库断连：持有副本立即**自围栏**——停止新转发与新流、取消在途代理流（关闭上游/守护 goroutine，文件流发错误帧或关闭，TCP 流 RESET/关闭）、尽力发送 `error{code:"OWNERSHIP_LOST"}`，以 `4409` 关闭隧道；不得在旧租约下继续服务。若无法发送 Close（连接已断）直接关闭底层连接。
- 排空（SIGINT/SIGTERM，ADR 0011）：1s 内将副本标记 `draining` 并停止接受新用户连接/新内部转发；对每条隧道发送 `drain{reason:"shutdown", grace_period_ms:1000}`，等待 `drain_ack`（最多 `grace_period_ms`），关闭长连接/在途流并以 `1001` 关闭隧道，关闭后按 `(node_id, owner_id, lease_id)` 条件释放归属租约；随后等待非隧道在途请求与 worker 至 `CONTAINIX_SHUTDOWN_TIMEOUT`（默认 30s）。Agent 收到 `drain` 后进入排空态：停止发起新的非必要本地操作（隧道内没有 Agent 发起的流）、确认 `drain_ack`、等待服务端关闭并以 `[0,1s]` 抖动重连健康副本。数据库不可用时本地关闭并依赖 TTL 过期。
- 节点批量升级不新增隧道消息（矩阵 UPG-01）：升级由 Agent 轮询既有 HTTP 机器端点（`GET /agent/desired-state`、`POST /agent/upgrade-status`）与节点侧执行器完成；服务端可在维护窗口关闭隧道/释放租约，Agent 按正常重连流程恢复。

### 2.9 节点凭据轮换与吊销

- 凭据格式与存储遵循安全基线第 1 节：明文 `cnxn_` + 32 字节随机值无填充 base64url，总长固定 **48 字符**（前缀 5 + 43），解码后恰为 32 字节；握手格式校验严格（见第 2.2 节与 `protocol.ValidNodeCredentialFormat`）；服务端只存 `token_prefix`（前 12 字符）与 `token_hash`（SHA-256 小写 hex），常量时间比较，永不记日志。`node_credentials` 绑定 `(node_id, env_id)` 且 `(node_id, env_id)` 必须与 `nodes.env_id` 一致（数据模型第 6 节 service 校验）。
- **轮换**（管理 API 由 #77 定义）：事务内创建 `version+1` 新凭据（明文仅在授权响应返回一次，`Cache-Control: no-store`），并将旧版本置 `revoked_at`、`revoked_reason='rotated'`；v1 不提供双凭据宽限窗口（轮换即时失效）。服务端通知该节点当前隧道：发送 `revoke{reason:"credential_rotated", revoked_at}` 后以 `4403` 关闭；Agent 收到后清除内存旧凭据，等待凭据文件/配置更新，不立即用旧凭据重连（若重连得到 `401` 同样进入等待凭证重载态）。运维/自动化通过安全渠道把新凭据写入 Agent 凭据文件（0600）或环境并 SIGHUP/重启；Agent 以新凭据建链成功即完成轮换。
- **吊销**：吊销节点（`POST /api/v1/environments/{envId}/nodes/{nodeId}/revoke`，#77/#79）或吊销凭据时，事务内写入 `revoked_at`/`revoked_reason` 并将 `nodes.status='revoked'`（节点吊销）；服务端向活跃隧道发送 `revoke{reason:"node_revoked"|"credential_revoked", revoked_at}` 并 `4403` 关闭。之后使用该凭据的握手一律 `401 UNAUTHENTICATED`（不泄露节点是否存在/吊销细节），`WWW-Authenticate: Bearer realm="containix"`。若节点被管理员单独标记 revoked 而凭据行未及时吊销，握手返回 `403 FORBIDDEN` 并关闭（不一致状态按 fail-closed）。
- **环境删除**：`nodes`/`node_credentials` 级联删除后，握手因凭据无效返回 `401`；在线隧道由归属副本在清理/检测到环境删除后以 `revoke{reason:"environment_deleted"}` + `4403` 关闭（#78 实现同步机制；若尚未感知则下一次心跳/续约/请求校验失败关闭）。
- 凭据过期：`expires_at` 到期后服务端拒绝 `401`；在线隧道在下一次检查（心跳写库/租约续约周期，最长 10s）发现过期时 `revoke{reason:"credential_expired"}` + `4401` 关闭。
- 撤销/轮换必须写审计（事件名由 #66 定稿，建议 `agent.credential.rotated`/`agent.credential.revoked`/`node.revoked`）；审计不含明文与哈希；吊销/轮换导致隧道断开不影响已入队任务结果对账。

## 3. 流复用（yamux）

### 3.1 依赖与角色

- 双方使用 `github.com/hashicorp/yamux` **v0.1.2**（2024-09-06 最新稳定 tag；协议版本 0，12 字节大端帧头；MPL-2.0）。由 #75/#76 在 `go.mod` 锁定该版本并在 PR/ADR 记录；不得自研不兼容复用器。
- WebSocket 二进制消息通过 `github.com/coder/websocket` **v1.8.17**（2026-12-18 发布；ISC；零依赖）的 `NetConn(ctx, c, websocket.MessageBinary)` 映射为 `net.Conn`；由 #75/#76 锁定版本。选型理由见 ADR 0021（标准库无 WebSocket、上下文取消/关闭握手/并发安全、零依赖、通过 Autobahn）。
- **关闭码与 `NetConn` 所有权**：`NetConn.Close()` 固定以 `1000` 关闭（见第 2.4 节）；因此不得把 `NetConn` 直接交给 yamux 并依赖 `yamux.Session.Close()` 结束 WebSocket。隧道层必须持有 `*websocket.Conn`，给 yamux 的 `net.Conn` 包装其 `Close()` 为“仅停止字节流适配而不发 Close 帧”，所有关闭（含正常 `1000`）统一经第 2.4 节的关闭函数调用 `ws.Close(code, reason)`。读上限同样由隧道层在启动 yamux 前显式设置（第 2.3 节）。
- **角色固定**：服务端调用 `yamux.Client`（yamux 客户端，打开奇数流 ID `1,3,5...`）；Agent 调用 `yamux.Server`（yamux 服务端，打开偶数流 ID `2,4...`）。Agent 只允许打开**唯一控制流**（首个偶数流 ID `2`），不得打开其他流；服务端拒绝/重置 Agent 打开的任何额外流（`RST`/关闭并记录 WARN）。服务端打开的所有奇数流都是数据面流（携带第 5 节流前导）。流 ID 耗尽（`ErrStreamsExhausted`）时关闭隧道重连。

### 3.2 配置与官方默认值对照

官方 `yamux.DefaultConfig()`（v0.1.2 `mux.go`）与 v1 固定值：

| 配置项 | 官方默认 | v1 值 | 说明 |
| --- | --- | --- | --- |
| `AcceptBacklog` | `256` | `256` | 等待 Accept 的流队列上限；超过时 yamux 对新入站流发 `RST`（`incomingStream` 行为），服务端按流重置错误处理并触发重试/降级。 |
| `EnableKeepAlive` | `true` | `true` | 启用 yamux Ping/Pong 保活。 |
| `KeepAliveInterval` | `30s` | `15s` | 每 15s 发 Ping；Ping 等待 ACK 上限为 `ConnectionWriteTimeout`（10s），因此死连接在约 15–25s 内被 yamux 关闭会话（`ErrKeepAliveTimeout`）。 |
| `ConnectionWriteTimeout` | `10s` | `10s` | 写底层连接的“安全阀”与 Ping 应答超时；超时触发会话关闭，防止写阻塞无限挂起。 |
| `MaxStreamWindowSize` | `256 KiB` | `1 MiB`（`1,048,576`） | 每流最大接收窗口；双方在 SYN/ACK 窗口更新中宣告（协议初始窗口固定 256 KiB，之后可增大）。单流最大数据帧 = 1 MiB。内存上界见 3.4。 |
| `StreamOpenTimeout` | `75s` | `15s` | 打开的流等待 ACK 超过 15s 会关闭整个 yamux 会话（库行为）；防止半开 SYN 长期占用。 |
| `StreamCloseTimeout` | `5m` | `0`（禁用） | 显式关闭半关闭超时以正确处理 TCP 中继/终端 stdin EOF 后仍持续 >5m 的读方向（库在超时后会强制 `RST`）。半开泄漏由并发流上限、每服务空闲超时与隧道心跳兜底。 |
| `LogOutput`/`Logger` | `os.Stderr` | 结构化 `Logger` 适配器 | `VerifyConfig` 要求二者恰设其一；使用实现 `Logger` 接口的适配器写入 `slog`（WARN/DEBUG，绝不记录载荷/凭据/文件内容），禁止默认裸 stderr 日志。 |

`yamux.VerifyConfig` 额外要求：`AcceptBacklog > 0`、`KeepAliveInterval > 0`、`MaxStreamWindowSize >= 256 KiB`、`LogOutput` 与 `Logger` 互斥且恰一；不合法配置启动即失败（fail-closed）。

### 3.3 帧、流打开/关闭/半关闭/重置语义

- yamux 帧头 12 字节：Version(8)=0、Type(8)（`0x0 Data`、`0x1 WindowUpdate`、`0x2 Ping`、`0x3 GoAway）、Flags(16)（`0x1 SYN`、`0x2 ACK`、`0x4 FIN`、`0x8 RST`）、StreamID(32)、Length(32)，网络字节序。Ping/GoAway 的 StreamID 为 0；Data 的 Length 为负载字节数、WindowUpdate 的 Length 为窗口增量、Ping 为 opaque ID、GoAway 为错误码（`0` 正常、`1` 协议错误、`2` 内部错误）。
- 打开流：首帧带 `SYN`（Data 或 WindowUpdate）；对端回 `ACK`（可携带 Data/WindowUpdate）或 `RST` 拒绝。发送方可在收到 ACK 前发送 Data；被拒绝后读返回 `ErrConnectionReset`。服务端发起流后立即写流前导（第 5 节），Agent 在 `AcceptStream` 后读取前导并处理；若 Agent 在 backlog 满/能力不支持等情况下拒绝，yamux 发 `RST`，服务端映射为流级不可用错误（可重试性见第 11 节）。
- 关闭与半关闭：`Stream.Close()` 发送 `FIN`，只表示本端不再写（半关闭），本端仍可读；双方都发 `FIN` 后流关闭并从会话移除。应用层**没有公开的单流 `Reset` 方法**（已核对 v0.1.2 `stream.go`：无 `Reset`）。按 `session.go` 行为，`RST` 仅由库在以下情形发送：入站流超过 `AcceptBacklog`（对超限的新流发 `RST` 并丢弃）、本地已 `GoAway` 后拒绝新入站流（对每个新流回 `RST`）、以及非零 `StreamCloseTimeout` 超时强制关闭（`closeTimeout` 发 `RST`）；收到对端 `RST` 时流进入 reset（读返回 `ErrConnectionReset`）。**重复流、非法版本/类型等协议错误由库发送 `GoAway(protocol error)` 并关闭整个会话，不发送单流 `RST`**；收到 `GoAway(0)` 后仅禁止新开流，收到 `GoAway(1/2)` 则以错误关闭会话。因此：
  - 正常结束：写方发完数据后调用 `Close()` 发 `FIN`；读方读到 `EOF` 后调用 `Close()` 回 `FIN`。
  - 错误/取消：协议层优先发送明确错误（文件 TLV `metadata` 错误帧、TCP 握手错误状态、Docker 兼容 HTTP 错误响应或控制面 `error`），然后关闭流（FIN）；不要静默丢弃导致对端等待。整条隧道需要硬中止（协议违规/租约丢失/排空）时关闭会话/WebSocket（`GoAway` + 关闭码），所有流随之终止。
  - 需要向对端传播“单向结束”的服务：TCP 中继通过 `FIN` 映射 TCP 半关闭（第 7 节）；文件上传/下载通过 EOF 帧；HTTP 代理通过 Content-Length/chunked/连接的结束语义；终端旧文本/二进制模式通过 WebSocket 关闭或输入结束语义。
- `GoAway(normal)` 后对端不得再开新入站流；`GoAway(1/2)` 触发会话错误关闭。应用在排空/关闭前可先发 `GoAway` 再关闭连接（由 #75/#76 实现）。

### 3.4 流控、并发上限与背压

- 流控：每流初始发送/接收窗口 256 KiB；`MaxStreamWindowSize=1 MiB`；仅 Data 帧计入窗口；yamux 在接收缓冲消费后按库策略（缓冲低于窗口一半）发送 WindowUpdate，实现端到端背压。会话级无窗口；慢接收方使发送方 `Write` 阻塞，禁止在应用层再堆积无界队列。
- 并发流上限：每条隧道**最多 64 条并发服务端发起数据流**（`MaxStreamsPerTunnel`），含 `docker`/`files`/`kubernetes`/`tcp` 全部类型；Agent 侧同样计数并在超限时以握手/TLV/HTTP 503 错误拒绝或依赖 yamux backlog `RST`。服务端在打开新流前检查配额，超限返回 `TOO_MANY_STREAMS`（对外映射 `503 AGENT_UNAVAILABLE` + `Retry-After: 1`），不得排无限队列。单流活跃结束（双方 FIN 或取消完成）后释放配额。
- 内存上界：`64 × 1 MiB ≈ 64 MiB` 接收缓冲/隧道最坏值（不含帧头与 Go 运行时开销），加上每流复制缓冲 32 KiB（`io.CopyBuffer` 固定 32 KiB，避免 32 KiB 默认分配抖动）。控制流消息上限 64 KiB；流前导 meta 上限 64 KiB。单帧上限由 yamux 窗口保证（Data Length > 接收窗口触发 `ErrRecvWindowExceeded` 并关闭会话）；WebSocket 消息上限 1 MiB+12（第 2.3 节）。
- 背压与慢消费者：
  - HTTP 流式响应/文件下载：读方慢时 yamux 窗口耗尽，Agent 向本地上游/文件读到阻塞；随后写端超时（第 11 节）或调用方取消则关闭流并清理上游连接。
  - 写 deadline：对 yamux `Stream` 与 WebSocket 的写操作设置 30s 单次写截止（大块分片写每次 ≤32 KiB 并刷新）；写阻塞超过 30s 视为慢消费者，取消该流（HTTP 返回 503/中断、文件流发错误/关闭、TCP RESET/关闭、终端发送 `error{code:"SLOW_CONSUMER"}` 后 `1011` 关闭）。
  - 连接级：WebSocket 底层读循环永不停止；写由 yamux sendLoop 串行化，不另起无界 goroutine。

## 4. 控制面消息与 schema

### 4.1 分帧与信封

- 控制流（Agent 打开的偶数流 `2`）上每条消息为：`4 字节大端 uint32 长度 L` + `L 字节 UTF-8 JSON 对象`。`L` 必须满足 `1 ≤ L ≤ 65536`；`L=0`、截断、非法 UTF-8/JSON → `error{code:"MALFORMED_MESSAGE"}`（尽力）后以 `1002` 关闭。读取必须限制单帧分配 ≤64 KiB，防止内存放大。写入必须把 4 字节长度头与 JSON 合并为**单次 `Write`**（`protocol.WriteControlFrame`；短写返回 `io.ErrShortWrite`）；并发共享非并发安全 Writer 时由调用方串行化（`yamux.Stream.Write` 自身串行化每次调用）。
- 信封固定字段（字段名 `lower_snake_case`，时间 RFC 3339 UTC 毫秒字符串，ID 为 UUIDv7 字符串）：

```json
{
  "version": 1,
  "type": "register",
  "payload": { }
}
```

- `version` 必须为 `1`；`type` 必须属于 `{register, registered, heartbeat, heartbeat_ack, capabilities, capabilities_ack, drain, drain_ack, revoke, error}`；`payload` 必须为 JSON 对象。未知的**顶层额外字段**忽略（前向兼容）；各消息 payload 的未知字段按严格解码拒绝（v1 内新增 payload 字段须升级协议或作为可选扩展经评审后加入；当前规范下 `DecodePayload` 使用严格模式）。错误类型/缺失必填字段/超限均为 `MALFORMED_MESSAGE` + 关闭 `1002`（语义策略错误用 `error` + 对应关闭码）。

### 4.2 消息类型总览

| `type` | 方向 | 触发/节奏 | 关键 payload 字段 | 应答/超时 |
| --- | --- | --- | --- | --- |
| `register` | Agent→Server | 控制流首条消息（Agent 须在升级后 5s 内发送；服务端自升级起 10s 未收到合法 `register` 则关闭） | `node_id`、`agent_version`、`protocol_version`、`capabilities[]`、可选 `os`/`arch` | Agent 自发送起等 `registered` 10s，超时自行关闭重连；服务端超时 → `error{code:"REGISTER_TIMEOUT"}` + `4408` |
| `registered` | Server→Agent | `register` 校验通过 | `session_id`、`node_id`、`environment_id`、`protocol_version`、`server_time`、`heartbeat_interval_ms`、`heartbeat_timeout_ms`、`accepted_capabilities[]` | 收到后进入 active |
| `heartbeat` | Agent→Server | 每 5s；`seq` 每会话从 1 严格递增 | `seq`（uint64）、`sent_at` | 服务端回 `heartbeat_ack`；15s 无心跳判离线 |
| `heartbeat_ack` | Server→Agent | 收到合法 `heartbeat` 后 | `seq`（回显）、`server_time` | Agent 15s 未收 ack 关闭重连 |
| `capabilities` | Agent→Server | 活跃期能力变化时（整快照） | `capabilities[]` | 服务端回 `capabilities_ack` |
| `capabilities_ack` | Server→Agent | 处理 `capabilities` 后 | `accepted[]`（已知能力交集）、`updated_at` | — |
| `drain` | Server→Agent | 副本排空/维护前 | `reason`（`shutdown`）、`grace_period_ms` | Agent 回 `drain_ack`；服务端等待 ≤grace 后关闭 |
| `drain_ack` | Agent→Server | 收到 `drain` 并进入排空态后 | `drained_at` | — |
| `revoke` | Server→Agent | 凭据轮换/吊销、节点吊销、环境删除、过期 | `reason`（`credential_rotated`/`credential_revoked`/`credential_expired`/`node_revoked`/`environment_deleted`）、`revoked_at` | 无需 ack；服务端随后 `4403`/`4401` 关闭 |
| `error` | 双向（`active` 态允许双向发送） | 协议/策略/内部错误（可带具体 `code`）；`active` 态为诊断提示，不改变状态机，按第 2.5 节分类决定退避/等待/终止 | `code`（UPPER_SNAKE_CASE）、`message`（诊断，不构成契约）、`retryable`（bool） | 视错误决定是否关闭及关闭码；未知 `code` 忽略状态影响并记录 |

### 4.3 各消息 JSON 示例与字段规则

```json
{"version":1,"type":"register","payload":{"node_id":"019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a10","agent_version":"0.1.0-dev","protocol_version":1,"capabilities":["docker","files","tcp"],"os":"linux","arch":"amd64"}}
```

- `register.node_id` 必填且必须等于凭据绑定节点；`capabilities` 必填数组（可为空数组），每项为字符串，未知项忽略、重复去重、字典序规范化后落库；`agent_version` 必填，SemVer 兼容规则见第 2.7 节；`protocol_version` 必填整数 `1`；`os`/`arch` 可选，仅诊断，不参与授权。

```json
{"version":1,"type":"registered","payload":{"session_id":"019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9b11","node_id":"019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a10","environment_id":"019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9c12","protocol_version":1,"server_time":"2026-12-25T09:00:00.000Z","heartbeat_interval_ms":5000,"heartbeat_timeout_ms":15000,"accepted_capabilities":["docker","files","tcp"]}}
```

- `session_id` 是 UUIDv7，同时作为本次成功注册写入的 `agent_registrations.id`（行主键）与控制面/日志关联标识（每次成功升级/注册新建一行，同节点重连不复用）；`heartbeat_interval_ms`/`heartbeat_timeout_ms` 固定 5000/15000，Agent 必须按服务端下发值执行（若未来协商调整，客户端不得硬编码覆盖）；当前 v1 服务端拒绝非 `1` 的 `protocol_version`。

```json
{"version":1,"type":"heartbeat","payload":{"seq":1,"sent_at":"2026-12-25T09:00:05.000Z"}}
{"version":1,"type":"heartbeat_ack","payload":{"seq":1,"server_time":"2026-12-25T09:00:05.012Z"}}
{"version":1,"type":"capabilities","payload":{"capabilities":["docker","files","tcp"]}}
{"version":1,"type":"capabilities_ack","payload":{"accepted":["docker","files","tcp"],"updated_at":"2026-12-25T09:01:00.000Z"}}
{"version":1,"type":"drain","payload":{"reason":"shutdown","grace_period_ms":1000}}
{"version":1,"type":"drain_ack","payload":{"drained_at":"2026-12-25T09:02:00.000Z"}}
{"version":1,"type":"revoke","payload":{"reason":"credential_rotated","revoked_at":"2026-12-25T09:03:00.000Z"}}
{"version":1,"type":"error","payload":{"code":"OWNERSHIP_LOST","message":"ownership lease lost","retryable":true}}
```

- `heartbeat.seq` 在单条隧道会话内从 1 严格递增；重复/回退/缺字段 → `MALFORMED_MESSAGE` + `1002`。服务端按 `seq` 回显 ack；乱序/迟到 ack 由 Agent 忽略（ack.seq < 最近已确认 seq）。
- `drain.reason` v1 固定 `shutdown`（副本排空/维护；升级不走隧道消息）；`grace_period_ms` 默认 1000，范围 0..10000；Agent 收到后立即进入排空态（停止本地非必要新操作、回 `drain_ack`），等待服务端关闭后快速重连。
- `revoke.reason` 枚举：`credential_rotated`、`credential_revoked`、`credential_expired`、`node_revoked`、`environment_deleted`；关闭码按第 2.9 节（过期用 `4401`，其余 `4403`）。
- `error.code` 为 `UPPER_SNAKE_CASE`；`message` 不得包含凭据、内部令牌、文件内容、宿主绝对路径或堆栈；`retryable` 仅提示优先按退避重连（`true`）还是等待人工/凭据重载（`false`），最终分类以第 2.5 节的终止态/等待重载/退避表为准（未知 `code` 不改变状态）。常见控制面 `code`：`MALFORMED_MESSAGE`、`PROTOCOL_VERSION_UNSUPPORTED`、`AGENT_VERSION_INCOMPATIBLE`、`NODE_MISMATCH`、`REGISTER_TIMEOUT`、`HEARTBEAT_TIMEOUT`、`KEEPALIVE_TIMEOUT`、`DRAIN_ACK_TIMEOUT`、`OWNERSHIP_LOST`、`CREDENTIAL_REVOKED`、`CREDENTIAL_ROTATED`、`CREDENTIAL_EXPIRED`、`NODE_REVOKED`、`ENVIRONMENT_DELETED`、`TOO_MANY_STREAMS`、`INTERNAL_ERROR`。

### 4.4 控制流状态机

`ws_connecting → ws_open → registering → active → draining → closing → closed`。状态迁移约束：

- `ws_open` 只接受 Agent 控制流上的 `register`；其他消息 → `MALFORMED_MESSAGE` + `1002`。`register` 后等待 `registered` 前不接受第二次 `register`。服务端自升级起 10s 未收到合法 `register` 触发 `REGISTER_TIMEOUT` + `4408`；Agent 自发送 `register` 起 10s 未收到 `registered` 主动关闭并按退避重连。
- `active` 接受 `heartbeat`、`capabilities`、`drain_ack` 与双向 `error`（`error` 仅作诊断/策略提示，不改变状态；按第 2.5 节分类可触发等待重载/终止/退避）；收到未知/乱序消息按协议错误处理。`capabilities` 与 `error` 不重置心跳计时。
- `draining` 在发送 `drain` 后进入：忽略/拒绝新数据流请求（服务端自身不再发），等待 `drain_ack` 或 grace 超时后关闭（`1001`）；Agent 在 `draining` 不再发送 `capabilities`。
- 任何阶段收到 `revoke` 后发送 `error`（可选）并以 `4403`/`4401` 关闭；Agent 进入等待凭证重载态。`heartbeat` 超时由服务端在任意 active 状态触发 `4408` + 释放租约；Agent 侧 ack 超时触发本地关闭与重连。

## 5. 数据面流前导与虚拟 host dialer

### 5.1 流前导（所有服务端发起的数据流）

服务端每打开一条数据流（奇数流 ID），首先写入流前导；之后字节流内容由流类型决定：

```
偏移  长度  字段
0     4     magic = "CNXS" (0x43 0x4E 0x58 0x53)
4     1     version = 1
5     1     kind (0x01 docker, 0x02 kubernetes, 0x03 files, 0x04 tcp)
6     2     flags = 0（大端；v1 必须为 0，非 0 拒绝）
8     4     meta_len（大端 uint32，1..65536）
12    meta_len  meta JSON 对象（UTF-8，必须为 JSON 对象）
```

- `meta` 上限 64 KiB，必须为 JSON 对象（`{}` 合法）；服务端可用字段：`request_id`（传播自入口请求的请求 ID，字符串）、`timeout_ms`（可选正整数，仅可收紧不能放宽默认超时）、按 kind 的附加字段（见各节）。Agent 必须忽略未知 meta 字段（前向兼容）但校验已知字段类型；非法前导（magic/version/kind/flags/meta 长度/JSON）→ 关闭流（FIN）并记录 WARN；`meta_len=0` 或超限拒绝。`flags` 在 v1 必须为 0，编码端（`EncodeStreamPreface`）与解码端（`ReadStreamPreface`）都必须拒绝非零 flags。
- Agent 侧读取前导超时 5s（自 Accept 起）；超时关闭流，防止恶意/异常流占用配额。服务端写完前导后立即开始对应协议（不等 ACK）。
- Agent 仅根据 `kind` 与 meta 选择本地配置的目标；**绝不允许 meta 携带任意 host/port 作为 dial 目标**（`tcp` 目标也必须经本地白名单校验，第 7 节）。

### 5.2 虚拟 host dialer（`docker` / `kubernetes`）

Agent 启动时按本地配置准备虚拟主机目标（不来自隧道数据）：

| 服务 | 本地目标配置（草案名，#36/#76 汇总） | 默认/允许 scheme | 说明 |
| --- | --- | --- | --- |
| Docker | `CONTAINIX_AGENT_DOCKER_ENDPOINT` | 默认 `unix:///var/run/docker.sock`；允许 `unix://`、`tcp://`、`tls://`/`https://` | TLS 模式必须配置 CA/客户端证书/密钥（`CONTAINIX_AGENT_DOCKER_TLS_CA`/`_CERT`/`_KEY`，草案名），最低 TLS 1.2，校验证书与主机名，禁止 `InsecureSkipVerify`。 |
| Kubernetes apiserver | `CONTAINIX_AGENT_APISERVER_ENDPOINT`（可选） | `https://host:port`（或本地测试 `http://` 仅回环） | 未配置时不声明 `kubernetes` 能力；TLS 最低 1.2、校验证书/主机名（可配置私有 CA，`CONTAINIX_AGENT_APISERVER_TLS_CA` 草案名），禁止跳过校验。 |
| 节点文件（能力声明） | `CONTAINIX_AGENT_FILES_ENABLED`（草案名，布尔，默认 `true`） | 本地开关（#36/#38 汇总） | `false` 时不声明 `files` 能力且拒绝 `files` 流（回 `FILE_UNSUPPORTED` metadata）；与第 6 节服务端模块/授权独立；根路径仍由控制面按 `environment_file_roots` 下发（Agent 本地不持久化根）。 |

- 能力声明条件：`docker` 需 Docker 端点配置有效；`kubernetes` 需 apiserver 端点配置有效；`tcp` 需 `AGENT_TCP_ALLOWLIST` 非空；`files` 需 `CONTAINIX_AGENT_FILES_ENABLED=true`（默认）。仅当配置有效且本地探测/握手策略允许时，Agent 在 `register.capabilities` 中声明对应能力（字典序 `docker`/`files`/`kubernetes`/`tcp`）；能力切换经 `capabilities` 整快照通知。配置错误在 Agent 启动时 fail-closed（拒绝启动并打印不含秘密的错误）。
- 每次打开 `docker`/`kubernetes` 流，Agent 对配置的本地目标建立连接（可复用连接池，但必须按流隔离 HTTP 请求状态，禁止跨流串响应；对 hijack/升级流使用独立连接）。Unix socket 使用 `net.Dial("unix", path)`；TCP/TLS 使用带超时的 `net.Dialer` 与 `tls.DialWithDialer`。
- 断开清理：服务端关闭/重置流、WebSocket 断开或请求上下文取消时，Agent 必须取消对应上游请求、关闭上游连接（含 hijack 连接）、停止复制 goroutine 并释放流配额；不得向已关闭流写回或重试已开始的上游副作用请求。Agent 进程退出时关闭所有上游连接并关闭 yamux/WS。

### 5.3 HTTP 反向代理流（`docker` / `kubernetes`）

- 前导之后，服务端在流上写入一个标准 HTTP/1.1 请求（`http.Request.Write` 等价语义：请求行 + 头部 + 空行 + 按 Content-Length 或 chunked 的 body）。请求目标必须为 origin-form（以 `/` 开头，不做 CONNECT/absolute-form）；Host 头保留为上游所需值（Docker daemon/apiserver 对 Host 不敏感或按配置）。请求头块上限 64 KiB（两侧均须限制读取）；`Expect: 100-continue` 不转发（Agent 直接读取 body，服务端不等待 100）；`Proxy-Connection`、`Proxy-Authorization`、`Proxy-Authenticate` 必须剥离；RFC 9110 hop-by-hop 头（`Connection` 列出的头、`Keep-Alive`、`TE`、`Trailer` 按实现处理、`Transfer-Encoding` 由两侧 HTTP 层重建）不得原样透传；仅保留 `Connection: Upgrade` + `Upgrade: tcp|websocket` 用于升级路径。禁用透明 gzip 解压，保持字节/内容语义。
- Agent 读取请求后执行策略检查（第 9 节，仅 Docker 且命中策略端点时缓冲 body）；随后将请求转发到本地虚拟目标（Docker daemon 或 apiserver）。Agent 必须限制该次请求的请求/响应头、body 与时间（第 11 节），并流式转发响应，不能把整个大响应读入内存。
- **普通响应**：Agent 按上游 HTTP/1.1 响应原样转发（状态行、头部、body 及 Content-Length/chunked 编码语义）；服务端解析响应并流式写回用户/内部调用方，遇到流式响应必须立即刷新（Go `httputil.ReverseProxy` 对流式/未知长度响应自动立即刷写，`FlushInterval: -1` 可显式表达；不要缓冲整响应）。
- **升级/hijack 响应**：Docker 的 `POST /exec/{id}/start`、`POST /containers/{id}/attach`（含 `/vX.Y` 前缀）在创建带 TTY/非 TTY 的交互流时会 hijack 连接；Docker 文档定义客户端可发送 `Upgrade: tcp` + `Connection: Upgrade` 提示代理，daemon 返回 `101 UPGRADED`，未发送时可能返回 `200 OK` + `Content-Type: application/vnd.docker.raw-stream`（TTY）或 `application/vnd.docker.multiplexed-stream`（非 TTY，8 字节头 `[stream_type,0,0,0,size_uint32_be]`）且无 Content-Length/Transfer-Encoding（close-delimited 原始流）。Kubernetes exec/attach 使用 `Upgrade: websocket` + `Sec-WebSocket-Protocol`（v5/v4 channel）。协议规则：
  - 若上游返回 `101 Switching Protocols`：Agent 将 101 状态行与头部转发到流，随后进入**原始双向字节透传**（不再做 HTTP 帧解析）；服务端解析响应头后必须直接对底层 yamux `Stream` 读写并保留 `bufio.Reader` 已缓冲的未消费字节（例如读侧复用同一 `bufio.Reader` 或 `io.MultiReader(buffered, stream)`，写侧直接 `stream.Write`；yamux 流读写可并发），与用户侧连接/帧双向复制直至任一侧结束/取消。**事实更正**：Go 1.27.5 中直接调用 `http.ReadResponse` 解析 101 时返回的 `Body` 是 `http.NoBody`，**不实现 `io.Writer`**（`readTransfer` 对 101/无 body 状态将 `Body` 设为 `NoBody`）；可写的 `readWriteCloserBody` 只由 `net/http.Transport` 的 `persistConn` 在 `RoundTrip` 路径为 101 构造（`respond` 中 `body := &readWriteCloserBody{...}`）。因此服务端不得写 `resp.Body`：应仅用 `http.ReadResponse` 解析状态行/头部（或等价 `textproto` 解析），随后直接使用底层流与缓冲读取器；仅当实现通过受控 `http.Transport` 发起并读取 101 时才可使用其可写 `Body`（v1 推荐前者）。
  - 若上游对已知 Docker hijack 端点（`/exec/{id}/start`、`/containers/{id}/attach`，允许版本前缀）返回 `200` 且 `Content-Type` 为 raw/multiplexed stream、无 `Content-Length` 且无 `Transfer-Encoding`：按同样规则在头部后切换为原始双向透传。服务端对这类响应可经 `http.ReadResponse` 读取 close-delimited `Body` 并向底层流写入 stdin（yamux 流读写可并发）；或直接用 `bufio.Reader` 解析头部后对底层流双向复制。无论哪种方式，都不得把 101 响应当作可写 `Body` 处理。
  - 非升级响应必须完整按 HTTP 语义结束（Content-Length/chunked/分块结束）；任一侧取消/流关闭时关闭上游连接并停止复制，不得泄漏 goroutine。
- **错误映射（Agent 合成响应）**：Agent 无法将请求交给上游（策略拒绝、dial/TLS 失败、超时、响应头超时、协议错误）时，合成 Docker 兼容的 HTTP 响应：`Content-Type: application/json`，body `{"message":"<无敏感细节的英文诊断>"}`，并附加内部头 `X-Containix-Tunnel-Error: <稳定码>`（可选 `X-Containix-Policy-Rule: <策略变量名>`）。该内部头只用于服务端映射，服务端在对外响应前必须剥离。状态码映射：

| 情形 | HTTP 状态 | `X-Containix-Tunnel-Error` | 说明 |
| --- | --- | --- | --- |
| 代理策略拒绝/策略 body 超限或不可读 | `403` | `AGENT_POLICY_DENIED` | Docker 兼容 `{"message":...}`；策略规则见第 9 节；服务端对外映射 `403 FORBIDDEN`（如需独立 UX 由 API 契约评审新增领域码）。 |
| 本地目标 dial/TLS 失败、上游不可达 | `502` | `UPSTREAM_UNAVAILABLE` | 服务端对外映射 `503 SERVICE_UNAVAILABLE` + `Retry-After: 1`（#33 无通用 502 码；领域层可经 API 契约评审新增 `ENVIRONMENT_UPSTREAM_UNAVAILABLE`）。 |
| 上游响应头超时/读取超时 | `504` | `UPSTREAM_TIMEOUT` | 服务端对外映射 `503 SERVICE_UNAVAILABLE` + `Retry-After: 1`。 |
| 请求头/请求非法（非 canonical、头超限、无效 HTTP） | `400` / `431` | `INVALID_REQUEST` / `HEADERS_TOO_LARGE` | 服务端映射 `400 INVALID_REQUEST` 或 `413`（取决于触发点）。 |
| 服务不支持（能力缺失/未知 kind） | `503` | `SERVICE_UNSUPPORTED` | 正常不应发生（服务端先查能力）；作为纵深兜底。 |
| 流并发超限/慢消费者 | `503` | `TOO_MANY_STREAMS` / `SLOW_CONSUMER` | 服务端映射 `503 AGENT_UNAVAILABLE` + `Retry-After: 1`。 |
| 内部错误 | `500` | `INTERNAL_ERROR` | 不返回堆栈/路径；服务端记录错误与请求 ID。 |

- 上游返回的任何 HTTP 响应（含 Docker 自身 `403/404/409/500` 与 `{"message":...}` JSON）按原状态/头/体透传；是否转换为平台错误外壳由 #92/#114 领域适配层按 API 契约处理（tunnel 层不改写上游语义）。Docker API 路径版本前缀（`/vX.Y`）原样透传给 daemon；Docker 文档规定未带版本前缀使用 daemon 当前版本且已弃用，平台侧优先显式版本前缀（由 #71/#92 选型）。

### 5.4 超时、取消与断开清理

- 连接/响应超时见第 11 节矩阵：本地目标 dial 5s（Unix/TCP）、TLS 握手 5s、上游响应头 30s、普通请求总时长 5m（可被调用方 context 缩短）、流式响应/长连接空闲 5m（任一方向有字节即重置）、写单次 30s。所有超时到期后取消上游请求并关闭流；对已可能产生副作用的请求不自动重试。
- Agent 收到流 EOF/FIN（服务端关闭写方向）时：普通 HTTP 请求按 HTTP 语义结束（不得提前中断响应读取）；hijack/流式场景将半关闭映射到上游连接（TCP 用 CloseWrite；Docker raw/multiplexed 流直接转发 EOF/关闭）；上游返回后把剩余响应写完并关闭流。
- 隧道断开（WebSocket 关闭/心跳超时/租约丢失）时，服务端取消该隧道所有在途流；Agent 关闭所有对应上游连接；TCP 流关闭连接；文件流停止读写并清理句柄；客户端（用户 WS/SSE/HTTP）按既有断线语义感知（用户 WS 以 `1011`/`1001` 等关闭并提示重连，不自动重放非幂等操作）。

## 6. 节点文件通道（`files` 流）

- 能力门槛：仅 Agent 声明 `files`（由本地 `CONTAINIX_AGENT_FILES_ENABLED`，默认 `true` 控制）且服务端节点声明可用时拨号；`modules.node_files`/`node_files_write`、RBAC、环境策略 `allow_node_file_write`、Elevation 与审计全部在服务端先判定（#142），Agent 只执行已认证控制面请求。若 Agent 本地开关为 `false` 却收到 `files` 流，读完流前导后回复 `metadata` 错误 `{"ok":false,"error":{"code":"FILE_UNSUPPORTED","message":"files disabled"}}` 并关闭流。
- 流前导 kind=`0x03`；meta JSON 字段：`request_id`（必填 string）、`op`（`list`|`stat`|`read`|`write`|`mkdir`|`delete`）、`root`（必填，管理员配置的节点本地绝对根路径，来自 `environment_file_roots`；仅管理员可配置）、`path`（必填 string，相对路径）、可选 `max_entries`（仅 list，默认/最大 5000）、可选 `max_bytes`（仅 read，默认/上限 4 GiB = 4294967296）。meta 未知字段忽略；服务端必须已完成路径词法校验。
- 前导之后双方使用 TLV 帧：`[type:1][length:4 大端][payload:length]`：
  - `0x01 metadata`：UTF-8 JSON 对象，≤64 KiB。请求/响应/错误元数据；错误为 `{"ok":false,"error":{"code":"<稳定码>","message":"..."}}`。
  - `0x02 data`：原始文件字节，1..256 KiB（`MaxFileDataBytes=262144`）；只允许在 `read` 响应或 `write` 请求方向出现。
  - `0x03 eof`：空负载，表示该方向数据结束（半关闭）。
- 操作语义（均为单层、非递归、不跟随符号链接）：
  - `list`：列出 `root/path` 直接子项（`path=""` 表示根），按名称字节序排序，最多 `max_entries=5000` 条，超出返回前 5000 条并带 `truncated:true`；每项含 `name`、`type`（`file`/`dir`/`other`）、`size`、`mode`（八进制权限位字符串/整数由 #142 schema 定）、`mtime`（RFC 3339 UTC 毫秒）、可选 `symlink:true`（仅标记不跟随；symlink 项不读取目标）。响应 `{"ok":true,"entries":[...],"truncated":false}` 后关闭流。
  - `stat`：返回单条元数据 `{"ok":true,"entry":{...}}`；不存在/符号链接/越界按错误码。不跟随符号链接（`O_NOFOLLOW`/`openat2` 校验）。
  - `read`：先发 `metadata {"ok":true,"size":N,"mode":...}`（可选；实现可先 `stat` 再流式），随后 `data` 分块（每帧 ≤256 KiB），结束发 `eof`；总字节超过 `max_bytes` 或实际大小 >4 GiB 返回 `FILE_TOO_LARGE`（若已发 metadata 则发错误 metadata 并关闭流；服务端不得把部分文件当成功）。`size=0` 直接 `metadata` + `eof`。
  - `write`：请求 metadata `{"op":"write"}` 后（如需）服务端发送 `data` 帧与 `eof`；Agent 以 `O_WRONLY|O_CREAT|O_TRUNC|O_NOFOLLOW`（不存在父目录不自动创建；root 内逐级 `openat`+`O_NOFOLLOW`/`openat2` 限制在根内）写入；总字节 >64 MiB（67108864）立即返回 `FILE_TOO_LARGE` 并停止读取/关闭流；成功发 `metadata {"ok":true,"bytes_written":N}` 并关闭。`write` 仅替换/新建单文件，不 chmod/chown、不递归、不批量、不改名/移动/复制（矩阵 FILE-02）。
  - `mkdir`：创建单层目录（父必须存在且在根内），已存在返回 `FILE_EXISTS`；返回 `{"ok":true}`。
  - `delete`：仅删除普通文件（不递归、不删目录，除非 #142 明确允许空目录；v1 删除文件）；不存在返回 `FILE_NOT_FOUND`；符号链接本身按 `FILE_IS_SYMLINK` 拒绝，不跟随目标。
- 路径安全（与安全基线第 7.3 节一致）：`path` 必须是 `/` 分隔的相对路径；空字符串只允许用于 `list`/`stat` 表示根；拒绝前导 `/`、反斜杠、NUL/控制字符、`.`/`..` 段、空段（`a//b`）、任一级符号链接与 `/proc`/设备/特殊文件（FIFO/socket/device）。Agent 在 Linux 使用 `openat2(rootFd, path, RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)`；无法使用 `openat2` 时按组件逐级 `openat`+`O_NOFOLLOW`（不得单独依赖 `os.Root`，因其允许根内符号链接）。`root` 必须是绝对路径且存在、为目录；不接受请求中 `root` 为相对路径/带 `..`。错误/日志/审计不包含宿主绝对路径与文件内容；审计记录相对路径/操作/结果由服务端 #142 完成。根内 bind mount/硬链接的残余风险按安全基线记录。
- 错误码（TLV metadata 错误对象 `code`）：`FILE_INVALID_PATH`、`FILE_NOT_FOUND`、`FILE_PERMISSION_DENIED`、`FILE_IS_SYMLINK`、`FILE_NOT_FILE`、`FILE_NOT_DIR`、`FILE_TOO_LARGE`、`FILE_TOO_MANY_ENTRIES`（仅请求参数越界）、`FILE_EXISTS`、`FILE_IO_ERROR`、`FILE_UNSUPPORTED`。服务端映射（#142 在 API 契约内定稿）：`FILE_INVALID_PATH`→`422 VALIDATION_ERROR`（`data.fields` path）或 `400`；`FILE_NOT_FOUND`→`404 NOT_FOUND`；`FILE_IS_SYMLINK`/越界→`404 NOT_FOUND`（不泄露宿主信息）或 `422`（由 #142 统一）；`FILE_TOO_LARGE`：写上传→`413 PAYLOAD_TOO_LARGE`（`data.max_bytes=67108864`）、内联预览→`413 NODE_FILE_TOO_LARGE`（1 MiB 由服务端限制）；`FILE_IO_ERROR`→`500 INTERNAL_ERROR`/`503`（不泄露路径）。
- 超时/限制：前导后响应 metadata 10s；数据帧间隔空闲 30s（任一方向超时取消并关闭流）；写总上限 64 MiB；读总上限 4 GiB（下载流式，不落内存）；并发受每隧道 64 流上限；慢消费者写超时 30s；断开清理关闭文件句柄。

## 7. TCP 中继（`tcp` 流）

- 用途：Agent 模式下 Helm 写路径（Helm CLI 经受控 TCP 中继访问集群 apiserver，矩阵 HELM-02）以及其他管理员白名单内的 TCP 目标；不支持 UDP。
- 能力门槛：Agent 仅当配置了非空 TCP 白名单时声明 `tcp`；缺失时 Helm 写路径返回 `503 HELM_AGENT_MODE_UNSUPPORTED` + `data.reason=agent_capability_missing`。服务端不对任意用户输入发起 TCP 中继；目标由受信领域服务（如 Helm）传入并同样受 Agent 白名单校验。
- 流前导 kind=`0x04`，meta JSON：`request_id`（必填 string）、`target`（必填 `host:port`）、可选 `timeout_ms`（仅可收紧）。`target` 按 `net.SplitHostPort` 解析：IPv6 必须使用方括号形式如 `[2001:db8::1]:6443`；拒绝带 zone 的地址（`%`）、空主机、非十进制/越界端口（1..65535）与前后空白。Agent 校验 target 命中本地白名单 `AGENT_TCP_ALLOWLIST`（草案名，#36/#76 汇总）后才拨号；**默认空列表 = 拒绝所有**。白名单语法：逗号分隔的 `host:port` 条目（host 为主机名或 IP 字面量，端口 1..65535；主机名比较不区分大小写，IP 字面量按规范化地址比较并拒绝 IPv4-mapped IPv6 写法；不支持通配符/网段/CIDR）；解析后的 canonical `(host, port)` 必须与条目精确匹配。无论白名单如何配置，始终拒绝链路本地/云元数据/组播/未指定/广播/文档/基准/保留/过渡地址（如 `169.254.0.0/16`（含 `169.254.169.254`）、`fe80::/10`、`fd00:ec2::254`、`metadata.google.internal`、`224.0.0.0/4`、`ff00::/8`、`0.0.0.0`、`::`、`192.0.2.0/24`、`198.18.0.0/15`、`198.51.100.0/24`、`203.0.113.0/24`、IPv4-mapped/6to4/NAT64 等，遵循安全基线第 7.1 节特殊用途地址规则）；RFC1918/回环/ULA 仅在命中精确白名单条目时允许。不跟随重定向（TCP 无重定向）。
- **域名解析与 DNS rebinding 防护**：目标主机为域名时，**仅解析一次**（`net.Resolver.LookupNetIP`/等价解析，计入下述总设置预算）；对返回的**每一个**地址都做上述禁止地址检查与规范化，任一地址违规即整体拒绝（fail-closed，不跳过坏地址）并回 `TCP_TARGET_DENIED`；解析结果必须非空。随后从已校验结果中固定选定地址（首选第一个；如需在预算内尝试后续备选，仅可使用本次已校验列表中的地址），以 IP 字面量 `net.JoinHostPort(ip.String(), port)` 直接拨号（IPv6 自动加方括号），**禁止二次解析或在拨号时交由 DNS 重新解析**。不允许由隧道 meta 指定任意 `host:port` 绕过白名单。
- 握手：Agent 读完前导后先完成校验、解析、拨号（全部在总预算内）；随后回一帧握手 `[status:1][meta_len:4 大端][meta JSON]`：
  - `0x00` 成功 + `{}`：之后进入原始字节双向透传。
  - `0x01` 失败 + `{"code":"<稳定码>","message":"...","retryable":false}`：随后关闭流；服务端据此返回错误（`TCP_TARGET_DENIED`→策略/白名单拒绝；`TCP_CONNECT_FAILED`/`TCP_CONNECT_TIMEOUT`→上游不可达/超时；`TCP_UNSUPPORTED`→不支持）。握手帧 meta ≤64 KiB。
- 拨号与超时：**总设置预算 5s**（`TCPRelaySetupTimeout`，自收到完整流前导起至握手帧发出，覆盖目标语法校验、白名单匹配、一次性 DNS 解析、全部地址校验、TCP 连接与握手帧写出；各步骤只能使用剩余预算，超时统一回 `TCP_CONNECT_TIMEOUT` 并关闭流，不再另计 5s 拨号导致超预算）；空闲超时 10 分钟（`TCPRelayIdleTimeout`，双方向均无字节即关闭两端）；无绝对总时长限制（长连接如 Helm/K8s API 调用）；写单次阻塞 30s（`TCPRelayWriteTimeout`）；半关闭传播：当一侧读到 EOF，向另一侧调用 `CloseWrite`（或 yamux `Close()` 发 FIN）并继续反向复制，直到两个方向都结束（双方 FIN）才释放流；出错/取消/空闲超时则关闭两端连接并关闭流（服务端/Agent 在支持时发送 yamux FIN；整会话异常由关闭隧道兜底，见 3.3 无公开单流 Reset）。
- 校验与日志：白名单拒绝返回握手错误 `TCP_TARGET_DENIED`，Agent 写本地结构化 WARN 日志（rule=`AGENT_TCP_ALLOWLIST`、target 仅记录 host:port，不含凭据/内容）；服务端对外映射 `403 FORBIDDEN`（Helm 写路径按领域语义映射，如 #118 定稿）；连接失败/超时映射 `503 SERVICE_UNAVAILABLE` + `Retry-After: 1`（或领域错误）；不得在日志中记录传输内容。

## 8. 用户终端 WebSocket 帧协议（exec）

### 8.1 入口与协商

- 入口：`GET /api/v1/docker/{envId}/containers/{id}/exec`（DKR-02）与 `GET /api/v1/kubernetes/{envId}/namespaces/{ns}/pods/{name}/exec`（K8S-03），均为 `surface=ws`、Cookie 会话认证、CSRF 不适用、限流 `exempt`（#33 路由元数据）。升级前完成认证、授权（`container:exec`）、对象/环境范围检查与环境策略/模块门控；失败返回标准 JSON 错误外壳（`401/403/404/409/503`）。**WebSocket 握手必须严格校验同源 `Origin`**（缺失/不匹配均拒绝，`403`；不接受 API Key/查询参数/子协议凭据），与安全基线 §2.3/§5.6 一致。连接存活期间每 15s 心跳复核、最迟 30s 重新按数据库事实校验会话/权限/环境可见性：已协商 `containix.exec.binary.v1` 时先发送**文本控制帧 `error`**（opcode `0x1`，见 8.2；尽力而为）再按 `4401`/`4403`/`4408` 发送 Close 并关闭；未协商的旧文本模式不发送任何 JSON 控制帧，仅以 Close `4401`/`4403`/`4408` 关闭。两种模式均不补发历史输出。
- 升级成功后，若客户端 `Sec-WebSocket-Protocol` 列表包含 `containix.exec.binary.v1`，服务端选择并回显该子协议，进入二进制模式；否则不回显任何子协议，保持旧文本兼容模式。服务端不得强制二进制帧破坏旧客户端；不协商扩展/压缩（`CompressionDisabled`）。
- 后端桥接：服务端通过隧道把 Docker exec（`POST /containers/{id}/exec` 创建 + `POST /exec/{id}/start` hijack，多路复用流 8 字节头解析为 stdout/stderr/合并）或 Kubernetes apiserver exec（WebSocket `v5.channel.k8s.io` 首选、`v4.channel.k8s.io` 回退，流 ID 0 stdin/1 stdout/2 stderr/3 error/4 resize/255 close）桥接为下述用户帧协议；**v1 统一 Docker 容器 exec 与 K8s Pod exec 使用 `containix.exec.binary.v1`**，旧文本模式两者均保留（决策见 ADR 0021/0022，矩阵 5.1 待定项据此关闭）。K8s apiserver 需支持远程命令 WebSocket（v4/v5）；不支持时返回 `503 SERVICE_UNAVAILABLE`（升级前）或 `1011` 关闭（升级后），并在领域错误中说明（#114）。

### 8.2 二进制模式（`containix.exec.binary.v1`）

- **二进制消息**（opcode `0x2`）布局：`[stream_id:1][data:0..65535]`，整条消息 ≤64 KiB（`MaxExecMessageBytes=65536`）。`stream_id`：
  - `0x00` stdin：仅客户端→服务端。
  - `0x01` stdout：仅服务端→客户端。
  - `0x02` stderr：仅服务端→客户端。
  - 其他值或方向违反（客户端发 0x01/0x02、服务端发 0x00）→ 协议错误，接收方以 `1002` 关闭；不得转发。
  - 空 data 允许但无效果；服务端输出按 ≤32 KiB 分块（单条消息仍 ≤64 KiB）；客户端输入单条 ≤64 KiB，超出以 `1009` 关闭或由客户端自行分片。接收方读取超限消息按 `1009` 处理。
- **控制消息**（**文本消息** opcode `0x1`，非二进制帧）为 UTF-8 JSON 对象，≤4 KiB（`MaxExecControlBytes=4096`），严格字段（未知字段/类型错误/越界/尾部多余数据 → `1002` 关闭）；编码端仅接受 `ResizeControl`（`resize`）、`ExitControl`（`exit`）、`ErrorControl`（`error`）三种值类型并校验字段，拒绝 map/string/未知类型：
  - 客户端→服务端 `resize`：`{"type":"resize","cols":<1..65535>,"rows":<1..65535>}`；更新上游 TTY 大小（Docker `/exec/{id}/resize?h=&w=` 或 K8s resize 通道）；非 TTY exec 收到 resize 时忽略并继续（兼容客户端默认发送），不视为错误。
  - 服务端→客户端 `exit`：`{"type":"exit","code":<int>,"signal":"<可选>"}`；进程结束/收到上游退出码时发送（退出码 0..255；被信号终止时 `code` 取 128+signal 或上游语义，#114 统一，`signal` 可为空）。发送后服务端按顺序发 Close `1000`（正常结束）。
  - 服务端→客户端 `error`：`{"type":"error","code":"<UPPER_SNAKE_CASE>","message":"<诊断>"}`；在非正常关闭前发送（如上游不可用 `AGENT_UNAVAILABLE`、慢消费者 `SLOW_CONSUMER`、权限撤销 `FORBIDDEN`、认证失效 `UNAUTHENTICATED`），随后按对应关闭码（`1011`/`1008`/`4403`/`4401` 等）关闭。`message` 不含内部路径/凭据/堆栈。该控制帧始终为**文本帧**，不得以二进制帧发送；未协商二进制的旧文本模式不得发送（见 8.3）。
  - 允许的控制类型与方向固定为上述三种；客户端发 `exit`/`error` 或服务端发 `resize` → `1002`。
- **关闭序列**：进程正常结束 → 服务端尽量刷新全部 stdout/stderr 二进制帧 → 发送文本控制帧 `exit` → 发送 Close `1000` → 等待客户端 Close 回应 ≤5s → 关闭底层连接。客户端发起 Close → 服务端停止转发 stdin，关闭上游输入/连接（不强行杀死容器内进程；exec 进程可能由容器内自行结束），回 Close 并关闭；不发送 `exit`。协议错误 → 发送文本控制帧 `error`（可选）后以 `1002`/`1003`/`1009` 关闭。认证/权限失效（已协商二进制）→ 先发文本控制帧 `error`（可选）再按 `4401`/`4403`/`4408` 关闭。服务端关停/排空 → 文本控制帧 `error{code:"GOING_AWAY"}`（可选）+ `1001`。客户端收到 Close 后按 RFC 6455 回应并停止发送。
- 与 K8s 的映射：K8s `v5.channel.k8s.io` 的 channel 0/1/2 直接映射 stdin/stdout/stderr；channel 3 error（JSON `metav1.Status`）转换为服务端 `error`/退出状态；channel 4 resize 与上述 resize 同语义；channel 255 close 用于 stdin EOF（v5）；服务端负责协议转换，用户客户端只看到本规范帧。

### 8.3 旧文本兼容模式（未协商子协议）

- 文本帧（opcode `0x1`）承载 UTF-8 终端数据：客户端→服务端为 stdin；服务端→客户端为 stdout/stderr 合并输出（上游非 UTF-8 字节以 U+FFFD 替换后发送，因 WebSocket 文本帧必须是合法 UTF-8；需要字节精确/分离 stderr 的新客户端必须协商二进制子协议）。
- 控制帧仅客户端→服务端识别的 `resize`：文本帧必须能严格解析为仅含 `type`、`cols`、`rows` 三字段且 `type="resize"`、宽高 1..65535 的 JSON 对象（允许空白），才作为 resize 控制；其余文本帧（含形似但多字段/越界/其他 type/非法 JSON）一律按 stdin 原始文本处理，避免误伤终端输入。服务端→客户端不发送任何 JSON 控制帧（避免与终端输出混淆），包括认证/权限失效时也不发 `error` JSON：进程退出仅以 Close `1000` 表示，没有独立退出码；错误/超时以 Close 码（`1008`/`1011`/`4401`/`4403`/`4408` 等）表达。旧模式不提供独立 stderr、exit 控制消息与 `1009` 细分（超大文本消息仍按 `1009`）。
- 二进制子协议协商由客户端选择；服务端不强制升级旧客户端；新前端（#148/#151）应优先使用 `containix.exec.binary.v1`。

## 9. Agent 代理策略过滤（ENV-10，纵深防御）

- 作用位置：仅 Agent 的 Docker HTTP 反向代理流（kind=`docker`），对规范化后的 Docker API 路径生效；`/api/v1/...` 平台 API 不经过本策略；Kubernetes/TCP/files 不受本组变量控制（各自策略见第 6/7 节与服务端授权）。**本策略是纵深防御而非安全边界**：服务端 RBAC、环境安全策略（`allow_privileged`/`allow_host_mounts`/`allow_node_file_write` 等）、模块门控与审计仍是权威控制，Agent 策略命中直接拒绝以缩小被攻破服务端的爆炸半径。
- 配置变量（名称与矩阵 ENV-10 一致；非法配置导致 Agent 启动失败 fail-closed；运行时修改需重启/SIGHUP 重载且不中断现有连接）：

| 变量 | 类型/默认 | 作用与拒绝规则 |
| --- | --- | --- |
| `AGENT_POLICY_MAX_BODY_BYTES` | 整数，默认 `1048576`（1 MiB）；合法范围 `1..67108864`（64 MiB） | 仅对受检端点（`POST /containers/create`、`POST /containers/{id}/exec`）的请求体生效：先看 `Content-Length`（若声明 > 上限立即拒绝），再流式读取至多上限+1 字节；超限、声明长度与实际不符、读取错误（连接中断/解压失败等）→ **fail-closed 403** `AGENT_POLICY_DENIED`，不转发任何字节给 daemon。未超限则将原始字节重放给 daemon（不得改变请求体内容/头）。其他端点不缓冲、不限此值（流式透传，平台层另有请求体上限）。 |
| `AGENT_ALLOW_PRIVILEGED` | 布尔，默认 `false` | 仅 `POST /containers/create`：`HostConfig.Privileged == true` 且为 false → 403。缺失/false 允许。仅检查容器创建；exec `Privileged`、`CapAdd` 等未覆盖（见缺口表）。 |
| `AGENT_ALLOW_HOST_MOUNTS` | 布尔，默认 `true` | 仅 `POST /containers/create`：为 false 时拒绝任何宿主挂载（`HostConfig.Binds` 非空或 `HostConfig.Mounts[]` 中 `Type=="bind"`）；为 true 时放行但继续应用 `AGENT_HOST_MOUNT_DENYLIST`。 |
| `AGENT_HOST_MOUNT_DENYLIST` | 逗号分隔绝对路径；未设置/空串取默认 `/var/run/docker.sock,/run/docker.sock,/` | 仅 `POST /containers/create`：对每个 bind 源（`HostConfig.Binds` 中每条 `source:dest[:opts]` 的 source 部分；`HostConfig.Mounts[]` 中 `Type=="bind"` 的 `Source`）做 `path.Clean` 后检查：等于任一条目，或（条目不为 `/` 时）是某条目的祖先目录（如挂载 `/var/run` 覆盖 `/var/run/docker.sock`）→ 拒绝；无法解析的 bind 语法/非绝对源路径 → fail-closed 拒绝。仅词法比较，符号链接等价路径不覆盖（缺口）。 |
| `AGENT_EXEC_ALLOWLIST` | 逗号分隔可执行名（basename，不含 `/`）；默认空 = 不启用此检查 | 仅 `POST /containers/{id}/exec`：要求 `Cmd` 为非空字符串数组，取 `path.Base(Cmd[0])` 必须等于白名单某项（区分大小写）。空/缺失/非数组 Cmd → 不通过（空列表时不启用此项但仍受 `AGENT_DENY_SHELL_METACHARS` 等检查；Cmd 缺失/非法由 daemon 或后续校验处理，规范要求本策略 fail-closed：若启用 allowlist 且 Cmd 非法 → 拒绝）。 |
| `AGENT_DENY_SHELL_METACHARS` | 布尔，默认 `true` | 仅 `POST /containers/{id}/exec`：检查 `Cmd` 数组每个元素（UTF-8 字符串，允许空格/普通 Unicode）；若包含任一 shell 元字符 `;`、`&`、`|`、`$`、反引号、`(`、`)`、`<`、`>`、换行 `\n`/`\r` 或 NUL → 拒绝。为 false 时跳过此检查（仍受 allowlist）。这是启发式纵深防御，不解析 shell；已知不覆盖引号/反斜杠/通配符/环境变量展开等绕过面。 |

- 受检端点归一化：Agent 对请求 URI 做严格规范检查（拒绝 absolute-form/CONNECT/`*`；解码一次；拒绝 NUL、反斜杠、控制字符、重复斜杠、`.`/`..` 段、百分号编码的 `/`/`\`；拒绝 `path.Clean` 后与原路径不一致的请求，返回 Docker 兼容 `400 {"message":...}` 或对策略相关请求 fail-closed `403`）；然后剥离最多一个前导版本段 `^/v[0-9]+\.[0-9]+` 得到规范路径 `p`：`p == "/containers/create"` 走创建策略；`p` 匹配 `^/containers/[^/]+/exec$`（单段非空容器 ID/名）走 exec 策略。其他路径（如 `/build`、`/services/create`、`/volumes/create`、`/networks/create`、含 `/vX.Y` 之外前缀的路径）不检查。`POST /containers/{id}/exec` 的 `Cmd` 与 `Tty`/`Attach*` 等字段通过严格 JSON 解码到最小结构（未知字段忽略以兼容新 API 字段；`Privileged` 字段**不检查**以保持旧边界缺口）；解码失败/类型错误 → fail-closed 403（`POLICY_DENIED`），不发给 daemon。
- 拒绝响应与日志：命中任一策略（含 body 超限/不可读/JSON 解码失败/路径规范化失败且命中策略端点）返回 HTTP `403`、`Content-Type: application/json`、body `{"message":"agent policy denied"}`（可含不含敏感信息的规则短名诊断，但不得回显请求体/路径详情/内部配置），并附加内部头 `X-Containix-Tunnel-Error: AGENT_POLICY_DENIED` 与 `X-Containix-Policy-Rule: <变量名>`；同时写本地结构化 `slog` WARN：`event=agent.policy_denied`、`rule`、`method`、`path`（仅规范路径或脱敏路径，不记 body/headers/凭据）、`request_id`（若经 `X-Request-Id` 传播）。被拒绝请求不发送到 daemon；服务端收到后剥离内部头并映射 `403 FORBIDDEN`（审计由服务端在领域层写入拒绝事件，Agent 本地日志不算审计）。
- **已知未覆盖缺口（保持旧边界，不在 #35 扩大）**：`/build`、`CapAdd`、`PidMode`/`IpcMode`/`NetworkMode`/`UsernsMode=host`、`Devices`、exec `Privileged`、符号链接等价路径、service/volume/network 创建、容器 `HostConfig` 中除上述外的其他危险字段、非 `POST` 方法与非规范路径由 daemon 处理的边缘情况。最终约束必须在服务端 RBAC/环境安全策略；本策略不得被当作唯一防线，也不承诺拦截所有逃逸。

## 10. 多副本内部转发契约（`/internal/*`）

- 入口副本完成认证、授权、用户审计与领域校验；若节点隧道在另一存活副本，通过 `replicas.internal_url` 转发 `/internal/tunnel/{nodeId}/stream`（#78 实现），透传 `X-Request-Id` 与 `X-Containix-Internal-Token`；转发跳只校验内部令牌并执行传输，**不重复用户授权/不写重复用户审计**（ADR 0011）。
- 认证与错误（与 #32/#33 对齐）：
  - `/internal/*` 路由在路由注册表声明 `auth=internal_token`、`rate_limit=exempt`、`audit=["none"]`（用户审计在入口副本）。
  - 未启用内部转发或未配置 `CONTAINIX_INTERNAL_TOKEN`（或令牌 <32 字节）时，`/internal/*` 返回与未注册路由一致的 `404 NOT_FOUND`；HA/内部转发启用而令牌缺失/不足则启动 fail-closed（#38）。
  - 令牌头固定 `X-Containix-Internal-Token`；常量时间比较；缺失/非法/格式错误 → `401 UNAUTHENTICATED`（不带 `WWW-Authenticate`，JSON 外壳）；永不记日志；不跟随重定向；`internal_url` 启动校验（ADR 0011/security baseline）。
  - 未知节点/路由 → `404 NOT_FOUND`；归属已变更/非本副本持有 → `409 AGENT_OWNERSHIP_CONFLICT`（握手前，可刷新重试一次，见下）；本副本排空/未持有但无其他存活持有者 → `503 INTERNAL_FORWARD_UNAVAILABLE` 或 `AGENT_UNAVAILABLE` + `Retry-After: 1`；数据库不可用 → `503 SERVICE_UNAVAILABLE` + `Retry-After: 1`；节点离线/隧道不可用/能力缺失 → `503 AGENT_UNAVAILABLE` + `Retry-After: 1`。
- 路由清单（v0.1.0 内部转发路由表；新增必须登记并经安全基线评审）：

| 路由 | 方法/升级 | 用途 | 承接 |
| --- | --- | --- | --- |
| `/internal/tunnel/{nodeId}/stream` | `GET` + WebSocket Upgrade（子协议 `containix.internal.v1`） | 将一条隧道数据流从入口副本中继到归属副本 | #78（协议 #35 本文） |
| `/internal/scan/export` | `POST` | 镜像扫描结果导出（矩阵 ENV-09 既有保留项） | 扫描领域（#103/#104 等） |

- `/internal/tunnel/{nodeId}/stream` 细节：
  - 请求头：`Authorization` 不参与；`X-Containix-Internal-Token`（必需）、`X-Containix-Stream-Kind`（`docker`|`files`|`kubernetes`|`tcp`，必需）、`X-Request-Id`（透传）、可选 `X-Containix-Agent-Version` 诊断。归属副本校验令牌、路径 `nodeId` 与自身租约/在线隧道、能力与流配额；失败在升级前返回 JSON 错误外壳（`401/404/409/503`）；成功 `101` 回显 `containix.internal.v1`（不接受其他子协议）。
  - 内部 WebSocket 二进制消息帧：`[frame_type:1][payload]`：`0x00 DATA`（payload 1..65548 字节，上限 `MaxInternalDataBytes = StreamPrefaceHeaderBytes(12) + MaxStreamMetaBytes(65536) = 65548`，携带原始隧道流字节；首条 DATA 必须以完整流前导 `CNXS` 开头且 kind 与 `X-Containix-Stream-Kind` 一致，归属副本校验后才写入新开的 yamux 流；最大 `meta_len=65536` 的前导恰好 12+65536=65548 字节，可一次装入首条 DATA，单条内部 WS 消息上限为 1+65548=65549 字节 `MaxInternalMessageBytes`）、`0x01 FIN`（空负载，传播半关闭：入口完成请求发送或归属完成响应发送）、`0x02 RESET`（空负载，中止双方并取消 yamux 流/上游）。DATA 空负载或超 65548、FIN/RESET 带负载、文本帧/未知类型 → `1002`；超限 `1009`。流前导不跨 DATA 拆分；若未来允许拆分需同步修改规范与常量并补边界测试。
  - 归属副本打开 yamux 流（前导由入口副本提供并校验），双向复制 `DATA` ↔ yamux 字节；收到 `FIN` 对目标流调用 `Close()` 半关闭并继续另一方向；收到 `RESET` 或 WS 关闭/超时则取消流、关闭连接并释放配额。入口副本把用户请求/响应（HTTP 流、用户 exec WS 帧、文件 TLV、TCP 原始字节）桥接到内部流。
  - 重试规则（ADR 0011/NF-06）：入口副本在**尚未升级/尚未发送任何 DATA** 前收到 `409 AGENT_OWNERSHIP_CONFLICT` 时，从数据库刷新归属后至多重试一次；若刷新后仍冲突/无存活归属/转发不可达，返回 `503 AGENT_UNAVAILABLE` 或 `503 INTERNAL_FORWARD_UNAVAILABLE` + `Retry-After: 1`；一旦升级发送 DATA（流式开始或可能产生副作用）不得重试，直接向客户端报告失败（升级前 503；升级后关闭码/错误）。内部转发请求不自动重试非幂等操作。
  - 关闭：内部 WS 使用与第 2.4 节一致的关闭码（`4409` 归属丢失/被围栏、`4408` 超时、`4403`/`4401` 策略/认证、`1011` 内部错误、`1001` 排空）；入口副本转换为对外错误（升级前 HTTP 映射；升级后关闭用户连接/流）。

## 11. 错误码、超时与重试矩阵

### 11.1 隧道错误码与对外映射

| 隧道错误码（`error.code` / `X-Containix-Tunnel-Error` / 流错误） | 触发 | 对外/平台映射（#33 现有码；领域层按 API 契约使用） |
| --- | --- | --- |
| `INVALID_REQUEST` | 非法握手子协议/请求/路径/HTTP 头 | `400 INVALID_REQUEST`（WS 握手协议错误可能为库纯文本 400/426） |
| `UNAUTHENTICATED` | 节点凭据缺失/非法/过期/吊销、混合凭据 | `401 UNAUTHENTICATED` + `WWW-Authenticate: Bearer realm="containix"`（Agent 机器端点；内部端点无挑战） |
| `FORBIDDEN` / `NODE_REVOKED` / `ENVIRONMENT_DELETED` | 有效凭据但节点吊销/策略拒绝/环境删除（不一致兜底） | `403 FORBIDDEN` |
| `NOT_FOUND` | 未启用路由/未知路径/未知节点 | `404 NOT_FOUND`（统一消息、无 data） |
| `AGENT_OWNERSHIP_CONFLICT` | 租约被其他存活副本/健康旧隧道持有 | `409 AGENT_OWNERSHIP_CONFLICT`（内部/Agent 协议；不返回给外部用户 API） |
| `AGENT_UNAVAILABLE` | 无存活归属/Agent 离线/能力缺失/流配额耗尽/慢消费者 | `503 AGENT_UNAVAILABLE` + `Retry-After: 1` |
| `INTERNAL_FORWARD_UNAVAILABLE` | 入口副本无法到达归属副本/归属排空 | `503 INTERNAL_FORWARD_UNAVAILABLE` + `Retry-After: 1` |
| `SERVICE_UNAVAILABLE` | 数据库不可用/依赖不可用 | `503 SERVICE_UNAVAILABLE` + 可选 `Retry-After` |
| `AGENT_POLICY_DENIED` | Agent 本地策略拒绝（Docker 403） | 对外 `403 FORBIDDEN`（无细节；如需展示原因由 #62/#92 经契约评审新增领域码）；Docker 兼容体只在隧道层 |
| `PAYLOAD_TOO_LARGE` / `BODY_TOO_LARGE` | 上传/策略 body 限制（策略命中按 403 处理） | 节点文件写/上传 `413 PAYLOAD_TOO_LARGE`；内联预览 `413 NODE_FILE_TOO_LARGE` |
| `UPSTREAM_UNAVAILABLE` / `UPSTREAM_TIMEOUT` | 虚拟 host 本地 daemon/apiserver 不可达/超时 | `503 SERVICE_UNAVAILABLE` + `Retry-After: 1`（#33 无通用 502/504 码；领域层可评审新增） |
| `FILE_*` / `TCP_*` | 文件/TCP 流错误（第 6/7 节） | 见各节映射 |
| `PROTOCOL_VERSION_UNSUPPORTED` / `MALFORMED_MESSAGE` / `MESSAGE_TOO_LARGE` / `INVALID_STREAM` | 协议错误 | 隧道关闭 `1002`/`1009`；Agent 重连；运维日志告警 |
| `AGENT_VERSION_INCOMPATIBLE` | 版本兼容窗口外 | 握手注册后 `1008`；兼容性端点返回 `compatible=false` |
| `CAPABILITY_UNSUPPORTED` / `SERVICE_UNSUPPORTED` | 能力缺失/未知服务 | 按第 2.7 节能力表；`tcp` 缺失 Helm 为 `503 HELM_AGENT_MODE_UNSUPPORTED` + `agent_capability_missing` |
| `OWNERSHIP_LOST` / `TOO_MANY_STREAMS` / `SLOW_CONSUMER` / `INTERNAL_ERROR` | 租约丢失/并发/背压/内部错误 | 关闭 `4409`/映射 `503 AGENT_UNAVAILABLE`/`500 INTERNAL_ERROR`（不泄露内部细节） |

### 11.2 超时与重试矩阵

| 阶段/流 | 超时/限制 | 重试规则 |
| --- | --- | --- |
| Agent→Server 连接 | TCP dial 10s、TLS 握手 5s、WS 握手响应 10s | 失败按 2.5 退避重连；不在同一时刻并发多条隧道 |
| Tunnel 注册 | Agent 自升级后 5s 内发送 `register`（`RegisterSendTimeout`）；服务端自升级起 10s 未收到合法 `register` → `REGISTER_TIMEOUT` + `4408` 并释放租约；Agent 自发送起 10s 未收到 `registered`（`RegisterTimeout`）→ 本地关闭按 2.5 退避重连 | 超时关闭/重连；`registered` 前不发起数据流；服务端与 Agent 计时起点不同但各 10s 窗口明确 |
| 隧道保活 | 应用心跳 5s/15s；WS Ping 15s/Pong 10s；yamux keepalive 15s + 写超时 10s | 任一失败关闭并重连；`4408` |
| 归属租约 | TTL 30s、续约 10s；续约 CAS 失败立即自围栏 | 不自愈旧租约；关闭 `4409` 并重连竞争 |
| 副本心跳（#30/#78） | 5s 写、15s 失联 | 失联副本的归属可被接管 |
| 内部转发握手 | 连接/响应头超时 10s（入口→归属） | 仅 `409` 且未发送 DATA 时可刷新归属重试 1 次；其余按 503 + `Retry-After: 1` |
| 控制面消息 | 单条 ≤64 KiB；控制流读空闲由心跳覆盖 | 协议错误不重试消息，直接断链重连 |
| yamux | AcceptBacklog 256；64 并发流；窗口 1 MiB；打开 ACK 15s；写超时 10s | 流级失败按所属服务错误返回；会话级错误断链重连 |
| Docker/K8s HTTP 流 | 本地 dial 5s、TLS 5s、响应头 30s、普通请求总 5m、流式空闲 5m、写阻塞 30s、头 64 KiB | 连接前失败可返回错误由调用方决定；**已发送请求/可能产生副作用后不自动重试**；幂等只读请求由上层按需重试（受退避/上限） |
| 文件流 | 元数据 10s、数据空闲 30s、写总 64 MiB、读总 4 GiB、单帧 256 KiB | 不自动重试写/删；读失败重试由用户/上层决定 |
| TCP 中继 | **总设置预算 5s**（`TCPRelaySetupTimeout`，自收到完整流前导至握手帧发出：目标解析/白名单/一次性 DNS 解析+全部地址校验/TCP 连接/握手帧）；空闲 10m（`TCPRelayIdleTimeout`）；写阻塞 30s（`TCPRelayWriteTimeout`） | 不自动重试已连接流；白名单拒绝不重试；预算内未完成回 `TCP_CONNECT_TIMEOUT` 并关闭流 |
| 用户 exec WS | 单消息 64 KiB、控制 4 KiB、输出分块 ≤32 KiB、鉴权复核 15s/最迟 30s | 实时流不补发、不自动重放；断线由用户重连 |
| 策略 body 读取 | 最多 `AGENT_POLICY_MAX_BODY_BYTES`+1；超限/读错 403 | 不重试，不转发部分 body |

## 12. 可观测性、脱敏与安全边界

### 12.1 日志、审计与指标

- 结构化日志统一 `slog` JSON + `request_id`（`X-Request-Id` 透传；控制面/流级错误带 `node_id`、`session_id`、`stream_id`、`kind`）。**永不记录**：节点凭据/入网凭据/内部令牌明文或哈希、`Authorization` 头、文件内容与宿主绝对路径、终端 stdin/stdout/stderr 内容、Docker/K8s 请求/响应体（可能含 env/secret）、策略受检 body、TLS 私钥。路径日志仅记录规范相对路径/操作类型或省略；错误日志记录错误分类与请求 ID，不记录堆栈/内部地址。
- Agent 本地日志仅用于诊断（policy denial WARN、连接状态、重连原因、错误分类）；服务端审计以用户/系统为主体，由服务端领域服务通过既有审计哈希链写入。隧道相关建议审计事件名（最终由 #66 定稿，草案）：`agent.enrolled`、`agent.credential.rotated`、`agent.credential.revoked`、`agent.tunnel.connected`、`agent.tunnel.disconnected`、`agent.tunnel.auth_failed`、`agent.capabilities.updated`、`node.revoked`、`agent.policy_denied`（仅服务端映射出的拒绝）；审计详情不含秘密/文件内容/宿主绝对路径。
- Prometheus 指标（受保护端点，低基数标签；禁止 node_id/env_id/原始路径/错误文案作为标签）：`containix_tunnel_active_connections`、`containix_tunnel_connects_total{result}`、`containix_tunnel_disconnects_total{reason}`、`containix_tunnel_streams_open{kind}`、`containix_tunnel_stream_duration_seconds{kind,outcome}`、`containix_tunnel_heartbeat_lag_seconds`、`containix_tunnel_reconnects_total{reason}`、`containix_agent_policy_denials_total{rule}`、`containix_files_ops_total{op,outcome}`、`containix_tcp_relay_total{outcome}`。限流/拒绝日志不记录敏感值。

### 12.2 安全边界

- **TLS/mTLS 与终止位置**：Agent 必须使用 `wss://`/`https://`（TLS 1.2+，校验证书与主机名，私有 CA 显式配置，禁止 `InsecureSkipVerify`）；仅回环地址（`localhost`/`127.0.0.1`/`::1`）允许明文 `ws://`/`http://` 用于本地开发，Agent 对其他明文 URL 启动失败。TLS 可在 `containix` 进程终止，也可由受信反向代理终止；反代必须支持 WebSocket Upgrade、透传 `Authorization`/`Sec-WebSocket-Protocol`/`Host`、不缓冲长连接/SSE、空闲超时 ≥60s 且不限制长连接总时长；终止后的反代到应用内网为运维信任域（与 Cookie 会话同一边界）。**v1 不要求 mTLS**（节点凭据 Bearer + TLS 服务器认证已满足；引入 mTLS 需新 ADR 与签发轮换机制）；`Authorization` 只在 TLS 握手后的 HTTP 头中传输，不进 URL/日志/子协议。
- **凭据存储**：Agent 优先从 `CONTAINIX_AGENT_CREDENTIAL_FILE`（草案名）读取节点凭据文件：以 `O_NOFOLLOW` 打开（或等价不跟随符号链接），`fstat` 确认是普通文件、属主为当前有效 UID，且权限满足 `mode & 0o077 == 0`（组/其他任何读写执行位都拒绝），否则拒绝启动/重载并报错（不含文件内容）；写入使用同目录唯一临时文件（`O_CREAT|O_EXCL`、0600）→ 写入 → `fsync` → 原子 `rename`（目录权限由运维保证）。旧凭据从内存清除；支持 SIGHUP/文件变更重载。若凭据文件存在但校验失败，拒绝启动/重载且绝不回退到 `CONTAINIX_AGENT_TOKEN`；两者同时配置且文件存在有效时以文件为准（token 忽略）；首次入网前文件缺失仅当同时配置了 `CONTAINIX_AGENT_ENROLLMENT_TOKEN` 时允许，否则启动失败。环境变量 `CONTAINIX_AGENT_TOKEN`（草案名）仅作凭据文件缺失时的替代且需注意进程环境可见性（不派生 `_FILE` 变体）；不写入日志、崩溃转储、命令行参数或指标。服务端只存哈希与展示前缀（安全基线第 1 节）。入网 join token 仅在首次入网时使用，展示一次后不保留。
- **防止 shell 拼接**：服务端与 Agent 不得对隧道/API 输入做 shell 字符串拼接；Docker/K8s API 以结构化 HTTP/JSON 转发，exec 终端输入仅作为原始字节流/JSON Cmd 数组传递，文件通道使用系统调用（`openat2`/`openat`+`O_NOFOLLOW`），TCP 直接 `net.Dial`，策略检查基于 JSON 解码/字符串扫描而非执行 shell。Agent 升级执行器（若启用 `CONTAINIX_UPGRADE_COMMAND`）仅来自本地管理员配置、不经隧道输入插值（#145/#76）。
- **不可信输入**：所有控制面/流 meta/JSON 严格限长与解码（≤64 KiB/层、未知字段按各自规则忽略/拒绝）；HTTP 代理拒绝非规范目标、头注入（Go `net/http` 已拒绝 CRLF）、hop-by-hop 透传；文件路径防止逃逸与符号链接；TCP 目标白名单默认拒绝；策略 body 超限 fail-closed；错误响应不回显内部细节。
- **幂等与副作用**：隧道层不自动重试非幂等操作；归属变更仅允许单次刷新重试且仅在未发送请求体/未产生副作用前（第 10 节/ADR 0011）。

## 13. 测试落点与下游验收映射

- 本 issue 已提供可执行规格测试 `internal/tunnel/protocol`（纯 Go、`CGO_ENABLED=0`，随 `mise run test`/`mise run verify` 运行）：
  - 常量：协议版本/子协议/能力集合字典序 `docker, files, kubernetes, tcp`/全部导出超时常量（assert 值）/yamux 配置/关闭码/流类型/chunk 上限/节点凭据 48 字符格式/内部 DATA 65548 与消息 65549 上限。
  - 版本兼容：`CompatibleVersions` 向量 `1.5.0↔1.4.9` 兼容、`1.4.0↔1.5.0` 兼容、`1.5.0↔1.3.9` 不兼容、`0.1.0↔0.1.9` 兼容、`0.1.0↔0.2.0` 不兼容、空/非法版本不兼容（`TestCompatibleVersions`，位于 `internal/tunnel/protocol/protocol_test.go`）。
  - 控制面：4 字节大端长度前缀、信封字段与 Golden JSON、payload 字段名（含省略规则）、0 长度/超限/版本错误/未知类型/非法 payload/未知顶层字段忽略/严格 payload 解码；`WriteControlFrame` 单次 `Write`、短写 `io.ErrShortWrite`、并发整帧写入与逐字节分帧读取；节点凭据格式（48 字符合法；47/49、错误前缀、填充、`+`、非 URL 字符拒绝）。
  - 流前导/TCP 握手/内部转发帧：字节布局、magic/version/kind/flags/meta 校验、编码端拒绝非零 flags、`meta_len=65536` 边界（前导 65548 字节可装入单条内部 DATA）、DATA 负载 1..65548（空负载与超限拒绝）、FIN/RESET 空负载、Golden 向量。
  - 节点文件 TLV：metadata（必须为 JSON 对象）/data/EOF 编解码、长度/类型/截断/超限。
  - 终端帧：二进制 1 字节流标识布局、最大负载与超限、控制消息（resize/exit/error）严格校验（未知字段、越界、尾部多余数据、仅接受三种值类型并拒绝 map/string/指针/未知类型）、旧文本 resize 识别边界（精确三字段+N范围，其他按输入）。
- 版本兼容判定测试向量：`1.5.0`（Server）与 `1.4.9`（Agent）兼容；`1.4.0` 与 `1.5.0` 兼容；`1.5.0` 与 `1.3.9` 不兼容；`0.1.0` 与 `0.1.9` 兼容；`0.1.0` 与 `0.2.0` 不兼容；空/非法版本不兼容；测试见 `TestCompatibleVersions`（`internal/tunnel/protocol/protocol_test.go`）。

| 验收范围 | 必测断言 | 承接 |
| --- | --- | --- |
| 传输与握手 | `GET /api/v1/agent/tunnel` 子协议协商/回显；缺失子协议/WS 版本错误；Bearer 凭据（严格 48 字符 `cnxn_` + 43 字符 base64url，47/49/错误前缀/填充/`+` 拒绝；合法格式不匹配 401） + `WWW-Authenticate`（agent 机器端点）；混合凭据 401；409 归属冲突/503 排空/数据库不可用；无扩展压缩；文本帧 1003；消息上限 1009；Close 握手与关闭码 1000/1001/1002/1008/1009/1011/4401/4403/4408/4409；非 1000 关闭码先由持有 `*websocket.Conn` 的一层调用 `ws.Close(code, reason)` 再关闭 yamux（不出现 `NetConn` 抢先发送 1000） | #75/#76/#78/#81 |
| yamux 参数与流控 | 配置逐项等于规范值（对照官方默认）、流 ID 奇偶/角色、控制流为偶数 2、额外 Agent 流被拒、AcceptBacklog 超限 RST、64 并发流上限与慢消费者超时、半关闭 FIN 双向、无公开 Reset 的错误路径、会话 keepalive 超时断开、WebSocket 消息 >1 MiB+12 拒绝 | #75/#76/#81 |
| 控制面 | 控制流长度前缀/64 KiB 上限/非法 JSON/未知字段策略/单次 Write 整帧写入；register 定时：Agent 升级后 5s 内发送、服务端自升级起 10s 未收到合法 register 触发 `REGISTER_TIMEOUT`+4408、Agent 自发送起 10s 未收 `registered` 重连；版本/节点不匹配；心跳 5s/15s 与 seq 严格递增；capabilities 快照/未知忽略/缺能力不拨号；drain/drain_ack 与 1001；revoke 原因与 4403/4401；`error.code` 枚举；active 态双向 `error` 不改变状态但按分类处理；`agent_registrations.id = registered.session_id`（UUIDv7）与写入字段、规范化 capabilities | #75/#76/#77/#81 |
| 版本兼容 | `CompatibleVersions`（单一谓词）：`major==0` 同 `major.minor`；`major>=1` 同 `major` 且 `|server.minor-agent.minor|<=1`；向量 `1.5.0↔1.4.9` 兼容、`1.4.0↔1.5.0` 兼容、`1.5.0↔1.3.9` 不兼容、`0.1.0↔0.1.9` 兼容、`0.1.0↔0.2.0` 不兼容、非法/空 fail-closed；`AGENT_VERSION_INCOMPATIBLE`+1008 进入终止态；兼容性端点/节点列表展示一致 | #75/#76/#77/#79 |
| 归属/排空/重连 | 租约 TTL 30s/续约 10s CAS 单持有；同副本健康重复连接 409；续约失败自围栏 4409 并取消在途流；排空 1s 内停止新操作→释放租约→关闭长连接；[0,1s] 初始/指数退避抖动/稳定重置/`Retry-After` 下界（429 封顶 300s）；401/403/revoke/凭据类错误进入等待重载并 5m 慢探测；400/404/405/426/WS 版本/子协议/`AGENT_VERSION_INCOMPATIBLE`/`PROTOCOL_VERSION_UNSUPPORTED` 进入终止态不自动重连，仅重启/重载/SIGHUP 后重试；active 双向 `error`；Agent 全双工断线无 goroutine 泄漏 | #75/#76/#78/#81 |
| 虚拟 host dialer | Docker unix/TCP/TLS 目标配置；K8s HTTPS 目标；dial/TLS 失败 502 合成体+内部头；响应头超时 504；非规范路径/头超限 400/431；普通响应流式透传（logs/events chunked 立即刷新）；Docker hijack 101/200 raw/multiplexed 切换原始双向（exec start/attach）与 K8s WebSocket 升级透传；断开清理上游连接 | #75/#76/#92/#114/#81 |
| 101 透传（真实 yamux + 假 daemon） | 上游返回 `101 Switching Protocols` 时服务端仅解析状态行/头部后直接读写底层 yamux `Stream` 并保留 `bufio.Reader` 已缓冲字节（Go 1.27.5 `http.ReadResponse` 101 的 `Body` 为 `http.NoBody`，不得依赖可写 Body；`readWriteCloserBody` 仅 Transport 路径）；假 daemon 与真实 yamux 双向发送/接收二进制流、半关闭/取消与关闭序列正确 | #75/#76/#81 |
| 节点文件 | 前导/TLV；`CONTAINIX_AGENT_FILES_ENABLED=false` 不声明 `files` 且收到 `files` 流回 `FILE_UNSUPPORTED` metadata 并关闭；list 5000 截断与排序；stat/read/write/mkdir/delete；64 MiB 写上限/4 GiB 读上限/256 KiB 分块/1 MiB 内联服务端限制；路径拒绝 `..`/绝对/反斜杠/NUL/符号链接（openat2 或无 `O_NOFOLLOW` 逐级）；错误码映射；断开清理句柄；模块/Elevation/策略/审计（服务端） | #142/#76/#81 |
| 凭据存储 | Agent 凭据文件 `O_NOFOLLOW` 打开、普通文件、属主为当前 UID、`mode&0o077==0`（0600）否则拒绝启动/重载且错误不含内容；文件存在但非法时绝不回退 `CONTAINIX_AGENT_TOKEN`；与 token 同时配置且文件有效时文件优先（token 忽略）；首次入网前文件缺失仅当配置 `CONTAINIX_AGENT_ENROLLMENT_TOKEN` 时允许，否则启动失败；同目录临时文件 0600 + fsync + rename 原子写；SIGHUP/文件变更重载并清除旧凭据；文件缺失时环境变量替代且不派生 `_FILE`；日志/指标/崩溃转储不含凭据 | #76/#81 |
| TCP 中继 | 白名单默认空拒绝与规范化精确 `host:port` 匹配；IPv6 方括号 `[2001:db8::1]:6443`、拒绝 zone/非法端口；元数据/链路本地/组播/未指定/广播/文档/基准/保留/过渡地址恒拒；域名一次性解析且**每个**返回地址都校验、任一违规整体拒绝、固定已校验单一 IP 连接（`net.JoinHostPort` 防 rebinding/TOCTOU）；5s 总设置预算（`TCPRelaySetupTimeout`）含解析+校验+连接+握手；握手成功/失败帧；空闲 10m/写阻塞 30s；半关闭传播（一方 EOF 持续写另一方向）；日志不含内容；Helm 缺能力 503 `HELM_AGENT_MODE_UNSUPPORTED` | #76/#118/#81 |
| 用户 exec 帧 | 子协议协商/不强制旧客户端；二进制 stdin/stdout/stderr 分帧、方向/流标识校验、64 KiB 上限/分块；**文本控制帧** resize/exit/error 严格字段与值类型；非 TTY resize 忽略并继续；正常关闭 flush→文本 exit→1000；二进制协商下失效先发文本 error(opcode 0x1) 再 4401/4403/4408；旧文本模式不发任何 JSON 控制帧（含失效/错误）只以 Close 表达；旧文本 resize 精确识别与合并输出；Origin 严格校验/同源 Cookie；15s/30s 重校验；Docker 容器 exec 与 K8s Pod exec 双后端；前端终端岛浏览器验证 | #92/#114/#148/#151/#81 |
| 代理策略（ENV-10） | 每个变量默认与非法配置启动失败；`/vX.Y` 前缀归一与非规范路径拒绝；create `Privileged` 默认拒绝/允许；bind/ Mounts denylist 默认三条+祖先目录+`AGENT_ALLOW_HOST_MOUNTS=false`；exec allowlist basename 匹配；shell 元字符集合（默认 true）与开关关闭；body >1 MiB/Content-Length 不符/读错误 fail-closed 403 Docker 兼容体+内部头+WARN 日志（不含 body）；未覆盖缺口保持旧边界；与真实 Agent 反代集成 | #76/#81 |
| 内部转发 | `/internal/tunnel/{nodeId}/stream` 未启用/未配置 404（同未注册）；令牌缺失/非法 401；非持有 409；排空/离线 503 + Retry-After；内部 DATA 帧 0x00 负载 1..65548（空负载与 65549+ 拒绝）、WS 消息 ≤65549、`meta_len=65536` 最大流前导（65548 字节）可装入单条首 DATA；FIN/RESET 空负载；未发 DATA 前 409 刷新单次重试；已发送后不重试；流式/半关闭/取消传播；不重复用户审计 | #78/#81 |
| 文档与门禁 | 本规范与 ADR 0021/0022 中英镜像、索引与交叉引用齐备；`mise run docs-check` 与 `mise run verify` 通过；不泄露私有仓库名/SHA | #35 |

## 14. 未决项与风险

- 本文、ADR 0021/0022 与所有新增默认值均为**草案（待评审）**；评审需确认：yamux 参数（尤其 `StreamCloseTimeout=0`、1 MiB 窗口/64 并发流的内存取舍）、控制面 JSON schema 与版本字段、内部转发帧/路由、exec 帧统一与旧文本兼容边界、策略默认值（`AGENT_DENY_SHELL_METACHARS=true`、`AGENT_ALLOW_HOST_MOUNTS=true`、元字符集合与 denylist 祖先规则）以及错误映射（Agent 策略拒绝复用 `403 FORBIDDEN` 还是新增领域码；上游不可达/超时复用 `503 SERVICE_UNAVAILABLE` 还是新增领域码）。
- 依赖待 #75/#76 引入并锁定：`github.com/coder/websocket v1.8.17`（ISC）与 `github.com/hashicorp/yamux v0.1.2`（MPL-2.0）；当前仓库未添加依赖、未实现任何隧道/Agent 运行时。
- 行为兼容风险：`coder/websocket` 的握手版本错误返回 `400` + `Sec-WebSocket-Version: 13`（非 RFC 示例的 426）与 `NetConn` 禁止文本帧返回 `1003` 均已按 v1.8.17 源码核实；`NetConn` 关闭读上限需显式重置（第 2.3 节）；若评审要求严格 426 需在库外包装握手响应或更换实现。
- yamux v0.1.2 不提供公开单流 `Reset`，流级取消只能通过错误帧+`Close()`/会话关闭表达；半关闭泄漏依赖并发上限/超时/心跳兜底。若未来需要单流硬重置，需评估升级/替换库并更新协议测试。
- Docker 旧版本 daemon 对 `Upgrade: tcp` 的 101/200 行为差异、`BasePath` 版本前缀策略（Docker 文档已弃用无版本前缀）以及 K8s apiserver WebSocket remotecommand（v4/v5）可用性需在 #76/#92/#114/#81 真实环境验证；K8s 旧版本（WebSocket exec 默认前）可能需要降级策略或 SPDY 支持，超出 v0.1.0 若延期需另立 issue。
- 策略过滤仍是启发式纵深防御，列出的未覆盖缺口（`/build`、`CapAdd`、host namespaces、Devices、exec `Privileged`、符号链接等价路径、service/volume/network 创建等）保持旧边界，不能替代服务端 RBAC/环境安全策略；文档与测试不得暗示其可作安全边界。
- 内存/资源风险：每条隧道最坏约 64 MiB 接收窗口 + 64 流复制缓冲；多租户大量节点时需在 #75/#78/#81 做压力测试并考虑按令牌桶/节点规模调低流数或窗口（调整须同步本文与代码常量）。
- 反向代理部署风险：必须在部署文档/运维手册要求反代支持 WebSocket Upgrade、关闭响应缓冲、空闲超时 ≥60s 且不限制连接总时长；否则隧道会被代理中断并反复重连。
- mTLS 未在 v1 启用；如合规要求双向证书认证需新增 ADR、配置与轮换机制（节点凭据哈希存储与 TLS 客户端证书可并行但需改变握手流程）。
- 节点文件根路径由控制面下发（来自 `environment_file_roots` 管理员配置），Agent 信任已认证控制面；若需 Agent 本地根白名单（防控制面被攻破后读取任意根）需另立配置项与 ADR，当前列为残余风险。

## 15. 来源

- RFC 6455 The WebSocket Protocol（2011-12，2026-12-25 查阅）：https://www.rfc-editor.org/rfc/rfc6455.html （握手/子协议/控制帧/关闭握手/关闭码/重连退避 §4.2.2、§5.5、§7.1–7.4、§11）。
- RFC 9110 HTTP Semantics（2026-12-25 查阅）：https://www.rfc-editor.org/rfc/rfc9110.html （hop-by-hop 头、Upgrade、状态码语义）。
- RFC 8259 JSON（2026-12-25 查阅）：https://www.rfc-editor.org/rfc/rfc8259.html 。
- `github.com/coder/websocket` v1.8.17（pkg.go.dev 发布 2026-12-18，2026-12-25 查阅 README/文档与 v1.8.17 源码 `accept.go`/`netconn.go`）：https://pkg.go.dev/github.com/coder/websocket · https://github.com/coder/websocket/tree/v1.8.17 （`Accept` 默认同源检查、默认读上限 32768、`NetConn` 设 `ReadLimit=-1` 与意外消息类型 `StatusUnsupportedData=1003`、`NetConn.Close()` 固定调用 `c.Close(StatusNormalClosure, "")` 发送 1000、`Close` 5s 写超时+5s 等待对端 Close/123 字节原因、`CloseStatus` 等）。
- `github.com/hashicorp/yamux` v0.1.2（2024-09-06，2026-12-25 查阅文档、`spec.md`、`mux.go`/`session.go`/`stream.go`/`const.go`）：https://pkg.go.dev/github.com/hashicorp/yamux · https://github.com/hashicorp/yamux/tree/v0.1.2 （`DefaultConfig` 默认值、`VerifyConfig`、12 字节帧头与流控、`Stream.Close` 半关闭/FIN、无公开 `Reset`、RST 产生条件：AcceptBacklog 超限/本地已 GoAway 拒绝新流/非零 `StreamCloseTimeout` 强制关闭，重复流与协议错误发 `GoAway` 并关闭会话、keepalive 与 `ConnectionWriteTimeout`）。
- Docker Engine API v1.47 OpenAPI/Swagger（2026-12-25 下载查阅）：https://docs.docker.com/reference/api/engine/version/v1.47.yaml · https://docs.docker.com/reference/api/engine/version/v1.47/ （API 错误体 `{"message":...}`、版本前缀/无前缀弃用、`ExecConfig`/`ExecStart`/`ExecResize`、attach/exec hijack 与 `application/vnd.docker.raw-stream`/`multiplexed-stream` 8 字节流头、events 流）。
- Docker Engine API v1.57 文档页（2026-12-25 查阅）：https://docs.docker.com/reference/api/engine/version/v1.57/ （Errors）、https://docs.docker.com/reference/api/engine/version/v1.57/operations/ContainerExec/ 、https://docs.docker.com/reference/api/engine/version/v1.57/operations/ContainerAttach/ 、https://docs.docker.com/reference/api/engine/version-history/ （attach/start/logs Content-Type 与 hijack 说明）。
- Kubernetes `client-go` / `apimachinery` v1.35.0 remotecommand 源码（2026-12-25 查阅）：https://github.com/kubernetes/kubernetes/blob/v1.35.0/staging/src/k8s.io/client-go/tools/remotecommand/websocket.go · https://github.com/kubernetes/kubernetes/blob/v1.35.0/staging/src/k8s.io/apimachinery/pkg/util/remotecommand/constants.go （`v4.channel.k8s.io`/`v5.channel.k8s.io`、流 ID 0/1/2/3/4/255、WebSocket executor 默认 V5）。
- Go 1.27.5 标准库源码与文档（本地 GOROOT/`go doc`，2026-12-25 核对）：`net/http/httputil.ReverseProxy`（`FlushInterval` 流式刷新/`Rewrite`/`ModifyResponse`/`ErrorHandler`）；`net/http/transfer.go` `readTransfer` 对 101 等无响应体状态将 `Body` 置为 `NoBody`，直接 `http.ReadResponse` 的 101 `Body` 为 `http.NoBody`（**不实现 `io.Writer`**）；仅 `net/http/transport.go` 的 `readWriteCloserBody` 在 `Transport`/`persistConn` 处理 101 时构造可写 `Body`（`respond`）；`net/http/Response` 注释“Body 实现 `io.Writer` on 101”只保证 `Client`/`Transport` 路径；`net/http.Hijacker`、`net/http.Transport` 超时字段。
- Linux `openat2(2)`（`RESOLVE_BENEATH`/`RESOLVE_NO_SYMLINKS`）：https://man7.org/linux/man-pages/man2/openat2.2.html ；[认证、授权与安全基线](./security-baseline.md)第 7 节。
- 关联记录：[ADR 0011](../adr/0011-agent-ownership-forwarding-drain.md)、[ADR 0016](../adr/0016-authentication-sessions-and-api-keys.md)、[ADR 0018](../adr/0018-transport-content-and-security-headers.md)、[ADR 0019](../adr/0019-api-contract-and-route-conventions.md)、[ADR 0021](../adr/0021-agent-tunnel-protocol-v1.md)、[ADR 0022](../adr/0022-agent-runtime-policy-and-version-compatibility.md)、[功能-页面-API 对齐矩阵](./feature-page-api-matrix.md)、[非功能能力决策表](./non-functional-decisions.md)、[数据模型](../data-model.md)。

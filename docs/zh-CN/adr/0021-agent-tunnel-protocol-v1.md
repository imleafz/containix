# ADR 0021：Agent 隧道协议 v1 与数据面

[English](../../en/adr/0021-agent-tunnel-protocol-v1.md)

> 状态：草案（待评审）

## 背景

[ADR 0011](./0011-agent-ownership-forwarding-drain.md) 已决定 Agent 仅出站、多副本归属租约、内部转发与排空；[ADR 0018](./0018-transport-content-and-security-headers.md) 与[安全基线](../specs/security-baseline.md)固定了同源 WebSocket、关闭码与路径/脱敏基线；但矩阵 ENV-08/ENV-10/FILE-01/HELM-02/DKR-02/K8S-03 仍把隧道承载协议留给 #35：WebSocket 与复用器选型/参数、控制面消息、流前导与虚拟 host dialer、Docker/K8s 反向代理与 hijack、节点文件通道、TCP 中继、用户 exec 帧协议与 Docker/K8s 统一决策、内部转发路由与错误语义都未定稿。缺少这些固定契约，#75（服务端）、#76（Agent 运行时）、#77（凭据）、#78（内部转发）、#81（跨进程集成）、#142（节点文件）与 #92/#114（exec 入口）会各自实现并产生互操作与安全偏差。

## 决策

规范细节、常量、消息 schema、错误/超时矩阵与测试落点见 [Agent 与隧道协议 v1](../specs/agent-tunnel-protocol-v1.md)（草案，待评审）；可执行常量/帧编解码位于 `internal/tunnel/protocol` 并随 `mise run test` 运行。本 ADR 固定以下决策：

- **单端口 WebSocket + yamux**：Agent 仅出站，以 `GET /api/v1/agent/tunnel`、HTTP/1.1 Upgrade（`Authorization: Bearer cnxn_...`、唯一子协议 `containix.tunnel.v1`、无扩展/压缩）接入服务端单端口；`101` 后所有数据消息为二进制帧，经 `github.com/coder/websocket` **v1.8.17**（ISC，零依赖；2026-12-18 发布，2026-12-25 检索）的 `NetConn` 映射为字节流，运行 `github.com/hashicorp/yamux` **v0.1.2**（协议版本 0、12 字节大端帧头、MPL-2.0）。服务端为 yamux client（奇数流 ID），Agent 为 yamux server（偶数流 ID）且只允许打开唯一控制流（流 ID 2）；服务端打开全部数据流（奇数）。两个依赖由 #75/#76 锁进 `go.mod`，当前不添加依赖、不实现业务逻辑。**关闭码所有权**：`NetConn.Close()` 固定发送 `1000`（已核对 v1.8.17 源码），且 `yamux.Session.Close()` 会调用底层 `Close()`；因此必须由持有 `*websocket.Conn` 的一层用包装的 `net.Conn` 阻止 yamux 触发 `NetConn.Close()`，所有关闭（含 `1000`）先/直接调用 `ws.Close(code, reason)` 发送目标关闭码并等待对端 Close，再释放 yamux；不得让 `NetConn` 抢先发送 `1000`。
- **yamux 配置对照官方默认**：`AcceptBacklog=256`（默认 256）、`EnableKeepAlive=true`（默认 true）、`KeepAliveInterval=15s`（默认 30s）、`ConnectionWriteTimeout=10s`（默认 10s）、`MaxStreamWindowSize=1 MiB`（默认/初始窗口 256 KiB）、`StreamOpenTimeout=15s`（默认 75s）、`StreamCloseTimeout=0`（禁用；默认 5m，会强制半关闭流 `RST`，破坏 TCP 中继/终端 stdin EOF 后持续超过 5m 的读方向）、`Logger` 适配 `slog`（默认裸 stderr）。流控初始 256 KiB/最大 1 MiB，每隧道最多 64 条并发数据流，单 WebSocket 消息上限 1 MiB+12，写阻塞 30s；流级错误用协议错误帧+`Close()`（FIN）表达，整会话硬中止用 GoAway/关闭码（yamux v0.1.2 无公开单流 `Reset`，已核对源码；`RST` 仅来自 AcceptBacklog 超限、本地已 GoAway 拒绝新流或非零 `StreamCloseTimeout` 强制关闭，重复流/协议错误发 `GoAway` 并关闭会话）。
- **控制面 JSON**：控制流上 `4 字节大端长度 + UTF-8 JSON`（单条 ≤64 KiB，整帧单次 `Write`），信封 `{version:1,type,payload}`；消息集合 `register`/`registered`/`heartbeat`/`heartbeat_ack`/`capabilities`/`capabilities_ack`/`drain`/`drain_ack`/`revoke`/`error`。`agent_registrations.id` 与 `registered.session_id` 为同一 UUIDv7；Agent 须在升级后 5s 内发送 `register`，服务端自升级起 10s 未收到合法 `register` 以 `REGISTER_TIMEOUT`+`4408` 关闭，Agent 自发送起 10s 未收到 `registered` 关闭重连；注册校验节点（凭据严格 48 字符 `cnxn_`+43 base64url）/协议版本 1/Agent SemVer 兼容/能力；心跳 5s/15s；能力整快照、未知能力忽略（字典序 `docker/files/kubernetes/tcp`）、缺能力不拨号（Helm 缺 `tcp` 对应 `503 HELM_AGENT_MODE_UNSUPPORTED`）；排空发 `drain` 后关闭 `1001`；轮换/吊销发 `revoke` 后 `4403`/`4401`。归属租约 TTL 30s/续约 10s、409 归属冲突、自围栏 `4409`、排空释放租约与 #30/ADR 0011 一致；关闭码统一安全基线用户 WS 的 `4401/4403/4408` 并新增 `4409`（仅隧道/内部转发）；重连采用截断指数退避+全抖动（初始 `[0,1s]`、封顶 60s、稳定 30s 重置、`Retry-After` 下界，429 封顶 300s）；401/403/revoke/凭据类错误等待凭据重载并 5 分钟慢速探测；HTTP 400/404/405/426、WS 版本/子协议、`AGENT_VERSION_INCOMPATIBLE`/`PROTOCOL_VERSION_UNSUPPORTED` 进入终止态不自动重连（仅重启/重载/SIGHUP 后重试）；`active` 态允许双向 `error` 诊断消息但不改变状态机。WebSocket 握手前应用错误使用 #33 错误外壳；握手协议错误沿用 RFC 6455/库纯文本响应。
- **数据面流前导与虚拟 host dialer**：服务端每条奇数流先写 `CNXS` 前导（magic 4 + version 1 + kind 1 + flags 2 + meta_len 4 + meta JSON ≤64 KiB）；kind 为 `docker`(1)/`kubernetes`(2)/`files`(3)/`tcp`(4)。Agent 只按本地配置拨号固定目标（Docker `unix://` 默认 `/var/run/docker.sock`、`tcp://`、`tls://`/`https://`；K8s `https://`，TLS≥1.2、校验证书/主机名、禁 `InsecureSkipVerify`），meta 不能携带任意 host/port 作为目标；`tcp` 另经 `AGENT_TCP_ALLOWLIST`（默认空=拒绝，精确 `host:port`，元数据/链路本地恒拒）。
- **HTTP 反向代理与 hijack**：`docker`/`kubernetes` 流在流前导后写标准 HTTP/1.1 请求/响应，剥离 hop-by-hop 头、禁透明 gzip、流式立即刷新；上游 `101` 或 Docker hijack 端点（`/exec/{id}/start`、`/containers/{id}/attach`，允许 `/vX.Y` 前缀）返回无 CL/TE 的 200 raw/multiplexed stream 时在响应头后切换为原始双向透传。**101 解析注意**：Go 1.27.5 中直接 `http.ReadResponse` 对 101 返回 `Body=http.NoBody`（不实现 `io.Writer`），可写 `readWriteCloserBody` 仅由 `Transport`/`persistConn` 路径构造；服务端只解析状态行/头部后必须直接读写底层 yamux `Stream` 并保留 `bufio.Reader` 已缓冲字节（或使用受控 Transport 路径）。Agent 在策略拒绝/不可达/超时时合成 Docker 兼容 JSON 错误（`{"message":...}` + 内部头 `X-Containix-Tunnel-Error`/`X-Containix-Policy-Rule`，403 策略拒绝），服务端剥离内部头并映射 #33 现有错误（策略 403→`403 FORBIDDEN`，上游不可达/超时→`503 SERVICE_UNAVAILABLE`+`Retry-After: 1`）；上游响应（含 Docker 自身错误）原样透传，由领域适配层决定对外翻译。
- **节点文件通道**：`files` 流使用 TLV 帧（metadata 0x01/data 0x02/eof 0x03，头 1+4 字节）；操作 `list`/`stat`/`read`/`write`/`mkdir`/`delete`；`openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)` 或逐级 `openat`+`O_NOFOLLOW`，拒绝 `..`/绝对路径/反斜杠/NUL/符号链接/特殊文件；单层 list ≤5000 截断、写 ≤64 MiB、读 ≤4 GiB（流式）、data 帧 ≤256 KiB、meta ≤64 KiB；错误码 `FILE_*` 由服务端 #142 映射现有 API 错误（内联 1 MiB `NODE_FILE_TOO_LARGE`、写上传 `413 PAYLOAD_TOO_LARGE`）。
- **TCP 中继**：`tcp` 流前导后先交换握手帧（成功 0x00/失败 0x01 + JSON meta），成功则原始双向透传并传播 TCP 半关闭（yamux FIN/`CloseWrite`）；**自前导起 5s 总设置预算**（DNS 一次性解析、全部地址检查、白名单、TCP 连接与握手帧），IPv6 方括号解析、域名所有解析地址逐一校验并固定单一已校验 IP 连接（防 DNS rebinding/TOCTOU）；空闲 10 分钟、写阻塞 30s；白名单默认拒绝与拒绝语义见规范第 7 节。
- **用户终端帧协议统一**：Docker 容器 exec（DKR-02）与 Kubernetes Pod exec（K8S-03）统一支持可选子协议 `containix.exec.binary.v1`：二进制帧 `[stream_id:1][data]`（0 stdin/1 stdout/2 stderr），64 KiB 消息上限；resize/exit/error 为严格 JSON 文本控制帧（≤4 KiB）；未协商子协议保持旧文本兼容（合并输出、仅识别严格 `{"type":"resize","cols":...,"rows":...}`、退出仅 Close 1000），不强制旧客户端。K8s 后端使用 apiserver WebSocket remotecommand `v5.channel.k8s.io` 优先、`v4.channel.k8s.io` 回退（Kubernetes v1.35 源码核实流 ID 与协议名）。矩阵 5.1 的“K8s Pod exec 是否统一”待定项据此关闭（统一并保留旧文本回退）。
- **内部转发契约**：固定 `/internal/tunnel/{nodeId}/stream`（`GET` + WebSocket 升级，子协议 `containix.internal.v1`），头 `X-Containix-Internal-Token`/`X-Containix-Stream-Kind`/`X-Request-Id`；二进制帧 `[type:1][payload]`（0x00 DATA 负载 1..65548 字节 = 12 字节前导头 + 最大 64 KiB meta，WS 消息上限 65549 字节、0x01 FIN、0x02 RESET，FIN/RESET 空负载），首条 DATA 必须一次携带服务端构造并校验的完整 `CNXS` 流前导（含 `meta_len=65536` 最大边界）；未启用/未配置 404（同未注册）、令牌缺失/非法 401、非持有 409（未发送 DATA 前刷新归属至多一次重试）、排空/离线 503 + `Retry-After: 1`、数据库不可用 503 `SERVICE_UNAVAILABLE`；流式开始后不重试；转发跳不重复用户授权/审计。路由清单同时登记 `/internal/scan/export`（扫描领域）。
- **安全与脱敏边界**：Agent 生产必须 WSS（TLS≥1.2、校验证书/主机名，明文仅回环开发）；TLS 可在应用或受信反代终止（反代须支持 WS Upgrade、不缓冲、空闲 ≥60s）；v1 不要求 mTLS；节点凭据仅存哈希/前缀、Bearer 头传输、不落日志/URL/子协议；Agent 凭据文件 0600（草案配置名）；服务端/Agent 禁止对隧道输入做 shell 拼接；日志/审计/指标脱敏与低基数标签见规范第 12 节；内部令牌常量时间比较、永不计日志。

## 备选方案

- 原生 TCP 长连接或 QUIC 代替 WebSocket：会绕开服务端单端口/反向代理/浏览器基础设施与既有 WSS 部署要求，QUIC/UDP 穿透在企业网络不可控；WebSocket 复用单端口并经成熟 RFC 6455 实现，否决。
- 自研多路复用或替换 yamux 为 QUIC streams/HTTP2：自研协议风险高；yamux 为 Go 生态成熟、协议文档公开，v0.1.2 与 coder/websocket 组合满足需求；其无公开单流 `Reset` 的局限以错误帧+半关闭+会话中止规避，否决自研/换栈。
- 控制面使用 protobuf/CBOR/二进制编码：控制消息频率低（心跳 5s、注册/能力偶发），JSON 可读、标准库零代码生成、排障友好；数据面已是原始字节流无需 IDL；引入 protobuf 需生成链与版本治理而无收益，否决（RFC 8259 JSON）。
- 服务端拨号 Agent 或 Agent 监听端口：违背仅出站与 NAT/防火墙前提，且扩大攻击面（ADR 0011 已否决），否决。
- 控制消息混用 WebSocket 文本帧与 yamux 二进制帧：破坏 `NetConn` 字节流语义（库对错误类型以 1003 关闭）并引入双通道排序/竞态；所有数据走二进制帧、控制走 yamux 偶数流 2，统一可靠有序流，否决。
- 合并 Docker/K8s exec 时只保留二进制协议：会破坏旧客户端与矩阵兼容保留项 `containix.exec.binary.v1`；保留可选协商与旧文本回退、服务端桥接双后端，否决强制升级。
- 用 SPDY 作为 K8s exec 传输：kubectl 自 v1.30 起默认 WebSocket remotecommand，SPDY 在 Kubernetes 后续版本移除中；采用 v5/v4 WebSocket channel，缺少支持时返回明确错误，否决新增 SPDY 依赖。
- 内部转发直接重放原 `/api/v1` 请求或使用无 Upgrade 的普通 HTTP 流：前者会重复认证/审计并放大权限面，后者无法表达双向流与半关闭；采用专用内部 WS 帧（DATA/FIN/RESET）并只信任内部令牌，否决复用用户路由。
- `StreamCloseTimeout` 保留 5 分钟默认值：会在半关闭 TCP/终端流上强制 `RST` 截断合法长连接；设为 0 并由并发上限/空闲超时/心跳兜底，否决保留默认。

## 后果

- #75/#76 需在 `go.mod` 锁定 `github.com/coder/websocket v1.8.17` 与 `github.com/hashicorp/yamux v0.1.2` 并引入许可声明（ISC/MPL-2.0）；#75 实现服务端握手/租约/控制面/流前导/数据流与内部转发，#76 实现 Agent 连接/心跳/拨号/代理/文件/TCP/策略。
- 反向代理与部署文档必须支持 WebSocket Upgrade、关闭响应缓冲、空闲超时 ≥60s、不限制总时长；否则隧道反复重连。
- 每条隧道最坏约 64 MiB 接收窗口+64 流复制缓冲，需 #75/#78/#81 压测并评估多节点规模；调整需同步规范与代码常量。
- `coder/websocket` 的 `NetConn` 会关闭读上限、文本帧以 1003 关闭、`NetConn.Close()` 固定发送 1000，握手版本错误为 400 + `Sec-WebSocket-Version: 13`（已核对源码）；实现必须显式重设读上限与按第 2.4 节包装关闭顺序并测试（#75/#76/#81），若评审要求严格 426 需库外包装或更换实现。
- yamux v0.1.2 无公开单流 Reset 与 `StreamCloseTimeout=0` 为已文档化限制：应用层错误需以协议错误帧表达，异常对端可能占用流配额直到心跳/会话关闭；需覆盖测试。
- 用户 exec 帧协议统一并保留旧文本回退，Docker 与 K8s 后端行为（exit code/非 UTF-8/窗口尺寸）由 #92/#114 桥接测试；K8s 旧 apiserver 缺 v4/v5 WebSocket remotecommand 的支持边界需在实现/部署中明确。
- 规范、ADR 与内部实现常量必须保持一致；`internal/tunnel/protocol` 测试覆盖协议常量、版本兼容 `CompatibleVersions` 向量、节点凭据 48 字符格式、`WriteControlFrame` 单次写、`meta_len=65536`/内部 DATA 65548 边界与终端控制帧严格解码，后续变更需同步中英镜像与本文；#75/#76/#81 增加真实 yamux + 假 daemon 的 101 透传测试与关闭码顺序断言。
- 本 ADR 与规范为草案（待评审），评审通过前不得标注已采纳或声称已实现；风险与未决项见规范第 14 节。

## 来源

- RFC 6455 The WebSocket Protocol（2011-12，2026-12-25 查阅）：https://www.rfc-editor.org/rfc/rfc6455.html
- RFC 9110 HTTP Semantics（2026-12-25 查阅）：https://www.rfc-editor.org/rfc/rfc9110.html
- RFC 8259 JSON（2026-12-25 查阅）：https://www.rfc-editor.org/rfc/rfc8259.html
- `github.com/coder/websocket` v1.8.17（2026-12-18 发布，2026-12-25 查阅文档与 `accept.go`/`netconn.go` 源码；`NetConn.Close()` 固定 `Close(StatusNormalClosure,"")`）：https://pkg.go.dev/github.com/coder/websocket · https://github.com/coder/websocket/tree/v1.8.17
- `github.com/hashicorp/yamux` v0.1.2（2024-09-06 发布，2026-12-25 查阅 `spec.md`、`mux.go`/`session.go`/`stream.go`/`const.go`；RST/GoAway 产生条件）：https://pkg.go.dev/github.com/hashicorp/yamux · https://github.com/hashicorp/yamux/tree/v0.1.2
- Docker Engine API v1.47 OpenAPI（2026-12-25 下载查阅）：https://docs.docker.com/reference/api/engine/version/v1.47.yaml ；Docker API v1.57 Errors/ContainerExec/ContainerAttach/version-history 文档（2026-12-25 查阅）：https://docs.docker.com/reference/api/engine/version/v1.57/ · https://docs.docker.com/reference/api/engine/version-history/
- Kubernetes v1.35.0 `client-go`/`apimachinery` remotecommand 源码（2026-12-25 查阅）：https://github.com/kubernetes/kubernetes/blob/v1.35.0/staging/src/k8s.io/client-go/tools/remotecommand/websocket.go · https://github.com/kubernetes/kubernetes/blob/v1.35.0/staging/src/k8s.io/apimachinery/pkg/util/remotecommand/constants.go
- Go 1.27.5 标准库 `go doc` 与本地 GOROOT 源码（2026-12-25）：`net/http/httputil.ReverseProxy`、`net/http/transfer.go`（`readTransfer` 对 101 置 `Body=NoBody`，直接 `ReadResponse` 的 101 Body 不实现 `io.Writer`）、`net/http/transport.go`（`readWriteCloserBody` 仅 Transport `respond` 路径）、`net/http.Hijacker`、`net/http.Transport`。
- Linux `openat2(2)`：https://man7.org/linux/man-pages/man2/openat2.2.html
- 关联记录：[Agent 与隧道协议 v1](../specs/agent-tunnel-protocol-v1.md)、[ADR 0011](./0011-agent-ownership-forwarding-drain.md)、[ADR 0018](./0018-transport-content-and-security-headers.md)、[ADR 0019](./0019-api-contract-and-route-conventions.md)、[ADR 0022](./0022-agent-runtime-policy-and-version-compatibility.md)、[非功能能力决策表](../specs/non-functional-decisions.md)、[认证、授权与安全基线](../specs/security-baseline.md)。

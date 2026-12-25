# ADR 0022：Agent 运行时、代理策略与版本兼容

[English](../../en/adr/0022-agent-runtime-policy-and-version-compatibility.md)

> 状态：草案（待评审）

## 背景

[ADR 0021](./0021-agent-tunnel-protocol-v1.md) 与 [Agent 与隧道协议 v1](../specs/agent-tunnel-protocol-v1.md) 固定了隧道传输与数据面；Agent 进程自身的配置/凭据生命周期、能力名与版本兼容窗口、ENV-10 本地代理策略过滤的默认值与拒绝语义、以及“Kubernetes Pod exec 帧协议是否统一”的矩阵待定项仍需落 ADR。矩阵 ENV-10 只给出变量名、1 MiB 默认上限、默认拒绝 privileged/默认宿主挂载 denylist 与未覆盖缺口清单；#36/#38 需要汇总配置变量名，#76 需要实现 Agent 配置/注册/策略/重连，#77/#79 需要能力与版本兼容展示，#92/#114/#148 需要终端帧协议决策。缺少这些固定契约会导致 Agent 本地策略默认值、版本兼容判定与终端协议在实现间漂移。

## 决策

规范细节、默认值、拒绝语义与测试落点见 [Agent 与隧道协议 v1](../specs/agent-tunnel-protocol-v1.md)（草案，待评审）；本 ADR 固定以下决策：

- **能力名与协商**：v1 已知能力固定为 `docker`、`files`、`kubernetes`、`tcp`（字典序；`nodes.capabilities` 与 `agent_registrations.capabilities` 存 JSON 数组，`nodes.protocol_version` 存 `"1"`）；未知能力名忽略并过滤，不启用任何隐式功能；Agent 仅按本地有效配置声明能力（Docker 端点有效声明 `docker`，默认已声明 `docker`；`CONTAINIX_AGENT_FILES_ENABLED` 默认 `true` 声明 `files`、为 `false` 时不声明并拒绝 `files` 流回 `FILE_UNSUPPORTED`；apiserver 配置有效声明 `kubernetes`；TCP 白名单非空才声明 `tcp`）。服务端只使用双方已知能力交集，缺失能力不拨号并 fail-closed（`tcp` 缺失 Helm 写路径返回 `503 HELM_AGENT_MODE_UNSUPPORTED` + `data.reason=agent_capability_missing`；`docker`/`kubernetes` 缺失返回 `503 AGENT_UNAVAILABLE`；`files` 缺失由 #142 在 API 契约内定稿不返回该节点）。能力变更在活跃隧道通过整快照 `capabilities` 上报、服务端回 `capabilities_ack` 并更新 `nodes.capabilities`/`capabilities_updated_at`；能力变化不重置心跳，移除能力后服务端停止新拨号。
- **Agent 配置与凭据生命周期**：Agent 仅出站，配置在启动时校验、非法值 fail-closed 退出（错误不含秘密）。配置变量名为草案（#36/#38 汇总）：`CONTAINIX_AGENT_SERVER_URL`（必须 `https://`/`wss://`，仅回环主机允许明文开发）、`CONTAINIX_AGENT_CREDENTIAL_FILE`（首选，`O_NOFOLLOW` 打开并 `fstat` 验证普通文件、属主为当前有效 UID、权限满足 `mode & 0o077 == 0`（0600）；文件存在但校验失败时拒绝启动/重载且错误不含内容，绝不回退到 token；与 `CONTAINIX_AGENT_TOKEN` 同时配置且文件存在有效时文件优先；首次入网前文件缺失仅当同时配置 `CONTAINIX_AGENT_ENROLLMENT_TOKEN` 时允许，否则启动失败）、`CONTAINIX_AGENT_TOKEN`（环境变量替代，注意进程环境可见性；不派生 `_FILE`）、`CONTAINIX_AGENT_ENROLLMENT_TOKEN`（仅首次 `POST /api/v1/agent/register` 使用，不落盘不留存；不派生 `_FILE`）、`CONTAINIX_AGENT_DOCKER_ENDPOINT`（默认 `unix:///var/run/docker.sock`，允许 `unix://`/`tcp://`/`tls://`/`https://`，TLS 配置 CA/客户端证书/密钥且禁止 `InsecureSkipVerify`）、`CONTAINIX_AGENT_APISERVER_ENDPOINT`（可选 `https://`，TLS≥1.2 校验证书/主机名）、`CONTAINIX_AGENT_FILES_ENABLED`（布尔，默认 `true`，控制 `files` 能力声明与文件流受理）、`AGENT_TCP_ALLOWLIST`（默认空=拒绝 TCP 中继，规范化精确 `host:port`，含 IPv6 方括号；元数据/链路本地/保留等恒拒；域名一次性解析、全部地址校验并固定单一已校验 IP）。入网成功后新节点凭据（严格 48 字符：`cnxn_` + 43 字符 base64url）经同目录唯一临时文件 0600 + `fsync` + `rename` 原子写入凭据文件；轮换通过文件变更/SIGHUP 重载，旧凭据从内存清除；重连失败按规范 §2.5 分为等待凭据/配置重载（5 分钟 ±20% 慢速探测）、终止态（400/404/405/426/WS 版本/子协议/`AGENT_VERSION_INCOMPATIBLE`/`PROTOCOL_VERSION_UNSUPPORTED`，不自动重连）与退避重连（含 429 `Retry-After` 下界）三类，`active` 态允许双向诊断 `error`；join token/节点凭据/内部令牌永不进日志、命令行参数、URL、指标或崩溃转储；`CONTAINIX_UPGRADE_COMMAND` 仅来自本地管理员配置，不经隧道输入插值或 shell 拼接。
- **版本兼容窗口**：协议主版本由子协议 `containix.tunnel.v1` 承载；协议 v1 在 1.x 内保持线级兼容，破坏性变更必须新增 `containix.tunnel.v2` 子协议并另立 ADR。Agent/Server 发行版本按 SemVer 2.0.0 解析（接受 `0.1.0-dev` 等预发布；不接受 `v` 前缀/缺段/前导零），兼容判定为单一谓词 `CompatibleVersions`：`major==0` 要求 `major` 与 `minor` 均相同（patch 任意，无跨 minor 兼容承诺，与矩阵 5.3 一致）；`major>=1` 要求 `major` 相同且 `|server.minor - agent.minor| <= 1`（对称 N-1 窗口，两端均支持与自身 minor 相差不超过 1 的对方：`1.5↔1.4`、`1.4↔1.5` 兼容，`1.5↔1.3` 不兼容；patch/prerelease/build 不参与）。空/不可解析版本按不兼容 fail-closed；服务端在 `registered` 前以 `error{code:"AGENT_VERSION_INCOMPATIBLE"}` + `1008` 拒绝（Agent 进入终止态），并通过 `GET /api/v1/agent/compatibility` 返回兼容性与原因（字段由 #77/#79 在 API 契约定稿），节点列表展示逐节点兼容与版本分布（#79）。`protocol_version != 1` 以 `PROTOCOL_VERSION_UNSUPPORTED` + `1002` 拒绝。
- **代理策略过滤（ENV-10，纵深防御）**：固定变量名与默认值：`AGENT_POLICY_MAX_BODY_BYTES=1048576`（1 MiB，合法范围 1..67108864；仅对 `POST /containers/create` 与 `POST /containers/{id}/exec` 的请求体先查 `Content-Length` 再有界读取并重放；超限/声明不符/读取失败/解码失败 fail-closed 返回 Docker 兼容 403 `AGENT_POLICY_DENIED`，不向 daemon 转发任何字节；其他端点不缓冲不限此值）；`AGENT_ALLOW_PRIVILEGED=false`（创建容器 `HostConfig.Privileged=true` 默认拒绝）；`AGENT_ALLOW_HOST_MOUNTS=true`（为 false 拒绝任何 bind 挂载；为 true 仍应用 denylist）；`AGENT_HOST_MOUNT_DENYLIST=/var/run/docker.sock,/run/docker.sock,/`（未设置/空串用默认；对 `HostConfig.Binds` 的 source 与 `HostConfig.Mounts[].Source`（`Type=="bind"`）做 `path.Clean` 后，等于任一条目或为某非 `/` 条目的祖先目录即拒绝；无法解析/非绝对源 fail-closed）；`AGENT_EXEC_ALLOWLIST=""`（空=不启用；非空要求 `POST /containers/{id}/exec` 的 `Cmd` 非空且 `path.Base(Cmd[0])` 精确匹配某项，区分大小写）；`AGENT_DENY_SHELL_METACHARS=true`（仅对 exec `Cmd` 每个元素检查元字符 `;`、`&`、`|`、`$`、反引号、`(`、`)`、`<`、`>`、`\n`、`\r`、NUL；命中拒绝；false 跳过，仍受 allowlist）。受检路径剥离最多一个 `/v<major>.<minor>` 前缀后精确匹配，非规范路径（绝对形式/CONNECT/`*`/反斜杠/控制字符/重复斜杠/`.`/`..`/百分号编码斜杠/`path.Clean` 不一致）拒绝。任一命中返回 HTTP `403`、`Content-Type: application/json`、body `{"message":"agent policy denied"}`、内部头 `X-Containix-Tunnel-Error: AGENT_POLICY_DENIED` 与 `X-Containix-Policy-Rule: <变量名>`，并写本地结构化 WARN 日志（rule/method/path/request_id，绝不含 body/headers/凭据）；服务端剥离内部头并映射 `403 FORBIDDEN`。**保持旧边界缺口**：`/build`、`CapAdd`、`PidMode`/`IpcMode`/`NetworkMode`/`UsernsMode=host`、`Devices`、exec `Privileged`、符号链接等价路径、service/volume/network 创建；策略是纵深防御而非安全边界，最终约束在服务端 RBAC/环境安全策略，文件通道/TCP 目标另有各自服务端授权与白名单。
- **用户终端帧协议与双后端统一**：Docker 容器 exec 与 Kubernetes Pod exec 均支持可选子协议 `containix.exec.binary.v1`（二进制帧 `[stream_id:1][data]`：0 stdin/1 stdout/2 stderr；控制 JSON **文本帧** `resize`/`exit`/`error`；64 KiB 数据消息、4 KiB 控制消息；退出序列 flush→`exit`→Close `1000`），未协商时保留旧文本兼容（合并输出、严格三字段 resize 识别、退出仅 Close `1000`、**不发任何 JSON 控制帧**、不强制旧客户端）；二进制协商下失效先发文本控制帧 `error` 再按 `4401`/`4403`/`4408` 关闭，旧文本模式只以 Close 码表达。同源 `Origin` 严格校验、Cookie 会话、15s/30s 重校验与统一关闭码 `4401/4403/4408` 由安全基线/#35 规范固定。K8s 后端通过 apiserver WebSocket remotecommand `v5.channel.k8s.io` 优先、`v4.channel.k8s.io` 回退桥接；矩阵 5.1 “Kubernetes Pod exec 帧协议统一”待定项据此关闭（统一，保留旧文本回退），不再作为延期候选。
- **与现有 schema/流程对齐**：不新增表/列/迁移；使用 `nodes`（`status`、`agent_version`、`protocol_version`、`capabilities`、`capabilities_updated_at`、`last_seen_at`、`revoked_at`/`revoked_reason`）、`node_credentials`（多版本、`revoked_at`/`revoked_reason`、`expires_at`）、`agent_registrations`（`id` 为每次成功注册的 UUIDv7，并与 `registered.session_id` 相同，不另设列）、`agent_ownership`；注册/吊销/轮换的审计事件名由 #66 定稿（建议名见规范）；批量升级不新增隧道消息，节点侧执行器仅使用本地 `CONTAINIX_UPGRADE_COMMAND`。

## 备选方案

- 默认允许 privileged 或默认空 denylist：会把 Docker daemon 的宿主逃逸面直接暴露给任何通过服务端控制的调用方，违背矩阵“默认拒绝 privileged 与默认宿主挂载 denylist”；采用 `AGENT_ALLOW_PRIVILEGED=false` 与三条默认 denylist，否决宽松默认。
- `AGENT_ALLOW_HOST_MOUNTS` 默认 false（拒绝全部宿主挂载）：比旧边界更严且与服务端 `allow_host_mounts` 默认开启不一致，会破坏正常卷挂载场景；默认 true + 默认 denylist + 祖先目录检查在兼容与安全间平衡，否决默认全禁（运维可显式设为 false）。
- `AGENT_DENY_SHELL_METACHARS` 默认 false：默认开启才有纵深防御价值；仅检查 exec `Cmd` 数组元素并排除空白/普通字符，避免误伤容器创建的正常参数（如 `daemon off;` 只对 create 不检查 metachar），否决默认关闭与对 create 全量扫描。
- 把 Agent 策略当作授权边界或扩大覆盖 `/build`、`CapAdd`、host namespaces、Devices 等：会与矩阵“保持旧边界”冲突，且 Agent 本地启发式无法替代服务端 RBAC/环境策略；保持缺口并明确文档/测试，否决扩大范围与错误定位。
- 版本兼容采用永远兼容所有 0.x 或只接受完全相同版本：前者使滚动升级无边界、后者阻断补丁/滚动升级；采用预 1.0 同 minor、1.0 起同 major 且 `|server.minor - agent.minor| <= 1` 的对称 N-1 窗口，否决全兼容/全等。
- 能力由 Agent 配置隐式开启或未知能力直接拒绝：隐式开启会绕过服务端能力门控，拒绝未知项会阻断前向兼容；已知集合外忽略、缺能力服务端不拨号并 fail-closed，否决另两种。
- 终端协议只做旧文本或只做二进制：只做旧文本无法分离 stderr/准确退出码与二进制输入；只做二进制破坏旧客户端与矩阵兼容保留项；采用可选子协议 + 旧文本回退并统一双后端，否决单一协议。
- 用环境变量强制管理 Agent 节点凭据且不支持轮换文件重载：轮换需重启 Agent 造成隧道中断与运维窗口；采用 0600 凭据文件 + SIGHUP/变更重载 + 等待凭据重载退避，环境变量作为替代，否决仅环境变量。
- 通过 SPDY 或仅支持 K8s v4 协议实现 Pod exec：kubectl 自 v1.30 默认 WebSocket remotecommand 且 v5 支持 stdin CLOSE；优先 v5、回退 v4，否决引入 SPDY 或只做旧协议。

## 后果

- #36/#38 汇总草案配置变量名（Agent 服务端 URL、凭据文件/令牌、Docker/apiserver 端点与 TLS 材料、TCP 白名单、策略变量）；若最终变量名变化必须同步规范/测试/文档并保持 ENV-10 矩阵中六个 `AGENT_*` 策略变量名不变。
- #76 实现配置校验（非法 fail-closed）、凭据文件 0600/原子写/重载、能力上报、策略矩阵（默认值、`/vX.Y` 归一、非规范路径、body 上限 fail-closed 403、WARN 日志不含 body）、未覆盖缺口保持与真实反转代理测试；#77 实现入网、凭据版本/轮换/吊销与审计；#79/#80 展示能力/版本兼容。
- #75/#78/#81 需要覆盖能力缺失不拨号、版本不兼容拒绝、`CompatibleVersions` 向量（1.5↔1.4 兼容、1.4↔1.5 兼容、1.5↔1.3 不兼容、0.1↔0.2 不兼容）、能力刷新停止新拨号、轮换/吊销/过期关闭、等待重载/终止态/退避重连分类与 active 双向 error；#142/#118/#92/#114/#148/#151 按规范第 13 节映射测试；#75/#76/#81 补 101 真实 yamux 透传、关闭码顺序与 `CONTAINIX_AGENT_FILES_ENABLED` 测试。
- 策略默认值（`AGENT_DENY_SHELL_METACHARS=true`、`AGENT_ALLOW_HOST_MOUNTS=true`、元字符集合、denylist 祖先规则）与凭据配置变量名为草案，需评审确认；已知未覆盖缺口与无 Agent 本地文件根白名单为文档化残余风险。
- 预 1.0 同 minor 兼容意味着 0.x 跨 minor 升级需同时升级 Server 与 Agent（无 N-1 承诺）；1.0 后按对称 N-1 窗口（`|server.minor - agent.minor| <= 1`）滚动并由 `CompatibleVersions` 单测/回归兼容矩阵验证。
- 终端协议统一后，Docker/K8s 差异（退出码、非 UTF-8 输出、resize、K8s error channel）由 #92/#114 桥接；旧文本模式无独立 stderr/退出码属已知取舍，新前端必须使用二进制子协议。
- 本 ADR 与规范为草案（待评审），评审通过前不得标注已采纳或声称已实现；实现依赖见规范第 14 节。

## 来源

- [Agent 与隧道协议 v1](../specs/agent-tunnel-protocol-v1.md)、[功能-页面-API 对齐矩阵](../specs/feature-page-api-matrix.md)（ENV-05/ENV-08/ENV-10/DKR-02/K8S-03/HELM-02/UPG-01/FILE-01/02）、[非功能能力决策表](../specs/non-functional-decisions.md)、[认证、授权与安全基线](../specs/security-baseline.md)、[数据模型](../data-model.md)。
- [ADR 0011](./0011-agent-ownership-forwarding-drain.md)、[ADR 0016](./0016-authentication-sessions-and-api-keys.md)、[ADR 0018](./0018-transport-content-and-security-headers.md)、[ADR 0019](./0019-api-contract-and-route-conventions.md)、[ADR 0021](./0021-agent-tunnel-protocol-v1.md)。
- Docker Engine API v1.47/v1.57（2026-12-25 查阅）：https://docs.docker.com/reference/api/engine/version/v1.47.yaml · https://docs.docker.com/reference/api/engine/version/v1.57/operations/ContainerExec/ · https://docs.docker.com/reference/api/engine/version-history/
- Kubernetes v1.35.0 remotecommand 常量与 WebSocket executor 源码（2026-12-25 查阅）：https://github.com/kubernetes/kubernetes/blob/v1.35.0/staging/src/k8s.io/apimachinery/pkg/util/remotecommand/constants.go · https://github.com/kubernetes/kubernetes/blob/v1.35.0/staging/src/k8s.io/client-go/tools/remotecommand/websocket.go
- RFC 6455 The WebSocket Protocol：https://www.rfc-editor.org/rfc/rfc6455.html ；RFC 8259 JSON：https://www.rfc-editor.org/rfc/rfc8259.html
- Go 1.27.5 `go doc` 与 GOROOT 源码（2026-12-25）：`net/http/httputil.ReverseProxy`、`net/http/transfer.go`（101 无响应体 → `NoBody`，直接 ReadResponse 不可写）、`net/http/transport.go`。
- Linux `openat2(2)`：https://man7.org/linux/man-pages/man2/openat2.2.html

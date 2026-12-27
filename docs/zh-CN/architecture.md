# 系统架构

[English](../en/architecture.md)

## 形态

一个 Go 模块产出两个二进制：

- `containix`：服务端，角色为 `api`、`worker`、`all`；`api`/`all` 在单端口 `CONTAINIX_ADDR`（默认 `:8090`）提供页面、JSON API、SSE、WebSocket、Agent 隧道、内部转发与探针/运维端点；`worker` 不提供用户入口，仅在 `CONTAINIX_WORKER_ADDR`（默认 `:8091`）提供 `/health`、`/ready`、`/metrics`、pprof。
- `containix-agent`：仅出站的节点 Agent，把数据面流量反向代理到本地 daemon 或 apiserver，不监听端口。

运行镜像以多阶段构建，运行阶段使用静态二进制、distroless/静态非 root（`65532:65532`）、只读根文件系统与最小可写白名单，并包含锁定版本的外部工具（Helm `4.3.3`、Trivy `0.77.0`）；不含 Node、Next.js、nginx 或 shell。完整拓扑/配置/日志/指标/TLS/可信代理/外挂工具/备份/镜像基线见[部署、可观测性与外挂工具基线](./specs/deployment-observability-baseline.md)与 [ADR 0023/0024](./adr/README.md)（草案，待评审；#153/#154 等落地前为基线而非已实现）。

## 请求链

请求 ID/恢复/安全响应头 → 路由匹配与元数据 → 模块门控（关闭或设置不可读时认证前 404，防枚举）→ 阶段一预认证限流（IP 兜底 + 公开认证端点有界账号标识预提取；会话凭据端点认证后补查账号档）→ 认证（混合凭据 401）→ CSRF/Origin（Cookie 与公开表单非安全方法）→ 阶段二主体限流（认证后、授权前；仅 `/api/v1` 路由）→ 授权（`elevation=required` 路由同时验证 `platform_admin` 资格）→ elevation（授权通过后校验 break-glass 头与会话）→ handler/service → 审计 → 响应。授权每请求按数据库事实求值，token 与 API Key 不携带授权信息，不跨请求缓存授权结果。未显式注册 `HEAD` 的 GET 路由隐式服务 HEAD（`/metrics` 与 `/debug/pprof/` ops_token 探针除外）；混合凭据（含探针）一律 401。

页面与 API 调用同一 service 层；HTML/片段/API/机器路由必须在路由表中声明认证、权限、CSRF、模块门控、审计、限流、并发与幂等元数据；`/access-surface` 与菜单/路由守卫/后端拒绝同源。安全基线（Cookie 会话、API Key、权限目录与访问面、SSRF/上传/路径、CSP/安全头/CORS/脱敏）见[安全基线](./specs/security-baseline.md)与 [ADR 0016–0018](./adr/README.md)。

固定请求链由 `internal/httpx` 基础中间件与 `Registry` 路由网关实现（#43 已落地 `RouteMeta` 校验、注册表、路由匹配/405/404、固定网关顺序、探针/首页/版本/访问面注册、`/api/v1/version` 统一外壳与 `/api/v1/access-surface`）；#49 已落地 `internal/identity` 本地认证/会话服务（session 认证器、AUTH-01 寄存器/登录/me/登出/全部登出路由、Cookie/CSRF 辅助与管理员重置密码服务）并由 `app.NewWithStore` 默认注入，认证失败清 Cookie 已接入网关；#50 已落地完整会话/CSRF/Origin 中间件（统一 `identity.CSRFValidator` 会话派生 HMAC 与预认证 double-submit、公开预令牌端点 `GET /api/v1/auth/csrf`、Origin/Referer/Fetch Metadata 与 `net/http.CrossOriginProtection` 附加层、`return_to` 严格校验与 HTML/htmx/API 401 响应面、可信代理/客户端 IP 驱动限流与审计、SSE/WS 握手校验器与网关自动校验），并由 `server` 组合根默认注入；#52 在同一身份服务落地个人资料/自助改密/头像（AUTH-03/AUTH-12 路由与 `GET /files/avatars/{name}` 只读 fragment 路由），`app.NewWithStore` 为服务用户角色打开并注入 `STORAGE_DIR` 下的 `storage.Store`（未注入时头像端点 503 fail-closed）；#54 已落地 `internal/ratelimit` 按副本本地内存令牌桶两阶段限流（认证 IP/账号、API 默认、工具档；公开认证端点 64 KiB 有界账号预提取，畸形标识不建桶且仍耗 IP；会话凭据端点认证后补查账号档；`/api/v1` 阶段二主体档；10 分钟空闲过期、单副本 10 万桶 LRU 上限；内部错误 fail-open 与固定低基数限流指标），`server`/`app` 组合根默认注入真实限流器，`WithRateLimiter(nil)`/typed nil 与 `WithGateServices` 中 typed-nil 接口启动 fail-closed，普通 nil `GateServices.RateLimiter` 字段按未提供处理并默认注入（低层 `httpx.NewRegistry` 省略 `RateLimiter` 仅供单元/契约测试）；授权由 #58 落地的 `internal/authzengine` 实现 `httpx.Authorizer`（逐请求按数据库事实构建 `AuthzContext`、平台/团队双通道与按团队分别求值、环境 grant/例外与范围级别、对象归属/共享与批量预检、`elevation=required` 的 `platform_admin` 会话资格、访问面作用域决策与平台只读通道 allow 审计；不跨请求缓存，schema 无 `authz_epoch`），`app.NewWithStore` 通过 `server.WithAuthorizer` 默认注入；模块门控（#68）、elevation 头校验与审计落库通过可注入接口由 #66 承接，未注入时认证/授权/模块门控/CSRF 按 fail-closed 返回 401/403/404。静态资源 `/static/*` 显式豁免 `RouteMeta`（不登记/不限流/不审计/不进访问面菜单），仍经基础中间件获得安全头/CSP/缓存/ETag/HEAD。访问面过滤逻辑提取为可复用 service `internal/accesssurface`（Web 与 API 共用）。系统设置由 #68 落地的 `internal/settings.Service` 统一提供单行 JSON 文档读取/版本条件写、默认文档模式、公开 6 字段白名单投影、模块键/字段校验与 `settings.update` 强制审计钩子；同一 service 实现 `httpx.ModuleGate`，`internal/app.NewWithStore` 通过 `server.WithSettingsService` 注入 API 路由并在未显式提供 `ModuleGate` 时作为默认网关门控（缺失行/读取失败 fail-closed，认证/限流前 404）。

JSON API 的版本化、响应外壳、错误码、分页/过滤、幂等/并发/批量、OpenAPI 3.2.1 生成与校验门禁、路由元数据与 htmx 4 响应约定见[API 契约、错误模型与路由约定](./specs/api-contract.md)与 [ADR 0019](./adr/0019-api-contract-and-route-conventions.md)（草案，待评审）；契约以 Go 源码/路由描述符为事实源生成 `docs/openapi/openapi-v1.json` 并在 CI 比对实现与契约。

Web 页面由 templ 组件库（primitive/layout/feature/page）渲染，页面与 htmx 片段共用 service/授权与错误翻译；HTML/片段响应遵循显式属性继承、`HX-Request-Type`、`hx-status:422` 错误片段、`<hx-partial>`/`HX-Trigger` 与 SSE 片段流约定，JS 仅用于封闭清单的交互岛，静态资源由 esbuild/Tailwind 构建为内容哈希并经 `go:embed` 内嵌（无 CDN）；主题/白标 token、locale、文案与无障碍/浏览器矩阵见[Web UI 工程规范](./specs/web-ui-conventions.md)与 [ADR 0020](./adr/0020-web-ui-engineering-conventions.md)（草案，待评审）。

Agent 仅出站并经服务端单端口的 `GET /api/v1/agent/tunnel`（WebSocket 子协议 `containix.tunnel.v1` + yamux）接入；控制流承载注册/心跳/能力/排空/吊销，数据面带 `CNXS` 流前导并路由到固定虚拟目标（Docker daemon/apiserver 反向代理、节点文件 TLV 通道、受控 TCP 中继）；用户终端 WS 统一 `containix.exec.binary.v1`（保留旧文本兼容）。协议细节、yamux 配置、关闭码、策略过滤与内部转发契约见[Agent 与隧道协议 v1](./specs/agent-tunnel-protocol-v1.md)与 [ADR 0021](./adr/0021-agent-tunnel-protocol-v1.md)、[ADR 0022](./adr/0022-agent-runtime-policy-and-version-compatibility.md)（草案，待评审）。

## 状态与 HA

多副本行为按[非功能能力决策表](./specs/non-functional-decisions.md)与 ADR 0006–0015 决定：

- 默认 SQLite 单进程 `ROLE=all`；存在 HA/多进程信号时 SQLite 启动 fail-closed（ADR 0006/0008）。多副本使用 PostgreSQL、共享 `STORAGE_DIR` 与内部转发令牌；`api` 副本无粘性会话。配置变量、端口/探针职责、TLS/可信代理、日志/指标保护与备份恢复基线见[部署、可观测性与外挂工具基线](./specs/deployment-observability-baseline.md)（ADR 0023/0024，草案待评审）。
- PostgreSQL 选主使用数据库租约表与递增围栏（ADR 0007）；Agent 隧道按节点归属租约固定在持有副本，其他副本经 `/internal/*` 转发，排空释放租约（ADR 0011）；后台任务经数据库任务表与租约分配（ADR 0015）。
- 领域状态与 outbox 行同事务提交；PostgreSQL `LISTEN/NOTIFY` 仅作唤醒提示并有轮询兜底，SQLite 使用进程内广播（ADR 0009）。SSE 事件流以单调游标续传，截断先发 `reset`（ADR 0010）。
- 持久文件放共享 `STORAGE_DIR`，多副本必须显式非默认路径并依赖共享卷与 `/ready` 写探测（ADR 0014）；限流为按副本本地令牌桶（#54 `internal/ratelimit`：空闲 10 分钟过期、单副本 10 万桶 LRU 上限；ADR 0012）；审计采用按副本哈希链 + HMAC-SHA256 锚点（ADR 0013）。
- 文件存储基础由 #69 落地 `internal/storage`：固定 `STORAGE_DIR` 子目录布局（`avatars/`、`branding/`、`login-background/`、`audit-exports/`）与 `子目录/UUIDv7.扩展名` 服务端相对对象键；同目录临时文件→有界写入→fsync→无覆盖原子发布→目录 fsync 的原子写入与失败清理（0640 文件/0750 目录）；Linux 优先 `openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)`、macOS 使用逐级 `openat+O_NOFOLLOW`；Linux/macOS 写入/删除经根目录 fd 执行并辅以 `os.OpenRoot` 根包含防线，最终文件以 `O_NONBLOCK` 打开并 `fstat` 拒绝 FIFO/设备等非普通文件，拒绝任一级符号链接与 TOCTOU；其他平台仅提供 `os.Root` + 逐组件 `Lstat` 的编译兼容弱回退（不保证消除 TOCTOU）；受控读取 `ReadObject` 按公开/已认证/资源授权类别要求鉴权回调并返回服务端 Content-Type 与强 ETag；图片上传校验常量与工具覆盖头像 1 MiB、Logo 512 KiB、登录背景 2 MiB 及单边/总像素上限、PNG/JPEG 魔数/完整解码/APNG 拒绝/并发信号量/重编码剥离元数据；`/ready` 写探测复用 `storage.ProbeDir`，所有错误不含宿主路径。#52 已落地头像上传/删除/受控读取（复用 `storage.Store`/`ReadObject`/`ValidateImage`）并同步 `storage.Store` 注入组合根；HTTP 路由、UI 与共享卷路径判定其余部分仍由 #70/#121/#122 等下游承接。
- 后台底座由 #44 落地（见 [ADR 0027](./adr/0027-outbox-events-and-worker-runtime.md)）：`internal/events` 提供事务 outbox（`Outbox.Begin` 包装事务仅在提交成功后触发唤醒，事件信封 `version=1`、负载 64 KiB/递归脱敏）、PG `LISTEN/NOTIFY`（专用连接 + 1s..30s 重连退避）与 2s 轮询兜底、SQLite 进程内广播、按 seq 游标订阅（有界背压默认 256、溢出断开）、24h 保留裁剪与 `pruned_through_seq` 连续前缀水位，并在 PG 用事务级 advisory lock 串行化 outbox 插入以保证提交顺序与 seq 顺序一致；`internal/ha` 提供 PG `leader_leases` 租约/term 围栏/续约自围栏、维护任务上下文失锁即取消、`replicas` 5s 心跳/15s 失联/`draining`/`left`/失联回收，SQLite 单进程使用本地单实例 leader 且 HA/角色拆分构造 fail-closed；`internal/worker` 提供 `tasks` 状态机、幂等入队原语、PG `FOR UPDATE SKIP LOCKED` 与 SQLite `BEGIN IMMEDIATE`+进程互斥认领、60s 租约/20s 心跳、默认 3 次尝试指数退避（2s 起、封顶 5m、±20%）、取消、过期回收、panic 恢复、优雅排空与启动回收；`internal/app` 的 `RunFromEnv` 打开并初始化 Store 并按 `ROLE` 装配运行时（`api` 不运行 worker/leader，`worker` 仅运维监听运行任务与 leader，`all` 兼具）；`internal/store` 增加数据库时间表达式与 PG 通知原语；`/metrics` 登记 `containix_leader_lease_held`/`term` 与 `containix_tasks`。SSE 端点/授权可见性过滤与业务任务处理器仍由 #82/#88/#99/#100 等下游实现。
- 密码边界：CryptoSuite 契约与信封/密钥环格式位于 `internal/crypto`，公开默认构建只注册标准密码 provider（AES-256-GCM 信封、HMAC-SHA256、SHA-256、HKDF-SHA256 与 #49 已接入的 Argon2id 口令哈希）；`*_encrypted` 列存 v1 JSON 信封（`v`/`alg`/`key_id`/`nonce`/`ciphertext`/`context`，上下文绑定 AAD），密钥仅来自只读 `CONTAINIX_KEYRING_FILE`（主用/次用/退役，两阶段滚动重启轮换与双读单写重加密）；私有国密实现通过同模块路径私有叠加层与 `containix_private_crypto` 构建标签注入，公开仓库/二进制不含私有或国密实现，由 `mise run crypto-check` 与构建产物检查门禁；详见[密码套件、私有装配与密钥环规格](./specs/crypto-suite-and-keyring.md)与 [ADR 0025](./adr/0025-crypto-suite-private-assembly-and-key-rotation.md)（草案，待评审）。

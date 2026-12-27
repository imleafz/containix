# 部署、可观测性与外挂工具基线（草案）

[English](../../en/specs/deployment-observability-baseline.md)

> 状态：**草案，待评审**（issue #36）。本文固定部署拓扑、配置、可观测性、TLS/可信代理、外挂工具、备份恢复与镜像约束的基线；**不表示这些能力已在运行时代码中实现或已评审通过**。决策与备选方案见 [ADR 0023](../adr/0023-deployment-config-observability-baseline.md) 与 [ADR 0024](../adr/0024-operations-tooling-image-baseline.md)。
>
> 实施边界：#38 落地配置加载、组合根、SQLite/HA fail-closed 与 `.env.example`；#40 落地 `internal/store` 双方言驱动（`modernc.org/sqlite` 与 `pgx/v5` 纯 Go）、SQLite WAL/PRAGMA/单连接/锁交接、PostgreSQL 连接池/超时、嵌入 DDL 的 `schema_meta` 初始化与结构指纹（[ADR 0026](../adr/0026-store-dual-dialect-drivers-and-schema-fingerprint.md)，草案待评审），但不接线应用根/`/ready` 或业务 CRUD；#42 已落地请求 ID、脱敏日志、指标、`/health`、`/ready`、pprof 与安全头中间件；#122 接续共享存储路径判定（写探测已由 #42 落地）；#37 已交付密钥环格式/CryptoSuite 契约草案与 `tools/cryptocheck` 检查（[ADR 0025](../adr/0025-crypto-suite-private-assembly-and-key-rotation.md)、[密码套件、私有装配与密钥环规格](./crypto-suite-and-keyring.md)，待评审），#41 已落地标准 provider、v1 信封加解密、密钥环严格加载/校验/状态迁移、双读单写 CAS 重加密引擎与 `internal/store` 双方言适配/测试（Go 1.27 标准库，无新增外部依赖）；#103/#104 落地 Trivy 扫描器适配；#117/#118 落地 Helm 后端与写路径；#153 落地镜像最终化；#154 落地部署资产与 Helm Chart；#156 落地发布流水线、SBOM 与签名；#157 落地许可证/脱敏检查；#155 编写最终运维文档。#38 已落地 `internal/config` 的完整变量解析、`_FILE` 注入、SQLite/HA fail-closed 与密钥环只读启动校验，`internal/app`/`internal/server` 的按角色组合根与启动/优雅停机骨架（当时 `/ready` 固定 503；#42 已接入真实探测与最小 `/metrics`/pprof 令牌保护）及 `.env.example`；#40 已落地 `internal/store` 与 `schema` 嵌入包、`internal/schemashape` 共享形状/指纹逻辑及双方言测试；`Dockerfile` 的资源/静态二进制构建与尚未包含 Helm/Trivy 或签名/SBOM 的发布工作流保持骨架状态（另含 `internal/crypto` 标准实现/契约与 `tools/cryptocheck` 门禁）；#42 已落地请求 ID（UUIDv7 生成/覆盖/内部透传辅助）、脱敏 slog JSON 访问日志与采样、标准库 Prometheus 指标（无新增外部依赖）与 `/metrics` 保护、panic 恢复、安全头/CSP/HSTS/CORS、可信代理/客户端 IP 解析、请求体上限与 Origin 校验基础、`/health`、依赖注入式 `/ready` 真实数据库/`STORAGE_DIR` 写探测（2s 超时/5s 缓存/排空立即 503）与 pprof 保护，并支持组合根注入 Store（未注入时保持 503 不假就绪）；#69 已落地 `internal/storage`（`STORAGE_DIR` 固定子目录布局与相对对象键、原子无覆盖写入、符号链接/TOCTOU 路径安全、受控读取与图片上传校验常量/工具，`/ready` 写探测复用 `storage.ProbeDir`）；#122 继续共享存储路径判定；#43 已接入 `RouteMeta` 注册表、固定网关顺序、探针/首页/版本/访问面注册、`/api/v1/version` 外壳迁移与 `/api/v1/access-surface`（认证/授权/限流/CSRF/审计真实实现仍由下游注入）；其余镜像/部署基线在对应 issue 完成前**尚未实现**。
>
> 本文与 [非功能能力决策表](./non-functional-decisions.md)（ADR 0006–0015）、[认证、授权与安全基线](./security-baseline.md)（ADR 0016–0018）、[API 契约规格](./api-contract.md)（ADR 0019）、[Web UI 工程规范](./web-ui-conventions.md)（ADR 0020）及 [Agent 与隧道协议 v1](./agent-tunnel-protocol-v1.md)（ADR 0021/0022）一致；API 契约 §3.7/§8.1 与 ADR 0019 已同步修订，加入 `ops_token` 认证枚举、固定探针 `RouteMeta`、`/debug/pprof/` 前缀例外与 `/metrics` 纯文本 401 例外，不再保留与该契约的冲突。后续如再变更须开 ADR 修订并同步这些文档，不得静默偏离。可执行的基线常量与端点契约表位于 `internal/opsbaseline`（纯 Go 标准库，随 `mise run test`/`mise run verify` 运行）。

## 1. 范围与事实源

### 1.1 事实源与术语

- 唯一持久事实源是数据库（SQLite 或 PostgreSQL）与共享 `STORAGE_DIR`；进程内缓存只能是有界、非权威优化（ADR 0006/0014）。
- 应用形态只有两个二进制：`containix`（服务端，角色 `api`/`worker`/`all`）与 `containix-agent`（仅出站节点 Agent）。
- “HA/多进程信号”沿用 [非功能能力决策表](./non-functional-decisions.md) 第 2 节：`CONTAINIX_HA_ENABLED=true`、`CONTAINIX_INTERNAL_URL` 非空、`CONTAINIX_INTERNAL_TOKEN` 非空或 `CONTAINIX_ROLE` 为 `api`/`worker`（角色拆分）任一成立。
- “模块门控”指 `system_settings.document.modules.*`；#68 已落地默认全部关闭的文档与 fail-closed `httpx.ModuleGate`（行缺失/读取失败/损坏文档/未知模块均按关闭处理），路由在认证前返回与未注册路由相同的 404（ADR 0017/0019）；#121 继续品牌/登录配置。

### 1.2 范围

本文覆盖：角色/端口/路径与探针职责；配置变量、默认值、校验与秘密注入；JSON 日志、Prometheus 指标、探针、pprof 与审计/运维事件边界；内置 TLS、反向代理与可信代理/客户端 IP 取值链；Helm、Trivy 与 kubectl/kubeconfig 边界；SQLite/PostgreSQL 备份恢复、共享存储与密钥环备份；镜像与供应链约束；以及下游实现/测试验收落点。未覆盖的产品能力见[功能-页面-API 对齐矩阵](./feature-page-api-matrix.md)。

## 2. 拓扑、角色、端口与路径职责

### 2.1 运行形态

| 形态 | 角色与副本 | 数据库/存储 | 入口与探针 | 说明 |
| --- | --- | --- | --- | --- |
| 单进程默认 | `CONTAINIX_ROLE=all`（1 个进程） | SQLite；`DATA_DIR` 本地卷；默认 `STORAGE_DIR=<DATA_DIR>/storage` | 主端口 `:8090` 提供页面、API、SSE/WS、Agent 隧道、探针、指标与 pprof（默认关闭） | 不承诺 HA；`/internal/*` 404；存在任何 HA/多进程信号时使用 SQLite 启动 fail-closed（ADR 0006/0008/0014）。 |
| 多副本 HA | PostgreSQL；至少两个服务端进程：`api` + `worker`、多个 `api` + `worker`，或两个及以上 `all` | PostgreSQL；`STORAGE_DIR` 必须显式绝对路径、不得等于默认 `<DATA_DIR>/storage`、所有副本可见的共享卷（如 NFS/PVC RWX） | `api`/`all` 主端口 `:8090` 提供用户/机器入口与探针；`worker` 仅绑定运维端口 `:8091` 提供探针/指标/pprof，不提供用户入口 | 必须 `CONTAINIX_HA_ENABLED=true`、内部令牌、`api`/`all` 的 `CONTAINIX_INTERNAL_URL`；`api` 无需粘性会话；后台任务与 leader 单例维护仅由 `worker`/`all` 承担（ADR 0006/0007/0011/0015）。单副本 `1 api + 1 worker` 例外（`HA_ENABLED=false` 且 `INTERNAL_URL`/`INTERNAL_TOKEN` 为空）见下方角色拆分说明。 |
| 单进程 PostgreSQL（开发/迁移期） | `all`，`HA_ENABLED=false` | PostgreSQL；可用默认/显式 `STORAGE_DIR`（非 HA 信号时允许默认） | 同单进程默认主端口 | 仍不允许 SQLite 与该形态混用；是否用于生产由部署方决定；推荐多副本统一使用 HA 形态。 |

角色职责固定：

- `api`：仅 HTTP 入口——页面、JSON API、SSE、用户 WS、`GET /api/v1/agent/tunnel`、`/internal/tunnel/{nodeId}/stream` 等内部端点、探针/指标/pprof。**不**认领任务、不参选 leader、不执行单例维护。
- `worker`：不提供用户 HTTP 入口；仅运维监听 `CONTAINIX_WORKER_ADDR`（默认 `:8091`）提供 `/health`、`/ready`、`/metrics`、`/debug/pprof/*`（默认关闭且受保护），其余所有路径返回 404；消费任务并参选 leader。
- `all`：兼具 `api` 与 `worker` 职责；用户入口、探针、任务与 leader 职责都在主端口/同一进程内；不绑定 `CONTAINIX_WORKER_ADDR`。
- 仅部署 `api` 而无 `worker`/`all` 时后台任务与 leader 维护不会执行，属部署错误（文档必须警示，监控应告警）；但 `api` 自身 `/health`/`/ready` 仍可正常。
- 角色拆分与 HA 语义：`ROLE=api`/`worker` 本身是 HA/多进程信号，要求 PostgreSQL、显式绝对非默认 `STORAGE_DIR` 与密钥环（共享游标签名密钥）。若 `HA_ENABLED=false` 且 `INTERNAL_URL`/`INTERNAL_TOKEN` 均为空，允许“单个 `api` + 单个 `worker`”的单副本角色拆分启动（`/internal/*` 返回 404，不进行内部转发，Agent 隧道只能由唯一 `api` 持有）；一旦运行多个 `api`/`all` 副本或需要内部转发，必须设置 `HA_ENABLED=true` 并提供内部令牌与各 `api`/`all` 的 `INTERNAL_URL`；`HA_ENABLED=true` 而缺少令牌/`INTERNAL_URL` 时启动 fail-closed（ADR 0006）。未声明 `HA_ENABLED=true` 的多副本部署属运维配置错误，文档与监控须警示且不保证隧道归属转发。
- 非法 `CONTAINIX_ROLE`、未知 `CONTAINIX_DB_DRIVER`、或组合违反 §3.3 时启动失败且不监听任何端口。

### 2.2 端口与监听职责

| 监听 | 变量/默认值 | 绑定角色 | 端点 | 说明 |
| --- | --- | --- | --- | --- |
| 主监听 | `CONTAINIX_ADDR`，默认 `:8090` | `api`、`all` | 页面、`/api/v1/*`、`/api/v1/events/stream`、`/api/v1/agent/tunnel`、用户 exec/日志 WS、`/internal/*`、`/health`、`/ready`、`/metrics`、`/debug/pprof/*`（启用时） | 单端口提供全部用户/机器/运维入口；TLS 由内置 TLS 或受信反代终止（§5）。 |
| 运维监听 | `CONTAINIX_WORKER_ADDR`，默认 `:8091` | 仅 `worker` | 仅 `GET /health`、`GET /ready`、`GET /metrics`、`GET /debug/pprof/*`（启用时） | 不是用户入口、不提供 API/页面/隧道/内部转发/静态资源；未注册路径一律 404；不应暴露到公网。 |
| Agent 监听 | 无 | 不适用 | Agent 仅出站，不监听任何端口 | 所有节点数据经 `containix` 主端口 `/api/v1/agent/tunnel` 反向承载（ADR 0021）。 |

镜像元数据：服务端镜像 `EXPOSE 8090`；Helm Chart/K8s 探针 #154 对 `api`/`all` 指向 `8090`，对 `worker` 指向 `8091`（容器端口名由 #154 固定，建议 `http`/`ops`）。不要求也不建议为探针/指标/pprof 另开公网端口。

### 2.3 路径与鉴权分类

| 路径 | 用途 | `api`/`all` | `worker` 运维监听 | 认证 | 限流 |
| --- | --- | --- | --- | --- | --- |
| `GET /health` | 存活探针 | 是（`CONTAINIX_ADDR`） | 是（`CONTAINIX_WORKER_ADDR`） | 匿名 | 豁免 |
| `GET /ready` | 就绪探针（真实依赖） | 是 | 是 | 匿名（不泄露内部细节） | 豁免 |
| `GET /metrics` | Prometheus 指标 | 是（启用且有令牌） | 是（启用且有令牌） | `Authorization: Bearer <CONTAINIX_METRICS_TOKEN>`（RouteMeta `auth=ops_token`）；未配置令牌或禁用时 404，令牌缺失/错误纯文本 401 + `WWW-Authenticate` | 豁免 |
| `GET /debug/pprof/*` | 运行时性能剖析 | 仅启用时 | 仅启用时 | `Authorization: Bearer <CONTAINIX_PPROF_TOKEN>`（RouteMeta `auth=ops_token`）；默认关闭返回 404，令牌缺失/错误纯文本 401 + `WWW-Authenticate` | 豁免 |
| `/api/v1/*` | 版本化 JSON API、SSE、用户 WS、Agent 机器端点 | 是 | 否（404） | 按 [API 契约规格](./api-contract.md) 路由元数据（公开/会话/API Key/Bearer 机器凭据）；`GET /api/v1/agent/tunnel` 使用 `Authorization: Bearer cnxn_...`，不要求 `Origin`；`GET /api/v1/version` 匿名只读 | 按安全基线两阶段；SSE/WS 豁免 |
| `/internal/*` | 副本间内部转发 | 仅配置内部转发令牌时；未启用/未配置 404 | 否（404） | `X-Containix-Internal-Token`（常量时间比较，不记日志） | 豁免 |
| 页面/片段 | Web UI | 是 | 否 | Cookie 会话；敏感写操作 CSRF/Origin | Web 只读页面/静态不计数 |
| `/static/*`、`/files/branding/*` | 本地静态资源/公开品牌素材 | 是 | 否 | 公开（按安全基线缓存/ETag） | 不计数 |
| `/files/avatars/*` | 头像 | 是 | 否 | 已认证会话 | 不计数 |
| 其他 | 未注册路径 | 404 | 404 | — | — |

- 所有响应（含探针、指标、pprof、错误与流）都带安全基线第 8.1 节的通用安全头与 `Cache-Control: no-store`（公开品牌/静态资源缓存策略例外按安全基线）；CORS 始终同源、不输出任何 `Access-Control-Allow-*`。
- `/internal/*` 不得由公网入口转发；入口反代必须拒绝外部对 `/internal/` 的访问（即使应用层令牌校验失败返回 401，仍应纵深阻断）。内部转发使用登记的 `replicas.internal_url`，只信任内部令牌并执行传输，不重复用户授权/审计（ADR 0011；路由与帧协议见 [Agent 与隧道协议 v1](./agent-tunnel-protocol-v1.md) 第 10 节）。
- 反代到应用的明文段必须位于受控私网/回环或受 NetworkPolicy/防火墙保护；若跨不可信网络，使用内置 TLS 或受信反代/服务网格 TLS，但不得跳过证书校验。

#### 2.3.1 运维端点 RouteMeta 映射（与 API 契约 §3.7/§8.1、ADR 0019 对齐）

运维探针属于 `surface=probe`，不进入公开 OpenAPI，但必须登记与 API 契约一致的固定 `RouteMeta` 并可被 `RouteMeta.Validate()` 校验；固定值同时由 `internal/opsbaseline.OpsEndpoints` 测试固化：

| 路由 | `id` / `operation_id` | `surface` | `auth` | `module`/`permission`/`scope`/`csrf`/`elevation` | `audit` | `rate_limit` | 访问与响应语义 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `GET /health` | `probe.health.get` / `getHealth` | `probe` | `public` | 空 / 空 / `none` / `none` / `none` | `["none"]` | `exempt` | 匿名；200 纯文本 `ok\n`；不套 JSON 外壳。 |
| `GET /ready` | `probe.ready.get` / `getReady` | `probe` | `public` | 空 / 空 / `none` / `none` / `none` | `["none"]` | `exempt` | 匿名；200 `ready\n` / 503 `not ready\n` 纯文本，不泄露内部细节。 |
| `GET /metrics` | `probe.metrics.get` / `getMetrics` | `probe` | `ops_token` | 空 / 空 / `none` / `none` / `none` | `["none"]` | `exempt` | 需配置 `CONTAINIX_METRICS_TOKEN`（`RequiresConfiguredToken`）；未配置/禁用 404；缺失/错误令牌纯文本 401 + `WWW-Authenticate: Bearer realm="containix"`（API 外壳例外）。 |
| `GET /debug/pprof/`（唯一固定前缀 RouteMeta，覆盖索引、固定子路径与命名 profile） | `probe.pprof.index.get` / `getPprofIndex` | `probe` | `ops_token` | 空 / 空 / `none` / `none` / `none` | `["none"]` | `exempt` | 默认关闭 404；启用需配置 `CONTAINIX_PPROF_TOKEN`；索引与固定子路径 `cmdline`/`profile`/`symbol`/`trace` 由 handler 分发到显式 `net/http/pprof` handler，命名 profile 白名单 `heap`/`goroutine`/`allocs`/`block`/`mutex`/`threadcreate`（`/debug/pprof/{profile}` 单段）由 handler 校验，未知 profile 返回 404；路径末尾 `/` 为唯一前缀模板例外。 |

- 全部 `surface=probe`、`concurrency=none`、`idempotency=none`，不出现于 `/access-surface` 页面菜单或公开 OpenAPI；`operation_id` 对 `probe` 必填，稳定用于日志/测试定位（探针无 `operationId` 进入 OpenAPI 的要求，但保留稳定值）；pprof 仅此一条固定前缀 `RouteMeta`。
- `auth=ops_token` 是 API 契约新增的枚举，仅允许用于上述 `/metrics` 与 `/debug/pprof/*` 固定探针路由（不得用于 `/api/v1` 或页面路由）；`/metrics` 与 pprof 的 Bearer 令牌分别来自 `CONTAINIX_METRICS_TOKEN`/`CONTAINIX_PPROF_TOKEN`（≥32 字节，常量时间比较，永不记日志）。
- `RouteMeta.path` 规则继续要求“以 `/` 开头、不以 `/` 结尾、参数单段”；`RouteMeta.Validate()` 唯一白名单例外是 `surface=probe` 且 `auth=ops_token` 的固定前缀模板 `path="/debug/pprof/"`，并拒绝其他末尾 `/` 或 catch-all 路由模板。`RouteMeta.Validate()` 不解析具体 profile 名称；固定子路径分发与命名 profile 白名单（`/debug/pprof/{profile}` 单段）由 handler 校验，未登记命名 profile 返回 404。
- 认证失败（缺失/格式非法/错误令牌）返回纯文本 `401` + `WWW-Authenticate: Bearer realm="containix"`，不套 `ErrorEnvelope`、无 JSON `code`/`request_id` 字段，但仍带 `X-Request-Id`、安全头与 `Cache-Control: no-store`（API 契约 §3.7 显式例外）；未配置令牌/功能禁用/pprof 默认关闭返回与未注册路由一致的 `404`。

### 2.4 多副本入口与反向代理要求

公网入口必须是终止 TLS 的 L7 反向代理/Ingress（或直接暴露内置 TLS 的 `api`/`all`），并满足：

- 支持 HTTP/1.1 WebSocket Upgrade，透传 `Authorization`、`Sec-WebSocket-Protocol`、`Host`、`Cookie`、`X-Request-Id`；对 `/api/v1/agent/tunnel`、用户 exec WS、SSE 与日志流关闭响应缓冲/透明 gzip 立即刷新；空闲超时 ≥60s，**不限长连接总时长**（ADR 0010/0021）。
- 在边缘剥离/覆盖客户端自带的 `Forwarded`、`X-Forwarded-For`、`X-Forwarded-Proto`、`X-Forwarded-Host`、`X-Real-IP`，按受信代理配置写入真实值（§5.2）；反代地址必须属于 `CONTAINIX_TRUSTED_PROXIES`，否则应用把请求当作直连并忽略转发头。
- 健康检查使用 `/health`（存活）与 `/ready`（就绪）；`/ready` 失败时从负载均衡摘除但不要重启容器。
- 不要求粘性会话；SSE/WS 断开由客户端按游标/关闭码重连任意健康副本，Agent 在归属租约释放/过期后重连（ADR 0006/0010/0011）。
- 应用层限流是按副本本地令牌桶；如需要精确全局限额，在入口反代/网关配置（ADR 0012），不得为此引入 Redis/etcd/计数表。
- 反代不得暴露 `/metrics`、`/debug/pprof/*`（除非运维受控管理网）、`/internal/*`；指标抓取建议走运维网/独立监听或受令牌保护的权威入口。

## 3. 配置基线

### 3.1 通用规则

- 服务端配置变量统一使用 `CONTAINIX_*` 前缀；Agent 的 ENV-10 六个 `AGENT_*` 策略变量名和 `AGENT_TCP_ALLOWLIST` 由 ADR 0022/矩阵固定，**不加** `CONTAINIX_` 前缀，不得改名。
- 应用只读取进程环境与显式文件路径变量，不自动加载 `.env`（`.env` 由 `mise`/Compose/编排器加载）；不得通过命令行参数传递秘密。
- 可选项未设置或为空字符串视为未配置；枚举/布尔/时长/大小一旦非空必须严格匹配（大小写按具体类型）；非法值启动失败（fail-closed）。布尔接受 `true`/`false`（小写）；时长使用 Go duration 语法（如 `30s`、`24h`、`5m`）；字节上限为正整数。
- **秘密支持环境变量或文件注入**：仅下列四个服务端秘密变量支持派生 `<VAR>_FILE`：`CONTAINIX_DATABASE_URL_FILE`、`CONTAINIX_INTERNAL_TOKEN_FILE`、`CONTAINIX_METRICS_TOKEN_FILE`、`CONTAINIX_PPROF_TOKEN_FILE`。同时设置非空 `<VAR>` 与 `<VAR>_FILE` 启动 fail-closed；`_FILE` 必须指向存在、可读的普通文件，读取上限 64 KiB，去除末尾单个换行（CRLF/LF）；内容按原值使用（token 值不得含空白）。容器/编排优先只读挂载 Secret 文件（K8s Secret、Docker secret）；服务器 `_FILE` 不强制 0600（K8s 挂载常见 0444），但建议 0400/0600 且仅服务 UID 可读。`CONTAINIX_TLS_KEY_FILE` 与 `CONTAINIX_KEYRING_FILE` 本身即显式文件路径变量，不是派生 `_FILE`；Agent 的 `CONTAINIX_AGENT_TOKEN` 与 `CONTAINIX_AGENT_ENROLLMENT_TOKEN` **不派生** `_FILE` 变体（Agent 凭据文件使用 `CONTAINIX_AGENT_CREDENTIAL_FILE` 并执行严格 0600/属主校验，ADR 0022）。
- 所有校验在绑定监听端口前完成；错误日志只输出变量名与失败规则，**不得输出值**（尤其秘密）。配置变更通过重启生效；TLS 证书/密钥、密钥环与令牌不在运行期热加载（需要轮换时按优雅停机/滚动更新执行）。
- 密钥环文件（`CONTAINIX_KEYRING_FILE`）的 v1 JSON 格式、字段/状态（主用/次用/退役）与校验语义已由 #37 形成草案（见[密码套件、私有装配与密钥环规格](./crypto-suite-and-keyring.md)与 [ADR 0025](../adr/0025-crypto-suite-private-assembly-and-key-rotation.md)，待评审）；本文固定其用途、缺失/损坏时的 fail-closed 语义与备份要求（§3.2、§7.4），#41 已实现同一加载器/校验与轮换引擎/`internal/store` 适配、#38 复用该加载器负责路径读取与启动校验。
- **实现边界**：§3.2.1–§3.2.5 的服务端变量、`_FILE` 读取与启动校验由 #38 在 `internal/config` 与组合根落地（#42 消费日志/指标/探针/pprof 配置，#103/#117 消费外挂工具配置，#122 消费存储路径，#37/#41 消费 `CONTAINIX_KEYRING_FILE`）；§3.2.6 的 Agent 进程配置由 #76 解析，#38 不加载 Agent 配置；`.env.example` 由 #38 创建。

### 3.2 服务端配置变量

#### 3.2.1 运行时与监听

| 变量 | 默认值 | 校验与失败语义 | 说明 |
| --- | --- | --- | --- |
| `CONTAINIX_ROLE` | `all` | 枚举 `api`/`worker`/`all`；非法启动失败 | 角色语义见 §2.1。 |
| `CONTAINIX_ADDR` | `:8090` | 合法 `host:port`（host 可空）；非法启动失败 | `api`/`all` 主监听；`worker` 不绑定。 |
| `CONTAINIX_WORKER_ADDR` | `:8091` | 合法 `host:port`；非法启动失败 | 仅 `worker` 运维监听；`api`/`all` 不绑定。 |
| `CONTAINIX_SHUTDOWN_TIMEOUT` | `30s` | 时长 `1s..10m`；非法启动失败 | HTTP 在途请求、流式连接与 worker 任务排空上限（ADR 0011/0015）。 |
| `CONTAINIX_DATA_DIR` | `.tmp/data` | 非空；启动时创建并验证可写；必须是本地文件系统（共享/网络文件系统禁止）；非法启动失败 | SQLite 数据库/WAL/SHM、锁文件、本地临时目录与默认 Trivy 缓存根；生产建议挂载 `/data`。 |
| `CONTAINIX_STORAGE_DIR` | `<DATA_DIR>/storage` | 存在任何 HA/多进程信号时必须显式设置为绝对路径，且绝对化/清理后不得等于默认 `<DATA_DIR>/storage`；启动时创建/验证可写；非法启动失败 | 共享文件根；HA 依赖所有副本可见的共享卷（NFS/PVC RWX 等），进程内仅做写探测（ADR 0014）。 |

- `STORAGE_DIR` 对象布局与路径安全由 `internal/storage`（#69）实现：固定子目录 `avatars/`、`branding/`、`login-background/`、`audit-exports/`，对象键为 `子目录/UUIDv7.扩展名`，目录 `0750`/文件 `0640`；Linux 优先 `openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)`、macOS 使用逐级 `openat+O_NOFOLLOW`；仅 Linux/macOS 具备根目录 fd + no-follow 保护路径（最终文件 `O_NONBLOCK`+`fstat` 拒绝 FIFO/设备等非普通文件），非 Linux/macOS 仅为 `os.Root`+逐组件 `Lstat` 编译兼容弱回退（不保证消除 TOCTOU）；写入无覆盖原子发布并清理失败临时文件，错误不泄露宿主路径；`/ready` 写探测调用 `storage.ProbeDir`。共享卷可见性与成对备份仍由运维配置、`/ready` 探测与 #122 约束保证。

#### 3.2.2 数据库、HA 与共享存储

| 变量 | 默认值 | 校验与失败语义 | 说明 |
| --- | --- | --- | --- |
| `CONTAINIX_DB_DRIVER` | `sqlite` | 枚举 `sqlite`/`postgres`；非法启动失败 | `sqlite` 仅允许 `ROLE=all` 且无任何 HA/多进程信号（ADR 0008）。 |
| `CONTAINIX_DATABASE_URL` / `_FILE` | 空 | 秘密；`sqlite` 时必须为空；`postgres` 时必填且为合法 `postgres://`/`postgresql://` DSN；非法启动失败 | 不自动降级/回退；错误日志不输出 DSN。 |
| `CONTAINIX_HA_ENABLED` | `false` | 布尔；非法启动失败 | 显式多副本声明；为 `true` 时要求 PostgreSQL、内部令牌与 `api`/`all` 的 `INTERNAL_URL`，并要求密钥环（§3.2.5）；为 `false` 的 `api`/`worker` 角色拆分仅允许单 `api` + 单 `worker` 单副本形态（见 §2.1）。 |
| `CONTAINIX_INTERNAL_URL` | 空 | 可空；非空必须是 `http://` 或 `https://` 基址（可含单个末尾 `/` 并规范化去除；不得含 userinfo/其他路径/查询/片段）；非空视为 HA/多进程信号；`HA_ENABLED=true` 且角色为 `api`/`all` 时必填 | 本副本对等可达基址，用于内部转发（ADR 0011）；`worker` 不需要可空。 |
| `CONTAINIX_INTERNAL_TOKEN` / `_FILE` | 空 | 秘密；非空必须 ≥32 字节；小于 32 字节一律启动失败；`HA_ENABLED=true` 或 `INTERNAL_URL` 非空时必填；非空视为 HA/多进程信号 | 请求头 `X-Containix-Internal-Token`；未启用/未配置时 `/internal/*` 返回 404（ADR 0011/0019）。 |
| `CONTAINIX_EVENT_RETENTION` | `24h` | 时长 `1h..7d`；非法启动失败 | 事件 outbox 保留窗口（ADR 0009）。 |

#### 3.2.3 HTTP、TLS、可信代理与公开源

| 变量 | 默认值 | 校验与失败语义 | 说明 |
| --- | --- | --- | --- |
| `CONTAINIX_PUBLIC_ORIGIN` | 空 | 可空；设置时必须为 `http(s)://host[:port]` 精确源（可含单个末尾 `/` 并规范化去除；禁止 userinfo/路径/查询/片段）；非法启动失败 | 期望 Origin/Referer 与外部链接的公开源；生产/HA 建议显式设置为 `https://...`；未设置时按可信请求的 scheme+Host 推导（安全基线 2.3）。**仅设置本变量不会改变有效 scheme**：HSTS 与 Secure Cookie 仍取决于内置 TLS 或受信代理 `proto=https`。 |
| `CONTAINIX_TRUSTED_PROXIES` | 空 | 逗号分隔 IP CIDR（如 `10.0.0.0/8,192.168.1.10/32`），去空白、拒绝 zone/主机名/非法 CIDR，最多 64 项；非法启动失败 | 仅直连 peer 属于该列表时才解析 `Forwarded`/`X-Forwarded-*`；空表示不信任任何代理（仅使用 `RemoteAddr` 与直连 TLS/Host）。 |
| `CONTAINIX_TLS_ENABLED` | `false` | 布尔；非法启动失败 | `true` 时主监听与 worker 运维监听都使用内置 TLS（§5.1）；`false` 时由受信反代终止或仅私网/回环 HTTP。 |
| `CONTAINIX_TLS_CERT_FILE` | 空 | `TLS_ENABLED=true` 时必填，必须是可读 PEM 证书链（含 leaf）；解析失败启动失败；`TLS_ENABLED=false` 时忽略 | 证书文件只读挂载；不得放进镜像。 |
| `CONTAINIX_TLS_KEY_FILE` | 空 | `TLS_ENABLED=true` 时必填，必须是可读 PEM 私钥且与证书匹配；解析失败启动失败；秘密文件，永不记录内容/日志；`TLS_ENABLED=false` 时忽略 | 推荐 0400/0600 只读挂载；轮换后滚动重启。 |
| `CONTAINIX_TLS_MIN_VERSION` | `1.2` | 枚举 `1.2`/`1.3`；非法启动失败 | 最低 TLS 版本；`1.3` 表示只允许 TLS 1.3；始终禁用 TLS 1.0/1.1，不自定义弱密码套件（Go 安全默认，TLS 1.3 套件不可配置）。 |

#### 3.2.4 可观测性

| 变量 | 默认值 | 校验与失败语义 | 说明 |
| --- | --- | --- | --- |
| `CONTAINIX_LOG_LEVEL` | `info` | 枚举 `debug`/`info`/`warn`/`error`；非法启动失败 | 结构化 JSON 日志级别；`debug` 仅诊断，不得输出敏感值。 |
| `CONTAINIX_LOG_REQUEST_SAMPLE_RATE` | `1.0` | 浮点 `0..1`；非法启动失败 | 仅对常规成功访问 INFO 日志采样；WARN/ERROR/安全失败/降级/审计永不采样（§4.2）。 |
| `CONTAINIX_METRICS_ENABLED` | `true` | 布尔；非法启动失败 | `false` 时 `/metrics` 恒返回 404 且不导出指标。 |
| `CONTAINIX_METRICS_TOKEN` / `_FILE` | 空 | 秘密；非空必须 ≥32 字节，过短启动失败；为空时 `/metrics` 返回 404（fail-closed，绝不匿名暴露） | `/metrics` 要求 `Authorization: Bearer <token>`（RouteMeta `auth=ops_token`）；比较常量时间；不记日志；未配置令牌或禁用时 404。 |
| `CONTAINIX_PPROF_ENABLED` | `false` | 布尔；非法启动失败 | 默认关闭；关闭时 `/debug/pprof/*` 返回 404（与未注册路由一致）。 |
| `CONTAINIX_PPROF_TOKEN` / `_FILE` | 空 | 秘密；`PPROF_ENABLED=true` 时必填且 ≥32 字节，缺失/过短启动失败；禁用时可空 | 启用后 `/debug/pprof/*` 要求 `Authorization: Bearer <token>`；不记日志；建议只在受控管理网/运维监听访问。 |

#### 3.2.5 密钥环、外挂工具与离线策略

| 变量 | 默认值 | 校验与失败语义 | 说明 |
| --- | --- | --- | --- |
| `CONTAINIX_KEYRING_FILE` | 空（开发可缺省） | 秘密文件路径；v1 JSON 格式见[密码套件、私有装配与密钥环规格](./crypto-suite-and-keyring.md)（草案，待评审）：≤256 KiB、严格 JSON、最多 64 条；存在任何 HA/多进程信号时必填且启动校验可读/合法并含 `cursor` 主用密钥（共享游标签名密钥）；任何非法/歧义/当前 provider 不支持的算法均启动失败且不监听 | 承载 `*_encrypted` 信封密钥（`envelope` 用途，标准 profile 为 32 字节 AES-256-GCM 密钥）、`cursor` 游标签名 HMAC 密钥与可选 `audit_anchor` 审计锚点 HMAC 密钥；state 为 `primary`/`secondary`/`retired`（主用唯一可写/次用只读/退役无材料）；缺失时任何加密写入 fail-closed（`ErrKeyringMissing`，绝不回退明文），审计锚点 `enabled=false`；单进程缺省且无游标密钥时允许进程内临时密钥（重启后旧游标 `400 INVALID_CURSOR`）；无热加载与密钥材料环境变量。 |
| `CONTAINIX_SCAN_BACKEND` | `none` | 枚举 `none`/`trivy-cli`；非法启动失败 | 对应矩阵 `SCAN_BACKEND`；默认 `none` 不启用外部扫描器；是否暴露扫描路由还受 `modules.image_scan`（默认关闭）门控。 |
| `CONTAINIX_TRIVY_BIN` | `trivy` | 可执行文件名或绝对路径；惰性探测，见 §6.3 | 锁定的 Trivy CLI 版本 `0.77.0`；缺失/不可执行/版本不符时扫描失败为 `SCAN_UNAVAILABLE`，不阻断未使用时启动。 |
| `CONTAINIX_TRIVY_TIMEOUT` | `5m` | 时长 `30s..30m`；非法启动失败 | 传给 Trivy `--timeout` 并作为进程上下文上限基础（+30s 终止宽限）。 |
| `CONTAINIX_TRIVY_CACHE_DIR` | `<DATA_DIR>/trivy-cache` | 非空路径；必须是本地文件系统且不得位于共享 `STORAGE_DIR`（Trivy 本地缓存 BoltDB 单进程锁）；后端为 `trivy-cli` 时需可写 | 每副本本地缓存/离线 DB 目录；可写入卷或 initContainer 预填；不得多副本同时共享同一缓存目录。 |
| `CONTAINIX_TRIVY_OFFLINE` | `false` | 布尔；非法启动失败 | `true` 时扫描禁止所有 DB/检查/Java DB 更新与外部 API 调用（`--offline-scan --skip-db-update --skip-check-update --skip-java-db-update`）；DB 需预置（§6.3）。 |
| `CONTAINIX_HELM_BIN` | `helm` | 可执行文件名或绝对路径；惰性探测，见 §6.2 | 锁定的 Helm CLI 版本 `4.3.3`；模块关闭时不探测/不调用；缺失/版本不符时 Helm 写/预览返回不可用（`503 SERVICE_UNAVAILABLE`，不静默降级）。 |
| `CONTAINIX_HELM_TIMEOUT` | `5m` | 时长 `30s..30m`；非法启动失败 | 传给 Helm `--timeout`；进程上下文为 `timeout+30s`，超时先 SIGTERM 进程组、5s 后 SIGKILL。 |

#### 3.2.6 Agent 配置（语义由 ADR 0022 与协议规范固定，本节汇总变量名）

下表为 #36 汇总的 Agent 配置基线；其中 Docker/apiserver TLS 材料变量名在 ADR 0022/协议规范中仍标为草案名，#36 采用相同名称，评审确认后回写 ADR 0022 与协议规范；ENV-10 六个 `AGENT_*` 策略变量与 `AGENT_TCP_ALLOWLIST` 保持固定名称、不加 `CONTAINIX_` 前缀。

| 变量 | 默认值 | 校验/秘密规则 | 说明 |
| --- | --- | --- | --- |
| `CONTAINIX_AGENT_SERVER_URL` | 必填 | 必须 `https://`/`wss://`；仅回环主机（`localhost`/`127.0.0.1`/`::1`）允许 `http://`/`ws://` 开发；非法启动失败 | 服务端基址；生产必须 WSS（TLS≥1.2、校验证书/主机名）。 |
| `CONTAINIX_AGENT_CREDENTIAL_FILE` | 空（与 `CONTAINIX_AGENT_TOKEN` 同时配置时以存在且有效的文件优先） | 首选秘密来源；`O_NOFOLLOW` 打开、`fstat` 验证普通文件、属主为当前有效 UID、`mode & 0o077 == 0`（0600）；文件存在但不合法时拒绝启动/重载，绝不回退到 `CONTAINIX_AGENT_TOKEN`；首次入网前文件不存在仅当同时配置了 `CONTAINIX_AGENT_ENROLLMENT_TOKEN` 时允许（入网成功后以同目录临时文件 0600+fsync+rename 原子写入），否则启动失败 | 入网成功后保存 48 字符节点凭据（`cnxn_`+43 base64url）；与 `CONTAINIX_AGENT_TOKEN` 同时设置且文件存在有效时文件优先（token 忽略）；文件变更/SIGHUP 重载，旧值从内存清除。 |
| `CONTAINIX_AGENT_TOKEN` | 空 | 秘密；仅作凭据文件缺失时的替代载体（不派生 `_FILE`；同时配置且凭据文件存在有效时以凭据文件为准；注意进程环境可见性；不入日志/参数/崩溃转储） | 环境变量注入替代；不得回退绕过凭据文件权限/格式校验。 |
| `CONTAINIX_AGENT_ENROLLMENT_TOKEN` | 空 | 秘密；仅首次 `POST /api/v1/agent/register` 使用；一次性、不落盘/不留存/不记日志（不派生 `_FILE`）；首次入网前允许凭据文件缺失的前提 | 与环境入网凭据 `cnxe_...` 配合；不得进入 URL/日志。 |
| `CONTAINIX_AGENT_DOCKER_ENDPOINT` | `unix:///var/run/docker.sock` | 允许 `unix://`、`tcp://`、`tls://`、`https://`；TLS 模式必须配置 CA/客户端证书/密钥且禁止 `InsecureSkipVerify` | 本地 Docker 目标；仅按本地配置拨号，隧道 meta 不能指定任意 host/port。 |
| `CONTAINIX_AGENT_DOCKER_TLS_CA`、`_CERT`、`_KEY` | 空 | 由 #36 汇总（ADR 0022/协议规范中为草案名）；TLS 模式必需，文件不可读 fail-closed | Docker 客户端 TLS 材料；最低 TLS 1.2、校验证书/主机名。 |
| `CONTAINIX_AGENT_APISERVER_ENDPOINT` | 空（未配置不声明 `kubernetes` 能力） | 可选 `https://`（本地测试允许回环 `http://`）；TLS≥1.2、校验证书/主机名 | K8s apiserver 本地目标。 |
| `CONTAINIX_AGENT_APISERVER_TLS_CA` | 空 | 由 #36 汇总（ADR 0022/协议规范中为草案名）；可选私有 CA 文件；不可读 fail-closed | K8s 客户端 CA；禁用跳过校验。 |
| `CONTAINIX_AGENT_FILES_ENABLED` | `true` | 布尔；非法启动失败 | 文件开关：`false` 时不声明 `files` 能力并拒绝 files 流（`FILE_UNSUPPORTED`）；`true` 时声明并按服务端门控受理。 |
| `AGENT_TCP_ALLOWLIST` | 空（拒绝所有） | 逗号分隔精确 `host:port`；IPv6 用 `[addr]:port`；拒绝通配/网段/非法端口；元数据/链路本地/保留/过渡地址恒拒；域名一次性解析全部校验并固定单一已校验 IP | `tcp` 能力仅非空时声明；Helm 写路径依赖（§6.2）。 |
| `CONTAINIX_UPGRADE_COMMAND` | 空 | 仅本地管理员配置；不得由隧道输入插值或 shell 拼接；缺失时升级任务标记 `unsupported_upgrade` | 节点侧升级执行器命令。 |
| `AGENT_POLICY_MAX_BODY_BYTES` | `1048576`（1 MiB） | 整数 `1..67108864`；非法 fail-closed | 仅针对 `POST /containers/create` 与 `POST /containers/{id}/exec`：先查 `Content-Length`（声明超过上限立即拒绝），再有界读取至多上限+1 字节；超限、声明长度与实际不符、读取失败（连接中断/解压失败等）、解码失败均 fail-closed 返回 Docker 兼容 403 `AGENT_POLICY_DENIED`，**不向 daemon 转发任何字节**；未超限则原样重放请求体与头；其他端点不缓冲、不限此值（平台层另有请求体上限）。 |
| `AGENT_ALLOW_PRIVILEGED` | `false` | 布尔 | false 拒绝 `HostConfig.Privileged=true` 创建容器。 |
| `AGENT_ALLOW_HOST_MOUNTS` | `true` | 布尔 | false 拒绝任何 bind 挂载；true 仍应用 denylist。 |
| `AGENT_HOST_MOUNT_DENYLIST` | `/var/run/docker.sock,/run/docker.sock,/` | 逗号分隔绝对路径；未设置/空串用默认；对 bind 源做 `path.Clean` 后，拒绝“等于任一条目，或（条目不为 `/` 时）是该条目的祖先目录”（例如挂载 `/var/run` 覆盖 `/var/run/docker.sock` 必须拒绝）；无法解析/非绝对源路径 fail-closed | 仅保护 `HostConfig.Binds` 的 source 与 `HostConfig.Mounts[].Source`（`Type=="bind"`）；仅词法比较，符号链接等价路径等缺口按 ADR 0022 保留。 |
| `AGENT_EXEC_ALLOWLIST` | 空 | 空=不启用 allowlist；非空要求 `Cmd` 非空且 `path.Base(Cmd[0])` 精确匹配某项（区分大小写） | exec 命令白名单。 |
| `AGENT_DENY_SHELL_METACHARS` | `true` | 布尔 | 仅对 exec `Cmd` 每个元素检查固定元字符集合（分号、`&`、`\|`、`$`、反引号、括号、尖括号、`\n`、`\r`、NUL）；命中拒绝；false 跳过（仍受 allowlist）。 |

### 3.3 启动校验顺序与 fail-closed

1. 读取环境与 `_FILE`（互斥规则），解析类型/枚举/时长/URL/CIDR/路径；任何非法值或秘密文件不可读即记录 JSON ERROR（仅变量名与规则）并非零退出。
2. 计算 HA/多进程信号；按[非功能能力决策表](./non-functional-decisions.md)与 ADR 0006/0008/0011/0014 校验：SQLite 只能 `ROLE=all` + 无信号 + `DATABASE_URL` 为空；存在任一信号必须 `DB_DRIVER=postgres` 且 `STORAGE_DIR` 显式为绝对非默认路径；`HA_ENABLED=true` 或 `INTERNAL_URL` 非空时必须有 ≥32 字节 `INTERNAL_TOKEN`；`HA_ENABLED=true` 且 `api`/`all` 必须 `INTERNAL_URL`；`INTERNAL_URL` 非空但令牌缺失时启动失败；SQLite 配置内部转发/HA 即失败。`ROLE=api`/`worker` 且 `HA_ENABLED=false`、`INTERNAL_URL`/`INTERNAL_TOKEN` 为空时允许单 `api` + 单 `worker` 角色拆分启动（仍要求 PostgreSQL、显式绝对非默认 `STORAGE_DIR` 与密钥环；`/internal/*` 404，不内部转发）；多副本必须 `HA_ENABLED=true`，该模式下缺令牌/`INTERNAL_URL` 即 fail-closed；未设置 `HA_ENABLED=true` 的多副本配置属运维错误（文档/监控警示）。
3. 校验存在 HA/多进程信号时密钥环存在、可读并满足共享签名密钥要求；校验 `PPROF_ENABLED=true` 必有 ≥32 字节 `PPROF_TOKEN`；`METRICS_TOKEN` 如果非空则 ≥32 字节；`TLS_ENABLED=true` 时证书/密钥可读且成对匹配。
4. 创建/校验 `DATA_DIR`（本地可写；SQLite 获取 `<DATA_DIR>/containix.lock` 独占非阻塞锁；打开数据库确认 WAL/PRAGMA，见 ADR 0008）与 `STORAGE_DIR`（可写）；失败不监听端口。
5. 在全部校验和存储/数据库初始化成功后，才绑定主监听/运维监听；绑定失败非零退出。验证失败阶段不得把秘密值写入日志或错误响应。
6. 运行期依赖故障不触发配置回退：数据库错误返回 503/断开流；`/ready` 写探测失败 503；工具不可用按 §6 返回稳定错误，绝不静默降级为“空漏洞”或绕路直连。

### 3.4 分级配置示例

以下仅为环境变量示例（占位符 `<...>` 不是实际秘密）；`.env.example` 由 #38 落地，不得提交真实密钥。

**A. 本地开发（单进程 SQLite，明文仅回环）**

```bash
CONTAINIX_ROLE=all
CONTAINIX_ADDR=127.0.0.1:8090
CONTAINIX_DB_DRIVER=sqlite
CONTAINIX_DATA_DIR=.tmp/data
CONTAINIX_STORAGE_DIR=.tmp/data/storage
CONTAINIX_LOG_LEVEL=debug
CONTAINIX_PPROF_ENABLED=false
CONTAINIX_METRICS_ENABLED=true
# 本地不设 METRICS_TOKEN 时 /metrics 为 404；需要调试时显式设置并只监听回环
```

**B. 单机生产（SQLite + 外部 TLS 反代）**

```bash
CONTAINIX_ROLE=all
CONTAINIX_ADDR=127.0.0.1:8090
CONTAINIX_DB_DRIVER=sqlite
CONTAINIX_DATA_DIR=/data
CONTAINIX_STORAGE_DIR=/data/storage
CONTAINIX_PUBLIC_ORIGIN=https://containix.example.com
CONTAINIX_TRUSTED_PROXIES=127.0.0.1/32,::1/128
CONTAINIX_TLS_ENABLED=false          # 由同机受信反代终止 TLS；跨主机则启用内置 TLS 或受控私网
CONTAINIX_LOG_LEVEL=info
CONTAINIX_LOG_REQUEST_SAMPLE_RATE=1.0
CONTAINIX_METRICS_ENABLED=true
CONTAINIX_METRICS_TOKEN_FILE=/run/secrets/containix_metrics_token
CONTAINIX_PPROF_ENABLED=false
CONTAINIX_KEYRING_FILE=/run/secrets/containix_keyring.json
CONTAINIX_SHUTDOWN_TIMEOUT=30s
```

**C. 多副本 HA（PostgreSQL + 2×api + 1×worker 或 2×all）**

```bash
# api 副本（所有 api/all 同配置，仅 INTERNAL_URL 为本副本地址）
CONTAINIX_ROLE=api
CONTAINIX_ADDR=0.0.0.0:8090
CONTAINIX_DB_DRIVER=postgres
CONTAINIX_DATABASE_URL_FILE=/run/secrets/containix_database_url
CONTAINIX_HA_ENABLED=true
CONTAINIX_INTERNAL_URL=http://10.0.1.11:8090
CONTAINIX_INTERNAL_TOKEN_FILE=/run/secrets/containix_internal_token
CONTAINIX_DATA_DIR=/data                  # 本地卷
CONTAINIX_STORAGE_DIR=/srv/containix/storage  # 所有副本可见的共享卷，显式绝对路径，不等于 /data/storage
CONTAINIX_KEYRING_FILE=/run/secrets/containix_keyring.json
CONTAINIX_PUBLIC_ORIGIN=https://containix.example.com
CONTAINIX_TRUSTED_PROXIES=10.0.2.0/24     # 入口反代 CIDR
CONTAINIX_TLS_ENABLED=false               # TLS 在入口反代终止；反代到应用位于受控私网
CONTAINIX_METRICS_ENABLED=true
CONTAINIX_METRICS_TOKEN_FILE=/run/secrets/containix_metrics_token
CONTAINIX_PPROF_ENABLED=false
CONTAINIX_TRIVY_CACHE_DIR=/data/trivy-cache
CONTAINIX_TRIVY_OFFLINE=true
```

```bash
# worker 副本（不绑定 8090；仅 8091 运维监听）
CONTAINIX_ROLE=worker
CONTAINIX_WORKER_ADDR=0.0.0.0:8091
CONTAINIX_DB_DRIVER=postgres
CONTAINIX_DATABASE_URL_FILE=/run/secrets/containix_database_url
CONTAINIX_HA_ENABLED=true
CONTAINIX_INTERNAL_TOKEN_FILE=/run/secrets/containix_internal_token
CONTAINIX_DATA_DIR=/data
CONTAINIX_STORAGE_DIR=/srv/containix/storage
CONTAINIX_KEYRING_FILE=/run/secrets/containix_keyring.json
CONTAINIX_METRICS_TOKEN_FILE=/run/secrets/containix_metrics_token
CONTAINIX_PPROF_ENABLED=false
```

## 4. 可观测性基线

### 4.1 三类信号职责

| 信号 | 载体 | 权威性/用途 | 失败与保留 |
| --- | --- | --- | --- |
| 结构化运维日志 | stdout `slog` JSON | 诊断、排障、审计之外的运行事件；非权威、可采样、由平台日志系统收集 | 输出失败不影响业务；敏感值脱敏；保留由部署日志系统决定。 |
| 指标 | `/metrics` Prometheus 文本 | 聚合趋势、告警、容量；非逐事件事实源 | 抓取失败不影响业务；标签低基数；不含秘密/IP/用户标识。 |
| 审计日志 | 数据库 `audit_logs`（+锚点） | 安全与合规事实，按副本哈希链/HMAC 锚点；不可被运维日志/指标替代 | 强制审计失败回滚业务事务（fail-closed）；保留规则见 ADR 0013/#66/#133。 |
| 探针 | `/health`、`/ready` | 编排器存活/就绪判定 | `/ready` 失败摘流不重启；`/health` 不检查外部依赖。 |

### 4.2 结构化日志（`slog` JSON）

- 所有服务端与 Agent 日志均为每行一个 UTF-8 JSON 对象，使用 `log/slog.NewJSONHandler` 语义，输出到 stdout（启动校验致命错误同样输出 JSON ERROR 到 stdout 后退出；stderr 仅留给运行时 panic）；不使用文本格式、不使用结构化日志中的 `error.Error()` 原始堆栈作为客户端响应。
- 固定字段：`time`（UTC RFC3339，毫秒精度或默认纳秒均可）、`level`（`DEBUG`/`INFO`/`WARN`/`ERROR`）、`msg`、`service`（`containix`/`containix-agent`）、`version`（构建版本）、`role`（服务端角色；Agent 可省略）。请求作用域日志必须带 `request_id`；内部控制/隧道日志带 `node_id`/`session_id`/`stream_id`/`kind` 等协议允许字段。
- 请求作用域常用字段：`event`（稳定点分事件名，如 `http.request`、`agent.policy_denied`）、`method`、`route_id`（或路由模板，**禁止原始未匹配路径/查询串**）、`status`、`duration_ms`、`outcome`、`error_code`（稳定码）、`client_ip`（仅按 §5.2 解析出的有效客户端 IP，可选，不得进入指标标签）。禁止记录 `request body`、`response body`、`headers` 原样、`Authorization`、`Cookie`、`Set-Cookie`、`X-CSRF-Token`、`X-Containix-Internal-Token`、`Proxy-Authorization`。
- 请求 ID：外部请求进入时由服务端生成 UUIDv7（**不信任客户端传入的 `X-Request-Id`**，忽略并覆盖）；写入响应头 `X-Request-Id`、API 错误/成功外壳 `request_id` 与全部日志字段。内部转发请求在内部令牌校验通过后可使用上游透传的合法 UUIDv7 `X-Request-Id`，非法值重新生成；跨副本链路保留同一请求 ID。SSE `reset`/错误与日志同源。
- 脱敏：统一使用打码类型/`slog.LogValuer` 与字段名过滤，禁止值见安全基线 8.3（口令、哈希、TOTP secret/URI、会话/Cookie、CSRF、API Key/节点/入网/SCIM/内部令牌明文及哈希、OAuth/OIDC/SAML code/state/verifier/assertion、kubeconfig/凭据、密钥材料、Webhook/HMAC/邮件密钥、`stacks.git_auth`、环境入网 secret、`Authorization` 等）。日志不记录完整 URL 查询串（`token`/`code`/`state`/`cursor` 等键脱敏）；错误只记内部错误分类/稳定错误码与 `request_id`，不输出堆栈、SQL、宿主绝对路径、内部地址；对不可信字符串替换 CR/LF/NUL/制表符并做长度上限（建议单字段 ≤512 字节、`msg` ≤4 KiB），防止日志注入与放大。
- 采样：`CONTAINIX_LOG_REQUEST_SAMPLE_RATE` 仅作用于常规成功（2xx/3xx）访问 INFO 日志，按 `request_id` 稳定哈希采样；**WARN/ERROR、4xx/5xx、认证/授权失败、限流、CSRF/Origin 拒绝、模块门控拒绝、慢请求/panic、审计写入失败、启动/配置错误、工具不可用**永不采样。限流拒绝日志按档位/副本每秒至多一条聚合 WARN + 指标（ADR 0012），不记录明文令牌/IP 组合作为键。探针 `/health`、`/ready`、`/metrics`、静态资源与 SSE 心跳不写常规访问 INFO 日志（失败只写 WARN/ERROR + 指标）。
- #42 HTTP 服务默认配置：`ReadHeaderTimeout=5s`、`ReadTimeout=60s`、`IdleTimeout=120s`、`MaxHeaderBytes=64 KiB`、`WriteTimeout=0`（SSE/WS/长连接不设绝对总时长）；默认请求体上限 `1 MiB`（413 `PAYLOAD_TOO_LARGE`，端点可按契约声明更低/更高上限）；慢请求阈值 `2s` 仅使访问日志以 WARN 记录且不采样；探针 `/health`、`/ready`、`/metrics`、pprof 与静态资源成功不写常规访问 INFO 日志，失败写 WARN/ERROR + 指标。
- 事件字段示例：请求日志包含 `request_id`、`route_id`、`method`、`status`、`duration_ms`、`outcome`；认证失败包含稳定 `error_code`/原因类别但不含邮箱/口令完整值（具体审计字段由 #66 定稿）；隧道/流日志包含 `node_id`、`session_id`、`stream_id`、`kind`，不记录流内容/文件内容/终端字节/凭据/宿主绝对路径（协议规范 12.1）。

### 4.3 Prometheus 指标

- 暴露格式：`GET /metrics`，`Content-Type: text/plain; version=0.0.4; charset=utf-8`（Prometheus 文本暴露格式，UTF-8、`\n` 行尾、最后一行以换行结束；不要求 OpenMetrics `# EOF`）；按需输出 `# HELP`/`# TYPE` 与样本行，不输出时间戳（由抓取时刻决定）；标签值按规范转义反斜杠、双引号与换行。指标名匹配 `^[a-zA-Z_:][a-zA-Z0-9_:]*$`，标签名匹配 `^[a-zA-Z_][a-zA-Z0-9_]*$`。
- 端点保护：`RouteMeta auth=ops_token`、固定 `probe.metrics.get`/`getMetrics`；仅 `CONTAINIX_METRICS_ENABLED=true` 且配置了 ≥32 字节 `CONTAINIX_METRICS_TOKEN`（`RequiresConfiguredToken`）时提供，否则 404。认证失败（缺失/格式非法/错误令牌）返回纯文本 `401` 与 `WWW-Authenticate: Bearer realm="containix"`（无 API JSON 外壳/无 JSON `code`/`request_id`，为 API 契约 §3.7 显式例外）；不记令牌、不缓存响应（`Cache-Control: no-store`），保留安全响应头与 `X-Request-Id`；限流豁免。抓取本身不得执行阻塞数据库查询或写探测：读取原子计数/上次探针缓存状态。
- 命名与标签规则（遵循 Prometheus 官方命名/指标化规范）：
  - 全部应用指标以 `containix_` 为命名空间；小写 snake_case；基础单位：秒（`_seconds`）、字节（`_bytes`）、比值 `0..1`；累计计数器以 `_total` 结尾；直方图生成 `_bucket`/`_sum`/`_count`，`le` 标签按数值升序；禁止在名称中编码高基数维度（用标签）。
  - 低基数：禁止 `request_id`、`session_id`、`node_id`、`env_id`、`team_id`、`user_id`、`api_key_id`、邮箱、原始路径、查询串、原始错误文案、客户端 IP 作为标签；`route` 使用注册路由 ID/模板；`status` 使用数值状态码；`method` 使用标准方法或 `OTHER`；枚举标签（`outcome`/`result`/`reason`/`kind`/`tier`/`check`/`tool`/`command`/`rule`）必须使用固定小集合；`rule` 为固定策略变量名集合，`kind` 为 `docker|kubernetes|files|tcp`。任何预计 >100 值的标签须重新设计（官方指标化指南建议保持在个位数并避免高基数）。
  - 计数器只增（进程重启归零是预期）；会下降的状态用 gauge；可汇总延迟用 histogram，**不使用 summary**（summary 分位数不可跨副本聚合）。固定枚举标签的零值家族应预初始化，避免首次事件前缺失；路由级家族可在首次请求后出现（但路由集合有界）。
- 最低基线指标家族（下游可按领域扩展，但必须遵守命名/基数规则并登记 ADR/规格；隧道/文件/TCP 家族沿用 [Agent 与隧道协议 v1](./agent-tunnel-protocol-v1.md) 12.1）：

| 指标 | 类型 | 标签 | 含义 |
| --- | --- | --- | --- |
| `containix_build_info` | gauge | `version`、`role`、`go_version` | 恒为 1 的构建/角色信息（每个抓取目标固定）。 |
| `containix_http_requests_total` | counter | `method`、`route`、`status` | 非豁免应用 HTTP 请求数（探针/指标/pprof/静态与 SSE/WS/日志流不计数）；`route` 为注册路由 ID。 |
| `containix_http_request_duration_seconds` | histogram | `method`、`route` | 请求处理延迟（SSE/WS 长连接不计入总时长，仅建连/握手或单独连接指标）；桶建议 `0.005,0.01,0.025,0.05,0.1,0.25,0.5,1,2.5,5,10`。 |
| `containix_http_in_flight_requests` | gauge | 无 | 当前在途应用请求数（不含 SSE/WS 长连接或单独计数）。 |
| `containix_ready` | gauge | 无 | 最近就绪判定（1 就绪 / 0 未就绪）。 |
| `containix_ready_probe_failures_total` | counter | `check`（`database`/`storage`） | 就绪探测失败次数。 |
| `containix_ready_probe_duration_seconds` | histogram | `check` | 就绪探测耗时（缓存命中不计）。 |
| `containix_db_up` | gauge | 无 | 最近数据库连通性（1/0）；`/metrics` 抓取不得主动查询数据库，使用后台/就绪探测更新。 |
| `containix_db_errors_total` | counter | `operation`（固定小集合） | 数据库操作错误数（`ping` 为就绪探测失败预初始化）。 |
| `containix_http_forwarded_header_rejected_total` | counter | `header`（`forwarded`/`x_forwarded_for`/`x_forwarded_proto`/`x_forwarded_host`） | 受信代理链中格式错误被拒绝并回退直连信息的转发头次数（固定头标签，预初始化 0）。 |
| `containix_http_request_id_fallback_total` | counter | 无 | CSPRNG 失败时请求 ID 使用安全回退值次数（同时记录 WARN 日志）。 |
| `containix_audit_writes_total` | counter | `outcome`（`success`/`failure`） | 审计写入成功/失败次数（失败按 fail-closed 返回 503 并记 ERROR 日志，不采样）。 |
| `containix_audit_dropped_total` | counter | `reason`（`object_denial_flood`/`invalid_entry`/`sink_unavailable`） | 按 #66 有界策略显式丢弃的审计事件数；标签固定低基数，不含 IP/动作/资源 ID。 |
| `containix_rate_limit_rejected_total` | counter | `tier`（`auth_ip`/`auth_account`/`api_default`/`tool`） | 429 拒绝次数（ADR 0012）。 |
| `containix_rate_limit_buckets` | gauge | 无 | 当前令牌桶数。 |
| `containix_rate_limit_evictions_total` | counter | 无 | 桶上限 LRU 淘汰次数。 |
| `containix_rate_limit_errors_total` | counter | 无 | 限流器内部错误（fail-open）次数。 |
| `containix_replica_draining` | gauge | 无 | 1 表示本副本排空中。 |
| `containix_leader_lease_held` | gauge | `lease`（固定名称，如 `maintenance`） | 本副本是否持有单例租约（1/0）。 |
| `containix_leader_lease_term` | gauge | `lease` | 当前持有租约 term（未持有为 0）。 |
| `containix_tasks` | gauge | `state`（`queued`/`running`） | 任务队列当前状态计数（终态用终态计数器/领域指标，避免无限状态枚举）。 |
| `containix_tool_commands_total` | counter | `tool`（`helm`/`trivy`）、`command`（固定枚举）、`result`（`success`/`error`/`timeout`/`version_mismatch`/`unavailable`） | 外挂 CLI 调用结果。 |
| `containix_tool_command_duration_seconds` | histogram | `tool`、`command` | 外挂 CLI 调用耗时。 |
| `containix_trivy_db_fresh` | gauge | 无 | 最近 Trivy DB 元数据是否新鲜（1/0；缺失为 0，不提供零漏洞结果）。 |
| `containix_tunnel_active_connections`、`containix_tunnel_connects_total{result}`、`containix_tunnel_disconnects_total{reason}`、`containix_tunnel_streams_open{kind}`、`containix_tunnel_stream_duration_seconds{kind,outcome}`、`containix_tunnel_heartbeat_lag_seconds`、`containix_tunnel_reconnects_total{reason}`、`containix_agent_policy_denials_total{rule}`、`containix_files_ops_total{op,outcome}`、`containix_tcp_relay_total{outcome}` | 按协议规范 | 按协议规范固定枚举 | 隧道/文件/TCP 指标，标签集合见协议规范 12.1。 |

- 已落地承接说明（#42/#44）：当前 `/metrics` 已登记 `containix_build_info`、`containix_http_requests_total`、`containix_http_request_duration_seconds`、`containix_http_in_flight_requests`、`containix_ready`、`containix_ready_probe_failures_total`、`containix_ready_probe_duration_seconds`、`containix_db_up`、`containix_db_errors_total`、`containix_rate_limit_*`（固定枚举预初始化 0；#54 已由 `internal/ratelimit` 接入真实两阶段令牌桶限流器并默认注入 `server`/`app` 组合根，按档位/结果更新固定低基数标签，不含 IP/账号/主体）、`containix_replica_draining`、`containix_leader_lease_held{lease="maintenance"}`、`containix_leader_lease_term{lease="maintenance"}`、`containix_tasks{state="queued"|"running"}`（#44 固定枚举预初始化 0，随队列状态变更刷新）、`containix_http_forwarded_header_rejected_total`、`containix_http_request_id_fallback_total` 与 `containix_audit_writes_total{outcome="success"|"failure"}`、`containix_audit_dropped_total{reason="object_denial_flood"|"invalid_entry"|"sink_unavailable"}`（#66 固定枚举预初始化 0）；表中其余家族（`containix_tool_*`、`containix_trivy_db_fresh` 及隧道/文件/TCP 指标）由 #75/#76/#77/#78/#81/#103/#104/#117/#118/#142 等后续 issue 登记，实现前不在 `/metrics` 输出（不伪造零值）。
- 聚合约定：应用只导本副本本地指标，不做跨副本聚合；Prometheus 通过每个副本抓取目标保留 `instance`/`job`，查询端使用 `sum(rate(containix_http_requests_total[5m])) by (route)` 等聚合；延迟分位数用 `histogram_quantile(0.95, sum by (le, route)(rate(containix_http_request_duration_seconds_bucket[5m])))` 跨副本聚合 histogram。禁止依赖应用导出 `replica_id` 作为标签（重启即变、放大基数）；实例维度由抓取目标提供。
- 推荐抓取：每个 `api`/`all` 抓取主端口，每个 `worker` 抓取 `CONTAINIX_WORKER_ADDR`；间隔 15s、超时 5s，Bearer 令牌从 `credentials_file` 读取；不把令牌写入 URL、日志或配置明文。

### 4.4 `/health` 与 `/ready`

| 端点 | 语义 | 检查内容 | 成功/失败 | 保护与缓存 |
| --- | --- | --- | --- | --- |
| `GET /health` | 存活（liveness） | 进程 HTTP 服务可响应；**不检查**数据库、`STORAGE_DIR`、leader、外部工具 | 200 `ok\n`；不返回版本/路径/依赖细节 | 匿名；限流豁免；`Cache-Control: no-store` 与通用安全头；`GET`（Go 允许 HEAD 自动响应）。失败通常意味着进程卡死/监听异常，由编排器重启。 |
| `GET /ready` | 就绪（readiness） | 1) 数据库可连通（短超时，建议 ≤2s）；2) `STORAGE_DIR` 真实写探测（唯一临时文件写入+fsync+读回校验+删除，超时 2s，结果缓存 5s，来自 ADR 0014）；3) 副本未处于 `draining`/启动未完成 | 200 `ready\n`；任一失败/排空/缓存失败结果 → 503 `not ready\n`，**不泄露**内部路径、SQL、主机名或错误细节；详细原因只写日志字段/指标 `check` | 匿名；限流豁免；不缓存失败结果超过 5s；排空开始时立即失效缓存并 503；探测失败不触发进程重启。 |

- `/ready` 首次请求必须执行真实探测（不使用陈旧缓存）；写探测文件不得覆盖业务文件，失败清理临时文件；在只读或共享卷故障时返回 503。
- 数据库恢复前/迁移（仅 v1.0.0 后）或 schema 初始化未完成时 `/ready` 503；SQLite 锁文件获取失败或 WAL 确认失败启动即失败不监听（ADR 0008）。
- `worker` 运维监听的探针语义相同（检查数据库 + `STORAGE_DIR` 写探测）；leader 租约获取失败/丢失**不**使 `/ready` 失败（避免级联摘流），但必须记录 ERROR/WARN 日志与 `containix_leader_lease_held`/`term` 指标。
- Kubernetes 探针建议默认值（#154 在 Helm Chart 固定并允许覆盖；遵循官方字段语义：`httpGet` 返回 200–399 视为成功，默认 `periodSeconds=10`、`timeoutSeconds=1`、`failureThreshold=3`、`successThreshold=1`）：
  - `startupProbe`：`GET /health`，`periodSeconds: 2`，`timeoutSeconds: 1`，`failureThreshold: 30`（最长约 60s 启动窗口）；
  - `livenessProbe`：`GET /health`，`periodSeconds: 10`，`timeoutSeconds: 2`，`failureThreshold: 3`；
  - `readinessProbe`：`GET /ready`，`periodSeconds: 5`，`timeoutSeconds: 5`，`failureThreshold: 3`，`successThreshold: 1`（`/ready` 串行执行数据库 ≤2s + `STORAGE_DIR` 写探测 2s，最坏约 4s，故探针超时必须 ≥4s，取 5s 留调度余量）。
  - 启用内置 TLS 时探针 `httpGet.scheme: HTTPS`；否则 `HTTP`。`worker` 探针端口为运维端口（默认 8091）。应用不依赖镜像内 shell/curl。

### 4.5 pprof

- `/debug/pprof/*` 默认关闭（`CONTAINIX_PPROF_ENABLED=false`），返回与未注册路由一致的 404（防枚举）；启用需 `CONTAINIX_PPROF_TOKEN`（≥32 字节）并在启动校验，否则 fail-closed。`RouteMeta` 固定为 `surface=probe`、`auth=ops_token`、`rate_limit=exempt`、`audit=["none"]` 及单一固定前缀 `probe.pprof.index.get`/`getPprofIndex`（见 §2.3.1、API 契约 §3.7/§8.1）。
- 启用后仅在运维面暴露（`api`/`all` 主端口的运维路由与 `worker` 运维监听），要求 `Authorization: Bearer <token>`（常量时间比较，缺失/非法 401 纯文本 + `WWW-Authenticate: Bearer realm="containix"`，无 API JSON 外壳），只允许 `GET`；不记令牌，不记 profile 内容；建议通过 NetworkPolicy/内网访问限制并在排障后关闭。
- 路径与路由模型：仅注册单一 `GET /debug/pprof/` 固定前缀路由模板（单条 `RouteMeta` 覆盖索引、固定子路径 `cmdline`/`profile`/`symbol`/`trace` 与命名 profile `/debug/pprof/{profile}` 请求）；handler 将固定子路径分发到显式 `net/http/pprof` handler，并校验命名 profile 白名单 `heap`/`goroutine`/`allocs`/`block`/`mutex`/`threadcreate`（单段），未知 profile 返回 404。`RouteMeta.Validate()` 只放行 `surface=probe` + `auth=ops_token` 的该固定前缀模板，拒绝其他末尾 `/` 或 catch-all 路由模板；不解析具体 profile 名称。
- 实现必须显式注册 `net/http/pprof` 的处理函数（`Index`、`Handler`、`Cmdline`、`Profile`、`Symbol`、`Trace`），在单一 `/debug/pprof/` 前缀 RouteMeta 下由 handler 分发固定子路径并校验白名单，**禁止**空导入并把 pprof 挂到 `DefaultServeMux` 暴露；Go 1.27.5 的 pprof 路径均要求 `GET`（CPU/trace `seconds` 参数默认/行为遵循标准库）。pprof 请求限流豁免但不写审计；错误日志带 `request_id` 但不含 profile 数据。

### 4.6 审计与运维事件边界

| 事件类别 | 去向 | 失败语义 |
| --- | --- | --- |
| 认证/会话/API Key 生命周期与失败、授权拒绝、越权写、管理设置/角色/团队/环境策略/授权边变更、凭据轮换/吊销、break-glass、审计清理/封锚 | `audit_logs`（+ `audit_anchors`；事件名/字段由 #66 定稿，语义见 ADR 0013/0016/0017） | 业务变更内审计与事务同提交，失败回滚；独立安全事件同步写失败返回 503 并记错误，不得静默成功。 |
| 限流 429 拒绝 | 结构化日志（聚合）+ 指标 | 不写审计（ADR 0012）；记录档位与计数，不记录明文凭据。 |
| 启动/配置校验失败、优雅排空开始/完成、leader 获取/丢失/让位、任务租约回收、Agent 隧道连接/断开/重连、策略拒绝（服务端映射审计时另写 `agent.policy_denied` 由 #66 定稿）、工具版本不符/不可用、就绪探测失败 | 结构化日志 + 指标 | 不影响主路径继续（就绪探测失败使 `/ready` 503）；不作为审计事实源。 |
| 隐藏/敏感操作 | 均不得落入 stdout 日志或指标标签；按安全基线 8.3 脱敏 | — |

## 5. TLS、反向代理与可信代理

### 5.1 终止位置与 TLS 策略

- 支持两种终止方式：**内置 TLS**（`CONTAINIX_TLS_ENABLED=true`，`containix` 直接终止主监听与 worker 运维监听），或**受信反向代理/Ingress 终止**（应用监听明文 HTTP 于受控私网/回环，反代到应用段不暴露公网）。不使用明文公网监听；内置 TLS 时不提供明文端口，HTTP→HTTPS 跳转由反代/入口承担（应用不返回 301/308）。
- 最低 TLS 版本默认 1.2（`CONTAINIX_TLS_MIN_VERSION=1.2`），可显式设为 1.3 仅允许 TLS 1.3；禁止 TLS 1.0/1.1；使用 Go `crypto/tls` 安全默认密码套件（不手工放宽；TLS 1.3 套件不可配置）；无需也不支持 v0.1.0 的 mTLS（Agent 使用 WSS 服务器认证 + 节点 Bearer 凭据；引入 mTLS 须另立 ADR）。
- 外部反代必须配置受信证书、TLS 1.2+（优先 1.3）、正确传递 `Host` 与转发协议头；反代到应用的连接若跨不可信网络须使用 TLS（可启用内置 TLS 或服务网格），不得关闭证书校验。
- 证书/私钥文件仅通过只读挂载注入，不进入镜像/日志；轮换后重启/滚动更新；私钥文件权限由运维限制。
- Agent 生产连接必须 `wss://`（TLS≥1.2、校验证书与主机名；仅回环 `localhost`/`127.0.0.1`/`::1` 允许明文开发）；反代必须支持 WebSocket Upgrade、透传 `Authorization`/`Sec-WebSocket-Protocol`、关闭缓冲、空闲 ≥60s、不限制总时长（ADR 0021/0022）。

### 5.2 可信代理与客户端 IP 取值链

- 直连 peer 取自 TCP 连接 `RemoteAddr`（解析为 IP；忽略 `X-Real-IP`、`X-Forwarded-Port` 等未列出头）。仅当直连 peer IP 命中 `CONTAINIX_TRUSTED_PROXIES` 中某个 CIDR 时才解析转发头；否则**完全忽略** `Forwarded`、`X-Forwarded-For`、`X-Forwarded-Proto`、`X-Forwarded-Host`，有效 IP=直连 peer，有效 scheme=本地监听是否 TLS，有效 host=请求 `Host`。
- 受信转发头取值优先级：若请求存在一个或多个 `Forwarded` 头（RFC 7239，多行按顺序合并为逗号列表），使用 `Forwarded`；否则使用 `X-Forwarded-For`/`X-Forwarded-Proto`/`X-Forwarded-Host`。**不同时合并**两种头，避免歧义。所有代理必须在边缘剥离/覆盖客户端自带值；应用对受信代理追加链执行右到左跳过受信 CIDR 的算法。
- 支持的参数/头与格式：
  - `Forwarded` 参数：`for`（节点 IP，支持 IPv4、`"IPv6"` 引号/IPv6 方括号、可带端口；拒绝 `unknown`/混淆标识/非法值）、`proto`（仅 `http`/`https`；取最右侧合法值）、`host`（合法 Host，可带端口，取最右侧合法值）；`by` 忽略。
  - `X-Forwarded-For`：逗号分隔列表，每个条目须为合法 IP 字面量或 `IP:port`/`[IPv6]:port`（不接受主机名；去端口归一化 IP；拒绝空项/空白/控制字符/非法 IP/`unknown`）；顺序为客户端→最近代理，右到左跳过受信 CIDR 得到客户端 IP；若列表全部为受信代理则取最左项；若无受信 peer 直接忽略。
  - `X-Forwarded-Proto`：必须为单个 `http` 或 `https`（大小写不敏感、去空白）；多值/逗号列表/非法值视为格式错误，忽略该头并回退本地 TLS 状态（fail-closed，不猜测）。
  - `X-Forwarded-Host`：必须为单个合法 Host（可带端口、IPv6 方括号）；多值/非法值忽略并回退 `Host`。
- 任一转发头格式错误、互相冲突或缺失必要参数时：记录 WARN（不含秘密、可含 `request_id`）与指标，并回退到直连 peer/本地 scheme/`Host`；不得从畸形值推导出“更信任”的来源。Origin 期望源因此不匹配时返回 403（fail-closed）。
- 客户端 IP 链用途：阶段一按 IP 限流桶键、认证失败日志/审计可选 IP、HTTPS 判定（HSTS/Secure Cookie）、Origin/CSRF 期望源推导。禁止把明文 IP 放入指标标签或错误响应；限流键使用规范化 IP（与主体键隔离；不落库）。
- SSE/WS 连接：握手时同样按上述规则取真实客户端 IP/同源 `Origin`；建连后每 15s 心跳、最迟 30s 按数据库事实重校验会话/权限，失效 SSE 先发 `reset`（`auth_changed`）再关闭，WebSocket 以 `4401/4403/4408` 关闭；SSE/WS 建连与消息按 ADR 0012 均不计入应用层限流（因此不存在 SSE/WS 限流桶键；其真实 IP 仅用于日志/审计/连接诊断，绝不进入指标标签），非豁免 HTTP 请求的阶段一 IP 限流桶键使用同一解析后的规范客户端 IP。Agent 隧道机器端点不要求 `Origin`（Bearer 节点凭据认证，混合凭据仍 401）。
- 部署建议：只让入口反代所在网段访问应用端口；`CONTAINIX_TRUSTED_PROXIES` 仅列反代实际源地址；使用多级代理时确保每跳都是受信代理并正确追加 `Forwarded`/`X-Forwarded-For`。

### 5.3 HSTS、安全头、CSP 与缓存

- 有效 scheme 为 `https`（内置 TLS 或受信代理解析的 `proto=https`，即直连 peer 属于 `CONTAINIX_TRUSTED_PROXIES` 且 `Forwarded: proto=https`/`X-Forwarded-Proto: https`）时，对所有响应发送 `Strict-Transport-Security: max-age=31536000; includeSubDomains`；默认**不**发送 `preload`；HTTP 明文请求不发送 HSTS。反代终止 TLS 时必须转发受信 `proto=https`，否则 HSTS 与 Secure Cookie 不会启用；**仅设置 `CONTAINIX_PUBLIC_ORIGIN=https://...` 不会改变有效 scheme**，它只解决 Origin/Referer 期望源与外部链接（安全基线 2.3）。
- 所有响应（含错误、探针、指标、pprof、SSE/WS 握手）应用安全基线 8.1 的通用安全头：`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: strict-origin-when-cross-origin`、受限 `Permissions-Policy`、`Cross-Origin-Opener-Policy: same-origin`、`Cross-Origin-Resource-Policy: same-origin`、`X-XSS-Protection: 0`，不泄露 `Server`/`X-Powered-By`。HTML 使用每响应随机 nonce 的严格 CSP（`script-src 'self' 'nonce-…' 'strict-dynamic'; script-src-attr 'none'; style-src 'self' 'nonce-…'; style-src-attr 'none'` 等，禁止 `unsafe-inline`/`unsafe-eval`、内联事件处理器与 `style` 属性），非 HTML 响应使用 `default-src 'none'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'`；实现由 #42/#46/#150 承接，与安全基线及 [Web UI 工程规范](./web-ui-conventions.md) 一致。
- 敏感响应/认证/API/错误/导出/探针与指标一律 `Cache-Control: no-store`；公开品牌素材与内容哈希静态资源 `immutable` + 强 ETag；头像 `private, max-age=3600` + 强 ETag；下载 `Content-Disposition: attachment` + `no-store`。CORS 始终同源：不输出任何 `Access-Control-Allow-*`，不以 CORS 作为授权，未来引入跨源需另立 ADR。
- 反向代理要求见 §2.4；反代/入口需限制请求体大小、剥离 hop-by-hop 头、透传 `X-Request-Id`（或由应用生成覆盖）。

## 6. 外挂工具依赖基线

### 6.1 工具清单与版本锁定

| 工具 | 基线版本 | 来源/许可证 | 用途与镜像位置 | 版本校验/失败语义 |
| --- | --- | --- | --- | --- |
| Helm CLI | `4.3.3` | 官方发布 `helm-v4.3.3-linux-{amd64,arm64}.tar.gz`；Apache-2.0 | 服务端镜像内置（#153 落地）；Helm 写/预览命令；只允许记录在 §6.2 的命令集合 | 解析 `helm version --short`（允许前导 `v`，忽略 `+g<commit>` 构建元数据）为 SemVer `4.3.3`；不匹配/不可执行/超时视为不可用；模块关闭不探测不调用；不阻断未使用时的启动。 |
| Trivy CLI | `0.77.0` | 官方发布 `trivy_0.77.0_Linux-64bit.tar.gz`（多架构资产命名以官方 release 为准）；Apache-2.0 | 服务端镜像内置（#153 落地）；`CONTAINIX_SCAN_BACKEND=trivy-cli` 时扫描镜像；只扫描平台可见 Docker 镜像（不覆盖 K8s/Helm，矩阵 SCAN 边界） | 解析 `trivy version -f json` 的 `Version` 精确为 `0.77.0`；缺失/不匹配不可用（扫描失败 `SCAN_UNAVAILABLE`），无零漏洞结果；模块关闭不探测不调用，不阻断启动。 |
| kubectl | **不内置、不依赖** | — | K8s API 由 Go 客户端/Agent `tcp` 中继直连（#107/#117 选型并记录 client-go 版本）；kubeconfig 在进程内解析（仅内联 `*-data`，拒绝 `exec`/`auth-provider`/`tokenFile`/路径证书，安全基线 7.1） | 不执行 `kubectl`；运维可本地使用 kubectl 排障，但不得成为运行时依赖。 |
| SQLite CLI | **不内置、运行时不需要** | — | 仅运维维护容器可用 `sqlite3` CLI 做在线 `.backup`/`VACUUM INTO`（§7.2）；运行镜像保持 distroless 不含 shell/CLI | 备份工具不在应用进程内执行；缺失不影响运行，仅影响该备份方式。 |
| PostgreSQL 客户端/服务端 | 验证基线 `postgres:18-alpine`（CI/开发 compose） | PostgreSQL License | 外部服务；备份用原生 `pg_dump`/`pg_restore`/`pg_dumpall`/`pg_basebackup`（§7.3） | 应用启动不自动执行备份；客户端主版本不得低于服务器（`pg_dump` 不能转储更高主版本的服务器；建议客户端与服务器同主版本或更高版本）。 |

- 锁定策略：Helm/Trivy 版本与 `internal/opsbaseline` 常量及镜像构建参数一致；升级必须同步修改常量/规格/ADR/镜像与测试并记录官方发布/校验和来源。官方 Linux 发布二进制经 2026-12-25 下载检查为静态链接（`file` 显示 statically linked），#153 构建时验证 SHA-256 校验和/摘要并保留许可证声明（#157）。
- 安全基线禁止对隧道/工具输入做 shell 拼接；外部 CLI 一律以 `exec.CommandContext` 参数数组直接执行，传入最小净化环境（不透传宿主 `TRIVY_*`/`HELM_*`/代理与凭据环境），设置 stdout/stderr 上限（建议各 1 MiB；`helm template` 输出另按 4 MiB 上限），超限截断并标记失败或丢弃（按各工具规则）。临时文件放每进程/每调用私有 0700 目录（`DATA_DIR` 下或 `/tmp`），包含凭据/values/kubeconfig 的文件 0600，调用结束清理。
- 可用性探测采用惰性缓存：首次实际使用前检查二进制存在、可执行与版本；结果缓存（进程生命周期或短 TTL，失败缓存需允许显式重试/重启）；探测与调用日志带 `request_id`、工具名、命令、`duration_ms`、退出码/错误分类，不含凭据/kubeconfig/values/镜像内容。模块关闭（`modules.helm`/`modules.image_scan`）时路由在认证前 404，**不得调用工具或探测版本**。

### 6.2 Helm CLI 适配（#117/#118 落地）

- 读路径不调用 Helm CLI：release 列表/详情/历史/values/状态由领域服务通过 K8s API 直接读取 `sh.helm.release.v1.<release>.v<revision>` Secret（`data.release` 为 base64(gzip(JSON))：先 base64 解码、gzip 解压并 JSON 解析后校验，**不是加密/解密**；凭据不下发前端），状态以 release secret 与集群资源为准（矩阵 HELM-02）。
- 写/预览路径仅允许以下固定子命令（参数由服务端构造、校验 release/namespace/chart 引用，不接受用户任意 flags；不使用 shell）：
  - 版本探测：`helm version --short`（超时 5s）。
  - 预览：`helm template <release> <chart> --namespace <ns> --values <private-values.yaml>`（超时 60s，输出上限 4 MiB；只写私有临时目录/chart 缓存）。
  - 安装/升级：`helm upgrade --install <release> <chart> --namespace <ns> --values <private-values.yaml> --wait --timeout <CONTAINIX_HELM_TIMEOUT>`（如需要创建命名空间由端点显式请求 `--create-namespace`；不自动重试）。
  - 回滚：`helm rollback <release> <revision> --namespace <ns> --wait --timeout <CONTAINIX_HELM_TIMEOUT>`。
  - 卸载：`helm uninstall <release> --namespace <ns> --wait --timeout <CONTAINIX_HELM_TIMEOUT>`。
  - Helm 仓库管理（`helm repo add/update/search/show/pull` 若 #118 选择 CLI）必须复用同一执行器/白名单、超时、输出上限与净化环境；#118 也可直接 HTTP 解析索引，但不得自研 chart 渲染（矩阵移出项）。
- 执行环境：每次调用使用独立临时 `HOME`/`XDG_CACHE_HOME`/`HELM_CACHE_HOME`/`HELM_CONFIG_HOME`/`HELM_DATA_HOME` 与 0600 的 `KUBECONFIG`（从数据库解密的环境 kubeconfig 写入；调用后立即删除）；不读取宿主仓库配置；不传 `--kube-apiserver`/`--kube-token` 等命令行秘密；settings 仅来自受控文件。Agent 模式写路径经受控 TCP 中继（要求 Agent `tcp` 能力；缺能力返回 `503 HELM_AGENT_MODE_UNSUPPORTED` + `data.reason=agent_capability_missing`，不尝试直连）。集群直连模式由服务端使用解密后的内联 kubeconfig。
- 超时、退出码与输出：进程上下文 `CONTAINIX_HELM_TIMEOUT + 30s` 宽限；超时向进程组发送 SIGTERM，5s 后 SIGKILL；任何非零退出、信号、超时、可执行缺失、版本不符均视为失败。Helm 4.3.3 未提供可依赖的细分稳定退出码表（主程序对 `CommandError` 使用其 `ExitCode`，其余错误退出 1；`--wait` 失败/参数错误/集群错误都可能是非零）；包装层**不得**基于退出码或 stderr 文本猜测业务结果/重试，只做稳定失败分类（`timeout`/`canceled`/`exit_nonzero`/`version_mismatch`/`unavailable`）并记录脱敏 stderr 摘要。失败不自动重试非幂等写操作。
- 写后复核（矩阵要求）：成功或失败后都通过 K8s API 重读 release secret 校验 `releaseState`/revision/status；若因断线/超时/读取失败无法确认，返回结果 `verified=false`/`unknown`，不自动重试、不伪造成功。预览/读路径失败映射既有稳定错误码；写路径工具不可用返回 `503 SERVICE_UNAVAILABLE`（可带 `Retry-After`），领域错误不新增码除非经 API 契约评审。前端 Helm 页面（#120）只通过 service/API 读取上述后端与复核结果，不直接接触 Helm CLI、kubeconfig 或仓库凭据。
- 离线/受限网络：Helm CLI 不访问公网默认仓库；仅访问管理员配置的仓库 URL（HTTPS，内网自签需显式受信 CA，不关闭校验）与目标 K8s apiserver/Agent TCP 中继；离线环境使用内网 Chart 仓库镜像或预拉取 Chart 归档；不自动刷新仓库缓存。每次调用的临时目录/配置不落共享存储，避免跨租户残留。

### 6.3 Trivy CLI 适配（#103/#104 落地）

- 后端选择：`CONTAINIX_SCAN_BACKEND=none`（默认）时不调用任何扫描器，扫描触发/执行返回 `503 SCAN_UNAVAILABLE`（或按路由契约的不可用语义）；`trivy-cli` 时使用锁定 `0.77.0`。无论后端为何，`modules.image_scan` 关闭时扫描路由认证前 404、不触发任务、不探测/不调用 Trivy。
- 版本与 DB 探测：`trivy version -f json --cache-dir <CONTAINIX_TRIVY_CACHE_DIR> --config=""`（超时 5s；在每次调用私有 0700 工作目录与净化环境中执行；`version` 只读取本地缓存元数据，不触发 DB 更新/版本更新检查/网络请求）解析：
  - `Version` 必须精确为 `0.77.0`；
  - `VulnerabilityDB` 存在且字段合法（`Version` 为受支持的 trivy-db schema 数字、`UpdatedAt`/`NextUpdate` 可解析）视为 DB 可用；缺失/非法为 `db_missing`；`Now > NextUpdate` 视为 `db_stale`（过期标记不算新鲜，矩阵要求）；服务端时钟与 DB 时间均按 UTC 比较。探测结果带缓存并在每次扫描任务开始/结束时更新 `scan_results.scanner_version`/`db_version`/`db_updated_at`。
- 扫描调用（仅扫描 Docker 镜像归档，不传注册表凭据；镜像归档由领域服务从平台可见镜像导出到私有临时文件，#103/#104 负责传输/HA 内部转发；扫描器不直接访问 Docker socket 或任意 URL）：
  `trivy image --input <private-image.tar> --format json --output <private-report.json> --scanners vuln --exit-code 0 --quiet --no-progress --cache-dir <cacheDir> --timeout <CONTAINIX_TRIVY_TIMEOUT> --config="" --ignorefile="" --disable-telemetry --skip-version-check`
  - **退出码**：显式 `--exit-code 0` 使“发现漏洞”不改变退出码，退出码仅表示工具/运行失败；退出 0 表示扫描完成（仍需解析并校验 JSON）；任意非零（含 Trivy 致命错误退出 1、`ExitError` 指定码、信号/超时被杀）一律标记扫描失败（`status=failed`），**不得**产出“0 漏洞”或提交部分 findings。`--exit-on-eol` 不使用。
  - 离线模式（`CONTAINIX_TRIVY_OFFLINE=true`）追加 `--offline-scan --skip-db-update --skip-check-update --skip-java-db-update`；在线模式允许 Trivy 从配置的 DB 仓库更新（默认官方 OCI 仓库；可配置镜像仓库），但始终禁用遥测/版本检查；在线更新失败且无可用 DB → 扫描失败，不产出零漏洞；已有可用缓存时按 DB 元数据评估（过期则标记 `db_stale`）并继续（由扫描策略/覆盖率决定是否阻断）。
  - 隔离与输出：运行于每调用私有 0700 工作目录与净化环境（清除宿主 `TRIVY_*` 配置、`HOME`/XDG 指向私有临时目录，`--config=""`/`--ignorefile=""` 防止宿主配置/忽略文件绕过）；输出 JSON 上限（建议 64 MiB，超出失败）并严格解析 Trivy JSON：要求 `SchemaVersion == 2`（未知版本/缺字段/截断/非 UTF-8 → 解析失败）；遍历 `Results[].Vulnerabilities[]` 读取 `VulnerabilityID`、`PkgName`、`InstalledVersion`、`FixedVersion`、`Severity`（映射为 `unknown|low|medium|high|critical` 小写）、`Title`/`Description`、`PrimaryURL`、`Target`/`Class` 等；`FixedVersion` 非空视为 `fixable=1` 否则 0；摘要按严重级别计数写入 `scan_results.summary`。保留最新成功 + 30 天（矩阵 SCAN-01），失败行不产出零漏洞摘要。
  - 日志脱敏：记录工具名、版本、DB 版本/更新时间、耗时、退出分类、findings 计数与 `request_id`；不记录镜像内容、报告明细、注册表凭据、环境变量、宿主路径。stderr 摘要截断并脱敏后记录。
- 离线/air-gapped DB 更新策略：
  - 在线环境：由受控维护任务/操作员运行 `trivy image --download-db-only --cache-dir <cacheDir> --disable-telemetry --skip-version-check`（不得与 `--skip-db-update` 同用；Trivy 本地缓存 BoltDB 单进程锁要求每副本同一时刻只运行一个 Trivy 进程），失败重试不自动无限循环；更新后重新探测元数据。
  - 完全离线：运维在联网环境用官方 `trivy-db` OCI 镜像（或相同 `trivy image --download-db-only`）准备缓存目录，导出后拷贝到**每个副本各自的** `CONTAINIX_TRIVY_CACHE_DIR`（K8s initContainer/PVC/emptyDir 预填，或挂载只读预置卷后拷贝到可写本地卷）；不能把 Trivy 缓存放在共享 `STORAGE_DIR` 或跨副本并发共用（BoltDB 文件锁限制，官方缓存文档说明仅一个进程可访问）。离线模式下缺失 DB → 扫描失败 `SCAN_UNAVAILABLE`（不下载）；DB 过期 → 允许扫描但标记 `db_stale`，策略/覆盖率按矩阵 SCAN-02 判定。
  - `CONTAINIX_TRIVY_OFFLINE=true` 时必须确保无网络请求：上述离线 flags + `--disable-telemetry --skip-version-check` + 净化环境；镜像输入使用本地 tar，不传 registry 引用。

### 6.4 许可证、SBOM 与漏洞检查对齐

- Helm 4.3.3 与 Trivy 0.77.0 均为 Apache-2.0；服务端镜像内置它们时必须保留许可证/NOTICE（#157 统一清点第三方声明，本仓不设自有 LICENSE 文件、不引入其他仓版权/许可文本）。打包的 JS/CSS（htmx/xterm/CodeMirror/Tailwind 等）许可声明同样保留（#157）。
- SBOM/漏洞检查（#156/#157）：CI/nightly 继续运行 `go mod verify`/`pnpm audit`/`govulncheck`（现有 `mise run audit-deps`/`vulncheck`，govulncheck 1.11.0）；发布流水线由 #156 生成镜像 SBOM（目标 CycloneDX JSON，工具/版本由 #156 记录并锁定）、镜像摘要/校验和与签名/来源证明；发布前对镜像内 Helm/Trivy 做版本与漏洞扫描并阻断高危发布问题。SBOM 不得包含明文秘密/私有地址；发布物需脱敏检查（#157）。
- 工具版本升级需同步更新 `internal/opsbaseline` 常量、本文档#6、镜像与适配器测试，并记录官方发布 URL、校验和与许可证；不得静默跟随 `latest`。

### 6.5 模块门控、不可用与禁用行为

| 情形 | 行为 |
| --- | --- |
| `modules.helm=false`（默认关闭） | Helm 路由认证前 404（防枚举）；不探测/不调用 Helm CLI；`/metrics` 不出现工具调用计数（为零值或未初始化）。 |
| `modules.helm=true` 且 Helm 二进制缺失/版本不符/超时 | 写/预览/回滚/卸载失败：返回稳定 `503 SERVICE_UNAVAILABLE`（`Retry-After` 可选），记录 ERROR 日志与 `containix_tool_commands_total`（`result=unavailable` 或 `version_mismatch`）；不尝试降级到其他工具、不直连 Agent（Agent 缺 `tcp` 能力仍优先返回 `503 HELM_AGENT_MODE_UNSUPPORTED` + `data.reason=agent_capability_missing`）。读路径直读 release secret 不依赖 Helm CLI。 |
| `modules.image_scan=false`（默认关闭） | 扫描路由/页面入口认证前 404；不创建扫描任务、不探测/调用 Trivy。 |
| `modules.image_scan=true` 且 `CONTAINIX_SCAN_BACKEND=none` | 扫描触发/执行不可用，返回 `503 SCAN_UNAVAILABLE`（不创建成功扫描、不写零漏洞）。 |
| `modules.image_scan=true` 且 Trivy 缺失/版本不符/DB 缺失 | 扫描任务标记失败（`scan_results.status=failed`，`error_code` 记录分类如 `scanner_unavailable`/`version_mismatch`/`db_missing`/`scanner_timeout`/`parse_error`）；触发端点返回 `503 SCAN_UNAVAILABLE` 或任务失败（按 #104 契约），绝不产出零漏洞结果。 |
| `CONTAINIX_TRIVY_OFFLINE=true` | 不发起任何网络请求；缺失 DB 失败、过期 DB 标记 `db_stale`；策略阻断按 SCAN-02。 |
| `modules.node_files`/`node_files_write=false`（默认关闭） | 节点文件路由认证前 404；Agent `files` 能力存在但服务端不拨号/不返回节点；写开关独立且对平台管理员同样受 `allow_node_file_write`/break-glass 约束（#142）。 |
| `CONTAINIX_AGENT_FILES_ENABLED=false` | Agent 不声明 `files`，收到 files 流回复 `FILE_UNSUPPORTED` 并关闭；服务端隐藏/跳过文件操作（#142）。 |

## 7. 持久化、备份恢复与运维 Runbook

### 7.1 数据资产与一致性边界

| 资产 | 位置 | 备份责任与方式 | 恢复要点 |
| --- | --- | --- | --- |
| SQLite 数据库（+WAL/SHM/锁） | `<DATA_DIR>/containix.db`、`containix.db-wal`、`containix.db-shm`、`containix.lock`（本地文件系统，禁止网络 FS；#40 Store 在打开前将数据库/锁文件收紧为 0600，WAL/SHM 随数据库文件权限，`DATA_DIR` 目录应保持 0750 或更严格） | 本应用不自动备份；使用 SQLite 在线备份 API（§7.2）或停服后复制整个 `DATA_DIR`；`containix.lock` 无需恢复 | 停服恢复；在线快照恢复时删除旧 `-wal`/`-shm`；校验 `PRAGMA integrity_check`、`/ready` 200。 |
| PostgreSQL | 外部数据库（CI 基线 18.x） | 原生 `pg_dump`/`pg_dumpall`（逻辑）或 `pg_basebackup`+WAL 归档/PITR（物理）；HA 副本不是备份 | 停应用写入/维护窗口恢复；`pg_restore`/PITR 到目标后启动应用并校验 `/ready`、schema 形状。 |
| 共享文件 `STORAGE_DIR` | 共享卷（HA 必选显式绝对非默认路径） | 与数据库**成对一致性**备份；必须采用以下之一：①静默窗口（暂停写入/覆盖/删除/孤儿 GC）内完成数据库与存储成对快照；②不可变/版本化对象存储且删除/GC 保留窗口严格大于备份时间差 Δ 与恢复目标窗口；③卷级一致性快照/双写暂停覆盖数据库与存储。**仅“先数据库快照、后存储快照”只覆盖创建竞态，不防止删除/覆盖/GC 导致快照引用缺失** | 与数据库快照成对恢复；先恢复存储再启动应用；恢复后必须验证数据库对象键无缺失引用（`/ready` 写探测、公开品牌/头像等读取正常）；孤儿文件由清理/GC 处理。 |
| 密钥环 `CONTAINIX_KEYRING_FILE` | 只读挂载的 Secret/文件，不在 DB/STORAGE_DIR/镜像中 | **单独**加密离线备份（含所有历史 `key_id` 与密钥），不放入数据库/存储备份包；密钥轮换保留旧 key；访问受控 | 与数据库/存储配套但分开存储恢复；丢失将导致 `*_encrypted` 列不可解密（TOTP/kubeconfig/入网/仓库凭据等）与锚点不可验证；恢复后验证加解密/验签。 |
| 配置与部署资产（env/Secret、TLS 证书/私钥、Helm/Trivy 版本、Chart/Compose） | GitOps/Secret 管理/运维制品库 | 与代码/发布版本一起版本化备份；秘密用外部秘密管理 | 重建环境时按发布说明恢复固定版本与配置；先恢复 Secret/证书再启动。 |

- `DATA_DIR` 必须本地文件系统（WAL 依赖同机共享内存，网络 FS 不支持，ADR 0008/0014）；`STORAGE_DIR` 在 HA 必须所有副本可见共享卷；Trivy 缓存与 Helm/工具临时目录放本地卷/临时卷，不放共享存储。备份期间可继续对外服务（在线快照），但恢复必须停服/摘流，避免双写与 WAL 不一致。

### 7.2 SQLite 在线备份/恢复与 WAL 注意

WAL 注意事项（SQLite 官方文档）：WAL 数据库的所有进程必须在同一主机并共享少量内存（`-shm`）；WAL 不支持网络文件系统；不能只读打开缺少 WAL 索引的介质；POSIX 文件锁语义依赖同机文件系统。因此 `DATA_DIR` 只允许本地卷，禁止两个 `containix` 进程共享同一数据库目录（应用以 `containix.lock` fail-closed 阻止第二进程）。

在线备份步骤（推荐，无需停服；需在可访问同一 `DATA_DIR` 本地卷且安装 `sqlite3` 的运维/维护容器执行，运行时镜像不内置）：

1. 选备份目录（另一本地路径/挂载卷，不能是数据库文件所在目录内的同名冲突路径；确保剩余空间 ≥ 数据库大小）。记录起始时间与 `DATA_DIR`/`STORAGE_DIR` 配置。
2. 执行在线备份（使用 SQLite Online Backup API，自动得到自包含一致快照；若备份期间源库被并发写入，备份会自动重启/继续直到一致快照）：

```bash
sqlite3 /data/containix.db ".backup '/backup/containix-$(date -u +%Y%m%dT%H%M%SZ).db'"
# 或使用 VACUUM INTO（事务性一致、紧凑副本；目标文件必须不存在、不能处于事务中）：
# sqlite3 /data/containix.db "VACUUM INTO '/backup/containix-$(date -u +%Y%m%dT%H%M%SZ).db'"
```

3. 备份文件落盘后执行 `sqlite3 <backup.db> 'PRAGMA integrity_check;'` 必须返回 `ok`；计算 SHA-256 并记录；将备份文件 fsync/原子移动并复制到离线/异地存储。
4. 按 §7.4 成对一致性流程备份 `STORAGE_DIR`（静默暂停写入/删除/GC、版本化存储且 GC 保留窗口大于 Δ、或卷级一致性快照/双写暂停；仅先 DB 后存储不防止删除/覆盖/GC 造成的引用缺失）。
5. 恢复演练：在隔离目录用备份副本启动新实例（或 `sqlite3 <backup.db> .tables` 检查）验证 `/health`、`/ready` 与关键读取。

停服冷备份（保证目录级一致，最简单）：

1. 向服务发送 SIGTERM，等待优雅排空退出（最多 `CONTAINIX_SHUTDOWN_TIMEOUT`；确认进程退出、无监听、锁释放）。
2. 将整个 `DATA_DIR`（含 `containix.db`、`-wal`、`-shm`；`containix.lock` 可忽略/不复制）复制到备份目的地；也可在停服后执行 `sqlite3 containix.db 'PRAGMA wal_checkpoint(TRUNCATE);'` 再复制。
3. 拷贝 `STORAGE_DIR`；校验 SHA-256；打包不能遗漏 WAL/SHM（否则可能丢失已提交事务或损坏）。

恢复步骤（SQLite）：

1. 停止服务/移除副本流量（HA 不适用于 SQLite；单进程形态停服）；确认无 `containix` 进程占用 `DATA_DIR`（避免双进程与锁冲突）。
2. 保存现场（可选，便于事后取证）；恢复 `DATA_DIR`：
   - 若备份是**在线快照单文件**：删除目标 `DATA_DIR/containix.db`、`containix.db-wal`、`containix.db-shm`（**必须删除旧 WAL/SHM**，旧 WAL 不能与新快照配对），将快照复制为 `containix.db` 并设属主为服务 UID（65532:65532）；`containix.lock` 可删除（flock 随进程释放，残留空文件无害）。
   - 若备份是**整目录冷备份**：将整个目录替换 `DATA_DIR`（保留 `-wal`/`-shm` 与数据库配套；不混入旧文件）；属主/权限修正为服务 UID。
3. 运行 `sqlite3 <DATA_DIR>/containix.db 'PRAGMA integrity_check;'`（可在维护容器执行）确认 `ok`；检查 WAL 模式由应用启动时强制校验。
4. 恢复 `STORAGE_DIR` 快照（与数据库快照成对；先恢复存储，再启动服务）；确认目录可写、空间足够、属主正确。
5. 启动服务：验证日志无配置/schema 错误、`/health` 200、`/ready` 200（真实写探测通过）、关键业务读取与登录/加密列解密正常；若失败保留现场并回退上一份备份。

### 7.3 PostgreSQL 备份/恢复责任边界

- 应用不执行、不调度数据库物理/逻辑备份（无内置备份 endpoint/定时器）；备份为平台/运维职责。`HA_ENABLED` 多副本的 PostgreSQL 故障转移（副本/Patroni/托管服务）与备份恢复是两件事：副本不是备份，不能防误删/逻辑损坏/PITR 误操作。
- 逻辑备份（适合中小规模/跨版本迁移/单库恢复）：
  - `pg_dump` 以一致快照导出且不阻塞常规读写；用 custom/directory 归档格式便于 `pg_restore` 选择/并行恢复。**不得把 DSN/口令放入命令行参数**；使用 0600 只读挂载的 libpq service file（`PGSERVICEFILE`，含 host/port/dbname/user 等非秘密参数或由 `PGSERVICE` 选择）与 0600 `.pgpass`（`PGPASSFILE`，或受控文件/净化环境变量），命令行只保留非秘密 service 名：
    ```bash
    export PGSERVICEFILE=/run/secrets/containix-pg_service.conf  # 0600，含 service containix
    export PGPASSFILE=/run/secrets/containix-pgpass              # 0600；或 passfile=... 于 service 文件
    export PGSERVICE=containix
    pg_dump -Fc --no-owner -f "containix-$(date -u +%Y%m%dT%H%M%SZ).dump"
    pg_dumpall --globals-only -f "containix-globals-$(date -u +%Y%m%dT%H%M%SZ).sql"
    ```
  - 恢复：停服务/摘流（维护窗口，应用不写入），确认目标库为空或按维护流程清理；使用指向恢复目标的独立 service 条目（0600，`PGSERVICEFILE`/`PGPASSFILE`，`export PGSERVICE=containix_restore`，命令行不传 DSN/密码）先恢复角色/全局对象（如需要），再执行 `pg_restore --clean --if-exists --no-owner containix-<ts>.dump`；校验 schema 与 `schema_meta`，启动应用验证 `/ready`。
  - 备份工具版本：客户端主版本**不得低于**服务器主版本；`pg_dump` 不能转储更高主版本的服务器（建议使用与服务器同主版本或更高版本的客户端，例如基线 PostgreSQL 18）。恢复前验证备份可读（`pg_restore --list`）并定期演练。
- 物理备份与 PITR（推荐生产 HA/大库）：使用 `pg_basebackup`（或托管 PG 的自动备份/时间点恢复）获取基础备份并持续归档 WAL（`archive_mode=on`、`archive_command`/`archive_library` 或流式归档到对象存储）；按官方 Continuous Archiving / PITR 流程恢复到目标时间点。要求应用停止写入（或恢复到隔离实例）后再切流，避免数据回退与副本混用。RPO 由 WAL 归档延迟决定，可近似 0（秒–分钟级）；RTO 由实例/卷恢复与 WAL 回放时间决定。
- 恢复后必须校验：应用 `/ready` 200、`schema_meta` 存在且为单初始 schema 预期、登录/加密列（依赖密钥环恢复）、`STORAGE_DIR` 文件引用可读、审计链/锚点可验证（若启用）；v1.0.0 前数据库兼容不承诺，恢复备份必须与对应应用版本/密钥环配套（#155/#160–#162 后续完善迁移与升级说明）。

### 7.4 共享存储与密钥环备份

- `STORAGE_DIR` 备份策略：必须与数据库快照成对且保证一致；HA 多副本共享卷只需备份一份（从任一挂载点或卷快照/一致性组），但与数据库快照的时间点必须一致。**仅先取数据库快照（时间 T）再拷贝存储（T+Δ）不能保证无缺失引用**：它只覆盖“文件先写后提交数据库引用”的创建竞态（T 后新增的孤儿文件无害），不覆盖删除、覆盖或孤儿 GC——T 之后删除/覆盖/GC 可使 T 时刻数据库快照引用的文件在 T+Δ 快照中缺失。必须至少满足下列方式之一：
  1. **静默窗口**：在暂停应用写入、覆盖、删除及孤儿 GC 的维护窗口内完成数据库与 `STORAGE_DIR` 的成对快照（停服或显式只读/维护模式）；
  2. **不可变/版本化存储**：对象键写入后永不被覆盖/原地修改，删除仅通过版本化/标记，且 GC 物理删除保留窗口严格大于最大备份时间差 Δ 与恢复目标窗口（例如保留 ≥ 备份周期 + 演练恢复窗口），并记录每对快照时间戳；
  3. **卷级一致性快照/双写暂停**：数据库卷与共享存储卷纳入同一快照一致性组，或双写暂停覆盖两者，得到原子成对快照。
  无论采用哪种方式，备份流程都必须记录数据库快照时间、存储快照时间/版本与校验和，并在恢复演练中验证无缺失引用。
- 恢复 `STORAGE_DIR` 与数据库快照必须来自同一对备份批次；恢复后应用 `/ready` 写探测与公开品牌/头像读取应正常；缺失文件返回稳定 404/错误，不泄露路径（#122）。跨副本共享性无法进程内验证（ADR 0014）；备份/恢复时确认挂载所有副本可见的共享卷并检查一致。
- 密钥环备份：
  - 单独备份 `CONTAINIX_KEYRING_FILE`（加密、离线/受控保管、访问审计），**不要**与数据库/存储备份放在同一可访问介质；保留所有历史 key_id 与密钥以支持轮换后解密/验签；记录备份版本/创建时间/校验和。
  - 密钥环丢失不可恢复：加密列（TOTP secret、kubeconfig、入网 secret、身份源/仓库/通知/转发密钥、OIDC PKCE）将永久不可解密，审计锚点历史 `key_id` 无法验证；数据库本身不含密钥材料（数据模型约定）。恢复时先恢复密钥环（或确认密钥环可用），再启动应用验证解密/验签。
  - 轮换：新增 key_id 为活跃，旧 key 保留用于解密/验证历史锚点；轮换后再次备份完整密钥环；不把密文列/密钥写入日志或备份脚本参数（用文件描述符/0600 临时文件并清理）。

### 7.5 RPO/RTO 参考基线与恢复演练

以下为**参考运维目标（不是应用保证）**；实际 RPO/RTO 取决于备份频率、异地存储、共享卷快照速度、数据库大小与演练。部署方必须在运维文档（#155）与监控中明确实际承诺值。

| 形态 | 备份方案 | 参考 RPO | 参考 RTO | 备注 |
| --- | --- | --- | --- | --- |
| 单机 SQLite | 每小时在线 `.backup` + 每日异地；`STORAGE_DIR` 同频配对 | ≤1h（异地 ≤24h） | ≤30m（取决于数据/存储拷贝） | 无 HA；主机故障需停服恢复；备份文件必须本地卷生成后转存。 |
| PostgreSQL 逻辑备份 | 每日 `pg_dump -Fc` + `pg_dumpall --globals-only` 定时；共享存储同步 | ≤24h（按备份间隔） | ≤1h | 适合小/中库；不能恢复到任意时间点。 |
| PostgreSQL 物理 + PITR | `pg_basebackup` 定期 + WAL 连续归档/流式归档（或托管 PITR） | 秒–分钟级（近 0，随归档延迟） | ≤30m | 需验证归档与恢复演练；HA 副本不等于备份。 |

恢复演练最低断言：备份文件可读/校验和通过；SQLite `PRAGMA integrity_check=ok` 或 PostgreSQL `pg_restore --list`/PITR 成功；密钥环可解密测试列；`/ready` 200 且 `/health` 200；`STORAGE_DIR` 与数据库快照成对恢复且**恢复后无缺失引用**（数据库引用的对象键全部存在并可读，公开品牌/头像读取与 `/ready` 写探测通过）；登录/关键 API 冒烟；记录演练日期、RPO/RTO 实测结果与问题。备份失败/过期/DB 陈旧应配置监控告警（指标/日志/平台备份监控），不得仅静默失败。

### 7.6 运维 Runbook 要点（#155 扩展为完整手册）

- 日常：监控 `/ready`（数据库/存储写探测）、`/health`、磁盘/卷容量、备份成功与校验、Trivy DB 新鲜度（离线环境）、Helm/Trivy 版本一致性、证书与密钥环到期、leader 租约指标、限流拒绝与 5xx 率。
- 排空/滚动升级：发送 SIGTERM 后副本停止新连接/转发、释放 leader/Agent 租约、关闭长连接、等待 `CONTAINIX_SHUTDOWN_TIMEOUT`（默认 30s）；多副本 `api` 无粘性会话，逐副本排空；SQLite 单进程升级需安排停服窗口。
- 证书轮换：反代/内置 TLS 证书与私钥替换后滚动重启；HSTS 长期缓存注意 includeSubDomains 前提；不要关闭证书校验。
- 密钥轮换：按 ADR 0025/密码套件规格的两阶段流程（新 key_id 先以 `secondary` 分发到全部副本，再提升 `primary`、旧密钥降为 `secondary`，需要时用 `Rotator` 双读单写 CAS 重加密，确认无引用且锚点保留期结束后退役；#41 已提供 `Rotator` 库 API 与 store 适配，运维入口/调度由 #155 落地）执行；备份新密钥环；旧密钥保留至所有历史密文/锚点过期/轮换完成；回滚主用时保留曾写入的新密钥为 `secondary`，不得删除曾用密钥。
- 外挂工具离线更新：在每个副本本地 Trivy 缓存预置新 DB（不要共享 BoltDB）；验证 `trivy version -f json` 元数据；Helm 升级按发布说明更新镜像/版本并先灰度。
- 事故恢复：先隔离故障副本，再执行对应 §7.2/§7.3 恢复；保留原数据/日志作为证据；恢复后校验审计链与权限。

## 8. 镜像与供应链约束

### 8.1 构建与运行时内容

- **多阶段构建**：Web 资源阶段（Node/pnpm/esbuild/Tailwind）生成内嵌静态资源；Go 构建阶段 `CGO_ENABLED=0` 编译 `containix` 与 `containix-agent`（`-trimpath`、剥离符号可选）；运行阶段仅包含构建产物、必要元数据与 CA 证书，不包含 Node、npm、pnpm、Next.js、nginx、shell、包管理器或编译器。构建上下文使用白名单 `.dockerignore`，文档、测试、Git 历史与本地临时文件不进入镜像。
- 二进制约束：服务端/Agent 二进制纯 Go 静态链接（`CGO_ENABLED=0`，公开二进制不包含国密/私有实现）；`file`/`ldd` 验证无动态解释器/共享库依赖；`mise run crypto-check`（静态）与 `mise run build` 的 `go run ./tools/cryptocheck -binary dist/containix -binary dist/containix-agent` 以及 Dockerfile 构建阶段的 `go run ./tools/cryptocheck -binary-only -binary /out/containix -binary /out/containix-agent`（二进制 build info/依赖/字符串/符号）验证公开产物无私有/SM 实现，私有构建只允许 `containix_private_crypto` 私有叠加层且不进入公开镜像。镜像内 Helm 4.3.3 与 Trivy 0.77.0 使用官方静态 Linux 二进制并校验 SHA-256；运行阶段不执行 shell 脚本。
- 运行时基础镜像：优先 `gcr.io/distroless/static`（或同等级静态只读契约的非 root 基础镜像），固定 UID/GID `65532:65532`；包含 CA 证书（供 Helm/Trivy/出站 HTTPS 校验，不关闭证书校验）。运行时镜像不含应用私有密钥、配置、数据库、备份或用户文件；`/app` 与 `/usr/local/bin` 只读。
- 当前骨架偏差（待 #153 修复）：现有 `Dockerfile` 将 `containix` 与 `containix-agent` 同时复制进运行镜像、未包含 Helm/Trivy 二进制、运行基础镜像 tag 未固定摘要、无 SBOM/签名；现有 `deploy/docker-compose.yml` 只有 server 基础示例、无健康检查/Agent；#153/#154 必须按本节落地并更新镜像检查。基线文档不声称这些已实现。

### 8.2 非 root、只读根文件系统与可写白名单

- 容器必须以非 root UID/GID `65532:65532` 运行，禁止特权容器、禁止 `allowPrivilegeEscalation`、丢弃全部 Linux capabilities、启用 `seccompProfile: RuntimeDefault`（K8s `securityContext` 由 #154 落地）；根文件系统只读（K8s `readOnlyRootFilesystem: true` 或 `docker run --read-only`）。
- 可写目录白名单（仅这些路径允许挂载可写卷/tmpfs）：
  1. `CONTAINIX_DATA_DIR`（典型 `/data`）：本地卷；SQLite DB/WAL/SHM/锁、本地临时文件、默认 Trivy 缓存（`<DATA_DIR>/trivy-cache`）、工具临时工作目录（若选择数据卷）；
  2. `CONTAINIX_STORAGE_DIR`（典型 `/srv/containix/storage` 或 `/storage`）：HA 必须共享卷；仅持久对象文件；
  3. `/tmp`（或 `TMPDIR` 指向的专用目录）：`emptyDir`/tmpfs，容量按需设置（镜像扫描输入归档/Helm 临时文件可能需要数百 MiB 至数 GiB；#154 提供可配置卷/大小），启动时清理临时残留、不持久化秘密；
  4. Agent 凭据文件所在目录：仅 Agent 镜像可写（原子写入/重命名凭据文件，目录 0700、文件 0600）；服务端镜像无需。
- 只读挂载：`CONTAINIX_KEYRING_FILE`、TLS 证书/私钥（独立 Secret 卷只读）、配置/CA 证书；服务端不写入这些路径。No writable root `/app`、`/etc`、`/usr`；不得通过 `emptyDir` 把整个 `/` 覆盖为可写。
- 禁止默认挂载 Docker socket 到服务端；使用 `socket` 环境需运维显式评估并单独配置，Agent/`tcp` 模式优先。K8s 资源 requests/limits 与 ephemeral-storage 由 #154 设定，至少保证 `/tmp` 与 `DATA_DIR` 的扫描/临时文件不触发驱逐而不告警。
- 运行期文件写入必须走 §7 的原子写（临时文件→fsync→rename→DB 提交），只读根文件系统下失败即报错，不隐式回退到其他路径。

### 8.3 探针、端口与镜像元数据

- 镜像 `EXPOSE 8090`；`worker` 运维端口 8091 由 Chart 显式声明；镜像不依赖 `curl`/`wget`/shell 健康检查；K8s 用 kubelet `httpGet` 探针（§4.4），Compose/Docker 若需健康检查应使用无 shell 的二进制自检子命令或外部探针（#154 决定并在文档说明，不得为健康检查安装 shell/curl）。
- OCI 标签至少包含 `org.opencontainers.image.source`、`org.opencontainers.image.title`、`org.opencontainers.image.version`、`org.opencontainers.image.revision`（`Dockerfile` 现有 source label 保留/扩展；无私有仓库/个人路径）。多架构 manifest 包含 `linux/amd64` 与 `linux/arm64`（与发布流水线一致；#156 完善）。

### 8.4 标签、摘要、SBOM 与签名

- 发布标签：每个发布 `vMAJOR.MINOR.PATCH` 产出服务端与 Agent 镜像的不可变版本标签与多架构摘要（digest）；生产部署必须固定 digest 或不可变版本标签；不发布/不推荐生产使用浮动 `latest`，已发布版本标签不得覆盖重推（若需重建发布新补丁版本）。发布说明记录镜像 digest、Helm/Trivy 版本、校验和。
- SBOM 与校验和：每次发布生成每个镜像（或 manifest list + 各平台）的 SBOM（目标格式 CycloneDX JSON；工具与规范版本由 #156 锁定并记录来源）、镜像/二进制/Chart 校验和；SBOM 作为 OCI attestation/referrer 或 Release 资产发布，可离线获取验证；不得包含明文秘密/私有地址/个人路径。
- 签名与来源证明：发布镜像/制品必须带签名与构建来源证明（如 Sigstore keyless/cosign/SLSA provenance，工具与策略由 #156 选型、记录官方文档/版本并补 ADR/规格）；发布流水线在发布前校验签名可验证/摘要一致；部署文档提供使用 `cosign`/等价工具验证摘要、SBOM 与签名的步骤。当前 release 工作流仅构建推送镜像并创建 GitHub Release，**尚未实现**签名、SBOM、校验和与多架构摘要校验（#156 承接）；在实现前不得声称已签名或已生成 SBOM。
- 第三方许可证与脱敏：#157 整理第三方 NOTICE（Helm/Trivy Apache-2.0、打包 JS/CSS 许可证、Go 模块/容器基础镜像许可），确认无自有 LICENSE/CLA/版权头；镜像层、SBOM、Release notes、文档与 Git 历史检查不含密钥、私有地址、内部 issue 链接或个人路径（按发布文档脱敏检查）。

### 8.5 镜像验收检查（#153/#156/#157 落地）

- 静态/内容检查：`file`/`ldd` 验证 `containix`/`containix-agent` 为静态链接；运行镜像无 `/bin/sh`、node、npm、nginx；`/usr/local/bin/helm` 与 `trivy` 存在且 `helm version --short`/`trivy version -f json` 输出锁定版本；无 shell/curl（或明确允许的最小清单）；无密钥/测试文件/文档/备份。
- 运行检查：以只读根文件系统 + 临时 `/tmp` + `/data` + `/storage` 启动单进程 SQLite 模式，`/health`、`/ready` 200；`/metrics` 未配置令牌 404、配置令牌后 Bearer 200；`/debug/pprof` 默认 404；`docker run --read-only` 下 SQLite WAL/写入正常（仅挂载白名单卷）；UID `id`（distroless 无 id 时读 `/proc/self/status`）为 65532。
- 发布检查：多架构 manifest、digest、SBOM、签名/证明、校验和存在且可验证；第三方许可声明齐全；脱敏检查通过。

## 9. 可执行基线与下游验收落点

- 本 issue 提供 `internal/opsbaseline`（纯 Go 标准库，无外部依赖），测试随 `mise run test`/`mise run verify` 运行，固定：默认监听地址/端口、运行与日志/指标/TLS 默认值（`DefaultTLSEnabled=false`）、默认路径（`.tmp/data`、`<DATA_DIR>/storage`、`<DATA_DIR>/trivy-cache`）、健康/就绪/指标/pprof 端点表（pprof 仅单一 `GET /debug/pprof/` 固定前缀 `probe.pprof.index.get`/`getPprofIndex`）及固定 `id`/`operation_id`、`/metrics` 的 `RequiresConfiguredToken`/令牌变量语义、pprof 默认关闭、`/debug/pprof/` 唯一前缀模板例外、`PprofNamedProfiles` 与唯一前缀路由/`PathPprofNamed` 关系断言、服务端配置变量名集合（含四个 `_FILE` 秘密变体）与 `CONTAINIX_` 前缀/唯一性、HTTP 服务超时/请求体上限/就绪探测超时与缓存 TTL 默认值、Helm `4.3.3`/Trivy `0.77.0` 锁定版本与默认工具超时/`SCAN_BACKEND=none`。该包不实现配置加载、路由、指标采集、CLI 调用或镜像构建，不替代 #38/#42/#43/#153 等实现。
- 下游验收映射（必须分别转化为对应测试并纳入 `mise run verify`/CI，不得以本文档存在视为通过）：

| 承接 | 最低必测断言/落点 |
| --- | --- |
| #38 配置与组合根 | 环境变量/四个 `_FILE` 变体互斥与裁剪、类型/枚举/时长/URL/CIDR 校验（`INTERNAL_URL` 单末尾 `/` 归一化）、SQLite×角色/HA/内部变量 fail-closed、`ROLE=api/worker` + `HA_ENABLED=false` 单 api+单 worker 语义与多副本 `HA_ENABLED=true` 缺失令牌/`INTERNAL_URL` fail-closed、HA 共享路径/密钥环校验（读取 `CONTAINIX_KEYRING_FILE`、空/缺失/非法/不支持算法 fail-closed、HA/多进程要求 `cursor` 主用密钥）、非法配置非零退出不监听、秘密不出错、`ROLE` 启动行为；`internal/config` 表驱动测试。 |
| #37/#41 CryptoSuite 与密钥环 | `internal/crypto` 契约/常量/错误与 v1 信封/AAD/上下文/上限/严格解析测试；密钥环主用/次用/退役与双读单写/CAS 重加密/并发/回滚/审计锚点/游标衔接；`tools/cryptocheck` 静态与二进制 no-SM 检查、CI/Dockerfile 接入与防误报测试；#37 契约/门禁与 #41 标准实现/信封/密钥环/重加密引擎/`internal/store` 双方言适配测试已落地；业务字段/审计锚点/游标 service 层衔接与私有构建仍由下游承接。 |
| #42 可观测性与中间件（已落地） | 请求 ID 生成/覆盖/内部透传辅助、slog JSON 字段与脱敏字段表、采样仅限成功访问、`/metrics` `ops_token`/文本格式/令牌保护/未配置 404/纯文本 401 例外/低基数标签、`/health` 无依赖、`/ready` 依赖+5s 缓存+排空立即 503/不泄露、pprof 默认 404/令牌保护/单一 `/debug/pprof/` 前缀下 handler 分发固定子路径与校验命名 profile 白名单（未知 404）/显式注册非 `DefaultServeMux`、安全头/CSP/HSTS/CORS、可信代理/IP、请求体上限/413 与 429 错误外壳、恢复与允许内联路由标记；`internal/httpx`、`internal/metrics`、`internal/server`、`internal/app` 测试（真实 SQLite 临时文件库 + 存储写探测；未注入 Store 保持 503）。 |
| #43 路由注册表（已落地） | `RouteMeta` 全字段/枚举/组合/路径/固定探针（`ops_token`、`probe.*` id/operation_id、单一 `/debug/pprof/` 前缀模板与尾斜杠/catch-all 拒绝）校验与 `Registry` 唯一注册入口；固定网关顺序（模块门控 → 阶段一限流 → 认证 → CSRF/Origin → 阶段二限流 → 授权 → elevation → handler；`elevation=required` 路由先由授权引擎校验 `platform_admin` 资格、未注入授权器 fail-closed 403，授权通过后再校验 elevation 头与会话）与可注入接口；探针/首页/版本/访问面注册、`/api/v1/version` 外壳迁移、`/api/v1/access-surface`（互斥作用域 422、同源校验、过滤与防枚举）；探针不进入公开 OpenAPI 与访问面；`internal/httpx`、`internal/api`、`internal/server` 覆盖/顺序/集成测试。 |
| #76/#81 Agent 运行时/凭据 | 凭据文件 `O_NOFOLLOW`/普通文件/属主/0600 校验，文件存在但非法时拒绝启动/重载且绝不回退 `CONTAINIX_AGENT_TOKEN`；与 token 同时配置且文件有效时文件优先（token 忽略）；首次入网前文件缺失仅当配置 `CONTAINIX_AGENT_ENROLLMENT_TOKEN` 时允许，否则启动失败；同目录临时文件 0600+fsync+rename 原子写；SIGHUP/文件变更重载清除旧值；`CONTAINIX_AGENT_TOKEN`/`ENROLLMENT_TOKEN` 不派生 `_FILE`、不写入日志/指标/崩溃转储；ENV-10 策略（denylist 祖先规则、`Content-Length`/有界读取/403 不转发等）；Agent 运行时/策略单测与真实反代集成。 |
| #69 文件存储与路径安全基础（已落地） | 固定 `STORAGE_DIR` 子目录布局与 `子目录/UUIDv7.扩展名` 对象键、原子无覆盖写入与失败清理/权限、`..`/绝对路径/反斜杠/NUL/控制字符与任一级符号链接/TOCTOU 拒绝（仅 Linux/macOS 具备 `openat2`/逐级 `openat+O_NOFOLLOW` 的 no-follow fd 保护路径，非 Linux/macOS 为 `os.Root`+Lstat 编译兼容弱回退，不保证消除 TOCTOU；`os.OpenRoot` 仅额外防线）、受控读取与强 ETag/Content-Type、图片大小/类型/像素校验与重编码去元数据、`/ready` 复用 `storage.ProbeDir`；`internal/storage`/`internal/server` 测试。 |
| #122 存储探测 | HA 默认/相对路径 fail-closed、`/ready` 写探测超时/失败 503/不泄露路径、共享路径判定；`internal/storage`/`internal/config`。 |
| #103/#104 扫描适配 | `SCAN_BACKEND=none` 默认、Trivy `version -f json --config=""` 私有工作目录/净化环境/不触发 update-check 探测、版本/DB 元数据探测、`--exit-code 0` 解析与失败不产出零漏洞、JSON SchemaVersion/字段解析、离线 flags 无网络、缺失/过期 DB 标记、缓存不可共享、超时/进程组清理、假二进制测试；`internal/scan` 等。 |
| #117/#118 Helm 后端 | 版本探测、release Secret base64 解码+gzip 解压+JSON 解析校验、固定子命令/参数数组/净化环境/临时 kubeconfig 0600、`--timeout`/进程组终止、非零退出不重试、写后重读 release secret 校验、Agent 缺 `tcp` `503 HELM_AGENT_MODE_UNSUPPORTED`、模块关闭不探测不调用；`internal/helm` + 假 Helm 二进制/假 apiserver 集成。 |
| #153 镜像最终化 | 多阶段、`CGO_ENABLED=0` 静态、distroless/非 root 65532、只读根与可写白名单、无 Node/nginx/shell、内置锁定 Helm/Trivy 且校验和/许可证齐全、健康检查可运行；镜像构建/检查测试。 |
| #154 部署资产 | Helm Chart/K8s manifest/Compose 配置探针端口与参数、securityContext、只读根与卷挂载、worker 运维端口、Agent DaemonSet/Chart；Chart 渲染/策略测试。 |
| #156 发布流水线 | 多架构、不可变 tag+digest、校验和、SBOM、签名/来源证明、Release notes 记录版本；Release 校验脚本/测试。 |
| #157 许可与脱敏 | 第三方 NOTICE、JS/CSS 许可保留、无自有 LICENSE/版权头、镜像/SBOM/文档/仓库脱敏扫描；检查任务。 |
| #155 运维文档 | 按 §7 输出中英完整拓扑、TLS/反代/可信代理、共享存储、备份恢复、离线/在线 Trivy、Helm 版本、升级步骤与演练；文档检查。 |

- 单元测试不依赖真实 Helm/Trivy/PostgreSQL/Chrome：CLI 适配器使用假可执行文件模拟输出/退出码/超时/信号；数据库双方言测试按 #40 约定。当前 `mise run verify` 仅新增运行 `internal/opsbaseline` 测试，其余运行时测试在对应 issue 落地前不存在，不得宣称已通过。

## 10. 未决项、风险与评审点

- **状态**：本文与 ADR 0023/0024 均为草案（待评审），评审通过前不得标注已采纳或声称基线已实现/验证。
- **待评审确认**：
  1. 锁定版本策略：Helm `4.3.3`/Trivy `0.77.0` 精确匹配是否过于严格（补丁升级需发版同步），还是允许同 minor ≥patch；离线 DB `NextUpdate` 过期判定与是否允许过期扫描（当前允许但标记 `db_stale`）。
  2. 端口：worker 专用运维端口默认 `:8091` 与 `CONTAINIX_WORKER_ADDR` 命名；是否允许 `api`/`all` 另配独立运维端口。
  3. 可信代理头优先级：`Forwarded` 优先于 `X-Forwarded-*`、`X-Forwarded-Port`/`X-Real-IP` 忽略的取舍；是否需要在受信代理场景支持多值 `X-Forwarded-Proto`。
  4. 内置 TLS 证书/密钥是否要求 SIGHUP 热加载（当前滚动重启）；`CONTAINIX_PUBLIC_ORIGIN` 是否在 HA 强制必填（当前推荐但允许推导）。
  5. 密钥环格式/字段名与单进程临时游标密钥策略已由 #37 形成草案（[ADR 0025](../adr/0025-crypto-suite-private-assembly-and-key-rotation.md)/[密码套件、私有装配与密钥环规格](./crypto-suite-and-keyring.md)，待评审；本文固定缺失 fail-closed 与备份要求）；待评审确认是否进一步细分为独立 HMAC/加密变量。
  6. 镜像扫描输入采用本地 tar 归档传递（当前基线，避免扫描器访问 Docker socket/注册表凭据）与 Trivy 分布式缓存/离线 DB 预置方式；Helm 写路径是否启用 `--rollback-on-failure`（当前不启用、显式 rollback 接口）。
  7. SBOM 格式/签名工具/来源证明实现与镜像仓库布局（#156 选型并记录）；PostgreSQL 除 18.x 外的支持矩阵。
- **已知风险**：
  - SQLite 无 HA；WAL 不支持网络文件系统，单机故障恢复依赖备份且需要停服；在线备份需要额外 `sqlite3` 维护工具/空间；恢复时混用旧 WAL 会损坏。
  - Shared `STORAGE_DIR` 共享性无法进程内证明，写探测只验证本地可写；挂错卷导致跨副本 404/数据分叉。成对备份若只依赖“先数据库后存储”会在删除/覆盖/GC 时导致恢复后引用缺失；必须按 §7.4 静默窗口、版本化保留窗口或卷级一致性快照执行并列入恢复演练。
  - `CONTAINIX_TRUSTED_PROXIES` 或入口配置错误会破坏 Origin/CSRF/HSTS/限流键，或允许伪造客户端 IP；必须限制应用端口仅反代可达并在边缘剥离转发头。
  - HSTS `includeSubDomains` 对共享父域可能有副作用（本基线沿用安全基线，默认不 preload）；证书轮换/过期会导致全站不可用。
  - 密钥环丢失导致加密列不可恢复/审计锚点不可验证；密钥环与备份同处存放会放大泄露风险。
  - Trivy DB 离线副本/缓存膨胀与 BoltDB 单进程锁；DB 过期或缺失被误当“0 漏洞”的风险；扫描大镜像的磁盘/临时卷容量与超时；Trivy/Helm 版本漂移或供应链完整性。
  - Helm CLI 操作集群的权限/超时/网络中断导致 `unknown` 状态；非幂等写不重试；Agent 缺少 `tcp` 能力时写路径不可用。
  - 多副本限流非全局精确；日志采样可能遗漏常规访问记录（安全/错误不采样）；pprof 虽受令牌保护仍可能引入 CPU/内存负载。
  - 当前基线尚未实现：任何依赖这些配置/端点/工具/镜像约束的下游功能在对应 issue 完成前不可用。

## 11. 来源

以下官方文档/发布与源码于 2026-12-25 查阅/核对；版本升级须重新核对并记录。

- Helm `v4.3.3`（2026-12-06 发布）：https://github.com/helm/helm/releases/tag/v4.3.3 · 文档 https://helm.sh/docs/helm/helm/ 、 https://helm.sh/docs/helm/helm_version 、 https://helm.sh/docs/helm/helm_upgrade 、 https://helm.sh/docs/helm/helm_rollback 、 https://helm.sh/docs/helm/helm_uninstall ；退出/入口实现 `cmd/helm/helm.go`（`CommandError` 退出码，其余 `os.Exit(1)`）https://github.com/helm/helm/blob/v4.3.3/cmd/helm/helm.go ；版本输出 `pkg/cmd/version.go` https://github.com/helm/helm/blob/v4.3.3/pkg/cmd/version.go ；release Secret 编码 `pkg/storage/driver/util.go`/`secrets.go`（base64(gzip(JSON))）https://github.com/helm/helm/blob/v4.3.3/pkg/storage/driver/util.go ；许可证 Apache-2.0。
- Trivy `v0.77.0`（2026-12-01 发布）：https://github.com/aquasecurity/trivy/releases/tag/v0.77.0 · 文档 https://github.com/aquasecurity/trivy/tree/v0.77.0/docs/guide （CLI 选项 `.../references/configuration/cli/trivy_image.md`、`trivy_version.md`；离线/数据库/缓存 `.../advanced/air-gap.md`、`.../configuration/db.md`、`.../configuration/cache.md`；报告 `.../configuration/reporting.md`）· 源码/行为 https://github.com/aquasecurity/trivy/blob/v0.77.0/cmd/trivy/main.go 、 `pkg/commands/operation/operation.go`（`Exit`：`ExitCode != 0 && failedResults` 返回指定码，`ExitOnEOL` 类似）、`pkg/commands/artifact/run.go`、`pkg/types/report.go`、`pkg/types/version.go`、`pkg/commands/app.go`（`version -f json`）；`--exit-code 0` 使漏洞发现不改退出码，致命错误退出 1；离线标志 `--offline-scan`/`--skip-db-update`/`--skip-check-update`/`--skip-java-db-update`；遥测/版本检查 `--disable-telemetry`/`--skip-version-check`；本地缓存 BoltDB 单进程锁（官方 cache 文档）；许可证 Apache-2.0。
- 官方 Linux 发布二进制静态链接检查：2026-12-25 下载 Helm `helm-v4.3.3-linux-amd64.tar.gz` 与 Trivy `trivy_0.77.0_Linux-64bit.tar.gz`，`file` 报告 `statically linked`（仅核对构建约束，不改变发布/镜像实现边界）。
- Kubernetes 探针（2026-12-25 查阅）：https://kubernetes.io/docs/concepts/configuration/liveness-readiness-startup-probes/ （`httpGet` 2xx/3xx 成功；默认 `periodSeconds` 10s、`timeoutSeconds` 1s、`successThreshold` 1、`failureThreshold` 3、`initialDelaySeconds` 0） · https://kubernetes.io/docs/tasks/configure-pod-container/configure-liveness-readiness-startup-probes/ 。
- Prometheus 文本暴露格式/命名/指标化（2026-12-25 查阅）：https://prometheus.io/docs/instrumenting/exposition_formats/ （text/plain `version=0.0.4`、UTF-8、`\n`、标签转义、histogram） · https://prometheus.io/docs/practices/naming/ （命名空间/基础单位/`_total`/标签基数） · https://prometheus.io/docs/practices/instrumentation/ （低基数、histogram 跨实例聚合、计数器/gauge 选择、固定零值）。
- Go 1.27.5 标准库文档/源码（2026-12-25 本机 `go doc` 核对）：`net/http/pprof`（GET 路径、各 Handler、包副作用注册 DefaultServeMux 的风险与显式注册方式）、`crypto/tls`（`Config.MinVersion` 默认 1.2、最大 1.3、TLS 1.3 密码套件不可配置）、`log/slog`（`NewJSONHandler`）；https://pkg.go.dev/net/http/pprof · https://pkg.go.dev/crypto/tls · https://pkg.go.dev/log/slog 。
- HTTP/代理/安全：RFC 7239 Forwarded（`for`/`proto`/`host`、列表顺序与追加/移除规则）https://www.rfc-editor.org/rfc/rfc7239.html · RFC 6797 HSTS https://www.rfc-editor.org/rfc/rfc6797.html · RFC 8446 TLS 1.3 https://www.rfc-editor.org/rfc/rfc8446.html · WHATWG HTML SSE `Last-Event-ID`/`retry` https://html.spec.whatwg.org/multipage/server-sent-events.html · RFC 9110 HTTP https://www.rfc-editor.org/rfc/rfc9110.html ；X-Forwarded-* 为事实标准，受信解析约定见本文与 MDN https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-Forwarded-For 。
- SQLite（2026-12-25 查阅）：WAL 与网络文件系统/同主机共享内存限制 https://www.sqlite.org/wal.html · 在线备份 API（增量备份、并发写时重试、锁行为）https://www.sqlite.org/backup.html · `VACUUM INTO`（事务性紧凑副本、目标必须不存在/非活动事务）https://www.sqlite.org/lang_vacuum.html · PRAGMA https://www.sqlite.org/pragma.html 。
- PostgreSQL 18 文档（2026-12-25 查阅）：`pg_dump` 一致快照/`-Fc`/并行/压缩 https://www.postgresql.org/docs/18/app-pgdump.html · `pg_dumpall --globals-only` https://www.postgresql.org/docs/18/app-pg-dumpall.html · `pg_restore` https://www.postgresql.org/docs/18/app-pgrestore.html · `pg_basebackup`/WAL 方法 https://www.postgresql.org/docs/18/app-pgbasebackup.html · 连续归档与 PITR https://www.postgresql.org/docs/18/continuous-archiving.html · libpq service 文件 https://www.postgresql.org/docs/18/libpq-pgservice.html · `.pgpass`/`PGPASSFILE` 权限 https://www.postgresql.org/docs/18/libpq-pgpass.html 。
- Docker/镜像（2026-12-25 查阅）：多阶段构建 https://docs.docker.com/build/building/multi-stage/ · Dockerfile 参考（USER/HEALTHCHECK/COPY `--chown`/构建秘密）https://docs.docker.com/reference/dockerfile/ · Docker Engine 安全（非 root/最小能力）https://docs.docker.com/engine/security/ · Distroless `static`/`nonroot`、无 shell/包管理器 https://github.com/GoogleContainerTools/distroless 。
- 项目内规范与决策：[非功能能力决策表](./non-functional-decisions.md) 与 ADR 0006–0015、[认证、授权与安全基线](./security-baseline.md) 与 ADR 0016–0018、[API 契约规格](./api-contract.md) 与 ADR 0019、[Web UI 工程规范](./web-ui-conventions.md) 与 ADR 0020、[Agent 与隧道协议 v1](./agent-tunnel-protocol-v1.md) 与 ADR 0021/0022、[功能-页面-API 对齐矩阵](./feature-page-api-matrix.md)、[数据模型](../data-model.md)、[部署](../deployment.md)、[运维](../operations.md)。

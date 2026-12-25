# ADR 0023：部署拓扑、配置与可观测性基线

[English](../../en/adr/0023-deployment-config-observability-baseline.md)

> 状态：**草案（待评审）**

## 背景

[ADR 0006–0015](./README.md) 已决定单进程 SQLite、多副本 PostgreSQL、共享存储、内部转发、限流与任务队列语义；[ADR 0016–0018](./README.md) 固定了 Cookie/CSRF/Origin、可信代理与安全响应头；[ADR 0021/0022](./README.md) 固定了 Agent 隧道与运行时策略。但角色监听端口、worker 运维面、配置变量名/默认值/启动校验/秘密注入、`/health`/`/ready`/`/metrics`/pprof 的保护与字段约定、内置 TLS 与可信代理头解析链仍未汇总成可执行基线，下游 #38（配置与组合根）、#42（可观测性与中间件）、#103/#117（外挂工具适配）、#122（存储探测）和 #153/#154（镜像/部署资产）缺少统一输入。

## 决策

规范常量、配置表、日志/指标字段、端点分类、TLS/可信代理算法与下游验收映射见[部署、可观测性与外挂工具基线](../specs/deployment-observability-baseline.md)（草案，待评审）。本 ADR 固定以下决策：

- **拓扑与监听职责**：单进程默认 `ROLE=all` + SQLite + `CONTAINIX_ADDR=:8090`；多副本必须 PostgreSQL + `HA_ENABLED=true` + 显式非默认绝对共享 `STORAGE_DIR` + 内部令牌与 `api`/`all` 的 `INTERNAL_URL`。`ROLE=api`/`worker` 本身是 HA/多进程信号，要求 PostgreSQL、显式共享存储与密钥环；`HA_ENABLED=false` 且 `INTERNAL_URL`/`INTERNAL_TOKEN` 为空时仅允许单 `api` + 单 `worker` 单副本角色拆分（`/internal/*` 404、不内部转发），多副本必须 `HA_ENABLED=true` 且缺少令牌/`INTERNAL_URL` 时启动 fail-closed。`api`/`all` 在单端口提供用户、API、SSE/WS、Agent 隧道、`/internal/*`、探针与运维端点；`worker` 不提供用户入口，仅在 `CONTAINIX_WORKER_ADDR`（默认 `:8091`）提供 `/health`、`/ready`、`/metrics`、`/debug/pprof/*`，其余 404；`all` 不绑定 worker 端口。非法角色、SQLite 与任何 HA/多进程信号组合、缺内部令牌/共享路径/密钥环等启动 fail-closed 且不监听。
- **配置命名与注入**：服务端变量统一 `CONTAINIX_*`；仅四个服务端秘密变量（`DATABASE_URL`、`INTERNAL_TOKEN`、`METRICS_TOKEN`、`PPROF_TOKEN`）支持 `<VAR>_FILE`（同时设置非空即启动失败；文件读取上限 64 KiB、去单个尾换行、错误不回显值）；`CONTAINIX_TLS_KEY_FILE`/`CONTAINIX_KEYRING_FILE` 本身是显式文件路径；Agent 的 `AGENT_TOKEN`/`ENROLLMENT_TOKEN` 不派生 `_FILE`，凭据文件 `AGENT_CREDENTIAL_FILE` 0600 优先、与 token 同时设置时有效文件优先且文件非法绝不回退 token、首次入网前缺失仅在有 enrollment token 时允许；ENV-10 的 `AGENT_*` 不改名。约定默认值/校验：`CONTAINIX_ROLE=all`、`DB_DRIVER=sqlite`、`DATA_DIR=.tmp/data`、`STORAGE_DIR=<DATA_DIR>/storage`、`SHUTDOWN_TIMEOUT=30s`（1s..10m）、`EVENT_RETENTION=24h`（1h..7d）、`LOG_LEVEL=info`、`LOG_REQUEST_SAMPLE_RATE=1.0`、`METRICS_ENABLED=true`、`CONTAINIX_PPROF_ENABLED=false`、`TLS_ENABLED=false`、`TLS_MIN_VERSION=1.2`（1.2|1.3）、`SCAN_BACKEND=none`、`HELM_BIN=helm`、`TRIVY_BIN=trivy`、`HELM_TIMEOUT=5m`、`TRIVY_TIMEOUT=5m`、`TRIVY_OFFLINE=false`、`TRIVY_CACHE_DIR=<DATA_DIR>/trivy-cache`；`PUBLIC_ORIGIN` 可空（精确源校验，仅影响 Origin/Referer 不改有效 scheme）、`TRUSTED_PROXIES` 默认空（仅信任直连 `RemoteAddr`，CIDR 列表 ≤64 项）、`INTERNAL_URL` 可空且允许单个尾 `/` 归一化、`INTERNAL_TOKEN`/`METRICS_TOKEN`/`PPROF_TOKEN` 至少 32 字节；`METRICS_TOKEN` 为空时 `/metrics` 404，`PPROF_ENABLED=true` 无令牌启动失败；HA/多进程信号下 `CONTAINIX_KEYRING_FILE` 必填且启动校验共享游标签名密钥（v1 JSON 格式/主用次用退役/两阶段轮换见 [ADR 0025](./0025-crypto-suite-private-assembly-and-key-rotation.md) 与[密码套件、私有装配与密钥环规格](../specs/crypto-suite-and-keyring.md)，草案待评审）。完整表见规范 §3。
- **可观测性**：日志为 stdout `slog` JSON，固定 `time/level/msg/service/version/role` 与请求 `request_id`（UUIDv7，服务端生成、不信任客户端传入；内部转发校验令牌后透传合法请求 ID）；仅对常规成功访问 INFO 采样，安全失败/4xx/5xx/WARN/ERROR/审计永不采样；敏感字段强制打码/过滤、不记请求响应体与头、原始路径/查询串/堆栈/SQL/宿主路径。`/health` 为无依赖匿名存活检查（200 `ok`）；`/ready` 匿名检查数据库连通 + `STORAGE_DIR` 真实写探测（2s 超时/5s 缓存/排空立即 503）且不泄露内部细节；K8s readinessProbe `timeoutSeconds=5`（覆盖最坏 DB 2s + 写探测 2s 串行预算）。`/metrics` 使用 Prometheus 文本格式 `text/plain; version=0.0.4; charset=utf-8`，需 Bearer `CONTAINIX_METRICS_TOKEN`（未配置/禁用 404、错误 401），`containix_` 前缀、低基数固定标签、histogram 而非 summary、抓取不阻塞数据库；`/debug/pprof/*` 默认 404，启用需 ≥32 字节 `CONTAINIX_PPROF_TOKEN`、仅 GET、显式注册 handler（禁止空导入 `DefaultServeMux`）。**探针 RouteMeta 对齐**：API 契约 §3.7/§8.1 与 ADR 0019 已同步新增 `auth=ops_token`（仅用于 `/metrics` 与 `/debug/pprof/*`）、`operation_id` 对 `probe` 必填、固定 `probe.health.get`/`probe.ready.get`/`probe.metrics.get`/`probe.pprof.index.get` `id`/`operation_id`（`/health`/`/ready` 匿名 `public`，`/metrics`/pprof 为 `ops_token`）、唯一 `/debug/pprof/` 固定前缀模板（pprof 仅单一前缀 RouteMeta，覆盖索引、固定子路径与 handler 校验的命名 profile 白名单；`RouteMeta.Validate()` 拒绝其他末尾 `/` 或 catch-all 路由模板，不解析具体 profile 名称），以及 `ops_token` 认证失败纯文本 `401` + `WWW-Authenticate`（无 JSON 外壳）例外；探针不进入公开 OpenAPI/访问面，可执行映射在 `internal/opsbaseline`。审计（`audit_logs`/锚点，fail-closed）与运维日志/指标/探针职责分离，限流拒绝只记日志/指标不写审计。
- **TLS 与可信代理**：支持内置 TLS（`TLS_ENABLED=true` 加证书/密钥，主监听与 worker 运维监听均启用）或受信反代终止；最低 TLS 1.2 可配置 1.3，禁用 1.0/1.1，使用 Go 安全默认密码套件，v0.1.0 不引入 mTLS。仅当直连 peer 属于 `CONTAINIX_TRUSTED_PROXIES` 时才解析转发头；优先单一 `Forwarded`（RFC 7239，忽略 `by`），否则 `X-Forwarded-For/Proto/Host`；忽略 `X-Real-IP`/`X-Forwarded-Port`；客户端 IP 从右向左跳过受信 CIDR 求得，格式错误/冲突回退直连 peer/本地 scheme/`Host`（fail-closed）；仅用于阶段一 IP 限流键、HSTS/Secure 判定与同源校验，不进指标标签。HSTS 仅在有效 HTTPS 请求发送 `max-age=31536000; includeSubDomains`（默认不 preload）；有效 scheme 取决于内置 TLS 或受信代理 `proto=https`，仅设置 `CONTAINIX_PUBLIC_ORIGIN` 不改变有效 scheme（它只解决 Origin/Referer）。安全头/CSP/无 CORS/`no-store` 与安全基线及 ADR 0018/0020 完全一致。反代必须支持 WS Upgrade/透传凭据协议头/关闭缓冲/空闲 ≥60s/不限总时长，并阻断公网访问 `/internal/*`、`/metrics`、pprof。

## 备选方案

- 让 `worker` 复用用户主端口并仅按路径返回 404：会扩大误配置暴露面且难以为 worker 配置独立探针；采用专用运维监听 `:8091`，否决复用。
- 把秘密与令牌写入命令行参数或配置文件：进程列表/镜像层易泄露；采用环境 + `_FILE` 只读挂载并互斥校验，否决参数注入。
- `/metrics` 与 pprof 匿名或默认开启：指标/pProf 泄露拓扑与运行时数据并放大 DoS 面；采用默认 404/令牌保护/显式注册，否决匿名暴露。
- 直接信任 `X-Forwarded-*`/`X-Real-IP`：任意客户端可伪造 IP/scheme 绕过限流与同源校验；采用显式 CIDR 信任链 + 右向左解析 + 回退，否决盲信。
- 默认开启 TLS 1.0/1.1 或放宽 pprof/metrics 以“兼容旧客户端”：违背安全基线；维持最低 1.2/默认关闭，否决宽松默认。

## 后果

- #38 必须实现完整配置表、`_FILE`（仅四个服务端秘密）、启动校验矩阵、worker 监听与 `ROLE` 行为；#42 必须实现请求 ID、脱敏 slog、指标端点/保护、探针、pprof 保护、HSTS/安全头，并按 #43 注册固定探针 `RouteMeta`（`ops_token`、单一 `/debug/pprof/` 固定前缀 RouteMeta 与 handler 命名 profile 白名单、纯文本 401）；#43 实现 `RouteMeta` 校验与注册表；#122 实现写探测；#155 扩展运维手册。本 ADR 不声称这些已实现。
- #38 已将 `internal/config` 迁移至完整配置表与 fail-closed 校验，并新增 `internal/app` 组合根与按角色启动/停机、`.env.example`；#42 已落地请求 ID、脱敏 JSON 访问日志与采样、标准库实现的 Prometheus 指标登记/文本暴露（无新增外部依赖）、`/metrics` 与 pprof 保护、恢复、安全头/CSP/HSTS/CORS、可信代理/IP 解析、请求体上限、Origin 校验基础、`/health` 与依赖注入式 `/ready` 真实数据库/`STORAGE_DIR` 写探测（2s 超时/5s 缓存/排空立即 503；未注入 Store 时保持 503 不假就绪），组合根支持注入 `store.DB`；#43 已接入 `RouteMeta` 注册表、固定网关顺序、探针/首页/版本/访问面路由与 `/api/v1/access-surface`（认证/授权/限流/CSRF/审计实现未注入时 fail-closed），#122 继续共享存储路径判定。
- 运维需正确配置 `CONTAINIX_TRUSTED_PROXIES`、`CONTAINIX_PUBLIC_ORIGIN` 与入口剥离转发头，否则 Origin/CSRF/HSTS/限流会 fail-closed 或不可靠；仅部署 `api` 而无 `worker`/`all` 不会执行任务/维护。
- 可执行基线常量与端点表位于 `internal/opsbaseline`（纯 Go 测试，随 `mise run verify` 运行）；不包含运行时实现。下游验收映射与未决项见规范 §9/§10。

## 来源

- 规范与项目内决策：[部署、可观测性与外挂工具基线](../specs/deployment-observability-baseline.md)、[非功能能力决策表](../specs/non-functional-decisions.md)、[认证、授权与安全基线](../specs/security-baseline.md)、[API 契约规格](../specs/api-contract.md)、[Web UI 工程规范](../specs/web-ui-conventions.md)、[Agent 与隧道协议 v1](../specs/agent-tunnel-protocol-v1.md)、ADR 0006–0022。
- Go 1.27.5：`log/slog` https://pkg.go.dev/log/slog · `net/http/pprof` https://pkg.go.dev/net/http/pprof · `crypto/tls` https://pkg.go.dev/crypto/tls （2026-12-25 本机 `go doc` 核对）。
- Prometheus：文本暴露格式 https://prometheus.io/docs/instrumenting/exposition_formats/ · 命名 https://prometheus.io/docs/practices/naming/ · 指标化 https://prometheus.io/docs/practices/instrumentation/ （2026-12-25 查阅）。
- Kubernetes 探针：https://kubernetes.io/docs/concepts/configuration/liveness-readiness-startup-probes/ · https://kubernetes.io/docs/tasks/configure-pod-container/configure-liveness-readiness-startup-probes/ （2026-12-25 查阅）。
- RFC 7239 Forwarded：https://www.rfc-editor.org/rfc/rfc7239.html · RFC 6797 HSTS：https://www.rfc-editor.org/rfc/rfc6797.html · RFC 8446 TLS 1.3：https://www.rfc-editor.org/rfc/rfc8446.html · RFC 9110 HTTP：https://www.rfc-editor.org/rfc/rfc9110.html · WHATWG SSE：https://html.spec.whatwg.org/multipage/server-sent-events.html 。
- Docker/Distroless：多阶段构建 https://docs.docker.com/build/building/multi-stage/ · Dockerfile 参考 https://docs.docker.com/reference/dockerfile/ · Distroless https://github.com/GoogleContainerTools/distroless 。

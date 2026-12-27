# 运维

[English](../en/operations.md)

> 状态：**基线草案（待评审）**。完整端点语义、配置表、备份步骤、RPO/RTO 与下游验收见[部署、可观测性与外挂工具基线](./specs/deployment-observability-baseline.md)与 [ADR 0023/0024](./adr/README.md)。#38 已落地按角色启动、配置 fail-closed 与最小探针/保护骨架；#40 已落地 `internal/store` 双方言 Store、SQLite WAL/PRAGMA/锁与 schema 初始化/指纹；#41 已落地 CryptoSuite 标准 provider、v1 信封、密钥环加载/校验/状态迁移、双读单写 CAS 重加密引擎与 `internal/store` 双方言适配，并在启动构造标准套件（无密钥单进程仍可启动，写操作 fail-closed）；#42 已落地请求 ID、脱敏 JSON 访问日志与采样、标准库 Prometheus 指标与 `/metrics` 保护、安全头/CSP/HSTS/CORS、恢复、可信代理/IP 解析、请求体上限、`/health`、pprof 保护与 `/ready` 真实探测（组合根可注入 `store.DB`：检查数据库连通性并执行 `STORAGE_DIR` 写探测，2s 超时/5s 缓存/排空立即 503；未注入 Store 时保持 503 不假就绪）；#44 已落地事务 outbox/事件总线、选主/副本心跳与任务 worker 底座并接入 `RunFromEnv`/`NewWithStore` 组合根（见 [ADR 0027](./adr/0027-outbox-events-and-worker-runtime.md)）；#69 已落地 `internal/storage` 文件存储与路径安全基础（固定子目录布局/相对对象键/原子无覆盖写入/Linux/macOS 符号链接与 TOCTOU 防护（其他平台弱回退）/受控读取/图片上传校验，`/ready` 写探测复用 `storage.ProbeDir`）；#122 继续共享存储路径判定；其余运行时/镜像实现（#103/#117/#122/#153/#154/#156/#155）落地前，下列能力仅部分存在或尚未实现。

## 健康与可观测性

- `/health`：匿名 `GET` 存活检查，仅确认进程 HTTP 服务可响应，不检查数据库/`STORAGE_DIR`/leader/外部工具，成功 `200 ok\n`。K8s `livenessProbe`/`startupProbe` 使用 `/health`。
- `/ready`：匿名 `GET` 就绪检查（#42 实现），检查真实依赖——数据库连通（2s 超时）与 `STORAGE_DIR` 写探测（写唯一临时文件→fsync→读回校验→删除，超时 2s，结果缓存 5s），并在排空/启动未完成时返回 503；未注入 Store 时保持 503 不假就绪；失败返回 `503 not ready\n` 且不泄露内部路径、SQL 或主机名。`worker` 在 `CONTAINIX_WORKER_ADDR`（默认 `:8091`）提供相同探针。就绪失败只摘流不重启容器；leader 租约丢失不使 `/ready` 失败，但应告警。
- `/metrics`：Prometheus 文本格式（`text/plain; version=0.0.4; charset=utf-8`），RouteMeta `auth=ops_token`（`probe.metrics.get`/`getMetrics`；已由 #43 按固定元数据注册），受保护：仅当 `CONTAINIX_METRICS_ENABLED=true` 且配置 ≥32 字节 `CONTAINIX_METRICS_TOKEN`（或 `_FILE`）时提供，要求 `Authorization: Bearer <token>`（常量时间比较）；未配置/禁用返回 404，令牌缺失/错误返回纯文本 401 + `WWW-Authenticate: Bearer realm="containix"`（API JSON 外壳显式例外，仍带 `X-Request-Id`/安全头/`no-store`）。应用只导本副本本地指标（#42 以纯 Go 标准库实现登记/文本暴露，无新增依赖），低基数固定标签（禁止 IP/用户/请求 ID/原始路径进标签），使用 histogram 而非 summary，抓取不执行阻塞数据库查询。指标前缀 `containix_`，最低基线清单见基线规格 §4.3。
- `/debug/pprof/*`：默认关闭返回 404；启用（`CONTAINIX_PPROF_ENABLED=true`）必须配置 ≥32 字节 `CONTAINIX_PPROF_TOKEN`（缺失启动失败），仅 `GET` + Bearer 认证（`auth=ops_token`，固定单一前缀 RouteMeta `probe.pprof.index.get`/`getPprofIndex`；`/debug/pprof/` 为唯一固定前缀模板，覆盖索引、固定子路径与 handler 校验的命名 profile 白名单，未知 profile 返回 404），缺失/错误令牌纯文本 401 + `WWW-Authenticate`（不套 JSON 外壳），仅在运维面暴露，禁止空导入挂到 `DefaultServeMux`；仅在受控内网/NetworkPolicy 下临时启用。
- 日志为 stdout `slog` JSON（#42 中间件实现脱敏访问日志），带 `request_id`（服务端生成 UUIDv7，外部传入被忽略并覆盖；内部转发令牌校验后仅接受合法 UUIDv7 透传）、`service`/`version`/`role` 与请求字段（`route_id`/路由模板而非原始路径）；仅常规成功访问 INFO 可采样（`CONTAINIX_LOG_REQUEST_SAMPLE_RATE`），WARN/ERROR/4xx/5xx/安全失败/慢请求/panic 永不采样；探针/指标/pprof/静态成功不写常规 INFO 日志；敏感值强制打码，不记请求响应体、认证/Cookie/内部令牌头、原始查询串、堆栈、SQL、宿主绝对路径。审计日志（`audit_logs` + 锚点，fail-closed）与运维日志/指标职责分离；限流拒绝只写聚合日志/指标，不写审计。
- 所有端点（含错误/探针/指标/pprof/流）带安全头与 `Cache-Control: no-store`，无 CORS 允许头；仅有效 HTTPS 请求带 HSTS `max-age=31536000; includeSubDomains`（默认不 preload）。SSE/WS 每 15s 心跳、最迟 30s 按数据库事实重校验权限，失效先发 `reset` 或以 `4401/4403/4408` 关闭。

## TLS、可信代理与反向代理

- TLS 由内置 TLS（`CONTAINIX_TLS_ENABLED=true` + 证书/私钥文件，主监听与 worker 运维监听均启用，最低 TLS 1.2、可设 1.3）或受信反代终止；应用不提供公网明文端口，HTTP→HTTPS 跳转由反代负责。
- 仅当直连 peer 属于 `CONTAINIX_TRUSTED_PROXIES` 时解析 `Forwarded`（优先）或 `X-Forwarded-For/Proto/Host`，忽略 `X-Real-IP`/`X-Forwarded-Port`；客户端 IP 从右到左跳过受信 CIDR，格式错误/冲突回退直连 peer/本地 scheme/Host（fail-closed）。入口必须在边缘剥离/覆盖客户端转发头并阻断公网访问 `/internal/*`、`/metrics`、`/debug/pprof/*`；反代必须支持 WebSocket Upgrade、透传 `Authorization`/`Sec-WebSocket-Protocol`、关闭缓冲、空闲 ≥60s 且不限总时长。生产/HA 设置 `CONTAINIX_PUBLIC_ORIGIN` 与反代 CIDR：`PUBLIC_ORIGIN` 仅解决 Origin/Referer 期望源，不改变有效 scheme；HSTS/Secure Cookie 依赖内置 TLS 或受信代理 `proto=https`，否则不启用或不可靠。
- 反代与 Agent 隧道契约见 [ADR 0021](./adr/0021-agent-tunnel-protocol-v1.md)；证书/私钥仅只读挂载，轮换后滚动重启。

## 存储与备份

- `DATA_DIR` 必须本地文件系统；SQLite WAL 不支持网络文件系统，禁止多进程共享同一数据目录（`containix.lock` fail-closed）。默认 `STORAGE_DIR=<DATA_DIR>/storage`；多副本必须显式绝对路径且不得与默认同路径，并挂载所有副本可见共享卷（如 NFS/PVC RWX）；进程内只能做写探测，无法验证共享性，依赖部署规范、存储告警与恢复演练。
- `STORAGE_DIR` 子目录布局（`avatars/`、`branding/`、`login-background/`、`audit-exports/`）与严格相对对象键（`子目录/UUIDv7.扩展名`）由 `internal/storage` 管理（#69）：目录 `0750`/文件 `0640`；原子写入（同目录临时文件→fsync→无覆盖发布→目录 fsync）失败/取消自动清理，既有键不覆盖；Linux 优先 `openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)`、macOS 使用逐级 `openat+O_NOFOLLOW`；Linux/macOS 写入/删除经根目录 fd 执行，最终文件以 `O_NONBLOCK` 打开并 `fstat` 拒绝 FIFO/设备等非普通文件，拒绝任一级符号链接/TOCTOU；`os.OpenRoot` 仅作额外根包含/词法防线（会跟随根内符号链接，不能单独依赖）；非 Linux/macOS 平台仅为 `os.Root`+逐组件 `Lstat` 的编译兼容弱回退（不保证消除 TOCTOU）；错误不含宿主路径；`/ready` 写探测复用 `storage.ProbeDir`。数据库事务提交失败后服务层应尽力调用 `Delete` 清理孤儿文件。
- SQLite 形态：
  - 在线备份（推荐，无需停服）：在可访问本地 `DATA_DIR` 且安装 `sqlite3` 的维护容器执行 `sqlite3 /data/containix.db ".backup '/backup/containix-<ts>.db'"`（或 `VACUUM INTO`），校验 `PRAGMA integrity_check` 为 `ok`、计算 SHA-256；`STORAGE_DIR` 必须与数据库快照成对一致备份（静默暂停写入/删除/GC 的窗口内成对快照，或不可变/版本化存储且删除/GC 保留窗口大于备份时间差 Δ，或卷级一致性快照/双写暂停）。**仅先数据库后存储不能防止删除/覆盖/GC 导致恢复引用缺失。**
  - 冷备份：SIGTERM 优雅停机确认退出后复制整个 `DATA_DIR`（含 `-wal`/`-shm`）与 `STORAGE_DIR`；不能只复制运行中的 `.db` 文件。
  - 恢复：停服并确认无进程占用；在线单文件快照恢复必须删除旧 `containix.db-wal`/`-shm` 后再替换 `containix.db`；整目录冷备份整目录替换；先恢复 `STORAGE_DIR` 再启动；`PRAGMA integrity_check` 通过且 `/health`、`/ready`（写探测）、登录/加密列解密正常。
- PostgreSQL 形态：应用不自动备份。使用原生逻辑备份（`pg_dump -Fc` + `pg_dumpall --globals-only`，`pg_restore` 恢复）或物理备份+WAL 归档/PITR（`pg_basebackup` + 持续归档，验证基线 PostgreSQL 18）；客户端主版本不得低于服务器（`pg_dump` 不能转储更高主版本服务器）；备份/恢复**不得把 DSN/口令放入命令行参数**，使用 0600 libpq service file（`PGSERVICEFILE`/`PGSERVICE`）与 `.pgpass`（`PGPASSFILE`）或受控文件/净化环境变量，命令行只出现非秘密 service 名；HA 副本不是备份。恢复时停写入/维护窗口，校验 `schema_meta`、`/ready`、密钥环与共享存储，并验证数据库引用的 `STORAGE_DIR` 对象键无缺失。
- 密钥环 `CONTAINIX_KEYRING_FILE`：v1 JSON 只读文件，格式/状态（主用/次用/退役）与启动校验见[密码套件、私有装配与密钥环规格](./specs/crypto-suite-and-keyring.md)与 ADR 0025（草案，待评审）；必须单独加密离线备份并保留所有历史 `key_id` 与材料（含次用密钥与锚点验证密钥），不与数据库/存储备份混放；丢失将导致加密列（TOTP、kubeconfig、入网/仓库/通知/转发凭据等）永久不可解密与审计锚点不可验证。轮换按两阶段滚动重启（先以 `secondary` 分发新密钥到全部副本，再提升 `primary`、旧密钥降 `secondary`，需要时执行 `Rotator` 双读单写 CAS 重加密，确认无引用且保留期结束后退役）并再次备份完整密钥环；无热加载。#41 已落地只读加载/校验、状态迁移辅助、`Rotator` 引擎与 `internal/store` 双方言适配（运维入口/调度由 #155 落地）。
- 参考 RPO/RTO（运维目标非应用保证）：SQLite ≤1h/≤30m（异地 ≤24h）；PostgreSQL 逻辑 ≤24h/≤1h；物理+PITR 秒–分钟/≤30m。恢复演练必须验证成对恢复后的 `STORAGE_DIR` 无缺失引用（数据库引用文件全部存在/可读、`/ready` 写探测与公开读取正常）；定期监控备份成功率/新鲜度、Trivy DB 新鲜度、存储容量与写探测；详见基线规格 §7。

## 租约、排空与故障转移

- 副本收到 SIGINT/SIGTERM 后进入排空：1s 内标记 `draining`、停止新连接/新内部转发、释放 leader/Agent 租约、停止认领新任务、关闭 SSE/WS/日志等长连接；等待非隧道在途请求与 worker 任务至 `CONTAINIX_SHUTDOWN_TIMEOUT`（默认 30s，范围 1s..10m），到期强制取消退出；数据库不可用时本地关闭并依赖 TTL 过期。
- 异常退出后依赖心跳与租约 TTL 自动接管：leader 约 30s、Agent 归属约 30s、任务约 60s；SSE 客户端按游标重连续传，收到 `reset` 时刷新快照。
- Agent 隧道断开/重连、节点凭据轮换/吊销与内部转发错误语义见 [Agent 与隧道协议 v1](./specs/agent-tunnel-protocol-v1.md)（草案，待评审）；排空通过 `drain` 控制消息通知 Agent 并以 `1001` 关闭，释放租约后 Agent 以抖动退避重连健康副本。
- 需要后台任务与单例维护时至少运行一个 `worker` 或 `all` 副本；仅 `api` 部署不执行任务/维护。

## 后台运行时（outbox、leader 与 worker，#44）

- 组合根：`RunFromEnv` 在监听前打开并初始化 Store（SQLite 使用配置锁交接，PostgreSQL 连接失败/指纹不一致 fail-closed）；`NewWithStore`/`RunFromEnv` 按 `ROLE` 装配运行时，`api` 仅运行 outbox 监听/分发与 PG 副本登记（不认领任务、不参选 leader），`worker`/`all` 运行任务与单例维护。
- 事件 outbox：领域事务通过 `Outbox.Begin`/`AppendTx` 与 outbox 行同事务写入，提交前不应调用广播接口；提交成功后尽力 `pg_notify('containix_events','<seq>')`（PG）或进程内广播（SQLite）；PG 每副本专用 LISTEN 连接按 1s..30s 退避重连并保留 2s 轮询兜底，SQLite 亦保留 2s 安全轮询（覆盖原始事务提交漏调 `NotifyAfterCommit`），分发器读取失败按 100ms 短退避重试，通知丢失只影响延迟。`CONTAINIX_EVENT_RETENTION`（默认 24h，1h..7d）控制保留；leader 每分钟（首次上任立即）清理过期事件并单调推进 `event_outbox_state.pruned_through_seq` 连续前缀水位；过期游标由 SSE 层触发 `reset`（#82）。PG 上含 outbox 写入的事务通过事务级 advisory lock 串行化提交，调用约定为先业务写入后写 outbox、保持短事务且不得在持有该锁时执行长耗时外部调用；数据库返回可重试冲突/死锁（如 `40P01`）时调用方应回滚并重试整个事务。
- 选主与副本：PG 使用 `leader_leases`（默认租约 `maintenance`、TTL 30s、续约 10s、非持有者 1s 重试），仅 `worker`/`all` 且 `replicas` 心跳存活（5s 心跳、15s 失联、`state=active`）的副本参选；无 leader 时清理/回收/封锚等单例维护暂停并应告警（`containix_leader_lease_held`/`containix_leader_lease_term` 指标与 `leader.*` 日志）；失锁/资格失效/停机时立即清零本副本 leader 状态与指标并取消维护 ctx、按条件释放租约（即使旧维护任务阻塞也不延后 `IsLeader()` 门控），随后再等待维护任务退出。PG 上所有角色登记 `replicas`（`role`/`internal_url`/`draining`/`left`），leader 每 10s 回收失联副本为 `left`；心跳遇 `ErrReplicaGone`（如被回收为 `left`）会自动 `Rejoin` 恢复 active 自愈并在失败时告警。SQLite 单进程为本地单实例 leader（不写 `leader_leases`/`replicas`），角色拆分/HA 配置启动 fail-closed。
- 任务与 worker：`tasks` 默认最多 3 次尝试（含首次），可重试失败按 2s 起指数 ×2 封顶 5m 再施加 ±20% 抖动回队（观测到的最大约 6m；可调参数在评审时确认）；永久错误直接 `failed`，运行中取消写 `cancel_requested` 并在心跳/检查点收敛为 `canceled`；处理器成功后结果落库遇数据库瞬时错误会有限重试，仍失败按可重试失败回队（不会把合法成功误记为永久 `invalid_result`）。worker 默认并发 4、认领轮询 500ms、租约 60s/心跳 20s；leader 每 10s 及上任时回收过期 `running`，SQLite worker 启动回收上一实例遗留 `running`（`worker_crash`）；终态任务默认保留 7 天（leader 每小时清理）。SIGINT/SIGTERM 立即停止认领并在 `CONTAINIX_SHUTDOWN_TIMEOUT` 内等待在途任务，预算内预留强制清理窗口，到期取消并并行在未达尝试上限时回队（`worker_shutdown`），否则 `failed`。
- 排障提示：`containix_tasks{state}` 仅反映本副本读取的 `queued`/`running` 数量；任务 `last_error` 与事件/任务负载写入前均脱敏且截断，不记录明文秘密；`worker.task_panic` 含脱敏堆栈。SSE 端点与事件授权过滤（#82）、审计/限流及具体业务任务处理器仍由下游 issue 实现。

## 外挂工具与离线运行

- Helm `4.3.3`、Trivy `0.77.0` 锁定在服务端镜像内；模块关闭（`modules.helm`/`modules.image_scan` 默认关闭）时路由认证前 404，不探测/不调用工具。版本不符/缺失/超时按不可用处理：Helm 写/预览返回 `503 SERVICE_UNAVAILABLE`，扫描失败不产出“0 漏洞”。`kubectl` 不内置，K8s 通过 Go 客户端/Agent `tcp` 中继；v0.1.0 不扫描 K8s/Helm。
- Trivy 离线：`CONTAINIX_TRIVY_OFFLINE=true` 禁止所有更新/遥测/版本检查（`--offline-scan --skip-db-update --skip-check-update --skip-java-db-update --disable-telemetry --skip-version-check`）。DB 需在联网环境用官方 `trivy-db` OCI 镜像或 `--download-db-only` 准备，再拷贝到**每个副本各自**的本地 `CONTAINIX_TRIVY_CACHE_DIR`（默认 `<DATA_DIR>/trivy-cache`）；Trivy 缓存为 BoltDB 单进程锁，禁止放共享 `STORAGE_DIR` 或跨副本并发共用。缺失 DB → 扫描失败 `SCAN_UNAVAILABLE`；DB 超过 `NextUpdate` → 允许扫描但标记 `db_stale`（不算新鲜，由扫描策略/覆盖率决定阻断）。
- Helm 写路径需要 Agent 声明 `tcp` 能力；否则返回 `503 HELM_AGENT_MODE_UNSUPPORTED` + `data.reason=agent_capability_missing`。离线环境使用内网 Chart 仓库镜像/预拉取归档；写后通过 K8s API 重读 release secret 复核，断线/超时不确定时记录 `verified=false`/`unknown` 且不自动重试。

## 镜像与发布

- 镜像多阶段构建、`CGO_ENABLED=0` 静态二进制、distroless/静态非 root（UID/GID `65532:65532`）、**无 Node/nginx/shell**；只读根文件系统，可写白名单仅 `CONTAINIX_DATA_DIR`、`CONTAINIX_STORAGE_DIR`、`/tmp` 与 Agent 凭据目录；禁止默认挂载 Docker socket、特权与提权能力。公开二进制不得包含国密/私有实现：`mise run crypto-check`、`mise run build` 与 Dockerfile 的 `tools/cryptocheck` 检查静态源码/构建配置与二进制 build info/依赖/字符串/符号；私有国密构建仅走 `containix_private_crypto` 私有叠加层，不进入公开镜像。
- 发布使用不可变 `vX.Y.Z` 标签 + digest、多架构 `linux/amd64`/`linux/arm64`、OCI 标签、SBOM（目标 CycloneDX JSON）、校验和与签名/来源证明（#156 落地），保留 Helm/Trivy/JS/CSS 等第三方许可声明并做脱敏检查（#157）。当前发布工作流尚未实现签名/SBOM/多架构摘要校验，不能声称已签名或已生成 SBOM。

## 限流

应用层限流为每副本本地内存令牌桶，重启清零且多副本总量近似放大；两阶段规则与档位见安全基线/ADR 0012，探针、`/metrics`、pprof、`/internal/*` 与 SSE/WS/日志流豁免；如需精确全局限额请在入口反向代理配置。超限返回 429 与 `Retry-After`，不写审计。

## 升级

v1.0.0 前不保证数据库兼容；初始 schema 变化时需重建数据。从 v1.0.0 起使用迁移机制与发布的升级说明。SQLite 单进程升级需停服窗口；多副本按副本排空滚动升级，TLS 证书/私钥、密钥环与外部工具版本变更按基线规格 §6/§7 执行。

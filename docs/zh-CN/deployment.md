# 部署

[English](../en/deployment.md)

> 状态：**基线草案（待评审）**。完整配置变量表、默认值、启动 fail-closed 矩阵、日志/指标/探针、TLS/可信代理算法、外挂工具与备份恢复约定见[部署、可观测性与外挂工具基线](./specs/deployment-observability-baseline.md)与 [ADR 0023/0024](./adr/README.md)；本文只列部署要点。#38 已落地配置加载、`.env.example`、角色组合根与 fail-closed；#40 已落地 `internal/store` 双方言驱动、SQLite WAL/PRAGMA/单连接/锁交接、PostgreSQL 连接池/超时、单初始 schema 初始化与结构指纹（默认尚未接线业务应用根）；#42 已落地请求 ID、脱敏 JSON 访问日志与采样、标准库 Prometheus 指标与 `/metrics` 保护、安全头/CSP/HSTS/CORS、恢复、可信代理/IP 解析、请求体上限、`/health`、pprof 保护与 `/ready` 真实数据库/`STORAGE_DIR` 写探测（组合根可注入 Store；未注入保持 503 不假就绪）；#69 已落地 `internal/storage`（`STORAGE_DIR` 子目录布局与相对对象键、原子无覆盖写入、Linux/macOS 符号链接/TOCTOU 路径安全（非 Linux/macOS 为弱回退）、受控读取与图片上传校验常量/工具，`/ready` 写探测复用 `storage.ProbeDir`）；`DATA_DIR` 本地/共享路径判定由 #122 继续，其余 #103/#117/#122/#153/#154/#155/#156/#157 落地前，运行时/镜像基线尚未全部实现。

## 交付物

- 服务端镜像：多阶段构建、`CGO_ENABLED=0` 静态 `containix` 二进制、内嵌 UI 资源、锁定版本的 Helm CLI `4.3.3` 与 Trivy CLI `0.77.0`（官方静态 Linux 二进制、校验和与许可证声明），以 distroless/静态非 root（UID/GID `65532:65532`）、只读根文件系统运行；不包含 Node、nginx 或 shell。当前 `Dockerfile` 为早期骨架（尚未内置 Helm/Trivy 且复制了两个二进制），由 #153 最终化。
- Agent 镜像与 Helm Chart：部署在被纳管节点；Agent 仅出站、不监听端口，凭据文件 0600（目录可写用于原子写入）。
- Compose 示例：`deploy/docker-compose.yml`；仅开发用 Postgres：`deploy/docker-compose.dev.yml`。当前示例为骨架，探针/Agent/只读根等由 #154 完善。

## 形态与端口

- 单进程默认形态：`CONTAINIX_ROLE=all` + SQLite + 本地 `CONTAINIX_DATA_DIR`（容器内建议 `/data`）+ 默认 `CONTAINIX_STORAGE_DIR=<DATA_DIR>/storage`，主端口 `CONTAINIX_ADDR=:8090` 提供页面、API、SSE/WS、Agent 隧道、`/internal/*`、探针与运维端点；不支持 HA。
- 多副本形态：PostgreSQL + `CONTAINIX_HA_ENABLED=true` + 至少两个服务端进程（例如两个 `api` 与一个 `worker`，或两个 `all`）+ 所有副本可见的共享 `CONTAINIX_STORAGE_DIR`（显式绝对路径且不得与默认 `<DATA_DIR>/storage` 同路径）+ 内部转发令牌 `CONTAINIX_INTERNAL_TOKEN` 与各 `api`/`all` 副本的 `CONTAINIX_INTERNAL_URL`。`api` 副本无需粘性会话。
- 角色端口职责：`api`/`all` 使用主端口 `:8090`；`worker` 不提供用户 HTTP 入口，仅在 `CONTAINIX_WORKER_ADDR`（默认 `:8091`）提供 `/health`、`/ready`、`/metrics`、`/debug/pprof/*`（默认关闭且受保护），其余路径 404。`ROLE=api`/`worker` 本身是多进程信号（需要 PostgreSQL、显式非默认绝对共享 `STORAGE_DIR` 与密钥环）；`HA_ENABLED=false` 且 `INTERNAL_URL`/`INTERNAL_TOKEN` 为空时仅允许单 `api` + 单 `worker` 单副本拆分（`/internal/*` 404，不内部转发），多副本必须 `HA_ENABLED=true` 并提供内部令牌/`INTERNAL_URL`。镜像 `EXPOSE 8090`；K8s 探针端口由 #154 按角色配置。
- 存在任何 HA/多进程信号时使用 SQLite、或在多副本下保留默认/相对 `STORAGE_DIR` 会启动 fail-closed；`STORAGE_DIR` 不得与默认 `<DATA_DIR>/storage` 同路径；`DATA_DIR` 必须使用本地卷（SQLite WAL 不支持网络文件系统）。`STORAGE_DIR` 应挂载共享卷（如 NFS/PVC RWX）。
- 后台任务与 leader 单例维护由 `worker`/`all` 角色承担；仅部署 `api` 时任务不会执行（属部署错误，应监控告警）。
- 多副本精确全局限流需在入口反向代理/网关配置；应用层限流为按副本本地令牌桶（见[非功能能力决策表](./specs/non-functional-decisions.md)与 [ADR 0012](./adr/0012-rate-limit-scope.md)）。

## TLS、反向代理与可信代理

- TLS 可在应用内置终止（`CONTAINIX_TLS_ENABLED=true` + `CONTAINIX_TLS_CERT_FILE`/`CONTAINIX_TLS_KEY_FILE`，最低 TLS 1.2 可通过 `CONTAINIX_TLS_MIN_VERSION` 设为 1.3，禁用 TLS 1.0/1.1），也可由受信外部反向代理终止；不提供公网明文监听，HTTP→HTTPS 跳转由反代承担。
- 应用默认设置 `__Host-` Secure Cookie（本地 `localhost` 开发例外）并假设外部 HTTPS。仅当直连 peer 属于 `CONTAINIX_TRUSTED_PROXIES`（逗号分隔 CIDR，默认空=不信任任何代理，仅用 `RemoteAddr`）时才解析 `Forwarded`（RFC 7239，优先）或 `X-Forwarded-For/Proto/Host`；忽略 `X-Real-IP`/`X-Forwarded-Port`。入口必须在边缘剥离/覆盖客户端自带转发头。生产/HA 请显式设置 `CONTAINIX_PUBLIC_ORIGIN=https://<公开源>`（解决 Origin/Referer 期望源，**不改变有效 scheme**）并把反代地址加入受信任列表；HSTS/Secure Cookie 依赖内置 TLS 或受信代理提供 `proto=https`，否则会不可靠或不启用。
- HSTS 仅在有效 HTTPS 请求（内置 TLS 或受信代理 `proto=https`）下发送 `max-age=31536000; includeSubDomains`（默认不 preload）。SSE/WS 代理需关闭响应缓冲并支持长连接；Agent 隧道（`/api/v1/agent/tunnel`）与用户 exec WebSocket 复用同一端口，反代必须支持 HTTP/1.1 WebSocket Upgrade、透传 `Authorization`/`Sec-WebSocket-Protocol`、关闭响应缓冲、空闲超时 ≥60s 且不限制连接总时长；公网反代必须阻断 `/internal/*`、`/metrics`、`/debug/pprof/*`。
- 生产 Agent 仅用 `wss://`（TLS 1.2+ 校验证书/主机名；明文仅回环开发）；v0.1.0 不要求 mTLS。TLS 可在反向代理或应用终止。安全头、CSP、无 CORS、缓存与 SSRF/上传/路径/脱敏策略见[安全基线](./specs/security-baseline.md)与 [ADR 0016–0018](./adr/README.md)；隧道协议与策略见 [Agent 与隧道协议 v1](./specs/agent-tunnel-protocol-v1.md) 与 [ADR 0021/0022](./adr/README.md)（草案，待评审）。

## 配置、可观测性与外挂工具

- 配置变量统一 `CONTAINIX_*`（Agent ENV-10 `AGENT_*` 由 ADR 0022 固定）；仅四个服务端秘密变量 `DATABASE_URL`/`INTERNAL_TOKEN`/`METRICS_TOKEN`/`PPROF_TOKEN` 支持派生 `_FILE` 只读注入（Agent token/enrollment 不派生 `_FILE`）；所有校验在监听前完成并 fail-closed，错误不输出秘密值。核心变量：`CONTAINIX_ROLE`、`CONTAINIX_DB_DRIVER`、`CONTAINIX_DATABASE_URL[_FILE]`、`CONTAINIX_DATA_DIR`、`CONTAINIX_STORAGE_DIR`、`CONTAINIX_HA_ENABLED`、`CONTAINIX_INTERNAL_URL`、`CONTAINIX_INTERNAL_TOKEN[_FILE]`、`CONTAINIX_PUBLIC_ORIGIN`、`CONTAINIX_TRUSTED_PROXIES`、`CONTAINIX_TLS_*`、`CONTAINIX_LOG_LEVEL`、`CONTAINIX_LOG_REQUEST_SAMPLE_RATE`、`CONTAINIX_METRICS_ENABLED`、`CONTAINIX_METRICS_TOKEN[_FILE]`、`CONTAINIX_PPROF_ENABLED`、`CONTAINIX_PPROF_TOKEN[_FILE]`、`CONTAINIX_KEYRING_FILE`、`CONTAINIX_SCAN_BACKEND`、`CONTAINIX_TRIVY_*`、`CONTAINIX_HELM_*`；完整表与分级示例见基线规格 §3，变量模板与默认值见仓库根 [.env.example](../../.env.example)。
- 探针：`/health` 匿名存活检查（不查依赖）；`/ready` 匿名检查真实数据库与 `STORAGE_DIR` 写探测（2s 超时/5s 缓存/排空立即 503，不泄露内部路径）；RouteMeta 固定为 `probe.health.get`/`probe.ready.get`（`surface=probe`、`auth=public`、`operation_id` 固定，不进入公开 OpenAPI）；`/metrics` 与 `/debug/pprof/*` 默认不匿名（`auth=ops_token`，指标需 ≥32 字节 `CONTAINIX_METRICS_TOKEN`，未配置返回 404；pprof 默认关闭，启用需 ≥32 字节 `CONTAINIX_PPROF_TOKEN`），认证失败为纯文本 401 + `WWW-Authenticate`（不套 JSON 外壳）；固定探针 RouteMeta（`probe.health.get`/`probe.ready.get`/`probe.metrics.get` 与 pprof 单一 `/debug/pprof/` 前缀 `probe.pprof.index.get`，命名 profile 白名单由 handler 校验）与 `/debug/pprof/` 唯一固定前缀模板例外见基线 §2.3.1 与 API 契约 §3.7/§8.1。结构化 JSON 日志与指标约定见基线 §4。
- 外挂工具：服务端镜像锁定 Helm `4.3.3` 与 Trivy `0.77.0`；`kubectl` 不内置（K8s 由 Go 客户端/Agent `tcp` 中继直连，kubeconfig 仅内联 `*-data`）。模块关闭时路由认证前 404 且不探测/不调用工具；Trivy 离线模式（`CONTAINIX_TRIVY_OFFLINE=true`）不联网，DB 必须预置到每副本本地 `CONTAINIX_TRIVY_CACHE_DIR`（不得共享/放 `STORAGE_DIR`），缺失失败、过期标记 `db_stale`，失败绝不产出“0 漏洞”。详见基线 §6。

## 备份、镜像与运维

- 备份恢复、RPO/RTO 与密钥环单独备份见[运维](./operations.md)与基线 §7；密钥环丢失将导致加密列不可恢复。生产多副本需配套 PostgreSQL 原生备份/PITR 与 `STORAGE_DIR` 成对备份。
- 密码与密钥环：默认公开构建只使用标准密码（AES-256-GCM v1 信封等），`CONTAINIX_KEYRING_FILE` 为只读 v1 JSON（主用/次用/退役，两阶段滚动重启轮换），详见[密码套件、私有装配与密钥环规格](./specs/crypto-suite-and-keyring.md)与 [ADR 0025](./adr/0025-crypto-suite-private-assembly-and-key-rotation.md)（草案，待评审）；公开仓库/二进制不含国密或私有实现，`mise run crypto-check`、`mise run build` 与 Dockerfile 的 `tools/cryptocheck` 检查二进制 build info/依赖/字符串/符号，私有构建仅经 `containix_private_crypto` 私有叠加层。
- 镜像以只读根运行，可写白名单仅 `DATA_DIR`、`STORAGE_DIR`、`/tmp` 与 Agent 凭据目录；发布使用不可变 `vX.Y.Z` 标签 + digest + 多架构 + SBOM/签名（#156 落地），保留第三方许可证声明并脱敏（#157）。
- 服务端单端口提供页面、API、SSE 与 WebSocket。健康检查、存储与备份见[运维文档](./operations.md)。

# 规格索引

[English](../../en/specs/README.md)

本索引将容纳行为清单与共享规格常量。产品级范围见[规格](../spec.md)，非功能决策记录在 [ADR](../adr/README.md)。

## 文档

- [功能-页面-API 对齐矩阵](./feature-page-api-matrix.md)（草案，待评审）— 全部目标能力的页面/路由、API 资源与权限、验收方式，以及 API/API Key 保留项、旧兼容字段和延期/移出项处置。
- [非功能能力决策表](./non-functional-decisions.md)（草案，待评审）— 多副本/HA、PostgreSQL 选主、SQLite fail-closed、outbox/LISTEN、SSE 游标、Agent 归属租约/内部转发/排空、限流范围、审计哈希链、共享存储与任务队列的默认值、失败语义、验收方式与测试位置。
- [认证、授权与安全基线](./security-baseline.md)（草案，待评审）— 令牌/口令/TOTP/会话/CSRF/API Key 格式与常量、权限目录与 6 个角色模板、访问面元数据与拒绝语义、break-glass、SSRF/上传/路径、CSP/安全头/缓存/CORS/脱敏与限流档位，映射到 ADR 0016–0018 与下游测试落点。
- [API 契约、错误模型与路由约定](./api-contract.md)（草案，待评审）— `/api/v1` 资源与版本约定、响应外壳、稳定错误码与 422 格式、分页/过滤/排序/字段选择、幂等/并发/批量、htmx 4 片段响应约定、OpenAPI 3.2.1 生成与校验门禁、路由注册表元数据与页面/API 共用 service 边界，映射到 ADR 0019 与下游测试落点。
- [Web UI 工程规范](./web-ui-conventions.md)（草案，待评审）— 页面/片段路由与无 locale 前缀策略、htmx 4 显式继承/morph/`<hx-partial>`/422/`HX-Trigger`/SSE 片段流、templ 分层与 Props、JS 交互岛与严格 CSP、内容哈希资源与 `go:embed`、设计 token/主题/白标注入边界（#121/#122/#123）、i18n 文案与缺键检查、WCAG 2.2 AA 与浏览器矩阵，映射到 ADR 0020 与下游 #45/#46/#58/#70/#147–#152 验收断言。
- [Agent 与隧道协议 v1](./agent-tunnel-protocol-v1.md)（草案，待评审）— Agent 仅出站单端口 WebSocket + yamux 隧道、子协议/关闭码/保活/重连退避、yamux 参数与官方默认值对照、控制面 JSON 消息 schema（注册/心跳/能力/排空/吊销/错误）、数据面流前导与虚拟 host dialer、Docker/K8s 反向代理与错误映射、节点文件通道、TCP 中继、用户 exec 统一帧协议（`containix.exec.binary.v1` + 旧文本兼容）、ENV-10 代理策略默认值与拒绝语义、`/internal/tunnel/{nodeId}/stream` 内部转发契约、错误/超时/重试矩阵与安全/脱敏边界，映射到 ADR 0021/0022、可执行规格测试 `internal/tunnel/protocol` 与下游 #75/#76/#77/#78/#81/#92/#114/#118/#142/#148/#151 验收断言。
- [部署、可观测性与外挂工具基线](./deployment-observability-baseline.md)（草案，待评审）— 角色/端口/路径与探针职责、`CONTAINIX_*` 配置变量/默认值/启动 fail-closed/秘密注入/分级示例、slog JSON 字段与脱敏/采样、Prometheus 指标命名/基数/保护/聚合、`/health`/`/ready`/pprof、内置 TLS/可信代理/客户端 IP 链与 HSTS/CSP 对齐、Helm `4.3.3`/Trivy `0.77.0`/kubectl 边界与离线策略、SQLite/PostgreSQL/共享存储/密钥环备份与 RPO/RTO、镜像多阶段/非 root/只读根/SBOM/签名，映射到 ADR 0023/0024、可执行基线 `internal/opsbaseline` 与下游 #38/#42/#103/#117/#122/#153/#154/#155/#156/#157 验收断言；其中 #38/#40/#41/#42 的可观测性与中间件实现及 `internal/metrics`/`internal/httpx`/`internal/server` 测试已落地；#43 已落地 `RouteMeta` 注册表、固定网关顺序、探针/首页/版本/访问面注册与 `/api/v1/access-surface`，业务领域路由仍由下游实现。
- [密码套件、私有装配与密钥环规格](./crypto-suite-and-keyring.md)（草案，待评审）— CryptoSuite 接口与能力边界（AEAD/随机源/哈希/HMAC/KDF/口令哈希/签名）、v1 信封 JSON（`v`/`alg`/`key_id`/`nonce`/`ciphertext`/`context`、AAD 与逐列上下文绑定、大小上限、严格解析、错误语义/常量时间/无隐式回退）、密钥环 JSON v1（多 `key_id`、`primary`/`secondary`/`retired`、用途/算法/材料校验、启动 fail-closed、仅文件来源）、默认构建标准密码（AES-256-GCM 等）与私有叠加层构建标签装配/依赖许可边界、两阶段轮换与双读单写 CAS 重加密、审计锚点/游标/各秘密字段与 Agent 凭据衔接、`tools/cryptocheck` 默认构建 no-SM 检查（规则/命令/通过失败语义/防误报例外），映射到 ADR 0025、`internal/crypto` 契约与 #41 标准实现/信封/密钥环/重加密引擎及 #49 Argon2id 口令哈希（业务字段、审计锚点/游标与私有构建仍由下游承接）与下游 #38/#41/#49/#51/#66/#76/#77/#104–#107/#118/#125–#137/#153/#156/#157 验收断言。

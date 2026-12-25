# 产品规格

[English](../en/spec.md)

Containix 通过单一控制面统一管理 Docker Standalone、Docker Swarm 与 Kubernetes。节点可直接连接（socket/TCP），也可通过仅出站的 Agent 隧道接入。

功能面基线（页面/路由、API 资源与权限、兼容与延期项处置）见[功能-页面-API 对齐矩阵](./specs/feature-page-api-matrix.md)（草案，待评审）。

## v0.1.0 范围

以旧实现的完整能力面为目标，从零重建。主要领域：

- 认证、用户、团队、角色、细粒度 RBAC 与多租户隔离
- 环境、节点、Agent、隧道、归属租约与事件流
- Docker 资源、Compose、standalone 部署 saga 与 Swarm Stacks
- Kubernetes 资源与 Helm；镜像扫描与部署阻断
- 审计、合规导出、企业身份（OIDC/LDAP/SAML/SCIM）、通知
- 节点文件访问、Agent 批量升级编排、团队配额与白标
- 服务端渲染 Web 界面，以及面向自动化与 API Key 的版本化 JSON API

## 非功能决策

多副本/HA、选主、SQLite fail-closed、outbox/LISTEN、SSE 游标、Agent 租约与内部转发、限流范围、审计哈希链、共享存储与任务队列的默认值、失败语义和验收方式见[非功能能力决策表](./specs/non-functional-decisions.md)（草案，待评审）与 [ADR 0006–0015](./adr/README.md)，不做隐式继承。

认证、会话与 API Key、授权判定链与权限目录、密码/TOTP/SSO 边界、break-glass、SSRF/上传/路径安全、CSP/安全头/缓存/CORS 与脱敏见[安全基线](./specs/security-baseline.md)（草案，待评审）与 [ADR 0016–0018](./adr/README.md)；限流档位与该基线一致。

API 版本化、响应外壳、错误模型与错误码、分页/过滤/字段选择、幂等/并发/批量、htmx 4 片段响应约定、OpenAPI 3.2.1 生成与校验门禁、路由注册表元数据与页面/API 共用 service 边界见[API 契约、错误模型与路由约定](./specs/api-contract.md)（草案，待评审）与 [ADR 0019](./adr/0019-api-contract-and-route-conventions.md)。

Web UI 工程规范（草案，待评审）固定页面/片段路由与无 locale 前缀、htmx 4 显式继承/422/片段/SSE 片段流、templ 分层与 handler 薄层、JS 交互岛与严格 CSP、内容哈希静态资源、主题/白标注入边界、i18n 文案与缺键检查、无障碍与浏览器支持矩阵，见[Web UI 工程规范](./specs/web-ui-conventions.md)与 [ADR 0020](./adr/0020-web-ui-engineering-conventions.md)。

Agent 与隧道协议 v1（草案，待评审）固定仅出站 Agent 单端口 WebSocket + yamux 隧道、关闭码/保活/重连退避、控制面 JSON 消息、数据面流前导与虚拟 host dialer、Docker/K8s 反向代理、节点文件通道、TCP 中继、用户 exec 统一帧协议、Agent 代理策略过滤、内部转发契约与安全/脱敏边界，见[Agent 与隧道协议 v1](./specs/agent-tunnel-protocol-v1.md)与 [ADR 0021](./adr/0021-agent-tunnel-protocol-v1.md)、[ADR 0022](./adr/0022-agent-runtime-policy-and-version-compatibility.md)，可执行常量/帧测试位于 `internal/tunnel/protocol`。

部署、可观测性与外挂工具基线（草案，待评审；ADR 0023/0024）固定角色/端口/探针、`CONTAINIX_*` 配置与启动 fail-closed、日志/指标/pprof 保护、TLS/可信代理与客户端 IP 链、Helm `4.3.3`/Trivy `0.77.0`/kubectl 边界与离线策略、备份恢复/密钥环、镜像静态/非 root/只读根/SBOM/签名约束，见[部署、可观测性与外挂工具基线](./specs/deployment-observability-baseline.md)，可执行常量/端点表位于 `internal/opsbaseline`；#38/#40/#41/#42/#43 已落地配置/Store/密码/可观测性、基础 HTTP 中间件与路由注册表/访问面核心，其余运行时代码与镜像（#103/#117/#122/#153/#154/#156/#157/#155 等）仍在补齐，尚未全部按该基线实现。

CryptoSuite 契约、私有实现装配、密钥环与轮换及默认构建 no-SM 检查（草案，待评审）见[密码套件、私有装配与密钥环规格](./specs/crypto-suite-and-keyring.md)与 [ADR 0025](./adr/0025-crypto-suite-private-assembly-and-key-rotation.md)；默认公开构建只使用标准密码（AES-256-GCM、HMAC-SHA256、SHA-256、Argon2id 等），公开仓库与二进制不得包含国密/私有实现，私有构建通过 `containix_private_crypto` 构建标签私有叠加层注入 provider，`mise run crypto-check` 与二进制检查纳入 verify/CI/镜像门禁。

v1.0.0 之前不承诺数据库迁移；发布文档会明确说明。

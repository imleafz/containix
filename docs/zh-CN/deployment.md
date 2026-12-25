# 部署

[English](../en/deployment.md)

## 交付物

- 服务端镜像：Go 静态二进制、内嵌 UI 资源、锁定版本的 Helm CLI 与扫描器入口。
- Agent 镜像与 Helm Chart：部署在被纳管节点。
- Compose 示例：`deploy/docker-compose.yml`；仅开发用 Postgres：`deploy/docker-compose.dev.yml`。

## 形态

- 单进程默认形态：`CONTAINIX_ROLE=all` + SQLite + 本地数据卷（含 `DATA_DIR` 与默认 `STORAGE_DIR=<DATA_DIR>/storage`），不支持 HA。
- 多副本形态：PostgreSQL + `CONTAINIX_HA_ENABLED=true` + 至少两个服务端进程（例如两个 `api` 副本与一个 `worker` 副本，或两个 `all` 副本）+ 所有副本可见的共享 `STORAGE_DIR`（显式绝对路径且不得与默认 `<DATA_DIR>/storage` 同路径）+ 内部转发令牌 `CONTAINIX_INTERNAL_TOKEN` 与各 `api`/`all` 副本的 `CONTAINIX_INTERNAL_URL`。`api` 副本无需粘性会话。
- 存在 HA/多进程信号时使用 SQLite、或在多副本下保留默认/相对 `STORAGE_DIR` 会启动 fail-closed。`STORAGE_DIR` 不得与默认 `<DATA_DIR>/storage` 同路径；`DATA_DIR` 使用本地卷。`STORAGE_DIR` 应挂载共享卷（如 NFS/PVC RWX）。
- 后台任务与 leader 单例维护由 `worker`/`all` 角色承担；仅部署 `api` 时任务不会执行。
- 多副本精确全局限流需在入口反向代理/网关配置；应用层限流为按副本本地令牌桶（见[非功能能力决策表](./specs/non-functional-decisions.md)与 [ADR 0012](./adr/0012-rate-limit-scope.md)）。

TLS 与反向代理由外部承担；应用默认设置 `__Host-` Secure Cookie（本地开发 `localhost` 例外）并假设外部 HTTPS；依赖客户端 IP、Origin 或转发协议头前必须配置可信代理 CIDR（变量名由 #36/#38 汇总，默认只信任直连 `RemoteAddr`），否则 Origin/CSRF、HSTS 与限流 IP 维度不可靠。HSTS 仅在可信 HTTPS 请求下发送。SSE/WS 代理需关闭响应缓冲并支持长连接；Agent 隧道（`/api/v1/agent/tunnel`）与用户 exec WebSocket 复用同一端口，反代必须支持 HTTP/1.1 WebSocket Upgrade、透传 `Authorization`/`Sec-WebSocket-Protocol`、关闭响应缓冲、空闲超时 ≥60s 且不限制连接总时长。生产 Agent 仅用 `wss://`（TLS 1.2+ 校验证书/主机名；明文仅回环开发）；TLS 可在反向代理或应用终止。SSRF、上传/路径、CSP/安全头/CORS 与日志脱敏策略见[安全基线](./specs/security-baseline.md)与 [ADR 0016–0018](./adr/README.md)；隧道协议与策略见[Agent 与隧道协议 v1](./specs/agent-tunnel-protocol-v1.md)与 ADR 0021/0022（草案，待评审）。

服务端单端口提供页面、API、SSE 与 WebSocket。健康检查、存储与备份见[运维文档](./operations.md)。

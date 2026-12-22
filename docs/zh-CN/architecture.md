# 系统架构

[English](../en/architecture.md)

## 形态

一个 Go 模块产出两个二进制：

- `containix`：服务端，角色为 `api`、`worker`、`all`；单端口提供页面、JSON API、SSE 与 WebSocket。
- `containix-agent`：仅出站的节点 Agent，把数据面流量反向代理到本地 daemon 或 apiserver。

运行镜像包含 Go 静态二进制与必要的外部工具（Helm、扫描器入口），不含 Node、Next.js 与 nginx。

## 请求链

认证 → 运营门控 → 授权 → handler/service → 审计 → 响应。授权每请求按数据库事实求值，token 不携带授权信息。

页面与 API 调用同一 service 层；HTML 路由必须在路由表中声明认证、权限、CSRF 与审计元数据。

## 状态与 HA

多副本行为由 Phase 1 ADR 逐项决定。当前倾向：SQLite 用于单进程，PostgreSQL 用于多副本；选主、outbox 与归属租约落在数据库层；需要跨进程原语的 SQLite 模式 fail-closed。

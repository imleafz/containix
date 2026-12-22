# 部署

[English](../en/deployment.md)

## 交付物

- 服务端镜像：Go 静态二进制、内嵌 UI 资源、锁定版本的 Helm CLI 与扫描器入口。
- Agent 镜像与 Helm Chart：部署在被纳管节点。
- Compose 示例：`deploy/docker-compose.yml`；仅开发用 Postgres：`deploy/docker-compose.dev.yml`。

## 形态

SQLite 是单进程形态，使用本地卷；PostgreSQL 支持多副本。TLS 与反向代理由外部承担；依赖客户端 IP 或安全 Cookie 前需配置可信代理头。

服务端单端口提供页面、API、SSE 与 WebSocket。健康检查、存储与备份见[运维文档](./operations.md)。

# 变更记录

[English](../en/changelog.md)

## 未发布

- 初始仓库骨架：Go 1.27 模块、服务端与 Agent 二进制、templ/htmx 资源构建、单初始 schema、mise 任务、CI/发布工作流与双语文档。
- 部署、可观测性与外挂工具基线（#36，草案待评审）：新增 ADR 0023/0024 与[部署、可观测性与外挂工具基线](./specs/deployment-observability-baseline.md)，固定角色/端口/探针、`CONTAINIX_*` 配置与秘密注入、slog 日志/Prometheus 指标/pprof 保护、TLS/可信代理与客户端 IP 链、Helm `4.3.3`/Trivy `0.77.0`/kubectl 边界与离线策略、SQLite/PostgreSQL/共享存储/密钥环备份恢复、镜像只读/非 root/SBOM/签名约束，并新增 `internal/opsbaseline` 可执行基线常量/端点测试；运行时实现由 #38/#42/#103/#117/#122/#153/#154/#155/#156/#157 承接。

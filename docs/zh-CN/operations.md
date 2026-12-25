# 运维

[English](../en/operations.md)

## 健康与可观测性

`/health` 与 `/ready` 无需认证；`/ready` 检查真实依赖（数据库与 `STORAGE_DIR` 写探测，缓存 5s），失败返回 503 且不泄露内部路径。结构化 JSON 日志包含请求 ID。Prometheus 指标端点受保护。

## 存储与备份

- SQLite 形态：停服后连同 WAL/锁文件复制整个数据目录；`DATA_DIR` 必须在本地文件系统。
- PostgreSQL 形态：使用原生备份工具，并同步备份共享 `STORAGE_DIR`。
- 多副本启用时 `STORAGE_DIR` 必须显式配置为非默认路径并对所有副本可见；进程内只能做写探测，无法验证共享性，由部署规范与存储告警保证。

## 租约、排空与故障转移

- 副本收到 SIGINT/SIGTERM 后进入排空：停止新连接与新转发、释放 leader/Agent 租约、关闭长连接、在 `CONTAINIX_SHUTDOWN_TIMEOUT`（默认 30s）内等待在途请求与 worker 任务，到期强制退出。
- 异常退出后依赖心跳与租约 TTL 自动接管：leader 约 30s、Agent 归属约 30s、任务约 60s；SSE 客户端按游标重连续传，收到 `reset` 时刷新快照。
- Agent 隧道断开/重连、节点凭据轮换/吊销与内部转发错误语义见 [Agent 与隧道协议 v1](./specs/agent-tunnel-protocol-v1.md)（草案，待评审）；排空通过 `drain` 控制消息通知 Agent 并以 `1001` 关闭，释放租约后 Agent 以抖动退避重连健康副本。
- 需要后台任务与单例维护时至少运行一个 `worker` 或 `all` 副本。

## 限流

应用层限流为每副本本地内存令牌桶，重启清零且多副本总量近似放大；如需精确全局限额请在入口反向代理配置。超限返回 429 与 `Retry-After`。

## 升级

v1.0.0 前不保证数据库兼容；初始 schema 变化时需重建数据。从 v1.0.0 起使用迁移机制与发布的升级说明。

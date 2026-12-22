# 运维

[English](../en/operations.md)

## 健康与可观测性

`/health` 与 `/ready` 无需认证；`/ready` 检查真实依赖。结构化 JSON 日志包含请求 ID。Prometheus 指标端点受保护。

## 存储与备份

SQLite 形态：停服后复制数据目录。PostgreSQL 形态：使用原生备份工具。多副本启用时共享文件存储必须对所有副本可见。

## 升级

v1.0.0 前不保证数据库兼容；初始 schema 变化时需重建数据。从 v1.0.0 起使用迁移机制与发布的升级说明。

# 门禁

[English](../../en/dev/gates.md)

## 合并前

`mise run verify` 执行格式检查、`go vet`、lint、单测与 `docs-check`。路径过滤后的 CI job 汇总到一个 `ci-ok` job，分支保护只要求这一项。

## Schema 一致性

SQLite 与 PostgreSQL 的 schema 在归一化后比对：表名、列族、索引、唯一约束与可空性。SQLite 测试使用临时文件库，不用 `:memory:`。

## 发布门禁

v1.0.0 或任何宣布为公开支持的版本前必须具备版本化迁移、升级测试与升级文档；缺失时发布工作流阻断该 tag。

# ADR 0002：Schema 与迁移策略

[English](../../en/adr/0002-schema-and-migration.md)

## 背景

项目处于实验阶段且从未部署，早期 schema 变更应足够轻量。

## 决策

v1.0.0 前每种方言只保留一份初始 DDL，无迁移链；schema 变更时重建开发数据。v1.0.0 或任何宣布为公开支持的版本前必须具备版本化迁移、升级测试与升级文档。

## 备选方案

从第一天维护迁移：因当前无用户且流程成本过高而否决。

## 后果

v1 前版本不能原地升级；缺失迁移门禁时发布工作流必须阻断相应 tag。

## 来源

https://www.sqlite.org/lang_ddl.html · https://www.postgresql.org/docs/current/ddl.html

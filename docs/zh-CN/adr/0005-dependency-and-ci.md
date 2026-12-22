# ADR 0005：依赖与 CI 策略

[English](../../en/adr/0005-dependency-and-ci.md)

## 背景

用户希望依赖尽量追新、CI 快且不重复下载。

## 决策

mise 锁定工具版本与任务；npm、Go 模块、Actions 与基础镜像锁定在 lockfile 中，由 Renovate 更新。CI 使用路径过滤、按 lockfile 设缓存、job 间传递 artifact，并以单一 `ci-ok` 作为必需检查。

## 备选方案

全面使用浮动 tag：因构建必须可复现而否决。

## 后果

新增工具需同步更新 `mise.toml`、`mise.lock` 与工具索引；CI 配置变更由 actionlint 检查。

## 来源

https://mise.jdx.dev · https://docs.github.com/actions

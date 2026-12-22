# CI

[English](../../en/dev/ci.md)

工作流位于 `.github/workflows/`。所有 job 调用与本地相同的 `mise run` 任务。

- `ci.yml`：变更检测、Go 检查、Web 资源构建、文档检查、`ci-ok` 聚合 job。
- `release.yml`：tag 触发，多架构镜像、校验和与发布说明。
- `nightly.yml`：全量测试、依赖审计与漏洞检查。
- Renovate 分组更新 Go 模块、npm 包、mise 工具、Actions 与基础镜像。

缓存键基于 `mise.lock`、`go.sum`、`pnpm-lock.yaml` 与 Chrome 版本；构建产物通过 artifact 在 job 间传递，避免重复编译。

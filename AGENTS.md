# Containix 开发指南

> 本文是 agent 的入口：**索引 + 硬约束**。事实源在代码、`mise.toml`、schema 与官方文档中，不在本文复制。

## 事实源索引

- 产品行为：[规格](./docs/zh-CN/spec.md) · [架构](./docs/zh-CN/architecture.md) · [数据模型](./docs/zh-CN/data-model.md)
- 协作流程：[工作流](./docs/zh-CN/dev/workflow.md) · [开发规范](./docs/zh-CN/dev/conventions.md) · [测试](./docs/zh-CN/dev/testing.md) · [门禁](./docs/zh-CN/dev/gates.md)
- CI 与发布：[CI](./docs/zh-CN/dev/ci.md) · [发布](./docs/zh-CN/dev/release.md)
- 工具与官方来源：[工具链](./docs/zh-CN/dev/tooling.md)
- 决策记录：[ADR 索引](./docs/zh-CN/adr/README.md) · [规格索引](./docs/zh-CN/specs/README.md)

## 硬约束

- GitHub 是 milestone / epic / issue / 依赖 / PR 的唯一事实源；需求先落文档，再实现。
- 一个 issue 一个新 worktree + 新会话；创建 worktree 前先拉本地 `main`。
- issue 间依赖只用 `blockedBy`；一个 PR 关闭一个 issue；提交遵循 Conventional Commits；合并前需审阅。
- 验收标准必须可验证，优先对应 `mise run` 任务；完成前执行 `mise run verify`，UI 变更还要做浏览器验证。
- 日志、截图、临时脚本与下载产物只放 `.tmp/`；`.openchamber/`、`.playwright*`、`.worktrees/`、`.mise/` 等工具目录永不入库。
- 文档变更必须在同一 PR 更新 `docs/en/` 与 `docs/zh-CN/` 的镜像文件、索引和语言切换链接，`mise run docs-check` 必须通过。
- 选型、API 用法、配置与 Actions 版本必须查官方文档或加载对应 skill，并在 ADR/PR 中记录版本与来源。
- 页面与 JSON API 共用 service 层，不允许只在一个入口实现授权或审计。
- v1.0.0 前只使用单初始 schema，无迁移；schema 变更重建开发数据。v1.0.0 或任何宣布为公开支持的版本前必须补齐迁移机制。
- 第三方许可证声明必须保留；本仓当前不设自有 LICENSE 文件，也不得带入其他仓的版权/许可文本。
- 首次公开推送前按[发布文档](./docs/zh-CN/dev/release.md)执行脱敏检查。

# 协作工作流

[English](../../en/dev/workflow.md)

GitHub 存事实；Agent 会话与 worktree 承载执行；`mise run` 任务承载可验证的完成。

## 流程

1. 在对话中收敛需求后写入规格，不允许需求只存在于对话。
2. 建立 milestone、epic 与 issue；使用原生 sub-issue 与 `blockedBy` 依赖。
3. 一个 issue 一个新 worktree + 新会话；创建 worktree 前先拉本地 `main`。
4. 开工前阅读 `AGENTS.md`、issue 正文与 epic 共享设计说明。
5. 执行 `mise run verify`；UI 变更需浏览器验证。长耗时检查委托后台子代理。
6. 一个 PR 关闭一个 issue，正文写 `Closes #<n>`；审阅后以 Conventional Commits 标题合并。

## 反模式

- 一个会话跨多个 issue；依赖只写在正文；验收标准不可执行。
- 一个 PR 关闭整条 epic；跳过文档或双语更新；临时文件落在 `.tmp/` 之外。

# Workflow

[简体中文](../../zh-CN/dev/workflow.md)

GitHub holds facts; agent sessions and worktrees hold execution; `mise run` tasks hold verifiable completion.

## Flow

1. Converge requirements in conversation, then write them into the spec. Nothing stays only in chat.
2. Create a milestone, epic and issues. Use native sub-issues and `blockedBy` dependencies.
3. One issue gets one new worktree and one new session. Pull local `main` before creating the worktree.
4. Read `AGENTS.md`, the issue and the epic's shared design notes before coding.
5. Run `mise run verify`; UI changes also need browser verification. Long-running checks are delegated to background agents.
6. One PR closes one issue using `Closes #<n>`. Merge after review with a Conventional Commit title.

## Anti-patterns

- A session spanning multiple issues; dependencies written only in prose; untestable acceptance criteria.
- A PR closing an entire epic; skipping docs or bilingual updates; leaving temporary files outside `.tmp/`.

# ADR 0005：依赖与 CI 策略

[English](../../en/adr/0005-dependency-and-ci.md)

## 背景

用户希望依赖尽量追新、CI 快且不重复下载。

## 决策

mise 锁定工具版本与任务；npm、Go 模块、Actions 与基础镜像锁定在 lockfile 中，由 Renovate 更新。CI 使用路径过滤、按 lockfile 设缓存、job 间传递 artifact，并以单一 `ci-ok` 作为必需检查。

- `changes` 输出 `go`/`web`/`docs`/`actions`/`e2e` 路径矩阵，未命中的 job 跳过。
- mise 下载缓存以 `mise.lock` 为键，Go 缓存以 `go.sum` 为键，pnpm store 以 `web/pnpm-lock.yaml` 为键；Actions 固定到已记录来源的最新稳定版本。
- `web` 上传 `web-assets` 供 `go` 复用，`go` 上传 `containix-binaries`；CI 与 nightly 提供 PostgreSQL service，E2E 在运行前校验预装 Chrome。
- `ci-ok` 要求 `changes` 成功且路径矩阵命中的 job 全部成功；仅未命中路径允许 `skipped`，`failure`/`cancelled`/必需 job 被跳过都会失败。
- nightly 运行 `govulncheck`（1.11.0）、依赖审计、race 测试与关键 E2E。

## 备选方案

全面使用浮动 tag：因构建必须可复现而否决。恢复 mise 安装目录缓存：因 mise 官方指出恢复的工具缓存不会被校验，改为缓存下载内容并按 `mise.lock` 校验。

## 后果

新增工具需同步更新 `mise.toml`、`mise.lock` 与工具索引；CI 配置变更由 actionlint 检查。

## 来源

https://mise.jdx.dev · https://mise.jdx.dev/continuous-integration.html · https://docs.github.com/actions · https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck · https://github.com/golang/vuln/releases/tag/v1.11.0

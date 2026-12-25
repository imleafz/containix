# Containix

[English](./README.md)

Containix 是一个私有化部署的容器与编排管理平台，通过单一控制面统一管理 Docker Standalone、Docker Swarm 与 Kubernetes。本仓库是基于 Go 1.27 与 htmx 4 的全新实现。

当前状态：v1.0.0 之前的实验性开发；v1.0.0 之前的版本不承诺数据库兼容性。

## 快速开始

```bash
mise install
mise run setup
mise run dev
```

常用任务：`mise run verify`、`mise run test-e2e`、`mise run image-build`。任务定义以 [mise.toml](./mise.toml) 为准。

服务端配置统一使用 `CONTAINIX_*` 环境变量；默认值、秘密 `_FILE` 变体与角色/HA fail-closed 规则见 [.env.example](./.env.example)。本地默认以 `CONTAINIX_ROLE=all` + SQLite 运行；未注入 Store 时 `/ready` 明确返回 503，注入后执行真实数据库与 `STORAGE_DIR` 写探测（#42；共享存储路径判定由 #122 继续）。

## 项目文档

- [英文文档索引](./docs/en/README.md)
- [中文文档索引](./docs/zh-CN/README.md)
- [语言选择页](./docs/README.md)

Web 界面由 templ 与 htmx 4 服务端渲染；`/` 当前提供系统总览与组件示例页，演示公共布局、locale/主题切换、CSRF、`hx-status:422` 校验片段、`<hx-partial>` 多区域更新与 `HX-Trigger` 约定（#45），业务页面由后续 issue 实现。同时提供版本化 JSON API 供自动化与 API Key 使用，两者共用同一 service 层。

测试基础设施（#47）位于 `internal/testutil`（假 Docker daemon、假 Kubernetes API server、假 Helm 运行器/可执行文件、测试密钥、SQLite/PostgreSQL 隔离）与 `e2e/harness_test.go`（统一 chromedp 启动器、夹具/种子与问题收集）；见[测试文档](./docs/zh-CN/dev/testing.md)与 [internal/testutil/README.md](./internal/testutil/README.md)。

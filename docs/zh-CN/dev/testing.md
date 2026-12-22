# 测试

[English](../../en/dev/testing.md)

| 层级 | 命令 | 说明 |
| --- | --- | --- |
| 单元 / 规格 | `mise run test` | 领域规则、授权矩阵、schema 辅助逻辑 |
| 双方言 | `mise run test` / `mise run db-up` | SQLite 临时文件库与 PostgreSQL |
| 集成 | `mise run test-integration` | 真实 Agent 与 Server 进程 |
| 关键 E2E | `mise run test-e2e` | 仅覆盖主工作流的 chromedp 测试 |
| 人工界面 | OpenChamber Web | 可选/边缘页面；截图放 `.tmp/` |
| 文档 | `mise run docs-check` | 双语镜像、链接与索引 |
| 总门禁 | `mise run verify` | 格式、静态检查、测试与文档 |

chromedp 使用本机已安装的 Chrome/Chromium；未设置 `CONTAINIX_E2E=1` 时跳过。可选界面检查刻意不进入 CI。

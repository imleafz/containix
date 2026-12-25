# 开发规范

[English](../../en/dev/conventions.md)

## Go

- Go 1.27，单模块，禁用 CGO；公开二进制不得包含国密实现。
- 优先标准库；引入外部依赖需落 ADR，记录官方文档与锁定版本。
- 公开代码不使用 `unsafe`；错误显式传递；秘密类型需要打码输出。
- service 层承载业务逻辑；HTTP handler 只负责绑定输入、调用 service 和渲染响应。
- 结构化日志使用 `slog` JSON 并带请求 ID；Prometheus 指标端点受保护。

## Web

- 使用 `templ` 组件与 htmx 4 片段；不引入前端数据仓库，也不做只返回 JSON 的页面接口。
- htmx 4 属性继承改为显式：父元素使用 `:inherited`。校验错误用 `hx-status:422` 返回片段。
- 多区域更新优先 `<hx-partial>` 或 `HX-Trigger`；仅在需要保留 DOM 状态时使用 morph。
- JS 仅用于少量交互岛；资源本地构建并内嵌，运行时不得访问 CDN。

细则（显式继承白名单、morph 边界、422 与 SSE 片段、templ 分层/Props、交互岛封闭清单与生命周期、资源内容哈希/嵌入/缓存、主题/白标注入边界、i18n 文案与缺键检查、WCAG 2.2 AA 与浏览器矩阵）见 [Web UI 工程规范](../specs/web-ui-conventions.md) 与 [ADR 0020](../adr/0020-web-ui-engineering-conventions.md)（草案，待评审）。

## 临时文件

日志、截图、一次性脚本与下载产物放 `.tmp/`。`.openchamber/`、`.playwright*`、`.worktrees/`、`.mise/` 属于本机工具目录，永不入库。

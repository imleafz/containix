# ADR 0001：Go 1.27 与 htmx 4 技术栈

[English](../../en/adr/0001-go-htmx-stack.md)

## 背景

新仓库从零开始。用户选择 Go 1.27 与 htmx 4，希望统一 Go 技术栈并采用服务端渲染界面。

## 决策

使用 Go 1.27、单 Go 模块、两个二进制（`containix`、`containix-agent`）、`templ` 组件、htmx 4 片段与 Tailwind CSS 4。运行镜像只含静态二进制与必要外部工具。

## 备选方案

保留 React SPA：因状态与接口面重复而否决。标准库 `html/template`：60 余个页面下类型化组件不足，故否决。

## 后果

开发者需遵循 templ 与 htmx 4 约定，尤其是显式属性继承与片段响应（Web UI 约定见 [Web UI 工程规范](../specs/web-ui-conventions.md) 与 [ADR 0020](./0020-web-ui-engineering-conventions.md)）。

## 来源

https://go.dev/doc/go1.27 · https://four.htmx.org/docs · https://templ.guide

# ADR 0003：Web 与 API 边界

[English](../../en/adr/0003-web-and-api.md)

## 背景

Web 界面采用服务端渲染，但产品包含 API Key 与自动化能力；删除 API 会丢失功能面。

## 决策

同时提供两个入口：Web 路由返回 HTML/htmx 片段并使用 Cookie 会话；版本化 JSON API 使用 API Key。两者共用 service 层、授权引擎与审计。API 契约由实现生成并在 CI 中检查。

## 备选方案

只做 Web：因 API Key 失去意义而否决。SPA 调 JSON API：因前端状态重复而否决。

## 后果

handler 必须保持薄层；两个入口的路由元数据都需声明权限（templ 分层与组件契约见 [Web UI 工程规范](../specs/web-ui-conventions.md) 与 [ADR 0020](./0020-web-ui-engineering-conventions.md)）。

## 来源

https://spec.openapis.org/oas/latest.html

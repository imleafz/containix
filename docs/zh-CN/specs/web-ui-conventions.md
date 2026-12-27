# Web UI 工程规范（草案）

[English](../../en/specs/web-ui-conventions.md)

> 状态：**草案，待评审**（issue #34）。本文是 #34 的可执行规范，不表示任何页面、组件、交互岛或构建管线已实现或已评审通过。决策与理由见 [ADR 0020](../adr/0020-web-ui-engineering-conventions.md)。
>
> 关系：产品范围见[产品规格](../spec.md)，系统结构见[系统架构](../architecture.md)，API 外壳/错误码/路由元数据与 htmx 响应总则见 [API 契约规格](./api-contract.md)（ADR 0019），CSP/缓存/安全头/脱敏见[安全基线](./security-baseline.md)（ADR 0016–0018），SSE 游标与重连见 [ADR 0010](../adr/0010-sse-cursor-and-reconnect.md) 与[非功能能力决策表](./non-functional-decisions.md) NF-05，功能面与页面路径见[功能-页面-API 对齐矩阵](./feature-page-api-matrix.md)。本文补充页面/片段 URL、htmx 4 细节、templ 分层、JS 岛、资源构建、设计 token/白标注入、i18n、无障碍与浏览器矩阵；与上述文档冲突时以已评审的契约/安全基线为准，并必须开 ADR 修订，不得静默偏离。

## 1. 范围、版本与核实结论

### 1.1 范围与边界

本文覆盖：

- htmx 4 显式属性继承（`:inherited`）、morph 使用边界、`<hx-partial>` 多区域更新、`HX-Trigger`、422 校验片段与 `hx-status:422`、`HX-Request-Type` 整页/片段、SSE JSON/HTML 片段流与 `HX-Redirect`/`HX-Location` 约束（与 [API 契约规格](./api-contract.md)第 6 节一致）。
- templ 组件库分层（primitive/layout/feature/page）、页面与片段组织、Props 规范、空态/错误态、i18n 接入、单测/浏览器测试方式，以及 handler 薄层与页面/API 共用 service 边界。
- JS 交互岛边界（xterm 终端、CodeMirror YAML、图表、上传、必要的 SSE/morph/焦点/主题辅助）、加载/生命周期/销毁/事件通信；禁止前端数据仓库与 CDN；CSP nonce、禁止内联脚本/事件处理器与 `style="..."` 属性。
- 静态资源构建（esbuild/Tailwind CSS 内容哈希 + `go:embed`）、清单、缓存与版本；设计系统 token、暗/亮主题、locale、白标品牌/登录定制的接口边界（不抢跑 #121/#122/#123 的实现）。
- i18n locale 选择/回退/URL 策略、文案文件格式与缺键/多余键检查。
- WCAG 2.2 AA 目标、键盘/焦点/`aria-live`/对比度/减少动效/表单错误关联、浏览器支持矩阵与渐进增强。
- 面向下游 issue 的验收断言与纯文档可验证清单。

不在本文范围：业务页面与功能实现（#45/#70/#147 等）、页面/API 业务规则与授权判定（#43/#57/#58/#60）、白标上传校验与共享存储实现（#121/#122）、具体构建脚本实现（#46）、E2E 夹具（#47/#151）。本文只固定契约，不新增运行时代码或测试。

### 1.2 锁定版本与核实方式

版本以 `mise.toml`、`web/package.json` 与 `web/pnpm-lock.yaml` 为准。2026-12-25 对以下版本通过官方文档与本地安装源码核实；未核实的行为不得写入模板或作为约定依据：

| 组件 | 锁定版本 | 本次核实依据 |
| --- | --- | --- |
| Go | 1.27.5 | `go version`；`mise.toml` |
| templ | 0.3.1118 | `templ version`；模块缓存源码 `runtime.go`/`fragment.go`/`flush.go`/`handler.go`/`scripttemplate.go`/`jsonscript.go`；官方 docs |
| htmx | 4.0.2 | `web/node_modules/htmx.org/dist/htmx.js` 与 `dist/ext/hx-sse.js`；four.htmx.org 文档与 reference |
| Tailwind CSS | 4.3.5 | `@tailwindcss/cli`/`tailwindcss` 本地 CLI 帮助与构建实测；tailwindcss.com 文档 |
| esbuild | 0.28.2 | 本地 CLI 帮助与打包实测；esbuild.github.io API 文档 |
| @xterm/xterm | 6.0.0 | 源码与 headless Chrome 严格 CSP 实测 |
| codemirror | 6.0.2（依赖 `@codemirror/view` 6.44.3、`style-mod` 4.1.5） | lockfile、本地源码 `EditorView.cspNonce` 与 `style-mod` |
| 浏览器验证基准 | 本机 Chrome 159.0.8154.113（headless） | 临时探针页面；仅作行为证据，不替代 #151 chromedp 套件 |

### 1.3 已核实的关键事实（不得凭记忆更改）

| 主题 | 核实结论 |
| --- | --- |
| htmx 4 属性继承 | `htmx.config.implicitInheritance` 默认 `false`；父元素属性必须以 `:inherited` 修饰才被子元素继承；子元素同名属性覆盖父值，`:append` 追加（不采用）。请求动词（`hx-get`/`hx-post`/`hx-put`/`hx-patch`/`hx-delete`/`hx-query`）、`hx-action`、`hx-trigger` 即使在 `implicitInheritance=true` 下也**永不隐式继承**，仍需父元素显式 `:inherited`；本规范禁止对它们使用继承。 |
| htmx 4 状态码与 `hx-status` | 默认 `noSwap` 为 `[204, 304]`，即 4xx/5xx 默认会交换响应体。`#handleStatusCodes` 按 `[完整状态码, 两位通配（如 `42x`）, 一位通配（如 `4xx`）]` 逐级循环；每一级内**先查 `noSwap` 再查 `hx-status` 并立即返回**。因此精确的 `hx-status:422` 在第一级（完整状态码）命中并返回，`noSwap: ["4xx"]` 不会使其失效；只有同级 `noSwap: ["422"]` 或同精度冲突（如 `hx-status:4xx` 与 `noSwap: ["4xx"]`）才由 `noSwap` 先胜出。`hx-status` 值可含 `swap`/`target`/`select`/`push`/`replace`/`transition`。 |
| `HX-Request-Type` | htmx 请求恒带 `HX-Request: true`；核心初始 `Accept: text/html`，加载 `hx-sse` 扩展后 `htmx_config_request` 为所有 htmx 请求追加 `, text/event-stream`（实际为 `text/html, text/event-stream`，官方 hx-sse 文档与 `dist/ext/hx-sse.js`）。`HX-Request-Type` 在最终 target 为 `document.body` 或存在 `hx-select` 时为 `full`，否则 `partial`。仅凭 `HX-Request` 不能区分整页/片段。 |
| `<hx-partial>` | 源码把 `<hx-*>` 标签转换为 `<template hx type="*">`；`<hx-partial>` 以 `hx-target` 或 `id` 选择目标、`hx-swap` 默认 `defaultSwap`；纯 partial 响应默认跳过主交换（`#processMainSwap` 的 `swapEmpty ?? !hasPartials`；显式 `swapEmpty:true` 可覆盖，本规范不依赖该覆盖）。htmx 4.0.2 不存在 `HX-Partial` 响应头。 |
| `HX-Trigger` | `#extractHxHeaders` 对所有响应提取 `HX-*`；`#handleHeadersAndMaybeReturnEarly` 在状态码处理前执行 `HX-Redirect`/`HX-Location`；`HX-Trigger` 在 `finally` 中只要存在即调用 `#handleTriggerHeader`，4xx/5xx 与提前返回同样执行；官方文档说明 3xx 不处理响应头并建议在 2xx 使用。故服务端只在 2xx 发送 `HX-Trigger`。JSON 值可为 `{"event": "scalar"}`（监听端 `detail.value`）或 `{"event": {"target": "#sel", ...}}`（监听端 detail 即该对象）；`target` 是选择器特殊键。 |
| `HX-Redirect`/`HX-Location` | 均在 `#handleHeadersAndMaybeReturnEarly` 中、状态码交换前处理：`HX-Redirect` 设置 `location.href`（整页）；`HX-Location` 解析路径/HCON/JSON 后调用 `htmx.ajax('GET', path, opts)`（默认 `push:'true'`）。业务跳转仅 2xx；唯一例外是未认证/会话失效 401 登录跳转按 §3.3/API 契约 6.4 携带 `HX-Redirect`；422 及其他错误不得携带 `HX-Redirect`/`HX-Location`（否则在状态码/`hx-status:422` 前被处理，破坏错误交换）。目标须为经 `return_to` 校验的同源相对路径。 |
| htmx 4 morph | 内置交换 `innerMorph`/`outerMorph`；配置默认 `morphIgnore: ["data-htmx-powered"]`、`morphSkip: '[hx-morph-skip]'`、`morphSkipChildren: '[hx-morph-skip-children]'`、`morphScanLimit: 10`；morph 会复制/移除属性（包括 `style` 会触发 CSP 违规），`hx-preserve` 按 id 保留元素（`<input>` 等焦点/光标不保证保留）。 |
| htmx SSE 扩展 | htmx 4 的 `hx-sse` 扩展基于普通 htmx fetch 请求（非 `EventSource`），当响应 `Content-Type` 含 `text/event-stream` 时接管流；`hx-sse:connect="/path"` 发 GET，接受 `hx-headers`/`hx-vals`，默认 `hx-trigger="load"`、`reconnect:true`、`pauseOnBackground:true`、`releaseOn:immediate`；无 `event:` 的 data 按当前 `hx-target`/`hx-swap` 交换（自动补 `swapEmpty:false`），有 `event:` 的消息不交换而是用 `htmx.trigger(element, event, {data, id})` 派发 DOM 事件；`Last-Event-ID` 重连；`sse.reconnectDelay` 默认 500ms、最大 60s、抖动 0.3、最大次数 Infinity；`hx-sse:close` 可命名事件关流；清理时 `htmx:sse:close` 的 reason 含 `message`/`removed`/`ended`/`cancelled`/`cleanup`。 |
| htmx 重复提交控制 | htmx 4.0.2 提供 `hx-disable="<selector>"`（请求期间给匹配元素加 `disabled`）与 `hx-sync`；`find` 用 `querySelector` 只取首个匹配，`findAll` 取全部匹配；不存在 `hx-disabled-elt`。 |
| templ 片段/流式 | `templ.Fragment(id)` + `templ.RenderFragments`/`templ.WithFragments` 可只输出命中片段；嵌套片段一并输出；未命中不输出。`templ.Handler` 默认先渲染到缓冲再写响应，`templ.WithStreaming()` + `templ.Flush()` 才分块写出且 TTFB 改善后不能再改状态码/头；组件渲染出错可能已写出部分输出，故必须自行缓冲。 |
| templ 安全/属性 | templ 对字符串表达式与属性做 HTML 转义并对 URL 类属性（`href`/`src`/`action` 及含 `url`/`src`/`uri` 属性等）做协议消毒；`on*`/`hx-on*` 等事件处理器属性若不是 `templ.ComponentScript` 会被替换；`templ.Raw` 绕过转义；`templ.JSONScript`/脚本模板可带 `WithNonce` 的 nonce；`templ.JSFuncCall`/`JSUnsafeFuncCall` 生成内联事件处理器。 |
| Tailwind 4.3.5 | 自动 source 检测以当前工作目录为起点；本仓库 CLI 以 `web/` 为 cwd，**不会**自动扫描 `../internal/ui`（已实测缺类）；必须在 CSS 中显式 `@source "../../internal/ui"`（相对样式表，不是 cwd）；`@theme inline { --color-x: var(--cx-...) }` 生成的 utility 使用运行时 `var(--cx-...)`（已实测）；CLI 无内容哈希输出选项，只输出固定文件名。官方兼容基线：Chrome 111、Safari 16.4、Firefox 128。 |
| esbuild 0.28.2 | 支持 `--bundle --format=esm --splitting --entry-names=[name]-[hash] --chunk-names=chunk-[hash] --outdir=... --metafile=...`；入口与动态 import 分块文件名带内容哈希，metafile 给出输入/输出映射（已实测）；输出目录可位于 `../.tmp` 等外部路径。 |
| 严格 CSP 实测（Chrome） | `style-src 'self' 'nonce-X'; style-src-attr 'none'` 下：`el.style.prop = ...`（CSSOM 赋值）允许且无违规；`el.setAttribute("style", ...)` 与无 nonce `<style>` 被拒（`style-src-attr`/`style-src-elem` 违规）；带 nonce 的 `<style>` 与 `adoptedStyleSheets` 可用；htmx 4.0.2 加载无违规。CodeMirror 6 需 `EditorView.cspNonce.of(nonce)`（源码 facet 存在；未设置时 `style-mod` 注入无 nonce `<style>`）。@xterm/xterm 6.0.0 源码无 nonce 支持，含 4 处 `createElement("style")` 与 `setAttribute("style", ...)`，实测产生 1 次 `style-src-attr` 与多次 `style-src-elem` 违规；因此终端岛受 §5.4 准入条件约束。 |

## 2. 路由、页面与片段呈现

### 2.1 URL 策略

- **页面路由不带 locale 前缀**：规范路径与[功能-页面-API 对齐矩阵](./feature-page-api-matrix.md)一致；locale 不是 URL 路径段或查询参数（见第 8 节）。JSON/SSE 等 API 仍在 `/api/v1`；`/internal/*`、`/health`、`/ready`、`/metrics` 不变。
- **同路径双表示**：GET 页面路由在 `HX-Request: true` 且 `HX-Request-Type: partial` 时返回定向交换片段；`HX-Request-Type` 为 `full`、缺失、未知或非 htmx 时一律返回整页（不得只凭 `HX-Request` 判断）。响应带 `Cache-Control: no-store`、安全头与 `Vary: HX-Request, HX-Request-Type`（若按 `HX-Boosted` 等其他请求头区分则追加）；按 locale/主题/cookie 变化时追加 `Vary: Accept-Language, Cookie`。页面与片段不进入公开 OpenAPI，但均须登记完整 `RouteMeta`（`surface=page`/`fragment`）。
- **独立片段路由**：仅当无可复用的页面 GET 路由时使用 `/partials/<domain>/<name>`（例如 `/partials/environments/containers-table`）；只返回 HTML 片段，`surface=fragment`，认证/模块/权限/审计元数据与服务调用必须与宿主页面一致，使用 `Cache-Control: no-store` 与安全头。禁止在片段 URL 中携带 locale；过滤/分页/排序等状态放查询参数（同名参数由 handler 校验，非法值渲染校验/空态，不返回 500）。
- **动作表单路由**：非 htmx 表单只支持 GET/POST，不使用 `_method` 覆盖；写操作使用显式 POST 路由（页面自身 POST 或动作子路径如 `/environments/{envId}/containers/{id}/start`），不使用 GET 改状态。非 htmx 成功 `303 See Other` PRG 到结果页；htmx 成功按第 3 节返回片段/`HX-Redirect`。所有页面、片段、动作路由统一登记路由注册表。
- **SSE 片段流**不新增页面路由：复用 `/api/v1/events/stream` 的 htmx HTML 片段表示（第 3.6 节）。

### 2.2 页面/片段渲染器

- 页面与片段一律先用 `templ` 渲染到缓冲区，成功后再写状态码、头和响应体；不得直接把未缓冲的 `templ.Component` 写入 `http.ResponseWriter` 导致错误时半截 HTML。渲染错误返回通用 500（不泄露模板路径/堆栈/用户数据）并记录 `request_id`。
- 不用 templ 的 `WithStreaming()`/`templ.Flush()` 输出普通页面（保持状态码/头可改、错误可回退）；SSE 流由服务端逐事件缓冲渲染片段后按 SSE 帧写出（第 3.6 节）。
- 片段响应是完整 HTML 片段（`text/html; charset=utf-8`），带稳定根元素 id 以匹配目标；不得包含 `<!DOCTYPE>`、`<html>`、`<head>`、`<body>`、`<script>`、`<style>`（非页面）、`style="..."`、`on*`/`hx-on*`、`js:`/`javascript:` 属性值或 `<hx-partial>` 之外的布局壳。
- 页面 `layout` 统一输出 `<!DOCTYPE html>`、`<html lang="<locale>" data-theme="<system|light|dark>">`、`<meta name="viewport" content="width=device-width, initial-scale=1">`、标题、资源 `<link>`/`<script nonce>`、skip link、`<main id="main" tabindex="-1">`。#45 已定稿：CSRF 仅通过 `<body hx-headers:inherited>` 传递（JSON 由 Go `encoding/json` 生成），**同一页面不双写** `<meta name="csrf-token">`；表单另含隐藏 `_csrf` 字段以兼容无 JS/非 htmx 提交。

## 3. htmx 4 约定

### 3.1 初始化与配置

入口 `web/src/app.ts` 以 ESM 导入 `htmx.org` 与 `htmx.org/dist/ext/hx-sse`，由 esbuild 打包成本地唯一入口（不含 CDN）。启动时配置（可由 `#46` 用初始化模块实现，须有测试）：

- `implicitInheritance` 保持默认 `false`，禁止开启；`metaCharacter` 保持默认 `:`。
- `includeIndicatorCSS = false`，由本地 `input.css` 定义 `.htmx-indicator`/`.htmx-request`（并遵守 `prefers-reduced-motion`），不使用 htmx 注入样式表。
- `morphIgnore = ["data-htmx-powered", "style"]`（避免 morph 复制 `style` 触发 CSP）。
- `mode = "same-origin"`（默认，不得改为 `cors`；`hx-config` 的 `mode` 会被 htmx 重置）。
- `sse.reconnectDelay = "3s"`（与 ADR 0010 的 `retry: 3000` 对齐；hx-sse 以毫秒/时间串解析）、`sse.reconnectMaxDelay = "60s"`、`sse.reconnectJitter = 0.3`、`sse.pauseOnBackground = true`、`sse.reconnectMaxAttempts` 默认不限。
- 不加载 `hx-csp` 扩展（见 §3.5）；不加载其他第三方 htmx 扩展；不启用 `hx-boost`（导航用普通链接；若未来启用须追加 `HX-Boosted` 到 `Vary` 并补浏览器测试）。

### 3.2 显式属性继承（`:inherited`）规则

1. 只有父元素显式写了 `属性名:inherited="值"` 时子元素才可继承该属性；子元素自己的同名属性覆盖继承值。`implicitInheritance` 必须为 `false`。
2. 允许显式继承的**白名单**：`hx-headers`（仅放在 `<body>` 或页面壳，用于 CSRF 头的 JSON 对象）、`hx-target`、`hx-swap`、`hx-indicator`、`hx-confirm`（仅容器内多个同类动作共享纯文本确认）。其余属性在触发元素上显式声明。
3. **禁止继承**：`hx-get`/`hx-post`/`hx-put`/`hx-patch`/`hx-delete`/`hx-query`、`hx-action`、`hx-trigger`（每个触发元素自行声明请求与触发事件）；`hx-vals`、`hx-include`、`hx-select`、`hx-config`、`hx-sync` 必须放触发元素；不得使用 `:append`/`:inherited:append`。
4. `hx-headers:inherited` 的值只允许由 Go `encoding/json`/`templ.JSONString` 生成的 JSON 对象（如 `{"X-CSRF-Token": "<token>"}`），禁止 `js:`/`javascript:` 前缀、字符串拼接或用户输入；同一表单仍在 `<form>` 内渲染隐藏字段 `_csrf`，满足非 htmx 表单与 htmx JSON 头两种校验（见[安全基线](./security-baseline.md) 2.3）。CSRF token 不复用于 CSP nonce。
5. 继承属性的值由服务端确定，不依赖 JS 运行时补写；非 htmx 与禁用 JS 时模板仍可提交（表单保留 `method`/`action`）。

### 3.3 响应表示、状态码与跳转

- **整页/片段选择**：按 §2.1 的 `HX-Request-Type` 规则；双表示响应必须设置 `Vary: HX-Request, HX-Request-Type`，并带 `Cache-Control: no-store` 与安全头。
- **422 校验片段与 `hx-status:422`**：
  - 表单模板声明 `hx-status:422="swap:outerHTML target:#<form>-errors"`，并在表单内/旁边保留一个带稳定 id 的空错误容器 `<div id="<form>-errors" role="alert" aria-live="assertive" aria-atomic="true"></div>`（`role="alert"` 自带 assertive 时 `aria-live` 可省略但保留以兼容）。
  - 服务端返回 HTTP `422`、`Content-Type: text/html; charset=utf-8`、仅含错误汇总块的 HTML 片段，根元素 id 与目标错误容器一致（`<div id="<form>-errors" ...>`），不返回 JSON 外壳、不改 200、不返回完整表单（用户输入由未被替换的表单 DOM 保留）。
  - 错误块内容：表单级错误 + 每个字段错误的本地化文案（按 `FieldError{field, code}` 映射文案目录，不直接信任/透出 API `message`、堆栈、SQL 或秘密）；每项带 `data-field="<字段路径>"` 与稳定锚点 `#<field-id>`；未知字段/字段错误码回退通用本地化错误并记录。密码/TOTP 值绝不回显。
  - 完整刷新/非 htmx 的 422 返回整页 422，表单内输入值转义后保留（密码/TOTP 除外），字段带 `aria-invalid="true"` 与 `aria-describedby` 指向字段错误文本 id；错误汇总 `tabindex="-1"`。
  - htmx 收到 422 后由本地小助手（非内联脚本）在 `htmx:after:swap` 时把错误项对应的输入设为 `aria-invalid="true"`、关联 `aria-describedby`，并将焦点移到错误汇总（`focus({preventScroll:true})` 后适度滚动，遵守减少动效）；重新提交成功后由替换的 DOM 清除状态。422 响应也须带 `Vary`（若按请求头区分）与安全头。
- **401**：htmx 请求（非 JSON API/SSE 预连接/机器端点）返回 `401` HTML 片段或空体 + `HX-Redirect: /login?return_to=<同源相对路径>`（唯一 `HX-Redirect` 非 2xx 例外），不带 `WWW-Authenticate`；`return_to` 只允许单个前导 `/` 的站内相对路径（拒绝 `//host`、反斜杠、控制字符、绝对 URI）。非 htmx 整页 GET 使用 `303` 到登录页；非 htmx 表单 POST 登录成功用 303 PRG。JSON API、SSE 预连接与机器端点的 401 返回 `UNAUTHENTICATED` JSON 外壳且不使用 `HX-Redirect`（与 [API 契约规格](./api-contract.md) 3.5/6.4 一致）；htmx SSE 连接收到该 401 时由客户端小助手整页跳转登录（带 `return_to`），服务端不发 `HX-Redirect`。
- **其他错误（403/404/409/412/413/415/428/429/5xx）**：非 htmx 返回整页错误状态（保留布局/导航，不泄露内部细节；429 带整数秒 `Retry-After`；404 防枚举）。htmx 请求返回与请求主目标兼容的错误状态片段（根元素 id 与目标容器稳定匹配，含本地化说明与安全的返回/重试链接）；除上述 401 登录跳转外不发送 `HX-Redirect`，且非 2xx 一律不发送 `HX-Trigger`（422 及其他错误不得携带 `HX-Trigger`/`HX-Redirect`，否则 htmx 在状态码/`hx-status:422` 前处理 `HX-Redirect` 会破坏错误交换）。若触发元素显式声明了 `hx-status` 覆盖（如 `hx-status:429="target:#toast-region"`），响应片段形状须匹配该目标。
- **`HX-Trigger`**：仅 2xx 响应发送；值必须是合法 JSON 对象（事件名以 `containix-` 前缀，如 `{"containix-toast":{"level":"success","message":"已保存"}}`）或逗号分隔的事件名列表；事件名稳定、无用户输入；消息由服务端按当前 locale 生成纯文本；不含秘密。监听端注意标量事件的 detail 为 `{value: ...}`，对象事件 detail 为对象本身，`target` 键保留给选择器（htmx 源行为）。禁止在 3xx/4xx/5xx 发送或依赖 `HX-Trigger`。
- **`HX-Redirect`/`HX-Location`**：业务跳转仅 2xx，唯一例外是未认证/会话失效 401 登录跳转按 §3.3/API 契约 6.4 携带 `HX-Redirect`；422 及其他错误不得携带 `HX-Redirect`/`HX-Location`（否则在状态码/`hx-status:422` 前被处理会破坏错误交换）。`HX-Redirect` 用于整页强制重载/登录/登出/语言切换等；`HX-Location` 仅用于同源 GET 站内导航（参数只传路径或受控 JSON，不传用户可构造的绝对 URL）；目标必须经同源相对路径校验，禁止开放重定向。htmx 4 在 3xx 不处理响应头，所以 htmx 请求不得依赖 303/302 完成业务跳转。`HX-Push-Url`/`HX-Replace-Url`/`HX-Reswap`/`HX-Retarget`/`HX-Reselect`/`HX-Refresh` 未在 [API 契约规格](./api-contract.md) 约定，v0.1.0 页面模板默认不使用；需要时必须先更新契约/浏览器测试。
- **登出/会话失效**：#45 选定 htmx 会话失效/登出跳转使用 2xx + `HX-Redirect: /login?return_to=...`（与 401 登录跳转一致，由真实 Chrome 验证）；会话过期 401 走上述登录跳转；不得在片段中渲染旧用户数据。真实登出端点的 `Clear-Site-Data` 与会话吊销仍由 #50/#55 实现。

### 3.4 多区域更新：`<hx-partial>`、OOB 与 morph

- **多区域优先 `<hx-partial>`**：服务端响应可在主片段之外包含若干 `<hx-partial hx-target="#id" hx-swap="...">...</hx-partial>`（或 `<template hx type="partial" ...>` 等价形式）。纯 partial 响应默认跳过主交换；本规范约定**不依赖 `swapEmpty:true` 清空主目标**，如需清空/替换主目标，显式返回一个主目标片段或用 `hx-partial` 以 `target`+`boundary` 语义明确的片段更新。每个 partial 的目标 id 必须存在且稳定；一次响应内同一目标不要重复冲突更新。
- **OOB 仅用于简单一对一替换**：`hx-swap-oob` 仅适合按 id 替换单个元素；多顶层节点/复杂区域用 `<hx-partial>`。不得用虚构的 `HX-Partial` 响应头。
- **morph 使用边界**：内置 `innerMorph`/`outerMorph` 仅在目标包含需要保留的客户端 DOM 状态（如焦点、textarea 光标、滚动位置、第三方控件内部节点）且服务端能稳定渲染同构 DOM 时使用；必须为可保留节点提供稳定 `id`，给 JS 岛根节点加 `hx-morph-skip`（或 `hx-morph-skip-children`），并保持 `morphIgnore` 包含 `style`。**不得**用于 422 错误交换（错误容器用 `outerHTML`）、模态/对话框、普通列表刷新、表单验证片段或未知结构的整页替换；morph 不清理由 htmx 管理的清理/重新初始化事件，需按 htmx 源行为测试。进入 0.1.0 的具体 morph 使用点由 #45/#148 逐项登记并补浏览器测试；无必要不默认启用。
- **`hx-preserve`**：只用于确有需要且可接受 `<input>` 焦点/光标不保留等限制的稳定 id 元素；JS 岛优先用 `hx-morph-skip`/局部目标更新避免被外部交换替换。保留元素根 id 必须在响应中一致，且不与 `hx-swap="none"` 请求混用。
- **加载指示与重复提交**：表单/触发的 `hx-indicator` 指向带 `.htmx-indicator` 的元素（本地 CSS 控制显隐，`aria-busy` 或 `sr-only` 文本说明）；表单声明 `hx-disable="findAll button[type=submit], findAll input[type=submit]"`（`find` 只取首个匹配，`findAll` 取全部；如需只禁每类首个才用 `find`）并用 `hx-sync="this:drop"`（或等价表单级队列策略）避免并发重复提交；服务端仍须做校验/版本/幂等约束，不依赖前端禁用。

### 3.5 CSP 兼容与禁用特性

依据[安全基线](./security-baseline.md) 8.1 的严格 CSP（`script-src 'self' 'nonce-{nonce}' 'strict-dynamic'; script-src-attr 'none'; style-src 'self' 'nonce-{nonce}'; style-src-attr 'none'`，无 `unsafe-inline`/`unsafe-eval`）：

- **禁止**：`hx-on`/`hx-on:*`（含 `hx-on::`）、事件过滤器（`hx-trigger="click[expr]"` 等）、`hx-vals`/`hx-headers`/`hx-confirm` 等的 `js:`/`javascript:` 前缀、`hx-action` 的 `javascript:` URL、`templ.JSFuncCall`/`templ.JSUnsafeFuncCall` 生成的 `on*` 事件属性、templ 脚本模板/内联 `<script>`/内联 `<style>`（页面主题/品牌 token 的 nonce `<style>` 块除外）。htmx 使用 `new Function()` 实现这些可选特性；不使用它们就不需要 `unsafe-eval`。
- **不加载 `hx-csp` 扩展**：它要求所有 htmx 元素带与页面 nonce 匹配的 `hx-nonce` 并在片段响应重写 nonce；本规范通过禁止内联脚本/eval 特性、templ 转义与 CSP 达成同等或更强边界。未来若确需 htmx eval 依赖特性，必须另立 ADR 采用 `hx-csp` + `safeEval:true` + 证据链，不得回退 `unsafe-eval`。
- **`style` 属性**：模板/片段/服务端生成的 HTML 不得包含 `style="..."`；运行时 JS 只能通过 CSSOM 属性赋值（如 `el.style.height = ...`，CSP 实测允许）或 class/`adoptedStyleSheets` 调整样式，禁止 `setAttribute("style", ...)`。唯一允许的内联样式块是页面 head 中带每响应 nonce 的主题/品牌 token `<style nonce>`（内容来自服务端验证过的 token，见第 7 节）。
- **脚本 nonce 与读取**：页面模板输出 `<script type="module" src="/static/generated/app-<hash>.js" nonce="{nonce}"></script>`（模块脚本隐式 defer，不写 `defer` 属性）由服务端渲染 nonce；岛运行时从该 script 元素的 `.nonce` IDL 属性读取当前页 nonce（不写入 URL、日志或非 nonce 属性）。片段响应各自带 CSP 头，但片段不得依赖执行脚本或内联样式；被 htmx 交换进页面后沿用主页 CSP。
- 原 `internal/ui/page.templ` 骨架已由 #45 删除；#46 已迁移为内容哈希清单注入：页面输出带 nonce 的 `<script type="module" src="/static/generated/app-<hash>.js" nonce="...">` 与 `<link rel="stylesheet" href="/static/generated/app-<sha256-12>.css">`，不再保留固定 `/static/app.js`、`/static/app.css` 回退。

### 3.6 SSE 流与 HTML 片段渲染

- **单一事件流**：可续传流固定为 `GET /api/v1/events/stream`（`RouteMeta` surface=`sse`、auth=`session`、rate_limit=`exempt`，按 [API 契约规格](./api-contract.md)与 [ADR 0010](../adr/0010-sse-cursor-and-reconnect.md)）。非 htmx/API 客户端得到 JSON SSE 事件流（OpenAPI `text/event-stream` + `StreamEvent`，游标/`reset`/心跳按 ADR 0010/NF-05）；不得新增另一条可续传 SSE URL。
- **htmx HTML 片段表示**：同一路由仅当 `HX-Request: true` 且 `HX-Request-Type: partial` 且 `Accept`（大小写/空白规则按 HTTP）**包含** `text/html`（不要求精确相等；核心初始 `text/html`，加载 `hx-sse` 后为 `text/html, text/event-stream`）时，选择 HTML 片段表示：`Content-Type: text/event-stream; charset=utf-8`，非 `text/html` 全页响应；非 htmx（含 API、`Accept: text/event-stream`、`*/*`）始终返回 JSON SSE。响应必须带 `Cache-Control: no-store`、安全头（SSE 非 HTML CSP 基线）与 `Vary: Accept, HX-Request, HX-Request-Type, Cookie`；HTML 片段表示属于页面/htmx 表示，不进入公开 OpenAPI 的 `StreamEvent` 约束，但共享同一路由元数据、认证/授权、模块门控、游标与 `id:` 语义。预连接认证失败按 [API 契约规格](./api-contract.md) 6.4 返回 401 JSON 外壳（不发送 `HX-Redirect`/`WWW-Authenticate`），客户端 htmx SSE 小助手负责跳转登录页。
- **连接与交换**：页面使用 `<div id="sse-activity" hx-sse:connect="/api/v1/events/stream?<已声明过滤参数>" hx-swap="none" hidden aria-hidden="true"></div>`（连接元素不得是 `<body>`，确保 `HX-Request-Type: partial`；`hidden` 元素仍被 htmx 处理）；不接受未声明的查询参数（服务端按契约校验，非法返回 422/400）。默认 `hx-trigger="load"`，重连参数由 §3.1 配置。每个 HTTP 响应只建立一条连接；活动中心/页面离开由 `hx-sse` 清理（`htmx:sse:close`）。`hx-sse` 用 fetch 流而非 `EventSource`，同源 Cookie 自动携带，CSP `connect-src 'self'` 允许；`Origin`/CSRF 语义遵循[安全基线](./security-baseline.md) 2.3。
- **无 `event:` 的 HTML 片段消息**：`data:` 为一个完整 HTML 片段，根为一个或多个 `<hx-partial hx-target="#id" hx-swap="...">...</hx-partial>`（htmx 按源逻辑转为 template partial）；不得包含 `<script>`/`<style>`/`style=`/事件处理器，不得发送不完整 HTML；所有文本经 templ 转义与本地化；如需表单字段，片段内表单携带服务端当前 CSRF token。单条消息渲染后大小必须受控（模板不得在单个事件渲染无界列表；服务端对渲染缓冲设明确上限并在超限时记录告警、**不发送截断 HTML**，按下一 `reset`/权威快照恢复；#45 已将上限定为 64 KiB（`htmxresp.MaxSSEFragmentBytes`），降级与流式连接断言由 #47/#151 落地）。
- **`reset` 命名事件**（#45 已对齐小助手事件名为 `reset`，与 `hx-sse` 派发一致）：服务端发送 `event: reset`、`id: <新基线游标>`、`data: {"reason":"cursor_expired|cursor_ahead|auth_changed","oldest_retained":"...","latest":"..."}`（字段按 ADR 0010/NF-05；数据是 JSON 对象）。因为它带 `event:`，`hx-sse` 不交换而是派发名为 `reset` 的 DOM 事件（detail `{data, id}`，bubbles）；客户端小助手监听并处理：认定失效时整页重新加载或回到登录（`auth_changed`）；若页面有未保存编辑（岛通过 `data-dirty="true"` 标记），先显示可访问的提示（`role="alert"`/`<dialog>`，提供“重新加载/取消”），用户确认后重载；不得继续消费失效后的增量，也不得静默丢弃用户输入。`reset` 之后流按新基线继续，客户端必须从权威快照重建状态。
- **帧格式**：所有 SSE 事件由服务端统一写入器输出：`id:`（每个数据事件与 `reset` 必填，值为游标，不透明字符串）、可选 `event: reset`、每个换行前加 `data: `（支持多行片段，不得让片段中的空行提前结束事件）、末尾空行。心跳 `: ping` 每 15s；起始 `retry: 3000`。命名事件（如 `reset`）不交换；`hx-sse` 只对无名 `data:` 执行交换。单次连接不重发已发送游标之前的事件；游标校验/截断/补发/授权重校验由 #44/ADR 0010 实现，#45/#47/#151 覆盖测试。
- **重连与背景**：`hx-sse` 默认 `pauseOnBackground:true` 会在页面隐藏时关闭流并在可见时带 `Last-Event-ID` 重连；服务端按 `Last-Event-ID > ?cursor > 无游标` 处理。`sse.reconnectDelay` 配为 3s，避免默认 500ms 过密重连；`retry: 3000` 同时保留给 JSON/API 客户端。重连可能落到任意副本，不依赖粘性会话。
- **JSON 表示**：非 htmx SSE 的帧使用 `data: <StreamEvent JSON>`（含事件类型/负载/游标语义由 #44/#62 在契约内定稿）；`reset`/心跳/授权行为与 HTML 表示一致。

## 4. templ 分层、组件与 handler 边界

### 4.1 组件库分层

目标目录结构（#45 已落地 `internal/ui`、`internal/ui/primitive`、`internal/ui/layout`、`internal/ui/page`、`internal/ui/htmxresp`、`internal/ui/errorpage`、`internal/ui/csrf` 与 `internal/i18n`；生成 `*_templ.go` 与 `.templ` 同包提交；`feature` 层与业务页面随 #58/#70/#147 扩展）：

| 层 | 位置（建议包） | 职责 | 禁止 |
| --- | --- | --- | --- |
| primitive | `internal/ui/primitive` | 无业务语义的基础控件与展示：Button、Link、Input、Textarea、Select、Checkbox、Field（label/help/error 关联）、ErrorSummary、Badge、Alert、Table、Pagination、Modal/`<dialog>`、Toast、EmptyState、ErrorState、Skeleton、Spinner、Icon | 导入业务/服务/存储包；调用 context 之外的全局状态；拼业务 URL；发请求 |
| layout | `internal/ui/layout` | AppShell/AuthShell、Sidebar、Topbar、Breadcrumb、PageHeader、SkipLink、LocaleSwitcher、ThemeToggle、Toast/ARIA live 区域、`<head>` 资源与 nonce 注入 | 导入 page/feature；业务数据访问；内联脚本/样式 |
| feature | `internal/ui/feature` | 领域组件：环境切换器、资源列表/表单/筛选、活动中心、终端/编辑器/图表岛壳、审计表格等；组合 primitive/layout 提供的纯组件 | 直接访问 store/service/数据库；持有请求/响应对象；跨页面全局状态 |
| page | `internal/ui/page`（可按域分子包） | 路由页面模板与对应片段模板：把 ViewModel 组装进 layout + feature；导出 `templ.Fragment` 或独立片段组件供整页/片段双表示 | 在模板中调用 service/授权/构造 SQL；在页面层复制 feature 业务逻辑 |
| 支撑 | `internal/ui` | `Static` 嵌入（`//go:embed static`）、`AssetURL`/清单读取、页面公共上下文（nonce、locale、theme、csrf 读取器） | 页面级业务逻辑 |

依赖方向固定：`page → layout/feature → primitive`；`layout` 不依赖 `feature`/`page`；`primitive` 仅依赖标准库、`templ`、`internal/i18n` 与常量包。`go list` 依赖检查/测试断言禁止循环与 handler 依赖；所有组件通过显式 Props 传值，不读取数据库/HTTP 请求全局。

**#65 API Key 页面实现注记**：`internal/web/apikey_pages.go` 与 `internal/server/ui_authz_apikeys.go` 为薄 handler，页面与 JSON API 共用 `internal/identity.Service`（`ListAPIKeys`/`CreateAPIKey`/`RevokeAPIKey`/`GrantableTeamAPIKeyPermissions`）及 `authz` 静态目录，不在 handler 复制 SQL、授权或审计；新增 4 条仅会话写路由（个人 2、团队 2，`membership:manage` + `scope=team` 驱动团队显隐与网关拒绝），页面/片段不入 OpenAPI。htmx 创建成功以 `<hx-partial>` 当次展示一次性明文；非 htmx 创建成功遵循 §2.1/ADR 0020 返回 `303 See Other` 到密钥区（防刷新重复提交），令牌经短时（60 秒）`__Host-` HttpOnly/Secure/SameSite=Lax/Path=/ 一次性 Cookie 传递到重定向 GET，Cookie 值以当前会话令牌 HMAC-SHA256 绑定用户与会话；GET 一律清除（无论合法/非法/绑定不匹配，使用 `Max-Age=0` + 1970 `Expires`），登录/会话轮换/登出/无效会话清理路径同步清除。该机制仅为浏览器 60 秒 UX 级交付（无服务端防重放，靠绑定+短时+读即清除）；多副本无需共享服务端状态，令牌不进入 URL/日志/审计/长期存储；同样带 `Cache-Control: no-store` 与 `data-token-panel`/`data-copy-token`/`data-dismiss-token` 本地小助手（`web/src/app.ts`，复制走 `navigator.clipboard`，无内联脚本/样式）；列表仅渲染 `token_prefix…` 掩码与元数据。API Key Bearer 访问会话管理页遵循页面网关既有约定：非 htmx GET 303 登录、htmx GET 与管理写路由 401。过期输入为 UTC 语义 `datetime-local`，仅做格式解析，90/365 天与未来校验由 service 裁决，422 经 `hx-status:422` 定向错误容器与非 htmx `aria-invalid` 回退共享字段集合。

**#55 认证页面实现注记**：`internal/web` 为页面/片段薄 handler 层（由 `internal/server` 注册全部 `RouteMeta`），与 `internal/api` 共用 `internal/identity`/`internal/settings` service 及 `internal/identity/httpflow.go` 的 Cookie/CSRF 轮换与预认证挑战提取流程。TOTP setup 二维码由 `otpauth` URI 在服务端渲染为 SVG `<rect>` 点阵（`page.TOTPQRModules`），不使用 `data:` URI（templ URL 消毒会拒绝 `data:` `src`），也无内联样式/脚本；`security.otp_enabled=false` 时 `/totp` 与写路由返回 403 `FEATURE_DISABLED` 说明。MFA 登录分支在登录成功后以 2xx `HX-Redirect`/303 跳转到 `/login?mfa=1&return_to=...` 整页，使轮换后的预认证 CSRF token 同时写入 `<body hx-headers:inherited>` 与表单隐藏 `_csrf`（避免仅交换片段导致继承头陈旧引发 403）；`return_to` 在查询串中仅还原 `/` 编码、不引入新的编码分隔符，保持 `core.ValidateReturnTo` 的同源约束。TOTP UI 在 setup 后直接调用 `EnableTOTP`（与 API `/totp/verify`+`/totp/enable` 共用同一验证码校验与重放语义），不单独暴露 verify UI 步骤；`/api/v1/totp/verify` 仍供 API 客户端使用。

### 4.2 Props 规范

- 每个组件以 Go 导出结构体 `XxxProps`（或页面 `XxxView`）作为唯一业务参数；字段只含展示所需的已解析数据、已校验/编码的站内 URL、布尔/枚举状态与可选子组件；primitive 如需要透传 HTML 属性，只接受显式白名单/`templ.Attributes` 且不得包含 `style`、`on*`、`hx-on*`、`js:`；禁止 `any`/`map[string]any` 作为 Props 入口或 catch-all 字段。
- Props 不含 `context.Context`、`*http.Request`、service/store/数据库句柄、模板组件函数以外的回调；组件渲染期间不发起 I/O、不读时钟/随机数（需要时间/格式化时由 ViewModel 预计算或经统一 `i18n` 帮助函数使用传入 locale）。
- 子内容组合用 templ children（`@Layout(props) { ... }` + `{ children... }`）或显式 `templ.Component` 字段；slot 名称语义清晰，不传未转义 HTML 片段作为文案。
- 可空与状态：禁止用零值/空字符串暗示“加载中/出错了/未知”：
  - 列表/页面 ViewModel 显式携带状态（如 `State: Ready|Empty|Error` 或 `Error *ErrorView`、`Empty *EmptyView`）与数据；错误态必须渲染 `ErrorState`（本地化消息 + 可选安全重试动作），空态必须渲染 `EmptyState`（本地化标题/说明 + 可选 CTA）。
  - 数值型业务指标区分“未知”与“已知 0”：已知 `0` 用数值，未知用 `*int`/`Known bool` 或等价显式表示（如矩阵 ENV-01 容器数未知 vs 0），模板不得把未知渲染为 `0`。
  - 可选字段用明确指针/`HasX` 语义；空字符串仅在业务上表示空值且与“未提供”等价时使用。URL 可为空时显式条件渲染链接/按钮，不渲染空 `href`/`hx-*`。
- 异步更新/加载态使用 htmx 指示器与 `aria-busy`，不要求每个页面组件在 SSR 阶段渲染骨架；需要 SSE 初始占位时用 `Skeleton`/`LoadingState` 组件并带 `role="status"` 文本。
- 表单组件 Props 必须包含字段 `Name`（与表单字段路径一致）、`Label`、可选 `Help`/`Error`、`Required`/`Invalid`、已生成的 `ID`（以表单 id 为前缀）；`Textarea`/`Select` 同理；错误消息来自本地化 ViewModel，模板负责关联 `aria-describedby`/`aria-invalid`（见 §9）。
- Props 由 handler 侧的 ViewModel 构造（可放 `internal/web/viewmodel` 或页面包内的纯函数）；禁止模板内做授权决策/条件决定按钮是否可见（菜单/动作显隐由访问面结果驱动，见 §4.5）。

**#56 管理后台用户页面实现说明**：`internal/web/admin_users.go` 与 `internal/ui/page/admin_users.templ`/`admin_users_viewmodel.go` 落地 `/admin/users`、`/admin/users/{id}` 及 9 条动作 POST 路由（不进入公开 OpenAPI，全部登记完整 `RouteMeta` 并进入 `/api/v1/access-surface`）；`Deps.AllowedRoutes` 由 `uiDeps.allowedRoutes`（`/api/v1/access-surface` 同源过滤）注入，驱动侧栏入口与创建/编辑/启停/重置密码/角色/TOTP 解绑/删除按钮显隐，只读视图禁用全部可编辑控件且不输出隐藏 `_csrf`/`_etag`，直写仍由网关按 `user:*` 权限 403。页面与 JSON API 共用 `identity.Service` 与 `authzadmin.Service`：列表复用 `ParseUserListQuery`/`ListUsers`，创建/编辑/启停/重置/角色/删除复用相同 service 与审计，TOTP 解绑复用 `AdminUnbindTOTP`，角色选项来自 `authzadmin.ListRoles`（与 `GET /api/v1/roles` 同源）；编辑表单以隐藏 `_etag` 传入 `UpdateUser.IfMatch`，412/428 展示冲突提示与显式刷新链接而不静默覆盖；确认对话框使用原生 `<dialog>` + `data-dialog-open`/`data-dialog-close` 小助手，危险动作成功用 2xx `HX-Redirect`/303 PRG 整页重载关闭对话框，详情局部写操作通过 `<hx-partial>` 更新 `#admin-users-detail` 并仅在 2xx 发送 `HX-Trigger` Toast；自停用/自删除/自重置密码/自解绑 TOTP 按 API 语义清 Cookie 并跳转登录。PR #209 复核进一步统一：所有 htmx 错误片段根须与触发元素 `hx-target` 一致（编辑 412/428/409 与确认对话框动作返回表单片段或 `#admin-users-panel`，列表行启用带 `_source=list`），不产生嵌套重复 `#admin-users-detail`；只读 GET 仅在访问面允许 `api.roles.list` 时调用 `ListRoles`，避免 GET 拒绝审计放大；TOTP 解绑按钮按 `TOTPEnabled` 显隐；`CanRead` 门控详情入口；`htmxresp.AssertHTMLSafe` 使用引号/转义感知扫描，合法转义文本不误报而真实内联处理器仍拒绝。

### 4.3 页面、片段与错误块组织

- 页面模板负责完整 `<html>` 文档壳与主内容；片段模板与页面模板共享 feature/primitive，但片段只输出目标区域并保留稳定根 id。同一页面同时提供完整页面与片段时，由 handler 按 `HX-Request-Type` 选择渲染分支；分支复用同一 ViewModel 构造与 service 结果，禁止片段另行拼装数据源。
- 片段组件命名与页面/区域对应（例如 `EnvironmentListFragment` 输出 `<section id="environment-list">`）；422 错误块为独立组件（`FormErrors`），根 id 为 `<form-id>-errors`，输入字段 id 规则 `<form-id>-<field-name>`；错误汇总项使用 `data-field` 与锚点链接。
- 表单模板：`<form method="post" action="<同源动作路径>" hx-post="<同源动作路径>" hx-target="#<form-id>" hx-swap="outerHTML" hx-status:422="swap:outerHTML target:#<form-id>-errors" hx-disable="findAll button[type=submit], findAll input[type=submit]" hx-sync="this:drop" hx-indicator="#<form-id>-indicator">`，内含隐藏 `_csrf` 与 `Fetch Metadata` 兼容的标准 POST 回退；模态确认使用原生 `<dialog>` 或整页确认，不用 `window.confirm` 承载复杂内容（简单动作可用 `hx-confirm` 纯文本）。
- 表格/列表组件提供 caption/表头 scope、排序/筛选表单的普通 GET 回退、空态/错误态插槽；分页/筛选参数由 handler 校验并回显（转义），非法输入显示校验/空态而非 500。

### 4.4 错误翻译与 handler 薄层

- 页面/片段 handler 位于 `internal/web`，只做：路径/查询/表单绑定与传输层校验（Content-Type、大小上限、未知字段拒绝）、调用共享 service（与 JSON API 同一方法/授权/审计路径）、把类型化结果/错误映射为 ViewModel（含 `i18n` locale、CSP nonce、资源清单、`AuthzContext`/访问面、主题/品牌公共设置）、选择整页/片段/错误块表示、设置协议头（`Vary`、`HX-Trigger` 仅 2xx、`HX-Redirect`/`HX-Location` 仅 2xx（401 登录跳转例外）、`Cache-Control: no-store`、安全头）。禁止 SQL、事务、业务不变量、权限判断、审计写入、秘密生成；handler 包不得导入 `database/sql`/驱动/具体 `internal/store` 实现。
- 错误翻译器共享：同一 `FieldError{field, code}` 在 JSON API 生成 `422 VALIDATION_ERROR` + `data.fields`，在 HTML 整页/htmx 422 生成相同的字段集合与本地化文案；权限拒绝在 API 为 403/404 外壳，在页面为相应整页/片段错误态（对象层/不存在仍 404 防枚举）；403/404 页面不得泄漏存在性或内部原因。模块门控/认证/CSRF/限流由共享中间件在 handler 前执行，页面不绕开。
- 菜单/导航/按钮显隐只消费 `/access-surface` 同源结果或服务端校验后的 ViewModel，不复制权限表达式到模板；隐藏不等于授权，service 仍逐请求拒绝。
- 所有页面/片段/动作路由在路由注册表登记完整 `RouteMeta`（见 [API 契约规格](./api-contract.md) 8.1/8.2）；页面只读 GET 不计数应用限流，但认证/CSRF/授权/审计元数据齐全；动作 POST 按表声明 CSRF/审计/并发/幂等。
- 共享测试：#45/#60 断言页面/片段/API 路由调用同一 service 与授权路径；handler 依赖测试/`go list` 检查禁止存储导入；同一校验失败在 API 与 422 片段字段集合一致。

## 5. JS 交互岛边界与运行时

### 5.1 允许的交互岛（封闭清单）

v0.1.0 只允许以下 JS 岛；新增岛必须先更新本文/ADR 并评审：

1. **终端岛**：@xterm/xterm 6.0.0，帧协议由 [Agent 与隧道协议 v1](./agent-tunnel-protocol-v1.md) 第 8 节（`containix.exec.binary.v1` + 旧文本兼容）与 #148 定义，仅用于容器/Swarm/K8s Pod exec 等必要交互；默认非实时日志/只读输出用服务器渲染或 SSE HTML 片段，不引入 xterm 实例。
2. **CodeMirror YAML 岛**：codemirror 6.0.2（YAML 语言与主题按需打包），用于 Stack/Helm values 等 YAML 编辑；必须设置 `EditorView.cspNonce`（见 §5.4）。
3. **图表岛**：优先服务端渲染 SVG/HTML 或原生 `<progress>`；确需交互（tooltip/缩放/时间范围）时用 Canvas/SVG 绘制，不改写 `style` 属性、不注入无 nonce `<style>`，数据经 `data-*`/同源 fetch 获取，图表不得引入前端数据仓库。
4. **上传/下载增强岛**：拖拽上传（必须同时提供原生 `<input type=file>`/按钮键盘操作）、上传进度（原生 `<progress>` 或 `aria-valuenow` 文本）、断点/取消；通过 fetch/XHR 提交同源 multipart，带 CSRF 头；下载走服务端 `Content-Disposition: attachment` 链接，不用 JS 拼接 blob 作为唯一途径。
5. **必要的小助手（非业务岛）**：SSE `reset`/401 处理、422 错误聚焦与 `aria-invalid` 关联、主题切换 cookie/`data-theme`、侧栏/模态焦点管理、表格列显隐/顺序本地存储（#148/UI-01）、防重复提交提示。小助手必须极小、无业务数据缓存、无通用状态库。

**禁止**：React/Vue/Svelte/Alpine 等通用前端框架与响应式 store；客户端路由/整页 SPA 切换；在前端维护服务端数据的第二事实源或缓存仓库；用 JSON 页面接口拼装页面；运行时 CDN/远程脚本/字体/图片/分析像素；`fetch` 跨源请求；`eval`/`new Function`/`document.write`；通过 `innerHTML` 写入非服务端可信/未转义内容；将密钥/token 写入 `localStorage`/URL/日志。表格列配置仅存列 id/顺序/显隐偏好，不含行数据。

### 5.2 加载、初始化、销毁与多实例

- **入口**：唯一首屏脚本为 esbuild 打包的 `app-<hash>.js`（ESM 模块脚本 `type="module"`，隐式 defer，带页面 nonce），只包含 htmx 4 + `hx-sse` 扩展 + 岛加载器/小助手；重型依赖（xterm、CodeMirror、图表库）放在按需动态 `import()` 的分块中（esbuild `--splitting`，内容哈希 chunk）；页面只有出现对应 `[data-island]` 时才加载该岛代码。加载器从 `web/src/islands/index.ts` 的静态映射解析岛名，禁止由 URL/用户输入决定 import 路径。
- **注册与根元素**：每个岛模块导出 `mount(root: HTMLElement, ctx: IslandContext): IslandHandle`；根元素标记 `data-island="<name>"`，可选 `data-island-state="..."`，并通过 `data-*` 传初始只读配置（JSON 由服务端 `templ.JSONString`/安全序列化，不用内联脚本）。同一个 root 只挂载一次（WeakSet/`data-island-ready`，防止重复初始化）；同页多实例相互独立，不共享可变单例（除只读配置/CSRF 读取器）。
- **初始化时机**：`DOMContentLoaded`（模块/延后脚本执行后）扫描现有 `[data-island]`；htmx 每次插入内容后在 `htmx:after:process`（或 `htmx.onLoad`，其等价于监听该事件）扫描新增节点并挂载。初始化必须幂等，先校验根元素仍在文档且未被标记；htmx SSE/属性处理在 DOM 交换前后的时序以 htmx 4 源码为准（`#processPartials` 先 `#processScripts` 再处理 partial）。
- **生命周期与销毁**：`mount` 返回 `{ destroy(): void }`；岛必须在 `destroy` 释放所有资源：xterm `dispose()`、CodeMirror `view.destroy()`、事件/定时器/`AbortController.abort()`、`ResizeObserver`/`IntersectionObserver` disconnect、WebSocket/fetch 取消、移除全局监听（优先 `addEventListener(..., {signal})`）。销毁触发点：(a) 根元素被交换/移除：**非 powered 岛根（无 `data-htmx-powered`）不会收到 `htmx:before:cleanup`**（该事件仅对 htmx 初始化的 powered 元素触发），必须以 `MutationObserver`（观察祖先/自身移除）或 `AbortSignal`/交换前显式销毁作为主销毁路径，可在 `htmx:after:swap` 检查旧 root `!isConnected` 清理已移除的 handle；仅对确认带 `data-htmx-powered` 的根才可监听 `htmx:before:cleanup` 辅助清理，不能作为唯一销毁来源；(b) htmx morph 默认跳过 `hx-morph-skip` 根，若未跳过必须确保 morph 不替换 root 内部节点，否则先销毁再重建；(c) 页面 `pagehide` 仅在非 bfcache 持久化（`event.persisted === false`）时释放；`pageshow` 持久化恢复（`event.persisted === true`）时重扫恢复，不无条件销毁 bfcache 页面。加载/挂载失败（含 `mount` 抛错）必须逆序执行已注册 `cleanupFns`、释放 `AbortSignal` 并隔离错误；非法 props、未知岛与 `terminal` 延期记录已处理状态，重复 `scan` 不重复派发事件；加载中的 `data-island-props` 更新在挂载完成后应用最新值。不得留有 orchestrator 全局定时器轮询 DOM。
- **容器约定**：岛 root 可声明 `hx-morph-skip`（防止 morph 改写内部 DOM）；不要用 `hx-preserve` 保留有复杂生命周期的大型岛，除非有浏览器测试证明销毁/重建正确。htmx 交换替换 island root 时，旧 handle 必须在清理阶段销毁，新 root 再挂载。

### 5.3 事件通信与数据边界

- **服务端 → 客户端**：(a) 服务端渲染的 `data-*` 属性/Props；(b) 2xx 响应的 `HX-Trigger` JSON 事件（§3.3）；(c) SSE 命名事件（htmx 派发 DOM 事件，detail `{data, id}` 或 `hx-sse` 文档所述 `{connection, message}` 事件名）；(d) htmx 生命周期事件 `htmx:after:process`/`htmx:after:swap`/`htmx:before:cleanup` 等。应用事件统一 `containix-` 前缀（如 `containix-toast`、`containix-activity`、`containix-refresh`；SSE `reset` 由 hx-sse 派发同名 DOM 事件，不另造 `containix-reset`）；不得使用 `htmx:` 前缀作为自定义事件名。事件 detail 只含展示所需纯文本/结构化无秘密数据，不得含 HTML 字符串或 token；监听端用 `textContent`/属性赋值，不拼 `innerHTML`。
- **客户端 → 服务端**：正常写操作通过 htmx 表单/`hx-post` 或小助手 `fetch` 同源请求（`credentials: "same-origin"`、`X-CSRF-Token` 从页面读取、`Accept` 明确、`Content-Type` 明确）；响应只接受本页约定的状态码/片段/头；不把 JSON API 页面化调用作为渲染通道（API Key/JSON API 面向自动化，页面用 Cookie 会话 + service）。
- **客户端内部**：岛之间不共享可变全局 store；需要协作时由页面上层小助手通过 `document.dispatchEvent(new CustomEvent("containix-...", {detail}))` 或明确 DOM 元素事件转发，detail 只读、无秘密；监听必须随岛销毁清理。页面级 `data-*` 状态（如 `data-dirty="true"`）用于 `reset` 提示。
- **CSRF/凭据**：CSRF token 通过服务端渲染 meta/`hx-headers` + 表单隐藏字段提供；小助手 `fetch` 写请求发送 `X-CSRF-Token`；不得从 `localStorage` 读 token，不把会话/CSRF 打印到日志；token 变更/登出后旧页面请求应得 401/403 且按 §3.3 处理。
- **SSE 小助手**：负责连接元素（§3.6）、`reset` 事件处理（重载/脏表单提示）、连接因 401 失败的登录跳转、`htmx:sse:error`/`htmx:sse:close` 的可访问状态提示（`role="status"`/`aria-live=polite`，不刷屏）；重连由 hx-sse 自身完成，不另写轮询定时器。

### 5.4 CSP 兼容逐岛要求（准入条件）

- **通用**：无内联 `<script>`/`<style>`（§3.5 的 nonce 主题块除外）、无 `on*`/`hx-on*`、无 `setAttribute("style")`、无 `new Function`/`eval`、无远程资源；所有脚本从 `/static/generated/` 自托管；`<script src nonce>` 为岛提供页面 nonce 读取点；`style-src-attr 'none'` 与 `script-src-attr 'none'` 在测试中保持，CSP violation（`securitypolicyviolation`）计数必须为 0。
- **CodeMirror**：必须通过 `EditorView.cspNonce.of(pageNonce)` facet 把页面 nonce 传给 `style-mod`（源码确认其将 nonce 设置到创建/复用的 `<style>`；无 nonce 时会注入无 nonce style 标签被 CSP 拒绝）。验证：打开 YAML 编辑器、输入、切换亮暗主题、销毁后无 `securitypolicyviolation`、无遗留 `<style>`/监听器。`#46` 已在 `yaml-editor` 岛实现该 facet，并在最后一个编辑器销毁后移除 `style-mod` 注入的 `<style>`（真实 Chrome E2E 验证零违规、无残留、销毁后恢复原生 textarea）。
- **xterm 6.0.0（硬性准入条件；#46 已按选项 2 延期，见 ADR 0028）**：源码无 nonce 选项，动态 `createElement("style")` 与 `setAttribute("style")` 在严格 CSP 下被拒（实测违规；样式不生效）。在保持 `style-src 'self' 'nonce-…'; style-src-attr 'none'` 且无 `unsafe-inline` 的前提下，落地终端岛前必须满足以下之一并留证据：
  1. 在仓库内以 pnpm patch（或等价受审计的依赖补丁）为 xterm 创建的 `<style>` 附加每页 nonce（通过传给终端的 nonce 选项），并把 `setAttribute("style", ...)` 改为 CSSOM 属性赋值/CSS 类（CSP 实测 CSSOM 允许），且 `xterm.css` 作为本地静态 CSS 打包；或
  2. 若无法在严格 CSP 下零违规运行 xterm，则将终端交互降级为不影响核心功能的只读/非交互实现或延期，并另立 ADR/需求变更；**禁止**通过放宽 CSP（`unsafe-inline`、允许 `style-src-attr`、移除 nonce）绕过。
  - **#46 决策（已执行）**：xterm 6.0.0 未打补丁，`terminal` 不进入构建封闭清单、静态加载映射与打包产物；运行时对 `data-island="terminal"` 仅标记 `data-island-state="deferred"` 并派发 `containix-island-unavailable`（`strict_csp_admission_unmet`），不加载 xterm、不产生 CSP 违规、不放宽任何 CSP 指令；替代路径为服务端只读/SSE HTML 片段。未来终端岛（#92/#148）须满足上述准入条件之一并更新 ADR/封闭清单/浏览器测试。
  #46/#148 必须提交浏览器断言：初始化终端、输入输出、主题切换、销毁全程 `securitypolicyviolation` 为 0，且无 `style` 属性写入；未满足前该岛保持禁用并在页面提供可用的非 JS/只读替代。
- **图表/上传**：只使用 Canvas 2D/SVG DOM 属性/CSSOM/class；库若注入无 nonce `<style>` 或 `setAttribute("style")` 则在选型阶段拒绝，或在构建时替换/换成自绘实现；上传进度用原生 `<progress>`/ARIA，不设内联样式。
- **htmx morph / SSE / 小助手**：morph 配置 `morphIgnore` 含 `style`（§3.1），不引入内联样式；SSE 及 htmx 加载已实测在严格 CSP 下无违规（需 #150/#151 回归断言）。

## 6. 静态资源构建、嵌入与缓存

### 6.1 输入、输出与内容哈希

- 源码输入：`web/src/app.ts`（htmx/SSE/加载器/小助手入口）、`web/src/islands/*.ts*`（按需分块）、`web/src/input.css`（Tailwind 入口、`@source`、`@theme inline`、本地 CSS 规则）；模板输入 `internal/ui/**/*.templ`（及需要扫描的 Go 文件，若有 class 字符串）。构建输出只写入 `internal/ui/static/generated/`（不入库；扩展 `.gitignore` 由 #46 更新；`internal/ui/static/` 仍保留非生成占位以保证 `//go:embed static` 在干净检出可编译）。
- **Tailwind**：`web/src/input.css` 必须显式声明作用域，例如 `@import "tailwindcss" source(none); @source "../../internal/ui"; @source "./";`（相对样式表路径；禁止只依赖 cwd 自动扫描导致 `internal/ui` 类丢失），并排除生成目录（`@source not "../../internal/ui/static";` 如需要）；语义 token 用 `@theme inline { --color-background: var(--cx-color-background); ... }` 映射（已实测生成 `var(--cx-...)`）。构建命令 `tailwindcss -i src/input.css -o <temp> --minify` 输出后由构建脚本按内容 SHA-256 前 12 位十六进制（小写）命名为 `app-<hash>.css`，不得只保留固定 `app.css` 作为生产引用。
- **esbuild**：`web/scripts/build-assets.mjs` 使用 esbuild JS API（`entryPoints={app: src/app.ts}`、`bundle`、`format=esm`、`splitting`、`minify`、`target=es2022`、`entryNames=[name]-[hash]`、`chunkNames=chunk-[hash]`、`legalComments=eof`、`metafile`，不产出 source map）输出到 `.tmp/` 暂存目录；入口与岛分块使用 esbuild 内容哈希名，CSS 使用 SHA-256 前 12 位十六进制命名；保留第三方许可声明并另生成排序确定的 `THIRD_PARTY_NOTICES.txt`；构建失败或发现封闭清单外岛入口/非预期文件时 fail-closed 且不覆盖既有产物；发布使用同文件系统暂存 + 目录锁 + 旧目录备份/失败回滚（成功删除备份），`mkdtemp` 的 0700 目录在发布前 `chmod 0755`（文件 0644）；失败注入/并发发布测试验证旧 manifest 与资产字节不变。`pnpm -C web run assets:verify` 双构建逐字节比对。
- **清单**：`web/scripts/build-assets.mjs`（无新增运行时依赖）写出确定性 `internal/ui/static/generated/manifest.json`（`version=1`，键排序固定、UTF-8、末尾换行、无时间戳/绝对路径）：`{"version":1,"app.js":"/static/generated/app-<esbuild-hash>.js","app.css":"/static/generated/app-<sha256-12>.css","entry":{"js":"app-<esbuild-hash>.js","css":"app-<sha256-12>.css"},"islands":{"chart":"chunk-<hash>.js","yaml-editor":"chunk-<hash>.js","upload":"chunk-<hash>.js"},"files":{"<file>":{"sha256":"<hex>","integrity":"sha256-<base64>"}}}`；顶层 `app.js`/`app.css` 与 `entry` 必须同时存在且一致；`islands` 必须精确为封闭清单 `chart`/`upload`/`yaml-editor`（拒绝缺失、null 或 `terminal` 等额外岛名）；`THIRD_PARTY_NOTICES.txt` 必须存在且非空。相同输入+锁定版本重复构建必须字节一致（#46 Go 测试与 `assets-verify` 断言），入口/岛分块/资产摘要均经 sha256/integrity 校验。
- **嵌入与解析**：`internal/ui` 用 `//go:embed static` 嵌入整个 `static/`；`LoadAssets`/`AssetURL(name)` 严格读取 `static/generated/manifest.json`（清单字节上限与解码前重复 JSON 键检测、`DisallowUnknownFields`、版本/文件名/岛名正则、必需顶层键/封闭岛集合/必需非空 notices、sha256/integrity 重算、生成目录仅允许 manifest/notices/已列普通文件，拒绝 `.map`/陈旧文件/符号链接/目录/设备），模板禁止硬编码 `/static/app.css`/`/static/app.js`（与旧骨架不同）。manifest 缺失/非法或键缺失时 `server.NewHandler` 启动失败、布局渲染失败（明确错误，不渲染空/未哈希链接）；`mise run build` 要求先执行 `mise run assets`（缺失 manifest 直接失败），Docker 资产阶段自动构建。纯组件/依赖测试使用 `server.WithAssets` 夹具（干净检出 `mise run verify` 通过）；涉及静态资源的嵌入一致性/内容测试在产物存在时运行，E2E 在 `mise run assets` 后运行；CI `web` 上传 `internal/ui/static/generated/`，`go` 在 `web/` 变更时下载 artifact、否则本地安装依赖并构建；`changes` 的 `go` 规则包含 `web/`，确保仅改 Web 也运行 Go 静态安全扫描/清单嵌入测试。

### 6.2 服务、缓存与版本

- `/static/generated/app-<hash>.js`、`app-<hash>.css`、chunk 文件由 Go 从嵌入文件系统按清单索引提供服务（仅清单列出的 `/static/generated/<hashed>` 与历史 `placeholder.txt` 占位），显式 `Content-Type`（JS `text/javascript; charset=utf-8`，CSS `text/css; charset=utf-8`），带安全头与强 ETag（内容 SHA-256）；哈希文件名使用 `Cache-Control: public, max-age=31536000, immutable`，`placeholder.txt` 非哈希回退使用 `public, max-age=3600` + ETag；不使用查询串版本（`?v=`），不依赖 CDN/对象存储，不在运行时从外部取资源；嵌入文件与清单摘要不一致时 fail-closed 404；静态路由 405 返回 `Allow: GET, HEAD`。
- HTML 页面/片段 `Cache-Control: no-store`，含 per-response CSP nonce，不可缓存；CSS/JS 的哈希文件名与 manifest 在二进制内随版本一起发布，发布新版本旧文件名自然失效，无需 runtime 改写 HTML 缓存策略。
- 资源缺失/未知路径返回 404（不返回 index.html/不回退到旧固定名）；嵌入静态目录不列出源码/模板/`.map`；`/static/generated/manifest.json` 不作为公开静态文件提供（或即使提供也仅无秘密，建议不挂载）。
- 生产二进制只包含嵌入产物，不包含 Node、Tailwind、esbuild；`pnpm` 构建仅在构建期/CI 使用。

## 7. 设计系统、主题与白标注入

### 7.1 Design tokens 与 Tailwind 映射

- 语义 token（CSS 自定义属性，亮/暗均可解析）作为唯一视觉变量：颜色 `--cx-color-background`、`--cx-color-surface`、`--cx-color-surface-raised`、`--cx-color-foreground`、`--cx-color-muted`、`--cx-color-muted-foreground`、`--cx-color-border`、`--cx-color-primary`、`--cx-color-primary-foreground`、`--cx-color-danger`、`--cx-color-danger-foreground`、`--cx-color-success`、`--cx-color-success-foreground`、`--cx-color-warning`、`--cx-color-warning-foreground`、`--cx-color-info`、`--cx-color-info-foreground`、`--cx-color-focus-ring`；形状 `--cx-radius-control`、`--cx-radius-panel`；字体使用系统字体栈（`font-sans`/`font-mono`，白色标签不改字体）。可扩展但不得改写既有语义。
- Tailwind 用 `@theme inline` 将语义 token 映射为 utility（`--color-background: var(--cx-color-background)`、`--radius-control: var(--cx-radius-control)` 等）；组件只使用语义 utility（`bg-surface`、`text-foreground`、`border-border`、`bg-primary`、`text-primary-foreground`、`rounded-control` 等），禁止在可品牌化表面写死 Tailwind 调色板类（`bg-blue-500`/`text-gray-600`）或硬编码颜色值。状态色不得仅靠颜色传达，必须配图标/文本/`aria`。
- 主题模式由服务端解析：`<html data-theme="system|light|dark">`（默认 `system`）；CSS 基础 `:root, html[data-theme="light"]` 定义亮色；`html[data-theme="dark"]` 定义暗色；`@media (prefers-color-scheme: dark) { html[data-theme="system"] { ... } }` 跟随系统；`color-scheme` 同步设置使原生控件/滚动条匹配。Tailwind `dark:` 变体如需使用，用 `@custom-variant dark (&:where([data-theme=dark], [data-theme=dark] *));`（并按 system 媒体条件补类或用语义 token 避免双份样式）；v0.1.0 优先语义 token 自动切换，不大量使用 `dark:`。
- 主题偏好 cookie `containix_theme`（非秘密，`Secure; SameSite=Lax; Path=/; Max-Age=31536000`，可被 JS 读取/写入）仅存 `light|dark|system`；服务端校验后写 `data-theme`，非法/缺失按 `system`。无 JS 时系统媒体查询仍工作（默认 `system`），显式切换为渐进增强；不新增 `user_preferences` 列/schema。

### 7.2 主题注入与非页面外置

- 每个 HTML 响应生成新的 CSP nonce；主题/白标 token 在 `<head>` 的本地 CSS `<link>` 之后经带 nonce 的 `<style nonce="{nonce}">` 注入，且**只注入经过服务端校验/规范化的声明**：品牌主色等为 6 位十六进制颜色（`^#[0-9a-fA-F]{6}$`）、圆角为 0..32 的整数映射为 `px`/rem，token 名固定常量；不得拼接任意 CSS/用户输入，不写 `style="..."` 属性，不把 token 写入 `<script>` 或 URL。默认（无白标配置）只渲染静态 CSS，不产生内联 `<style>`。
- 注入点仅限品牌可覆盖的变量（例如 `--cx-brand-primary-light`/`--cx-brand-primary-dark`、对应前景色、`--cx-radius-brand`），由静态 token 层映射到语义 token；缺失/非法/读取失败时回退默认 token，不产生半套主题。#45 布局已强制亮/暗主色成对校验（单侧有效即双双回退）、用 `RadiusProvided` 区分未提供与显式 `0px`，Logo 仅接受 `/files/branding/<单层安全文件名>`（拒绝百分号编码与点段）。品牌主色的亮/暗成对与写路径对比度（文本 4.5:1）由 #121 校验；前端渲染还需保证焦点环等非文本对比度 ≥3:1——若注入的主色与背景/表面不足 3:1，`--cx-color-focus-ring` 回退到满足对比的默认 focusing token，并在设置页提示（焦点环 3:1 仅前端提示，符合矩阵 BRAND-01）。
- 页面 head 不内联可执行脚本；主题模式已由服务端 cookie 决定，无首屏 FOUC 脚本需求；若未来增加首屏脚本必须为本地哈希 bundle + nonce，且不能使用内联脚本。
- 公共/认证页面与设置页同源使用同一 token 集；不允许页面局部覆盖 token 形成第二主题。

### 7.3 白标、登录定制与 #121/#122/#123 接口边界

| 承接 | 责任 | 不负责 |
| --- | --- | --- |
| #121 后端 | 白标的存储/校验/写路径裁决：主题亮暗主色成对、圆角 0..32、`login.{title,subtitle,footer}`、Logo/登录背景上传（PNG/JPEG 魔数/完整解码/尺寸/像素/拒绝动画/重编码剥元数据，遵循[安全基线](./security-baseline.md) 7.2）、`theme` 主色文本对比度 4.5:1 写校验、并发 PATCH 不丢更新、审计；实现 `GET /api/v1/settings/public` 固定 6 字段白名单（`system_name`、`logo_url`、`default_locale`、`registration_enabled`、`theme`、`login`），绝不暴露 `modules`/`security`/`agent`/`updated_by`/`logo_path`/`login.background_path`。 | 不定义前端 token 名/HTML 渲染；不把内部路径字段当公开 URL 返回。 |
| #122 后端 | 共享 `STORAGE_DIR` 约束、相对对象键存储、多副本共享卷校验与 `/ready` 写探测；品牌/Logo/背景文件的对象键与存储可读性；文件读取路由的严格校验与缓存/ETag 头由相应后端实现。 | 不决定页面主题/文案回退；不放宽共享存储/路径规则。 |
| #123 前端 | 消费 service 提供的公共设置/主题 ViewModel，映射到 §7.1 token 并生成 §7.2 的 nonce `<style>`；渲染 Logo、登录页标题/副标题/页脚、登录背景（只接受同源 `/files/branding/...` 校验路径或空，缺失/加载失败回退纯色/默认品牌，不显示破图/外部 URL）；设置页品牌/登录区块的表单与校验反馈；扩展设置页（#70 基础系统设置由 #70 提供，品牌区块由 #123 扩展）。 | 不直接读写存储/数据库；不新增 schema 列/公开字段；不在浏览器用 `fetch('/api/v1/settings/public')` 拼首屏（首屏由服务端注入 ViewModel）；不绕过 #121 校验放宽颜色/尺寸限制。 |
| #70 系统设置基础页 | 通用设置、模块开关、版本冲突刷新提示（409 `VERSION_CONFLICT`/`current_version` 用 `aria-live` 提示与显式刷新/重试，不静默覆盖）；页面遵循本文表单/422/并发约定。 | 不实现品牌/登录页定制细节（由 #123 扩展）。 |

- **公开设置消费**：页面/登录页由服务端调用 service 取得公开字段（不信任客户端），`logo_url`/背景只接受同源固定前缀（`/files/branding/<name>` 等由 service 校验的相对 URL）；模板属性转义并避免 CSS `url()` 拼接。登录背景优先用装饰性 `<img alt="" aria-hidden="true" class="...">` 或静态 class，不用 `style="background-image:..."`。
- **登录文案回退链（白标 → 目录）**：字段非空时使用白标文案（纯文本、转义、`white-space: pre-line` 保留换行，不解析 HTML）；为空时使用当前 locale 的文案目录键 `login.title`/`login.subtitle`/`login.footer`；目录缺键按 §8 回退 `default_locale` → `en` → key。系统名 `system_name` 非空优先，否则产品名 `Containix`（品牌名不翻译）。按语言分列登录文案不在当前切片（延期），白标字段为语言中立覆盖。
- **公开设置失败**：service 读取失败/不可用按 fail-closed 处理，登录页显示通用安全错误/可重试状态，不返回过期/部分配置或内部字段/路径；测试断言公开响应/页面只含白名单字段且无内部路径（`logo_path`、`login.background_path` 等）。
- 品牌对比度/焦点环提示等细节以本节与 BRAND-01 为准；#121 的字段形状（`theme` 内部对象、`login` 对象的确切子字段）以 #121 的 OpenAPI/实现为准，但前端只消费白名单内字段并遵循本文回退。

## 8. i18n（locale 与文案）

### 8.1 支持 locale、解析与 URL 策略

- 支持 locale 固定为 `en` 与 `zh-CN`（BCP 47 大小写规范化；`zh-cn` 等输入归一为 `zh-CN`）；其他值视为不支持；最终兜底 `en`。
- **URL 不带 locale 前缀/参数**（§2.1）；同一 URL 输出语言由请求属性决定，页面/片段响应 `Cache-Control: no-store` 并按需 `Vary: Accept-Language, Cookie`；API JSON 不按 locale 变化（错误码/消息为非契约英文诊断）。
- **解析顺序**（服务端中间件/页面渲染前完成，locale 放请求 context）：
  1. 已认证用户的 `user_preferences.locale`（仅有效支持值且非空）；
  2. Cookie `__Host-containix_locale`（`Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=31536000`，有效支持值）；
  3. `Accept-Language` 按 q 权重匹配支持 locale（忽略 `q=0`；`zh*` 匹配 `zh-CN`，`en*` 匹配 `en`；格式非法/无匹配跳过）；
  4. `GET /api/v1/settings/public` 的 `default_locale`（需为支持值；读取失败/非法跳过，不阻断通用回退）；
  5. `en`。
- **切换方式**：`POST /preferences/locale`（普通表单 POST，非 JSON API；字段 `_csrf`、`locale`、`return_to`，`action` 同源相对路径）：
  - CSRF/Origin 按[安全基线](./security-baseline.md) 2.3（会话/公开表单）校验；`return_to` 只接受通过同源相对路径校验的值，否则回退 `/`（防止开放重定向）。
  - `locale` 非支持值返回 422（整页表单错误或本地化 422 页面）；合法时设置 `__Host-containix_locale`；若已认证则通过 service 更新 `user_preferences.locale`（复用既有表，不新增 schema）。
  - 非 htmx 返回 `303 See Other` 到 `return_to`；`Cache-Control: no-store`；不返回 JSON。若使用 htmx 提交，仅 2xx + `HX-Redirect`；#45 已选定并实现两者，且经真实 Chrome 与 OpenChamber Web 验证（已认证用户偏好表更新仍由 #149 接入）。
  - 页面上的语言切换控件是原生表单（含 `_csrf` 与 `return_to=当前相对路径`），无 JS 也可用。
- 切换 locale 必须整页重载/重定向（服务端渲染语言变化），不尝试局部字符串替换；htmx 片段只使用请求解析出的 locale。

### 8.2 文案目录格式与缺键检查

- 目录文件位置固定为 `internal/i18n/locales/en.json` 与 `internal/i18n/locales/zh-CN.json`，由 Go `embed` 打包，服务端渲染只读；不得运行时下载/从 CDN 加载。Go 访问 API（由 #149 实现）至少提供 `i18n.WithLocale(ctx, locale)`、`i18n.T(ctx, key, args...)`（自动 HTML 转义由 templ 完成，`T` 只返回纯文本）、`i18n.FormatTime`/`i18n.FormatNumber` 等格式化帮助函数。
- JSON 根为对象；键为静态点分 `lower_snake_case`（如 `nav.environments`、`form.save`、`validation.required`、`empty.containers`、`error.retry`），调用点不得由用户输入拼 key；值可以是纯文本字符串或复数对象 `{"one":"...","other":"..."}`（`en` 需 `one`/`other`，`zh-CN` 仅需 `other`；同 key 不可混用字符串与复数对象）。占位符使用 `{name}`（仅字母数字下划线），纯文本、不含 HTML/脚本；换行仅用于模板明确支持的多行文案。
- **缺键/多余键检查**（Go 测试，`mise run test`，由 #149 落地）：每个支持 locale 与 `en` 基线比较逻辑 key 集合，缺键/多余键/重复 JSON key 失败；每个 key 的占位符集合与 `en` 一致（复数按允许类别检查且各类别占位符一致）；空字符串/空白值失败；非法 locale 文件/非法 JSON 失败；测试同时加载所有嵌入文件，保证构建产物中没有单语遗漏。
- **运行时回退**：按 §8.1 解析 locale 后，`T` 依次查 `locale` → `default_locale`（有效时）→ `en`；仍缺则返回 key 本身并记录一次性 warning（不 panic、不把用户数据拼进 key/日志）；发布前测试已保证缺键在交付目录中不存在。白标登录文案回退见 §7.3（字段覆盖优先，再走 locale 目录）。
- 所有用户可见文案必须来自目录（含按钮、标题、占位符、`aria-label`、`title`、`alt`、空态/错误态/通知/确认/tooltip/日期数字标签）；服务端不直接拼接英文句子；复数/单位/日期通过目录与统一格式化；错误码到文案的映射按稳定 `FieldError{field,code}` 进行，不直接展示 API `message`。JS 岛不维护第二份文案目录；需要的文本通过服务端渲染的 `data-*`/模板提供，或复用同源的 `lang` 与固定无语义符号。
- 日期/数字/时间：API 时间保持 RFC 3339 UTC 毫秒；页面显示由统一 `i18n.FormatTime`/`FormatNumber` 按 locale 生成，日期时间必须带 `<time datetime="<RFC3339 UTC>">` 且使用 24 小时制+明确时区（默认 UTC 标注 `UTC`）；数字分组/小数按 locale 规则（en/zh-CN 测试固定样例）；可选 JS 本地时区增强必须保留 `datetime` 与绝对时间 `title`，不得只显示相对时间。

## 9. 无障碍与浏览器支持

### 9.1 无障碍（WCAG 2.2 AA 目标）

所有页面、片段更新、模态/对话框、表单与 JS 岛以 WCAG 2.2 AA 为目标（#150 审计、#152 人工验证）：

- **语义与结构**：`<html lang>` 与当前 locale 一致；每页唯一 `<h1>`，标题层级不跳级；landmarks（`header`/`nav`/`main`/`aside`/`footer`），skip link 指向 `#main`；表格有 `<caption>`（可视觉隐藏）与 `<th scope>`；列表用列表语义；图标按钮有可访问名称；装饰图 `alt=""`，内容图/Logo 有 `alt`；不从颜色/位置/形状单独传达信息。
- **键盘与焦点**：所有交互控件可 Tab 到达、Enter/Space 激活、方向键用于复合控件（菜单/tabs/树按 ARIA APG）；禁止键盘陷阱；模态使用原生 `<dialog>`（`showModal` 提供焦点限制/Esc；JS 小助手管理打开时焦点与关闭后焦点返回触发元素），非原生自定义模态必须实现焦点陷阱/`aria-modal`/背景 inert；对话框有 `aria-labelledby`（可加 `aria-describedby`）；路由/片段更新后保持合理焦点（422 聚焦错误汇总、成功更新聚焦新内容标题或保留触发点）；`:focus-visible` 清晰可见，焦点环对比度 ≥3:1 且不被 sticky 顶栏/底部遮挡（WCAG 2.2 2.4.11）；不要移除 outline 而无替代。
- **表单与错误**：每个输入有显式 `<label for>`（占位符不能替代 label）；必填/帮助/错误通过 `aria-describedby` 关联；错误时 `aria-invalid="true"`；422 错误汇总 `role="alert"`/`aria-live` 并在交换后聚焦（§3.3）；错误消息说明问题与修正建议，保留非秘密输入；目标尺寸至少 24×24 CSS px（2.5.8）或足够间距；拖拽上传必须有等价的键盘可操作按钮（2.5.7 Dragging Movements）；认证支持密码管理器与粘贴（不阻止粘贴/不设认知测试，3.3.8）；跨步骤不重复索取已填写信息（3.3.7）；登录/帮助入口位置一致（3.2.6）。
- **动态内容与 `aria-live`**：Toast/成功提示用 `role="status"` 或 `aria-live="polite"`，错误用 `role="alert"`/assertive；活动中心/SSE 增量默认不打断读屏（`aria-live="off"` 或独立礼貌状态区，仅关键任务状态变更汇总告知）；纯装饰动画 `aria-hidden`；加载中 `aria-busy="true"` + 文本/`sr-only` 状态；不无限刷屏播报重连心跳；`reset` 提示使用对话框/`role="alert"` 并说明原因。
- **对比度与主题**：正文 4.5:1、大文本 3:1（WCAG 1.4.3）；非文本/控件边界/焦点指示 ≥3:1（1.4.11）；白标亮/暗主色成对与写路径校验见 §7；状态色（成功/警告/错误/信息）默认 token 满足对比且不只靠颜色；禁用态可低对比但不作为必要信息唯一来源；暗色主题同样满足。
- **动效与适配**：`prefers-reduced-motion: reduce` 时关闭/缩短非必要过渡、平滑滚动和 loading 动画（保留功能性状态变化）；无闪烁（≤3 次/秒）；支持 200%/400% 缩放与 320 CSS px 宽度重排（无横向滚动条、不截断内容，表格/代码/终端容器内部可滚动）；文本间距 1.4.12（不固定行高/字距导致裁剪）；布局在桌面/平板/手机宽度可用（#147/#152 验证）。
- **测试**：组件单测断言 label/aria/错误关联/根 id；浏览器断言（#150/#151）覆盖键盘导航、焦点可见与返回、模态焦点陷阱、422 聚焦/`aria-invalid`、`aria-live` 区域存在、对比度计算（token/样式）、reduced-motion 媒体查询生效、无正 tabindex>0、无空按钮/图片缺 alt；人工清单 #152 按 §9.2 与 [人工界面验收清单](../dev/manual-ui-checklist.md) 执行。

### 9.2 浏览器支持矩阵与渐进增强

| 浏览器 | 支持下限 | 验证方式 |
| --- | --- | --- |
| Chrome / Chromium / Edge（桌面） | 111+（Tailwind 4 官方最低；ES2022 目标） | CI chromedp（`mise run test-e2e`，#151）使用本机 Chrome；发版前最新稳定版人工/自动抽查 |
| Firefox（桌面） | 128+（Tailwind 4 官方最低） | 发版前/人工清单抽查关键流程（#152）与 CSS/表单/htmx 行为 |
| Safari（macOS/iOS） | 16.4+（Tailwind 4 官方最低） | 发版前/人工清单抽查关键流程（#152）与表单/键盘/主题 |
| 其他/旧浏览器 | 不保证；不支持 IE；不在不支持浏览器上做兼容补丁/多构建 | 降级为无样式/无 JS 的基础 HTML 可用 |

- 构建目标固定 esbuild `--target=es2022`（与支持下限一致）；Tailwind 4 已按现代浏览器生成 CSS，使用 `color-mix`/cascade layers/`@property` 等特性前确认支持范围，不为旧浏览器加传统回退；不引入 polyfill CDN。若使用 `field-sizing`、`@starting-style`、`text-wrap: balance` 等边缘特性必须视为可选增强并有可接受回退。
- **渐进增强**：无 JS/脚本失败时，GET 导航与页面、原生链接、原生表单提交（POST → 303 PRG 或 422 整页含错误）、登录/登出/注册、筛选/分页/下载/上传（原生 file input + submit）必须可用；htmx 局部更新、SSE 实时更新、模态、终端/YAML编辑器/图表、上传进度、主题切换可退化为整页/基础控件，不得让核心操作只依赖 JS 或只依赖 htmx。JS 岛失败/加载失败时页面其余部分仍可用，显示可访问的降级提示。
- 浏览器矩阵的实测版本与结果记录在 #151/#152 报告（`.tmp/` 截图/日志），不把运行结果提交入库；若最低版本与 htmx/templ 实际行为冲突，先更新本文/ADR 再调整实现。

## 10. 安全与输出编码要点（引用基线）

- 所有 HTML 由 templ 输出并默认转义；禁止 `templ.Raw` 用于用户/外部/事件数据；仅静态可信常量可经评审使用 `templ.Raw`。禁止 `style` 属性、`on*`/`hx-on*`、`js:`/`javascript:` URL、`innerHTML` 写入未转义内容。
- URL 类属性依赖 templ 的 URL 消毒；htmx 的 `hx-get/post/...` 不是 templ 识别的 URL 属性，必须由服务端用已验证的站内路径/UUID/`url.Values` 生成并转义，禁止把用户输入直接拼入 `hx-*` 属性或 `hx-vals`/`hx-headers` JSON。
- CSRF/Origin、Cookie 属性、模块门控、授权/审计、敏感响应 `no-store`/`Clear-Site-Data`、错误脱敏、上传/路径安全按[安全基线](./security-baseline.md)与 ADR 0016–0018；本文不降低任何基线要求。
- 表单/片段响应不得包含堆栈、SQL、内部路径、原始密文、请求/响应头中的秘密、完整用户邮箱等；错误仅在服务端日志记录带 `request_id` 的安全分类。
- 安全头与 CSP 由共享中间件统一设置（包括错误/404/422/429/SSE 响应）；页面片段与整页均带 `X-Content-Type-Options: nosniff`、`Cache-Control: no-store` 与基线列出的其余头；CORS 保持同源、不输出 `Access-Control-Allow-*`。

## 11. 验收与测试落点

### 11.1 下游 issue 断言映射（实现时必须纳入测试/门禁）

| 承接 issue | 必测断言 / 验收物 |
| --- | --- |
| #45 组件库/布局/htmx 约定 | primitive/layout/feature/page 分层与依赖方向；所有页面/片段用显式 Props；空态/错误态/未知 vs 0 渲染；表单 422 块根 id/`data-field`/字段集合与 API 一致、保留输入（密码不回显）；`hx-status:422` 与 `hx-disable`（`findAll`）/`hx-sync` 模板断言；`HX-Request-Type` 整页/片段矩阵与 `Vary`；`HX-Trigger` 仅 2xx；纯 `<hx-partial>` 跳过主交换；401 重定向与非 htmx 303 PRG；422/其他错误（401 登录跳转除外）不带 `HX-Trigger`/`HX-Redirect`；`Accept` 解析包含 `text/html` 而非相等断言；缓冲渲染失败不写半截响应；无 `style` 属性/`hx-on`/`js:`/内联脚本；CSRF 隐藏字段与 inherited headers；固定硬编码文案/内联样式静态扫描；页面/片段/API 共用 service/授权/审计（依赖边界）。 |
| #46 资源与 JS 岛运行时（已落地；xterm 按 ADR 0028 延期） | `mise run assets` 输出 `internal/ui/static/generated/` 哈希 JS/CSS/chunk/manifest 与许可声明，重复构建字节一致；manifest 缺失/损坏 fail-closed；HTML 使用哈希 URL 且 `/static/*` immutable/强 ETag/安全头；无 CDN/外部运行时请求；无固定 `app.js/app.css` 残留；esbuild splitting 动态 chunk 同源可加载；CodeMirror `EditorView.cspNonce` 下零违规且销毁无遗留样式；**xterm 严格 CSP 零违规准入（未满足前禁用；#46 已延期且不打包）**；htmx/SSE/morph 零 CSP violation；加载/销毁/多实例/htmx 换入换出无泄漏；越权/缺资源 404；不嵌入 `.map`/源码；许可声明保留。 |
| #58 授权引擎 | 页面/片段/动作调用同一授权判定；菜单/按钮显隐来自访问面；隐藏不代替服务端拒绝；403/404 防枚举在页面/片段表现一致（对象层 404 与不存在相同）；拒绝审计按路由元数据；不得在模板/handler 复制授权规则。 |
| #70 系统设置基础页 | 通用设置/模块开关表单走 422 片段/整页回退；409 `VERSION_CONFLICT` 带当前版本提示（可访问 `aria-live`）与显式刷新/重试不静默覆盖；CSRF/Origin；并发不丢更新；无内联样式/脚本；访问面显隐与后端门控一致；主题/登录区块扩展点留给 #123 不重复实现。 |
| #121/#122/#123 白标/存储/注入 | #121 写校验（主色亮暗成对、圆角 0..32、文本对比 4.5:1、Logo/背景图像类型/大小/像素/拒绝动画/重编码剥元数据）、公开 6 字段白名单与无内部路径泄露、并发 PATCH 不丢更新；#122 共享存储相对键/写探测/多副本约束；#123 token 映射与服务端注入、nonce `<style>` 仅含校验值、无 `style` 属性、logo/背景坏图回退、登录文案与缺失回退链、公开设置失败 fail-closed、设置页品牌区块无新 schema；无客户端首屏 fetch 公共设置；焦点环 3:1 回退/提示。 |
| #61 团队/角色/环境访问/对象归属页面 | 44 条页面/片段路由（含 13 条 `surface=fragment` 写路由）完整 `RouteMeta` 且不进公开 OpenAPI；复用 `internal/authzadmin.Service` 与 `internal/authzengine` 双保险；访问面驱动按钮/侧栏显隐且直写仍 403/404；htmx 4 显式继承、`hx-status:422/409/412/428/4xx` 片段与整页回退、成功 `<hx-partial>` 与仅 2xx `HX-Trigger`、`Vary`/`no-store`/per-response CSP nonce/无内联样式脚本、原生 `<dialog>` 与 422 焦点/ARIA 关联、中英 i18n 完整；对象访问卡片 `page.ObjectAccessCard` 供 M4 详情页复用，六类规范字面量整页/片段路由与 `last_team_owner`/`role_in_use` 409、标签 428/412 提示经真实 Chrome E2E 验证零 CSP 违规。 |
| #147 页面矩阵全量核对 | 对照[功能-页面-API 对齐矩阵](./feature-page-api-matrix.md) 62 个页面路由核对：规范路径/无 locale 前缀、访问面显隐、加载/空/错误/未知态、桌面/平板/手机宽度、locale/主题/白标、键盘/焦点/错误关联、控制台零错误与零 CSP violation、无 CDN/失效链接、片段与整页双表示。 |
| #148 重交互岛统一收口 | 岛清单与生命周期契约（mount/destroy/多实例/htmx 换入换出）；xterm 二进制帧与严格 CSP 零违规；CodeMirror YAML `cspNonce`、销毁无残留 `<style>`；图表用 Canvas/SVG/class 无内联样式；日志虚拟滚动（实时流不补发、无游标依赖）；上传/下载（拖拽+键盘等价、进度 ARIA、CSRF）；快捷键不劫持浏览器/不冲突且可发现；表格列配置仅偏好存储、损坏回退默认、无行数据缓存；无前端数据仓库。 |
| #149 双语文案与缺键检查 | `en.json`/`zh-CN.json` 加载；缺键/多余键/重复键/空值/占位符不一致/复数类别非法全部测试失败；运行时回退链 locale → default_locale → en → key 且记录告警；所有模板不硬编码文案静态扫描；`POST /preferences/locale` CSRF/Origin/`return_to` 校验/303/`__Host-containix_locale`/用户偏好更新；`Accept-Language` 解析与 cookie/用户偏好优先级；日期/数字格式化样例与 `<time datetime>`；白标登录文案回退链；`Vary`/`no-store`。 |
| #150 无障碍与前端安全审查 | WCAG 2.2 AA 检查清单：landmark/标题/skip link/label/`aria-describedby`/`aria-invalid`/`aria-live`/模态焦点管理/键盘可达/焦点可见与不被遮挡/目标尺寸/拖拽替代/对比度计算/reduced-motion/缩放重排；XSS 载荷（HTML/属性/URL/`hx-*`/`hx-vals`/JSON/`templ.Raw`）验证转义/消毒；CSP 严格头、nonce 随机与不复用、零 `unsafe-inline`/`unsafe-eval`、零 `style` 属性/`on*`/`hx-on`/`js:`；422/401/SSE 片段 XSS；重复提交/`hx-sync`+服务端约束；CSRF token 不泄露；响应头/缓存/CORS 按基线。 |
| #151 chromedp 关键 E2E | 关键流程浏览器套件（`CONTAINIX_E2E=1`）：登录/会话过期/登出/角色可见性、环境与 Agent、Docker/Stack、K8s/Helm、SSE 活动中心断线重连与 `reset` 提示/恢复、审计、节点文件核心工作流；含 422 交换与焦点、`hx-status:422`、纯 `<hx-partial>` 多区域、`HX-Trigger` 仅 2xx、401 跳转（401 仅 `HX-Redirect` 例外）、422/其他错误无 `HX-Trigger`/`HX-Redirect`、无 JS 表单回退、无 CSP violation、控制台无错误、主题/locale 切换。 |
| #152 人工验收清单执行 | 按更新后的[人工界面验收清单](../dev/manual-ui-checklist.md) 用 OpenChamber Web 检查非核心/边缘页面与上述浏览器矩阵；截图/日志放 `.tmp/`；记录浏览器版本、语言/主题、键盘/读屏要点、发现的偏差与阻塞项；不进入 CI。 |

### 11.2 当前可验证的纯文档检查清单（本 issue）

- `mise run docs-check` 通过：中英镜像文件成对、语言切换链接、相对链接与 ADR 索引登记；新增/修改文档在 `docs/zh-CN` 与 `docs/en` 同步。
- [ADR 0020](../adr/0020-web-ui-engineering-conventions.md) 已登记在 `docs/{zh-CN,en}/adr/README.md`，状态为“草案（待评审）”；本文已登记在 `docs/{zh-CN,en}/specs/README.md`。
- 本文所有决策均可追溯到已核实的官方文档或本地源码（§13），不声称任何 UI 已实现、已评审通过或性能/无障碍已验收；未决项（§12）明确列出。
- 引用的页面路径、API 路径、错误码、CSP/安全头、公开设置 6 字段、`RouteMeta` 字段与既有规格一致；未新增 schema 列/表；未在文档中写入私有仓库名、提交 SHA、内部路径或秘密。
- 下游 issue 映射与断言清单覆盖 #45/#46/#58/#70/#147–#152/#121–#123 的范围；浏览器矩阵与渐进增强/无障碍断言可转化为 #150/#151/#152 的测试/人工条目。
- 本 issue 只改文档；实现前 `mise run verify` 仍只验证既有代码、工具与文档门禁。

## 12. 未决、风险与协调

- **草案待评审**：htmx 4 约定、组件分层、CSS 构建/哈希、locale 策略、xterm 准入与无障碍目标均需评审确认；评审通过前保持草案状态，不得标记已采纳。
- **xterm 6.0.0 与严格 CSP 的硬冲突（#46 已按选项 2 延期，见 ADR 0028）**：源码无 nonce 选项且注入无 nonce `<style>`/`style` 属性；严格 CSP 下不可直接运行。已在 #46 决定不采用高风险压缩源码补丁、不把 `terminal` 纳入封闭清单/打包，运行时仅报告 `deferred` 并提供只读/SSE 替代；未来按 §5.4 准入条件（受审计 pnpm patch 或上游 nonce 支持 + 真实 Chrome 零违规）重新评估，禁止放宽 CSP。
- **需真实浏览器确认的 htmx 行为**：`hx-status:422` 交换与焦点、`HX-Redirect` 在 401 上的处理、纯 `<hx-partial>` 的 `swapEmpty` 覆盖细节、`HX-Trigger` 在 finally 的处理、hx-sse 命名/无名事件与 `Last-Event-ID`、`hx-sse:connect` 的 `HX-Request-Type`（须非 body 连接元素）、morph 在含岛页面上的清理/重初始化；由 #45/#151 在真实 Chrome 验证，发现偏差以升级/锁定版本或补充 ADR 解决，不静默偏离。
- **SSE 片段流与 OpenAPI**：`/api/v1/events/stream` 的 htmx HTML 片段表示与公开 OpenAPI `StreamEvent` 的关系已在 §3.6 固定（仅非 htmx 请求进入 JSON 契约），需 #62/#45/#151 在契约测试与浏览器测试中验证 `Vary`、401、reset 与帧格式；若 #44 的事件模型需要改变片段字段/事件名，先更新本文/ADR。
- **资源构建与 CI（#46 已落地）**：`web/scripts/build-assets.mjs` 生成内容哈希资产与 `manifest.json`/`THIRD_PARTY_NOTICES.txt` 到 `internal/ui/static/generated/`（不入库）；`.gitignore`/`.dockerignore`/CI artifact/`Dockerfile` 已同步；`mise run assets-verify` 校验确定性；`mise run build` 要求已有 manifest；干净检出 `mise run verify` 通过（夹具/条件测试），`mise run test-e2e` 自动安装依赖并构建资产；CI `go` 在 `web/` 变更时下载 `web-assets` artifact，否则本地安装依赖并构建。
- **Tailwind 源码扫描**：`input.css` 使用 `@source "../../internal/ui"`、`@source "./"` 与 `@source not "../../internal/ui/static"`（相对样式表路径）避免扫描生成目录；生成 CSS 测试断言关键类（`.cx-island`/`.cx-chart-*`/`.htmx-indicator`/token 变量）存在且无远程 URL。若模板/组件目录调整必须同步更新 `input.css`。
- **CodeMirror/图表依赖注入样式**：CodeMirror 必须使用 `cspNonce`（#46 已实现）；图表/上传骨架仅用 SVG 属性/CSS 类/原生控件，无内联样式；未来选型图表库、YAML 语法扩展或上传传输（#93/#102/#148）若注入无 nonce 样式/`setAttribute("style")` 需在引入前评审/替换；依赖升级需重跑 CSP 探针。
- **无障碍与白标风险**：白标品牌色仅写路径校验文本 4.5:1，动态主题组合（如主色上的状态色、hover/disabled）仍需前端对比度测试；白标登录背景/Logo 上传由 #121 校验，页面坏图/外部 URL/存储不可用回退需 #123 测试；屏幕阅读器人工验收范围与浏览器矩阵由 #152 记录，CI chromedp 不能替代真实读屏验证。
- **i18n 与 schema**：v0.1.0 仅 `en`/`zh-CN`，其他语言/按语言登录文案/完整 CLDR 复数与 RTL 延期；`user_preferences.locale` 为既有列，不新增 schema；默认 locale 的配置校验与公开设置失败策略需 #121/#123/#149 对齐。
- **跨文档协调**：exec 二进制帧/旧文本兼容与 WebSocket 关闭码已由 #35 固定在 [Agent 与隧道协议 v1](./agent-tunnel-protocol-v1.md) 第 2.4/8 节与 ADR 0021/0022（草案，待评审），终端岛实现与浏览器测试按该规范对齐；若 #62 定义 `StreamEvent` schema 或 #66 定义审计事件名，需要回写本文相关引用与测试；本文不重复其定义。

## 13. 来源

- htmx 4.0.2 官方文档与 reference（2026-12-25 查阅）：https://four.htmx.org/docs · https://four.htmx.org/reference/attributes/hx-status · https://four.htmx.org/reference/attributes/hx-disable · https://four.htmx.org/reference/attributes/hx-preserve · https://four.htmx.org/reference/headers/HX-Request · https://four.htmx.org/reference/headers/HX-Request-Type · https://four.htmx.org/reference/headers/HX-Trigger · https://four.htmx.org/reference/headers/HX-Redirect · https://four.htmx.org/reference/headers/HX-Location · https://four.htmx.org/reference/config/htmx-config-implicitInheritance · https://four.htmx.org/reference/config/htmx-config-noSwap · https://four.htmx.org/reference/config/htmx-config-morphIgnore · https://four.htmx.org/reference/config/htmx-config-morphSkip · https://four.htmx.org/reference/config/htmx-config-includeIndicatorCSS · https://four.htmx.org/extensions/hx-sse · https://four.htmx.org/extensions/hx-csp
- htmx 4.0.2 本地源码（2026-12-25 核对）：`web/node_modules/htmx.org/dist/htmx.js`（`#attributeValue`、`#handleStatusCodes`、`#processMainSwap`、`#processPartials`、`#extractHxHeaders`、`#handleHeadersAndMaybeReturnEarly`、`#handleTriggerHeader`、`#morph`、`#cleanup`、`onLoad`）与 `dist/ext/hx-sse.js`（`parseSSE`、`handleSSEResponse`、命名/无名事件、重连与清理）。
- templ 0.3.1118 官方文档与本地模块源码（2026-12-25 查阅）：https://templ.guide/core-concepts/components · https://templ.guide/syntax-and-usage/fragments · https://templ.guide/server-side-rendering/streaming · https://templ.guide/syntax-and-usage/template-composition · https://templ.guide/security/content-security-policy · https://templ.guide/security/injection-attacks · https://templ.guide/syntax-and-usage/attributes · https://templ.guide/syntax-and-usage/script-templates · https://templ.guide/integrations/internationalization · `github.com/a-h/templ@v0.3.1118` 的 `runtime.go`/`fragment.go`/`flush.go`/`handler.go`/`jsonscript.go`/`scripttemplate.go`。
- Tailwind CSS 4.3.5 官方文档与本地 CLI 实测（2026-12-25 查阅）：https://tailwindcss.com/docs · https://tailwindcss.com/docs/compatibility（浏览器支持 Chrome 111 / Safari 16.4 / Firefox 128）· https://tailwindcss.com/docs/detecting-classes-in-source-files（`@source`/`source()`/`source(none)`）· https://tailwindcss.com/docs/theme（`@theme`/`@theme inline`）· https://tailwindcss.com/docs/dark-mode（`@custom-variant dark` 与 system 主题）· 本地 `web/node_modules/.bin/tailwindcss --help` 与构建探针（`@source` 相对样式表、`@theme inline` 生成 `var(--cx-...)`、CLI 不产出哈希文件名）。
- esbuild 0.28.2 官方 API 文档与本地 CLI 实测（2026-12-25 查阅）：https://esbuild.github.io/api/（`entryNames`/`chunkNames`/`splitting`/`metafile`/`[hash]`/`legalComments`）· 本地 `web/node_modules/.bin/esbuild --help` 与打包探针（`--format=esm --splitting --entry-names='[name]-[hash]' --chunk-names='chunk-[hash]'` 产出动态 chunk 与 metafile）。
- CodeMirror / xterm 本地源码（2026-12-25 核对）：`web/node_modules/.pnpm/@codemirror+view@6.44.3/node_modules/@codemirror/view/dist/index.js`/`.d.ts`（`EditorView.cspNonce` facet；`StyleModule.mount` 传入 nonce）· `web/node_modules/.pnpm/style-mod@4.1.5/node_modules/style-mod/src/style-mod.js` · `web/node_modules/@xterm/xterm/lib/xterm.js`（`createElement("style")`/`setAttribute("style")`，无 nonce 支持）与 `web/node_modules/@xterm/xterm/package.json`。
- 严格 CSP 行为探针：本机 Chrome 159.0.8154.113 headless、临时页面（`.tmp/`，不入库），按安全基线 8.1 CSP 验证 CSSOM 属性赋值/`setAttribute("style")`/带与不带 nonce 的 `<style>`/`adoptedStyleSheets`/htmx 4.0.2 加载/CodeMirror `cspNonce`/xterm 6.0.0 `securitypolicyviolation`。
- #46 资源/岛运行时验证（2026-12-26）：`web/scripts/build-assets.mjs` 构建重复字节一致（`.tmp/` 双构建）；`internal/ui` 清单/嵌入/静态测试、`internal/httpx` CSP 测试、`internal/server` 静态清单索引测试；`e2e/islands_test.go` 在真实 Chrome 验证 hashed 入口/chunk 加载、`strict-dynamic` 零 CSP 违规、CodeMirror nonce/输入/销毁清理、chart 事件/更新、htmx 片段换入换出销毁旧 nonce-less 岛根、错误隔离、重复初始化防护与运行时 stop/start。
- WCAG 2.2（W3C Recommendation，2026-12-25 查阅）：https://www.w3.org/TR/WCAG22/ · https://www.w3.org/WAI/WCAG22/quickref/（1.4.3、1.4.11、1.4.12、2.1.1、2.2.2、2.4.7、2.4.11、2.5.7、2.5.8、3.2.6、3.3.7、3.3.8、4.1.3 等）。
- 关联规格：[API 契约规格](./api-contract.md) · [安全基线](./security-baseline.md) · [非功能能力决策表](./non-functional-decisions.md) · [功能-页面-API 对齐矩阵](./feature-page-api-matrix.md) · [ADR 0010](../adr/0010-sse-cursor-and-reconnect.md) · [ADR 0019](../adr/0019-api-contract-and-route-conventions.md) · [ADR 0020](../adr/0020-web-ui-engineering-conventions.md) · [测试](../dev/testing.md) · [门禁](../dev/gates.md) · [人工界面验收清单](../dev/manual-ui-checklist.md)。

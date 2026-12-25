# ADR 0020：Web UI 工程规范与交互岛边界

[English](../../en/adr/0020-web-ui-engineering-conventions.md)

> 状态：草案（待评审）

## 背景

[ADR 0001](./0001-go-htmx-stack.md) 与 [ADR 0003](./0003-web-and-api.md) 已选择 Go 1.27、templ 0.3.x、htmx 4 与 Tailwind CSS 4，并要求页面/API 共用 service 与授权、handler 保持薄层；[ADR 0018](./0018-transport-content-and-security-headers.md) 固定了不含 `unsafe-inline`/`unsafe-eval` 的严格 nonce CSP；[ADR 0019](./0019-api-contract-and-route-conventions.md) 固定了 API 外壳、路由元数据与 htmx 响应总则；[ADR 0010](./0010-sse-cursor-and-reconnect.md) 将 SSE 片段流格式留给 #34/#45。既有文档尚未固定：htmx 4 显式属性继承与 morph/partial 边界、templ 组件分层与 Props 规范、JS 交互岛与资源构建、内容哈希嵌入与缓存、设计 token/主题/白标注入边界、locale 与文案缺键检查、无障碍/浏览器矩阵与下游测试落点。没有这些约定，下游 #45/#46/#58/#70/#147–#152 与 #121/#122/#123 会各自实现并产生口径漂移、CSP 绕过或页面/API 授权分叉。

## 决策

规范细节、常量与可执行断言见 [Web UI 工程规范](../specs/web-ui-conventions.md)（草案，待评审）。本 ADR 固定以下决策：

- **页面/片段路由与呈现**：页面路由沿用矩阵规范路径，不使用 locale 前缀/查询参数；GET 页面在 `HX-Request: true` 且 `HX-Request-Type: partial` 时返回片段，`full`/缺失/未知/非 htmx 一律整页；`Vary: HX-Request, HX-Request-Type`（并按需追加 `Accept-Language`/`Cookie`）与 `Cache-Control: no-store`。独立片段仅用 `/partials/<domain>/<name>`；写操作显式 POST，非 htmx 303 PRG；全部页面/片段/动作路由登记完整 `RouteMeta`。
- **htmx 4 约定**：保持 `implicitInheritance=false`，属性继承仅允许父元素显式 `:inherited` 的白名单（`hx-headers`、`hx-target`、`hx-swap`、`hx-indicator`、`hx-confirm`），请求动词/`hx-action`/`hx-trigger` 禁止继承；不用 `:append`。422 使用 `hx-status:422` 将 422 HTML 错误块按 `swap:outerHTML target:#<form>-errors` 换入稳定错误容器，保持 422 状态、非 JSON、错误块根 id/`data-field`/`aria-live` 与 API 字段错误同源；422/401 与双表示响应带 `Vary`。`HX-Trigger` 仅在 2xx 发送（4.0.2 源在 finally 处理所有响应的 `HX-Trigger`，仅 3xx 不处理响应头）；`HX-Redirect`/`HX-Location` 业务跳转仅 2xx，唯一例外是未认证/会话失效 401 登录跳转按规范 §3.3/API 契约 6.4 携带 `HX-Redirect`；422 及其他错误不得携带 `HX-Trigger`/`HX-Redirect`（`HX-Redirect` 在状态码/`hx-status:422` 前被处理会破坏错误交换；`HX-Trigger` 按本契约仅 2xx 发送）；目标为经 `return_to` 校验的同源相对路径（JSON/SSE 预连接 401 使用外壳，客户端小助手跳转）；不虚构 `HX-Partial`。多区域优先 `<hx-partial>`（纯 partial 默认跳过主交换，不依赖 `swapEmpty:true`），`hx-swap-oob` 仅一对一；内置 `innerMorph`/`outerMorph` 仅在需保留焦点/光标/滚动/第三方 DOM 状态且同构稳定时使用，`morphIgnore` 必含 `style`，岛根 `hx-morph-skip`，不用于 422/普通列表/模态；使用 `hx-disable`（`find` 仅取首个匹配、`findAll` 取全部；4.0.2 无 `hx-disabled-elt`）与 `hx-sync` 防重复提交。
- **SSE 流与片段渲染**：单一可续传流仍为 `/api/v1/events/stream`；非 htmx 请求保持 JSON SSE 契约（`StreamEvent`）；仅 `HX-Request: true` + `HX-Request-Type: partial` + `Accept` 含 `text/html` 时返回 HTML 片段表示（无名事件 `data:` = `<hx-partial>`，命名 `reset` 事件携带新游标与 JSON `reason/oldest_retained/latest` 并由小助手处理重载/未保存编辑提示；`Vary: Accept, HX-Request, HX-Request-Type, Cookie`、no-store、安全头）；帧由统一写入器生成（每数据/`reset` 带 `id:`、多行 `data:` 转义、心跳/`retry:3000`）；客户端用 hx-sse fetch 流 + `Last-Event-ID` 重连，3s 延迟、背景暂停；共享游标/授权重校验/背压语义按 ADR 0010。
- **templ 分层与 Props**：组件分 `primitive`、`layout`、`feature`、`page` 四层与 `internal/ui` 嵌入/资源支撑，依赖方向 `page → layout/feature → primitive`；生成 `*_templ.go` 与 `.templ` 同包提交。组件接收显式类型化 Props 结构体（无 service/store/context/`any`/回调业务逻辑），子内容用 templ children；空态/错误态/未知与已知 0 用显式状态/指针表达；URL 由服务端校验/编码生成，模板不拼业务 URL。页面先渲染到缓冲区再写响应，不用 templ 流式 API 输出普通页面；错误片段根 id 与目标一致并由统一错误翻译器保证 API 与 HTML 字段集合一致。`internal/web` handler 仅绑定输入、调用与 API 相同的 service/授权/审计路径、构建 ViewModel 与设置协议头，禁止 SQL/业务不变量/授权/审计写入。
- **JS 交互岛与 CSP**：封闭清单仅允许 xterm 终端、CodeMirror YAML、图表、上传/下载增强与必要小助手；禁止前端框架/store/路由、客户端数据仓库、JSON 页面拼装、跨源请求与任何 CDN；小助手使用 `containix-*` DOM 事件/`HX-Trigger`/SSE 命名事件通信，不共享可变全局 store。岛按 `data-island` 由入口 bundle 按需动态 `import()`，`mount/destroy` 生命周期在 `htmx:after:process` 挂载；销毁以非 powered 岛根的 `MutationObserver`/`AbortSignal`/交换前显式销毁为主路径（`htmx:before:cleanup` 仅对带 `data-htmx-powered` 的 powered 元素触发，不能作为唯一销毁来源），并移除全部资源，可多实例。CSP 严格：禁 `hx-on`/事件过滤器/`js:`/`javascript:`、禁 `templ.JSFuncCall`/内联脚本/内联事件处理器/`style` 属性/`setAttribute("style")`；仅允许 nonce `<style>` 注入服务端校验过的主题 token；CSSOM 属性赋值与 `adoptedStyleSheets` 可用；不加载 `hx-csp`（不使用 eval 特性）。CodeMirror 必须设置 `EditorView.cspNonce`；@xterm/xterm 6.0.0 无 nonce 支持且在严格 CSP 下违规，终端岛设硬准入条件：先以受审计 pnpm patch 使 style 带 nonce 并移除 `setAttribute("style")` 且浏览器零违规，否则降级/延期并另立 ADR，禁止放宽 CSP。
- **资源构建与嵌入**：`web/src` 由 esbuild/`Tailwind CLI` 构建到 `internal/ui/static/generated/`（不入库）：JS `--format=esm --splitting --entry-names=app-[hash] --chunk-names=chunk-[hash] --metafile`，CSS `--minify` 后按内容 SHA-256 前 12 位重命名；确定性 `manifest.json` 映射 `app.js`/`app.css`（必要时分块）；`internal/ui` `//go:embed static`，模板经 `AssetURL` 输出哈希 URL，禁止硬编码旧 `/static/app.js|css`；哈希资源 `immutable` + 强 ETag，HTML `no-store`；manifest 缺失 fail-closed；不发布 source map/CDN；保留第三方许可声明。Tailwind 在 `input.css` 用 `@source` 显式包含 `internal/ui`（相对样式表）并用 `@theme inline` 映射运行时 token；#46 更新 `.gitignore`/mise/CI artifact。
- **设计系统、主题与白标边界**：语义 CSS token 经 `@theme inline` 映射为 Tailwind utility，组件只用语义 utility/状态色不得仅靠颜色；`data-theme=system|light|dark` 由服务端 cookie（`containix_theme` 非秘密）+ CSS `prefers-color-scheme` 解析，无 schema 变更。白标品牌值只经每响应 nonce `<style>` 注入且仅限服务端校验后的固定 token（6 位 hex、圆角 0..32）；文本 4.5:1 写路径由 #121、焦点环 3:1 不足时前端回退默认焦点 token 并提示。接口边界：#121 负责白标/主题校验存储与 `/settings/public` 固定 6 字段白名单（不泄露内部路径）、#122 负责共享存储/写探测/相对对象键、#123 负责首屏服务端注入与设置页品牌区块（不用客户端首屏 fetch、不新增 schema/接口）、#70 负责通用/模块/版本冲突提示。登录文案回退：白标非空字段 → 当前 locale 目录 → `default_locale` → `en` → key；Logo/背景仅同源校验路径，失败回退不显示破图。
- **i18n**：支持 `en`/`zh-CN`；URL 无 locale 前缀；服务端解析顺序为已认证 `user_preferences.locale` > `__Host-containix_locale` Cookie（Secure/HttpOnly/SameSite=Lax）> `Accept-Language` > `default_locale` > `en`；切换用 `POST /preferences/locale`（CSRF/Origin、校验 `return_to`、更新 cookie 与既有 `user_preferences.locale`、303 或 2xx `HX-Redirect`）。目录固定 `internal/i18n/locales/{en,zh-CN}.json`，静态点分键、`{name}` 占位、字符串或复数对象；Go 测试强制缺键/多余键/占位符/空值/非法 JSON 失败；运行时回退并记录 warning；所有可见文案（含 aria/alt/空错态/通知）来自目录；统一日期/数字格式化并输出 `<time datetime>`（UTC 24h 明确时区）。
- **无障碍与浏览器矩阵**：以 WCAG 2.2 AA 为目标（键盘可达、可见且不被遮挡的焦点、原生 `<dialog>` 焦点管理、422 错误汇总聚焦与 `aria-invalid`/`aria-describedby`、`aria-live` 克制播报、对比度、目标尺寸/拖拽替代、reduced-motion、缩放重排、表单标签/错误/认证可用性）；支持矩阵为 Chrome/Edge 111+、Firefox 128+、Safari 16.4+（Tailwind 4 官方最低），esbuild `es2022`，无旧浏览器 polyfill/CDN；核心流程渐进增强（无 JS 时页面/原生表单/PRG/422 整页可用），ci 用 chromedp Chrome + #152 人工多浏览器抽查。

## 备选方案

- 继续使用 htmx 2 式隐式继承或全局 `hx-boost`：htmx 4 默认显式继承以避免意外传播；`hx-boost` 会引入 `HX-Boosted`/历史边界且非必需，否决。
- 以 `HX-Partial` 响应头或仅 OOB 做多区域更新：4.0.2 不存在该响应头，OOB 只适合一对一；采用 `<hx-partial>`/`HX-Trigger`，否决虚构头。
- 用 morph 统一所有交换：会复制内联 `style` 触发 CSP、保留陈旧 DOM/属性并复杂化清理；只在确有 DOM 状态保留需求处使用，否决默认 morph。
- 放开 CSP（`unsafe-inline`/`unsafe-eval`）或允许 `style` 属性以直接运行 xterm/简化模板：违反 ADR 0018 安全基线；采用严格 CSP + 受审计补丁/降级门槛，否决放宽。
- 使用 `hx-csp` + `safeEval` 或保留临时 `style` 属性：当前不使用 eval 特性，无需引入 nonce 重写复杂度；若未来使用须另立 ADR，否决现在启用。
- 引入 SPA/前端数据仓库或 CDN：与 SSR + service/授权共享边界冲突并扩大供应链/缓存面；仅封闭清单 UI 岛与本地构建嵌入，否决。
- 不改 Tailwind 默认扫描、沿用固定 `app.js`/`app.css`：实测 cwd 自动扫描漏掉 `internal/ui` 且固定名无法 immutable 缓存、易陈旧；采用显式 `@source` + 内容哈希 manifest，否决。
- 页面 URL 加 locale 前缀或全局客户端 i18n 字典：前缀复杂化路由/片段/`return_to` 且嵌套路由重复；客户端字典扩大 JS 与 FOUC；采用服务端 cookie/偏好解析 + 无前缀 URL，否决。
- 自定义图表/编辑器库、或把用户输入放入 `templ.Raw`/JSONScript 配置：增加依赖/注入面；保持封闭清单、Props/转义与 CSP，否决。
- 仅在文档宣称 xterm 可用而忽略 CSP 违规：与安全基线/浏览器测试矛盾；显式设为准入阻塞项并记录浏览器实测证据，否决静默偏离。

## 后果

- #45 实现组件库/布局/页面/片段与 422/SSE 片段约定；#46 实现构建/清单/嵌入/缓存/岛加载器与 xterm/CodeMirror CSP 适配；#58 保证页面/片段/API 共用授权与审计；#70 实现系统设置基础页；#121/#122/#123 分别承接白标后端/存储与前端注入边界；#147–#152 负责全量页面、岛收口、双语文案、无障碍/安全审查、chromedp E2E 与人工验收。
- xterm 6.0.0 在严格 CSP 下需仓库级依赖补丁或降级决策，可能影响 M7 终端岛排期；CodeMirror 需要传递 nonce；任何新增岛/第三方库若注入无 nonce 样式必须替换或补丁。
- 页面无 locale 前缀使同一 URL 依 Cookie/`Accept-Language` 变化，响应必须 `no-store`/正确 `Vary`；链接分享的语言由接收方解析决定（登录文案白标字段语言中立）。
- 资源构建输出内容哈希且不提交，CI/本地需在嵌入/发布前运行 `mise run assets`，manifest 缺失 fail-closed；#46 需更新现有固定文件路径、忽略规则与 artifact。
- SSE HTML 片段表示不进入 OpenAPI，但共享路由元数据/认证/游标；reset 的客户端重载/脏表单提示与 401 跳转由小助手实现，需真实浏览器覆盖。
- 文档变更遵循双语镜像、索引与 `mise run docs-check`；本 ADR 与规范为草案待评审，评审通过前不得标记已采纳或声称已实现。

## 来源

- 2026-12-25 核实的官方文档与本地源码详见 [Web UI 工程规范](../specs/web-ui-conventions.md) 第 13 节：htmx 4.0.2 文档/源码（含 `dist/ext/hx-sse.js`）、templ 0.3.1118 文档/模块源码、Tailwind CSS 4.3.5 文档与 CLI 实测、esbuild 0.28.2 API 文档与实测、`@xterm/xterm` 6.0.0、`codemirror` 6.0.2/`@codemirror/view` 6.44.3/`style-mod` 4.1.5、Chrome 159 headless CSP 探针、WCAG 2.2（https://www.w3.org/TR/WCAG22/）。
- 关联记录：[ADR 0010](./0010-sse-cursor-and-reconnect.md)、[ADR 0018](./0018-transport-content-and-security-headers.md)、[ADR 0019](./0019-api-contract-and-route-conventions.md)、[API 契约规格](../specs/api-contract.md)、[安全基线](../specs/security-baseline.md)、[非功能能力决策表](../specs/non-functional-decisions.md)、[功能-页面-API 对齐矩阵](../specs/feature-page-api-matrix.md)。

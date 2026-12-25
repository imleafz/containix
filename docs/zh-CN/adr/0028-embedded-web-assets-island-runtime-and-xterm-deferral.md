# ADR 0028：嵌入资源清单、JS 岛运行时与 xterm 严格 CSP 延期

[English](../../en/adr/0028-embedded-web-assets-island-runtime-and-xterm-deferral.md)

> 状态：草案（待评审）

## 背景

#46 承接 [Web UI 工程规范](../specs/web-ui-conventions.md)（草案，待评审）与 [ADR 0020](./0020-web-ui-engineering-conventions.md) 的资产构建、嵌入缓存与 JS 岛运行时：需要确定性内容哈希产物与 `go:embed`、严格 CSP 下的按需动态 `import()`、`data-island` 生命周期与事件隔离，并处理 `@xterm/xterm` 6.0.0 与严格 CSP 的硬冲突。既有 `web/package.json` 固定输出未哈希 `app.js`/`app.css`，页面与测试硬编码旧路径；xterm 源码无 nonce 支持（4 处 `createElement("style")` 与 1 处 `setAttribute("style")`），不能直接通过 `style-src 'self' 'nonce-…'; style-src-attr 'none'`。

## 决策

- **确定性构建与清单**：新增 `web/scripts/build-assets.mjs`（无新增运行时依赖，使用锁定版本 Tailwind CSS 4.3.5 与 esbuild 0.28.2）。Tailwind 构建最小化 CSS 后按 SHA-256 前 12 位十六进制命名 `app-<hash>.css`；esbuild 以 `format=esm`、`splitting`、`minify`、`target=es2022`、`entryNames=[name]-[hash]`、`chunkNames=chunk-[hash]`、`legalComments=eof` 构建入口与岛分块（不产出/不发布 source map）；从 metafile 将 `src/islands/<name>.ts` 映射为岛分块；清单 `version=1`，包含顶层 `app.js`/`app.css` 哈希 URL、`entry.{js,css}`、`islands` 与 `files`（每项 `sha256` 与 SRI `integrity`），键排序固定、UTF-8、末尾换行、无时间戳/绝对路径；同时从实际打包依赖的 LICENSE 文件生成排序确定的 `THIRD_PARTY_NOTICES.txt`。构建在 `.tmp/` 暂存，发布使用同文件系统目录锁 + 旧目录改名备份/新目录就位/失败恢复旧目录/成功删除备份，`mkdtemp` 的 0700 目录在发布前 `chmod 0755`；失败注入与并发发布测试验证旧 manifest 与资产字节保持不变；`pnpm -C web run assets:verify` 双构建逐字节比对。生成目录 `internal/ui/static/generated/` 不入库（`.gitignore`/`.dockerignore`/`build` 任务同步）。
- **严格嵌入与静态服务**：`internal/ui` 仍以 `//go:embed static` 嵌入；`LoadAssets` 严格解析（清单字节上限与解码前 token 遍历检测重复 JSON 键、`DisallowUnknownFields`、version/entry/island 与哈希文件名正则、强制顶层 `app.js`/`app.css` 与 `entry` 一致、`islands` 精确为封闭清单 `chart`/`upload`/`yaml-editor` 且拒绝 null/缺失/`terminal` 等额外岛名、必需非空 `THIRD_PARTY_NOTICES.txt`、sha256 与 integrity 一致并重算文件字节；生成目录只允许 manifest/notices/已列文件，拒绝 `.map`/陈旧文件/符号链接/目录/设备等非普通文件），并用表驱动反例与 fuzz 目标覆盖。`server.NewHandler` 未注入资产时由嵌入清单加载，缺失/非法启动即失败；`server.WithAssets` 仅用于测试夹具/组合根注入。静态路由只从清单索引解析 `/static/generated/<hashed>`（历史 `placeholder.txt` 保留为非哈希 3600 缓存占位），拒绝旧固定名、清单文件、未列出文件与路径穿越；显式 `Content-Type`（JS `text/javascript; charset=utf-8`、CSS `text/css; charset=utf-8`）、强 ETag（内容 SHA-256）、哈希文件 `public, max-age=31536000, immutable`、HEAD/304 保持不变，非 GET/HEAD 返回 405 `Allow: GET, HEAD`；`internal/ui/static/placeholder.txt` 文案更新为说明 `generated/` 与 `manifest.json`；布局改为 `<script type="module" src=hashed nonce=…>`。
- **CSP**：HTML CSP 在 `script-src 'self' 'nonce-{nonce}'` 增加 `'strict-dynamic'`（保持 `script-src-attr 'none'`、`style-src-attr 'none'`，无 `unsafe-inline`/`unsafe-eval`）；入口模块带 nonce，受信脚本的同源动态 `import()` 按需加载哈希分块，已由真实 Chrome 探针与 E2E 验证。岛读取页面 nonce 使用 `script[src][nonce]` 的 `.nonce` 属性（不写 meta/不暴露新属性；浏览器序列化隐藏 nonce 值属预期）。CodeMirror 通过 `EditorView.cspNonce.of(nonce)` 注入带 nonce 的 style-mod 样式；岛屿销毁时在最后一个编辑器销毁后移除 style-mod 注入的 `<style>`，避免遗留节点。
- **岛运行时与封闭清单**：`web/src/islands/index.ts` 使用静态字面量映射 `chart`、`yaml-editor`、`upload`，禁止由 URL/属性/用户输入构造 import 路径；构建脚本拒绝清单外岛入口。`web/src/islands/runtime.ts` 与 htmx 内部解耦（仅监听 `htmx:after:process`/`htmx:after:swap`/`htmx:before:cleanup` 与 `pagehide`），以 `MutationObserver` 作为非 powered 岛根移除的主销毁路径；`htmx:before:cleanup` 仅作 powered 辅助。初始化以活动记录表幂等去重，支持 `mount/update/destroy`：`data-island-props` 变化触发 `update`（句柄无 `update` 时销毁重建）；单岛异常被隔离为 `data-island-state="error"` 与 `containix-island-error` 事件，不向页面抛出；卸载事件对被移除根在 `document` 派发，避免 detached 根无法冒泡；`AbortController`/`AbortSignal` 统一移除监听，`onCleanup` 逆序执行；`window.ContainixIslands` 暴露 `scan/refresh/destroyAll/stop/start/isRunning/activeCount` 以支持独立卸载（不含业务数据）；`app.ts` 额外导出 `createIslandRuntime` 供 E2E 动态 import 验证隔离运行时。`mount` 抛错时同样逆序执行已注册 `cleanupFns`、释放 `AbortSignal` 并隔离错误；非法 props、未知岛与 `terminal` 延期记录已处理状态（WeakSet），重复 `scan` 不重复派发事件，属性变更可解除标记重试；加载中 `data-island-props` 更新在挂载完成后应用最新值；`pagehide` 仅在 `event.persisted === false` 时销毁，`pageshow` 持久化恢复时重扫。针对 htmx 4 `innerHTML`/`outerHTML` 过渡会按同名 id 克隆并回写旧属性（可能移除 `data-island-state/ready`），在 `htmx:after:swap` 对已连接且已挂载的记录恢复状态属性，并销毁已断开旧记录。
- **最小适配/示例岛**：`chart` 仅用 SVG DOM 属性/数值属性与 CSS 类（无 `style` 属性、无注入样式），支持道具更新与 `containix-chart-select` 事件；`yaml-editor` 为 CodeMirror 6 最小编辑器（`basicSetup` + `EditorView.cspNonce`，隐藏原生 textarea 并在销毁时恢复，同步 `containix-editor-change`）；`upload` 为拖拽/选择事件骨架（不发网络请求，原生 input 保留，上传传输/进度留给 #148）。示例页把三者与 `data-island` 标记结合（YAML 初始示例通过 Go 表达式保留真实换行为合法两行 YAML），并在 htmx 成功片段中挂载/替换示例图表以验证换入/换出；E2E 额外覆盖上传文件选择/拖拽事件、图表 Enter/Space 键盘激活、bfcache 持久化 pagehide、挂载失败逆序 cleanup 与加载中 props 更新。
- **xterm 6.0.0 严格 CSP 硬冲突（延期）**：评估本地打包源码后，xterm 无 nonce 选项且在多个压缩闭包内直接创建 `<style>` 并调用 `setAttribute("style", …)`；对 428 KiB 压缩产物做 4 处以上跨模块补丁难以审计且无上游选项，故本期不引入 pnpm patch。**决策为延期终端岛**：`terminal` 不进入构建封闭清单/静态映射/打包产物，运行时将其标记为 `data-island-state="deferred"` 并派发 `containix-island-unavailable`（含 `strict_csp_admission_unmet`），不加载 xterm、不产生 CSP 违规、不放宽任何 CSP 指令。页面替代路径为服务端只读/SSE HTML 片段；未来终端岛（#92/#148）须满足 Web UI 规范 §5.4 的准入条件之一：提供受审计的 pnpm patch（通过受传参 nonce 为 xterm 样式节点带 nonce 并把 `setAttribute("style")` 改为 CSSOM/类）或上游支持，并在真实 Chrome 验证初始化/输入输出/主题切换/销毁零 `securitypolicyviolation` 且无 `style` 属性写入；否则保持禁用。`@xterm/xterm` 依赖仍锁定在 `package.json`/`pnpm-lock.yaml` 中但当前不进入产物，升级须重新审计。

## 备选方案

- 对 xterm 6.0.0 压缩源码做 pnpm patch：可以保留 `createElement("style")` 之外的最小改动，但 4 处分散闭包与 `setAttribute("style")` 需要在压缩代码中精准注入页面 nonce，维护/升级风险高，本期无足够审计证据，否决（保留为未来准入选项）。
- 放宽 CSP（`unsafe-inline`、允许 `style-src-attr`、移除 nonce）：违反安全基线 8.1 与 ADR 0018/0020，否决。
- 继续输出固定 `app.js`/`app.css` 并只在反向代理层做版本查询：无法满足内容哈希 immutable 缓存、干净嵌入放入 fail-closed 与无 CDN 约束，否决。
- 由 `data-island-chunk` URL 决定动态 import 路径：把脚本加载路径暴露给 DOM/用户输入，违反静态映射约定，否决。
- 将 CodeMirror/图表/上传全部打包进首屏入口：增大首屏体积且违背按需加载约定；采用 esbuild splitting 与静态载荷映射，否决。
- 测试中依赖真实构建产物或跳过全部 UI 测试：会破坏干净检出 `mise run verify` 或降低覆盖；采用显式资产夹具（`server.WithAssets`）与条件内容/E2E 检查，否决。

## 后果

- 干净检出（无 `node_modules`/生成资产）下 `mise run verify` 通过：纯组件/服务端测试注入夹具；`internal/ui` 测试对缺失/损坏清单做 fail-closed 单测，存在构建产物时再校验嵌入一致性与内容；`mise run build` 在缺少 `manifest.json` 时明确失败（须先 `mise run assets`）；`mise run test-e2e` 自动安装依赖并构建资产。
- CI `web` job 运行 `mise run assets-verify` 并上传 `internal/ui/static/generated/`；`go` job 在 `web/` 变更时下载该 artifact，否则自行安装依赖并构建资产；`Dockerfile` 资产阶段生成后 COPY 到 Go 构建阶段，运行镜像不包含 Node/Tailwind/esbuild。
- 下载/终端岛不在本期实现；`terminal` 目前仅返回可访问降级/延期状态，需 #92/#148 按准入条件补齐。图表/上传为最小适配与骨架，具体业务交互留给后续页面 issue（#93/#102/#148/#151）。
- `strict-dynamic` 要求所有脚本经 nonce 的入口模块加载或由受信模块动态 import；后续若引入新脚本标签必须带 nonce 并同步 CSP 测试与安全基线。
- 本 ADR 与规范仍为草案，待评审确认；评审前不标记已采纳。

## 来源

- Tailwind CSS 4.3.5 文档与 CLI `--minify`/`@source` 行为：https://tailwindcss.com/docs（2026-12-25 核实）
- esbuild 0.28.2 API（`splitting`/`entryNames`/`chunkNames`/`metafile`/`legalComments`）：https://esbuild.github.io/api/
- htmx 4.0.2 源码与文档（`htmx:after:process`、`#processMainSwap`、`#startCSSTransitions`、`#copyAttributes`）：https://four.htmx.org/docs 与本地 `web/node_modules/htmx.org/dist/htmx.esm.js`
- CodeMirror 6 `EditorView.cspNonce` 与 `style-mod` 4.1.5 本地源码（`StyleModule.mount`/`StyleSet`）
- `@xterm/xterm` 6.0.0 本地打包源码（`createElement("style")` 4 处、`setAttribute("style")` 1 处、无 nonce 支持）
- Go 1.27.5 `embed`/`io/fs` 标准库；真实 Chrome 159 探针与 `e2e/islands_test.go` 浏览器验证
- 关联规格：[Web UI 工程规范](../specs/web-ui-conventions.md)、[安全基线](../specs/security-baseline.md)、[ADR 0020](./0020-web-ui-engineering-conventions.md)

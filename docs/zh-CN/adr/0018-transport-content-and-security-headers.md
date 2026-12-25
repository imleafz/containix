# ADR 0018：传输、内容与安全响应头基线

[English](../../en/adr/0018-transport-content-and-security-headers.md)

> 状态：草案（待评审）

## 背景

矩阵 AUTH-11/12、TOOL-01、ENV-07、FILE-01/02、BRAND-01/02、NTF-01、NTF-02 与 #29/#30 的既有约束要求固定 SSRF 防护、上传白名单与像素/动画校验、路径包含与符号链接拒绝、CSP/安全头/缓存控制、CORS 与日志/审计脱敏的具体规则；旧实现与现有文档只给出零散限制，下游 #42/#43/#69/#121/#122/#124/#150 无法据此实现与测试。用户上传内容、品牌素材、节点文件、Webhook/通知与 Git 连通性工具均会触发服务端出站或文件写入，需要明确失败语义与残余风险。

## 决策

规范常量、地址段、白名单与响应头表见[安全基线](../specs/security-baseline.md)（草案，待评审）第 7–8、9 节，本 ADR 固定以下决策：

- **SSRF 分级与解析/拨号防护**：出站客户端统一禁用环境代理、禁止重定向（或逐跳重校验）、最低 TLS 1.2 且校验证书/主机名、设置超时与响应体上限；域名同时校验 A/AAAA，**默认仅允许全球单播（global unicast）地址**，并以 IANA 特殊用途地址注册表显式禁止表（含 `::/96`、`2002::/16`、`2001::/32`、`192.88.99.0/24` 等）作为纵深防御，拒绝私网/环回/链路本地/元数据/组播/未指定/文档/保留/过渡与映射地址（IPv4-mapped/NAT64/IPv4-compatible 规范化后拒绝），连接固定到已校验 IP 并保留 Host/SNI，防止 DNS 重绑定。`POST /api/v1/utils/git-test` 仅允许全球单播 `http`/`https`（带凭据必须 HTTPS）、固定 10 次/分钟、总超时 10s、响应 ≤64 KiB、`settings:update`；通知与审计 Webhook/SMTP 默认拒绝私网/环回/元数据，`notification_channels.allow_private_target=1` 或 `audit_forwarders.config.allow_private_target=true` **仅解锁 RFC1918/回环/ULA-非元数据**，元数据/链路本地/保留地址无论如何拒绝；开关置为放行或测试发送时写强制审计。身份源、Helm 仓库、环境端点/kubeconfig 由管理员配置，允许内网/环回但**无论如何拒绝**元数据/链路本地且不可关闭 TLS 校验（kubeconfig 仅内联 `*-data`，拒绝 `exec`/`auth-provider`/`tokenFile`/路径证书）；Agent 仅出站，服务端不拨号 Agent，内部转发只使用登记 `internal_url` 与内部令牌。
- **上传白名单与处理**：头像（1 MiB、单边 ≤1024 px、总像素 ≤1,048,576）、品牌 Logo（512 KiB、单边 ≤2048 px、总像素 ≤4,194,304）、登录背景（2 MiB、单边 ≤8192 px、总像素 ≤40,960,000，符合矩阵的 2 MiB/8192 px/4096 万像素）均只允许 PNG/JPEG；校验魔数并完整解码，拒绝 APNG（`acTL`）、SVG、GIF、WebP 与动画；解码前用 `image.DecodeConfig` 检查尺寸/像素，限制并发，服务端重编码剥离元数据与附加块；不信任客户端 `Content-Type`/文件名/扩展名，对象键由服务端生成。节点文件写保持矩阵的 64 MiB 上限，任意字节但永不内联渲染。
- **路径安全**：共享存储只保存相对对象键（子目录 + UUIDv7 + 扩展名），不存宿主绝对路径；读写使用 `openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)` 或等价逐级 `openat`+`O_NOFOLLOW` 打开每一级组件以消除 `Lstat` 后替换的 TOCTOU；`os.OpenRoot`（Go 1.24+）仅作额外根包含/词法防线（其会跟随根内符号链接，不能单独满足拒绝符号链接与防 TOCTOU）；拒绝任一级符号链接、`..`、绝对路径、反斜杠、NUL/控制字符及 `/proc`/设备文件；写入遵循“同目录临时文件 → fsync → 原子 rename → 数据库提交”，失败清理孤儿，并发唯一键不覆盖。节点文件仅允许 `environment_file_roots` 管理员配置根，Agent 侧使用 `openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)` 或等价逐级 `openat`+`O_NOFOLLOW` 拒绝符号链接与 TOCTOU；根内 bind mount/硬链接不可区分属矩阵已声明残余风险；不提供 chmod/chown/递归删除/批量上传/打包下载/重命名/移动/复制。
- **CSP/安全头/缓存**：所有响应带 `X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: strict-origin-when-cross-origin`、受限 `Permissions-Policy`、`Cross-Origin-Opener-Policy: same-origin`、`Cross-Origin-Resource-Policy: same-origin`、`X-XSS-Protection: 0`，不泄露 `Server`/`X-Powered-By`。HTML 使用每响应随机 nonce 的严格 CSP（`default-src 'none'; script-src 'self' 'nonce-…' 'strict-dynamic'; script-src-attr 'none'; style-src 'self' 'nonce-…'; style-src-attr 'none'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'` 等），禁止 `unsafe-inline`/`unsafe-eval`、内联事件处理器与所有 `style="..."` 内联样式属性（主题/品牌变量经 nonce `<style>` 块或本地样式类注入）；htmx 4/templ 与本地静态资源适配见 [Web UI 工程规范](../specs/web-ui-conventions.md) 与 [ADR 0020](./0020-web-ui-engineering-conventions.md)，#46/#150 实现与验收。HTTPS 下发送 HSTS（`max-age=31536000; includeSubDomains`，默认不 preload）；敏感响应/认证/API/错误/导出一律 `Cache-Control: no-store`，登出/吊销加 `Clear-Site-Data`；公开品牌素材 `public, max-age=31536000, immutable` + 强 ETag，头像 `private, max-age=3600` + 强 ETag，下载 `Content-Disposition: attachment` + `application/octet-stream` + `no-store`。
- **CORS**：v0.1.0 默认且唯一策略为同源；不输出任何 `Access-Control-Allow-*` 头，不允许跨源浏览器访问（API 面向服务端 Bearer 自动化，不需要 CORS）；禁止 `*`+凭据、反射 `Origin`、`null` 与把 CORS 当授权；未来若引入跨源客户端须另立 ADR（HTTPS 精确源 allowlist、`Vary: Origin`）。SSE/WS 同源校验，WebSocket 必须精确匹配 `Origin`。
- **敏感响应与日志/审计脱敏**：口令、哈希、TOTP secret/URI、会话/Cookie、CSRF、API Key/节点/入网/SCIM/内部令牌明文与哈希、OAuth/OIDC/SAML code/state/verifier/assertion、kubeconfig 与凭据、密钥材料、Webhook/HMAC/邮件密钥、`stacks.git_auth`、环境入网 secret、Authorization 头等永不进入日志、错误响应、审计详情、URL 查询串或指标标签；结构化 `slog` JSON + `request_id`，使用打码类型与字段过滤；错误不返回堆栈/SQL/宿主绝对路径；读取/列表不返回密文/秘密，明文只在创建/轮换等授权响应返回一次；公开设置保持固定 6 字段白名单。
- **限流档位**：复核 [ADR 0012](./0012-rate-limit-scope.md) 默认数值保持不变（认证 IP 20/min 突发 20、账号 10/min 突发 10、API 300/min 突发 60、`utils/git-test` 10/min 突发 10），补充认证端点集合与账号维度键，范围/豁免/按副本本地/fail-open 语义不变。

## 备选方案

- 所有出站请求强制公网白名单：管理员配置的内网 IdP/LDAP/Helm/Docker TCP/K8s 端点必需私网访问，统一禁止不可行；改为按调用方分级、默认拒绝私网并可显式审计放行，否决全公网白名单。
- 仅靠 URL 字符串黑名单拦截 SSRF：可被进制编码、重定向、DNS 重绑定、IPv4-mapped/NAT64 绕过；采用解析后 IP 校验 + 固定连接 IP + 禁重定向/代理，否决纯黑名单。
- 允许 SVG/GIF/WebP 或原样存储图片：SVG 可执行脚本，GIF/APNG 可动画并可隐藏负载，原样存储保留元数据/多形态文件；改为 PNG/JPEG 白名单 + 完整解码重编码，否决其他类型。
- 将文件存入数据库 BLOB 或按用户文件名存储：放大数据库体积且引入路径穿越；继续共享存储相对对象键 + 服务端生成键 + `os.Root`/`openat2`，否决 BLOB 与用户文件名路径。
- 使用 `os.Root` 单独处理节点文件：其会跟随根内符号链接，不满足矩阵“拒绝符号链接”；改为 `openat2(RESOLVE_NO_SYMLINKS)` 或逐级 `O_NOFOLLOW` 拒绝，否决单独 `os.Root`。
- 宽松 CSP（`unsafe-inline`/`unsafe-eval`）或允许跨源 CORS：显著削弱 XSS/CSRF 纵深；本应用无外部 CDN、无跨源浏览器需求，采用严格 nonce CSP 与同源策略，否决宽松配置。
- 设置 `Access-Control-Allow-Origin: *` 方便 API：不 credentialed 时虽可读公开数据，但本产品 API 不需要浏览器跨源读取且易误配；统一无 CORS 头，否决。
- 仅靠日志框架默认脱敏：字段遗漏风险高；采用白名单/打码类型 + 显式禁止字段表 + 测试断言，否决被动依赖。

## 后果

- 需要统一出站客户端工厂、IP 校验/DNS 固定逻辑、图像解码并发限制、存储/节点文件路径工具与响应头中间件；#69/#121/#122/#124/#42/#43 必须共享这些组件，禁止各写一套。
- CSP 严格禁止内联脚本/样式，htmx 4 与 templ 页面必须使用本地静态资源与 nonce（适配约定见 [Web UI 工程规范](../specs/web-ui-conventions.md) 与 [ADR 0020](./0020-web-ui-engineering-conventions.md)，#46/#150 验证）；如 htmx 需要额外能力必须以官方 CSP 兼容方式配置，不能回退 `unsafe-eval`；@xterm/xterm 6.0.0 等注入无 nonce 样式的库受该规范准入条件约束，不得用放宽 CSP 绕过。
- 头像/Logo/背景仅支持 PNG/JPEG，且重编码会移除 EXIF/色彩配置等元数据；不支持 SVG/GIF/WebP 的可用性取舍已文档化，未来扩展需更新本 ADR/基线与测试。
- 出站保护可能阻断指向内网/回环的通知/转发配置，用户需显式开启 `allow_private_target` 并接受审计（仅解锁 RFC1918/回环/ULA-非元数据，元数据/链路本地/保留地址任何配置下仍拒绝）；管理员配置的身份源/环境端点仍可访问内网但禁止元数据/链路本地，DNS 重绑定固定连接实现复杂需专门测试（#69/#124）。
- 节点文件根内 bind mount/硬链接无法与普通内容区分，仍是已文档化残余风险；节点文件维护与符号链接检查按 #142 测试。
- CSP/安全头/CORS/缓存/脱敏由 #42/#43/#150 覆盖；上传与存储由 #69/#121/#122 覆盖；测试断言见安全基线第 11 节。

## 来源

- OWASP Server-Side Request Forgery Prevention Cheat Sheet：https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html
- OWASP File Upload Cheat Sheet：https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html
- OWASP Path Traversal Prevention Cheat Sheet：https://cheatsheetseries.owasp.org/cheatsheets/Path_Traversal_Prevention_Cheat_Sheet.html
- OWASP HTTP Security Response Headers Cheat Sheet：https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html
- OWASP Content Security Policy Cheat Sheet：https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
- OWASP CORS Security Cheat Sheet：https://cheatsheetseries.owasp.org/cheatsheets/CORS_Security_Cheat_Sheet.html
- OWASP Logging Cheat Sheet：https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html
- Go 1.27.5 `os.Root`：https://pkg.go.dev/os@go1.27.5#Root
- Linux `openat2(2)`（`RESOLVE_BENEATH`/`RESOLVE_NO_SYMLINKS`）：https://man7.org/linux/man-pages/man2/openat2.2.html
- IANA IPv4/IPv6 Special-Purpose Address Registries：https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml · https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry.xhtml
- RFC 9111 HTTP Caching：https://www.rfc-editor.org/rfc/rfc9111.html
- MDN `Set-Cookie` / `Clear-Site-Data`：https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie · https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Clear-Site-Data
- [ADR 0012](./0012-rate-limit-scope.md)、[ADR 0014](./0014-shared-storage.md)、[安全基线](../specs/security-baseline.md)

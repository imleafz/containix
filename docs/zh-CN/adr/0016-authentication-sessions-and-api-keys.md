# ADR 0016：认证、会话与 API Key

[English](../../en/adr/0016-authentication-sessions-and-api-keys.md)

> 状态：草案（待评审）

## 背景

[ADR 0004](./0004-auth-and-session.md) 已决定放弃浏览器 JWT access/refresh，改用服务端不透明 Cookie 会话与 API Key，但矩阵 AUTH-01/02/03/09/11、ENV-07/08/09 与数据模型仍需 #32 固定可执行的会话属性、令牌格式/哈希、会话代际与吊销原因、CSRF/Origin 与 SSE/WS 重校验边界、登录/TOTP 流程、API Key 作用域与拒绝语义、密码/TOTP/SSO 边界、break-glass 与恢复策略；这些规则同时是 #49/#50/#51/#54/#37 的前置输入。schema 已由 #31 定稿，本 ADR 不新增表/列。

## 决策

规范常量与规则表见[安全基线](../specs/security-baseline.md)（草案，待评审）第 1–4、6、9、10 节，本 ADR 固定以下决策：

- **不透明会话**：会话明文令牌为 `cnxs_` + 32 字节随机值的无填充 base64url；`user_sessions` 只存 SHA-256 小写十六进制哈希。Cookie 固定为 `__Host-containix_session`（`HttpOnly; Secure; SameSite=Lax; Path=/`，无 `Domain`，非持久化）。默认绝对有效期 12 小时、空闲 60 分钟（空闲基准 `COALESCE(last_seen_at, created_at)`，创建时写 `last_seen_at=created_at`），使用数据库时间判断；`last_seen_at` 写入每会话最多每 5 分钟一次。登录成功后必须新建会话令牌，禁止把预认证令牌升级为会话；`security.single_session` 在**所有会话建立路径**（密码登录、`verify-mfa` 成功、SSO 兑换码兑换）同事务吊销旧会话。
- **会话代际与吊销**：校验同时要求会话未吊销、未过期、用户活跃未删除且 `user_sessions.generation = users.session_generation`。自助改密、管理员重置密码、停用用户、启用/禁用/解绑 TOTP 递增代际并吊销会话（常量原因 `password_changed`/`admin_reset`/`user_disabled`/`totp_changed`/`totp_admin_reset`）；登出与全部登出使用 `logout`/`logout_all`。登出路由 `POST /api/v1/auth/logout` 与 `POST /api/v1/auth/logout-all` 仅 POST、返回 `204`：有效会话要求 CSRF/Origin，吊销后清除 Cookie 并返回 `Clear-Site-Data`；会话缺失/已失效时幂等返回 `204`、清除残留 Cookie、不要求 CSRF（无状态变化）。
- **CSRF 与 Origin**：非安全方法在 Cookie 会话与公开表单（登录/注册/MFA/登出）上同时校验 CSRF token 与 Origin/Referer：预认证使用随机 double-submit；已认证会话的期望 token 由会话令牌推导 `HMAC-SHA256(session_token, "containix-csrf-v1")`，Cookie `__Host-containix_csrf`（非 HttpOnly）与表单字段 `_csrf` 或 `X-CSRF-Token` 必须同时匹配。**登出例外**：`POST /api/v1/auth/logout` 与 `logout-all` 在无有效会话时返回 `204`、清除残留 Cookie、不要求 CSRF；有有效会话时必须校验 CSRF/Origin，失败 `403` 且不吊销会话。混合凭据（同时携带 Cookie 与 `Authorization`）一律 401 拒绝，不设优先级；CSRF 只按生效认证方式判定。期望源由可信外部公开源（或可信代理/直连 Host）确定，`Origin: null` 与前后缀匹配拒绝；使用 Go 1.25+ 标准库 `net/http.CrossOriginProtection` 作为 Fetch Metadata/Origin 附加层，不允许绕过模式。`return_to` 统一校验（单前导 `/`，拒绝 `//host`、反斜杠、控制字符与绝对 URI）并复用于 OIDC/SAML 保存值。仅 Cookie 会话的 SSE/WS 需要同源检查；WebSocket 要求精确同源 `Origin`，SSE/WS 建连后每 15s 心跳复核、最迟 30s 重新按数据库事实求值，失效先发 `reset`（`auth_changed`）或用私有关闭码关闭（见[ADR 0010](./0010-sse-cursor-and-reconnect.md)与安全基线 5.6）。
- **API Key**：仅 `Authorization: Bearer cnx_<43 字符>`，不接受查询参数/Cookie/`X-API-Key`；明文只在创建响应返回一次，库内只存 12 字符展示前缀与 SHA-256 哈希。个人密钥继承 owner 当前平台/团队权限，`permissions` 为空表示不收窄、非空为上限交集；团队密钥只走指定团队通道，权限非空且不得超过签发人当前团队权限、不得含平台专属动作或 `*`，平台资源一律 403。默认过期 90 天、最长 365 天，可吊销且保留历史行；owner 停用/删除或移出团队即时失效；团队删除先软删除团队并吊销全部团队密钥（`revoked_reason=team_deleted`）保留历史行；`last_used_at` 每 60s 至多写一次。密钥创建/吊销仅允许用户会话（团队密钥另需 `membership:manage`）。无效/过期/吊销/owner 失效/混合凭据返回 401，有效凭据权限/通道不足返回 403，对象缺少对象权限返回 404；审计事件清单（生命周期、仅格式合法 Bearer 的逐次失败认证、成功仅变更或路由元数据 `audit` token 数组包含 `auth`、拒绝；无目标资源 `resource_type`/`resource_id` 为空字符串而非 NULL）见安全基线第 4 节，审计不含明文/hash；两阶段限流见安全基线第 9 节并与 [ADR 0012](./0012-rate-limit-scope.md) 一致。
- **口令与 TOTP**：新口令 12–128 个 Unicode 标量值且 ≤1024 UTF-8 字节，不强制组合规则与定期轮换；使用 Argon2id（`m=65536` KiB、`t=3`、`p=4`、盐 16 字节、输出 32 字节）PHC 字符串存储，参数低于默认时登录重哈希，不存在/停用/删除/SSO 空 `password_hash` 用户统一用同参数 dummy 哈希验证，限制并发 KDF。**v0.1.0 不提供公开自助密码重置**（`auth_challenges.password_reset` 仅保留未启用）；自助改密验证当前口令（启用 TOTP 时还需有效 TOTP），管理员重置需 `user:update` 并审计，完成后均不签发新会话、清除 Cookie 并要求重新登录。TOTP 固定 HMAC-SHA1/6 位/30 秒/±1 步，secret 20 字节随机并经 #41 信封加密，`last_used_at` 记录已接受步边界并以条件更新拒绝重放；预认证挑战 `mfa_login` 5 分钟、最多 5 次、先校验挑战有效再验证 TOTP（TOTP 错误不消耗挑战、仍受 5 次上限约束），仅 TOTP 正确才条件消费并创建会话；`security.otp_enabled=false` 时 TOTP 自助端点 403 `FEATURE_DISABLED` 且登录不要求 TOTP，已启用用户重复 `POST /totp/setup` 返回 409；管理员解绑需 `user:update` 并审计。v0.1.0 不实现一次性恢复码（无对应表），丢失 TOTP 的恢复路径**仅为**管理员解绑 TOTP 或运维数据库/急救流程；不得用密码重置作为 TOTP 恢复手段。
- **break-glass**：保留 `X-Containix-Elevation-Reason` 与 `X-Containix-Elevation-Seconds`，仅平台管理员的用户会话可用，单请求生效、不持久化；`Reason` 1–200 个可打印字符，`Seconds` 缺省 300、范围 1–900；缺失/非法返回 403 `ELEVATION_REQUIRED`；不绕过模块门控、环境策略（`allow_node_file_write` 对平台管理员同样生效）、CSRF 或授权，每次使用写审计。不得用 API Key 或无会话的机器凭据触发。
- **SSO 边界**：OIDC/LDAP/SAML/SCIM 由 M6（#125–#129）实现，不改变本地会话/CSRF/授权模型；OIDC 强制授权码 + PKCE S256、state/nonce 一次性、issuer/JWKS 校验、回调仅返回一次性兑换码（60s）；LDAP 强制 TLS 证书校验；SAML 仅 SP 发起、签名/时间窗/重放去重；SCIM 独立 `cnxt_` token；均不按邮箱自动绑定，组只映射团队，SSO 用户最终建立不透明本地会话。SSO 用户 `password_hash` 为空表示禁用本地口令登录。

## 实现注记（#49，2026-12-27）

- **口令哈希**：`internal/crypto` 标准 provider 注册 `argon2id` 能力（`PasswordHasher`），引入并锁定 `golang.org/x/crypto v0.62.0`（2026-12-15 发布；经 `proxy.golang.org` `@latest` 与 pkg.go.dev 官方页面核对；BSD-3-Clause）。`PasswordHasher` 使用 `argon2.IDKey` 与安全基线 §3.1 锁定参数，生成/严格解析 PHC 字符串（拒绝未知算法/版本、非法参数、非规范 base64 与填充），`Verify` 对低于默认参数返回 `needsRehash=true`，口令超 1024 字节返回 `ErrPasswordTooLong`，随机源失败 fail-closed。
- **认证服务**：`internal/identity` 实现邮箱归一化（ASCII 小写、唯一）、口令策略 12–128 个 Unicode 标量值且 ≤1024 字节（不裁剪）、并发 KDF 信号量（默认 4）、预计算同参数 dummy 哈希、注册与首管理员引导（首个用户自动分配内置 `platform_admin` 角色、`role_permissions` `*` 与 `user_roles`，由 #57 复用/固定模板；`system_settings` 行缺失时 `registration_enabled`/`single_session`/`otp_enabled` 默认 false，设置不可读 fail-closed 503；注册成功返回 201 + 用户资源，不自动签发会话）、本地登录（四类失败统一 401/dummy 验证、低参数重哈希、`single_session`）、不透明 Cookie 会话（`cnxs_` + 32 字节随机；库内仅存 SHA-256 hex；`__Host-containix_session` 会话 Cookie；绝对 12h/空闲 60m/`last_seen_at` 5m 节流与 NULL 回退 `created_at`，全部使用数据库时间；校验顺序与代际/停用/软删除/吊销原因常量）、登出/全部登出幂等 204 语义与 `Clear-Site-Data`、会话轮换 `RotateSession`（旧会话吊销条件更新影响 1 行才签发新会话，并发轮换仅一个成功）、管理员重置密码服务（校验口令策略、同事务递增 `session_generation`、吊销全部会话 `admin_reset`、不签发会话、不创建 `password_reset` 挑战）。#51/#53/#125 可复用 `IssueSessionTx`/`RevokeSession`/`RevokeUserSessions`/`AuditSink`/`SecuritySettingsProvider`/`MFAEvaluator` 扩展点。
- **登录 MFA 分支**：`security.otp_enabled=true` 且 `user_totp.enabled=1` 时不创建会话，签发 `auth_challenges(purpose=mfa_login)`（`cnxc_` + 32 字节随机、库内 SHA-256、5 分钟、`attempts=0`）并返回挑战令牌（handler 同时写 `__Host-containix_preauth` Cookie）；不实现 TOTP 校验/挑战消费，`POST /api/v1/auth/verify-mfa` 由 #51 注册。
- **路由与网关**：新增并注册 `api.auth.register`（`register`）、`api.auth.login`（`login`）、`api.auth.me`（`getMe`）、`api.auth.logout`（`logout`）、`api.auth.logout_all`（`logoutAll`），均声明完整 `RouteMeta`（公开认证路由 `csrf=required`、`rate_limit=auth`、`audit=["auth"]`、`scope=self`；`/auth/me` 为 `session`、`rate_limit=api_default`、`audit=["auth"]`）；无 `/auth/refresh`、无公开自助密码重置。`internal/identity.Service` 实现 `httpx.Authenticator` 的 session 模式与可选 `httpx.SessionCookieCleaner`（仅在会话 Cookie 实际参与认证判定时清除无效/过期/吊销 Cookie：`auth=public` 残留 Cookie、`auth=session`、`auth=session_or_api_key` 且选择 Cookie 路径；`api_key`/`machine_token`/`internal_token`/`ops_token`/`none` 路由认证失败不误清有效会话/CSRF Cookie），由 `app.NewWithStore` 通过 `server.WithIdentity` 默认注入并作为默认认证器；`identity.CSRFValidator` 实现认证路由的预认证 double-submit 与会话派生 HMAC CSRF 校验，与 #45 过渡页面校验器组合；完整 CSRF/Origin 中间件由 #50 替换/完善。
- **契约集成**：#62 合入后已为 AUTH-01 五条路由注册 `AuthRegisterRequest`/`AuthLoginRequest`/`AuthUser`/`AuthLoginData` DTO 与 `OperationDescriptor`（register 201 + `Location`/`AuthUser`；login 200 `AuthLoginData`，普通登录含 `user`，MFA 分支含 `challenge_token`/`challenge_expires_at`；me 200 `AuthUser`；logout/logout-all 204 无响应体），`internal/contract` 生成器对 204/304/101/HEAD 无体成功响应不再补默认 EnvelopeContent；`docs/openapi/openapi-v1.json` 已重新生成并通过 `mise run openapi-check` 双向覆盖校验。仍待下游：#50 完整会话/CSRF 中间件、#51 TOTP/verify-mfa、#53 管理端路由（含 `POST /api/v1/users/{id}/reset-password` 调用 `AdminResetPassword` 并清除 Cookie）、#55 登录/注册页面。
- **测试**：`internal/crypto/password_argon2_test.go`（PHC 格式/锁定参数/重哈希/非法 PHC/随机失败）、`internal/identity`（SQLite 与 `CONTAINIX_TEST_POSTGRES_DSN` PostgreSQL 双方言：归一化/口令策略/首管理员与注册开关/并发首注册/登录统一失败与 dummy/时序与 KDF 并发信号量/会话绝对与空闲过期/NULL 回退/节流/代际/单会话/吊销/登出/轮换/管理员重置/MFA 挑战/CSRF Cookie 属性/审计钩子无秘密）、`internal/api/auth_test.go`（AUTH-01 路由元数据、CSRF/Origin、严格 JSON、完整注册/登录/me/登出/全部登出/MFA 挑战流程与不泄露）、`internal/server` 默认注入与 `internal/app` 组合根集成测试。

## 实现注记（#52，2026-12-27）

- **个人资料读写**：`internal/identity` 新增 `UpdateProfile`（`PATCH /api/v1/profile`，仅接受 `display_name`/`email`；schema `users` 表无 `phone` 列，v0.1.0 不修改 schema、不接受 `phone`，未知字段返回 `422 VALIDATION_ERROR` `unknown_field`）。email 归一化小写且唯一（冲突 409 `CONFLICT`）；display_name 去首尾空白、≤100 Unicode 标量值、空串可清空；事务内行锁（PostgreSQL `FOR UPDATE`，SQLite `BEGIN IMMEDIATE`）保证并发更新不同字段不丢失；支持可选 `If-Match` 单个强 ETag（弱标签/`*`/多值/非法/不匹配 → 412 `PRECONDITION_FAILED`，缺省 last-write-wins）；`GET /api/v1/auth/me` 复用 `UserByID`，`AuthUser` 扩展可空 `avatar_key`/`avatar_url` 并返回强 ETag；`profile.update` 审计仅记录 `changed_fields`，不含邮箱/显示名/口令。
- **自助改密**：`POST /api/v1/profile/password`（认证档限流、`scope=self`、CSRF）校验 `current_password`（Argon2id 验证失败统一 401 `UNAUTHENTICATED`，停用/删除/SSO 空 hash 走同参数 dummy）与 `new_password` 策略（422 字段 `new_password`）；`security.otp_enabled=true` 且 `user_totp.enabled=1` 时必须通过可注入 `identity.TOTPVerifier`（`WithTOTPVerifier`）验证——未注入或校验器错误 503 fail-closed，缺失/非法 6 位码 422，错误 401（#51 将 TOTP 服务适配实现该接口并在组合根注入）。成功后单事务条件更新 `WHERE password_hash=旧哈希`（并发仅一个成功）、递增 `session_generation`、吊销全部旧会话（`password_changed`）、不签发新会话、不创建挑战；handler 清除会话/CSRF/预认证 Cookie、返回 `204` 与 `Clear-Site-Data`。审计写 `auth.password.changed`（成功）与 `auth.password.change_failed`（失败原因分类），不含口令/哈希。v0.1.0 仍不提供公开自助密码重置。
- **头像**：`POST /api/v1/profile/avatar` 接受原始 `image/png`/`image/jpeg`/`application/octet-stream` 请求体（≤1 MiB；超过 413 `PAYLOAD_TOO_LARGE`），不信任 Content-Type，按魔数+完整解码校验 PNG/JPEG、单边≤1024、总像素≤1,048,576、拒绝 APNG/GIF/WebP/SVG/动画（422 字段 `avatar`），重编码剥离元数据后经 `internal/storage.Store.Put` 原子写入 `avatars/<UUIDv7>.<ext>`，事务内更新 `users.avatar_key`、失败清理新对象、成功后删除旧对象并审计 `profile.avatar.updated`。`DELETE /api/v1/profile/avatar` 清空键并删除对象（无头像 404；可选 `If-Match` 412）审计 `profile.avatar.deleted`。`GET /files/avatars/{name}` 以非 OpenAPI 的只读 fragment 路由登记（`auth=session`、`scope=self`、`rate_limit=exempt`），仅已认证会话可读，严格校验单层 `<UUIDv7>.(png|jpg)` 名称并按 `users.avatar_key` 数据库引用查找后经 `ReadObject` 读取，返回服务端 Content-Type、强 ETag 与 `Cache-Control: private, max-age=3600`，错误统一 404/401 且不泄露宿主路径。`app.NewWithStore` 为服务用户角色打开 `STORAGE_DIR` 下的 `storage.Store` 并注入身份服务（未注入时头像端点 503 fail-closed）。审计事件名待 #66 映射；#66 通过 `identity.WithAuditSink` 注入持久化实现，#51 通过 `identity.WithTOTPVerifier` 注入 TOTP 校验。
- **契约与测试**：为 `PATCH /profile`、`POST /profile/password`、`POST /profile/avatar`、`DELETE /profile/avatar` 注册请求/响应 DTO（`ProfileUpdateRequest`、`ProfilePasswordChangeRequest`）与 `OperationDescriptor`，`AuthUser` 同步新增可空字段与 ETag，重新生成 `docs/openapi/openapi-v1.json`；实现覆盖见 `internal/identity/profile_test.go`、`internal/identity/avatar_test.go`、`internal/api/profile_test.go`、`internal/server/profile_integration_test.go`、`internal/app/profile_test.go`。

- **复核修复（PR #192）**：`Login` 记录已验证口令的 `(password_hash, password_changed_at, session_generation)` 快照，在签发会话或 `mfa_login` 挑战的事务内锁定用户行并严格比对；并发自助改密、管理员重置或停用导致任一变化时回滚并统一返回 401 `UNAUTHENTICATED`（写 `auth.login.failed`，不签发有效会话/挑战）。`ChangePassword` 并发条件更新失败分支先显式回滚事务再调用 `AuditSink`；共享 identity 代码中所有外部同步审计钩子均在事务结束（提交或回滚）后调用，避免 DB-backed sink 在 SQLite 单连接下重入死锁。共享 `validateDisplayName` 在落库前拒绝 NUL/C0/C1/DEL 控制字符（422 字段 `display_name`、`code=invalid_format`），SQLite 与 PostgreSQL 行为一致。`DELETE /api/v1/profile/avatar` 先判定结构合法且不匹配的 `If-Match` 返回 412（优先于无头像的 404）。`GET /files/avatars/{name}` 拒绝未知查询参数（422 `VALIDATION_ERROR` 字段 `unknown_parameter`）、对弱 `If-None-Match: W/"..."` 按 RFC 9110 弱比较返回 304（保留强 ETag 与私有缓存头）；其 401/404/422 等错误统一使用 API 错误外壳与 `CSPNonHTML`（非 HTML CSP）且不泄露路径。

## 备选方案

- 保留 JWT/自包含令牌：无浏览器 SPA 消费方，吊销与代际需额外黑名单且易失效，ADR 0004 已否决；本 ADR 不引入双令牌或 refresh。
- 公开自助密码重置（邮件/短信令牌）：v0.1.0 无邮件/短信认证投递通道与密码重置页面/端点，且丢失 TOTP 不能靠重置密码恢复；改为管理员重置 + 自助改密，`auth_challenges.password_reset` 仅保留未启用，否决公开自助流程。
- 会话使用持久化 Cookie 或 `SameSite=Strict`：持久化扩大共享终端风险；`SameSite=Strict` 会阻断外部链接与 OIDC 顶层回调，`Lax` + `__Host-` + CSRF/Origin 足够，否决持久化与 Strict。
- 对令牌使用 HMAC 或加盐慢哈希：令牌为 256 位随机高熵值，SHA-256 足够且便于唯一索引；慢哈希会拖慢每个请求，否决。
- 用 Argon2i/scrypt/bcrypt/PBKDF2：Argon2id 为 RFC 9106 与 OWASP 首选；bcrypt 有 72 字节限制且旧，PBKDF2 仅 FIPS 场景需要；否决其他算法。
- TOTP 使用 SHA-256 或放宽窗口到 ±2 步：SHA-1 为 RFC 6238 默认且与常见 authenticator 兼容；±1 步覆盖网络/时钟偏差，±2 步扩大重放面，否决。
- 服务端持久化 break-glass 状态或一次性恢复码表：需要新增 schema/跨副本状态，而 #31 已定稿单初始 schema；改为每请求显式头 + 管理员解绑路径，否决新增表。
- API Key 允许 Cookie/查询参数或多头：扩大泄露面并引入 CSRF 混淆，否决仅 Bearer 头。

## 后果

- 反向代理必须提供 HTTPS、准确客户端 IP 与转发协议头，并配置可信代理 CIDR；否则 Secure Cookie、Origin 判定与限流 IP 维度会出错（部署文档已同步说明）。
- 每个请求至少查一次会话/API Key 与用户状态（可请求内 memoize，不跨请求缓存），带来数据库读放大；换取即时吊销与无粘性副本。
- 登录端点使用 64 MiB Argon2id 并需限制并发；两阶段限流（预认证 IP/账号兜底 + 认证后主体档）与四类失败登录统一 dummy 校验共同缓解撞库与枚举。管理员丢失 TOTP 且无其他管理员时需运维介入，属已文档化风险。
- 下游实现与测试：#49 已落地本地认证/会话服务、Argon2id 口令哈希与 AUTH-01 路由（verify-mfa/TOTP 仍由 #50/#51，完整会话/CSRF 中间件由 #50，限流由 #54），API Key 由 #57/#64，SSO 由 #125–#129；验收断言见安全基线第 11 节，均需纳入 `mise run verify`。
- 未决/依赖：错误外壳、错误码与 htmx 响应约定由 [ADR 0019](./0019-api-contract-and-route-conventions.md) 与 API 契约规格定稿（草案，待评审）；#36/#38 汇总可信代理/公开源配置变量名；#35 统一 WS 帧/关闭码，#34/#45 做 htmx 浏览器验证；#41 提供信封加密。

## 来源

- OWASP Password Storage Cheat Sheet：https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
- OWASP Session Management Cheat Sheet：https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html
- OWASP Cross-Site Request Forgery Prevention Cheat Sheet：https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html
- OWASP Multifactor Authentication Cheat Sheet：https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html
- RFC 9106 Argon2：https://www.rfc-editor.org/rfc/rfc9106.html
- RFC 6238 TOTP：https://www.rfc-editor.org/rfc/rfc6238.html
- RFC 4226 HOTP：https://www.rfc-editor.org/rfc/rfc4226.html
- RFC 6750 Bearer Token Usage：https://www.rfc-editor.org/rfc/rfc6750.html
- RFC 7636 PKCE：https://www.rfc-editor.org/rfc/rfc7636.html
- Go 1.27.5 `net/http.CrossOriginProtection`：https://pkg.go.dev/net/http@go1.27.5#CrossOriginProtection
- `golang.org/x/crypto/argon2`（2026-12-25 查阅 v0.62.0；2026-12-27 核对 pkg.go.dev 与 Go 模块代理 `@latest` 最新稳定版均为 v0.62.0，2026-12-15 发布；#49 已在 `go.mod`/`go.sum` 锁定 `golang.org/x/crypto v0.62.0`，BSD-3-Clause）：https://pkg.go.dev/golang.org/x/crypto@v0.62.0/argon2 · https://proxy.golang.org/golang.org/x/crypto/@v/v0.62.0.info
- NIST SP 800-63B-4：https://pages.nist.gov/800-63-4/sp800-63b.html

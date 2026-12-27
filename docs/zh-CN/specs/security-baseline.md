# 认证、授权与安全基线（草案）

[English](../../en/specs/security-baseline.md)

> 状态：**草案，待评审**（issue #32）。本文是 #32 的规范常量与规则表，不表示任何能力已实现或已评审通过。相关决策与理由见 [ADR 0016](../adr/0016-authentication-sessions-and-api-keys.md)、[ADR 0017](../adr/0017-authorization-access-surface-and-denial.md)、[ADR 0018](../adr/0018-transport-content-and-security-headers.md)。
>
> 关系：产品范围见[产品规格](../spec.md)，功能面与路由见[功能-页面-API 对齐矩阵](./feature-page-api-matrix.md)，非功能决策见[非功能能力决策表](./non-functional-decisions.md)，数据不变量见[数据模型](../data-model.md)，架构概览见[系统架构](../architecture.md)。实现由 #49/#50/#51/#52/#53/#54/#57/#58/#59/#60/#69/#42/#43/#121/#122/#124 等承接；错误外壳、线级错误码全集、分页/并发/幂等与 htmx 响应约定由 #33 定稿（[API 契约规格](./api-contract.md)与 [ADR 0019](../adr/0019-api-contract-and-route-conventions.md)，草案，待评审），本文给出状态码与拒绝语义并与该契约保持一致。
>
> 当前落地状态（不改变草案状态与其余章节的规范效力）：#49 已落地本地认证/会话服务（`internal/identity`）、Argon2id 口令哈希（`internal/crypto`，锁定 `golang.org/x/crypto v0.62.0`）、AUTH-01 的注册/登录/me/登出/全部登出路由与 `httpx.Authenticator` session 模式；#52 已落地 AUTH-03/AUTH-12 的个人资料（`PATCH /api/v1/profile`，无 `phone` 列）、自助改密（`POST /api/v1/profile/password`，TOTP 校验钩子未注入时 fail-closed）、头像上传/替换/删除与受控读取（`GET /files/avatars/{name}`），并扩展 `AuthUser` 可空 `avatar_key`/`avatar_url` 与强 ETag；#50 已落地完整会话 Cookie/CSRF/Origin 中间件（会话派生 HMAC 与预认证 double-submit 统一校验器、公开预令牌端点 `GET /api/v1/auth/csrf`、登录/MFA/登出 CSRF 轮换、`return_to` 严格校验与 HTML/htmx/API 401 响应面、可信代理/客户端 IP 审计与限流接线、`net/http.CrossOriginProtection` 附加层、SSE/WS 握手校验器与网关自动校验）；#51 已落地 TOTP 双因素与 MFA 预认证：`internal/identity` 提供 `SetupTOTP`/`VerifySetupTOTP`/`EnableTOTP`/`DisableTOTP`/`AdminUnbindTOTP`/`VerifyTOTP`/`VerifyMFA`，固定 HMAC-SHA1/6 位/30s/T0=0、20 字节随机 secret 以 v1 信封加密存于 `user_totp.secret_encrypted`（上下文 `containix:v1:user_totp.secret_encrypted:<user_id>`，密钥环不可用 fail-closed）、±1 步常量时间校验与 `last_used_at` 条件更新重放拒绝，新增 `POST /api/v1/totp/{setup,verify,enable,disable}`、`POST /api/v1/auth/verify-mfa` 与 `DELETE /api/v1/users/{id}/totp`（完整 `RouteMeta`、DTO/OpenAPI 契约、`security.otp_enabled` 403 门控）；预认证挑战 TOTP 错误不消耗且原子递增 attempts（5 次上限）、正确才条件消费并创建全新会话，失败回滚不消费，校验用户状态与 `password_changed_at` 不晚于挑战创建；通过 `identity.AuditSink` 钩子发出 `auth.mfa.verified/failed`、`auth.totp.enabled/disabled/admin_reset`（#66 闭集；组合根通过 `identity.WithAuditSink` 注入 `identity.IdentityEventSink` 落库，管理员解绑 `user:update` 授权器已在 #53/#63 接线），组合根注入内置 `TOTPVerifier` 供 #52 自助改密使用；#58 已落地逐请求授权判定引擎 `internal/authzengine`（实现 `httpx.Authorizer`：逐请求按数据库事实构建 `AuthzContext`、平台/团队双通道与按团队分别求值、环境 grant/例外与范围级别、对象归属/共享/批量预检、403/404 防枚举、`elevation=required` 的 `platform_admin` 会话资格、`/api/v1/access-surface` 作用域与路由级最小范围过滤、API Key 只读事实解析；平台只读通道集合/导出与 SSE/WS 订阅的 allow 审计通过 `authzengine.WithAuditSink` 注入审计 sink；`app.NewWithStore` 通过 `server.WithAuthorizer` 注入授权引擎，并由 #53 起以同一 `audit.Writer` 构造 `audit.Sink` 注入授权引擎与网关）；schema 无 `authz_epoch` 列，引擎不跨请求缓存授权结果，仅请求内 memoize，未来若引入有界缓存则 epoch 仅作失效提示；#54 已落地两阶段限流（`internal/ratelimit` 按副本本地内存令牌桶：认证 IP 20/min 突发 20、账号 10/min 突发 10、API 默认 300/min 突发 60、工具 10/min 突发 10；阶段一 IP 兜底与公开认证端点 64 KiB 有界账号标识预提取、会话凭据端点认证后补查账号档，阶段二按 `/api/v1` 主体；10 分钟空闲过期、单副本 10 万桶 LRU 淘汰与固定低基数指标、内部错误 fail-open；`server`/`app` 组合根默认注入真实限流器，`WithRateLimiter(nil)`/typed nil 与 `WithGateServices` 中 typed-nil `RateLimiter` 启动 fail-closed，普通 nil `GateServices.RateLimiter` 字段按未提供处理并默认注入真实限流器；429 `RATE_LIMIT_EXCEEDED` + 整数秒 `Retry-After`≥1 且不写审计）；#53 已落地 AUTH-04 管理后台用户管理 service 与 11 条路由（列表分页/筛选/排序、创建、详情、更新、软删除、启停、管理员重置密码、平台角色分配/移除、团队关系查询）：`internal/identity/admin_users.go` 在 service 事务内校验操作者平台 `user:*`/`*` 权限、目标角色存在与平台作用域及角色定义完整性（内置角色精确校验模板权限、自定义平台角色拒绝 `*`/未知表达式/复用内置模板键，损坏或篡改角色 422 并写 `invalid_role_definition` 拒绝审计）、`authz.ValidateRoleAssignment` 防提权与最后活跃 `platform_admin` 保护（停用/软删除/移除角色 409 `data.reason=last_platform_admin`；PostgreSQL 事务级 advisory lock + 行锁、SQLite `BEGIN IMMEDIATE`，并发仅一个成功），详情 ETag 覆盖 users 行、TOTP 启用状态、平台角色与团队关系/团队角色；`app.NewWithStore` 以统一副本 ID/共享 metrics baseline 构造 `audit.Writer` 与 `audit.Sink` 并注入 `identity.WithAuditWriter`、`authzengine.WithAuditSink` 与 `server.WithAuditSink`（网关 `GateServices.AuditSink`，显式注入优先），用户管理写操作、管理员重置密码与网关认证/CSRF/权限拒绝均落库 #66 闭集审计（写失败 fail-closed 503），管理员重置复用 `AdminResetPassword` 并统一审计名 `user.password.admin_reset`；服务层拒绝审计仅覆盖 `permission_denied`/`privilege_escalation`/`invalid_role_definition`/`last_platform_admin`；#63 已落地 API Key 模型、Bearer 认证与限流/审计接线：`internal/identity` 提供 `CreateAPIKey`/`ListAPIKeys`/`RevokeAPIKey`/`RevokeTeamKeys`/`RevokeTeamAPIKeysTx`/`AppendTeamKeysRevokedAuditTx`/`RevokeTeamAPIKeysWithAuditTx`/`APIKeyByID` 与 `APIKeyAuthenticator`（`cnx_` + 32 字节 CryptoSuite 随机、库内仅前 12 字符前缀与 SHA-256 小写 hex、常量时间比较、默认 90 天/最长 365 天过期校验、个人/团队权限上限与团队 `membership:manage`、吊销保留历史行 `user_revoked`、团队删除批量吊销 `team_deleted`、`last_used_at` 60 秒节流、owner 停用/删除或移出团队/团队删除统一 401），`authzengine` 默认 `APIKeyProvider` 补充 owner/团队有效性校验并与 `identity` 共用同一 provider，`server`/`app` 组合根按 mode 分发 session + api_key 认证器并注入 `audit.Writer`/`audit.Sink`（网关失败认证经 `ErrorAuditSink` fail-closed；API Key 生命周期 `auth.api_key.created`/`revoked`/`batch_revoked`（含团队删除同事务批量吊销）在业务事务内经 `audit.Writer.AppendTx` 同事务落库，审计失败回滚业务并返回 503，提交经 `Writer.Commit` 计成功指标，未注入 `audit.Writer` 时拒绝执行 503；其余已映射 identity 认证/资料事件经 `IdentityEventSink` 在对应事务提交/回滚后同步落库，`Writer.Record` 失败返回错误并由 service 传播为 fail-closed 503，未纳入 #66 闭集的遥测事件明确忽略返回 nil；`settings.updated` 同事务审计），阶段二限流按 API Key ID 计数；新增 `GET`/`POST /api/v1/apikeys`、`DELETE /api/v1/apikeys/{id}` 路由与 DTO/OpenAPI 契约；测试覆盖 SQLite/PostgreSQL 双方言与组合根集成（详见[测试](../dev/testing.md)与 [ADR 0016](../adr/0016-authentication-sessions-and-api-keys.md)）。
>
>
> #59 已落地团队/成员/角色 CRUD、环境授权边/标签批量授权/限时例外、对象认领/转移/共享服务与 API（`internal/authzadmin` 共用 service + `internal/api` 薄 handler 与完整 `RouteMeta`/DTO/OpenAPI）：角色写入按通道复用 #57 校验与防提权（团队角色禁止平台专属、`config:share`/`secret:share` 与 `*`；`*` 仅内置 `platform_admin`；内置模板只读不可改/不可删；被引用角色删除 409 `role_in_use`），无变化 PATCH 不更新 `updated_at`/ETag 且不写审计，成员分配前校验团队角色定义完整性（损坏/注入 `*` 返回 422 `invalid_role_definition` + 拒绝审计），团队详情强 ETag 覆盖团队行、成员与团队角色全量状态（旧 `If-Match` 412）；团队 owner 最后保护与团队/成员事务行锁，删除团队软删除并同事务通过注入的 #63 `identity.Service.RevokeTeamAPIKeysWithAuditTx`（`TeamAPIKeyRevoker`/`WithTeamAPIKeyRevoker`）吊销活跃团队 API Key（`team_deleted` 保留历史行、逐密钥恰好一条 `auth.api_key.batch_revoked` 审计不重复、失败整体回滚 503、共享 `audit.Writer.Commit` 计成功）并清理成员/团队角色/环境授权/例外/团队共享关系；环境授权边/例外读写与敏感页面（tags/grants/exceptions）范围规则、`environment_tags` 仅作批量授权选择器（运行时求值从不读取）、例外必须未来到期与理由且撤销为软撤销（保留历史行）、标签替换 etag_required；对象归属以 `object_ownership` 唯一事实源，认领/转移仅平台专属 `environment:claim`，仅注册六类规范字面量对象共享路径（`container/image/volume/network/config/secret`，逐类精确 `<kind>:share`，无通用 `{kind}` 共享路由），六类 `:share` 仅授予 `reference` 且不拆除既有引用，服务端标签剥离 `IsReservedObjectLabel`/`IsReservedLabel`/`StripReservedLabels`/`StripReservedNested`/`StripReservedJSON` 规范化命名空间根、任意位置不可见字符、JSON 转义键与大小写并递归剥离嵌套 typed map/slice（保持类型/不改输入），对象同步/对账 worker 属 M4；业务变更与 #66 审计同事务（失败回滚、拒绝审计在事务外写避免 SQLite 单连接死锁），`app.NewWithStore` 以同一 `audit.Writer`/`audit.Sink` 注入 `identity`、`authzengine`、`internal/authzadmin` 与网关 `audit.Sink`；v1 schema 无持久化引用计数表/列，撤回共享仅删除 `object_shares` 行且不拆除既有引用（领域引用计数钩子留给 M4 Stack/Config/Secret 服务）。
>
> #60 已落地路由授权覆盖门禁与安全测试矩阵：`httpx.ValidateRouteCoverage` 由 `server.New` 在全部路由注册完成后 fail-closed 执行（合并 #53/#59/#63/#70/#55 后 111 条注册路由、OpenAPI 81 个公开操作；唯一文档化例外 `api.access_surface.get`）；`internal/objectmeta` 作为单一事实源提供保留标签剥离（多层 JSON 风格转义/字面量与双层转义键、任意位置空白/控制/格式/零宽/不可见/BOM 字符、反射递归 typed map/slice 与 `map[any]` interface 键解包保持类型、JSON 转义与非法/多值 fail-closed；`internal/authzadmin` helper 复用本包），`authzengine.AuthorizeObjectWithLabels` 为对象服务标签入口且伪造标签不扩权；批量对象预检失败时由引擎按路由/主体上下文与审计 sink 写一次 `authorization.denied`/`authorization.object_denied`（不重复网关拒绝；`ErrorAuditSink` 写入失败 fail-closed 503，响应保持统一 404/403 不泄密）；settings 组合根 HTTP 测试验证经 #70 `settingsAuditRecorder`/`WithCommitHook` 同事务 `settings.updated`、拒绝/未认证审计真相与审计失败返回 500 并回滚（含 SQLite trigger 验证）；真实引擎+网关+SQLite/PostgreSQL 安全矩阵与覆盖测试见[测试](../dev/testing.md)与[门禁](../dev/gates.md)。

## 1. 令牌、哈希与凭据格式

- 所有随机令牌使用 `crypto/rand`（经 CryptoSuite 随机源能力暴露；标准构建即 `crypto/rand`，私有构建由私有 provider 提供经批准的 CSPRNG，失败 fail-closed）生成 32 字节（256 位）随机值，以无填充 base64url（`base64.RawURLEncoding`，43 字符）编码。
- 高熵令牌（会话、API Key、一次性挑战/兑换码、节点凭据、SCIM token）只保存 `SHA-256(UTF-8 完整明文字符串)` 的小写十六进制（64 字符），不保存明文；需要展示前缀的列保存明文前 12 个字符。查询按哈希唯一索引定位；需要比较哈希/令牌时使用常量时间比较。
- 不得静默截断、规范化或大小写折叠令牌；格式非法直接按无效凭据处理。节点凭据明文固定为 **48 字符**：`cnxn_`（5 字符）+ 32 字节随机值的无填充 base64url（43 字符）；格式校验必须严格检查总长、前缀、无 `=` 填充、仅 URL 安全字母表且解码恰为 32 字节（实现参照 `internal/tunnel/protocol.ValidNodeCredentialFormat`），不合格不进入哈希比较/数据库查询，直接按无效凭据拒绝。
- 口令不属于高熵令牌，必须使用 Argon2id（见第 3 节），禁止用 SHA-256 等快速哈希存储口令。
- CryptoSuite 能力边界、v1 信封与持久化格式约束见[密码套件、私有装配与密钥环规格](./crypto-suite-and-keyring.md)与 [ADR 0025](../adr/0025-crypto-suite-private-assembly-and-key-rotation.md)（草案，待评审）：令牌/审计行 SHA-256 十六进制哈希格式、Argon2id PHC 与 TOTP 参数在 v0.1 标准 profile 固定；`*_encrypted` 列使用 v1 JSON 信封（`v`/`alg`/`key_id`/`nonce`/`ciphertext`/`context`，AAD 上下文绑定），密钥仅来自只读 `CONTAINIX_KEYRING_FILE`（主用/次用/退役）；不得因私有 provider 存在静默改变持久化格式或协议算法，错误语义/常量时间/无隐式回退同该规格。

| 凭据/用途 | 明文格式 | 存储 | 展示前缀 | 有效期/一次性 | 备注 |
| --- | --- | --- | --- | --- | --- |
| Web 会话 Cookie | `cnxs_` + 32 字节 base64url（48 字符） | `user_sessions.token_hash`（SHA-256 hex） | 不存 | 绝对 12h；空闲 60m；服务端可吊销 | Cookie 名 `__Host-containix_session` |
| 个人/团队 API Key | `cnx_` + 32 字节 base64url（47 字符） | `api_keys.token_hash` + `token_prefix` | 前 12 字符（`cnx_` + 8） | 默认 90 天；最长 365 天；可吊销 | `Authorization: Bearer <token>`，仅创建响应返回一次 |
| 登录 MFA 预认证挑战 | `cnxc_` + 32 字节 base64url | `auth_challenges.token_hash`（`purpose=mfa_login`） | 不存 | 5 分钟；一次性；最多 5 次尝试 | 预认证 Cookie `__Host-containix_preauth` 或响应字段 `challenge_token` |
| 密码重置挑战（保留未启用） | `cnxc_` + 32 字节 base64url | `auth_challenges.token_hash`（`purpose=password_reset`） | 不存 | 未启用 | v0.1.0 不提供公开自助密码重置：service 不创建/不消费该 purpose，仅 schema CHECK 保留该取值；无公开端点/页面/投递通道 |
| 节点凭据 | `cnxn_` + 32 字节 base64url（48 字符） | `node_credentials.token_hash` + `token_prefix` | 前 12 字符 | 轮换 `version` 递增；可过期/吊销 | 绑定 `(node_id, env_id)`；总长 48 = 5 + 43，严格格式校验拒绝 47/49 字符、错误前缀、填充、`+`/`/` |
| 环境入网/join 凭据 | `cnxe_` + 32 字节 base64url | `environment_enrollment.secret_encrypted`（#41 信封） | 不存 | 轮换 `secret_version` 递增；旧凭据即时失效 | 明文仅在创建/轮换等有权限管理响应返回 |
| SCIM Bearer token | `cnxt_` + 32 字节 base64url | `scim_tokens.token_hash` + `token_prefix` | 前 12 字符 | 轮换/撤销即时失效 | 独立于 API Key，绑定 provider |
| SSO 一次性兑换码 | `cnxo_` + 32 字节 base64url | `sso_exchange_codes.code_hash` | 不存 | 60 秒；一次性 | 回调只返回兑换码，不直接建立会话 |
| OIDC state / PKCE verifier / nonce、SAML RelayState | 32 字节随机 | `state_hash`/`relay_state_hash` 为 SHA-256；`nonce` 可明文；`code_verifier_encrypted` 为 #41 信封 | 不存 | 10 分钟；一次性 | 细节由 M6（#125–#129）实现 |
| 内部服务令牌 | 至少 32 字节随机（配置提供） | 不入库 | 不存 | 配置轮换 | 常量时间比较，永不记日志；未配置时 `/internal/*` 404 |
| CSRF token | 预认证：32 字节随机；已认证：`base64url(HMAC-SHA256(key=session_token, msg="containix-csrf-v1"))` | 不落库；`__Host-containix_csrf` Cookie | 不存 | 与会话同生命周期，认证状态变化/登出时轮换 | 提交位置：表单字段 `_csrf` 或请求头 `X-CSRF-Token` |

## 2. Cookie、会话与 CSRF/Origin

### 2.1 Cookie 属性

| Cookie | 用途 | 属性 | 生命周期 |
| --- | --- | --- | --- |
| `__Host-containix_session` | 已认证会话 | `HttpOnly; Secure; SameSite=Lax; Path=/`；无 `Domain` | 会话 Cookie（不设 `Max-Age`/`Expires`）；服务端绝对 12h / 空闲 60m |
| `__Host-containix_csrf` | CSRF token（供模板与 htmx 读取） | `Secure; SameSite=Lax; Path=/`；无 `Domain`；非 `HttpOnly` | 会话 Cookie；认证状态变化、登录、登出时轮换/清除 |
| `__Host-containix_preauth` | 登录 MFA 预认证挑战 | `HttpOnly; Secure; SameSite=Lax; Path=/`；无 `Domain` | `Max-Age=300`；成功/失败/过期后清除 |
| `__Host-containix_apikey_once` | 非 htmx 303 PRG 后一次性 API Key 明文展示（#65） | `HttpOnly; Secure; SameSite=Lax; Path=/`；无 `Domain`；值绑定当前用户与会话令牌 HMAC-SHA256 | `Max-Age=60`；读取即清除（`Max-Age=0` + 1970 `Expires`），登录/会话轮换/登出/无效会话同步清除；仅为浏览器 UX 级短时交付，无服务端防重放 |

部署必须由外部 TLS/反向代理提供 HTTPS；本地开发允许 `http://localhost`（浏览器对 localhost 的 Secure Cookie 例外）。不得设置 `SameSite=None` 或 `Domain`。会话 Cookie 默认不持久化。

### 2.2 会话校验、代际与吊销

- 会话校验顺序：解析 Cookie → 按 `token_hash` 查 `user_sessions` → 行存在且 `revoked_at IS NULL` → 数据库时间下 `expires_at > now` 且空闲未超过 60 分钟（空闲基准为 `COALESCE(last_seen_at, created_at)`，创建会话时写入 `last_seen_at=created_at`，NULL 视同 `created_at`）→ 用户存在、`is_active=1`、`deleted_at IS NULL` → `user_sessions.generation = users.session_generation`。任一失败按未认证处理并清除 Cookie；数据库时间比较由 #40 封装，禁止用副本本地时钟做跨副本过期比较。
- 默认绝对有效期 12 小时，空闲超时 60 分钟；`last_seen_at` 写入节流为每会话最多每 5 分钟一次（非权威优化，不影响过期判断）。过期循环可由单例维护清理，但过期判定不依赖清理是否运行。
- 登录成功后必须先创建全新会话令牌（不复用任何预认证标识）；如启用 `security.single_session`，在同一事务中吊销该用户其他活跃会话（`revoked_reason=single_session`）。`single_session` 覆盖所有建立会话的路径：密码登录（无 TOTP 或 `security.otp_enabled=false`）、`POST /api/v1/auth/verify-mfa` 成功、SSO 兑换码兑换 `POST /api/v1/auth/{oidc,saml}/exchange` 成功以及未来任何本地会话签发入口。
- 会话代际与吊销原因（常量字符串，service 校验）：

| 触发 | `session_generation` | 现有会话 | 当前浏览器 |
| --- | --- | --- | --- |
| 用户自助改密 | +1 | 全部吊销（`password_changed`） | 清除 Cookie，需重新登录（不签发新会话） |
| 管理员重置密码 | +1 | 全部吊销（`admin_reset`） | 清除 Cookie，需重新登录（不签发新会话） |
| 停用用户 | +1 | 全部吊销（`user_disabled`） | 清除 Cookie；重新启用不恢复旧会话 |
| 启用/禁用 TOTP 或管理员解绑 TOTP | +1 | 全部吊销（`totp_changed` / `totp_admin_reset`） | 自助操作经重新认证后签发新会话；管理员解绑不签发 |
| 登出 `POST /api/v1/auth/logout` | 不变 | 当前会话吊销（`logout`） | 清除 Cookie 与 `Clear-Site-Data` |
| 全部登出 `POST /api/v1/auth/logout-all` | 不变 | 该用户全部会话吊销（`logout_all`） | 清除 Cookie 与 `Clear-Site-Data` |
| 管理员/会话策略吊销 | 不变或 +1（由具体入口固定） | 目标会话吊销（`admin_revoke`） | 清除 Cookie |
| 空闲/绝对过期 | 不变 | 校验拒绝；可惰性标记 `revoked_reason=expired` | 清除 Cookie |
| 团队删除（团队 API Key） | 不适用（不影响用户会话） | 不适用 | 不适用；该团队全部 API Key 批量吊销（`revoked_reason=team_deleted`）并保留历史行 |

### 2.3 CSRF 与 Origin 校验

- 所有非安全方法（`POST`/`PUT`/`PATCH`/`DELETE`）在 Cookie 认证或公开表单（登录、注册、TOTP 校验、登出等）必须校验 CSRF token 与来源；`GET`/`HEAD`/`OPTIONS` 不得改变服务端状态。**登出例外**：`POST /api/v1/auth/logout` 与 `POST /api/v1/auth/logout-all` 在无有效会话时视为无状态幂等操作，返回 `204`、可清除残留 Cookie、不要求 CSRF；有有效会话时必须校验 CSRF/Origin，失败返回 `403` 且不吊销会话（见 2.4/5.6）。
- CSRF token 校验：读取表单字段 `_csrf` 或请求头 `X-CSRF-Token`（由服务端渲染的 `hx-headers:inherited`/页面 meta 与表单隐藏字段提供，不依赖 JS 运行时补写；前端接入细则见 [Web UI 工程规范](./web-ui-conventions.md) §3.2/§5.3 与 #45），必须与 `__Host-containix_csrf` Cookie 值及服务端期望值一致（常量时间比较）。已认证会话的期望值由当前会话明文令牌推导（`HMAC-SHA256(session_token, "containix-csrf-v1")`，服务端从 HttpOnly 会话 Cookie 计算）；预认证阶段使用随机 double-submit token。公开表单的预认证 CSRF 预令牌可通过同源 `GET /api/v1/auth/csrf` 获取（返回 `csrf_token` 并初始化/刷新 `__Host-containix_csrf` Cookie；已认证会话请求返回会话派生 HMAC token），页面渲染亦可在缺少 Cookie 时初始化。校验失败返回 `403 CSRF_FAILED`（HTML/JSON 映射见 [API 契约规格](./api-contract.md)第 3/6 节），不执行业务逻辑。
- Origin/Referer 校验：期望源由可信配置的外部公开源（scheme + host + port）确定；若未配置，则仅在请求来自可信代理或直连 `Host` 时推导（`X-Forwarded-Proto`/`X-Forwarded-Host` 仅来自可信代理时接受）。`Origin` 存在时必须与期望源严格相等（拒绝 `null`、前后缀匹配）；`Origin` 缺失时校验 `Referer` 的源；两者均缺失时仅当 CSRF token 校验成功才接受。
- 以 Go 1.25+ 标准库 `net/http.CrossOriginProtection`（Go 1.27.5 已验证 API）作为 Fetch Metadata（`Sec-Fetch-Site`）与 Origin 的附加层，设置 `DenyHandler` 返回统一 403；不得添加 `AddInsecureBypassPattern`，`AddTrustedOrigin` 仅可加入配置的外部公开源。跨站请求即使携带 Cookie 也会被拒绝。
- **混合凭据拒绝**：同一请求同时携带会话 Cookie 与 `Authorization: Bearer`（或其他凭据载体，如 `X-Containix-Internal-Token`、`X-API-Key`）时一律拒绝为 `401`（不设优先级；包括整页 HTML GET 不返回 303 登录跳转、片段、API、SSE/WS、探针与 `auth=none` 路由，探针返回纯文本 `401` + `WWW-Authenticate`），CSRF/Origin 只在 Cookie 为生效认证方式时需要；不得出现“按 Authorization 通过认证却按 Cookie 推导 CSRF”或反之的混用。路由元数据声明允许的凭据种类，实际生效认证方式唯一确定。
- Bearer API Key 请求不使用 Cookie、不做 CSRF token 校验，但必须通过 `Authorization` 头携带；若路由元数据允许 Cookie 会话访问 JSON API 的非安全方法，同样执行本节 CSRF/Origin 校验。`/api/v1/auth/*` 中的公开非安全方法（登录、注册、MFA 校验、登出）同样受 CSRF/Origin 与认证档限流保护。
- `return_to`（登录跳转、OIDC/SAML 事务保存的 `return_to`）统一校验：URL 解码一次后必须是单前导 `/` 的同源相对路径，拒绝 `//host`、`/\`、反斜杠、任意 scheme/绝对 URI、`\x00`–`\x1f` 控制字符与 `\r\n`；校验失败丢弃并回退 `/`。为阻断嵌套百分号编码造成的 CPU/分配放大，输入长度上限为 4096 字节，百分号解码最多 8 轮且受累计扫描工作量预算约束，超限或仍可继续解码的输入一律 fail-closed 回退 `/`。同一校验函数同时用于 `oidc_auth_states.return_to` 与 `saml_auth_requests.return_to` 的写入与消费。
- **用户/浏览器 WebSocket**（如 exec 终端）握手必须校验同源 `Origin`（缺失或非期望源拒绝）并使用 Cookie 会话；不接受 URL 查询参数或子协议传递 API Key。用户终端 WS 帧协议、关闭序列与统一关闭码以 [Agent 与隧道协议 v1](./agent-tunnel-protocol-v1.md) 第 8 节为准（`containix.exec.binary.v1` 可选协商、旧文本兼容）。**机器端点例外**：`GET /api/v1/agent/tunnel`（Agent 隧道 WebSocket，路由元数据声明 `surface=ws` 且 `auth=machine_token`）使用 `Authorization: Bearer cnxn_...` 节点凭据认证，**不要求 `Origin`**，若出现 `Origin` 也不参与认证（不得据此绕过凭据校验）；同时携带 Cookie 与 `Authorization` 按混合凭据返回 `401 UNAUTHENTICATED`；子协议固定 `containix.tunnel.v1`，不接受 URL 查询参数或 Cookie 作为凭据。SSE 仅同源 Cookie 会话；不发送任何 CORS 允许头。
- 反向代理必须传递准确客户端 IP 与转发协议头；应用只信任显式配置的可信代理 CIDR（`CONTAINIX_TRUSTED_PROXIES`，默认空=仅信任直连 `RemoteAddr`；公开源 `CONTAINIX_PUBLIC_ORIGIN`），语义见 ADR 0018 与[部署、可观测性与外挂工具基线](./deployment-observability-baseline.md)（ADR 0023，草案待评审）。

### 2.4 登录、MFA 与登出流程

1. `POST /api/v1/auth/login`（公开，认证档限流，校验 CSRF/Origin）：邮箱归一化小写查找用户；用户不存在、已停用、已删除或 SSO 用户 `password_hash` 为空时，统一对预计算同参数 dummy Argon2id 哈希执行验证并返回与密码错误相同的 `401`；失败不泄露账户存在/状态，仅在密码验证成功后返回是否需要 MFA。成功且未启用 TOTP（或 `security.otp_enabled=false`）：写入 `last_login_at`，创建会话并设置 Cookie（启用 `single_session` 时先吊销旧会话）。成功且启用 TOTP 且 `security.otp_enabled=true`：**不创建会话**，创建 `auth_challenges(purpose=mfa_login)`（5 分钟、最多 5 次），设置 `__Host-containix_preauth`（或在 JSON 响应返回 `challenge_token`），清除已有 `__Host-containix_session` Cookie（持久化回落删除语义）并轮换预认证 CSRF Cookie，确保后续公开 `verify-mfa` 不被旧会话按会话派生 HMAC 校验。
2. `POST /api/v1/auth/verify-mfa`（公开，认证档限流，校验 CSRF/Origin）：先校验预认证挑战 Cookie/字段并确认挑战有效（未消费、未过期、`attempts < 5`）；随后在同一事务内验证 TOTP（v0.1.0 无恢复码）：**TOTP 错误不消耗挑战**，以条件更新原子递增 `attempts`（`UPDATE auth_challenges SET attempts=attempts+1 WHERE id=? AND consumed_at IS NULL AND attempts < 5 AND expires_at > now`，影响 0 行即拒绝），达到 5 次后挑战失效；**仅 TOTP 正确时**才以条件更新置 `consumed_at`（`SET consumed_at=now WHERE id=? AND consumed_at IS NULL AND attempts < 5 AND expires_at > now`，要求影响 1 行）、更新 `user_totp.last_used_at`（重放检查见 3.2）、创建全新会话（`single_session` 同样先吊销旧会话）、轮换 CSRF 与 Cookie 并清除预认证 Cookie；事务失败回滚且不消费挑战。并发请求至多一个成功。挑战不可跨会话复用。
3. 登出：仅 `POST /api/v1/auth/logout` 与 `POST /api/v1/auth/logout-all`，成功统一返回 `204`。携带有效会话时要求 CSRF/Origin，吊销对应会话（`logout`/`logout_all`），清除 Cookie 并返回 `Clear-Site-Data: "cache", "cookies", "storage"`；会话缺失/已过期/已吊销时视为幂等成功，仍返回 `204`、清除残留 Cookie，但不要求 CSRF（无状态变化），也不写审计成功事件（可选记录调试日志）。
4. 预认证挑战、会话令牌、CSRF token 与 TOTP secret 永不出现在日志、错误响应或 URL 查询参数中。

## 3. 口令与 TOTP

### 3.1 口令

- 新口令策略：12–128 个 Unicode 标量值且 UTF-8 编码不超过 1024 字节；不截断、不裁剪首尾空格；允许所有 Unicode 字符与空格；不强制大小写/数字/符号组合；不做定期强制轮换；注册、改密、重置统一执行。登录仅执行最大长度保护并验证既有哈希。
- 哈希参数锁定：Argon2id，`m=65536` KiB（64 MiB）、`t=3`、`p=4`、盐 16 字节随机、输出 32 字节；存储为 PHC 字符串 `$argon2id$v=19$m=65536,t=3,p=4$<salt_b64>$<hash_b64>`（base64 raw 标准字母表无填充）。依据 RFC 9106 第二推荐配置，高于 OWASP 最低配置（19 MiB、t=2、p=1）。Go 实现使用 `golang.org/x/crypto/argon2` 的 `IDKey`（2026-12-25 查阅 v0.62.0；2026-12-27 经 pkg.go.dev 与 Go 模块代理核对官方最新稳定版为 v0.62.0、2026-12-15 发布；#49 已在 `go.mod`/`go.sum` 锁定 `golang.org/x/crypto v0.62.0`）。
- 验证成功但参数低于当前默认值时，在登录事务外重新哈希并更新 `password_hash`。不存在、已停用、已删除与 SSO 空 `password_hash` 用户统一使用同参数预计算 dummy Argon2id 哈希验证并返回相同 401，避免时序与状态枚举。服务端限制并发口令哈希计算数量（如信号量上限），防止登录端点成为内存/CPU 放大器；认证档限流必须同时生效。
- 口令修改与管理员重置：自助改密 `POST /api/v1/profile/password` 需验证当前口令（`security.otp_enabled=true` 且用户已启用 TOTP 时还需有效 TOTP）；管理员通过 `POST /api/v1/users/{id}/reset-password` 设置符合策略的新口令需 `user:update`，写强制审计；两者均递增 `session_generation`、按第 2.2 节吊销全部旧会话、**不签发新会话并清除 Cookie，要求用户重新登录**。**v0.1.0 不提供公开自助密码重置（忘记密码）页面、端点、邮件/短信投递或令牌流程**；`auth_challenges` 的 `password_reset` 取值仅为 schema 保留，service 不创建、不消费；账户口令恢复路径仅管理员重置或运维急救流程。
- SSO 用户允许 `password_hash` 为空字符串表示未设置本地口令，此时本地口令登录一律失败（不提供空口令绕过）。

### 3.2 TOTP

- 参数固定：HMAC-SHA1、6 位数字、周期 30 秒、`T0=0`（RFC 6238 默认）；secret 为 20 字节随机值，base32 无填充展示，配置 URI 为 `otpauth://totp/Containix:<email>?secret=...&issuer=Containix&algorithm=SHA1&digits=6&period=30`；secret 以 v1 信封（#41 实现，格式见[密码套件、私有装配与密钥环规格](./crypto-suite-and-keyring.md)）存于 `user_totp.secret_encrypted`，上下文为 `containix:v1:user_totp.secret_encrypted:<user_id>`，仅 setup 响应返回一次。
- 验证窗口：接受当前步与前/后各 1 步（`t-1, t, t+1`，±30 秒），最多 3 个候选；验证必须常量时间比较并拒绝重放：将接受的步边界（`step*30000` 的 UTC 毫秒）写入 `user_totp.last_used_at`，使用条件更新 `WHERE user_id=? AND (last_used_at IS NULL OR last_used_at < ?)`，影响 0 行即视为重放失败。多副本下由数据库条件更新保证一次性。
- **`security.otp_enabled` 强制语义**：默认 `false`（未开启时 TOTP 功能关闭）。为 `false` 时：`POST /api/v1/totp/setup`、`verify`、`enable`、`disable` 均返回 `403 FEATURE_DISABLED`；登录不要求也不接受 TOTP 预认证（已存在的 `user_totp.enabled=1` 行保留但暂停强制）；管理员解绑 `DELETE /api/v1/users/{id}/totp` 仍可按 `user:update` 清理并审计。为 `true` 时：已启用 TOTP 的用户登录必须完成 `verify-mfa`，`setup`/`verify`/`enable`/`disable` 可用。设置变更按 `settings:update` 写强制审计。
- 启用流程：已认证用户 `POST /api/v1/totp/setup`（需 CSRF，返回 secret/URI/二维码一次）→ `POST /api/v1/totp/verify` 或 `POST /api/v1/totp/enable` 提交有效验证码 → 置 `enabled=1`、`confirmed_at`，递增会话代际并轮换当前会话。**已启用 TOTP（`enabled=1`）时重复 `POST /api/v1/totp/setup` 必须拒绝（`409 TOTP_ALREADY_ENABLED`，已由 [API 契约规格](./api-contract.md)定稿）**；未启用但存在待确认 secret 时允许重新 setup 覆盖 `secret_encrypted` 并清空 `confirmed_at`。禁用 `POST /api/v1/totp/disable` 需当前口令+有效 TOTP；管理员解绑 `DELETE /api/v1/users/{id}/totp` 需 `user:update` 并写审计。
- 管理员解绑/启用/禁用均按第 2.2 节递增代际、吊销会话并写审计事件（`auth.totp.enabled`、`auth.totp.disabled`、`auth.totp.admin_reset` 等名称由 #66 枚举定稿）。
- 恢复码与丢失 TOTP 的恢复：v0.1.0 的 schema 无恢复码表，**不实现一次性恢复码**；恢复路径**仅为**平台管理员解绑 TOTP（`user:update`，强制审计）或部署运维直接操作数据库/急救命令的流程（需在运维手册说明）。**不得把管理员重置密码或任何密码重置流程当作丢失 TOTP 的恢复手段**（重置密码不会清除 TOTP 要求，且 v0.1.0 无公开自助密码重置）。不新增表/列；如未来要支持恢复码须按 ADR 0002 同步 schema 与文档。

## 4. API Key 与 Bearer 拒绝语义

- 载体：仅 `Authorization: Bearer <token>`（scheme 不区分大小写，token 区分大小写；只允许一个 Authorization 头与单个空格分隔）；不接受查询参数、Cookie、表单或 `X-API-Key` 等替代载体。缺失、格式非法、未知、过期、已吊销、owner 停用/删除、团队密钥的 owner 已不属于该团队：一律 `401`（JSON）并带 `WWW-Authenticate: Bearer realm="containix"`；不得泄露 token 是否存在、过期原因或 owner 状态细节。
- 作用域与有效权限：
  - **个人密钥**（`scope=personal`、`team_id IS NULL`）：以 `owner_user_id` 身份在用户当前全部通道下求值（平台角色 + 团队角色/环境授权）；`permissions` 为空数组表示不额外收窄，非空时有效权限 = owner 实时有效权限 ∩ 密钥 `permissions`。owner 停用/删除即时失效。
  - **团队密钥**（`scope=team`、`team_id NOT NULL`）：只走指定团队的团队通道；`permissions` 必须非空、全部属于静态权限目录、不得包含平台专属动作或 `*`，且创建时不得超过签发人在该团队的当前权限；有效权限 = 密钥 `permissions` ∩ 签发人该团队当前有效权限 ∩ 该团队当前环境授权。仅访问团队通道资源；平台级资源一律 `403`（有效凭据但通道不允许）。owner 停用、被移出该团队或团队删除时即时失效（`401`）。
  - 团队通道与平台通道分别求值，不跨团队并集；对象层仍受归属/共享约束（见第 6 节）。`*` 不得写入任何 API Key 的 `permissions`。
- 生命周期：创建仅允许用户会话（Cookie，CSRF/Origin），团队密钥另需该团队 `membership:manage`；`expires_at` 可选，缺省为创建后 90 天，最长 365 天，必须晚于当前时间，超限 `422`；明文只在创建响应返回一次（响应 `Cache-Control: no-store`），列表/详情只返回 `token_prefix`、`scope`、`team_id`、`permissions`、`expires_at`、`last_used_at`、`revoked_at` 等元数据，永不返回 `token_hash` 或明文。吊销（`DELETE /api/v1/apikeys/{id}`）保留历史行并写 `revoked_at`/`revoked_reason`，立即生效；不支持 API Key 自行创建/吊销/轮换密钥。**团队删除**采用软删除（`teams.deleted_at`）：service 在同一事务先吊销该团队全部团队密钥（`revoked_reason=team_deleted`）并保留密钥历史行、逐条追加 `auth.api_key.batch_revoked` 审计（任一审计写入失败回滚整个团队删除并返回 503），再标记团队删除；仅在未来物理清理时才允许按 schema 外键级联移除历史行（审计先于清理保留）。团队密钥 owner 停用/删除或被移出团队时凭据立即失败（`401`），历史行仍保留至显式吊销或团队删除。`last_used_at` 最多每 60 秒写一次（尽力而为，非授权事实）。
- **API Key 审计事件清单**（与矩阵 AUD-01/#66 对齐，不再有“逐请求认证成功审计”的歧义）：
  1. **密钥生命周期**（用户会话操作）：创建/吊销/团队删除批量吊销写审计；`actor_type=user`、`actor_id=操作用户 ID`、`resource_type=api_key`、`resource_id=api_keys.id`（批量吊销按密钥逐条或 #66 约定的批次+明细），详情含 scope、team_id、token_prefix、revoked_reason，不含明文/hash。
  2. **失败的 API Key 认证**：**仅当请求携带格式合法的 Bearer 凭据（`cnx_` + 43 字符 base64url）并到达凭证校验步骤时**，每次失败（未知、过期、已吊销、owner 停用/删除、团队密钥 owner 移出团队、混合凭据冲突）写一条 `auth.api_key.failed` 审计；`actor_type=anonymous`、`actor_id=NULL`、`resource_type=''`、`resource_id=''`（空字符串，无目标资源；禁止写 NULL 以符合 `audit_logs.resource_type/resource_id NOT NULL DEFAULT ''`）；详情仅含原因分类与 `token_prefix`，绝不含完整 token/hash。**缺失 Authorization 头、scheme 或令牌格式非法（非 `cnx_` + 43 字符 base64url）不写逐次审计**，仅记结构化日志/指标（默认不采样；#66 若增加采样需回写本表）；受认证/API 预认证限流上限约束；模块 404、预认证限流 429、请求体校验/解析失败（尚未进入凭证校验）不写此审计；对格式合法凭据的相同失败不额外去重/采样（#66 若增加上限/去重不得丢失失败类别与计数，且须回写本表）。
  3. **成功的 API Key 认证**：普通只读/成功请求**不**逐条写“认证成功”审计；仅当路由元数据的 `audit` token 数组包含 `success`（变更类操作）或包含 `auth` 时写审计；成功请求写 `actor_type=api_key`、`actor_id=api_keys.id`、`resource_type`/`resource_id` 为目标资源；认证事件自身无目标资源时写 `resource_type=''`、`resource_id=''`（空字符串，禁止 NULL），详情可含 scope/team_id/owner_user_id，不含明文/hash。
  4. **拒绝与强制审计**：对象/权限拒绝按路由 `audit` 元数据写 `outcome=denied`（`actor_type=api_key`、`actor_id=api_keys.id`；失败对象不可解析时 `actor_id` 仍为已认证密钥 ID，`resource_type=''`、`resource_id=''` 空字符串而非 NULL）；无独立“每次成功认证都审计”的事件。
- 限流：按 ADR 0012 与第 9 节两阶段执行；API 默认档/工具档按已认证主体（会话或 API Key ID）计数，预认证 IP 兜底未认证按 IP；超限 `429 RATE_LIMIT_EXCEEDED` + `Retry-After`。限流拒绝不写审计日志。

## 5. 授权判定链、模块门控与访问面

### 5.1 中间件顺序（硬约束）

1. 请求 ID 注入、panic 恢复、访问日志字段准备（结构化 `slog` JSON，脱敏）。
2. 安全响应头与缓存策略（第 8 节；错误响应同样带安全头）。
3. 路由匹配与路由元数据加载（未注册路由 404）。
4. **模块门控**：路由声明的 `modules.*` 关闭或 `system_settings` 读取失败时，在认证与限流之前返回与未注册路由相同的 404（防枚举，fail-closed）。`/settings/public` 等公开白名单路由不受模块门控影响。（#68 已由 `internal/settings.Service.Enabled` 实现 `httpx.ModuleGate`：缺失行、读取失败、损坏文档或未知模块键均按关闭 fail-closed，组合根通过 `server.WithSettingsService` 默认注入并在认证/限流前求值。）
5. **预认证限流（阶段一）**：在读取/解析请求体与凭证校验之前先执行基于客户端 IP 的兜底限流（认证端点用认证 IP 档，API 路由用 API 默认档，工具端点用工具档；探针/SSE/WS/日志流/`/internal/*` 豁免）；公开认证端点可在有界读取/格式校验后预提取账号标识并同时检查账号档；有会话的凭据端点可在会话认证后、口令/TOTP 校验前补查账号档（规则见第 9 节）。超限 429。
6. 认证（按路由声明的 `auth` 类型；混合凭据按 2.3 直接 401；失败 401 或 HTML GET 303 到登录页）。
7. CSRF/Origin 校验（第 2.3 节；仅 Cookie 或公开表单非安全方法需要；失败 403）。
8. **主体限流（阶段二）**：认证成功后、授权之前，对非认证/凭据类的 `/api/v1` 非豁免路由按已认证主体（会话 ID/API Key ID）检查 API 默认档或工具端点档；认证/凭据类端点只使用阶段一认证 IP/账号档，不再叠加 API 默认档；未认证 API 请求已在阶段一按 IP 计入，不再有主体档；经认证请求同时受阶段一 IP 兜底与阶段二主体档约束。超限 429。
9. 授权（逐请求按数据库事实构建 `AuthzContext` 并求值；见 5.2–5.6）；`elevation=required` 路由也进入授权，由授权引擎验证 `platform_admin` 资格（未注入授权器 fail-closed 403）。
10. **elevation**（仅 `elevation=required` 且授权通过后）：校验 break-glass 原因/秒数头与有效用户会话（API Key/机器凭据返回 `403 ELEVATION_REQUIRED`；不跳过认证/CSRF/授权）。
11. handler/service（薄 handler，业务与对象级校验/事务在 service；禁止在 handler 复制授权规则）。
12. 审计（成功/拒绝/强制审计按路由元数据与 #66 契约；审计与业务变更同事务或独立安全事件同步写入，失败 fail-closed）与响应。

### 5.2 数据库事实源（逐请求）

`AuthzContext` 每请求构建，不跨请求缓存授权结果（请求内可 memoize；`authz_epoch` 只能作为未来有界缓存的失效提示，不能作为授权事实）。当前 schema 无 `authz_epoch` 列；#58 引擎每次 `Authorize`/`AccessSurface` 调用都重新从数据库加载事实，仅在单次 `AuthzContext` 生命周期内对只读事实与环境/团队存在性、对象归属/共享查询做请求内 memoize，不跨请求复用。token/API Key 不携带角色或权限声明。事实源：

- 用户：`users.is_active`、`deleted_at`、`session_generation`、`email`。
- 平台通道：`user_roles` → `roles(team_id IS NULL)` → `role_permissions`。
- 团队通道（按团队分别）：`team_members`（含 `role`）、`user_roles` → `roles(team_id = 当前团队)` → `role_permissions`。
- 环境范围（只来自授权边与有效例外）：`environment_grants` 与 `environment_grant_exceptions`（有效条件：`revoked_at IS NULL AND expires_at > now`，使用数据库时间）。**`environment_tags` 不是运行时授权事实源**：它只是管理员维护的环境标签，供 `POST /api/v1/environments/{envId}/grants/batch` 等批量操作作为选择器，把匹配环境的授权物化/撤销为 `environment_grants` 行；请求求值时绝不读取 `environment_tags`。
- 对象层：`object_ownership`、`object_shares`（仅 `permission=reference`）。
- 会话/凭据：`user_sessions`、`api_keys`（见第 2/4 节）。
- 门控：`system_settings.document.modules.*`（读取失败按关闭处理）。

### 5.3 通道与判定规则

- **命名空间隔离（目录动作 vs 环境范围级别）**：`role_permissions.permission` 与 `api_keys.permissions` 的 `resource:action` 是**权限目录动作**（能力）；`environment_grants.permission` 与 `environment_grant_exceptions.permission` 的 `environment:read`/`environment:use`/`environment:manage` 是**环境范围级别（scope level）**，只表示环境可见范围与页面/路由入口的最小级别，**不授予任何角色动作**。两者即使字符串相同也按存储位置与校验上下文隔离：范围级别值不能作为动作被隐式展开，校验目录时不接受“范围级别=动作”的推导；持有 `environment:read` 等角色动作也不等于拥有环境范围，必须同时通过范围检查。用户与团队均可被授予 `environment:manage` 范围级别（与 #31 schema `permission` 取值一致），它只扩大可见范围/页面入口，不授予平台专属的 `environment:manage` 动作；目录中的 `environment:manage` 动作仍仅平台角色可持有。实现上由 `internal/authz` 的独立 `Action` 与 `ScopeLevel` 类型及解析入口隔离（无跨命名空间转换；`ScopeLevel.Satisfies` 按 read < use < manage 判定且任一方非法 fail-closed）。
- **平台通道**：平台角色动作在平台范围生效。内置平台角色 `platform_admin`、`platform_operator`、`platform_viewer` 对其**全部未删除环境**自动拥有全局环境范围（无需显式 `environment_grants` 行）：`platform_viewer` 按只读动作、`platform_operator` 按运维动作、`platform_admin` 按 `*`；`platform_admin` 不受环境授权边约束，但仍受环境安全策略（`allow_*` 对平台管理员同样生效）、模块门控、break-glass、对象/专项策略与审计约束。平台通道写操作的环境范围来源即该隐式全局范围（不再区分“仅读可见”），集合订阅/跨环境访问按第 5.6 节写一条 allow 审计。自定义平台角色（非上述 3 个内置模板）不自动拥有全局范围，需 `environment_grants.subject_type=user` 的显式授权边（或有效例外）提供环境范围。
- **团队通道**：对每个团队 T 单独求值：用户必须是 T 的有效成员；能力来自 T 的团队角色动作（内置模板或自定义角色）；环境范围来自 `environment_grants.subject_type=team` 与有效期内 `environment_grant_exceptions`。`environment_tags` 不参与运行时求值（仅作为批量操作选择器物化/撤销授权边）。直接授予用户（`subject_type=user`）的授权边只与接收者的平台通道动作组合（自定义平台角色场景），不借用其任一团队角色能力；**不得把多个团队的权限、环境授权或角色能力并集**：每个候选通道独立判断是否满足所需权限与范围；任一单一通道完整满足即通过。
- **环境范围级别与最小级别**：`environment:read` < `environment:use` < `environment:manage`（高级别隐含低级别）。`environment_grants`/有效例外只存这三个级别表达式。环境范围检查失败（对环境不可见/级别不足）属范围层，返回 `403`。所需最小级别（同时仍须通过角色动作、模块门控与专项策略/break-glass）：
  - `environment:read`：环境详情/总览、资源列表/详情、日志、事件流、节点/卷文件读取、扫描结果；
  - `environment:use`：资源创建/更新/删除/启停/构建/拉取/打标/清理/部署/扩缩容/重试/触发、扫描触发/取消、exec/WS、节点文件写；
  - `environment:manage`：环境标签、安全策略、文件根、授权边与限时例外页面的读取与写入（写环境设置另需角色动作 `environment:update`；写授权边/例外另需平台专属动作 `environment:manage`，团队不可写）。敏感环境设置/授权页面的读取要求 `environment:manage` 级别（团队）或平台通道全局范围（平台角色，按 `environment:read` 动作），不再沿用“读走环境可见性”的宽松口径。
- **对象层**：资源归属唯一事实源是 `object_ownership`，服务端剥离 `containix.*`/`com.docker.compose.*` 标签且不信标签（`IsReservedObjectLabel`/`StripReservedLabels` 覆盖命名空间根、任意位置不可见字符/JSON 转义键/大小写，`StripReservedNested`/`StripReservedJSON` 递归剥离嵌套 typed map/slice（含 `map[any]` interface 键解包）与 JSON 边界并保持类型/不改输入；#60 的 `internal/objectmeta` 是单一事实源（多层 JSON 风格转义解码、字面量/双层转义键、任意位置不可见字符与 interface 键 map），#59 `internal/authzadmin` helper 复用本包；`authzengine.AuthorizeObjectWithLabels` 为对象服务标签入口，M4 对象路由须复用，当前边界见门禁文档）。对象列表/详情**不额外按归属隐藏**：凡同时通过环境范围与角色动作（如 `container:list/read`）者可列出/查看环境内对象（密钥值、口令等仍按字段规则不返回）；对象级操作仍必须同时通过角色动作 + 环境范围 + 对象规则：
  - 归属当前用户或所属团队的对象，归属者按其角色动作/环境范围操作；环境范围 `environment:manage` 或平台通道管理者可管理全部对象（平台只读通道按 5.6 留痕）；
  - 无归属行的对象可由通过环境范围与角色动作的用户使用，认领 `environment:claim` 仅平台专属；
  - `object_shares` 只授予 `reference` 引用权（在创建/更新其他资源时引用对象），不授予对象详情读取、exec、更新或删除；有 `:share` 动作的归属者/管理者可管理共享；`config:share`/`secret:share` 仅平台通道角色可持有并授予，团队角色不持有这两项；
  - 对象级操作缺少对象权限或对象不存在时统一返回 `404`（与不存在相同的响应体）；批量操作中任一对象缺少对象权限时整批 `404`，不得部分执行；环境范围/角色动作不足属范围层 `403`。
- **deny 默认**：未知权限表达式、缺失目录条目、无法解析的角色/密钥权限、缺失环境/团队上下文一律拒绝（fail-closed）；不得因数据缺失放行。

### 5.4 权限目录（静态，无权限表）

表达式语法：`resource:action`（小写 ASCII 字母/数字与下划线，冒号分隔）或仅 `platform_admin` 可持有的 `*`；不接受其他通配符、别名或隐式动作。静态目录如下（未列出的表达式在角色/API Key 写入时拒绝 `422`；#57 已在 `internal/authz` 固化为静态常量与校验入口 `AllActions`/`LookupAction`/`ParseAction`/`IsCatalogAction`/`IsPlatformOnly`/`IsTeamForbidden`，不设权限表）：

| 资源 | 动作 | 范围/说明 |
| --- | --- | --- |
| `user` | `list` `read` `create` `update` `delete` | 平台专属（含管理员解绑 TOTP） |
| `team` | `list` `create` `delete` | 平台专属 |
| `team` | `read` `update` | 平台或所属团队（团队治理） |
| `membership` | `manage` | 平台或所属团队（成员/团队角色/团队 API Key） |
| `role` | `list` | 平台或所属团队 |
| `settings` | `read` `update` | 平台专属 |
| `audit` | `read` `manage` | 平台专属 |
| `identity` | `list` `read` `manage` `use` | 平台专属 |
| `notification` | `read` `manage` | 平台专属 |
| `environment` | `list` `read` `update` | 环境范围（团队/平台）；`update` 含标签/安全策略/文件根配置；不含动作 `environment:use`（`environment:use` 仅是范围级别） |
| `environment` | `create` `delete` `manage` `claim` | 平台专属动作；`environment:manage` 同时是范围级别名，但级别不授予本动作 |
| `node` | `list` `read` | 环境范围（Agent/Swarm 节点只读） |
| `node` | `update` `manage` | 平台专属（含入网轮换/吊销/批量升级） |
| `node_file` | `list` `read` | 环境范围；受 `modules.node_files` 门控 |
| `node_file` | `update` | 平台专属且团队角色/团队密钥不可持有；受 `modules.node_files_write`、环境策略与 break-glass 约束 |
| `container` | `list` `read` `use` `create` `update` `delete` `logs` `exec` `share` | 环境/对象范围；生命周期启停/重启/暂停/kill 归 `use`，prune 归 `delete`；`exec` 为高风险动作 |
| `image` | `list` `read` `create` `update` `delete` `scan` `cancel` `share` | 环境/对象范围；pull/build 归 `create`，tag 归 `update` |
| `volume` | `list` `read` `create` `delete` `use` `share` | 环境/对象范围；无 `update`；删除受 `allow_volume_delete` 约束 |
| `network` | `list` `read` `create` `delete` `use` `share` | 环境/对象范围；无 `update` |
| `project` | `list` `read` `create` `update` `delete` `use` `logs` | 环境/对象范围（Stacks/Compose） |
| `service` | `list` `read` `create` `update` `delete` `logs` | 环境/对象范围（Swarm/K8s 工作负载；scale/restart/trigger 归 `update`） |
| `config` | `list` `read` `create` `update` `delete` `share` | 环境/对象范围；`share` 仅平台通道角色可持有 |
| `secret` | `list` `create` `update` `delete` `share` | 环境/对象范围；无 `read`（值不返回）；`share` 仅平台通道角色可持有 |
| `registry` | `list` `read` `create` `update` `delete` | 环境范围（Helm 仓库）；受 `modules.helm` 门控 |
| `*` | 全部 | 仅内置 `platform_admin`；静态校验拒绝其他角色/密钥持有 |

### 5.5 六个内置角色模板

除 `platform_admin` 外模板不包含 `*`。以下为精确动作集合（动作均来自第 5.4 节目录；按资源列出）；已由 #57 在 `internal/authz` 编码为静态常量与表驱动测试固化（`AllTemplates`/`LookupTemplate`/`ExpandTemplate`/`ValidateBuiltinTemplatePermissions`），任何增删动作或模板差异必须同步修订本表与 ADR 0017；不得隐式扩展或使用未列动作。

| 模板 | 精确动作集合 |
| --- | --- |
| `platform_admin` | `*`；唯一可持有 `*` 的角色；不可删除，最后活跃平台管理员受保护 |
| `platform_operator` | `environment:list` `environment:read` `environment:update` <br>`node:list` `node:read` `node:update` `node:manage`；`node_file:list` `node_file:read` <br>`team:list` `team:read`；`role:list`；`settings:read`；`audit:read` <br>`container:list/read/use/create/update/delete/logs/exec/share` <br>`image:list/read/create/update/delete/scan/cancel/share` <br>`volume:list/read/create/delete/use/share` <br>`network:list/read/create/delete/use/share` <br>`project:list/read/create/update/delete/use/logs` <br>`service:list/read/create/update/delete/logs` <br>`config:list/read/create/update/delete`（不含 `config:share`）<br>`secret:list/create/update/delete`（不含 `secret:share`）<br>`registry:list/read/create/update/delete` |
| `platform_viewer` | `environment:list` `environment:read`；`node:list` `node:read`；`node_file:list` `node_file:read`；`team:list` `team:read`；`role:list`；`settings:read`；`audit:read` <br>`container:list` `container:read` `container:logs`；`image:list` `image:read`；`volume:list` `volume:read`；`network:list` `network:read`；`project:list` `project:read` `project:logs`；`service:list` `service:read` `service:logs`；`config:list` `config:read`；`secret:list`；`registry:list` `registry:read`（无 `exec`/写/删/分享/扫描触发/取消；平台只读通道按 5.6 留痕） |
| `team_owner` | `team:read` `team:update`；`membership:manage`；`role:list`；`environment:list` `environment:read` `environment:update`；`node:list` `node:read`；`node_file:list` `node_file:read` <br>`container:list/read/use/create/update/delete/logs/exec/share` <br>`image:list/read/create/update/delete/scan/cancel/share` <br>`volume:list/read/create/delete/use/share` <br>`network:list/read/create/delete/use/share` <br>`project:list/read/create/update/delete/use/logs` <br>`service:list/read/create/update/delete/logs` <br>`config:list/read/create/update/delete`（不含 `config:share`）<br>`secret:list/create/update/delete`（不含 `secret:share`）<br>`registry:list/read/create/update/delete` |
| `team_operator` | `role:list`；`environment:list` `environment:read`；`node:list` `node:read`；`node_file:list` `node_file:read` <br>`container:list/read/use/create/update/delete/logs/exec` <br>`image:list/read/create/update/delete/scan/cancel` <br>`volume:list/read/create/delete/use` <br>`network:list/read/create/delete/use` <br>`project:list/read/create/update/delete/use/logs` <br>`service:list/read/create/update/delete/logs` <br>`config:list/read/create/update/delete` <br>`secret:list/create/update/delete` <br>`registry:list/read/create/update/delete`（不含任何 `:share`、`environment:update`、`membership:manage`、`team:*`） |
| `team_viewer` | `role:list`；`environment:list` `environment:read`；`node:list` `node:read`；`node_file:list` `node_file:read` <br>`container:list` `container:read` `container:logs`；`image:list` `image:read`；`volume:list` `volume:read`；`network:list` `network:read`；`project:list` `project:read` `project:logs`；`service:list` `service:read` `service:logs`；`config:list` `config:read`；`secret:list`；`registry:list` `registry:read` |

防提权与保护规则：任何角色/团队角色/API Key 写入时校验表达式属于静态目录、无重复、无 `*`（除内置 `platform_admin` 角色）；团队角色与团队密钥不得超过签发人在该团队的有效权限且不得包含平台专属动作；平台角色分配、平台管理员停用/删除/降级前校验至少保留一个活跃 `platform_admin`；团队 owner 移除/降级前校验至少保留一个团队 owner；拒绝自我授予高于当前权限的角色。角色/团队/环境授权变更立即在下一次请求生效（无跨请求授权缓存）。#57 提供 `ValidatePermissionList`/`ValidateTeamRolePermissions`/`ValidateTeamAPIKeyPermissions`/`ValidateAPIKeyPermissions`/`ValidatePermissionGrant`/`ValidateRoleAssignment` 与可映射 422 字段错误的结构化 `ValidationError`；最后活跃平台管理员保护及目标角色定义完整性校验（内置模板精确集合、自定义平台角色拒绝 `*`/未知表达式/复用内置模板键）已由 #53 在 `internal/identity` 用户管理 service 事务内落地（停用/软删除/移除角色前校验至少保留一个活跃平台管理员，PostgreSQL 事务级 advisory lock + 行锁、SQLite `BEGIN IMMEDIATE`，并发仅一个成功；损坏/不匹配角色 422 + `invalid_role_definition` 拒绝审计）；最后团队 owner 保护、团队/平台内置模板物化与角色只读/被引用删除冲突已由 #59 在 `internal/authzadmin` 落地（团队成员治理事务内团队行锁，PostgreSQL `FOR UPDATE`、SQLite `BEGIN IMMEDIATE`，移除或降级最后 owner 返回 409 `last_team_owner`，并发仅一个成功）；#125/#129 复用该约束。

**实现说明（#59 已落地）**：内置平台模板角色（`platform_admin`/`platform_operator`/`platform_viewer`）由 `internal/authzadmin.New` 幂等物化，创建团队时同事务物化三个团队内置模板角色；角色列表 `GET /api/v1/roles` 平台 `role:list` 可见全部角色模板与自定义角色，团队通道可见自身拥有 `role:list` 的团队角色（`?team_id=` 精确定位）；自定义角色 CRUD 支持团队（`membership:manage`）与平台（平台 `membership:manage`）作用域，权限按 `authz.ValidateTeamRolePermissions`/`ValidatePlatformRolePermissions`/`ValidatePermissionGrant` 校验并防提权，内置模板 PATCH/DELETE 返回 403，仍被 `user_roles` 引用的自定义角色删除返回 409（`data.reason=role_in_use`）；无变化角色 PATCH 不更新 `updated_at`/ETag、不写审计；成员角色 `owner`/`member` 与团队角色分配（`user_roles`）由事务内团队行锁/最后 owner 校验保护，owner 成员自动包含内置 `team_owner` 角色，降级/移除时自动清理（不得移除或降级最后一个 owner，409 `data.reason=last_team_owner`）；分配前按通道校验团队角色定义完整性（内置模板精确集合、自定义角色静态权限校验），损坏/注入 `*` 返回 422（字段 `role_ids` `not_allowed`）并写 `invalid_role_definition` 拒绝审计（事务先回滚再在事务外写审计）。

### 5.6 访问面元数据与拒绝语义

- 每条路由（页面、htmx 片段、JSON API、SSE、WS、机器端点、内部端点、探针）必须在路由注册表声明完整 `RouteMeta`（字段、取值与组合约束以 [API 契约规格](./api-contract.md)第 8 节与 [ADR 0019](../adr/0019-api-contract-and-route-conventions.md) 为准）：`id`、`operation_id`（API/SSE/WS/机器/探针必填）、`method`、`path`、`surface`（`page`/`fragment`/`api`/`sse`/`ws`/`machine`/`internal`/`probe`）、`auth`（`public`/`session`/`api_key`/`session_or_api_key`/`machine_token`/`internal_token`/`ops_token`/`none`；`ops_token` 仅用于固定探针运维端点 `/metrics` 与 `/debug/pprof/*`，语义与纯文本 401 例外见 [API 契约规格](./api-contract.md) §3.7/§8.1）、`module`（空或 `modules.*` 键）、`permission`（目录表达式或空=仅需认证）、`scope`（`platform`/`team`/`environment`/`object`/`self`/`none`）、`csrf`（`required`/`none`）、`elevation`（`required`/`none`）、`audit`（`["none"]` 或 `success`/`denial`/`auth` 的非空 token 数组）、`rate_limit`（`api_default`/`auth`/`tool`/`exempt`）、`concurrency`（`none`/`etag_optional`/`etag_required`/`version_required`）、`idempotency`（`none`/`idempotency_key`）。未声明元数据/零值/非法/重复的路由不得注册（注册时 fail-closed，测试强制）；探针固定 id/operation_id 为 `probe.health.get`/`getHealth`、`probe.ready.get`/`getReady`、`probe.metrics.get`/`getMetrics` 与单一 `/debug/pprof/` 固定前缀 `probe.pprof.index.get`/`getPprofIndex`；`RouteMeta.Validate()` 仅放行该固定前缀模板并拒绝其他末尾 `/` 或 catch-all 路由模板，pprof 固定子路径与命名 profile 白名单由 handler 分发/校验（未知 profile 返回 404），见 API 契约 §8.1。
- 认证失败审计仅在携带格式合法且到达凭据校验的凭据时写逐次失败事件（区分 `invalid_api_key`/`invalid_session`/`invalid_machine_token`/`invalid_internal_token`/`mixed_credentials`）；缺失凭据或畸形格式（含非法 Bearer、重复 Authorization）不写逐次审计，仅结构化日志/指标与统一 401（§4）。
- `GET /api/v1/access-surface` 从同一路由注册表、模块门控与当前 `AuthzContext` 生成：返回当前作用域（平台/团队/环境）的 `allowed` 与有效权限列表及可访问页面/菜单项；不返回其他租户信息、不返回未消费条目；Web 侧边栏/按钮显隐、路由守卫与后端 403/404 使用同一 service/元数据。无前端消费方的访问面条目不得登记；机器/内部路由不出现在 UI 访问面。**当前作用域确定方式**：API 调用者通过互斥查询参数 `team_id=<id>` 或 `env_id=<id>` 显式选择团队/环境作用域；未带参数时返回平台作用域（调用者无平台角色且未提供选择器时返回 `422 VALIDATION_ERROR`，字段 `team_id`，`code=required`；同时提供两者返回 `422 VALIDATION_ERROR`，字段 `team_id`，`code=conflict`；不猜测默认租户）。服务端必须基于 `AuthzContext` 校验调用者对所选团队/环境的访问权（不可访问 403），严禁仅凭参数扩展权限；Web 服务端渲染直接传入当前路由/会话的活动上下文（如 `user_preferences.active_environment_id` 与 `envId`/`teamId` 路径参数调用同一 service）。`GET /api/v1/access-surface` 同时执行同源校验：请求携带 `Origin`/`Referer` 时必须与期望源严格匹配，携带 `Sec-Fetch-Site` 时仅允许 `same-origin`/`none`，否则返回 `403 CSRF_FAILED`；精确响应字段与过滤规则见 API 契约 §8.5。
- `return_to` 校验（见 2.3）用于登录重定向、OIDC/SAML 事务的 `oidc_auth_states.return_to` 与 `saml_auth_requests.return_to` 保存/消费，拒绝 `//host`、反斜杠、控制字符与绝对 URI。
- 拒绝映射（与 [API 契约规格](./api-contract.md)第 3.5 节错误外壳对接）：

| 情形 | 状态 | 说明 |
| --- | --- | --- |
| 未认证 / 凭据缺失/无效/过期/吊销/owner 失效 | `401` | HTML 全页 GET 可 303 到 `/login`（`return_to` 仅允许站内相对路径，防开放重定向）；htmx 片段返回 401 片段 + `HX-Redirect: /login?return_to=...`；API 返回 `UNAUTHENTICATED` 外壳，除 `/metrics` 与 `/debug/pprof/*` 的 `ops_token` 认证失败按 API 契约 §3.7 作为例外返回纯文本 401 + `WWW-Authenticate: Bearer realm="containix"`（不套 JSON 外壳）外，仅 Bearer API/机器端点带 `WWW-Authenticate: Bearer realm="containix"`，SSE（仅同源 Cookie 会话）与 Cookie 页面/片段不带（[API 契约规格](./api-contract.md)第 3.7/6.4 节）；**登出/全部登出无有效会话例外返回 204**（见下行） |
| 登出/全部登出且无有效会话 | `204` | 无状态幂等，可清除残留 Cookie，不要求 CSRF；有有效会话时仍要求 CSRF/Origin，失败 `403` 且不吊销会话 |
| 模块关闭或设置不可读 | `404` | 认证前返回，与未注册路由相同响应体 |
| 已认证但权限/通道/平台专属/环境范围不足 | `403` | 范围层拒绝；团队密钥访问平台资源 `403` |
| CSRF/Origin 校验失败 | `403` | 不执行业务逻辑 |
| 需要 break-glass 但缺失/无效 | `403` | 固定 `ELEVATION_REQUIRED` |
| 对象层缺少对象权限/不存在 | `404` | 与不存在对象相同响应体；批量整批 404；不泄露对象级权限/存在性 |
| 限流超限 | `429` | `RATE_LIMIT_EXCEEDED` + `Retry-After`（≥1 整数秒） |
| 模块功能不可用/依赖故障 | 503 等 | 既有矩阵语义（如 `SCAN_UNAVAILABLE`）；不泄露内部路径/堆栈 |

- 越权写与拒绝按路由 `audit` 元数据写审计（`outcome=denied`，含内部原因但响应不泄露）；平台只读通道/break-glass 的集合访问与 SSE/WS 订阅每条订阅写一条 allow 审计，不逐事件写。限流拒绝不写审计（ADR 0012）。404 对象拒绝同样写内部审计但响应统一。
- SSE/WS 重新校验：建连前完成认证/授权；事件逐条按当前数据库事实过滤；连接存活期间每 15s 心跳时、最迟不超过 30s 重新校验会话/权限/环境可见性，失效先发 SSE `reset`（`reason=auth_changed`）并关闭，或 WebSocket 以统一私有关闭码 `4401`（未认证/失效）、`4403`（权限撤销）、`4408`（过期/空闲超时）关闭（关闭码与用户终端帧协议以 [Agent 与隧道协议 v1](./agent-tunnel-protocol-v1.md) 第 2.4/8 节为准，最长 30s 复核不得放宽）。容器/Pod 日志、exec、Docker 事件流按矩阵为实时流，不补发；订阅时按资源类型做可见性快照/当前权限检查，平台只读通道/break-glass 订阅按上文留痕。

## 6. break-glass Elevation 与多租户隔离

- break-glass 保留兼容头：`X-Containix-Elevation-Reason` 与 `X-Containix-Elevation-Seconds`。仅平台管理员（`platform_admin`）的**用户会话（Cookie）**可用；API Key、机器凭据、团队密钥或外部登录流程不得使用。仅对该次请求生效，不写入会话、不跨副本共享、不持久化；每个需要 elevation 的请求必须重新携带。
- 校验：`Reason` 去除首尾空白后 1–200 个可打印 Unicode 字符（拒绝控制字符）；`Seconds` 省略时默认 300，必须是 1–900 的整数；任一缺失/非法视为无有效 elevation，返回 `403 ELEVATION_REQUIRED`。elevation 不跳过认证、CSRF/Origin、模块门控、环境策略（`allow_node_file_write` 等对平台管理员同样生效）或授权，只作为高风险操作（如节点文件写）的附加显式确认与审计上下文。
- 审计：每次使用写 allow 审计（含 reason、seconds、操作、资源、请求 ID）；缺失/拒绝按失败写审计（不含敏感内容）；`reason` 不参与任何命令/查询执行。
- 多租户隔离：所有查询必须带当前作用域约束（env/team/object），不得仅靠前端隐藏；资源 ID 不可跨环境/团队引用（跨表一致性由 service 校验）；团队 API Key 不可访问平台资源；对象归属/共享不跨环境；文件对象键按作用域/对象键隔离；日志/审计包含团队/环境标识但不得跨租户泄露内容；平台通道访问按 5.6 留痕。跨租户拒绝返回 403/404 按 5.6，不返回对方数据。

## 7. SSRF、上传与路径安全

### 7.1 出站请求与 SSRF 分级

所有服务端出站 HTTP/连接使用专用客户端工厂，禁用环境代理（`Proxy: nil`）、显式 TLS 配置（最低 TLS 1.2、校验证书/主机名，禁止 `InsecureSkipVerify`）与超时/响应体上限；解析域名同时校验 A/AAAA，**默认仅允许全球单播（global unicast）地址**（并以 IANA 特殊用途地址注册表显式禁止表作为纵深防御），拒绝私网/环回/链路本地/元数据/组播/未指定/文档/保留/过渡与映射地址，并在连接时固定到已校验 IP（保留 Host/SNI，防 DNS rebinding）；禁止跟随重定向（或逐跳重新校验，默认 0 次跳转）；Go 客户端需自定义 `DialContext` 校验实际拨号 IP。

| 调用方 | 目标约束 | 私网/环回 | 链路本地/元数据 | 其他 |
| --- | --- | --- | --- | --- |
| `POST /api/v1/utils/git-test` | 仅 `http`/`https`；携带凭据时必须 HTTPS；仅全球单播目标 | 拒绝 | 拒绝 | 禁用系统代理、禁止重定向、10 次/分钟固定频控、总超时 10s、响应体 ≤64 KiB、`settings:update` 权限与审计 |
| 通知通道（Webhook/SMTP/Resend） | 按通道类型校验 scheme；邮件 TLS 校验不可关闭；`allow_private_target` 位于 `notification_channels.allow_private_target` 默认 0 | 默认拒绝；仅显式 `allow_private_target=1` 放行 RFC1918/回环/ULA-非元数据 | **无论如何拒绝**（元数据/链路本地/保留地址） | 连接/总超时上限、响应/错误体上限、SMTP 固定收件人与 24h 上限按矩阵；开关置 1 或 `POST .../test` 时写强制审计 |
| 审计转发（Webhook/Syslog） | Webhook 仅 HTTPS；Syslog 仅 UDP/TCP（TLS 延期）；`audit_forwarders.config.allow_private_target`（JSON 布尔，默认 false） | 默认拒绝；仅显式 true 放行 RFC1918/回环/ULA-非元数据 | **无论如何拒绝** | 至少一次投递在独立 outbox；失败不阻塞审计主路径；开关置 true 或 `POST .../test` 时写强制审计 |
| 身份源（OIDC/LDAP/SAML/SCIM） | 管理员配置；OIDC discovery/issuer 与 JWKS 钉死；LDAPS/StartTLS 必须校验证书；SAML 元数据 HTTPS | 允许（内网 IdP/目录必需） | **无论如何拒绝**元数据/链路本地 | 仅平台 `identity:manage` 配置；超时/并发/响应体上限；禁止跳过证书校验 |
| Helm 仓库 | 管理员配置；HTTPS（内网自签需显式受信 CA，不关闭校验） | 允许（内网仓库必需） | **无论如何拒绝**元数据/链路本地 | 仅环境授权 + `registry:*`；仓库测试/更新写审计 |
| 环境端点 / kubeconfig | 管理员配置；`socket` 仅本地 socket；`tcp` 管理员显式；kubeconfig 仅内联 `*-data`，拒绝 `exec`/`auth-provider`/`tokenFile`/路径证书 | 允许（Docker TCP/K8s 常在内网/本地） | **无论如何拒绝**元数据/链路本地 | 平台/环境权限约束；超时与响应上限；错误不泄露凭据 |
| Agent 隧道/内部转发 | Agent 仅出站；服务端不拨号 Agent；内部转发只使用登记 `replicas.internal_url` 与内部令牌 | 按部署内网 | 不适用 | 启动校验 `internal_url`；禁止重定向；不把用户输入作为转发目标 |

- **Agent 隧道安全边界（草案，待评审，#35）**：生产必须 WSS（TLS 1.2+、校验证书与主机名，禁止 `InsecureSkipVerify`；明文仅回环开发）；TLS 可在应用或受信反代终止（反代须支持 WebSocket Upgrade、不缓冲长连接、空闲超时 ≥60s）；v1 不要求 mTLS。节点凭据 `cnxn_` 仅经 TLS 后的 `Authorization: Bearer` 头传输，服务端只存前缀与 SHA-256 哈希并常量时间比较；Agent 凭据文件权限 0600 并支持轮换/吊销重载；内部令牌头 `X-Containix-Internal-Token` 常量时间比较、永不记日志。服务端/Agent 禁止对隧道输入做 shell 拼接；Agent 本地代理策略（ENV-10）为纵深防御而非安全边界；细节见 [Agent 与隧道协议 v1](./agent-tunnel-protocol-v1.md) 与 ADR 0021/0022。
- **`allow_private_target` 严格边界**：仅解锁 RFC1918（`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`）、IPv4 回环（`127.0.0.0/8`）、IPv6 回环（`::1/128`）与 IPv6 ULA（`fc00::/7`，但元数据 `fd00:ec2::254` 除外）；**元数据、链路本地、组播、未指定、文档/保留、CGNAT、过渡机制（6to4/Teredo/NAT64/IPv4-mapped/IPv4-compatible）地址任何配置下都拒绝**。开关的创建/变更（置为放行）与测试发送是审计触发点（强制审计）；实际投递按投递表/结构化日志记录，不逐条写审计行（避免洪泛）。
- 禁止/拒绝的地址族（默认全球单播白名单之外的显式最小集合）：`0.0.0.0/8`、`10.0.0.0/8`、`100.64.0.0/10`、`127.0.0.0/8`、`169.254.0.0/16`、`172.16.0.0/12`、`192.0.0.0/24`、`192.0.2.0/24`、`192.88.99.0/24`、`192.168.0.0/16`、`198.18.0.0/15`、`198.51.100.0/24`、`203.0.113.0/24`、`224.0.0.0/4`、`240.0.0.0/4`、`255.255.255.255/32`；IPv6 `::/128`、`::1/128`、`::/96`、`::ffff:0:0/96`、`64:ff9b::/96`、`64:ff9b:1::/48`、`100::/64`、`2001::/32`、`2001:db8::/32`、`2002::/16`、`fc00::/7`、`fe80::/10`、`ff00::/8` 及 metadata 主机名/IP（`169.254.169.254`、`fd00:ec2::254`、`metadata.google.internal`）。IPv4-mapped/NAT64/IPv4-compatible 与 6to4/Teredo 地址必须先规范化/解映射并拒绝，或直接拒绝。测试必须覆盖 `allow_private_target=1` 下元数据/链路本地/保留地址仍被拒绝。

### 7.2 上传白名单与校验

所有上传在 CSRF/Origin、权限、模块/环境门控之后执行；先限流/体积上限（`http.MaxBytesReader` + 流式计数），再按类型解码与重编码；不得信任客户端 `Content-Type`、文件名或扩展名；服务端生成对象键（UUIDv7 + 服务端选定扩展名），不保存原始文件名作为路径。

| 上传 | 允许类型 | 体积上限 | 像素/尺寸上限 | 其他 |
| --- | --- | --- | --- | --- |
| 头像 `POST /api/v1/profile/avatar` | 仅 PNG/JPEG（魔数与完整解码） | 1 MiB | 单边 ≤1024 px；总像素 ≤1,048,576 | 拒绝 APNG（`acTL`）、SVG、GIF、WebP、动画；解码后重编码剥离元数据/附加块；失败 422 |
| 品牌 Logo `POST /api/v1/settings/logo` | 仅 PNG/JPEG | 512 KiB | 单边 ≤2048 px；总像素 ≤4,194,304 | 同上；`settings:update` + 审计 |
| 登录背景 `POST /api/v1/settings/login-background` | 仅 PNG/JPEG | 2 MiB | 单边 ≤8192 px；总像素 ≤40,960,000 | 拒绝动画；解码前用 `image.DecodeConfig` 做像素/尺寸上限检查，解码并发受限；同上审计 |
| 节点文件写 `PUT /api/v1/environments/{envId}/files/content` | 任意文件字节（受控写） | 64 MiB | 不适用 | 路径包含、拒绝符号链接、环境策略 `allow_node_file_write` 对平台管理员同样生效、`node_file:update` 平台专属、`modules.node_files_write` 门控、有效 break-glass；不 chmod/chown/递归/批量/重命名 |

图像处理必须使用受限的 Go 标准库解码器并设置资源上限/并发信号量；不得调用外部 ImageMagick 等；拒绝解码错误、截断或超限文件（fail-closed）。

- **#52 头像上传实现说明**：`POST /api/v1/profile/avatar` 接受原始 PNG/JPEG 请求体（`image/png`/`image/jpeg`/`application/octet-stream`，请求体上限 1 MiB；超过 1 MiB 返回 413 `PAYLOAD_TOO_LARGE`，格式/尺寸/像素/APNG 等校验失败返回 422 `VALIDATION_ERROR` 字段 `avatar`）；服务端按魔数与完整解码判定真实格式并重编码，不信任请求 `Content-Type`；`/files/avatars/{name}` 仅已认证会话可读并按 `users.avatar_key` 数据库引用查找，未知查询参数 422 `unknown_parameter`、弱 `If-None-Match: W/"..."` 按 RFC 9110 弱比较返回 304，401/404/422 统一 API 错误外壳与 `CSPNonHTML` 非 HTML CSP 且不泄露路径。`users` 表无 `phone` 列，v0.1.0 的 `PATCH /api/v1/profile` 仅接受 `display_name`/`email`，`phone` 等未知字段返回 422 `unknown_field`；`display_name` 共享校验拒绝 NUL/C0/C1/DEL 控制字符（422 `invalid_format`，SQLite/PostgreSQL 一致）。并发登录/管理员重置与自助改密通过口令凭据快照在签发事务内严格比对防止旧口令签发有效会话；失败审计在事务回滚后经外部 `AuditSink` 写入。

### 7.3 路径安全

- **共享存储对象键**：`STORAGE_DIR` 下仅使用服务端生成的相对对象键（子目录 + UUIDv7 + 扩展名，匹配 `^[a-z0-9_-]+/[0-9a-f-]{36}\.(png|jpg)$` 等固定模式）；数据库只存相对键，不存宿主绝对路径。读写使用 Linux `openat2` 带 `RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS`（或等价逐级 `openat`+`O_NOFOLLOW` 打开每一级组件，消除 `Lstat` 后替换的 TOCTOU 窗口）；`os.OpenRoot`（Go 1.24+）只作为额外根包含/词法防线，因其会跟随根内符号链接且不能消除 TOCTOU，不得单独依赖；Linux/macOS 的路径实现使用根目录 fd + no-follow 打开，非 Linux/macOS 的弱回退仅在文档中说明限制。拒绝 `..`、绝对路径、NUL/控制字符、反斜杠、任一级符号链接与 `/proc`/设备文件；写入用同目录临时文件 → `fsync` → 原子 `rename` → 数据库事务提交，失败清理孤儿；并发唯一键不覆盖。`/files/branding/{name}` 与 `/files/avatars/{name}` 只按严格名称模式与数据库引用查找，不拼接用户路径，错误不泄露路径。
- **#69 实现说明**：`internal/storage` 落地上述共享存储对象键与路径安全约束：固定类别子目录 `avatars/`、`branding/`、`login-background/`、`audit-exports/`，仅由 `GenerateObjectKey` 生成 `子目录/UUIDv7.扩展名` 相对键并用 `ParseObjectKey` 校验 UUIDv7 版本/变体、类别与扩展名白名单；Linux 读取优先 `openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)`（内核/文件系统不支持时回退逐级 `openat+O_NOFOLLOW`），macOS 使用逐级 `openat+O_NOFOLLOW`；Linux/macOS 的写入/删除均经已打开的根目录 fd 执行，最终文件以 `O_NONBLOCK` 打开并立即 `fstat` 拒绝 FIFO/设备等非普通文件，拒绝任一级符号链接与 TOCTOU 替换。非 Linux/macOS 平台仅提供基于 `os.Root` + 逐组件 `Lstat` 的编译兼容弱回退，不具备 no-follow fd 路径，不保证消除 TOCTOU，生产目标平台仍为 Linux/macOS。`os.OpenRoot` 仅作额外根包含/词法防线，会跟随根内符号链接且不能消除 TOCTOU，不得单独依赖。写入为同目录临时文件（`O_CREAT|O_EXCL|O_NOFOLLOW`，0640）→ 有界写入 → fsync → 无覆盖原子发布（Linux `renameat2(RENAME_NOREPLACE)` / macOS `renameatx_np(RENAME_EXCL)`，不可用时回退 `linkat+unlinkat`）→ 目录 fsync，失败/取消清理且不覆盖既有键。所有公开错误为不含宿主/对象路径的哨兵。受控读取 `ReadObject` 按类别返回内容、服务端 Content-Type 与强 ETag（内容 SHA-256），`OpenObject` 在同一业务鉴权回调下提供流式 `io.ReadSeekCloser`；两者均要求非公开类别提供业务鉴权回调（branding/login-background 公开、avatars 已认证会话、audit-exports 资源授权）；底层 `Open` 不做鉴权，仅供已鉴权内部调用；`ValidateObjectName` 仅校验单层 `<UUIDv7>.<ext>` 名称，不拼接用户路径。上传校验提供安全基线 §7.2 常量与 `ImageValidator`/`ValidateImage`：PNG/JPEG 魔数与完整解码、APNG（`acTL`/`fcTL`/`fdAT`）拒绝、`DecodeConfig` 先行单边/总像素上限、解码并发信号量、原格式重编码剥离元数据/附加块；`/ready` 写探测复用 `storage.ProbeDir`。
- **节点文件**：仅允许 `environment_file_roots` 管理员配置的根；请求路径 URL 解码一次后拒绝 NUL、控制字符、绝对路径、`..`/`.` 段与符号链接（含最终组件）；Agent 侧在 Linux 使用 `openat2` 带 `RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS`（或等价逐级 `openat`+`O_NOFOLLOW` 防 TOCTOU），`os.Root` 会跟随根内符号链接，不能单独满足“拒绝符号链接”；拒绝跨根/逃逸并记录不含宿主绝对路径的审计。根内部 bind mount 与硬链接无法与普通内容区分，属矩阵已声明残余风险（根由管理员配置，白名单不是租户隔离）；不提供 chmod/chown/递归删除/批量上传/打包下载/重命名/移动/复制。
- **归档/解压**：v0.1.0 不在服务端提供用户上传解压能力（Stack 构建上下文除外，由 #99/#100 限定额度且不解压到宿主任意路径）；如未来支持必须做 zip-slip 与解压炸弹上限。

## 8. CSP、安全头、缓存、CORS 与脱敏

### 8.1 响应头

| 响应类型 | 头与值 |
| --- | --- |
| 所有响应 | `X-Content-Type-Options: nosniff`；`X-Frame-Options: DENY`；`Referrer-Policy: strict-origin-when-cross-origin`；`Permissions-Policy: accelerometer=(), camera=(), display-capture=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), midi=(), payment=(), usb=(), xr-spatial-tracking=()`；`Cross-Origin-Opener-Policy: same-origin`；`Cross-Origin-Resource-Policy: same-origin`；`X-XSS-Protection: 0`；不输出 `Server`/`X-Powered-By`/框架版本 |
| HTML 页面 | `Content-Security-Policy: default-src 'none'; script-src 'self' 'nonce-{nonce}' 'strict-dynamic'; script-src-attr 'none'; style-src 'self' 'nonce-{nonce}'; style-src-attr 'none'; img-src 'self' data:; font-src 'self'; connect-src 'self'; media-src 'none'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; manifest-src 'self'; worker-src 'none'`（每响应随机 nonce；禁止 `unsafe-inline`/`unsafe-eval`、内联事件处理器与所有 `style="..."` 内联样式属性；主题/品牌 CSS 变量只能经 nonce 保护的 `<style>` 块或本地样式类注入；htmx 4/templ 与本地静态资源适配见 [Web UI 工程规范](./web-ui-conventions.md) 与 [ADR 0020](../adr/0020-web-ui-engineering-conventions.md)，由 #46/#150 实现与验收） |
| 非 HTML 响应（JSON/SSE/文件/错误） | `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'`；`Content-Type` 显式且 HTML 带 `charset=utf-8` |
| HTTPS 请求（可信代理判定为 https） | `Strict-Transport-Security: max-age=31536000; includeSubDomains`（默认不提交 preload；HTTP 明文不发送） |
| 敏感响应（登录/登出/MFA/会话/设置/API/上传/导出/错误） | `Cache-Control: no-store`（`no-cache` 不等于不存储）；登出/会话吊销加 `Clear-Site-Data: "cache", "cookies", "storage"` |
| 公开品牌素材 `/files/branding/{name}` | `Cache-Control: public, max-age=31536000, immutable`；强 ETag（内容哈希）；`Content-Type` 为服务端记录的 image/png 或 image/jpeg；可匿名 |
| 头像 `/files/avatars/{name}` | `Cache-Control: private, max-age=3600`；强 ETag；需要已认证会话；不公开缓存 |
| 下载（节点文件、审计导出） | `Content-Disposition: attachment`；`Content-Type: application/octet-stream`（或已知安全类型）；`nosniff`；`Cache-Control: no-store` |
| 静态资源 `/static/*` | 本地构建产物；有内容哈希文件名时 `public, max-age=31536000, immutable`，否则 `public, max-age=3600` + ETag；不使用 CDN |

### 8.2 CORS 与跨源边界

- 默认且 v0.1.0 唯一策略：同源访问；不输出任何 `Access-Control-Allow-Origin`/`Access-Control-Allow-Credentials`/`Access-Control-Allow-Headers`；跨源浏览器请求不被允许（API 面向服务端自动化使用 Bearer，不需要 CORS；Web 不调用只返回 JSON 的页面接口）。
- 禁止 `*` 与凭据组合、禁止反射 `Origin`、禁止 `null`、禁止作为访问控制（CORS 不是授权边界；每个请求仍独立认证/授权）。
- 若未来经 ADR 引入跨源浏览器客户端：仅 HTTPS 精确源 allowlist、`Vary: Origin`、不使用通配符/前缀匹配、预检不作为授权、令牌不放在可被跨源读取的位置。
- SSE/用户 WebSocket 同源校验：不发送 CORS 允许头；用户/浏览器 WebSocket 握手 `Origin` 必须严格匹配期望源（缺失也拒绝）；SSE 若存在 `Origin` 必须匹配，且依赖 SameSite Cookie 与无 CORS 阻止跨源读取。Agent 隧道机器 WebSocket（`/api/v1/agent/tunnel`）例外见 2.3：Bearer 节点凭据认证、不要求 `Origin`、`Origin` 不参与认证，Cookie 与 Bearer 混用仍 401。

### 8.3 敏感响应与日志/审计脱敏

- 禁止出现在日志、错误响应、审计详情、URL/查询串、指标标签中的值：口令、`password_hash`、TOTP secret/URI、会话令牌与 Cookie 头、CSRF token、API Key/节点/入网/SCIM/内部令牌明文与哈希、OAuth/OIDC/SAML 的 code/state/verifier/assertion、kubeconfig 内容与凭据、加密密钥材料、Webhook/HMAC/邮件密钥、`stacks.git_auth`、环境入网 secret、`Authorization`/`Proxy-Authorization` 头、请求体中的凭据字段。
- 日志：结构化 `slog` JSON + `request_id`；使用打码类型（Stringer 输出 `[REDACTED]`）与字段名过滤；不记录认证请求体、不记录完整 URL 查询串（对 `token`/`code`/`state`/`cursor` 等键脱敏）；错误只记录内部错误分类与请求 ID，不向客户端返回堆栈/SQL/宿主绝对路径/内部地址。
- 响应：读取/列表端点永不返回加密列明文或凭据；明文秘密只在创建/轮换等有权限管理操作响应返回一次并设 `Cache-Control: no-store`；公开 `/api/v1/settings/public` 严格保持固定 6 字段白名单（`system_name`、`logo_url`、`default_locale`、`registration_enabled`、`theme`、`login`），不泄露 `modules`/`security`/`agent`/`updated_by`/`logo_path`/`login.background_path`（#68 已以独立 `SettingsPublicData` 投影实现，`login` 仅含 title/subtitle/footer，`logo_url` 由安全相对键推导）。
- 审计：按 #66 契约记录成功/拒绝/强制/认证事件；`details` 写入前脱敏；审计行不含明文秘密；`actor_id` 使用用户/API Key 内部 ID，不使用 token；失败登录不记录口令、完整邮箱等敏感值，具体允许字段按 #66 约定；日志/审计保留与访问受 #66/#133 约束。

## 9. 限流档位（确认 ADR 0012 默认值）

数值与 ADR 0012 及[非功能能力决策表](./non-functional-decisions.md)一致，本次不调整；范围、豁免、按副本本地内存与失败语义不变：

| 档位 | 速率/突发 | 计数键 | 适用 |
| --- | --- | --- | --- |
| 认证/凭据 IP 档 | `20/min`，突发 `20` | 客户端 IP（可信代理解析） | Web/API 的登录、注册、MFA 校验、TOTP 校验/启停、自助改密、SSO 回调/兑换等公开与凭据端点（**不含公开自助密码重置**，v0.1.0 不提供） |
| 认证/凭据账号档 | `10/min`，突发 `10` | 目标账号/标识（归一化邮箱或用户 ID 的哈希，不用明文 token） | 同上；合法格式的未知账号也消耗按归一化标识计数的桶（不提供账号枚举信号） |
| API 默认档 | `300/min`，突发 `60` | 阶段一预认证 IP 兜底；阶段二认证后按已认证主体（会话/API Key ID） | 所有非认证/凭据类的 `/api/v1` 非豁免路由（含 SCIM/机器 API，除非单独声明）；未认证仅阶段一 IP，已认证同时受阶段一 IP 兜底与阶段二主体档；认证/凭据类端点只走认证 IP/账号档 |
| 工具端点档 | `10/min`，突发 `10` | 阶段一 IP 兜底；阶段二认证后按已认证主体 | `POST /api/v1/utils/git-test` 固定档（未认证仅 IP；已认证同时受 IP 兜底与主体档） |
| 豁免 | 不计入 | — | `/health`、`/ready`、`/metrics`、`/internal/*`、SSE/WS 与日志流（建连/升级与消息均不计）；Web 只读页面与静态资源不由应用层限流器计数 |

- **两阶段执行**（与 5.1 中间件顺序一致；阶段二主体档仅作用于 `/api/v1` 路由，Web 写页面/片段仅受阶段一 IP 档约束；生产组合根默认注入真实 `internal/ratelimit` 按副本本地令牌桶，`WithRateLimiter(nil)`/typed nil 与 `WithGateServices` 中 typed-nil 接口启动 fail-closed，普通 nil `GateServices.RateLimiter` 字段按未提供处理并默认注入；低层 `httpx.NewRegistry` 未注入 `RateLimiter` 仅供直接装配注册表的单元/契约测试）：
  1. **阶段一（预认证）**：在读取完整请求体与凭证校验前先检查客户端 IP 兜底桶（认证端点用认证 IP 档、API 路由用 API 默认档、工具端点用工具档）；公开认证端点先以固定上限（认证端点请求体上限 64 KiB）有界读取与解析，仅当能提取出通过 UTF-8、长度与格式校验的目标标识（归一化邮箱 ≤254 字节或已有用户 ID）时才检查账号档；缺省、超长、非 UTF-8、非法格式标识不创建账号桶（避免内存放大与畸形键），由输入校验返回 400/413/422，且此前已消耗 IP 桶；合法格式但未知的账号照常消耗账号桶（不枚举）。需要数据库查表的标识（如预认证 challenge）在有界提取/查找后、凭证或 TOTP 校验前检查账号档；查找失败仅受 IP 档约束。**有会话的凭据端点**（如已认证用户改密、TOTP 启停）可在会话认证后、口令/TOTP 校验前补查账号档（账号键取会话用户 ID 哈希），仍属阶段一，不改变阶段二主体档。
  2. **阶段二（认证后、授权前）**：认证成功后按已认证主体（会话 ID 或 API Key ID）检查 API 默认档/工具端点档；主体档是每主体配额的权威限制，阶段一 IP 兜底限制单 IP/NAT 洪泛与未认证请求。未认证 API 请求只经过阶段一 IP 桶；不存在“认证成功但跳过阶段二”或“未认证却按主体计数”的路径。
- 超限返回 `429`、稳定错误码 `RATE_LIMIT_EXCEEDED`、整数秒 `Retry-After`（≥1）；限流拒绝不写审计、仅结构化日志/指标；限流器内部错误 fail-open（记录 warning/指标）并继续认证/授权（认证/授权仍 fail-closed）；超限请求本身按 429 拒绝。认证失败仍按 AUD-01 写审计。多副本下两阶段均为按副本本地令牌桶（ADR 0012）。
- **#54 实现说明**：`internal/ratelimit` 使用整数刻度令牌桶（1 token = 60e9 单位，避免浮点误差；`Retry-After` 精确向上取整且 ≥1 秒）、单锁 map + LRU 链表；桶键为规范客户端 IP、归一化邮箱/用户 ID 的 SHA-256 哈希与主体 ID 的 SHA-256 哈希（固定长度，禁止明文令牌/邮箱/任意用户输入作为 map 键）；公开认证端点对 JSON/form 的 `email` 字段以 64 KiB 上限有界读取并完整恢复 `r.Body`：JSON 预提取使用与 handler 相同的 struct 解码语义（字段名大小写不敏感、重复键按顺序后写覆盖），form 取首个值；仅提取到的标识本身通过 UTF-8/长度/严格格式校验时创建账号桶，缺省/超长/非 UTF-8/畸形标识不建账号桶但仍消耗 IP 桶（其他字段含非法 UTF-8 时按 handler 的 encoding/json 替换为 U+FFFD 后继续解析，不跳过合法 email 的账号桶）；`auth=session` 且 `rate_limit=auth` 的凭据端点在认证与 CSRF 后、handler 口令/TOTP 校验前经可选 `httpx.AuthAccountRateLimiter` 补查账号档（键为会话用户 ID 哈希），认证档不叠加 API 默认档；`api_default`/`tool` 的阶段一 IP 兜底与阶段二 `/api/v1` 主体共用同档速率但键空间按档/维度隔离；页面写片段仅阶段一；`rate_limit=exempt` 由网关跳过且限流器防御性放行；桶空闲 10 分钟在下一次请求时清理、默认上限 10 万桶、超限 LRU 淘汰并递增 `containix_rate_limit_evictions_total`，其余指标为 `containix_rate_limit_rejected_total{tier}`、`containix_rate_limit_buckets`、`containix_rate_limit_errors_total`（固定低基数，不含 IP/账号/主体）；限流器内部错误（非法档位/非法时钟等）返回 `RateLimitResult.Err` 并由网关记录 `http.rate_limit_error` WARN 后 fail-open；`server`/`app` 组合根默认以共享 metrics baseline 构造真实限流器：`WithRateLimiter(nil)`/typed nil 与 `WithGateServices` 中 typed-nil `RateLimiter` 启动 fail-closed；`GateServices.RateLimiter` 为普通 nil 字段时按未提供处理并默认注入真实限流器。

## 10. SSO（M6）边界与不变量

- OIDC：仅授权码 + PKCE S256；`state`/`nonce` 32 字节随机并一次性落库；`code_verifier` 仅 #41 信封密文；discovery 与 issuer 钉死；回调仅返回一次性兑换码（60s）到同源 `POST /api/v1/auth/oidc/exchange` 换取本地会话（兑换遵循 `single_session`、新建全新会话并轮换 CSRF/Cookie）；`id_token` 验签/JWKS/`iss`/`aud`/`exp`/`nonce` 全部校验；不按邮箱自动绑定；`identity_provider_bindings` 唯一绑定；`return_to` 按 2.3 校验。
- LDAP：LDAPS 或 StartTLS，证书校验不可关闭，私有 CA 显式配置；绑定超时/并发上限；组只映射到团队（不授予平台权限）；目录删除不停用本地账号；无嵌套组/无内置调度（延期）。
- SAML：仅 SP 发起；断言直接签名校验 + 时间窗 + 时钟偏差上限；`saml_assertion_replays` 跨副本唯一防重放；一次性 RelayState + 兑换码（兑换同样遵循 `single_session`、新建会话并轮换 CSRF/Cookie）；拒绝 transient NameID；组映射只写团队；`return_to` 按 2.3 校验；SLO 本地优先尽力而为。
- SCIM：独立 Bearer token（`cnxt_`，仅存前缀+哈希，轮换/撤销即时失效）；入站用户/组最小集；删除=停用；无 `/Bulk`/出站同步；RFC 7644 错误体与 `application/scim+json`。
- 所有 SSO 登录最终走不透明本地会话的同一套 Cookie/CSRF/会话代际/吊销规则；SSO 身份源只回答“是谁”，权限仍由平台角色/团队角色/环境授权/对象归属决定。

## 11. 可执行规格的测试落点（下游承接）

#32 只交付文档化规格与常量，不抢跑 #38/#49 等实现，因此本次不新增运行时代码或测试；实现 issue 必须将下列规则转化为单元/规格/集成/E2E 测试并纳入 `mise run verify`：

| 范围 | 必测断言 | 承接 |
| --- | --- | --- |
| 令牌/口令/TOTP | 令牌格式/前缀/哈希长度与唯一性；Argon2id PHC 参数、重哈希、四类失败登录同参数 dummy 校验；TOTP ±1 窗口、重放拒绝（含并发条件更新）、**TOTP 错误不消耗挑战且仍受 5 次上限约束**、挑战条件更新原子递增/一次性消费、已启用重复 setup 409、`security.otp_enabled` 开关语义、无公开自助密码重置 | #49/#51 |
| 会话/CSRF/Origin | Cookie 属性与 `__Host-`；绝对/空闲过期（`last_seen_at` NULL 回退 `created_at`）与代际吊销；single_session 覆盖密码/verify-mfa/SSO 兑换；**自助改密/管理员重置均不签发会话并清除 Cookie**；登录/登出/全部登出（**无有效会话登出 204 幂等且不要求 CSRF；有效会话需 CSRF/Origin，失败 403**）；混合凭据拒绝；CSRF/Origin 拒绝矩阵（缺失/跨源/`null`/Referer 回退）；`return_to` 拒绝 `//host`/反斜杠/控制字符与超限/深层嵌套编码并覆盖 OIDC/SAML；WebSocket Origin 与 SSE/WS 30s 重校验 | #50/#54/#60 |
| API Key | Bearer 解析；个人/团队作用域；owner 停用/移出团队即时失效；权限上限与防提权；过期/吊销/`last_used_at` 节流；团队删除软删除先吊销保留历史；401 vs 403；失败/成功/生命周期审计事件清单与 actor/resource 字段、无目标资源使用空字符串而非 NULL（不触发 NOT NULL 失败）、缺失/畸形 Bearer 不写逐次审计、审计不含明文/hash | #57/#64/#60 |
| 授权/访问面 | 平台/团队双通道黄金矩阵；`environment_tags` 仅批量选择器不参与运行时；范围级别与目录动作命名空间隔离（级别不授予动作、可授予 manage 级别）；平台内置角色全局范围/自定义平台角色需显式 user grant；环境设置/授权页读取要求 manage 级别；对象列表不额外隐藏且对象操作须动作+范围+对象规则；批量对象权限失败整批 404；403/404 防枚举；模块关闭认证前 404；访问面作用域参数与同源；#60 已落地路由覆盖门禁/安全矩阵/标签剥离/审计真相 | #43/#57/#58/#60 |
| break-glass | 仅平台管理员会话可用；原因/秒数校验；缺失/非法/过期 403 `ELEVATION_REQUIRED`；不绕过环境策略/模块；每次审计 | #142/#60 |
| SSRF/上传/路径 | 全球单播白名单 + 显式禁止表（含 `::/96`、`2002::/16`、`2001::/32`、`192.88.99.0/24`）；`allow_private_target=1` 仍拒元数据/链路本地/保留地址；DNS 重绑定固定 IP；重定向/代理禁用；图像类型/像素/动画/重编码；`openat2(RESOLVE_BENEATH\|RESOLVE_NO_SYMLINKS)`/逐级 `openat+O_NOFOLLOW` 消除 TOCTOU；64 MiB 限额 | #69/#121/#122/#124 |
| 头/CSP/缓存/CORS/脱敏 | 安全头与 CSP nonce/禁止内联脚本与样式属性（`style-src-attr 'none'`）；`no-store`/ETag/immutable；无 CORS 头；日志/错误/审计脱敏字段表；日志注入换行处理；脱敏措辞按 #66；Web 端零 CSP violation、CodeMirror `cspNonce` 与 xterm 严格 CSP 准入（或降级）按 [Web UI 工程规范](./web-ui-conventions.md) 5.4/9 验证 | #42/#43/#150 |
| 限流 | 两阶段（预认证 IP 兜底+公开认证端点有界账号预提取→认证后主体档）；畸形/非 UTF-8/超长标识不建账号桶且仍耗 IP；各档位 429 + `Retry-After`、认证双维度、豁免路径、本地作用域与 fail-open（#54 已落地，见 §9 实现说明） | #54 |
| CryptoSuite/信封/密钥环 | v1 信封六字段严格解析/AAD/上下文绑定/大小上限/错误不泄露；标准 profile AES-256-GCM/HMAC-SHA256/SHA-256/Argon2id 与错误/常量时间/无隐式回退；密钥环主用/次用/退役、启动校验 fail-closed、双读单写/CAS 重加密与回滚、审计锚点/游标/各 `*_encrypted` 列衔接（#51 已接入 `user_totp.secret_encrypted` 密钥环缺失 fail-closed）；公开构建与 `containix-agent` 的 no-SM 静态与二进制检查 | #37/#38/#41/#49/#51/#66/#76/#77/#107/#118/#125/#126/#132/#133/#136/#137/#153/#156 |

## 11.1 审计事件名、写入契约与丢弃策略（#66 定稿）

事实源为 `internal/audit`（动作与资源类型闭集、`ActionMeta`、事件映射与脱敏实现），与本表逐项一致；schema 仍为单初始 DDL，不新增表/列。

- **动作枚举**：认证与 API Key（`auth.login.success`/`auth.login.failed`/`auth.logout`/`auth.logout_all`/`auth.mfa.challenge_created`/`auth.mfa.verified`/`auth.mfa.failed`/`auth.totp.enabled`/`auth.totp.disabled`/`auth.totp.admin_reset`/`auth.session.revoked`/`auth.authentication.failed`/`auth.csrf.failed`/`auth.api_key.created`/`auth.api_key.revoked`/`auth.api_key.batch_revoked`/`auth.api_key.failed`）；授权与 elevation（`authorization.denied`/`authorization.object_denied`/`authorization.elevation_granted`/`authorization.elevation_denied`/`authorization.access_granted`/`agent.policy_denied`）；设置与品牌（`settings.updated`/`settings.logo.updated`/`settings.logo.deleted`/`settings.login_background.updated`/`settings.login_background.deleted`）；用户管理（`user.created`/`user.updated`/`user.deleted`/`user.disabled`/`user.enabled`/`user.password.changed`/`user.password.admin_reset`/`user.role.assigned`/`user.role.revoked`）；团队与角色（`team.created`/`team.updated`/`team.deleted`/`team.membership.added`/`team.membership.removed`/`team.membership.role_changed`/`role.created`/`role.updated`/`role.deleted`）；环境授权与对象归属（`environment.grant.created`/`environment.grant.deleted`/`environment.grant.batch_applied`/`environment.grant_exception.created`/`environment.grant_exception.revoked`/`environment.tags.updated`/`object.claimed`/`object.ownership.transferred`/`object.share.created`/`object.share.revoked`）；审计域（`audit.retention_applied`/`audit.forwarder.updated`/`audit.export.created`，部分由 M6 入口触发）。`/api/v1/audit/actions` 返回全部动作、默认资源类型与说明，顺序稳定。
- **资源类型枚举**：`api_key`、`user`、`session`、`team`、`membership`、`role`、`settings`、`environment`、`environment_grant`、`environment_grant_exception`、`audit_log`、`audit_export`、`audit_forwarder`、`audit_retention_rule`、`node`、`node_file`、`container`、`image`、`volume`、`network`、`project`、`service`、`config`、`secret`、`registry`、`identity_provider`、`notification_channel`、`agent_policy`、`object_ownership`、`object_share`；无目标资源使用空字符串 `""`（`/api/v1/audit/resource-types` 不列出空字符串）。`resource_type`/`resource_id` 永不写 NULL；匿名主体的 `actor_id` 为 NULL，认证主体为内部 ID（用户/API Key/Agent），不使用会话 ID 或令牌。
- **路由 `audit` token 到事件分类映射**：`success` → `authorization.access_granted`、`denial` → `authorization.denied`、`auth` → `auth.authentication.failed`；业务 service 在事务内写入时应使用具体 `Action` 常量，不由 handler 手写事件名。`httpx.ErrorAuditSink` 将网关事件映射为：

| 网关 `Outcome` / `Reason` | 事件动作 | 结果 / 严重度 | `details` 关键字段 |
| --- | --- | --- | --- |
| `auth_failed` / `invalid_api_key` 或**格式合法 API Key** 混合凭据冲突 | `auth.api_key.failed` | `failure` / `warning` | `reason`、`token_prefix`（仅前 12 字符 `cnx_`+8）、`credential_kind`、`request_id`、`client_ip`、`route_id`、`operation_id`；`actor_type=anonymous`、`actor_id=NULL`、`resource_type=''`、`resource_id=''` |
| `auth_failed` / `invalid_session`、`invalid_machine_token`、`invalid_internal_token` 及机器令牌/内部令牌混合凭据冲突 | `auth.authentication.failed` | `failure` / `warning` | `reason`、`credential_kind`、`request_id`、`client_ip`、`route_id`、`operation_id`（无 `token_prefix`） |
| `csrf_failed` | `auth.csrf.failed` | `denied` / `warning` | `reason`、`client_ip`、`route_id` |
| `denied` / `forbidden` | `authorization.denied` | `denied` / `warning` | `reason`、`client_ip`、`route_id` |
| `denied` / `object_denied`（对象层 404 内部审计） | `authorization.object_denied` | `denied` / `info` | `reason`、`client_ip`、`route_id`；响应仍统一 404 |
| `elevation_denied` | `authorization.elevation_denied` | `denied` / `warning` | `reason`、`client_ip`、`route_id` |
| `elevation_granted` | `authorization.elevation_granted` | `success` / `critical` | `elevation_reason`、`elevation_seconds`、`client_ip`、`route_id`、`request_id` |

- **链与写入失败策略**：按副本单链 `audit_chains.chain_id` 追加，`chain_seq` 从 1 递增，创世前驱为全零 SHA-256 十六进制；行哈希为 SHA-256 对规范字段长度前缀串联（**含 `id`**、链 ID、序号、双时间戳、动作、严重度、结果、主体、团队/环境、资源、脱敏 `details`、`request_id`）+ `\x00` + `prev_hash`，写入顺序固定为 `audit_chains(chain_id)` 行锁（PostgreSQL `SELECT ... FOR UPDATE`，SQLite `BEGIN IMMEDIATE`）→ `last_seq` 条件更新（CAS）→ 插入 `audit_logs`，进程内 mutex 仅保护丢弃令牌桶、绝不跨越 DB 调用，避免同事务多条追加与并发事务锁反转死锁（ADR 0013）。业务变更与审计同事务（失败回滚，`Writer.AppendTx` 不记 success，`Writer.Commit`/`WithTx` 仅在提交成功后计一次 success）；API Key 生命周期（创建/吊销/团队批量吊销）在业务事务内经 `Writer.AppendTx` 同事务落库（审计失败回滚业务并返回 503，提交经 `Writer.Commit` 计一次 success；未注入 Writer 时拒绝执行 503）；其余 identity 安全事件经 `IdentityEventSink` 同步写入且仅在提交成功后计一次 success，`Writer.Record` 失败向上返回错误并由 service fail-closed 503（独立安全事件亦经 `ErrorAuditSink` 返回 503）并记不可采样 ERROR 日志与 `containix_audit_writes_total{outcome="failure"}`，绝不静默成功；未纳入 #66 闭集的旧遥测事件明确忽略返回 nil。
- **有界丢弃**：仅对象层 404 内部审计（`authorization.object_denied`，对应 ADR 0017 §47 洪泛风险）在单进程令牌桶超限（**默认启用 100/s、突发 100**，`WriterOptions.DisableObjectDenialDrop` 可显式关闭）后显式丢弃并返回无错误、计 `containix_audit_dropped_total{reason="object_denial_flood"}`；格式合法 Bearer 的 `auth.api_key.failed`、403 拒绝、elevation 与业务事务审计一律不丢弃/不去重。批处理路由不含单对象 ID 时由 service 调用 `AuthorizeObjects` 预检，失败时由引擎在存在路由/主体上下文与审计 sink 时按 `RouteMeta.audit` 写一条 `authorization.denied`/`authorization.object_denied`（不重复网关拒绝；`ErrorAuditSink` 写入失败 fail-closed 503，响应保持统一 404/403 不泄密）。写入前 `details` 递归脱敏（删除口令/令牌/哈希/凭据字段、`[REDACTED]` 打码全部安全基线 §1 `cnx*` 令牌形态含 `cnx_`/`cnxs_`/`cnxk_`/`cnxn_`/`cnxc_`/`cnxt_`/`cnxe_`/`cnxo_`、清洗控制字符与换行，保留 12 字符展示前缀 `token_prefix`），指标标签仅固定低基数枚举，不含 IP/令牌/资源 ID。

## 12. 来源

- OWASP Password Storage Cheat Sheet：https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
- OWASP Session Management Cheat Sheet：https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html
- OWASP Cross-Site Request Forgery Prevention Cheat Sheet：https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html
- OWASP Server-Side Request Forgery Prevention Cheat Sheet：https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html
- OWASP File Upload Cheat Sheet：https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html
- OWASP Path Traversal Prevention Cheat Sheet：https://cheatsheetseries.owasp.org/cheatsheets/Path_Traversal_Prevention_Cheat_Sheet.html
- OWASP HTTP Security Response Headers Cheat Sheet：https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html
- OWASP Content Security Policy Cheat Sheet：https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html
- OWASP CORS Security Cheat Sheet：https://cheatsheetseries.owasp.org/cheatsheets/CORS_Security_Cheat_Sheet.html
- OWASP Logging Cheat Sheet：https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html
- RFC 9106 Argon2：https://www.rfc-editor.org/rfc/rfc9106.html
- RFC 6238 TOTP：https://www.rfc-editor.org/rfc/rfc6238.html
- RFC 4226 HOTP：https://www.rfc-editor.org/rfc/rfc4226.html
- RFC 6750 Bearer Token Usage：https://www.rfc-editor.org/rfc/rfc6750.html
- RFC 9110 HTTP Semantics：https://www.rfc-editor.org/rfc/rfc9110.html
- RFC 9111 HTTP Caching：https://www.rfc-editor.org/rfc/rfc9111.html
- RFC 7636 PKCE：https://www.rfc-editor.org/rfc/rfc7636.html
- RFC 7643/7644 SCIM：https://www.rfc-editor.org/rfc/rfc7643.html · https://www.rfc-editor.org/rfc/rfc7644.html
- NIST SP 800-63B-4：https://pages.nist.gov/800-63-4/sp800-63b.html
- Go 1.27.5 `net/http`（`CrossOriginProtection`）：https://pkg.go.dev/net/http@go1.27.5#CrossOriginProtection
- Go 1.27.5 `os.Root`：https://pkg.go.dev/os@go1.27.5#Root
- `golang.org/x/crypto/argon2`（2026-12-25 查阅 v0.62.0）：https://pkg.go.dev/golang.org/x/crypto/argon2
- Fetch Metadata Request Headers：https://www.w3.org/TR/fetch-metadata/
- IANA IPv4/IPv6 Special-Purpose Address Registries：https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml · https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry.xhtml
- MDN `Set-Cookie`：https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie
- MDN `Clear-Site-Data`：https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Clear-Site-Data
- CryptoSuite、信封与密钥环：[密码套件、私有装配与密钥环规格](./crypto-suite-and-keyring.md)、[ADR 0025](../adr/0025-crypto-suite-private-assembly-and-key-rotation.md)（草案，待评审）；Go 1.27.5 `crypto/cipher`/`crypto/aes`/`crypto/rand`/`crypto/hmac`/`crypto/sha256` 与 NIST SP 800-38D/SP 800-57 来源见该规格 §11。

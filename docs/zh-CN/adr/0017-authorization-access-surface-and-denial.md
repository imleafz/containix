# ADR 0017：授权判定链、访问面与拒绝语义

[English](../../en/adr/0017-authorization-access-surface-and-denial.md)

> 状态：草案（待评审）

## 背景

[系统架构](../architecture.md)要求授权每请求按数据库事实求值、token 不携带授权；矩阵 AUTH-06/07/08/11、API-02、ENV-07 与 schema 仍需 #32 固定权限目录与动作集、6 个内置角色模板、平台/团队双通道、环境授权边/标签/限时例外、对象归属/共享的边界、403/404 语义与防枚举、模块开关门控顺序、访问面元数据及多租户隔离；#43/#57/#58/#60 依赖这些规则落地路由注册表、权限目录、判定引擎与覆盖测试。

## 决策

规范目录、模板、元数据字段与拒绝矩阵见[安全基线](../specs/security-baseline.md)（草案，待评审）第 5–6 节，本 ADR 固定以下决策：

- **逐请求求值与无授权缓存**：每个请求从数据库事实构建 `AuthzContext`：用户状态、平台角色、各团队成员关系与团队角色、`environment_grants`/有效的 `environment_grant_exceptions`、`object_ownership`/`object_shares`、会话/API Key 状态及 `modules.*`；token 与 API Key 不携带角色或权限声明。`environment_tags` 不是运行时授权事实源，只作为 `POST /api/v1/environments/{envId}/grants/batch` 等批量操作的选择器，物化/撤销 `environment_grants` 行。允许请求内 memoize，禁止跨请求授权结果缓存；`authz_epoch` 只能作为未来有界缓存的失效提示，不作为授权事实。
- **中间件顺序**：请求 ID/恢复/安全头 → 路由匹配与元数据 → **模块门控（关闭或 `system_settings` 不可读时认证前 404，防枚举、fail-closed）** → 阶段一预认证限流（IP 兜底 + 公开认证端点有界账号标识预提取）→ 认证（混合凭据 401，含探针与 `auth=none` 路由）→ CSRF/Origin（Cookie/公开表单非安全方法）→ 阶段二主体限流（认证后、授权前；仅 `/api/v1` 路由）→ 授权（`elevation=required` 路由须由授权引擎验证 `platform_admin` 资格）→ **elevation**（授权通过后校验 reason/seconds 头与有效用户会话）→ handler/service → 审计 → 响应。模块门控位于认证之前（实现矩阵“模块关闭时端点认证前 404”的要求），页面与 API 共用 service 与授权规则，禁止 handler 复制授权；两阶段限流细节见 ADR 0012 与安全基线第 9 节。
- **双通道与授权级别**：
  - **命名空间隔离**：目录动作（`role_permissions`/`api_keys.permissions` 的 `resource:action`）能力与 `environment_grants`/例外中的环境范围级别（`environment:read` < `environment:use` < `environment:manage`，高级隐含低级）语义隔离；范围级别只决定环境可见范围与页面/路由入口最小级别，不授予任何角色动作。用户与团队都可被授予 `environment:manage` 级别，但它不授予平台专属的 `environment:manage` 动作。
  - 平台通道：内置 `platform_admin`/`platform_operator`/`platform_viewer` 自动拥有所有未删除环境的全局环境范围（无需显式 grant，按各自角色动作）；`platform_admin` 不受 `environment_grants` 约束，但仍受环境安全策略（`allow_*` 同样生效）、模块门控、break-glass、对象/专项策略与审计约束；写操作范围来源即该全局范围，集合订阅/跨环境访问按安全基线 5.6 留痕。非内置的自定义平台角色不自动获得全局范围，需 `environment_grants.subject_type=user` 显式授权。
  - 团队通道按团队 T 独立求值：T 的有效成员 + T 的团队角色能力 + T 的 `environment_grants`/有效例外范围（`environment_tags` 仅批量选择器，不参与运行时）；直接用户授权只与平台通道动作组合。**不得跨团队/跨通道并集权限或环境范围**；任一单一通道完整满足即通过。`environment:manage` 动作及 `environment:create/delete/claim` 仅平台专属。
  - 环境设置/授权页面读取策略：环境标签、安全策略、文件根、授权边、限时例外等敏感页面无论读或写，团队通道均要求 `environment:manage` 范围级别（写环境设置另需 `environment:update` 动作，写授权边/例外另需平台专属 `environment:manage` 动作；平台角色按全局范围 + `environment:read`/`environment:update` 动作，授权边/例外写为平台专属 `environment:manage` 动作）；不再“读走环境可见性”。其余只读/操作用 read/use 级别映射见安全基线 5.3。
  - 对象层以 `object_ownership` 为唯一归属事实源，服务端剥离 `containix.*`/`com.docker.compose.*` 标签；对象列表/详情**不额外按归属隐藏**，凡通过环境范围与角色动作即可查看；对象级操作仍必须通过角色动作 + 环境范围 + 对象规则（归属者/管理者、无归属对象使用、`object_shares` 仅 `reference` 引用权、`config:share`/`secret:share` 仅平台通道角色、认领 `environment:claim` 仅平台专属）；缺少对象权限返回 404 且批量整批 404。
- **权限目录与角色模板**：静态目录以 `resource:action` 精确匹配，`*` 仅内置 `platform_admin` 可持有；不设权限表。目录覆盖矩阵全部资源动作（含 `node_file`、`image:scan`、`:share`、`secret` 无 `read`；`environment:use` 不是动作而仅是范围级别），并定义 6 个内置模板：`platform_admin`、`platform_operator`、`platform_viewer`、`team_owner`、`team_operator`、`team_viewer`；精确动作集合以安全基线 5.5 为准，由 #57 编码为静态常量与测试固化。写入角色/团队角色/API Key 时校验表达式属于目录、无重复、无越权：团队角色与团队密钥不得超过签发人当前团队权限且不得含平台专属动作，禁止自我提权，保持最后平台管理员与最后团队 owner。
- **访问面元数据**：每条路由（页面、片段、API、SSE、WS、机器、内部、探针）必须在路由注册表声明完整 `RouteMeta`（字段、取值与组合约束以[API 契约规格](../specs/api-contract.md)第 8.1 节与 [ADR 0019](./0019-api-contract-and-route-conventions.md) 为准）：`id`、`operation_id`（API/SSE/WS/机器/探针必填）、`method`、`path`、`surface`、`auth`、`module`、`permission`、`scope`、`csrf`、`elevation`、`audit`（token 数组）、`rate_limit`、`concurrency`、`idempotency`；零值/非法/重复/未声明不得注册（注册 fail-closed，测试强制）。`GET /api/v1/access-surface` 从同一元数据、模块门控与当前 `AuthzContext` 生成当前作用域的 `allowed`/有效权限/页面菜单项，供 UI 显隐、路由守卫与后端拒绝共用；作用域由互斥查询参数 `team_id` 或 `env_id` 显式选择，未带参数返回平台作用域（无平台角色且未选择时返回 `422 VALIDATION_ERROR`，字段 `team_id`，`code=required`；同时提供两者返回 `422 VALIDATION_ERROR`，字段 `team_id`，`code=conflict`；不猜默认租户），服务端按 `AuthzContext` 校验访问权（不可访问 403）且不因参数扩权；Web 服务端渲染传入当前路由/活动环境上下文。无消费方的条目不登记，机器/内部路由不出现在 UI 访问面。
- **401/403/404 与防枚举**：未认证或凭据无效/过期/吊销/owner 失效/混合凭据 → 401（HTML 全页 GET 可 303 到登录页且 `return_to` 经严格同源相对路径校验；除 `/metrics` 与 `/debug/pprof/*` 的 `ops_token` 认证失败按 API 契约 §3.7 作为例外返回纯文本 401 + `WWW-Authenticate: Bearer realm="containix"`（不套 JSON 外壳）外，仅 Bearer API/机器端点带 `WWW-Authenticate: Bearer realm="containix"`，SSE 与 Cookie 页面/片段不带）；模块关闭 → 认证前 404；已认证但权限/通道/平台专属/环境范围不足 → 403；CSRF/Origin 失败 → 403；需 break-glass 而缺失/无效 → 403 `ELEVATION_REQUIRED`；对象层缺少对象权限/不存在 → 404 且响应体与不存在一致，批量任一对象权限失败整批 404；限流 → 429。越权写与拒绝按路由审计元数据写 `outcome=denied` 审计（响应不泄露原因），限流拒绝不写审计；平台只读通道/break-glass 的集合订阅每条写一条 allow 审计。
- **SSE/WS 重校验**：建连前完成认证/授权，事件逐条按当前数据库事实过滤；连接存活期间每 15s 心跳复核、最迟不超过 30s 重新求值会话/权限/环境可见性，失效先发 SSE `reset`（`auth_changed`）或 WebSocket 私有关闭码关闭。容器/Pod 日志、exec 与 Docker 事件流是实时流不补发，按订阅时可见性快照与当前资源权限检查（细节与 #35 对齐）。
- **多租户隔离**：所有查询带作用域约束（env/team/object），不依赖前端显隐；跨表环境一致性由 service 事务校验；团队 API Key 访问平台资源一律 403；对象归属/共享不跨环境；文件对象键与审计/日志不得跨租户泄露内容；平台通道访问按 5.6 留痕。

## 实现注记（#58）

- 逐请求判定引擎位于 `internal/authzengine`（`Engine` 实现 `httpx.Authorizer`，`AuthzContext` 每次 `Authorize`/`AccessSurface` 调用从 `users`、`user_roles`→`roles`→`role_permissions`、`team_members`+`teams.deleted_at`、`environment_grants`/`environment_grant_exceptions`（`revoked_at IS NULL AND expires_at >` 数据库时间）、`api_keys` 与 `object_ownership`/`object_shares` 重新加载事实；不读取 `environment_tags`；请求内仅对只读事实与环境/团队存在性、对象归属/共享查询做 memoize，不跨请求缓存；当前 schema 无 `authz_epoch` 列，未来有界缓存只能把 epoch 作为失效提示）。`app.NewWithStore` 通过 `server.WithAuthorizer` 默认注入真实引擎。
- 平台通道按平台角色动作并集 + 内置三角色全局环境范围（自定义平台角色仅显式 `subject_type=user` grant/例外）；团队通道按团队分别求值（有效成员 + 该团队角色动作 + 该团队 grant/例外），不跨团队/跨通道并集；`environment:manage` 目录动作仍仅平台角色可持有，范围级别与目录动作命名空间隔离。`init()` 同理校验内置模板精确集合，损坏/未知权限表达式、`*` 用于非 `platform_admin`、API Key 权限 JSON 非法/越界一律 fail-closed 拒绝。
- 对象层按 §5.3 判定：`list/read/logs` 不按归属隐藏；其他对象操作要求角色动作 + 环境范围 + 归属用户/所属团队/环境 manage 级别/平台通道管理者，无归属对象可用，`object_shares` 仅 reference 不授予对象操作，`:share` 需归属者/管理者，`environment:claim` 仅平台通道；缺少对象权限或对象不存在均返回 404（网关映射 `object_denied` 内部审计，可由 #66 有界丢弃）；`AuthorizeObjects` 预检任一失败整批 404，不执行副作用。
- `elevation=required` 路由先按 permission/通道/范围授权，用户会话还须具备有效内置 `platform_admin` 角色（否则 403 不泄露细节）；API Key 在 permission 通过后由网关 elevation 阶段返回 `ELEVATION_REQUIRED`。API Key 主体由默认只读 provider 解析 `api_keys`（personal 按 owner 全通道求值并与非空 permissions 交集；team 仅指定团队通道，有效权限 = 密钥 permissions ∩ 签发人团队当前权限与范围，平台资源 403；owner 停用/移出团队/吊销/过期/团队软删除即时失效），`APIKeyProvider` 预留 #63 扩展点（#63 已复用该默认 DB provider 并补齐 owner/团队有效性与组合根同一实例注入）。
- 审计：拒绝与对象 404 由网关按 `RouteMeta.audit=["denial"]` 写入，本引擎不重复写拒绝事件；仅内置 `platform_viewer` 平台只读通道的集合/导出类只读访问（按路由元数据路径/权限判定，不绑定路由 id 命名）与 SSE/WS 订阅在通过 `authzengine.WithAuditSink` 注入审计 sink 时写一条 `outcome=allow` 事件（`app.NewWithStore` 以同一 `audit.Writer` 构造 `audit.Sink` 并默认注入 `authzengine.WithAuditSink` 与网关 `GateServices.AuditSink`）；#60 起批量对象预检失败也经该 sink 写拒绝审计（不重复网关拒绝，fail-closed 503）；break-glass 允许事件由网关 elevation 阶段写 `authorization.elevation_granted`。`AccessSurface` 环境作用域携带与后端 `RequiredScopeLevel` 同一规则的路由级最小范围级别信息，供 `internal/accesssurface` 过滤敏感环境页面。测试见[测试](../dev/testing.md)与 [门禁](../dev/gates.md)。

## 实现注记（#60）

- 路由授权覆盖门禁：`httpx.ValidateRouteCoverage` 由 `server.New` 在全部路由注册后同步执行（fail-closed），`internal/server/registry_test.go` 对合并后的 111 条生产路由（OpenAPI 81 个公开操作）逐条断言，要求全部访问面完整元数据、`id`/`operation_id`/(method, 路径形状) 唯一；`public`/`none` 路由仅允许空权限与 `scope ∈ {self, none}`；已认证路由须声明目录 `permission`、scope 为 `self`/`none`，或精确匹配 `server.DocumentedRoutePermissionExceptions()` 中当前唯一例外 `api.access_surface.get`（`session_or_api_key`/`platform`/空权限，作用域由 `accesssurface.Service` 与 `Authorizer.AccessSurface` 校验）；`machine` 仅 `machine_token`+空权限+`scope=none`，`internal` 仅 `internal_token`+空权限+`scope=none`，`probe` 固定元数据由 `RouteMeta.Validate` 校验；过期/重复/不匹配例外拒绝，后续新增路由缺元数据/权限自动在启动与测试失败。
- 共享 service 与 handler 边界：`contract.CheckHandlerBoundaries` 扩展扫描 `internal/api`、`internal/web`、`internal/server`，禁止导入 `database/sql`/数据库驱动/`internal/store`/`internal/authz`/`internal/authzengine` 及内联 SQL；`internal/server/shared_service_test.go` 验证 API/整页/htmx 片段共用同一 service 与网关授权路径。
- 标签剥离：`internal/objectmeta` 是标签归一化/剥离的单一事实源（`IsReservedLabel`/`HasReservedLabel`/`StripReservedLabels`/`StripReservedNested`/`StripReservedJSON`；#59 `internal/authzadmin` 历史标签 helper 直接复用本包）：判定前解码多层 JSON 风格转义（含 `\uXXXX`、UTF-16 代理对、字面量及双层转义键），移除键中任意位置 Unicode 空白/控制/格式/零宽/不可见/BOM 字符并大小写折叠，剥离 `containix.*`/`com.docker.compose.*` 与命名空间根，非保留键原样保留；`StripReservedNested` 反射递归剥离任意 typed map/slice/array/interface/指针嵌套（含 `map[any]string`/`map[any]any` interface 键解包）并保持容器类型且不改输入；`StripReservedJSON` 处理嵌套/转义键、字面量与多层转义 JSON 键、数组内对象并 fail-closed 拒绝非法/多值 JSON）；`authzengine.AuthorizeObjectWithLabels` 是对象服务标签入口，授权只读 `object_ownership` 与角色/环境范围事实，不可信标签不能伪造归属/权限/策略。M4 对象路由尚未全部落地：后续对象服务/适配器须调用该包/入口，真实对象存在性 404 由 M4 service 在资源查询后返回同形 `NOT_FOUND`。
- 安全矩阵与审计真相：`internal/server/security_matrix_test.go` 以真实引擎/网关/`audit.Writer`+`audit.Sink` 在 SQLite 与 `CONTAINIX_TEST_POSTGRES_DSN` PostgreSQL 上覆盖 401 vs 403/404、环境/团队/对象统一 404 防枚举、归属/仅 reference 共享/列表详情不隐藏/跨团队隔离/manage 管理者、批量预检整批 404 无部分副作用及审计 fail-closed、elevation 非管理员与 API Key 规则、混合凭据审计脱敏、对象 404 审计有界丢弃（403 不丢弃）；批量对象预检失败时由引擎按路由/主体上下文与审计 sink 写一次 `authorization.denied`/`authorization.object_denied`（不重复网关拒绝；`ErrorAuditSink` 写入失败 fail-closed 503 且响应保持统一 404/403）。`internal/app/settings_audit_http_test.go` 以真实组合根验证经 #70 `settingsAuditRecorder`/`WithCommitHook` 同事务写闭集 `settings.updated`（details 仅字段路径/版本）、无权请求只写拒绝审计、未认证不写审计、审计写入失败返回 500 并回滚（#70 `internal/app/settings_audit_test.go` 保留）。#60 本身不新增/变更生产路由、未改 schema；合并 #53/#59/#63/#70/#55 后注册 111 条路由、OpenAPI 81 个公开操作，`docs/openapi/openapi-v1.json` 重新生成并保持幂等。

## 备选方案

- 把角色/权限写入 JWT 或 API Key 以减少查询：无法即时响应停用、移出团队或权限撤销，且与“每请求按数据库事实求值”硬约束冲突，否决。
- 进程内长期授权缓存（如 `authz_epoch` 缓存）：多副本失效与即时撤销难以保证；本 ADR 决定不做跨请求缓存，`authz_epoch` 只可作为未来有界缓存的提示，否决当前引入。
- 按路由手写 `if role == ...` 检查：页面、片段、API、机器端点易漏且与访问面不一致；改为统一路由元数据与 service 判定引擎，否决分散检查。
- 跨团队权限/环境授权并集：会放大权限（团队 A 的能力 + 团队 B 的授权组合），矩阵明确“按团队分别求值、不得并集”，否决。
- 把 `environment_tags` 当作运行时授权事实源：schema 没有 subject/permission/级别列，无法表达成员关系；改为仅批量操作选择器物化 `environment_grants`，运行时只读授权边与有效例外，否决。
- 对象层拒绝返回 403：会泄露对象存在性；矩阵要求对象层 404、范围层 403，否决 403。
- 模块关闭时先认证再 404：与矩阵“认证前 404”及防枚举冲突，否决。
- 平台角色绕过审计直接访问所有环境：平台只读/运维通道必要但必须留痕，否则无法满足 ENV-07/AUD-01，否决无审计绕过。
- 环境授权使用通配或角色能力自动推导环境权限：削弱最小权限与显式授权边，否决。

## 后果

- 每个请求需读取多张授权相关表并求值（可请求内 memoize），数据库读压力上升；换取即时撤销、多副本一致与简单失效模型。可对查询加索引/批量化，但不得放宽事实源与时间边界。
- 路由注册表成为强制契约：#43 已落地 `RouteMeta`/`Registry`/固定网关门禁顺序、`/api/v1/version` 外壳迁移、`/api/v1/access-surface` 与覆盖测试；#60 继续校验页面/片段/API/机器路由全部声明权限且无越权泄露；新增路由未声明元数据会导致测试失败。认证/授权/限流/CSRF/审计真实实现仍按下游 #49/#54/#57/#58/#63/#66 注入。
- 权限目录/模板由 #57 实现为静态校验，目录变更必须同步安全基线与测试；`*` 与平台专属动作边界由测试固定。
- `config:share`/`secret:share` 仅平台通道角色可授予，团队 owner 需平台管理员操作；团队自助共享范围小于部分旧行为，属有意收紧。
- 对象层 404 的内部审计可能产生较多拒绝记录，按 #66 的保留/丢弃策略处理；限流拒绝不入审计避免洪泛。
- 下游验收：#43/#57/#58/#60 覆盖黄金矩阵、403/404、模块门控顺序、访问面同源与审计真相；断言见安全基线第 11 节。

## 来源

- OWASP Authorization Cheat Sheet：https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html
- OWASP Access Control Cheat Sheet：https://cheatsheetseries.owasp.org/cheatsheets/Access_Control_Cheat_Sheet.html
- OWASP Insecure Direct Object Reference Prevention Cheat Sheet：https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html
- OWASP Multi-Tenant Security Cheat Sheet：https://cheatsheetseries.owasp.org/cheatsheets/Multi_Tenant_Security_Cheat_Sheet.html
- OWASP Session Management Cheat Sheet（会话吊销/重校验）：https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html
- [功能-页面-API 对齐矩阵](../specs/feature-page-api-matrix.md)、[数据模型](../data-model.md)、[架构](../architecture.md)

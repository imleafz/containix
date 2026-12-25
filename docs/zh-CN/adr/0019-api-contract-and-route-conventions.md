# ADR 0019：API 契约、错误模型与路由约定

[English](../../en/adr/0019-api-contract-and-route-conventions.md)

> 状态：草案（待评审）

## 背景

[ADR 0003](./0003-web-and-api.md) 保留 Web 与版本化 JSON API 双入口，但[功能-页面-API 对齐矩阵](../specs/feature-page-api-matrix.md) API-01/API-02、[非功能能力决策表](../specs/non-functional-decisions.md)、[数据模型](../data-model.md)与[认证、授权与安全基线](../specs/security-baseline.md)（ADR 0016–0018）仍把错误外壳与线级错误码全集、分页/过滤/字段选择、幂等/并发/批量、OpenAPI 3.2.1 的生成与 CI 比对方式、路由元数据及 htmx 响应约定留给 #33。现有 Go 骨架只提供裸 `GET /api/v1/version`；#38/#39/#43/#62/#49 等下游无法在缺少这些约定时保持页面/API 共用 service、错误语义一致与契约可验证。

## 决策

规范常量、错误码表、schema 与测试落点见[API 契约、错误模型与路由约定](../specs/api-contract.md)（草案，待评审）。本 ADR 固定以下决策：

- **资源化 API 与版本**：所有 JSON/SSE/机器 API 位于 `/api/v1`（仅路径版本化）；规范路径以矩阵为准，复数资源名、UUIDv7 标识、非 CRUD 状态迁移使用 `POST /{resource}/{id}/<verb>` 动作子资源，批量操作使用独立批量端点而非 `?ids=`。JSON 字段/查询参数 `lower_snake_case`，时间 RFC 3339 UTC 毫秒；`GET /api/v1/version` 保持匿名只读并按统一外壳返回 `data.version`；`info.version` 表示契约版本（`1.0.0`），与构建版本解耦。
- **保留旧外壳并定稿错误模型**：沿用旧实现外壳 `{success, code, message?, data?, timestamp}` 并新增 `request_id`（`X-Request-Id`）；成功 `data` 为资源/列表/动作结果，失败 `data` 按错误码承载结构化细节（`fields`、`restriction`、`reason`、`module` 等）。`422 VALIDATION_ERROR` 统一用 `data.fields[] = {field, code, message}`（最多 100 条、稳定排序、字段路径非 JSON Pointer）；错误码为全局 `UPPER_SNAKE_CASE` 命名空间，保留矩阵/ADR 已固定的全部名称（`ELEVATION_REQUIRED`、`FEATURE_DISABLED`、`OPERATION_NOT_ALLOWED`、`QUOTA_EXCEEDED`、`SCAN_POLICY_BLOCKED`、`SCAN_UNAVAILABLE`、`INSUFFICIENT_STORAGE`、`GIT_SOURCE_DEFERRED`、`HELM_AGENT_MODE_UNSUPPORTED`、`IDENTITY_PROVIDER_UNREACHABLE`、`AGENT_UPGRADE_INCOMPATIBLE`、`RBAC_DANGEROUS_RULES`、`NODE_FILE_TOO_LARGE`、`RATE_LIMIT_EXCEEDED`、`TOTP_ALREADY_ENABLED` 等），已发布码不可改名/改语义；新增码为扩展。
- **状态码与拒绝语义**：模块门控关闭/设置不可读在认证前返回与未注册路由一致的 `404 NOT_FOUND`（统一 `message: "Not found."`、无 `data`，防枚举）；对象层缺少权限/不存在亦为同一 404；范围层/通道/权限不足 `403 FORBIDDEN`；CSRF/Origin 失败 `403 CSRF_FAILED`；break-glass 缺失/非法 `403 ELEVATION_REQUIRED`；未认证/混合凭据 `401 UNAUTHENTICATED`，仅接受 Bearer 认证的 API/机器 JSON 响应（API Key、SCIM、Agent）带 `WWW-Authenticate: Bearer realm="containix"`（SSE 仅同源 Cookie 会话与 Cookie 页面/片段不发）；限流 `429 RATE_LIMIT_EXCEEDED` + 整数秒 `Retry-After`（≥1）；全部 API 响应 `Cache-Control: no-store` 与安全基线头；SCIM `/api/v1/scim/v2/*` 保留 `application/scim+json` 与 RFC 7644 错误体例外，列表使用 RFC 7644 `startIndex`/`count`/`filter`/`sortBy`/`sortOrder`/`attributes` 与 ListResponse 并豁免第 4 节（OpenAPI `x-containix-pagination: "scim"`）。`/internal/*` 使用独立 `X-Containix-Internal-Token` 头，未启用/未配置返回 404；NF-06 的冲突与不可用语义固定为 `409 AGENT_OWNERSHIP_CONFLICT`、`503 AGENT_UNAVAILABLE`、`503 INTERNAL_FORWARD_UNAVAILABLE` + `Retry-After`。**运维端点例外**：`/metrics` 与 `/debug/pprof/*` 的 `ops_token` 认证失败返回纯文本 `401` + `WWW-Authenticate: Bearer realm="containix"`（不套 `ErrorEnvelope`/无 JSON `code`）；`/health`、`/ready`、`/metrics`、`/debug/pprof/*` 禁用/未配置/默认关闭返回与未注册路由一致的 `404`，成功/就绪失败为纯文本 `200`/`503`（不泄露内部细节），不进入公开 OpenAPI。
- **分页、过滤、排序与字段选择**：端点二选一声明偏移分页（`limit` 1..200 默认 50、`offset` ≥0、`offset + limit <= 10000`、精确 `total`/`has_more`）或游标分页（HMAC-SHA256 签名的不透明 base64url 游标，密钥至少 32 字节服务端随机密钥，绑定稳定主体/授权范围/operationId/规范化过滤与排序/limit/有效期默认 15 分钟，无 `total`、`next_cursor`/`has_more`、篡改/过期/不匹配/非法均 `400 INVALID_CURSOR`，每页重新授权）；大体量/追加型列表（审计、导出、投递记录等）必须用游标；SCIM 列表按 RFC 7644 例外。过滤/排序/`fields` 仅接受端点白名单，未知参数/字段 `422 VALIDATION_ERROR`；排序追加 `id` 升序 tiebreaker；`fields` 仅顶层、最多 50 个且始终返回 `id`。
- **方法、幂等、并发与批量**：方法语义遵循 RFC 9110；仅声明 `idempotency=idempotency_key` 的任务型 POST 支持 `Idempotency-Key`（8..128 字符；主体取稳定 `users.id` 或 `api_keys.id`，绝不用会话 ID/token；`key_hash` 覆盖 `principal_kind/principal_id/operationId/client_key` 并以 `idem:v1:<key_hash>` 写入 `tasks.idempotency_key`；请求指纹按 RFC 8785 JCS 规范化 method/路由模板/路径参数/排序查询/严格解码请求体并 SHA-256，排除传输头等；指纹与 `key_hash` 以保留 `tasks.payload._containix_idempotency` 持久化，worker 必须忽略 `_containix_*` 保留键，不新增列；唯一冲突后重读既有任务比较持久化指纹再决定 `202` + 同一 `Location` + `Idempotent-Replayed: true` 重放或 `409 IDEMPOTENCY_KEY_REUSED`；不重复任务/事件/审计）；非任务 POST 不承诺幂等。并发默认 `etag_optional`：强 ETag + `If-Match` 不匹配/弱标签/`*`/多值/非法 `412 PRECONDITION_FAILED`（刻意收紧 RFC 9110 的 `*`/多值）、必需路由缺失 `428 PRECONDITION_REQUIRED`；配置/策略/配额等单例写路由声明 `etag_required`/`version_required`；`system_settings.version` 条件写冲突与 K8s `resourceVersion` 冲突返回 `409 VERSION_CONFLICT`（`version_required` 的 `If-Match` 不匹配例外返回 409；不新增 schema 列）。批量端点统一整批预检：任一项对象层权限/不存在整批 `404`、校验失败整批 `422`、范围权限不足整批 `403`，预检前不产生副作用；默认原子事务回滚，显式 `best_effort` 的外部副作用批量逐项返回结果并以 `BATCH_PARTIAL_FAILURE`（`success=true`）表示部分失败。
- **OpenAPI 3.2.1 以 Go 为事实源**：`internal/contract` + `RouteMeta`/DTO 描述为唯一事实源，`tools/openapigen` 生成确定性提交产物 `docs/openapi/openapi-v1.json`（`openapi: "3.2.1"`、`jsonSchemaDialect: "https://spec.openapis.org/oas/3.2/dialect/2026-02-26"`、JSON Schema 2020-12、SSE 使用 `text/event-stream` + `itemSchema`）；`tools/openapicheck` 纯 Go 标准库实现，检查生成物漂移、OpenAPI 3.2 结构、路由注册表与契约操作双向一致、`security`/`x-containix-*` 元数据扩展一致与统一错误组件；`mise run openapi-generate`/`openapi-check` 由 #62 加入并纳入 `mise run verify` 与 CI。`/api/v1` 内只允许非破坏性扩展；删除/改名/改类型/改语义/收紧校验需 `/api/v2` + 新 ADR；弃用使用 OpenAPI `deprecated`、`Deprecation`（RFC 9745）与可选 `Sunset`（RFC 8594），过渡期不少于 90 天。
- **路由元数据与共用 service**：每条路由（页面/片段/API/SSE/WS/机器/内部/探针）必须声明 `RouteMeta`：`id`、`operation_id`、`method`、`path`、`surface`、`auth`、`module`、`permission`、`scope`、`csrf`、`elevation`、`audit`（token 数组）、`rate_limit`、`concurrency`、`idempotency`；零值/非法/重复在注册时 fail-closed。`auth` 枚举固定为 `public`/`session`/`api_key`/`session_or_api_key`/`machine_token`/`internal_token`/`ops_token`/`none`；`ops_token` 仅用于 `surface=probe` 的 `/metrics`（`CONTAINIX_METRICS_TOKEN`）与 `/debug/pprof/*`（`CONTAINIX_PPROF_TOKEN`），仅接受 Bearer 头，不进公开 OpenAPI；`/health`/`/ready` 使用匿名 `public`。探针路由固定 `probe.health.get`/`getHealth`、`probe.ready.get`/`getReady`、`probe.metrics.get`/`getMetrics` 与 `probe.pprof.index.get`/`getPprofIndex`（可执行基线 `internal/opsbaseline`）；`operation_id` 对 `api`/`sse`/`ws`/`machine`/`probe` 必填。pprof 仅注册单一 `GET /debug/pprof/` 固定前缀 `RouteMeta`，覆盖索引、固定子路径 `cmdline`/`profile`/`symbol`/`trace` 与命名 profile `/debug/pprof/{profile}` 请求；固定子路径与命名 profile 白名单 `heap`/`goroutine`/`allocs`/`block`/`mutex`/`threadcreate` 由 handler 分发/校验（未知 profile 返回 404）。`path` 唯一例外：`RouteMeta.Validate()` 仅放行 `surface=probe` 且 `auth=ops_token` 的固定前缀模板 `/debug/pprof/`，拒绝其他末尾 `/` 或 catch-all 路由模板，且不解析具体 profile 名称；探针路由不进入 `/access-surface` 页面菜单。注册表是 `/api/v1/access-surface` 的唯一元数据源（`team_id`/`env_id` 互斥：无平台角色且未选择返回 422 字段 `team_id` `code=required`，同时提供两者返回 422 `code=conflict`；服务端按 `AuthzContext` 校验作用域且不因参数扩权）；中间件顺序固定（请求 ID/安全头 → 路由元数据 → 模块门控 → 阶段一限流 → 认证 → CSRF/Origin → 阶段二限流 → 授权 → 薄 handler → service/审计 → 响应）。页面/API handler 共享同一 service、授权引擎与审计，禁止 handler 含 SQL/业务不变量/授权/审计；统一错误翻译器同时映射 JSON 外壳、htmx 422 片段与 SCIM 错误体。
- **htmx 4 响应约定**：`hx-status:422` 是窗体元素属性（不是响应头），服务端返回 HTTP 422 HTML 错误片段并由表单 `hx-status:422="target:#..."` 导向错误容器；表单仍保持 422 状态、非 JSON、`Cache-Control: no-store`。整页/片段按 `HX-Request-Type: full|partial` 区分（`HX-Request: true` 仅用于判断 htmx；`full`/缺失/未知按整页），双表示响应及 422/401 带 `Vary: HX-Request, HX-Request-Type`（若按 `HX-Boosted` 等请求头区分则追加）。htmx 4.0.2 没有 `HX-Partial` 响应头，多区域更新使用响应体 `<hx-partial>`（或 `<template hx type="partial">`）；源码中 `#extractHxHeaders` 对所有响应提取 `HX-*`，`HX-Trigger` 在 `finally` 只要存在即处理（4xx/5xx 及 `HX-Redirect` 提前返回也执行），仅 3xx 响应头不处理；因此本规范要求服务端仅在 2xx 发送 `HX-Trigger`，不得在 3xx/4xx/5xx 发送或依赖它（测试断言非 2xx 不携带）。htmx 不处理 3xx 上的 htmx 头，业务跳转在 2xx 上用 `HX-Redirect`（整页）或 `HX-Location`（站内导航），目标必须是经 `return_to` 规则校验的同源相对路径；401 htmx 片段返回 401 + `HX-Redirect` 登录页；非 htmx 表单 POST 用 303 PRG。

## 备选方案

- 采用 RFC 9457 Problem Details (`application/problem+json`) 取代统一外壳：与矩阵记录的旧外壳和 `data.restriction`/`data.module`/`data.reason` 细节不兼容，且需引入 `type` URI 注册/版本管理；保留旧外壳并扩展 `request_id`/结构化 `data`，否决 Problem Details。
- 手写静态 OpenAPI 作为唯一事实源：实现与契约易漂移，仍需人工同步；采用 Go 类型/路由描述符生成 + 提交产物漂移检查，否决静态手写。
- 基于注释/反射的第三方代码生成工具（如 swaggo）或外部 npm linter 作为门禁：引入新依赖/工具链且对 OpenAPI 3.2.1 支持不确定；采用纯 Go 标准库描述符生成与自实现检查器，外部 linter 仅可选本地使用，否决强制依赖。
- 头驱动版本（`Accept: application/vnd...`）或一开始就 v2：增加客户端复杂度；`/api/v1` 路径版本化 + 非破坏性扩展规则足够，否决。
- 只允许偏移分页：深偏移有性能/DoS 风险且无法覆盖审计等无限增长数据；提供偏移（有界、`offset+limit<=10000`）与游标（绑定过滤条件、无总数）双模式并由端点声明，否决单一偏移。
- 所有写路由强制 If-Match 并将所有冲突统一 409：对普通 CRUD 过重且与 RFC 9110 `If-Match` 语义（412/428）不一致；按路由声明 `etag_optional`/`etag_required`/`version_required`，ETag 失败用 412/428、显式 version CAS 用 409，否决一刀切。
- 用 `?ids=` 批量或允许部分预检执行：易造成部分授权/部分执行与对象枚举；采用独立批量端点、整批预检 rejects、原子/显式尽力而为两类语义，否决嵌入查询参数或部分执行。
- 以 `HX-Partial` 响应头或仅 OOB swap 做多区域更新：htmx 4.0.2 不存在 `HX-Partial` 头，OOB 仅适合一对一替换；使用 `<hx-partial>` 元素（纯 partial 响应跳过主交换）与 `HX-Trigger`，否决虚构响应头。

## 后果

- #39 实现 UUIDv7/UTC 毫秒/统一错误类型/字段错误/信封原语；#43 已落地 `internal/httpx` 的 `RouteMeta`、`Registry`、固定网关顺序、探针/首页/版本/访问面注册、`/api/v1/version` 外壳迁移与 `/api/v1/access-surface`（认证/授权/限流/CSRF/审计实现仍为可注入接口，由 #49/#54/#57/#58/#63/#66 承接）；#42 已实现探针/指标/pprof 运维端点 handler、`ops_token` 认证/纯文本 401 例外与上下文路由标记（探针 `RouteMeta` 已由 #43 注册表登记与校验）；#62 实现 `internal/contract`、`tools/openapigen`、`tools/openapicheck`、`mise run openapi-generate|openapi-check`、分页/校验/幂等/并发/批量公共组件、CI/`verify` 接入与契约测试；#38 组装中间件与启动；#49/#54/#57/#58/#60 等按码表实现领域错误；#34/#45 按第 6 节做浏览器验证与前端接入（Web UI 约定见 [Web UI 工程规范](../specs/web-ui-conventions.md) 与 [ADR 0020](./0020-web-ui-engineering-conventions.md)）；#66 定稿审计事件名并映射 `audit` token。
- 不新增 schema/表/列：幂等复用 `tasks.idempotency_key` 与 `tasks.payload._containix_idempotency` 保留成员（worker 必须忽略 `_containix_*` 预留键），并发复用 `system_settings.version` 与各资源现有状态；游标签名密钥来自服务端配置/密钥环（#36/#38 汇总变量，不落库）；ETag 由 service 在事务内基于持久化状态计算，不落新列。
- `GET /api/v1/version` 已由 #43 迁移为统一外壳并登记匿名只读元数据，不再存在裸 JSON 偏差；OpenAPI 生成与契约门禁仍由 #62 承接。
- 矩阵中与 #32 安全基线冲突的旧表述（如 K8S-01 模块关闭 403 `FEATURE_DISABLED`、FILE-01 小写 `node_required`）已按 ADR 0017/本文统一修订；下游新增错误码/`data` 字段必须走契约变更评审。
- 测试落点见[API 契约规格](../specs/api-contract.md)第 9 节；`mise run verify` 在 #62 后增加 `openapi-check`，`docs-check` 继续校验双语镜像/链接/ADR 索引。
- 风险与未决：草案待评审；OpenAPI 3.2.1 工具生态较新（门禁采用自实现检查器）；ETag 计算成本/事务锁语义需各领域 service 验证；幂等 JCS 规范化黄金向量、`tasks.payload` 保留成员与游标签名密钥配置需评审（#36/#38 汇总配置）；幂等键保留窗口与任务保留策略绑定；htmx 4.0.2 的 `hx-status:422`、`HX-Redirect` 在 401、纯 `<hx-partial>` 与 `HX-Request-Type` 语义需 #34/#45 浏览器测试确认（`HX-Trigger` 在 `finally` 处理所有响应、仅 3xx 不处理响应头已核对 4.0.2 源码）；错误码全集随下游领域补全但不得改名既有码。

## 来源

- OpenAPI Specification v3.2.1（2026-09-10）：https://spec.openapis.org/oas/v3.2.1.html
- OpenAPI 3.2 方言/结构 schema（2026-12-25 查阅）：https://spec.openapis.org/oas/ · https://spec.openapis.org/oas/3.2/dialect/2026-02-26 · https://spec.openapis.org/oas/3.2/schema/2026-11-12
- htmx 4.0.2 文档、参考与源码（2026-12-25 查阅）：https://four.htmx.org/docs · https://four.htmx.org/reference/headers/HX-Trigger · https://four.htmx.org/reference/headers/HX-Redirect · https://four.htmx.org/reference/attributes/hx-status（`dist/htmx.js` 源码显示 `#extractHxHeaders` 对所有响应提取 `HX-*`，`HX-Trigger` 在 `finally` 只要存在即处理，4xx/5xx 与 `HX-Redirect` 提前返回同样执行；仅 3xx 响应头不处理）
- RFC 8785 JSON Canonicalization Scheme（JCS，2020-06，2026-12-25 查阅）：https://www.rfc-editor.org/rfc/rfc8785.html
- RFC 9110 HTTP Semantics：https://www.rfc-editor.org/rfc/rfc9110.html
- RFC 9111 HTTP Caching：https://www.rfc-editor.org/rfc/rfc9111.html
- RFC 9745 Deprecation Header（2025-03）：https://www.rfc-editor.org/rfc/rfc9745.html
- RFC 8594 Sunset Header（2019-05）：https://www.rfc-editor.org/rfc/rfc8594.html
- RFC 9457 Problem Details（评估后否决）：https://www.rfc-editor.org/rfc/rfc9457.html
- RFC 8259 JSON：https://www.rfc-editor.org/rfc/rfc8259.html · RFC 7644 SCIM：https://www.rfc-editor.org/rfc/rfc7644.html
- WHATWG HTML Server-sent events：https://html.spec.whatwg.org/multipage/server-sent-events.html
- Go 1.27.5 `net/http.ServeMux`：https://pkg.go.dev/net/http@go1.27.5#ServeMux
- [API 契约、错误模型与路由约定](../specs/api-contract.md)、[安全基线](../specs/security-baseline.md)、[功能-页面-API 对齐矩阵](../specs/feature-page-api-matrix.md)

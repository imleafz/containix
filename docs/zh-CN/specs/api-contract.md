# API 契约、错误模型与路由约定（草案）

[English](../../en/specs/api-contract.md)

> 状态：**草案，待评审**（issue #33）。本文是 #33 的可执行规范，不表示任何能力已实现或已评审通过。决策与理由见 [ADR 0019](../adr/0019-api-contract-and-route-conventions.md)。
>
> 关系：产品范围见[产品规格](../spec.md)，系统结构见[系统架构](../architecture.md)，功能面与规范路径见[功能-页面-API 对齐矩阵](./feature-page-api-matrix.md)，非功能决策见[非功能能力决策表](./non-functional-decisions.md)，数据列与约束见[数据模型](../data-model.md)，认证/授权/安全语义见[认证、授权与安全基线](./security-baseline.md)（ADR 0016–0018）。错误外壳、线级错误码、分页/过滤、OpenAPI 3.2.1 契约门禁、路由元数据与 htmx 响应约定由本文定稿；实现由 #38/#39/#43/#62 及下游领域 issue 承接，本文不抢跑业务代码。

## 1. 版本化与接口面

### 1.1 版本前缀

- 所有 JSON API、SSE 与机器 API 使用路径前缀 `/api/v1`，不使用请求头版本协商、查询参数版本或 `Accept` 媒体类型版本；版本只由路径段决定。
- 旧实现与当前骨架均没有根 `/version`；不新增根 `/version`。现有 `GET /api/v1/version` 保留为**匿名只读**接口，按本文外壳返回 `data: {version: string}`（`version` 为构建版本字符串），路由元数据见第 8.4 节；统一外壳与元数据已由 #43 落地，OpenAPI 描述符、生成物与门禁由 #62 落地。
- 无尾斜杠规范：除静态资源前缀与仅限 `surface=probe` 且 `auth=ops_token` 的 `/debug/pprof/` 固定前缀例外外，路由路径不以 `/` 结尾；`/api/v1/foo/` 返回 `404 NOT_FOUND`，不做重定向，避免改变方法语义。
- OpenAPI `info.version` 表示契约版本（`/api/v1` 为 `1.0.0`），与 `GET /api/v1/version` 的运行构建版本相互独立；`openapi` 字段固定为 `"3.2.1"`。

### 1.2 契约覆盖范围

| 路由类别 | 示例 | 是否进入 OpenAPI 契约 | 路由注册表 `surface` |
| --- | --- | --- | --- |
| JSON API | `/api/v1/environments/{envId}` | 是 | `api` |
| SSE 事件流 | `/api/v1/events/stream` | 是，使用 `text/event-stream` + `itemSchema` | `sse` |
| WebSocket 握手 | exec 端点握手 | 是（`101` 响应；帧协议见 [Agent 与隧道协议 v1](./agent-tunnel-protocol-v1.md) 第 8 节） | `ws` |
| 机器端点 | `/api/v1/agent/*`、`/api/v1/scim/v2/*` | 是（SCIM 成功/错误体按 RFC 7644 例外，见 3.6） | `machine` |
| 页面 / htmx 片段 | 各 Web 页面与表单提交 | 否（由路由注册表约束；规范见第 7 节） | `page` / `fragment` |
| 内部端点 | `/internal/*` | 否 | `internal` |
| 探针/指标 | `/health`、`/ready`、`/metrics`、pprof | 否 | `probe` |

- 公开 OpenAPI 契约只描述 `/api/v1` 的 HTTP 操作；页面、片段、内部端点与探针不出现在公开契约中，但都必须登记路由元数据（第 8 节）。
- `/internal/*` 使用独立内部令牌头 `X-Containix-Internal-Token`（相对于用户凭据隔离；缺失/非法返回 `401 UNAUTHENTICATED`，未启用内部转发或未配置令牌时按未注册路由返回 `404 NOT_FOUND`）；内部请求仍使用本文错误外壳，令牌永不记日志。

## 2. 资源与表示约定

### 2.1 路径与资源命名

- 规范路径以[功能-页面-API 对齐矩阵](./feature-page-api-matrix.md)为准，不单方改名；资源使用复数名词（`environments`、`containers`、`images`、`teams`、`apikeys` 等），不新增 CRUD 动词路径。
- 作用域嵌套保持矩阵层次：环境作用域 `/environments/{envId}/...`、`/docker/{envId}/...`、`/kubernetes/{envId}/...`、`/helm/{envId}/...`；团队作用域 `/teams/{id}/...`；不引入跨环境集合捷径。
- 非 CRUD 状态迁移使用动作子资源：`POST /{resource}/{id}/<verb>`（如 `start`、`stop`、`redeploy`、`rotate`、`verify`、`claim`）。批量操作使用矩阵已固定的独立批量端点（第 6.4 节），不用 `?ids=`。
- 路径参数在花括号中声明，沿用矩阵名称（`{envId}`、`{id}`、`{taskId}`、`{batchId}`、`{provider_id}` 等）；路径参数名与 OpenAPI 模板一致；仅允许单段参数，不使用通配参数。
- 旧兼容字段（`stacks.git_url`/`git_branch`/`git_auth`、`allow_devices`、审计清理 `days`）按矩阵第 4 节保留；写 `git_*` 非空值在写库前返回 `422 GIT_SOURCE_DEFERRED`。

### 2.2 标识符、字段命名与值格式

- 业务标识统一为 UUIDv7 字符串（`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`），不使用自增整数或 slug 作为主键；路径中的标识不是合法 UUIDv7 时按不存在处理，返回 `404 NOT_FOUND`（不泄露格式细节）。
- JSON 字段与查询参数使用 `lower_snake_case`；错误码使用 `UPPER_SNAKE_CASE`；路径参数沿用矩阵命名。
- 时间戳统一为 RFC 3339 UTC 字符串并带毫秒精度（`2026-12-25T09:00:00.000Z`），由数据库 UTC 毫秒时间转换；请求中的时间同样接受该格式。时长/秒数字段使用整数秒（如 `*_seconds`）。
- 布尔使用 JSON `true`/`false`；整数不输出为字符串；可空字段按 schema 返回 `null` 或值。
- 响应对象默认包含 schema 中全部字段：可选字段仅在 schema 标记为省略时省略；非空字段不得用 `omitempty` 隐藏 `0`/`false`/空字符串；可空字段用 `null` 表示。客户端必须忽略未知响应字段。
- 秘密仅写不读：口令、TOTP secret/URI、API Key 明文、入网 secret、会话/Cookie、CSRF、kubeconfig、各 `*_encrypted` 密文、Webhook/邮件密钥等永不出现在列表/读取响应、错误 `message`/`data`、日志或审计中；明文只在创建/轮换等授权响应返回一次，并带 `Cache-Control: no-store`。
- 请求体默认上限 `1 MiB`（`1048576` 字节）；端点可在 OpenAPI `x-containix-max-body-bytes` 声明更低或更高上限（上传按安全基线：头像 1 MiB、Logo 512 KiB、登录背景 2 MiB、节点文件写 64 MiB；Stack 构建上下文约 2 MiB）。超限返回 `413 PAYLOAD_TOO_LARGE`（节点文件内联预览超限为 `413 NODE_FILE_TOO_LARGE`）。
- JSON 请求体使用严格解码：未知字段（含嵌套）返回 `422 VALIDATION_ERROR`，`data.fields` 指向该字段，`code=unknown_field`；JSON 语法错误或编码非法返回 `400 INVALID_REQUEST`（`POST /api/v1/audit/cleanup` 兼容端点例外，按矩阵对空体/非法 JSON/未知字段/越界统一返回 `422 VALIDATION_ERROR`）。`Content-Type` 缺失或不支持返回 `415 UNSUPPORTED_MEDIA_TYPE`（无请求体的操作除外）。未知查询参数返回 `422 VALIDATION_ERROR`，字段错误 `code=unknown_parameter`。
- API 默认仅返回 JSON；仅声明了内容协商的操作（K8S 资源 `Accept: application/x-yaml`、SSE `text/event-stream`、SCIM `application/scim+json`、文件下载）例外；其余 `Accept` 不改变 JSON 外壳。

## 3. 响应外壳与错误模型

### 3.1 通用外壳

保留旧实现外壳字段并增加 `request_id`（新增字段属于非破坏性扩展）：

```json
{
  "success": true,
  "code": "OK",
  "message": "OK",
  "data": { "id": "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a10" },
  "request_id": "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a11",
  "timestamp": "2026-12-25T09:00:00.000Z"
}
```

| 字段 | 类型 | 出现条件 | 说明 |
| --- | --- | --- | --- |
| `success` | boolean | 始终 | `2xx` 响应为 `true`；错误响应为 `false`；`204` 无响应体 |
| `code` | string | 始终 | 成功为 `OK`（批量部分失败可为 `BATCH_PARTIAL_FAILURE`）；失败为第 4 节稳定错误码 |
| `message` | string | 失败必填；成功可选 | 人类可读英文诊断文本，**不构成契约**；安全敏感错误使用固定默认文案，不泄露内部细节/堆栈/SQL/宿主路径 |
| `data` | object/array | 成功有响应体时必填；失败按错误码可选 | 成功时为资源/列表/动作结果；失败时为该错误码定义的结构化细节（如 `fields`、`restriction`、`reason`、`module`） |
| `request_id` | string | 始终 | 服务端生成的 UUIDv7 请求 ID，与响应头 `X-Request-Id` 和日志中的 `request_id` 一致；不信任客户端输入 |
| `timestamp` | string | 始终 | 响应生成的 UTC RFC 3339 毫秒时间 |

- 单资源响应：`data` 为资源对象；集合响应：`data: {items: [...], pagination: {...}}`，空集合 `items` 为 `[]` 而非 `null`；动作在文档中声明 `data` 形态。
- `204 No Content`、`304`（API 不使用）无响应体，但仍携带 `X-Request-Id`、安全头与 `Cache-Control: no-store`。
- 所有 `/api/v1` 响应（包括错误）带 `Content-Type: application/json; charset=utf-8`（SCIM 为 `application/scim+json`，SSE 为 `text/event-stream`，下载/上传按端点），`Cache-Control: no-store`，以及安全基线第 8 节的安全响应头；错误响应不例外。
- 成功 `2xx` 且 `code` 非 `OK` 仅允许批量部分失败 `BATCH_PARTIAL_FAILURE`（`success=true`，摘要中 `failed > 0`）；其余非批量操作 `success=true` 时 `code` 必须为 `OK`。
- 客户端必须忽略未知响应字段；必须按 `code` 分支处理未知错误码（通用兜底），不得依赖 `message`。

### 3.2 成功状态码与 `Location`

- `GET`/`HEAD`：`200`；需要创建语义的 `POST`：`201` + `Location: /api/v1/...`；异步任务入队：`202` + `Location`（任务资源，若存在任务查询端点）+ `data` 为任务快照；动作/更新：`200`（有结果）或 `204`（无内容）；`DELETE`：`204` 或文档声明的 `200`（如 Stack 删除成功返回 `200` 才释放端口/归属）。
- `303 See Other` 仅用于非 htmx HTML 表单的 POST-Redirect-GET（第 7 节）；htmx 请求与 JSON API 不使用 `3xx` 完成业务重定向。
- API 不使用 `304`（所有响应 `no-store`）；公开品牌素材/静态资源的 ETag/缓存规则属于安全基线第 8 节，不在 JSON API 外壳内。

### 3.3 失败外壳与 422 校验格式

失败响应示例：

```json
{
  "success": false,
  "code": "VALIDATION_ERROR",
  "message": "Request validation failed.",
  "data": {
    "fields": [
      { "field": "endpoint", "code": "invalid_format", "message": "must be a valid tcp://host:port endpoint" },
      { "field": "security.allow_privileged", "code": "invalid_type", "message": "must be a boolean" }
    ]
  },
  "request_id": "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a11",
  "timestamp": "2026-12-25T09:00:00.000Z"
}
```

- `data.fields` 为 `FieldError` 数组，元素固定字段：`field`（相对请求的路径：顶层字段 `endpoint`、嵌套 `security.allow_privileged`、数组 `items[0].id`、查询参数 `limit`、请求头 `If-Match` 等）、`code`、`message`（非契约）。`field` 路径不使用 JSON Pointer。
- 字段错误 `code` 枚举：`required`、`invalid_format`、`invalid_type`、`out_of_range`、`too_short`、`too_long`、`unknown_field`、`unknown_parameter`、`not_allowed`、`unsupported_value`、`conflict`、`duplicate`。
- 同一响应最多返回 100 条字段错误，按 `field` 升序、再按 `code` 升序稳定排序；服务端应尽量返回全部可判定错误，不在首个错误处提前截断结构。字段错误文案不包含用户秘密/原始密文。
- `422 VALIDATION_ERROR` 用于字段级/语义级校验失败、未知请求字段/查询参数、数组重复/越界等；`data.fields` 必填（可为空数组仅当语义错误不属于具体字段时，但推荐给出字段）。域级 422 错误码（`GIT_SOURCE_DEFERRED`、`AGENT_UPGRADE_INCOMPATIBLE`、`RBAC_DANGEROUS_RULES`）可使用同一 `data.fields` 结构说明原因。
- 权限/认证/对象拒绝不使用 `data.fields` 暴露内部原因；仅在文档允许的 `data` 细节（如 `restriction`、`reason`、`module`）出现。

### 3.4 错误码命名空间与稳定性

- 错误码为单一 `/api/v1` 全局命名空间下的 `UPPER_SNAKE_CASE` 字符串；通用码保留给传输/请求/认证/授权/限流语义（第 4.1 节），领域码使用固定前缀：`AUTH_`、`AGENT_`、`AGENT_UPGRADE_`、`ENVIRONMENT_`、`NODE_FILE_`、`SCAN_`、`QUOTA_`、`IDENTITY_`、`HELM_`、`RBAC_`、`GIT_`、`TOTP_`、`STACK_` 等。
- 已发布错误码在 `/api/v1` 内不可改名、删除或改变语义/状态码；新增错误码属于非破坏性扩展（客户端必须容忍未知码）。矩阵/ADR 已固定的名称逐字保留（如 `ELEVATION_REQUIRED`、`FEATURE_DISABLED`、`OPERATION_NOT_ALLOWED`、`QUOTA_EXCEEDED`、`SCAN_POLICY_BLOCKED`、`SCAN_UNAVAILABLE`、`INSUFFICIENT_STORAGE`、`GIT_SOURCE_DEFERRED`、`HELM_AGENT_MODE_UNSUPPORTED`、`IDENTITY_PROVIDER_UNREACHABLE`、`AGENT_UPGRADE_INCOMPATIBLE`、`RBAC_DANGEROUS_RULES`、`NODE_FILE_TOO_LARGE`、`RATE_LIMIT_EXCEEDED`、`TOTP_ALREADY_ENABLED`）。
- 矩阵 FILE-01 中“多节点未指定 `?node=` 422 `node_required`”在本契约表达为 `422 VALIDATION_ERROR`，`data.fields` 包含 `{field: "node", code: "required"}`（#33 统一字段错误格式；不保留小写顶层码）。
- `data` 结构化细节固定键：
  - `VALIDATION_ERROR` / 422 域校验码：`fields`（`FieldError[]`）；
  - `OPERATION_NOT_ALLOWED`：`restriction`（被环境策略禁止的 `allow_*` 键，如 `allow_host_network`、`allow_volume_delete`、`allow_node_file_write`）；
  - `FEATURE_DISABLED`：可选 `module`（`modules.*` 键；仅非路由级功能开关使用，路由级模块关闭按 8.3 返回 404）；
  - `SCAN_POLICY_BLOCKED`：`reason` 枚举 `severity` | `missing` | `stale` | `scan_unavailable`；
  - `HELM_AGENT_MODE_UNSUPPORTED`：`reason` 固定 `agent_capability_missing`；
  - `VERSION_CONFLICT`：可选 `current_version`（`system_settings` 为整数；Kubernetes `resourceVersion` 为字符串）；
  - 其余错误码 `data` 默认省略；若端点 OpenAPI schema 定义了额外稳定细节，则按其声明。

### 3.5 错误码全集与 HTTP 状态码映射

| HTTP | `code` | 何时使用 | 要求的头 / `data` |
| --- | --- | --- | --- |
| 2xx | `OK` | 成功 | — |
| 200 | `BATCH_PARTIAL_FAILURE` | 批量部分失败（`success=true`，`data.summary.failed > 0`） | `data` 为批量结果 |
| 400 | `INVALID_REQUEST` | JSON 语法/编码/路径解码非法（`/audit/cleanup` 除外） | 可带 `data` |
| 400 | `INVALID_CURSOR` | 列表游标格式非法、跨端点/跨过滤排序/跨 limit 复用或已失效 | — |
| 401 | `UNAUTHENTICATED` | 未认证、凭据无效/过期/吊销/owner 失效、混合凭据；HTML 全页 GET 可 303 到登录页；登出无有效会话例外为 204 | 仅接受 Bearer 认证的 API/机器 JSON 响应（API Key、SCIM、Agent）带 `WWW-Authenticate: Bearer realm="containix"`；`/metrics` 与 `/debug/pprof/*` 的 `401` 为纯文本协议例外（带同一 `WWW-Authenticate`，不套 JSON 外壳，见 3.7）；SSE（仅同源 Cookie 会话）与 Cookie 页面/htmx 片段不发 |
| 403 | `FORBIDDEN` | 已认证但权限/通道/环境范围不足（含团队密钥访问平台资源）；不泄露原因 | — |
| 403 | `CSRF_FAILED` | CSRF/Origin/Referer/Fetch Metadata 校验失败 | — |
| 403 | `ELEVATION_REQUIRED` | 需要 break-glass 而缺失/非法/不含会话 | — |
| 403 | `FEATURE_DISABLED` | 非路由级功能开关关闭（如 `security.otp_enabled=false` 的 TOTP 自助端点、未配置签名的审计校验）；带可选 `data.module` | — |
| 403 | `OPERATION_NOT_ALLOWED` | 环境安全策略禁止（`allow_*` 对平台管理员同样生效） | `data.restriction` |
| 403 | `SCAN_POLICY_BLOCKED` | 扫描策略阻断部署/拉取/构建 | `data.reason` |
| 403 | `QUOTA_EXCEEDED` | 团队配额超限 | 可带端点文档的 `data` |
| 404 | `NOT_FOUND` | 未注册路由、模块门控关闭/设置不可读（认证前，响应体与未知路由一致）、资源不存在、跨租户隐藏、对象层缺少对象权限/批量任一对象缺失 | 统一 `message: "Not found."`、无 `data` |
| 405 | `METHOD_NOT_ALLOWED` | 路径存在但方法不支持 | `Allow` 头 |
| 409 | `CONFLICT` | 通用业务/状态/唯一约束/被引用资源冲突（含删除被引用 config/secret、降级清理） | 可带端点文档的 `data.reason` |
| 409 | `VERSION_CONFLICT` | `system_settings.version` 条件写冲突、Kubernetes `resourceVersion` 冲突 | 可选 `data.current_version` |
| 409 | `IDEMPOTENCY_KEY_REUSED` | 同一 `Idempotency-Key` 复用但请求负载指纹不同 | — |
| 409 | `TOTP_ALREADY_ENABLED` | 已启用 TOTP 时重复 `POST /totp/setup` | — |
| 409 | `AGENT_OWNERSHIP_CONFLICT` | 内部转发/隧道租约归属已变更（NF-06）；不返回给外部用户 API | 内部端点/Agent 协议使用 |
| 412 | `PRECONDITION_FAILED` | `If-Match` 格式非法、弱 ETag、`*`、多个或不匹配（ETag 路由） | — |
| 413 | `PAYLOAD_TOO_LARGE` | 请求体超过端点上限 | 可带 `data.max_bytes` |
| 413 | `NODE_FILE_TOO_LARGE` | 节点文件内联预览超过 1 MiB | 可带 `data.max_bytes` |
| 415 | `UNSUPPORTED_MEDIA_TYPE` | `Content-Type` 缺失或不支持（无请求体操作除外） | — |
| 422 | `VALIDATION_ERROR` | 字段/语义校验失败、未知字段/查询参数、`RBAC_DANGEROUS_RULES` 等 | `data.fields` |
| 422 | `GIT_SOURCE_DEFERRED` | 写 Stack Git 来源字段（兼容字段） | 可带 `data.fields` |
| 422 | `AGENT_UPGRADE_INCOMPATIBLE` | 批量升级选择包含不兼容/未知版本节点 | 可带端点文档的 `data` |
| 422 | `RBAC_DANGEROUS_RULES` | 集群内 RBAC 危险规则未满足集合严格相等确认 | 可带 `data.fields` |
| 428 | `PRECONDITION_REQUIRED` | 路由声明 `etag_required`/`version_required` 但缺失 `If-Match` | — |
| 429 | `RATE_LIMIT_EXCEEDED` | 预认证或主体限流超限；不写审计 | `Retry-After` 整数秒（≥1） |
| 500 | `INTERNAL_ERROR` | 未预期服务端错误；不返回堆栈/SQL/内部细节 | — |
| 502 | `IDENTITY_PROVIDER_UNREACHABLE` | 身份源不可达 fail-closed | — |
| 503 | `SERVICE_UNAVAILABLE` | 数据库不可用、关闭排空等暂不可用 | 可选 `Retry-After` |
| 503 | `AGENT_UNAVAILABLE` | 无存活归属/Agent 离线/隧道不可用（NF-06） | `Retry-After` 整数秒（≥1） |
| 503 | `INTERNAL_FORWARD_UNAVAILABLE` | 内部转发到对等副本不可达（NF-06） | `Retry-After` 整数秒（≥1） |
| 503 | `SCAN_UNAVAILABLE` | 扫描器/依赖不可用（SCAN-02） | — |
| 503 | `HELM_AGENT_MODE_UNSUPPORTED` | Agent 模式缺少 `tcp` 能力 | `data.reason=agent_capability_missing` |
| 507 | `INSUFFICIENT_STORAGE` | 存储配额/空间不足（SCAN-02） | — |

- **403 与 404 的边界**：环境范围/角色动作/团队密钥平台通道不足 → `403 FORBIDDEN`；对象层缺少对象权限、对象不存在、模块关闭、跨租户隐藏 → `404 NOT_FOUND` 且响应体与不存在一致；批量任一对象对象层失败整批 `404 NOT_FOUND` 且不执行。Agent 隧道与内部转发线级细节、Agent 合成 Docker 兼容错误（如代理策略拒绝 `403 {"message":...}`）及平台映射见 [Agent 与隧道协议 v1](./agent-tunnel-protocol-v1.md) 第 5/9/10/11 节：代理策略拒绝对外复用 `403 FORBIDDEN`，上游不可达/超时复用 `503 SERVICE_UNAVAILABLE` + `Retry-After`（如需专用领域码须经本文契约评审新增，不得改既有码语义）。
- **401 与 403 的边界**：凭据缺失/无效/过期/吊销/owner 失效/混合凭据 → `401 UNAUTHENTICATED`；有效凭据权限/channel 不足 → `403 FORBIDDEN`。登录失败统一 `401 UNAUTHENTICATED`，不区分账户不存在/停用/口令错误。
- **429**：必须带整数秒 `Retry-After`（≥1，向上取整）；响应仍为对应访问面的格式（JSON 外壳或 HTML 429 片段/页面），限流拒绝不写审计。
- **401 响应头**：仅接受 Bearer 认证的 API/机器端点（API Key、SCIM、Agent 节点凭据）在 `401` 带 `WWW-Authenticate: Bearer realm="containix"`；SSE（安全基线 2.3 规定仅同源 Cookie 会话）、Cookie 页面与 htmx 片段的 `401` 不输出 Bearer 挑战（见第 6 节）。`/metrics` 与 `/debug/pprof/*` 的 `ops_token` 认证失败为例外：纯文本 `401` + `WWW-Authenticate: Bearer realm="containix"`，不套 JSON 外壳（见 3.7）。
- **404 防枚举**：未知路由、模块关闭、对象缺失/无权使用相同 `code=NOT_FOUND`、相同 `message="Not found."` 与无 `data`；仅在 `request_id`/`timestamp` 上不同。

### 3.6 SCIM 例外

`/api/v1/scim/v2/*` 按 RFC 7644 使用 `application/scim+json`：成功响应为 SCIM 资源/ListResponse，错误响应为 RFC 7644 错误体（`schemas: ["urn:ietf:params:scim:api:messages:2.0:Error"]`、`status`、可选 `scimType`/`detail`），不使用通用外壳与 `data.fields`；路由元数据、认证（独立 `cnxt_` bearer token）、授权、限流、安全头与 `Cache-Control: no-store` 仍按本文与安全基线执行。OpenAPI 检查器对 SCIM 端点的错误响应豁免通用 `ErrorEnvelope`，要求其引用 RFC 7644 Error schema（见 7.2）。

- **SCIM 列表查询**：`/api/v1/scim/v2/Users` 与 `/Groups` 列表遵循 RFC 7644 参数：`startIndex`（整数，1 起，默认 1）、`count`（整数，默认 100、最大 200，`0` 仅返回总数）、`filter`（最小 `eq` 子集，按矩阵 IDN-05；非法 filter 返回 SCIM 400，`scimType=invalidFilter`）、`sortBy`、`sortOrder`（`ascending`/`descending`）、`attributes`/`excludedAttributes`（响应字段投影）；响应为 SCIM `ListResponse`（`schemas`、`totalResults`、`startIndex`、`itemsPerPage`、`Resources`），不使用通用外壳。
- **SCIM 分页例外**：SCIM 列表端点**豁免第 4 节**（不使用 `limit`/`offset`/`cursor`、`data.items`/`data.pagination` 与 `INVALID_CURSOR`）；OpenAPI 以 `x-containix-pagination: "scim"` 显式声明，参数/上限/错误体按 RFC 7644 与端点 schema 校验；`startIndex`/`count` 越界或非法按 SCIM 400 错误体返回。

### 3.7 运维端点例外（health / ready / metrics / pprof）

`/health`、`/ready`、`/metrics` 与 `/debug/pprof/*` 是 `surface=probe` 的运维端点，不进入公开 OpenAPI，也不使用 `/api/v1` JSON 外壳：

- `/health` 与 `/ready`：匿名 `GET`（`auth=public`）；成功返回 `200` 纯文本，`/ready` 失败返回 `503` 纯文本且不泄露内部细节。响应带 `X-Request-Id`、安全头与 `Cache-Control: no-store`，但无 JSON `code`/`data`/`request_id` 字段。
- `/metrics` 与 `/debug/pprof/*`：`auth=ops_token`，仅接受 `Authorization: Bearer <token>`（`/metrics` 使用 `CONTAINIX_METRICS_TOKEN`，pprof 使用 `CONTAINIX_PPROF_TOKEN`，常量时间比较）；缺失/非法/错误令牌返回纯文本 `401` + `WWW-Authenticate: Bearer realm="containix"`，不套 `ErrorEnvelope`、无 JSON `code`/`request_id` 字段；未配置令牌、功能禁用或默认关闭的 pprof 返回与未注册路由一致的 `404`；仍带 `X-Request-Id`、安全头与 `Cache-Control: no-store`。
- 上述纯文本 `401/404/503` 是统一 API 外壳的显式协议例外，不改变 OpenAPI `ErrorEnvelope`、`/api/v1` 路由或 Bearer API/机器端点的行为。

## 4. 分页、过滤、排序与字段选择

### 4.1 分页模式与边界

两种模式在端点 OpenAPI 参数中二选一，禁止同一端点同时支持 `offset` 与 `cursor`；端点必须声明默认 `limit` 与上限。

| 模式 | 请求参数 | 响应 `data.pagination` | 边界与语义 |
| --- | --- | --- | --- |
| 偏移分页（默认，适用于有界列表） | `limit`（整数，默认 50，最小 1，最大 200；端点可声明更低默认/上限）、`offset`（整数，默认 0，最小 0） | `{mode: "offset", limit, offset, total, has_more}` | `offset + limit <= 10000`，超过返回 `422 VALIDATION_ERROR`（字段 `offset`，`code=out_of_range`）；`total` 为满足过滤的总数（精确计数）；`has_more = offset + len(items) < total`；超出末尾返回空 `items`；数据集可能超过 10,000 行的端点必须使用游标模式 |
| 游标分页（大体量/追加型列表） | `limit`（同上）、`cursor`（服务端签名的不透明字符串，base64url，`1..512` 字符） | `{mode: "cursor", limit, next_cursor, has_more}` | 无 `total`；`next_cursor` 在无下一页时为 `null`；游标由服务端签发并绑定主体/授权范围/`operationId`/规范化过滤与排序/`limit`/有效期（见下条），任一变化、过期、篡改或格式非法返回 `400 INVALID_CURSOR`；排序必须带稳定唯一 tiebreaker（默认追加 `id` 升序）；客户端不得解析或构造游标 |

- **游标签名与绑定**：游标由服务端使用 HMAC-SHA256 签名防伪造/篡改，签名密钥为服务端配置/密钥环中的至少 32 字节随机密钥（不落库、不进入日志/响应，常量时间校验）；载荷仅包含定位所需的排序键/最后 `id`、绑定摘要与过期时间，不含秘密或敏感过滤值。签名绑定：稳定主体（`users.id` 或 `api_keys.id`，不使用会话 ID/token）、授权范围（平台/`team_id`/`env_id` 等作用域选择器与可见范围指纹）、`operationId`、规范化过滤/排序参数、`limit` 与过期时间（默认 15 分钟，端点可在 OpenAPI 声明更短/更长 TTL，但必须明确且有界）。任一绑定不匹配、签名无效或过期返回 `400 INVALID_CURSOR`；每页仍按当前数据库事实重新认证/授权，不因游标有效而放宽权限。
- 必须使用游标模式的端点（至少）：`GET /api/v1/audit`、`GET /api/v1/audit/exports`、`GET /api/v1/audit/forwarders/{id}/deliveries`、`GET /api/v1/notifications/channels/{id}/deliveries`；其余集合默认偏移分页，新增大体量集合按本表规则声明。SCIM 列表端点按 3.6 豁免本节（RFC 7644 `startIndex`/`count` + `x-containix-pagination: "scim"`）。
- `/api/v1/events/stream` 的 SSE 游标遵循 ADR 0010/非功能决策 NF-05（`Last-Event-ID`/`cursor`、`reset`），不使用 HTTP 列表分页。
- `limit`/`offset` 非整数或越界返回 `422 VALIDATION_ERROR`（字段对应参数名）。

### 4.2 过滤

- 每个端点只接受 OpenAPI 中显式声明的查询参数；等值过滤 `?status=failed`；多值使用逗号分隔 `?status=failed,queued`（OR 语义，单参数内不重复）；布尔用 `true`/`false`；时间范围使用 `<field>_from` 与 `<field>_to`（RFC 3339 UTC 毫秒；闭区间，两端均可选）；自由文本搜索仅端点声明 `q` 时支持（1..200 字符）。
- 未声明参数返回 `422 VALIDATION_ERROR`（字段为参数名，`code=unknown_parameter`）；值格式错误 `invalid_format`；越界 `out_of_range`；多值条目超过端点声明上限 `too_long`。
- 禁止任意表达式过滤、SQL 片段、秘密字段过滤（口令/令牌/hash/加密列不可过滤或排序）；过滤字段必须为端点白名单。

### 4.3 排序

- `sort` 参数为逗号分隔字段列表，每项 `field` 升序或 `-field` 降序；仅接受端点声明的可排序字段；默认排序在 OpenAPI 中声明（通常 `-created_at`）。
- 排序总是追加主标识 tiebreaker `id` 升序（若未显式包含）以保证分页稳定；`-id` 作为排序项因与固定升序 tiebreaker 冲突而拒绝，非法字段或方向返回 `422 VALIDATION_ERROR`（字段 `sort`，`code=not_allowed`/`invalid_format`）。游标分页端点（如 `GET /api/v1/audit`）的复合排序游标按全部排序字段构造字典序 keyset 条件，游标载荷携带各排序字段值（JSON 数组）与按主体/作用域/操作/规范化过滤排序/limit 绑定的 HMAC 签名，保证多列排序不漏行。

### 4.4 字段选择

- 支持 `fields` 的端点（OpenAPI 显式声明）接受逗号分隔的顶层响应字段名（最多 50 个）；不支持嵌套选择；主标识 `id` 即使未列出也始终返回。
- 未声明/未知字段返回 `422 VALIDATION_ERROR`（字段 `fields`，`code=not_allowed` 或 `unknown_field`）；秘密/永不返回字段不可选；`fields` 不作用于错误外壳、动作结果或非 GET 响应（除非端点显式声明）。

## 5. HTTP 方法、幂等与并发

### 5.1 方法与状态码

| 方法 | 语义 | 幂等 | 典型成功码 |
| --- | --- | --- | --- |
| `GET`/`HEAD` | 安全只读；不产生状态变更/审计成功事件 | 是 | 200 |
| `POST` | 创建或动作；创建成功可带 `Location`；异步任务返回任务快照 | 默认否；仅声明 `idempotency=idempotency_key` 的任务型端点按第 5.2 节幂等 | 201 / 202 / 200 / 204 |
| `PUT` | 完整替换或设置单例/配置 | 是（同表示重复提交结果一致） | 200 / 204 |
| `PATCH` | 部分更新（字段白名单，不能改只读字段/标识） | 否（依赖并发控制防丢失更新） | 200 |
| `DELETE` | 删除资源/解除配置；已不存在返回 `404 NOT_FOUND`（登出无会话例外返回 204） | 是（删除后重复为 404） | 204 / 200 |
| `QUERY` | v1 不使用（htmx 支持 `hx-query`，但后端不注册 QUERY 路由） | — | — |

- 只读方法不得改变服务端状态；写方法不得通过 GET 触发。所有 API 写请求按安全基线校验 CSRF/Origin（Cookie/公开表单）或 Bearer（API Key 不做 CSRF）；模块门控在认证前（第 8.3 节）。
- `405` 必须带 `Allow` 头列出该路径支持的方法；路径匹配优先于方法匹配。

### 5.2 幂等键（任务型异步操作）

- 仅路由元数据声明 `idempotency=idempotency_key` 的 `POST` 端点支持请求头 `Idempotency-Key`（典型为入队任务：镜像拉取/构建、审计导出、Stack 部署类异步动作；OpenAPI 显式声明该头）。端点必须使用 JSON 请求体（空体视为 `null`）；不对 multipart/非 JSON 请求体承诺幂等键支持。非任务型创建端点不承诺幂等，客户端不得盲目重试；唯一约束冲突返回 `409 CONFLICT`。
- 格式：`8..128` 字符，`^[A-Za-z0-9._:-]+$`；非法格式返回 `422 VALIDATION_ERROR`（字段 `Idempotency-Key`，`code=invalid_format`）。`Idempotency-Key` 本身不得包含秘密。
- **幂等主体与键哈希**：主体使用稳定身份：Cookie 会话取 `users.id`（`principal_kind=user`），Bearer API Key 取 `api_keys.id`（`principal_kind=api_key`），**绝不使用会话 ID、会话令牌或 API Key 明文/哈希**。记录键为 `key_hash = hex(SHA-256("containix-idempotency-key-v1\n" + principal_kind + "\n" + principal_id + "\n" + operation_id + "\n" + client_key))`，并以 `idem:v1:<key_hash>` 写入既有列 `tasks.idempotency_key`（schema 既有列与部分唯一索引；不新增表/列）。同一客户端 key 跨主体/端点相互独立；任务被保留策略清理后该键可再次使用（客户端重试窗口与任务保留期一致）。
- **请求指纹与规范化**：对请求语义计算指纹（`canonical_version=1`），算法采用 RFC 8785 JSON Canonicalization Scheme（JCS）：构造规范化 JSON 对象 `{"domain":"containix-idempotency-fingerprint-v1","method":"POST","path":"<路由模板>","path_params":{...},"query":[[k,v],...],"body":<请求体>}`，其中：`method` 大写；`path` 为规范化路由模板（如 `/api/v1/docker/{envId}/images/pull`，无尾斜杠）；`path_params` 为按路由参数名排序的实际解码值；`query` 为解码后的查询参数 `[key, value]` 对按 key、value 升序排序（无查询参数为 `[]`）；`body` 为严格解码并拒绝未知字段后的请求体 JSON（无请求体为 `null`；对象键/数字等按 JCS 规范化，重复键/非法 UTF-8 在校验阶段拒绝）。传输头（`Authorization`、`Cookie`、`X-CSRF-Token`、`X-Request-Id`、`Accept`、`Accept-Encoding`、`User-Agent` 等）、`Idempotency-Key` 本身、`Content-Type` 以及主体/`operationId`/客户端 key 不进入指纹（主体/`operationId`/客户端 key 已由 `key_hash` 绑定）；`fingerprint = hex(SHA-256(canonical_bytes))`（JCS 输出的 UTF-8 字节，小写十六进制）。请求校验失败（格式/未知字段/业务校验）不创建幂等记录。
- **指纹持久化（复用既有列，不新增列）**：服务在创建任务时把幂等元数据写入既有 `tasks.payload` JSON 对象的保留顶层成员 `_containix_idempotency`：`{"version":1,"key_hash":"<64 hex>","fingerprint":"<64 hex>","canonical_version":1}`。不写入原始请求体快照、认证头或任何秘密；`tasks.payload` 其余业务字段仍按任务类型 schema 保存并遵循数据模型脱敏要求。平台保留 `tasks.payload` 顶层 `_containix_*` 前缀键：任务处理器/worker **必须忽略**保留键，仅读取端点任务输入字段；幂等服务是 `_containix_idempotency` 的唯一消费者（重放/冲突比较）。不新增列/表。
- 语义与并发：
  - 首次请求：预检/授权/校验通过后，以 `tasks.idempotency_key=idem:v1:<key_hash>` 与 `tasks.payload._containix_idempotency.fingerprint` 在同一事务内创建任务与 outbox/审计，返回 `202` + 任务快照 + `Location: <该任务资源 URL>`；
  - 先按 `tasks.idempotency_key` 查找既有任务；若存在：读取 `tasks.payload._containix_idempotency`，`version=1` 且 `fingerprint` 与本次计算值相同 → 不创建新任务/事件/审计，返回 `202` + 现有任务当前快照 + 同一 `Location` + 响应头 `Idempotent-Replayed: true`；若 `fingerprint` 不同或保留元数据缺失/损坏/版本不符 → `409 IDEMPOTENCY_KEY_REUSED`；
  - 并发相同 key：由 `tasks.idempotency_key` 唯一约束保证至多一个任务创建；插入遇到唯一冲突（PostgreSQL `23505` / SQLite 唯一约束）时，**必须重新读取既有任务并比较持久化指纹**后再决定重放（同指纹 `202` + 同一 `Location` + `Idempotent-Replayed: true`）或 `409 IDEMPOTENCY_KEY_REUSED`（异指纹/元数据不符）；若读取前任务已被保留策略清理（行不存在），至多重试插入一次；不得仅凭唯一冲突直接重放；
  - 重放请求仍须通过认证、授权、模块门控与请求校验；幂等只跳过重复副作用，不放宽鉴权/限流/审计（重复请求不写成功变更审计/事件，拒绝仍按规则审计）。

### 5.3 乐观并发（ETag/If-Match 与 version）

- 路由元数据 `concurrency` 取值：`none`（不提供并发前置条件）、`etag_optional`（接受 `If-Match`，存在时校验；缺省为 last-write-wins）、`etag_required`（必须携带匹配的强 ETag）、`version_required`（必须携带匹配 `version` 资源的 `If-Match`）。
- **ETag 路由**：单资源 `GET` 与成功写响应返回强 ETag（`ETag: "..."`；不带 `W/`）；ETag 为不透明强校验值，由服务在同一事务/行锁内基于当前持久化状态计算（相同状态相同值，状态变化值变化；不新增 schema 列）。集合响应不返回 ETag。
  - `etag_required`：缺失 `If-Match` → `428 PRECONDITION_REQUIRED`；不匹配、弱 ETag、`*`、多值或格式非法 → `412 PRECONDITION_FAILED`；
  - `etag_optional`：仅当请求携带 `If-Match` 时校验，失败同样 `412 PRECONDITION_FAILED`；
  - 校验与写入在同一事务内完成，防 TOCTOU；失败不产生审计成功事件。
- **version 路由**（`system_settings.version`）：`GET /api/v1/settings` 返回 `data.version` 与 ETag；`PATCH /api/v1/settings` 声明 `concurrency=version_required`，缺失 `If-Match` → `428 PRECONDITION_REQUIRED`；ETag 不匹配或条件更新 `WHERE version=?` 影响 0 行 → `409 VERSION_CONFLICT`（可带 `data.current_version`）；成功更新递增 `version` 并返回新值。Kubernetes `resourceVersion` 冲突同样返回 `409 VERSION_CONFLICT`。
- `etag_required`/`version_required` 路由至少包括：`PATCH /api/v1/settings`（version）、`PUT /api/v1/environments/{envId}/tags`、`PUT /api/v1/environments/{envId}/security-policy`、`PUT /api/v1/environments/{envId}/file-roots`、`PUT /api/v1/environments/{envId}/scan-policy`、`DELETE /api/v1/environments/{envId}/scan-policy`、`PUT /api/v1/teams/{id}/quota`、`DELETE /api/v1/teams/{id}/quota`（etag）。其他单资源 `PATCH`/`PUT`/`DELETE` 默认 `etag_optional`，批量端点 `concurrency=none`。
- **If-Match 语义收紧与 version 例外**：RFC 9110 允许 `If-Match: *` 匹配任意现存表示并允许多个 ETag 列表；本 API 刻意收紧为仅接受单个强 ETag 精确匹配（`*`、弱标签、多值或格式非法均返回 `412 PRECONDITION_FAILED`），这是本契约的明示限制，客户端必须使用响应返回的单一强 ETag。`version_required` 路由（当前仅 `system_settings`）是显式例外：`If-Match` 不匹配或条件写 `WHERE version=?` 影响 0 行统一返回 `409 VERSION_CONFLICT`（与数据模型一致），仅缺失 `If-Match` 返回 `428 PRECONDITION_REQUIRED`。
- 不要求 `If-None-Match`/`304` 语义；API `Cache-Control: no-store`。

### 5.4 批量操作

- 批量端点必须独立注册（矩阵路径，如 `/docker/{envId}/containers/batch`、`/environments/{envId}/grants/batch`、`/helm/{envId}/repos/batch-update`、`/helm/{envId}/releases/batch-uninstall`），不得用 `?ids=` 或重复调用单资源端点模拟。
- 请求体结构 `{ "items": [ { "id": "...", ... }, ... ] }`（具体字段按端点 schema）；默认最多 100 项（端点可声明更低上限），空数组返回 `422 VALIDATION_ERROR`（`items`，`code=required`/`too_short`），重复标识返回 `422`（`items[i].id`，`code=duplicate`），超出上限返回 `422`（`items`，`code=too_long`）。
- **统一预检（所有批量）**：在产生任何副作用前，对全部项完成认证/模块门控/权限/对象归属与共享规则/请求校验；任一项范围层权限不足 → `403 FORBIDDEN`；任一项对象层权限不足或对象不存在 → 整批 `404 NOT_FOUND` 且不执行；任一项校验失败 → 整批 `422 VALIDATION_ERROR` 且不执行。不得部分预检通过后先执行。
- **原子数据库批量**（默认）：预检通过后在单一数据库事务内完成全部变更与审计；任一失败回滚全部，返回对应错误外壳；成功返回 `data: {items: [{id, status: "succeeded", ...}], summary: {total, succeeded, failed: 0}}`。
- **尽力而为批量**（仅端点显式声明 `x-containix-batch: "best_effort"`，如多仓库更新、多 release 卸载等外部副作用）：预检仍整批拒绝；执行阶段逐项执行且不回滚已完成项；返回 `200`，`success=true`，`code="OK"`（全部成功）或 `code="BATCH_PARTIAL_FAILURE"`（存在失败），`data` 为 `{items: [{id, status: "succeeded"|"failed", code?, message?, ...}], summary: {total, succeeded, failed}}`；失败项包含稳定错误码与不泄露内部细节的 `message`；逐项失败按路由元数据写审计，不自动重试。
- OpenAPI 中批量端点必须用 `x-containix-batch` 声明 `atomic` 或 `best_effort`，并给出 `BatchRequest`/`BatchResult` schema；路由元数据 `concurrency=none`、`idempotency=none`。

## 6. 页面/htmx 片段响应约定

依据 htmx 4.0.2 官方文档与源码验证（记录于第 11 节），页面/片段与 JSON API 共享 service 与授权，但响应约定不同。页面/片段 URL、templ 分层、资源、主题/i18n/无障碍与 SSE HTML 片段表示细节见 [Web UI 工程规范](./web-ui-conventions.md) 与 [ADR 0020](../adr/0020-web-ui-engineering-conventions.md)（草案，待评审）；本节总则不变：

### 6.1 检测与基本响应

- 页面与片段路由使用 `surface=page`/`fragment`；不进入 JSON OpenAPI，但必须登记路由元数据。片段响应均为 `text/html; charset=utf-8` 的完整 HTML 片段（带稳定根元素/目标 id），不使用 JSON 外壳。
- 同一路由同时服务整页与片段时，不能只凭 `HX-Request: true` 判断：所有 htmx 请求都会发送 `HX-Request: true`，整页导航（目标为 `body` 或带 `hx-select`）同样如此。必须用请求头 `HX-Request-Type` 区分表示：`full` 为整页、`partial` 为定向交换片段；仅当 `HX-Request: true` 且 `HX-Request-Type: partial` 时返回片段，`HX-Request-Type: full`、缺失或未知值一律按整页返回（不得仅凭 `HX-Request` 返回片段）。响应设置 `Vary: HX-Request, HX-Request-Type`（如行为按 `HX-Boosted` 或其他请求头区分，须一并加入 `Vary`）；所有认证/敏感页面与片段响应带 `Cache-Control: no-store` 与安全基线 CSP/安全头。
- 非 htmx 整页 GET 未认证：`303 See Other` 到 `/login?return_to=<url-encoded 校验后的站内相对路径>`；`return_to` 校验沿用安全基线 2.3（单前导 `/`，拒绝 `//host`、反斜杠、控制字符、绝对 URI）。
- 非 htmx 表单 POST 成功：`303 See Other`  PRG 重定向到结果页；校验失败返回 `422` 整页或片段并保留用户输入；非 htmx 的普通请求不得使用 `HX-*` 头作为唯一跳转手段。

### 6.2 表单校验错误：`hx-status:422`

- 表单/触发元素在模板中声明 `hx-status:422="target:#<error-target>"`（htmx 4 响应码模式属性，按“精确码 > 两位通配 > 一位通配”匹配；缺省 htmx 4 会交换除 `204`/`304` 外所有响应，因此必须用 `hx-status:422` 将 422 导向独立错误容器，避免覆盖主目标）。服务端返回 HTTP `422` 与只包含错误块（字段错误、表单级错误、保留原输入的必要上下文）的 HTML 片段；不得返回 JSON 外壳，也不得把 422 改成 200。
- 422 片段根元素与目标 id 对齐；字段错误通过 `name`/字段路径关联，文案本地化由模板负责；错误块不得包含秘密/原始密文/堆栈；不得回显未转义用户输入（使用 templ 自动转义）。
- 422 响应仍带 `Vary: HX-Request, HX-Request-Type`（如按 `HX-Boosted` 等请求头区分则追加）、`Cache-Control: no-store`、安全头；状态码保持 422，使 htmx `htmx:response:error` 可观测并按 `hx-status` 交换。

### 6.3 多区域更新：`<hx-partial>` 与 `HX-Trigger`

- htmx 4.0.2 **没有** `HX-Partial` 响应头；多区域服务端渲染更新使用响应体中的 `<hx-partial hx-target="#id" hx-swap="...">...</hx-partial>` 元素（或供模板引擎使用的 `<template hx type="partial" hx-target="#id" hx-swap="...">...</template>`）。仅含 `<hx-partial>` 而无主内容的响应会跳过主交换；需要清空主目标时由触发元素声明 `swapEmpty:true`，不改变本约定。
- 简单一对一替换可使用 out-of-band swap（`hx-swap-oob`）；复杂多区域/多顶层节点优先 `<hx-partial>`。
- **`HX-Trigger` 事实与契约**：htmx 4.0.2 实际在 `#extractHxHeaders` 对所有响应提取 `HX-*` 头，并在 `finally` 块只要 `ctx.hx?.trigger` 存在即调用 `#handleTriggerHeader`——因此 4xx/5xx 响应（即使 `HX-Redirect` 已提前返回）也会处理 `HX-Trigger`；官方文档只说明 3xx 不处理响应头并建议在 2xx 上使用。为保持行为确定与安全，**本规范要求服务端仅在 2xx 响应发送 `HX-Trigger`，不得在 3xx/4xx/5xx 响应发送或依赖 `HX-Trigger`**；测试断言非 2xx 响应不得携带 `HX-Trigger`。值可为逗号分隔事件名或 JSON 对象（事件名→详情/目标选择器），用于更新 JS 岛/提示等客户端状态，不用于传输主要 HTML 内容；htmx 4 已把 `HX-Trigger`/`HX-Trigger-After-Swap`/`HX-Trigger-After-Settle` 合并为单一 `HX-Trigger`，在响应交换完成后触发（若响应被 `HX-Redirect` 等提前处理，仍在 finally 中处理）。

### 6.4 重定向与未认证

- htmx 在 `3xx` 上不处理 htmx 响应头；因此 htmx 请求的业务跳转使用 `2xx`（如 `200`）响应加 `HX-Redirect: <同源 URL>`（整页重新加载：登录完成、登出、权限变化后强制刷新）或 `HX-Location: <同源路径>`（htmx 站内导航，参数可为 JSON/HCON；默认 push）；跳转目标必须是同源相对路径并沿用 `return_to` 校验，禁止开放重定向。
- htmx 请求遇到认证失效（401）返回 `401` HTML 片段/空体并带 `HX-Redirect: /login?return_to=<安全编码的当前相对路径>` 与（若路由同时服务整页与片段）`Vary: HX-Request, HX-Request-Type`（htmx 4.0.2 在状态码处理前解析 `HX-Redirect`；#34/#45 必须以浏览器测试确认）；非 htmx 整页 GET 使用 `303` 跳转登录页；**片段路由（`surface=fragment`）的非 htmx GET 不按整页 303 处理，返回 `401` HTML 错误页且无 `HX-Redirect`**；JSON API/SSE 预连接/机器端点返回 `401 UNAUTHENTICATED` 外壳（第 3.5 节），不使用 `HX-Redirect`；SSE 与 Cookie 页面/片段不发 `WWW-Authenticate`，`/metrics` 与 `/debug/pprof/*` 的 `ops_token` 认证失败按 §3.7 返回纯文本 `401` + `WWW-Authenticate`（不套 JSON 外壳）。
- 登出 `POST /api/v1/auth/logout`、`logout-all` 保持安全基线语义：有效会话要求 CSRF/Origin，成功 `204` 并 `Clear-Site-Data`；无有效会话幂等 `204`、清除残留 Cookie、不要求 CSRF。htmx 登出后可用 `HX-Redirect` 或 `Clear-Site-Data` 后整页跳转，由 #34/#45 选定并浏览器测试。

## 7. OpenAPI 3.2.1 契约生成与校验

### 7.1 事实源与产物

- **事实源是 Go 代码**：`internal/contract`（#62 已落地）定义响应外壳、错误模型、分页/批量 schema、路由契约描述符与 DTO 注册；`internal/httpx` 路由注册表（#43）持有 `RouteMeta`；请求/响应 DTO 与其 schema 元数据位于 API 包并由 `internal/contract` 通过类型注册（`reflect` + 显式约束描述，如最小/最大/枚举/格式/必填）。描述符与路由使用同一 Go 类型/常量，不维护第二份手写 YAML/JSON 事实源。
- **后续路由 owner 的契约注册方式**：新增 `api`/`sse`/`ws`/`machine` 路由时，(1) 在 `internal/server.RegisterAPIRoutes` 经 `httpx.Registry.Register` 声明完整 `RouteMeta`；(2) 在 route owner 包 `init()`（或显式初始化函数）中调用 `contract.MustRegisterDTO` 绑定响应 DTO 并调用 `contract.MustRegister(contract.OperationDescriptor{...})` 声明参数、请求体、成功响应 `data` Schema、分页/批量与请求体上限；(3) 运行 `mise run openapi-generate` 更新 `docs/openapi/openapi-v1.json`。`tools/openapicheck` 要求注册表公开面与描述符双向一一对应，因此**未提供描述符的 API 路由或孤立描述符都会使检查失败**（fail-closed），无需集中修改生成器或检查器。DTO 响应 Schema 默认 `additionalProperties: true`（零值即允许未知响应字段，仅显式 `DisallowAdditional` 时禁止）；SCIM `bearerScim` 按路径前缀 `/api/v1/scim/v2/` 统一判定（与分页模式无关），`OperationDescriptor.Security` 覆盖不得与路由认证/SCIM 规则冲突，SCIM 错误体可使用 `contract.SCIMErrorResponses` 辅助生成。当前已登记 `GET /api/v1/version`（`VersionData`）、`GET /api/v1/access-surface`（`AccessSurfaceData`/`AccessSurfaceMenuItem`）、系统设置路由 `GET /api/v1/settings`（`SettingsData`）、`PATCH /api/v1/settings`（`SettingsPatch`→`SettingsData`）、`GET /api/v1/settings/public`（`SettingsPublicData`，固定 6 字段白名单），AUTH-01 六条认证路由（`AuthRegisterRequest`/`AuthLoginRequest`/`AuthCSRFData`/`AuthUser`/`AuthLoginData`；`POST /auth/register` 201 + `Location`/`AuthUser`、`POST /auth/login` 200 `AuthLoginData`（普通登录 `user` 与 MFA 分支 `challenge_token`/`challenge_expires_at` 条件字段）、`GET /auth/csrf` 200 `AuthCSRFData`（`csrf_token` 同时写入 `__Host-containix_csrf` Cookie，公开预认证 double-submit 或已认证会话派生 HMAC）、`GET /auth/me` 200 `AuthUser` + `ETag`、`POST /auth/logout` 与 `POST /auth/logout-all` 204 无体）以及 #52 AUTH-03 四条资料路由（`ProfileUpdateRequest`/`ProfilePasswordChangeRequest` 与扩展后含可空 `avatar_key`/`avatar_url` 的 `AuthUser`；`PATCH /profile` 200 + `ETag`/`If-Match`、`POST /profile/password` 204、`POST /profile/avatar` 200 + `ETag`、`DELETE /profile/avatar` 204 + `ETag`/`If-Match`），以及 #51 AUTH-02 六条 TOTP/MFA 路由（`TOTPCodeRequest`/`TOTPDisableRequest`/`AuthVerifyMFARequest`/`TOTPSetupData`/`TOTPVerifyData`/`TOTPStatusData`/`AuthVerifyMFAData`；`POST /totp/setup` 200、`POST /totp/verify` 200、`POST /totp/enable` 200、`POST /totp/disable` 200、`POST /auth/verify-mfa` 200、`DELETE /users/{id}/totp` 204 无体），以及 #53 AUTH-04 十一条管理后台用户管理路由（`UserRole`/`UserTeam`/`AdminUser`/`AdminUserDetail`/`AdminUserListData`/`UserTeamsData`/`AdminCreateUserRequest`/`AdminUpdateUserRequest`/`AdminResetPasswordRequest`/`AdminRoleAssignRequest`；`GET/POST /users`、`GET/PATCH/DELETE /users/{id}`、`POST /users/{id}/{enable,disable,reset-password,roles}`、`DELETE /users/{id}/roles/{roleId}`、`GET /users/{id}/teams`），以及 #63 AUTH-09 三条 API Key 管理路由（`APIKeyCreateRequest`/`APIKey`/`APIKeyCreated`/`APIKeyListData`；`GET /apikeys` 200 偏移分页、`POST /apikeys` 201 + `Location`/仅一次明文 token、`DELETE /apikeys/{id}` 204 无体；均 `auth=session`、`scope=self`）。`GET /files/avatars/{name}` 为非 `/api/v1` 的只读 fragment 路由（`auth=session`、`scope=self`、`rate_limit=exempt`），仅登记 `RouteMeta` 不进入公开 OpenAPI 与页面菜单；该文件路由未知查询参数返回 422 `unknown_parameter`、弱 `If-None-Match` 按 RFC 9110 弱比较返回 304，401/404/422 使用 API 错误外壳与 `CSPNonHTML` 非 HTML CSP；另登记 #66 AUD-01 的 5 条审计路由（`GET /api/v1/audit` 游标分页、`GET /api/v1/audit/{id}`、`GET /api/v1/audit/actions`、`GET /api/v1/audit/resource-types`、`GET /api/v1/audit/export` 同步导出兼容入口）。
- **生成产物**：`docs/openapi/openapi-v1.json`（提交入库的只读生成物，禁止手改）。生成器必须输出确定性 JSON（字段顺序固定、schema 名称稳定排序、两空格缩进 + 末尾换行、UTF-8、无时间戳），便于 diff 审查。
- 顶层字段：`openapi: "3.2.1"`、`info: {title: "Containix API", version: "1.0.0"}`、`jsonSchemaDialect: "https://spec.openapis.org/oas/3.2/dialect/2026-02-26"`、`servers: [{url: "/"}]`、`paths` 使用完整路径（含 `/api/v1` 前缀）。Schema 使用 JSON Schema Draft 2020-12（OpenAPI 3.2 Schema Object 基线）：可空用 `type: ["string","null"]`，不使用 OAS 3.0 的 `nullable`；`$ref` 仅使用文档内 `#/components/...`（不依赖外部文件/网络）。
- 组件：`components.schemas` 至少包含 `SuccessEnvelope`、`ErrorEnvelope`、`FieldError`、`ValidationErrorData`、`OffsetPagination`、`CursorPagination`、`BatchItemResult`、`BatchResult`、SCIM RFC 7644 Error schema 与各资源 DTO；`components.responses` 包含通用错误响应（400/401/403/404/405/409/412/413/415/422/428/429/500/502/503/507）；`components.headers` 包含 `X-Request-Id`、`Retry-After`、`ETag`、`Location`、`Idempotent-Replayed`；`components.securitySchemes` 包含 `cookieSession`（`apiKey` in `cookie`，`__Host-containix_session`）、`bearerApiKey`（`http` bearer）、`bearerMachine`（Agent 节点凭据）、`bearerScim`（SCIM token）；`security` 按路由元数据 `auth` 映射：`public` → `[]`、`session` → `cookieSession`、`api_key` → `bearerApiKey`、`session_or_api_key` → 两者可选、`machine_token` → `bearerMachine`（SCIM 为 `bearerScim`）、`internal_token`/`ops_token`/`none` 不进公开契约（`surface=probe` 路由同理不进入公开 OpenAPI）。
- SSE 端点 `GET /api/v1/events/stream` 使用 OpenAPI 3.2 顺序媒体类型：`content: {"text/event-stream": {itemSchema: {$ref: "#/components/schemas/StreamEvent"}}}`（`itemSchema` 描述每个解析后的 SSE 事件）；WebSocket 握手端点以 `101` 响应描述并注明帧协议由 [Agent 与隧道协议 v1](./agent-tunnel-protocol-v1.md) 第 8 节定义（子协议 `containix.exec.binary.v1` 与旧文本兼容）；SCIM 使用 `application/scim+json` 与 RFC 7644 schema（成功资源/ListResponse 与 Error 均按 RFC 7644，错误响应引用 SCIM Error schema 而非 `ErrorEnvelope`）。
- 路由元数据无法表达的约束通过 Operation/Object 级规范扩展记录（`x-` 扩展，OpenAPI 3.2 允许）：`x-containix-route-id`、`x-containix-operation-id`、`x-containix-surface`、`x-containix-module`、`x-containix-permission`、`x-containix-scope`、`x-containix-csrf`、`x-containix-elevation`、`x-containix-audit`（数组）、`x-containix-rate-limit`、`x-containix-concurrency`、`x-containix-idempotency`、`x-containix-pagination`（`none`/`offset`/`cursor`/`scim`；SCIM 列表必须声明 `scim`）、`x-containix-batch`（`none`/`atomic`/`best_effort`）、`x-containix-max-body-bytes`。检查器要求这些扩展与 Go 路由元数据/契约描述符逐字段一致。

### 7.2 生成器、检查器与命令（#62 已落地）

| 工具/任务 | 命令 | 职责 |
| --- | --- | --- |
| 生成器 | `go run ./tools/openapigen -write docs/openapi/openapi-v1.json` | 从 `internal/contract` + 路由元数据生成确定性 OpenAPI 3.2.1 JSON（两空格缩进、末尾换行、无时间戳） |
| 契约检查器 | `go run ./tools/openapicheck` | 漂移比对 + 静态校验 + 契约/注册表双向一致 + 元数据扩展一致 + 通用错误组件与 handler 依赖边界检查 |
| 任务 | `mise run openapi-generate` / `mise run openapi-check` | 已增加到 `mise.toml`；`mise run openapi-check` 纳入 `mise run verify` 任务数组 |
| 测试 | `go test ./...`（`tools/openapicheck`、`internal/contract`、`internal/httpx`、`internal/api`） | 检查器失败条件单测、路由元数据覆盖与中间件顺序、外壳/错误码/分页/批量黄金测试、handler 依赖边界检查与已注册端点的响应契约校验 |

检查器必须失败（非零退出并输出可定位差异）当且仅当：

1. 重新生成的内存文档与 `docs/openapi/openapi-v1.json` 字节不一致（含缺失/多余文件）；
2. `openapi != "3.2.1"`、`jsonSchemaDialect` 不是上述固定 URI、`info.version` 非法、`operationId` 不唯一、路径模板参数未声明或声明了不存在的参数、`$ref` 无法解析、**有响应体的状态码**（豁免无响应体状态码 `101`/`204`/`304` 以及 `HEAD` 响应）缺少 content、媒体类型缺失/重复、`text/event-stream` 未用 `itemSchema`、包含 `nullable` 等 OAS 3.0 遗留关键字；
3. 路由注册表 `surface ∈ {api, sse, ws, machine}` 的路由与 OpenAPI 操作（method + path 模板归一化后）不是双向一一对应（页面/片段/内部/探针不得出现在公开契约，API 路由缺失或多余均失败）；
4. OpenAPI `security`、`x-containix-*` 与路由元数据（`auth`、`module`、`permission`、`scope`、`csrf`、`elevation`、`audit`、`rate_limit`、`concurrency`、`idempotency` 等）或契约描述符（分页/批量/请求体上限）不一致；SCIM 列表操作必须声明 `x-containix-pagination: "scim"`；
5. 除 SCIM 例外外，所有错误响应引用通用错误组件并符合第 3 节 `ErrorEnvelope` schema；`ValidationErrorData` 用于 `VALIDATION_ERROR`；**SCIM `/api/v1/scim/v2/*` 错误响应豁免通用外壳/`ErrorEnvelope`**，但必须引用 `application/scim+json` 的 RFC 7644 Error schema 并在 OpenAPI 中声明。

工具使用纯 Go 标准库实现（生成器 `encoding/json`/`reflect`；检查器自实现 OpenAPI 3.2 结构校验与规范一致性检查）；不新增运行时依赖、不依赖 npm/CLI 外部校验器或网络。若未来引入外部 JSON Schema/OpenAPI 校验库，必须先落 ADR 并锁定版本（开发规范）。

### 7.3 CI 门禁与实现对比

- 本地与 CI 门禁：`mise run verify` 包含 `openapi-check`（#62 已加入 `mise.toml` `verify` 数组）；CI `go` job 运行 `mise run openapi-check`，且 `ci.yml` `changes` 的 `go` 路径矩阵已纳入 `docs/openapi/`，由 `ci-ok` 的 `go` 汇总覆盖（#62 已落地）。
- 运行时一致性：#43 提供 `httpx.Registry` 作为唯一注册入口（生产代码不得直接调用 `http.ServeMux.Handle*` 注册业务路由）；`RouteMeta.Validate()` 在注册时同步校验，非法/重复/缺字段立即失败（启动 fail-closed），测试遍历注册表断言覆盖与元数据完整。
- 响应契约测试：#62 编写通用契约断言辅助（将实际响应 JSON 对照生成 schema 的必填字段/类型/枚举/错误码/头校验，使用纯 Go 最小校验器，不依赖网络）；#62 对通用外壳、分页、错误码、批量及 409/412/428 并发错误码做表驱动黄金单测（真实 ETag/If-Match 事务判定、幂等指纹与批量执行语义仍由对应领域路由/服务测试覆盖）；#47/#81 集成测试对代表性端点（至少每个错误家族与分页/批量/幂等/并发）校验实际响应与契约一致；除 SCIM RFC 7644 错误体外，任何 `success=false` 响应必须能通过 `ErrorEnvelope` schema，`2xx` 有体响应必须通过对应成功 schema。
- 服务层共用校验：#43/#60 的覆盖测试断言页面/片段/API 路由调用同一 service 接口/授权判定与审计路径；`internal/api`、`internal/web` 与 `internal/server`（页面/片段 handler）不得直接导入 `database/sql`/驱动/`internal/store` 具体实现/`internal/authz`/`internal/authzengine` 或复制 SQL/授权规则（`contract.CheckHandlerBoundaries` 静态 AST 扫描，随 `mise run openapi-check` 与 `internal/contract` 测试执行；SQL 字面量仅按大写关键字上下文匹配以避免误伤普通英文文案，小写内联 SQL 仍由 handler 薄层评审、边界测试与代码评审兜底）。静态检查失败时门禁失败。

### 7.4 版本化、兼容与破坏性变更规则

- **`/api/v1` 内允许（非破坏性）**：新增端点/方法；新增可选请求字段；新增响应字段（客户端必须忽略未知字段）；新增错误码（客户端必须容忍未知码）；新增响应头；新增可选过滤/排序字段；放宽校验（接受原先拒绝的输入）；补充文档/示例。新增枚举值仅在字段显式标记开放枚举（`x-containix-open-enum: true`，客户端按未知值兜底）时允许；否则视为破坏性。
- **必须升至 `/api/v2`（新 ADR + 新路径前缀，且保留 v1 过渡期）**：删除/改名路径、方法、资源字段或错误码；改变字段类型/格式/单位/可空性；改变状态码或错误码语义；收紧已接受请求的校验；改变认证/CSRF/授权语义；改变分页模式、默认值、排序/过滤语义；改变批量原子性/幂等语义；改变 `success`/`code` 外壳结构。
- v0.x 阶段（v1.0.0 前）如确需破坏性变更，仍必须先落 ADR、更新本文/矩阵/变更日志并尽量提供 `/api/v2` 或兼容期；不得只改实现不改契约。v1.0.0 起严格执行上述规则。
- 弃用流程：OpenAPI 操作/参数/字段标 `deprecated: true`；响应带 `Deprecation: @<Unix 秒>`（RFC 9745，Structured Field Date）与可选 `Sunset: <HTTP-date>`（RFC 8594）、`Link: <...>; rel="deprecation"`；弃用资源在公告后继续工作不少于 90 天（或至下一主版本，以较晚者为准），并在文档/变更日志记录迁移路径。`Deprecation`/`Sunset` 仅为提示，不改变当次响应语义。
- 契约版本变更必须同步更新 `docs/openapi/openapi-v1.json`、本文、ADR 0019/矩阵与中英镜像；CI 检查生成物与 Go 描述符一致。

## 8. 路由注册表、元数据与共用 service

### 8.1 路由元数据字段（`RouteMeta`）

每条路由（页面、片段、API、SSE、WS、机器、内部、探针）注册时必须声明完整元数据；零值/空字符串非法（未声明不得注册）：

| 字段 | 类型/枚举 | 规则 |
| --- | --- | --- |
| `id` | string | 全局唯一，`^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)+$`（段内允许 `_` 以覆盖 `api.access_surface.get`/`api.node_files.content.put` 等规范示例，如 `api.users.list`、`page.environments.detail`、`api.settings.update`）；稳定用于审计/幂等命名空间/测试定位 |
| `operation_id` | string | `api`/`sse`/`ws`/`machine`/`probe` 必填，全局唯一，`^[a-z][a-zA-Z0-9]*$`（OpenAPI `operationId`；探针不进入 OpenAPI 但保留稳定 operation_id）；页面/片段可省略但若提供须唯一 |
| `method` | enum | `GET`、`HEAD`、`POST`、`PUT`、`PATCH`、`DELETE`（v1 不含 `QUERY`/`OPTIONS` 业务路由）；`surface=sse`/`ws` 仅允许 `GET`（协议握手/事件流）；未显式注册 `HEAD` 的 `GET` 路由隐式服务 `HEAD`（响应体为空；`/metrics` 与 `/debug/pprof/` 的 `ops_token` 探针除外并保持既有 405 `Allow: GET`），显式 `HEAD` 优先；405 `Allow` 包含隐式支持的 `HEAD` |
| `path` | string | 以 `/` 开头、不以 `/` 结尾、不含查询串；参数 `{name}` 仅单段，path 方法+路径唯一；`/api/v1` 前缀用于 API/SSE/WS/machine。**唯一前缀模板例外**：仅 `surface=probe` 且 `auth=ops_token` 的固定 `path="/debug/pprof/"` 前缀模板由 `RouteMeta.Validate()` 白名单放行（末尾 `/` 豁免；单一 RouteMeta 覆盖 pprof 子树，固定子路径与命名 profile 由 handler 分发/校验白名单，不注册额外 pprof 路由模板）；其他末尾 `/` 或 catch-all 路由模板仍拒绝，`RouteMeta.Validate()` 不解析具体 profile 名称。路径模板段拒绝 `.`/`..`、控制字符与 `%`；根路径 `/` 仅作为 page/fragment GET/HEAD 的合法根路由；静态资源 `/static/*` 不登记 `RouteMeta`（`surface` 枚举无 static，固定前缀不满足尾斜杠规则），由 server 静态处理器显式豁免元数据、限流、审计与访问面菜单，但仍经基础中间件带安全头/CSP/缓存/ETag/HEAD |
| `surface` | enum | `page`、`fragment`、`api`、`sse`、`ws`、`machine`、`internal`、`probe` |
| `auth` | enum | `public`、`session`、`api_key`、`session_or_api_key`、`machine_token`、`internal_token`、`ops_token`、`none`；`public` 允许匿名但受限流，`none` 仅用于无认证中间件的 page/fragment 场景（静态资源不登记 RouteMeta，探针使用 `public`/`ops_token`）；`machine` 路由使用 `machine_token`，`/internal/*` 使用 `internal_token`；`ops_token` 仅用于 `surface=probe` 的运维端点（`/metrics` 用 `CONTAINIX_METRICS_TOKEN`、`/debug/pprof/*` 用 `CONTAINIX_PPROF_TOKEN`，仅接受 Bearer 头，不进公开 OpenAPI）；`/health`/`/ready` 使用 `public` 匿名 |
| `module` | string | 空或 `modules.*` 键，允许值：`modules.docker_standalone`、`modules.docker_swarm`、`modules.kubernetes`、`modules.helm`、`modules.node_files`、`modules.node_files_write`、`modules.image_scan`、`modules.notifications`；路由级门控在认证前求值，关闭或设置不可读返回 404 |
| `permission` | string | 空（仅需认证）或安全基线 5.4 权限目录表达式 `resource:action`；服务层仍需对象级/环境范围判定，不得只在 handler 判断 |
| `scope` | enum | `platform`、`team`、`environment`、`object`、`self`、`none` |
| `csrf` | enum | `required`、`none`；规则：非安全方法且 `auth` 为 `session`/`session_or_api_key` 或公开表单/Cookie 端点必须为 `required`；仅 `api_key`/`machine_token`/`internal_token`/`ops_token` 的写请求为 `none`（`ops_token` 仅允许 GET）；`GET`/`HEAD` 为 `none`；登出/全部登出登记 `required`（中间件按 ADR 0016 对无有效会话例外幂等 204） |
| `elevation` | enum | `required`、`none`；`required` 仅用于平台管理员用户会话可用的高风险操作：路由授权（`Authorizer`）须先验证 `platform_admin` 资格（未注入授权器 fail-closed `403 FORBIDDEN`，越权亦 403 且不泄露细节），授权通过后再校验 break-glass reason/seconds 头与有效用户会话；API Key/机器凭据仍先完成 permission 授权，通过后由网关返回 `403 ELEVATION_REQUIRED`（携带合法头也拒绝） |
| `audit` | string[] | 非空数组；`["none"]` 或 `success`/`denial`/`auth` 的任意非空组合（`none` 不可与其他组合）；事件名由 #66 定稿，元数据 token 固定 |
| `rate_limit` | enum | `api_default`、`auth`、`tool`、`exempt`；`auth` 走阶段一 IP+账号双维且不叠加 API 默认档；`exempt` 用于 `/health`、`/ready`、`/metrics`、`/debug/pprof/*`、`/internal/*`、SSE/WS 与日志流（建连与消息均不计）；Web 只读页面/静态不计数；`RouteMeta.Validate()` 要求 `surface ∈ {probe, internal, sse, ws}` 与只读 page/fragment（GET/HEAD）为 `exempt`，非只读 page/fragment 写路由不得使用 `exempt`，`api`/`machine` 不允许 `exempt`，`tool` 仅允许 POST api 路由，未注册/非法组合 fail-closed；阶段二主体限流仅作用于 `/api/v1` 路由（页面/片段写仅阶段一 IP 档）；#54 已落地 `internal/ratelimit` 按副本本地令牌桶两阶段限流并由 `server`/`app` 组合根默认注入：`WithRateLimiter(nil)`/typed nil 与 `WithGateServices` 中 typed-nil 接口启动 fail-closed，普通 nil `GateServices.RateLimiter` 字段按未提供处理并默认注入真实限流器；仅直接装配低层 `httpx.Registry` 的单元/契约测试可省略 `RateLimiter` |
| `concurrency` | enum | `none`、`etag_optional`、`etag_required`、`version_required`；仅 PUT/PATCH/DELETE 可用后三者；非写方法必须 `none`；`version_required` 仅带 `version` 列资源（当前 `system_settings`，因此 `RouteMeta.Validate()` 仅允许 `path="/api/v1/settings"`） |
| `idempotency` | enum | `none`、`idempotency_key`；仅 POST 异步任务端点可用 `idempotency_key`，OpenAPI 必须声明该头 |
| `openapi` | 派生 | `surface ∈ {api, sse, ws, machine}` 必须出现在公开 OpenAPI；其余 surface 必须不出现 |

- `RouteMeta.Validate()` 必须拒绝未知枚举、非法 id/path、重复 `id`/`operation_id`/`(method, path)`、不满足上述组合约束的条目；注册 API 只暴露经 `Validate` 的注册入口，失败在启动/测试时 fail-closed（不得静默跳过）。
- **路由授权覆盖校验（#60 已落地）**：`httpx.ValidateRouteCoverage(routes, exceptions)` 在 `server.New` 全部路由（含测试/下游 `WithRouteSetup` 注入）注册完成后同步执行，失败即启动失败；测试同时断言合并 #53/#59/#63/#70/#55 后的 111 条生产路由（OpenAPI 81 个公开操作）逐条通过。规则：全部访问面（page/fragment/api/sse/ws/machine/internal/probe）必须声明完整元数据且 `id`/`operation_id`/(method, 路径形状) 唯一；`auth=public`/`none` 必须 `permission` 为空且 `scope ∈ {self, none}`；已认证路由必须显式声明目录 `permission`、使用 `scope ∈ {self, none}`，或精确匹配文档化例外（当前唯一例外 `api.access_surface.get`：`auth=session_or_api_key`、`scope=platform`、`permission=""`，作用域由 `accesssurface.Service` 与 `Authorizer.AccessSurface` 按 §8.5 校验并记录在 `server.DocumentedRoutePermissionExceptions()`；新增例外必须同步更新本文、门禁与测试）；`surface=machine` 仅允许 `auth=machine_token`、空权限、`scope=none`；`surface=ws` 且 `auth=machine_token`（Agent 隧道机器端点）同样要求空权限与 `scope=none`；`surface=internal` 仅允许 `auth=internal_token`、空权限、`scope=none`；`surface=probe` 固定元数据由 `validateProbeMeta` 校验；例外清单过期/重复/字段不匹配同样失败。未来新增路由缺失元数据、缺权限或违反组合约束在启动与 `mise run test` 自动失败（机器/内部路由仍不出现在公开 OpenAPI 与 UI 访问面）。
- **运维端点（`surface=probe`）元数据固定**（可执行基线 `internal/opsbaseline.OpsEndpoints`）：`GET /health` → `probe.health.get` / `getHealth` / `auth=public`；`GET /ready` → `probe.ready.get` / `getReady` / `public`；`GET /metrics` → `probe.metrics.get` / `getMetrics` / `ops_token`（未配置令牌或禁用 404，令牌错误 401）；`GET /debug/pprof/`（唯一固定前缀 RouteMeta）→ `probe.pprof.index.get` / `getPprofIndex` / `ops_token`。pprof 不注册独立子路径或参数化路由模板：该单一前缀 RouteMeta 覆盖索引、固定子路径 `cmdline`/`profile`/`symbol`/`trace` 与命名 profile `/debug/pprof/{profile}` 请求；固定子路径由 handler 分发到显式注册的 `net/http/pprof` handler，命名 profile 白名单 `heap`/`goroutine`/`allocs`/`block`/`mutex`/`threadcreate` 由 handler 校验，未知 profile 返回 404。全部 `surface=probe`、`module` 空、`permission` 空、`scope=none`、`csrf=none`、`elevation=none`、`audit=["none"]`、`rate_limit=exempt`、`concurrency=none`、`idempotency=none`；`ops_token` 仅允许出现在这些固定探针路由且必须为 GET，未配置令牌/默认关闭/禁用返回 404，认证失败按 §3.7 纯文本 401。上述探针路由不进入公开 OpenAPI，也不出现在 `/access-surface` 的页面菜单项（机器/内部/探针不进入 UI 访问面）。
- 路由注册表同时是 `/api/v1/access-surface` 的唯一元数据来源：访问面服务读取同一注册表 + 当前 `AuthzContext` + 模块门控，返回当前作用域 `allowed`、有效权限与页面菜单项；无消费方的条目不得登记，机器/内部路由不出现在 UI 访问面。作用域参数 `team_id`/`env_id` 互斥：同时提供返回 `422 VALIDATION_ERROR`（字段 `team_id`，`code=conflict`）；无平台角色且未选择作用域返回 `422 VALIDATION_ERROR`（字段 `team_id`，`code=required`）；服务端按 `AuthzContext` 校验所选作用域，不可访问返回 `403 FORBIDDEN`，不因参数扩权。响应字段与过滤细则见 §8.5。

### 8.2 中间件顺序（不可更改）

请求链固定为（与安全基线 5.1 一致）：

1. 请求 ID（生成 UUIDv7，写入响应 `X-Request-Id` 与上下文）、panic 恢复、访问日志字段准备；
2. 安全响应头与缓存策略（错误响应同样带安全头）；
3. 路由匹配与 `RouteMeta` 加载（未注册路由 → `404 NOT_FOUND`）；
4. **模块门控**：`module != ""` 且 `modules.*` 关闭或 `system_settings` 不可读 → 在认证/限流之前返回与未注册路由相同的 `404 NOT_FOUND`；
5. **阶段一预认证限流**：按 `rate_limit` 档位先做 IP 兜底（`auth` 端点另有账号维度，见安全基线第 9 节）；超限 `429`；
6. 认证：按 `auth` 类型；混合凭据一律 `401 UNAUTHENTICATED`；失败按访问面返回 401/303/片段；
7. CSRF/Origin：仅 `csrf=required` 的 Cookie/公开表单非安全方法执行（登出无有效会话例外）；失败 `403 CSRF_FAILED`；
8. **阶段二主体限流**：认证成功后、授权前，对 `rate_limit=api_default|tool` 的 `/api/v1` 路由按主体检查；`auth`/`exempt` 不叠加；超限 `429`；
9. 授权：路由级 `permission` + 环境范围/对象层/通道判定（逐请求数据库事实）；`elevation=required` 路由也进入授权，由授权引擎验证 `platform_admin` 资格（未注入授权器 fail-closed 403）；
10. **elevation**（仅 `elevation=required` 且授权通过后）：校验 break-glass reason/seconds 头与有效用户会话；API Key/机器凭据返回 `403 ELEVATION_REQUIRED`；不跳过认证/CSRF/授权；
11. handler：薄层绑定/校验输入并调用 service；
12. service：业务规则、事务、审计写入（与业务同事务或同步安全事件）、结果/类型化错误；
13. 响应：统一错误翻译与外壳/片段渲染、审计响应字段、安全头与 `Cache-Control: no-store`。

- **HEAD 映射**：未显式注册 `HEAD` 的 GET 路由隐式服务 `HEAD`（显式 `HEAD` 优先，响应体为空）；`/metrics` 与 `/debug/pprof/` 的 `ops_token` 探针保持既有 `405 Allow: GET` 语义；支持隐式 HEAD 的路径在 405 的 `Allow` 中包含 `HEAD`。路径优先级：字面路径段优先于参数段；在匹配路径中优先选择方法精确匹配的路由，未找到时再返回 405（`Allow` 汇总匹配路径的方法）。
- **认证失败审计口径**：仅当请求携带格式合法且实际到达凭据校验的凭据时记录 `auth_failed` 事件并区分原因（`invalid_api_key`/`invalid_session`/`invalid_machine_token`/`invalid_internal_token`/`mixed_credentials`）；缺失凭据或畸形格式（含非法 Bearer、重复 Authorization）不写逐次审计，仅走结构化日志/指标与统一 401。
- **混合凭据**：所有路由（包括探针与 `auth=none`）同时携带会话 Cookie 与 `Authorization`（或内部令牌头）一律 `401 UNAUTHENTICATED`；探针返回纯文本 401 + `WWW-Authenticate: Bearer realm="containix"`。

### 8.3 页面/API 共用 service 与 handler 边界

- 分层固定：`internal/web`（页面/片段 handler）与 `internal/api`（JSON/SSE/WS/机器 handler）→ `internal/service`（或领域 service 包）→ `internal/store`/外部适配器。两侧 handler 调用**同一** service 方法与授权判定引擎，不各自实现业务规则或授权。
- handler 只负责：HTTP 方法/路径参数绑定、请求体解码与传输层格式校验（Content-Type、未知字段、大小上限）、调用 service、把 service 结果/类型化错误交给统一渲染器（JSON 外壳、HTML 模板/422 片段、SCIM 错误体、文件/SSE 流）以及设置协议响应头。handler 不得包含 SQL、事务、业务不变量、权限判断、审计写入或秘密生成逻辑。
- service 返回统一类型化错误（`internal/core` #39 的错误模型：稳定 `code`、HTTP 状态映射、可选 `FieldError`/`data` 细节）；JSON 与 HTML 渲染器共享同一错误分类/状态映射，保证同一校验失败在 API 返回 `422 VALIDATION_ERROR`+`data.fields`，在 htmx 返回 `422` 片段，且字段集合一致。
- 授权在 service/授权引擎（#58）完成：路由元数据 `permission` 提供入口级最小权限，对象层/环境范围/归属共享规则由 service 逐请求按数据库事实求值；handler 不复制授权。
- 审计由 service 与业务变更同事务写入（或同步安全事件）；页面与 API 共享路由元数据 `audit` token 到事件名的映射（#66 实现），不在 handler 手写审计。
- 共享测试：每个域 service 的单元/集成测试同时覆盖 API 与页面路径；#43/#60 的覆盖测试断言页面/API/片段路由均声明元数据并调用同一 service/授权路径（`internal/server/shared_service_test.go` 验证 API/整页/htmx 片段调用同一 `api.AuditService` 且无权限时在 handler 前由同一网关 403 并写拒绝审计）；#62 增加且由 #60 扩展依赖边界检查（`internal/api`/`internal/web`/`internal/server` handler 包不得导入存储驱动/具体 store 实现/`internal/authz`/`internal/authzengine` 或复制授权/SQL）。

### 8.4 代表性路由元数据示例

| 路由 | `id` / `operation_id` | `surface` | `auth` | `module` | `permission` | `scope` | `csrf` | `elevation` | `audit` | `rate_limit` | `concurrency` / `idempotency` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `GET /api/v1/version` | `api.version.get` / `getVersion` | `api` | `public` | — | — | `none` | `none` | `none` | `["none"]` | `api_default` | `none` / `none` |
| `GET /api/v1/access-surface` | `api.access_surface.get` / `getAccessSurface` | `api` | `session_or_api_key` | — | —（仅需认证，作用域由服务校验） | `platform` | `none` | `none` | `["denial"]` | `api_default` | `none` / `none` |
| `GET /api/v1/settings` | `api.settings.get` / `getSettings` | `api` | `session_or_api_key` | — | `settings:read` | `platform` | `none` | `none` | `["denial"]` | `api_default` | `none` / `none` |
| `GET /api/v1/settings/public` | `api.settings.public.get` / `getPublicSettings` | `api` | `public` | — | — | `none` | `none` | `none` | `["none"]` | `api_default` | `none` / `none` |
| `PATCH /api/v1/settings` | `api.settings.update` / `updateSettings` | `api` | `session_or_api_key` | — | `settings:update` | `platform` | `required` | `none` | `["success","denial"]` | `api_default` | `version_required` / `none` |
| `POST /api/v1/auth/register` | `api.auth.register` / `register` | `api` | `public` | — | — | `self` | `required` | `none` | `["auth"]` | `auth` | `none` / `none` |
| `POST /api/v1/auth/login` | `api.auth.login` / `login` | `api` | `public` | — | — | `self` | `required` | `none` | `["auth"]` | `auth` | `none` / `none` |
| `GET /api/v1/auth/me` | `api.auth.me` / `getMe` | `api` | `session` | — | — | `self` | `none` | `none` | `["auth"]` | `api_default` | `none` / `none` |
| `POST /api/v1/auth/logout` | `api.auth.logout` / `logout` | `api` | `public`（有有效会话时校验 CSRF/Origin；无有效会话按 ADR 0016 幂等 204 例外） | — | — | `self` | `required` | `none` | `["auth"]` | `auth` | `none` / `none` |
| `POST /api/v1/auth/logout-all` | `api.auth.logout_all` / `logoutAll` | `api` | `public`（同登出幂等 204 例外） | — | — | `self` | `required` | `none` | `["auth"]` | `auth` | `none` / `none` |
| `POST /api/v1/totp/setup` | `api.totp.setup` / `setupTOTP` | `api` | `session` | — | — | `self` | `required` | `none` | `["success","denial"]` | `api_default` | `none` / `none` |
| `POST /api/v1/totp/verify` | `api.totp.verify` / `verifyTOTP` | `api` | `session` | — | — | `self` | `required` | `none` | `["success","denial"]` | `auth` | `none` / `none` |
| `POST /api/v1/totp/enable` | `api.totp.enable` / `enableTOTP` | `api` | `session` | — | — | `self` | `required` | `none` | `["success","denial"]` | `auth` | `none` / `none` |
| `POST /api/v1/totp/disable` | `api.totp.disable` / `disableTOTP` | `api` | `session` | — | — | `self` | `required` | `none` | `["success","denial"]` | `auth` | `none` / `none` |
| `POST /api/v1/auth/verify-mfa` | `api.auth.verify_mfa` / `verifyMFA` | `api` | `public` | — | — | `self` | `required` | `none` | `["auth"]` | `auth` | `none` / `none` |
| `DELETE /api/v1/users/{id}/totp` | `api.users.totp.delete` / `deleteUserTOTP` | `api` | `session` | — | `user:update` | `platform` | `required` | `none` | `["success","denial"]` | `api_default` | `none` / `none` |
| `PUT /api/v1/environments/{envId}/files/content` | `api.node_files.content.put` / `putNodeFileContent` | `api` | `session_or_api_key` | `modules.node_files_write` | `node_file:update` | `object` | `required` | `required` | `["success","denial"]` | `api_default` | `none` / `none` |
| `GET /api/v1/events/stream` | `api.events.stream` / `streamEvents` | `sse` | `session` | — | — | `environment` | `none` | `none` | `["none"]` | `exempt` | `none` / `none` |
| `POST /api/v1/docker/{envId}/images/pull` | `api.images.pull` / `pullImage` | `api` | `session_or_api_key` | `modules.docker_standalone`（按端点实际模块声明） | `image:create` | `environment` | `required`（仅 Cookie/会话写；API Key 请求由中间件跳过 CSRF） | `none` | `["success","denial"]` | `api_default` | `none` / `idempotency_key` |
| `GET /health` | `probe.health.get` / `getHealth` | `probe` | `public` | — | — | `none` | `none` | `none` | `["none"]` | `exempt` | `none` / `none` |
| `GET /ready` | `probe.ready.get` / `getReady` | `probe` | `public` | — | — | `none` | `none` | `none` | `["none"]` | `exempt` | `none` / `none` |
| `GET /metrics` | `probe.metrics.get` / `getMetrics` | `probe` | `ops_token` | — | — | `none` | `none` | `none` | `["none"]` | `exempt` | `none` / `none` |
| `GET /debug/pprof/`（唯一固定前缀 RouteMeta，覆盖 pprof 子树） | `probe.pprof.index.get` / `getPprofIndex` | `probe` | `ops_token` | — | — | `none` | `none` | `none` | `["none"]` | `exempt` | `none` / `none` |
| `GET /audit-logs` | `page.audit_logs` / — | `page` | `session` | — | `audit:read` | `platform` | `none` | `none` | `["denial"]` | `exempt` | `none` / `none` |
| `GET /admin/users` | `page.admin.users.list` / — | `page` | `session` | — | `user:list` | `platform` | `none` | `none` | `["denial"]` | `exempt` | `none` / `none` |

> 表中 `csrf` 对同时允许会话与 API Key 的写路由统一登记 `required`：中间件只对实际生效认证为 Cookie 会话/公开表单的请求校验 CSRF/Origin，Bearer API Key 不做 CSRF（安全基线 2.3/5.1）。

**TOTP / MFA 路由实现说明（#51 已落地）**：`internal/identity` 提供 TOTP/MFA service，`internal/api/totp.go` 为薄 handler；六条路由均登记完整 `RouteMeta`（见 8.4）与 OpenAPI DTO/`OperationDescriptor`。`POST /api/v1/totp/setup` 无请求体，成功 `data` 为 `TOTPSetupData{secret,otpauth_uri,qr_code}`（secret 32 字符无填充 base32、otpauth URI 固定格式、qr_code 为 `data:image/png;base64,...`），仅本次返回且 `Cache-Control: no-store`；未启用可覆盖待确认 secret 并清空 `confirmed_at`/`last_used_at`，已启用返回 409 `TOTP_ALREADY_ENABLED`；`security.otp_enabled=false` 返回 403 `FEATURE_DISABLED`，密钥环缺失/不可用 503 `SERVICE_UNAVAILABLE`。`POST /api/v1/totp/verify` 与 `/enable` 请求体为 `TOTPCodeRequest{totp_code}`（严格 JSON，未知字段/格式非法 422）；verify 成功返回 `TOTPVerifyData{valid,enabled,confirmed_at}` 且不消费验证码/不改库（已使用过的步边界仍按重放 401），验证码错误 401；enable 成功返回 `TOTPStatusData{enabled,confirmed_at}` 并轮换会话与派生 CSRF Cookie、旧会话全部吊销（`totp_changed`、代际 +1）、写 `auth.totp.enabled`，验证码错误/重放 401、未 setup 404、已启用 409。`POST /api/v1/totp/disable` 请求体 `TOTPDisableRequest{current_password,totp_code}`，校验当前口令与有效 TOTP 后删除 `user_totp`、轮换会话/CSRF、写 `auth.totp.disabled`，错误口令/验证码 401、未启用 409。`POST /api/v1/auth/verify-mfa` 请求体 `AuthVerifyMFARequest{challenge_token?,totp_code}`（challenge_token 可省略，缺省读取 `__Host-containix_preauth` Cookie；同时存在必须一致），成功 `data` 为 `AuthVerifyMFAData{user:AuthUser}`，轮换会话/CSRF Cookie、清除预认证 Cookie；TOTP 错误 401 不消耗挑战但原子递增 attempts（5 次上限），format 非法 422，`security.otp_enabled=false` 403 `FEATURE_DISABLED`，既有有效会话 Cookie 调用 401（挑战不可跨会话复用）；响应 `Cache-Control: no-store`。`DELETE /api/v1/users/{id}/totp` 成功 204 无体且 `Cache-Control: no-store`（无 TOTP 行幂等 204、目标不存在/已删除 404），不受 `security.otp_enabled` 限制。所有错误响应按第 3 节外壳；审计事件 `auth.mfa.verified`/`auth.mfa.failed`/`auth.totp.enabled`/`auth.totp.disabled`/`auth.totp.admin_reset` 通过 `identity.AuditSink` 钩子发出（#66 闭集；组合根通过 `identity.WithAuditSink` 注入 `identity.IdentityEventSink` 落库，Authorizer 已在 #53/#58 接线）且不含 secret/验证码/令牌。

**管理后台用户管理路由实现说明（#53 已落地）**：`internal/identity/admin_users.go` 提供页面/API 共用 service，`internal/api/users.go` 为薄 handler。11 条 AUTH-04 路由均声明 `auth=session`、`scope=platform`、完整 `RouteMeta` 与 `OperationDescriptor`：`GET /api/v1/users`（`api.users.list`/`listUsers`，`user:list`，`audit=["denial"]`，偏移分页 `limit` 默认 50（1..200）/`offset`（`offset+limit<=10000`），`sort` 白名单 `email`/`display_name`/`created_at`/`updated_at`/`last_login_at` 默认 `-created_at` 并追加 `id` 升序，`status=active,disabled`/`role_id`/`q` 过滤，返回 `AdminUserListData{items,pagination}`，每项含非秘密字段、平台角色与 `totp_enabled`）、`POST /api/v1/users`（`user:create`，CSRF，201 + `Location`，严格 JSON `email`/`password`/`display_name`/`role_ids`，邮箱归一化小写唯一冲突 409、口令策略/显示名 422、角色不存在 404/团队角色 422/重复 422/损坏或非法角色定义 422（`invalid_role_definition` 拒绝审计）、防提权 403）、`GET /api/v1/users/{id}`（`user:read`，返回 `AdminUserDetail` 与强 `ETag`，含平台角色、`totp_enabled`、团队关系 `teams`，不含 `password_hash`/TOTP secret；ETag 覆盖用户行、TOTP 状态、平台角色与团队关系/团队角色；不存在/已软删除 404）、`PATCH /api/v1/users/{id}`（`user:update`，CSRF，仅 `email`/`display_name`，冲突 409，可选单个强 `If-Match` 412（与详情 ETag 同口径），返回新 ETag）、`DELETE /api/v1/users/{id}`（`user:delete`，CSRF，可选 `If-Match` 412，`204`；软删除 `deleted_at`、停用、递增代际、吊销全部会话 `user_disabled`、解除平台角色；最后活跃平台管理员 409 `CONFLICT` + `data.reason=last_platform_admin`）、`POST /api/v1/users/{id}/enable` / `/disable`（`user:update`，CSRF，`200 AdminUserDetail`+ETag；停用递增代际、吊销会话并即时失效，启用不恢复旧会话；两者幂等；停用最后管理员 409 同上）、`POST /api/v1/users/{id}/reset-password`（`user:update`，CSRF，认证档限流，请求体 `new_password`，422 字段 `new_password`；`204`，复用 `AdminResetPassword`：递增代际、吊销全部旧会话 `admin_reset`、不签发新会话、不返回口令/哈希；目标不存在/已删除 404）、`POST /api/v1/users/{id}/roles`（`user:update`，CSRF，请求体 `role_id`，返回更新后的 `AdminUserDetail`+ETag；`role_id` 非法格式 422 `invalid_format`、重复 409、不存在 404、团队角色 422、损坏/非法角色定义 422（`invalid_role_definition` 拒绝审计）、防提权 403）、`DELETE /api/v1/users/{id}/roles/{roleId}`（`user:update`，CSRF，`204`；仅校验 `user:update`、平台角色存在/已分配（不存在/未分配 404、团队角色 422）与最后活跃管理员保护 409，不执行授予侧角色定义校验以便清理损坏角色）、`GET /api/v1/users/{id}/teams`（`user:read`，返回 `UserTeamsData{items}`，仅未删除团队与团队成员角色/来源/加入时间/团队角色）。全部写操作使用 `audit=["success","denial"]` 与 #66 闭集审计事件 `user.created`/`user.updated`/`user.deleted`/`user.disabled`/`user.enabled`/`user.password.admin_reset`/`user.role.assigned`/`user.role.revoked`（`app.NewWithStore` 注入 `audit.Writer` 后同事务落库，失败回滚 503），服务层拒绝审计仅覆盖 `permission_denied`/`privilege_escalation`/`invalid_role_definition`/`last_platform_admin`（普通 404/重复 409/412/422 校验错误不写服务层拒绝审计；网关认证/CSRF/权限拒绝通过同一 `audit.Sink` 注入 `GateServices.AuditSink` 与 `authzengine.WithAuditSink` 落库，写失败 fail-closed 503）；自停用/自删除/自重置密码清除当前 Cookie 并发送 `Clear-Site-Data`。

**API Key 路由实现说明（#63 已落地）**：`internal/identity` 提供 API Key service 与 `APIKeyAuthenticator`，`internal/api/apikeys.go` 为薄 handler；三条路由 `api.apikeys.list`（`GET /api/v1/apikeys`，`listAPIKeys`）、`api.apikeys.create`（`POST /api/v1/apikeys`，`createAPIKey`）与 `api.apikeys.revoke`（`DELETE /api/v1/apikeys/{id}`，`revokeAPIKey`）均登记完整 `RouteMeta`（`auth=session`、`scope=self`、`rate_limit=api_default`；创建/吊销 `csrf=required`、`audit=["success","denial"]`；列表 `audit=["denial"]`），仅用户会话可管理，API Key 不能管理密钥。列表支持 `scope=personal|team`、`team_id`（UUIDv7，需该团队 `membership:manage`）、`limit`（默认 50、1..200）与 `offset`（偏移分页）；返回 `APIKeyListData{items, pagination}`，只含安全元数据（含吊销历史），永不返回明文或 `token_hash`；`created_at DESC, id DESC` 稳定排序。创建请求体 `APIKeyCreateRequest` 严格 JSON（上限 64 KiB；未知字段/类型错误 422；`scope` 缺省 personal；`team_id` 团队必填且不得用于个人；`permissions` 校验个人空/上限与团队非空/静态目录/禁平台专属与 `*`/不超过签发人当前团队权限；`expires_at` 可选 RFC 3339 毫秒 UTC，缺省 90 天、最长 365 天且必须晚于当前时间，越界 422）；成功 `201` + `Location: /api/v1/apikeys` + `data` 为 `APIKeyCreated`（含一次性明文 `token`，`cnx_` + 43 字符），响应 `Cache-Control: no-store`。吊销成功 `204` 无体，保留历史行并写 `revoked_at`/`revoked_reason=user_revoked`，重复吊销 `409`，他人个人密钥/无效 id `404`，无团队 `membership:manage` 的团队密钥 `403`。错误响应按第 3 节外壳；认证失败审计由网关按安全基线 §4 写 `auth.api_key.failed`，API Key 生命周期事件（`auth.api_key.created`/`revoked`/`batch_revoked`，含团队删除同事务批量吊销）在业务事务内经组合根 `audit.Writer.AppendTx` 同事务落库，审计失败回滚业务并返回 503，提交经 `Writer.Commit` 计成功指标（未注入 Writer 时拒绝执行 503）；其余已映射 identity 事件经 `IdentityEventSink` 同步落库且 `Writer.Record` 失败向上返回 fail-closed 503，API Key 认证成功访问变更路由时审计 `actor_type=api_key`（如 `settings.updated`），阶段二限流按 API Key ID 计数。

**系统设置路由实现说明（#68 已落地）**：`internal/settings.Service` 为页面与 JSON API 共用层：`GET /api/v1/settings` 返回完整文档扁平化字段 + `version`/`updated_by`/`updated_at`/派生 `logo_url` 与强 `ETag: "<version>"`（缺失 `system_settings` 行时返回默认文档模式 `version=1`，GET 不写库）；`PATCH /api/v1/settings` 严格解码部分更新：未知字段 422 `unknown_field`、只读字段（含 `logo_path`/`login.background_path`）422 `not_allowed`、类型/取值/模块键/主题主色成对/圆角 0..32 等 422 `VALIDATION_ERROR`；`If-Match` 缺失 428 `PRECONDITION_REQUIRED`，弱/`*`/多值/非法格式 412 `PRECONDITION_FAILED`，合法但不匹配或条件写影响 0 行 409 `VERSION_CONFLICT` + `data.current_version`；成功写入递增 `version`、返回新 ETag 并触发同事务 `settings.update` 强制审计钩子（脱敏字段路径，失败回滚）。`GET /api/v1/settings/public` 匿名返回且只含固定 6 字段 `system_name`/`logo_url`/`default_locale`/`registration_enabled`/`theme`/`login`（`login` 仅 title/subtitle/footer，不含 `background_path`），读取/解析失败 fail-closed。完整默认文档与字段校验见[数据模型](../data-model.md) `system_settings` 行。

**审计日志查询页实现说明（#67 已落地）**：`GET /audit-logs` 为 `surface=page`、`auth=session`、`permission=audit:read`、`scope=platform`、`audit=["denial"]`、`rate_limit=exempt` 的只读查询页（不进入公开 OpenAPI，登记于路由注册表与访问面菜单，侧边栏入口按访问面过滤）。筛选/游标分页/排序参数与 `GET /api/v1/audit` 共用 `audit.ParseQuery` 与 `internal/audit.Service.List`（同名字段、校验与 `422`/`400 INVALID_CURSOR` 语义；格式非法游标优先于字段错误返回 400，`Service.List` 返回的签名篡改/过期/绑定不匹配 `INVALID_CURSOR` 同样映射为 400 安全错误态，修正/重试链接与页面 `return_to` 去除坏游标）；`HX-Request: true` + `HX-Request-Type: partial` 时返回 `<hx-partial>` 定向片段更新结果列表并清空旧错误块，筛选校验失败按 `hx-status:422` 返回根 id 为 `audit-logs-filter-errors` 的错误片段（未知参数不生成悬空锚点，仅已知字段有锚点）；非法游标/服务不可用渲染安全错误态且不返回 500；详情片段同样先执行查询参数校验再读取详情（未知/非法参数 422、非法游标 400 均不返回 200 详情）；携带 `cursor` 时详情片段复用 `Service.List` 校验签名/过期/绑定（篡改/过期/绑定不匹配游标同样返回 400 且不返回详情）。页面详情通过查询参数 `event=<UUIDv7>` 展示单条事件（`svc.Get`，非法/未知 id 统一 404 防枚举），`details` 在服务层脱敏基础上展示前再次应用同源脱敏与 HTML 转义；页面与所有片段带 `Cache-Control: no-store`、`Vary: HX-Request, HX-Request-Type, Accept-Language, Cookie` 与 CSP nonce。授权由 #58 `Authorizer` 在网关执行（未注入/无权限 fail-closed 403 并写拒绝审计）；组合根需注入 `server.WithAuditService`（未注入返回 503 fail-closed）。

**团队、角色、环境授权与对象归属路由实现说明（#59 已落地）**：`internal/authzadmin` 为页面/API 共用 service，`internal/api` 薄 handler 经 `httpx.Registry` 注册 41 条新路由（23 条基础路由 + 六类对象共享 18 条规范字面量权限路由）完整 `RouteMeta` 并登记 DTO/`OperationDescriptor`（重新生成 `docs/openapi/openapi-v1.json`；合并 #53/#55/#63/#70 后服务端注册总数 111、OpenAPI 公开操作 81）：
- 团队与成员：`GET/POST /api/v1/teams`（`team:list`/`team:create`、`scope=platform`）、`GET/PATCH/DELETE /api/v1/teams/{id}`（`team:read`/`update`/`delete`、`scope=team`、PATCH/DELETE `etag_optional`）、`POST/PATCH/DELETE /api/v1/teams/{id}/members[/{userId}]`（`membership:manage`、`scope=team`）；`session_or_api_key` + 写请求 `csrf=required`；团队详情强 ETag 覆盖团队行、成员（用户资料/来源/角色分配）及团队角色全量状态，成员/角色/用户变化必改变 ETag，旧 ETag 的 `If-Match` 返回 412；无变化 PATCH 不更新 `updated_at`/ETag、不写审计；软删除同事务通过注入的 #63 `identity.Service.RevokeTeamAPIKeysWithAuditTx`（`TeamAPIKeyRevoker`/`WithTeamAPIKeyRevoker`）吊销活跃团队 API Key（`revoked_reason=team_deleted`，保留历史行）并逐密钥恰好写一条 `auth.api_key.batch_revoked` 审计（不重复），失败整体回滚 503、共享 `audit.Writer.Commit` 计成功；同时清理成员/团队角色/环境授权/例外/团队共享并写 `team.deleted`；最后团队 owner 不可移除或降级（409 `last_team_owner`）；重名冲突 409。
- 角色：`GET /api/v1/roles`（`role:list`，`?team_id=` 精确定位团队；无参数时平台通道返回全部已物化角色，团队通道返回自身拥有 `role:list` 的团队角色）、`GET /api/v1/roles/{id}`、`POST /api/v1/roles`、`PATCH/DELETE /api/v1/roles/{id}`（`role:list` 读、`membership:manage` 写，`scope=self` 由 service 按目标角色通道校验，写 `csrf=required`，PATCH/DELETE `etag_optional`）；无变化 PATCH 不更新 `updated_at`/ETag、不写审计；内置模板只读（403）、被 `user_roles` 引用的自定义角色删除 409 `role_in_use`；`*` 仅内置 `platform_admin`，团队角色禁止平台专属/`config:share`/`secret:share`/`*`，防提权与通道权限上限复用 `internal/authz` 校验；成员分配前校验团队角色定义完整性（内置模板精确集合、自定义角色静态权限校验），损坏/注入 `*` 返回 422 `invalid_role_definition` 并写拒绝审计。
- 环境授权/标签/例外：`GET/POST /api/v1/environments/{envId}/grants`、`POST .../grants/batch`（`x-containix-batch: atomic`，请求体 `tags`/`tag` 作 `environment_tags` 选择器任意匹配，`subject_type`/`subject_id`/`permission`/`action=grant|revoke`，原子预检全部匹配环境后物化/撤销 `environment_grants` 行并逐环境写 `environment.grant.batch_applied` 审计；`environment_tags` 不用于运行时求值）、`DELETE .../grants/{grantId}`、`GET/POST .../exceptions`、`DELETE .../exceptions/{id}`（软撤销保留历史行，重复撤销幂等 204）、`GET/PUT .../tags`（GET `environment:read`，PUT `environment:update` 且 `concurrency=etag_required`，缺失 `If-Match` 428、非法/不匹配 412）。读敏感页面需 `environment:manage` 范围级别（团队）或平台全局范围 + `environment:read` 动作；写授权边/例外按平台专属 `environment:manage` 动作、写标签按 `environment:update` 动作；`permission` 仅接受范围级别 `environment:read`/`use`/`manage`。
- 对象归属/共享：`POST /api/v1/docker/{envId}/objects/{kind}/{objectId}/claim`（`environment:claim` 平台专属，可省略请求体默认归属操作者用户，或传 `owner_type`/`owner_id` 认领/转移；service 内部规范化对象种类）；对象共享仅注册六类规范字面量路径 `GET/POST /api/v1/docker/{envId}/objects/{container|image|volume|network|config|secret}/{objectId}/shares` 与 `DELETE .../shares/{shareId}`，逐类 `RouteMeta.Permission` 精确为 `<kind>:share`，不注册通用 `{kind}` 共享路由（非规范/复数/大小写变体路径未注册 404，避免固定 `container:share` 元数据与动态授权不一致）；`permission` 仅 `reference`；仅归属者/管理者且具备资源 `:share` 动作可管理，`config:share`/`secret:share` 仅平台通道；对象缺失/无权限统一 404 不泄露存在性；撤回共享仅删除 `object_shares` 行、不拆除既有引用；v1 schema 无持久化引用计数表，领域引用计数由 M4 Stack/Config/Secret 服务承接；标签剥离 `StripReservedLabels`/`IsReservedObjectLabel`（及 `IsReservedLabel`/`StripReservedNested`/`StripReservedJSON`）支持命名空间根、任意位置不可见字符与 JSON 转义键规范化、大小写折叠及任意 typed map/slice/array 递归剥离（保持类型/不修改输入），归属只读 `object_ownership`。
- 审计与组合根：写操作业务变更与 #66 `audit.Writer.AppendTx` 同事务（失败回滚），拒绝在事务外同步写入（避免 SQLite 单连接重入死锁）；`app.NewWithStore` 以同一 `audit.Writer`/`audit.Sink` 注入 `identity`、`authzengine`、`internal/authzadmin` 与网关 `audit.Sink`，并将同一 `identity.Service` 作为 `TeamAPIKeyRevoker` 注入 `authzadmin`（共享 Writer.Commit 计成功）；`internal/authzengine` 补充字面量对象种类路径的 `extractObjectIdentity` 识别。
**核心账户与平台资源 API 覆盖与回归（#64 已落地）**：#64 对照[功能-页面-API 对齐矩阵](./feature-page-api-matrix.md)与 M2 issue 清单盘点核心资源，确认 AUTH-01..AUTH-12 中 M2 范围内已有路由（认证/会话、TOTP/MFA、个人资料/头像、用户管理、团队/成员、角色、访问面、环境授权边/例外/标签、对象归属/共享、API Key、设置、审计查询与版本）均由 #49/#51/#52/#53/#57/#58/#59/#63/#66/#68/#70 落地，并全部纳入本轮契约与回归测试；本 issue 未新增或重命名任何公开路由，公开 OpenAPI 操作数保持 81、注册路由总数保持 111（含 #55 的 17 条认证与个人中心页面路由）。**环境边界决策**：矩阵 ENV-02 明确把 `GET /environments`、`GET /environments/{envId}` 及环境 CRUD/连接模式/健康探测归入 M3（#71），ENV-03 安全策略归入 #72；因此 #64 不注册环境 CRUD 或环境只读端点，避免与 #71 冲突；本 issue 覆盖的环境范围 M2 核心能力仅包含已落地的授权边/例外/标签与对象归属共享路由（`/api/v1/environments/{envId}/...`）。**发现并修复**：(1) `app.NewWithStore` 未通过 `server.WithAuditService` 注入 `internal/audit.Service`，生产组合根下 AUD-01 JSON API 与 `/audit-logs` 页面不可用（未注入的 API 处理器可能 panic/500）；现按配置选择审计游标签名器（密钥环含 cursor 主用密钥时使用密钥环，否则使用进程内临时 32 字节密钥），将同一 `audit.Service` 同时注入 JSON API 与 `/audit-logs` 页面，并修正未注入或显式 nil 审计服务时 AUD-01 五个 API 处理器统一 fail-closed 503（不 panic、不返回 404）。(2) `POST /api/v1/users` 的 201 响应实际返回强 ETag，但契约未声明该响应头；已在 `users_contract.go` 补充 `ETag` 响应头声明并重新生成 `docs/openapi/openapi-v1.json`（非破坏性文档/契约补齐）。**契约与集成测试**：新增 `internal/api/core_contract_test.go`（真实 identity/settings/authzadmin/authzengine/audit 服务 + 真实网关中间件，SQLite 与 `CONTAINIX_TEST_POSTGRES_DSN` PostgreSQL 独立 schema 双方言）使用 `internal/contract` 最小校验器对实际 handler 响应逐项对照生成的 OpenAPI：覆盖成功与错误家族 400/401/403/404/409/412/415/422/429/500/503（428/413 已由对应领域测试覆盖）、偏移/游标分页、过滤/排序、游标绑定失效 `400 INVALID_CURSOR`、ETag/If-Match 412/428/409、标签原子批量授权、API Key 一次性明文与吊销、认证/授权/审计真相（含 429 不写审计、审计详情不泄露密钥）、未注入服务 fail-closed；`internal/app/core_api_test.go` 验证生产组合根下 JSON API 与 `/admin/settings` 页面共用 `settings.Service`、审计 API 与 `/audit-logs` 页面共用同一 `audit.Service` 且游标可跨页使用；`internal/app/audit_cursor_internal_test.go` 验证密钥环 cursor 主用密钥与进程内临时游标签名器的选择与降级。

### 8.5 `/api/v1/access-surface` 契约澄清（#43）

`GET /api/v1/access-surface` 与 `/api/v1/version` 由 #43 落地（元数据见 8.4）。访问面是当前作用域下对路由注册表的只读投影，不维护第二份条目清单：

- **作用域选择**：查询参数 `team_id`/`env_id` 互斥且均为 UUIDv7 单值；同时提供两者返回 `422 VALIDATION_ERROR`（`data.fields` 包含 `team_id`，`code=conflict`）；未提供参数时选择平台作用域，调用者无平台角色返回 `422 VALIDATION_ERROR`（字段 `team_id`，`code=required`）；未声明查询参数返回 `422 VALIDATION_ERROR`（字段为参数名，`code=unknown_parameter`）；非单值或非 UUIDv7 返回 `422 VALIDATION_ERROR`（字段 `team_id`/`env_id`，`code=invalid_format`）。服务端必须通过 `AuthzContext` 校验所选团队/环境可访问性，不可访问返回 `403 FORBIDDEN`（不泄露存在性），严禁参数扩权。
- **认证与同源**：已认证的会话/API Key 可调用（未认证 `401 UNAUTHENTICATED`；因同时接受 Bearer API Key 而携带 `WWW-Authenticate: Bearer realm="containix"`）。若请求携带 `Origin` 或 `Referer`，必须与期望源严格匹配；若携带 `Sec-Fetch-Site`，仅接受 `same-origin` 或 `none`；任一不满足返回 `403 CSRF_FAILED`。不输出任何 CORS 允许头；不带来源头的服务端自动化客户端可调用。
- **响应 `data` 格式**（字段始终出现；空集合输出 `[]` 而非 `null`）：

```json
{
  "scope": "platform",
  "team_id": null,
  "env_id": null,
  "allowed": ["api.access_surface.get", "api.version.get", "fragment.admin.settings.form.get", "page.admin.settings.get", "page.home"],
  "permissions": ["settings:read"],
  "menu": [
    { "id": "page.admin.settings.get", "method": "GET", "path": "/admin/settings", "module": "", "permission": "settings:read", "scope": "platform" },
    { "id": "page.home", "method": "GET", "path": "/", "module": "", "permission": "", "scope": "none" }
  ]
}
```

  - `scope`：`platform`/`team`/`environment`；`team_id`/`env_id` 仅在对应选择时非 `null`。
  - `permissions`：该作用域有效权限表达式按字典序去重（可含 `*`）。
  - `allowed`：按路由 `id` 排序的可访问路由 `id` 列表；仅来自注册表 `surface ∈ {page, fragment, api, sse, ws}`，排除 `machine`/`internal`/`probe` 与静态资源；模块门控关闭/不可读（fail-closed）的条目省略；非空 `permission` 必须被 `permissions` 精确包含（或 `permissions` 含 `*`）；`auth` 必须与生效认证方式相容（API Key 主体不返回仅限会话的页面/片段路由）；`scope` 过滤：平台作用域排除 `team`，团队作用域排除 `platform`，环境作用域仅包含 `environment`/`object`/`self`/`none`。无消费方的条目不登记。
  - `menu`：上述过滤后 `surface=page` 且 `method=GET` 的页面项，按 `id` 排序，字段为 `id`/`method`/`path`/`module`/`permission`/`scope`（空字符串保留字段）。
- **权限/依赖边界**：访问面过滤逻辑提取为可复用 service `internal/accesssurface.Service.Resolve`（Web 与 API 共用，不困在 HTTP handler）；service 读取同一注册表 + 当前 `AuthzContext` + 模块门控；授权引擎/模块门控默认未注入时 fail-closed（选择团队/环境返回 403、平台默认返回 422 `team_id required`），实际判定由 #57/#58 注入；拒绝按路由 `audit=["denial"]` 记录内部审计。#58 已落地 `internal/authzengine` 实现 `httpx.Authorizer.AccessSurface`：按当前数据库事实校验平台/团队/环境作用域，不可访问或不存在统一返回 `ScopeAllowed=false`（403，不泄露存在性），有效权限按字典序去重排序、含 `*` 时仅返回 `["*"]`，环境作用域按通道范围级别过滤可用动作；未新增或变更 API 路由/元数据，`docs/openapi/openapi-v1.json` 无需变更。

## 9. 测试落点与下游承接

#33 只交付文档与规范，不新增运行时代码或测试；下游实现 issue 必须将下列断言纳入 `mise run test`/`mise run verify`（或对应 `IT`/`E2E`）：

| 范围 | 必测断言 | 承接 |
| --- | --- | --- |
| 外壳/错误码 | 成功/失败外壳字段与顺序约束；`request_id`/`X-Request-Id` 一致；错误码全集与状态映射表；404 防枚举统一响应；401 不泄露凭据原因且仅 Bearer API/机器端点发送 `WWW-Authenticate: Bearer realm="containix"`（SSE/Cookie 页面/片段不发），`/metrics` 与 `/debug/pprof/*` 的 `ops_token` 认证失败按 §3.7 返回纯文本 `401` + `WWW-Authenticate: Bearer realm="containix"`（不套 JSON 外壳）；`data.fields` 校验格式/排序/上限；未知字段/查询参数 422；非清理端点非法 JSON 400 与 `/audit/cleanup` 422 兼容；SCIM ListResponse（`startIndex`/`count`/`filter`/`sortBy`/`sortOrder`/`attributes`）、无效 filter 的 SCIM 400 错误体与 RFC 7644 Error 例外 | #39/#62 |
| 分页/过滤/排序/字段 | `limit` 越界 422；offset 边界 `offset+limit<=10000`；`total`/`has_more`；cursor HMAC 签名/篡改/过期/主体/授权范围/`operationId`/过滤/排序/limit 不匹配均 400 `INVALID_CURSOR`；每页重新授权；SCIM 列表豁免第 4 节并声明 `x-containix-pagination: "scim"`；排序 tiebreaker；未知过滤/排序/字段 422；`fields` 始终含 `id` | #62 |
| 幂等/并发/批量 | `Idempotency-Key` 首次 202 + `Location`、重放 `202` + 同一 `Location` + `Idempotent-Replayed: true` 不重复任务/事件/审计；JCS 规范化指纹黄金向量（方法/路径模板/路径参数/排序查询/体；排除传输头与主体等）、`tasks.idempotency_key=idem:v1:<key_hash>`、`tasks.payload._containix_idempotency` 持久化、worker 忽略 `_containix_*` 保留键、唯一冲突后比较持久化指纹再重放或 409 `IDEMPOTENCY_KEY_REUSED`、缺失/损坏元数据 409、非法格式 422、稳定主体（`users.id`/`api_keys.id` 而非会话 ID/token）隔离；ETag 强标签、缺失 428、不匹配/弱/`*`/多值/非法 412、`version_required` 不匹配 409 `VERSION_CONFLICT` 例外；`system_settings` 缺失 428；批量预检整批 404/422/403 不执行；原子批回滚；尽力批部分失败 `BATCH_PARTIAL_FAILURE` 与逐项结果 | #39/#43/#62/#47 |
| 路由元数据/中间件 | `RouteMeta.Validate()` 覆盖全部枚举/组合/重复/非法路径；全部注册路由元数据完整；页面/片段/API/机器/内部/探针全登记（探针含固定 `probe.*` id/operation_id、`ops_token` 与唯一 `/debug/pprof/` 固定前缀模板；RouteMeta 拒绝其他尾斜杠/catch-all 模板，pprof 单一前缀 RouteMeta 的 handler 分发固定子路径并校验命名 profile 白名单、未知 profile 404）；`ops_token` 仅允许固定探针路由且未配置令牌/禁用 404、认证失败纯文本 401 + `WWW-Authenticate`；注册表与 OpenAPI 操作双向一致（探针不进入公开 OpenAPI）；元数据扩展与注册表一致；中间件顺序（模块关闭认证前 404 同未知路由、混合凭据 401、CSRF 403、限流先于/后于认证的 429、授权 403/404）；`/access-surface` 互斥作用域 422（字段 `team_id`，`code=required`/`conflict`）与同源校验 | #43/#57/#58/#60 |
| OpenAPI 生成/门禁 | 生成物确定性（重复生成字节一致）；`mise run openapi-check` 在漂移/非法 OpenAPI/缺路由/多余路由/安全与元数据不一致时失败；无响应体状态码（101/204/304、HEAD）豁免 content 校验；通用 400 响应组件存在；SCIM 错误响应引用 RFC 7644 Error schema 并豁免 `ErrorEnvelope`；`openapi-check` 纳入 `verify` 与 CI；响应契约测试覆盖每个错误家族与代表性端点；ENV/矩阵错误码（`GIT_SOURCE_DEFERRED`、`RBAC_DANGEROUS_RULES`、`AGENT_UPGRADE_INCOMPATIBLE`、`NODE_FILE_TOO_LARGE`、`OPERATION_NOT_ALLOWED`、`FEATURE_DISABLED`、`HELM_AGENT_MODE_UNSUPPORTED` 等）在触发路径断言 | #62/#43/#47 |
| htmx 页面/片段 | 422 使用 `hx-status:422` 交换到错误容器且保持 422 状态、非 JSON；`<hx-partial>` 纯片段不主交换；服务端**非 2xx 响应不得携带 `HX-Trigger`**（htmx 4.0.2 实际在 finally 处理存在的 `HX-Trigger`，仅 3xx 不处理头）；`HX-Redirect`/`HX-Location` 仅 2xx（401 登录跳转例外）且目标同源相对路径；401 htmx 片段跳转登录（携带 `HX-Redirect`）；非 htmx 表单 303 PRG；整页/片段按 `HX-Request-Type: full|partial` 区分（`HX-Request` 仅判断 htmx），`full`/缺失/未知按整页；422/401 及双表示响应带 `Vary: HX-Request, HX-Request-Type`（使用 `HX-Boosted` 等时追加）；CSP/安全头与 `no-store` | #34/#45/#150/#151 |
| 共用 service 边界 | 页面/片段/API 共用 service/授权/审计路径；handler 包无 SQL/存储驱动/授权复制；校验错误在 API 与片段一致字段集合；`/api/v1/version` 匿名外壳响应 | #43/#60/#62 |

- 实现顺序与依赖：#38 配置/组合根承载中间件装配；#39 提供 UUIDv7/UTC 毫秒/错误类型/字段错误/信封原语；#43 已落地 `internal/httpx` 的 `RouteMeta`/`Registry`/固定网关顺序、探针/首页/版本/访问面注册与 `/api/v1/version` 外壳迁移及 `/api/v1/access-surface`（#49 已落地本地认证与会话认证器、#50 已落地完整 CSRF/Origin 与 SSE/WS 握手校验、#52 已落地资料/改密/头像、#54 已落地 `internal/ratelimit` 两阶段限流并由 `server`/`app` 默认注入、#66 已落地审计持久化；#58 已落地 `internal/authzengine` 逐请求授权引擎并由 `server`/`app` 默认注入；未注入时认证/授权/模块门控/CSRF fail-closed，低层 `Registry` 未注入 `RateLimiter` 仅供单元/契约测试，生产组合根默认真实限流器，`WithRateLimiter(nil)`/typed nil 与 `WithGateServices` 中 typed-nil 接口启动 fail-closed，普通 nil 字段按未提供处理并默认注入）；#62 已落地 `internal/contract`、`tools/openapigen`、`tools/openapicheck`、`docs/openapi/openapi-v1.json`、`mise run openapi-generate|openapi-check`、CI/`verify` 接入、通用响应/错误/分页/批量契约组件与黄金/边界测试；#49/#54/#57/#58/#60 等按本文码表与响应约定实现领域错误。
- 文档同步：本文变更必须同步中英镜像、[ADR 0019](../adr/0019-api-contract-and-route-conventions.md)、[规格索引](./README.md)与受影响矩阵/安全基线/数据模型/架构；`mise run docs-check` 必须通过。

## 10. 未决、边界与风险

- 本文状态为草案（待评审）；评审通过前不得标记为已采纳或已实现。评审需确认：错误码覆盖与命名、分页/字段选择细节、幂等键指纹规范化/JCS 黄金向量与 `tasks.payload._containix_idempotency` 保留成员、游标签名密钥配置（#36/#38 汇总变量）、ETag 计算与并发事务实现、OpenAPI 扩展字段名及 SCIM 分页/错误体例外。
- `GET /api/v1/version` 与 `GET /api/v1/access-surface` 已由 #43 登记元数据、由 #62 登记契约描述符并生成 `docs/openapi/openapi-v1.json`；下游新增 API/SSE/WS/machine 路由必须按 §7.1 同步注册描述符，否则 `openapi-check` 失败。
- OpenAPI 3.2.1 为 2026-09-10 发布的较新规范；部分第三方工具可能只支持 3.1/3.0，因此门禁采用纯 Go 自实现检查器，不以外部 linter 作为唯一校验；#62 的最小响应校验器覆盖必填字段/类型/枚举/错误码/头，未实现完整 JSON Schema 关键字全集（如 `oneOf`/`not`），复杂 DTO 由检查器与单元测试补充断言。
- ETag 计算成本与一致性依赖各领域 service 在事务内基于持久化状态求值；若个别资源无法安全计算强 ETag，必须在端点 OpenAPI 与本文评审中显式改为 `concurrency=none` 并记录理由，不得伪称并发保护。
- 事件/审计名与路由 `audit` token 的映射已由 #66 定稿于 `internal/audit` 与[安全基线 §11.1](./security-baseline.md)（`success`→`authorization.access_granted`、`denial`→`authorization.denied`、`auth`→`auth.authentication.failed`）；若后续调整元数据 token，必须同步本文与 ADR 0019 并更新测试。
- htmx 4.0.2 的 `hx-status:422`、`HX-Redirect` 在 401 上的行为、纯 `<hx-partial>` 响应及 `HX-Request-Type` 整页/片段语义需由 #34/#45 在真实浏览器中验证；`HX-Trigger` 在所有响应 finally 处理（仅 3xx 不处理响应头）与 `HX-Request-Type`/`HX-*` 提取逻辑已按 4.0.2 源码核对。若发现版本差异，以升级/锁定 htmx 版本或补充 ADR 解决，不静默偏离本文约定。
- 矩阵中旧表述（如 K8S-01 模块关闭 403 `FEATURE_DISABLED`、FILE-01 `node_required`）已在相应条目同步为与 ADR 0017/本文一致；未逐项复核的下游领域错误细节由对应实现 issue 在 OpenAPI schema/`data` 中补充并经本文评审。

## 11. 来源

- OpenAPI Specification v3.2.1（2026-09-10 发布，2026-12-25 查阅）：[https://spec.openapis.org/oas/v3.2.1.html](https://spec.openapis.org/oas/v3.2.1.html)。依据：OpenAPI Object 与 `jsonSchemaDialect`（§4.1）、Operation Object/`operationId`（§4.10）、Media Type Object/`itemSchema` 与 `text/event-stream` SSE 约定（§4.14.3、§4.14.4）、Responses Object（§4.16）、Schema Object 基于 JSON Schema Draft 2020-12（§4.24）、Specification Extensions `x-`（§5）。
- OpenAPI 3.2 当前 schema/方言迭代（2026-12-25 查阅）：[https://spec.openapis.org/oas/](https://spec.openapis.org/oas/)，方言固定为 `https://spec.openapis.org/oas/3.2/dialect/2026-02-26`（结构参考 schema `https://spec.openapis.org/oas/3.2/schema/2026-11-12`）。
- htmx 4.0.2 文档（2026-12-25 查阅）：
  - 文档与响应码处理、`hx-status`、`<hx-partial>`、请求/响应头、`Vary: HX-Request, HX-Request-Type`：[https://four.htmx.org/docs](https://four.htmx.org/docs)（及 Markdown 版 `https://four.htmx.org/docs.md`）
  - `HX-Trigger`：[https://four.htmx.org/reference/headers/HX-Trigger](https://four.htmx.org/reference/headers/HX-Trigger)
  - `HX-Redirect`：[https://four.htmx.org/reference/headers/HX-Redirect](https://four.htmx.org/reference/headers/HX-Redirect)
  - `hx-status`：[https://four.htmx.org/reference/attributes/hx-status](https://four.htmx.org/reference/attributes/hx-status)
  - `hx-partial`/`<hx-partial>`：[https://four.htmx.org/docs#partials-hx-partial](https://four.htmx.org/docs#partials-hx-partial)
  - 版本核对：`htmx.org@4.0.2` 资源与 `dist/htmx.js` 源码（2026-12-25 查阅：`#extractHxHeaders` 对所有响应提取 `HX-*`；`#handleHeadersAndMaybeReturnEarly` 在状态处理前执行 `HX-Redirect`；`HX-Trigger` 在 `finally` 块只要存在即处理，4xx/5xx 与提前返回同样执行；仅 `3xx` 响应头不处理，官方文档建议在 2xx 上使用）。
- RFC 9110 HTTP Semantics：[https://www.rfc-editor.org/rfc/rfc9110.html](https://www.rfc-editor.org/rfc/rfc9110.html)（方法、状态码、ETag/If-Match、Retry-After、WWW-Authenticate、Allow）。
- RFC 9111 HTTP Caching：[https://www.rfc-editor.org/rfc/rfc9111.html](https://www.rfc-editor.org/rfc/rfc9111.html)（`no-store` 与缓存语义）。
- RFC 9745 The Deprecation HTTP Response Header Field（2025-03）：[https://www.rfc-editor.org/rfc/rfc9745.html](https://www.rfc-editor.org/rfc/rfc9745.html)；RFC 8594 The Sunset HTTP Header Field（2019-05）：[https://www.rfc-editor.org/rfc/rfc8594.html](https://www.rfc-editor.org/rfc/rfc8594.html)。
- RFC 9457 Problem Details for HTTP APIs（已评估并否决作为外壳）：[https://www.rfc-editor.org/rfc/rfc9457.html](https://www.rfc-editor.org/rfc/rfc9457.html)。
- RFC 8259 JSON：[https://www.rfc-editor.org/rfc/rfc8259.html](https://www.rfc-editor.org/rfc/rfc8259.html)；RFC 8785 JSON Canonicalization Scheme（JCS，2020-06，2026-12-25 查阅）：[https://www.rfc-editor.org/rfc/rfc8785.html](https://www.rfc-editor.org/rfc/rfc8785.html)；RFC 7643/7644 SCIM：[https://www.rfc-editor.org/rfc/rfc7643.html](https://www.rfc-editor.org/rfc/rfc7643.html) · [https://www.rfc-editor.org/rfc/rfc7644.html](https://www.rfc-editor.org/rfc/rfc7644.html)。
- WHATWG HTML Server-Sent Events（`text/event-stream` 解析）：[https://html.spec.whatwg.org/multipage/server-sent-events.html](https://html.spec.whatwg.org/multipage/server-sent-events.html)。
- Go 1.27.5 `net/http`（`ServeMux` 路由模式）：[https://pkg.go.dev/net/http@go1.27.5#ServeMux](https://pkg.go.dev/net/http@go1.27.5#ServeMux)。

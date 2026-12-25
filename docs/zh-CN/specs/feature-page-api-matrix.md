# 功能-页面-API 对齐矩阵（草案）

[English](../../en/specs/feature-page-api-matrix.md)

> 状态：**草案，待评审**（issue #29）。本文不表示任何能力已实现或已评审通过。
>
> 范围：以旧实现（Rust 版）`SPEC` v0.10.0 与 `KNOWN_LIMITATIONS` v0.10.0 为输入，逐项列出 v0.1.0 目标能力面、页面/路由、API 资源与权限、验收方式，以及 API/API Key 保留项、旧兼容字段与延期/移出项处置。
>
> 来源快照：旧实现（Rust 版）私有仓库的审阅快照（具体仓库位置与提交标识仅保存在评审归档，按[发布脱敏口径](../dev/release.md)不写入公开文档），在本次工作树以浅克隆查阅：`.tmp/containix-rust-old/`（不入库，仅作审阅输入）。依据文件：`docs/SPEC.md`（声明版本 v0.10.0，更新 2026-11-23）、`docs/KNOWN_LIMITATIONS.md`（同版本/日期）、`docs/specs/01..28`、`contract/openapi-3.0.3.json`（366 path+method、244 条路径）、`crates/http/src/routes/access_surface.rs`、`crates/authz/src/catalog.rs`、`crates/http/src/settings.rs`。
>
> 关系：产品范围见[产品规格](../spec.md)，非功能决策见[非功能能力决策表](./non-functional-decisions.md)与 [ADR](../adr/README.md)，测试分层见[测试](../dev/testing.md)，人工界面验收见[人工界面验收清单](../dev/manual-ui-checklist.md)。具体 OpenAPI 契约、错误外壳与路由元数据由 #33/#43 定稿；权限目录、认证细节、break-glass、API Key 格式与限流档位已由 #32 形成草案（见[安全基线](./security-baseline.md)与 [ADR 0016–0018](../adr/README.md)，待评审）；schema 已由 #31 定稿（见[数据模型](../data-model.md)）；本文只固定功能面映射与处置，不替代这些文档。
>
> 约定：页面路由写完整规范路径，不带 locale 前缀；本地化前缀/切换方式由 Web 工程规范（#34/#45）决定。API 路径统一省略 `/api/v1` 前缀后**完整书写**，不省略资源段、环境前缀或对象段（例：`/environments/{envId}/files/content`，而非 `/files/content`）；SSE 事件流同样位于 `/api/v1/events/stream`（表中按本约定写作 `/events/stream`）。非 `/api/v1` 路由（`/health`、`/ready`、`/metrics`、`/internal/...`）写完整根路径。权限表达式沿用旧实现 `resource:action` 命名；目录、动作集与 6 个内置模板已由 #32 形成草案（见[安全基线](./security-baseline.md)第 5 节与 ADR 0017），由 #57 实现静态校验。

## 1. 图例与验收方式

| 代码 | 含义 | 对应任务/依赖 |
| --- | --- | --- |
| `U` | 单元/规格测试：领域规则、校验、状态机、授权黄金矩阵 | `mise run test` |
| `DB` | 双方言存储测试：SQLite 临时文件库 + PostgreSQL | `mise run test`；依赖 #40/#47 |
| `IT` | 集成测试：假 Docker daemon、假 K8s apiserver、假 Helm/IdP、真实 Server↔Agent | #47/#81 |
| `E2E` | 关键浏览器流程（chromedp） | `mise run test-e2e`；依赖 #47/#151 |
| `UI` | OpenChamber Web 人工验收与截图 | [人工界面验收清单](../dev/manual-ui-checklist.md) |
| `C` | 契约/文档/路由注册表校验 | `mise run docs-check`、路由注册表测试（#33/#43） |

处置列记号：`目标` = v0.1.0 目标能力（括号内为承接 milestone）；`保留` = 明确保留的旧能力/API/API Key 项；`兼容` = 旧兼容字段或行为；`延期` = 不在 v0.1.0；`移出` = 明确不做；`改版` = 因新架构 ADR 改变旧行为。

## 2. 功能面矩阵

### 2.1 认证、用户、团队、角色与 RBAC

| ID | 能力 | 页面 / 路由（Web） | API 资源与路径（`/api/v1` 省略） | 权限 / 门控 | 验收 | 处置 |
| --- | --- | --- | --- | --- | --- | --- |
| AUTH-01 | 注册、本地登录、会话、登出、单会话策略 | `/login`、`/register` | `POST /auth/register`、`POST /auth/login`、`GET /auth/me`、`POST /auth/verify-mfa`、`POST /auth/logout`、`POST /auth/logout-all`（登出路由由 #32 定稿）；不再提供 `POST /auth/refresh` 与 JWT | 登录/注册公开；其余需已认证；首用户引导；`security.registration_enabled`、`security.single_session`；CSRF/Origin 校验；不透明 Cookie 会话默认绝对 12h/空闲 60m、会话代际与吊销见 ADR 0016 与[安全基线](./security-baseline.md) | `U` `DB` `IT` `E2E` `UI` | 目标（M2）；改版：服务端不透明会话替代旧 JWT/refresh（ADR 0004/0016） |
| AUTH-02 | TOTP 双因素、预认证与管理员重置 | `/totp`、`/profile/totp` | `POST /totp/setup`、`POST /totp/verify`、`POST /totp/enable`、`POST /totp/disable`、`DELETE /users/{id}/totp`；登录预认证 `POST /auth/verify-mfa` | 自助端已认证；管理员解绑需 `user:update`；`security.otp_enabled`；pre-auth 一次性消费（TTL 5 分钟、最多 5 次）；TOTP HMAC-SHA1/6 位/30s/±1 步与重放拒绝见 ADR 0016 | `U` `DB` `IT` `E2E` `UI` | 目标（M2） |
| AUTH-03 | 个人资料、密码、头像 | `/profile` | `PATCH /profile`（当前资料读取复用 `GET /auth/me`）、`POST /profile/password`、`POST /profile/avatar`、`DELETE /profile/avatar`、`GET /files/avatars/{name}` | 自助资料已认证；头像读取需已认证；密码策略（Argon2id 参数/长度）与头像上传限制按 #32（见[安全基线](./security-baseline.md)第 3/7 节） | `U` `IT` `E2E` `UI` | 目标（M2） |
| AUTH-04 | 管理后台用户管理：列表、详情、启停、重置密码、角色/团队分配 | `/admin/users`、`/admin/users/{id}` | `GET /users`、`POST /users`、`GET /users/{id}`、`PATCH /users/{id}`、`DELETE /users/{id}`、`POST /users/{id}/enable`、`POST /users/{id}/disable`、`POST /users/{id}/reset-password`、`POST /users/{id}/roles`、`DELETE /users/{id}/roles/{roleId}`、`GET /users/{id}/teams` | `user:list` `user:read` `user:create` `user:update` `user:delete`；角色分配防提权；不得停用/降级最后一个平台管理员 | `U` `DB` `IT` `E2E` `UI` | 目标（M2） |
| AUTH-05 | 团队与成员、团队角色 | `/admin/teams`、`/admin/teams/{id}` | `GET /teams`、`POST /teams`、`GET /teams/{id}`、`PATCH /teams/{id}`、`DELETE /teams/{id}`、`POST /teams/{id}/members`、`PATCH /teams/{id}/members/{userId}`、`DELETE /teams/{id}/members/{userId}` | `team:list` `team:read` `team:create` `team:update` `team:delete`；团队级成员治理 `membership:manage`；不得移除最后一个团队 owner | `U` `DB` `IT` `E2E` `UI` | 目标（M2） |
| AUTH-06 | 权限目录、角色模板、访问面 | 无独立页面；`/admin/teams/{id}` 角色选择、全部页面的侧边栏/菜单按访问面显隐 | `GET /roles`；`GET /access-surface` | `role:list`；`/access-surface` 需已认证，返回当前作用域可访问页面与有效权限；6 个内置模板（`platform_admin`/`platform_operator`/`platform_viewer`/`team_owner`/`team_operator`/`team_viewer`）与 `*` 唯一属于 `platform_admin`、目录与防提权见[安全基线](./security-baseline.md)第 5 节与 ADR 0017；防提权校验 | `U` `C` `E2E` `UI` | 目标（M2）；动作集/模板已由 #32 形成草案，由 #57 实现校验 |
| AUTH-07 | 环境授权边、标签批量授权、限时例外 | `/environments/{envId}/access` | `GET /environments/{envId}/grants`、`POST /environments/{envId}/grants`、`POST /environments/{envId}/grants/batch`、`DELETE /environments/{envId}/grants/{grantId}`、`GET /environments/{envId}/exceptions`、`POST /environments/{envId}/exceptions`、`DELETE /environments/{envId}/exceptions/{id}` | 读走环境可见性；写 `environment:manage`（平台专属）；例外必须有到期时间与理由；授权级别 `environment:read` < `use` < `manage`；团队通道按团队分别求值、不得并集；范围层 403 / 对象层 404（ADR 0017） | `U` `DB` `IT` `UI` | 目标（M2） |
| AUTH-08 | 对象归属、认领、共享引用与对账 | 无独立页；`/environments/{envId}/containers` 等 Docker/Stack 资源详情抽屉的对象访问卡片 | `POST /docker/{envId}/objects/{kind}/{objectId}/claim`、`GET /docker/{envId}/objects/{kind}/{objectId}/shares`、`POST /docker/{envId}/objects/{kind}/{objectId}/shares`、`DELETE /docker/{envId}/objects/{kind}/{objectId}/shares/{shareId}`；worker 对账任务 | `environment:claim`（平台专属）；共享按资源：`container:share`、`image:share`、`volume:share`、`network:share`、`config:share`、`secret:share`（六类均入静态目录；`config:share`/`secret:share` 仅平台通道角色可持有，无独立审批表）；共享仅授予引用权；服务端剥离 `containix.*` 与 `com.docker.compose.*` 标签；归属行是唯一事实源（ADR 0017 与[安全基线](./security-baseline.md)第 5.3/5.4 节） | `U` `DB` `IT` `E2E` `UI` | 目标（M2/M4）；对账三类漂移，撤回不强制拆除既有引用 |
| AUTH-09 | API Key：个人密钥与团队密钥 | `/profile` 安全页签；`/admin/teams/{id}` 团队密钥区（按 `membership:manage` 显隐） | `GET /apikeys`、`POST /apikeys`、`DELETE /apikeys/{id}`；密钥管理只允许用户会话 | 个人密钥继承持有人实时权限，`permissions` 空=不收窄、非空为上限；团队密钥仅团队通道、权限不得超过签发人且不得含平台级动作或 `*`；Bearer `cnx_` 格式、默认 90 天/最长 365 天、停用/移出团队即时失效；只存 12 字符前缀与 SHA-256 哈希，明文仅在创建响应返回一次（ADR 0016 与[安全基线](./security-baseline.md)第 4 节） | `U` `DB` `IT` `E2E` `UI` | 保留（API/API Key 核心保留项，M2） |
| AUTH-10 | 系统设置、公开设置与 `modules.*` 门控 | `/admin/settings`（通用/安全/Agent/模块/审计/品牌/登录） | `GET /settings`、`PATCH /settings`、`GET /settings/public`、`POST /settings/logo`、`DELETE /settings/logo`、`POST /settings/login-background`、`DELETE /settings/login-background` | 读 `settings:read`、写 `settings:update`；`/settings/public` 匿名白名单固定 6 字段：`system_name`、`logo_url`、`default_locale`、`registration_enabled`、`theme`、`login`（其中 `registration_enabled` 保留为顶层布尔；不泄露 `modules`/`security`/`agent`/`updated_by`/`logo_path`/`login.background_path`）；`modules.*` 是唯一运营门控，读设置失败 fail-closed | `U` `DB` `IT` `E2E` `UI` | 目标（M2/M6）；`modules.*` 保留，旧 `settings.notifications`/`settings.branding` 分类访问面不保留；`theme`/`login` 为旧实现已有字段，由 M6 承接实现 |
| AUTH-11 | 限流与安全基线 | 无页面 | 全部 `/api/v1` 路由适用；Web 表单 CSRF/Origin；break-glass 请求头见兼容表 | 认证/凭据类端点独立限流档；超限 `429 RATE_LIMIT_EXCEEDED` + `Retry-After`；探针、SSE/WS、日志流与内部转发不计入；计数范围按[非功能能力决策表](./non-functional-decisions.md)与 ADR 0012（按副本本地、认证/凭据独立档、探针/SSE/WS/日志流/内部转发豁免），档位数值由 #32 复核保持默认（认证 IP 20/min 突发 20、账号 10/min 突发 10、API 300/min 突发 60、工具 10/min 突发 10，见[安全基线](./security-baseline.md)第 9 节） | `U` `IT` `C` | 目标（M1/M2）；按副本本地内存令牌桶（ADR 0012 已决策） |
| AUTH-12 | 文件存储、品牌/头像读取与共享存储约束 | `/admin/settings`（品牌/登录区块）、`/profile`（头像）、`/login`（公开品牌） | `GET /files/branding/{name}`（公开）、`GET /files/avatars/{name}`（已认证）；`/ready` 写探测 | 写入复用 `settings:update` 或本人资料；多副本 `STORAGE_DIR` 必须指向所有副本可见的非默认共享卷；仅对**可检测**的错配（如配置了内部转发面仍使用默认 `<DATA_DIR>/storage`）启动 fail-closed，其余共享性依赖运维提供共享卷与 `/ready` 写探测 | `U` `IT` `UI` | 目标（M2/M6）；架构约束见第 5 节与 ADR 0014 |

### 2.2 环境、节点、Agent 与事件

| ID | 能力 | 页面 / 路由（Web） | API 资源与路径（`/api/v1` 省略） | 权限 / 门控 | 验收 | 处置 |
| --- | --- | --- | --- | --- | --- | --- |
| ENV-01 | 跨环境概览与单环境概览 | `/` 仪表盘、`/environments/{envId}` 概览 | `GET /overview`、`GET /environments/{envId}/overview` | 已认证；按可见环境过滤；容器数未知与已知 `0` 区分；不引入服务端缓存/轮询 | `U` `DB` `IT` `E2E` `UI` | 目标（M3） |
| ENV-02 | 环境 CRUD、三种连接模式、激活、连通性测试 | `/environments`、`/environments/{envId}`；创建/编辑/删除对话框；环境切换 | `GET /environments`、`POST /environments`、`GET /environments/{envId}`、`PATCH /environments/{envId}`、`DELETE /environments/{envId}`、`POST /environments/{envId}/activate`、`POST /environments/{envId}/test` | `environment:list` `read` `create` `update` `delete`；可见性按授权边；连接模式 `agent`/`socket`/`tcp`；端点校验 422 带字段原因 | `U` `DB` `IT` `E2E` `UI` | 目标（M3） |
| ENV-03 | 环境标签与环境安全策略 | `/environments/{envId}` 安全策略区块 | `GET /environments/{envId}/tags`、`PUT /environments/{envId}/tags`、`GET /environments/{envId}/security-policy`、`PUT /environments/{envId}/security-policy` | 读 `environment:read`、写 `environment:update`；七个正向 `allow_*` 默认全放行，只约束新动作；拒绝 403 `OPERATION_NOT_ALLOWED` 带 `data.restriction`；`allow_node_file_write` 对平台管理员同样生效 | `U` `DB` `IT` `UI` | 目标（M3/M4）；`allow_devices` 见兼容字段处置 |
| ENV-04 | 入网凭据、部署命令与轮换 | `/environments/{envId}/nodes`（部署命令复制对话框） | `GET /environments/{envId}/deployment`、`POST /environments/{envId}/enrollment/rotate` | 平台 `node:manage` + 环境可见性预检；响应含明文 enrollment secret；轮换使旧凭据失效；不得向只读角色返回 join token | `U` `IT` `E2E` `UI` | 目标（M3） |
| ENV-05 | 环境节点/Agent 节点列表、能力、版本兼容、吊销 | `/environments/{envId}/nodes`（按环境模式/类型呈现 Agent 节点与 Swarm 节点视图） | `GET /environments/{envId}/nodes`、`GET /environments/{envId}/nodes/{nodeId}/capabilities`、`POST /environments/{envId}/nodes/{nodeId}/revoke` | `node:list` `node:read` `node:manage`；展示逐节点版本兼容、兼容窗口、版本分布、收敛度；吊销断隧道 | `U` `DB` `IT` `E2E` `UI` | 目标（M3）；兼容矩阵由 #35/#36 落 ADR |
| ENV-06 | 单一 SSE 事件流、活动中心、长任务进度 | `/` 活动中心；`/environments/{envId}/events` 环境事件页 | `GET /events/stream`（即全路径 `/api/v1/events/stream`；SSE，JSON 事件与 HTML 片段流）；同源 outbox 事件与 `activity` 主题 | 已认证；按环境可见性 + 对象归属过滤；断线按单调游标补拉，截断先发 `reset`；SSE/WS 授权按 ADR 0004 重新校验 | `U` `DB` `IT` `E2E` `UI` | 目标（M3/M4/M6）；事件总线、游标与 outbox 机制见 ADR 0009/0010 与[非功能能力决策表](./non-functional-decisions.md)，实现 #44 |
| ENV-07 | Docker daemon 事件流 | `/environments/{envId}/events`（环境事件/Docker 事件流） | `GET /docker/{envId}/events`（SSE） | `container:list`；订阅时可见性快照，按事件资源类型过滤；平台只读通道/break-glass 订阅写一条 allow 审计，不逐事件留痕；连接存活期间每 15s 心跳复核、最迟 30s 按数据库事实重新校验权限，失效先发 `reset`（`auth_changed`）并关闭（ADR 0010/0017 与[安全基线](./security-baseline.md)5.6） | `U` `IT` `E2E` `UI` | 目标（M4）；订阅快照与重连语义已与 #32 对齐 |
| ENV-08 | Agent 注册、隧道、心跳与能力上报 | 无独立页面（`/environments/{envId}/nodes` 部署对话框展示接入命令） | 机器端点：`POST /agent/register`、`GET /agent/tunnel`（二者由旧 SPEC 明确、旧 OpenAPI 未收录）、`GET /agent/compatibility`、`GET /agent/desired-state`、`POST /agent/upgrade-status`、`POST /agent/audit-logs`、`POST /agent/incompatibility-report` | 入网 join token 换节点级凭据；节点凭据绑定 `(node_id, environment_id)` 并可独立吊销；能力定期刷新；yamux 反向代理；协议 v1 细节 #35 | `U` `IT`（真实跨进程 #81） `C` | 目标（M3）；隧道协议与能力名以 #35 为准 |
| ENV-09 | 归属租约、副本心跳、内部转发与排空 | 无页面 | 内部转发与内部令牌；worker 租约/心跳/GC；内部导出 `POST /internal/scan/export`（根路径，不在 `/api/v1` 下） | 内部服务令牌；归属已变单次刷新重试；排空/退出释放在途连接；SQLite 需跨进程原语时 fail-closed | `U` `DB` `IT` | 目标（M1/M3）；决策见 ADR 0011 与[非功能能力决策表](./non-functional-decisions.md)，实现 #44/#78 |
| ENV-10 | Agent 代理策略过滤（纵深防御） | 无页面（Agent 本地反代执行） | 平台 API：无；Agent 反向代理拦截本地 Docker API：`POST /containers/create`、`POST /containers/{id}/exec`（含 `/vX.Y` 版本前缀归一，非 `/api/v1`） | 策略开关 `AGENT_EXEC_ALLOWLIST`、`AGENT_DENY_SHELL_METACHARS`、`AGENT_ALLOW_PRIVILEGED`、`AGENT_ALLOW_HOST_MOUNTS`、`AGENT_HOST_MOUNT_DENYLIST`、`AGENT_POLICY_MAX_BODY_BYTES`（默认 1 MiB，大于上限/读取失败 fail-closed）；默认拒绝 privileged 与默认宿主挂载 denylist（`/var/run/docker.sock`、`/run/docker.sock`、`/`）；命中返回 Docker 兼容 `403 {"message":...}` 并写本地结构化 WARN 日志；纵深防御而非安全边界 | `U`（Agent 策略规格/单测） `IT`（真实 Agent 反代） | 目标（M3/#76）；未覆盖缺口（`/build`、`CapAdd`、`PidMode`/`IpcMode`/`NetworkMode`/`UsernsMode=host`、`Devices`、exec `Privileged`、符号链接等价路径、service/volume/network 创建）保持旧边界，最终约束在服务端 RBAC |

### 2.3 Docker、Compose/Stack 与镜像扫描

| ID | 能力 | 页面 / 路由（Web） | API 资源与路径（`/api/v1` 省略） | 权限 / 门控 | 验收 | 处置 |
| --- | --- | --- | --- | --- | --- | --- |
| DKR-01 | 容器列表/详情/创建/更新（含标签/重命名）/启停/重启/终止/暂停/批量/清理 | `/environments/{envId}/containers` | `GET /docker/{envId}/containers`、`POST /docker/{envId}/containers`、`PATCH /docker/{envId}/containers/batch`、`POST /docker/{envId}/containers/prune`、`GET /docker/{envId}/containers/{id}`、`PATCH /docker/{envId}/containers/{id}`、`DELETE /docker/{envId}/containers/{id}`、`POST /docker/{envId}/containers/{id}/start`、`POST /docker/{envId}/containers/{id}/stop`、`POST /docker/{envId}/containers/{id}/restart`、`POST /docker/{envId}/containers/{id}/kill`、`POST /docker/{envId}/containers/{id}/pause`、`POST /docker/{envId}/containers/{id}/unpause` | `container:list` `read` `use` `create` `update` `delete`；批量含不可见对象整批 404；错误按 Docker 分类映射稳定错误码 | `U` `DB` `IT` `E2E` `UI` | 目标（M4） |
| DKR-02 | 容器日志、统计、exec/attach 终端 | `/environments/{envId}/containers`（详情抽屉日志/监控/终端岛） | `GET /docker/{envId}/containers/{id}/logs`、`GET /docker/{envId}/containers/{id}/stats`、`GET /docker/{envId}/containers/{id}/exec`（WS）；可选子协议 `containix.exec.binary.v1` | `container:logs`、`container:exec`；默认文本帧 + resize 控制帧；协商后二进制帧带流标识；未协商保持文本兼容 | `U` `IT`（WS 帧测试） `E2E` `UI` | 目标（M4）；帧协议兼容见第 4 节 |
| DKR-03 | 镜像列表、拉取、构建、打标、删除、清理与后台任务 | `/environments/{envId}/images` | `GET /docker/{envId}/images`、`DELETE /docker/{envId}/images`、`POST /docker/{envId}/images/pull`、`POST /docker/{envId}/images/build`、`GET /docker/{envId}/images/{id}`、`DELETE /docker/{envId}/images/{id}`、`POST /docker/{envId}/images/{id}/tag`、`DELETE /docker/{envId}/images/{id}/tag`、`POST /docker/{envId}/images/prune`、`POST /docker/{envId}/images/build-cache/prune`、`GET /docker/{envId}/images/tasks/{taskId}`、`POST /docker/{envId}/images/tasks/{taskId}/cancel` | `image:list` `read` `create` `update` `delete` `scan` `cancel`；拉取/构建入队返回任务快照，客户端断开不中止；构建上下文有请求体上限、只保留 `Step n/m` 进度 | `U` `DB` `IT` `E2E` `UI` | 目标（M4） |
| DKR-04 | 网络与卷资源（含卷文件浏览/读取） | `/environments/{envId}/networks`、`/environments/{envId}/volumes` | `GET /docker/{envId}/networks`、`POST /docker/{envId}/networks`、`GET /docker/{envId}/networks/{id}`、`DELETE /docker/{envId}/networks/{id}`、`POST /docker/{envId}/networks/{id}/connect`、`POST /docker/{envId}/networks/{id}/disconnect`、`POST /docker/{envId}/networks/prune`、`GET /docker/{envId}/volumes`、`POST /docker/{envId}/volumes`、`GET /docker/{envId}/volumes/{id}`、`DELETE /docker/{envId}/volumes/{id}`、`GET /docker/{envId}/volumes/{id}/browse`、`GET /docker/{envId}/volumes/{id}/file`、`POST /docker/{envId}/volumes/prune` | `network:list` `read` `create` `delete` `use`；`volume:list` `read` `create` `delete` `use`（两者无 `update`）；卷删除受策略 `allow_volume_delete` | `U` `IT` `UI` | 目标（M4） |
| DKR-05 | Swarm 节点、服务、Config、Secret | `/environments/{envId}/nodes`（Swarm 视图）、`/environments/{envId}/services`、`/environments/{envId}/configs`、`/environments/{envId}/secrets` | `GET /docker/{envId}/nodes`、`GET /docker/{envId}/nodes/{id}`、`PATCH /docker/{envId}/nodes/{id}`、`GET /docker/{envId}/services`、`POST /docker/{envId}/services`、`GET /docker/{envId}/services/{id}`、`PATCH /docker/{envId}/services/{id}`、`DELETE /docker/{envId}/services/{id}`、`POST /docker/{envId}/services/{id}/scale`、`GET /docker/{envId}/services/{id}/tasks`、`GET /docker/{envId}/services/{id}/logs`、`GET /docker/{envId}/services/{id}/compose`、`GET /docker/{envId}/configs`、`POST /docker/{envId}/configs`、`GET /docker/{envId}/configs/{id}`、`PATCH /docker/{envId}/configs/{id}`、`DELETE /docker/{envId}/configs/{id}`、`GET /docker/{envId}/secrets`、`POST /docker/{envId}/secrets`、`GET /docker/{envId}/secrets/{id}`、`PATCH /docker/{envId}/secrets/{id}`、`DELETE /docker/{envId}/secrets/{id}` | `node:list` `read` `update`；`service:list` `read` `create` `update` `delete` `logs`；`config:list` `read` `create` `update` `delete`；`secret:list` `create` `update` `delete`（无 `read`，响应不含值）；被引用 config/secret 删除返回 409 | `U` `DB` `IT` `UI` | 目标（M4）；支持 `replicated`/`global`/`replicated-job`/`global-job` 与 GPU `generic_resources` |
| DKR-06 | Compose 强类型模型、字段白名单、schema 与 docker run 转换 | `/environments/{envId}/compose/new`、`/environments/{envId}/stacks/new`、`/environments/{envId}/stacks/{id}/edit`（YAML 编辑器岛） | `GET /compose/schema`（只读三态能力矩阵） | 已认证并按环境范围授权；`extends`/`profiles` 显式 422；不支持字段 `unsupported_fields`；白名单外字段编辑器实时标注 | `U` `IT` `C` `UI` | 目标（M4）；白名单由 #97/#98 落规格 |
| DKR-07 | Stack CRUD、命名分域、模板与 Git 来源处置 | `/environments/{envId}/stacks`、`/environments/{envId}/stacks/new`、`/environments/{envId}/stacks/{id}`、`/environments/{envId}/stacks/{id}/edit`、`/environments/{envId}/compose`、`/environments/{envId}/compose/{id}`、`/environments/{envId}/compose/{id}/edit` | `GET /docker/{envId}/stacks`、`POST /docker/{envId}/stacks`、`GET /docker/{envId}/stacks/templates`、`GET /docker/{envId}/stacks/{id}`、`PATCH /docker/{envId}/stacks/{id}`、`DELETE /docker/{envId}/stacks/{id}` | `project:list` `read` `create` `update` `delete` `use`；唯一键 `(env_id, project_name)`；预定义模板 Nginx/WordPress+MySQL/Redis/PostgreSQL/RabbitMQ/Node.js；Git 来源写前 422 `GIT_SOURCE_DEFERRED`，无 Git UI 页签 | `U` `DB` `IT` `E2E` `UI` | 目标（M4）+ 延期（Git 拉取不实现；兼容字段见第 4 节） |
| DKR-08 | Standalone 部署 saga、端口占用、恢复；Swarm Stack 部署与生命周期、删除语义 | `/environments/{envId}/stacks/{id}`（部署进度）、`/environments/{envId}/stacks/{id}/edit` | `POST /docker/{envId}/stacks/{id}/redeploy`、`POST /docker/{envId}/stacks/{id}/start`、`POST /docker/{envId}/stacks/{id}/stop`、`GET /docker/{envId}/stacks/{id}/logs`、`DELETE /docker/{envId}/stacks/{id}` | `project:use`（生命周期/重部署）、`project:logs`；11 步 saga + 补偿 + journal；端口预占按堆栈对账；Swarm 映射 job/GPU；删除成功 200 才释放端口/归属/配额；失败保留记录并恢复状态；降级清理返回 409 | `U` `DB` `IT` `E2E` `UI` | 目标（M4）；删除降级语义保留 |
| SCAN-01 | 镜像漏洞扫描结果、触发、历史、队列与 worker | `/environments/{envId}/images`（镜像详情安全区块） | `GET /docker/{envId}/images/{id}/scan`、`POST /docker/{envId}/images/{id}/scan`（`scope=image\|missing\|expired\|all`）、`GET /docker/{envId}/images/{id}/scan/history`；镜像详情 `GET /docker/{envId}/images/{id}` 附扫描摘要 | `image:read` 读结果、`image:scan` 触发；`modules.image_scan` 默认关闭；`trivy-cli` 外部扫描器，`SCAN_BACKEND=none` 默认；扫描失败落 `status=failed` 不产出零漏洞；findings 保留最新成功 + 30 天；HA 经内部转发取镜像 | `U` `DB` `IT` `UI` | 目标（M4）；不覆盖 K8s/Helm，边界见第 5 节 |
| SCAN-02 | 扫描策略与部署阻断 | `/environments/{envId}/images`（阻断策略面板，先显示覆盖率） | `GET /environments/{envId}/scan-policy`、`PUT /environments/{envId}/scan-policy`、`DELETE /environments/{envId}/scan-policy`（返回覆盖率：fresh/stale/missing/failed） | `environment:read` 读、`environment:update` 写；策略默认关闭，字段 `block_severity`/`block_only_fixable`/`block_on_missing`；只约束新动作，接在配额之后；拒绝 403 `SCAN_POLICY_BLOCKED`（reason=severity/missing/stale/scan_unavailable），503 `SCAN_UNAVAILABLE`，507 `INSUFFICIENT_STORAGE`；策略变更强制审计 | `U` `IT` `UI` | 目标（M4）；管理员豁免与判定细节按 #105 定稿 |

### 2.4 Kubernetes 与 Helm

| ID | 能力 | 页面 / 路由（Web） | API 资源与路径（`/api/v1` 省略） | 权限 / 门控 | 验收 | 处置 |
| --- | --- | --- | --- | --- | --- | --- |
| K8S-01 | kubeconfig 录入、集群探测与数据面客户端、模块门控 | `/environments` 创建/编辑对话框、`/environments/{envId}` | 环境创建/更新字段：`POST /environments`、`PATCH /environments/{envId}`（kubeconfig/端点）；`GET /kubernetes/{envId}/watch` 复用数据面 | 环境写权限；`modules.kubernetes`（关闭 403 `FEATURE_DISABLED` 带 `data.module`，前端隐藏入口）；kubeconfig 拒绝 `exec`/`auth-provider`/`tokenFile` 与路径证书，只接受内联 `*-data` | `U` `DB` `IT` `C` `UI` | 目标（M5）；kubeconfig 安全边界保留 |
| K8S-02 | 命名空间、摘要与 watch | `/environments/{envId}/namespaces`、`/environments/{envId}/namespaces/{ns}` | `GET /kubernetes/{envId}/namespaces`、`POST /kubernetes/{envId}/namespaces`、`GET /kubernetes/{envId}/namespaces/{ns}`、`DELETE /kubernetes/{envId}/namespaces/{ns}`、`GET /kubernetes/{envId}/namespaces/{ns}/summary`、`GET /kubernetes/{envId}/watch` | `container:list` `read` `create` `delete`；保护 `kube-system`/`kube-public`/`kube-node-lease` | `U` `IT` `UI` | 目标（M5） |
| K8S-03 | Pod 列表、详情、日志、exec、删除 | `/environments/{envId}/pods`、`/environments/{envId}/namespaces/{ns}/pods` | `GET /kubernetes/{envId}/pods`、`GET /kubernetes/{envId}/namespaces/{ns}/pods`、`GET /kubernetes/{envId}/namespaces/{ns}/pods/{name}`、`DELETE /kubernetes/{envId}/namespaces/{ns}/pods/{name}`、`GET /kubernetes/{envId}/namespaces/{ns}/pods/{name}/logs`（SSE）、`GET /kubernetes/{envId}/namespaces/{ns}/pods/{name}/exec`（WS） | `container:list` `read` `delete` `logs` `exec` | `U` `IT` `E2E` `UI` | 目标（M5）；Pod exec 帧协议是否统一由 #35 决定，未统一前保持旧文本兼容 |
| K8S-04 | 工作负载：Deployment / StatefulSet / DaemonSet / Job / CronJob | `/environments/{envId}/namespaces/{ns}/deployments`、`/environments/{envId}/namespaces/{ns}/deployments/{name}`、`/environments/{envId}/namespaces/{ns}/statefulsets`、`/environments/{envId}/namespaces/{ns}/statefulsets/{name}`、`/environments/{envId}/namespaces/{ns}/daemonsets`、`/environments/{envId}/namespaces/{ns}/daemonsets/{name}`、`/environments/{envId}/namespaces/{ns}/jobs`、`/environments/{envId}/namespaces/{ns}/jobs/{name}`、`/environments/{envId}/namespaces/{ns}/cronjobs`、`/environments/{envId}/namespaces/{ns}/cronjobs/{name}` | `GET /kubernetes/{envId}/namespaces/{ns}/deployments`、`POST /kubernetes/{envId}/namespaces/{ns}/deployments`、`GET /kubernetes/{envId}/namespaces/{ns}/deployments/{name}`、`PATCH /kubernetes/{envId}/namespaces/{ns}/deployments/{name}`、`DELETE /kubernetes/{envId}/namespaces/{ns}/deployments/{name}`、`POST /kubernetes/{envId}/namespaces/{ns}/deployments/{name}/scale`、`POST /kubernetes/{envId}/namespaces/{ns}/deployments/{name}/restart`、`GET /kubernetes/{envId}/namespaces/{ns}/statefulsets`、`POST /kubernetes/{envId}/namespaces/{ns}/statefulsets`、`GET /kubernetes/{envId}/namespaces/{ns}/statefulsets/{name}`、`PATCH /kubernetes/{envId}/namespaces/{ns}/statefulsets/{name}`、`DELETE /kubernetes/{envId}/namespaces/{ns}/statefulsets/{name}`、`POST /kubernetes/{envId}/namespaces/{ns}/statefulsets/{name}/scale`、`POST /kubernetes/{envId}/namespaces/{ns}/statefulsets/{name}/restart`、`GET /kubernetes/{envId}/namespaces/{ns}/daemonsets`、`POST /kubernetes/{envId}/namespaces/{ns}/daemonsets`、`GET /kubernetes/{envId}/namespaces/{ns}/daemonsets/{name}`、`PATCH /kubernetes/{envId}/namespaces/{ns}/daemonsets/{name}`、`DELETE /kubernetes/{envId}/namespaces/{ns}/daemonsets/{name}`、`POST /kubernetes/{envId}/namespaces/{ns}/daemonsets/{name}/restart`、`GET /kubernetes/{envId}/namespaces/{ns}/jobs`、`POST /kubernetes/{envId}/namespaces/{ns}/jobs`、`GET /kubernetes/{envId}/namespaces/{ns}/jobs/{name}`、`PATCH /kubernetes/{envId}/namespaces/{ns}/jobs/{name}`、`DELETE /kubernetes/{envId}/namespaces/{ns}/jobs/{name}`、`POST /kubernetes/{envId}/namespaces/{ns}/jobs/{name}/rerun`、`GET /kubernetes/{envId}/namespaces/{ns}/cronjobs`、`POST /kubernetes/{envId}/namespaces/{ns}/cronjobs`、`GET /kubernetes/{envId}/namespaces/{ns}/cronjobs/{name}`、`PATCH /kubernetes/{envId}/namespaces/{ns}/cronjobs/{name}`、`DELETE /kubernetes/{envId}/namespaces/{ns}/cronjobs/{name}`、`POST /kubernetes/{envId}/namespaces/{ns}/cronjobs/{name}/trigger` | `service:list` `read` `create` `update` `delete`；支持结构化与 YAML 双形态、PATCH 白名单、`Accept: application/x-yaml`；无跨命名空间集合端点 | `U` `IT` `C` `UI` | 目标（M5）；PVC、DaemonSet scale、Job scale/restart、CronJob 历史等移出，见第 5 节 |
| K8S-05 | Service、Ingress、ConfigMap、Secret | `/environments/{envId}/services`、`/environments/{envId}/configmaps`、`/environments/{envId}/secrets`、`/environments/{envId}/ingresses`、`/environments/{envId}/namespaces/{ns}/services`、`/environments/{envId}/namespaces/{ns}/services/{name}`、`/environments/{envId}/namespaces/{ns}/ingresses`、`/environments/{envId}/namespaces/{ns}/ingresses/{name}` | `GET /kubernetes/{envId}/services`、`GET /kubernetes/{envId}/ingresses`、`GET /kubernetes/{envId}/configmaps`、`GET /kubernetes/{envId}/secrets`、`GET /kubernetes/{envId}/namespaces/{ns}/services`、`POST /kubernetes/{envId}/namespaces/{ns}/services`、`GET /kubernetes/{envId}/namespaces/{ns}/services/{name}`、`PATCH /kubernetes/{envId}/namespaces/{ns}/services/{name}`、`DELETE /kubernetes/{envId}/namespaces/{ns}/services/{name}`、`GET /kubernetes/{envId}/namespaces/{ns}/services/{name}/endpoints`、`GET /kubernetes/{envId}/namespaces/{ns}/ingresses`、`POST /kubernetes/{envId}/namespaces/{ns}/ingresses`、`GET /kubernetes/{envId}/namespaces/{ns}/ingresses/{name}`、`PATCH /kubernetes/{envId}/namespaces/{ns}/ingresses/{name}`、`DELETE /kubernetes/{envId}/namespaces/{ns}/ingresses/{name}`、`GET /kubernetes/{envId}/namespaces/{ns}/configmaps`、`POST /kubernetes/{envId}/namespaces/{ns}/configmaps`、`GET /kubernetes/{envId}/namespaces/{ns}/configmaps/{name}`、`PATCH /kubernetes/{envId}/namespaces/{ns}/configmaps/{name}`、`DELETE /kubernetes/{envId}/namespaces/{ns}/configmaps/{name}`、`GET /kubernetes/{envId}/namespaces/{ns}/secrets`、`POST /kubernetes/{envId}/namespaces/{ns}/secrets`、`GET /kubernetes/{envId}/namespaces/{ns}/secrets/{name}`、`PATCH /kubernetes/{envId}/namespaces/{ns}/secrets/{name}`、`DELETE /kubernetes/{envId}/namespaces/{ns}/secrets/{name}` | `service:list` `read` `create` `update` `delete`；`config:list` `read` `create` `update` `delete`；`secret:list` `create` `update` `delete`（列表只给键名，详情给 base64 值） | `U` `IT` `UI` | 目标（M5）；Ingress 命名空间作用域路径保留 |
| K8S-06 | 集群内 RBAC：Role / RoleBinding / ClusterRole / ClusterRoleBinding | `/environments/{envId}/rbac` | `GET /kubernetes/{envId}/roles`、`GET /kubernetes/{envId}/rolebindings`、`GET /kubernetes/{envId}/namespaces/{ns}/roles`、`POST /kubernetes/{envId}/namespaces/{ns}/roles`、`GET /kubernetes/{envId}/namespaces/{ns}/roles/{name}`、`PATCH /kubernetes/{envId}/namespaces/{ns}/roles/{name}`、`DELETE /kubernetes/{envId}/namespaces/{ns}/roles/{name}`、`GET /kubernetes/{envId}/namespaces/{ns}/rolebindings`、`POST /kubernetes/{envId}/namespaces/{ns}/rolebindings`、`GET /kubernetes/{envId}/namespaces/{ns}/rolebindings/{name}`、`PATCH /kubernetes/{envId}/namespaces/{ns}/rolebindings/{name}`、`DELETE /kubernetes/{envId}/namespaces/{ns}/rolebindings/{name}`、`GET /kubernetes/{envId}/clusterroles`、`POST /kubernetes/{envId}/clusterroles`、`GET /kubernetes/{envId}/clusterroles/{name}`、`PATCH /kubernetes/{envId}/clusterroles/{name}`、`DELETE /kubernetes/{envId}/clusterroles/{name}`、`GET /kubernetes/{envId}/clusterrolebindings`、`POST /kubernetes/{envId}/clusterrolebindings`、`GET /kubernetes/{envId}/clusterrolebindings/{name}`、`PATCH /kubernetes/{envId}/clusterrolebindings/{name}`、`DELETE /kubernetes/{envId}/clusterrolebindings/{name}`；支持 `dryRun=true`、`resourceVersion` | 平台通道：读 `environment:read`、写 `environment:manage`；受保护默认角色删除/改规则 403；危险规则须集合严格相等确认（422 `RBAC_DANGEROUS_RULES`）；`resourceVersion` 冲突 409；`aggregationRule` 结构性保留 | `U` `IT` `E2E` `UI` | 目标（M5）；无聚合角色创建、无 ServiceAccount token 管理 |
| HELM-01 | Helm 仓库管理、chart 检索与仓库凭据 | `/environments/{envId}/repos`、`/environments/{envId}/charts`、`/environments/{envId}/charts/{name}` | `GET /helm/{envId}/repos`、`POST /helm/{envId}/repos`、`DELETE /helm/{envId}/repos/{name}`、`POST /helm/{envId}/repos/update`、`POST /helm/{envId}/repos/batch-update`、`GET /helm/{envId}/charts/search` | `registry:list` `read` `create` `update` `delete`；`modules.helm`；仓库凭据加密且只写不读；仓库必须服务端可达 | `U` `DB` `IT` `UI` | 目标（M5）；不自研 chart 渲染 |
| HELM-02 | Helm Release 列表、详情、历史、values、安装/升级/回滚/卸载、Agent 写路径 | `/environments/{envId}/releases`、`/environments/{envId}/releases/{ns}/{name}` | `GET /helm/{envId}/releases`、`POST /helm/{envId}/releases`、`GET /helm/{envId}/releases/{name}`、`PUT /helm/{envId}/releases/{name}`、`DELETE /helm/{envId}/releases/{name}`、`GET /helm/{envId}/releases/details`、`POST /helm/{envId}/releases/preview`、`GET /helm/{envId}/releases/{name}/history`、`POST /helm/{envId}/releases/{name}/rollback`、`POST /helm/{envId}/releases/batch-uninstall` | `service:list` `read` `create` `update` `delete`；`modules.helm`；读路径直读 release secret；写路径调外挂 helm CLI；Agent 模式需 Agent `tcp` 能力，经受控 TCP 中继，写后复核 `releaseState`/`verified`；旧 Agent 缺能力返回 503 `HELM_AGENT_MODE_UNSUPPORTED` + `data.reason=agent_capability_missing`；断线不自动重试、结果 `unknown` | `U` `IT` `UI` | 目标（M5）；`batch-uninstall` 不接入活动中心终态 |

### 2.5 审计与合规

| ID | 能力 | 页面 / 路由（Web） | API 资源与路径（`/api/v1` 省略） | 权限 / 门控 | 验收 | 处置 |
| --- | --- | --- | --- | --- | --- | --- |
| AUD-01 | 审计写入契约、日志查询、详情与枚举 | `/audit-logs` 日志页签 | `GET /audit`、`GET /audit/{id}`、`GET /audit/actions`、`GET /audit/resource-types`、`GET /audit/export`（同步导出兼容入口） | 平台 `audit:read`；写操作、越权拒绝、认证事件入库；敏感值打码；支持筛选/分页 | `U` `DB` `IT` `UI` | 目标（M2）；写入契约按 #66，强制留痕规则保留 |
| AUD-02 | 异步批量导出与签名清单 | `/audit-logs` 导出任务页签 | `GET /audit/exports`、`POST /audit/exports`、`GET /audit/exports/{id}`、`DELETE /audit/exports/{id}`、`GET /audit/exports/{id}/download`、`GET /audit/exports/{id}/manifest`、`POST /audit/exports/{id}/verify` | 平台 `audit:read`；CSV/JSON/NDJSON；断点续传（Range 206/416）；分块哈希 + 签名清单；产物默认保留 7 天；行数/体积上限 | `U` `DB` `IT` `UI` | 目标（M6） |
| AUD-03 | 审计转发：Syslog / Webhook、outbox、退避与死信重放 | `/audit-logs` 转发器页签 | `GET /audit/forwarders`、`POST /audit/forwarders`、`GET /audit/forwarders/{id}`、`PATCH /audit/forwarders/{id}`、`DELETE /audit/forwarders/{id}`、`GET /audit/forwarders/{id}/deliveries`、`POST /audit/forwarders/{id}/deliveries/{deliveryId}/replay`、`POST /audit/forwarders/{id}/test` | 平台 `audit:manage`；Syslog RFC 5424（UDP/TCP）、Webhook HMAC-SHA256；失败不阻塞审计主路径；死信可查可重放；凭据只写不读 | `U` `DB` `IT` `UI` | 目标（M6）；Syslog TLS 延期，见第 5 节 |
| AUD-04 | 分级保留规则与清理 worker | `/audit-logs` 保留规则页签 | `GET /audit/retention-rules`、`POST /audit/retention-rules`、`PATCH /audit/retention-rules/{id}`、`DELETE /audit/retention-rules/{id}`、`POST /audit/cleanup` | 平台 `audit:manage`；按团队/动作前缀/严重度匹配、优先级求值；`days` 范围 1..3650；`/audit/cleanup {days}` 兼容；清理写强制审计 `audit.retention_applied` | `U` `DB` `IT` `UI` | 目标（M6）；`days` 兼容字段见第 4 节 |
| AUD-05 | 防篡改锚点、校验与完整性面板 | `/audit-logs` 完整性页签 | `GET /audit/attestation`、`POST /audit/attestation/verify` | 平台 `audit:read`；按副本哈希链 + HMAC-SHA256 锚点，密钥轮换/历史 key_id；保留期删除登记 `prune` 不算篡改；未配置签名密钥时 `enabled=false` 且校验 403 `FEATURE_DISABLED` | `U` `DB` `IT` `UI` | 目标（M6）；链/锚点语义见 ADR 0013；尾部整段删除/HMAC 对称性为已知约束 |

### 2.6 企业身份（OIDC / LDAP / SAML / SCIM）

| ID | 能力 | 页面 / 路由（Web） | API 资源与路径（`/api/v1` 省略） | 权限 / 门控 | 验收 | 处置 |
| --- | --- | --- | --- | --- | --- | --- |
| IDN-01 | 身份源配置 CRUD、启停、连通性测试、绑定只读视图 | `/admin/settings/identity` | `GET /identity-providers`、`POST /identity-providers`、`GET /identity-providers/{id}`、`PATCH /identity-providers/{id}`、`DELETE /identity-providers/{id}`、`POST /identity-providers/{id}/enable`、`POST /identity-providers/{id}/disable`、`POST /identity-providers/{id}/test`、`GET /identity-providers/{id}/bindings` | 读 `identity:list` `identity:read`；写 `identity:manage`；测试 `identity:use`；凭据加密落库只进不出；不可达 fail-closed 502 `IDENTITY_PROVIDER_UNREACHABLE`；不按邮箱自动绑定；删身份源回收同步授予的团队成员关系 | `U` `DB` `IT` `UI` | 目标（M6）；身份源只回答“是谁”，权限仍走团队/环境授权 |
| IDN-02 | OIDC 登录（授权码 + PKCE） | `/login`（SSO 按钮） | `GET /auth/oidc/providers`、`POST /auth/oidc/{provider_id}/authorize`、`GET /auth/oidc/callback`、`POST /auth/oidc/exchange`、`POST /auth/oidc/logout` | 登录端点公开；`state`/`nonce`/verifier 落库一次性消费；discovery + issuer 钉死；JWKS 验签；回调只回一次性兑换码；支持 RP-initiated logout | `U` `DB` `IT`（假 OIDC IdP） `E2E` `UI` | 目标（M6） |
| IDN-03 | LDAP/LDAPS 绑定登录与用户/组同步 | `/login`（LDAP 登录）、`/admin/settings/identity` 同步入口 | `GET /auth/ldap/providers`、`POST /auth/ldap/{provider_id}/login`、`POST /identity-providers/{id}/sync`（full/incremental） | 登录公开；同步管理需 `identity:manage`；`user_dn_template` 或 service account 检索；TLS 默认校验证书，私有 CA 显式配置，不提供跳过校验；超时与并发上限；目录删除不停用本地账号；手工成员不覆盖；无嵌套组/无内置调度 | `U` `DB` `IT`（假 LDAP） `E2E` `UI` | 目标（M6） |
| IDN-04 | SAML 2.0 SP 发起登录与元数据 | `/login`（SSO 按钮） | `GET /auth/saml/providers`、`POST /auth/saml/{provider_id}/authorize`、`POST /auth/saml/acs`、`POST /auth/saml/exchange`、`POST /auth/saml/logout`、`GET /auth/saml/{provider_id}/metadata`、`POST /identity-providers/{id}/saml-metadata` | 登录端点公开；元数据导入需 `identity:manage`；仅 SP 发起；断言直接签名与时间窗校验；重放键跨副本去重；一次性 RelayState + 兑换码；NameID 拒绝 transient；组映射只写团队；SLO 本地优先尽力而为 | `U` `DB` `IT`（假 SAML IdP） `E2E` `UI` | 目标（M6）；不支持 IdP 发起登录 |
| IDN-05 | SCIM 2.0 入站用户/组同步与独立 token | `/admin/settings/identity`（SCIM token 管理） | `GET /scim/v2/Users`、`POST /scim/v2/Users`、`GET /scim/v2/Users/{id}`、`PUT /scim/v2/Users/{id}`、`PATCH /scim/v2/Users/{id}`、`DELETE /scim/v2/Users/{id}`、`GET /scim/v2/Groups`、`POST /scim/v2/Groups`、`GET /scim/v2/Groups/{id}`、`PUT /scim/v2/Groups/{id}`、`PATCH /scim/v2/Groups/{id}`、`DELETE /scim/v2/Groups/{id}`、`GET /identity-providers/{id}/scim-token`、`POST /identity-providers/{id}/scim-token`、`DELETE /identity-providers/{id}/scim-token` | SCIM 独立 bearer token（哈希存储，轮换/撤销即失效）；`identity:manage` 管理 token；幂等 `externalId`；删除=停用；组只映射团队；最小 `eq` 过滤与分页；RFC 7644 错误体与 `application/scim+json` | `U` `DB` `IT` `UI` | 目标（M6）；无 `/Bulk`、无出站同步 |
| IDN-06 | 企业身份管理与 SSO 登录产品面 | `/admin/settings/identity`、`/login` | 无独立端点；复用 IDN-01..05 行已完整列出的 `/identity-providers`、`/auth`、`/scim/v2` 端点 | 页面按 `identity:read`/`identity:manage` 显隐；凭据只写不读；测试、启停、同步、SCIM token 轮换与绑定列表可操作 | `E2E` `UI` | 目标（M6）；与 #34/#45 组件约定对齐 |

### 2.7 通知通道

| ID | 能力 | 页面 / 路由（Web） | API 资源与路径（`/api/v1` 省略） | 权限 / 门控 | 验收 | 处置 |
| --- | --- | --- | --- | --- | --- | --- |
| NTF-01 | 通知通道配置、能力探测与测试（webhook / smtp / sendmail / resend） | `/admin/settings/notifications` | `GET /notifications/capabilities`、`GET /notifications/channels`、`POST /notifications/channels`、`GET /notifications/channels/{id}`、`PATCH /notifications/channels/{id}`、`DELETE /notifications/channels/{id}`、`POST /notifications/channels/{id}/test` | `notification:read` 读、`notification:manage` 写；`modules.notifications` 默认关闭，关闭时全部通知端点认证前 404；凭据加密只写不读；默认阻断私网/环回/元数据，单通道放行需显式审计；`sendmail` 仅 worker 主机可用 | `U` `DB` `IT` `UI` | 目标（M6） |
| NTF-02 | 终态事件投影、outbox、退避、死信、突发合并与抑制名单 | `/admin/settings/notifications`（投递/状态） | `GET /notifications/channels/{id}/deliveries`、`GET /notifications/channels/{id}/suppressions`、`DELETE /notifications/channels/{id}/suppressions` | `notification:read` 查投递/抑制；`notification:manage` 清抑制；事件源 `stack_deploy`/`image_pull`/`image_build`/`agent_upgrade`/`quota` 终态失败；独立 outbox 去重/退避/死信；邮件 TLS 校验不可关闭、24 小时上限、固定收件人、无深链、死信只读不重放；配额拒绝事件按 15 分钟窗口去重 | `U` `DB` `IT` `UI` | 目标（M6）；边界见第 5 节 |

### 2.8 团队配额、节点文件、批量升级、白标与工具

| ID | 能力 | 页面 / 路由（Web） | API 资源与路径（`/api/v1` 省略） | 权限 / 门控 | 验收 | 处置 |
| --- | --- | --- | --- | --- | --- | --- |
| QUOTA-01 | 团队配额模型、占用快照、执行点与管理 API | `/admin/teams/{id}` 团队配额区块（`/admin/teams` 列表） | `GET /teams/{id}/quota`、`PUT /teams/{id}/quota`、`DELETE /teams/{id}/quota` | 平台 `team:read` 读、`team:update` 写；团队 owner 不能自助调高；四维 `managed_targets`/`replicas`/`cpu_millis`/`memory_bytes`，`NULL`=不限、`0`=禁止新增、负数 422；事务内串行化与 `pending` 占用；超限 403 `QUOTA_EXCEEDED`；仅覆盖 Docker Standalone/Swarm/Stacks；不覆盖 K8s/Helm；配额事件 15 分钟窗口去重、无阈值预警 | `U` `DB` `IT` `UI` | 目标（M6）；边界见第 5 节 |
| FILE-01 | 节点文件根与只读访问（列目录、预览、流式下载） | `/environments/{envId}/files` | `GET /environments/{envId}/file-roots`、`PUT /environments/{envId}/file-roots`、`GET /environments/{envId}/files`、`GET /environments/{envId}/files/content`、`GET /environments/{envId}/files/download` | `node_file:list`（根/列目录）、`node_file:read`（预览/下载）；根配置写 `environment:update`；`modules.node_files` 默认关闭、关闭认证前 404；仅 Docker 环境且节点声明 `files` 能力；多节点未指定 `?node=` 422 `node_required`；内联 ≤1 MiB（413 `NODE_FILE_TOO_LARGE`）、下载 ≤4 GiB 流式、单层 ≤5000 条截断；路径拒绝符号链接/`..`，审计不含内容或宿主绝对路径 | `U` `DB` `IT` `UI` | 目标（M6）；只读通道保留 |
| FILE-02 | 节点文件受控写：上传/替换、删除文件、新建目录 | `/environments/{envId}/files`（写对话框） | `PUT /environments/{envId}/files/content`、`DELETE /environments/{envId}/files/content`、`POST /environments/{envId}/files/directory` | 平台级 `node_file:update`（团队角色不可持有，配置即 422）；`modules.node_files_write` 独立默认关闭、关闭认证前 404；环境策略 `allow_node_file_write` 对平台管理员同样生效；有效 break-glass Elevation（仅平台管理员用户会话，头语义见[安全基线](./security-baseline.md)第 6 节），否则 403 `ELEVATION_REQUIRED`；上传 ≤64 MiB；路径包含/拒绝符号链接；不做 chmod/chown、递归删除、批量上传、打包下载、重命名/移动/复制 | `U` `DB` `IT` `UI` | 目标（M6）；写边界见第 5 节 |
| UPG-01 | Agent 批量升级计划、准入、状态机与批次 UI | `/environments/{envId}/nodes/upgrades`、`/environments/{envId}/nodes`（批量升级入口，仅 Agent 模式） | `GET /environments/{envId}/agent-upgrades`、`POST /environments/{envId}/agent-upgrades`、`GET /environments/{envId}/agent-upgrades/{batchId}`、`POST /environments/{envId}/agent-upgrades/{batchId}/start`、`POST /environments/{envId}/agent-upgrades/{batchId}/pause`、`POST /environments/{envId}/agent-upgrades/{batchId}/resume`、`POST /environments/{envId}/agent-upgrades/{batchId}/retry`、`POST /environments/{envId}/agent-upgrades/{batchId}/rollback`；Agent 侧 `GET /agent/desired-state`、`POST /agent/upgrade-status` | 读写复用 `node:manage` / `node:read`；选择显式节点、标签、版本区间并集；创建时兼容矩阵拒绝不兼容/未知（422 `AGENT_UPGRADE_INCOMPATIBLE`）；状态 `planned → canary → rolling → completed`，支持 pause/resume/rollback/retry；单节点失败不阻塞；节点侧需 `CONTAINIX_UPGRADE_COMMAND`，缺失标记 `unsupported_upgrade`；隧道不新增消息；进度走 activity | `U` `DB` `IT` `E2E` `UI` | 目标（M6）；控制面只下发动机，实际替换由节点侧执行器完成 |
| BRAND-01 | 白标品牌主题、登录页定制与公开设置 | `/admin/settings` 品牌/主题/登录区块；`/login` | `GET /settings`、`PATCH /settings`（`theme.*`、`login.{title,subtitle,footer}`）、`POST /settings/logo`、`DELETE /settings/logo`、`POST /settings/login-background`、`DELETE /settings/login-background`、`GET /settings/public` | `settings:read`/`settings:update`；公开读取匿名白名单固定 6 字段：`system_name`、`logo_url`、`default_locale`、`registration_enabled`、`theme`、`login`（`theme`/`login` 是旧实现已有字段，不是新扩展；由 M6 #121/#123 在新栈承接）；亮/暗主色成对、圆角 0..32；品牌色文本对比度 WCAG AA 4.5:1 写路径裁决，焦点环 3:1 仅前端提示；背景图 ≤2 MiB、单边 ≤8192px、总像素 ≤4096 万、拒绝动画；并发 PATCH 不丢更新；背景/Logo 路径只能由上传端点变更 | `U` `DB` `IT` `E2E` `UI` | 目标（M6）；完整调色板编辑、专用 favicon、按语言登录文案不在切片内（延期） |
| BRAND-02 | 品牌素材与头像文件读取、共享存储与就绪写探测 | `/login` 品牌展示、`/admin/settings` 上传、`/profile` 头像 | `GET /files/branding/{name}`（公开、强 ETag/不可变缓存）、`GET /files/avatars/{name}`（已认证、私有缓存）；`/ready` 写探测 | 公开/认证读取边界；上传校验类型/体积/尺寸；多副本共享 `STORAGE_DIR` 约束；`/ready` 写探测失败返回 503；仅对可检测的共享存储错配启动 fail-closed，其余依赖共享卷运维配置与写探测 | `U` `IT` `UI` | 目标（M6）；部署/运维口径见[部署](../deployment.md)/[运维](../operations.md)与 ADR 0014 |
| TOOL-01 | Git 连通性测试（API-only） | 无页面 | `POST /utils/git-test` | 平台 `settings:update`；禁用系统代理、禁止重定向、拒绝非公网目标、携带凭据要求 HTTPS；固定 10 次/分钟（突发 10）、总超时 10s、响应 ≤64 KiB；越权审计；SSRF 分级与 DNS 固定见[安全基线](./security-baseline.md)7.1 | `U` `IT` `C` | 保留（API-only）；即使 Git 来源 Stack 延期，工具继续保留 |

### 2.9 对外 API、路由与可观测性横切面

| ID | 能力 | 页面 / 路由（Web） | API 资源与路径（`/api/v1` 省略） | 权限 / 门控 | 验收 | 处置 |
| --- | --- | --- | --- | --- | --- | --- |
| API-01 | 版本化 JSON API、OpenAPI 契约、错误模型、分页/过滤与响应外壳 | 无页面 | 全部 `/api/v1` 路由；OpenAPI 3.2.1 契约生成并在 CI 校验；错误码、分页、过滤、校验与 HTML/JSON 映射 | 认证（API Key 或会话，按入口）、模块门控、授权、审计元数据统一声明；页面与 API 共用 service；错误码稳定且结构化 | `U` `C` `IT` | 保留（ADR 0003）；外壳/错误码全集/分页约定由 #33 定稿，路由注册表由 #43 落地 |
| API-02 | 访问面元数据与菜单/路由守卫/后端门禁同源 | 全部页面导航与按钮显隐 | `GET /access-surface` | 已认证；按作用域返回 `allowed` 与有效权限；无消费方的访问面条目不得登记；每条路由（页面/片段/API/SSE/WS/机器/内部/探针）在路由表声明 `surface`/`auth`/`module`/`permission`/`scope`/`csrf`/`elevation`/`audit`/`rate_limit`（[安全基线](./security-baseline.md)5.6 与 ADR 0017）；模块关闭或设置不可读时认证前 404 | `U` `C` | 保留（API/UI 共用元数据）；#43 落地 |
| API-03 | 健康检查、就绪、指标与可观测性 | 无页面 | `GET /health`、`GET /ready`（真实依赖与写探测，失败 503）、`GET /metrics`（受保护）、受限 pprof；现有 `GET /api/v1/version`（鉴权口径与返回字段由 #33/#43 定稿；旧实现与现有骨架均无根 `/version`，如新增根 `/version` 属目标扩展，由 #36/#42 定稿） | `/health` 无需认证；`/ready` 无需认证但不泄露敏感细节；`/metrics`/pprof 需保护；结构化 slog JSON 带请求 ID 并脱敏密钥；安全头、CORS、恢复中间件 | `U` `IT` `C` | 目标（M1）；#36/#42 定稿 |
| UI-01 | 通用资源列表数据源抽象与列配置 | `/environments/{envId}/containers`、`/environments/{envId}/images`、`/environments/{envId}/volumes`、`/environments/{envId}/networks` 四类资源列表 | 复用既有列表端点：`GET /docker/{envId}/containers`、`GET /docker/{envId}/images`、`GET /docker/{envId}/volumes`、`GET /docker/{envId}/networks`；无新增后端接口 | 沿用各资源 `list` 权限；不改变后端分页契约；四类列表共用分页/筛选/刷新/loading/error/空态数据源抽象与列显隐/顺序持久化（按列表类型）；本地存储版本不符/JSON 损坏整体回退默认列；新栈以 templ/htmx 组件实现，不照搬旧 React Hook | `U` `E2E` `UI` | 目标（M7）；承接 #45、#148（重交互岛统一收口含表格列配置） |

## 3. API 与 API Key 保留项

| 项目 | 处置 | 说明 |
| --- | --- | --- |
| 版本化 JSON API `/api/v1` | 保留 | ADR 0003 保留 Web 与 JSON API 双入口；Web 不调用只返回 JSON 的页面接口；两者共用 service、授权与审计。 |
| 个人 API Key | 保留 | 由本人会话创建/查看/吊销；继承持有人当前团队关系；持有人停用或移出团队即时失效；只存前缀与哈希，明文仅在创建等有权限管理操作响应中返回，读取/列表不返回。 |
| 团队 API Key | 保留 | 需 `membership:manage` 管理；权限为独立集合且不得超过签发人的团队权限、不得包含平台级动作；仅走团队通道；平台级资源一律 403。 |
| API Key 管理仅限用户会话 | 保留 | API Key 本身不得签发或吊销 API Key（防提权）；密钥条目保留只读历史（过期/最后使用/吊销状态）。 |
| API-only 机器端点 | 保留 | `/api/v1/agent/*`（入网/隧道/期望状态/升级回报/能力上报/兼容性）、`/api/v1/scim/v2/*`（独立 bearer token）、`/internal/*`（内部令牌，不在 `/api/v1` 下）均无页面入口，凭据彼此隔离。 |
| `POST /api/v1/utils/git-test` | 保留（API-only） | 无页面；`settings:update` + SSRF 防护 + 独立频控；不随 Git 来源 Stack 一起延期。 |
| `GET /api/v1/access-surface` | 保留 | 供 API 客户端、自动化与路由元数据消费；Web 服务端渲染直接读同一 service/元数据。 |
| `GET /api/v1/version`（现有骨架） | 保留 | 现有 `internal/api/router.go` 已提供；是否保持匿名与返回字段由 #33/#43 定稿。 |
| 旧浏览器 JWT access/refresh | 不保留（改版） | ADR 0004 用服务端不透明会话 Cookie + CSRF/Origin 替代；移除 `/api/v1/auth/refresh` 与刷新轮换复杂度；无旧数据/旧会话迁移。 |
| 旧 API Key 载体格式 | 已定稿（#32，草案待评审） | 保留 `Authorization: Bearer <token>` 与 `cnx_` 前缀、SHA-256 哈希存储；令牌为 `cnx_` + 32 字节随机 base64url，库内只存前 12 字符展示前缀与 SHA-256 小写十六进制哈希，明文仅创建响应返回一次；不接受 Cookie/查询参数/`X-API-Key` 载体（ADR 0016 与[安全基线](./security-baseline.md)第 1/4 节）。 |
| 响应外壳与线级错误码 | 草案待定 | 旧实现外壳为 `{success, code, message?, data?, timestamp}`、稳定错误码不得单方更名；新实现是否逐字保留与错误码全集由 #33 在契约 ADR/OpenAPI 中定稿。 |

## 4. 旧兼容字段与行为处置

| 项 | 处置 | 行为约定 | 落点 |
| --- | --- | --- | --- |
| Stack Git 来源字段 `git_url` / `git_branch` / `git_auth` | 兼容保留（只读） | 创建/更新携带任一非空值在写库前 422 `GIT_SOURCE_DEFERRED`；无 Git 页签/表单；既有记录只读回显且部署/重部署同样 422；#31 已定稿 `stacks` 保留三列（`git_auth` 仅存密文信封，不存明文），API 行为固定 | DKR-07、#31、#99 |
| 环境安全策略 `allow_devices` | 兼容保留（保留字段） | 继续出现在策略 JSON/DB，默认 `true`，响应与更新可接受，但 `devices` 直通已移出，不再产生实际放行效果；新 UI 不把它作为有效控制项；#31 已定稿为 `environment_security_policies.allow_devices` 列 | ENV-03、第 5 节 |
| 审计清理 `POST /api/v1/audit/cleanup {days}` | 兼容保留 | `days` 作为本次默认桶（1..3650，缺省 90），分级规则仍优先生效；空体/非法 JSON/未知字段/越界 422；后续以保留规则为主入口 | AUD-04 |
| WebSocket 子协议 `containix.exec.binary.v1` | 兼容保留 | 客户端 offer 且服务端回显后使用二进制帧（1 字节流标识 + 原始字节）；不协商则保持文本帧 + resize 控制帧；不得强制新帧破坏旧客户端 | DKR-02、K8S-03 |
| 隧道扩展 `x-containix-service: files` / `tcp` | 兼容保留 | 协议版本仍为 v1，不新增消息类型；Agent 未声明能力时服务端不拨号（节点文件跳过/Helm 写 503 `HELM_AGENT_MODE_UNSUPPORTED` + `agent_capability_missing`） | ENV-08、FILE-01、HELM-02、#35 |
| break-glass Elevation 请求头 | 兼容保留（语义已定稿，#32 草案待评审） | 保留 `X-Containix-Elevation-Reason` + `X-Containix-Elevation-Seconds`；仅平台管理员用户会话可用、单请求生效不持久化；Reason 1–200 可打印字符，Seconds 缺省 300、范围 1–900；缺失/非法/重新请求未携带 403 `ELEVATION_REQUIRED`；不绕过模块/环境策略/CSRF/授权，每次使用写审计（ADR 0016 与[安全基线](./security-baseline.md)第 6 节） | FILE-02、AUTH-11 |
| `modules.*` 字段与开关名 | 保留 | `docker_standalone` / `docker_swarm` / `kubernetes` / `helm` / `node_files` / `node_files_write` / `image_scan` / `notifications`；是唯一运营门控，无许可/capability 门控；旧 `/api/v1/edition` 与 `CAPABILITY_REQUIRED` 不保留 | AUTH-10 |
| `GET /api/v1/settings/public` 公开白名单 | 保留（6 字段） | 固定 `system_name`、`logo_url`、`default_locale`、`registration_enabled`、`theme`、`login`；`registration_enabled` 保留为顶层布尔（控制登录页/注册页入口，仍保留首用户引导）；`theme`/`login` 为旧实现已有字段，由 M6 承接实现，不是新扩展；严禁暴露 `modules` / `security` / `agent` / `updated_by` / `logo_path` / `login.background_path` | AUTH-10、BRAND-01 |
| 旧前端 monaco 内联 DOMPurify 约束 | 不继承 | 新前端按 #46 使用 CodeMirror 6 与本地静态资源；依赖审计按 #48/nightly 执行 | #46、#48 |
| 旧 Rust/更早 Go 数据迁移 | 不适用 | v0.1.0 为全新实现，不迁移旧数据库；v1.0.0 前无迁移保证（ADR 0002）；旧迁移期约束（混版审计 `seq` 撞号、历史锚点回填等）不继承 | 数据模型、[发布](../dev/release.md) |

## 5. 延期、移出与架构约束处置

### 5.1 延期（不在 v0.1.0 范围）

| 项 | 处置 | 边界 / 去处 |
| --- | --- | --- |
| Git 来源 Stack 部署（拉取、私有仓库凭据、子目录/compose 路径、超时/大小上限、失败审计） | 延期 | 写路径 422 `GIT_SOURCE_DEFERRED`；仅保留 API-only `POST /api/v1/utils/git-test`；实现另立 issue |
| Syslog TLS 传输 | 延期 | 审计转发先支持 UDP/TCP；加密段由部署侧 rsyslog/vector 中继承担 |
| 完整白标定制（完整调色板编辑、专用 favicon、按语言分列登录文案） | 延期 | 当前切片只含亮/暗主色、圆角、登录三字段文案与背景图 |
| 企业身份增强：SCIM `/Bulk` / 出站同步、LDAP 嵌套组、内置同步调度、目录删除联动停用 | 延期/边界 | 保持最小集；同步由外部 cron/SCIM 推送触发；目录删除不停用本地账号 |
| 邮件增强：VERP/DSN 退信解析、深链、退订流程、死信重放 | 延期/移出 | 当前固定收件人、死信只读、无深链；退信由 MTA/服务商侧监控 |
| 镜像构建原始日志保留、更大构建上下文 | 延期 | 当前上下文随任务行落盘且受请求体上限约束（约 2 MiB），只保留 `Step n/m` 进度；需要另立 issue |
| 团队配额阈值预警（80%/90%） | 延期 | 只做超限拒绝与 15 分钟窗口去重事件，无阈值采样 |
| 通知事件源扩展与阈值提醒 | 延期 | 仅终态失败事件；配额只做拒绝事件不做预警 |
| Kubernetes Pod exec 帧协议统一 | 待定（候选延期） | 旧实现无流标识文本兼容；是否统一到 `containix.exec.binary.v1` 由 #35 决定并落 ADR |

### 5.2 移出（明确不做）

| 项 | 处置 | 替代 / 说明 |
| --- | --- | --- |
| Windows 容器 `credential_spec` / `isolation`、挂载类型 `image` / `npipe` | 移出 | 目标以 Linux 节点为主 |
| 容器 `devices` 直通 | 移出 | GPU 调度走 `deploy.resources.reservations.generic_resources`；`allow_devices` 仅保留字段 |
| Docker Swarm `cluster` 资源管理 | 移出 | Swarm 集群即环境本身 |
| 插件 ABI / 第三方扩展机制 | 移出 | 只用编译期 trait + 装配期注入 |
| 自研 Helm chart 渲染 | 移出 | 使用锁定版本的 `helm` CLI 与 release secret 读取 |
| K8s 工作负载边界：PVC 管理、DaemonSet `scale`、Job `scale`/`restart`、CronJob 历史 Job 列表、工作负载视角 Pod 日志/exec 聚合、NamespaceSummary 扩展 | 移出 | 使用各资源既有端点或集群原生能力；PVC 另立 ADR 才考虑 |
| Stack `configs.*.file` / `secrets.*.file` 文件来源 | 移出 | config 用内联 `content`；Swarm secret 用 `external: true`；standalone 无可表达 secret 来源，schema 标为 `constrained` |
| 自定义域名 / TLS 管理、完整调色板以外的品牌大规模定制 | 移出 | 由反向代理/Ingress 承担；平台只产出相对路径资源 |
| 许可 / capability 门控（CE/EE、`GET /api/v1/edition`、`CAPABILITY_REQUIRED`） | 移出 | `modules.*` 是唯一门控 |
| 旧实现数据迁移（Rust / 更早 Go） | 移出 | v0.1.0 全新安装；v1.0.0 前单初始 schema，迁移机制另立 M9 |
| 探测事件流对象的对象级 ACL 共享、活动流逐对象投递 | 移出 | 活动流只按环境 + 归属团队投递；`node_batch`/`helm_release` 为环境级 |
| 镜像扫描的运行时安全（Falco 类）、SBOM、签名验证、CIS 合规、自动修复；K8s/Helm 工作负载镜像扫描 | 移出 | 扫描只覆盖 Docker Standalone/Swarm 平台可见镜像 |
| 集群内 RBAC 的 ServiceAccount token 管理、聚合 ClusterRole 创建、`bind`/`escalate`/`impersonate` 入口 | 移出 | 聚合规则只读保留；不管理 token；不提供权限推导查询 |
| Kubernetes 团队配额 | 移出 | 由 K8s 原生 ResourceQuota / LimitRange 负责；团队配额只覆盖 Docker/Stacks |
| 节点文件 `chmod`/`chown`、递归删除、批量上传、目录打包下载、重命名/移动/复制 | 移出 | 写只覆盖单文件上传/替换、删除、新建目录 |
| Stack `batch-uninstall` 的活动终态映射 | 移出 | 逐个 release 返回且部分失败，无单一终态；仍保留 API 端点本身 |
| 团队配额 80%/90% 预警、硬隔离/计费语义 | 移出 | 配额是 RBAC 附加约束，不是隔离或计费边界 |

### 5.3 架构约束与保留边界

| 项 | 处置 | 说明 |
| --- | --- | --- |
| SQLite 多副本/HA | 架构约束 | SQLite 只允许单进程 `ROLE=all`；多副本依赖 PostgreSQL、数据库租约/选主与 outbox；需跨进程原语的 SQLite 模式 fail-closed（ADR 0006/0008，实现 #38/#40） |
| 多副本品牌/头像共享存储 | 架构约束 | `STORAGE_DIR` 必须指向所有副本共享卷且不能是默认 `<DATA_DIR>/storage`；仅对可检测错配启动 fail-closed，其余共享性无法在进程内验证，依赖 `/ready` 写探测与运维配置（ADR 0014） |
| 限流按副本本地 | 架构约束（已决策） | 按副本本地内存令牌桶（ADR 0012）；多副本总配额约为配置 × 副本数；精确全局配额在入口反代叠加；档位数值已由 #32 复核保持默认（[安全基线](./security-baseline.md)第 9 节） |
| 授权标签不可伪造 | 架构约束 | 服务端剥离 `containix.*` 与 `com.docker.compose.*`；归属只由 `object_ownership` 事实源决定 |
| 越权语义与审计 | 架构约束 | 范围层 403、对象层 404（不泄露存在性）；越权写审计拒绝；平台只读通道/break-glass 的集合访问逐次留痕 |
| Agent 代理策略为纵深防御 | 架构约束 | 策略过滤只拦截 `POST /containers/create` 与 `POST /containers/{id}/exec` 的已知高危形态，不是安全边界；安全边界是服务端 RBAC、Agent↔Server 凭据/TLS 与 Agent 不监听入站端口；未覆盖项见 ENV-10 |
| kubeconfig 安全边界 | 架构约束 | 只接受内联 `*-data` 凭证；拒绝 `exec` / `auth-provider` / `tokenFile` 与证书路径；不默认放行高权执行插件 |
| 镜像扫描可信边界 | 架构约束 | 扫描器与漏洞库为外部组件、仓内不 vendored 库；`db_stale` 不算新鲜；失败不产出“0 漏洞”；HA 取镜像走内部转发，带宽按双跳计 |
| 审计防篡改边界 | 架构约束 | 本地锚点能发现行级篡改/缺行/断链，但无法发现尾部整段删除；HMAC 为对称签名，第三方独立验签需另立 ADR（ADR 0013） |
| 节点文件根内边界 | 架构约束 | `openat2` 阻止符号链接/`..` 逃逸，但根目录内 bind mount 与硬链接与普通内容不可区分；根由管理员配置，白名单不是租户隔离 |
| 审计 Syslog/Webhook 转发 | 架构约束 | 至少一次投递，失败退避进死信不改审计主路径；TLS 由部署侧中继承担 |
| 0.x 兼容承诺 | 架构约束 | v1.0.0 前不承诺跨 minor 兼容（含 API/数据面/隧道）；1.0.0 起 N-1 滚动窗口由 #35/#36 落 ADR 与运行时判定 |

## 6. 跨 issue 约定与待定项

以下事项在本文只记录约定与依赖，不在 #29 越权定稿：

| 事项 | 承接 issue | 约定 / 待定 |
| --- | --- | --- |
| 单初始 schema 的表与列（含 `stacks.git_*` 是否落列、`allow_devices`、outbox/审计/配额/身份/扫描表） | #31（已定稿） | 功能面已固定行为；表列/索引形状见[数据模型](../data-model.md)与 `schema/*.sql`，兼容字段列取舍已回写第 4 节，形状断言见 `tools/schemacheck` |
| 认证/会话/CSRF/API Key 载体、break-glass 头、限流档位、权限目录与角色表达式 | #32（已完成草案，待评审）/#54/#57/#58 | 已由 #32 形成草案：[安全基线](./security-baseline.md)与 ADR 0016–0018；目录、动作集、模板与头格式以该草案为准（待评审），实现分别由 #54/#57/#58 承接 |
| API 契约、错误外壳、错误码全集、分页/过滤、OpenAPI 3.2.1 校验与路由注册表 | #33/#43/#62 | `/api/v1` 保留；外壳与错误码是否逐字沿用旧实现由 #33 决定；每个 HTML/API 路由必须在路由表声明认证/权限/CSRF/审计元数据 |
| Web 工程规范：页面路由/locale 前缀、htmx 4 片段、422 片段、静态资源、JS 岛、主题/白标注入 | #34/#45/#46 | 本文页面路径为规范路径；locale 前缀、片段 URL 与组件分层由 Web 规范统一 |
| Agent 隧道协议 v1、能力名、exec 二进制帧与 K8s Pod exec 是否统一、Agent 版本兼容矩阵、Agent 代理策略过滤 | #35/#36/#76 | 协议 v1 与 `files`/`tcp` 扩展保留；策略过滤边界见 ENV-10；兼容窗口与 K8s exec 帧统一需 ADR |
| 非功能决策：HA/选主/outbox/SSE 游标/租约/排空/限流范围/审计链/共享存储/任务队列 | #44（决策已由 #30 完成） | 机制见[非功能能力决策表](./non-functional-decisions.md)与 ADR 0006–0015；实现由 #44 等下游 issue 落地 |
| 部署、可观测性与外挂工具（Helm/Trivy、`ROLE`、SQLite/HA fail-closed、指标保护） | #36/#38/#42 | `/health` `/ready` `/metrics` 与模块门控语义保留 |
| 测试基础设施：假 Docker/K8s/Helm/IdP、chromedp harness/seed、SQLite/PG 隔离 | #47/#48 | 本文验收代码 `IT` `E2E` `DB` 依赖该基础设施；`mise run verify` 为合并门禁 |
| 下游里程碑实现映射 | M2（#49–#70）、M3（#71–#84）、M4（#85–#106）、M5（#107–#120）、M6（#121–#146）、M7（#147–#152）、M8（#153–#159）、M9（#160–#162） | 各行处置列的 M 编号为承接 milestone，具体单元/集成/E2E 断言随对应实现 issue 落地 |
| M7 Web 全量验收与交互岛收口 | #147 页面矩阵全量核对、#148 重交互岛统一收口（含表格列配置/数据源）、#149 UI 双语文案、#150 无障碍与前端安全、#151 chromedp E2E、#152 人工验收清单 | 承接 UI-01 与各页面最终 UI 验收；#148 负责表格列配置与重交互岛收口，不新增后端能力面 |

## 7. 本文验收与变更纪律

- 本文为双语文档，`mise run docs-check` 校验镜像、语言切换链接、相对链接与索引；合并前 `mise run verify` 必须通过。
- 评审通过前状态保持“草案，待评审”；评审时必须逐项确认第 3–5 节处置，尤其是 #33 对外壳/错误码、#31 已落于[数据模型](../data-model.md)的兼容字段列、#35 对 K8s exec 帧的定稿。
- 能力新增、移除或变更时，同步更新本矩阵、双语镜像、[规格索引](./README.md) 与对应 ADR/规格，不得只改代码。

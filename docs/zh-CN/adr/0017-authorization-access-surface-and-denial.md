# ADR 0017：授权判定链、访问面与拒绝语义

[English](../../en/adr/0017-authorization-access-surface-and-denial.md)

> 状态：草案（待评审）

## 背景

[系统架构](../architecture.md)要求授权每请求按数据库事实求值、token 不携带授权；矩阵 AUTH-06/07/08/11、API-02、ENV-07 与 schema 仍需 #32 固定权限目录与动作集、6 个内置角色模板、平台/团队双通道、环境授权边/标签/限时例外、对象归属/共享的边界、403/404 语义与防枚举、模块开关门控顺序、访问面元数据及多租户隔离；#43/#57/#58/#60 依赖这些规则落地路由注册表、权限目录、判定引擎与覆盖测试。

## 决策

规范目录、模板、元数据字段与拒绝矩阵见[安全基线](../specs/security-baseline.md)（草案，待评审）第 5–6 节，本 ADR 固定以下决策：

- **逐请求求值与无授权缓存**：每个请求从数据库事实构建 `AuthzContext`：用户状态、平台角色、各团队成员关系与团队角色、`environment_grants`/`environment_tags`/有效的 `environment_grant_exceptions`、`object_ownership`/`object_shares`、会话/API Key 状态及 `modules.*`；token 与 API Key 不携带角色或权限声明。允许请求内 memoize，禁止跨请求授权结果缓存；`authz_epoch` 只能作为未来有界缓存的失效提示，不作为授权事实。
- **中间件顺序**：请求 ID/恢复/安全头 → 路由匹配与元数据 → **模块门控（关闭或 `system_settings` 不可读时认证前 404，防枚举、fail-closed）** → 限流（ADR 0012）→ 认证 → CSRF/Origin（Cookie/公开表单非安全方法）→ 授权 → handler/service → 审计 → 响应。模块门控位于认证之前（实现矩阵“模块关闭时端点认证前 404”的要求），页面与 API 共用 service 与授权规则，禁止 handler 复制授权。
- **双通道与授权级别**：
  - 平台通道使用 `roles(team_id IS NULL)` 的权限；平台角色的读权限可在无显式环境授权时读取所有未删除环境（平台只读/运维通道），但集合订阅/跨环境访问按安全基线 5.6 留痕；写操作仍受权限、环境策略、模块门控与 break-glass 约束。
  - 团队通道按团队 T 独立求值：T 的有效成员 + T 的团队角色能力 + 授予 T 的环境范围（授权边/标签/例外，级别 `environment:read` < `environment:use` < `environment:manage`，高级隐含低级）。**不得跨团队/跨通道并集权限或环境范围**；任一单一通道完整满足即通过。`environment:manage` 及 `environment:create/delete/claim` 仅平台专属。
  - 对象层以 `object_ownership` 为唯一归属事实源，服务端剥离 `containix.*`/`com.docker.compose.*` 标签；`object_shares` 只授予 `reference` 引用权（不是读取/使用/删除权）；`config:share`/`secret:share` 仅平台通道角色持有。无归属对象对环境范围用户可见，认领 `environment:claim` 仅平台专属。
- **权限目录与角色模板**：静态目录以 `resource:action` 精确匹配，`*` 仅内置 `platform_admin` 可持有；不设权限表。目录覆盖矩阵全部资源动作（含 `node_file`、`image:scan`、`:share`、`secret` 无 `read`），并定义 6 个内置模板：`platform_admin`、`platform_operator`、`platform_viewer`、`team_owner`、`team_operator`、`team_viewer`。写入角色/团队角色/API Key 时校验表达式属于目录、无重复、无越权：团队角色与团队密钥不得超过签发人当前团队权限且不得含平台专属动作，禁止自我提权，保持最后平台管理员与最后团队 owner。
- **访问面元数据**：每条路由（页面、片段、API、SSE、WS、机器、内部、探针）必须在路由注册表声明 `surface`、`auth`、`module`、`permission`、`scope`、`csrf`、`elevation`、`audit`、`rate_limit`；未声明不得注册。`GET /api/v1/access-surface` 从同一元数据、模块门控与当前 `AuthzContext` 生成当前作用域的 `allowed`/有效权限/页面菜单项，供 UI 显隐、路由守卫与后端拒绝共用；无消费方的条目不登记，机器/内部路由不出现在 UI 访问面。
- **401/403/404 与防枚举**：未认证或凭据无效/过期/吊销/owner 失效 → 401（HTML 全页 GET 可 303 到登录页且 `return_to` 仅站内相对路径）；模块关闭 → 认证前 404；已认证但权限/通道/平台专属/环境范围不足 → 403；CSRF/Origin 失败 → 403；需 break-glass 而缺失/无效 → 403 `ELEVATION_REQUIRED`；对象层不可见/不存在/无对象权限 → 404 且响应体与不存在一致，批量任一不可见整批 404；限流 → 429。越权写与拒绝按路由审计元数据写 `outcome=denied` 审计（响应不泄露原因），限流拒绝不写审计；平台只读通道/break-glass 的集合订阅每条写一条 allow 审计。
- **SSE/WS 重校验**：建连前完成认证/授权，事件逐条按当前数据库事实过滤；连接存活期间每 15s 心跳复核、最迟不超过 30s 重新求值会话/权限/环境可见性，失效先发 SSE `reset`（`auth_changed`）或 WebSocket 私有关闭码关闭。容器/Pod 日志、exec 与 Docker 事件流是实时流不补发，按订阅时可见性快照与当前资源权限检查（细节与 #35 对齐）。
- **多租户隔离**：所有查询带作用域约束（env/team/object），不依赖前端显隐；跨表环境一致性由 service 事务校验；团队 API Key 访问平台资源一律 403；对象归属/共享不跨环境；文件对象键与审计/日志不得跨租户泄露内容；平台通道访问按 5.6 留痕。

## 备选方案

- 把角色/权限写入 JWT 或 API Key 以减少查询：无法即时响应停用、移出团队或权限撤销，且与“每请求按数据库事实求值”硬约束冲突，否决。
- 进程内长期授权缓存（如 `authz_epoch` 缓存）：多副本失效与即时撤销难以保证；本 ADR 决定不做跨请求缓存，`authz_epoch` 只可作为未来有界缓存的提示，否决当前引入。
- 按路由手写 `if role == ...` 检查：页面、片段、API、机器端点易漏且与访问面不一致；改为统一路由元数据与 service 判定引擎，否决分散检查。
- 跨团队权限/环境授权并集：会放大权限（团队 A 的能力 + 团队 B 的授权组合），矩阵明确“按团队分别求值、不得并集”，否决。
- 对象层拒绝返回 403：会泄露对象存在性；矩阵要求对象层 404、范围层 403，否决 403。
- 模块关闭时先认证再 404：与矩阵“认证前 404”及防枚举冲突，否决。
- 平台角色绕过审计直接访问所有环境：平台只读/运维通道必要但必须留痕，否则无法满足 ENV-07/AUD-01，否决无审计绕过。
- 环境授权使用通配或角色能力自动推导环境权限：削弱最小权限与显式授权边，否决。

## 后果

- 每个请求需读取多张授权相关表并求值（可请求内 memoize），数据库读压力上升；换取即时撤销、多副本一致与简单失效模型。可对查询加索引/批量化，但不得放宽事实源与时间边界。
- 路由注册表成为强制契约：#43 必须先建元数据与覆盖测试，#60 校验页面/片段/API/机器路由全部声明权限且无越权泄露；新增路由未声明元数据会导致测试失败。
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

// Package authzengine 实现逐请求授权判定引擎（安全基线 §5/§6、ADR 0017）。
//
// 关键边界：
//   - 每个请求（或每次显式调用）都从数据库事实构建 AuthzContext：用户状态、
//     平台角色与团队角色/权限、有效团队关系、environment_grants 与有效期内
//     environment_grant_exceptions、object_ownership/object_shares 以及 API Key
//     状态；不跨请求缓存授权结果，仅允许请求内 memoize（环境/团队存在性、对象
//     归属等惰性读取）。会话令牌/过期/吊销/代际有效性由 #49 Authenticator 在
//     认证阶段校验，本引擎仍逐请求重新校验用户 is_active/deleted_at；API Key
//     主体则在每次调用时重新读取 api_keys 当前状态。environment_tags 不是运行时
//     授权事实源；schema 当前无 authz_epoch 列，本引擎不引入跨请求缓存，未来若
//     实现有界缓存只能把 epoch 当作失效提示，不作为授权事实。
//   - 命名空间隔离：目录动作复用 internal/authz.Action 静态目录，环境范围级别
//     复用 internal/authz.ScopeLevel（read < use < manage）；两者不互相转换，
//     范围级别的 environment:manage 不授予平台专属的 environment:manage 动作。
//   - 平台通道：平台角色（roles.team_id IS NULL）动作；内置
//     platform_admin/platform_operator/platform_viewer 对全部未删除环境自动拥有
//     全局环境范围，自定义平台角色仅通过 environment_grants(subject_type=user)
//     与有效用户例外获得环境范围。platform_admin 仍受路由权限、模块门控、
//     对象/专项策略、break-glass 与审计约束。
//   - 团队通道：按团队分别求值（有效成员 + 该团队角色动作 + 该团队 grant/例外
//     范围），不跨团队或跨通道并集；直接用户 grant 只与平台通道动作组合。
//   - 对象层：对象列表/详情/list/read/logs 不按归属额外隐藏；其他对象级操作须
//     同时满足角色动作 + 环境范围 + 对象规则（归属用户/归属团队、环境 manage
//     级别、平台通道管理者；无归属对象可用；object_shares 仅授予 reference，
//     不授予详情/exec/更新/删除/共享；share 需归属者或管理者；认领
//     environment:claim 为平台专属动作）。缺少对象权限或对象不存在统一返回
//     404（与不存在相同响应）；批量通过 AuthorizeObjects 预检，任一失败整批
//     404，不部分执行。
//   - 拒绝语义：环境范围/角色通道不足返回 403；环境不存在或已软删除返回 404；
//     对象层拒绝返回 404；未知表达式、损坏角色/密钥权限、缺失上下文一律
//     fail-closed 拒绝。
//   - 审计：网关已按 RouteMeta.audit=["denial"] 写拒绝/对象 404 审计，本引擎
//     Authorize 不重复写拒绝事件；平台只读通道（仅内置 platform_viewer）的集合/
//     导出访问与 SSE/WS 订阅在通过 WithAuditSink 注入 sink 时写一条 allow 审计
//     （Outcome=allow）；app.NewWithStore 以同一 audit.Writer 构造 audit.Sink 并
//     默认注入 authzengine.WithAuditSink 与网关 GateServices.AuditSink；
//     break-glass 允许事件由网关 elevation 阶段写
//     authorization.elevation_granted。审计事件只含固定原因与主体/路由上下文，
//     不含秘密。
//   - API Key：本包按 api_keys 表事实只读求值（personal 密钥以 owner 全通道求值
//     并按非空 permissions 收窄；team 密钥仅走指定团队通道、权限为密钥
//     permissions ∩ 签发人该团队当前权限与范围，平台资源一律 403；owner
//     停用/删除、移出团队、团队软删除/密钥吊销/过期即时失效）。#63 已将默认
//     StoreAPIKeyProvider 补齐 owner 有效性与团队未删除/成员校验，并与 identity
//     共用同一 provider；Engine 新增团队签发与可管理团队查询入口。
package authzengine

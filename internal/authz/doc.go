// Package authz 提供安全基线 §5.3–§5.5 的静态权限目录、内置角色模板与权限表达式校验。
//
// 本包是权限目录与角色模板的唯一静态事实源（不设权限表、不修改 schema），供
// #58 判定引擎、#59 团队角色 API、#60 覆盖测试、#62 契约生成与路由元数据校验
// （internal/httpx）复用；本包不实现逐请求授权判定（#58）、HTTP 路由或数据库访问。
//
// 关键边界：
//   - 权限目录表达式为精确的 `resource:action`（小写 ASCII 字母/数字与下划线），
//     另仅有内置 platform_admin 模板可持有 `*`；不接受其他通配符、别名或隐式动作。
//   - 环境范围级别 `environment:read` < `environment:use` < `environment:manage`
//     属于独立命名空间（ScopeLevel），只表示环境可见范围/页面入口最小级别，不能当
//     作目录动作展开，也不授予平台专属的 `environment:manage` 动作。目录动作
//     （Action）同样不能当作范围级别使用，两者无隐式转换。
//   - 表达式校验 fail-closed：未知/畸形表达式、重复项、越权或团队禁用动作均拒绝；
//     团队角色与团队 API Key 不得包含平台专属动作或 `config:share`/`secret:share`，
//     且不得超过签发人当前有效权限；任何 API Key 不得写入 `*`。
package authz

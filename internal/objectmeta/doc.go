// Package objectmeta 提供对象标签安全归一化工具（issue #60）。
//
// 安全基线 §5.3 与 ADR 0017 规定：资源归属唯一事实源是 object_ownership，
// 服务端必须剥离 containix.* 与 com.docker.compose.* 标签且不信标签。
// 当前对象相关 M4 路由尚未全部落地；本包提供可复用、fail-closed 的标签剥离
// 实现，M4 服务/适配器在读取 Docker/Compose 对象元数据时必须先经本包剥离，
// 再用于响应、日志或策略输入，且授权判定只读数据库事实、不得从标签推导归属、
// 权限或标签策略。
package objectmeta

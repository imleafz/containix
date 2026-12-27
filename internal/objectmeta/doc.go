// Package objectmeta 提供对象标签安全归一化工具（issue #60）。
//
// 安全基线 §5.3 与 ADR 0017 规定：资源归属唯一事实源是 object_ownership，
// 服务端必须剥离 containix.* 与 com.docker.compose.* 标签且不信标签。
// IsReservedLabel 在判定前解码多层 JSON 风格转义并移除键中任意位置的 Unicode
// 空白/控制/格式/零宽/不可见/BOM 字符并做大小写折叠（非保留键保持原样），
// StripReservedNested 通过反射递归剥离任意 typed map/slice/array/interface/指针
// 嵌套（含 map[any] 等 interface 键解包）并保留具体容器类型，StripReservedJSON
// 处理 JSON 序列化边界。本包是标签归一化/剥离的单一事实源，#59 的
// internal/authzadmin 历史标签 helper 直接复用本包。
//
// 当前对象相关 M4 路由尚未全部落地；本包提供可复用、fail-closed 的标签剥离
// 实现，M4 服务/适配器在读取 Docker/Compose 对象元数据时必须先经本包剥离，
// 再用于响应、日志或策略输入，且授权判定只读数据库事实、不得从标签推导归属、
// 权限或标签策略。
package objectmeta

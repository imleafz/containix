package authzadmin

import "github.com/imleafz/containix/internal/objectmeta"

// 保留标签命名空间与剥离逻辑的单一事实源位于 internal/objectmeta（issue #60）。
// authzadmin 保留历史导出 API 以兼容 #59 的 service/测试调用，所有判定与剥离
// 行为直接复用 objectmeta，确保两个入口的转义、不可见字符规范化、反射 typed
// 嵌套与 JSON 边界语义完全一致，避免两份实现漂移。
const (
	// ReservedNamespaceContainix 是平台保留标签命名空间（containix.*）。
	ReservedNamespaceContainix = objectmeta.ReservedNamespaceContainix
	// ReservedNamespaceCompose 是 Docker Compose 保留标签命名空间（com.docker.compose.*）。
	ReservedNamespaceCompose = objectmeta.ReservedNamespaceCompose
)

// ErrInvalidLabelJSON 表示待剥离的 JSON 不是单个合法 JSON 值。
var ErrInvalidLabelJSON = objectmeta.ErrInvalidLabelJSON

// IsReservedObjectLabel 报告标签键是否为平台保留标签（containix.* 或
// com.docker.compose.*，含命名空间根与字面量/多层转义、不可见字符伪装）。
func IsReservedObjectLabel(key string) bool { return objectmeta.IsReservedLabel(key) }

// IsReservedLabel 报告标签键是否属于必须剥离的平台/Compose 保留命名空间。
// 详细规范化规则见 internal/objectmeta.IsReservedLabel。
func IsReservedLabel(key string) bool { return objectmeta.IsReservedLabel(key) }

// HasReservedObjectLabel 报告标签表中是否存在任意保留标签。
func HasReservedObjectLabel(labels map[string]string) bool {
	return objectmeta.HasReservedLabel(labels)
}

// HasReservedLabel 报告标签表中是否存在任意保留标签。
func HasReservedLabel(labels map[string]string) bool {
	return objectmeta.HasReservedLabel(labels)
}

// StripReservedLabels 返回剥离 containix.* 与 com.docker.compose.* 标签后的新副本。
// 不修改调用方输入；空/nil 输入返回非 nil 空 map，非保留键保持原样。
func StripReservedLabels(labels map[string]string) map[string]string {
	return objectmeta.StripReservedLabels(labels)
}

// StripReservedNested 递归剥离任意嵌套 typed map/slice/array/interface/指针中的
// 保留标签键，返回保持具体容器类型的副本且不修改输入；interface 键 map 同样解包
// 判定后剥离。
func StripReservedNested(value any) any {
	return objectmeta.StripReservedNested(value)
}

// StripReservedJSON 解析 raw JSON（任意嵌套对象/数组），剥离任意层级的保留标签键
// 并返回重新序列化的紧凑 JSON；非法/空/多值 JSON 返回 ErrInvalidLabelJSON。
func StripReservedJSON(raw []byte) ([]byte, error) {
	return objectmeta.StripReservedJSON(raw)
}

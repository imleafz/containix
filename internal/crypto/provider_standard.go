//go:build !containix_private_crypto

package crypto

// NewDefaultProvider 返回默认公开构建选择的 provider（标准密码实现）。
// 私有构建通过带 //go:build containix_private_crypto 的私有叠加文件提供同名
// 函数，公开仓库不包含该文件，因此公开仓库在 containix_private_crypto 标签下
// 编译失败（fail-closed）。
func NewDefaultProvider() (Provider, error) {
	return NewStandardProvider()
}

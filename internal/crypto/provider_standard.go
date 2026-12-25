//go:build !containix_private_crypto

package crypto

// NewDefaultProvider 返回默认公开构建选择的 provider。
//
// 状态：草案（待评审）。标准 provider 的 AES-256-GCM 等实现由 #41 补齐；
// 在此之前返回 ErrProviderUnavailable。私有构建通过带
// //go:build containix_private_crypto 的私有叠加文件提供同名函数，公开仓库不包含
// 该文件，因此公开仓库在 containix_private_crypto 标签下编译失败（fail-closed）。
func NewDefaultProvider() (Provider, error) {
	return nil, ErrProviderUnavailable
}

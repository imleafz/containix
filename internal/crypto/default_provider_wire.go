package crypto

// 编译期接缝：公开仓库在 containix_private_crypto 标签下没有 NewDefaultProvider
// 定义（provider_standard.go 被排除，私有叠加文件不在公开仓库），因此该引用会使
// 私有标签的公开构建直接编译失败（fail-closed）；私有叠加层提供同名函数后通过。
var _ func() (Provider, error) = NewDefaultProvider

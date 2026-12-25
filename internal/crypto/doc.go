// Package crypto 定义 Containix CryptoSuite 的契约、信封与密钥环格式常量、
// 错误语义以及默认构建的 provider 接缝。
//
// 状态：草案（待评审，issue #37）。本包当前只包含接口、常量与最小骨架，不实现
// 任何密码算法；标准实现（AES-256-GCM、密钥环加载与轮换等）由 #41 承接，配置与
// 组合根由 #38 承接。公开仓库与公开二进制不得包含国密或私有实现；私有实现通过
// 构建标签 containix_private_crypto 的私有叠加层注入。规范与决策见
// docs/zh-CN/specs/crypto-suite-and-keyring.md 与 ADR 0025。
package crypto

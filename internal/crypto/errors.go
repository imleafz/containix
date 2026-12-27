package crypto

import "errors"

// 稳定错误语义。所有错误文本不得包含密钥材料、明文、nonce、密文或配置值。
// 调用方使用 errors.Is 判定错误类别，不得依赖错误文本做安全决策。
var (
	// ErrProviderUnavailable 表示当前构建没有可用 provider（标准 provider 由 #41 实现）。
	ErrProviderUnavailable = errors.New("crypto: provider unavailable")
	// ErrCapabilityUnsupported 表示 provider 不支持请求的能力。
	ErrCapabilityUnsupported = errors.New("crypto: capability unsupported")
	// ErrUnsupportedAlgorithm 表示算法标识未被当前 provider 注册。
	ErrUnsupportedAlgorithm = errors.New("crypto: unsupported algorithm")
	// ErrKeyringMissing 表示未配置密钥环而操作需要密钥。
	ErrKeyringMissing = errors.New("crypto: keyring missing")
	// ErrKeyringInvalid 表示密钥环文件/结构校验失败。
	ErrKeyringInvalid = errors.New("crypto: keyring invalid")
	// ErrKeyNotFound 表示 key_id 不在当前密钥环中。
	ErrKeyNotFound = errors.New("crypto: key not found")
	// ErrKeyRetired 表示 key_id 已退役，禁止加密、解密或验签。
	ErrKeyRetired = errors.New("crypto: key retired")
	// ErrKeyNotPrimary 表示写路径请求的密钥不是该用途的主用密钥。
	ErrKeyNotPrimary = errors.New("crypto: key is not primary")
	// ErrKeyAlgorithmMismatch 表示信封、请求与密钥条目的算法不一致。
	ErrKeyAlgorithmMismatch = errors.New("crypto: key algorithm mismatch")
	// ErrKeyExpired 表示主用密钥已超过 not_after，禁止新写入/新签名。
	ErrKeyExpired = errors.New("crypto: key past not_after")
	// ErrEnvelopeInvalid 表示信封 JSON、必填字段、编码或格式非法。
	ErrEnvelopeInvalid = errors.New("crypto: envelope invalid")
	// ErrEnvelopeVersionUnsupported 表示信封版本不受支持。
	ErrEnvelopeVersionUnsupported = errors.New("crypto: envelope version unsupported")
	// ErrEnvelopeTooLarge 表示信封或字段超过大小上限。
	ErrEnvelopeTooLarge = errors.New("crypto: envelope too large")
	// ErrPlaintextTooLarge 表示明文超过大小上限。
	ErrPlaintextTooLarge = errors.New("crypto: plaintext too large")
	// ErrContextInvalid 表示上下文绑定格式非法。
	ErrContextInvalid = errors.New("crypto: context invalid")
	// ErrContextMismatch 表示信封上下文与调用方期望上下文不一致。
	ErrContextMismatch = errors.New("crypto: context mismatch")
	// ErrDecryptFailed 表示 AEAD 认证解密失败（不区分标签错误与密文篡改）。
	ErrDecryptFailed = errors.New("crypto: decrypt failed")
	// ErrRandomFailed 表示随机源失败。
	ErrRandomFailed = errors.New("crypto: random source failed")
	// ErrMACInvalid 表示 MAC 校验失败。
	ErrMACInvalid = errors.New("crypto: mac invalid")
	// ErrRetiredData 表示数据仍引用退役/移除的密钥。
	ErrRetiredData = errors.New("crypto: data references retired key")
	// ErrPasswordTooLong 表示口令输入超过安全基线最大字节上限。
	ErrPasswordTooLong = errors.New("crypto: password too long")
	// ErrPasswordHashInvalid 表示 PHC 口令哈希字符串非法或参数不受支持。
	ErrPasswordHashInvalid = errors.New("crypto: password hash invalid")
)

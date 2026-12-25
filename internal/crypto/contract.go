package crypto

import (
	"context"
	"crypto/cipher"
	"hash"
)

const (
	// EnvelopeVersion 是当前 v1 信封格式版本。
	EnvelopeVersion = 1
	// EnvelopeAADPrefix 是 AEAD 关联数据的前缀。
	EnvelopeAADPrefix = "containix-envelope-v1"
	// EnvelopeFieldVersion、... 是 v1 信封的规范 JSON 字段名。
	EnvelopeFieldVersion    = "v"
	EnvelopeFieldAlg        = "alg"
	EnvelopeFieldKeyID      = "key_id"
	EnvelopeFieldNonce      = "nonce"
	EnvelopeFieldCiphertext = "ciphertext"
	EnvelopeFieldContext    = "context"

	// MaxPlaintextBytes 是单条明文上限（512 KiB）。
	MaxPlaintextBytes = 512 << 10
	// MaxEnvelopeBytes 是序列化信封 JSON 上限（1 MiB）。
	MaxEnvelopeBytes = 1 << 20
	// MaxContextBytes 是上下文绑定字符串上限（UTF-8 字节）。
	MaxContextBytes = 256
	// MaxKeyIDBytes 是 key_id 上限。
	MaxKeyIDBytes = 64
	// MaxAlgIDBytes 是 alg 标识上限。
	MaxAlgIDBytes = 32
	// MaxKeyringFileBytes 是密钥环文件读取上限（256 KiB）。
	MaxKeyringFileBytes = 256 << 10
	// MaxKeyringKeys 是单个密钥环最大密钥条目数。
	MaxKeyringKeys = 64
	// GCMNonceSize 是标准 profile 的 GCM nonce 字节数。
	GCMNonceSize = 12
	// GCMTagSize 是标准 profile 的 GCM 认证标签字节数。
	GCMTagSize = 16
	// MinKeyMaterialBytes/MaxKeyMaterialBytes 是单个密钥材料长度范围。
	MinKeyMaterialBytes = 16
	MaxKeyMaterialBytes = 64
	// MaxPasswordBytes 是口令哈希输入上限（与安全基线一致）。
	MaxPasswordBytes = 1024
)

const (
	// KeyringVersion 是当前密钥环 JSON 版本。
	KeyringVersion = 1
	// PurposeEnvelope 是 *_encrypted 信封加密密钥用途。
	PurposeEnvelope = "envelope"
	// PurposeAuditAnchor 是审计锚点 HMAC 密钥用途。
	PurposeAuditAnchor = "audit_anchor"
	// PurposeCursor 是游标签名 HMAC 密钥用途。
	PurposeCursor = "cursor"

	// KeyStatePrimary 是主用状态：唯一可写（加密/新 HMAC）密钥。
	KeyStatePrimary = "primary"
	// KeyStateSecondary 是次用状态：仅可解密/验签历史数据。
	KeyStateSecondary = "secondary"
	// KeyStateRetired 是退役状态：禁止任何使用，不得携带 material。
	KeyStateRetired = "retired"
)

const (
	// 公开标准 profile 的算法标识；私有 provider 的算法标识另在其私有规格注册，
	// 不得冒用这些标识。
	AlgAES256GCM  = "aes-256-gcm"
	AlgHMACSHA256 = "hmac-sha256"
	AlgSHA256     = "sha256"
	AlgHKDFSHA256 = "hkdf-sha256"
	AlgArgon2id   = "argon2id"
	AlgEd25519    = "ed25519"

	// StandardProviderID 是公开标准 provider 的固定标识。
	StandardProviderID = "standard"
	// PrivateBuildTag 是私有叠加层构建标签；公开仓库不得包含正向使用该标签的文件。
	PrivateBuildTag = "containix_private_crypto"
)

// Capability 是 CryptoSuite 能力类别。
type Capability string

const (
	CapabilityAEAD         Capability = "aead"
	CapabilityRandom       Capability = "random"
	CapabilityHash         Capability = "hash"
	CapabilityHMAC         Capability = "hmac"
	CapabilityKDF          Capability = "kdf"
	CapabilityPasswordHash Capability = "password_hash"
	CapabilitySignature    Capability = "signature"
)

// Algorithm 描述 provider 注册的一个算法及其能力类别。
type Algorithm struct {
	ID         string
	Capability Capability
	KeyBytes   int
}

// Envelope 是 *_encrypted 列保存的 v1 信封 JSON。
type Envelope struct {
	Version    int    `json:"v"`
	Alg        string `json:"alg"`
	KeyID      string `json:"key_id"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
	Context    string `json:"context"`
}

// Keyring 是 CONTAINIX_KEYRING_FILE 的 v1 JSON 结构。
type Keyring struct {
	Version int   `json:"version"`
	Keys    []Key `json:"keys"`
}

// Key 是密钥环中的单个密钥条目。retired 条目不得携带 material。
type Key struct {
	ID        string `json:"id"`
	Purpose   string `json:"purpose"`
	Alg       string `json:"alg"`
	State     string `json:"state"`
	Material  string `json:"material,omitempty"`
	CreatedAt string `json:"created_at"`
	NotAfter  string `json:"not_after,omitempty"`
}

// Provider 是算法原语提供者。标准实现由 #41 提供，私有实现由私有叠加层提供。
// 实现不得隐式回退：未知算法、初始化失败或随机源失败必须返回错误。
type Provider interface {
	ID() string
	Algorithms() []Algorithm
	RandomBytes(n int) ([]byte, error)
	NewAEAD(alg string, key []byte) (cipher.AEAD, error)
	NewHMAC(alg string, key []byte) (hash.Hash, error)
	Hash(alg string, data []byte) ([]byte, error)
	DeriveKey(alg string, secret, salt, info []byte, length int) ([]byte, error)
	PasswordHasher(alg string) (PasswordHasher, error)
	Sign(alg string, key, message []byte) ([]byte, error)
	Verify(alg string, publicKey, message, signature []byte) error
}

// PasswordHasher 是口令哈希能力。编码使用带算法标识与参数的 PHC 字符串，
// 使验证可按算法分发；未知算法或低于策略的参数必须显式处理，绝不静默降级。
type PasswordHasher interface {
	ID() string
	Hash(password []byte) (encoded string, err error)
	Verify(password []byte, encoded string) (ok bool, needsRehash bool, err error)
}

// CryptoSuite 是服务层消费的装配后门面。写路径总是使用当前主用密钥，读路径
// 按信封 key_id 选择主用/次用密钥；未知/退役密钥、未知算法、上下文不匹配与
// 认证失败一律返回错误，绝不回退明文或其他算法。
type CryptoSuite interface {
	ProviderID() string
	Encrypt(plaintext []byte, context string) (string, error)
	Decrypt(envelope, context string) ([]byte, error)
	SignMAC(purpose string, message []byte) (keyID string, mac []byte, err error)
	VerifyMAC(purpose, keyID string, message, mac []byte) error
	RandomBytes(n int) ([]byte, error)
	Hash(alg string, data []byte) ([]byte, error)
	HMAC(alg string, key, message []byte) ([]byte, error)
	DeriveKey(alg string, secret, salt, info []byte, length int) ([]byte, error)
	PasswordHasher(alg string) (PasswordHasher, error)
	Sign(alg string, key, message []byte) ([]byte, error)
	Verify(alg string, publicKey, message, signature []byte) error
}

// KeyringLoader 负责读取并校验密钥环文件；实现由 #41 提供。
type KeyringLoader interface {
	LoadKeyring(path string) (*Keyring, error)
}

// RotateOptions 控制双读单写重加密任务；BatchSize 默认 100、上限 1000。
type RotateOptions struct {
	BatchSize int
	DryRun    bool
	FailFast  bool
}

// RotateReport 是重加密批次报告，只包含计数与 key_id，不含明文或密文。
type RotateReport struct {
	Scanned        int64
	Rotated        int64
	Skipped        int64
	Failed         int64
	RemainingByKey map[string]int64
}

// Rotator 通过主用密钥重加密历史信封（实现由 #41 提供）。每行使用条件更新
// （乐观并发）避免覆盖并发写入，重复执行幂等；可由 #15 任务租约保证单实例。
type Rotator interface {
	Rotate(ctx context.Context, opts RotateOptions) (RotateReport, error)
}

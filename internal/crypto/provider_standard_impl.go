package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"io"
)

// standardProvider 是公开构建使用的标准密码 provider 实现。
// 它只注册公开标准 profile 的算法，不包含任何私有/国密实现。
type standardProvider struct{}

var _ Provider = (*standardProvider)(nil)

// NewStandardProvider 构造标准密码 provider。公开默认构建通过
// NewDefaultProvider 使用它；私有叠加层也可以显式组合它以读取历史标准密文。
func NewStandardProvider() (Provider, error) {
	return &standardProvider{}, nil
}

func (p *standardProvider) ID() string { return StandardProviderID }

func (p *standardProvider) Algorithms() []Algorithm {
	return []Algorithm{
		{ID: AlgAES256GCM, Capability: CapabilityAEAD, KeyBytes: 32},
		{ID: AlgHMACSHA256, Capability: CapabilityHMAC, KeyBytes: 32},
		{ID: AlgSHA256, Capability: CapabilityHash, KeyBytes: 0},
		{ID: AlgHKDFSHA256, Capability: CapabilityKDF, KeyBytes: 0},
	}
}

func (p *standardProvider) RandomBytes(n int) ([]byte, error) {
	if n < 0 {
		return nil, fmt.Errorf("%w: negative length", ErrRandomFailed)
	}
	if n == 0 {
		return []byte{}, nil
	}
	buf := make([]byte, n)
	// 每次调用都读取全局 crypto/rand.Reader（CSPRNG）；失败清空并返回错误，
	// 绝不回退到 math/rand、时间种子或零值。
	if _, err := io.ReadFull(cryptorand.Reader, buf); err != nil {
		clear(buf)
		return nil, fmt.Errorf("%w: %v", ErrRandomFailed, safeRandomError(err))
	}
	return buf, nil
}

func safeRandomError(err error) error {
	if err == nil {
		return nil
	}
	// 只保留固定类别，避免底层读取器错误文本进入上层错误。
	return errors.New("random source unavailable")
}

func (p *standardProvider) NewAEAD(alg string, key []byte) (cipher.AEAD, error) {
	switch alg {
	case AlgAES256GCM:
		if len(key) != 32 {
			return nil, fmt.Errorf("%w: aes-256-gcm requires a 32-byte key", ErrKeyAlgorithmMismatch)
		}
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid aes key", ErrKeyAlgorithmMismatch)
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			return nil, fmt.Errorf("%w: cannot construct gcm", ErrProviderUnavailable)
		}
		return aead, nil
	default:
		return nil, fmt.Errorf("%w", ErrUnsupportedAlgorithm)
	}
}

func (p *standardProvider) NewHMAC(alg string, key []byte) (hash.Hash, error) {
	switch alg {
	case AlgHMACSHA256:
		if len(key) != 32 {
			return nil, fmt.Errorf("%w: hmac-sha256 requires a 32-byte key", ErrKeyAlgorithmMismatch)
		}
		return hmac.New(sha256.New, key), nil
	default:
		return nil, fmt.Errorf("%w", ErrUnsupportedAlgorithm)
	}
}

func (p *standardProvider) Hash(alg string, data []byte) ([]byte, error) {
	switch alg {
	case AlgSHA256:
		sum := sha256.Sum256(data)
		out := make([]byte, len(sum))
		copy(out, sum[:])
		return out, nil
	default:
		return nil, fmt.Errorf("%w", ErrUnsupportedAlgorithm)
	}
}

func (p *standardProvider) DeriveKey(alg string, secret, salt, info []byte, length int) ([]byte, error) {
	switch alg {
	case AlgHKDFSHA256:
		if length < 1 || length > 64 {
			return nil, fmt.Errorf("%w: hkdf-sha256 output length must be 1..64", ErrCapabilityUnsupported)
		}
		out, err := hkdf.Key(sha256.New, secret, salt, string(info), length)
		if err != nil {
			return nil, fmt.Errorf("%w: hkdf derivation failed", ErrCapabilityUnsupported)
		}
		return out, nil
	default:
		return nil, fmt.Errorf("%w", ErrUnsupportedAlgorithm)
	}
}

func (p *standardProvider) PasswordHasher(alg string) (PasswordHasher, error) {
	if alg == AlgArgon2id {
		// Argon2id 接入与 PHC 参数锁定由 #49 引入 golang.org/x/crypto/argon2 完成。
		return nil, fmt.Errorf("%w: argon2id is scheduled for #49", ErrCapabilityUnsupported)
	}
	return nil, fmt.Errorf("%w", ErrUnsupportedAlgorithm)
}

func (p *standardProvider) Sign(alg string, key, message []byte) ([]byte, error) {
	if alg == AlgEd25519 {
		return nil, fmt.Errorf("%w: ed25519 signing is reserved and not enabled", ErrCapabilityUnsupported)
	}
	return nil, fmt.Errorf("%w", ErrUnsupportedAlgorithm)
}

func (p *standardProvider) Verify(alg string, publicKey, message, signature []byte) error {
	if alg == AlgEd25519 {
		return fmt.Errorf("%w: ed25519 verification is reserved and not enabled", ErrCapabilityUnsupported)
	}
	return fmt.Errorf("%w", ErrUnsupportedAlgorithm)
}

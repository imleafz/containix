package crypto

import (
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

var contextPattern = regexp.MustCompile(`^containix:v1:[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*:[A-Za-z0-9_.:@-]{1,128}$`)

// ValidateContext 校验规范上下文格式
// containix:v1:<table>.<column>:<record-key> 及长度上限。
func ValidateContext(context string) error {
	if len(context) == 0 || len(context) > MaxContextBytes || !contextPattern.MatchString(context) {
		return ErrContextInvalid
	}
	return nil
}

// EnvelopeContext 构造规范上下文：containix:v1:<table>.<column>:<recordKey>。
func EnvelopeContext(table, column, recordKey string) (string, error) {
	ctx := "containix:v1:" + table + "." + column + ":" + recordKey
	if err := ValidateContext(ctx); err != nil {
		return "", err
	}
	return ctx, nil
}

type parsedEnvelope struct {
	env        Envelope
	nonce      []byte
	ciphertext []byte
}

// decodeBase64URLNoPaddingStrict 拒绝空串、填充、空白（含 CR/LF）、非法字符与
// 非规范尾随位；信封与密钥环材料共用同一严格解码规则。
func decodeBase64URLNoPaddingStrict(raw string) ([]byte, error) {
	if raw == "" || strings.ContainsAny(raw, "= \t\r\n") {
		return nil, errors.New("invalid base64url without padding")
	}
	out, err := base64.RawURLEncoding.Strict().DecodeString(raw)
	if err != nil {
		return nil, errors.New("invalid base64url without padding")
	}
	return out, nil
}

func decodeBase64URLStrict(raw string) ([]byte, error) {
	out, err := decodeBase64URLNoPaddingStrict(raw)
	if err != nil {
		return nil, ErrEnvelopeInvalid
	}
	return out, nil
}

func parseEnvelope(raw string) (*parsedEnvelope, error) {
	if len(raw) > MaxEnvelopeBytes {
		return nil, ErrEnvelopeTooLarge
	}
	if !utf8.ValidString(raw) {
		return nil, ErrEnvelopeInvalid
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return nil, ErrEnvelopeInvalid
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, ErrEnvelopeInvalid
	}

	seen := make(map[string]bool, 6)
	var env Envelope
	haveV := false
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, ErrEnvelopeInvalid
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, ErrEnvelopeInvalid
		}
		if seen[key] {
			return nil, ErrEnvelopeInvalid
		}
		seen[key] = true
		switch key {
		case EnvelopeFieldVersion:
			valTok, err := dec.Token()
			if err != nil {
				return nil, ErrEnvelopeInvalid
			}
			num, ok := valTok.(json.Number)
			if !ok || num.String() != "1" {
				// 缺失/类型错误/未知版本统一按版本不支持拒绝（不降级解析）。
				return nil, ErrEnvelopeVersionUnsupported
			}
			env.Version = EnvelopeVersion
			haveV = true
		case EnvelopeFieldAlg, EnvelopeFieldKeyID, EnvelopeFieldNonce, EnvelopeFieldCiphertext, EnvelopeFieldContext:
			valTok, err := dec.Token()
			if err != nil {
				return nil, ErrEnvelopeInvalid
			}
			str, ok := valTok.(string)
			if !ok {
				return nil, ErrEnvelopeInvalid
			}
			switch key {
			case EnvelopeFieldAlg:
				env.Alg = str
			case EnvelopeFieldKeyID:
				env.KeyID = str
			case EnvelopeFieldNonce:
				env.Nonce = str
			case EnvelopeFieldCiphertext:
				env.Ciphertext = str
			case EnvelopeFieldContext:
				env.Context = str
			}
		default:
			return nil, ErrEnvelopeInvalid
		}
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, ErrEnvelopeInvalid
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
		return nil, ErrEnvelopeInvalid
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, ErrEnvelopeInvalid
	}
	if !haveV {
		return nil, ErrEnvelopeVersionUnsupported
	}
	for _, field := range []string{EnvelopeFieldAlg, EnvelopeFieldKeyID, EnvelopeFieldNonce, EnvelopeFieldCiphertext, EnvelopeFieldContext} {
		if !seen[field] {
			return nil, ErrEnvelopeInvalid
		}
	}
	if len(env.Alg) == 0 || len(env.Alg) > MaxAlgIDBytes || !algIDPattern.MatchString(env.Alg) {
		return nil, ErrEnvelopeInvalid
	}
	if len(env.KeyID) == 0 || len(env.KeyID) > MaxKeyIDBytes || !keyIDPattern.MatchString(env.KeyID) {
		return nil, ErrEnvelopeInvalid
	}
	if err := ValidateContext(env.Context); err != nil {
		return nil, err
	}
	nonce, err := decodeBase64URLStrict(env.Nonce)
	if err != nil {
		return nil, err
	}
	if len(nonce) == 0 {
		return nil, ErrEnvelopeInvalid
	}
	if env.Alg == AlgAES256GCM && len(nonce) != GCMNonceSize {
		return nil, ErrEnvelopeInvalid
	}
	if allZero(nonce) {
		return nil, ErrEnvelopeInvalid
	}
	ciphertext, err := decodeBase64URLStrict(env.Ciphertext)
	if err != nil {
		return nil, err
	}
	if len(ciphertext) < GCMTagSize {
		return nil, ErrEnvelopeInvalid
	}
	return &parsedEnvelope{env: env, nonce: nonce, ciphertext: ciphertext}, nil
}

func allZero(b []byte) bool {
	var acc byte
	for _, v := range b {
		acc |= v
	}
	return acc == 0
}

func encodeEnvelopeCanonical(env Envelope) (string, error) {
	raw, err := json.Marshal(env)
	if err != nil {
		return "", ErrEnvelopeInvalid
	}
	if len(raw) > MaxEnvelopeBytes {
		return "", ErrEnvelopeTooLarge
	}
	return string(raw), nil
}

func envelopeAAD(alg, keyID, context string) []byte {
	capacity := len(EnvelopeAADPrefix) + 1 + 1 + 1 + len(alg) + 1 + len(keyID) + 1 + len(context)
	aad := make([]byte, 0, capacity)
	aad = append(aad, EnvelopeAADPrefix...)
	aad = append(aad, 0)
	aad = append(aad, '1')
	aad = append(aad, 0)
	aad = append(aad, alg...)
	aad = append(aad, 0)
	aad = append(aad, keyID...)
	aad = append(aad, 0)
	aad = append(aad, context...)
	return aad
}

func macInput(keyID string, message []byte) []byte {
	out := make([]byte, 0, len(keyID)+1+len(message))
	out = append(out, keyID...)
	out = append(out, 0)
	out = append(out, message...)
	return out
}

func constantTimeStringEqual(a, b string) bool {
	ah := sha256.Sum256([]byte(a))
	bh := sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(ah[:], bh[:]) == 1
}

// Suite 是标准/私有 provider 共享的信封与密钥环门面实现。
type Suite struct {
	provider Provider
	keyring  *compiledKeyring
	algs     map[string]Algorithm
	now      func() time.Time
}

var _ CryptoSuite = (*Suite)(nil)

// NewCryptoSuite 用给定 provider 与密钥环（可为 nil，表示无密钥环单进程模式）
// 构造 CryptoSuite。密钥环会在构造时按 provider 重新严格校验。
func NewCryptoSuite(provider Provider, keyring *Keyring) (*Suite, error) {
	if provider == nil {
		return nil, ErrProviderUnavailable
	}
	var compiled *compiledKeyring
	if keyring != nil {
		var err error
		compiled, err = compileKeyring(provider, keyring)
		if err != nil {
			return nil, err
		}
	}
	return &Suite{
		provider: provider,
		keyring:  compiled,
		algs:     providerAlgorithms(provider),
		now:      time.Now,
	}, nil
}

// NewDefaultSuite 使用默认 provider（公开构建为标准 provider）与给定只读密钥环
// 路径构造 CryptoSuite。path 为空表示未配置密钥环：加解密等需要密钥的写/读操作
// 将 fail-closed 返回 ErrKeyringMissing，但随机/哈希/KDF 能力仍可用。
func NewDefaultSuite(keyringPath string) (*Suite, error) {
	provider, err := NewDefaultProvider()
	if err != nil {
		return nil, err
	}
	if keyringPath == "" {
		return NewCryptoSuite(provider, nil)
	}
	kr, err := NewFileKeyringLoader(provider).LoadKeyring(keyringPath)
	if err != nil {
		return nil, err
	}
	return NewCryptoSuite(provider, kr)
}

func (s *Suite) ProviderID() string { return s.provider.ID() }

// Algorithms 返回当前 provider 注册的算法列表副本。
func (s *Suite) Algorithms() []Algorithm {
	out := s.provider.Algorithms()
	if len(out) == 0 {
		return nil
	}
	cp := make([]Algorithm, len(out))
	copy(cp, out)
	return cp
}

// KeyStatus 返回不含密钥材料的密钥状态摘要。
func (s *Suite) KeyStatus() []KeyStatus {
	if s.keyring == nil {
		return nil
	}
	cp := make([]KeyStatus, len(s.keyring.statuses))
	copy(cp, s.keyring.statuses)
	return cp
}

func (s *Suite) envelopePrimary() (*compiledKey, error) {
	if s.keyring == nil {
		return nil, ErrKeyringMissing
	}
	key := s.keyring.primary[PurposeEnvelope]
	if key == nil {
		return nil, fmt.Errorf("%w: no envelope primary key", ErrKeyringMissing)
	}
	return key, nil
}

func (s *Suite) newAEAD(alg string, key []byte) (cipher.AEAD, error) {
	meta, ok := s.algs[alg]
	if !ok || meta.Capability != CapabilityAEAD {
		return nil, ErrUnsupportedAlgorithm
	}
	aead, err := s.provider.NewAEAD(alg, key)
	if err != nil {
		return nil, err
	}
	if aead == nil {
		return nil, ErrProviderUnavailable
	}
	return aead, nil
}

// Encrypt 使用 envelope 用途 primary 密钥与随机 12 字节 nonce 生成 v1 信封 JSON。
func (s *Suite) Encrypt(plaintext []byte, context string) (string, error) {
	if err := ValidateContext(context); err != nil {
		return "", err
	}
	if len(plaintext) > MaxPlaintextBytes {
		return "", ErrPlaintextTooLarge
	}
	primary, err := s.envelopePrimary()
	if err != nil {
		return "", err
	}
	if primary.expired(s.now()) {
		return "", ErrKeyExpired
	}
	aead, err := s.newAEAD(primary.alg, primary.material)
	if err != nil {
		return "", err
	}
	nonceSize := aead.NonceSize()
	if nonceSize <= 0 || nonceSize > 64 {
		return "", ErrProviderUnavailable
	}
	nonce, err := s.provider.RandomBytes(nonceSize)
	if err != nil {
		clear(nonce)
		return "", fmt.Errorf("%w", ErrRandomFailed)
	}
	if len(nonce) != nonceSize {
		clear(nonce)
		return "", ErrRandomFailed
	}
	if allZero(nonce) {
		clear(nonce)
		return "", ErrRandomFailed
	}
	aad := envelopeAAD(primary.alg, primary.id, context)
	ciphertext := aead.Seal(nil, nonce, plaintext, aad)
	if ciphertext == nil {
		clear(nonce)
		return "", ErrCapabilityUnsupported
	}
	env := Envelope{
		Version:    EnvelopeVersion,
		Alg:        primary.alg,
		KeyID:      primary.id,
		Nonce:      base64.RawURLEncoding.EncodeToString(nonce),
		Ciphertext: base64.RawURLEncoding.EncodeToString(ciphertext),
		Context:    context,
	}
	out, err := encodeEnvelopeCanonical(env)
	if err != nil {
		clear(ciphertext)
		clear(nonce)
		return "", err
	}
	return out, nil
}

// Decrypt 严格解析 v1 信封、校验上下文与密钥状态并以 AEAD 认证解密。
func (s *Suite) Decrypt(envelope, context string) ([]byte, error) {
	parsed, err := parseEnvelope(envelope)
	if err != nil {
		return nil, err
	}
	if !constantTimeStringEqual(parsed.env.Context, context) {
		return nil, ErrContextMismatch
	}
	meta, ok := s.algs[parsed.env.Alg]
	if !ok || meta.Capability != CapabilityAEAD {
		return nil, ErrUnsupportedAlgorithm
	}
	if s.keyring == nil {
		return nil, ErrKeyringMissing
	}
	key := s.keyring.byID[parsed.env.KeyID]
	if key == nil {
		return nil, ErrKeyNotFound
	}
	if key.purpose != PurposeEnvelope {
		return nil, fmt.Errorf("%w: %w", ErrKeyNotFound, ErrKeyAlgorithmMismatch)
	}
	if key.state == KeyStateRetired {
		return nil, ErrKeyRetired
	}
	if key.state != KeyStatePrimary && key.state != KeyStateSecondary {
		return nil, ErrKeyNotFound
	}
	if key.alg != parsed.env.Alg {
		return nil, ErrKeyAlgorithmMismatch
	}
	aead, err := s.newAEAD(parsed.env.Alg, key.material)
	if err != nil {
		if errors.Is(err, ErrUnsupportedAlgorithm) || errors.Is(err, ErrCapabilityUnsupported) {
			return nil, err
		}
		return nil, ErrDecryptFailed
	}
	if len(parsed.nonce) != aead.NonceSize() {
		return nil, ErrEnvelopeInvalid
	}
	if len(parsed.ciphertext) < aead.Overhead() {
		return nil, ErrEnvelopeInvalid
	}
	aad := envelopeAAD(parsed.env.Alg, parsed.env.KeyID, parsed.env.Context)
	plaintext, err := aead.Open(nil, parsed.nonce, parsed.ciphertext, aad)
	if err != nil {
		clear(plaintext)
		return nil, ErrDecryptFailed
	}
	if len(plaintext) > MaxPlaintextBytes {
		clear(plaintext)
		return nil, ErrPlaintextTooLarge
	}
	return plaintext, nil
}

// NeedsReencrypt 报告信封是否未使用当前 envelope 主用密钥/算法。
func (s *Suite) NeedsReencrypt(envelope string) (bool, error) {
	parsed, err := parseEnvelope(envelope)
	if err != nil {
		return false, err
	}
	primary, err := s.envelopePrimary()
	if err != nil {
		return false, err
	}
	return parsed.env.KeyID != primary.id || parsed.env.Alg != primary.alg, nil
}

// Reencrypt 用当前 envelope 主用密钥重新加密既有信封（同一明文与上下文）。
func (s *Suite) Reencrypt(envelope, context string) (string, error) {
	plaintext, err := s.Decrypt(envelope, context)
	if err != nil {
		return "", err
	}
	defer clear(plaintext)
	return s.Encrypt(plaintext, context)
}

// SignMAC 使用指定用途主用 HMAC 密钥签名，输入编码为 key_id || 0x00 || message。
func (s *Suite) SignMAC(purpose string, message []byte) (string, []byte, error) {
	switch purpose {
	case PurposeAuditAnchor, PurposeCursor:
	default:
		return "", nil, keyringInvalid("purpose does not support MAC")
	}
	if s.keyring == nil {
		return "", nil, ErrKeyringMissing
	}
	key := s.keyring.primary[purpose]
	if key == nil {
		return "", nil, fmt.Errorf("%w: no primary key for purpose %s", ErrKeyringMissing, purpose)
	}
	if key.expired(s.now()) {
		return "", nil, ErrKeyExpired
	}
	mac, err := s.macWithKey(key, key.id, message)
	if err != nil {
		return "", nil, err
	}
	return key.id, mac, nil
}

// VerifyMAC 按 key_id 查找主用/次用 HMAC 密钥并常量时间验证 MAC。
func (s *Suite) VerifyMAC(purpose, keyID string, message, mac []byte) error {
	if s.keyring == nil {
		return ErrKeyringMissing
	}
	key := s.keyring.byID[keyID]
	if key == nil {
		return ErrKeyNotFound
	}
	if key.purpose != purpose {
		return fmt.Errorf("%w: %w", ErrKeyNotFound, ErrKeyAlgorithmMismatch)
	}
	if key.state == KeyStateRetired {
		return ErrKeyRetired
	}
	if key.state != KeyStatePrimary && key.state != KeyStateSecondary {
		return ErrKeyNotFound
	}
	expected, err := s.macWithKey(key, keyID, message)
	if err != nil {
		return err
	}
	if !hmac.Equal(expected, mac) {
		return ErrMACInvalid
	}
	return nil
}

func (s *Suite) macWithKey(key *compiledKey, keyID string, message []byte) ([]byte, error) {
	meta, ok := s.algs[key.alg]
	if !ok {
		return nil, ErrUnsupportedAlgorithm
	}
	if meta.Capability != CapabilityHMAC {
		return nil, ErrUnsupportedAlgorithm
	}
	h, err := s.provider.NewHMAC(key.alg, key.material)
	if err != nil {
		if errors.Is(err, ErrUnsupportedAlgorithm) || errors.Is(err, ErrCapabilityUnsupported) {
			return nil, err
		}
		return nil, ErrCapabilityUnsupported
	}
	input := macInput(keyID, message)
	_, _ = h.Write(input)
	return h.Sum(nil), nil
}

func (s *Suite) RandomBytes(n int) ([]byte, error) {
	if n < 0 {
		return nil, ErrRandomFailed
	}
	out, err := s.provider.RandomBytes(n)
	if err != nil {
		clear(out)
		return nil, fmt.Errorf("%w", ErrRandomFailed)
	}
	if len(out) != n {
		clear(out)
		return nil, ErrRandomFailed
	}
	return out, nil
}

func (s *Suite) Hash(alg string, data []byte) ([]byte, error) {
	return s.provider.Hash(alg, data)
}

func (s *Suite) HMAC(alg string, key, message []byte) ([]byte, error) {
	h, err := s.provider.NewHMAC(alg, key)
	if err != nil {
		return nil, err
	}
	_, _ = h.Write(message)
	return h.Sum(nil), nil
}

func (s *Suite) DeriveKey(alg string, secret, salt, info []byte, length int) ([]byte, error) {
	if alg == AlgHKDFSHA256 && (length < 1 || length > 64) {
		return nil, fmt.Errorf("%w: hkdf output length must be 1..64", ErrCapabilityUnsupported)
	}
	return s.provider.DeriveKey(alg, secret, salt, info, length)
}

func (s *Suite) PasswordHasher(alg string) (PasswordHasher, error) {
	return s.provider.PasswordHasher(alg)
}

func (s *Suite) Sign(alg string, key, message []byte) ([]byte, error) {
	return s.provider.Sign(alg, key, message)
}

func (s *Suite) Verify(alg string, publicKey, message, signature []byte) error {
	return s.provider.Verify(alg, publicKey, message, signature)
}

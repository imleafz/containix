// Package testkeys 提供仅用于测试的固定/随机密钥环、CryptoSuite 与固定向量。
//
// 所有常量材料都是公开的测试数据，不是生产秘密；生产密钥必须由
// CONTAINIX_KEYRING_FILE 指向的只读密钥环提供。本包不进入任何生产二进制，
// 只复用 internal/crypto 的标准 provider（不新增算法或私有路径）。
package testkeys

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/imleafz/containix/internal/crypto"
)

// TestBaseTime 是固定测试密钥的 created_at 时间戳（UTC RFC3339）。
const TestBaseTime = "2026-01-01T00:00:00Z"

// 固定测试 key_id（公开常量，仅测试使用）。
const (
	EnvelopePrimaryID   = "test-env-2026-primary"
	EnvelopeSecondaryID = "test-env-2025-secondary"
	EnvelopeRetiredID   = "test-env-2024-retired"
	AnchorPrimaryID     = "test-anchor-2026-primary"
	CursorPrimaryID     = "test-cursor-2026-primary"
)

// Material 返回确定性的 32 字节测试密钥材料（seed 递增填充）。
// 仅用于测试向量与可复现断言，禁止用于任何生产用途。
func Material(seed byte) []byte {
	out := make([]byte, 32)
	for i := range out {
		out[i] = seed + byte(i)
	}
	return out
}

// Key 构造单个测试密钥条目；retired 状态不携带 material（符合密钥环严格校验）。
func Key(id, purpose, alg, state string, seed byte, createdAt string) crypto.Key {
	k := crypto.Key{
		ID:        id,
		Purpose:   purpose,
		Alg:       alg,
		State:     state,
		CreatedAt: createdAt,
	}
	if state != crypto.KeyStateRetired {
		k.Material = base64.RawURLEncoding.EncodeToString(Material(seed))
	}
	return k
}

// Keyring 返回一份全新的固定测试密钥环（含 envelope 主用/次用/退役、
// audit_anchor 主用与 cursor 主用），每次调用返回独立副本。
func Keyring() *crypto.Keyring {
	return &crypto.Keyring{
		Version: crypto.KeyringVersion,
		Keys: []crypto.Key{
			Key(EnvelopePrimaryID, crypto.PurposeEnvelope, crypto.AlgAES256GCM, crypto.KeyStatePrimary, 0x11, TestBaseTime),
			Key(EnvelopeSecondaryID, crypto.PurposeEnvelope, crypto.AlgAES256GCM, crypto.KeyStateSecondary, 0x22, TestBaseTime),
			Key(EnvelopeRetiredID, crypto.PurposeEnvelope, crypto.AlgAES256GCM, crypto.KeyStateRetired, 0, TestBaseTime),
			Key(AnchorPrimaryID, crypto.PurposeAuditAnchor, crypto.AlgHMACSHA256, crypto.KeyStatePrimary, 0x33, TestBaseTime),
			Key(CursorPrimaryID, crypto.PurposeCursor, crypto.AlgHMACSHA256, crypto.KeyStatePrimary, 0x44, TestBaseTime),
		},
	}
}

// Provider 返回标准 provider；初始化失败会立即使测试失败。
func Provider(t testing.TB) crypto.Provider {
	t.Helper()
	p, err := crypto.NewDefaultProvider()
	if err != nil {
		t.Fatalf("testkeys: NewDefaultProvider: %v", err)
	}
	return p
}

// SuiteFor 按给定密钥环构造标准 CryptoSuite；nil 表示无密钥环单进程模式。
func SuiteFor(t testing.TB, kr *crypto.Keyring) *crypto.Suite {
	t.Helper()
	suite, err := crypto.NewCryptoSuite(Provider(t), kr)
	if err != nil {
		t.Fatalf("testkeys: NewCryptoSuite: %v", err)
	}
	return suite
}

// Suite 使用固定测试密钥环构造标准 CryptoSuite。
func Suite(t testing.TB) *crypto.Suite {
	t.Helper()
	return SuiteFor(t, Keyring())
}

// RandomKeyring 使用 crypto.GenerateKeyringKey 为 envelope、audit_anchor、cursor
// 各生成一份随机材料的测试密钥环；每次调用材料均不同。
func RandomKeyring(t testing.TB) *crypto.Keyring {
	t.Helper()
	return RandomKeyringWithPrefix(t, "random")
}

// RandomKeyringWithPrefix 与 RandomKeyring 相同，但 key_id 使用指定前缀，
// 便于在多实例/多场景测试中区分。前缀必须满足 key_id 字符规则。
func RandomKeyringWithPrefix(t testing.TB, prefix string) *crypto.Keyring {
	t.Helper()
	if prefix == "" {
		prefix = "random"
	}
	p := Provider(t)
	kr := &crypto.Keyring{Version: crypto.KeyringVersion}
	now := time.Now().UTC()
	specs := []struct {
		suffix  string
		purpose string
		alg     string
	}{
		{"envelope", crypto.PurposeEnvelope, crypto.AlgAES256GCM},
		{"anchor", crypto.PurposeAuditAnchor, crypto.AlgHMACSHA256},
		{"cursor", crypto.PurposeCursor, crypto.AlgHMACSHA256},
	}
	for _, s := range specs {
		next, err := crypto.GenerateKeyringKey(kr, p, prefix+"-"+s.suffix, s.purpose, s.alg, now)
		if err != nil {
			t.Fatalf("testkeys: generate %s key: %v", s.purpose, err)
		}
		kr = next
	}
	return kr
}

// MarshalKeyring 把密钥环编码为严格 JSON（省略空 not_after，不包含未知字段）。
func MarshalKeyring(t testing.TB, kr *crypto.Keyring) []byte {
	t.Helper()
	if kr == nil {
		t.Fatal("testkeys: nil keyring")
	}
	data, err := json.MarshalIndent(kr, "", "  ")
	if err != nil {
		t.Fatalf("testkeys: marshal keyring: %v", err)
	}
	return append(data, '\n')
}

// WriteKeyring 把密钥环以 0600 权限写入新的临时目录并返回路径，
// 可直接作为 CONTAINIX_KEYRING_FILE 或 crypto.NewDefaultSuite 的输入。
func WriteKeyring(t testing.TB, kr *crypto.Keyring) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "keyring")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatalf("testkeys: mkdir keyring dir: %v", err)
	}
	path := filepath.Join(dir, "keyring.json")
	if err := os.WriteFile(path, MarshalKeyring(t, kr), 0o600); err != nil {
		t.Fatalf("testkeys: write keyring: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("testkeys: stat keyring: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("testkeys: keyring mode = %o, want 600", info.Mode().Perm())
	}
	return path
}

// EnvelopeContext 构造 v1 信封上下文（表、列、记录标识）。
func EnvelopeContext(t testing.TB, table, column, recordKey string) string {
	t.Helper()
	ctx, err := crypto.EnvelopeContext(table, column, recordKey)
	if err != nil {
		t.Fatalf("testkeys: EnvelopeContext(%q,%q,%q): %v", table, column, recordKey, err)
	}
	return ctx
}

// Encrypt 用 suite 加密明文并绑定表/列/记录上下文，失败立即使测试失败。
func Encrypt(t testing.TB, suite *crypto.Suite, plaintext []byte, table, column, recordKey string) string {
	t.Helper()
	raw, err := suite.Encrypt(plaintext, EnvelopeContext(t, table, column, recordKey))
	if err != nil {
		t.Fatalf("testkeys: Encrypt: %v", err)
	}
	return raw
}

// Decrypt 解密由 Encrypt 生成的 v1 信封，失败立即使测试失败。
func Decrypt(t testing.TB, suite *crypto.Suite, envelope, table, column, recordKey string) []byte {
	t.Helper()
	plain, err := suite.Decrypt(envelope, EnvelopeContext(t, table, column, recordKey))
	if err != nil {
		t.Fatalf("testkeys: Decrypt: %v", err)
	}
	return plain
}

// EnvelopeVector 是固定的 v1 信封测试向量：用固定密钥环解密必须还原 Plaintext。
// Envelope 由标准 provider 生成一次后固化，用于跨下游回归格式/AAD/严格解析。
type EnvelopeVector struct {
	Name      string
	Context   string
	Plaintext string
	Envelope  string
}

// FixedEnvelopes 是公开测试向量（对应固定测试密钥环的 envelope 主用密钥）。
var FixedEnvelopes = []EnvelopeVector{
	{
		Name:      "empty-plaintext",
		Context:   "containix:v1:user_totp.secret_encrypted:user-1",
		Plaintext: "",
		Envelope:  `{"v":1,"alg":"aes-256-gcm","key_id":"test-env-2026-primary","nonce":"tCrwYphPEGMAZ6YS","ciphertext":"H0HZZA8KEk0eLlNVr76iMA","context":"containix:v1:user_totp.secret_encrypted:user-1"}`,
	},
	{
		Name:      "greeting",
		Context:   "containix:v1:environments.kubeconfig_encrypted:env-123",
		Plaintext: "hello containix",
		Envelope:  `{"v":1,"alg":"aes-256-gcm","key_id":"test-env-2026-primary","nonce":"1FgaajEo3qVb7zAo","ciphertext":"RWBiyjefSMeHIRBctYqxNtDAYZMsTxGdOkieMnsI-w","context":"containix:v1:environments.kubeconfig_encrypted:env-123"}`,
	},
}

// MACVector 是固定 HMAC 测试向量：Suite.VerifyMAC 必须接受该 MAC。
type MACVector struct {
	Purpose string
	KeyID   string
	Message string
	MAC     string // base64url（无填充）
}

// FixedMACs 是公开测试向量（对应固定测试密钥环的 audit_anchor / cursor 主用密钥）。
var FixedMACs = []MACVector{
	{Purpose: crypto.PurposeAuditAnchor, KeyID: AnchorPrimaryID, Message: "audit-anchor-vector", MAC: "CDpPjo-u9EU4Q-EmP2gL5g3at_LlUJgUM4mw6U5Rt8o"},
	{Purpose: crypto.PurposeCursor, KeyID: CursorPrimaryID, Message: "cursor-vector", MAC: "fIa7W5ZbmvvARe2cA8_fP1BXte8GwxPn5G2-syMOIko"},
}

// DecodeMAC 解码固定向量中的 base64url MAC。
func DecodeMAC(t testing.TB, raw string) []byte {
	t.Helper()
	mac, err := base64.RawURLEncoding.Strict().DecodeString(raw)
	if err != nil {
		t.Fatalf("testkeys: decode MAC vector: %v", err)
	}
	return mac
}

// Describe 返回不含密钥材料的固定 key_id 列表摘要（调试用）。
func Describe(kr *crypto.Keyring) string {
	if kr == nil {
		return "keyring(nil)"
	}
	out := ""
	for i, k := range kr.Keys {
		if i > 0 {
			out += ","
		}
		out += fmt.Sprintf("%s/%s/%s", k.ID, k.Purpose, k.State)
	}
	return out
}

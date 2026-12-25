package testkeys_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/imleafz/containix/internal/crypto"
	"github.com/imleafz/containix/internal/testutil/testkeys"
)

func TestKeyringIsStrictAndLoadable(t *testing.T) {
	kr := testkeys.Keyring()
	if kr.Version != crypto.KeyringVersion {
		t.Fatalf("version = %d", kr.Version)
	}
	if err := crypto.ValidateKeyring(testkeys.Provider(t), kr); err != nil {
		t.Fatalf("fixed keyring invalid: %v", err)
	}
	// 固定测试材料是公开常量：不允许被误当作非确定性随机值。
	if bytes.Equal(testkeys.Material(0x11), testkeys.Material(0x22)) {
		t.Fatal("deterministic test materials collided")
	}
	// 密钥环不包含真实秘密；材料为公开测试常量且每个条目独立编码。
	for _, key := range kr.Keys {
		if key.State == crypto.KeyStateRetired {
			if key.Material != "" {
				t.Fatalf("retired key %q carries material", key.ID)
			}
			continue
		}
		raw, err := base64.RawURLEncoding.DecodeString(key.Material)
		if err != nil || len(raw) != 32 {
			t.Fatalf("key %q material invalid: len=%d err=%v", key.ID, len(raw), err)
		}
	}
	// Loader 严格解析 JSON 并接受固定密钥环；WriteKeyring 写出 0600 文件。
	path := testkeys.WriteKeyring(t, kr)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("keyring mode = %o, want 600", info.Mode().Perm())
	}
	loaded, err := crypto.NewFileKeyringLoader(testkeys.Provider(t)).LoadKeyring(path)
	if err != nil {
		t.Fatalf("load written keyring: %v", err)
	}
	if len(loaded.Keys) != len(kr.Keys) {
		t.Fatalf("loaded keys = %d, want %d", len(loaded.Keys), len(kr.Keys))
	}
	suite, err := crypto.NewDefaultSuite(path)
	if err != nil {
		t.Fatalf("NewDefaultSuite(path): %v", err)
	}
	raw := testkeys.Encrypt(t, suite, []byte("via file"), "users", "totp_secret_encrypted", "u-1")
	if got := testkeys.Decrypt(t, suite, raw, "users", "totp_secret_encrypted", "u-1"); string(got) != "via file" {
		t.Fatalf("roundtrip via file keyring = %q", got)
	}
}

func TestFixedEnvelopeVectors(t *testing.T) {
	suite := testkeys.Suite(t)
	for _, vec := range testkeys.FixedEnvelopes {
		t.Run(vec.Name, func(t *testing.T) {
			got, err := suite.Decrypt(vec.Envelope, vec.Context)
			if err != nil {
				t.Fatalf("Decrypt fixed vector: %v", err)
			}
			if string(got) != vec.Plaintext {
				t.Fatalf("plaintext = %q, want %q", got, vec.Plaintext)
			}
			var env crypto.Envelope
			if err := json.Unmarshal([]byte(vec.Envelope), &env); err != nil {
				t.Fatalf("vector envelope JSON: %v", err)
			}
			if env.Version != 1 || env.Alg != crypto.AlgAES256GCM || env.KeyID != testkeys.EnvelopePrimaryID {
				t.Fatalf("unexpected vector header: %+v", env)
			}
			if env.Context != vec.Context {
				t.Fatalf("vector context = %q, want %q", env.Context, vec.Context)
			}
			// 上下文不匹配必须失败（AAD 绑定）。
			if _, err := suite.Decrypt(vec.Envelope, "containix:v1:user_totp.secret_encrypted:other"); !errors.Is(err, crypto.ErrContextMismatch) && !errors.Is(err, crypto.ErrDecryptFailed) {
				t.Fatalf("context mismatch error = %v", err)
			}
			// 篡改密文必须失败且不返回明文。
			tampered := tamperEnvelope(t, vec.Envelope)
			if got, err := suite.Decrypt(tampered, vec.Context); err == nil || got != nil {
				t.Fatalf("tampered vector decrypted: got=%q err=%v", got, err)
			}
		})
	}
}

func tamperEnvelope(t *testing.T, raw string) string {
	t.Helper()
	var env crypto.Envelope
	if err := json.Unmarshal([]byte(raw), &env); err != nil {
		t.Fatalf("unmarshal vector: %v", err)
	}
	ct, err := base64.RawURLEncoding.Strict().DecodeString(env.Ciphertext)
	if err != nil {
		t.Fatalf("decode ciphertext: %v", err)
	}
	ct[0] ^= 0x01
	env.Ciphertext = base64.RawURLEncoding.EncodeToString(ct)
	out, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("marshal tampered: %v", err)
	}
	return string(out)
}

func TestFixedMACVectors(t *testing.T) {
	suite := testkeys.Suite(t)
	for _, vec := range testkeys.FixedMACs {
		t.Run(string(vec.Purpose), func(t *testing.T) {
			mac := testkeys.DecodeMAC(t, vec.MAC)
			if err := suite.VerifyMAC(vec.Purpose, vec.KeyID, []byte(vec.Message), mac); err != nil {
				t.Fatalf("VerifyMAC fixed vector: %v", err)
			}
			keyID, got, err := suite.SignMAC(vec.Purpose, []byte(vec.Message))
			if err != nil {
				t.Fatalf("SignMAC: %v", err)
			}
			if keyID != vec.KeyID || !bytes.Equal(got, mac) {
				t.Fatalf("SignMAC = (%q, %x), want (%q, %x)", keyID, got, vec.KeyID, mac)
			}
			tampered := append([]byte(nil), mac...)
			tampered[0] ^= 0x80
			if err := suite.VerifyMAC(vec.Purpose, vec.KeyID, []byte(vec.Message), tampered); !errors.Is(err, crypto.ErrMACInvalid) {
				t.Fatalf("tampered MAC error = %v", err)
			}
			if err := suite.VerifyMAC(crypto.PurposeEnvelope, vec.KeyID, []byte(vec.Message), mac); err == nil {
				t.Fatal("VerifyMAC accepted envelope purpose")
			}
			if err := suite.VerifyMAC(vec.Purpose, "unknown-key-id", []byte(vec.Message), mac); !errors.Is(err, crypto.ErrKeyNotFound) {
				t.Fatalf("unknown key error = %v", err)
			}
		})
	}
}

func TestRandomKeyringsAreFreshAndValid(t *testing.T) {
	first := testkeys.RandomKeyring(t)
	second := testkeys.RandomKeyring(t)
	if err := crypto.ValidateKeyring(testkeys.Provider(t), first); err != nil {
		t.Fatalf("first random keyring invalid: %v", err)
	}
	if err := crypto.ValidateKeyring(testkeys.Provider(t), second); err != nil {
		t.Fatalf("second random keyring invalid: %v", err)
	}
	if first.Keys[0].Material == second.Keys[0].Material {
		t.Fatal("two random keyrings reused material")
	}
	prefixed := testkeys.RandomKeyringWithPrefix(t, "caseA")
	if !strings.HasPrefix(prefixed.Keys[0].ID, "caseA-") {
		t.Fatalf("unexpected prefixed key id %q", prefixed.Keys[0].ID)
	}
	suite := testkeys.SuiteFor(t, first)
	raw := testkeys.Encrypt(t, suite, []byte("random ring"), "secrets", "value_encrypted", "id-1")
	if got := testkeys.Decrypt(t, suite, raw, "secrets", "value_encrypted", "id-1"); string(got) != "random ring" {
		t.Fatalf("random ring roundtrip = %q", got)
	}
	// 另一随机密钥环不能解密（不同密钥材料）。
	if _, err := testkeys.SuiteFor(t, second).Decrypt(raw, testkeys.EnvelopeContext(t, "secrets", "value_encrypted", "id-1")); err == nil {
		t.Fatal("distinct random keyring decrypted another ring's envelope")
	}
}

func TestRetiredKeyAndMaterialRedaction(t *testing.T) {
	// 固定密钥环含 retired 条目；它不可用于解密（构造时允许但解密路径拒绝）。
	suite := testkeys.Suite(t)
	if statuses := suite.KeyStatus(); len(statuses) != 5 {
		t.Fatalf("KeyStatus len = %d, want 5", len(statuses))
	}
	kr := testkeys.Keyring()
	plain := testkeys.MarshalKeyring(t, kr)
	_ = plain
	for _, key := range kr.Keys {
		for _, rendered := range []string{key.String(), key.GoString(), key.LogValue().String()} {
			if key.Material != "" && strings.Contains(rendered, key.Material) {
				t.Fatalf("key rendering leaks material: %s", rendered)
			}
		}
	}
	if strings.Contains(testkeys.Describe(kr), "material") {
		t.Fatal("Describe leaks material marker")
	}
	// LogValue 不含材料字段。
	value := kr.LogValue()
	if strings.Contains(value.String(), "material") {
		t.Fatalf("keyring LogValue includes material: %s", value)
	}
}

func TestConcurrentSuiteUse(t *testing.T) {
	suite := testkeys.Suite(t)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ctx := testkeys.EnvelopeContext(t, "tests", "value_encrypted", "row")
			for j := 0; j < 20; j++ {
				plain := []byte("concurrent payload")
				raw, err := suite.Encrypt(plain, ctx)
				if err != nil {
					t.Errorf("Encrypt: %v", err)
					return
				}
				got, err := suite.Decrypt(raw, ctx)
				if err != nil || !bytes.Equal(got, plain) {
					t.Errorf("Decrypt: got=%q err=%v", got, err)
					return
				}
				if _, _, err := suite.SignMAC(crypto.PurposeAuditAnchor, []byte("m")); err != nil {
					t.Errorf("SignMAC: %v", err)
					return
				}
			}
			_ = i
		}(i)
	}
	wg.Wait()
}

func TestEnvelopeContextValidation(t *testing.T) {
	ctx := testkeys.EnvelopeContext(t, "environments", "kubeconfig_encrypted", "env-123")
	if !strings.HasPrefix(ctx, "containix:v1:environments.kubeconfig_encrypted:") {
		t.Fatalf("unexpected context %q", ctx)
	}
}

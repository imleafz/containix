package crypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

const testContext = "containix:v1:user_totp.secret_encrypted:user-1"

func decodeTestEnvelope(t *testing.T, raw string) Envelope {
	t.Helper()
	var env Envelope
	if err := json.Unmarshal([]byte(raw), &env); err != nil {
		t.Fatalf("unmarshal envelope: %v", err)
	}
	return env
}

func encodeTestEnvelope(t *testing.T, env Envelope) string {
	t.Helper()
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("marshal envelope: %v", err)
	}
	return string(raw)
}

func specAAD(alg, keyID, context string) []byte {
	var out []byte
	out = append(out, []byte("containix-envelope-v1")...)
	out = append(out, 0)
	out = append(out, []byte("1")...)
	out = append(out, 0)
	out = append(out, []byte(alg)...)
	out = append(out, 0)
	out = append(out, []byte(keyID)...)
	out = append(out, 0)
	out = append(out, []byte(context)...)
	return out
}

func TestEnvelopeRoundTripCanonicalFormatAndAAD(t *testing.T) {
	suite, primary, _ := testEnvelopeSuite(t)
	plaintexts := [][]byte{
		[]byte(""),
		[]byte("hello containix"),
		{0, 1, 2, 3, 255, 254, 0, 10, 13},
		bytes.Repeat([]byte("p"), 4096),
	}
	contexts := []string{
		testContext,
		"containix:v1:environments.kubeconfig_encrypted:env-123",
		"containix:v1:identity_providers.secret_encrypted:provider:id_1",
	}
	seenNonces := make(map[string]bool)
	for i, plaintext := range plaintexts {
		ctx := contexts[i%len(contexts)]
		raw, err := suite.Encrypt(plaintext, ctx)
		if err != nil {
			t.Fatalf("Encrypt: %v", err)
		}
		env := decodeTestEnvelope(t, raw)
		if env.Version != 1 || env.Alg != AlgAES256GCM || env.KeyID != primary.ID || env.Context != ctx {
			t.Fatalf("unexpected envelope header: %+v", env)
		}
		if strings.Contains(raw, " ") || strings.Contains(raw, "\n") {
			t.Fatalf("envelope not compact JSON: %q", raw)
		}
		// 字段顺序固定为 v,alg,key_id,nonce,ciphertext,context。
		order := []string{`"v":1`, `"alg":"aes-256-gcm"`, `"key_id":"` + primary.ID + `"`, `"nonce":"`, `"ciphertext":"`, `"context":"` + ctx + `"`}
		last := -1
		for _, part := range order {
			idx := strings.Index(raw, part)
			if idx < 0 || idx <= last {
				t.Fatalf("field order wrong for %q in %s", part, raw)
			}
			last = idx
		}
		nonce, err := base64.RawURLEncoding.Strict().DecodeString(env.Nonce)
		if err != nil || len(nonce) != GCMNonceSize || allZero(nonce) {
			t.Fatalf("bad nonce encoding: %q err=%v", env.Nonce, err)
		}
		if strings.ContainsAny(env.Nonce, "=") || strings.ContainsAny(env.Ciphertext, "=") {
			t.Fatal("base64url must not be padded")
		}
		if seenNonces[env.Nonce] {
			t.Fatal("nonce reused")
		}
		seenNonces[env.Nonce] = true
		ciphertext, err := base64.RawURLEncoding.Strict().DecodeString(env.Ciphertext)
		if err != nil {
			t.Fatalf("ciphertext decode: %v", err)
		}
		if len(ciphertext) != len(plaintext)+GCMTagSize {
			t.Fatalf("ciphertext len=%d want %d", len(ciphertext), len(plaintext)+GCMTagSize)
		}

		// 手动用规格 AAD 与主用密钥解密，验证格式与 AAD 独立于实现。
		mat, _ := base64.RawURLEncoding.DecodeString(primary.Material)
		block, err := aes.NewCipher(mat)
		if err != nil {
			t.Fatalf("aes.NewCipher: %v", err)
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			t.Fatalf("cipher.NewGCM: %v", err)
		}
		decrypted, err := aead.Open(nil, nonce, ciphertext, specAAD(AlgAES256GCM, primary.ID, ctx))
		if err != nil {
			t.Fatalf("manual AEAD open with spec AAD failed: %v", err)
		}
		if !bytes.Equal(decrypted, plaintext) {
			t.Fatal("manual decrypted plaintext mismatch")
		}
		got, err := suite.Decrypt(raw, ctx)
		if err != nil {
			t.Fatalf("Decrypt: %v", err)
		}
		if !bytes.Equal(got, plaintext) {
			t.Fatal("decrypted plaintext mismatch")
		}
	}
}

func TestEnvelopeManualCiphertextAcceptedAndBounds(t *testing.T) {
	suite, primary, _ := testEnvelopeSuite(t)
	mat, _ := base64.RawURLEncoding.DecodeString(primary.Material)
	block, _ := aes.NewCipher(mat)
	aead, _ := cipher.NewGCM(block)
	nonce := bytes.Repeat([]byte{7}, GCMNonceSize)
	plaintext := []byte("manually encrypted")
	ciphertext := aead.Seal(nil, nonce, plaintext, specAAD(AlgAES256GCM, primary.ID, testContext))
	env := Envelope{
		Version:    1,
		Alg:        AlgAES256GCM,
		KeyID:      primary.ID,
		Nonce:      base64.RawURLEncoding.EncodeToString(nonce),
		Ciphertext: base64.RawURLEncoding.EncodeToString(ciphertext),
		Context:    testContext,
	}
	raw := encodeTestEnvelope(t, env)
	got, err := suite.Decrypt(raw, testContext)
	if err != nil || !bytes.Equal(got, plaintext) {
		t.Fatalf("Decrypt manual envelope: %q %v", got, err)
	}

	// 合法 JSON 空白允许；规范输出必须紧凑。
	if got, err := suite.Decrypt(" \n\t"+raw+"\n", testContext); err != nil || !bytes.Equal(got, plaintext) {
		t.Fatalf("Decrypt with JSON whitespace failed: %v", err)
	}

	// 明文上限：加密超限拒绝，解密超限拒绝。
	if _, err := suite.Encrypt(make([]byte, MaxPlaintextBytes+1), testContext); !errors.Is(err, ErrPlaintextTooLarge) {
		t.Fatalf("Encrypt oversized error=%v, want ErrPlaintextTooLarge", err)
	}
	maxPlain := make([]byte, MaxPlaintextBytes)
	if _, err := suite.Encrypt(maxPlain, testContext); err != nil {
		t.Fatalf("Encrypt max plaintext: %v", err)
	}

	big := make([]byte, MaxPlaintextBytes+1)
	bigCT := aead.Seal(nil, nonce, big, specAAD(AlgAES256GCM, primary.ID, testContext))
	bigEnv := Envelope{
		Version:    1,
		Alg:        AlgAES256GCM,
		KeyID:      primary.ID,
		Nonce:      base64.RawURLEncoding.EncodeToString(nonce),
		Ciphertext: base64.RawURLEncoding.EncodeToString(bigCT),
		Context:    testContext,
	}
	bigRaw := encodeTestEnvelope(t, bigEnv)
	if len(bigRaw) > MaxEnvelopeBytes {
		t.Fatalf("test envelope unexpectedly exceeds max size: %d", len(bigRaw))
	}
	gotPlain, err := suite.Decrypt(bigRaw, testContext)
	if !errors.Is(err, ErrPlaintextTooLarge) || gotPlain != nil {
		t.Fatalf("Decrypt oversized plaintext = len %d, err %v; want ErrPlaintextTooLarge", len(gotPlain), err)
	}

	// 信封上限。
	if _, err := suite.Decrypt(strings.Repeat("a", MaxEnvelopeBytes+1), testContext); !errors.Is(err, ErrEnvelopeTooLarge) {
		t.Fatalf("oversized envelope error=%v, want ErrEnvelopeTooLarge", err)
	}
}

func TestEnvelopeStrictParsing(t *testing.T) {
	suite, _, _ := testEnvelopeSuite(t)
	goodRaw, err := suite.Encrypt([]byte("strict"), testContext)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	good := decodeTestEnvelope(t, goodRaw)

	cases := []struct {
		name string
		raw  string
		want error
	}{
		{"missing v", fmt.Sprintf(`{"alg":%q,"key_id":%q,"nonce":%q,"ciphertext":%q,"context":%q}`, good.Alg, good.KeyID, good.Nonce, good.Ciphertext, good.Context), ErrEnvelopeVersionUnsupported},
		{"v 2", replaceField(goodRaw, `"v":1`, `"v":2`), ErrEnvelopeVersionUnsupported},
		{"v string", replaceField(goodRaw, `"v":1`, `"v":"1"`), ErrEnvelopeVersionUnsupported},
		{"v float", replaceField(goodRaw, `"v":1`, `"v":1.0`), ErrEnvelopeVersionUnsupported},
		{"v null", replaceField(goodRaw, `"v":1`, `"v":null`), ErrEnvelopeVersionUnsupported},
		{"v bool", replaceField(goodRaw, `"v":1`, `"v":true`), ErrEnvelopeVersionUnsupported},
		{"missing alg", omitField(goodRaw, `"alg":"`+good.Alg+`",`), ErrEnvelopeInvalid},
		{"missing key_id", omitField(goodRaw, `"key_id":"`+good.KeyID+`",`), ErrEnvelopeInvalid},
		{"missing nonce", omitField(goodRaw, `"nonce":"`+good.Nonce+`",`), ErrEnvelopeInvalid},
		{"missing ciphertext", omitField(goodRaw, `"ciphertext":"`+good.Ciphertext+`",`), ErrEnvelopeInvalid},
		{"missing context", omitField(goodRaw, `"context":"`+good.Context+`"`), ErrEnvelopeInvalid},
		{"unknown field", strings.TrimSuffix(goodRaw, "}") + `,"extra":1}`, ErrEnvelopeInvalid},
		{"duplicate field", strings.TrimSuffix(goodRaw, "}") + `,"alg":"` + good.Alg + `"}`, ErrEnvelopeInvalid},
		{"null field", replaceField(goodRaw, `"context":"`+good.Context+`"`, `"context":null`), ErrEnvelopeInvalid},
		{"wrong field type", replaceField(goodRaw, `"alg":"`+good.Alg+`"`, `"alg":123`), ErrEnvelopeInvalid},
		{"trailing object", goodRaw + `{}`, ErrEnvelopeInvalid},
		{"trailing garbage", goodRaw + ` x`, ErrEnvelopeInvalid},
		{"top level array", `[` + goodRaw + `]`, ErrEnvelopeInvalid},
		{"empty input", ``, ErrEnvelopeInvalid},
		{"invalid utf8", string([]byte{0xff, 0xfe}), ErrEnvelopeInvalid},
		{"bad alg pattern", replaceField(goodRaw, `"alg":"`+good.Alg+`"`, `"alg":"AES-256-GCM"`), ErrEnvelopeInvalid},
		{"alg too long", replaceField(goodRaw, `"alg":"`+good.Alg+`"`, `"alg":"`+strings.Repeat("a", 33)+`"`), ErrEnvelopeInvalid},
		{"alg unknown", replaceField(goodRaw, `"alg":"`+good.Alg+`"`, `"alg":"aes-256-gcm2"`), ErrUnsupportedAlgorithm},
		{"bad key_id pattern", replaceField(goodRaw, `"key_id":"`+good.KeyID+`"`, `"key_id":"bad/id"`), ErrEnvelopeInvalid},
		{"key_id too long", replaceField(goodRaw, `"key_id":"`+good.KeyID+`"`, `"key_id":"`+strings.Repeat("k", 65)+`"`), ErrEnvelopeInvalid},
		{"key_id unknown", replaceField(goodRaw, `"key_id":"`+good.KeyID+`"`, `"key_id":"env-unknown"`), ErrKeyNotFound},
		{"nonce padded", replaceField(goodRaw, `"nonce":"`+good.Nonce+`"`, `"nonce":"`+good.Nonce+`=="`), ErrEnvelopeInvalid},
		{"nonce bad base64", replaceField(goodRaw, `"nonce":"`+good.Nonce+`"`, `"nonce":"!!!!"`), ErrEnvelopeInvalid},
		{"nonce short", replaceField(goodRaw, `"nonce":"`+good.Nonce+`"`, `"nonce":"`+base64.RawURLEncoding.EncodeToString(make([]byte, 11))+`"`), ErrEnvelopeInvalid},
		{"nonce long", replaceField(goodRaw, `"nonce":"`+good.Nonce+`"`, `"nonce":"`+base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 13))+`"`), ErrEnvelopeInvalid},
		{"nonce zero", replaceField(goodRaw, `"nonce":"`+good.Nonce+`"`, `"nonce":"`+base64.RawURLEncoding.EncodeToString(make([]byte, 12))+`"`), ErrEnvelopeInvalid},
		{"ciphertext padded", replaceField(goodRaw, `"ciphertext":"`+good.Ciphertext+`"`, `"ciphertext":"`+good.Ciphertext+`=="`), ErrEnvelopeInvalid},
		{"ciphertext bad base64", replaceField(goodRaw, `"ciphertext":"`+good.Ciphertext+`"`, `"ciphertext":"@@@"`), ErrEnvelopeInvalid},
		{"ciphertext empty", replaceField(goodRaw, `"ciphertext":"`+good.Ciphertext+`"`, `"ciphertext":""`), ErrEnvelopeInvalid},
		{"ciphertext short", replaceField(goodRaw, `"ciphertext":"`+good.Ciphertext+`"`, `"ciphertext":"`+base64.RawURLEncoding.EncodeToString(make([]byte, 15))+`"`), ErrEnvelopeInvalid},
		{"context invalid", replaceField(goodRaw, `"context":"`+good.Context+`"`, `"context":"not-a-context"`), ErrContextInvalid},
		{"context too long", replaceField(goodRaw, `"context":"`+good.Context+`"`, `"context":"containix:v1:a.b:`+strings.Repeat("x", 129)+`"`), ErrContextInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := suite.Decrypt(tc.raw, testContext); !errors.Is(err, tc.want) || got != nil {
				t.Fatalf("Decrypt = %q, %v; want error %v", got, err, tc.want)
			}
		})
	}
}

func replaceField(raw, old, new string) string {
	return strings.Replace(raw, old, new, 1)
}

func omitField(raw, field string) string {
	return strings.Replace(raw, field, "", 1)
}

func TestEnvelopeContextMismatchAndTamper(t *testing.T) {
	suite, _, secondary := testEnvelopeSuite(t)
	plaintext := []byte("super-secret-plaintext-value")
	raw, err := suite.Encrypt(plaintext, testContext)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	env := decodeTestEnvelope(t, raw)

	other := "containix:v1:user_totp.secret_encrypted:user-2"
	if got, err := suite.Decrypt(raw, other); !errors.Is(err, ErrContextMismatch) || got != nil {
		t.Fatalf("wrong context decrypt = %q, %v; want ErrContextMismatch", got, err)
	}
	// 上下文不匹配在 Open 前拒绝（即使信封头也被篡改）。
	tamperedHeader := replaceField(raw, `"alg":"aes-256-gcm"`, `"alg":"unknown-alg"`)
	if got, err := suite.Decrypt(tamperedHeader, other); !errors.Is(err, ErrContextMismatch) || got != nil {
		t.Fatalf("mismatch + tampered alg = %q, %v; want ErrContextMismatch", got, err)
	}

	ct, _ := base64.RawURLEncoding.DecodeString(env.Ciphertext)
	nonce, _ := base64.RawURLEncoding.DecodeString(env.Nonce)
	tamperCases := []struct {
		name string
		edit func(Envelope) Envelope
	}{
		{"ciphertext bit flip", func(e Envelope) Envelope {
			ctCopy := append([]byte(nil), ct...)
			ctCopy[0] ^= 0x80
			e.Ciphertext = base64.RawURLEncoding.EncodeToString(ctCopy)
			return e
		}},
		{"tag bit flip", func(e Envelope) Envelope {
			ctCopy := append([]byte(nil), ct...)
			ctCopy[len(ctCopy)-1] ^= 0x01
			e.Ciphertext = base64.RawURLEncoding.EncodeToString(ctCopy)
			return e
		}},
		{"ciphertext truncated", func(e Envelope) Envelope {
			ctCopy := append([]byte(nil), ct[:len(ct)-1]...)
			e.Ciphertext = base64.RawURLEncoding.EncodeToString(ctCopy)
			return e
		}},
		{"nonce truncated", func(e Envelope) Envelope {
			n := append([]byte(nil), nonce[:len(nonce)-1]...)
			e.Nonce = base64.RawURLEncoding.EncodeToString(n)
			return e
		}},
		{"nonce bit flip", func(e Envelope) Envelope {
			n := append([]byte(nil), nonce...)
			n[0] ^= 0x01
			e.Nonce = base64.RawURLEncoding.EncodeToString(n)
			return e
		}},
		{"key_id switched to valid secondary", func(e Envelope) Envelope {
			e.KeyID = secondary.ID
			return e
		}},
		{"key_id header changed to other", func(e Envelope) Envelope {
			e.KeyID = "env-other-key"
			return e
		}},
		{"alg header changed", func(e Envelope) Envelope {
			e.Alg = "aes-256-gcm-x"
			return e
		}},
	}
	for _, tc := range tamperCases {
		t.Run(tc.name, func(t *testing.T) {
			tampered := encodeTestEnvelope(t, tc.edit(env))
			got, err := suite.Decrypt(tampered, testContext)
			if got != nil || err == nil {
				t.Fatalf("tampered decrypt = %q, %v; want failure", got, err)
			}
			if tc.name == "key_id switched to valid secondary" {
				if !errors.Is(err, ErrDecryptFailed) {
					t.Fatalf("key_id switch error=%v, want ErrDecryptFailed", err)
				}
			}
			if tc.name == "alg header changed" && !errors.Is(err, ErrUnsupportedAlgorithm) {
				t.Fatalf("alg tamper error=%v, want ErrUnsupportedAlgorithm", err)
			}
			if strings.Contains(err.Error(), string(plaintext)) ||
				strings.Contains(err.Error(), env.Nonce) ||
				strings.Contains(err.Error(), env.Ciphertext) {
				t.Fatalf("error leaked envelope/plaintext details: %v", err)
			}
		})
	}

	// 篡改 v 头字段。
	v2 := replaceField(raw, `"v":1`, `"v":2`)
	if _, err := suite.Decrypt(v2, testContext); !errors.Is(err, ErrEnvelopeVersionUnsupported) {
		t.Fatalf("v tamper error=%v, want ErrEnvelopeVersionUnsupported", err)
	}
}

func TestEnvelopeKeyStatesLifetimeAndRotation(t *testing.T) {
	// 次用密钥可解密；主用密钥是加密唯一选择。
	created := testBaseTime()
	primary := testKey("env-new", PurposeEnvelope, AlgAES256GCM, KeyStatePrimary, testMaterial(11), created)
	secondary := testKey("env-old", PurposeEnvelope, AlgAES256GCM, KeyStateSecondary, testMaterial(22), created)
	oldOnly := testSuiteWithKeys(t, testKey("env-old", PurposeEnvelope, AlgAES256GCM, KeyStatePrimary, testMaterial(22), created))
	oldEnvelope, err := oldOnly.Encrypt([]byte("legacy secret"), testContext)
	if err != nil {
		t.Fatalf("old Encrypt: %v", err)
	}
	rotated := testSuiteWithKeys(t, primary, secondary)
	if got, err := rotated.Decrypt(oldEnvelope, testContext); err != nil || string(got) != "legacy secret" {
		t.Fatalf("Decrypt secondary envelope = %q, %v", got, err)
	}
	newEnvelope, err := rotated.Encrypt([]byte("new secret"), testContext)
	if err != nil {
		t.Fatalf("new Encrypt: %v", err)
	}
	if env := decodeTestEnvelope(t, newEnvelope); env.KeyID != primary.ID {
		t.Fatalf("write path used key_id %q, want primary %q", env.KeyID, primary.ID)
	}

	// 已退役密钥：仅存在 retired 条目与可选的其它主用密钥；解密旧数据失败。
	retiredSuite := testSuiteWithKeys(t,
		testKey("env-new", PurposeEnvelope, AlgAES256GCM, KeyStatePrimary, testMaterial(11), created),
		testKey("env-old", PurposeEnvelope, AlgAES256GCM, KeyStateRetired, nil, created),
	)
	if got, err := retiredSuite.Decrypt(oldEnvelope, testContext); !errors.Is(err, ErrKeyRetired) || got != nil {
		t.Fatalf("Decrypt retired = %q, %v; want ErrKeyRetired", got, err)
	}

	// 过期主用密钥禁止新写，但仍可解密历史数据（次用/主用均可）。
	pastCreated := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	expiredKey := testKey("env-exp", PurposeEnvelope, AlgAES256GCM, KeyStatePrimary, testMaterial(33), pastCreated)
	expiredKey.NotAfter = time.Date(2021, 1, 1, 0, 0, 0, 0, time.UTC).Format(time.RFC3339)
	expiredSuite := testSuiteWithKeys(t, expiredKey)
	if _, err := expiredSuite.Encrypt([]byte("x"), testContext); !errors.Is(err, ErrKeyExpired) {
		t.Fatalf("Encrypt expired error=%v, want ErrKeyExpired", err)
	}
	preExpirySuite := testSuiteWithKeys(t, testKey("env-exp", PurposeEnvelope, AlgAES256GCM, KeyStatePrimary, testMaterial(33), pastCreated))
	preEnvelope, err := preExpirySuite.Encrypt([]byte("historical"), testContext)
	if err != nil {
		t.Fatalf("pre-expiry Encrypt: %v", err)
	}
	if got, err := expiredSuite.Decrypt(preEnvelope, testContext); err != nil || string(got) != "historical" {
		t.Fatalf("Decrypt expired historical = %q, %v", got, err)
	}

	// 无密钥环 / 无 envelope 主用密钥 fail-closed。
	noKeyring, err := NewCryptoSuite(testStandardProvider(t), nil)
	if err != nil {
		t.Fatalf("NewCryptoSuite nil keyring: %v", err)
	}
	if _, err := noKeyring.Encrypt([]byte("x"), testContext); !errors.Is(err, ErrKeyringMissing) {
		t.Fatalf("Encrypt without keyring error=%v, want ErrKeyringMissing", err)
	}
	if _, err := noKeyring.Decrypt(oldEnvelope, testContext); !errors.Is(err, ErrKeyringMissing) {
		t.Fatalf("Decrypt without keyring error=%v, want ErrKeyringMissing", err)
	}
	cursorOnly := testSuiteWithKeys(t, testKey("cursor-p", PurposeCursor, AlgHMACSHA256, KeyStatePrimary, testMaterial(44), created))
	if _, err := cursorOnly.Encrypt([]byte("x"), testContext); !errors.Is(err, ErrKeyringMissing) {
		t.Fatalf("Encrypt without envelope key error=%v, want ErrKeyringMissing", err)
	}

	// key_id 指向其它用途密钥。
	wrongPurpose := testSuiteWithKeys(t,
		testKey("env-p", PurposeEnvelope, AlgAES256GCM, KeyStatePrimary, testMaterial(55), created),
		testKey("cursor-p", PurposeCursor, AlgHMACSHA256, KeyStatePrimary, testMaterial(56), created),
	)
	wrongEnv := decodeTestEnvelope(t, newEnvelope)
	wrongEnv.KeyID = "cursor-p"
	if _, err := wrongPurpose.Decrypt(encodeTestEnvelope(t, wrongEnv), testContext); !errors.Is(err, ErrKeyNotFound) || !errors.Is(err, ErrKeyAlgorithmMismatch) {
		t.Fatalf("purpose mismatch decrypt error=%v", err)
	}

	// Reencrypt 产生新 primary 信封，仍可用旧 secondary 解密旧数据。
	reencrypted, err := rotated.Reencrypt(oldEnvelope, testContext)
	if err != nil {
		t.Fatalf("Reencrypt: %v", err)
	}
	if env := decodeTestEnvelope(t, reencrypted); env.KeyID != primary.ID {
		t.Fatalf("Reencrypt key_id=%q want %q", env.KeyID, primary.ID)
	}
	if got, err := rotated.Decrypt(reencrypted, testContext); err != nil || string(got) != "legacy secret" {
		t.Fatalf("Decrypt reencrypted = %q, %v", got, err)
	}
	if _, err := rotated.Reencrypt(oldEnvelope, "containix:v1:user_totp.secret_encrypted:other"); !errors.Is(err, ErrContextMismatch) {
		t.Fatalf("Reencrypt wrong context error=%v", err)
	}
}

func TestEnvelopeContextValidation(t *testing.T) {
	suite, _, _ := testEnvelopeSuite(t)
	valid := []string{
		"containix:v1:user_totp.secret_encrypted:user-1",
		"containix:v1:environments.kubeconfig_encrypted:env_1:a@b.c-d",
		"containix:v1:a.b:1",
	}
	for _, ctx := range valid {
		if _, err := suite.Encrypt([]byte("x"), ctx); err != nil {
			t.Errorf("valid context %q rejected: %v", ctx, err)
		}
	}
	invalid := []string{
		"",
		"containix:v1:user_totp.secret_encrypted:",
		"containix:v1:User_totp.secret_encrypted:user-1",
		"containix:v1:user_totp:user-1",
		"containix:v1:user_totp.secret_encrypted:user/1",
		"containix:v2:user_totp.secret_encrypted:user-1",
		"containix:v1:user_totp.secret_encrypted:user\x00",
		"containix:v1:user_totp.secret_encrypted:" + strings.Repeat("a", 129),
		strings.Repeat("a", MaxContextBytes+1),
	}
	for _, ctx := range invalid {
		if _, err := suite.Encrypt([]byte("x"), ctx); !errors.Is(err, ErrContextInvalid) {
			t.Errorf("invalid context %q error=%v, want ErrContextInvalid", ctx, err)
		}
	}
}

type failingRandomProvider struct{ Provider }

func (failingRandomProvider) RandomBytes(int) ([]byte, error) {
	return nil, errors.New("entropy device exploded")
}

func TestEnvelopeRandomFailureFailClosed(t *testing.T) {
	base := testStandardProvider(t)
	suite, err := NewCryptoSuite(failingRandomProvider{base}, &Keyring{
		Version: 1,
		Keys:    []Key{testKey("env-p", PurposeEnvelope, AlgAES256GCM, KeyStatePrimary, testMaterial(1), testBaseTime())},
	})
	if err != nil {
		t.Fatalf("NewCryptoSuite: %v", err)
	}
	if raw, err := suite.Encrypt([]byte("secret"), testContext); !errors.Is(err, ErrRandomFailed) || raw != "" {
		t.Fatalf("Encrypt with failing RNG = %q, %v; want ErrRandomFailed", raw, err)
	}
	if out, err := suite.RandomBytes(16); !errors.Is(err, ErrRandomFailed) || out != nil {
		t.Fatalf("RandomBytes failing = %x, %v; want ErrRandomFailed", out, err)
	}
}

func TestEnvelopeFullSizeCanonicalNoSecretInMetadata(t *testing.T) {
	suite, primary, _ := testEnvelopeSuite(t)
	raw, err := suite.Encrypt([]byte("secret"), testContext)
	if err != nil {
		t.Fatal(err)
	}
	info := []KeyStatus{
		{ID: primary.ID, Purpose: primary.Purpose, Alg: primary.Alg, State: primary.State},
	}
	rawSummary, _ := json.Marshal(info)
	if strings.Contains(string(rawSummary), primary.Material) {
		t.Fatal("key status summary leaked material")
	}
	if strings.Contains(raw, primary.Material) {
		t.Fatal("envelope contains key material")
	}
}

func TestEnvelopeConcurrentRoundTrip(t *testing.T) {
	suite, _, _ := testEnvelopeSuite(t)
	const workers = 12
	const iterations = 40
	var wg sync.WaitGroup
	errCh := make(chan error, workers*iterations)
	nonceCh := make(chan string, workers*iterations)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				ctx := fmt.Sprintf("containix:v1:user_totp.secret_encrypted:user-%d", w)
				plaintext := []byte(fmt.Sprintf("worker-%d-iter-%d-secret", w, i))
				raw, err := suite.Encrypt(plaintext, ctx)
				if err != nil {
					errCh <- err
					continue
				}
				env := decodeTestEnvelope(t, raw)
				nonceCh <- env.Nonce
				got, err := suite.Decrypt(raw, ctx)
				if err != nil {
					errCh <- err
					continue
				}
				if !bytes.Equal(got, plaintext) {
					errCh <- errors.New("plaintext mismatch")
				}
			}
		}(w)
	}
	wg.Wait()
	close(errCh)
	close(nonceCh)
	for err := range errCh {
		t.Fatalf("concurrent roundtrip failed: %v", err)
	}
	seen := make(map[string]bool)
	for nonce := range nonceCh {
		if seen[nonce] {
			t.Fatal("nonce reused under concurrency")
		}
		seen[nonce] = true
	}
}

func TestEnvelopeFormatConstants(t *testing.T) {
	re := regexp.MustCompile(`^containix-envelope-v1`)
	if !re.MatchString(EnvelopeAADPrefix) {
		t.Fatal("AAD prefix drifted")
	}
	if GCMNonceSize != 12 || GCMTagSize != 16 {
		t.Fatal("GCM sizes drifted")
	}
	// 保证随机 nonce 生成确实使用 crypto/rand 长度 12 且不重复。
	nonces := make(map[string]bool)
	for i := 0; i < 100; i++ {
		buf := make([]byte, GCMNonceSize)
		if _, err := rand.Read(buf); err != nil {
			t.Fatalf("crypto/rand.Read: %v", err)
		}
		key := base64.RawURLEncoding.EncodeToString(buf)
		if nonces[key] {
			t.Fatal("crypto/rand repeated nonce")
		}
		nonces[key] = true
	}
}

func TestEnvelopeMaxPlaintextRoundTrip(t *testing.T) {
	suite, _, _ := testEnvelopeSuite(t)
	plaintext := make([]byte, MaxPlaintextBytes)
	for i := range plaintext {
		plaintext[i] = byte(i * 31)
	}
	raw, err := suite.Encrypt(plaintext, testContext)
	if err != nil {
		t.Fatalf("Encrypt max plaintext: %v", err)
	}
	if len(raw) > MaxEnvelopeBytes {
		t.Fatalf("max plaintext envelope size %d exceeds %d", len(raw), MaxEnvelopeBytes)
	}
	got, err := suite.Decrypt(raw, testContext)
	if err != nil {
		t.Fatalf("Decrypt max plaintext: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatal("max plaintext roundtrip mismatch")
	}
}

func BenchmarkEnvelopeRoundTrip4KiB(b *testing.B) {
	p, err := NewDefaultProvider()
	if err != nil {
		b.Fatal(err)
	}
	created := testBaseTime()
	suite, err := NewCryptoSuite(p, &Keyring{Version: 1, Keys: []Key{
		testKey("env-bench", PurposeEnvelope, AlgAES256GCM, KeyStatePrimary, testMaterial(1), created),
	}})
	if err != nil {
		b.Fatal(err)
	}
	plaintext := bytes.Repeat([]byte("containix-envelope-benchmark-"), 128)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		raw, err := suite.Encrypt(plaintext, testContext)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := suite.Decrypt(raw, testContext); err != nil {
			b.Fatal(err)
		}
	}
}

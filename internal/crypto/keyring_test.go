package crypto

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeTestKeyringFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "keyring.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestKeyringLoadValidAndSecretsRedacted(t *testing.T) {
	mat := testMaterial(9)
	matB64 := base64.RawURLEncoding.EncodeToString(mat)
	content := fmt.Sprintf(`{
  "version": 1,
  "keys": [
    {"id":"env-p","purpose":"envelope","alg":"aes-256-gcm","state":"primary","material":%q,"created_at":"2026-01-01T00:00:00Z"},
    {"id":"env-s","purpose":"envelope","alg":"aes-256-gcm","state":"secondary","material":%q,"created_at":"2026-01-01T00:00:00Z","not_after":"2027-01-01T00:00:00Z"},
    {"id":"audit-p","purpose":"audit_anchor","alg":"hmac-sha256","state":"primary","material":%q,"created_at":"2026-01-01T00:00:00Z"},
    {"id":"cursor-p","purpose":"cursor","alg":"hmac-sha256","state":"primary","material":%q,"created_at":"2026-01-01T00:00:00Z"},
    {"id":"env-r","purpose":"envelope","alg":"aes-256-gcm","state":"retired","created_at":"2026-01-01T00:00:00Z"}
  ]
}`, matB64, matB64, matB64, matB64)
	path := writeTestKeyringFile(t, content)
	p := testStandardProvider(t)
	kr, err := NewFileKeyringLoader(p).LoadKeyring(path)
	if err != nil {
		t.Fatalf("LoadKeyring: %v", err)
	}
	if kr.Version != 1 || len(kr.Keys) != 5 {
		t.Fatalf("loaded keyring=%+v", kr)
	}
	if kr.Keys[4].Material != "" || kr.Keys[4].State != KeyStateRetired {
		t.Fatalf("retired key material/state=%+v", kr.Keys[4])
	}
	if err := ValidateKeyring(p, kr); err != nil {
		t.Fatalf("ValidateKeyring: %v", err)
	}

	// 错误、格式化与日志输出均不得泄露材料。
	leakChecks := []string{
		fmt.Sprintf("%v", *kr),
		fmt.Sprintf("%+v", *kr),
		fmt.Sprintf("%#v", *kr),
		(*kr).String(),
		fmt.Sprintf("%v", kr.Keys[0]),
		fmt.Sprintf("%+v", kr.Keys[0]),
		fmt.Sprintf("%#v", kr.Keys[0]),
	}
	for _, out := range leakChecks {
		if strings.Contains(out, matB64) {
			t.Fatalf("formatted keyring leaked material: %s", out)
		}
	}
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	logger.Info("keyring", "keyring", *kr, "key", kr.Keys[0])
	if strings.Contains(logBuf.String(), matB64) {
		t.Fatalf("slog output leaked material: %s", logBuf.String())
	}
}

func TestKeyringLoadStrictValidation(t *testing.T) {
	mat := base64.RawURLEncoding.EncodeToString(testMaterial(1))
	validKey := func(id, purpose, alg, state, material string) string {
		matField := ""
		if material != "" {
			matField = fmt.Sprintf(`,"material":%q`, material)
		}
		return fmt.Sprintf(`{"id":%q,"purpose":%q,"alg":%q,"state":%q,"created_at":"2026-01-01T00:00:00Z"%s}`,
			id, purpose, alg, state, matField)
	}
	wrap := func(keys ...string) string {
		return `{"version":1,"keys":[` + strings.Join(keys, ",") + `]}`
	}
	envP := validKey("env-p", PurposeEnvelope, AlgAES256GCM, KeyStatePrimary, mat)
	envS := validKey("env-s", PurposeEnvelope, AlgAES256GCM, KeyStateSecondary, mat)
	cursorP := validKey("cursor-p", PurposeCursor, AlgHMACSHA256, KeyStatePrimary, mat)
	retiredNoMat := validKey("env-r", PurposeEnvelope, AlgAES256GCM, KeyStateRetired, "")
	cases := []struct {
		name    string
		content string
		wantErr error
	}{
		{"valid", wrap(envP, envS, cursorP, retiredNoMat), nil},
		{"duplicate top-level field", `{"version":1,"version":1,"keys":[]}`, ErrKeyringInvalid},
		{"unknown top-level field", `{"version":1,"extra":1,"keys":[]}`, ErrKeyringInvalid},
		{"unknown key field", `{"version":1,"keys":[{"id":"env-p","purpose":"envelope","alg":"aes-256-gcm","state":"primary","material":"` + mat + `","created_at":"2026-01-01T00:00:00Z","extra":1}]}`, ErrKeyringInvalid},
		{"duplicate key field", `{"version":1,"keys":[{"id":"env-p","id":"env-p","purpose":"envelope","alg":"aes-256-gcm","state":"primary","material":"` + mat + `","created_at":"2026-01-01T00:00:00Z"}]}`, ErrKeyringInvalid},
		{"null version", `{"version":null,"keys":[]}`, ErrKeyringInvalid},
		{"null keys", `{"version":1,"keys":null}`, ErrKeyringInvalid},
		{"null material", `{"version":1,"keys":[{"id":"env-p","purpose":"envelope","alg":"aes-256-gcm","state":"primary","material":null,"created_at":"2026-01-01T00:00:00Z"}]}`, ErrKeyringInvalid},
		{"trailing content", wrap(envP) + " {}", ErrKeyringInvalid},
		{"invalid utf8", "{\"version\":1,\"keys\":[]}\xff", ErrKeyringInvalid},
		{"top-level array", `[]`, ErrKeyringInvalid},
		{"missing version", `{"keys":[` + envP + `]}`, ErrKeyringInvalid},
		{"wrong version", `{"version":2,"keys":[` + envP + `]}`, ErrKeyringInvalid},
		{"float version", `{"version":1.0,"keys":[` + envP + `]}`, ErrKeyringInvalid},
		{"string version", `{"version":"1","keys":[` + envP + `]}`, ErrKeyringInvalid},
		{"empty keys", `{"version":1,"keys":[]}`, ErrKeyringInvalid},
		{"too many keys", wrap(append(makeKeys(envP), envS, envS)...), ErrKeyringInvalid},
		{"duplicate id", wrap(envP, validKey("env-p", PurposeCursor, AlgHMACSHA256, KeyStatePrimary, mat)), ErrKeyringInvalid},
		{"invalid id chars", wrap(validKey("bad/id", PurposeCursor, AlgHMACSHA256, KeyStatePrimary, mat)), ErrKeyringInvalid},
		{"too long id", wrap(validKey(strings.Repeat("a", 65), PurposeCursor, AlgHMACSHA256, KeyStatePrimary, mat)), ErrKeyringInvalid},
		{"unknown purpose", wrap(validKey("k", "other", AlgHMACSHA256, KeyStatePrimary, mat)), ErrKeyringInvalid},
		{"unknown state", wrap(validKey("k", PurposeCursor, AlgHMACSHA256, "active", mat)), ErrKeyringInvalid},
		{"unknown algorithm", wrap(validKey("k", PurposeEnvelope, "unknown-aead", KeyStatePrimary, mat)), ErrUnsupportedAlgorithm},
		{"private algorithm on standard build", wrap(validKey("k", PurposeEnvelope, "sm4-gcm", KeyStatePrimary, mat)), ErrUnsupportedAlgorithm},
		{"wrong alg for purpose", wrap(validKey("k", PurposeCursor, AlgAES256GCM, KeyStatePrimary, mat)), ErrUnsupportedAlgorithm},
		{"hash alg for cursor", wrap(validKey("k", PurposeCursor, AlgSHA256, KeyStatePrimary, mat)), ErrUnsupportedAlgorithm},
		{"invalid alg identifier", wrap(validKey("k", PurposeCursor, "HMAC", KeyStatePrimary, mat)), ErrKeyringInvalid},
		{"two primaries same purpose", wrap(cursorP, validKey("cursor-2", PurposeCursor, AlgHMACSHA256, KeyStatePrimary, mat)), ErrKeyringInvalid},
		{"secondary without primary", wrap(envS), ErrKeyringInvalid},
		{"retired with material", wrap(validKey("env-r", PurposeEnvelope, AlgAES256GCM, KeyStateRetired, mat)), ErrKeyringInvalid},
		{"retired with empty material field", `{"version":1,"keys":[{"id":"env-r","purpose":"envelope","alg":"aes-256-gcm","state":"retired","material":"","created_at":"2026-01-01T00:00:00Z"}]}`, ErrKeyringInvalid},
		{"retired with null material", `{"version":1,"keys":[{"id":"env-r","purpose":"envelope","alg":"aes-256-gcm","state":"retired","material":null,"created_at":"2026-01-01T00:00:00Z"}]}`, ErrKeyringInvalid},
		{"primary without material", wrap(validKey("cursor-p", PurposeCursor, AlgHMACSHA256, KeyStatePrimary, "")), ErrKeyringInvalid},
		{"bad material encoding", wrap(validKey("cursor-p", PurposeCursor, AlgHMACSHA256, KeyStatePrimary, "not-base64!")), ErrKeyringInvalid},
		{"padded material", wrap(validKey("cursor-p", PurposeCursor, AlgHMACSHA256, KeyStatePrimary, base64.URLEncoding.EncodeToString(testMaterial(1)))), ErrKeyringInvalid},
		{"material with trailing newline", wrap(validKey("cursor-p", PurposeCursor, AlgHMACSHA256, KeyStatePrimary, mat+"\n")), ErrKeyringInvalid},
		{"material with CRLF", wrap(validKey("cursor-p", PurposeCursor, AlgHMACSHA256, KeyStatePrimary, mat[:20]+"\r\n"+mat[20:])), ErrKeyringInvalid},
		{"material with space", wrap(validKey("cursor-p", PurposeCursor, AlgHMACSHA256, KeyStatePrimary, mat+" ")), ErrKeyringInvalid},
		{"material with tab", wrap(validKey("cursor-p", PurposeCursor, AlgHMACSHA256, KeyStatePrimary, "\t"+mat)), ErrKeyringInvalid},
		{"short material", wrap(validKey("cursor-p", PurposeCursor, AlgHMACSHA256, KeyStatePrimary, base64.RawURLEncoding.EncodeToString(make([]byte, 31)))), ErrKeyringInvalid},
		{"long material", wrap(validKey("cursor-p", PurposeCursor, AlgHMACSHA256, KeyStatePrimary, base64.RawURLEncoding.EncodeToString(make([]byte, 33)))), ErrKeyringInvalid},
		{"missing created_at", `{"version":1,"keys":[{"id":"cursor-p","purpose":"cursor","alg":"hmac-sha256","state":"primary","material":"` + mat + `"}]}`, ErrKeyringInvalid},
		{"bad created_at", wrap(strings.Replace(cursorP, "2026-01-01T00:00:00Z", "2026-01-01", 1)), ErrKeyringInvalid},
		{"non UTC created_at", wrap(strings.Replace(cursorP, "2026-01-01T00:00:00Z", "2026-01-01T08:00:00+08:00", 1)), ErrKeyringInvalid},
		{"not_after equal created_at", wrap(strings.Replace(cursorP, `"created_at":"2026-01-01T00:00:00Z"`, `"created_at":"2026-01-01T00:00:00Z","not_after":"2026-01-01T00:00:00Z"`, 1)), ErrKeyringInvalid},
		{"not_after before created_at", wrap(strings.Replace(cursorP, `"created_at":"2026-01-01T00:00:00Z"`, `"created_at":"2026-02-01T00:00:00Z","not_after":"2026-01-01T00:00:00Z"`, 1)), ErrKeyringInvalid},
		{"not_after empty string", wrap(strings.Replace(cursorP, `"created_at":"2026-01-01T00:00:00Z"`, `"created_at":"2026-01-01T00:00:00Z","not_after":""`, 1)), ErrKeyringInvalid},
		{"not_after bad format", wrap(strings.Replace(cursorP, `"created_at":"2026-01-01T00:00:00Z"`, `"created_at":"2026-01-01T00:00:00Z","not_after":"tomorrow"`, 1)), ErrKeyringInvalid},
		{"not_after non UTC", wrap(strings.Replace(cursorP, `"created_at":"2026-01-01T00:00:00Z"`, `"created_at":"2026-01-01T00:00:00Z","not_after":"2027-01-01T00:00:00+08:00"`, 1)), ErrKeyringInvalid},
		{"missing created_at field", `{"version":1,"keys":[{"id":"cursor-p","purpose":"cursor","alg":"hmac-sha256","state":"primary","material":"` + mat + `"}]}`, ErrKeyringInvalid},
		{"missing id field", `{"version":1,"keys":[{"purpose":"cursor","alg":"hmac-sha256","state":"primary","material":"` + mat + `","created_at":"2026-01-01T00:00:00Z"}]}`, ErrKeyringInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeTestKeyringFile(t, tc.content)
			p := testStandardProvider(t)
			kr, err := NewFileKeyringLoader(p).LoadKeyring(path)
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("LoadKeyring: %v", err)
				}
				if kr == nil {
					t.Fatal("nil keyring")
				}
				return
			}
			if err == nil {
				t.Fatalf("expected error %v, got keyring %+v", tc.wantErr, kr)
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("error=%v, want %v", err, tc.wantErr)
			}
			if strings.Contains(err.Error(), mat) {
				t.Fatalf("error leaked key material: %v", err)
			}
		})
	}
}

func makeKeys(single string) []string {
	out := make([]string, 0, 64)
	// 64 个重复条目会因重复 id 失败；这里用于构造 >64 条目路径。
	for i := 0; i < 64; i++ {
		out = append(out, single)
	}
	return out
}

func TestKeyringLoadFileErrors(t *testing.T) {
	p := testStandardProvider(t)
	loader := NewFileKeyringLoader(p)
	if _, err := loader.LoadKeyring(""); !errors.Is(err, ErrKeyringMissing) {
		t.Fatalf("empty path error=%v, want ErrKeyringMissing", err)
	}
	if _, err := loader.LoadKeyring(filepath.Join(t.TempDir(), "missing.json")); !errors.Is(err, ErrKeyringInvalid) {
		t.Fatalf("missing file error=%v, want ErrKeyringInvalid", err)
	}
	if _, err := loader.LoadKeyring(t.TempDir()); !errors.Is(err, ErrKeyringInvalid) {
		t.Fatalf("directory error=%v, want ErrKeyringInvalid", err)
	}
	oversized := strings.Repeat("x", MaxKeyringFileBytes+1)
	if _, err := loader.LoadKeyring(writeTestKeyringFile(t, oversized)); !errors.Is(err, ErrKeyringInvalid) {
		t.Fatalf("oversized file error=%v, want ErrKeyringInvalid", err)
	}
	if _, err := (NewFileKeyringLoader(nil)).LoadKeyring(writeTestKeyringFile(t, `{}`)); !errors.Is(err, ErrProviderUnavailable) {
		t.Fatalf("nil provider error=%v, want ErrProviderUnavailable", err)
	}
	var nilLoader *FileKeyringLoader
	if _, err := nilLoader.LoadKeyring("x"); !errors.Is(err, ErrProviderUnavailable) {
		t.Fatalf("nil loader error=%v, want ErrProviderUnavailable", err)
	}
	if _, err := NewCryptoSuite(nil, nil); !errors.Is(err, ErrProviderUnavailable) {
		t.Fatalf("NewCryptoSuite nil provider error=%v", err)
	}
}

func TestKeyringStateMachine(t *testing.T) {
	p := testStandardProvider(t)
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)

	kr := &Keyring{Version: 1}
	kr, err := GenerateKeyringKey(kr, p, "env-2026-12-a1b2", PurposeEnvelope, AlgAES256GCM, now)
	if err != nil {
		t.Fatalf("Generate initial: %v", err)
	}
	if len(kr.Keys) != 1 || kr.Keys[0].State != KeyStatePrimary {
		t.Fatalf("initial key state=%+v", kr.Keys)
	}
	if mat, err := base64.RawURLEncoding.DecodeString(kr.Keys[0].Material); err != nil || len(mat) != 32 {
		t.Fatalf("generated material invalid len=%d err=%v", len(mat), err)
	}

	// 同一用途再生成：默认 secondary；原 ring 不被修改。
	next, err := GenerateKeyringKey(kr, p, "env-2027-01-c3d4", PurposeEnvelope, AlgAES256GCM, now)
	if err != nil {
		t.Fatalf("Generate second: %v", err)
	}
	if next.Keys[0].State != KeyStatePrimary || next.Keys[1].State != KeyStateSecondary {
		t.Fatalf("second generate states=%s,%s", next.Keys[0].State, next.Keys[1].State)
	}
	if len(kr.Keys) != 1 {
		t.Fatal("GenerateKeyringKey mutated original keyring")
	}
	if _, err := GenerateKeyringKey(next, p, "env-2027-01-c3d4", PurposeEnvelope, AlgAES256GCM, now); !errors.Is(err, ErrKeyringInvalid) {
		t.Fatalf("duplicate id error=%v", err)
	}
	if _, err := GenerateKeyringKey(next, p, "bad/id", PurposeEnvelope, AlgAES256GCM, now); !errors.Is(err, ErrKeyringInvalid) {
		t.Fatalf("bad id error=%v", err)
	}
	if _, err := GenerateKeyringKey(next, p, "cursor-1", PurposeCursor, AlgAES256GCM, now); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("wrong alg capability error=%v", err)
	}
	if _, err := GenerateKeyringKey(next, p, "cursor-1", "unknown", AlgHMACSHA256, now); !errors.Is(err, ErrKeyringInvalid) {
		t.Fatalf("unknown purpose error=%v", err)
	}

	// 激活新密钥：旧 primary 降 secondary，新 primary；再次激活幂等。
	activated, err := ActivateKeyringKey(next, p, "env-2027-01-c3d4")
	if err != nil {
		t.Fatalf("ActivateKeyringKey: %v", err)
	}
	if activated.Keys[0].State != KeyStateSecondary || activated.Keys[1].State != KeyStatePrimary {
		t.Fatalf("activated states=%s,%s", activated.Keys[0].State, activated.Keys[1].State)
	}
	if next.Keys[0].State != KeyStatePrimary {
		t.Fatal("ActivateKeyringKey mutated original keyring")
	}
	if again, err := ActivateKeyringKey(activated, p, "env-2027-01-c3d4"); err != nil || again.Keys[1].State != KeyStatePrimary {
		t.Fatalf("idempotent activate: %v", err)
	}
	if _, err := ActivateKeyringKey(activated, p, "missing"); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("activate missing error=%v", err)
	}

	// 套件使用激活后的主用密钥加密。
	suite, err := NewCryptoSuite(p, activated)
	if err != nil {
		t.Fatalf("NewCryptoSuite activated: %v", err)
	}
	env, err := suite.Encrypt([]byte("value"), testContext)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if decodeTestEnvelope(t, env).KeyID != "env-2027-01-c3d4" {
		t.Fatalf("wrong primary used: %s", env)
	}

	// 退役旧密钥：移除材料，仍可解密旧数据由新主用即可；旧 key_id 失败。
	retired, err := RetireKeyringKey(activated, p, "env-2026-12-a1b2")
	if err != nil {
		t.Fatalf("RetireKeyringKey: %v", err)
	}
	if retired.Keys[0].State != KeyStateRetired || retired.Keys[0].Material != "" {
		t.Fatalf("retired key=%+v", retired.Keys[0])
	}
	if again, err := RetireKeyringKey(retired, p, "env-2026-12-a1b2"); err != nil || again.Keys[0].State != KeyStateRetired {
		t.Fatalf("idempotent retire: %v", err)
	}
	if _, err := RetireKeyringKey(retired, p, "env-2027-01-c3d4"); !errors.Is(err, ErrKeyringInvalid) {
		t.Fatalf("retire primary error=%v, want ErrKeyringInvalid", err)
	}
	if _, err := RetireKeyringKey(retired, p, "missing"); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("retire missing error=%v", err)
	}
	if _, err := ActivateKeyringKey(retired, p, "env-2026-12-a1b2"); !errors.Is(err, ErrKeyRetired) {
		t.Fatalf("activate retired error=%v", err)
	}
	if _, err := NewCryptoSuite(p, retired); err != nil {
		t.Fatalf("retired keyring should still validate: %v", err)
	}
	// 已退役旧密钥无法解密使用旧密钥的数据。
	oldSuite, err := NewCryptoSuite(p, kr)
	if err != nil {
		t.Fatal(err)
	}
	oldEnv, err := oldSuite.Encrypt([]byte("legacy"), testContext)
	if err != nil {
		t.Fatal(err)
	}
	retiredSuite, err := NewCryptoSuite(p, retired)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := retiredSuite.Decrypt(oldEnv, testContext); !errors.Is(err, ErrKeyRetired) {
		t.Fatalf("decrypt retired error=%v, want ErrKeyRetired", err)
	}

	// 64 条上限。
	maxKeys := []Key{testKey("cursor-p", PurposeCursor, AlgHMACSHA256, KeyStatePrimary, testMaterial(2), testBaseTime())}
	for i := 0; i < 63; i++ {
		id := fmt.Sprintf("env-%02d", i)
		state := KeyStateSecondary
		if i == 0 {
			state = KeyStatePrimary
		}
		maxKeys = append(maxKeys, testKey(id, PurposeEnvelope, AlgAES256GCM, state, testMaterial(byte(i+3)), testBaseTime()))
	}
	maxKR := &Keyring{Version: 1, Keys: maxKeys}
	if err := ValidateKeyring(p, maxKR); err != nil {
		t.Fatalf("64-key ring invalid: %v", err)
	}
	if _, err := GenerateKeyringKey(maxKR, p, "env-overflow", PurposeEnvelope, AlgAES256GCM, now); !errors.Is(err, ErrKeyringInvalid) {
		t.Fatalf("65th key error=%v", err)
	}
}

func TestValidateKeyringErrors(t *testing.T) {
	p := testStandardProvider(t)
	if _, err := NewCryptoSuite(p, &Keyring{Version: 2, Keys: []Key{testKey("env-p", PurposeEnvelope, AlgAES256GCM, KeyStatePrimary, testMaterial(1), testBaseTime())}}); !errors.Is(err, ErrKeyringInvalid) {
		t.Fatalf("invalid version error=%v", err)
	}
	if _, err := NewCryptoSuite(p, &Keyring{Version: 1}); !errors.Is(err, ErrKeyringInvalid) {
		t.Fatalf("empty keys error=%v", err)
	}
	retiredWithMaterial := func() Key {
		k := testKey("env-r", PurposeEnvelope, AlgAES256GCM, KeyStateRetired, nil, testBaseTime())
		k.Material = base64.RawURLEncoding.EncodeToString(testMaterial(1))
		return k
	}
	if _, err := NewCryptoSuite(p, &Keyring{Version: 1, Keys: []Key{retiredWithMaterial()}}); !errors.Is(err, ErrKeyringInvalid) {
		t.Fatalf("retired material error=%v, want ErrKeyringInvalid", err)
	}
	// 即使存在合法 primary，手工构造的 retired 携带材料仍必须被拒绝。
	if _, err := NewCryptoSuite(p, &Keyring{Version: 1, Keys: []Key{
		testKey("env-p", PurposeEnvelope, AlgAES256GCM, KeyStatePrimary, testMaterial(2), testBaseTime()),
		retiredWithMaterial(),
	}}); !errors.Is(err, ErrKeyringInvalid) {
		t.Fatalf("retired material with primary error=%v, want ErrKeyringInvalid", err)
	}
	if err := ValidateKeyring(nil, &Keyring{Version: 1}); !errors.Is(err, ErrProviderUnavailable) {
		t.Fatalf("nil provider error=%v", err)
	}
	if err := ValidateKeyring(p, nil); !errors.Is(err, ErrKeyringMissing) {
		t.Fatalf("nil keyring error=%v", err)
	}
	newlineMaterialKey := testKey("env-p", PurposeEnvelope, AlgAES256GCM, KeyStatePrimary, testMaterial(2), testBaseTime())
	newlineMaterialKey.Material += "\n"
	if _, err := NewCryptoSuite(p, &Keyring{Version: 1, Keys: []Key{newlineMaterialKey}}); !errors.Is(err, ErrKeyringInvalid) {
		t.Fatalf("newline material error=%v, want ErrKeyringInvalid", err)
	}
}

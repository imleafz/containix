package crypto

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"testing"
	"time"
)

func TestSignMACAndVerifyMAC(t *testing.T) {
	created := testBaseTime()
	p := testStandardProvider(t)
	auditPrimaryMat := testMaterial(5)
	auditSecondaryMat := testMaterial(6)
	cursorMat := testMaterial(7)
	keyring := &Keyring{Version: 1, Keys: []Key{
		testKey("audit-p", PurposeAuditAnchor, AlgHMACSHA256, KeyStatePrimary, auditPrimaryMat, created),
		testKey("audit-s", PurposeAuditAnchor, AlgHMACSHA256, KeyStateSecondary, auditSecondaryMat, created),
		testKey("cursor-p", PurposeCursor, AlgHMACSHA256, KeyStatePrimary, cursorMat, created),
		testKey("env-p", PurposeEnvelope, AlgAES256GCM, KeyStatePrimary, testMaterial(8), created),
	}}
	suite, err := NewCryptoSuite(p, keyring)
	if err != nil {
		t.Fatalf("NewCryptoSuite: %v", err)
	}
	message := []byte("audit-anchor-payload")
	keyID, mac, err := suite.SignMAC(PurposeAuditAnchor, message)
	if err != nil {
		t.Fatalf("SignMAC: %v", err)
	}
	if keyID != "audit-p" {
		t.Fatalf("SignMAC keyID=%q want audit-p", keyID)
	}
	// 规格编码：key_id || 0x00 || message。
	expected := hmac.New(sha256.New, auditPrimaryMat)
	_, _ = expected.Write([]byte(keyID))
	_, _ = expected.Write([]byte{0})
	_, _ = expected.Write(message)
	if !hmac.Equal(mac, expected.Sum(nil)) {
		t.Fatal("SignMAC encoding mismatch with key_id || 0x00 || message")
	}
	if len(mac) != sha256.Size {
		t.Fatalf("mac length=%d want %d", len(mac), sha256.Size)
	}
	if err := suite.VerifyMAC(PurposeAuditAnchor, keyID, message, mac); err != nil {
		t.Fatalf("VerifyMAC: %v", err)
	}
	if err := suite.VerifyMAC(PurposeAuditAnchor, keyID, []byte("other"), mac); !errors.Is(err, ErrMACInvalid) {
		t.Fatalf("VerifyMAC wrong message error=%v, want ErrMACInvalid", err)
	}
	badMAC := append([]byte(nil), mac...)
	badMAC[0] ^= 0x01
	if err := suite.VerifyMAC(PurposeAuditAnchor, keyID, message, badMAC); !errors.Is(err, ErrMACInvalid) {
		t.Fatalf("VerifyMAC bad MAC error=%v, want ErrMACInvalid", err)
	}
	if err := suite.VerifyMAC(PurposeAuditAnchor, keyID, message, mac[:16]); !errors.Is(err, ErrMACInvalid) {
		t.Fatalf("VerifyMAC truncated MAC error=%v, want ErrMACInvalid", err)
	}
	if err := suite.VerifyMAC(PurposeAuditAnchor, "unknown", message, mac); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("VerifyMAC unknown key error=%v, want ErrKeyNotFound", err)
	}
	if err := suite.VerifyMAC(PurposeCursor, keyID, message, mac); !errors.Is(err, ErrKeyNotFound) || !errors.Is(err, ErrKeyAlgorithmMismatch) {
		t.Fatalf("VerifyMAC wrong purpose error=%v", err)
	}

	// 双读：secondary 密钥可验证历史 MAC；SignMAC 只用 primary。
	secondaryMAC := hmac.New(sha256.New, auditSecondaryMat)
	_, _ = secondaryMAC.Write([]byte("audit-s"))
	_, _ = secondaryMAC.Write([]byte{0})
	_, _ = secondaryMAC.Write(message)
	if err := suite.VerifyMAC(PurposeAuditAnchor, "audit-s", message, secondaryMAC.Sum(nil)); err != nil {
		t.Fatalf("VerifyMAC secondary: %v", err)
	}
	// key_id 参与 MAC 输入：同材料不同 key_id 也不通过。
	sameMatRing := &Keyring{Version: 1, Keys: []Key{
		testKey("audit-p", PurposeAuditAnchor, AlgHMACSHA256, KeyStatePrimary, auditPrimaryMat, created),
		testKey("audit-s", PurposeAuditAnchor, AlgHMACSHA256, KeyStateSecondary, auditPrimaryMat, created),
	}}
	sameMatSuite, err := NewCryptoSuite(p, sameMatRing)
	if err != nil {
		t.Fatal(err)
	}
	_, sameMatMAC, err := sameMatSuite.SignMAC(PurposeAuditAnchor, message)
	if err != nil {
		t.Fatal(err)
	}
	if err := sameMatSuite.VerifyMAC(PurposeAuditAnchor, "audit-s", message, sameMatMAC); !errors.Is(err, ErrMACInvalid) {
		t.Fatalf("VerifyMAC same material different key_id error=%v, want ErrMACInvalid", err)
	}

	// 轮换：旧 primary 降 secondary 后旧 MAC 仍可验，新签名用新 primary。
	rotated := &Keyring{Version: 1, Keys: []Key{
		testKey("audit-new", PurposeAuditAnchor, AlgHMACSHA256, KeyStatePrimary, testMaterial(9), created),
		testKey("audit-p", PurposeAuditAnchor, AlgHMACSHA256, KeyStateSecondary, auditPrimaryMat, created),
	}}
	rotatedSuite, err := NewCryptoSuite(p, rotated)
	if err != nil {
		t.Fatal(err)
	}
	if err := rotatedSuite.VerifyMAC(PurposeAuditAnchor, "audit-p", message, mac); err != nil {
		t.Fatalf("VerifyMAC old anchor after rotation: %v", err)
	}
	newKeyID, newMAC, err := rotatedSuite.SignMAC(PurposeAuditAnchor, message)
	if err != nil || newKeyID != "audit-new" {
		t.Fatalf("SignMAC after rotation keyID=%q err=%v", newKeyID, err)
	}
	if err := rotatedSuite.VerifyMAC(PurposeAuditAnchor, newKeyID, message, newMAC); err != nil {
		t.Fatalf("VerifyMAC new primary: %v", err)
	}

	// 退役旧密钥：验签失败 ErrKeyRetired。
	retired := &Keyring{Version: 1, Keys: []Key{
		testKey("audit-new", PurposeAuditAnchor, AlgHMACSHA256, KeyStatePrimary, testMaterial(9), created),
		testKey("audit-p", PurposeAuditAnchor, AlgHMACSHA256, KeyStateRetired, nil, created),
	}}
	retiredSuite, err := NewCryptoSuite(p, retired)
	if err != nil {
		t.Fatal(err)
	}
	if err := retiredSuite.VerifyMAC(PurposeAuditAnchor, "audit-p", message, mac); !errors.Is(err, ErrKeyRetired) {
		t.Fatalf("VerifyMAC retired error=%v, want ErrKeyRetired", err)
	}

	// 游标签名同样工作。
	cursorID, cursorMAC, err := suite.SignMAC(PurposeCursor, message)
	if err != nil || cursorID != "cursor-p" {
		t.Fatalf("cursor SignMAC keyID=%q err=%v", cursorID, err)
	}
	if err := suite.VerifyMAC(PurposeCursor, cursorID, message, cursorMAC); err != nil {
		t.Fatalf("cursor VerifyMAC: %v", err)
	}
	if _, _, err := suite.SignMAC(PurposeEnvelope, message); !errors.Is(err, ErrKeyringInvalid) {
		t.Fatalf("SignMAC envelope purpose error=%v, want ErrKeyringInvalid", err)
	}
}

func TestMACExpiryAndMissingKeyring(t *testing.T) {
	created := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	expiredKey := testKey("audit-exp", PurposeAuditAnchor, AlgHMACSHA256, KeyStatePrimary, testMaterial(10), created)
	expiredKey.NotAfter = time.Date(2021, 1, 1, 0, 0, 0, 0, time.UTC).Format(time.RFC3339)
	expiredSuite := testSuiteWithKeys(t, expiredKey)
	if _, _, err := expiredSuite.SignMAC(PurposeAuditAnchor, []byte("m")); !errors.Is(err, ErrKeyExpired) {
		t.Fatalf("SignMAC expired error=%v, want ErrKeyExpired", err)
	}
	// 过期密钥仍验证历史 MAC。
	liveSuite := testSuiteWithKeys(t, testKey("audit-exp", PurposeAuditAnchor, AlgHMACSHA256, KeyStatePrimary, testMaterial(10), created))
	keyID, mac, err := liveSuite.SignMAC(PurposeAuditAnchor, []byte("m"))
	if err != nil {
		t.Fatal(err)
	}
	if err := expiredSuite.VerifyMAC(PurposeAuditAnchor, keyID, []byte("m"), mac); err != nil {
		t.Fatalf("VerifyMAC expired historical: %v", err)
	}

	noKeyring, err := NewCryptoSuite(testStandardProvider(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := noKeyring.SignMAC(PurposeAuditAnchor, []byte("m")); !errors.Is(err, ErrKeyringMissing) {
		t.Fatalf("SignMAC no keyring error=%v, want ErrKeyringMissing", err)
	}
	if err := noKeyring.VerifyMAC(PurposeAuditAnchor, "k", []byte("m"), mac); !errors.Is(err, ErrKeyringMissing) {
		t.Fatalf("VerifyMAC no keyring error=%v, want ErrKeyringMissing", err)
	}
	onlyEnvelope := testSuiteWithKeys(t, testKey("env-p", PurposeEnvelope, AlgAES256GCM, KeyStatePrimary, testMaterial(12), created))
	if _, _, err := onlyEnvelope.SignMAC(PurposeAuditAnchor, []byte("m")); !errors.Is(err, ErrKeyringMissing) {
		t.Fatalf("SignMAC no audit key error=%v, want ErrKeyringMissing", err)
	}
}

func TestSuiteCapabilitiesAndDelegation(t *testing.T) {
	suite, _, _ := testEnvelopeSuite(t)
	if suite.ProviderID() != StandardProviderID {
		t.Fatalf("ProviderID=%q", suite.ProviderID())
	}
	algs := suite.Algorithms()
	if len(algs) != 5 {
		t.Fatalf("Algorithms=%v", algs)
	}
	algs[0].ID = "mutated"
	if suite.Algorithms()[0].ID == "mutated" {
		t.Fatal("Algorithms returned internal slice")
	}
	statuses := suite.KeyStatus()
	if len(statuses) != 2 {
		t.Fatalf("KeyStatus=%v", statuses)
	}
	for _, st := range statuses {
		if st.ID == "" || st.Purpose != PurposeEnvelope || st.Alg != AlgAES256GCM || st.State == "" {
			t.Fatalf("bad key status: %+v", st)
		}
	}
	statuses[0].ID = "mutated"
	if suite.KeyStatus()[0].ID == "mutated" {
		t.Fatal("KeyStatus returned internal slice")
	}

	data := []byte("abc")
	sum, err := suite.Hash(AlgSHA256, data)
	if err != nil {
		t.Fatal(err)
	}
	wantSum := sha256.Sum256(data)
	if !bytes.Equal(sum, wantSum[:]) {
		t.Fatal("Suite.Hash mismatch")
	}
	key := testMaterial(3)
	mac, err := suite.HMAC(AlgHMACSHA256, key, data)
	if err != nil {
		t.Fatal(err)
	}
	wantMAC := hmac.New(sha256.New, key)
	_, _ = wantMAC.Write(data)
	if !bytes.Equal(mac, wantMAC.Sum(nil)) {
		t.Fatal("Suite.HMAC mismatch")
	}
	if _, err := suite.HMAC(AlgAES256GCM, key, data); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("HMAC wrong alg error=%v", err)
	}
	derived, err := suite.DeriveKey(AlgHKDFSHA256, key, []byte("salt"), []byte("info"), 16)
	if err != nil || len(derived) != 16 {
		t.Fatalf("DeriveKey len=%d err=%v", len(derived), err)
	}
	if _, err := suite.DeriveKey(AlgHKDFSHA256, key, nil, nil, 0); err == nil {
		t.Fatal("DeriveKey length 0 unexpectedly succeeded")
	}
	if _, err := suite.DeriveKey(AlgHKDFSHA256, key, nil, nil, 65); err == nil {
		t.Fatal("DeriveKey length 65 unexpectedly succeeded")
	}
	hasher, err := suite.PasswordHasher(AlgArgon2id)
	if err != nil {
		t.Fatalf("PasswordHasher argon2id: %v", err)
	}
	if hasher.ID() != AlgArgon2id {
		t.Fatalf("PasswordHasher ID=%q", hasher.ID())
	}
	if _, err := suite.Sign(AlgEd25519, nil, nil); !errors.Is(err, ErrCapabilityUnsupported) {
		t.Fatalf("Sign ed25519 error=%v", err)
	}
	if err := suite.Verify(AlgEd25519, nil, nil, nil); !errors.Is(err, ErrCapabilityUnsupported) {
		t.Fatalf("Verify ed25519 error=%v", err)
	}

	// 无密钥环默认套件：基础能力可用，信封写 fail-closed。
	defaultSuite, err := NewDefaultSuite("")
	if err != nil {
		t.Fatalf("NewDefaultSuite empty: %v", err)
	}
	if defaultSuite.ProviderID() != StandardProviderID {
		t.Fatal("default suite provider mismatch")
	}
	if _, err := defaultSuite.Encrypt([]byte("x"), testContext); !errors.Is(err, ErrKeyringMissing) {
		t.Fatalf("default suite Encrypt error=%v", err)
	}
	if out, err := defaultSuite.RandomBytes(12); err != nil || len(out) != 12 {
		t.Fatalf("default suite RandomBytes: len=%d err=%v", len(out), err)
	}
	if _, err := defaultSuite.PasswordHasher(AlgArgon2id); err != nil {
		t.Fatalf("default suite PasswordHasher error=%v", err)
	}

	// NewDefaultSuite 读取密钥环文件并启用信封。
	mat := base64.RawURLEncoding.EncodeToString(testMaterial(20))
	content := `{"version":1,"keys":[{"id":"env-file","purpose":"envelope","alg":"aes-256-gcm","state":"primary","material":"` + mat + `","created_at":"2026-01-01T00:00:00Z"}]}`
	path := writeTestKeyringFile(t, content)
	fileSuite, err := NewDefaultSuite(path)
	if err != nil {
		t.Fatalf("NewDefaultSuite file: %v", err)
	}
	raw, err := fileSuite.Encrypt([]byte("file-secret"), testContext)
	if err != nil {
		t.Fatalf("file suite Encrypt: %v", err)
	}
	if decodeTestEnvelope(t, raw).KeyID != "env-file" {
		t.Fatal("file suite used wrong key")
	}
	if _, err := NewDefaultSuite(path + ".missing"); err == nil {
		t.Fatal("NewDefaultSuite missing keyring unexpectedly succeeded")
	}
}

type dataAndErrorProvider struct {
	Provider
	data []byte
}

func (p *dataAndErrorProvider) RandomBytes(int) ([]byte, error) {
	return p.data, errors.New("boom")
}

type wrongLengthRandomProvider struct {
	Provider
	data []byte
}

func (p *wrongLengthRandomProvider) RandomBytes(int) ([]byte, error) {
	return p.data, nil
}

func TestSuiteRandomFailureAndNilProvider(t *testing.T) {
	base := testStandardProvider(t)
	suite, err := NewCryptoSuite(failingRandomProvider{base}, &Keyring{Version: 1, Keys: []Key{
		testKey("env-p", PurposeEnvelope, AlgAES256GCM, KeyStatePrimary, testMaterial(1), testBaseTime()),
	}})
	if err != nil {
		t.Fatal(err)
	}
	if n, err := suite.RandomBytes(-5); err == nil || n != nil {
		t.Fatalf("RandomBytes(-5) = %v, %v", n, err)
	}
	if n, err := suite.RandomBytes(8); !errors.Is(err, ErrRandomFailed) || n != nil {
		t.Fatalf("RandomBytes failure = %v, %v", n, err)
	}
	// provider 同时返回数据与错误时必须清零返回的数据。
	keyring := &Keyring{Version: 1, Keys: []Key{
		testKey("env-p", PurposeEnvelope, AlgAES256GCM, KeyStatePrimary, testMaterial(1), testBaseTime()),
	}}
	dataOnErr := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	dataErrSuite, err := NewCryptoSuite(&dataAndErrorProvider{Provider: base, data: dataOnErr}, keyring)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := dataErrSuite.RandomBytes(len(dataOnErr)); !errors.Is(err, ErrRandomFailed) || out != nil {
		t.Fatalf("RandomBytes data+error = %v, %v", out, err)
	}
	if !allZero(dataOnErr) {
		t.Fatalf("RandomBytes did not clear data returned with error: %x", dataOnErr)
	}
	// Encrypt 读取随机源失败时同样清零 provider 返回的缓冲区。
	nonceOnErr := []byte{9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 1, 2}
	encDataErrSuite, err := NewCryptoSuite(&dataAndErrorProvider{Provider: base, data: nonceOnErr}, keyring)
	if err != nil {
		t.Fatal(err)
	}
	if raw, err := encDataErrSuite.Encrypt([]byte("secret"), testContext); !errors.Is(err, ErrRandomFailed) || raw != "" {
		t.Fatalf("Encrypt data+error = %q, %v", raw, err)
	}
	if !allZero(nonceOnErr) {
		t.Fatalf("Encrypt did not clear nonce returned with error: %x", nonceOnErr)
	}
	// 长度不符时清零返回数据并 fail-closed。
	short := []byte{4, 4, 4, 4}
	shortSuite, err := NewCryptoSuite(&wrongLengthRandomProvider{Provider: base, data: short}, keyring)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := shortSuite.RandomBytes(8); !errors.Is(err, ErrRandomFailed) || out != nil {
		t.Fatalf("RandomBytes wrong length = %v, %v", out, err)
	}
	if !allZero(short) {
		t.Fatalf("RandomBytes did not clear wrong-length data: %x", short)
	}
	if _, err := NewCryptoSuite(nil, nil); !errors.Is(err, ErrProviderUnavailable) {
		t.Fatalf("NewCryptoSuite nil provider error=%v", err)
	}
}

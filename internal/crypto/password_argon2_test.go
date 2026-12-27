package crypto

import (
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/argon2"
)

func testArgon2Hasher(t *testing.T) PasswordHasher {
	t.Helper()
	p := testStandardProvider(t)
	h, err := p.PasswordHasher(AlgArgon2id)
	if err != nil {
		t.Fatalf("PasswordHasher(argon2id): %v", err)
	}
	return h
}

func TestArgon2idPasswordHasherPHCFormatAndVerify(t *testing.T) {
	h := testArgon2Hasher(t)
	password := []byte("correct horse battery staple ü")
	encoded, err := h.Hash(password)
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" ||
		parts[2] != "v=19" || parts[3] != "m=65536,t=3,p=4" {
		t.Fatalf("PHC header invalid: %q", encoded)
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) != 16 {
		t.Fatalf("salt len=%d err=%v", len(salt), err)
	}
	sum, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(sum) != 32 {
		t.Fatalf("hash len=%d err=%v", len(sum), err)
	}
	if strings.ContainsAny(parts[4]+parts[5], "=") {
		t.Fatalf("PHC salt/hash must be unpadded: %q", encoded)
	}

	ok, needsRehash, err := h.Verify(password, encoded)
	if err != nil || !ok || needsRehash {
		t.Fatalf("Verify correct = (%v,%v,%v)", ok, needsRehash, err)
	}
	ok, needsRehash, err = h.Verify([]byte("wrong password"), encoded)
	if err != nil || ok || needsRehash {
		t.Fatalf("Verify wrong = (%v,%v,%v)", ok, needsRehash, err)
	}

	// 两次哈希使用不同随机盐且均可验证。
	encoded2, err := h.Hash(password)
	if err != nil {
		t.Fatalf("Hash second: %v", err)
	}
	if encoded == encoded2 {
		t.Fatal("Hash reused salt")
	}
	if ok, _, err := h.Verify(password, encoded2); err != nil || !ok {
		t.Fatalf("Verify second = (%v,%v)", ok, err)
	}
}

func TestArgon2idPasswordHasherRehashAndLimits(t *testing.T) {
	h := testArgon2Hasher(t)
	password := []byte("legacy-password-value")
	salt := []byte("0123456789abcdef")
	low := argon2.IDKey(password, salt, 1, 64, 1, Argon2idKeyLength)
	lowEncoded := formatArgon2idPHC(64, 1, 1, salt, low)
	ok, needsRehash, err := h.Verify(password, lowEncoded)
	if err != nil || !ok || !needsRehash {
		t.Fatalf("Verify low-param = (%v,%v,%v), want (true,true,nil)", ok, needsRehash, err)
	}
	// 高于默认参数且符合锁定的盐/输出长度：验证成功且不要求重哈希。
	saltStrong := make([]byte, Argon2idSaltLength)
	for i := range saltStrong {
		saltStrong[i] = byte(i + 1)
	}
	strong := argon2.IDKey(password, saltStrong, Argon2idTime+1, Argon2idMemoryKiB, Argon2idThreads, Argon2idKeyLength)
	strongEncoded := formatArgon2idPHC(Argon2idMemoryKiB, Argon2idTime+1, Argon2idThreads, saltStrong, strong)
	ok, needsRehash, err = h.Verify(password, strongEncoded)
	if err != nil || !ok || needsRehash {
		t.Fatalf("Verify stronger params = (%v,%v,%v), want (true,false,nil)", ok, needsRehash, err)
	}

	// 超长口令输入在上限处拒绝。
	tooLong := make([]byte, MaxPasswordBytes+1)
	if _, err := h.Hash(tooLong); !errors.Is(err, ErrPasswordTooLong) {
		t.Fatalf("Hash too long error=%v", err)
	}
	if _, _, err := h.Verify(tooLong, lowEncoded); !errors.Is(err, ErrPasswordTooLong) {
		t.Fatalf("Verify too long error=%v", err)
	}
	if _, err := h.Hash(make([]byte, MaxPasswordBytes)); err != nil {
		t.Fatalf("Hash max length: %v", err)
	}
}

func TestArgon2idPasswordHasherRejectsMalformedPHC(t *testing.T) {
	h := testArgon2Hasher(t)
	salt := base64.RawStdEncoding.EncodeToString([]byte("0123456789abcdef"))
	hash := base64.RawStdEncoding.EncodeToString(make([]byte, 32))
	valid := "$argon2id$v=19$m=65536,t=3,p=4$" + salt + "$" + hash

	cases := []struct {
		name    string
		encoded string
	}{
		{"empty", ""},
		{"wrong alg", strings.Replace(valid, "argon2id", "argon2i", 1)},
		{"wrong version", strings.Replace(valid, "v=19", "v=16", 1)},
		{"missing field", "$argon2id$v=19$m=65536,t=3$" + salt + "$" + hash},
		{"padded salt", strings.Replace(valid, salt, salt+"==", 1)},
		{"url alphabet", strings.Replace(valid, salt, strings.Repeat("_", 22), 1)},
		{"bad param order", strings.Replace(valid, "m=65536,t=3,p=4", "t=3,m=65536,p=4", 1)},
		{"leading zero", strings.Replace(valid, "m=65536", "m=065536", 1)},
		{"unknown param", strings.Replace(valid, "m=65536,t=3,p=4", "m=65536,t=3,p=4,x=1", 1)},
		{"zero time", strings.Replace(valid, "t=3", "t=0", 1)},
		{"zero threads", strings.Replace(valid, "p=4", "p=0", 1)},
		{"threads overflow", strings.Replace(valid, "p=4", "p=300", 1)},
		{"too much memory", strings.Replace(valid, "m=65536", "m=1048577", 1)},
		{"too many passes", strings.Replace(valid, "t=3", "t=99", 1)},
		{"memory below threads", strings.Replace(valid, "m=65536,t=3,p=4", "m=16,t=3,p=4", 1)},
		{"short salt", strings.Replace(valid, salt, base64.RawStdEncoding.EncodeToString([]byte("short")), 1)},
		{"short hash", strings.Replace(valid, hash, base64.RawStdEncoding.EncodeToString(make([]byte, 8)), 1)},
		{"nonzero trailing bits", strings.Replace(valid, salt, salt[:len(salt)-1]+"B", 1)},
		{"too long", valid + strings.Repeat("A", 512)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ok, needsRehash, err := h.Verify([]byte("pw"), tc.encoded)
			if ok || needsRehash || !errors.Is(err, ErrPasswordHashInvalid) {
				t.Fatalf("Verify(%q) = (%v,%v,%v), want false,false,ErrPasswordHashInvalid", tc.encoded, ok, needsRehash, err)
			}
		})
	}

	// 正确参数但错误摘要必须常量时间比较并返回 ok=false, err=nil。
	realHash := argon2.IDKey([]byte("pw"), []byte("0123456789abcdef"), 3, 65536, 4, 32)
	if subtle.ConstantTimeCompare(realHash, make([]byte, 32)) == 1 {
		t.Fatal("unexpected digest equality")
	}
	ok, needsRehash, err := h.Verify([]byte("pw"), valid)
	if err != nil || ok || needsRehash {
		t.Fatalf("Verify zero digest = (%v,%v,%v)", ok, needsRehash, err)
	}
}

func TestArgon2idPasswordHasherRandomFailureFailClosed(t *testing.T) {
	h := &argon2idHasher{provider: RandomFailureProvider{}}
	if _, err := h.Hash([]byte("password")); !errors.Is(err, ErrRandomFailed) {
		t.Fatalf("Hash random failure error=%v, want ErrRandomFailed", err)
	}
}

type RandomFailureProvider struct{ Provider }

func (RandomFailureProvider) RandomBytes(int) ([]byte, error) { return nil, ErrRandomFailed }

func TestStandardProviderRegistersArgon2id(t *testing.T) {
	p := testStandardProvider(t)
	found := false
	for _, alg := range p.Algorithms() {
		if alg.ID == AlgArgon2id && alg.Capability == CapabilityPasswordHash {
			found = true
		}
	}
	if !found {
		t.Fatalf("Algorithms=%v missing argon2id", p.Algorithms())
	}
}

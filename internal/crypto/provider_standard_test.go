package crypto

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"testing"
)

func TestStandardProviderCatalog(t *testing.T) {
	p := testStandardProvider(t)
	if p.ID() != StandardProviderID {
		t.Fatalf("provider ID=%q want %q", p.ID(), StandardProviderID)
	}
	algs := p.Algorithms()
	want := map[string]struct {
		capability Capability
		keyBytes   int
	}{
		AlgAES256GCM:  {CapabilityAEAD, 32},
		AlgHMACSHA256: {CapabilityHMAC, 32},
		AlgSHA256:     {CapabilityHash, 0},
		AlgHKDFSHA256: {CapabilityKDF, 0},
	}
	if len(algs) != len(want) {
		t.Fatalf("algorithms=%v want %d entries", algs, len(want))
	}
	for _, alg := range algs {
		w, ok := want[alg.ID]
		if !ok {
			t.Fatalf("unexpected algorithm %q", alg.ID)
		}
		if alg.Capability != w.capability || alg.KeyBytes != w.keyBytes {
			t.Fatalf("algorithm %q = %+v, want cap=%s keyBytes=%d", alg.ID, alg, w.capability, w.keyBytes)
		}
		delete(want, alg.ID)
	}
	if len(want) != 0 {
		t.Fatalf("missing algorithms: %v", want)
	}
}

func TestStandardProviderRandomBytes(t *testing.T) {
	p := testStandardProvider(t)
	empty, err := p.RandomBytes(0)
	if err != nil || empty == nil || len(empty) != 0 {
		t.Fatalf("RandomBytes(0) = %v, %v; want non-nil empty slice", empty, err)
	}
	if _, err := p.RandomBytes(-1); !errors.Is(err, ErrRandomFailed) {
		t.Fatalf("RandomBytes(-1) error=%v, want ErrRandomFailed", err)
	}
	a, err := p.RandomBytes(32)
	if err != nil || len(a) != 32 || allZero(a) {
		t.Fatalf("RandomBytes(32) failed: len=%d err=%v", len(a), err)
	}
	b, err := p.RandomBytes(32)
	if err != nil || bytes.Equal(a, b) {
		t.Fatal("RandomBytes returned repeated material")
	}

	// 随机源失败必须返回 ErrRandomFailed（fail-closed），不回退零值/时间种子。
	orig := rand.Reader
	rand.Reader = errReader{}
	defer func() { rand.Reader = orig }()
	out, err := p.RandomBytes(16)
	if !errors.Is(err, ErrRandomFailed) {
		t.Fatalf("failing random source error=%v, want ErrRandomFailed", err)
	}
	if out != nil {
		t.Fatalf("failing random source returned data %x", out)
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestStandardProviderAEADHMACAndHash(t *testing.T) {
	p := testStandardProvider(t)
	key := testMaterial(3)
	aead, err := p.NewAEAD(AlgAES256GCM, key)
	if err != nil {
		t.Fatalf("NewAEAD: %v", err)
	}
	if aead.NonceSize() != GCMNonceSize || aead.Overhead() != GCMTagSize {
		t.Fatalf("unexpected AEAD sizes nonce=%d overhead=%d", aead.NonceSize(), aead.Overhead())
	}
	if _, err := p.NewAEAD(AlgAES256GCM, key[:31]); !errors.Is(err, ErrKeyAlgorithmMismatch) {
		t.Fatalf("short AES key error=%v", err)
	}
	if _, err := p.NewAEAD(AlgHMACSHA256, key); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("NewAEAD wrong alg error=%v", err)
	}
	if _, err := p.NewAEAD("unknown", key); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("NewAEAD unknown alg error=%v", err)
	}

	h, err := p.NewHMAC(AlgHMACSHA256, key)
	if err != nil {
		t.Fatalf("NewHMAC: %v", err)
	}
	_, _ = h.Write([]byte("message"))
	got := h.Sum(nil)
	wantMAC := hmac.New(sha256.New, key)
	_, _ = wantMAC.Write([]byte("message"))
	if !bytes.Equal(got, wantMAC.Sum(nil)) {
		t.Fatal("HMAC-SHA256 output mismatch")
	}
	if _, err := p.NewHMAC(AlgHMACSHA256, key[:16]); !errors.Is(err, ErrKeyAlgorithmMismatch) {
		t.Fatalf("short HMAC key error=%v", err)
	}
	if _, err := p.NewHMAC(AlgSHA256, key); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("NewHMAC wrong alg error=%v", err)
	}

	sum, err := p.Hash(AlgSHA256, []byte("abc"))
	if err != nil {
		t.Fatalf("Hash sha256: %v", err)
	}
	wantSum := sha256.Sum256([]byte("abc"))
	if !bytes.Equal(sum, wantSum[:]) {
		t.Fatalf("sha256=%s want %s", hex.EncodeToString(sum), hex.EncodeToString(wantSum[:]))
	}
	if _, err := p.Hash(AlgHMACSHA256, []byte("abc")); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("Hash wrong alg error=%v", err)
	}
}

func TestStandardProviderDeriveKey(t *testing.T) {
	p := testStandardProvider(t)
	secret := []byte("secret-material")
	salt := []byte("salt-value")
	info := []byte("containix:test:info")
	out, err := p.DeriveKey(AlgHKDFSHA256, secret, salt, info, 32)
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}
	if len(out) != 32 || allZero(out) {
		t.Fatalf("unexpected derived key: len=%d", len(out))
	}
	again, err := p.DeriveKey(AlgHKDFSHA256, secret, salt, info, 32)
	if err != nil || !bytes.Equal(out, again) {
		t.Fatal("HKDF not deterministic")
	}
	other, err := p.DeriveKey(AlgHKDFSHA256, secret, salt, []byte("containix:test:other"), 32)
	if err != nil || bytes.Equal(out, other) {
		t.Fatal("HKDF info not bound")
	}
	for _, length := range []int{0, -1, 65, 100} {
		if _, err := p.DeriveKey(AlgHKDFSHA256, secret, salt, info, length); err == nil {
			t.Fatalf("DeriveKey length %d unexpectedly succeeded", length)
		}
	}
	if _, err := p.DeriveKey(AlgSHA256, secret, salt, info, 32); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("DeriveKey wrong alg error=%v", err)
	}
}

func TestStandardProviderReservedCapabilities(t *testing.T) {
	p := testStandardProvider(t)
	if _, err := p.PasswordHasher(AlgArgon2id); !errors.Is(err, ErrCapabilityUnsupported) {
		t.Fatalf("PasswordHasher(argon2id) error=%v, want ErrCapabilityUnsupported", err)
	}
	if _, err := p.PasswordHasher("unknown"); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("PasswordHasher(unknown) error=%v", err)
	}
	if _, err := p.Sign(AlgEd25519, nil, nil); !errors.Is(err, ErrCapabilityUnsupported) {
		t.Fatalf("Sign(ed25519) error=%v", err)
	}
	if err := p.Verify(AlgEd25519, nil, nil, nil); !errors.Is(err, ErrCapabilityUnsupported) {
		t.Fatalf("Verify(ed25519) error=%v", err)
	}
	if _, err := p.Sign("unknown", nil, nil); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("Sign(unknown) error=%v", err)
	}
	if err := p.Verify("unknown", nil, nil, nil); !errors.Is(err, ErrUnsupportedAlgorithm) {
		t.Fatalf("Verify(unknown) error=%v", err)
	}
}

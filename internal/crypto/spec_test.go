package crypto

import (
	"encoding/json"
	"errors"
	"testing"
)

func TestEnvelopeBounds(t *testing.T) {
	if MaxPlaintextBytes >= MaxEnvelopeBytes {
		t.Fatalf("MaxPlaintextBytes (%d) must be < MaxEnvelopeBytes (%d)", MaxPlaintextBytes, MaxEnvelopeBytes)
	}
	if MaxPlaintextBytes <= 0 || MaxEnvelopeBytes <= 0 || MaxContextBytes <= 0 || MaxKeyIDBytes <= 0 || MaxAlgIDBytes <= 0 {
		t.Fatal("limits must be positive")
	}
	if GCMNonceSize != 12 || GCMTagSize != 16 {
		t.Fatalf("unexpected GCM sizes: nonce=%d tag=%d", GCMNonceSize, GCMTagSize)
	}
	if MaxKeyringFileBytes <= 0 || MaxKeyringKeys <= 0 || MaxPasswordBytes != 1024 {
		t.Fatalf("unexpected keyring/password limits: file=%d keys=%d password=%d", MaxKeyringFileBytes, MaxKeyringKeys, MaxPasswordBytes)
	}
	if MinKeyMaterialBytes > MaxKeyMaterialBytes || MinKeyMaterialBytes != 16 {
		t.Fatalf("unexpected key material range: %d..%d", MinKeyMaterialBytes, MaxKeyMaterialBytes)
	}
}

func TestEnvelopeJSONContract(t *testing.T) {
	env := Envelope{
		Version:    EnvelopeVersion,
		Alg:        AlgAES256GCM,
		KeyID:      "env-test",
		Nonce:      "bm9uY2U",
		Ciphertext: "Y2lwaGVydGV4dA",
		Context:    "containix:v1:user_totp.secret_encrypted:user-1",
	}
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("marshal envelope: %v", err)
	}
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatalf("unmarshal envelope: %v", err)
	}
	want := []string{
		EnvelopeFieldVersion,
		EnvelopeFieldAlg,
		EnvelopeFieldKeyID,
		EnvelopeFieldNonce,
		EnvelopeFieldCiphertext,
		EnvelopeFieldContext,
	}
	if len(fields) != len(want) {
		t.Fatalf("envelope fields = %v, want exactly %v", fields, want)
	}
	for _, name := range want {
		if _, ok := fields[name]; !ok {
			t.Errorf("envelope JSON missing field %q", name)
		}
	}
	if EnvelopeFieldContext != "context" || EnvelopeFieldKeyID != "key_id" {
		t.Errorf("unexpected envelope field names: %q %q", EnvelopeFieldContext, EnvelopeFieldKeyID)
	}
	if EnvelopeVersion != 1 || KeyringVersion != 1 || EnvelopeAADPrefix != "containix-envelope-v1" {
		t.Errorf("unexpected envelope/keyring version constants")
	}
}

func TestKeyringJSONContract(t *testing.T) {
	kr := Keyring{
		Version: KeyringVersion,
		Keys: []Key{{
			ID:        "env-1",
			Purpose:   PurposeEnvelope,
			Alg:       AlgAES256GCM,
			State:     KeyStatePrimary,
			Material:  "bWF0ZXJpYWw",
			CreatedAt: "2026-12-25T00:00:00Z",
		}},
	}
	raw, err := json.Marshal(kr)
	if err != nil {
		t.Fatalf("marshal keyring: %v", err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal keyring: %v", err)
	}
	if _, ok := doc["version"]; !ok {
		t.Error("keyring JSON missing version")
	}
	if _, ok := doc["keys"]; !ok {
		t.Error("keyring JSON missing keys")
	}
	var keys []map[string]json.RawMessage
	if err := json.Unmarshal(doc["keys"], &keys); err != nil {
		t.Fatalf("unmarshal keys: %v", err)
	}
	for _, name := range []string{"id", "purpose", "alg", "state", "material", "created_at"} {
		if _, ok := keys[0][name]; !ok {
			t.Errorf("key JSON missing field %q", name)
		}
	}
	if _, ok := keys[0]["not_after"]; ok {
		t.Error("empty not_after should be omitted")
	}

	if PurposeEnvelope != "envelope" || PurposeAuditAnchor != "audit_anchor" || PurposeCursor != "cursor" {
		t.Errorf("unexpected key purposes")
	}
	if KeyStatePrimary != "primary" || KeyStateSecondary != "secondary" || KeyStateRetired != "retired" {
		t.Errorf("unexpected key states")
	}
}

func TestStandardProfileAndBuildSeamConstants(t *testing.T) {
	algs := map[string]string{
		AlgAES256GCM:  "aes-256-gcm",
		AlgHMACSHA256: "hmac-sha256",
		AlgSHA256:     "sha256",
		AlgHKDFSHA256: "hkdf-sha256",
		AlgArgon2id:   "argon2id",
		AlgEd25519:    "ed25519",
	}
	for got, want := range algs {
		if got != want {
			t.Errorf("alg identifier drifted: got %q want %q", got, want)
		}
	}
	if StandardProviderID != "standard" {
		t.Errorf("StandardProviderID = %q", StandardProviderID)
	}
	if PrivateBuildTag != "containix_private_crypto" {
		t.Errorf("PrivateBuildTag = %q", PrivateBuildTag)
	}
	var _ = NewDefaultProvider
}

func TestErrorSentinelsAreDistinct(t *testing.T) {
	errs := []error{
		ErrProviderUnavailable,
		ErrCapabilityUnsupported,
		ErrUnsupportedAlgorithm,
		ErrKeyringMissing,
		ErrKeyringInvalid,
		ErrKeyNotFound,
		ErrKeyRetired,
		ErrKeyNotPrimary,
		ErrKeyAlgorithmMismatch,
		ErrKeyExpired,
		ErrEnvelopeInvalid,
		ErrEnvelopeVersionUnsupported,
		ErrEnvelopeTooLarge,
		ErrPlaintextTooLarge,
		ErrContextInvalid,
		ErrContextMismatch,
		ErrDecryptFailed,
		ErrRandomFailed,
		ErrMACInvalid,
		ErrRetiredData,
	}
	seen := make(map[string]bool, len(errs))
	for _, err := range errs {
		if err == nil {
			t.Fatal("nil sentinel error")
		}
		if err.Error() == "" {
			t.Fatal("empty sentinel error string")
		}
		if seen[err.Error()] {
			t.Errorf("duplicate sentinel error text %q", err.Error())
		}
		seen[err.Error()] = true
		if !errors.Is(err, err) {
			t.Errorf("errors.Is failed for %v", err)
		}
	}
}

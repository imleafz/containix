package crypto

import (
	"encoding/base64"
	"testing"
	"time"
)

func testMaterial(seed byte) []byte {
	out := make([]byte, 32)
	for i := range out {
		out[i] = seed + byte(i)
	}
	return out
}

func testKey(id, purpose, alg, state string, material []byte, created time.Time) Key {
	k := Key{
		ID:        id,
		Purpose:   purpose,
		Alg:       alg,
		State:     state,
		CreatedAt: created.UTC().Format(time.RFC3339),
	}
	if len(material) > 0 && state != KeyStateRetired {
		k.Material = base64.RawURLEncoding.EncodeToString(material)
	}
	return k
}

func testBaseTime() time.Time {
	return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
}

func testStandardProvider(t *testing.T) Provider {
	t.Helper()
	p, err := NewDefaultProvider()
	if err != nil {
		t.Fatalf("NewDefaultProvider: %v", err)
	}
	return p
}

func testSuiteWithKeys(t *testing.T, keys ...Key) *Suite {
	t.Helper()
	p := testStandardProvider(t)
	kr := &Keyring{Version: KeyringVersion, Keys: keys}
	suite, err := NewCryptoSuite(p, kr)
	if err != nil {
		t.Fatalf("NewCryptoSuite: %v", err)
	}
	return suite
}

func testEnvelopeSuite(t *testing.T) (*Suite, Key, Key) {
	t.Helper()
	primaryMat := testMaterial(1)
	secondaryMat := testMaterial(70)
	created := testBaseTime()
	primary := testKey("env-primary", PurposeEnvelope, AlgAES256GCM, KeyStatePrimary, primaryMat, created)
	secondary := testKey("env-secondary", PurposeEnvelope, AlgAES256GCM, KeyStateSecondary, secondaryMat, created)
	return testSuiteWithKeys(t, primary, secondary), primary, secondary
}

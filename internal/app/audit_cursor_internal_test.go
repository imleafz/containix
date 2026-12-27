package app

import (
	"context"
	"testing"
	"time"

	"github.com/imleafz/containix/internal/audit"
	"github.com/imleafz/containix/internal/config"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/crypto"
	"github.com/imleafz/containix/internal/testutil/testkeys"
)

func TestNewAuditCursorSignerSelectsKeyringOrProcessFallback(t *testing.T) {
	payload := func() core.CursorPayload {
		return core.CursorPayload{
			LastID:    "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a10",
			SortKey:   `["1"]`,
			Binding:   "binding-digest",
			ExpiresAt: core.Millis(core.NowMillis()).Add(time.Minute),
		}
	}
	roundTrip := func(t *testing.T, signer *audit.CursorSigner) {
		t.Helper()
		token, err := signer.Sign(context.Background(), payload())
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		verified, err := signer.Verify(context.Background(), token)
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}
		if verified.LastID != payload().LastID || verified.Binding != payload().Binding {
			t.Fatalf("verified payload = %+v", verified)
		}
	}

	// 未配置密钥环时使用进程内临时密钥（仍可签发/验签）。
	fallback, err := newAuditCursorSigner(config.Config{}, nil)
	if err != nil {
		t.Fatalf("newAuditCursorSigner fallback: %v", err)
	}
	if fallback.Suite != nil {
		t.Fatal("fallback signer unexpectedly attached to CryptoSuite")
	}
	roundTrip(t, fallback)

	// 配置了 cursor 主用密钥的密钥环时绑定 CryptoSuite（跨副本/重启稳定验签）。
	keyed, err := newAuditCursorSigner(config.Config{KeyringFile: "/keyring.json"}, testkeys.Suite(t))
	if err != nil {
		t.Fatalf("newAuditCursorSigner keyed: %v", err)
	}
	if keyed.Suite == nil {
		t.Fatal("keyed signer did not use CryptoSuite")
	}
	roundTrip(t, keyed)

	// 密钥环存在但未提供 cursor 主用密钥时退化为进程内临时密钥，避免首次签发失败。
	provider := testkeys.Provider(t)
	noCursor := &crypto.Keyring{
		Version: crypto.KeyringVersion,
		Keys: []crypto.Key{
			testkeys.Key(testkeys.EnvelopePrimaryID, crypto.PurposeEnvelope, crypto.AlgAES256GCM,
				crypto.KeyStatePrimary, 0x11, testkeys.TestBaseTime),
		},
	}
	suiteNoCursor, err := crypto.NewCryptoSuite(provider, noCursor)
	if err != nil {
		t.Fatalf("NewCryptoSuite: %v", err)
	}
	noCursorFallback, err := newAuditCursorSigner(config.Config{KeyringFile: "/keyring.json"}, suiteNoCursor)
	if err != nil {
		t.Fatalf("newAuditCursorSigner no cursor: %v", err)
	}
	if noCursorFallback.Suite != nil {
		t.Fatal("signer without cursor primary should use process fallback")
	}
	roundTrip(t, noCursorFallback)
}

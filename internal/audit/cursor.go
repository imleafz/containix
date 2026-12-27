package audit

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"time"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/crypto"
)

type signedCursorEnvelope struct {
	KeyID   string `json:"kid,omitempty"`
	Payload []byte `json:"p"`
}

// CursorSigner 实现 API 契约 §4.1 的 HMAC-SHA256 签名不透明游标。
// 注入 CryptoSuite 时使用密钥环 cursor 用途主用签名（载荷含 key_id）与
// 主用/次用双读验签；未注入时仅在当前进程生成 32 字节临时密钥
// （重启后旧游标 400 INVALID_CURSOR）。
type CursorSigner struct {
	Suite   crypto.CryptoSuite
	key     []byte
	TTL     time.Duration
	NowFunc func() time.Time
}

// NewCursorSigner 构造游标签名器；suite 可为 nil（进程内临时密钥）。
func NewCursorSigner(suite crypto.CryptoSuite) (*CursorSigner, error) {
	var key []byte
	if suite == nil {
		key = make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, fmt.Errorf("audit: generate cursor key: %w", err)
		}
	}
	return &CursorSigner{
		Suite:   suite,
		key:     key,
		TTL:     core.DefaultCursorTTL,
		NowFunc: time.Now,
	}, nil
}

var _ core.CursorSigner = (*CursorSigner)(nil)

// Sign 签发绑定载荷的不透明游标字符串。
func (s *CursorSigner) Sign(_ context.Context, payload core.CursorPayload) (string, error) {
	if s == nil {
		return "", core.ErrInvalidCursor
	}
	if payload.Binding == "" || payload.LastID == "" || payload.ExpiresAt.IsZero() {
		return "", core.ErrInvalidCursor
	}
	data, err := core.MarshalCursorPayload(payload)
	if err != nil {
		return "", err
	}
	var message []byte
	var keyID string
	var mac []byte
	if s.Suite != nil {
		keyID, _, err = s.Suite.SignMAC(crypto.PurposeCursor, []byte("containix-cursor-key-id-v1"))
		if err != nil || keyID == "" {
			return "", fmt.Errorf("%w: cursor primary key unavailable", core.ErrInvalidCursor)
		}
		message, err = json.Marshal(signedCursorEnvelope{KeyID: keyID, Payload: data})
		if err != nil {
			return "", core.ErrInvalidCursor
		}
		_, mac, err = s.Suite.SignMAC(crypto.PurposeCursor, message)
		if err != nil {
			return "", fmt.Errorf("%w: cursor signing failed", core.ErrInvalidCursor)
		}
	} else {
		message = data
		h := hmac.New(sha256.New, s.key)
		h.Write(message)
		mac = h.Sum(nil)
	}
	if len(mac) != core.CursorSignatureBytes {
		return "", fmt.Errorf("%w: invalid signature length", core.ErrInvalidCursor)
	}
	return core.EncodeCursorToken(message, mac)
}

// Verify 严格校验格式、签名与有效期；任何不匹配均返回 core.ErrInvalidCursor。
func (s *CursorSigner) Verify(_ context.Context, token string) (core.CursorPayload, error) {
	if s == nil {
		return core.CursorPayload{}, core.ErrInvalidCursor
	}
	_, message, sig, err := core.DecodeCursorToken(token)
	if err != nil {
		return core.CursorPayload{}, err
	}
	payloadBytes := message
	if s.Suite != nil {
		var env signedCursorEnvelope
		if err := json.Unmarshal(message, &env); err != nil || env.KeyID == "" || len(env.Payload) == 0 {
			return core.CursorPayload{}, fmt.Errorf("%w: malformed cursor envelope", core.ErrInvalidCursor)
		}
		if err := s.Suite.VerifyMAC(crypto.PurposeCursor, env.KeyID, message, sig); err != nil {
			return core.CursorPayload{}, fmt.Errorf("%w: signature mismatch", core.ErrInvalidCursor)
		}
		payloadBytes = env.Payload
	} else {
		h := hmac.New(sha256.New, s.key)
		h.Write(message)
		if !hmac.Equal(h.Sum(nil), sig) {
			return core.CursorPayload{}, fmt.Errorf("%w: signature mismatch", core.ErrInvalidCursor)
		}
	}
	now := core.NowMillis()
	if s.NowFunc != nil {
		now = core.MillisFromTime(s.NowFunc())
	}
	return core.UnmarshalCursorPayload(payloadBytes, now)
}

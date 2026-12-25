package core

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"log/slog"
)

// RedactedPlaceholder 是所有秘密脱敏输出面统一使用的打码文本。
const RedactedPlaceholder = "[REDACTED]"

// Secret 包装不得泄露的明文秘密（口令、令牌、加密密钥材料等）。
// 所有常见输出面（fmt/slog/json/log）均输出 [REDACTED]；
// 仅在显式调用 Value/Bytes 时取得明文，使用完毕应调用 Clear 清零。
//
// 复制语义：Secret 是值类型，直接赋值（s2 := s1）会共享内部字节缓冲，
// 对任一副本调用 Clear 将清零共享缓冲；如需互不影响的独立秘密，请使用 Clone。
type Secret struct {
	value []byte
}

// Clone 返回拥有独立底层缓冲的秘密副本，可与原 Secret 分别 Clear。
func (s Secret) Clone() Secret { return SecretFromBytes(s.value) }

// NewSecret 从字符串构造 Secret（内部复制一份，避免调用方后续修改）。
func NewSecret(s string) Secret {
	if s == "" {
		return Secret{}
	}
	return Secret{value: []byte(s)}
}

// SecretFromBytes 从字节切片构造 Secret（内部复制一份）。
func SecretFromBytes(b []byte) Secret {
	if len(b) == 0 {
		return Secret{}
	}
	out := make([]byte, len(b))
	copy(out, b)
	return Secret{value: out}
}

// Value 返回明文字符串；调用方不得将其写入日志、错误响应或审计详情。
func (s Secret) Value() string { return string(s.value) }

// Bytes 返回明文的副本；调用方负责在使用后清零副本。
func (s Secret) Bytes() []byte {
	if len(s.value) == 0 {
		return nil
	}
	out := make([]byte, len(s.value))
	copy(out, s.value)
	return out
}

// IsEmpty 报告是否为空秘密。
func (s Secret) IsEmpty() bool { return len(s.value) == 0 }

// Len 返回明文 UTF-8 字节长度（不泄露内容）。
func (s Secret) Len() int { return len(s.value) }

// Equal 以常量时间比较两个 Secret（先比较 SHA-256 摘要，避免长度侧信道与提前返回）。
func (s Secret) Equal(other Secret) bool {
	a := sha256.Sum256(s.value)
	b := sha256.Sum256(other.value)
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

// EqualString 以常量时间与明文字符串比较。
func (s Secret) EqualString(other string) bool {
	return s.Equal(NewSecret(other))
}

// Clear 清零内部字节并置为空秘密。
func (s *Secret) Clear() {
	for i := range s.value {
		s.value[i] = 0
	}
	s.value = nil
}

// String 实现 fmt.Stringer，恒定输出打码文本。
func (s Secret) String() string { return RedactedPlaceholder }

// GoString 实现 fmt.GoStringer，防止 %#v 输出明文。
func (s Secret) GoString() string { return "core.Secret[" + RedactedPlaceholder + "]" }

// Format 实现 fmt.Formatter，拦截 %s/%q/%x/%v/%+v/%#v 等所有格式化动词。
func (s Secret) Format(f fmt.State, verb rune) {
	_, _ = fmt.Fprint(f, RedactedPlaceholder)
}

// LogValue 实现 slog.LogValuer，保证 slog JSON/Text 处理器不输出明文。
func (s Secret) LogValue() slog.Value { return slog.StringValue(RedactedPlaceholder) }

// MarshalJSON 实现 json.Marshaler，序列化为打码字符串。
func (s Secret) MarshalJSON() ([]byte, error) { return json.Marshal(RedactedPlaceholder) }

// MarshalText 实现 encoding.TextMarshaler，防止 encoding.Text/CSV 等编码泄露。
func (s Secret) MarshalText() ([]byte, error) { return []byte(RedactedPlaceholder), nil }

// UnmarshalJSON 接受 JSON 字符串或 null；覆盖前先清零旧秘密，输出面仍脱敏。
func (s *Secret) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		s.Clear()
		return nil
	}
	var v string
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	s.Clear()
	*s = NewSecret(v)
	return nil
}

// UnmarshalText 实现 encoding.TextUnmarshaler，覆盖前先清零旧秘密。
func (s *Secret) UnmarshalText(text []byte) error {
	s.Clear()
	*s = SecretFromBytes(text)
	return nil
}

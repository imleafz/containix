package identity

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/crypto"
)

const (
	// MinPasswordScalars 是新口令最少 Unicode 标量值数量。
	MinPasswordScalars = 12
	// MaxPasswordScalars 是新口令最多 Unicode 标量值数量。
	MaxPasswordScalars = 128
	// MaxEmailBytes 是归一化邮箱最大字节数。
	MaxEmailBytes = 254
	// MaxDisplayNameScalars 是显示名最大字符数（注册输入的基础保护）。
	MaxDisplayNameScalars = 100
)

// ValidatePassword 按安全基线 §3.1 校验新口令：
// 12–128 个 Unicode 标量值且 UTF-8 编码不超过 1024 字节；不截断、不裁剪首尾空格、
// 不强制大小写/数字/符号组合。返回 422 VALIDATION_ERROR（字段 password）。
func ValidatePassword(password string) *core.Error {
	fields := passwordPolicyFields(password)
	if len(fields) > 0 {
		return core.ValidationError(fields...)
	}
	return nil
}

func passwordPolicyFields(password string) []core.FieldError {
	if password == "" {
		return []core.FieldError{{Field: "password", Code: core.FieldRequired, Message: "password is required"}}
	}
	if !utf8.ValidString(password) {
		return []core.FieldError{{Field: "password", Code: core.FieldInvalidFormat, Message: "password must be valid UTF-8"}}
	}
	scalars := utf8.RuneCountInString(password)
	if scalars < MinPasswordScalars {
		return []core.FieldError{{Field: "password", Code: core.FieldTooShort,
			Message: "password must contain at least 12 characters"}}
	}
	if scalars > MaxPasswordScalars {
		return []core.FieldError{{Field: "password", Code: core.FieldTooLong,
			Message: "password must contain at most 128 characters"}}
	}
	if len(password) > crypto.MaxPasswordBytes {
		return []core.FieldError{{Field: "password", Code: core.FieldTooLong,
			Message: "password must not exceed 1024 UTF-8 bytes"}}
	}
	return nil
}

// validateLoginPassword 只执行登录最大长度保护（不校验新口令策略，不裁剪）。
func validateLoginPassword(password string) *core.Error {
	if len(password) > crypto.MaxPasswordBytes {
		return core.ValidationError(core.FieldError{
			Field: "password", Code: core.FieldTooLong, Message: "password must not exceed 1024 UTF-8 bytes",
		})
	}
	return nil
}

// NormalizeEmail 归一化邮箱：去除首尾空白、转小写并校验严格 ASCII 格式。
// 限制为 ASCII 以确保 SQLite/PostgreSQL 的 lower(email) CHECK 语义一致；
// 归一化结果最大 254 字节。邮箱非法时返回 false（调用方按字段校验失败处理）。
func NormalizeEmail(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > MaxEmailBytes {
		return "", false
	}
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if c < 0x21 || c > 0x7e {
			return "", false
		}
	}
	at := strings.IndexByte(trimmed, '@')
	if at <= 0 || at != strings.LastIndexByte(trimmed, '@') || at == len(trimmed)-1 {
		return "", false
	}
	local := strings.ToLower(trimmed[:at])
	domain := strings.ToLower(trimmed[at+1:])
	if len(local) == 0 || len(local) > 64 || len(domain) == 0 || len(domain) > 253 {
		return "", false
	}
	if local[0] == '.' || local[len(local)-1] == '.' || strings.Contains(local, "..") {
		return "", false
	}
	for i := 0; i < len(local); i++ {
		if !isEmailLocalByte(local[i]) {
			return "", false
		}
	}
	labels := strings.Split(domain, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return "", false
			}
		}
	}
	normalized := local + "@" + domain
	if len(normalized) > MaxEmailBytes {
		return "", false
	}
	return normalized, true
}

func isEmailLocalByte(c byte) bool {
	if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
		return true
	}
	switch c {
	case '.', '!', '#', '$', '%', '&', '\'', '*', '+', '-', '/', '=', '?', '^', '_', '`', '{', '|', '}', '~':
		return true
	default:
		return false
	}
}

func validateDisplayName(raw string) (string, []core.FieldError) {
	if !utf8.ValidString(raw) {
		return "", []core.FieldError{{Field: "display_name", Code: core.FieldInvalidFormat, Message: "display_name must be valid UTF-8"}}
	}
	// 统一拒绝 NUL/C0/C1 等控制字符（SQLite 与 PostgreSQL 行为差异：PostgreSQL
	// text 拒绝 NUL 并报错；在落库前共享校验中即 fail-closed，不依赖数据库方言）。
	for _, rn := range raw {
		if rn == 0 || unicode.IsControl(rn) {
			return "", []core.FieldError{{Field: "display_name", Code: core.FieldInvalidFormat, Message: "display_name must not contain control characters"}}
		}
	}
	name := strings.TrimSpace(raw)
	if utf8.RuneCountInString(name) > MaxDisplayNameScalars {
		return "", []core.FieldError{{Field: "display_name", Code: core.FieldTooLong,
			Message: "display_name must contain at most 100 characters"}}
	}
	return name, nil
}

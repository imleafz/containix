package httpx

import (
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

const (
	// Redacted 是日志/映射脱敏后的固定替换值。
	Redacted = "[REDACTED]"
	// DefaultMaxFieldBytes 是单个不可信日志字段的建议上限（512 字节）。
	DefaultMaxFieldBytes = 512
)

var (
	tokenPattern  = regexp.MustCompile(`(?i)\b(?:cnxs|cnxe|cnxn|cnxc|cnxt|cnxo|cnx)_[A-Za-z0-9_-]{16,}\b`)
	bearerPattern = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}`)
	emailPattern  = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
)

// IsSensitiveKey 判断查询参数/头/字段名是否属于禁止明文记录的秘密或 PII 键。
func IsSensitiveKey(name string) bool {
	key := strings.ToLower(strings.TrimSpace(name))
	key = strings.ReplaceAll(key, "-", "_")
	key = strings.ReplaceAll(key, ".", "_")
	switch key {
	case "authorization", "proxy_authorization", "cookie", "set_cookie",
		"x_csrf_token", "csrf", "csrf_token", "_csrf",
		"x_containix_internal_token", "x_api_key", "api_key", "apikey",
		"password", "passwd", "password_hash", "secret", "client_secret",
		"token", "access_token", "refresh_token", "id_token", "session", "session_id",
		"code", "state", "nonce", "verifier", "code_verifier", "assertion",
		"relay_state", "saml_relay_state", "cursor", "next_cursor", "credential", "credentials",
		"enrollment_token", "token_hash", "email", "totp", "totp_secret",
		"kubeconfig", "private_key", "git_auth", "stacks_git_auth", "cursor_hmac",
		"webhook_secret", "hmac_key", "mail_key":
		return true
	default:
		if strings.HasSuffix(key, "_secret") || strings.HasSuffix(key, "_token") ||
			strings.HasSuffix(key, "_password") || strings.HasSuffix(key, "_key") {
			return true
		}
		return false
	}
}

// IsSensitiveHeader 判断 HTTP 头是否不得明文进入日志。
func IsSensitiveHeader(name string) bool {
	return IsSensitiveKey(name)
}

// SanitizeText 归一化不可信字符串：合法 UTF-8、控制字符替换为空格、隐藏邮箱/
// 令牌/Bearer 片段并截断到 max 字节（不拆分 UTF-8 码点）。max<=0 时不截断。
func SanitizeText(s string, max int) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\t' || r == '\r' || r == '\n' || r == 0:
			b.WriteByte(' ')
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f):
			b.WriteByte(' ')
		default:
			b.WriteRune(r)
		}
	}
	out := b.String()
	out = tokenPattern.ReplaceAllString(out, Redacted)
	out = bearerPattern.ReplaceAllString(out, "Bearer "+Redacted)
	out = emailPattern.ReplaceAllString(out, Redacted)
	if max > 0 && len(out) > max {
		cut := max
		for cut > 0 && !utf8.RuneStart(out[cut]) {
			cut--
		}
		out = out[:cut]
	}
	return out
}

// SanitizeField 以 DefaultMaxFieldBytes 截断不可信字符串。
func SanitizeField(s string) string { return SanitizeText(s, DefaultMaxFieldBytes) }

// RedactQuery 对查询串中的敏感键值脱敏并保留其余键的形态（不用于访问日志，
// 访问日志不记录查询串；供诊断/错误日志显式脱敏时使用）。
func RedactQuery(rawQuery string) string {
	if rawQuery == "" {
		return ""
	}
	parts := strings.Split(rawQuery, "&")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if part == "" {
			continue
		}
		key, value, hasValue := strings.Cut(part, "=")
		decodedKey, err := url.QueryUnescape(key)
		if err != nil {
			decodedKey = key
		}
		if IsSensitiveKey(decodedKey) {
			out = append(out, key+"="+Redacted)
			continue
		}
		if hasValue {
			out = append(out, key+"="+SanitizeText(value, DefaultMaxFieldBytes))
		} else {
			out = append(out, key)
		}
	}
	return strings.Join(out, "&")
}

// RedactHeaders 返回脱敏后的头映射副本（敏感头值替换为 [REDACTED]）。
func RedactHeaders(h http.Header) map[string]string {
	out := make(map[string]string, len(h))
	names := make([]string, 0, len(h))
	for name := range h {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		values := h.Values(name)
		if IsSensitiveHeader(name) {
			out[name] = Redacted
			continue
		}
		joined := strings.Join(values, ", ")
		out[name] = SanitizeText(joined, DefaultMaxFieldBytes)
	}
	return out
}

// SanitizeStack 删除堆栈中的宿主绝对路径并限制长度，避免泄露构建/宿主机目录。
func SanitizeStack(stack []byte, maxBytes int) string {
	lines := strings.Split(strings.ToValidUTF8(string(stack), "\uFFFD"), "\n")
	var b strings.Builder
	for _, line := range lines {
		line = strings.TrimSuffix(line, "\r")
		trimmed := strings.TrimLeft(line, "\t ")
		if idx := strings.Index(trimmed, ".go:"); idx >= 0 {
			filePart := trimmed[:idx+3]
			if slash := strings.LastIndexAny(filePart, `/\`); slash >= 0 && slash+1 < len(filePart) {
				base := filePart[slash+1:]
				line = base + trimmed[idx+3:]
			}
		}
		if b.Len()+len(line)+1 > maxBytes {
			remaining := maxBytes - b.Len()
			if remaining > 3 {
				b.WriteString(line[:remaining-3])
				b.WriteString("...")
			}
			break
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return strings.TrimRight(b.String(), "\n")
}

// SafeErrorClass 返回错误的安全分类，不包含原始错误文案/SQL/路径/秘密。
func SafeErrorClass(err error) string {
	if err == nil {
		return ""
	}
	// 避免引入核心错误依赖循环之外的额外类型；core.Error 通过接口/类型可由调用方
	// 使用 core.CodeOf；此处只返回稳定的泛化类别。
	return "internal_error"
}

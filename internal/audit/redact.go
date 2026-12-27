package audit

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

// Redacted 用于打码类型的 Stringer 输出；任何 Secrets 包装值在序列化时只输出该常量。
const Redacted = "[REDACTED]"

// RedactedValue 是审计/日志专用打码字符串类型，Stringer 永不泄露原始值。
type RedactedValue string

func (RedactedValue) String() string   { return Redacted }
func (RedactedValue) GoString() string { return Redacted }

// 敏感字段名模式（写入 details 前递归过滤；不区分大小写并归一化 -/_）。
var sensitiveKeyPattern = regexp.MustCompile(`(?i)(password|passwd|secret|token|authorization|cookie|csrf|totp|hash|kubeconfig|git_auth|assertion|verifier|private_key|api_key_plain|session_token|bearer|credential)`)

// 允许出现的 token 相关字段（仅展示前缀，不含完整令牌或哈希）。
var allowedSensitiveKeys = map[string]bool{
	"token_prefix":    true,
	"credential_kind": true, // 固定低基数枚举，不含秘密
}

// 值形态模式：完整令牌、Bearer 头、Argon2id PHC、Cookie 头、64 位十六进制哈希。
var (
	// 覆盖安全基线 §1 全部 cnx* 令牌前缀：cnx_（4+43=47 字符）与
	// cnxs_/cnxk_/cnxn_/cnxc_/cnxt_/cnxe_/cnxo_ 等（5+43=48 字符）。
	// 展示前缀仅 12 字符（tail 8），不会被误打码。
	tokenValuePattern  = regexp.MustCompile(`cnx[a-z]?_[A-Za-z0-9_-]{43}`)
	bearerValuePattern = regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}`)
	argon2ValuePattern = regexp.MustCompile(`\$argon2id\$v=\d+\$[^\s]+`)
	sha256HexPattern   = regexp.MustCompile(`\b[0-9a-f]{64}\b`)
	cookieValuePattern = regexp.MustCompile(`(?i)__Host-containix_[a-z]+\s*=\s*[^\s;]+`)
)

const maxDetailStringBytes = 1024
const maxDetailDepth = 8
const maxDetailEntries = 64

// SanitizeDetails 返回可安全写入 audit_logs.details 的深拷贝：
//   - 删除敏感字段（保留 token_prefix 白名单）；
//   - 对值中出现的令牌/Bearer/PHC/64 位十六进制哈希/Cookie 打码；
//   - 去除控制字符与换行以防日志注入，并限制字符串/条目深度防止膨胀。
func SanitizeDetails(details map[string]any) map[string]any {
	return sanitizeMap(details, 0).(map[string]any)
}

func sanitizeMap(m map[string]any, depth int) any {
	if depth > maxDetailDepth || len(m) == 0 {
		return map[string]any{}
	}
	out := make(map[string]any, len(m))
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if len(out) >= maxDetailEntries {
			break
		}
		norm := normalizeKey(k)
		if sensitiveKeyPattern.MatchString(norm) && !allowedSensitiveKeys[norm] {
			out[k] = Redacted
			continue
		}
		out[k] = sanitizeValue(m[k], depth+1)
	}
	return out
}

func sanitizeValue(v any, depth int) any {
	if depth > maxDetailDepth {
		return Redacted
	}
	switch x := v.(type) {
	case nil:
		return nil
	case string:
		return SanitizeString(x)
	case RedactedValue:
		return Redacted
	case bool:
		return x
	case int:
		return x
	case int64:
		return x
	case float64:
		return x
	case json.Number:
		return x.String()
	case map[string]any:
		return sanitizeMap(x, depth)
	case []string:
		out := make([]any, 0, min(len(x), maxDetailEntries))
		for _, s := range x {
			out = append(out, SanitizeString(s))
		}
		return out
	case []any:
		out := make([]any, 0, min(len(x), maxDetailEntries))
		for _, item := range x {
			out = append(out, sanitizeValue(item, depth+1))
		}
		return out
	default:
		// 其它类型经 JSON 往返转为安全基础类型，避免泄露 Stringer/结构体内部字段。
		b, err := json.Marshal(x)
		if err != nil {
			return Redacted
		}
		var generic any
		if err := json.Unmarshal(b, &generic); err != nil {
			return Redacted
		}
		return sanitizeValue(generic, depth+1)
	}
}

// SanitizeString 对单个审计详情字符串脱敏并清洗控制字符。
func SanitizeString(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range s {
		if r == '\n' || r == '\r' || r == '\t' {
			b.WriteByte(' ')
			continue
		}
		if unicode.IsControl(r) {
			continue
		}
		b.WriteRune(r)
	}
	out := b.String()
	out = cookieValuePattern.ReplaceAllString(out, Redacted)
	out = bearerValuePattern.ReplaceAllString(out, Redacted)
	out = argon2ValuePattern.ReplaceAllString(out, Redacted)
	out = tokenValuePattern.ReplaceAllString(out, Redacted)
	out = sha256HexPattern.ReplaceAllString(out, Redacted)
	if len(out) > maxDetailStringBytes {
		out = out[:maxDetailStringBytes] + "..."
	}
	return out
}

func normalizeKey(k string) string {
	return strings.NewReplacer("-", "_", " ", "_").Replace(strings.ToLower(k))
}

// MarshalDetails 返回脱敏后的规范 details JSON 字符串（始终为合法 JSON 对象）。
func MarshalDetails(details map[string]any) (string, error) {
	clean := SanitizeDetails(details)
	b, err := json.Marshal(clean)
	if err != nil {
		return "", fmt.Errorf("audit: marshal details: %w", err)
	}
	return string(b), nil
}

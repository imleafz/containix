// Package payload 提供事件 outbox 与任务负载共用的 JSON 校验、脱敏与保留键处理。
//
// 负载统一以 TEXT 列存合法 UTF-8 JSON（不使用 JSONB/JSON1）；写入前执行脱敏：
// 敏感键（口令、令牌、密钥、Cookie、邮箱等，见 httpx.IsSensitiveKey）的值替换为
// [REDACTED]，字符串值清理控制字符并遮蔽 token/Bearer/邮箱片段，并强制大小上限
// （默认 64 KiB）。任务负载顶层 `_containix_*` 前缀键为平台保留元数据，任务处理器
// 通过 StripReserved 忽略它们（见 API 契约 §5.2）。
package payload

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/imleafz/containix/internal/httpx"
)

var inlineSecretPattern = regexp.MustCompile(`(?i)\b(password|passwd|secret|token|api_key|apikey|credential|authorization|session_cookie)\s*[:=]\s*[^\s,;]+`)

const (
	// DefaultMaxBytes 是单个事件/任务负载的默认上限（64 KiB）。
	DefaultMaxBytes = 64 * 1024
	// ReservedKeyPrefix 是平台保留顶层键前缀。
	ReservedKeyPrefix = "_containix_"
	// Redacted 是脱敏替换文本。
	Redacted = httpx.Redacted
)

var (
	// ErrTooLarge 表示负载超过大小上限。
	ErrTooLarge = errors.New("payload: too large")
	// ErrInvalidJSON 表示负载不是合法 UTF-8 单个 JSON 值。
	ErrInvalidJSON = errors.New("payload: invalid JSON")
)

// IsReservedKey 报告顶层键是否为平台保留元数据键。
func IsReservedKey(key string) bool {
	return strings.HasPrefix(key, ReservedKeyPrefix)
}

// Sanitize 校验并脱敏 JSON 负载，返回紧凑 JSON。
// raw 为空或仅空白时视为空对象 {}。maxBytes<=0 时使用 DefaultMaxBytes。
func Sanitize(raw []byte, maxBytes int) ([]byte, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return []byte("{}"), nil
	}
	if len(raw) > maxBytes {
		return nil, fmt.Errorf("%w: exceeds %d bytes", ErrTooLarge, maxBytes)
	}
	if !utf8.Valid(raw) {
		return nil, fmt.Errorf("%w: invalid UTF-8", ErrInvalidJSON)
	}
	value, err := decodeSingle(raw)
	if err != nil {
		return nil, err
	}
	redacted := redactValue(value)
	out, err := encodeCompact(redacted)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot encode", ErrInvalidJSON)
	}
	if len(out) > maxBytes {
		return nil, fmt.Errorf("%w: exceeds %d bytes after sanitization", ErrTooLarge, maxBytes)
	}
	return out, nil
}

// StripReserved 解析 JSON 负载对象并移除顶层 `_containix_*` 保留键，返回紧凑 JSON。
// 非对象输入原样规范化为紧凑 JSON；空输入返回 {}。该函数不修改值内容，调用前应已
// 通过 Sanitize/Enqueue 校验。
func StripReserved(raw []byte) ([]byte, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return []byte("{}"), nil
	}
	if !utf8.Valid(raw) {
		return nil, fmt.Errorf("%w: invalid UTF-8", ErrInvalidJSON)
	}
	value, err := decodeSingle(raw)
	if err != nil {
		return nil, err
	}
	obj, ok := value.(map[string]any)
	if !ok {
		return encodeCompact(value)
	}
	for key := range obj {
		if IsReservedKey(key) {
			delete(obj, key)
		}
	}
	return encodeCompact(obj)
}

// RedactString 对单个不可信字符串应用与负载一致的脱敏，供任务最后错误字段等使用。
func RedactString(s string, maxBytes int) string {
	return sanitizeString(s, maxBytes)
}

func sanitizeString(s string, maxBytes int) string {
	out := httpx.SanitizeText(s, maxBytes)
	// 同时遮蔽内联的 key=value / key:value 形式凭据（如 error 消息中的 password=...）。
	return inlineSecretPattern.ReplaceAllString(out, "${1}="+Redacted)
}

func decodeSingle(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return nil, fmt.Errorf("%w: malformed input", ErrInvalidJSON)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: trailing data", ErrInvalidJSON)
	}
	return value, nil
}

func redactValue(value any) any {
	switch v := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, child := range v {
			if httpx.IsSensitiveKey(key) && !IsReservedKey(key) {
				out[key] = Redacted
				continue
			}
			out[key] = redactValue(child)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, child := range v {
			out[i] = redactValue(child)
		}
		return out
	case string:
		return sanitizeString(v, 0)
	default:
		return value
	}
}

func encodeCompact(value any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

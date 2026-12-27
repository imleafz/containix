package objectmeta

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"
)

const (
	// ReservedNamespaceContainix 是平台保留标签命名空间（containix.*）。
	ReservedNamespaceContainix = "containix"
	// ReservedNamespaceCompose 是 Docker Compose 保留标签命名空间（com.docker.compose.*）。
	ReservedNamespaceCompose = "com.docker.compose"
)

// IsReservedLabel 报告标签键是否属于必须剥离的平台/Compose 保留命名空间。
// 判定大小写不敏感，并忽略键首尾的空白/控制字符，防止通过大小写或可打印
// 伪装绕过保留前缀（例如 "Containix.Owner"、" COM.DOCKER.COMPOSE.project"）。
// 标签本身永远不作为归属/权限事实来源；本函数仅用于剥离与防线。
func IsReservedLabel(key string) bool {
	normalized := strings.ToLower(strings.TrimLeftFunc(key, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}))
	normalized = strings.TrimRightFunc(normalized, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	})
	for _, namespace := range []string{ReservedNamespaceContainix, ReservedNamespaceCompose} {
		if normalized == namespace || strings.HasPrefix(normalized, namespace+".") {
			return true
		}
	}
	return false
}

// HasReservedLabel 报告标签表中是否存在任意保留标签。
func HasReservedLabel(labels map[string]string) bool {
	for key := range labels {
		if IsReservedLabel(key) {
			return true
		}
	}
	return false
}

// StripReservedLabels 返回剥离 containix.* 与 com.docker.compose.* 标签后的新副本。
// 不修改调用方输入；空/nil 输入返回非 nil 空 map，保证序列化输出稳定。
func StripReservedLabels(labels map[string]string) map[string]string {
	out := make(map[string]string, len(labels))
	for key, value := range labels {
		if IsReservedLabel(key) {
			continue
		}
		out[key] = value
	}
	return out
}

// StripReservedNested 递归剥离嵌套 map/切片中的保留标签键，返回新副本不修改输入。
// 支持常见对象元数据形态（map[string]string、map[string]any、[]string、[]any 及
// 上述类型的嵌套切片/map）；其他标量值原样返回。序列化 JSON 边界请使用
// StripReservedJSON。
func StripReservedNested(value any) any {
	switch v := value.(type) {
	case nil:
		return nil
	case map[string]string:
		return StripReservedLabels(v)
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, item := range v {
			if IsReservedLabel(key) {
				continue
			}
			out[key] = StripReservedNested(item)
		}
		return out
	case []string:
		out := make([]string, len(v))
		copy(out, v)
		return out
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = StripReservedNested(item)
		}
		return out
	case []map[string]string:
		out := make([]map[string]string, len(v))
		for i, item := range v {
			out[i] = StripReservedLabels(item)
		}
		return out
	case []map[string]any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = StripReservedNested(item)
		}
		return out
	default:
		return value
	}
}

// ErrInvalidLabelJSON 表示待剥离的 JSON 不是单个合法 JSON 值。
var ErrInvalidLabelJSON = errors.New("objectmeta: invalid label JSON")

// StripReservedJSON 解析 raw JSON（任意嵌套对象/数组），剥离任意层级的保留标签键，
// 并返回重新序列化的紧凑 JSON。用于对象元数据经 JSON 序列化/反序列化边界时，
// 防止嵌套对象或字符串转对象的载荷绕过标签剥离。非法/空/多值 JSON 返回错误。
func StripReservedJSON(raw []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("%w: empty input", ErrInvalidLabelJSON)
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidLabelJSON, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("%w: multiple JSON values", ErrInvalidLabelJSON)
	}
	cleaned := stripJSONValue(value)
	out, err := json.Marshal(cleaned)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidLabelJSON, err)
	}
	return out, nil
}

func stripJSONValue(value any) any {
	switch v := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, item := range v {
			if IsReservedLabel(key) {
				continue
			}
			out[key] = stripJSONValue(item)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = stripJSONValue(item)
		}
		return out
	default:
		return value
	}
}

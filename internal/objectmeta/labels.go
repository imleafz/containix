package objectmeta

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// ReservedNamespaceContainix 是平台保留标签命名空间（containix.*）。
	ReservedNamespaceContainix = "containix"
	// ReservedNamespaceCompose 是 Docker Compose 保留标签命名空间（com.docker.compose.*）。
	ReservedNamespaceCompose = "com.docker.compose"
)

// IsReservedLabel 报告标签键是否属于必须剥离的平台/Compose 保留命名空间。
//
// 键规范化语义（安全基线 §5.3 / ADR 0017）：判定前对键做多层 JSON 风格转义
// 解码（含 `\uXXXX`、代理对与重复转义，应对字面量 `containix\u200b.owner`、
// 双层转义键等），再移除任意位置的 Unicode 空白、控制字符、格式字符（Cf，
// 含 BOM U+FEFF）与零宽/不可见字符（如 U+200B ZERO WIDTH SPACE、U+2060
// WORD JOINER、U+00AD SOFT HYPHEN、U+034F CGJ、U+180E、方向控制
// U+202A..U+202E/U+2066..U+2069），最后执行大小写折叠；若规范化结果等于
// `containix`/`com.docker.compose` 命名空间根或以 `containix.`/
// `com.docker.compose.` 开头则判定为保留标签并剥离。该规则可阻断
// `containix\x00.owner`、`containix\n.owner`、`containix .owner`、
// `containix\u200b.owner`、`\ufeffcontainix.owner`、`containix\\u200b.owner`
// 等注入形式。
//
// 非保留键在 StripReservedLabels/StripReservedNested 中保持原样（不重写键），
// 避免误伤含空白/标点的正常业务标签。标签本身永远不作为归属/权限事实来源；
// 本函数仅用于剥离与防线。
func IsReservedLabel(key string) bool {
	normalized := canonicalLabelKey(key)
	for _, namespace := range []string{ReservedNamespaceContainix, ReservedNamespaceCompose} {
		if normalized == namespace || strings.HasPrefix(normalized, namespace+".") {
			return true
		}
	}
	return false
}

// canonicalLabelKey 仅用于保留命名空间匹配：解码多层 JSON 风格转义、移除任意
// 位置空白/控制/格式/零宽/不可见/BOM 字符并做 Unicode 小写折叠；不用于改写
// 非保留标签键。
func canonicalLabelKey(key string) string {
	decoded := decodeLabelEscapes(key)
	var b strings.Builder
	b.Grow(len(decoded))
	for _, r := range decoded {
		if isInvisibleOrSpace(r) {
			continue
		}
		b.WriteRune(r)
	}
	return strings.ToLower(b.String())
}

// maxLabelEscapeDecodePasses 限制多层转义解码轮数，避免病态输入无限展开；
// 正常标签 1–2 轮即达到稳定，超过上限仍未稳定的输入保持 fail-closed 判定。
const maxLabelEscapeDecodePasses = 8

// decodeLabelEscapes 解码标签键中可能出现的 JSON 风格转义序列（含 `\uXXXX`、
// UTF-16 代理对与多层嵌套转义），防止 `containix\u0000.owner`、
// `containix\\u200b.owner` 等字面量/重复转义键绕过。非法或未知转义按原字符保留，
// 因此非法输入不会丢失匹配前缀；达到稳定或轮数上限即返回。
func decodeLabelEscapes(s string) string {
	for pass := 0; pass < maxLabelEscapeDecodePasses; pass++ {
		if !strings.ContainsRune(s, '\\') {
			return s
		}
		decoded := decodeLabelEscapesOnce(s)
		if decoded == s {
			return s
		}
		s = decoded
	}
	return s
}

func decodeLabelEscapesOnce(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] != '\\' || i+1 >= len(s) {
			r, size := utf8.DecodeRuneInString(s[i:])
			b.WriteRune(r)
			i += size
			continue
		}
		next := s[i+1]
		switch next {
		case '"', '\\', '/':
			b.WriteByte(next)
			i += 2
			continue
		case 'b':
			b.WriteByte('\b')
			i += 2
			continue
		case 'f':
			b.WriteByte('\f')
			i += 2
			continue
		case 'n':
			b.WriteByte('\n')
			i += 2
			continue
		case 'r':
			b.WriteByte('\r')
			i += 2
			continue
		case 't':
			b.WriteByte('\t')
			i += 2
			continue
		case 'u':
			if i+6 <= len(s) {
				if v, err := parseHex4(s[i+2 : i+6]); err == nil {
					r := rune(v)
					i += 6
					if utf16HighSurrogate(r) && i+6 <= len(s) && s[i] == '\\' && s[i+1] == 'u' {
						if low, err := parseHex4(s[i+2 : i+6]); err == nil && utf16LowSurrogate(rune(low)) {
							r = 0x10000 + (r-0xd800)*0x400 + (rune(low) - 0xdc00)
							i += 6
						}
					}
					b.WriteRune(r)
					continue
				}
			}
		}
		// 非法/未知转义：保留反斜杠与后续普通字符，下一轮不再丢失可匹配内容。
		b.WriteByte('\\')
		i++
	}
	return b.String()
}

func parseHex4(s string) (uint16, error) {
	if len(s) != 4 {
		return 0, strconv.ErrSyntax
	}
	v, err := strconv.ParseUint(s, 16, 16)
	if err != nil {
		return 0, err
	}
	return uint16(v), nil
}

func utf16HighSurrogate(r rune) bool { return r >= 0xd800 && r <= 0xdbff }
func utf16LowSurrogate(r rune) bool  { return r >= 0xdc00 && r <= 0xdfff }

func isInvisibleOrSpace(r rune) bool {
	if unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
		return true
	}
	switch r {
	case '\u00ad', // SOFT HYPHEN
		'\u034f', // COMBINING GRAPHEME JOINER
		'\u180e', // MONGOLIAN VOWEL SEPARATOR
		'\u200b', // ZERO WIDTH SPACE
		'\u200c', // ZERO WIDTH NON-JOINER
		'\u200d', // ZERO WIDTH JOINER
		'\u2060', // WORD JOINER
		'\ufeff': // ZERO WIDTH NO-BREAK SPACE / BOM
		return true
	default:
		return false
	}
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
// 非保留键保持原样（包括其原始拼写/字符），只有保留键被移除。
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

// StripReservedNested 递归剥离任意嵌套 map/slice/array 中的保留标签键，返回新副本且
// 不修改输入。使用反射保留具体容器类型（如 map[string]map[string]string 仍返回
// 同类型，[]map[string]any 保持切片类型且元素类型不变），并在任意深度移除保留键
// （含通过空白/控制/零宽/BOM 伪装的键）；interface/指针嵌套同样递归复制。
// 标量与 struct 值原样复制/返回；需要 JSON 序列化边界处理时使用 StripReservedJSON。
func StripReservedNested(value any) any {
	if value == nil {
		return nil
	}
	return stripReservedValue(reflect.ValueOf(value)).Interface()
}

func stripReservedValue(v reflect.Value) reflect.Value {
	if !v.IsValid() {
		return v
	}
	switch v.Kind() {
	case reflect.Interface:
		if v.IsNil() {
			return v
		}
		inner := stripReservedValue(v.Elem())
		out := reflect.New(v.Type()).Elem()
		if inner.IsValid() && inner.Type().AssignableTo(v.Type()) {
			out.Set(inner)
			return out
		}
		out.Set(v.Elem())
		return out
	case reflect.Pointer:
		if v.IsNil() {
			return v
		}
		inner := stripReservedValue(v.Elem())
		if !inner.IsValid() || !inner.Type().AssignableTo(v.Type().Elem()) {
			return v
		}
		out := reflect.New(v.Type().Elem())
		out.Elem().Set(inner)
		return out
	case reflect.Map:
		if v.IsNil() {
			return v
		}
		out := reflect.MakeMapWithSize(v.Type(), v.Len())
		elemType := v.Type().Elem()
		iter := v.MapRange()
		for iter.Next() {
			key := iter.Key()
			if isReservedMapKey(key) {
				continue
			}
			val := iter.Value()
			cleaned := assignableValue(stripReservedValue(val), elemType, val)
			out.SetMapIndex(key, cleaned)
		}
		return out
	case reflect.Slice:
		if v.IsNil() {
			return v
		}
		out := reflect.MakeSlice(v.Type(), v.Len(), v.Len())
		elemType := v.Type().Elem()
		for i := 0; i < v.Len(); i++ {
			orig := v.Index(i)
			out.Index(i).Set(assignableValue(stripReservedValue(orig), elemType, orig))
		}
		return out
	case reflect.Array:
		out := reflect.New(v.Type()).Elem()
		elemType := v.Type().Elem()
		for i := 0; i < v.Len(); i++ {
			orig := v.Index(i)
			out.Index(i).Set(assignableValue(stripReservedValue(orig), elemType, orig))
		}
		return out
	default:
		return v
	}
}

// isReservedMapKey 判定 map key 是否为保留标签键；对 map[any]string /
// map[any]any 等 interface 键先解包动态值（YAML/通用 metadata 常见），再按
// 字符串键做转义/不可见字符归一化判定。非字符串动态键（含 nil 接口）永不误删。
func isReservedMapKey(key reflect.Value) bool {
	if !key.IsValid() {
		return false
	}
	for key.Kind() == reflect.Interface {
		if key.IsNil() {
			return false
		}
		key = key.Elem()
	}
	return key.Kind() == reflect.String && IsReservedLabel(key.String())
}

func assignableValue(cleaned reflect.Value, target reflect.Type, original reflect.Value) reflect.Value {
	if !cleaned.IsValid() {
		return original
	}
	if cleaned.Type().AssignableTo(target) {
		return cleaned
	}
	if cleaned.Type().ConvertibleTo(target) {
		return cleaned.Convert(target)
	}
	return original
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

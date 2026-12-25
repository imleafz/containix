package core

import (
	"net/url"
	"sort"
	"strings"
	"unicode/utf8"
)

const (
	// MaxFieldSelections 是 fields 参数允许的最大字段数。
	MaxFieldSelections = 50
	// MaxSearchLength 是自由文本搜索 q 的最大 Unicode 字符数（utf8.RuneCountInString）。
	MaxSearchLength = 200
	// IDField 是始终返回的稳定唯一主标识与排序 tiebreaker。
	IDField = "id"
)

// FilterRule 描述一个端点白名单过滤参数的语法与取值约束。
type FilterRule struct {
	Multi     bool     // 是否支持逗号分隔多值（OR 语义）
	MaxValues int      // Multi=true 时单参数允许的最大条目数，0 表示不限制
	Allowed   []string // 非空时仅允许枚举值
	Validator func(string) bool
}

// FilterSet 是经白名单解析后的过滤参数集合。
type FilterSet map[string][]string

// Get 返回单值过滤参数；不存在时为空字符串。
func (f FilterSet) Get(name string) string {
	vals := f[name]
	if len(vals) == 0 {
		return ""
	}
	return vals[0]
}

// GetAll 返回过滤参数全部取值。
func (f FilterSet) GetAll(name string) []string { return f[name] }

// Has 报告过滤参数是否存在。
func (f FilterSet) Has(name string) bool { return len(f[name]) > 0 }

// ParseFilters 按端点白名单解析查询参数。
// 未声明参数返回 unknown_parameter；重复参数、格式/枚举/上限错误返回对应 FieldError。
func ParseFilters(values url.Values, rules map[string]FilterRule) (FilterSet, []FieldError) {
	out := make(FilterSet)
	var errs []FieldError
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		rule, ok := rules[k]
		if !ok {
			errs = append(errs, FieldError{Field: k, Code: FieldUnknownParameter, Message: "unknown query parameter"})
			continue
		}
		raw := values[k]
		if len(raw) != 1 {
			errs = append(errs, FieldError{Field: k, Code: FieldDuplicate, Message: "query parameter must appear once"})
			continue
		}
		parts := []string{raw[0]}
		if rule.Multi {
			parts = strings.Split(raw[0], ",")
			if rule.MaxValues > 0 && len(parts) > rule.MaxValues {
				errs = append(errs, FieldError{Field: k, Code: FieldTooLong, Message: "too many values"})
				continue
			}
		}
		seen := make(map[string]bool, len(parts))
		parsed := make([]string, 0, len(parts))
		valid := true
		for _, part := range parts {
			if part == "" {
				errs = append(errs, FieldError{Field: k, Code: FieldInvalidFormat, Message: "empty value"})
				valid = false
				break
			}
			if seen[part] {
				errs = append(errs, FieldError{Field: k, Code: FieldDuplicate, Message: "duplicate value"})
				valid = false
				break
			}
			seen[part] = true
			if len(rule.Allowed) > 0 && !containsString(rule.Allowed, part) {
				errs = append(errs, FieldError{Field: k, Code: FieldUnsupportedValue, Message: "unsupported value"})
				valid = false
				break
			}
			if rule.Validator != nil && !rule.Validator(part) {
				errs = append(errs, FieldError{Field: k, Code: FieldInvalidFormat, Message: "invalid value"})
				valid = false
				break
			}
			parsed = append(parsed, part)
		}
		if valid {
			out[k] = parsed
		}
	}
	return out, NormalizeFieldErrors(errs)
}

// ValidateTimeRange 校验 <field>_from / <field>_to 闭区间（RFC 3339 UTC 毫秒）。
func ValidateTimeRange(filters FilterSet, field string) []FieldError {
	var errs []FieldError
	fromField, toField := field+"_from", field+"_to"
	var from, to Millis
	if v := filters.Get(fromField); v != "" {
		parsed, err := ParseRFC3339Millis(v)
		if err != nil {
			errs = append(errs, FieldError{Field: fromField, Code: FieldInvalidFormat, Message: "must be RFC 3339 UTC milliseconds"})
		} else {
			from = parsed
		}
	}
	if v := filters.Get(toField); v != "" {
		parsed, err := ParseRFC3339Millis(v)
		if err != nil {
			errs = append(errs, FieldError{Field: toField, Code: FieldInvalidFormat, Message: "must be RFC 3339 UTC milliseconds"})
		} else {
			to = parsed
		}
	}
	if len(errs) == 0 && from != ZeroMillis && to != ZeroMillis && from > to {
		errs = append(errs, FieldError{Field: toField, Code: FieldOutOfRange, Message: "must be >= <field>_from"})
	}
	return errs
}

// SortTerm 是单个排序项（field 升序或 -field 降序）。
type SortTerm struct {
	Field      string
	Descending bool
}

// ParseSort 解析逗号分隔 sort 参数，校验字段白名单并追加 id 升序 tiebreaker。
func ParseSort(raw string, allowed map[string]bool) ([]SortTerm, []FieldError) {
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	terms := make([]SortTerm, 0, len(parts)+1)
	var errs []FieldError
	seen := make(map[string]bool, len(parts))
	for _, p := range parts {
		desc := strings.HasPrefix(p, "-")
		field := strings.TrimPrefix(p, "-")
		if field == "" || strings.ContainsAny(field, " \t-+") {
			errs = append(errs, FieldError{Field: "sort", Code: FieldInvalidFormat, Message: "invalid sort term"})
			continue
		}
		if seen[field] {
			errs = append(errs, FieldError{Field: "sort", Code: FieldDuplicate, Message: "duplicate sort field"})
			continue
		}
		if !allowed[field] {
			errs = append(errs, FieldError{Field: "sort", Code: FieldNotAllowed, Message: "sort field not allowed"})
			continue
		}
		seen[field] = true
		terms = append(terms, SortTerm{Field: field, Descending: desc})
	}
	if len(errs) > 0 {
		return nil, NormalizeFieldErrors(errs)
	}
	if !seen[IDField] {
		terms = append(terms, SortTerm{Field: IDField, Descending: false})
	}
	return terms, nil
}

// ParseFields 解析顶层字段选择参数 fields，最多 50 个且始终包含 id。
func ParseFields(raw string, allowed map[string]bool) ([]string, []FieldError) {
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	if len(parts) > MaxFieldSelections {
		return nil, []FieldError{{Field: "fields", Code: FieldTooLong, Message: "at most 50 fields"}}
	}
	var errs []FieldError
	out := make([]string, 0, len(parts)+1)
	seen := make(map[string]bool, len(parts)+1)
	for _, p := range parts {
		if p == "" || strings.Contains(p, ".") {
			errs = append(errs, FieldError{Field: "fields", Code: FieldNotAllowed, Message: "nested or empty fields are not allowed"})
			continue
		}
		if !allowed[p] && p != IDField {
			errs = append(errs, FieldError{Field: "fields", Code: FieldNotAllowed, Message: "field not allowed"})
			continue
		}
		if seen[p] {
			errs = append(errs, FieldError{Field: "fields", Code: FieldDuplicate, Message: "duplicate field"})
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	if len(errs) > 0 {
		return nil, NormalizeFieldErrors(errs)
	}
	if !seen[IDField] {
		out = append([]string{IDField}, out...)
	}
	return out, nil
}

// ParseSearchText 校验自由文本搜索参数 q（1..200 个 Unicode 字符）。
func ParseSearchText(q string) (string, []FieldError) {
	runes := utf8.RuneCountInString(q)
	if runes < 1 {
		return "", []FieldError{{Field: "q", Code: FieldTooShort, Message: "must not be empty"}}
	}
	if runes > MaxSearchLength {
		return "", []FieldError{{Field: "q", Code: FieldTooLong, Message: "must be at most 200 characters"}}
	}
	if !utf8.ValidString(q) {
		return "", []FieldError{{Field: "q", Code: FieldInvalidFormat, Message: "invalid UTF-8"}}
	}
	for _, r := range q {
		if r < 0x20 || r == 0x7f {
			return "", []FieldError{{Field: "q", Code: FieldInvalidFormat, Message: "control characters are not allowed"}}
		}
	}
	return q, nil
}

func containsString(list []string, v string) bool {
	for _, item := range list {
		if item == v {
			return true
		}
	}
	return false
}

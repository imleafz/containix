// Package primitive 提供无业务语义的服务端渲染基础组件；组件仅依赖标准库、
// templ、internal/i18n 与 internal/core，不导入业务/服务/存储包，也不访问数据库。
package primitive

import (
	"context"
	"net/url"
	"strings"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/i18n"
)

// ViewState 显式区分就绪、空态、错误态与加载态，禁止用空字符串或零值暗示状态。
type ViewState string

const (
	StateReady   ViewState = "ready"
	StateEmpty   ViewState = "empty"
	StateError   ViewState = "error"
	StateLoading ViewState = "loading"
)

// ButtonVariant 是语义化按钮样式枚举。
type ButtonVariant string

const (
	VariantPrimary   ButtonVariant = "primary"
	VariantSecondary ButtonVariant = "secondary"
	VariantDanger    ButtonVariant = "danger"
	VariantGhost     ButtonVariant = "ghost"
)

// SortDirection 是表头排序状态。
type SortDirection string

const (
	SortNone       SortDirection = ""
	SortAscending  SortDirection = "ascending"
	SortDescending SortDirection = "descending"
)

// BadgeTone 是状态徽章语义色（始终配文本，不只靠颜色传达状态）。
type BadgeTone string

const (
	ToneNeutral BadgeTone = "neutral"
	ToneSuccess BadgeTone = "success"
	ToneWarning BadgeTone = "warning"
	ToneDanger  BadgeTone = "danger"
	ToneInfo    BadgeTone = "info"
)

// AlertLevel 是提示/Toast 的语义级别。
type AlertLevel string

const (
	LevelInfo    AlertLevel = "info"
	LevelSuccess AlertLevel = "success"
	LevelWarning AlertLevel = "warning"
	LevelDanger  AlertLevel = "danger"
)

// PaginationMode 区分偏移分页与游标分页（不允许端点混用）。
type PaginationMode string

const (
	PaginationOffset PaginationMode = "offset"
	PaginationCursor PaginationMode = "cursor"
)

// SelectOption 是表单选择项。
type SelectOption struct {
	Value    string
	Label    string
	Selected bool
	Disabled bool
}

// FieldErrorView 是已本地化的字段错误展示模型；Message 不得包含秘密/堆栈/API 原文。
type FieldErrorView struct {
	Field   string
	Code    string
	Message string
	Anchor  string
}

// TranslateFieldErrors 将 API 与 422 片段共享的 core.FieldError 列表翻译为本地化展示项。
// 未知字段错误码回退 validation.generic，并记录缺键/未知码（不输出用户输入）。
func TranslateFieldErrors(ctx context.Context, fields []core.FieldError, labels map[string]string, formID string) []FieldErrorView {
	return TranslateFieldErrorsFor(i18n.LocaleFromContext(ctx), fields, labels, formID)
}

// TranslateFieldErrorsFor 是按显式 locale 的纯函数翻译（供无 context 的 ViewModel 使用）。
func TranslateFieldErrorsFor(locale string, fields []core.FieldError, labels map[string]string, formID string) []FieldErrorView {
	out := make([]FieldErrorView, 0, len(fields))
	for _, f := range fields {
		key := "validation." + sanitizeKey(string(f.Code))
		msg := i18n.TFor(locale, key)
		if msg == key {
			msg = i18n.TFor(locale, "validation.generic")
		}
		label := labels[f.Field]
		anchor := ""
		if label != "" {
			msg = label + ": " + msg
			// 只为已知表单字段生成锚点，未知查询参数等没有对应控件时不输出悬空链接。
			anchor = FieldID(formID, f.Field)
		}
		out = append(out, FieldErrorView{
			Field:   f.Field,
			Code:    string(f.Code),
			Message: msg,
			Anchor:  anchor,
		})
	}
	return out
}

// FieldID 生成稳定的输入字段 id：<form-id>-<字段路径>，供 422 错误汇总锚点关联。
func FieldID(formID, field string) string {
	return formID + "-" + sanitizeKey(field)
}

func sanitizeKey(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// SafePath 只接受已验证的同源相对路径；不安全输入返回空字符串，调用方条件渲染属性。
func SafePath(raw string) string {
	if raw == "" {
		return ""
	}
	clean, err := core.ValidateReturnTo(raw)
	if err != nil {
		return ""
	}
	return clean
}

// JoinQuery 在同源相对路径上合并已编码查询参数（若 base 已带查询串则合并而非拼出双 ?）；
// q 中的同名键覆盖 base 原有值；非法基础路径返回空字符串。
func JoinQuery(base string, q url.Values) string {
	path := SafePath(base)
	if path == "" {
		return ""
	}
	u, err := url.Parse(path)
	if err != nil {
		return ""
	}
	merged := make(url.Values, len(u.Query())+len(q))
	for k, vals := range u.Query() {
		merged[k] = append([]string(nil), vals...)
	}
	for k, vals := range q {
		merged[k] = append([]string(nil), vals...)
	}
	if len(merged) == 0 {
		return u.Path
	}
	return u.Path + "?" + merged.Encode()
}

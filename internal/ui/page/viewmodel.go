// Package page 提供基础系统页与示例页的 ViewModel 与 templ 组件；
// 本包不导入 service/store，也不持有 *http.Request，所有展示数据由 handler 构造传入。
package page

import (
	"net/url"
	"strconv"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/i18n"
	"github.com/imleafz/containix/internal/ui/layout"
	"github.com/imleafz/containix/internal/ui/primitive"
)

const DemoFormID = "demo-form"

// DemoFormValues 是示例表单的非秘密回显值（密码/TOTP 永不包含在此结构）。
type DemoFormValues struct {
	DisplayName string
}

// SystemInput 是 handler 传入的纯展示输入。
type SystemInput struct {
	Shell       layout.ShellProps
	Version     string
	DisplayName string
	FieldErrors []core.FieldError
	DemoResult  string
	FilterQuery string
	Offset      int
	Limit       int
}

// SystemViewModel 是系统页与片段共用的 ViewModel；整页与片段复用同一实例。
type SystemViewModel struct {
	FirstAdmin  bool
	Shell       layout.ShellProps
	Version     string
	Form        primitive.FormProps
	NameField   primitive.InputProps
	Errors      []core.FieldError
	DemoResult  string
	Table       primitive.TableProps
	Filter      primitive.FilterBarProps
	Pagination  primitive.PaginationProps
	Modal       primitive.ConfirmDialogProps
	ModalOpen   primitive.ButtonProps
	Tabs        []primitive.TabItem
	Accordion   []primitive.AccordionItem
	ViewState   primitive.ViewState
	SubmitLabel string
}

// BuildSystemViewModel 依据输入组装完整演示 ViewModel（纯函数、无 I/O、无授权判断）。
func BuildSystemViewModel(in SystemInput) SystemViewModel {
	locale := in.Shell.Locale
	if norm, ok := i18n.NormalizeLocale(locale); ok {
		locale = norm
	} else {
		locale = i18n.DefaultLocale
	}
	t := func(key string, vars ...i18n.Vars) string {
		return i18n.TFor(locale, key, vars...)
	}
	labels := map[string]string{"display_name": t("form.display_name")}
	var errorViews []primitive.FieldErrorView
	if len(in.FieldErrors) > 0 {
		errorViews = primitive.TranslateFieldErrorsFor(locale, in.FieldErrors, labels, DemoFormID)
	}
	nameErr := ""
	for _, f := range errorViews {
		if f.Field == "display_name" {
			nameErr = f.Message
		}
	}
	var errorsComp *primitive.FormErrorsProps
	if len(errorViews) > 0 {
		errorsComp = &primitive.FormErrorsProps{
			FormID:    DemoFormID,
			ErrorCode: string(core.CodeValidationError),
			Title:     t("form.errors_title"),
			Fields:    errorViews,
		}
	}
	formProps, nameField := demoFormParts(locale, in.Shell.CSRF, in.DisplayName, nameErr, errorsComp)

	limit := in.Limit
	if limit <= 0 {
		limit = 10
	}
	offset := max(in.Offset, 0)
	// base 只取路径部分，避免 CurrentPath 自带查询串时 JoinQuery 拼出双 ?。
	base := basePath(in.Shell.CurrentPath)
	q := url.Values{}
	q.Set("q", in.FilterQuery)
	q.Set("limit", strconv.Itoa(limit))
	q.Set("offset", strconv.Itoa(offset))

	columns := []primitive.Column{
		{Key: "name", Label: t("table.column.name"), Sortable: true, SortHref: primitive.JoinQuery(base, withSort(q, "name"))},
		{Key: "status", Label: t("table.column.status"), Sortable: true, SortHref: primitive.JoinQuery(base, withSort(q, "status"))},
		{Key: "count", Label: t("table.column.count"), Numeric: true, Sortable: true, SortHref: primitive.JoinQuery(base, withSort(q, "count"))},
	}
	rows := []primitive.TableRow{
		{ID: "row-alpha", Cells: []primitive.TableCell{
			{Text: "alpha"},
			{Badge: &primitive.BadgeProps{Label: t("status.ready"), Tone: primitive.ToneSuccess}},
			{Known: true, Count: 3},
		}},
		{ID: "row-beta", Cells: []primitive.TableCell{
			{Text: "beta"},
			{Badge: &primitive.BadgeProps{Label: t("status.warning"), Tone: primitive.ToneWarning}},
			{Known: false}, // 显式“未知”，不渲染为 0
		}},
	}
	filter := primitive.FilterBarProps{
		ID:          "demo-filter",
		Action:      base,
		Legend:      t("filter.title"),
		SubmitLabel: t("common.search"),
		ResetHref:   base,
		Fields: []primitive.FilterField{
			{Name: "q", Label: t("filter.query"), Type: "text", Value: in.FilterQuery, Width: "cx-field-md"},
		},
	}
	pages := max((len(rows)+limit-1)/limit, 1)
	pageNum := offset/limit + 1
	pagination := primitive.PaginationProps{
		Mode:     primitive.PaginationOffset,
		BasePath: base,
		Query:    q,
		Limit:    limit,
		Offset:   offset,
		Total:    int64(len(rows)),
		HasMore:  offset+limit < len(rows),
		Page:     pageNum,
		Pages:    pages,
	}
	modal := primitive.ConfirmDialogProps{
		ID:          "demo-confirm",
		Title:       t("dialog.demo_title"),
		Description: t("dialog.demo_body"),
		CSRF:        in.Shell.CSRF,
		CancelLabel: t("common.close"),
	}
	modalOpen := primitive.ButtonProps{
		Label:      t("dialog.demo_title"),
		Variant:    primitive.VariantSecondary,
		DialogOpen: modal.ID,
	}
	tabs := []primitive.TabItem{
		{Label: t("nav.overview"), Href: base, Active: true},
		{Label: t("nav.components"), Href: base + "#components", Active: false},
	}
	return SystemViewModel{
		Shell:      in.Shell,
		Version:    in.Version,
		Errors:     in.FieldErrors,
		DemoResult: in.DemoResult,
		Form:       formProps,
		NameField:  nameField,
		Table: primitive.TableProps{
			ID:            "demo-table",
			Caption:       t("table.caption"),
			CaptionHidden: true,
			Columns:       columns,
			Rows:          rows,
			State:         primitive.StateReady,
			Empty: &primitive.EmptyStateProps{
				Title:       t("state.empty_title"),
				Description: t("state.empty_description"),
			},
			Error: &primitive.ErrorStateProps{
				Title:       t("state.error_title"),
				Description: t("state.error_description"),
			},
		},
		Filter:     filter,
		Pagination: pagination,
		Modal:      modal,
		ModalOpen:  modalOpen,
		Tabs:       tabs,
	}
}

// CleanDemoForm 返回校验成功后的干净表单状态（无错误、无 aria-invalid、无回显输入）。
func CleanDemoForm(locale, csrf string) SystemViewModel {
	if norm, ok := i18n.NormalizeLocale(locale); ok {
		locale = norm
	} else {
		locale = i18n.DefaultLocale
	}
	t := func(key string) string { return i18n.TFor(locale, key) }
	form, field := demoFormParts(locale, csrf, "", "", nil)
	return SystemViewModel{Form: form, NameField: field, ViewState: primitive.StateReady, SubmitLabel: t("common.submit")}
}

func demoFormParts(locale, csrf, displayName, nameErr string, errorsComp *primitive.FormErrorsProps) (primitive.FormProps, primitive.InputProps) {
	t := func(key string) string { return i18n.TFor(locale, key) }
	return primitive.FormProps{
		ID:     DemoFormID,
		Action: "/demo/form",
		CSRF:   csrf,
		Errors: errorsComp,
	}, primitive.InputProps{
		ID:           primitive.FieldID(DemoFormID, "display_name"),
		Name:         "display_name",
		Label:        t("form.display_name"),
		Type:         "text",
		Value:        displayName,
		Help:         t("form.display_name_help"),
		Error:        nameErr,
		Required:     true,
		Invalid:      nameErr != "",
		Autocomplete: "nickname",
	}
}

func withSort(q url.Values, field string) url.Values {
	out := make(url.Values, len(q)+1)
	for k, vals := range q {
		out[k] = append([]string(nil), vals...)
	}
	if out.Get("sort") == "-"+field {
		out.Set("sort", field)
	} else {
		out.Set("sort", "-"+field)
	}
	return out
}

// basePath 仅保留同源相对路径（去掉查询串与片段）。
func basePath(raw string) string {
	if raw == "" {
		return "/"
	}
	u, err := url.Parse(raw)
	if err != nil || u.IsAbs() || u.Host != "" || u.Path == "" {
		return "/"
	}
	if _, err := core.ValidateReturnTo(u.Path); err != nil {
		return "/"
	}
	return u.Path
}

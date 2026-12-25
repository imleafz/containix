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
	Shell      layout.ShellProps
	Version    string
	Form       primitive.FormProps
	NameField  primitive.InputProps
	Errors     []core.FieldError
	DemoResult string
	Table      primitive.TableProps
	Filter     primitive.FilterBarProps
	Pagination primitive.PaginationProps
	Modal      primitive.ConfirmDialogProps
	ModalOpen  primitive.ButtonProps
	Tabs       []primitive.TabItem
	Accordion  []primitive.AccordionItem
}

// BuildSystemViewModel 依据输入组装完整演示 ViewModel（纯函数、无 I/O、无授权判断）。
func BuildSystemViewModel(in SystemInput) SystemViewModel {
	locale := in.Shell.Locale
	if locale == "" {
		locale = i18n.DefaultLocale
	}
	t := func(key string, vars ...i18n.Vars) string {
		return i18n.TFor(locale, key, vars...)
	}
	fieldID := primitive.FieldID(DemoFormID, "display_name")
	nameErr := ""
	labels := map[string]string{"display_name": t("form.display_name")}
	var errorViews []primitive.FieldErrorView
	if len(in.FieldErrors) > 0 {
		errorViews = primitive.TranslateFieldErrorsFor(locale, in.FieldErrors, labels, DemoFormID)
		for _, f := range errorViews {
			if f.Field == "display_name" {
				nameErr = f.Message
			}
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
	limit := in.Limit
	if limit <= 0 {
		limit = 10
	}
	offset := max(in.Offset, 0)
	q := url.Values{}
	q.Set("q", in.FilterQuery)
	q.Set("limit", strconv.Itoa(limit))
	q.Set("offset", strconv.Itoa(offset))
	base := shellPath(in.Shell.CurrentPath)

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
		Title:       t("dialog.confirm_title"),
		Description: t("dialog.confirm_body"),
		Action:      "/demo/form",
		CSRF:        in.Shell.CSRF,
		SubmitLabel: t("dialog.delete"),
		CancelLabel: t("common.cancel"),
	}
	modalOpen := primitive.ButtonProps{
		Label:      t("dialog.confirm_title"),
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
		Form: primitive.FormProps{
			ID:     DemoFormID,
			Action: "/demo/form",
			CSRF:   in.Shell.CSRF,
			Errors: errorsComp,
		},
		NameField: primitive.InputProps{
			ID:           fieldID,
			Name:         "display_name",
			Label:        labels["display_name"],
			Type:         "text",
			Value:        in.DisplayName,
			Help:         t("form.display_name_help"),
			Error:        nameErr,
			Required:     true,
			Invalid:      nameErr != "",
			Autocomplete: "nickname",
		},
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

func shellPath(raw string) string {
	if raw == "" {
		return "/"
	}
	return raw
}

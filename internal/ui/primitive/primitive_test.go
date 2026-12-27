package primitive

import (
	"bytes"
	"context"
	"net/url"
	"strings"
	"testing"

	"github.com/a-h/templ"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/i18n"
)

func render(t *testing.T, c templ.Component, locale string) string {
	t.Helper()
	ctx := i18n.WithLocale(context.Background(), locale)
	var b bytes.Buffer
	if err := c.Render(ctx, &b); err != nil {
		t.Fatalf("render failed: %v", err)
	}
	out := b.String()
	for _, forbidden := range []string{`style="`, `hx-on`, ` onclick=`, ` onchange=`, `javascript:`, `templ.Raw`} {
		if strings.Contains(strings.ToLower(out), forbidden) {
			t.Fatalf("forbidden construct %q in output: %s", forbidden, out)
		}
	}
	return out
}

func TestInputFieldAccessibilityAndEscaping(t *testing.T) {
	out := render(t, InputField(InputProps{
		ID: "demo-form-display_name", Name: "display_name", Label: "Display <name>",
		Type: "text", Value: `"><script>alert(1)</script>`, Help: "2 to 40",
		Error: "Too short", Required: true, Invalid: true,
	}), "en")
	for _, want := range []string{
		`<label class="cx-label" for="demo-form-display_name">`,
		"Display &lt;name&gt;",
		`aria-describedby="demo-form-display_name-help demo-form-display_name-error"`,
		`aria-invalid="true"`,
		`id="demo-form-display_name-help"`,
		`id="demo-form-display_name-error"`,
		`value="&#34;&gt;&lt;script&gt;alert(1)&lt;/script&gt;"`,
		`required`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in %s", want, out)
		}
	}
	if strings.Contains(out, "<script>alert(1)</script>") {
		t.Fatalf("unescaped XSS payload: %s", out)
	}
}

func TestFormContract422AndCSRF(t *testing.T) {
	out := render(t, Form(FormProps{ID: "demo-form", Action: "/demo/form", CSRF: "tok_123"},
		InputField(InputProps{ID: "demo-form-display_name", Name: "display_name", Label: "Name"})), "en")
	for _, want := range []string{
		`method="post"`, `action="/demo/form"`, `hx-post="/demo/form"`,
		`hx-target="#demo-form"`, `hx-swap="outerHTML"`,
		`hx-status:422="swap:outerHTML target:#demo-form-errors"`,
		`hx-disable="findAll button[type=submit], findAll input[type=submit]"`,
		`hx-sync="this:drop"`, `hx-indicator="#demo-form-indicator"`,
		`name="_csrf" value="tok_123"`,
		`id="demo-form-errors"`, `role="alert"`, `aria-live="assertive"`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in %s", want, out)
		}
	}
}

func TestFormErrorsLocalizedAndEscaped(t *testing.T) {
	fields := []core.FieldError{
		{Field: "display_name", Code: core.FieldTooShort},
		{Field: `<img src=x onerror=alert(1)>`, Code: core.FieldUnknownParameter},
		{Field: "other", Code: "mystery_code"},
	}
	views := TranslateFieldErrorsFor("zh-CN", fields, map[string]string{"display_name": "显示名称"}, "demo-form")
	if views[0].Anchor != "demo-form-display_name" {
		t.Fatalf("known field anchor = %q", views[0].Anchor)
	}
	if views[1].Anchor != "" || views[2].Anchor != "" {
		t.Fatalf("unknown field must not get dangling anchor: %+v", views)
	}
	comp := FormErrors(FormErrorsProps{FormID: "demo-form", ErrorCode: "VALIDATION_ERROR", Title: "请修正以下错误", Fields: views})
	out := render(t, comp, "zh-CN")
	for _, want := range []string{
		`id="demo-form-errors"`, `tabindex="-1"`, `data-error-code="VALIDATION_ERROR"`,
		`<ul data-error-fields>`, `data-field="display_name"`, `data-code="too_short"`,
		`href="#demo-form-display_name"`, "显示名称: 长度过短。",
		`data-code="unknown_parameter"`, "校验失败。",
		"&lt;img src=x onerror=alert(1)&gt;",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in %s", want, out)
		}
	}
	if strings.Contains(out, "<img src=x") {
		t.Fatalf("unescaped field name: %s", out)
	}
	for _, dangling := range []string{`href="#demo-form-imgsrcx`, `href="#demo-form-other"`} {
		if strings.Contains(out, dangling) {
			t.Fatalf("unknown field rendered dangling anchor %q: %s", dangling, out)
		}
	}
}

func TestTablePaginationAndStates(t *testing.T) {
	table := Table(TableProps{
		ID: "demo-table", Caption: "Items", CaptionHidden: true,
		State: StateReady,
		Columns: []Column{
			{Key: "name", Label: "Name", Sortable: true, SortDir: SortAscending, SortHref: "/?sort=name"},
			{Key: "count", Label: "Count", Numeric: true},
		},
		Rows: []TableRow{
			{ID: "r1", Cells: []TableCell{{Text: "alpha"}, {Known: true, Count: 0}}},
			{ID: "r2", Cells: []TableCell{{Text: "beta"}, {Known: false}}},
		},
	})
	out := render(t, table, "en")
	for _, want := range []string{
		`<caption class="cx-caption cx-sr-only">`, `<th scope="col"`, `aria-sort="ascending"`,
		`0`, "Unknown",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in %s", want, out)
		}
	}
	// 空态与错误态不渲染空表。
	empty := render(t, Table(TableProps{
		ID: "t", State: StateEmpty,
		Empty: &EmptyStateProps{Title: "Nothing to show", Description: "No items"},
	}), "en")
	if strings.Contains(empty, "<table") || !strings.Contains(empty, "Nothing to show") {
		t.Fatalf("empty state rendered wrong: %s", empty)
	}
	if out := render(t, Pagination(PaginationProps{
		Mode: PaginationOffset, BasePath: "/", Query: url.Values{"q": {"a b"}},
		Limit: 10, Offset: 10, Total: 25, HasMore: true, Page: 2, Pages: 3,
	}), "en"); !strings.Contains(out, `href="/?limit=10&amp;offset=0&amp;q=a+b"`) || !strings.Contains(out, `href="/?limit=10&amp;offset=20&amp;q=a+b"`) {
		t.Fatalf("offset pagination links wrong: %s", out)
	}
	if out := render(t, Pagination(PaginationProps{
		Mode: PaginationCursor, BasePath: "/audit", Query: url.Values{"status": {"failed"}},
		HasMore: true, NextCursor: "opaque", PrevCursor: "prev",
	}), "en"); !strings.Contains(out, `cursor=opaque`) || !strings.Contains(out, `cursor=prev`) {
		t.Fatalf("cursor pagination links wrong: %s", out)
	}
}

func TestFilterBarHTMXAttributesFieldErrorsAndTableTime(t *testing.T) {
	out := render(t, FilterBar(FilterBarProps{
		ID: "audit-logs-filter", Action: "/audit-logs", Legend: "Filters",
		SubmitLabel: "Apply filters", ResetHref: "/audit-logs",
		HXGet: "/audit-logs", HXTarget: "#audit-logs-results", HXSwap: "outerHTML",
		HXStatus422: "swap:outerHTML target:#audit-logs-filter-errors",
		HXIndicator: "#audit-logs-indicator",
		Errors: &FormErrorsProps{
			FormID: "audit-logs-filter", ErrorCode: "VALIDATION_ERROR", Title: "Please correct the following errors",
			Fields: []FieldErrorView{{Field: "action", Code: "unsupported_value", Message: "Action: Unsupported value.", Anchor: "audit-logs-filter-action"}},
		},
		Fields: []FilterField{
			{
				Name: "action", Label: "Action", Type: "select", Value: "bad", Invalid: true, Error: "Unsupported value.", Width: "cx-field-md",
				Options: []SelectOption{{Value: "", Label: "All"}, {Value: "bad", Label: "bad", Selected: true}},
			},
			{
				Name: "occurred_from", Label: "From (UTC)", Type: "text", Value: "2026-12-25T09:00:00.000Z",
				Placeholder: "2026-12-25T09:00:00.000Z", Help: "RFC 3339 UTC", Width: "cx-field-md",
			},
			{Name: "limit", Label: "Page size", Type: "select", Value: "50", Options: []SelectOption{{Value: "50", Label: "50", Selected: true}}},
		},
	}), "en")
	for _, want := range []string{
		`method="get"`, `action="/audit-logs"`, `class="cx-filter-bar"`,
		`hx-get="/audit-logs"`, `hx-target="#audit-logs-results"`, `hx-swap="outerHTML"`,
		`hx-status:422="swap:outerHTML target:#audit-logs-filter-errors"`, `hx-indicator="#audit-logs-indicator"`,
		`id="audit-logs-filter-errors"`, `role="alert"`, `aria-live="assertive"`, `data-field="action"`,
		`for="audit-logs-filter-action"`, `id="audit-logs-filter-action"`, `aria-invalid="true"`,
		`aria-describedby="audit-logs-filter-action-error"`, `id="audit-logs-filter-action-error"`,
		`<option value="bad" selected>bad</option>`,
		`id="audit-logs-filter-occurred_from"`, `placeholder="2026-12-25T09:00:00.000Z"`,
		`aria-describedby="audit-logs-filter-occurred_from-help"`, `id="audit-logs-filter-occurred_from-help"`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("filter bar missing %q in %s", want, out)
		}
	}
	// 空错误容器：仅声明 hx-status:422 时提供对齐的错误目标，便于 htmx 交换。
	empty := render(t, FilterBar(FilterBarProps{
		ID: "f", Action: "/x", Fields: []FilterField{{Name: "q", Label: "Q"}},
		HXStatus422: "swap:outerHTML target:#f-errors",
	}), "en")
	if !strings.Contains(empty, `id="f-errors"`) || strings.Contains(empty, "data-error-fields") {
		t.Fatalf("empty error container wrong: %s", empty)
	}
	table := render(t, Table(TableProps{
		ID: "audit-logs-table", Caption: "Audit events", CaptionHidden: true, State: StateReady,
		Columns: []Column{{Key: "occurred_at", Label: "Occurred at (UTC)"}},
		Rows: []TableRow{{ID: "r1", Cells: []TableCell{{
			Text: "2026-12-25 10:00:00.000 UTC", Datetime: "2026-12-25T10:00:00.000Z",
		}}}},
	}), "en")
	if !strings.Contains(table, `<time datetime="2026-12-25T10:00:00.000Z">2026-12-25 10:00:00.000 UTC</time>`) {
		t.Fatalf("table time cell wrong: %s", table)
	}
	pager := render(t, Pagination(PaginationProps{
		Mode: PaginationCursor, BasePath: "/audit-logs", Query: url.Values{"action": {"x"}},
		HasMore: true, NextCursor: "opaque",
	}), "en")
	if !strings.Contains(pager, `aria-label="Pagination"`) || strings.Contains(pager, "Page 1 of 1") {
		t.Fatalf("cursor pagination label wrong: %s", pager)
	}
}

func TestModalToastAndLocalizedStrings(t *testing.T) {
	out := render(t, ConfirmDialog(ConfirmDialogProps{
		ID: "demo-confirm", Title: "Confirm", Description: "Cannot undo",
		Action: "/demo/form", CSRF: "tok", SubmitLabel: "Delete", CancelLabel: "Cancel",
	}), "en")
	for _, want := range []string{
		`<dialog id="demo-confirm"`, `aria-labelledby="demo-confirm-title"`,
		`aria-describedby="demo-confirm-desc"`, `data-dialog-close`, `name="_csrf"`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in %s", want, out)
		}
	}
	toast := render(t, ToastRegion(ToastRegionProps{ID: "toast-region"}), "zh-CN")
	if !strings.Contains(toast, `role="status" aria-live="polite"`) || !strings.Contains(toast, `role="alert"`) {
		t.Fatalf("toast aria-live missing: %s", toast)
	}
	if got := render(t, Skeleton(SkeletonProps{Rows: 2}), "zh-CN"); !strings.Contains(got, "加载中…") {
		t.Fatalf("skeleton not localized: %s", got)
	}
}

func TestSafePathRejectsUnsafeURLs(t *testing.T) {
	for _, bad := range []string{"https://evil.example", "//evil.example", "/\\evil", "javascript:alert(1)", "/a\r\nb"} {
		if got := SafePath(bad); got != "" {
			t.Fatalf("SafePath(%q) = %q, want empty", bad, got)
		}
	}
	if got := SafePath("/demo/form"); got != "/demo/form" {
		t.Fatalf("SafePath valid = %q", got)
	}
	if got := JoinQuery("/?q=alpha", url.Values{"limit": {"10"}}); got != "/?limit=10&q=alpha" {
		t.Fatalf("JoinQuery merged = %q", got)
	}
}

func TestConfirmDialogDescriptionNotDuplicated(t *testing.T) {
	out := render(t, ConfirmDialog(ConfirmDialogProps{
		ID: "demo-confirm", Title: "Dialog", Description: "No destructive action",
		CancelLabel: "Close",
	}), "en")
	if strings.Count(out, "No destructive action") != 1 {
		t.Fatalf("dialog description duplicated: %s", out)
	}
	if strings.Contains(out, "<form") {
		t.Fatal("action-less demo dialog must not render a destructive form")
	}
	if !strings.Contains(out, `data-dialog-close`) {
		t.Fatal("action-less demo dialog missing close button")
	}
}

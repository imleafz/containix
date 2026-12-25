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

package page

import (
	"context"
	"strings"
	"testing"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/i18n"
	"github.com/imleafz/containix/internal/ui/layout"
	"github.com/imleafz/containix/internal/ui/primitive"
)

func auditTestShell(locale, currentPath string) layout.ShellProps {
	return layout.ShellProps{
		Nonce: "nonce-audit-1234567890", Title: i18n.TFor(locale, "audit.title"), Locale: locale,
		Theme: layout.ThemeLight, CSRF: "tok", Assets: testAssets(), CurrentPath: currentPath,
		NavSections: []layout.NavSection{{
			ID: "audit", Title: i18n.TFor(locale, "nav.audit"),
			Items: []layout.NavItem{{ID: "page.audit_logs", Label: i18n.TFor(locale, "nav.audit_logs"), Href: "/audit-logs", Active: true}},
		}},
		Breadcrumbs: []layout.BreadcrumbItem{{Label: "Home", Href: "/"}, {Label: "Audit logs"}},
	}
}

func TestBuildAuditLogsViewModelLocalizationStatesAndEscaping(t *testing.T) {
	for _, locale := range []string{"en", "zh-CN"} {
		input := AuditLogsInput{
			Shell: auditTestShell(locale, "/audit-logs?action=settings.updated&event=019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a10"),
			FilterValues: AuditFilterValues{
				Action: "settings.updated", Outcome: "success", Severity: "warning", ActorType: "user",
				RequestID: "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a11", OccurredFrom: "2026-12-25T09:00:00.000Z",
				OccurredTo: "2026-12-25T11:00:00.000Z", Sort: "-occurred_at", Limit: "25", Cursor: "opaque-prev",
			},
			Actions:       []string{"auth.api_key.failed", "settings.updated"},
			ResourceTypes: []string{"api_key", "settings"},
			Items: []AuditLogRowView{{
				ID:         "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a10",
				OccurredAt: "2026-12-25T10:00:00.000Z", OccurredDisplay: "2026-12-25 10:00:00.000 UTC",
				Action: "settings.updated", Severity: "warning", Outcome: "success",
				ActorType: "user", ActorID: "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a12",
				ResourceType: "settings", ResourceID: "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a13",
				RequestID:  "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a14",
				DetailHref: "/audit-logs?action=settings.updated&event=019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a10",
			}},
			NextCursor: "opaque-next",
			HasMore:    true,
			Limit:      25,
			Detail: &AuditLogDetailView{
				ID: "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a10", ChainID: "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a15", ChainSeq: 3,
				PrevHash: strings.Repeat("a", 64), RowHash: strings.Repeat("b", 64),
				OccurredAt: "2026-12-25T10:00:00.000Z", OccurredDisplay: "2026-12-25 10:00:00.000 UTC",
				CreatedAt: "2026-12-25T10:00:00.001Z", CreatedDisplay: "2026-12-25 10:00:00.001 UTC",
				Action: "settings.updated", Severity: "warning", Outcome: "success",
				ActorType: "user", ActorID: "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a12",
				ResourceType: "settings", ResourceID: "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a13",
				RequestID: "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a14",
				Details: []AuditDetailEntry{
					{Key: "note", Value: `<script>alert("xss")</script> & <img src=x onerror=alert(1)>`},
					{Key: "password", Value: "[REDACTED]"},
				},
				CloseHref: "/audit-logs?action=settings.updated",
			},
		}
		vm := BuildAuditLogsViewModel(input)
		ctx := i18n.WithLocale(context.Background(), locale)

		var pageOut strings.Builder
		if err := AuditLogsPage(vm).Render(ctx, &pageOut); err != nil {
			t.Fatalf("render audit page: %v", err)
		}
		html := pageOut.String()
		for _, want := range []string{
			"<!doctype html>", `id="audit-logs-content"`, `id="audit-logs-results"`, `id="audit-log-detail"`,
			`id="audit-logs-filter"`, `hx-get="/audit-logs"`, `hx-target="#audit-logs-results"`, `hx-swap="outerHTML"`,
			`hx-status:422="swap:outerHTML target:#audit-logs-filter-errors"`, `hx-indicator="#audit-logs-indicator"`,
			`id="audit-logs-filter-errors"`, `id="audit-logs-indicator"`, `aria-live="polite"`,
			`id="audit-logs-table"`, `<caption class="cx-caption cx-sr-only">`, `scope="col"`,
			`<time datetime="2026-12-25T10:00:00.000Z">2026-12-25 10:00:00.000 UTC</time>`,
			`/audit-logs?action=settings.updated&amp;event=019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a10`,
			`cursor=opaque-next`, `[REDACTED]`,
			`&lt;script&gt;alert(&#34;xss&#34;)&lt;/script&gt; &amp; &lt;img src=x onerror=alert(1)&gt;`,
		} {
			if !strings.Contains(html, want) {
				t.Fatalf("locale=%s missing %q in page", locale, want)
			}
		}
		if locale == "zh-CN" {
			for _, want := range []string{"审计日志", "动作", "严重度", "事件详情", "脱敏详情", "返回第一页", "返回列表", "本页共 1 条事件"} {
				if !strings.Contains(html, want) {
					t.Fatalf("zh-CN page missing %q", want)
				}
			}
		} else {
			for _, want := range []string{"Back to first page", "Event details", "Redacted details", "Back to list", "1 events on this page"} {
				if !strings.Contains(html, want) {
					t.Fatalf("en page missing %q", want)
				}
			}
		}
		for _, forbidden := range []string{`style="`, `hx-on`, `javascript:`, `<script>alert`} {
			if strings.Contains(html, forbidden) {
				t.Fatalf("locale=%s page contains forbidden %q", locale, forbidden)
			}
		}
		if strings.Count(html, "<script") != 1 {
			t.Fatalf("locale=%s page expected exactly one nonced app script, got %d", locale, strings.Count(html, "<script"))
		}
		if strings.Contains(html, `<script>alert("xss")</script>`) || strings.Contains(html, "<img src=x") {
			t.Fatalf("locale=%s unescaped detail payload", locale)
		}

		// 结果片段：稳定根 id、无文档壳/脚本。
		var resultsOut strings.Builder
		if err := AuditLogsResultsFragment(vm).Render(ctx, &resultsOut); err != nil {
			t.Fatal(err)
		}
		results := resultsOut.String()
		if !strings.HasPrefix(results, `<div id="audit-logs-results"`) || strings.Contains(results, "<!doctype") ||
			strings.Contains(results, "<script") || strings.Contains(results, `id="audit-logs-filter"`) {
			t.Fatalf("locale=%s results fragment wrong: %.300s", locale, results)
		}

		// 详情片段：稳定根 id、转义、无文档壳/脚本；CloseHref 保留过滤参数。
		var detailOut strings.Builder
		if err := AuditLogDetailFragment(*vm.Detail, locale).Render(ctx, &detailOut); err != nil {
			t.Fatal(err)
		}
		detail := detailOut.String()
		if !strings.HasPrefix(detail, `<section id="audit-log-detail"`) || strings.Contains(detail, "<!doctype") ||
			strings.Contains(detail, "<script") || !strings.Contains(detail, `href="/audit-logs?action=settings.updated"`) ||
			!strings.Contains(detail, `&lt;script&gt;alert(&#34;xss&#34;)&lt;/script&gt;`) ||
			!strings.Contains(detail, "[REDACTED]") {
			t.Fatalf("locale=%s detail fragment wrong: %.500s", locale, detail)
		}
	}

	// 空态、服务错误态与字段错误态（完整页 422 渲染 + aria-invalid/错误汇总）。
	empty := BuildAuditLogsViewModel(AuditLogsInput{
		Shell: auditTestShell("en", "/audit-logs"), Actions: []string{"settings.updated"}, ResourceTypes: []string{"settings"}, Limit: 50,
	})
	var emptyOut strings.Builder
	if err := AuditLogsResultsFragment(empty).Render(i18n.WithLocale(context.Background(), "en"), &emptyOut); err != nil {
		t.Fatal(err)
	}
	if empty.Table.State != primitive.StateEmpty || !strings.Contains(emptyOut.String(), "No audit events found") ||
		strings.Contains(emptyOut.String(), `<table`) {
		t.Fatalf("empty state wrong: %s", emptyOut.String())
	}

	errVM := BuildAuditLogsViewModel(AuditLogsInput{
		Shell: auditTestShell("en", "/audit-logs"), Actions: []string{"settings.updated"}, ResourceTypes: []string{"settings"}, Limit: 50,
		ResultsError: &primitive.ErrorStateProps{
			ID: "audit-logs-error", Title: "Unable to load audit logs", Description: "Temporarily unavailable",
			Action: &primitive.ButtonProps{Label: "Retry", Href: "/audit-logs"},
		},
	})
	var errOut strings.Builder
	if err := AuditLogsResultsFragment(errVM).Render(i18n.WithLocale(context.Background(), "en"), &errOut); err != nil {
		t.Fatal(err)
	}
	if errVM.Table.State != primitive.StateError || !strings.Contains(errOut.String(), "Unable to load audit logs") ||
		!strings.Contains(errOut.String(), `role="alert"`) || strings.Contains(errOut.String(), "No audit events found") {
		t.Fatalf("error state wrong: %s", errOut.String())
	}

	invalidVM := BuildAuditLogsViewModel(AuditLogsInput{
		Shell:        auditTestShell("en", "/audit-logs"),
		FilterValues: AuditFilterValues{Action: "bogus", Limit: "500"},
		FieldErrors: []core.FieldError{
			{Field: "action", Code: core.FieldUnsupportedValue},
			{Field: "occurred_from", Code: core.FieldInvalidFormat},
			{Field: "bogus_param", Code: core.FieldUnknownParameter},
			{Field: "limit", Code: core.FieldOutOfRange},
		},
		Actions: []string{"settings.updated"}, ResourceTypes: []string{"settings"}, Limit: 50,
		ResultsError: &primitive.ErrorStateProps{ID: "audit-logs-error", Title: "Filters need attention", Description: "Fix filters"},
	})
	var invalidOut strings.Builder
	if err := AuditLogsPage(invalidVM).Render(i18n.WithLocale(context.Background(), "en"), &invalidOut); err != nil {
		t.Fatal(err)
	}
	invalidHTML := invalidOut.String()
	for _, want := range []string{
		`id="audit-logs-filter-errors"`, `data-field="action"`, `data-field="occurred_from"`,
		`data-field="bogus_param"`, `data-field="limit"`, `aria-invalid="true"`,
		`aria-describedby="audit-logs-filter-action-error"`, `value="bogus"`,
		`<option value="bogus" selected>bogus</option>`,
		`<option value="500" selected>500</option>`,
		`id="audit-logs-filter-action-error"`,
	} {
		if !strings.Contains(invalidHTML, want) {
			t.Fatalf("invalid page missing %q", want)
		}
	}
	if strings.Contains(invalidHTML, "href=\"#audit-logs-filter-bogus_param\"") {
		t.Fatal("unknown field error should not render dangling anchor")
	}
}

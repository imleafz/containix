package e2e

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/imleafz/containix/internal/audit"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/i18n"
	"github.com/imleafz/containix/internal/server"
)

const (
	e2eAuditOperatorID = "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a20"
	e2eAuditViewerID   = "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a21"
)

type e2eAuditAuth struct{}

func (e2eAuditAuth) Authenticate(_ context.Context, r *http.Request, _ httpx.RouteMeta, mode httpx.AuthMethod) (httpx.Principal, error) {
	if mode != httpx.AuthMethodSession {
		return httpx.Principal{}, httpx.ErrUnauthenticated
	}
	c, err := r.Cookie("e2e_session")
	if err != nil {
		return httpx.Principal{}, httpx.ErrUnauthenticated
	}
	switch c.Value {
	case "operator":
		return httpx.Principal{Method: httpx.AuthMethodSession, ActorType: "user", ActorID: e2eAuditOperatorID, PrincipalID: "e2e-sess-operator"}, nil
	case "viewer":
		return httpx.Principal{Method: httpx.AuthMethodSession, ActorType: "user", ActorID: e2eAuditViewerID, PrincipalID: "e2e-sess-viewer"}, nil
	default:
		return httpx.Principal{}, httpx.ErrUnauthenticated
	}
}

type e2eAuditAuthorizer struct{}

func e2eAuditPermissions(p httpx.Principal) []string {
	if p.ActorID == e2eAuditOperatorID {
		return []string{"audit:read"}
	}
	return []string{"settings:read"}
}

func (e2eAuditAuthorizer) Authorize(_ context.Context, _ *http.Request, meta httpx.RouteMeta, p httpx.Principal) error {
	if meta.Permission == "" {
		return nil
	}
	for _, perm := range e2eAuditPermissions(p) {
		if perm == meta.Permission || perm == "*" {
			return nil
		}
	}
	return core.New(core.CodeForbidden)
}

func (e2eAuditAuthorizer) AccessSurface(_ context.Context, _ *http.Request, _ httpx.ScopeSelection, p httpx.Principal) (httpx.AccessSurfaceDecision, error) {
	return httpx.AccessSurfaceDecision{HasPlatformRole: true, Permissions: e2eAuditPermissions(p)}, nil
}

// TestAuditLogsFlow 使用真实 Chrome 覆盖审计日志查询页关键流程：
// 列表与时间/徽章渲染、htmx 筛选和 422 校验（焦点/ARIA 清理）、空态、游标分页、
// 详情脱敏与 XSS 转义、未知 id 404、无权限 403 与导航按访问面显隐，全程严格 CSP 零违规。
func TestAuditLogsFlow(t *testing.T) {
	requireE2E(t)
	requireUIAssets(t)
	f := NewAppFixture(t,
		WithFixtureStore(),
		WithAuditLogs(),
		WithRealAssets(),
		WithServerOptions(server.WithGateServices(httpx.GateServices{
			Authenticator: e2eAuditAuth{},
			Authorizer:    e2eAuditAuthorizer{},
		})),
	)
	if f.AuditWriter == nil || f.AuditService == nil {
		t.Fatal("audit fixture not wired")
	}

	ctx := context.Background()
	apiKeyID, err := f.AuditWriter.Record(ctx, audit.Entry{
		Action:     string(audit.ActionAPIKeyFailed),
		ActorType:  audit.ActorAnonymous,
		RequestID:  "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a31",
		OccurredAt: core.Millis(1798189200000), // 2026-12-25T09:00:00.000Z
		Details:    map[string]any{"reason": "invalid_api_key", "password": "must-not-leak", "token": "cnx_" + strings.Repeat("A", 43)},
	})
	if err != nil {
		t.Fatal(err)
	}
	operatorID := e2eAuditOperatorID
	settingsID, err := f.AuditWriter.Record(ctx, audit.Entry{
		Action:       string(audit.ActionSettingsUpdated),
		ActorType:    audit.ActorUser,
		ActorID:      &operatorID,
		ResourceType: string(audit.ResourceSettings),
		ResourceID:   "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a13",
		RequestID:    "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a32",
		OccurredAt:   core.Millis(1798192800000), // 2026-12-25T10:00:00.000Z
		Details: map[string]any{
			"changed": []string{"system_name", "locale"},
			"plain":   `<img src=x onerror=alert(1)>`,
			"nested":  map[string]any{"password": "must-not-leak", "note": "load balancer"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	loginID, err := f.AuditWriter.Record(ctx, audit.Entry{
		Action:     string(audit.ActionLoginFailed),
		ActorType:  audit.ActorAnonymous,
		RequestID:  "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a33",
		OccurredAt: core.Millis(1798196400000), // 2026-12-25T11:00:00.000Z
		Details:    map[string]any{"reason": "invalid_credentials"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if apiKeyID == "" || settingsID == "" || loginID == "" {
		t.Fatal("seeded audit ids missing")
	}

	b := NewBrowser(t)
	// 首页公开，先设置测试会话 Cookie 并显式切到 en（Chrome 默认 Accept-Language 可能是 en-US
	// 或 zh-CN，lang 不能作为切换完成的判据），等待偏好重载完成后再进入受保护页面。
	b.Navigate(f.URL + "/")
	b.WaitVisible("h1")
	b.WaitPredicate(`document.documentElement.dataset.uiReady === 'true'`)
	if !b.EvalBool(`(() => { document.cookie = 'e2e_session=operator; Path=/'; return true; })()`) {
		t.Fatal("failed to set operator session cookie")
	}
	b.WaitForPageReload(func() {
		if !b.EvalBool(`(() => { const s = document.querySelector('#pref-locale'); s.value = 'en'; s.dispatchEvent(new Event('change', {bubbles: true})); return true; })()`) {
			t.Fatal("failed to trigger locale en change")
		}
	})
	if got := b.Cookie(i18n.CookieName); got != "en" {
		t.Fatalf("locale cookie = %q, want en", got)
	}
	b.WaitPredicate(`document.documentElement.lang === 'en'`)
	if enSkip := b.Text(".cx-skip-link"); enSkip != "Skip to main content" {
		t.Fatalf("en skip link = %q", enSkip)
	}

	b.Navigate(f.URL + "/audit-logs")
	b.WaitVisible("#audit-logs-table")
	b.WaitPredicate(`document.querySelectorAll('#audit-logs-table tbody tr').length === 3`)
	b.WaitPredicate(`document.documentElement.dataset.uiReady === 'true'`)
	if !b.EvalBool(`!!document.querySelector('.cx-sidebar a[href="/audit-logs"][aria-current="page"]')`) {
		t.Fatal("audit nav entry not active/visible for operator")
	}
	if body := b.EvalString("document.body.textContent"); !strings.Contains(body, "3 events on this page") ||
		!strings.Contains(body, "settings.updated") || !strings.Contains(body, "auth.login.failed") ||
		strings.Contains(body, "must-not-leak") || strings.Contains(body, "cnx_"+strings.Repeat("A", 43)) {
		t.Fatalf("initial audit list content wrong: %.500s", body)
	}
	if count := b.EvalInt(`document.querySelectorAll('#audit-logs-table time[datetime]').length`); count != 3 {
		t.Fatalf("time elements = %d, want 3", count)
	}

	// htmx 筛选：不整页刷新，仅结果区域（与错误容器）通过 <hx-partial> 更新。
	if !b.EvalBool(`(() => { window.__auditNoReload = true; return true; })()`) {
		t.Fatal("failed to set reload marker")
	}
	b.EvalBool(`(() => { const s = document.querySelector('#audit-logs-filter-action'); s.value = 'auth.api_key.failed'; s.dispatchEvent(new Event('change', {bubbles: true})); return s.value === 'auth.api_key.failed'; })()`)
	b.Click(`#audit-logs-filter button[type="submit"]`)
	b.WaitPredicate(`document.querySelectorAll('#audit-logs-table tbody tr').length === 1 && (document.querySelector('#audit-logs-results')?.textContent || '').includes('auth.api_key.failed')`)
	if !b.EvalBool(`window.__auditNoReload === true`) {
		t.Fatal("htmx filter caused a full page reload")
	}
	if summary := b.Text("#audit-results-summary"); !strings.Contains(summary, "1 event on this page") {
		t.Fatalf("filtered summary = %q", summary)
	}
	b.EvalBool(`(() => { const s = document.querySelector('#audit-logs-filter-action'); s.value = ''; s.dispatchEvent(new Event('change', {bubbles: true})); return true; })()`)
	b.Click(`#audit-logs-filter button[type="submit"]`)
	b.WaitPredicate(`document.querySelectorAll('#audit-logs-table tbody tr').length === 3`)

	// htmx 422：错误块定向换入、字段 aria-invalid、焦点落到错误汇总；随后成功筛选清空旧状态。
	b.WaitPredicate(`!!document.querySelector('#audit-logs-filter-occurred_from')`)
	b.SetValue("#audit-logs-filter-occurred_from", "not-a-timestamp")
	b.Click(`#audit-logs-filter button[type="submit"]`)
	b.WaitPredicate(`(document.querySelector('#audit-logs-filter-errors')?.textContent || '').includes('Invalid format')`)
	if !b.EvalBool(`document.querySelector('#audit-logs-filter-occurred_from')?.getAttribute('aria-invalid') === 'true'`) {
		t.Fatal("invalid filter field missing aria-invalid")
	}
	if focused := b.EvalString(`document.activeElement?.id || ''`); focused != "audit-logs-filter-errors" {
		t.Fatalf("422 focus = %q, want audit-logs-filter-errors", focused)
	}
	if !b.EvalBool(`window.__auditNoReload === true`) {
		t.Fatal("422 handling caused a full page reload")
	}
	b.SetValue("#audit-logs-filter-occurred_from", "")
	b.Click(`#audit-logs-filter button[type="submit"]`)
	// 等待 htmx 成功交换及其 after:swap 焦点/ARIA 清理全部生效，避免捕获交换与回调之间的中间态。
	b.WaitPredicate(`document.querySelectorAll('#audit-logs-table tbody tr').length === 3 && (document.querySelector('#audit-logs-filter-errors')?.textContent || '').trim() === '' && document.querySelector('#audit-logs-filter-occurred_from')?.getAttribute('aria-invalid') !== 'true'`)
	if b.EvalBool(`document.querySelector('#audit-logs-filter-occurred_from')?.getAttribute('aria-invalid') === 'true'`) {
		t.Fatal("stale aria-invalid after successful filter")
	}

	// 空态：不存在的 request_id 返回空态且不渲染空表。
	b.WaitPredicate(`!!document.querySelector('#audit-logs-filter-request_id')`)
	b.SetValue("#audit-logs-filter-request_id", "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a99")
	b.Click(`#audit-logs-filter button[type="submit"]`)
	b.WaitPredicate(`(document.querySelector('#audit-logs-results')?.textContent || '').includes('No audit events found') && !document.querySelector('#audit-logs-table table')`)

	// 整页 422（服务端渲染字段级错误节点）后修正并 htmx 成功提交：
	// 字段错误节点、aria-invalid 与 aria-describedby 中的错误引用必须清理（保留合法 help 引用）。
	b.Navigate(f.URL + "/audit-logs?occurred_from=not-a-timestamp")
	b.WaitPredicate(`!!document.querySelector('#audit-logs-filter-occurred_from-error')`)
	b.WaitPredicate(`document.documentElement.dataset.uiReady === 'true'`)
	if !b.EvalBool(`document.querySelector('#audit-logs-filter-occurred_from')?.getAttribute('aria-invalid') === 'true'`) {
		t.Fatal("full-page 422 did not mark field aria-invalid")
	}
	if !b.EvalBool(`(document.querySelector('#audit-logs-filter-occurred_from')?.getAttribute('aria-describedby') || '').includes('audit-logs-filter-occurred_from-error')`) {
		t.Fatal("full-page 422 did not associate field error node")
	}
	b.SetValue("#audit-logs-filter-occurred_from", "")
	b.EvalBool(`(() => { window.__auditNoReload = true; return true; })()`)
	b.Click(`#audit-logs-filter button[type="submit"]`)
	b.WaitPredicate(`document.querySelectorAll('#audit-logs-table tbody tr').length === 3 && (document.querySelector('#audit-logs-filter-errors')?.textContent || '').trim() === '' && document.querySelector('#audit-logs-filter-occurred_from')?.getAttribute('aria-invalid') !== 'true' && !document.querySelector('#audit-logs-filter-occurred_from-error')`)
	if !b.EvalBool(`window.__auditNoReload === true`) {
		t.Fatal("full-page 422 correction reloaded page instead of htmx update")
	}
	if b.EvalBool(`!!document.querySelector('#audit-logs-filter-occurred_from-error') || !!document.querySelector('#audit-logs-filter [id$="-error"]')`) {
		t.Fatal("stale field error node after htmx success")
	}
	if b.EvalBool(`document.querySelector('#audit-logs-filter-occurred_from')?.getAttribute('aria-invalid') === 'true'`) {
		t.Fatal("stale aria-invalid after full-page 422 htmx success")
	}
	if b.EvalBool(`(document.querySelector('#audit-logs-filter')?.textContent || '').includes('Invalid format')`) {
		t.Fatal("stale visible field error text after htmx success")
	}
	describedBy := b.EvalString(`document.querySelector('#audit-logs-filter-occurred_from')?.getAttribute('aria-describedby') || ''`)
	if describedBy != "audit-logs-filter-occurred_from-help" && describedBy != "" {
		t.Fatalf("stale aria-describedby after htmx success: %q", describedBy)
	}
	if b.EvalBool(`(() => {
		const c = document.querySelector('#audit-logs-filter-occurred_from');
		return (c?.getAttribute('aria-describedby') || '').split(/\s+/).filter(Boolean).some((id) => !document.getElementById(id));
	})()`) {
		t.Fatal("dangling aria-describedby reference after htmx success")
	}

	// 游标分页：limit=1 下一页 cursor 链接稳定，显示返回第一页。
	b.Navigate(f.URL + "/audit-logs?limit=1")
	b.WaitPredicate(`document.querySelectorAll('#audit-logs-table tbody tr').length === 1 && (document.querySelector('#audit-logs-table')?.textContent || '').includes('auth.login.failed')`)
	b.Click(".cx-pagination a")
	b.WaitPredicate(`String(document.location.href).includes('cursor=') && (document.querySelector('#audit-logs-table')?.textContent || '').includes('settings.updated')`)
	if !b.EvalBool(`!!Array.from(document.querySelectorAll('a')).find(a => a.textContent.trim() === 'Back to first page')`) {
		t.Fatal("first page link missing on cursor page")
	}

	// 详情：字段完整、details 脱敏 + HTML 转义、<time datetime>、无内联脚本/样式。
	b.Navigate(f.URL + "/audit-logs")
	b.WaitVisible("#audit-row-" + settingsID)
	b.Click("#audit-row-" + settingsID + " a")
	b.WaitVisible("#audit-log-detail")
	b.WaitPredicate(`(document.querySelector('#audit-log-detail')?.textContent || '').includes('Redacted details')`)
	detailText := b.Text("#audit-log-detail")
	if !strings.Contains(detailText, "settings.updated") || !strings.Contains(detailText, "[REDACTED]") ||
		!strings.Contains(detailText, "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a32") ||
		!strings.Contains(detailText, "load balancer") ||
		strings.Contains(detailText, "must-not-leak") || strings.Contains(detailText, "cnx_"+strings.Repeat("A", 43)) {
		t.Fatalf("detail text wrong: %.800s", detailText)
	}
	if !b.EvalBool(`!!document.querySelector('#audit-log-detail time[datetime="2026-12-25T10:00:00.000Z"]')`) {
		t.Fatal("detail time datetime missing")
	}
	if b.EvalBool(`!!document.querySelector('#audit-log-detail img') || document.querySelectorAll('#audit-log-detail script').length > 0`) {
		t.Fatal("detail rendered unescaped XSS payload")
	}
	// 未知 id 404 防枚举（不渲染详情）。
	b.Navigate(f.URL + "/audit-logs?event=019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a99")
	b.WaitPredicate(`(document.body.textContent || '').includes('Not found.')`)
	if b.EvalBool(`!!document.querySelector('#audit-log-detail')`) {
		t.Fatal("unknown event rendered detail panel")
	}

	// 无 audit:read：403 错误页（不泄露原因/列表），侧边栏不显示审计日志入口。
	b.EvalBool(`(() => { document.cookie = 'e2e_session=viewer; Path=/'; return true; })()`)
	b.Navigate(f.URL + "/audit-logs")
	b.WaitPredicate(`(document.body.textContent || '').includes('Access denied.')`)
	if b.EvalBool(`!!document.querySelector('#audit-logs-results')`) {
		t.Fatal("forbidden viewer saw audit results region")
	}
	if b.EvalBool(`!!document.querySelector('.cx-sidebar a[href="/audit-logs"]')`) {
		t.Fatal("forbidden viewer nav shows audit logs link")
	}
	b.Screenshot("audit-logs")
	b.AssertNoProblems()
}

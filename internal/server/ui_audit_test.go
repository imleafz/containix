package server_test

import (
	"context"
	"encoding/json"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/imleafz/containix/internal/audit"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/server"
	"github.com/imleafz/containix/internal/testutil/testdb"
)

const (
	auditOperatorID = "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a20"
	auditViewerID   = "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a21"
	auditSessionKey = "__Host-containix_session"
)

type auditRecordingSink struct {
	mu     sync.Mutex
	events []httpx.AuditEvent
}

func (s *auditRecordingSink) Record(_ context.Context, ev httpx.AuditEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, ev)
}

func (s *auditRecordingSink) snapshot() []httpx.AuditEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]httpx.AuditEvent(nil), s.events...)
}

func auditStubAuth() httpx.Authenticator {
	return testAuthFunc(func(_ context.Context, r *http.Request, _ httpx.RouteMeta, mode httpx.AuthMethod) (httpx.Principal, error) {
		if mode != httpx.AuthMethodSession {
			return httpx.Principal{}, httpx.ErrUnauthenticated
		}
		c, err := r.Cookie(auditSessionKey)
		if err != nil {
			return httpx.Principal{}, httpx.ErrUnauthenticated
		}
		switch c.Value {
		case "operator":
			return httpx.Principal{Method: httpx.AuthMethodSession, ActorType: "user", ActorID: auditOperatorID, PrincipalID: "sess-operator"}, nil
		case "viewer":
			return httpx.Principal{Method: httpx.AuthMethodSession, ActorType: "user", ActorID: auditViewerID, PrincipalID: "sess-viewer"}, nil
		default:
			return httpx.Principal{}, httpx.ErrUnauthenticated
		}
	})
}

type auditStubAuthorizer struct{}

func auditStubPermissions(p httpx.Principal) []string {
	if p.ActorID == auditOperatorID {
		return []string{"audit:read"}
	}
	return []string{"settings:read"}
}

func (auditStubAuthorizer) Authorize(_ context.Context, _ *http.Request, meta httpx.RouteMeta, p httpx.Principal) error {
	if meta.Permission == "" {
		return nil
	}
	for _, perm := range auditStubPermissions(p) {
		if perm == meta.Permission || perm == "*" {
			return nil
		}
	}
	return core.New(core.CodeForbidden)
}

func (auditStubAuthorizer) AccessSurface(_ context.Context, _ *http.Request, _ httpx.ScopeSelection, p httpx.Principal) (httpx.AccessSurfaceDecision, error) {
	return httpx.AccessSurfaceDecision{HasPlatformRole: true, Permissions: auditStubPermissions(p)}, nil
}

type auditPageFixture struct {
	handler http.Handler
	writer  *audit.Writer
	service *audit.Service
	signer  *audit.CursorSigner
	sink    *auditRecordingSink
}

func newAuditPageFixture(t *testing.T, opts ...server.Option) *auditPageFixture {
	t.Helper()
	st := testdb.SQLite(t).Open(t)
	writer, err := audit.NewWriter(st, audit.WriterOptions{ReplicaID: "replica-page-test"})
	if err != nil {
		t.Fatalf("audit writer: %v", err)
	}
	signer, err := audit.NewCursorSigner(nil)
	if err != nil {
		t.Fatalf("audit cursor signer: %v", err)
	}
	svc := &audit.Service{DB: st, CursorSigner: signer}
	sink := &auditRecordingSink{}
	serverOpts := []server.Option{
		server.WithAssets(testUIAssets()),
		server.WithAuditService(svc),
		server.WithGateServices(httpx.GateServices{
			Authenticator: auditStubAuth(),
			Authorizer:    auditStubAuthorizer{},
			AuditSink:     sink,
		}),
	}
	serverOpts = append(serverOpts, opts...)
	h, err := server.NewHandler(uiConfig(), slog.New(slog.NewTextHandler(io.Discard, nil)), serverOpts...)
	if err != nil {
		t.Fatalf("server.NewHandler: %v", err)
	}
	return &auditPageFixture{handler: h, writer: writer, service: svc, signer: signer, sink: sink}
}

func auditPageReq(h http.Handler, method, path, session string, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "http://example.test"+path, nil)
	if session != "" {
		req.AddCookie(&http.Cookie{Name: auditSessionKey, Value: session})
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

type auditSeedIDs struct {
	apiKeyFailed   string
	settingsUpdate string
	loginFailed    string
}

func seedAuditRows(t *testing.T, writer *audit.Writer) auditSeedIDs {
	t.Helper()
	ctx := context.Background()
	apiKeyID, err := writer.Record(ctx, audit.Entry{
		Action:     string(audit.ActionAPIKeyFailed),
		ActorType:  audit.ActorAnonymous,
		RequestID:  "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a31",
		OccurredAt: core.Millis(1798189200000), // 2026-12-25T09:00:00.000Z
		Details:    map[string]any{"reason": "invalid_api_key", "token_prefix": "cnx_12345678", "token": "cnx_" + strings.Repeat("A", 43), "password": "must-not-leak"},
	})
	if err != nil {
		t.Fatalf("seed api_key.failed: %v", err)
	}
	settingsID, err := writer.Record(ctx, audit.Entry{
		Action:       string(audit.ActionSettingsUpdated),
		ActorType:    audit.ActorUser,
		ActorID:      auditStrPtr("019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a12"),
		ResourceType: string(audit.ResourceSettings),
		ResourceID:   "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a13",
		RequestID:    "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a32",
		OccurredAt:   core.Millis(1798192800000), // 2026-12-25T10:00:00.000Z
		Details: map[string]any{
			"changed": []string{"system_name", "locale"},
			"plain":   `<script>alert(1)</script>`,
			"nested":  map[string]any{"note": "nested-value", "password": "must-not-leak"},
		},
	})
	if err != nil {
		t.Fatalf("seed settings.updated: %v", err)
	}
	loginID, err := writer.Record(ctx, audit.Entry{
		Action:     string(audit.ActionLoginFailed),
		ActorType:  audit.ActorAnonymous,
		RequestID:  "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a33",
		OccurredAt: core.Millis(1798196400000), // 2026-12-25T11:00:00.000Z
		Details:    map[string]any{"reason": "invalid_credentials", "client_ip": "203.0.113.9"},
	})
	if err != nil {
		t.Fatalf("seed auth.login.failed: %v", err)
	}
	return auditSeedIDs{apiKeyFailed: apiKeyID, settingsUpdate: settingsID, loginFailed: loginID}
}

func auditStrPtr(s string) *string { return &s }

var auditDetailHrefPattern = regexp.MustCompile(`href="(/audit-logs\?[^"]*event=[^"]+)"`)

func firstAuditDetailHref(t *testing.T, body string) string {
	t.Helper()
	m := auditDetailHrefPattern.FindStringSubmatch(body)
	if len(m) != 2 {
		t.Fatalf("no detail link found in body: %.500s", body)
	}
	return html.UnescapeString(m[1])
}

func TestAuditLogsPageMetadataMenuAndPermissionGates(t *testing.T) {
	f := newAuditPageFixture(t)
	ids := seedAuditRows(t, f.writer)

	// 路由元数据已登记且不进入公开 OpenAPI。
	srv, err := server.New(uiConfig(), slog.New(slog.NewTextHandler(io.Discard, nil)), server.WithAssets(testUIAssets()))
	if err != nil {
		t.Fatal(err)
	}
	meta, ok := srv.Registry().Lookup(server.RouteIDAuditLogsPage)
	if !ok {
		t.Fatal("page.audit_logs missing from registry")
	}
	if meta.Method != http.MethodGet || meta.Path != "/audit-logs" || meta.Surface != httpx.MetaSurfacePage ||
		meta.Auth != httpx.MetaAuthSession || meta.Permission != "audit:read" || meta.Scope != httpx.MetaScopePlatform ||
		meta.CSRF != httpx.MetaCSRFNone || meta.Elevation != httpx.MetaElevationNone ||
		len(meta.Audit) != 1 || meta.Audit[0] != httpx.AuditTokenDenial ||
		meta.RateLimit != httpx.MetaRateLimitExempt || meta.Concurrency != httpx.MetaConcurrencyNone ||
		meta.Idempotency != httpx.MetaIdempotencyNone || meta.InOpenAPI() {
		t.Fatalf("audit page metadata drifted: %+v", meta)
	}

	// 有 audit:read：页面 200、完整布局/CSP/Vary/no-store、列表与详情链接可见，导航含审计入口。
	rec := auditPageReq(f.handler, http.MethodGet, "/audit-logs", "operator", nil)
	body := rec.Body.String()
	if rec.Code != http.StatusOK {
		t.Fatalf("audit page = %d body=%.500s", rec.Code, body)
	}
	nonce := cspNonce(rec)
	if nonce == "" || !strings.Contains(rec.Header().Get("Content-Security-Policy"), "'nonce-") {
		t.Fatalf("missing nonce/CSP: %v", rec.Header())
	}
	vary := rec.Header().Get("Vary")
	for _, want := range []string{"HX-Request", "HX-Request-Type", "Accept-Language", "Cookie"} {
		if !strings.Contains(vary, want) {
			t.Fatalf("Vary missing %q: %q", want, vary)
		}
	}
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("HX-Trigger") != "" {
		t.Fatalf("bad cache/trigger headers: %v", rec.Header())
	}
	for _, want := range []string{
		"<!doctype html>", `<html lang="en"`,
		`<h1>Audit logs</h1>`,
		`id="audit-logs-content"`, `id="audit-logs-results"`, `id="audit-log-detail"`,
		`hx-get="/audit-logs"`, `hx-target="#audit-logs-results"`, `hx-swap="outerHTML"`,
		`hx-status:422="swap:outerHTML target:#audit-logs-filter-errors"`,
		`id="audit-logs-filter-errors"`,
		`<a href="/audit-logs" class="cx-nav-link cx-nav-active" aria-current="page">Audit logs</a>`,
		`<table class="cx-table">`, `<caption class="cx-caption cx-sr-only">Audit events</caption>`,
		`scope="col"`, `Occurred at (UTC)`,
		`2026-12-25T11:00:00.000Z`, `2026-12-25 11:00:00.000 UTC`,
		`auth.login.failed`, `settings.updated`, `auth.api_key.failed`,
		`<time datetime="2026-12-25T11:00:00.000Z">`,
		`/audit-logs?event=`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("audit page missing %q", want)
		}
	}
	if !strings.Contains(body, ids.settingsUpdate) || !strings.Contains(body, ids.apiKeyFailed) || !strings.Contains(body, ids.loginFailed) {
		t.Fatal("seeded audit ids missing from page")
	}
	if strings.Contains(body, "must-not-leak") || strings.Contains(body, "cnx_"+strings.Repeat("A", 43)) {
		t.Fatalf("list page leaked secret/token: %.500s", body)
	}
	for _, forbidden := range []string{`style="`, `hx-on`, `javascript:`} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("audit page contains forbidden %q", forbidden)
		}
	}

	// 访问面菜单/允许列表：operator 含 page.audit_logs，viewer 不含；API Key 主体也不含仅会话页面。
	surface := auditPageReq(f.handler, http.MethodGet, "/api/v1/access-surface", "operator", nil)
	if surface.Code != http.StatusOK {
		t.Fatalf("access-surface operator = %d body=%s", surface.Code, surface.Body.String())
	}
	var surfaceData struct {
		Allowed []string `json:"allowed"`
		Menu    []struct {
			ID         string `json:"id"`
			Method     string `json:"method"`
			Path       string `json:"path"`
			Module     string `json:"module"`
			Permission string `json:"permission"`
			Scope      string `json:"scope"`
		} `json:"menu"`
	}
	var env core.Envelope
	if err := json.Unmarshal(surface.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(env.Data, &surfaceData); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(surfaceData.Allowed, ","), server.RouteIDAuditLogsPage) {
		t.Fatalf("operator allowed missing audit page: %v", surfaceData.Allowed)
	}
	foundAuditMenu := false
	for _, item := range surfaceData.Menu {
		if item.ID == server.RouteIDAuditLogsPage {
			foundAuditMenu = true
			if item.Method != "GET" || item.Path != "/audit-logs" || item.Module != "" ||
				item.Permission != "audit:read" || item.Scope != "platform" {
				t.Fatalf("audit menu item drifted: %+v", item)
			}
		}
	}
	if !foundAuditMenu {
		t.Fatalf("operator menu missing audit page: %+v", surfaceData.Menu)
	}
	viewerSurface := auditPageReq(f.handler, http.MethodGet, "/api/v1/access-surface", "viewer", nil)
	if viewerSurface.Code != http.StatusOK {
		t.Fatalf("access-surface viewer = %d body=%s", viewerSurface.Code, viewerSurface.Body.String())
	}
	var viewerEnv core.Envelope
	if err := json.Unmarshal(viewerSurface.Body.Bytes(), &viewerEnv); err != nil {
		t.Fatal(err)
	}
	var viewerData struct {
		Allowed []string `json:"allowed"`
		Menu    []struct {
			ID string `json:"id"`
		} `json:"menu"`
	}
	if err := json.Unmarshal(viewerEnv.Data, &viewerData); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(viewerData.Allowed, ","), server.RouteIDAuditLogsPage) {
		t.Fatalf("viewer allowed includes audit page: %v", viewerData.Allowed)
	}
	for _, item := range viewerData.Menu {
		if item.ID == server.RouteIDAuditLogsPage {
			t.Fatalf("viewer menu includes audit page: %+v", viewerData.Menu)
		}
	}

	// 无 audit:read：403 HTML（不泄露原因），导航不显示审计入口，并写拒绝审计。
	denied := auditPageReq(f.handler, http.MethodGet, "/audit-logs", "viewer", nil)
	deniedBody := denied.Body.String()
	if denied.Code != http.StatusForbidden || !strings.Contains(deniedBody, "Access denied.") ||
		!strings.Contains(deniedBody, "<!doctype html>") || strings.Contains(deniedBody, `id="audit-logs-results"`) ||
		strings.Contains(deniedBody, `class="cx-nav-link" href="/audit-logs"`) || strings.Contains(deniedBody, ">Audit logs</a>") ||
		denied.Header().Get("HX-Trigger") != "" {
		t.Fatalf("viewer 403 wrong: code=%d headers=%v body=%.500s", denied.Code, denied.Header(), deniedBody)
	}
	events := f.sink.snapshot()
	foundDenial := false
	for _, ev := range events {
		if ev.RouteID == server.RouteIDAuditLogsPage && ev.Outcome == "denied" && ev.Reason == "forbidden" {
			foundDenial = true
		}
	}
	if !foundDenial {
		t.Fatalf("denial audit not recorded: %+v", events)
	}

	// 导航按访问面过滤：operator 首页侧边栏出现审计日志入口；viewer/匿名首页不出现。
	homeOp := auditPageReq(f.handler, http.MethodGet, "/", "operator", nil)
	if homeOp.Code != http.StatusOK || !strings.Contains(homeOp.Body.String(), `href="/audit-logs"`) {
		t.Fatalf("operator home nav missing audit link: code=%d", homeOp.Code)
	}
	homeViewer := auditPageReq(f.handler, http.MethodGet, "/", "viewer", nil)
	if homeViewer.Code != http.StatusOK || strings.Contains(homeViewer.Body.String(), `href="/audit-logs"`) {
		t.Fatalf("viewer home nav unexpectedly shows audit link: code=%d", homeViewer.Code)
	}
	homeAnon := auditPageReq(f.handler, http.MethodGet, "/", "", nil)
	if homeAnon.Code != http.StatusOK || strings.Contains(homeAnon.Body.String(), `href="/audit-logs"`) {
		t.Fatal("anonymous home nav unexpectedly shows audit link")
	}

	// 未认证页面 GET：303 到登录页（return_to 安全编码）；htmx 片段 401 + HX-Redirect。
	unauth := auditPageReq(f.handler, http.MethodGet, "/audit-logs", "", nil)
	if unauth.Code != http.StatusSeeOther || unauth.Header().Get("Location") != "/login?return_to=%2Faudit-logs" {
		t.Fatalf("unauthenticated page = %d Location=%q", unauth.Code, unauth.Header().Get("Location"))
	}
	unauthHtmx := auditPageReq(f.handler, http.MethodGet, "/audit-logs", "", map[string]string{
		"HX-Request": "true", "HX-Request-Type": "partial",
	})
	if unauthHtmx.Code != http.StatusUnauthorized || !strings.HasPrefix(unauthHtmx.Header().Get("HX-Redirect"), "/login?return_to=") ||
		unauthHtmx.Header().Get("WWW-Authenticate") != "" {
		t.Fatalf("unauthenticated htmx = %d headers=%v", unauthHtmx.Code, unauthHtmx.Header())
	}
}

func TestAuditLogsPageListFilterPaginationAndPartialValidation(t *testing.T) {
	f := newAuditPageFixture(t)
	ids := seedAuditRows(t, f.writer)
	htmxHeaders := map[string]string{"HX-Request": "true", "HX-Request-Type": "partial"}

	// 默认列表：按 occurred_at 降序，3 条全显示。
	rec := auditPageReq(f.handler, http.MethodGet, "/audit-logs", "operator", nil)
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, "3 events on this page") {
		t.Fatalf("default list = %d body=%.400s", rec.Code, body)
	}
	loginPos := strings.Index(body, ids.loginFailed)
	settingsPos := strings.Index(body, ids.settingsUpdate)
	apiKeyPos := strings.Index(body, ids.apiKeyFailed)
	if loginPos < 0 || settingsPos < 0 || apiKeyPos < 0 || loginPos >= settingsPos || settingsPos >= apiKeyPos {
		t.Fatalf("default order wrong: login=%d settings=%d apiKey=%d", loginPos, settingsPos, apiKeyPos)
	}

	// 过滤按 action / outcome / actor_type / occurred 范围；结果与 API ParseQuery 语义一致。
	filtered := auditPageReq(f.handler, http.MethodGet, "/audit-logs?action=auth.api_key.failed", "operator", nil)
	if filtered.Code != http.StatusOK || !strings.Contains(filtered.Body.String(), "1 event on this page") ||
		!strings.Contains(filtered.Body.String(), ids.apiKeyFailed) || strings.Contains(filtered.Body.String(), ids.loginFailed) {
		t.Fatalf("action filter wrong: code=%d body=%.500s", filtered.Code, filtered.Body.String())
	}
	empty := auditPageReq(f.handler, http.MethodGet, "/audit-logs?outcome=denied", "operator", nil)
	if empty.Code != http.StatusOK || !strings.Contains(empty.Body.String(), "No audit events found") ||
		strings.Contains(empty.Body.String(), `<table class="cx-table">`) {
		t.Fatalf("empty state wrong: code=%d body=%.500s", empty.Code, empty.Body.String())
	}
	rangeFiltered := auditPageReq(f.handler, http.MethodGet,
		"/audit-logs?occurred_from=2026-12-25T09:30:00.000Z&occurred_to=2026-12-25T10:30:00.000Z", "operator", nil)
	if rangeFiltered.Code != http.StatusOK || !strings.Contains(rangeFiltered.Body.String(), ids.settingsUpdate) ||
		strings.Contains(rangeFiltered.Body.String(), ids.loginFailed) || strings.Contains(rangeFiltered.Body.String(), ids.apiKeyFailed) {
		t.Fatalf("time range filter wrong: code=%d body=%.500s", rangeFiltered.Code, rangeFiltered.Body.String())
	}
	actorFiltered := auditPageReq(f.handler, http.MethodGet, "/audit-logs?actor_type=user&actor_id=019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a12", "operator", nil)
	if actorFiltered.Code != http.StatusOK || !strings.Contains(actorFiltered.Body.String(), ids.settingsUpdate) ||
		strings.Contains(actorFiltered.Body.String(), ids.loginFailed) {
		t.Fatalf("actor filter wrong: code=%d body=%.500s", actorFiltered.Code, actorFiltered.Body.String())
	}

	// 游标分页：limit=1 下一页；游标绑定主体/过滤/limit，篡改返回 400 校验错误态。
	page1 := auditPageReq(f.handler, http.MethodGet, "/audit-logs?limit=1", "operator", nil)
	page1Body := page1.Body.String()
	if page1.Code != http.StatusOK || !strings.Contains(page1Body, ids.loginFailed) || strings.Contains(page1Body, ids.settingsUpdate) ||
		!strings.Contains(page1Body, "1 event on this page") {
		t.Fatalf("page1 wrong: code=%d body=%.500s", page1.Code, page1Body)
	}
	nextHref := regexp.MustCompile(`href="(/audit-logs\?[^"]*cursor=[^"]+)"`).FindStringSubmatch(page1Body)
	if len(nextHref) != 2 {
		t.Fatalf("next page link missing: %.500s", page1Body)
	}
	if !strings.Contains(nextHref[1], "limit=1") || !strings.Contains(nextHref[1], "sort=-occurred_at") {
		t.Fatalf("next link lost query state: %s", nextHref[1])
	}
	page2 := auditPageReq(f.handler, http.MethodGet, html.UnescapeString(nextHref[1]), "operator", nil)
	if page2.Code != http.StatusOK || !strings.Contains(page2.Body.String(), ids.settingsUpdate) ||
		strings.Contains(page2.Body.String(), ids.loginFailed) ||
		!strings.Contains(page2.Body.String(), "Back to first page") {
		t.Fatalf("page2 wrong: code=%d body=%.500s", page2.Code, page2.Body.String())
	}
	badCursor := auditPageReq(f.handler, http.MethodGet, "/audit-logs?cursor=not-a-valid-cursor", "operator", nil)
	if badCursor.Code != http.StatusBadRequest || !strings.Contains(badCursor.Body.String(), "Invalid pagination") ||
		!strings.Contains(badCursor.Body.String(), `href="/audit-logs"`) || badCursor.Header().Get("HX-Trigger") != "" {
		t.Fatalf("invalid cursor page wrong: code=%d headers=%v body=%.500s", badCursor.Code, badCursor.Header(), badCursor.Body.String())
	}
	badCursorPartial := auditPageReq(f.handler, http.MethodGet, "/audit-logs?cursor=not-a-valid-cursor", "operator", htmxHeaders)
	if badCursorPartial.Code != http.StatusBadRequest || !strings.Contains(badCursorPartial.Body.String(), `id="audit-logs-results"`) ||
		strings.Contains(badCursorPartial.Body.String(), "<!doctype") || !strings.Contains(badCursorPartial.Body.String(), "Invalid pagination") {
		t.Fatalf("invalid cursor partial wrong: code=%d body=%.500s", badCursorPartial.Code, badCursorPartial.Body.String())
	}

	// htmx 定向筛选：只返回结果片段（稳定根 id），不包含文档壳/脚本；保留过滤后的下一页链接。
	partial := auditPageReq(f.handler, http.MethodGet, "/audit-logs?action=settings.updated", "operator", htmxHeaders)
	partialBody := partial.Body.String()
	if partial.Code != http.StatusOK ||
		!strings.HasPrefix(partialBody, `<hx-partial hx-target="#audit-logs-results" hx-swap="outerHTML">`) ||
		!strings.Contains(partialBody, `<div id="audit-logs-results"`) ||
		!strings.Contains(partialBody, `<hx-partial hx-target="#audit-logs-filter-errors" hx-swap="outerHTML">`) ||
		!strings.Contains(partialBody, `<div id="audit-logs-filter-errors"`) ||
		!strings.Contains(partialBody, ids.settingsUpdate) || strings.Contains(partialBody, "auth.api_key.failed") ||
		strings.Contains(partialBody, "<!doctype") || strings.Contains(partialBody, "<script") ||
		strings.Contains(partialBody, `id="audit-logs-filter"`) {
		t.Fatalf("partial results wrong: code=%d body=%.500s", partial.Code, partialBody)
	}
	if !strings.Contains(partial.Header().Get("Vary"), "HX-Request-Type") ||
		partial.Header().Get("Cache-Control") != "no-store" || cspNonce(partial) == "" {
		t.Fatalf("partial headers wrong: %v", partial.Header())
	}

	// 无效筛选参数：htmx 422 片段根 id 对齐 hx-status:422 目标；完整页 422 带错误汇总与 aria-invalid。
	invalidPartial := auditPageReq(f.handler, http.MethodGet, "/audit-logs?action=not.an.action", "operator", htmxHeaders)
	invalidBody := invalidPartial.Body.String()
	if invalidPartial.Code != http.StatusUnprocessableEntity || !strings.Contains(invalidBody, `id="audit-logs-filter-errors"`) ||
		!strings.Contains(invalidBody, `data-field="action"`) || !strings.Contains(invalidBody, "Action: Unsupported value.") ||
		strings.Contains(invalidBody, "<!doctype") || strings.Contains(invalidBody, "<script") ||
		invalidPartial.Header().Get("HX-Trigger") != "" || invalidPartial.Header().Get("HX-Redirect") != "" {
		t.Fatalf("invalid filter partial wrong: code=%d headers=%v body=%.500s", invalidPartial.Code, invalidPartial.Header(), invalidBody)
	}
	invalidFull := auditPageReq(f.handler, http.MethodGet, "/audit-logs?action=not.an.action&occurred_from=bad&limit=500", "operator", nil)
	invalidFullBody := invalidFull.Body.String()
	if invalidFull.Code != http.StatusUnprocessableEntity || !strings.Contains(invalidFullBody, "<!doctype html>") ||
		!strings.Contains(invalidFullBody, `id="audit-logs-filter-errors"`) ||
		!strings.Contains(invalidFullBody, `data-field="action"`) ||
		!strings.Contains(invalidFullBody, `data-field="occurred_from"`) ||
		!strings.Contains(invalidFullBody, `data-field="limit"`) ||
		!strings.Contains(invalidFullBody, `value="not.an.action"`) ||
		!strings.Contains(invalidFullBody, `aria-invalid="true"`) ||
		!strings.Contains(invalidFullBody, "Filters need attention") ||
		strings.Contains(invalidFullBody, "not.an.action</option>") == false {
		t.Fatalf("invalid filter full wrong: code=%d body=%.800s", invalidFull.Code, invalidFullBody)
	}
	unknownParam := auditPageReq(f.handler, http.MethodGet, "/audit-logs?bogus=1", "operator", htmxHeaders)
	if unknownParam.Code != http.StatusUnprocessableEntity || !strings.Contains(unknownParam.Body.String(), `data-field="bogus"`) ||
		strings.Contains(unknownParam.Body.String(), `href="#audit-logs-filter-bogus"`) ||
		!strings.Contains(unknownParam.Body.String(), "Unknown parameter") {
		t.Fatalf("unknown param fragment wrong: code=%d body=%.500s", unknownParam.Code, unknownParam.Body.String())
	}
	if !strings.Contains(invalidBody, `href="#audit-logs-filter-action"`) {
		t.Fatalf("known field error fragment missing anchor: %.500s", invalidBody)
	}
	badSort := auditPageReq(f.handler, http.MethodGet, "/audit-logs?sort=-id", "operator", htmxHeaders)
	if badSort.Code != http.StatusUnprocessableEntity || !strings.Contains(badSort.Body.String(), `data-field="sort"`) {
		t.Fatalf("bad sort wrong: code=%d body=%.400s", badSort.Code, badSort.Body.String())
	}

	// 中文 locale 文案（服务端按 Accept-Language 解析）。
	zh := auditPageReq(f.handler, http.MethodGet, "/audit-logs", "operator", map[string]string{"Accept-Language": "zh-CN"})
	if zh.Code != http.StatusOK || !strings.Contains(zh.Body.String(), `lang="zh-CN"`) ||
		!strings.Contains(zh.Body.String(), "<h1>审计日志</h1>") ||
		!strings.Contains(zh.Body.String(), "本页共 3 条事件") {
		t.Fatalf("zh-CN page wrong: code=%d body=%.500s", zh.Code, zh.Body.String())
	}
}

func TestAuditLogsPageDetailXSSAndNotFound(t *testing.T) {
	f := newAuditPageFixture(t)
	ids := seedAuditRows(t, f.writer)
	htmxHeaders := map[string]string{"HX-Request": "true", "HX-Request-Type": "partial"}

	detail := auditPageReq(f.handler, http.MethodGet, "/audit-logs?event="+ids.settingsUpdate, "operator", nil)
	detailBody := detail.Body.String()
	if detail.Code != http.StatusOK {
		t.Fatalf("detail page = %d body=%.500s", detail.Code, detailBody)
	}
	for _, want := range []string{
		`id="audit-log-detail"`, `Event details`, `Back to list`,
		`settings.updated`, `Event ID`, `Chain ID`, `Chain sequence`, `Request ID`,
		`019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a13`,
		`<time datetime="2026-12-25T10:00:00.000Z">2026-12-25 10:00:00.000 UTC</time>`,
		`Redacted details`, `[REDACTED]`,
		`&lt;script&gt;alert(1)&lt;/script&gt;`,
		`href="/audit-logs"`,
	} {
		if !strings.Contains(detailBody, want) {
			t.Fatalf("detail missing %q", want)
		}
	}
	for _, forbidden := range []string{"must-not-leak", "cnx_" + strings.Repeat("A", 43), `<script>alert(1)</script>`, `onerror=`} {
		if strings.Contains(detailBody, forbidden) {
			t.Fatalf("detail leaked/unescaped %q", forbidden)
		}
	}
	if strings.Contains(detailBody, "<script>alert") || strings.Count(detailBody, "<script") != 1 {
		t.Fatalf("detail contains unescaped script tag: %.500s", detailBody)
	}
	// 详情保留筛选参数（从列表带 event 链接进入时可回到同一过滤视图）。
	filteredDetail := auditPageReq(f.handler, http.MethodGet, "/audit-logs?action=settings.updated&event="+ids.settingsUpdate, "operator", nil)
	if filteredDetail.Code != http.StatusOK || !strings.Contains(filteredDetail.Body.String(), "1 event on this page") ||
		!strings.Contains(filteredDetail.Body.String(), `href="/audit-logs?action=settings.updated"`) {
		t.Fatalf("filtered detail wrong: code=%d body=%.500s", filteredDetail.Code, filteredDetail.Body.String())
	}
	// 列表详情链接保留当前过滤查询。
	filteredList := auditPageReq(f.handler, http.MethodGet, "/audit-logs?action=settings.updated", "operator", nil)
	href := firstAuditDetailHref(t, filteredList.Body.String())
	if !strings.Contains(href, "action=settings.updated") || !strings.Contains(href, "event="+ids.settingsUpdate) {
		t.Fatalf("detail href wrong: %s", href)
	}
	// htmx 详情片段：稳定根 id、无文档壳/脚本、无敏感信息。
	detailPartial := auditPageReq(f.handler, http.MethodGet, "/audit-logs?event="+ids.settingsUpdate, "operator", htmxHeaders)
	if detailPartial.Code != http.StatusOK || !strings.HasPrefix(detailPartial.Body.String(), `<section id="audit-log-detail"`) ||
		strings.Contains(detailPartial.Body.String(), "<!doctype") || strings.Contains(detailPartial.Body.String(), "<script") ||
		!strings.Contains(detailPartial.Body.String(), "[REDACTED]") || strings.Contains(detailPartial.Body.String(), "must-not-leak") {
		t.Fatalf("detail partial wrong: code=%d body=%.500s", detailPartial.Code, detailPartial.Body.String())
	}

	// 未知/非法 id 统一 404 防枚举：同 message、无 data、不泄露详情；htmx 返回 404 片段。
	for _, id := range []string{"019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a99", "not-a-uuid"} {
		missing := auditPageReq(f.handler, http.MethodGet, "/audit-logs?event="+id, "operator", nil)
		if missing.Code != http.StatusNotFound || !strings.Contains(missing.Body.String(), "Not found.") ||
			strings.Contains(missing.Body.String(), `id="audit-log-detail"`) ||
			strings.Contains(missing.Body.String(), "settings.updated") {
			t.Fatalf("missing detail %q wrong: code=%d body=%.400s", id, missing.Code, missing.Body.String())
		}
		missingPartial := auditPageReq(f.handler, http.MethodGet, "/audit-logs?event="+id, "operator", htmxHeaders)
		if missingPartial.Code != http.StatusNotFound || !strings.Contains(missingPartial.Body.String(), `id="error-fragment"`) ||
			strings.Contains(missingPartial.Body.String(), "<!doctype") {
			t.Fatalf("missing detail partial %q wrong: code=%d body=%.400s", id, missingPartial.Code, missingPartial.Body.String())
		}
	}
	multiEvent := auditPageReq(f.handler, http.MethodGet, "/audit-logs?event="+ids.settingsUpdate+"&event="+ids.loginFailed, "operator", nil)
	if multiEvent.Code != http.StatusNotFound {
		t.Fatalf("duplicate event param = %d, want 404", multiEvent.Code)
	}

	// 详情片段同样执行查询参数校验：未知/非法参数 422（整页与片段一致，不返回 200 详情）。
	for _, path := range []string{
		"/audit-logs?event=" + ids.settingsUpdate + "&bogus=1",
		"/audit-logs?event=" + ids.settingsUpdate + "&action=bogus",
	} {
		partial := auditPageReq(f.handler, http.MethodGet, path, "operator", htmxHeaders)
		pBody := partial.Body.String()
		if partial.Code != http.StatusUnprocessableEntity || !strings.Contains(pBody, `id="audit-logs-filter-errors"`) ||
			strings.Contains(pBody, `id="audit-log-detail"`) || strings.Contains(pBody, "<!doctype") ||
			strings.Contains(pBody, `href="#audit-logs-filter-bogus"`) {
			t.Fatalf("detail partial invalid query %q wrong: code=%d body=%.500s", path, partial.Code, pBody)
		}
		full := auditPageReq(f.handler, http.MethodGet, path, "operator", nil)
		if full.Code != http.StatusUnprocessableEntity || !strings.Contains(full.Body.String(), `id="audit-logs-filter-errors"`) ||
			strings.Contains(full.Body.String(), `id="audit-log-detail-title"`) ||
			strings.Contains(full.Body.String(), "Event details") {
			t.Fatalf("detail full invalid query %q wrong: code=%d body=%.500s", path, full.Code, full.Body.String())
		}
	}
	// 详情片段 + 格式非法游标：按优先级 400 invalid cursor，不返回详情。
	badCursorDetail := auditPageReq(f.handler, http.MethodGet,
		"/audit-logs?event="+ids.settingsUpdate+"&cursor=not-valid!", "operator", htmxHeaders)
	if badCursorDetail.Code != http.StatusBadRequest || !strings.Contains(badCursorDetail.Body.String(), `id="audit-logs-results"`) ||
		!strings.Contains(badCursorDetail.Body.String(), "Invalid pagination") ||
		strings.Contains(badCursorDetail.Body.String(), `id="audit-log-detail"`) ||
		strings.Contains(badCursorDetail.Body.String(), "<!doctype") {
		t.Fatalf("detail partial invalid cursor wrong: code=%d body=%.500s", badCursorDetail.Code, badCursorDetail.Body.String())
	}
}

func auditNextHref(t *testing.T, body string) string {
	t.Helper()
	m := regexp.MustCompile(`href="(/audit-logs\?[^"]*cursor=[^"]+)"`).FindStringSubmatch(body)
	if len(m) != 2 {
		t.Fatalf("next page link missing: %.500s", body)
	}
	return html.UnescapeString(m[1])
}

func auditCursorFromHref(t *testing.T, href string) string {
	t.Helper()
	m := regexp.MustCompile(`[?&]cursor=([^&]+)`).FindStringSubmatch(href)
	if len(m) != 2 {
		t.Fatalf("cursor missing in href %q", href)
	}
	return m[1]
}

func tamperAuditCursor(cursor string) string {
	b := []byte(cursor)
	mid := len(b) / 2
	if b[mid] == 'A' {
		b[mid] = 'B'
	} else {
		b[mid] = 'A'
	}
	return string(b)
}

func TestAuditLogsPageInvalidCursorFromServiceAndPriority(t *testing.T) {
	f := newAuditPageFixture(t)
	ids := seedAuditRows(t, f.writer)
	htmxHeaders := map[string]string{"HX-Request": "true", "HX-Request-Type": "partial"}

	// 真实下一页游标：篡改签名（保持 base64url 格式合法）由 svc.List 返回 INVALID_CURSOR -> 400。
	page1 := auditPageReq(f.handler, http.MethodGet, "/audit-logs?limit=1", "operator", nil)
	if page1.Code != http.StatusOK {
		t.Fatalf("page1 = %d body=%.400s", page1.Code, page1.Body.String())
	}
	nextPath := auditNextHref(t, page1.Body.String())
	origCursor := auditCursorFromHref(t, nextPath)
	tamperedPath := strings.Replace(nextPath, "cursor="+origCursor, "cursor="+tamperAuditCursor(origCursor), 1)
	if tamperedPath == nextPath {
		t.Fatal("cursor tamper did not change request")
	}
	tampered := auditPageReq(f.handler, http.MethodGet, tamperedPath, "operator", nil)
	tamperedBody := tampered.Body.String()
	if tampered.Code != http.StatusBadRequest || !strings.Contains(tamperedBody, "Invalid pagination") ||
		strings.Contains(tamperedBody, "Unable to load audit logs") ||
		strings.Contains(tamperedBody, "cursor=") ||
		!strings.Contains(tamperedBody, `href="/audit-logs?limit=1&amp;sort=-occurred_at"`) ||
		tampered.Header().Get("HX-Trigger") != "" {
		t.Fatalf("tampered cursor full page wrong: code=%d headers=%v invalid=%v unable=%v cursor=%v reset=%v body=%.1600s",
			tampered.Code, tampered.Header(), strings.Contains(tamperedBody, "Invalid pagination"),
			strings.Contains(tamperedBody, "Unable to load audit logs"), strings.Contains(tamperedBody, "cursor="),
			strings.Contains(tamperedBody, `href="/audit-logs?limit=1&amp;sort=-occurred_at"`), tamperedBody)
	}
	tamperedPartial := auditPageReq(f.handler, http.MethodGet, tamperedPath, "operator", htmxHeaders)
	if tamperedPartial.Code != http.StatusBadRequest ||
		!strings.HasPrefix(tamperedPartial.Body.String(), `<div id="audit-logs-results"`) ||
		!strings.Contains(tamperedPartial.Body.String(), "Invalid pagination") ||
		strings.Contains(tamperedPartial.Body.String(), "Unable to load audit logs") ||
		strings.Contains(tamperedPartial.Body.String(), "cursor=") ||
		strings.Contains(tamperedPartial.Body.String(), "<!doctype") {
		t.Fatalf("tampered cursor partial wrong: code=%d body=%.700s", tamperedPartial.Code, tamperedPartial.Body.String())
	}
	// 详情片段同样复用 Service.List 校验游标：篡改游标 -> 400 且不返回详情。
	tamperedDetail := auditPageReq(f.handler, http.MethodGet, tamperedPath+"&event="+ids.settingsUpdate, "operator", htmxHeaders)
	if tamperedDetail.Code != http.StatusBadRequest ||
		!strings.HasPrefix(tamperedDetail.Body.String(), `<div id="audit-logs-results"`) ||
		!strings.Contains(tamperedDetail.Body.String(), "Invalid pagination") ||
		strings.Contains(tamperedDetail.Body.String(), `id="audit-log-detail"`) ||
		strings.Contains(tamperedDetail.Body.String(), "Event details") ||
		strings.Contains(tamperedDetail.Body.String(), "cursor=") ||
		strings.Contains(tamperedDetail.Body.String(), "<!doctype") {
		t.Fatalf("tampered cursor detail partial wrong: code=%d body=%.700s", tamperedDetail.Code, tamperedDetail.Body.String())
	}

	// 绑定不匹配（换过滤条件复用同一游标）同样 400 invalid cursor，重置链接保留新过滤且去掉 cursor。
	mismatchPath := nextPath + "&action=auth.login.failed"
	mismatch := auditPageReq(f.handler, http.MethodGet, mismatchPath, "operator", nil)
	mismatchBody := mismatch.Body.String()
	if mismatch.Code != http.StatusBadRequest || !strings.Contains(mismatchBody, "Invalid pagination") ||
		strings.Contains(mismatchBody, "Unable to load audit logs") ||
		strings.Contains(mismatchBody, "cursor=") ||
		!strings.Contains(mismatchBody, `href="/audit-logs?action=auth.login.failed&amp;limit=1&amp;sort=-occurred_at"`) {
		t.Fatalf("binding mismatch wrong: code=%d body=%.700s", mismatch.Code, mismatchBody)
	}
	mismatchDetail := auditPageReq(f.handler, http.MethodGet, mismatchPath+"&event="+ids.settingsUpdate, "operator", htmxHeaders)
	if mismatchDetail.Code != http.StatusBadRequest ||
		!strings.HasPrefix(mismatchDetail.Body.String(), `<div id="audit-logs-results"`) ||
		!strings.Contains(mismatchDetail.Body.String(), "Invalid pagination") ||
		strings.Contains(mismatchDetail.Body.String(), `id="audit-log-detail"`) ||
		strings.Contains(mismatchDetail.Body.String(), "cursor=") {
		t.Fatalf("binding mismatch detail partial wrong: code=%d body=%.700s", mismatchDetail.Code, mismatchDetail.Body.String())
	}

	// 过期游标：固定服务/验签时钟签发下一页游标后推进超过 TTL -> 400 invalid cursor。
	base := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	f.service.Now = func() core.Millis { return core.MillisFromTime(base) }
	f.signer.NowFunc = func() time.Time { return base }
	expPage1 := auditPageReq(f.handler, http.MethodGet, "/audit-logs?limit=1", "operator", nil)
	if expPage1.Code != http.StatusOK {
		t.Fatalf("expiry page1 = %d body=%.400s", expPage1.Code, expPage1.Body.String())
	}
	expNextPath := auditNextHref(t, expPage1.Body.String())
	// 有效游标 + 详情片段：校验通过后返回 200 详情；未知 id 保持 404。
	validDetail := auditPageReq(f.handler, http.MethodGet, expNextPath+"&event="+ids.settingsUpdate, "operator", htmxHeaders)
	if validDetail.Code != http.StatusOK || !strings.HasPrefix(validDetail.Body.String(), `<section id="audit-log-detail"`) ||
		!strings.Contains(validDetail.Body.String(), "settings.updated") ||
		strings.Contains(validDetail.Body.String(), "<!doctype") {
		t.Fatalf("valid cursor detail partial wrong: code=%d body=%.700s", validDetail.Code, validDetail.Body.String())
	}
	missingDetail := auditPageReq(f.handler, http.MethodGet, expNextPath+"&event=019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a99", "operator", htmxHeaders)
	if missingDetail.Code != http.StatusNotFound || !strings.Contains(missingDetail.Body.String(), `id="error-fragment"`) ||
		strings.Contains(missingDetail.Body.String(), `id="audit-log-detail"`) {
		t.Fatalf("valid cursor missing detail partial wrong: code=%d body=%.500s", missingDetail.Code, missingDetail.Body.String())
	}
	f.signer.NowFunc = func() time.Time { return base.Add(16 * time.Minute) } // > DefaultCursorTTL 15m
	expired := auditPageReq(f.handler, http.MethodGet, expNextPath, "operator", nil)
	expiredBody := expired.Body.String()
	if expired.Code != http.StatusBadRequest || !strings.Contains(expiredBody, "Invalid pagination") ||
		strings.Contains(expiredBody, "Unable to load audit logs") ||
		strings.Contains(expiredBody, "cursor=") ||
		!strings.Contains(expiredBody, `href="/audit-logs?limit=1&amp;sort=-occurred_at"`) {
		t.Fatalf("expired cursor wrong: code=%d body=%.700s", expired.Code, expiredBody)
	}
	expiredDetail := auditPageReq(f.handler, http.MethodGet, expNextPath+"&event="+ids.settingsUpdate, "operator", htmxHeaders)
	if expiredDetail.Code != http.StatusBadRequest ||
		!strings.HasPrefix(expiredDetail.Body.String(), `<div id="audit-logs-results"`) ||
		!strings.Contains(expiredDetail.Body.String(), "Invalid pagination") ||
		strings.Contains(expiredDetail.Body.String(), `id="audit-log-detail"`) ||
		strings.Contains(expiredDetail.Body.String(), "cursor=") {
		t.Fatalf("expired cursor detail partial wrong: code=%d body=%.700s", expiredDetail.Code, expiredDetail.Body.String())
	}

	// 错误优先级与 API 对齐：格式非法游标 + 字段错误 -> 400 invalid cursor（非 422）。
	for _, path := range []string{
		"/audit-logs?action=bogus&cursor=not-valid!",
		"/audit-logs?bogus=1&cursor=not-valid!",
	} {
		priorityFull := auditPageReq(f.handler, http.MethodGet, path, "operator", nil)
		pBody := priorityFull.Body.String()
		if priorityFull.Code != http.StatusBadRequest || !strings.Contains(pBody, "Invalid pagination") ||
			!strings.Contains(pBody, `href="/audit-logs"`) ||
			strings.Contains(pBody, `data-field="action"`) || strings.Contains(pBody, `data-field="bogus"`) ||
			strings.Contains(pBody, "cursor=") {
			t.Fatalf("priority full %q wrong: code=%d body=%.700s", path, priorityFull.Code, pBody)
		}
		priorityPartial := auditPageReq(f.handler, http.MethodGet, path, "operator", htmxHeaders)
		ppBody := priorityPartial.Body.String()
		if priorityPartial.Code != http.StatusBadRequest || !strings.HasPrefix(ppBody, `<div id="audit-logs-results"`) ||
			!strings.Contains(ppBody, "Invalid pagination") ||
			strings.Contains(ppBody, `data-field="action"`) || strings.Contains(ppBody, `data-field="bogus"`) ||
			strings.Contains(ppBody, "cursor=") || strings.Contains(ppBody, "<!doctype") {
			t.Fatalf("priority partial %q wrong: code=%d body=%.700s", path, priorityPartial.Code, ppBody)
		}
	}
}

type unsanitizedAuditService struct {
	detail audit.LogDTO
}

func (s unsanitizedAuditService) List(context.Context, audit.QueryFilter, httpx.Principal) (audit.ListData, *core.Error) {
	return audit.ListData{Items: []audit.LogDTO{s.detail}, Pagination: core.NewCursorPagination(50, "")}, nil
}
func (s unsanitizedAuditService) Get(context.Context, string) (audit.LogDTO, *core.Error) {
	return s.detail, nil
}
func (s unsanitizedAuditService) Actions() audit.ActionsData { return audit.ActionsData{} }
func (s unsanitizedAuditService) ResourceTypes() audit.ResourceTypesData {
	return audit.ResourceTypesData{}
}
func (s unsanitizedAuditService) Export(context.Context, audit.QueryFilter, string) (audit.ExportResult, *core.Error) {
	return audit.ExportResult{}, nil
}

func TestAuditLogsPageDoubleRedactsDetailsAndFailsClosedWithoutService(t *testing.T) {
	// 自定义 service 返回未清洗 details 时，页面展示前仍按服务同源脱敏并 HTML 转义。
	rawDetail := audit.LogDTO{
		ID: "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a90", ChainID: "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a91",
		ChainSeq: 7, PrevHash: strings.Repeat("a", 64), RowHash: strings.Repeat("b", 64),
		OccurredAt: 1798192800000, CreatedAt: 1798192800001,
		Action: "settings.updated", Severity: "warning", Outcome: "success",
		ActorType: "user", ActorID: auditStrPtr(auditOperatorID),
		ResourceType: "settings", ResourceID: "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a13",
		RequestID: "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a92",
		Details: map[string]any{
			"password": "plain-password", "token": "cnx_" + strings.Repeat("Z", 43),
			"note": `<img src=x onerror=alert(1)>`, "count": float64(2),
			"nested": map[string]any{"secret": "plain-secret", "ok": true},
		},
	}
	stub := unsanitizedAuditService{detail: rawDetail}
	h, err := server.NewHandler(uiConfig(), slog.New(slog.NewTextHandler(io.Discard, nil)),
		server.WithAssets(testUIAssets()),
		server.WithAuditService(stub),
		server.WithGateServices(httpx.GateServices{
			Authenticator: auditStubAuth(), Authorizer: auditStubAuthorizer{},
		}))
	if err != nil {
		t.Fatal(err)
	}
	rec := auditPageReq(h, http.MethodGet, "/audit-logs?event="+rawDetail.ID, "operator", nil)
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, "[REDACTED]") ||
		strings.Contains(body, "plain-password") || strings.Contains(body, "plain-secret") ||
		strings.Contains(body, "cnx_"+strings.Repeat("Z", 43)) ||
		!strings.Contains(body, "&lt;img src=x onerror=alert(1)&gt;") || strings.Contains(body, "<img src=x") {
		t.Fatalf("double redaction/escaping failed: code=%d body=%.1200s", rec.Code, body)
	}

	// 未注入审计查询服务：页面与片段均 fail-closed 503 错误态（非 500、不泄露内部）。
	hNil, err := server.NewHandler(uiConfig(), slog.New(slog.NewTextHandler(io.Discard, nil)),
		server.WithAssets(testUIAssets()),
		server.WithGateServices(httpx.GateServices{
			Authenticator: auditStubAuth(), Authorizer: auditStubAuthorizer{},
		}))
	if err != nil {
		t.Fatal(err)
	}
	noSvc := auditPageReq(hNil, http.MethodGet, "/audit-logs", "operator", nil)
	if noSvc.Code != http.StatusServiceUnavailable || !strings.Contains(noSvc.Body.String(), "Unable to load audit logs") ||
		!strings.Contains(noSvc.Body.String(), "<!doctype html>") || noSvc.Header().Get("HX-Trigger") != "" {
		t.Fatalf("no service page wrong: code=%d body=%.500s", noSvc.Code, noSvc.Body.String())
	}
	noSvcPartial := auditPageReq(hNil, http.MethodGet, "/audit-logs", "operator", map[string]string{
		"HX-Request": "true", "HX-Request-Type": "partial",
	})
	if noSvcPartial.Code != http.StatusServiceUnavailable || !strings.HasPrefix(noSvcPartial.Body.String(), `<div id="audit-logs-results"`) ||
		strings.Contains(noSvcPartial.Body.String(), "<!doctype") {
		t.Fatalf("no service partial wrong: code=%d body=%.500s", noSvcPartial.Code, noSvcPartial.Body.String())
	}
	noSvcDetail := auditPageReq(hNil, http.MethodGet, "/audit-logs?event="+"019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a99", "operator", nil)
	if noSvcDetail.Code != http.StatusServiceUnavailable {
		t.Fatalf("no service detail = %d, want 503", noSvcDetail.Code)
	}
}

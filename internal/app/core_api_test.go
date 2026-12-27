package app_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/imleafz/containix/internal/contract"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/server"
)

func (s *runningAdminAuditApp) doWithHeaders(method, path, body string, session *identity.Session, csrf string, headers map[string]string) (*http.Response, string) {
	s.t.Helper()
	req, err := http.NewRequest(method, s.base+path, strings.NewReader(body))
	if err != nil {
		s.t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if csrf != "" {
		req.Header.Set(identity.CSRFHeaderName, csrf)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if method != http.MethodGet && req.Header.Get("Origin") == "" {
		req.Header.Set("Origin", s.base)
	}
	if session != nil {
		req.AddCookie(&http.Cookie{Name: identity.SessionCookieName, Value: session.Token})
		req.AddCookie(&http.Cookie{Name: identity.CSRFCookieName, Value: identity.SessionCSRFToken(session.Token)})
	}
	resp, err := s.client.Do(req)
	if err != nil {
		s.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		s.t.Fatal(err)
	}
	return resp, string(raw)
}

// TestAppCoreAPIWiresAuditServiceAndSharedSettingsPages 验证生产组合根 app.NewWithStore
// 为 AUD-01 JSON API 与 /audit-logs 页面注入同一 internal/audit.Service，并验证设置页面
// 与 JSON API 共用 settings.Service（API 更新后页面与审计查询立即反映）。
func TestAppCoreAPIWiresAuditServiceAndSharedSettingsPages(t *testing.T) {
	s := startAdminAuditApp(t)
	_, session := s.registerAndLogin("core-app@example.com", adminUsersTestPassword, "App Admin")
	csrf := identity.SessionCSRFToken(session.Token)

	reg := httpx.NewRegistry(httpx.RegistryOptions{})
	if err := server.RegisterAPIRoutes(reg); err != nil {
		t.Fatalf("RegisterAPIRoutes: %v", err)
	}
	doc, err := contract.DocumentOf(reg.Snapshot())
	if err != nil {
		t.Fatalf("contract.DocumentOf: %v", err)
	}
	validateAPI := func(method, path string, resp *http.Response, body string) {
		t.Helper()
		cleanPath, _, _ := strings.Cut(path, "?")
		if err := doc.ValidateResponse(contract.ResponseInput{
			Method: method, Path: cleanPath, Status: resp.StatusCode,
			ContentType: resp.Header.Get("Content-Type"),
			Body:        []byte(body), Headers: resp.Header,
		}); err != nil {
			t.Fatalf("%s %s -> %d violates OpenAPI contract: %v body=%s", method, path, resp.StatusCode, err, body)
		}
	}

	// 1. 设置 JSON API 更新成功并返回新 ETag。
	getResp, getBody := s.doWithHeaders(http.MethodGet, "/api/v1/settings", "", &session, "", nil)
	if getResp.StatusCode != http.StatusOK || getResp.Header.Get("ETag") == "" {
		t.Fatalf("GET /settings = %d etag=%q body=%s", getResp.StatusCode, getResp.Header.Get("ETag"), getBody)
	}
	validateAPI(http.MethodGet, "/api/v1/settings", getResp, getBody)
	initialETag := getResp.Header.Get("ETag")
	patchResp, patchBody := s.doWithHeaders(http.MethodPatch, "/api/v1/settings",
		`{"system_name":"App Shared Settings"}`, &session, csrf, map[string]string{"If-Match": initialETag})
	if patchResp.StatusCode != http.StatusOK {
		t.Fatalf("PATCH /settings = %d body=%s", patchResp.StatusCode, patchBody)
	}
	validateAPI(http.MethodPatch, "/api/v1/settings", patchResp, patchBody)
	if patchResp.Header.Get("ETag") == "" || patchResp.Header.Get("ETag") == initialETag {
		t.Fatalf("PATCH /settings ETag = %q initial=%q", patchResp.Header.Get("ETag"), initialETag)
	}

	// 2. 设置页面与 JSON API 共用同一 settings.Service：页面渲染 API 刚写入的系统名。
	pageResp, pageBody := s.doWithHeaders(http.MethodGet, "/admin/settings", "", &session, "", nil)
	if pageResp.StatusCode != http.StatusOK || !strings.Contains(pageBody, "App Shared Settings") {
		t.Fatalf("GET /admin/settings = %d missing API-updated value: %s", pageResp.StatusCode, pageBody)
	}

	// 3. 审计查询 JSON API 经组合根真实注入 internal/audit.Service（不再 500/503）。
	auditResp, auditBody := s.doWithHeaders(http.MethodGet, "/api/v1/audit?action=settings.updated&limit=1", "", &session, "", nil)
	if auditResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/audit = %d body=%s", auditResp.StatusCode, auditBody)
	}
	validateAPI(http.MethodGet, "/api/v1/audit?action=settings.updated&limit=1", auditResp, auditBody)
	if !strings.Contains(auditBody, `"action":"settings.updated"`) {
		t.Fatalf("GET /api/v1/audit missing settings.updated: %s", auditBody)
	}
	if strings.Contains(auditBody, "App Shared Settings") {
		t.Fatalf("audit response leaked settings field value: %s", auditBody)
	}

	// 4. 游标分页在组合根下可签发并复用：第一页 limit=1 取 next_cursor，第二页 200。
	firstResp, firstBody := s.doWithHeaders(http.MethodGet, "/api/v1/audit?limit=1", "", &session, "", nil)
	if firstResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/audit first page = %d body=%s", firstResp.StatusCode, firstBody)
	}
	validateAPI(http.MethodGet, "/api/v1/audit?limit=1", firstResp, firstBody)
	var firstEnv core.Envelope
	if err := json.Unmarshal([]byte(firstBody), &firstEnv); err != nil {
		t.Fatalf("decode first audit envelope: %v", err)
	}
	var firstPage struct {
		Items      []json.RawMessage     `json:"items"`
		Pagination core.CursorPagination `json:"pagination"`
	}
	if err := json.Unmarshal(firstEnv.Data, &firstPage); err != nil || len(firstPage.Items) != 1 ||
		firstPage.Pagination.NextCursor == nil || *firstPage.Pagination.NextCursor == "" {
		t.Fatalf("first audit page = %s err=%v", firstEnv.Data, err)
	}
	secondPath := "/api/v1/audit?limit=1&cursor=" + url.QueryEscape(*firstPage.Pagination.NextCursor)
	secondResp, secondBody := s.doWithHeaders(http.MethodGet, secondPath, "", &session, "", nil)
	if secondResp.StatusCode != http.StatusOK {
		t.Fatalf("GET audit second page = %d body=%s", secondResp.StatusCode, secondBody)
	}
	validateAPI(http.MethodGet, secondPath, secondResp, secondBody)

	// 5. /audit-logs 页面复用同一 audit.Service，可查询到 API 写入触发的 settings.updated。
	auditPageResp, auditPageBody := s.doWithHeaders(http.MethodGet, "/audit-logs?action=settings.updated", "", &session, "", nil)
	if auditPageResp.StatusCode != http.StatusOK || !strings.Contains(auditPageBody, "settings.updated") {
		t.Fatalf("GET /audit-logs = %d body=%s", auditPageResp.StatusCode, auditPageBody)
	}
}

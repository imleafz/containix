package app_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/imleafz/containix/internal/identity"
)

func doSettingsPatch(s *runningAdminAuditApp, body string, session *identity.Session, csrf, ifMatch string) (*http.Response, string) {
	s.t.Helper()
	req, err := http.NewRequest(http.MethodPatch, s.base+"/api/v1/settings", strings.NewReader(body))
	if err != nil {
		s.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", s.base)
	if csrf != "" {
		req.Header.Set(identity.CSRFHeaderName, csrf)
	}
	if ifMatch != "" {
		req.Header.Set("If-Match", ifMatch)
	}
	if session != nil {
		req.AddCookie(&http.Cookie{Name: identity.SessionCookieName, Value: session.Token})
		req.AddCookie(&http.Cookie{Name: identity.CSRFCookieName, Value: identity.SessionCSRFToken(session.Token)})
	}
	resp, err := s.client.Do(req)
	if err != nil {
		s.t.Fatalf("PATCH /api/v1/settings: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		s.t.Fatal(err)
	}
	return resp, string(raw)
}

func TestAppWithStorePersistsSettingsSuccessAuditAndDeniedTruth(t *testing.T) {
	s := startAdminAuditApp(t)
	admin, adminSession := s.registerAndLogin("settings-root@example.com", adminUsersTestPassword, "Admin")
	adminCSRF := identity.SessionCSRFToken(adminSession.Token)

	// 成功变更：settings.updated 与业务更新同事务落库，details 仅字段路径/版本，不含值。
	resp, body := doSettingsPatch(s, `{"system_name":"Renamed SecretValue"}`, &adminSession, adminCSRF, `"1"`)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("ETag") != `"2"` {
		t.Fatalf("admin patch settings = %d ETag=%q body=%s", resp.StatusCode, resp.Header.Get("ETag"), body)
	}
	if n := s.queryInt("SELECT COUNT(*) FROM audit_logs WHERE action = ? AND actor_id = ? AND actor_type = 'user' AND outcome = 'success' AND resource_type = 'settings' AND resource_id = '1'",
		"settings.updated", admin.ID); n != 1 {
		t.Fatalf("settings.updated audit rows = %d, want 1", n)
	}
	if n := s.queryInt("SELECT COUNT(*) FROM audit_logs WHERE action = 'settings.update'"); n != 0 {
		t.Fatalf("legacy settings.update action rows = %d, want 0", n)
	}
	details := s.queryString("SELECT details FROM audit_logs WHERE action = 'settings.updated' AND actor_id = ? ORDER BY chain_seq DESC LIMIT 1", admin.ID)
	if !strings.Contains(details, "system_name") || !strings.Contains(details, `"version":2`) {
		t.Fatalf("settings.updated details missing changes/version: %s", details)
	}
	if strings.Contains(details, "Renamed SecretValue") {
		t.Fatalf("settings.updated details leaked field value: %s", details)
	}
	if got := s.queryString("SELECT document FROM system_settings WHERE id = 1"); !strings.Contains(got, "Renamed SecretValue") {
		t.Fatalf("settings update not persisted: %s", got)
	}

	// 创建普通用户并登录：无权 PATCH /api/v1/settings 403，写拒绝审计且无成功/业务副作用。
	resp, body = s.do(http.MethodPost, "/api/v1/users",
		`{"email":"settings-normal@example.com","password":"`+adminUsersTestPassword+`","display_name":"Normal"}`,
		&adminSession, adminCSRF, "")
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create normal user = %d body=%s", resp.StatusCode, body)
	}
	normalLogin, appErr := s.a.Identity().Login(context.Background(), "settings-normal@example.com", adminUsersTestPassword)
	if appErr != nil || normalLogin.Session == nil {
		t.Fatalf("normal login: %+v err=%v", normalLogin, appErr)
	}
	normalSession := *normalLogin.Session
	normalCSRF := identity.SessionCSRFToken(normalSession.Token)
	beforeUpdated := s.queryInt("SELECT COUNT(*) FROM audit_logs WHERE action = 'settings.updated'")
	beforeDenied := s.queryInt("SELECT COUNT(*) FROM audit_logs WHERE action = 'authorization.denied' AND actor_id = ?", normalLogin.User.ID)

	resp, body = doSettingsPatch(s, `{"system_name":"Hacked SecretValue"}`, &normalSession, normalCSRF, `"2"`)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, `"FORBIDDEN"`) {
		t.Fatalf("normal patch settings = %d body=%s", resp.StatusCode, body)
	}
	if got := s.queryInt("SELECT COUNT(*) FROM audit_logs WHERE action = 'settings.updated'"); got != beforeUpdated {
		t.Fatalf("unauthorized patch wrote settings.updated: before=%d after=%d", beforeUpdated, got)
	}
	if got := s.queryInt("SELECT COUNT(*) FROM audit_logs WHERE action = 'authorization.denied' AND actor_id = ?", normalLogin.User.ID); got != beforeDenied+1 {
		t.Fatalf("denied patch audit rows = %d, want %d", got, beforeDenied+1)
	}
	deniedDetails := s.queryString("SELECT details FROM audit_logs WHERE action = 'authorization.denied' AND actor_id = ? ORDER BY chain_seq DESC LIMIT 1", normalLogin.User.ID)
	if !strings.Contains(deniedDetails, `"route_id":"api.settings.update"`) || strings.Contains(deniedDetails, "Hacked") {
		t.Fatalf("denied patch details = %s", deniedDetails)
	}
	if got := s.queryString("SELECT document FROM system_settings WHERE id = 1"); !strings.Contains(got, "Renamed SecretValue") || strings.Contains(got, "Hacked") {
		t.Fatalf("unauthorized patch mutated settings: %s", got)
	}

	// 未认证请求 401，不写审计（缺失凭据不写逐次审计），无 settings.updated。
	beforeTotal := s.queryInt("SELECT COUNT(*) FROM audit_logs")
	resp, body = doSettingsPatch(s, `{"system_name":"Anonymous"}`, nil, "", `"2"`)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated patch settings = %d body=%s", resp.StatusCode, body)
	}
	if got := s.queryInt("SELECT COUNT(*) FROM audit_logs"); got != beforeTotal {
		t.Fatalf("unauthenticated request wrote audit rows: before=%d after=%d", beforeTotal, got)
	}

	// 审计记录 details 不包含任何请求体或秘密值。
	var rawDetails []string
	st := s.st
	rows, err := st.Query(context.Background(), "SELECT details FROM audit_logs WHERE action IN ('settings.updated','authorization.denied')")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			t.Fatal(err)
		}
		rawDetails = append(rawDetails, d)
	}
	for _, d := range rawDetails {
		var parsed map[string]any
		if err := json.Unmarshal([]byte(d), &parsed); err != nil {
			t.Fatalf("invalid audit details JSON %q: %v", d, err)
		}
		if strings.Contains(d, adminUsersTestPassword) || strings.Contains(d, "Hacked SecretValue") {
			t.Fatalf("audit details leaked secret/value: %s", d)
		}
	}
}

func TestAppWithStoreSettingsAuditFailureRollsBack(t *testing.T) {
	s := startAdminAuditApp(t)
	_, adminSession := s.registerAndLogin("settings-fail-root@example.com", adminUsersTestPassword, "Admin")
	adminCSRF := identity.SessionCSRFToken(adminSession.Token)
	ctx := context.Background()

	// 真实组合根：SQLite trigger 使 audit_logs 插入失败，settings PATCH 必须失败回滚，
	// 不留下 system_settings 行、版本变化或缺失的审计成功事件，错误响应不泄露审计细节。
	if _, err := s.st.Exec(ctx, `CREATE TRIGGER fail_audit_insert BEFORE INSERT ON audit_logs BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END`); err != nil {
		t.Fatalf("create audit failure trigger: %v", err)
	}
	resp, body := doSettingsPatch(s, `{"system_name":"Must Roll Back"}`, &adminSession, adminCSRF, `"1"`)
	if resp.StatusCode != http.StatusInternalServerError || !strings.Contains(body, `"INTERNAL_ERROR"`) {
		t.Fatalf("settings audit failure = %d body=%s, want 500 INTERNAL_ERROR", resp.StatusCode, body)
	}
	if strings.Contains(body, "audit unavailable") || strings.Contains(body, "audit_logs") {
		t.Fatalf("settings audit failure leaked internal audit detail: %s", body)
	}
	if _, err := s.st.Exec(ctx, `DROP TRIGGER fail_audit_insert`); err != nil {
		t.Fatalf("drop audit failure trigger: %v", err)
	}
	if n := s.queryInt("SELECT COUNT(*) FROM system_settings"); n != 0 {
		t.Fatalf("settings row persisted despite audit failure: %d", n)
	}
	if n := s.queryInt("SELECT COUNT(*) FROM audit_logs WHERE action = 'settings.updated'"); n != 0 {
		t.Fatalf("settings.updated row exists despite audit failure: %d", n)
	}
	// 读路径回到默认文档（version=1, system_name=Containix），随后成功更新仍可正常落库审计。
	resp, body = s.do(http.MethodGet, "/api/v1/settings", "", &adminSession, "", "")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"version":1`) || !strings.Contains(body, `"system_name":"Containix"`) {
		t.Fatalf("settings after rollback = %d body=%s", resp.StatusCode, body)
	}
	resp, body = doSettingsPatch(s, `{"system_name":"Recovered"}`, &adminSession, adminCSRF, `"1"`)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("ETag") != `"2"` {
		t.Fatalf("settings after trigger removal = %d ETag=%q body=%s", resp.StatusCode, resp.Header.Get("ETag"), body)
	}
	if n := s.queryInt("SELECT COUNT(*) FROM audit_logs WHERE action = 'settings.updated' AND outcome = 'success'"); n != 1 {
		t.Fatalf("settings.updated rows after recovery = %d, want 1", n)
	}
}

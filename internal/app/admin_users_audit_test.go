package app_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/imleafz/containix/internal/app"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/server"
	"github.com/imleafz/containix/internal/store"
)

const adminUsersTestPassword = "correct horse battery staple"

type runningAdminAuditApp struct {
	t      *testing.T
	a      *app.App
	st     *store.Store
	base   string
	client *http.Client
}

func startAdminAuditApp(t *testing.T, extra ...server.Option) *runningAdminAuditApp {
	t.Helper()
	cfg, _ := sqliteAppConfig(t, nil)
	st := openAppStore(t, cfg)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	opts := append(appTestOptions(), extra...)
	a, err := app.NewWithStore(cfg, log, st, opts...)
	if err != nil {
		_ = st.Close()
		_ = cfg.Close()
		t.Fatalf("NewWithStore: %v", err)
	}
	if err := a.Start(); err != nil {
		_ = st.Close()
		_ = cfg.Close()
		t.Fatalf("Start: %v", err)
	}
	runCtx, cancel := context.WithCancel(context.Background())
	waitCh := make(chan error, 1)
	go func() { waitCh <- a.Wait(runCtx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-waitCh:
			if err != nil {
				t.Errorf("app wait: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("app did not shut down in time")
		}
	})
	return &runningAdminAuditApp{
		t: t, a: a, st: a.Store(), base: "http://" + a.Addr(),
		client: &http.Client{Timeout: 5 * time.Second},
	}
}

func (s *runningAdminAuditApp) registerAndLogin(email, password, displayName string) (identity.User, identity.Session) {
	s.t.Helper()
	reg, appErr := s.a.Identity().Register(context.Background(), identity.RegisterInput{
		Email: email, Password: password, DisplayName: displayName,
	})
	if appErr != nil {
		s.t.Fatalf("Register(%s): %v", email, appErr)
	}
	login, appErr := s.a.Identity().Login(context.Background(), email, password)
	if appErr != nil || login.Session == nil {
		s.t.Fatalf("Login(%s): %+v err=%v", email, login, appErr)
	}
	return reg.User, *login.Session
}

func (s *runningAdminAuditApp) do(method, path, body string, session *identity.Session, csrfHeader, origin string) (*http.Response, string) {
	s.t.Helper()
	req, err := http.NewRequest(method, s.base+path, strings.NewReader(body))
	if err != nil {
		s.t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if csrfHeader != "" {
		req.Header.Set(identity.CSRFHeaderName, csrfHeader)
	}
	if origin == "" {
		origin = s.base
	}
	req.Header.Set("Origin", origin)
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

func (s *runningAdminAuditApp) queryInt(query string, args ...any) int64 {
	s.t.Helper()
	var n int64
	if err := s.st.QueryRow(context.Background(), query, args...).Scan(&n); err != nil {
		s.t.Fatalf("queryInt(%q): %v", query, err)
	}
	return n
}

func (s *runningAdminAuditApp) queryString(query string, args ...any) string {
	s.t.Helper()
	var v string
	if err := s.st.QueryRow(context.Background(), query, args...).Scan(&v); err != nil {
		s.t.Fatalf("queryString(%q): %v", query, err)
	}
	return v
}

func TestAppWithStorePersistsAdminUserAndGatewayDenialAudits(t *testing.T) {
	s := startAdminAuditApp(t)
	admin, adminSession := s.registerAndLogin("audit-root@example.com", adminUsersTestPassword, "Admin")
	adminCSRF := identity.SessionCSRFToken(adminSession.Token)

	// 管理员创建用户成功：同事务审计 user.created 持久化。
	resp, body := s.do(http.MethodPost, "/api/v1/users",
		`{"email":"normal@example.com","password":"`+adminUsersTestPassword+`","display_name":"Normal"}`,
		&adminSession, adminCSRF, "")
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create user = %d body=%s", resp.StatusCode, body)
	}
	var created identity.AdminUserDetail
	var env coreEnvelopeForTest
	if err := json.Unmarshal([]byte(body), &env); err != nil {
		t.Fatalf("decode envelope: %v", err)
	}
	if err := json.Unmarshal(env.Data, &created); err != nil || created.ID == "" {
		t.Fatalf("decode created user: %v data=%s", err, env.Data)
	}
	if n := s.queryInt("SELECT COUNT(*) FROM audit_logs WHERE action = ? AND resource_id = ? AND actor_id = ?",
		identity.AuditActionUserCreated, created.ID, admin.ID); n != 1 {
		t.Fatalf("user.created audit rows = %d, want 1", n)
	}

	// 普通用户（无平台角色）GET /api/v1/users：网关 Authorizer 拒绝 403，
	// 网关拒绝审计 authorization.denied 落库（actor/route/operation/reason 正确）。
	normalLogin, appErr := s.a.Identity().Login(context.Background(), "normal@example.com", adminUsersTestPassword)
	if appErr != nil || normalLogin.Session == nil {
		t.Fatalf("normal login: %+v err=%v", normalLogin, appErr)
	}
	normalSession := *normalLogin.Session
	resp, body = s.do(http.MethodGet, "/api/v1/users", "", &normalSession, "", "")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("normal user list = %d body=%s", resp.StatusCode, body)
	}
	if n := s.queryInt("SELECT COUNT(*) FROM audit_logs WHERE action = 'authorization.denied' AND actor_id = ? AND actor_type = 'user' AND outcome = 'denied'",
		created.ID); n != 1 {
		t.Fatalf("gateway authorization.denied rows = %d, want 1", n)
	}
	var (
		resourceType, resourceID, detailsRaw, requestID string
		recordedActorType                               string
	)
	if err := s.st.QueryRow(context.Background(),
		"SELECT actor_type, resource_type, resource_id, details, request_id FROM audit_logs WHERE action = 'authorization.denied' AND actor_id = ? ORDER BY chain_seq DESC LIMIT 1",
		created.ID).Scan(&recordedActorType, &resourceType, &resourceID, &detailsRaw, &requestID); err != nil {
		t.Fatalf("query denial audit: %v", err)
	}
	if recordedActorType != "user" || resourceType != "" || resourceID != "" || requestID == "" {
		t.Fatalf("denial audit row = actor_type:%s resource_type:%q resource_id:%q request_id:%q",
			recordedActorType, resourceType, resourceID, requestID)
	}
	var details map[string]any
	if err := json.Unmarshal([]byte(detailsRaw), &details); err != nil {
		t.Fatalf("decode denial details: %v raw=%s", err, detailsRaw)
	}
	if details["route_id"] != "api.users.list" || details["operation_id"] != "listUsers" || details["reason"] != "forbidden" {
		t.Fatalf("denial details = %+v", details)
	}

	// CSRF 缺失与 Origin 不匹配拒绝同样落库 auth.csrf.failed（不执行业务逻辑）。
	resp, body = s.do(http.MethodPost, "/api/v1/users",
		`{"email":"csrf@example.com","password":"`+adminUsersTestPassword+`"}`, &adminSession, "", "")
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, `"CSRF_FAILED"`) {
		t.Fatalf("csrf missing = %d body=%s", resp.StatusCode, body)
	}
	if n := s.queryInt("SELECT COUNT(*) FROM audit_logs WHERE action = 'auth.csrf.failed' AND actor_id = ? AND outcome = 'denied'", admin.ID); n != 1 {
		t.Fatalf("csrf missing audit rows = %d, want 1", n)
	}
	if got := s.queryString("SELECT details FROM audit_logs WHERE action = 'auth.csrf.failed' AND actor_id = ? ORDER BY chain_seq DESC LIMIT 1", admin.ID); !strings.Contains(got, `"reason":"csrf_invalid"`) {
		t.Fatalf("csrf missing details = %s", got)
	}
	resp, body = s.do(http.MethodPost, "/api/v1/users",
		`{"email":"origin@example.com","password":"`+adminUsersTestPassword+`"}`, &adminSession, adminCSRF, "http://evil.example.com")
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, `"CSRF_FAILED"`) {
		t.Fatalf("origin mismatch = %d body=%s", resp.StatusCode, body)
	}
	if n := s.queryInt("SELECT COUNT(*) FROM audit_logs WHERE action = 'auth.csrf.failed' AND actor_id = ? AND outcome = 'denied'", admin.ID); n != 2 {
		t.Fatalf("csrf/origin audit rows = %d, want 2", n)
	}
	if got := s.queryString("SELECT details FROM audit_logs WHERE action = 'auth.csrf.failed' AND actor_id = ? ORDER BY chain_seq DESC LIMIT 1", admin.ID); !strings.Contains(got, `"reason":"origin_mismatch"`) {
		t.Fatalf("origin mismatch details = %s", got)
	}
	if n := s.queryInt("SELECT COUNT(*) FROM users WHERE email IN ('csrf@example.com','origin@example.com')"); n != 0 {
		t.Fatalf("denied requests created users: %d", n)
	}
}

// coreEnvelopeForTest 是测试用最小响应外壳结构。
type coreEnvelopeForTest struct {
	Success bool            `json:"success"`
	Code    string          `json:"code"`
	Data    json.RawMessage `json:"data"`
}

func TestAppWithStoreGatewayAuditWriteFailureFailsClosed(t *testing.T) {
	s := startAdminAuditApp(t)
	// 关闭底层 Store 后，网关认证失败尝试落库审计将失败（audit.Sink implements
	// ErrorAuditSink），必须 fail-closed 返回 503 而非 401。
	if err := s.st.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}
	req, err := http.NewRequest(http.MethodGet, s.base+"/api/v1/users", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", s.base)
	req.AddCookie(&http.Cookie{Name: identity.SessionCookieName, Value: "cnxs_" + strings.Repeat("A", 43)})
	resp, err := s.client.Do(req)
	if err != nil {
		t.Fatalf("GET /api/v1/users: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(raw), `"SERVICE_UNAVAILABLE"`) {
		t.Fatalf("audit failure response = %d body=%s, want 503 SERVICE_UNAVAILABLE", resp.StatusCode, raw)
	}
}

type recordingAuditSink struct {
	mu     sync.Mutex
	events []httpx.AuditEvent
}

func (s *recordingAuditSink) Record(_ context.Context, ev httpx.AuditEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, ev)
}

func (s *recordingAuditSink) snapshot() []httpx.AuditEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]httpx.AuditEvent(nil), s.events...)
}

func TestAppWithStorePreservesExplicitGatewayAuditSink(t *testing.T) {
	custom := &recordingAuditSink{}
	s := startAdminAuditApp(t, server.WithGateServices(httpx.GateServices{AuditSink: custom}))
	_, adminSession := s.registerAndLogin("explicit-root@example.com", adminUsersTestPassword, "Admin")
	adminCSRF := identity.SessionCSRFToken(adminSession.Token)
	resp, body := s.do(http.MethodPost, "/api/v1/users",
		`{"email":"explicit-normal@example.com","password":"`+adminUsersTestPassword+`"}`, &adminSession, adminCSRF, "")
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create normal = %d body=%s", resp.StatusCode, body)
	}
	var env coreEnvelopeForTest
	if err := json.Unmarshal([]byte(body), &env); err != nil {
		t.Fatalf("decode envelope: %v", err)
	}
	var normal identity.AdminUserDetail
	if err := json.Unmarshal(env.Data, &normal); err != nil || normal.ID == "" {
		t.Fatalf("decode normal: %v data=%s", err, env.Data)
	}
	normalLogin, appErr := s.a.Identity().Login(context.Background(), "explicit-normal@example.com", adminUsersTestPassword)
	if appErr != nil || normalLogin.Session == nil {
		t.Fatalf("normal login: %+v err=%v", normalLogin, appErr)
	}
	normalSession := *normalLogin.Session
	resp, body = s.do(http.MethodGet, "/api/v1/users", "", &normalSession, "", "")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("normal user list = %d body=%s", resp.StatusCode, body)
	}
	events := custom.snapshot()
	found := false
	for _, ev := range events {
		if ev.Outcome == "denied" && ev.RouteID == "api.users.list" && ev.Principal.ActorID == normal.ID {
			found = true
		}
	}
	if !found {
		t.Fatalf("explicit gateway AuditSink did not receive denial: %+v", events)
	}
	if n := s.queryInt("SELECT COUNT(*) FROM audit_logs WHERE action = 'authorization.denied' AND actor_id = ?", normal.ID); n != 0 {
		t.Fatalf("explicit AuditSink was overridden; persisted denial rows = %d", n)
	}
}

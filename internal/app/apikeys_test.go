package app_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/imleafz/containix/internal/app"
	"github.com/imleafz/containix/internal/identity"
)

func TestAppWithStoreWiresAPIKeyLifecycleAuthAndAudit(t *testing.T) {
	cfg, _ := sqliteAppConfig(t, nil)
	st := openAppStore(t, cfg)
	buf := &syncBuffer{}
	log := app.NewLogger(buf, cfg.LogLevel, cfg.Role)
	a, err := app.NewWithStore(cfg, log, st, appTestOptions()...)
	if err != nil {
		_ = st.Close()
		_ = cfg.Close()
		t.Fatalf("NewWithStore: %v", err)
	}
	ctx := context.Background()
	reg, appErr := a.Identity().Register(ctx, identity.RegisterInput{
		Email: "apikey@app.example.com", Password: "correct horse battery staple", DisplayName: "API Key Admin",
	})
	if appErr != nil {
		_ = st.Close()
		_ = cfg.Close()
		t.Fatalf("Register: %v", appErr)
	}
	login, appErr := a.Identity().Login(ctx, "apikey@app.example.com", "correct horse battery staple")
	if appErr != nil || login.Session == nil {
		_ = st.Close()
		_ = cfg.Close()
		t.Fatalf("Login: (%+v,%v)", login, appErr)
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

	base := "http://" + a.Addr()
	client := &http.Client{Timeout: 5 * time.Second}
	sessionToken := login.Session.Token
	csrfToken := identity.SessionCSRFToken(sessionToken)
	do := func(method, path, body, bearer string, withSession bool) (*http.Response, string) {
		t.Helper()
		req, err := http.NewRequest(method, base+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if withSession {
			req.AddCookie(&http.Cookie{Name: identity.SessionCookieName, Value: sessionToken})
			req.AddCookie(&http.Cookie{Name: identity.CSRFCookieName, Value: csrfToken})
			if method != http.MethodGet {
				req.Header.Set(identity.CSRFHeaderName, csrfToken)
			}
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		raw, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp, string(raw)
	}

	// 组合根创建 API Key：201 + no-store + 仅本次明文 token。
	resp, body := do(http.MethodPost, "/api/v1/apikeys", `{"name":"app-key","permissions":["settings:read","settings:update"]}`, "", true)
	if resp.StatusCode != http.StatusCreated || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("create api key = %d headers=%v body=%s", resp.StatusCode, resp.Header, body)
	}
	var envelope struct {
		Success bool            `json:"success"`
		Data    json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal([]byte(body), &envelope); err != nil || !envelope.Success {
		t.Fatalf("create envelope = %s err=%v", body, err)
	}
	var created identity.APIKeyCreated
	if err := json.Unmarshal(envelope.Data, &created); err != nil {
		t.Fatalf("create data: %v", err)
	}
	if len(created.Token) != 47 || created.TokenPrefix != created.Token[:12] {
		t.Fatalf("created = %+v", created)
	}
	// 使用创建的 API Key 访问 settings（管理员 * ∩ settings:read）。
	resp, body = do(http.MethodGet, "/api/v1/settings", "", created.Token, false)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("settings with api key = %d body=%s", resp.StatusCode, body)
	}
	// 成功变更路由（PATCH settings）以 API Key 认证：settings.updated 审计记录 actor_type=api_key。
	req, err := http.NewRequest(http.MethodPatch, base+"/api/v1/settings", strings.NewReader(`{"system_name":"API Key Updated"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+created.Token)
	req.Header.Set("If-Match", `"1"`)
	patchResp, err := client.Do(req)
	if err != nil {
		t.Fatalf("PATCH settings: %v", err)
	}
	patchBody, _ := io.ReadAll(patchResp.Body)
	_ = patchResp.Body.Close()
	if patchResp.StatusCode != http.StatusOK {
		t.Fatalf("PATCH settings with api key = %d body=%s", patchResp.StatusCode, patchBody)
	}
	// 吊销后立即失效并返回 401 + WWW-Authenticate；随后失败认证写审计。
	resp, body = do(http.MethodDelete, "/api/v1/apikeys/"+created.ID, "", "", true)
	if resp.StatusCode != http.StatusNoContent || body != "" {
		t.Fatalf("revoke = %d body=%q", resp.StatusCode, body)
	}
	resp, body = do(http.MethodGet, "/api/v1/settings", "", created.Token, false)
	if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("WWW-Authenticate") != `Bearer realm="containix"` {
		t.Fatalf("revoked key settings = %d headers=%v body=%s", resp.StatusCode, resp.Header, body)
	}
	// 格式合法未知 token 两次失败 -> 两次 auth.api_key.failed；畸形不写。
	rawUnknown := make([]byte, 32)
	for i := range rawUnknown {
		rawUnknown[i] = byte(0x40 + i)
	}
	unknown := "cnx_" + base64.RawURLEncoding.EncodeToString(rawUnknown)
	for i := 0; i < 2; i++ {
		resp, _ = do(http.MethodGet, "/api/v1/settings", "", unknown, false)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unknown attempt %d = %d", i, resp.StatusCode)
		}
	}
	resp, _ = do(http.MethodGet, "/api/v1/settings", "", "cnx_short", false)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("malformed = %d", resp.StatusCode)
	}

	// 查询落库审计行：生命周期 actor=user + resource api_key；失败认证 anonymous + 空资源字符串；
	// details 含 token_prefix/reason，绝不含明文 token/hash/触发写入死锁。
	type row struct {
		action, actorType, resourceType string
		actorID, resourceID             *string
		details                         string
		chainSeq                        int64
	}
	queryRows := func(action string) []row {
		t.Helper()
		rows, err := st.Query(ctx,
			`SELECT action, actor_type, actor_id, resource_type, resource_id, details, chain_seq
			 FROM audit_logs WHERE action = ? ORDER BY chain_seq`, action)
		if err != nil {
			t.Fatalf("query audit %s: %v", action, err)
		}
		defer func() { _ = rows.Close() }()
		var out []row
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.action, &r.actorType, &r.actorID, &r.resourceType, &r.resourceID, &r.details, &r.chainSeq); err != nil {
				t.Fatal(err)
			}
			out = append(out, r)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		sort.Slice(out, func(i, j int) bool { return out[i].chainSeq < out[j].chainSeq })
		return out
	}
	createdRows := queryRows("auth.api_key.created")
	if len(createdRows) != 1 || createdRows[0].actorType != "user" || createdRows[0].resourceType != "api_key" ||
		createdRows[0].actorID == nil || *createdRows[0].actorID != reg.User.ID || createdRows[0].resourceID == nil ||
		*createdRows[0].resourceID != created.ID || createdRows[0].details == "" {
		t.Fatalf("created audit rows = %+v", createdRows)
	}
	revokedRows := queryRows("auth.api_key.revoked")
	if len(revokedRows) != 1 || revokedRows[0].actorType != "user" || revokedRows[0].resourceType != "api_key" ||
		revokedRows[0].resourceID == nil || *revokedRows[0].resourceID != created.ID {
		t.Fatalf("revoked audit rows = %+v", revokedRows)
	}
	failedRows := queryRows("auth.api_key.failed")
	// 1 次吊销后失败 + 2 次未知 token 失败 = 3 条；畸形请求不写。
	if len(failedRows) != 3 {
		t.Fatalf("failed audit rows = %d, want 3 (%+v)", len(failedRows), failedRows)
	}
	for _, r := range failedRows {
		if r.actorType != "anonymous" || r.actorID != nil || r.resourceType != "" || r.resourceID == nil || *r.resourceID != "" {
			t.Fatalf("failed audit row fields = %+v", r)
		}
		var details map[string]any
		if err := json.Unmarshal([]byte(r.details), &details); err != nil {
			t.Fatal(err)
		}
		if details["reason"] != "invalid_api_key" || len(details["token_prefix"].(string)) != 12 {
			t.Fatalf("failed audit details = %s", r.details)
		}
		for _, secret := range []string{created.Token, unknown, identity.HashToken(created.Token), identity.HashToken(unknown)} {
			if strings.Contains(r.details, secret) {
				t.Fatalf("failed audit leaked secret in details: %s", r.details)
			}
		}
	}
	settingsRows := queryRows("settings.updated")
	if len(settingsRows) != 1 || settingsRows[0].actorType != "api_key" || settingsRows[0].actorID == nil ||
		*settingsRows[0].actorID != created.ID || settingsRows[0].resourceType != "settings" {
		t.Fatalf("settings.updated audit row = %+v", settingsRows)
	}
	for _, r := range append(createdRows, revokedRows...) {
		for _, secret := range []string{created.Token, identity.HashToken(created.Token)} {
			if strings.Contains(r.details, secret) {
				t.Fatalf("lifecycle audit leaked secret: %s", r.details)
			}
		}
	}
	logs := buf.String()
	for _, secret := range []string{created.Token, sessionToken, csrfToken, "correct horse battery staple"} {
		if strings.Contains(logs, secret) {
			t.Fatalf("application logs leaked secret %q: %s", secret, logs)
		}
	}
}

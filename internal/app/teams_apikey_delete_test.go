package app_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/imleafz/containix/internal/authzadmin"
	"github.com/imleafz/containix/internal/identity"
)

func TestTeamDeletionRevokesTeamAPIKeyEndToEnd(t *testing.T) {
	s := startAdminAuditApp(t)
	admin, session := s.registerAndLogin("team-delete-key@example.com", adminUsersTestPassword, "Team Delete Admin")
	csrf := identity.SessionCSRFToken(session.Token)

	// 1. 创建团队并把管理员加为 owner（团队通道 membership:manage）。
	createTeamBody := fmt.Sprintf(`{"name":"Team Key Delete %d","description":"delete flow"}`, time.Now().UnixNano())
	resp, body := s.do(http.MethodPost, "/api/v1/teams", createTeamBody, &session, csrf, "")
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create team = %d body=%s", resp.StatusCode, body)
	}
	var env coreEnvelopeForTest
	if err := json.Unmarshal([]byte(body), &env); err != nil {
		t.Fatalf("decode team envelope: %v body=%s", err, body)
	}
	var team authzadmin.TeamDetail
	if err := json.Unmarshal(env.Data, &team); err != nil || team.ID == "" {
		t.Fatalf("decode team: %v data=%s", err, env.Data)
	}
	teamID := team.ID
	resp, body = s.do(http.MethodPost, "/api/v1/teams/"+teamID+"/members",
		fmt.Sprintf(`{"user_id":%q,"role":"owner"}`, admin.ID), &session, csrf, "")
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("add owner = %d body=%s", resp.StatusCode, body)
	}

	// 2. 用用户会话创建两把团队 API Key（明文仅返回一次）。
	createdKeys := make([]identity.APIKeyCreated, 0, 2)
	for i := 0; i < 2; i++ {
		resp, body = s.do(http.MethodPost, "/api/v1/apikeys",
			fmt.Sprintf(`{"name":"team-key-%d","scope":"team","team_id":%q,"permissions":["team:read"]}`, i, teamID),
			&session, csrf, "")
		if resp.StatusCode != http.StatusCreated || resp.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("create team api key %d = %d headers=%v body=%s", i, resp.StatusCode, resp.Header, body)
		}
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			t.Fatalf("decode api key envelope: %v body=%s", err, body)
		}
		var created identity.APIKeyCreated
		if err := json.Unmarshal(env.Data, &created); err != nil || created.ID == "" || len(created.Token) != 47 ||
			created.TeamID == nil || *created.TeamID != teamID {
			t.Fatalf("decode created key %d: %+v data=%s err=%v", i, created, env.Data, err)
		}
		createdKeys = append(createdKeys, created)
	}
	doBearer := func(method, path, token string) (*http.Response, string) {
		t.Helper()
		req, err := http.NewRequest(method, s.base+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := s.client.Do(req)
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
	// 删除前团队密钥可读取团队详情（真实 API Key 认证 + 团队通道授权）。
	for _, key := range createdKeys {
		resp, body = doBearer(http.MethodGet, "/api/v1/teams/"+teamID, key.Token)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("team key before deletion = %d body=%s", resp.StatusCode, body)
		}
	}

	// 3. 注入 audit_logs 写入失败：删除团队必须 503 且整体回滚（团队/密钥/审计均未变）。
	if _, err := s.st.Exec(context.Background(), `CREATE TRIGGER containix_fail_team_delete_audit
		BEFORE INSERT ON audit_logs BEGIN SELECT RAISE(ABORT, 'injected team delete audit failure'); END`); err != nil {
		t.Fatalf("create fail trigger: %v", err)
	}
	resp, body = s.do(http.MethodDelete, "/api/v1/teams/"+teamID, "", &session, csrf, "")
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("delete team with failing audit = %d body=%s, want 503", resp.StatusCode, body)
	}
	if got := s.queryInt("SELECT COUNT(*) FROM teams WHERE id = ? AND deleted_at IS NULL", teamID); got != 1 {
		t.Fatalf("team was not rolled back after failed audit: active=%d", got)
	}
	for _, key := range createdKeys {
		if got := s.queryInt("SELECT COUNT(*) FROM api_keys WHERE id = ? AND revoked_at IS NULL", key.ID); got != 1 {
			t.Fatalf("team key %s was not rolled back after failed audit: active=%d", key.ID, got)
		}
		if got := s.queryInt("SELECT COUNT(*) FROM audit_logs WHERE action = ? AND resource_id = ?",
			identity.AuditActionAPIKeyBatchRevoked, key.ID); got != 0 {
			t.Fatalf("failed team delete wrote batch_revoked audit rows = %d", got)
		}
	}
	if _, err := s.st.Exec(context.Background(), `DROP TRIGGER containix_fail_team_delete_audit`); err != nil {
		t.Fatalf("drop fail trigger: %v", err)
	}

	// 4. 正常删除团队：204；同事务吊销团队密钥、保留历史行、恰好一条 batch_revoked 审计。
	resp, body = s.do(http.MethodDelete, "/api/v1/teams/"+teamID, "", &session, csrf, "")
	if resp.StatusCode != http.StatusNoContent || body != "" {
		t.Fatalf("delete team = %d body=%q", resp.StatusCode, body)
	}
	if got := s.queryInt("SELECT COUNT(*) FROM teams WHERE id = ? AND deleted_at IS NOT NULL", teamID); got != 1 {
		t.Fatalf("team not soft-deleted: %d", got)
	}
	for _, key := range createdKeys {
		if got := s.queryInt("SELECT COUNT(*) FROM api_keys WHERE id = ? AND revoked_at IS NOT NULL AND revoked_reason = 'team_deleted'",
			key.ID); got != 1 {
			t.Fatalf("team key %s not revoked with team_deleted history: %d", key.ID, got)
		}
	}
	if got := s.queryInt("SELECT COUNT(*) FROM audit_logs WHERE action = 'team.deleted' AND resource_id = ?", teamID); got != 1 {
		t.Fatalf("team.deleted audit rows = %d, want 1", got)
	}

	// 5. 旧 token 请求必须 401（认证立即失效且不泄露团队状态）。
	for _, key := range createdKeys {
		resp, body = doBearer(http.MethodGet, "/api/v1/teams/"+teamID, key.Token)
		if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("WWW-Authenticate") != `Bearer realm="containix"` {
			t.Fatalf("old team token after delete = %d headers=%v body=%s", resp.StatusCode, resp.Header, body)
		}
	}

	// 6. 审计行数量与 actor/resource 正确，恰好一次且无明文/哈希泄露。
	type batchRow struct {
		actorType, resourceType, details string
		actorID, resourceID, teamID      string
	}
	rows, err := s.st.Query(context.Background(),
		`SELECT actor_type, COALESCE(actor_id, ''), resource_type, COALESCE(resource_id, ''), COALESCE(team_id, ''), details
		 FROM audit_logs WHERE action = ?`, identity.AuditActionAPIKeyBatchRevoked)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var batch []batchRow
	for rows.Next() {
		var r batchRow
		if err := rows.Scan(&r.actorType, &r.actorID, &r.resourceType, &r.resourceID, &r.teamID, &r.details); err != nil {
			t.Fatal(err)
		}
		batch = append(batch, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(batch) != len(createdKeys) {
		t.Fatalf("batch_revoked audit rows = %d, want exactly %d: %+v", len(batch), len(createdKeys), batch)
	}
	byKey := make(map[string]identity.APIKeyCreated, len(createdKeys))
	for _, key := range createdKeys {
		byKey[key.ID] = key
	}
	seenRows := map[string]bool{}
	for _, r := range batch {
		key, ok := byKey[r.resourceID]
		if !ok || seenRows[r.resourceID] {
			t.Fatalf("unexpected or duplicate batch_revoked audit row = %+v", r)
		}
		seenRows[r.resourceID] = true
		if r.actorType != "user" || r.actorID != admin.ID || r.resourceType != "api_key" || r.teamID != teamID {
			t.Fatalf("batch_revoked audit row = %+v", r)
		}
		var details map[string]any
		if err := json.Unmarshal([]byte(r.details), &details); err != nil {
			t.Fatalf("batch_revoked details = %s err=%v", r.details, err)
		}
		if details["team_id"] != teamID || details["revoked_reason"] != "team_deleted" ||
			details["scope"] != "team" || details["batch_size"] != float64(len(createdKeys)) ||
			details["token_prefix"] != key.TokenPrefix {
			t.Fatalf("batch_revoked details = %s", r.details)
		}
		for _, secret := range []string{key.Token, identity.HashToken(key.Token)} {
			if strings.Contains(r.details, secret) {
				t.Fatalf("batch_revoked audit leaked secret: %s", r.details)
			}
		}
	}
	// 删除团队后 API Key 认证失败审计（匿名、无目标资源、仅前缀）不应带出完整 token。
	failedRows, err := s.st.Query(context.Background(),
		`SELECT details FROM audit_logs WHERE action = 'auth.api_key.failed'`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = failedRows.Close() }()
	for failedRows.Next() {
		var raw string
		if err := failedRows.Scan(&raw); err != nil {
			t.Fatal(err)
		}
		for _, key := range createdKeys {
			if strings.Contains(raw, key.Token) || strings.Contains(raw, identity.HashToken(key.Token)) {
				t.Fatalf("auth failure audit leaked removed key secret: %s", raw)
			}
		}
	}
}

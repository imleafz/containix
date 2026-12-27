package app_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/imleafz/containix/internal/authz"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/identity"
)

func TestAppWithStoreAPIKeyAuditFailClosedHTTP(t *testing.T) {
	s := startAdminAuditApp(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	admin, session := s.registerAndLogin("apikey-audit-fail@example.com", adminUsersTestPassword, "API Key Admin")
	csrf := identity.SessionCSRFToken(session.Token)

	const (
		teamID = "019bf3d0-7c8a-7b2e-9a41-000000000301"
		roleID = "019bf3d0-7c8a-7b2e-9a41-000000000302"
	)
	now := s.queryInt("SELECT CAST(strftime('%s','now') AS INTEGER) * 1000")
	// 直接通过 SQLite 辅助字段准备团队与 team_owner 角色/成员关系（路由测试不覆盖团队创建 API）。
	if _, err := s.st.Exec(ctx,
		"INSERT INTO teams (id, name, description, created_at, updated_at) VALUES (?, ?, '', ?, ?)",
		teamID, "audit-team", now, now); err != nil {
		t.Fatalf("insert team: %v", err)
	}
	teamPerms, err := authz.ExpandTemplate(authz.TemplateTeamOwner)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.st.Exec(ctx,
		`INSERT INTO roles (id, team_id, template_key, name, description, is_builtin, created_at, updated_at)
		 VALUES (?, ?, 'team_owner', 'team_owner', '', 1, ?, ?)`, roleID, teamID, now, now); err != nil {
		t.Fatalf("insert team role: %v", err)
	}
	for _, perm := range teamPerms {
		if _, err := s.st.Exec(ctx, "INSERT INTO role_permissions (role_id, permission) VALUES (?, ?)", roleID, perm); err != nil {
			t.Fatalf("insert role permission: %v", err)
		}
	}
	if _, err := s.st.Exec(ctx,
		"INSERT INTO user_roles (user_id, role_id, assigned_by, created_at) VALUES (?, ?, NULL, ?)",
		admin.ID, roleID, now); err != nil {
		t.Fatalf("insert user role: %v", err)
	}
	if _, err := s.st.Exec(ctx,
		`INSERT INTO team_members (team_id, user_id, role, source, identity_provider_id, created_at, updated_at)
		 VALUES (?, ?, 'owner', 'manual', NULL, ?, ?)`, teamID, admin.ID, now, now); err != nil {
		t.Fatalf("insert team member: %v", err)
	}

	decodeCreated := func(body string) identity.APIKeyCreated {
		t.Helper()
		var env coreEnvelopeForTest
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			t.Fatalf("decode envelope: %v body=%s", err, body)
		}
		var created identity.APIKeyCreated
		if err := json.Unmarshal(env.Data, &created); err != nil {
			t.Fatalf("decode created key: %v data=%s", err, env.Data)
		}
		return created
	}

	// 触发器安装前创建个人/团队密钥各一把，验证正常路径落库。
	resp, body := s.do(http.MethodPost, "/api/v1/apikeys", `{"name":"personal-before"}`, &session, csrf, "")
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create personal before trigger = %d body=%s", resp.StatusCode, body)
	}
	personal := decodeCreated(body)
	resp, body = s.do(http.MethodPost, "/api/v1/apikeys",
		`{"name":"team-before","scope":"team","team_id":"`+teamID+`","permissions":["container:read"]}`,
		&session, csrf, "")
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create team before trigger = %d body=%s", resp.StatusCode, body)
	}
	teamKey := decodeCreated(body)
	if got := s.queryInt("SELECT COUNT(*) FROM audit_logs WHERE action = ?", identity.AuditActionAPIKeyCreated); got != 2 {
		t.Fatalf("created audit rows before trigger = %d, want 2", got)
	}
	keysBefore := s.queryInt("SELECT COUNT(*) FROM api_keys")

	// SQLite BEFORE INSERT ON audit_logs 触发器注入审计失败。
	if _, err := s.st.Exec(ctx, `CREATE TRIGGER containix_fail_audit_insert BEFORE INSERT ON audit_logs
		BEGIN SELECT RAISE(ABORT, 'injected audit failure'); END`); err != nil {
		t.Fatalf("create fail trigger: %v", err)
	}

	// POST 创建：503、密钥行回滚不创建、响应不返回 token、无审计行。
	resp, body = s.do(http.MethodPost, "/api/v1/apikeys", `{"name":"must-rollback"}`, &session, csrf, "")
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("create with failing audit = %d body=%s, want 503", resp.StatusCode, body)
	}
	if strings.Contains(body, `"token"`) || strings.Contains(body, `"token_prefix"`) {
		t.Fatalf("failed create response leaked key material: %s", body)
	}
	if got := s.queryInt("SELECT COUNT(*) FROM api_keys"); got != keysBefore {
		t.Fatalf("api_keys count after failed HTTP create = %d, want %d", got, keysBefore)
	}
	if got := s.queryInt("SELECT COUNT(*) FROM audit_logs WHERE action = ?", identity.AuditActionAPIKeyCreated); got != 2 {
		t.Fatalf("created audit rows after failed HTTP create = %d, want 2", got)
	}

	// DELETE 吊销：503、revoked_at 保持 NULL、无吊销审计。
	resp, body = s.do(http.MethodDelete, "/api/v1/apikeys/"+personal.ID, "", &session, csrf, "")
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("revoke with failing audit = %d body=%s, want 503", resp.StatusCode, body)
	}
	if got := s.queryInt("SELECT COUNT(*) FROM api_keys WHERE id = ? AND revoked_at IS NULL", personal.ID); got != 1 {
		t.Fatal("failed HTTP revoke mutated personal key")
	}
	if got := s.queryInt("SELECT COUNT(*) FROM audit_logs WHERE action = ?", identity.AuditActionAPIKeyRevoked); got != 0 {
		t.Fatalf("revoked audit rows after failed HTTP revoke = %d, want 0", got)
	}

	// 团队批量吊销：503、密钥保持活跃、无 batch_revoked 审计。
	count, appErr := s.a.Identity().RevokeTeamKeys(ctx, admin.ID, teamID)
	if appErr == nil || appErr.Code != core.CodeServiceUnavailable || count != 0 {
		t.Fatalf("team revoke with failing audit = (%d,%+v), want (0,503)", count, appErr)
	}
	if got := s.queryInt("SELECT COUNT(*) FROM api_keys WHERE id = ? AND revoked_at IS NULL", teamKey.ID); got != 1 {
		t.Fatal("failed team revoke mutated team key")
	}
	if got := s.queryInt("SELECT COUNT(*) FROM audit_logs WHERE action = ?", identity.AuditActionAPIKeyBatchRevoked); got != 0 {
		t.Fatalf("batch revoked audit rows after failed team revoke = %d, want 0", got)
	}

	// 移除触发器后：正常路径 201/204，同事务审计落库且无重复。
	if _, err := s.st.Exec(ctx, `DROP TRIGGER containix_fail_audit_insert`); err != nil {
		t.Fatalf("drop fail trigger: %v", err)
	}
	resp, body = s.do(http.MethodPost, "/api/v1/apikeys", `{"name":"after-trigger"}`, &session, csrf, "")
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create after dropping trigger = %d body=%s", resp.StatusCode, body)
	}
	afterKey := decodeCreated(body)
	if got := s.queryInt("SELECT COUNT(*) FROM audit_logs WHERE action = ? AND resource_id = ?",
		identity.AuditActionAPIKeyCreated, afterKey.ID); got != 1 {
		t.Fatalf("created audit rows for new key = %d, want 1", got)
	}
	resp, body = s.do(http.MethodDelete, "/api/v1/apikeys/"+afterKey.ID, "", &session, csrf, "")
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("revoke after dropping trigger = %d body=%s", resp.StatusCode, body)
	}
	if got := s.queryInt("SELECT COUNT(*) FROM audit_logs WHERE action = ? AND resource_id = ?",
		identity.AuditActionAPIKeyRevoked, afterKey.ID); got != 1 {
		t.Fatalf("revoked audit rows for key = %d, want 1", got)
	}
	count, appErr = s.a.Identity().RevokeTeamKeys(ctx, admin.ID, teamID)
	if appErr != nil || count != 1 {
		t.Fatalf("team revoke after dropping trigger = (%d,%+v), want (1,nil)", count, appErr)
	}
	if got := s.queryInt("SELECT COUNT(*) FROM audit_logs WHERE action = ? AND resource_id = ?",
		identity.AuditActionAPIKeyBatchRevoked, teamKey.ID); got != 1 {
		t.Fatalf("batch revoked audit rows = %d, want 1", got)
	}
}

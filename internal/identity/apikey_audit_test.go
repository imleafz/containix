package identity_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/imleafz/containix/internal/audit"
	"github.com/imleafz/containix/internal/authz"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/metrics"
	"github.com/imleafz/containix/internal/store"
)

// installAuditFailureTrigger 在 audit_logs 上安装令全部 INSERT 失败的触发器，
// 用于验证审计写入失败时业务事务回滚与 fail-closed 503（SQLite/PostgreSQL 双方言）。
func installAuditFailureTrigger(t *testing.T, env *testEnv) func() {
	t.Helper()
	if env.st.Dialect() == store.DialectPostgres {
		env.exec(`CREATE OR REPLACE FUNCTION containix_fail_audit_insert() RETURNS trigger
			LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected audit failure'; END $$`)
		env.exec(`CREATE TRIGGER containix_fail_audit_insert BEFORE INSERT ON audit_logs
			FOR EACH ROW EXECUTE FUNCTION containix_fail_audit_insert()`)
		return func() {
			env.exec(`DROP TRIGGER IF EXISTS containix_fail_audit_insert ON audit_logs`)
			env.exec(`DROP FUNCTION IF EXISTS containix_fail_audit_insert()`)
		}
	}
	env.exec(`CREATE TRIGGER containix_fail_audit_insert BEFORE INSERT ON audit_logs
		BEGIN SELECT RAISE(ABORT, 'injected audit failure'); END`)
	return func() {
		env.exec(`DROP TRIGGER IF EXISTS containix_fail_audit_insert`)
	}
}

func TestAPIKeyLifecycleAuditSameTxFailClosedAndMetrics(t *testing.T) {
	eachDialect(t, func(t *testing.T, env *testEnv) {
		seed := apiKeySeed{t: t, env: env}
		owner := seed.user("audit-key-owner@example.com", testPassword)
		teamID := apiKeyTestUUID(81)
		seed.team(teamID, false)
		roleID := apiKeyTestUUID(82)
		seed.builtinTeamRole(roleID, teamID, authz.TemplateTeamOwner)
		seed.assign(owner.User.ID, roleID)
		seed.member(teamID, owner.User.ID, "owner")

		baseline := metrics.NewBaseline("test", "all", "1.27.5")
		writer, err := audit.NewWriter(env.st, audit.WriterOptions{
			ReplicaID: "apikey-audit-failclosed-test",
			Metrics:   baseline,
		})
		if err != nil {
			t.Fatal(err)
		}
		svc := env.serviceWith(
			identity.WithAuditWriter(writer),
			identity.WithAuditSink(&identity.IdentityEventSink{Writer: writer}),
		)
		ctx, cancel := context.WithTimeout(env.ctx, 8*time.Second)
		defer cancel()

		// 触发器安装前创建一把个人密钥与一把团队密钥，作为吊销/批量吊销目标。
		personalKey, appErr := svc.CreateAPIKey(ctx, owner.User.ID, identity.CreateAPIKeyInput{Name: "keep-active"})
		if appErr != nil {
			t.Fatalf("create personal before trigger: %v", appErr)
		}
		teamKey, appErr := svc.CreateAPIKey(ctx, owner.User.ID, identity.CreateAPIKeyInput{
			Name: "team-keep-active", Scope: "team", TeamID: &teamID, Permissions: []string{"container:read"},
		})
		if appErr != nil {
			t.Fatalf("create team before trigger: %v", appErr)
		}
		if got := baseline.AuditWrites.Value("success"); got != 2 {
			t.Fatalf("success metric after 2 creates = %v, want 2", got)
		}
		beforeKeys := env.queryInt("SELECT COUNT(*) FROM api_keys")
		beforeAudit := env.queryInt("SELECT COUNT(*) FROM audit_logs")
		var originalUpdatedAt int64
		if err := env.st.QueryRow(env.ctx,
			"SELECT updated_at FROM api_keys WHERE id = ?", personalKey.ID).Scan(&originalUpdatedAt); err != nil {
			t.Fatal(err)
		}

		dropTrigger := installAuditFailureTrigger(t, env)

		// 创建失败：503、无密钥行、无明文 token 返回、无审计行、不计 success。
		failedCreate, appErr := svc.CreateAPIKey(ctx, owner.User.ID, identity.CreateAPIKeyInput{Name: "must-rollback"})
		if appErr == nil || appErr.Code != core.CodeServiceUnavailable {
			t.Fatalf("create with failing audit = (%+v,%+v), want 503", failedCreate, appErr)
		}
		if failedCreate.Token != "" || failedCreate.ID != "" {
			t.Fatalf("failed create returned key material: %+v", failedCreate)
		}
		if got := env.queryInt("SELECT COUNT(*) FROM api_keys"); got != beforeKeys {
			t.Fatalf("api_keys count after failed create = %d, want %d", got, beforeKeys)
		}
		if got := env.queryInt("SELECT COUNT(*) FROM audit_logs"); got != beforeAudit {
			t.Fatalf("audit_logs count after failed create = %d, want %d", got, beforeAudit)
		}

		// 吊销失败：503、revoked_at/revoked_reason/updated_at 不变、无吊销审计。
		if appErr := svc.RevokeAPIKey(ctx, owner.User.ID, personalKey.ID); appErr == nil ||
			appErr.Code != core.CodeServiceUnavailable {
			t.Fatalf("revoke with failing audit = %+v, want 503", appErr)
		}
		var revokedAt, revokedReason *string
		var updatedAt int64
		if err := env.st.QueryRow(env.ctx,
			"SELECT revoked_at, revoked_reason, updated_at FROM api_keys WHERE id = ?", personalKey.ID).
			Scan(&revokedAt, &revokedReason, &updatedAt); err != nil {
			t.Fatal(err)
		}
		if revokedAt != nil || revokedReason != nil || updatedAt != originalUpdatedAt {
			t.Fatalf("failed revoke mutated key: revoked_at=%v reason=%v updated_at=%d/%d",
				revokedAt, revokedReason, updatedAt, originalUpdatedAt)
		}

		// 团队批量吊销失败：503、密钥保持活跃、无 batch_revoked 审计。
		count, appErr := svc.RevokeTeamKeys(ctx, owner.User.ID, teamID)
		if appErr == nil || appErr.Code != core.CodeServiceUnavailable || count != 0 {
			t.Fatalf("RevokeTeamKeys with failing audit = (%d,%+v), want (0,503)", count, appErr)
		}
		if n := env.queryInt("SELECT COUNT(*) FROM api_keys WHERE id = ? AND revoked_at IS NULL", teamKey.ID); n != 1 {
			t.Fatal("failed team revoke did not leave key active")
		}

		// 调用方事务内同事务 helper 失败：返回错误，调用方回滚后密钥保持活跃且无审计。
		revokeNow := env.nowMillis()
		tx, err := env.st.Begin(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := svc.RevokeTeamAPIKeysWithAuditTx(ctx, tx, owner.User.ID, teamID, revokeNow); err == nil {
			_ = tx.Rollback(ctx)
			t.Fatal("RevokeTeamAPIKeysWithAuditTx with failing audit succeeded")
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if n := env.queryInt("SELECT COUNT(*) FROM api_keys WHERE id = ? AND revoked_at IS NULL", teamKey.ID); n != 1 {
			t.Fatal("rolled-back team revoke audit helper mutated key")
		}
		if got := env.queryInt("SELECT COUNT(*) FROM audit_logs"); got != beforeAudit {
			t.Fatalf("audit_logs count after failed lifecycle ops = %d, want %d", got, beforeAudit)
		}
		if got := baseline.AuditWrites.Value("success"); got != 2 {
			t.Fatalf("failed audit writes changed success metric: %v, want 2", got)
		}

		dropTrigger()

		// 正常路径：创建/吊销/团队批量吊销同事务落库并各计一次 success。
		newKey, appErr := svc.CreateAPIKey(ctx, owner.User.ID, identity.CreateAPIKeyInput{
			Name: "after-trigger", Permissions: []string{"container:read"},
		})
		if appErr != nil {
			t.Fatalf("create after dropping trigger: %v", appErr)
		}
		if got := baseline.AuditWrites.Value("success"); got != 3 {
			t.Fatalf("success metric after create = %v, want 3", got)
		}
		if err := verifyAPIKeyAuditRow(t, env, identity.AuditActionAPIKeyCreated, newKey.ID, owner.User.ID,
			"", map[string]any{
				"scope":        "personal",
				"token_prefix": newKey.TokenPrefix,
				"team_id":      nil,
			}, newKey.Token, identity.HashToken(newKey.Token)); err != nil {
			t.Fatalf("created audit: %v", err)
		}

		if appErr := svc.RevokeAPIKey(ctx, owner.User.ID, personalKey.ID); appErr != nil {
			t.Fatalf("revoke after dropping trigger: %v", appErr)
		}
		if got := baseline.AuditWrites.Value("success"); got != 4 {
			t.Fatalf("success metric after revoke = %v, want 4", got)
		}
		if err := verifyAPIKeyAuditRow(t, env, identity.AuditActionAPIKeyRevoked, personalKey.ID, owner.User.ID,
			"", map[string]any{
				"scope":          "personal",
				"token_prefix":   personalKey.TokenPrefix,
				"revoked_reason": identity.APIKeyRevokeReasonUser,
				"team_id":        nil,
			}, personalKey.Token, identity.HashToken(personalKey.Token)); err != nil {
			t.Fatalf("revoked audit: %v", err)
		}

		count, appErr = svc.RevokeTeamKeys(ctx, owner.User.ID, teamID)
		if appErr != nil || count != 1 {
			t.Fatalf("RevokeTeamKeys after dropping trigger = (%d,%v), want (1,nil)", count, appErr)
		}
		if got := baseline.AuditWrites.Value("success"); got != 5 {
			t.Fatalf("success metric after team revoke = %v, want 5", got)
		}
		if err := verifyAPIKeyAuditRow(t, env, identity.AuditActionAPIKeyBatchRevoked, teamKey.ID, owner.User.ID,
			teamID, map[string]any{
				"scope":          "team",
				"team_id":        teamID,
				"token_prefix":   teamKey.TokenPrefix,
				"revoked_reason": identity.APIKeyRevokeReasonTeamDeleted,
				"batch_size":     float64(1),
			}, teamKey.Token, identity.HashToken(teamKey.Token)); err != nil {
			t.Fatalf("batch revoked audit: %v", err)
		}
		// 每把密钥只有一条对应生命周期审计，证明 Writer 持久化后不会再经 IdentityEventSink 重复写。
		for _, tc := range []struct {
			action, id string
		}{
			{identity.AuditActionAPIKeyCreated, newKey.ID},
			{identity.AuditActionAPIKeyRevoked, personalKey.ID},
			{identity.AuditActionAPIKeyBatchRevoked, teamKey.ID},
		} {
			if n := env.queryInt("SELECT COUNT(*) FROM audit_logs WHERE action = ? AND resource_id = ?",
				tc.action, tc.id); n != 1 {
				t.Fatalf("audit rows for %s/%s = %d, want 1", tc.action, tc.id, n)
			}
		}
	})
}

func verifyAPIKeyAuditRow(t *testing.T, env *testEnv, action, keyID, actorID, teamID string, wantDetails map[string]any, secrets ...string) error {
	t.Helper()
	var (
		gotActorType, gotResourceType, gotResourceID, detailsJSON string
		gotActorID, gotTeamID                                     *string
		outcome                                                   string
	)
	if err := env.st.QueryRow(env.ctx,
		`SELECT outcome, actor_type, actor_id, resource_type, resource_id, team_id, details
		 FROM audit_logs WHERE action = ? AND resource_id = ? ORDER BY chain_seq DESC LIMIT 1`,
		action, keyID).
		Scan(&outcome, &gotActorType, &gotActorID, &gotResourceType, &gotResourceID, &gotTeamID, &detailsJSON); err != nil {
		return err
	}
	if outcome != audit.OutcomeSuccess || gotActorType != audit.ActorUser || gotActorID == nil || *gotActorID != actorID ||
		gotResourceType != string(audit.ResourceAPIKey) || gotResourceID != keyID {
		t.Fatalf("audit row fields = outcome=%s actor=%s/%v resource=%s/%s", outcome, gotActorType, gotActorID, gotResourceType, gotResourceID)
	}
	if teamID == "" {
		if gotTeamID != nil && *gotTeamID != "" {
			t.Fatalf("unexpected team_id column: %v", *gotTeamID)
		}
	} else if gotTeamID == nil || *gotTeamID != teamID {
		t.Fatalf("team_id column = %v, want %s", gotTeamID, teamID)
	}
	var gotDetails map[string]any
	if err := json.Unmarshal([]byte(detailsJSON), &gotDetails); err != nil {
		return err
	}
	for k, want := range wantDetails {
		got, exists := gotDetails[k]
		if !exists {
			t.Fatalf("audit details missing %q: %s", k, detailsJSON)
		}
		if want == nil {
			if got != nil {
				t.Fatalf("audit details %q = %v, want null", k, got)
			}
			continue
		}
		if got != want {
			t.Fatalf("audit details %q = %v, want %v (%s)", k, got, want, detailsJSON)
		}
	}
	for _, secret := range secrets {
		if secret != "" && strings.Contains(detailsJSON, secret) {
			t.Fatalf("audit details leaked secret %q: %s", secret, detailsJSON)
		}
	}
	return nil
}

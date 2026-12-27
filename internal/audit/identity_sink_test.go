package audit_test

import (
	"context"
	"strings"
	"testing"

	"github.com/imleafz/containix/internal/audit"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/testutil/testdb"
)

func TestIdentityEventSinkPersistsClosedSetAndRedacts(t *testing.T) {
	st := testdb.SQLite(t).Open(t)
	writer, err := audit.NewWriter(st, audit.WriterOptions{ReplicaID: "identity-sink-test"})
	if err != nil {
		t.Fatal(err)
	}
	sink := &identity.IdentityEventSink{Writer: writer}
	ctx := context.Background()
	userID := "019bf3d0-7c8a-7b2e-9a41-000000000501"
	keyID := "019bf3d0-7c8a-7b2e-9a41-000000000502"
	token := "cnx_" + strings.Repeat("Q", 43)
	sink.Record(ctx, identity.AuditEvent{
		Action: identity.AuditActionAPIKeyCreated, Outcome: "success", ActorType: "user", ActorID: userID,
		ResourceType: "api_key", ResourceID: keyID,
		Details: map[string]any{
			"scope": "personal", "token_prefix": token[:12], "token": token, "token_hash": identity.HashToken(token),
			"team_id": nil,
		},
	})
	sink.Record(ctx, identity.AuditEvent{
		Action: identity.AuditActionAPIKeyRevoked, Outcome: "success", ActorType: "user", ActorID: userID,
		ResourceType: "api_key", ResourceID: keyID,
		Details: map[string]any{"scope": "personal", "token_prefix": token[:12], "revoked_reason": identity.APIKeyRevokeReasonUser},
	})
	sink.Record(ctx, identity.AuditEvent{
		Action: identity.AuditActionAPIKeyBatchRevoked, Outcome: "success", ActorType: "user", ActorID: userID,
		ResourceType: "api_key", ResourceID: keyID,
		Details: map[string]any{"scope": "team", "team_id": "019bf3d0-7c8a-7b2e-9a41-000000000503", "token_prefix": token[:12], "revoked_reason": identity.APIKeyRevokeReasonTeamDeleted},
	})
	// 未映射旧事件名忽略且不报错。
	sink.Record(ctx, identity.AuditEvent{Action: "auth.unknown.legacy", Outcome: "success"})

	var count int
	if err := st.QueryRow(ctx, "SELECT COUNT(*) FROM audit_logs WHERE action IN (?,?,?)",
		"auth.api_key.created", "auth.api_key.revoked", "auth.api_key.batch_revoked").Scan(&count); err != nil || count != 3 {
		t.Fatalf("persisted api key audit rows = %d err=%v", count, err)
	}
	rows, err := st.Query(ctx, `SELECT action, actor_type, actor_id, resource_type, resource_id, details
		FROM audit_logs WHERE action IN (?,?,?) ORDER BY chain_seq`,
		"auth.api_key.created", "auth.api_key.revoked", "auth.api_key.batch_revoked")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	seen := map[string]bool{}
	for rows.Next() {
		var action, actorType, resourceType, details string
		var actorID, resourceID *string
		if err := rows.Scan(&action, &actorType, &actorID, &resourceType, &resourceID, &details); err != nil {
			t.Fatal(err)
		}
		seen[action] = true
		if actorType != "user" || actorID == nil || *actorID != userID || resourceType != "api_key" ||
			resourceID == nil || *resourceID != keyID {
			t.Fatalf("row = action=%s actor=%s/%v resource=%s/%v", action, actorType, actorID, resourceType, resourceID)
		}
		if strings.Contains(details, token) || strings.Contains(details, identity.HashToken(token)) {
			t.Fatalf("sink leaked token/hash: %s", details)
		}
		if !strings.Contains(details, `"token_prefix":"`+token[:12]+`"`) {
			t.Fatalf("sink dropped token_prefix: %s", details)
		}
		if action == "auth.api_key.batch_revoked" && !strings.Contains(details, `"revoked_reason":"team_deleted"`) {
			t.Fatalf("batch details = %s", details)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"auth.api_key.created", "auth.api_key.revoked", "auth.api_key.batch_revoked"} {
		if !seen[action] {
			t.Fatalf("missing persisted action %s", action)
		}
	}
}

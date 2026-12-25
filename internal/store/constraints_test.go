package store

import (
	"context"
	"errors"
	"testing"
)

// TestSchemaEnvironmentAndUpgradeConstraints covers the schema-level foreign key,
// unique, cascade and CHECK primitives backing data-model §6. Service-layer
// cross-table environment equality (nodes/node_credentials/agent_registrations,
// agent_upgrade_batches/agent_upgrade_nodes, stacks/deployment_sagas/port_claims
// and quota_reservations) is NOT enforced by these tables alone; it remains an
// explicit handoff to service transactions in #99/#100/#101/#140 (see
// docs/zh-CN/data-model.md §6 and docs/zh-CN/dev/testing.md).
func TestSchemaEnvironmentAndUpgradeConstraints(t *testing.T) {
	eachDialect(t, func(t *testing.T, dialect Dialect) {
		db := newTestDB(t, dialect)
		s := db.init(t)
		ctx := context.Background()

		for _, env := range []struct{ id, name string }{{"env-1", "Env One"}, {"env-2", "Env Two"}} {
			mustExec(t, s, "INSERT INTO environments (id, name, mode, created_at, updated_at) VALUES (?, ?, 'agent', ?, ?)",
				env.id, env.name, int64(1), int64(1))
		}
		mustExec(t, s, "INSERT INTO nodes (id, env_id, name, registered_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
			"node-1", "env-1", "Node One", int64(1), int64(1), int64(1))
		mustExec(t, s, "INSERT INTO nodes (id, env_id, name, registered_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
			"node-2", "env-2", "Node Two", int64(1), int64(1), int64(1))
		mustExec(t, s, "INSERT INTO node_credentials (id, node_id, env_id, token_hash, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
			"cred-1", "node-1", "env-1", "hash-cred-1", int64(1), int64(1))
		_, err := s.Exec(ctx, "INSERT INTO node_credentials (id, node_id, env_id, token_hash, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
			"cred-dup", "node-1", "env-1", "hash-cred-1", int64(1), int64(1))
		if !errors.Is(err, ErrUniqueViolation) {
			t.Fatalf("duplicate credential token_hash error=%v, want ErrUniqueViolation", err)
		}
		mustExec(t, s, "INSERT INTO agent_registrations (id, node_id, env_id, credential_id, registered_at, created_at) VALUES (?, ?, ?, ?, ?, ?)",
			"reg-1", "node-1", "env-1", "cred-1", int64(1), int64(1))
		mustExec(t, s, "INSERT INTO agent_upgrade_batches (id, env_id, state, created_at, updated_at) VALUES (?, ?, 'planned', ?, ?)",
			"batch-1", "env-1", int64(1), int64(1))
		mustExec(t, s, "INSERT INTO agent_upgrade_nodes (batch_id, node_id, state, updated_at) VALUES (?, ?, 'pending', ?)",
			"batch-1", "node-1", int64(1))
		mustExec(t, s, "INSERT INTO stacks (id, env_id, name, project_name, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
			"stack-1", "env-1", "Stack One", "stack-one", int64(1), int64(1))
		mustExec(t, s, "INSERT INTO deployment_sagas (id, stack_id, env_id, operation, status, created_at, updated_at) VALUES (?, ?, ?, 'deploy', 'pending', ?, ?)",
			"saga-1", "stack-1", "env-1", int64(1), int64(1))
		mustExec(t, s, "INSERT INTO port_claims (id, env_id, stack_id, port, created_at) VALUES (?, ?, ?, ?, ?)",
			"claim-1", "env-1", "stack-1", int64(8080), int64(1))
		_, err = s.Exec(ctx, "INSERT INTO port_claims (id, env_id, stack_id, port, created_at) VALUES (?, ?, ?, ?, ?)",
			"claim-2", "env-1", "stack-1", int64(8080), int64(1))
		if !errors.Is(err, ErrUniqueViolation) {
			t.Fatalf("duplicate port claim error=%v, want ErrUniqueViolation", err)
		}
		_, err = s.Exec(ctx, "INSERT INTO deployment_sagas (id, stack_id, env_id, operation, status, created_at, updated_at) VALUES (?, ?, ?, 'deploy', 'pending', ?, ?)",
			"saga-bad", "missing-stack", "env-1", int64(1), int64(1))
		if !errors.Is(err, ErrForeignKeyViolation) {
			t.Fatalf("dangling deployment_sagas stack FK error=%v, want ErrForeignKeyViolation", err)
		}

		// deployment_sagas.task_id uses ON DELETE SET NULL.
		mustExec(t, s, "INSERT INTO stacks (id, env_id, name, project_name, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
			"stack-2", "env-2", "Stack Two", "stack-two", int64(1), int64(1))
		mustExec(t, s, `INSERT INTO tasks (id, task_type, state, available_at, created_at, updated_at)
			VALUES (?, ?, 'queued', ?, ?, ?)`, "task-saga", "deploy", int64(1), int64(1), int64(1))
		mustExec(t, s, `INSERT INTO deployment_sagas (id, stack_id, env_id, task_id, operation, status, created_at, updated_at)
			VALUES (?, ?, ?, ?, 'deploy', 'pending', ?, ?)`, "saga-2", "stack-2", "env-2", "task-saga", int64(1), int64(1))
		mustExec(t, s, "DELETE FROM tasks WHERE id = ?", "task-saga")
		var taskID string
		if err := s.QueryRow(ctx, "SELECT COALESCE(task_id, '') FROM deployment_sagas WHERE id = ?", "saga-2").Scan(&taskID); err != nil {
			t.Fatalf("read saga task_id after task deletion: %v", err)
		}
		if taskID != "" {
			t.Fatalf("expected task_id NULL after task deletion, got %q", taskID)
		}

		// 环境删除级联清理节点、凭据、注册、升级批次/节点、堆栈、saga 与端口预占；保留其他环境数据。
		mustExec(t, s, "DELETE FROM environments WHERE id = ?", "env-1")
		for _, table := range []string{
			"nodes", "node_credentials", "agent_registrations", "agent_upgrade_batches",
			"agent_upgrade_nodes", "stacks", "deployment_sagas", "port_claims",
		} {
			var query string
			switch table {
			case "nodes":
				query = "SELECT count(*) FROM nodes WHERE id = 'node-1'"
			case "stacks":
				query = "SELECT count(*) FROM stacks WHERE id = 'stack-1'"
			case "deployment_sagas":
				query = "SELECT count(*) FROM deployment_sagas WHERE id = 'saga-1'"
			default:
				query = "SELECT count(*) FROM " + table
			}
			if got := queryInt(t, s, query); got != 0 {
				t.Errorf("table %s still has %d rows for deleted env", table, got)
			}
		}
		if got := queryInt(t, s, "SELECT count(*) FROM nodes WHERE id = 'node-2'"); got != 1 {
			t.Fatalf("unrelated environment node count=%d, want 1", got)
		}
		if got := queryInt(t, s, "SELECT count(*) FROM deployment_sagas WHERE id = 'saga-2'"); got != 1 {
			t.Fatalf("unrelated environment saga count=%d, want 1", got)
		}
	})
}

// TestSchemaIdentityProviderDeletionAndTeamMemberChecks covers schema-level
// provider deletion cascades and team_members CHECK constraints. The last-owner
// guard (rejecting deletion/role change that leaves a team without owner) is a
// service transaction requirement handed off to #125/#129; the schema has no
// trigger for it by design (docs/zh-CN/data-model.md §6).
func TestSchemaIdentityProviderDeletionAndTeamMemberChecks(t *testing.T) {
	eachDialect(t, func(t *testing.T, dialect Dialect) {
		db := newTestDB(t, dialect)
		s := db.init(t)
		ctx := context.Background()

		for _, user := range []struct{ id, email string }{
			{"user-1", "one@example.com"},
			{"user-2", "two@example.com"},
			{"user-3", "three@example.com"},
			{"user-4", "four@example.com"},
		} {
			mustExec(t, s, "INSERT INTO users (id, email, created_at, updated_at) VALUES (?, ?, ?, ?)",
				user.id, user.email, int64(1), int64(1))
		}
		mustExec(t, s, "INSERT INTO teams (id, name, created_at, updated_at) VALUES (?, ?, ?, ?)",
			"team-1", "Team One", int64(1), int64(1))
		mustExec(t, s, "INSERT INTO identity_providers (id, kind, name, created_at, updated_at) VALUES (?, 'oidc', ?, ?, ?)",
			"idp-1", "Identity One", int64(1), int64(1))

		mustExec(t, s, `INSERT INTO team_members (team_id, user_id, role, source, identity_provider_id, created_at, updated_at)
			VALUES (?, ?, 'owner', 'manual', NULL, ?, ?)`, "team-1", "user-1", int64(1), int64(1))
		mustExec(t, s, `INSERT INTO team_members (team_id, user_id, role, source, identity_provider_id, created_at, updated_at)
			VALUES (?, ?, 'member', 'identity', ?, ?, ?)`, "team-1", "user-2", "idp-1", int64(1), int64(1))
		mustExec(t, s, `INSERT INTO team_members (team_id, user_id, role, source, identity_provider_id, created_at, updated_at)
			VALUES (?, ?, 'member', 'scim', ?, ?, ?)`, "team-1", "user-3", "idp-1", int64(1), int64(1))

		_, err := s.Exec(ctx, `INSERT INTO team_members (team_id, user_id, role, source, identity_provider_id, created_at, updated_at)
			VALUES (?, ?, 'member', 'manual', ?, ?, ?)`, "team-1", "user-4", "idp-1", int64(1), int64(1))
		if !errors.Is(err, ErrCheckViolation) {
			t.Fatalf("manual member with identity provider error=%v, want ErrCheckViolation", err)
		}
		_, err = s.Exec(ctx, `INSERT INTO team_members (team_id, user_id, role, source, identity_provider_id, created_at, updated_at)
			VALUES (?, ?, 'member', 'identity', NULL, ?, ?)`, "team-1", "user-4", int64(1), int64(1))
		if !errors.Is(err, ErrCheckViolation) {
			t.Fatalf("synchronized member without identity provider error=%v, want ErrCheckViolation", err)
		}

		// Provider-owned rows that must cascade on identity_providers deletion.
		mustExec(t, s, `INSERT INTO identity_provider_bindings (id, provider_id, user_id, external_subject, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?)`, "binding-1", "idp-1", "user-2", "sub-2", int64(1), int64(1))
		mustExec(t, s, `INSERT INTO scim_tokens (id, provider_id, token_hash, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?)`, "scim-1", "idp-1", "hash-scim", int64(1), int64(1))

		mustExec(t, s, "DELETE FROM identity_providers WHERE id = ?", "idp-1")

		if got := queryInt(t, s, "SELECT count(*) FROM team_members WHERE team_id = 'team-1' AND identity_provider_id IS NOT NULL"); got != 0 {
			t.Fatalf("synchronized team_members remained after provider deletion: %d", got)
		}
		if got := queryInt(t, s, "SELECT count(*) FROM team_members WHERE team_id = 'team-1' AND user_id = 'user-1' AND source = 'manual'"); got != 1 {
			t.Fatalf("manual team member must be preserved, count=%d", got)
		}
		if got := queryInt(t, s, "SELECT count(*) FROM team_members WHERE team_id = 'team-1'"); got != 1 {
			t.Fatalf("unexpected team_members count after provider deletion: %d", got)
		}
		if got := queryInt(t, s, "SELECT count(*) FROM identity_provider_bindings"); got != 0 {
			t.Fatalf("identity_provider_bindings remained after provider deletion: %d", got)
		}
		if got := queryInt(t, s, "SELECT count(*) FROM scim_tokens"); got != 0 {
			t.Fatalf("scim_tokens remained after provider deletion: %d", got)
		}
	})
}

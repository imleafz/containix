-- Containix initial schema (SQLite).
-- Pre-v1.0.0: the single initial schema; schema changes edit both dialect files and rebuild dev data.
-- Shape must stay equivalent to schema/pg.sql (see docs/zh-CN/dev/gates.md and tools/schemacheck).
-- v1.0.0+: versioned migrations are required before release.

PRAGMA foreign_keys = ON;

-- ---------------------------------------------------------------------------
-- Metadata and multi-replica coordination
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS schema_meta (
    id          INTEGER NOT NULL PRIMARY KEY CHECK (id = 1),
    schema_name TEXT NOT NULL,
    applied_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS replicas (
    id           TEXT NOT NULL PRIMARY KEY,
    role         TEXT NOT NULL CHECK (role IN ('api', 'worker', 'all')),
    internal_url TEXT NOT NULL DEFAULT '',
    state        TEXT NOT NULL CHECK (state IN ('active', 'draining', 'left')),
    started_at   INTEGER NOT NULL,
    heartbeat_at INTEGER NOT NULL,
    draining_at  INTEGER,
    left_at      INTEGER,
    created_at   INTEGER NOT NULL,
    updated_at   INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS replicas_state_idx ON replicas (state, heartbeat_at);

CREATE TABLE IF NOT EXISTS leader_leases (
    name       TEXT NOT NULL PRIMARY KEY,
    holder_id  TEXT NOT NULL,
    term       INTEGER NOT NULL CHECK (term >= 1),
    acquired_at INTEGER NOT NULL,
    renewed_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    CHECK (expires_at >= renewed_at)
);

CREATE INDEX IF NOT EXISTS leader_leases_expires_idx ON leader_leases (expires_at);

CREATE TABLE IF NOT EXISTS event_outbox (
    seq        INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
    id         TEXT NOT NULL UNIQUE,
    topic      TEXT NOT NULL,
    event_type TEXT NOT NULL,
    env_id     TEXT REFERENCES environments(id) ON DELETE CASCADE,
    payload    TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    CHECK (expires_at >= created_at)
);

CREATE INDEX IF NOT EXISTS event_outbox_expires_idx ON event_outbox (expires_at);
CREATE INDEX IF NOT EXISTS event_outbox_topic_idx ON event_outbox (topic, seq);

CREATE TABLE IF NOT EXISTS event_outbox_state (
    id                 INTEGER NOT NULL PRIMARY KEY CHECK (id = 1),
    pruned_through_seq INTEGER NOT NULL DEFAULT 0 CHECK (pruned_through_seq >= 0),
    updated_at         INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS tasks (
    id              TEXT NOT NULL PRIMARY KEY,
    task_type       TEXT NOT NULL,
    env_id          TEXT REFERENCES environments(id) ON DELETE SET NULL,
    state           TEXT NOT NULL CHECK (state IN ('queued', 'running', 'succeeded', 'failed', 'canceled')),
    priority        INTEGER NOT NULL DEFAULT 0,
    payload         TEXT NOT NULL DEFAULT '{}',
    result          TEXT,
    attempts        INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    max_attempts    INTEGER NOT NULL DEFAULT 3 CHECK (max_attempts >= 1),
    available_at    INTEGER NOT NULL,
    lease_owner     TEXT,
    lease_id        TEXT,
    lease_expires_at INTEGER,
    idempotency_key TEXT,
    cancel_requested INTEGER NOT NULL DEFAULT 0 CHECK (cancel_requested IN (0, 1)),
    cancel_reason   TEXT,
    last_error      TEXT,
    created_by      TEXT,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL,
    started_at      INTEGER,
    finished_at     INTEGER,
    CHECK ((state = 'running' AND lease_owner IS NOT NULL AND lease_id IS NOT NULL AND lease_expires_at IS NOT NULL)
        OR (state <> 'running' AND lease_owner IS NULL AND lease_id IS NULL AND lease_expires_at IS NULL))
);

CREATE INDEX IF NOT EXISTS tasks_claim_idx ON tasks (state, available_at, priority);
CREATE INDEX IF NOT EXISTS tasks_lease_idx ON tasks (state, lease_expires_at);
CREATE INDEX IF NOT EXISTS tasks_env_idx ON tasks (env_id, state);
CREATE UNIQUE INDEX IF NOT EXISTS tasks_idempotency_key_uq ON tasks (idempotency_key) WHERE idempotency_key IS NOT NULL;

-- ---------------------------------------------------------------------------
-- Users, sessions, MFA and API keys
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS users (
    id                  TEXT NOT NULL PRIMARY KEY,
    email               TEXT NOT NULL UNIQUE CHECK (email = lower(email)),
    display_name        TEXT NOT NULL DEFAULT '',
    password_hash       TEXT NOT NULL DEFAULT '',
    session_generation  INTEGER NOT NULL DEFAULT 1 CHECK (session_generation >= 1),
    is_active           INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    avatar_key          TEXT,
    last_login_at       INTEGER,
    password_changed_at INTEGER,
    created_at          INTEGER NOT NULL,
    updated_at          INTEGER NOT NULL,
    deleted_at          INTEGER
);

CREATE TABLE IF NOT EXISTS user_sessions (
    id            TEXT NOT NULL PRIMARY KEY,
    user_id       TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash    TEXT NOT NULL UNIQUE,
    generation    INTEGER NOT NULL DEFAULT 1 CHECK (generation >= 1),
    created_at    INTEGER NOT NULL,
    expires_at    INTEGER NOT NULL,
    last_seen_at  INTEGER,
    revoked_at    INTEGER,
    revoked_reason TEXT
);

CREATE INDEX IF NOT EXISTS user_sessions_user_id_idx ON user_sessions (user_id);
CREATE INDEX IF NOT EXISTS user_sessions_expires_idx ON user_sessions (expires_at);

CREATE TABLE IF NOT EXISTS user_totp (
    user_id          TEXT NOT NULL PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    secret_encrypted TEXT NOT NULL,
    enabled          INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    confirmed_at     INTEGER,
    last_used_at     INTEGER,
    created_at       INTEGER NOT NULL,
    updated_at       INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_challenges (
    id          TEXT NOT NULL PRIMARY KEY,
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    purpose     TEXT NOT NULL CHECK (purpose IN ('mfa_login', 'password_reset')),
    token_hash  TEXT NOT NULL UNIQUE,
    attempts    INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    expires_at  INTEGER NOT NULL,
    consumed_at INTEGER,
    created_at  INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS auth_challenges_user_idx ON auth_challenges (user_id, purpose);
CREATE INDEX IF NOT EXISTS auth_challenges_expires_idx ON auth_challenges (expires_at);

CREATE TABLE IF NOT EXISTS api_keys (
    id             TEXT NOT NULL PRIMARY KEY,
    scope          TEXT NOT NULL CHECK (scope IN ('personal', 'team')),
    owner_user_id  TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    team_id        TEXT REFERENCES teams(id) ON DELETE CASCADE,
    name           TEXT NOT NULL,
    token_prefix   TEXT NOT NULL,
    token_hash     TEXT NOT NULL UNIQUE,
    permissions    TEXT NOT NULL DEFAULT '[]',
    expires_at     INTEGER,
    last_used_at   INTEGER,
    revoked_at     INTEGER,
    revoked_reason TEXT,
    created_at     INTEGER NOT NULL,
    updated_at     INTEGER NOT NULL,
    CHECK ((scope = 'personal' AND team_id IS NULL) OR (scope = 'team' AND team_id IS NOT NULL))
);

CREATE INDEX IF NOT EXISTS api_keys_owner_idx ON api_keys (owner_user_id);
CREATE INDEX IF NOT EXISTS api_keys_team_idx ON api_keys (team_id);

-- ---------------------------------------------------------------------------
-- Teams, roles, environment grants and object ownership
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS teams (
    id          TEXT NOT NULL PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL,
    deleted_at  INTEGER
);

CREATE TABLE IF NOT EXISTS identity_providers (
    id               TEXT NOT NULL PRIMARY KEY,
    kind             TEXT NOT NULL CHECK (kind IN ('oidc', 'ldap', 'saml', 'scim')),
    name             TEXT NOT NULL,
    enabled          INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    config           TEXT NOT NULL DEFAULT '{}',
    secret_encrypted TEXT,
    jit_provisioning INTEGER NOT NULL DEFAULT 0 CHECK (jit_provisioning IN (0, 1)),
    default_team_id  TEXT REFERENCES teams(id) ON DELETE SET NULL,
    last_test_at     INTEGER,
    last_test_ok     INTEGER CHECK (last_test_ok IS NULL OR last_test_ok IN (0, 1)),
    last_test_error  TEXT,
    created_by       TEXT,
    created_at       INTEGER NOT NULL,
    updated_at       INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS identity_providers_kind_idx ON identity_providers (kind, enabled);

CREATE TABLE IF NOT EXISTS team_members (
    team_id              TEXT NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    user_id              TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role                 TEXT NOT NULL CHECK (role IN ('owner', 'member')),
    source               TEXT NOT NULL DEFAULT 'manual' CHECK (source IN ('manual', 'identity', 'scim')),
    identity_provider_id TEXT REFERENCES identity_providers(id) ON DELETE CASCADE,
    created_at           INTEGER NOT NULL,
    updated_at           INTEGER NOT NULL,
    PRIMARY KEY (team_id, user_id),
    CHECK ((source = 'manual' AND identity_provider_id IS NULL)
        OR (source <> 'manual' AND identity_provider_id IS NOT NULL))
);

CREATE INDEX IF NOT EXISTS team_members_user_idx ON team_members (user_id);
CREATE INDEX IF NOT EXISTS team_members_provider_idx ON team_members (identity_provider_id);

CREATE TABLE IF NOT EXISTS roles (
    id           TEXT NOT NULL PRIMARY KEY,
    team_id      TEXT REFERENCES teams(id) ON DELETE CASCADE,
    template_key TEXT NOT NULL,
    name         TEXT NOT NULL,
    description  TEXT NOT NULL DEFAULT '',
    is_builtin   INTEGER NOT NULL DEFAULT 0 CHECK (is_builtin IN (0, 1)),
    created_at   INTEGER NOT NULL,
    updated_at   INTEGER NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS roles_builtin_key_uq ON roles (template_key) WHERE team_id IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS roles_team_key_uq ON roles (team_id, template_key) WHERE team_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS role_permissions (
    role_id    TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    permission TEXT NOT NULL,
    PRIMARY KEY (role_id, permission)
);

CREATE TABLE IF NOT EXISTS user_roles (
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role_id     TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    assigned_by TEXT,
    created_at  INTEGER NOT NULL,
    PRIMARY KEY (user_id, role_id)
);

CREATE INDEX IF NOT EXISTS user_roles_role_idx ON user_roles (role_id);

CREATE TABLE IF NOT EXISTS environments (
    id                   TEXT NOT NULL PRIMARY KEY,
    name                 TEXT NOT NULL,
    kind                 TEXT NOT NULL DEFAULT 'docker' CHECK (kind IN ('docker', 'kubernetes')),
    mode                 TEXT NOT NULL CHECK (mode IN ('agent', 'socket', 'tcp')),
    endpoint             TEXT NOT NULL DEFAULT '',
    description          TEXT NOT NULL DEFAULT '',
    kubeconfig_encrypted TEXT,
    created_by           TEXT,
    created_at           INTEGER NOT NULL,
    updated_at           INTEGER NOT NULL,
    last_test_at         INTEGER,
    last_test_ok         INTEGER CHECK (last_test_ok IS NULL OR last_test_ok IN (0, 1)),
    last_test_error      TEXT,
    deleted_at           INTEGER
);

CREATE INDEX IF NOT EXISTS environments_kind_idx ON environments (kind);

CREATE TABLE IF NOT EXISTS environment_security_policies (
    env_id                TEXT NOT NULL PRIMARY KEY REFERENCES environments(id) ON DELETE CASCADE,
    allow_privileged      INTEGER NOT NULL DEFAULT 1 CHECK (allow_privileged IN (0, 1)),
    allow_host_mounts     INTEGER NOT NULL DEFAULT 1 CHECK (allow_host_mounts IN (0, 1)),
    allow_host_network    INTEGER NOT NULL DEFAULT 1 CHECK (allow_host_network IN (0, 1)),
    allow_host_pid        INTEGER NOT NULL DEFAULT 1 CHECK (allow_host_pid IN (0, 1)),
    allow_devices         INTEGER NOT NULL DEFAULT 1 CHECK (allow_devices IN (0, 1)),
    allow_volume_delete   INTEGER NOT NULL DEFAULT 1 CHECK (allow_volume_delete IN (0, 1)),
    allow_node_file_write INTEGER NOT NULL DEFAULT 1 CHECK (allow_node_file_write IN (0, 1)),
    created_at            INTEGER NOT NULL,
    updated_at            INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS environment_tags (
    env_id     TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    tag        TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (env_id, tag)
);

CREATE INDEX IF NOT EXISTS environment_tags_tag_idx ON environment_tags (tag);

CREATE TABLE IF NOT EXISTS environment_grants (
    id           TEXT NOT NULL PRIMARY KEY,
    env_id       TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    subject_type TEXT NOT NULL CHECK (subject_type IN ('user', 'team')),
    subject_id   TEXT NOT NULL,
    permission   TEXT NOT NULL,
    granted_by   TEXT,
    created_at   INTEGER NOT NULL,
    updated_at   INTEGER NOT NULL,
    UNIQUE (env_id, subject_type, subject_id, permission)
);

CREATE INDEX IF NOT EXISTS environment_grants_subject_idx ON environment_grants (subject_type, subject_id);

CREATE TABLE IF NOT EXISTS environment_grant_exceptions (
    id           TEXT NOT NULL PRIMARY KEY,
    env_id       TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    subject_type TEXT NOT NULL CHECK (subject_type IN ('user', 'team')),
    subject_id   TEXT NOT NULL,
    permission   TEXT NOT NULL,
    reason       TEXT NOT NULL,
    expires_at   INTEGER NOT NULL,
    granted_by   TEXT,
    revoked_at   INTEGER,
    revoked_by   TEXT,
    created_at   INTEGER NOT NULL,
    updated_at   INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS environment_grant_exceptions_env_idx ON environment_grant_exceptions (env_id, expires_at);
CREATE INDEX IF NOT EXISTS environment_grant_exceptions_subject_idx ON environment_grant_exceptions (subject_type, subject_id, expires_at);

CREATE TABLE IF NOT EXISTS user_preferences (
    user_id               TEXT NOT NULL PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    active_environment_id TEXT REFERENCES environments(id) ON DELETE SET NULL,
    locale                TEXT NOT NULL DEFAULT '',
    created_at            INTEGER NOT NULL,
    updated_at            INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS object_ownership (
    env_id      TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    object_kind TEXT NOT NULL CHECK (object_kind IN ('container', 'image', 'volume', 'network', 'config', 'secret', 'service', 'stack')),
    object_id   TEXT NOT NULL,
    owner_type  TEXT NOT NULL CHECK (owner_type IN ('user', 'team')),
    owner_id    TEXT NOT NULL,
    claimed_by  TEXT,
    claimed_at  INTEGER NOT NULL,
    last_seen_at INTEGER,
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL,
    PRIMARY KEY (env_id, object_kind, object_id)
);

CREATE INDEX IF NOT EXISTS object_ownership_owner_idx ON object_ownership (owner_type, owner_id);

CREATE TABLE IF NOT EXISTS object_shares (
    id           TEXT NOT NULL PRIMARY KEY,
    env_id       TEXT NOT NULL,
    object_kind  TEXT NOT NULL CHECK (object_kind IN ('container', 'image', 'volume', 'network', 'config', 'secret', 'service', 'stack')),
    object_id    TEXT NOT NULL,
    grantee_type TEXT NOT NULL CHECK (grantee_type IN ('user', 'team')),
    grantee_id   TEXT NOT NULL,
    permission   TEXT NOT NULL DEFAULT 'reference' CHECK (permission = 'reference'),
    granted_by   TEXT,
    created_at   INTEGER NOT NULL,
    FOREIGN KEY (env_id, object_kind, object_id)
        REFERENCES object_ownership (env_id, object_kind, object_id) ON DELETE CASCADE,
    UNIQUE (env_id, object_kind, object_id, grantee_type, grantee_id)
);

CREATE INDEX IF NOT EXISTS object_shares_grantee_idx ON object_shares (grantee_type, grantee_id);

-- ---------------------------------------------------------------------------
-- Environments, nodes, agents, ownership and upgrade orchestration
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS environment_enrollment (
    env_id           TEXT NOT NULL PRIMARY KEY REFERENCES environments(id) ON DELETE CASCADE,
    secret_encrypted TEXT NOT NULL,
    secret_version   INTEGER NOT NULL DEFAULT 1 CHECK (secret_version >= 1),
    rotated_at       INTEGER,
    created_at       INTEGER NOT NULL,
    updated_at       INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS nodes (
    id                     TEXT NOT NULL PRIMARY KEY,
    env_id                 TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    name                   TEXT NOT NULL,
    kind                   TEXT NOT NULL DEFAULT 'agent' CHECK (kind IN ('agent', 'swarm', 'docker')),
    status                 TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'online', 'offline', 'revoked')),
    agent_version          TEXT NOT NULL DEFAULT '',
    protocol_version       TEXT NOT NULL DEFAULT '',
    capabilities           TEXT NOT NULL DEFAULT '[]',
    capabilities_updated_at INTEGER,
    upgrade_supported      INTEGER NOT NULL DEFAULT 1 CHECK (upgrade_supported IN (0, 1)),
    last_seen_at           INTEGER,
    registered_at          INTEGER NOT NULL,
    revoked_at             INTEGER,
    revoked_reason         TEXT,
    created_at             INTEGER NOT NULL,
    updated_at             INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS nodes_env_status_idx ON nodes (env_id, status);

CREATE TABLE IF NOT EXISTS node_tags (
    node_id    TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    tag        TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (node_id, tag)
);

CREATE INDEX IF NOT EXISTS node_tags_tag_idx ON node_tags (tag);

CREATE TABLE IF NOT EXISTS node_credentials (
    id             TEXT NOT NULL PRIMARY KEY,
    node_id        TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    env_id         TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    token_prefix   TEXT NOT NULL DEFAULT '',
    token_hash     TEXT NOT NULL UNIQUE,
    version        INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
    expires_at     INTEGER,
    revoked_at     INTEGER,
    revoked_reason TEXT,
    last_used_at   INTEGER,
    created_at     INTEGER NOT NULL,
    updated_at     INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS node_credentials_node_idx ON node_credentials (node_id);
CREATE INDEX IF NOT EXISTS node_credentials_env_idx ON node_credentials (env_id);

CREATE TABLE IF NOT EXISTS agent_registrations (
    id               TEXT NOT NULL PRIMARY KEY,
    node_id          TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    env_id           TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    credential_id    TEXT REFERENCES node_credentials(id) ON DELETE SET NULL,
    agent_version    TEXT NOT NULL DEFAULT '',
    protocol_version TEXT NOT NULL DEFAULT '',
    capabilities     TEXT NOT NULL DEFAULT '[]',
    registered_at    INTEGER NOT NULL,
    created_at       INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS agent_registrations_node_idx ON agent_registrations (node_id, registered_at);

CREATE TABLE IF NOT EXISTS agent_ownership (
    node_id          TEXT NOT NULL PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
    owner_id         TEXT NOT NULL,
    lease_id         TEXT NOT NULL,
    acquired_at      INTEGER NOT NULL,
    renewed_at       INTEGER NOT NULL,
    lease_expires_at INTEGER NOT NULL,
    created_at       INTEGER NOT NULL,
    updated_at       INTEGER NOT NULL,
    CHECK (lease_expires_at >= renewed_at)
);

CREATE INDEX IF NOT EXISTS agent_ownership_owner_idx ON agent_ownership (owner_id);
CREATE INDEX IF NOT EXISTS agent_ownership_expires_idx ON agent_ownership (lease_expires_at);

CREATE TABLE IF NOT EXISTS agent_upgrade_batches (
    id             TEXT NOT NULL PRIMARY KEY,
    env_id         TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    target_version TEXT NOT NULL DEFAULT '',
    selector       TEXT NOT NULL DEFAULT '{}',
    state          TEXT NOT NULL CHECK (state IN ('planned', 'canary', 'rolling', 'completed', 'rolled_back', 'canceled', 'failed')),
    paused         INTEGER NOT NULL DEFAULT 0 CHECK (paused IN (0, 1)),
    created_by     TEXT,
    started_at     INTEGER,
    completed_at   INTEGER,
    created_at     INTEGER NOT NULL,
    updated_at     INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS agent_upgrade_batches_env_idx ON agent_upgrade_batches (env_id, created_at);

CREATE TABLE IF NOT EXISTS agent_upgrade_nodes (
    batch_id      TEXT NOT NULL REFERENCES agent_upgrade_batches(id) ON DELETE CASCADE,
    node_id       TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    state         TEXT NOT NULL CHECK (state IN ('pending', 'upgrading', 'succeeded', 'failed', 'skipped', 'rolled_back')),
    from_version  TEXT NOT NULL DEFAULT '',
    to_version    TEXT NOT NULL DEFAULT '',
    attempts      INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    last_error    TEXT,
    updated_at    INTEGER NOT NULL,
    finished_at   INTEGER,
    PRIMARY KEY (batch_id, node_id)
);

CREATE INDEX IF NOT EXISTS agent_upgrade_nodes_node_idx ON agent_upgrade_nodes (node_id, state);

CREATE TABLE IF NOT EXISTS environment_file_roots (
    env_id     TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    root_path  TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (env_id, root_path)
);

-- ---------------------------------------------------------------------------
-- Stacks, deployment sagas, port claims, image scans and Helm repositories
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS stacks (
    id              TEXT NOT NULL PRIMARY KEY,
    env_id          TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    team_id         TEXT REFERENCES teams(id) ON DELETE SET NULL,
    name            TEXT NOT NULL,
    project_name    TEXT NOT NULL,
    deployment_mode TEXT NOT NULL DEFAULT 'standalone' CHECK (deployment_mode IN ('standalone', 'swarm')),
    compose_content TEXT NOT NULL DEFAULT '',
    env_content     TEXT NOT NULL DEFAULT '',
    template_key    TEXT,
    status          TEXT NOT NULL DEFAULT 'idle' CHECK (status IN ('idle', 'deploying', 'running', 'failed', 'stopped', 'deleting')),
    git_url         TEXT,
    git_branch      TEXT,
    git_auth        TEXT,
    created_by      TEXT,
    last_deployed_at INTEGER,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL,
    UNIQUE (env_id, project_name)
);

CREATE INDEX IF NOT EXISTS stacks_team_idx ON stacks (team_id);

CREATE TABLE IF NOT EXISTS stack_resources (
    id            TEXT NOT NULL PRIMARY KEY,
    stack_id      TEXT NOT NULL REFERENCES stacks(id) ON DELETE CASCADE,
    resource_kind TEXT NOT NULL CHECK (resource_kind IN ('container', 'service', 'network', 'volume', 'config', 'secret')),
    resource_name TEXT NOT NULL,
    external_id   TEXT NOT NULL DEFAULT '',
    state         TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'created', 'running', 'removed', 'failed')),
    created_at    INTEGER NOT NULL,
    updated_at    INTEGER NOT NULL,
    UNIQUE (stack_id, resource_kind, resource_name)
);

CREATE TABLE IF NOT EXISTS deployment_sagas (
    id           TEXT NOT NULL PRIMARY KEY,
    stack_id     TEXT NOT NULL REFERENCES stacks(id) ON DELETE CASCADE,
    env_id       TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    task_id      TEXT REFERENCES tasks(id) ON DELETE SET NULL,
    operation    TEXT NOT NULL CHECK (operation IN ('deploy', 'redeploy', 'start', 'stop', 'delete', 'rollback')),
    status       TEXT NOT NULL CHECK (status IN ('pending', 'running', 'compensating', 'succeeded', 'failed', 'canceled', 'unknown')),
    current_step INTEGER NOT NULL DEFAULT 0 CHECK (current_step >= 0),
    total_steps  INTEGER NOT NULL DEFAULT 0 CHECK (total_steps >= 0),
    state        TEXT NOT NULL DEFAULT '{}',
    error_code   TEXT,
    error_message TEXT,
    actor_user_id TEXT,
    request_id   TEXT NOT NULL DEFAULT '',
    started_at   INTEGER,
    finished_at  INTEGER,
    created_at   INTEGER NOT NULL,
    updated_at   INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS deployment_sagas_stack_idx ON deployment_sagas (stack_id, created_at);
CREATE INDEX IF NOT EXISTS deployment_sagas_status_idx ON deployment_sagas (status);

CREATE TABLE IF NOT EXISTS deployment_saga_steps (
    id        TEXT NOT NULL PRIMARY KEY,
    saga_id   TEXT NOT NULL REFERENCES deployment_sagas(id) ON DELETE CASCADE,
    step_no   INTEGER NOT NULL CHECK (step_no >= 1),
    direction TEXT NOT NULL CHECK (direction IN ('forward', 'compensate')),
    step_name TEXT NOT NULL,
    status    TEXT NOT NULL CHECK (status IN ('pending', 'running', 'succeeded', 'failed', 'skipped', 'compensated')),
    attempts  INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    input     TEXT NOT NULL DEFAULT '{}',
    output    TEXT NOT NULL DEFAULT '{}',
    error     TEXT,
    started_at INTEGER,
    finished_at INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE (saga_id, step_no, direction)
);

CREATE TABLE IF NOT EXISTS port_claims (
    id           TEXT NOT NULL PRIMARY KEY,
    env_id       TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    stack_id     TEXT NOT NULL REFERENCES stacks(id) ON DELETE CASCADE,
    host_ip      TEXT NOT NULL DEFAULT '0.0.0.0',
    protocol     TEXT NOT NULL DEFAULT 'tcp' CHECK (protocol IN ('tcp', 'udp')),
    port         INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    service_name TEXT NOT NULL DEFAULT '',
    created_at   INTEGER NOT NULL,
    UNIQUE (env_id, host_ip, protocol, port)
);

CREATE INDEX IF NOT EXISTS port_claims_stack_idx ON port_claims (stack_id);

CREATE TABLE IF NOT EXISTS scan_policies (
    env_id             TEXT NOT NULL PRIMARY KEY REFERENCES environments(id) ON DELETE CASCADE,
    enabled            INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    block_severity     TEXT NOT NULL DEFAULT 'critical' CHECK (block_severity IN ('low', 'medium', 'high', 'critical')),
    block_only_fixable INTEGER NOT NULL DEFAULT 0 CHECK (block_only_fixable IN (0, 1)),
    block_on_missing   INTEGER NOT NULL DEFAULT 0 CHECK (block_on_missing IN (0, 1)),
    updated_by         TEXT,
    created_at         INTEGER NOT NULL,
    updated_at         INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS scan_results (
    id              TEXT NOT NULL PRIMARY KEY,
    env_id          TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    task_id         TEXT REFERENCES tasks(id) ON DELETE SET NULL,
    image_ref       TEXT NOT NULL,
    image_id        TEXT NOT NULL DEFAULT '',
    image_digest    TEXT NOT NULL DEFAULT '',
    scanner         TEXT NOT NULL DEFAULT '',
    scanner_version TEXT NOT NULL DEFAULT '',
    db_version      TEXT NOT NULL DEFAULT '',
    db_updated_at   INTEGER,
    status          TEXT NOT NULL CHECK (status IN ('queued', 'running', 'succeeded', 'failed')),
    error_code      TEXT,
    error_message   TEXT,
    summary         TEXT NOT NULL DEFAULT '{}',
    started_at      INTEGER,
    finished_at     INTEGER,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS scan_results_image_idx ON scan_results (env_id, image_ref, finished_at);
CREATE INDEX IF NOT EXISTS scan_results_status_idx ON scan_results (status, finished_at);
CREATE INDEX IF NOT EXISTS scan_results_task_idx ON scan_results (task_id);

CREATE TABLE IF NOT EXISTS scan_findings (
    id               TEXT NOT NULL PRIMARY KEY,
    scan_id          TEXT NOT NULL REFERENCES scan_results(id) ON DELETE CASCADE,
    vulnerability_id TEXT NOT NULL,
    package_name     TEXT NOT NULL,
    installed_version TEXT NOT NULL DEFAULT '',
    fixed_version    TEXT NOT NULL DEFAULT '',
    severity         TEXT NOT NULL CHECK (severity IN ('unknown', 'low', 'medium', 'high', 'critical')),
    fixable          INTEGER NOT NULL DEFAULT 0 CHECK (fixable IN (0, 1)),
    target           TEXT NOT NULL DEFAULT '',
    title            TEXT NOT NULL DEFAULT '',
    description      TEXT NOT NULL DEFAULT '',
    created_at       INTEGER NOT NULL,
    UNIQUE (scan_id, vulnerability_id, package_name, target)
);

CREATE TABLE IF NOT EXISTS helm_repos (
    id               TEXT NOT NULL PRIMARY KEY,
    env_id           TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    name             TEXT NOT NULL,
    url              TEXT NOT NULL,
    username         TEXT NOT NULL DEFAULT '',
    secret_encrypted TEXT,
    created_at       INTEGER NOT NULL,
    updated_at       INTEGER NOT NULL,
    UNIQUE (env_id, name)
);

-- ---------------------------------------------------------------------------
-- Team quotas and reservations
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS team_quotas (
    team_id         TEXT NOT NULL PRIMARY KEY REFERENCES teams(id) ON DELETE CASCADE,
    managed_targets INTEGER CHECK (managed_targets IS NULL OR managed_targets >= 0),
    replicas        INTEGER CHECK (replicas IS NULL OR replicas >= 0),
    cpu_millis      INTEGER CHECK (cpu_millis IS NULL OR cpu_millis >= 0),
    memory_bytes    INTEGER CHECK (memory_bytes IS NULL OR memory_bytes >= 0),
    updated_by      TEXT,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS team_quota_usage (
    team_id         TEXT NOT NULL PRIMARY KEY REFERENCES teams(id) ON DELETE CASCADE,
    managed_targets INTEGER NOT NULL DEFAULT 0 CHECK (managed_targets >= 0),
    replicas        INTEGER NOT NULL DEFAULT 0 CHECK (replicas >= 0),
    cpu_millis      INTEGER NOT NULL DEFAULT 0 CHECK (cpu_millis >= 0),
    memory_bytes    INTEGER NOT NULL DEFAULT 0 CHECK (memory_bytes >= 0),
    computed_at     INTEGER NOT NULL,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS quota_reservations (
    id              TEXT NOT NULL PRIMARY KEY,
    team_id         TEXT NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    env_id          TEXT NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    source_kind     TEXT NOT NULL CHECK (source_kind IN ('container', 'service', 'stack')),
    source_id       TEXT NOT NULL DEFAULT '',
    idempotency_key TEXT NOT NULL,
    state           TEXT NOT NULL CHECK (state IN ('pending', 'committed', 'released', 'failed', 'expired')),
    managed_targets INTEGER NOT NULL DEFAULT 0 CHECK (managed_targets >= 0),
    replicas        INTEGER NOT NULL DEFAULT 0 CHECK (replicas >= 0),
    cpu_millis      INTEGER NOT NULL DEFAULT 0 CHECK (cpu_millis >= 0),
    memory_bytes    INTEGER NOT NULL DEFAULT 0 CHECK (memory_bytes >= 0),
    expires_at      INTEGER NOT NULL,
    settled_at      INTEGER,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL,
    UNIQUE (team_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS quota_reservations_team_state_idx ON quota_reservations (team_id, state);
CREATE INDEX IF NOT EXISTS quota_reservations_expiry_idx ON quota_reservations (state, expires_at);

-- ---------------------------------------------------------------------------
-- Notifications (independent delivery outbox)
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS notification_channels (
    id                   TEXT NOT NULL PRIMARY KEY,
    name                 TEXT NOT NULL,
    kind                 TEXT NOT NULL CHECK (kind IN ('webhook', 'smtp', 'sendmail', 'resend')),
    config               TEXT NOT NULL DEFAULT '{}',
    secret_encrypted     TEXT,
    enabled              INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    allow_private_target INTEGER NOT NULL DEFAULT 0 CHECK (allow_private_target IN (0, 1)),
    last_test_at         INTEGER,
    last_test_ok         INTEGER CHECK (last_test_ok IS NULL OR last_test_ok IN (0, 1)),
    last_test_error      TEXT,
    created_by           TEXT,
    created_at           INTEGER NOT NULL,
    updated_at           INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS notification_channels_kind_idx ON notification_channels (kind, enabled);

CREATE TABLE IF NOT EXISTS notification_deliveries (
    id              TEXT NOT NULL PRIMARY KEY,
    channel_id      TEXT NOT NULL REFERENCES notification_channels(id) ON DELETE CASCADE,
    source_event    TEXT NOT NULL CHECK (source_event IN ('stack_deploy', 'image_pull', 'image_build', 'agent_upgrade', 'quota')),
    source_id       TEXT NOT NULL,
    dedupe_key      TEXT NOT NULL UNIQUE,
    payload         TEXT NOT NULL,
    status          TEXT NOT NULL CHECK (status IN ('pending', 'delivering', 'succeeded', 'dead', 'suppressed', 'canceled')),
    attempts        INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at INTEGER NOT NULL,
    lease_owner     TEXT,
    lease_id        TEXT,
    lease_expires_at INTEGER,
    last_error      TEXT,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL,
    delivered_at    INTEGER,
    dead_at         INTEGER,
    CHECK ((status = 'delivering' AND lease_owner IS NOT NULL AND lease_id IS NOT NULL AND lease_expires_at IS NOT NULL)
        OR (status <> 'delivering' AND lease_owner IS NULL AND lease_id IS NULL AND lease_expires_at IS NULL))
);

CREATE INDEX IF NOT EXISTS notification_deliveries_channel_idx ON notification_deliveries (channel_id, status, next_attempt_at);
CREATE INDEX IF NOT EXISTS notification_deliveries_schedule_idx ON notification_deliveries (status, next_attempt_at);

CREATE TABLE IF NOT EXISTS notification_suppressions (
    channel_id TEXT NOT NULL REFERENCES notification_channels(id) ON DELETE CASCADE,
    recipient  TEXT NOT NULL,
    reason     TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (channel_id, recipient)
);

-- ---------------------------------------------------------------------------
-- Enterprise identity providers, bindings and protocol state
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS identity_provider_bindings (
    id                TEXT NOT NULL PRIMARY KEY,
    provider_id       TEXT NOT NULL REFERENCES identity_providers(id) ON DELETE CASCADE,
    user_id           TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    external_subject  TEXT NOT NULL,
    external_id       TEXT NOT NULL DEFAULT '',
    external_username TEXT NOT NULL DEFAULT '',
    external_email    TEXT NOT NULL DEFAULT '',
    source            TEXT NOT NULL DEFAULT 'login' CHECK (source IN ('login', 'scim', 'sync', 'admin')),
    last_seen_at      INTEGER,
    created_at        INTEGER NOT NULL,
    updated_at        INTEGER NOT NULL,
    UNIQUE (provider_id, external_subject),
    UNIQUE (provider_id, user_id)
);

CREATE UNIQUE INDEX IF NOT EXISTS identity_bindings_external_id_uq ON identity_provider_bindings (provider_id, external_id) WHERE external_id <> '';
CREATE INDEX IF NOT EXISTS identity_bindings_user_idx ON identity_provider_bindings (user_id);

CREATE TABLE IF NOT EXISTS identity_groups (
    id          TEXT NOT NULL PRIMARY KEY,
    provider_id TEXT NOT NULL REFERENCES identity_providers(id) ON DELETE CASCADE,
    external_id TEXT NOT NULL,
    name        TEXT NOT NULL,
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL,
    UNIQUE (provider_id, external_id)
);

CREATE TABLE IF NOT EXISTS identity_group_team_mappings (
    group_id   TEXT NOT NULL REFERENCES identity_groups(id) ON DELETE CASCADE,
    team_id    TEXT NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (group_id, team_id)
);

CREATE INDEX IF NOT EXISTS identity_group_team_mappings_team_idx ON identity_group_team_mappings (team_id);

CREATE TABLE IF NOT EXISTS identity_group_members (
    group_id           TEXT NOT NULL REFERENCES identity_groups(id) ON DELETE CASCADE,
    member_external_id TEXT NOT NULL,
    created_at         INTEGER NOT NULL,
    PRIMARY KEY (group_id, member_external_id)
);

CREATE INDEX IF NOT EXISTS identity_group_members_member_idx ON identity_group_members (member_external_id);

CREATE TABLE IF NOT EXISTS scim_tokens (
    id           TEXT NOT NULL PRIMARY KEY,
    provider_id  TEXT NOT NULL REFERENCES identity_providers(id) ON DELETE CASCADE,
    token_prefix TEXT NOT NULL DEFAULT '',
    token_hash   TEXT NOT NULL UNIQUE,
    last_used_at INTEGER,
    revoked_at   INTEGER,
    created_at   INTEGER NOT NULL,
    updated_at   INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS scim_tokens_provider_idx ON scim_tokens (provider_id);

CREATE TABLE IF NOT EXISTS oidc_auth_states (
    id           TEXT NOT NULL PRIMARY KEY,
    provider_id  TEXT NOT NULL REFERENCES identity_providers(id) ON DELETE CASCADE,
    state_hash   TEXT NOT NULL UNIQUE,
    nonce        TEXT NOT NULL,
    code_verifier_encrypted TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    return_to    TEXT NOT NULL DEFAULT '',
    expires_at   INTEGER NOT NULL,
    consumed_at  INTEGER,
    created_at   INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS oidc_auth_states_provider_idx ON oidc_auth_states (provider_id, expires_at);
CREATE INDEX IF NOT EXISTS oidc_auth_states_expires_idx ON oidc_auth_states (expires_at);

CREATE TABLE IF NOT EXISTS saml_auth_requests (
    id               TEXT NOT NULL PRIMARY KEY,
    provider_id      TEXT NOT NULL REFERENCES identity_providers(id) ON DELETE CASCADE,
    relay_state_hash TEXT NOT NULL UNIQUE,
    request_id       TEXT NOT NULL,
    return_to        TEXT NOT NULL DEFAULT '',
    expires_at       INTEGER NOT NULL,
    consumed_at      INTEGER,
    created_at       INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS saml_auth_requests_provider_idx ON saml_auth_requests (provider_id, expires_at);

CREATE TABLE IF NOT EXISTS saml_assertion_replays (
    id               TEXT NOT NULL PRIMARY KEY,
    provider_id      TEXT NOT NULL REFERENCES identity_providers(id) ON DELETE CASCADE,
    assertion_id     TEXT NOT NULL,
    not_on_or_after  INTEGER NOT NULL,
    created_at       INTEGER NOT NULL,
    UNIQUE (provider_id, assertion_id)
);

CREATE INDEX IF NOT EXISTS saml_assertion_replays_expiry_idx ON saml_assertion_replays (not_on_or_after);

CREATE TABLE IF NOT EXISTS sso_exchange_codes (
    id          TEXT NOT NULL PRIMARY KEY,
    provider_id TEXT NOT NULL REFERENCES identity_providers(id) ON DELETE CASCADE,
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash   TEXT NOT NULL UNIQUE,
    expires_at  INTEGER NOT NULL,
    consumed_at INTEGER,
    created_at  INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS sso_exchange_codes_expires_idx ON sso_exchange_codes (expires_at);

CREATE TABLE IF NOT EXISTS identity_sync_runs (
    id          TEXT NOT NULL PRIMARY KEY,
    provider_id TEXT NOT NULL REFERENCES identity_providers(id) ON DELETE CASCADE,
    mode        TEXT NOT NULL CHECK (mode IN ('full', 'incremental')),
    status      TEXT NOT NULL CHECK (status IN ('running', 'succeeded', 'failed')),
    stats       TEXT NOT NULL DEFAULT '{}',
    error       TEXT,
    started_at  INTEGER NOT NULL,
    finished_at INTEGER,
    created_at  INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS identity_sync_runs_provider_idx ON identity_sync_runs (provider_id, started_at);

-- ---------------------------------------------------------------------------
-- Audit hash chain, anchors, retention, exports and forwarding
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS audit_chains (
    chain_id            TEXT NOT NULL PRIMARY KEY,
    replica_id          TEXT NOT NULL,
    last_seq            INTEGER NOT NULL DEFAULT 0 CHECK (last_seq >= 0),
    pruned_through_seq  INTEGER NOT NULL DEFAULT 0 CHECK (pruned_through_seq >= 0),
    created_at          INTEGER NOT NULL,
    updated_at          INTEGER NOT NULL,
    CHECK (pruned_through_seq <= last_seq)
);

CREATE INDEX IF NOT EXISTS audit_chains_replica_idx ON audit_chains (replica_id);

CREATE TABLE IF NOT EXISTS audit_logs (
    id            TEXT NOT NULL PRIMARY KEY,
    chain_id      TEXT NOT NULL REFERENCES audit_chains(chain_id) ON DELETE RESTRICT,
    chain_seq     INTEGER NOT NULL CHECK (chain_seq >= 1),
    prev_hash     TEXT NOT NULL,
    row_hash      TEXT NOT NULL,
    occurred_at   INTEGER NOT NULL,
    created_at    INTEGER NOT NULL,
    action        TEXT NOT NULL,
    severity      TEXT NOT NULL DEFAULT 'info' CHECK (severity IN ('debug', 'info', 'warning', 'error', 'critical')),
    outcome       TEXT NOT NULL DEFAULT 'success' CHECK (outcome IN ('success', 'failure', 'denied', 'error')),
    actor_type    TEXT NOT NULL CHECK (actor_type IN ('user', 'api_key', 'agent', 'system', 'anonymous')),
    actor_id      TEXT,
    team_id       TEXT,
    env_id        TEXT,
    resource_type TEXT NOT NULL DEFAULT '',
    resource_id   TEXT NOT NULL DEFAULT '',
    details       TEXT NOT NULL DEFAULT '{}',
    request_id    TEXT NOT NULL DEFAULT '',
    UNIQUE (chain_id, chain_seq)
);

CREATE INDEX IF NOT EXISTS audit_logs_occurred_idx ON audit_logs (occurred_at);
CREATE INDEX IF NOT EXISTS audit_logs_action_idx ON audit_logs (action, occurred_at);
CREATE INDEX IF NOT EXISTS audit_logs_team_idx ON audit_logs (team_id, occurred_at);
CREATE INDEX IF NOT EXISTS audit_logs_env_idx ON audit_logs (env_id, occurred_at);
CREATE INDEX IF NOT EXISTS audit_logs_actor_idx ON audit_logs (actor_type, actor_id, occurred_at);
CREATE INDEX IF NOT EXISTS audit_logs_resource_idx ON audit_logs (resource_type, resource_id);

CREATE TABLE IF NOT EXISTS audit_anchors (
    id         TEXT NOT NULL PRIMARY KEY,
    chain_id   TEXT NOT NULL REFERENCES audit_chains(chain_id) ON DELETE RESTRICT,
    kind       TEXT NOT NULL CHECK (kind IN ('anchor', 'prune')),
    from_seq   INTEGER NOT NULL CHECK (from_seq >= 1),
    to_seq     INTEGER NOT NULL CHECK (to_seq >= from_seq),
    head_hash  TEXT NOT NULL,
    key_id     TEXT NOT NULL,
    mac        TEXT NOT NULL,
    prev_mac   TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    UNIQUE (chain_id, kind, from_seq, to_seq)
);

CREATE INDEX IF NOT EXISTS audit_anchors_chain_idx ON audit_anchors (chain_id, to_seq, created_at);

CREATE TABLE IF NOT EXISTS audit_retention_rules (
    id             TEXT NOT NULL PRIMARY KEY,
    name           TEXT NOT NULL DEFAULT '',
    team_id        TEXT,
    action_prefix  TEXT NOT NULL DEFAULT '',
    severity       TEXT CHECK (severity IS NULL OR severity IN ('debug', 'info', 'warning', 'error', 'critical')),
    priority       INTEGER NOT NULL DEFAULT 0,
    retention_days INTEGER NOT NULL CHECK (retention_days BETWEEN 1 AND 3650),
    enabled        INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    created_by     TEXT,
    created_at     INTEGER NOT NULL,
    updated_at     INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS audit_retention_rules_priority_idx ON audit_retention_rules (priority);
CREATE INDEX IF NOT EXISTS audit_retention_rules_team_idx ON audit_retention_rules (team_id);

CREATE TABLE IF NOT EXISTS audit_exports (
    id                 TEXT NOT NULL PRIMARY KEY,
    requested_by       TEXT NOT NULL,
    format             TEXT NOT NULL CHECK (format IN ('csv', 'json', 'ndjson')),
    filter             TEXT NOT NULL DEFAULT '{}',
    status             TEXT NOT NULL CHECK (status IN ('queued', 'running', 'succeeded', 'failed', 'canceled', 'expired')),
    task_id            TEXT REFERENCES tasks(id) ON DELETE SET NULL,
    artifact_key       TEXT,
    artifact_size_bytes INTEGER,
    row_count          INTEGER,
    manifest           TEXT NOT NULL DEFAULT '{}',
    error_code         TEXT,
    error_message      TEXT,
    expires_at         INTEGER,
    created_at         INTEGER NOT NULL,
    updated_at         INTEGER NOT NULL,
    started_at         INTEGER,
    finished_at        INTEGER
);

CREATE INDEX IF NOT EXISTS audit_exports_requested_idx ON audit_exports (requested_by, created_at);
CREATE INDEX IF NOT EXISTS audit_exports_status_idx ON audit_exports (status, expires_at);

CREATE TABLE IF NOT EXISTS audit_forwarders (
    id               TEXT NOT NULL PRIMARY KEY,
    name             TEXT NOT NULL,
    kind             TEXT NOT NULL CHECK (kind IN ('syslog', 'webhook')),
    config           TEXT NOT NULL DEFAULT '{}',
    secret_encrypted TEXT,
    enabled          INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    created_by       TEXT,
    created_at       INTEGER NOT NULL,
    updated_at       INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS audit_forwarders_kind_idx ON audit_forwarders (kind, enabled);

CREATE TABLE IF NOT EXISTS audit_forwarder_deliveries (
    id              TEXT NOT NULL PRIMARY KEY,
    forwarder_id    TEXT NOT NULL REFERENCES audit_forwarders(id) ON DELETE CASCADE,
    audit_log_id    TEXT NOT NULL,
    dedupe_key      TEXT NOT NULL UNIQUE,
    payload         TEXT NOT NULL,
    status          TEXT NOT NULL CHECK (status IN ('pending', 'delivering', 'succeeded', 'dead', 'canceled')),
    attempts        INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at INTEGER NOT NULL,
    lease_owner     TEXT,
    lease_id        TEXT,
    lease_expires_at INTEGER,
    last_error      TEXT,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL,
    delivered_at    INTEGER,
    dead_at         INTEGER,
    CHECK ((status = 'delivering' AND lease_owner IS NOT NULL AND lease_id IS NOT NULL AND lease_expires_at IS NOT NULL)
        OR (status <> 'delivering' AND lease_owner IS NULL AND lease_id IS NULL AND lease_expires_at IS NULL))
);

CREATE INDEX IF NOT EXISTS audit_forwarder_deliveries_forwarder_idx ON audit_forwarder_deliveries (forwarder_id, status, next_attempt_at);
CREATE INDEX IF NOT EXISTS audit_forwarder_deliveries_schedule_idx ON audit_forwarder_deliveries (status, next_attempt_at);
CREATE INDEX IF NOT EXISTS audit_forwarder_deliveries_log_idx ON audit_forwarder_deliveries (audit_log_id);

-- ---------------------------------------------------------------------------
-- System settings
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS system_settings (
    id         INTEGER NOT NULL PRIMARY KEY CHECK (id = 1),
    version    INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
    document   TEXT NOT NULL,
    updated_by TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

package authzengine_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/imleafz/containix/internal/authz"
	"github.com/imleafz/containix/internal/authzengine"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/store"
	"github.com/imleafz/containix/internal/testutil/testdb"
)

func testUUID(n int) string {
	return fmt.Sprintf("019bf3d0-7c8a-7b2e-9a41-%012x", n)
}

type recordingSink struct {
	mu     sync.Mutex
	events []httpx.AuditEvent
}

func (s *recordingSink) Record(_ context.Context, ev httpx.AuditEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, ev)
}

func (s *recordingSink) snapshot() []httpx.AuditEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]httpx.AuditEvent(nil), s.events...)
}

type fixture struct {
	t        *testing.T
	st       *store.Store
	engine   *authzengine.Engine
	audit    *recordingSink
	sequence int
}

func newFixture(t *testing.T, db *testdb.DB, opts ...authzengine.Option) *fixture {
	t.Helper()
	st := db.Open(t)
	sink := &recordingSink{}
	engineOpts := append([]authzengine.Option{authzengine.WithAuditSink(sink)}, opts...)
	engine, err := authzengine.NewEngine(st, engineOpts...)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	return &fixture{t: t, st: st, engine: engine, audit: sink}
}

func (f *fixture) ctx() context.Context { return context.Background() }

func (f *fixture) now() int64 {
	f.t.Helper()
	ms, err := f.st.CurrentMillis(f.ctx())
	if err != nil {
		f.t.Fatalf("CurrentMillis: %v", err)
	}
	return ms
}

func (f *fixture) exec(query string, args ...any) {
	f.t.Helper()
	if _, err := f.st.Exec(f.ctx(), query, args...); err != nil {
		f.t.Fatalf("exec %q: %v", query, err)
	}
}

func (f *fixture) nextID(prefix string) string {
	f.sequence++
	return fmt.Sprintf("%s-%d", prefix, f.sequence)
}

func (f *fixture) insertUser(id string) {
	f.t.Helper()
	now := f.now()
	email := "u-" + strings.ToLower(strings.NewReplacer("-", "", "_", "").Replace(id)) + "@example.com"
	f.exec(`INSERT INTO users (id, email, display_name, password_hash, session_generation, is_active, created_at, updated_at)
		VALUES (?, ?, ?, '', 1, 1, ?, ?)`, id, email, "User", now, now)
}

func (f *fixture) insertEnv(id string, deleted bool) {
	f.t.Helper()
	now := f.now()
	var deletedAt any
	if deleted {
		deletedAt = now
	}
	f.exec(`INSERT INTO environments (id, name, mode, created_at, updated_at, deleted_at)
		VALUES (?, ?, 'agent', ?, ?, ?)`, id, "env-"+id, now, now, deletedAt)
}

func (f *fixture) insertTeam(id string, deleted bool) {
	f.t.Helper()
	now := f.now()
	var deletedAt any
	if deleted {
		deletedAt = now
	}
	f.exec(`INSERT INTO teams (id, name, created_at, updated_at, deleted_at)
		VALUES (?, ?, ?, ?, ?)`, id, "team-"+id, now, now, deletedAt)
}

func (f *fixture) insertRole(roleID, teamID, templateKey string, permissions []string) {
	f.t.Helper()
	f.insertRoleWithBuiltin(roleID, teamID, templateKey, authz.IsBuiltinTemplate(authz.TemplateKey(templateKey)), permissions)
}

func (f *fixture) insertRoleWithBuiltin(roleID, teamID, templateKey string, builtin bool, permissions []string) {
	f.t.Helper()
	now := f.now()
	var teamArg any
	if teamID != "" {
		teamArg = teamID
	}
	builtinFlag := 0
	if builtin {
		builtinFlag = 1
	}
	f.exec(`INSERT INTO roles (id, team_id, template_key, name, description, is_builtin, created_at, updated_at)
		VALUES (?, ?, ?, ?, '', ?, ?, ?)`, roleID, teamArg, templateKey, templateKey, builtinFlag, now, now)
	for _, perm := range permissions {
		f.exec(`INSERT INTO role_permissions (role_id, permission) VALUES (?, ?)`, roleID, perm)
	}
}

func (f *fixture) insertBuiltinRole(roleID, teamID string, key authz.TemplateKey) {
	f.t.Helper()
	perms, err := authz.ExpandTemplate(key)
	if err != nil {
		f.t.Fatalf("ExpandTemplate: %v", err)
	}
	f.insertRole(roleID, teamID, string(key), perms)
}

func (f *fixture) assignRole(userID, roleID string) {
	f.t.Helper()
	f.exec(`INSERT INTO user_roles (user_id, role_id, assigned_by, created_at) VALUES (?, ?, NULL, ?)`,
		userID, roleID, f.now())
}

func (f *fixture) revokeRole(userID, roleID string) {
	f.t.Helper()
	f.exec(`DELETE FROM user_roles WHERE user_id = ? AND role_id = ?`, userID, roleID)
}

func (f *fixture) insertMember(teamID, userID, role string) {
	f.t.Helper()
	now := f.now()
	f.exec(`INSERT INTO team_members (team_id, user_id, role, source, identity_provider_id, created_at, updated_at)
		VALUES (?, ?, ?, 'manual', NULL, ?, ?)`, teamID, userID, role, now, now)
}

func (f *fixture) removeMember(teamID, userID string) {
	f.t.Helper()
	f.exec(`DELETE FROM team_members WHERE team_id = ? AND user_id = ?`, teamID, userID)
}

func (f *fixture) insertGrant(envID, subjectType, subjectID, permission string) {
	f.t.Helper()
	now := f.now()
	f.exec(`INSERT INTO environment_grants (id, env_id, subject_type, subject_id, permission, granted_by, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, NULL, ?, ?)`,
		f.nextID("grant"), envID, subjectType, subjectID, permission, now, now)
}

func (f *fixture) insertException(envID, subjectType, subjectID, permission string, expiresAt int64, revokedAt *int64) {
	f.t.Helper()
	now := f.now()
	var revoked any
	if revokedAt != nil {
		revoked = *revokedAt
	}
	f.exec(`INSERT INTO environment_grant_exceptions
		(id, env_id, subject_type, subject_id, permission, reason, expires_at, granted_by, revoked_at, revoked_by, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, 'test', ?, NULL, ?, NULL, ?, ?)`,
		f.nextID("exc"), envID, subjectType, subjectID, permission, expiresAt, revoked, now, now)
}

func (f *fixture) insertOwnership(envID, kind, objectID, ownerType, ownerID string) {
	f.t.Helper()
	now := f.now()
	f.exec(`INSERT INTO object_ownership
		(env_id, object_kind, object_id, owner_type, owner_id, claimed_by, claimed_at, last_seen_at, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, NULL, ?, NULL, ?, ?)`,
		envID, kind, objectID, ownerType, ownerID, now, now, now)
}

func (f *fixture) insertShare(envID, kind, objectID, granteeType, granteeID string) {
	f.t.Helper()
	now := f.now()
	f.exec(`INSERT INTO object_shares
		(id, env_id, object_kind, object_id, grantee_type, grantee_id, permission, granted_by, created_at)
		VALUES (?, ?, ?, ?, ?, ?, 'reference', NULL, ?)`,
		f.nextID("share"), envID, kind, objectID, granteeType, granteeID, now)
}

func (f *fixture) insertAPIKey(id, scope, ownerID, teamID, permissionsJSON string, expiresAt, revokedAt *int64) {
	f.t.Helper()
	now := f.now()
	var teamArg, expiresArg, revokedArg any
	if teamID != "" {
		teamArg = teamID
	}
	if expiresAt != nil {
		expiresArg = *expiresAt
	}
	if revokedAt != nil {
		revokedArg = *revokedAt
	}
	f.exec(`INSERT INTO api_keys
		(id, scope, owner_user_id, team_id, name, token_prefix, token_hash, permissions, expires_at, last_used_at, revoked_at, revoked_reason, created_at, updated_at)
		VALUES (?, ?, ?, ?, 'test key', 'cnx_12345678', ?, ?, ?, NULL, ?, NULL, ?, ?)`,
		id, scope, ownerID, teamArg, "hash-"+id, permissionsJSON, expiresArg, revokedArg, now, now)
}

func sessionPrincipal(userID string) httpx.Principal {
	return httpx.Principal{
		Method:      httpx.AuthMethodSession,
		ActorType:   "user",
		ActorID:     userID,
		PrincipalID: "session-" + userID,
	}
}

func apiKeyPrincipal(keyID string) httpx.Principal {
	return httpx.Principal{
		Method:      httpx.AuthMethodAPIKey,
		ActorType:   "api_key",
		ActorID:     keyID,
		PrincipalID: keyID,
	}
}

func testRoute(permission string, scope httpx.MetaScope, path string) httpx.RouteMeta {
	method := http.MethodGet
	csrf := httpx.MetaCSRFNone
	meta := httpx.RouteMeta{
		ID:          "api.test.route",
		OperationID: "testRoute",
		Method:      method,
		Path:        path,
		Surface:     httpx.MetaSurfaceAPI,
		Auth:        httpx.MetaAuthSessionOrAPIKey,
		Module:      "",
		Permission:  permission,
		Scope:       scope,
		CSRF:        csrf,
		Elevation:   httpx.MetaElevationNone,
		Audit:       []string{httpx.AuditTokenDenial},
		RateLimit:   httpx.MetaRateLimitAPIDefault,
		Concurrency: httpx.MetaConcurrencyNone,
		Idempotency: httpx.MetaIdempotencyNone,
	}
	return meta
}

func (f *fixture) authorize(principal httpx.Principal, meta httpx.RouteMeta, target string) error {
	f.t.Helper()
	req := httptest.NewRequest(meta.Method, "http://example.test"+target, nil)
	return f.engine.Authorize(context.Background(), req, meta, principal)
}

func wantCoreCode(t *testing.T, err error, code core.Code) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected %s error, got nil", code)
	}
	var appErr *core.Error
	if !errors.As(err, &appErr) {
		t.Fatalf("expected *core.Error %s, got %T: %v", code, err, err)
	}
	if appErr.Code != code {
		t.Fatalf("expected code %s, got %s (err=%v)", code, appErr.Code, appErr)
	}
}

func wantAllowed(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("expected allow, got %v", err)
	}
}

func wantForbidden(t *testing.T, err error) {
	t.Helper()
	wantCoreCode(t, err, core.CodeForbidden)
}

func wantNotFound(t *testing.T, err error) {
	t.Helper()
	wantCoreCode(t, err, core.CodeNotFound)
}

func eachDialect(t *testing.T, fn func(t *testing.T, db *testdb.DB)) {
	t.Helper()
	testdb.EachDialect(t, fn)
}

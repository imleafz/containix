package server_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/imleafz/containix/internal/authz"
	"github.com/imleafz/containix/internal/authzengine"
	"github.com/imleafz/containix/internal/config"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/server"
	"github.com/imleafz/containix/internal/settings"
	"github.com/imleafz/containix/internal/store"
	"github.com/imleafz/containix/internal/testutil/testdb"
)

type authzTestSink struct {
	mu     sync.Mutex
	events []httpx.AuditEvent
}

func (s *authzTestSink) Record(_ context.Context, ev httpx.AuditEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, ev)
}

func (s *authzTestSink) snapshot() []httpx.AuditEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]httpx.AuditEvent(nil), s.events...)
}

func (s *authzTestSink) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = nil
}

type authzTestAuth struct{}

func (authzTestAuth) Authenticate(_ context.Context, r *http.Request, _ httpx.RouteMeta, mode httpx.AuthMethod) (httpx.Principal, error) {
	switch mode {
	case httpx.AuthMethodSession:
		cookie, err := r.Cookie("__Host-containix_session")
		if err != nil || !strings.HasPrefix(cookie.Value, "sess:") {
			return httpx.Principal{}, httpx.ErrUnauthenticated
		}
		userID := strings.TrimPrefix(cookie.Value, "sess:")
		if userID == "" {
			return httpx.Principal{}, httpx.ErrUnauthenticated
		}
		return httpx.Principal{Method: httpx.AuthMethodSession, ActorType: "user", ActorID: userID, PrincipalID: "session-" + userID}, nil
	case httpx.AuthMethodAPIKey:
		token, ok := httpx.ParseBearerToken(r)
		if !ok || !strings.HasPrefix(token, "key:") {
			return httpx.Principal{}, httpx.ErrUnauthenticated
		}
		keyID := strings.TrimPrefix(token, "key:")
		if keyID == "" {
			return httpx.Principal{}, httpx.ErrUnauthenticated
		}
		return httpx.Principal{Method: httpx.AuthMethodAPIKey, ActorType: "api_key", ActorID: keyID, PrincipalID: keyID}, nil
	default:
		return httpx.Principal{}, httpx.ErrUnauthenticated
	}
}

type authzServerSeed struct {
	t   *testing.T
	st  *store.Store
	seq int
}

func (s *authzServerSeed) now() int64 {
	s.t.Helper()
	ms, err := s.st.CurrentMillis(context.Background())
	if err != nil {
		s.t.Fatal(err)
	}
	return ms
}

func (s *authzServerSeed) exec(query string, args ...any) {
	s.t.Helper()
	if _, err := s.st.Exec(context.Background(), query, args...); err != nil {
		s.t.Fatalf("exec %q: %v", query, err)
	}
}

func (s *authzServerSeed) user(id string) {
	s.t.Helper()
	now := s.now()
	s.exec(`INSERT INTO users (id, email, display_name, password_hash, session_generation, is_active, created_at, updated_at)
		VALUES (?, ?, 'User', '', 1, 1, ?, ?)`, id, "u-"+strings.ReplaceAll(id, "-", "")+"@example.com", now, now)
}

func (s *authzServerSeed) env(id string) {
	s.t.Helper()
	now := s.now()
	s.exec(`INSERT INTO environments (id, name, mode, created_at, updated_at) VALUES (?, ?, 'agent', ?, ?)`,
		id, "env-"+id, now, now)
}

func (s *authzServerSeed) team(id string) {
	s.t.Helper()
	now := s.now()
	s.exec(`INSERT INTO teams (id, name, created_at, updated_at) VALUES (?, ?, ?, ?)`, id, "team-"+id, now, now)
}

func (s *authzServerSeed) builtinRole(roleID, teamID string, key authz.TemplateKey) {
	s.t.Helper()
	perms, err := authz.ExpandTemplate(key)
	if err != nil {
		s.t.Fatal(err)
	}
	now := s.now()
	var teamArg any
	if teamID != "" {
		teamArg = teamID
	}
	s.exec(`INSERT INTO roles (id, team_id, template_key, name, description, is_builtin, created_at, updated_at)
		VALUES (?, ?, ?, ?, '', 1, ?, ?)`, roleID, teamArg, string(key), string(key), now, now)
	for _, perm := range perms {
		s.exec(`INSERT INTO role_permissions (role_id, permission) VALUES (?, ?)`, roleID, perm)
	}
}

func (s *authzServerSeed) customRole(roleID, teamID, templateKey string, perms []string) {
	s.t.Helper()
	now := s.now()
	var teamArg any
	if teamID != "" {
		teamArg = teamID
	}
	s.exec(`INSERT INTO roles (id, team_id, template_key, name, description, is_builtin, created_at, updated_at)
		VALUES (?, ?, ?, ?, '', 0, ?, ?)`, roleID, teamArg, templateKey, templateKey, now, now)
	for _, perm := range perms {
		s.exec(`INSERT INTO role_permissions (role_id, permission) VALUES (?, ?)`, roleID, perm)
	}
}

func (s *authzServerSeed) assign(userID, roleID string) {
	s.t.Helper()
	s.exec(`INSERT INTO user_roles (user_id, role_id, assigned_by, created_at) VALUES (?, ?, NULL, ?)`, userID, roleID, s.now())
}

func (s *authzServerSeed) member(teamID, userID, role string) {
	s.t.Helper()
	now := s.now()
	s.exec(`INSERT INTO team_members (team_id, user_id, role, source, identity_provider_id, created_at, updated_at)
		VALUES (?, ?, ?, 'manual', NULL, ?, ?)`, teamID, userID, role, now, now)
}

func (s *authzServerSeed) grant(envID, subjectType, subjectID, permission string) {
	s.t.Helper()
	now := s.now()
	s.seq++
	s.exec(`INSERT INTO environment_grants (id, env_id, subject_type, subject_id, permission, granted_by, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, NULL, ?, ?)`, fmt.Sprintf("grant-%d", s.seq), envID, subjectType, subjectID, permission, now, now)
}

func (s *authzServerSeed) exception(envID, subjectType, subjectID, permission string, expiresAt int64) {
	s.t.Helper()
	now := s.now()
	s.seq++
	s.exec(`INSERT INTO environment_grant_exceptions
		(id, env_id, subject_type, subject_id, permission, reason, expires_at, granted_by, revoked_at, revoked_by, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, 'server-test', ?, NULL, NULL, NULL, ?, ?)`,
		fmt.Sprintf("exc-%d", s.seq), envID, subjectType, subjectID, permission, expiresAt, now, now)
}

func (s *authzServerSeed) ownership(envID, kind, objectID, ownerType, ownerID string) {
	s.t.Helper()
	now := s.now()
	s.exec(`INSERT INTO object_ownership
		(env_id, object_kind, object_id, owner_type, owner_id, claimed_by, claimed_at, last_seen_at, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, NULL, ?, NULL, ?, ?)`, envID, kind, objectID, ownerType, ownerID, now, now, now)
}

func (s *authzServerSeed) apiKey(id, scope, ownerID, teamID, permsJSON string) {
	s.t.Helper()
	now := s.now()
	var teamArg any
	if teamID != "" {
		teamArg = teamID
	}
	s.exec(`INSERT INTO api_keys
		(id, scope, owner_user_id, team_id, name, token_prefix, token_hash, permissions, expires_at, last_used_at, revoked_at, revoked_reason, created_at, updated_at)
		VALUES (?, ?, ?, ?, 'test key', 'cnx_12345678', ?, ?, NULL, NULL, NULL, NULL, ?, ?)`,
		id, scope, ownerID, teamArg, "hash-"+id, permsJSON, now, now)
}

func authzUUID(n int) string {
	return fmt.Sprintf("019bf3d0-7c8a-7b2e-9a41-%012x", n)
}

func authzDo(h http.Handler, method, target, userID, apiKeyID string, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "https://app.example.com"+target, nil)
	if userID != "" {
		req.AddCookie(&http.Cookie{Name: "__Host-containix_session", Value: "sess:" + userID})
	}
	if apiKeyID != "" {
		req.Header.Set("Authorization", "Bearer key:"+apiKeyID)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func authzEnvelope(t *testing.T, rec *httptest.ResponseRecorder) core.Envelope {
	t.Helper()
	var env core.Envelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode envelope: %v body=%s", err, rec.Body.String())
	}
	if err := env.Validate(); err != nil {
		t.Fatalf("invalid envelope: %v body=%s", err, rec.Body.String())
	}
	return env
}

func TestServerRealAuthorizerAccessSurfaceProtectedRoutesAndElevation(t *testing.T) {
	testdb.EachDialect(t, func(t *testing.T, db *testdb.DB) {
		st := db.Open(t)
		seed := &authzServerSeed{t: t, st: st}
		env1, env2, envMissing := authzUUID(1), authzUUID(2), authzUUID(3)
		teamA, teamB, teamMissing, teamObj := authzUUID(30), authzUUID(31), authzUUID(32), authzUUID(33)
		seed.env(env1)
		seed.env(env2)
		seed.team(teamA)
		seed.team(teamB)
		seed.team(teamObj)

		admin, viewer, operator, teamOwner, plain, ownerObj, otherObj :=
			authzUUID(40), authzUUID(41), authzUUID(42), authzUUID(43), authzUUID(44), authzUUID(45), authzUUID(46)
		for _, id := range []string{admin, viewer, operator, teamOwner, plain, ownerObj, otherObj} {
			seed.user(id)
		}
		roleAdmin, roleViewer, roleOperator := authzUUID(50), authzUUID(51), authzUUID(52)
		seed.builtinRole(roleAdmin, "", authz.TemplatePlatformAdmin)
		seed.builtinRole(roleViewer, "", authz.TemplatePlatformViewer)
		seed.builtinRole(roleOperator, "", authz.TemplatePlatformOperator)
		seed.assign(admin, roleAdmin)
		seed.assign(viewer, roleViewer)
		seed.assign(operator, roleOperator)

		roleOwner := authzUUID(53)
		seed.builtinRole(roleOwner, teamA, authz.TemplateTeamOwner)
		seed.assign(teamOwner, roleOwner)
		seed.member(teamA, teamOwner, "owner")
		seed.grant(env1, "team", teamA, "environment:read")

		roleObj := authzUUID(54)
		seed.customRole(roleObj, teamObj, "custom_server_obj", []string{"environment:read", "container:delete"})
		seed.assign(ownerObj, roleObj)
		seed.assign(otherObj, roleObj)
		seed.member(teamObj, ownerObj, "member")
		seed.member(teamObj, otherObj, "member")
		seed.grant(env1, "team", teamObj, "environment:use")
		seed.ownership(env1, "container", "owned-container", "user", ownerObj)

		keyAdmin := authzUUID(60)
		seed.apiKey(keyAdmin, "personal", admin, "", `["settings:read","team:read"]`)
		keyElev := authzUUID(61)
		seed.apiKey(keyElev, "personal", admin, "", `["node_file:update"]`)
		keyElevOther := authzUUID(62)
		seed.apiKey(keyElevOther, "personal", admin, "", `["settings:read"]`)
		keyTeam := authzUUID(63)
		seed.apiKey(keyTeam, "team", teamOwner, teamA, `["container:list","container:read","team:read"]`)

		settingsSvc, err := settings.NewService(st)
		if err != nil {
			t.Fatal(err)
		}
		sink := &authzTestSink{}
		engine, err := authzengine.NewEngine(st, authzengine.WithAuditSink(sink))
		if err != nil {
			t.Fatal(err)
		}
		var elevationHandlerCalls atomic.Int64
		cfg := serverTestConfig(config.RoleAll)
		cfg.PublicOrigin = "https://app.example.com"
		h, err := server.NewHandler(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)),
			server.WithAssets(testUIAssets()),
			server.WithSettingsService(settingsSvc),
			server.WithAuthorizer(engine),
			server.WithGateServices(httpx.GateServices{Authenticator: authzTestAuth{}, AuditSink: sink}),
			server.WithRouteSetup(func(reg *httpx.Registry) error {
				demoList := httpx.RouteMeta{
					ID: "api.demo.list", OperationID: "demoList", Method: http.MethodGet, Path: "/api/v1/demo-list",
					Surface: httpx.MetaSurfaceAPI, Auth: httpx.MetaAuthSessionOrAPIKey, Module: "",
					Permission: "container:list", Scope: httpx.MetaScopePlatform, CSRF: httpx.MetaCSRFNone,
					Elevation: httpx.MetaElevationNone,
					Audit:     []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial},
					RateLimit: httpx.MetaRateLimitAPIDefault, Concurrency: httpx.MetaConcurrencyNone,
					Idempotency: httpx.MetaIdempotencyNone,
				}
				if err := reg.Register(demoList, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(http.StatusOK)
				})); err != nil {
					return err
				}
				envTags := httpx.RouteMeta{
					ID: "api.environment.tags.get", OperationID: "getEnvironmentTags", Method: http.MethodGet,
					Path: "/api/v1/environments/{envId}/tags", Surface: httpx.MetaSurfaceAPI,
					Auth: httpx.MetaAuthSessionOrAPIKey, Permission: "environment:read",
					Scope: httpx.MetaScopeEnvironment, CSRF: httpx.MetaCSRFNone,
					Elevation: httpx.MetaElevationNone, Audit: []string{httpx.AuditTokenDenial},
					RateLimit: httpx.MetaRateLimitAPIDefault, Concurrency: httpx.MetaConcurrencyNone,
					Idempotency: httpx.MetaIdempotencyNone,
				}
				if err := reg.Register(envTags, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(http.StatusOK)
				})); err != nil {
					return err
				}
				objectDelete := httpx.RouteMeta{
					ID: "api.demo.container.delete", OperationID: "demoContainerDelete", Method: http.MethodGet,
					Path: "/api/v1/docker/{envId}/containers/{id}", Surface: httpx.MetaSurfaceAPI,
					Auth: httpx.MetaAuthSessionOrAPIKey, Permission: "container:delete", Scope: httpx.MetaScopeObject,
					CSRF: httpx.MetaCSRFNone, Elevation: httpx.MetaElevationNone, Audit: []string{httpx.AuditTokenDenial},
					RateLimit: httpx.MetaRateLimitAPIDefault, Concurrency: httpx.MetaConcurrencyNone,
					Idempotency: httpx.MetaIdempotencyNone,
				}
				if err := reg.Register(objectDelete, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(http.StatusOK)
				})); err != nil {
					return err
				}
				elevationDemo := httpx.RouteMeta{
					ID: "api.demo.elevation", OperationID: "demoElevation", Method: http.MethodGet,
					Path: "/api/v1/environments/{envId}/elevation-demo", Surface: httpx.MetaSurfaceAPI,
					Auth: httpx.MetaAuthSessionOrAPIKey, Permission: "node_file:update", Scope: httpx.MetaScopeObject,
					CSRF: httpx.MetaCSRFNone, Elevation: httpx.MetaElevationRequired,
					Audit:     []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial},
					RateLimit: httpx.MetaRateLimitAPIDefault, Concurrency: httpx.MetaConcurrencyNone,
					Idempotency: httpx.MetaIdempotencyNone,
				}
				return reg.Register(elevationDemo, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					elevationHandlerCalls.Add(1)
					w.WriteHeader(http.StatusOK)
				}))
			}),
		)
		if err != nil {
			t.Fatal(err)
		}

		// /access-surface：平台管理员 200 scope=platform permissions=["*"]。
		rec := authzDo(h, http.MethodGet, "/api/v1/access-surface", admin, "", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("admin access-surface = %d body=%s", rec.Code, rec.Body.String())
		}
		var surface struct {
			Scope       string   `json:"scope"`
			Allowed     []string `json:"allowed"`
			Permissions []string `json:"permissions"`
		}
		if err := json.Unmarshal(authzEnvelope(t, rec).Data, &surface); err != nil {
			t.Fatal(err)
		}
		if surface.Scope != "platform" || len(surface.Permissions) != 1 || surface.Permissions[0] != "*" {
			t.Fatalf("admin access-surface data = %+v", surface)
		}
		allowedJoined := strings.Join(surface.Allowed, ",")
		if !strings.Contains(allowedJoined, "api.access_surface.get") || !strings.Contains(allowedJoined, "api.settings.get") {
			t.Fatalf("admin allowed = %v", surface.Allowed)
		}

		// 团队成员：team env 作用域校验；不可访问/不存在环境 403 不泄露存在性。
		rec = authzDo(h, http.MethodGet, "/api/v1/access-surface?team_id="+teamA, teamOwner, "", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("teamOwner team access-surface = %d body=%s", rec.Code, rec.Body.String())
		}
		if err := json.Unmarshal(authzEnvelope(t, rec).Data, &surface); err != nil {
			t.Fatal(err)
		}
		if surface.Scope != "team" || len(surface.Permissions) == 0 || !containsPerm(surface.Permissions, "container:read") {
			t.Fatalf("teamOwner team access-surface data = %+v", surface)
		}
		rec = authzDo(h, http.MethodGet, "/api/v1/access-surface?env_id="+env1, teamOwner, "", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("teamOwner env access-surface = %d body=%s", rec.Code, rec.Body.String())
		}
		if err := json.Unmarshal(authzEnvelope(t, rec).Data, &surface); err != nil {
			t.Fatal(err)
		}
		if surface.Scope != "environment" || !containsPerm(surface.Permissions, "container:read") || containsPerm(surface.Permissions, "container:create") {
			t.Fatalf("teamOwner env access-surface data = %+v", surface)
		}
		// 团队只有 env read 级别：敏感 tags 页面不在访问面 allowed，后端路由 403。
		if containsPerm(surface.Allowed, "api.environment.tags.get") {
			t.Fatalf("sensitive tags route leaked in access-surface at read level: %v", surface.Allowed)
		}
		rec = authzDo(h, http.MethodGet, "/api/v1/environments/"+env1+"/tags", teamOwner, "", nil)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("teamOwner tags at read level = %d body=%s", rec.Code, rec.Body.String())
		}
		// 有效 manage 例外提升后：访问面与后端一致放行敏感页面。
		seed.exception(env1, "team", teamA, "environment:manage", seed.now()+3_600_000)
		rec = authzDo(h, http.MethodGet, "/api/v1/access-surface?env_id="+env1, teamOwner, "", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("teamOwner manage env access-surface = %d body=%s", rec.Code, rec.Body.String())
		}
		if err := json.Unmarshal(authzEnvelope(t, rec).Data, &surface); err != nil {
			t.Fatal(err)
		}
		if !containsPerm(surface.Allowed, "api.environment.tags.get") {
			t.Fatalf("sensitive tags route missing at manage level: %v", surface.Allowed)
		}
		rec = authzDo(h, http.MethodGet, "/api/v1/environments/"+env1+"/tags", teamOwner, "", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("teamOwner tags at manage level = %d body=%s", rec.Code, rec.Body.String())
		}
		for _, path := range []string{
			"/api/v1/access-surface?env_id=" + env2,
			"/api/v1/access-surface?team_id=" + teamB,
			"/api/v1/access-surface?env_id=" + envMissing,
			"/api/v1/access-surface?team_id=" + teamMissing,
		} {
			rec = authzDo(h, http.MethodGet, path, teamOwner, "", nil)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("inaccessible %s = %d body=%s", path, rec.Code, rec.Body.String())
			}
		}
		// 无平台角色且未选择作用域 -> 422 team_id required。
		rec = authzDo(h, http.MethodGet, "/api/v1/access-surface", plain, "", nil)
		if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), `"field":"team_id"`) ||
			!strings.Contains(rec.Body.String(), `"code":"required"`) {
			t.Fatalf("plain access-surface = %d body=%s", rec.Code, rec.Body.String())
		}

		// 受保护路由：settings:read 依据平台通道动作；拒绝由网关写一次 denial 审计，不重复。
		rec = authzDo(h, http.MethodGet, "/api/v1/settings", admin, "", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("admin settings = %d body=%s", rec.Code, rec.Body.String())
		}
		rec = authzDo(h, http.MethodGet, "/api/v1/settings", viewer, "", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("viewer settings = %d body=%s", rec.Code, rec.Body.String())
		}
		sink.reset()
		rec = authzDo(h, http.MethodGet, "/api/v1/settings", plain, "", nil)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"code":"FORBIDDEN"`) {
			t.Fatalf("plain settings = %d body=%s", rec.Code, rec.Body.String())
		}
		events := sink.snapshot()
		if len(events) != 1 || events[0].Outcome != "denied" || events[0].RouteID != "api.settings.get" || events[0].Reason != "forbidden" {
			t.Fatalf("plain settings denial audit = %+v", events)
		}

		// 平台只读通道集合访问写一条 allow 审计；管理员不写。
		sink.reset()
		rec = authzDo(h, http.MethodGet, "/api/v1/demo-list", viewer, "", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("viewer demo-list = %d body=%s", rec.Code, rec.Body.String())
		}
		events = sink.snapshot()
		if len(events) != 1 || events[0].Outcome != "allow" || events[0].RouteID != "api.demo.list" || events[0].Reason != "platform_read_only_access" {
			t.Fatalf("viewer demo-list allow audit = %+v", events)
		}
		sink.reset()
		rec = authzDo(h, http.MethodGet, "/api/v1/demo-list", admin, "", nil)
		if rec.Code != http.StatusOK || len(sink.snapshot()) != 0 {
			t.Fatalf("admin demo-list = %d events=%+v", rec.Code, sink.snapshot())
		}

		// 对象层：归属者放行；无权限者与不存在对象统一 404 同响应体，审计 object_denied 仅一次。
		rec = authzDo(h, http.MethodGet, "/api/v1/docker/"+env1+"/containers/owned-container", ownerObj, "", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("owner object delete route = %d body=%s", rec.Code, rec.Body.String())
		}
		sink.reset()
		deniedRec := authzDo(h, http.MethodGet, "/api/v1/docker/"+env1+"/containers/owned-container", otherObj, "", nil)
		if deniedRec.Code != http.StatusNotFound {
			t.Fatalf("other object delete route = %d body=%s", deniedRec.Code, deniedRec.Body.String())
		}
		missingRec := authzDo(h, http.MethodGet, "/api/v1/docker/"+envMissing+"/containers/owned-container", otherObj, "", nil)
		if missingRec.Code != http.StatusNotFound {
			t.Fatalf("missing object delete route = %d body=%s", missingRec.Code, missingRec.Body.String())
		}
		deniedEnv := authzEnvelope(t, deniedRec)
		missingEnv := authzEnvelope(t, missingRec)
		if deniedEnv.Code != core.CodeNotFound || missingEnv.Code != core.CodeNotFound ||
			deniedEnv.Message != missingEnv.Message || string(deniedEnv.Data) != string(missingEnv.Data) ||
			strings.Contains(deniedRec.Body.String(), "owned-container") {
			t.Fatalf("object denial not anti-enumerated: denied=%s missing=%s", deniedRec.Body.String(), missingRec.Body.String())
		}
		events = sink.snapshot()
		if len(events) != 2 || events[0].Outcome != "denied" || events[0].Reason != "object_denied" ||
			events[1].Reason != "object_denied" || events[0].RouteID != "api.demo.container.delete" {
			t.Fatalf("object denial audit = %+v", events)
		}

		// elevation=required：先授权再校验 break-glass；仅 platform_admin 用户会话 + 有效头放行。
		elevPath := "/api/v1/environments/" + env1 + "/elevation-demo"
		elevHeaders := map[string]string{
			"X-Containix-Elevation-Reason":  "maintenance window",
			"X-Containix-Elevation-Seconds": "300",
		}
		sink.reset()
		rec = authzDo(h, http.MethodGet, elevPath, admin, "", elevHeaders)
		if rec.Code != http.StatusOK || elevationHandlerCalls.Load() != 1 {
			t.Fatalf("admin elevation = %d calls=%d body=%s", rec.Code, elevationHandlerCalls.Load(), rec.Body.String())
		}
		events = sink.snapshot()
		if len(events) != 1 || events[0].Outcome != "elevation_granted" || events[0].Elevation.Reason != "maintenance window" ||
			events[0].Elevation.Seconds != 300 || events[0].RouteID != "api.demo.elevation" {
			t.Fatalf("elevation granted audit = %+v", events)
		}
		sink.reset()
		rec = authzDo(h, http.MethodGet, elevPath, admin, "", nil)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"code":"ELEVATION_REQUIRED"`) ||
			elevationHandlerCalls.Load() != 1 {
			t.Fatalf("admin elevation missing headers = %d calls=%d body=%s", rec.Code, elevationHandlerCalls.Load(), rec.Body.String())
		}
		// 非管理员（即使有 elevation 头）在授权阶段被拒绝，不返回 ELEVATION_REQUIRED 细节。
		sink.reset()
		rec = authzDo(h, http.MethodGet, elevPath, operator, "", elevHeaders)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"code":"FORBIDDEN"`) ||
			elevationHandlerCalls.Load() != 1 {
			t.Fatalf("operator elevation = %d calls=%d body=%s", rec.Code, elevationHandlerCalls.Load(), rec.Body.String())
		}
		// API Key：先完成 permission 授权，再由网关 elevation 阶段返回 ELEVATION_REQUIRED。
		rec = authzDo(h, http.MethodGet, elevPath, "", keyElev, elevHeaders)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"code":"ELEVATION_REQUIRED"`) ||
			elevationHandlerCalls.Load() != 1 {
			t.Fatalf("api key elevation = %d calls=%d body=%s", rec.Code, elevationHandlerCalls.Load(), rec.Body.String())
		}
		rec = authzDo(h, http.MethodGet, elevPath, "", keyElevOther, elevHeaders)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"code":"FORBIDDEN"`) {
			t.Fatalf("api key without permission elevation = %d body=%s", rec.Code, rec.Body.String())
		}

		// API Key 主体接入真实 Authorizer：个人密钥能力收窄、/access-surface 作用域、团队密钥平台资源 403。
		rec = authzDo(h, http.MethodGet, "/api/v1/settings", "", keyAdmin, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("personal api key settings = %d body=%s", rec.Code, rec.Body.String())
		}
		rec = authzDo(h, http.MethodGet, "/api/v1/access-surface", "", keyAdmin, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("personal api key access-surface = %d body=%s", rec.Code, rec.Body.String())
		}
		if err := json.Unmarshal(authzEnvelope(t, rec).Data, &surface); err != nil {
			t.Fatal(err)
		}
		wantPerms := []string{"settings:read", "team:read"}
		if surface.Scope != "platform" || len(surface.Permissions) != len(wantPerms) {
			t.Fatalf("personal api key access-surface data = %+v", surface)
		}
		gotPerms := append([]string(nil), surface.Permissions...)
		sort.Strings(gotPerms)
		for i := range wantPerms {
			if gotPerms[i] != wantPerms[i] {
				t.Fatalf("personal api key perms = %v, want %v", gotPerms, wantPerms)
			}
		}
		rec = authzDo(h, http.MethodGet, "/api/v1/demo-list", "", keyTeam, nil)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("team key platform route = %d body=%s", rec.Code, rec.Body.String())
		}
		rec = authzDo(h, http.MethodGet, "/api/v1/access-surface?team_id="+teamA, "", keyTeam, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("team key team access-surface = %d body=%s", rec.Code, rec.Body.String())
		}
		if err := json.Unmarshal(authzEnvelope(t, rec).Data, &surface); err != nil {
			t.Fatal(err)
		}
		if surface.Scope != "team" || !containsPerm(surface.Permissions, "container:list") || !containsPerm(surface.Permissions, "team:read") {
			t.Fatalf("team key access-surface data = %+v", surface)
		}
		rec = authzDo(h, http.MethodGet, "/api/v1/access-surface", "", keyTeam, nil)
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("team key platform access-surface = %d body=%s", rec.Code, rec.Body.String())
		}
	})
}

func containsPerm(perms []string, want string) bool {
	for _, perm := range perms {
		if perm == want {
			return true
		}
	}
	return false
}

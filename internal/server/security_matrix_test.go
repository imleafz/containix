package server_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/imleafz/containix/internal/audit"
	"github.com/imleafz/containix/internal/authz"
	"github.com/imleafz/containix/internal/authzengine"
	"github.com/imleafz/containix/internal/config"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/metrics"
	"github.com/imleafz/containix/internal/server"
	"github.com/imleafz/containix/internal/settings"
	"github.com/imleafz/containix/internal/store"
	"github.com/imleafz/containix/internal/testutil/testdb"
)

type matrixFixture struct {
	t        *testing.T
	st       *store.Store
	seed     *authzServerSeed
	h        http.Handler
	engine   *authzengine.Engine
	writer   *audit.Writer
	sink     *audit.Sink
	baseline *metrics.Baseline
	settings *settings.Service
}

type matrixFixtureOptions struct {
	writerOptions audit.WriterOptions
	auditSink     httpx.AuditSink // 可选覆盖（用于审计写入失败 fail-closed 测试）
}

func newMatrixFixture(t *testing.T, db *testdb.DB, opts matrixFixtureOptions) *matrixFixture {
	t.Helper()
	st := db.Open(t)
	seed := &authzServerSeed{t: t, st: st}
	baseline := metrics.NewBaseline("test", "all", "1.27.5")
	writerOpts := opts.writerOptions
	writerOpts.ReplicaID = "matrix-replica"
	if writerOpts.Metrics == nil {
		writerOpts.Metrics = baseline
	}
	writer, err := audit.NewWriter(st, writerOpts)
	if err != nil {
		t.Fatalf("audit.NewWriter: %v", err)
	}
	sink := &audit.Sink{Writer: writer, Metrics: baseline}
	var gateSink httpx.AuditSink = sink
	if opts.auditSink != nil {
		gateSink = opts.auditSink
	}
	engine, err := authzengine.NewEngine(st, authzengine.WithAuditSink(gateSink))
	if err != nil {
		t.Fatalf("authzengine.NewEngine: %v", err)
	}
	settingsSvc, err := settings.NewService(st, settings.WithAuditRecorder(matrixSettingsAudit{writer: writer}))
	if err != nil {
		t.Fatalf("settings.NewService: %v", err)
	}
	f := &matrixFixture{
		t: t, st: st, seed: seed, engine: engine, writer: writer, sink: sink,
		baseline: baseline, settings: settingsSvc,
	}
	cfg := serverTestConfig(config.RoleAll)
	cfg.PublicOrigin = "https://app.example.com"
	h, err := server.NewHandler(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)),
		server.WithAssets(testUIAssets()),
		server.WithSettingsService(settingsSvc),
		server.WithAuthorizer(engine),
		server.WithGateServices(httpx.GateServices{Authenticator: authzTestAuth{}, AuditSink: gateSink}),
		server.WithRouteSetup(f.registerMatrixRoutes),
	)
	if err != nil {
		t.Fatalf("server.NewHandler: %v", err)
	}
	f.h = h
	return f
}

// matrixSettingsAudit 与 app.NewWithStore 使用同一 settings.updated 映射语义（等价装配）。
type matrixSettingsAudit struct{ writer *audit.Writer }

func (a matrixSettingsAudit) RecordSettingsUpdate(ctx context.Context, tx store.Tx, ev settings.AuditEvent) error {
	resourceID := ev.ResourceID
	if resourceID == "" {
		resourceID = settings.AuditResourceIDSystemSettings
	}
	entry := audit.Entry{
		Action:       string(audit.ActionSettingsUpdated),
		Outcome:      audit.OutcomeSuccess,
		ActorType:    audit.ActorUser,
		ResourceType: string(audit.ResourceSettings),
		ResourceID:   resourceID,
		Details: map[string]any{
			"changes": append([]string(nil), ev.Changes...),
			"version": ev.Version,
		},
		RequestID: ev.RequestID,
	}
	if ev.ActorID != "" {
		id := ev.ActorID
		entry.ActorID = &id
	}
	_, err := a.writer.AppendTx(ctx, tx, entry)
	return err
}

func (a matrixSettingsAudit) CommitAuditTx(ctx context.Context, tx store.Tx) error {
	return a.writer.Commit(ctx, tx)
}

type matrixIDs struct {
	env1, env2, envDeleted, envMissing       string
	teamA, teamB, teamC, teamMissing         string
	admin, viewer, operator, plain           string
	teamOwner, ownerObj, otherObj, teamBUser string
	managerObj, customElev                   string
	keyOwnerDelete, keyOwnerListOnly         string
	keyElev, keyElevOther, keyAdmin          string
	objUserOwned, objTeamOwned               string
	objOtherOwned, objUnowned                string
}

func seedMatrix(s *authzServerSeed) matrixIDs {
	var ids matrixIDs
	ids.env1, ids.env2, ids.envDeleted, ids.envMissing = authzUUID(1), authzUUID(2), authzUUID(3), authzUUID(4)
	ids.teamA, ids.teamB, ids.teamC, ids.teamMissing = authzUUID(30), authzUUID(31), authzUUID(32), authzUUID(33)
	ids.admin, ids.viewer, ids.operator, ids.plain = authzUUID(40), authzUUID(41), authzUUID(42), authzUUID(43)
	ids.teamOwner, ids.ownerObj, ids.otherObj, ids.teamBUser = authzUUID(44), authzUUID(45), authzUUID(46), authzUUID(47)
	ids.managerObj, ids.customElev = authzUUID(48), authzUUID(49)
	for _, id := range []string{ids.env1, ids.env2, ids.envDeleted} {
		s.env(id)
	}
	s.exec(`UPDATE environments SET deleted_at = ? WHERE id = ?`, s.now(), ids.envDeleted)
	for _, id := range []string{ids.teamA, ids.teamB, ids.teamC} {
		s.team(id)
	}
	for _, id := range []string{ids.admin, ids.viewer, ids.operator, ids.plain, ids.teamOwner, ids.ownerObj, ids.otherObj, ids.teamBUser, ids.managerObj, ids.customElev} {
		s.user(id)
	}
	// 平台内置角色。
	roleAdmin, roleViewer, roleOperator := authzUUID(50), authzUUID(51), authzUUID(52)
	s.builtinRole(roleAdmin, "", authz.TemplatePlatformAdmin)
	s.builtinRole(roleViewer, "", authz.TemplatePlatformViewer)
	s.builtinRole(roleOperator, "", authz.TemplatePlatformOperator)
	s.assign(ids.admin, roleAdmin)
	s.assign(ids.viewer, roleViewer)
	s.assign(ids.operator, roleOperator)
	// 非 platform_admin 但具备 node_file:update 动作与环境 manage 范围的自定义平台角色。
	roleCustomElev := authzUUID(57)
	s.customRole(roleCustomElev, "", "custom_matrix_elev", []string{"environment:read", "node_file:update"})
	s.assign(ids.customElev, roleCustomElev)
	s.grant(ids.env1, "user", ids.customElev, "environment:manage")

	// 团队 A owner（team:read/environment:read）。
	roleTeamOwner := authzUUID(53)
	s.builtinRole(roleTeamOwner, ids.teamA, authz.TemplateTeamOwner)
	s.assign(ids.teamOwner, roleTeamOwner)
	s.member(ids.teamA, ids.teamOwner, "owner")
	s.grant(ids.env1, "team", ids.teamA, "environment:read")

	// 团队 A 对象操作角色；团队 B 同权限但独立通道；团队 C 拥有环境 manage 级别。
	objPerms := []string{"environment:read", "container:list", "container:read", "container:delete", "container:share"}
	roleObjA, roleObjB, roleObjC := authzUUID(54), authzUUID(55), authzUUID(56)
	s.customRole(roleObjA, ids.teamA, "custom_matrix_a", objPerms)
	s.customRole(roleObjB, ids.teamB, "custom_matrix_b", objPerms)
	s.customRole(roleObjC, ids.teamC, "custom_matrix_c", objPerms)
	for _, userID := range []string{ids.ownerObj, ids.otherObj} {
		s.assign(userID, roleObjA)
		s.member(ids.teamA, userID, "member")
	}
	s.assign(ids.teamBUser, roleObjB)
	s.member(ids.teamB, ids.teamBUser, "member")
	s.assign(ids.managerObj, roleObjC)
	s.member(ids.teamC, ids.managerObj, "member")
	s.grant(ids.env1, "team", ids.teamA, "environment:use")
	s.grant(ids.env1, "team", ids.teamB, "environment:use")
	s.grant(ids.env1, "team", ids.teamC, "environment:manage")

	ids.objUserOwned, ids.objTeamOwned = "obj-user-owned", "obj-team-owned"
	ids.objOtherOwned, ids.objUnowned = "obj-other-owned", "obj-unowned"
	s.ownership(ids.env1, "container", ids.objUserOwned, "user", ids.ownerObj)
	s.ownership(ids.env1, "container", ids.objTeamOwned, "team", ids.teamA)
	s.ownership(ids.env1, "container", ids.objOtherOwned, "user", ids.otherObj)
	// object_shares 仅 reference，不能授予更新/删除/exec/share。
	s.exec(`INSERT INTO object_shares (id, env_id, object_kind, object_id, grantee_type, grantee_id, permission, granted_by, created_at)
		VALUES (?, ?, 'container', ?, 'user', ?, 'reference', NULL, ?)`,
		"share-matrix-1", ids.env1, ids.objUserOwned, ids.otherObj, s.now())

	ids.keyOwnerDelete, ids.keyOwnerListOnly = authzUUID(60), authzUUID(61)
	ids.keyElev, ids.keyElevOther, ids.keyAdmin = authzUUID(62), authzUUID(63), authzUUID(64)
	s.apiKey(ids.keyOwnerDelete, "personal", ids.ownerObj, "", `["container:delete","container:read"]`)
	s.apiKey(ids.keyOwnerListOnly, "personal", ids.ownerObj, "", `["container:list"]`)
	s.apiKey(ids.keyElev, "personal", ids.admin, "", `["node_file:update"]`)
	s.apiKey(ids.keyElevOther, "personal", ids.admin, "", `["settings:read"]`)
	s.apiKey(ids.keyAdmin, "personal", ids.admin, "", `[]`)
	return ids
}

func matrixAPIMeta(id, op, method, path, permission string, scope httpx.MetaScope, auth httpx.MetaAuth, elevation httpx.MetaElevation) httpx.RouteMeta {
	csrf := httpx.MetaCSRFNone
	if method != http.MethodGet && auth != httpx.MetaAuthAPIKey {
		csrf = httpx.MetaCSRFRequired
	}
	return httpx.RouteMeta{
		ID: id, OperationID: op, Method: method, Path: path,
		Surface: httpx.MetaSurfaceAPI, Auth: auth,
		Permission: permission, Scope: scope, CSRF: csrf, Elevation: elevation,
		Audit:     []string{httpx.AuditTokenDenial},
		RateLimit: httpx.MetaRateLimitAPIDefault, Concurrency: httpx.MetaConcurrencyNone,
		Idempotency: httpx.MetaIdempotencyNone,
	}
}

func (f *matrixFixture) registerMatrixRoutes(reg *httpx.Registry) error {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	batchHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, ok := httpx.PrincipalFromContext(r.Context())
		if !ok {
			httpx.WriteError(w, r, core.New(core.CodeUnauthenticated), httpx.RequestID(r.Context()))
			return
		}
		idsRaw := strings.TrimSpace(r.URL.Query().Get("ids"))
		var ids []string
		if idsRaw != "" {
			ids = strings.Split(idsRaw, ",")
		}
		if err := f.engine.AuthorizeObjects(r.Context(), principal, r.PathValue("envId"), "container", ids, "container:delete"); err != nil {
			appErr := core.New(core.CodeForbidden)
			if e, ok := core.AsError(err); ok {
				appErr = e
			}
			httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
			return
		}
		// 全部预检通过后才产生副作用（删除归属行模拟批量变更）。
		for _, id := range ids {
			if _, err := f.st.Exec(r.Context(), `DELETE FROM object_ownership WHERE env_id = ? AND object_kind = 'container' AND object_id = ?`, r.PathValue("envId"), id); err != nil {
				httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
				return
			}
		}
		w.WriteHeader(http.StatusOK)
	})
	routes := []struct {
		meta    httpx.RouteMeta
		handler http.Handler
	}{
		{
			matrixAPIMeta("api.test.environment.get", "testGetEnvironment", http.MethodGet, "/api/v1/environments/{envId}", "environment:read", httpx.MetaScopeEnvironment, httpx.MetaAuthSessionOrAPIKey, httpx.MetaElevationNone),
			ok,
		},
		{
			matrixAPIMeta("api.test.team.get", "testGetTeam", http.MethodGet, "/api/v1/_matrix/teams/{id}", "team:read", httpx.MetaScopeTeam, httpx.MetaAuthSessionOrAPIKey, httpx.MetaElevationNone),
			ok,
		},
		{
			matrixAPIMeta("api.test.containers.list", "testListContainers", http.MethodGet, "/api/v1/docker/{envId}/containers", "container:list", httpx.MetaScopeEnvironment, httpx.MetaAuthSessionOrAPIKey, httpx.MetaElevationNone),
			ok,
		},
		{
			matrixAPIMeta("api.test.container.read", "testReadContainer", http.MethodGet, "/api/v1/docker/{envId}/containers/{id}/inspect", "container:read", httpx.MetaScopeObject, httpx.MetaAuthSessionOrAPIKey, httpx.MetaElevationNone),
			ok,
		},
		{
			matrixAPIMeta("api.test.container.delete", "testDeleteContainer", http.MethodGet, "/api/v1/docker/{envId}/containers/{id}", "container:delete", httpx.MetaScopeObject, httpx.MetaAuthSessionOrAPIKey, httpx.MetaElevationNone),
			ok,
		},
		{
			matrixAPIMeta("api.test.batch.delete", "testBatchDeleteContainers", http.MethodPost, "/api/v1/docker/{envId}/containers/batch", "container:delete", httpx.MetaScopeObject, httpx.MetaAuthAPIKey, httpx.MetaElevationNone),
			batchHandler,
		},
		{
			matrixAPIMeta("api.test.elevation", "testElevation", http.MethodGet, "/api/v1/environments/{envId}/elevation-demo", "node_file:update", httpx.MetaScopeObject, httpx.MetaAuthSessionOrAPIKey, httpx.MetaElevationRequired),
			ok,
		},
	}
	for _, rt := range routes {
		if rt.meta.ID == "api.test.elevation" {
			rt.meta.Audit = []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}
		}
		if err := reg.Register(rt.meta, rt.handler); err != nil {
			return err
		}
	}
	return nil
}

func (f *matrixFixture) auditCount(action string, where string, args ...any) int64 {
	f.t.Helper()
	q := `SELECT COUNT(*) FROM audit_logs WHERE action = ?`
	if where != "" {
		q += " AND " + where
	}
	fullArgs := append([]any{action}, args...)
	var n int64
	if err := f.st.QueryRow(context.Background(), q, fullArgs...).Scan(&n); err != nil {
		f.t.Fatalf("auditCount(%q, %q): %v", action, where, err)
	}
	return n
}

func (f *matrixFixture) totalAudit() int64 {
	f.t.Helper()
	var n int64
	if err := f.st.QueryRow(context.Background(), `SELECT COUNT(*) FROM audit_logs`).Scan(&n); err != nil {
		f.t.Fatalf("totalAudit: %v", err)
	}
	return n
}

func (f *matrixFixture) latestDetails(action string, where string, args ...any) string {
	f.t.Helper()
	q := `SELECT details FROM audit_logs WHERE action = ?`
	if where != "" {
		q += " AND " + where
	}
	q += " ORDER BY chain_seq DESC LIMIT 1"
	fullArgs := append([]any{action}, args...)
	var details string
	if err := f.st.QueryRow(context.Background(), q, fullArgs...).Scan(&details); err != nil {
		f.t.Fatalf("latestDetails(%q, %q): %v", action, where, err)
	}
	return details
}

func decodeMatrixEnvelope(t *testing.T, rec *httptest.ResponseRecorder) core.Envelope {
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

func assertUniformNotFound(t *testing.T, a, b *httptest.ResponseRecorder) {
	t.Helper()
	envA, envB := decodeMatrixEnvelope(t, a), decodeMatrixEnvelope(t, b)
	if envA.Code != core.CodeNotFound || envB.Code != core.CodeNotFound ||
		envA.Message != envB.Message || string(envA.Data) != string(envB.Data) || len(envA.Data) != 0 {
		t.Fatalf("404 anti-enumeration mismatch: a=%+v b=%+v", envA, envB)
	}
}

func TestServerSecurityMatrixRealEngineBothDialects(t *testing.T) {
	testdb.EachDialect(t, func(t *testing.T, db *testdb.DB) {
		f := newMatrixFixture(t, db, matrixFixtureOptions{})
		ids := seedMatrix(f.seed)
		h := f.h

		// 未认证 401（API Key/Cookie 路由带 Bearer 挑战），缺失凭据不写审计。
		before := f.totalAudit()
		rec := authzDo(h, http.MethodGet, "/api/v1/settings", "", "", nil)
		if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") != core.BearerChallenge {
			t.Fatalf("unauth settings = %d challenge=%q", rec.Code, rec.Header().Get("WWW-Authenticate"))
		}
		if env := decodeMatrixEnvelope(t, rec); env.Code != core.CodeUnauthenticated {
			t.Fatalf("unauth settings envelope = %+v", env)
		}
		if got := f.totalAudit(); got != before {
			t.Fatalf("missing credentials wrote audit rows: before=%d after=%d", before, got)
		}

		// 已认证无权限 403：写 authorization.denied，不写成功审计。
		rec = authzDo(h, http.MethodGet, "/api/v1/settings", ids.plain, "", nil)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("plain settings = %d body=%s", rec.Code, rec.Body.String())
		}
		if env := decodeMatrixEnvelope(t, rec); env.Code != core.CodeForbidden || len(env.Data) != 0 {
			t.Fatalf("plain settings envelope = %+v", env)
		}
		if n := f.auditCount("authorization.denied", "actor_id = ? AND resource_id = '' AND resource_type = ''", ids.plain); n != 1 {
			t.Fatalf("plain settings denial audit rows = %d, want 1", n)
		}
		deniedDetails := f.latestDetails("authorization.denied", "actor_id = ?", ids.plain)
		if !strings.Contains(deniedDetails, `"route_id":"api.settings.get"`) || !strings.Contains(deniedDetails, `"reason":"forbidden"`) {
			t.Fatalf("plain settings denial details = %s", deniedDetails)
		}
		if n := f.auditCount("authorization.access_granted", "actor_id = ?", ids.plain); n != 0 {
			t.Fatalf("unauthorized request got success audit rows = %d", n)
		}

		// 管理员/平台只读通道：成功访问不写拒绝审计；platform_viewer 只读留 allow 审计。
		before = f.totalAudit()
		rec = authzDo(h, http.MethodGet, "/api/v1/settings", ids.admin, "", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("admin settings = %d body=%s", rec.Code, rec.Body.String())
		}
		if got := f.totalAudit(); got != before {
			t.Fatalf("admin settings wrote unexpected audit rows: before=%d after=%d", before, got)
		}
		rec = authzDo(h, http.MethodGet, "/api/v1/settings", ids.viewer, "", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("viewer settings = %d body=%s", rec.Code, rec.Body.String())
		}
		if n := f.auditCount("authorization.access_granted", "actor_id = ? AND details LIKE '%platform_read_only_access%'", ids.viewer); n != 1 {
			t.Fatalf("viewer platform read allow rows = %d, want 1", n)
		}

		// 环境范围/存在性：无范围 403；已删除/不存在统一 404 同体；拒绝写审计。
		rec = authzDo(h, http.MethodGet, "/api/v1/environments/"+ids.env1, ids.teamOwner, "", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("teamOwner env1 = %d body=%s", rec.Code, rec.Body.String())
		}
		rec = authzDo(h, http.MethodGet, "/api/v1/environments/"+ids.env2, ids.teamOwner, "", nil)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("teamOwner env2 = %d body=%s", rec.Code, rec.Body.String())
		}
		envDeleted := authzDo(h, http.MethodGet, "/api/v1/environments/"+ids.envDeleted, ids.teamOwner, "", nil)
		envMissing := authzDo(h, http.MethodGet, "/api/v1/environments/"+ids.envMissing, ids.teamOwner, "", nil)
		if envDeleted.Code != http.StatusNotFound || envMissing.Code != http.StatusNotFound {
			t.Fatalf("env missing/deleted = %d/%d, want 404", envDeleted.Code, envMissing.Code)
		}
		assertUniformNotFound(t, envDeleted, envMissing)
		if strings.Contains(envDeleted.Body.String(), ids.envDeleted) || strings.Contains(envMissing.Body.String(), ids.envMissing) {
			t.Fatal("404 body leaked environment id")
		}
		if n := f.auditCount("authorization.object_denied", "actor_id = ?", ids.teamOwner); n < 2 {
			t.Fatalf("env missing/deleted object_denied rows = %d, want >=2", n)
		}
		if n := f.auditCount("authorization.denied", "actor_id = ? AND details LIKE '%api.test.environment.get%'", ids.teamOwner); n < 1 {
			t.Fatalf("env2 forbidden audit rows = %d, want >=1", n)
		}

		// 团队存在性：成员/平台可读；存在无权 403；不存在 404 与环境 404 同体。
		rec = authzDo(h, http.MethodGet, "/api/v1/_matrix/teams/"+ids.teamA, ids.teamOwner, "", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("teamOwner teamA = %d body=%s", rec.Code, rec.Body.String())
		}
		rec = authzDo(h, http.MethodGet, "/api/v1/_matrix/teams/"+ids.teamB, ids.teamOwner, "", nil)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("teamOwner teamB = %d body=%s", rec.Code, rec.Body.String())
		}
		teamMissing := authzDo(h, http.MethodGet, "/api/v1/_matrix/teams/"+ids.teamMissing, ids.teamOwner, "", nil)
		if teamMissing.Code != http.StatusNotFound {
			t.Fatalf("teamMissing = %d body=%s", teamMissing.Code, teamMissing.Body.String())
		}
		assertUniformNotFound(t, teamMissing, envMissing)
		if n := f.auditCount("authorization.object_denied", "actor_id = ? AND details LIKE '%api.test.team.get%'", ids.teamOwner); n != 1 {
			t.Fatalf("teamMissing object_denied rows = %d, want 1", n)
		}

		// 对象层：列表/详情不按归属隐藏；对象操作非归属者/跨团队/不存在统一 404 同体；
		// 角色动作不足 403（先于对象存在性，不泄露存在性）；环境 manage 可管理全部对象。
		rec = authzDo(h, http.MethodGet, "/api/v1/docker/"+ids.env1+"/containers", ids.ownerObj, "", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("owner list = %d body=%s", rec.Code, rec.Body.String())
		}
		rec = authzDo(h, http.MethodGet, "/api/v1/docker/"+ids.env1+"/containers", ids.otherObj, "", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("other list = %d body=%s", rec.Code, rec.Body.String())
		}
		rec = authzDo(h, http.MethodGet, "/api/v1/docker/"+ids.env1+"/containers/"+ids.objUserOwned+"/inspect", ids.otherObj, "", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("other detail = %d body=%s", rec.Code, rec.Body.String())
		}
		rec = authzDo(h, http.MethodGet, "/api/v1/docker/"+ids.env1+"/containers/"+ids.objUserOwned, ids.ownerObj, "", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("owner object delete route = %d body=%s", rec.Code, rec.Body.String())
		}
		objDenied := authzDo(h, http.MethodGet, "/api/v1/docker/"+ids.env1+"/containers/"+ids.objUserOwned, ids.otherObj, "", nil)
		if objDenied.Code != http.StatusNotFound {
			t.Fatalf("object denied = %d body=%s", objDenied.Code, objDenied.Body.String())
		}
		// 对象无权限 404 与环境/团队不存在 404 响应体一致（统一 NOT_FOUND，不泄露存在性）。
		// 注意 authzengine 按 §5.3 将「无 object_ownership 行」视为无归属对象可用，
		// 对象存在性由 M4 service 层在实际资源查询后返回同形 404；本测试覆盖授权层
		// 对象归属拒绝与平台不存在资源的响应体一致性。
		assertUniformNotFound(t, objDenied, envMissing)
		if strings.Contains(objDenied.Body.String(), ids.objUserOwned) {
			t.Fatal("object 404 leaked object id")
		}
		// 共享仅 reference：otherObj 可引用但不能删除/更新。
		ref, err := f.engine.CanReferenceObject(context.Background(), httpx.Principal{Method: httpx.AuthMethodSession, ActorType: "user", ActorID: ids.otherObj, PrincipalID: "session-other"}, ids.env1, "container", ids.objUserOwned)
		if err != nil || !ref {
			t.Fatalf("shared reference = %v err=%v, want true", ref, err)
		}
		if rec := authzDo(h, http.MethodGet, "/api/v1/docker/"+ids.env1+"/containers/"+ids.objUserOwned, ids.teamBUser, "", nil); rec.Code != http.StatusNotFound {
			t.Fatalf("cross-team object delete = %d body=%s", rec.Code, rec.Body.String())
		}
		if rec := authzDo(h, http.MethodGet, "/api/v1/docker/"+ids.env1+"/containers/"+ids.objTeamOwned, ids.teamBUser, "", nil); rec.Code != http.StatusNotFound {
			t.Fatalf("cross-team team-owned object delete = %d body=%s", rec.Code, rec.Body.String())
		}
		if rec := authzDo(h, http.MethodGet, "/api/v1/docker/"+ids.env1+"/containers/"+ids.objTeamOwned, ids.ownerObj, "", nil); rec.Code != http.StatusOK {
			t.Fatalf("same-team team-owned object delete = %d body=%s", rec.Code, rec.Body.String())
		}
		if rec := authzDo(h, http.MethodGet, "/api/v1/docker/"+ids.env1+"/containers/"+ids.objUserOwned, ids.managerObj, "", nil); rec.Code != http.StatusOK {
			t.Fatalf("environment manage object delete = %d body=%s", rec.Code, rec.Body.String())
		}
		// 动作/范围不足 403：存在与不存在对象均 403，不进入对象曾存在性判断。
		viewerDenied := authzDo(h, http.MethodGet, "/api/v1/docker/"+ids.env1+"/containers/"+ids.objUserOwned, ids.viewer, "", nil)
		viewerMissing := authzDo(h, http.MethodGet, "/api/v1/docker/"+ids.env1+"/containers/missing-object", ids.viewer, "", nil)
		if viewerDenied.Code != http.StatusForbidden || viewerMissing.Code != http.StatusForbidden {
			t.Fatalf("viewer object delete = %d/%d, want 403/403", viewerDenied.Code, viewerMissing.Code)
		}
		if envDenied, envMissing2 := decodeMatrixEnvelope(t, viewerDenied), decodeMatrixEnvelope(t, viewerMissing); envDenied.Code != envMissing2.Code || envDenied.Message != envMissing2.Message {
			t.Fatalf("viewer 403 bodies differ: %+v vs %+v", envDenied, envMissing2)
		}
		// 未认证对象操作 401 且不写审计。
		before = f.totalAudit()
		rec = authzDo(h, http.MethodGet, "/api/v1/docker/"+ids.env1+"/containers/"+ids.objUserOwned, "", "", nil)
		if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") != core.BearerChallenge {
			t.Fatalf("unauth object delete = %d challenge=%q", rec.Code, rec.Header().Get("WWW-Authenticate"))
		}
		if got := f.totalAudit(); got != before {
			t.Fatalf("unauth object request wrote audit rows: before=%d after=%d", before, got)
		}

		// 访问面：不可访问/不存在团队或环境统一 403 同体，不泄露存在性；写 scope_forbidden 拒绝审计。
		teamAOK := authzDo(h, http.MethodGet, "/api/v1/access-surface?team_id="+ids.teamA, ids.teamOwner, "", nil)
		if teamAOK.Code != http.StatusOK {
			t.Fatalf("team access-surface = %d body=%s", teamAOK.Code, teamAOK.Body.String())
		}
		teamBForbidden := authzDo(h, http.MethodGet, "/api/v1/access-surface?team_id="+ids.teamB, ids.teamOwner, "", nil)
		teamMissingForbidden := authzDo(h, http.MethodGet, "/api/v1/access-surface?team_id="+ids.teamMissing, ids.teamOwner, "", nil)
		if teamBForbidden.Code != http.StatusForbidden || teamMissingForbidden.Code != http.StatusForbidden {
			t.Fatalf("access-surface team forbidden = %d/%d", teamBForbidden.Code, teamMissingForbidden.Code)
		}
		envBForbidden := authzDo(h, http.MethodGet, "/api/v1/access-surface?env_id="+ids.env2, ids.teamOwner, "", nil)
		envMissingForbidden := authzDo(h, http.MethodGet, "/api/v1/access-surface?env_id="+ids.envMissing, ids.teamOwner, "", nil)
		envDeletedForbidden := authzDo(h, http.MethodGet, "/api/v1/access-surface?env_id="+ids.envDeleted, ids.teamOwner, "", nil)
		for _, rec := range []*httptest.ResponseRecorder{teamBForbidden, teamMissingForbidden, envBForbidden, envMissingForbidden, envDeletedForbidden} {
			if rec.Code != http.StatusForbidden {
				t.Fatalf("access-surface forbidden = %d body=%s", rec.Code, rec.Body.String())
			}
			env := decodeMatrixEnvelope(t, rec)
			if env.Code != core.CodeForbidden || len(env.Data) != 0 || env.Message != "Forbidden." {
				t.Fatalf("access-surface forbidden envelope = %+v", env)
			}
		}
		if n := f.auditCount("authorization.denied", "actor_id = ? AND details LIKE '%scope_forbidden%'", ids.teamOwner); n < 3 {
			t.Fatalf("access-surface scope_forbidden audit rows = %d, want >=3", n)
		}
		if rec := authzDo(h, http.MethodGet, "/api/v1/access-surface", ids.teamOwner, "", nil); rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("teamOwner no selector = %d body=%s", rec.Code, rec.Body.String())
		}

		// elevation：仅内置 platform_admin 用户会话 + 有效头放行；非管理员 403 FORBIDDEN；
		// API Key 权限通过后返回 ELEVATION_REQUIRED；拒绝/允许审计与实际结果一致且不含秘密。
		elevPath := "/api/v1/environments/" + ids.env1 + "/elevation-demo"
		elevHeaders := map[string]string{
			"X-Containix-Elevation-Reason":  "maintenance window",
			"X-Containix-Elevation-Seconds": "300",
		}
		beforeGranted := f.auditCount("authorization.elevation_granted", "")
		rec = authzDo(h, http.MethodGet, elevPath, ids.admin, "", elevHeaders)
		if rec.Code != http.StatusOK {
			t.Fatalf("admin elevation = %d body=%s", rec.Code, rec.Body.String())
		}
		if got := f.auditCount("authorization.elevation_granted", ""); got != beforeGranted+1 {
			t.Fatalf("elevation_granted rows = %d, want %d", got, beforeGranted+1)
		}
		elevDetails := f.latestDetails("authorization.elevation_granted", "actor_id = ?", ids.admin)
		if !strings.Contains(elevDetails, `"elevation_reason":"maintenance window"`) || !strings.Contains(elevDetails, `"elevation_seconds":300`) {
			t.Fatalf("elevation granted details = %s", elevDetails)
		}
		rec = authzDo(h, http.MethodGet, elevPath, ids.admin, "", nil)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"ELEVATION_REQUIRED"`) {
			t.Fatalf("admin elevation missing headers = %d body=%s", rec.Code, rec.Body.String())
		}
		rec = authzDo(h, http.MethodGet, elevPath, ids.admin, "", map[string]string{
			"X-Containix-Elevation-Reason":  " ",
			"X-Containix-Elevation-Seconds": "0",
		})
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"ELEVATION_REQUIRED"`) {
			t.Fatalf("admin elevation invalid headers = %d body=%s", rec.Code, rec.Body.String())
		}
		operatorDenied := authzDo(h, http.MethodGet, elevPath, ids.operator, "", elevHeaders)
		if operatorDenied.Code != http.StatusForbidden || !strings.Contains(operatorDenied.Body.String(), `"FORBIDDEN"`) {
			t.Fatalf("operator elevation = %d body=%s", operatorDenied.Code, operatorDenied.Body.String())
		}
		plainElev := authzDo(h, http.MethodGet, elevPath, ids.plain, "", elevHeaders)
		if plainElev.Code != http.StatusForbidden || !strings.Contains(plainElev.Body.String(), `"FORBIDDEN"`) {
			t.Fatalf("plain elevation = %d body=%s", plainElev.Code, plainElev.Body.String())
		}
		// 有 node_file:update 动作与环境 manage 范围但非内置 platform_admin：授权阶段 403，不返回 ELEVATION_REQUIRED。
		customElev := authzDo(h, http.MethodGet, elevPath, ids.customElev, "", elevHeaders)
		if customElev.Code != http.StatusForbidden || !strings.Contains(customElev.Body.String(), `"FORBIDDEN"`) {
			t.Fatalf("non-admin permitted elevation = %d body=%s", customElev.Code, customElev.Body.String())
		}
		if got := f.auditCount("authorization.elevation_granted", "actor_id = ?", ids.operator); got != 0 {
			t.Fatalf("operator got elevation_granted audit rows = %d", got)
		}
		if got := f.auditCount("authorization.elevation_granted", "actor_id = ?", ids.customElev); got != 0 {
			t.Fatalf("non-admin custom role got elevation_granted audit rows = %d", got)
		}
		if n := f.auditCount("authorization.denied", "actor_id = ? AND details LIKE '%api.test.elevation%'", ids.customElev); n != 1 {
			t.Fatalf("non-admin permitted elevation denial audit rows = %d, want 1", n)
		}
		rec = authzDo(h, http.MethodGet, elevPath, "", ids.keyElev, elevHeaders)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"ELEVATION_REQUIRED"`) {
			t.Fatalf("api key elevation = %d body=%s", rec.Code, rec.Body.String())
		}
		if n := f.auditCount("authorization.elevation_denied", "actor_id = ? AND actor_type = 'api_key'", ids.keyElev); n != 1 {
			t.Fatalf("api key elevation_denied rows = %d, want 1", n)
		}
		rec = authzDo(h, http.MethodGet, elevPath, "", ids.keyElevOther, elevHeaders)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"FORBIDDEN"`) {
			t.Fatalf("api key without permission elevation = %d body=%s", rec.Code, rec.Body.String())
		}

		// 批量预检：任一对象缺少对象权限整批 404 且无部分副作用；拒绝写 object_denied 审计；
		// 全部通过才执行；动作不足 403 由网关拒绝且无副作用。
		batchBase := "/api/v1/docker/" + ids.env1 + "/containers/batch"
		beforeObjDenied := f.auditCount("authorization.object_denied", "actor_type = 'api_key' AND actor_id = ?", ids.keyOwnerDelete)
		batchDenied := authzDo(h, http.MethodPost, batchBase+"?ids="+ids.objUserOwned+","+ids.objOtherOwned, "", ids.keyOwnerDelete, nil)
		if batchDenied.Code != http.StatusNotFound {
			t.Fatalf("batch denied = %d body=%s", batchDenied.Code, batchDenied.Body.String())
		}
		assertUniformNotFound(t, batchDenied, envMissing)
		if got := f.auditCount("authorization.object_denied", "actor_type = 'api_key' AND actor_id = ?", ids.keyOwnerDelete); got != beforeObjDenied+1 {
			t.Fatalf("batch object_denied rows = %d, want %d", got, beforeObjDenied+1)
		}
		var ownedRows int64
		if err := f.st.QueryRow(context.Background(), `SELECT COUNT(*) FROM object_ownership WHERE env_id = ? AND object_kind = 'container' AND object_id = ?`, ids.env1, ids.objUserOwned).Scan(&ownedRows); err != nil {
			t.Fatal(err)
		}
		if ownedRows != 1 {
			t.Fatalf("failed batch partially deleted ownership: count=%d", ownedRows)
		}
		batchOK := authzDo(h, http.MethodPost, batchBase+"?ids="+ids.objUserOwned+","+ids.objUnowned, "", ids.keyOwnerDelete, nil)
		if batchOK.Code != http.StatusOK {
			t.Fatalf("batch success = %d body=%s", batchOK.Code, batchOK.Body.String())
		}
		if err := f.st.QueryRow(context.Background(), `SELECT COUNT(*) FROM object_ownership WHERE env_id = ? AND object_kind = 'container' AND object_id = ?`, ids.env1, ids.objUserOwned).Scan(&ownedRows); err != nil {
			t.Fatal(err)
		}
		if ownedRows != 0 {
			t.Fatalf("successful batch did not apply side effect: count=%d", ownedRows)
		}
		beforeDenied := f.auditCount("authorization.denied", "actor_type = 'api_key' AND actor_id = ?", ids.keyOwnerListOnly)
		batchForbidden := authzDo(h, http.MethodPost, batchBase+"?ids="+ids.objOtherOwned, "", ids.keyOwnerListOnly, nil)
		if batchForbidden.Code != http.StatusForbidden {
			t.Fatalf("batch without action = %d body=%s", batchForbidden.Code, batchForbidden.Body.String())
		}
		if got := f.auditCount("authorization.denied", "actor_type = 'api_key' AND actor_id = ?", ids.keyOwnerListOnly); got != beforeDenied+1 {
			t.Fatalf("batch forbidden denied rows = %d, want %d", got, beforeDenied+1)
		}
		if err := f.st.QueryRow(context.Background(), `SELECT COUNT(*) FROM object_ownership WHERE env_id = ? AND object_kind = 'container' AND object_id = ?`, ids.env1, ids.objOtherOwned).Scan(&ownedRows); err != nil {
			t.Fatal(err)
		}
		if ownedRows != 1 {
			t.Fatalf("forbidden batch deleted ownership: count=%d", ownedRows)
		}

		// 混合凭据（Cookie + 格式合法 API Key）401；审计仅含 12 字符前缀、无完整 token/hash。
		fullToken := "cnx_" + strings.Repeat("A", 43)
		beforeMixed := f.totalAudit()
		rec = authzDo(h, http.MethodGet, "/api/v1/settings", ids.admin, "", map[string]string{"Authorization": "Bearer " + fullToken})
		if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") != core.BearerChallenge {
			t.Fatalf("mixed credentials = %d challenge=%q body=%s", rec.Code, rec.Header().Get("WWW-Authenticate"), rec.Body.String())
		}
		if got := f.totalAudit(); got != beforeMixed+1 {
			t.Fatalf("mixed credentials audit rows delta = %d, want 1", got-beforeMixed)
		}
		var (
			actorType, resourceType, resourceID string
			actorIDNull                         int64
		)
		if err := f.st.QueryRow(context.Background(),
			`SELECT actor_type, resource_type, resource_id, CASE WHEN actor_id IS NULL THEN 1 ELSE 0 END
			 FROM audit_logs WHERE action = 'auth.api_key.failed' ORDER BY chain_seq DESC LIMIT 1`).
			Scan(&actorType, &resourceType, &resourceID, &actorIDNull); err != nil {
			t.Fatal(err)
		}
		if actorType != audit.ActorAnonymous || resourceType != "" || resourceID != "" || actorIDNull != 1 {
			t.Fatalf("mixed credential audit identity = type:%s resource_type:%q resource_id:%q actor_id_null:%d", actorType, resourceType, resourceID, actorIDNull)
		}
		mixedDetails := f.latestDetails("auth.api_key.failed", "")
		if !strings.Contains(mixedDetails, `"token_prefix":"cnx_AAAAAAAA"`) || strings.Contains(mixedDetails, fullToken) || strings.Contains(mixedDetails, strings.Repeat("A", 43)) {
			t.Fatalf("mixed credential audit details leaked token: %s", mixedDetails)
		}
	})
}

func TestServerObjectDenialAuditBoundedDrop(t *testing.T) {
	testdb.EachDialect(t, func(t *testing.T, db *testdb.DB) {
		frozen := time.Unix(1766000000, 0)
		f := newMatrixFixture(t, db, matrixFixtureOptions{writerOptions: audit.WriterOptions{
			ObjectDenialMaxRate: 2,
			ObjectDenialBurst:   2,
			ObjectDenialNow:     func() time.Time { return frozen },
		}})
		ids := seedMatrix(f.seed)

		const flood = 6
		var first *httptest.ResponseRecorder
		for i := 0; i < flood; i++ {
			rec := authzDo(f.h, http.MethodGet, "/api/v1/docker/"+ids.env1+"/containers/"+ids.objUserOwned, ids.otherObj, "", nil)
			if rec.Code != http.StatusNotFound {
				t.Fatalf("object denial %d = %d body=%s", i, rec.Code, rec.Body.String())
			}
			if first == nil {
				first = rec
			} else {
				assertUniformNotFound(t, first, rec)
			}
		}
		if got := f.auditCount("authorization.object_denied", "actor_id = ?", ids.otherObj); got != 2 {
			t.Fatalf("persisted object_denied rows = %d, want burst 2", got)
		}
		if got := f.baseline.AuditDropped.Value("object_denial_flood"); got != float64(flood-2) {
			t.Fatalf("object_denial_flood drops = %v, want %d", got, flood-2)
		}
		// 同一对象路由的动作/范围不足 403 拒绝审计不受对象 404 洪泛丢弃策略影响
		//（viewer 平台只读通道缺 container:delete，在授权阶段 403 且不泄露对象存在性）。
		before := f.auditCount("authorization.denied", "actor_id = ? AND details LIKE '%api.test.container.delete%'", ids.viewer)
		for i := 0; i < 3; i++ {
			rec := authzDo(f.h, http.MethodGet, "/api/v1/docker/"+ids.env1+"/containers/"+ids.objUserOwned, ids.viewer, "", nil)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("viewer object route denial %d = %d body=%s", i, rec.Code, rec.Body.String())
			}
		}
		if got := f.auditCount("authorization.denied", "actor_id = ? AND details LIKE '%api.test.container.delete%'", ids.viewer); got != before+3 {
			t.Fatalf("object-route 403 denial audits were dropped: before=%d after=%d", before, got)
		}
		if got := f.auditCount("authorization.object_denied", "actor_id = ?", ids.otherObj); got != 2 {
			t.Fatalf("object_denied persisted rows changed during 403 flood: %d", got)
		}
	})
}

type failingErrorAuditSink struct{ err error }

func (s failingErrorAuditSink) Record(context.Context, httpx.AuditEvent) {}

func (s failingErrorAuditSink) RecordWithError(context.Context, httpx.AuditEvent) error {
	return s.err
}

func TestBatchPreflightAuditWriteFailureFailsClosed(t *testing.T) {
	testdb.EachDialect(t, func(t *testing.T, db *testdb.DB) {
		f := newMatrixFixture(t, db, matrixFixtureOptions{auditSink: failingErrorAuditSink{err: context.DeadlineExceeded}})
		ids := seedMatrix(f.seed)
		batchBase := "/api/v1/docker/" + ids.env1 + "/containers/batch"
		rec := authzDo(f.h, http.MethodPost, batchBase+"?ids="+ids.objUserOwned+","+ids.objOtherOwned, "", ids.keyOwnerDelete, nil)
		if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), `"SERVICE_UNAVAILABLE"`) {
			t.Fatalf("batch audit failure = %d body=%s, want 503 SERVICE_UNAVAILABLE", rec.Code, rec.Body.String())
		}
		var count int64
		if err := f.st.QueryRow(context.Background(), `SELECT COUNT(*) FROM object_ownership WHERE env_id = ? AND object_kind = 'container' AND object_id = ?`, ids.env1, ids.objUserOwned).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 1 {
			t.Fatalf("batch executed despite audit failure: ownership count=%d", count)
		}
		// 网关拒绝审计同样 fail-closed 503。
		rec = authzDo(f.h, http.MethodGet, "/api/v1/settings", ids.plain, "", nil)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("gateway denial audit failure = %d body=%s, want 503", rec.Code, rec.Body.String())
		}
	})
}

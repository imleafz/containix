package server_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/imleafz/containix/internal/api"
	"github.com/imleafz/containix/internal/config"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/opsbaseline"
	"github.com/imleafz/containix/internal/server"
	"github.com/imleafz/containix/internal/version"
)

func serverTestConfig(role config.Role) config.Config {
	return config.Config{
		Role:           role,
		StorageDir:     "/tmp/containix-test-storage",
		MetricsEnabled: true,
		MetricsToken:   config.Secret(token32),
		PprofEnabled:   true,
		PprofToken:     config.Secret(token32),
	}
}

func TestRegisteredRouteMetadataCoverage(t *testing.T) {
	srv, err := server.New(serverTestConfig(config.RoleAll), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	reg := srv.Registry()
	if reg == nil {
		t.Fatal("server registry is nil")
	}
	metas := reg.Snapshot()
	if len(metas) != 7 {
		t.Fatalf("registered routes = %d, want 7: %+v", len(metas), metas)
	}
	byID := map[string]httpx.RouteMeta{}
	byMethodPath := map[string]bool{}
	seenOp := map[string]bool{}
	for _, meta := range metas {
		if err := meta.Validate(); err != nil {
			t.Errorf("registered route %q invalid: %v", meta.ID, err)
		}
		if _, dup := byID[meta.ID]; dup {
			t.Errorf("duplicate route id %q", meta.ID)
		}
		byID[meta.ID] = meta
		mp := meta.Method + " " + meta.Path
		if byMethodPath[mp] {
			t.Errorf("duplicate method+path %q", mp)
		}
		byMethodPath[mp] = true
		if meta.OperationID != "" {
			if seenOp[meta.OperationID] {
				t.Errorf("duplicate operation_id %q", meta.OperationID)
			}
			seenOp[meta.OperationID] = true
		}
		if len(meta.Audit) == 0 {
			t.Errorf("route %q missing audit metadata", meta.ID)
		}
		if meta.Surface != httpx.MetaSurfaceProbe && meta.Auth == "" {
			t.Errorf("route %q missing auth metadata", meta.ID)
		}
		if meta.Surface == httpx.MetaSurfaceProbe && meta.InOpenAPI() {
			t.Errorf("probe %q must not enter OpenAPI", meta.ID)
		}
		if strings.HasPrefix(meta.Path, "/static") {
			t.Errorf("static assets must be exempt from RouteMeta, found %q", meta.ID)
		}
	}
	for _, ep := range opsbaseline.OpsEndpoints {
		meta, ok := byID[ep.ID]
		if !ok {
			t.Errorf("missing probe route %q", ep.ID)
			continue
		}
		if meta.OperationID != ep.OperationID || meta.Method != ep.Method || meta.Path != ep.Path ||
			string(meta.Surface) != ep.Surface || string(meta.Auth) != ep.Auth || meta.Module != "" ||
			meta.Permission != "" || meta.Scope != httpx.MetaScopeNone || meta.CSRF != httpx.MetaCSRFNone ||
			meta.Elevation != httpx.MetaElevationNone || meta.RateLimit != httpx.MetaRateLimitExempt ||
			meta.Concurrency != httpx.MetaConcurrencyNone || meta.Idempotency != httpx.MetaIdempotencyNone ||
			len(meta.Audit) != 1 || meta.Audit[0] != httpx.AuditTokenNone {
			t.Errorf("probe meta drifted for %s: %+v", ep.ID, meta)
		}
	}

	versionMeta, ok := byID[api.RouteIDVersion]
	if !ok {
		t.Fatal("api.version.get missing")
	}
	if versionMeta.OperationID != api.OperationVersion || versionMeta.Method != "GET" || versionMeta.Path != "/api/v1/version" ||
		versionMeta.Surface != httpx.MetaSurfaceAPI || versionMeta.Auth != httpx.MetaAuthPublic ||
		versionMeta.Permission != "" || versionMeta.Scope != httpx.MetaScopeNone || versionMeta.CSRF != httpx.MetaCSRFNone ||
		versionMeta.Elevation != httpx.MetaElevationNone || versionMeta.RateLimit != httpx.MetaRateLimitAPIDefault ||
		len(versionMeta.Audit) != 1 || versionMeta.Audit[0] != httpx.AuditTokenNone || !versionMeta.InOpenAPI() {
		t.Errorf("version meta drifted: %+v", versionMeta)
	}
	surfaceMeta, ok := byID[api.RouteIDAccessSurface]
	if !ok {
		t.Fatal("api.access_surface.get missing")
	}
	if surfaceMeta.OperationID != api.OperationAccessSurface || surfaceMeta.Method != "GET" || surfaceMeta.Path != "/api/v1/access-surface" ||
		surfaceMeta.Surface != httpx.MetaSurfaceAPI || surfaceMeta.Auth != httpx.MetaAuthSessionOrAPIKey ||
		surfaceMeta.Permission != "" || surfaceMeta.Scope != httpx.MetaScopePlatform || surfaceMeta.CSRF != httpx.MetaCSRFNone ||
		surfaceMeta.Elevation != httpx.MetaElevationNone || surfaceMeta.RateLimit != httpx.MetaRateLimitAPIDefault ||
		len(surfaceMeta.Audit) != 1 || surfaceMeta.Audit[0] != httpx.AuditTokenDenial || !surfaceMeta.InOpenAPI() {
		t.Errorf("access surface meta drifted: %+v", surfaceMeta)
	}
	homeMeta, ok := byID["page.home"]
	if !ok {
		t.Fatal("page.home missing")
	}
	if homeMeta.Method != "GET" || homeMeta.Path != "/" || homeMeta.Surface != httpx.MetaSurfacePage ||
		homeMeta.Auth != httpx.MetaAuthPublic || homeMeta.Module != "" || homeMeta.Permission != "" ||
		homeMeta.Scope != httpx.MetaScopeNone || homeMeta.CSRF != httpx.MetaCSRFNone ||
		homeMeta.Elevation != httpx.MetaElevationNone || homeMeta.RateLimit != httpx.MetaRateLimitExempt ||
		homeMeta.InOpenAPI() {
		t.Errorf("home meta drifted: %+v", homeMeta)
	}

	// Worker 角色只登记固定探针，不暴露用户路由。
	worker, err := server.New(serverTestConfig(config.RoleWorker), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	workerMetas := worker.Registry().Snapshot()
	if len(workerMetas) != len(opsbaseline.OpsEndpoints) {
		t.Fatalf("worker registered routes = %d, want %d", len(workerMetas), len(opsbaseline.OpsEndpoints))
	}
	for _, meta := range workerMetas {
		if meta.Surface != httpx.MetaSurfaceProbe {
			t.Errorf("worker registered non-probe route %q", meta.ID)
		}
	}
}

func TestServerRegistrationFailClosed(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := config.Config{Role: config.RoleAll}
	// 重复注册 -> 启动失败。
	if _, err := server.NewHandler(cfg, logger, server.WithRouteSetup(func(reg *httpx.Registry) error {
		return reg.Register(api.VersionRouteMeta, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	})); !errors.Is(err, httpx.ErrDuplicateRouteMeta) {
		t.Fatalf("duplicate route setup err = %v, want ErrDuplicateRouteMeta", err)
	}
	// 非法元数据 -> 启动失败。
	if _, err := server.NewHandler(cfg, logger, server.WithRouteSetup(func(reg *httpx.Registry) error {
		bad := api.VersionRouteMeta
		bad.ID = "api.bad"
		bad.Method = http.MethodOptions
		return reg.Register(bad, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	})); !errors.Is(err, httpx.ErrInvalidRouteMeta) {
		t.Fatalf("invalid route setup err = %v, want ErrInvalidRouteMeta", err)
	}
}

func TestServerVersionEnvelopeAccessSurfaceDefaultsAndStaticExemption(t *testing.T) {
	cfg := serverTestConfig(config.RoleAll)
	h, err := server.NewHandler(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	// /api/v1/version 统一外壳、匿名只读。
	rec := do(h, http.MethodGet, "/api/v1/version", nil)
	if rec.Code != 200 || rec.Header().Get("Content-Type") != core.ContentTypeJSON || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("version = %d ct=%q cache=%q", rec.Code, rec.Header().Get("Content-Type"), rec.Header().Get("Cache-Control"))
	}
	var env core.Envelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	if err := env.Validate(); err != nil {
		t.Fatalf("version envelope invalid: %v", err)
	}
	var payload struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(env.Data, &payload); err != nil || payload.Version != version.Version {
		t.Fatalf("version payload = %s err=%v", env.Data, err)
	}
	if env.RequestID != rec.Header().Get(httpx.RequestIDHeader) || !env.Success || env.Code != core.CodeOK {
		t.Fatalf("version envelope = %+v", env)
	}
	// POST /api/v1/version -> 405 Allow GET；尾斜杠 -> 404 不重定向。
	rec = do(h, http.MethodPost, "/api/v1/version", nil)
	if rec.Code != 405 || rec.Header().Get("Allow") != "GET" {
		t.Fatalf("version POST = %d Allow=%q", rec.Code, rec.Header().Get("Allow"))
	}
	rec = do(h, http.MethodGet, "/api/v1/version/", nil)
	if rec.Code != 404 || rec.Header().Get("Location") != "" {
		t.Fatalf("version trailing = %d Location=%q", rec.Code, rec.Header().Get("Location"))
	}
	// 默认未接入认证服务：/access-surface 401 fail-closed + Bearer 挑战。
	rec = do(h, http.MethodGet, "/api/v1/access-surface", nil)
	if rec.Code != 401 || rec.Header().Get("WWW-Authenticate") != core.BearerChallenge {
		t.Fatalf("default access-surface = %d challenge=%q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}
	if env := decodeServerEnvelope(t, rec); env.Code != core.CodeUnauthenticated {
		t.Fatalf("default access-surface envelope = %+v", env)
	}
	// 静态资源不在路由注册表/访问面，但保持 ETag/缓存/安全头。
	srv, err := server.New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	for _, meta := range srv.Registry().Snapshot() {
		if strings.Contains(meta.ID, "static") || strings.HasPrefix(meta.Path, "/static") {
			t.Fatalf("static asset found in registry: %+v", meta)
		}
	}
	rec = do(h, http.MethodGet, "/static/placeholder.txt", nil)
	if rec.Code != 200 || rec.Header().Get("ETag") == "" || rec.Header().Get("Cache-Control") != "public, max-age=3600" ||
		rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("Cache-Control") == "no-store" {
		t.Fatalf("static response = %d headers=%v", rec.Code, rec.Header())
	}
	rec = do(h, http.MethodPost, "/static/placeholder.txt", nil)
	if rec.Code != 405 || rec.Header().Get("Allow") != "GET" {
		t.Fatalf("static POST = %d Allow=%q", rec.Code, rec.Header().Get("Allow"))
	}
	rec = do(h, http.MethodGet, "/static/missing.txt", nil)
	if rec.Code != 404 || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("static missing = %d ct=%q", rec.Code, rec.Header().Get("Content-Type"))
	}
}

func decodeServerEnvelope(t *testing.T, rec *httptest.ResponseRecorder) core.Envelope {
	t.Helper()
	var env core.Envelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode envelope: %v body=%q", err, rec.Body.String())
	}
	return env
}

type testAuthFunc func(ctx context.Context, r *http.Request, meta httpx.RouteMeta, mode httpx.AuthMethod) (httpx.Principal, error)

func (f testAuthFunc) Authenticate(ctx context.Context, r *http.Request, meta httpx.RouteMeta, mode httpx.AuthMethod) (httpx.Principal, error) {
	return f(ctx, r, meta, mode)
}

type testAuthorizer struct{}

func (testAuthorizer) Authorize(context.Context, *http.Request, httpx.RouteMeta, httpx.Principal) error {
	return nil
}

func (testAuthorizer) AccessSurface(ctx context.Context, r *http.Request, sel httpx.ScopeSelection, p httpx.Principal) (httpx.AccessSurfaceDecision, error) {
	return httpx.AccessSurfaceDecision{HasPlatformRole: true, Permissions: []string{"settings:read"}}, nil
}

func TestServerAccessSurfaceIntegrationWithInjectedGateServices(t *testing.T) {
	cfg := serverTestConfig(config.RoleAll)
	cfg.PublicOrigin = "https://app.example.com"
	h, err := server.NewHandler(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), server.WithGateServices(httpx.GateServices{
		Authenticator: testAuthFunc(func(ctx context.Context, r *http.Request, meta httpx.RouteMeta, mode httpx.AuthMethod) (httpx.Principal, error) {
			if mode == httpx.AuthMethodAPIKey && r.Header.Get("Authorization") == "Bearer cnx_test" {
				return httpx.Principal{Method: httpx.AuthMethodAPIKey, ActorType: "api_key", ActorID: "k1", PrincipalID: "k1"}, nil
			}
			return httpx.Principal{}, httpx.ErrUnauthenticated
		}),
		Authorizer: testAuthorizer{},
	}))
	if err != nil {
		t.Fatal(err)
	}
	rec := do(h, http.MethodGet, "/api/v1/access-surface", map[string]string{
		"Authorization": "Bearer cnx_test",
		"Origin":        "https://app.example.com",
	})
	if rec.Code != 200 {
		t.Fatalf("access-surface integration = %d body=%s", rec.Code, rec.Body.String())
	}
	var env core.Envelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	if err := env.Validate(); err != nil {
		t.Fatalf("envelope invalid: %v env=%+v", err, env)
	}
	var data struct {
		Scope       string   `json:"scope"`
		TeamID      *string  `json:"team_id"`
		EnvID       *string  `json:"env_id"`
		Allowed     []string `json:"allowed"`
		Permissions []string `json:"permissions"`
		Menu        []struct {
			ID   string `json:"id"`
			Path string `json:"path"`
		} `json:"menu"`
	}
	if err := json.Unmarshal(env.Data, &data); err != nil {
		t.Fatal(err)
	}
	if data.Scope != "platform" || data.TeamID != nil || data.EnvID != nil {
		t.Fatalf("scope data = %+v", data)
	}
	allowed := strings.Join(data.Allowed, ",")
	for _, want := range []string{"api.access_surface.get", "api.version.get", "page.home"} {
		if !strings.Contains(allowed, want) {
			t.Errorf("allowed missing %q: %s", want, allowed)
		}
	}
	for _, unwanted := range []string{"probe.", "machine.", "internal."} {
		if strings.Contains(allowed, unwanted) {
			t.Errorf("allowed includes %q: %s", unwanted, allowed)
		}
	}
	if len(data.Menu) != 1 || data.Menu[0].ID != "page.home" || data.Menu[0].Path != "/" {
		t.Fatalf("menu = %+v", data.Menu)
	}
	// 跨源同源校验在 server 组装后同样生效。
	rec = do(h, http.MethodGet, "/api/v1/access-surface", map[string]string{
		"Authorization": "Bearer cnx_test",
		"Origin":        "https://evil.example",
	})
	if rec.Code != 403 {
		t.Fatalf("cross-origin access-surface = %d", rec.Code)
	}
}

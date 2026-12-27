package api_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/imleafz/containix/internal/api"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/version"
)

const testUUIDv7 = "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a10"

type authFunc func(ctx context.Context, r *http.Request, meta httpx.RouteMeta, mode httpx.AuthMethod) (httpx.Principal, error)

func (f authFunc) Authenticate(ctx context.Context, r *http.Request, meta httpx.RouteMeta, mode httpx.AuthMethod) (httpx.Principal, error) {
	return f(ctx, r, meta, mode)
}

type authorizerFunc struct {
	authorize func(ctx context.Context, r *http.Request, meta httpx.RouteMeta, p httpx.Principal) error
	surface   func(ctx context.Context, r *http.Request, sel httpx.ScopeSelection, p httpx.Principal) (httpx.AccessSurfaceDecision, error)
}

func (f authorizerFunc) Authorize(ctx context.Context, r *http.Request, meta httpx.RouteMeta, p httpx.Principal) error {
	if f.authorize == nil {
		return nil
	}
	return f.authorize(ctx, r, meta, p)
}

func (f authorizerFunc) AccessSurface(ctx context.Context, r *http.Request, sel httpx.ScopeSelection, p httpx.Principal) (httpx.AccessSurfaceDecision, error) {
	if f.surface == nil {
		return httpx.AccessSurfaceDecision{}, nil
	}
	return f.surface(ctx, r, sel, p)
}

type moduleGateFunc func(ctx context.Context, module string) (bool, error)

func (f moduleGateFunc) Enabled(ctx context.Context, module string) (bool, error) {
	return f(ctx, module)
}

type auditRecorder struct {
	events []httpx.AuditEvent
}

func (a *auditRecorder) Record(ctx context.Context, ev httpx.AuditEvent) {
	a.events = append(a.events, ev)
}

func validAPIKeyAuth() httpx.Authenticator {
	return authFunc(func(ctx context.Context, r *http.Request, meta httpx.RouteMeta, mode httpx.AuthMethod) (httpx.Principal, error) {
		if mode == httpx.AuthMethodAPIKey && r.Header.Get("Authorization") == "Bearer cnx_test" {
			return httpx.Principal{Method: httpx.AuthMethodAPIKey, ActorType: "api_key", ActorID: "k1", PrincipalID: "k1"}, nil
		}
		return httpx.Principal{}, httpx.ErrUnauthenticated
	})
}

func validSessionAuth() httpx.Authenticator {
	return authFunc(func(ctx context.Context, r *http.Request, meta httpx.RouteMeta, mode httpx.AuthMethod) (httpx.Principal, error) {
		if cookie, err := r.Cookie("__Host-containix_session"); err == nil && cookie.Value == "session-secret" && mode == httpx.AuthMethodSession {
			return httpx.Principal{Method: httpx.AuthMethodSession, ActorType: "user", ActorID: "u1", PrincipalID: "s1"}, nil
		}
		return httpx.Principal{}, httpx.ErrUnauthenticated
	})
}

func newAPITestHandler(t *testing.T, opts httpx.RegistryOptions, extra ...httpx.RouteMeta) (http.Handler, *httpx.Registry) {
	t.Helper()
	opts.Logger = nil
	reg := httpx.NewRegistry(opts)
	if err := api.Register(reg); err != nil {
		t.Fatal(err)
	}
	for _, meta := range extra {
		if err := reg.Register(meta, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		})); err != nil {
			t.Fatalf("register extra route %q: %v", meta.ID, err)
		}
	}
	base := httpx.Options{LogSampleRate: 0}
	if opts.PublicOrigin != "" {
		base.PublicOrigin = opts.PublicOrigin
	}
	return httpx.New(base).Wrap(reg), reg
}

func decodeAPIEnvelope(t *testing.T, rec *httptest.ResponseRecorder) core.Envelope {
	t.Helper()
	var env core.Envelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode envelope: %v body=%q", err, rec.Body.String())
	}
	if err := env.Validate(); err != nil {
		t.Fatalf("envelope invalid: %v env=%+v body=%s", err, env, rec.Body.String())
	}
	return env
}

func envelopeFields(t *testing.T, env core.Envelope) []core.FieldError {
	t.Helper()
	var detail struct {
		Fields []core.FieldError `json:"fields"`
	}
	if err := json.Unmarshal(env.Data, &detail); err != nil {
		t.Fatalf("decode data.fields: %v data=%s", err, env.Data)
	}
	return detail.Fields
}

func TestVersionRouteEnvelopeAndMethodHandling(t *testing.T) {
	h, _ := newAPITestHandler(t, httpx.RegistryOptions{})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/version", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("version status = %d body=%s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Content-Type") != "application/json; charset=utf-8" || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("version headers = %v", rec.Header())
	}
	env := decodeAPIEnvelope(t, rec)
	if !env.Success || env.Code != core.CodeOK || env.Message != "OK" || env.RequestID != rec.Header().Get(httpx.RequestIDHeader) {
		t.Fatalf("version envelope = %+v", env)
	}
	var data struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(env.Data, &data); err != nil || data.Version != version.Version {
		t.Fatalf("version data = %s err=%v", env.Data, err)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "http://example.test/api/v1/version", nil))
	if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("version POST = %d Allow=%q", rec.Code, rec.Header().Get("Allow"))
	}
	if env := decodeAPIEnvelope(t, rec); env.Code != core.CodeMethodNotAllowed {
		t.Fatalf("version POST envelope = %+v", env)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/version/", nil))
	if rec.Code != http.StatusNotFound || rec.Header().Get("Location") != "" {
		t.Fatalf("version trailing slash = %d Location=%q", rec.Code, rec.Header().Get("Location"))
	}
	if env := decodeAPIEnvelope(t, rec); env.Code != core.CodeNotFound || env.Message != "Not found." || len(env.Data) != 0 {
		t.Fatalf("version trailing envelope = %+v", env)
	}
}

func TestAccessSurfaceAuthScopeValidationAndFiltering(t *testing.T) {
	pageHelm := httpx.RouteMeta{
		ID: "page.environment.helm", Method: http.MethodGet, Path: "/environments/helm",
		Surface: httpx.MetaSurfacePage, Auth: httpx.MetaAuthSession, Module: "modules.helm",
		Permission: "registry:read", Scope: httpx.MetaScopeEnvironment,
		CSRF: httpx.MetaCSRFNone, Elevation: httpx.MetaElevationNone, Audit: []string{httpx.AuditTokenNone},
		RateLimit: httpx.MetaRateLimitExempt, Concurrency: httpx.MetaConcurrencyNone, Idempotency: httpx.MetaIdempotencyNone,
	}
	pageDisabledModule := pageHelm
	pageDisabledModule.ID, pageDisabledModule.Path, pageDisabledModule.Module = "page.environment.k8s", "/environments/k8s", "modules.kubernetes"
	apiHighPerm := httpx.RouteMeta{
		ID: "api.legacy.settings", OperationID: "updateLegacySettings", Method: http.MethodPatch, Path: "/api/v1/legacy-settings",
		Surface: httpx.MetaSurfaceAPI, Auth: httpx.MetaAuthSessionOrAPIKey, Module: "",
		Permission: "settings:update", Scope: httpx.MetaScopePlatform,
		CSRF: httpx.MetaCSRFRequired, Elevation: httpx.MetaElevationNone, Audit: []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial},
		RateLimit: httpx.MetaRateLimitAPIDefault, Concurrency: httpx.MetaConcurrencyNone, Idempotency: httpx.MetaIdempotencyNone,
	}
	pageSessionOnly := httpx.RouteMeta{
		ID: "page.session.only", Method: http.MethodGet, Path: "/session-only",
		Surface: httpx.MetaSurfacePage, Auth: httpx.MetaAuthSession, Module: "",
		Permission: "container:list", Scope: httpx.MetaScopeEnvironment,
		CSRF: httpx.MetaCSRFNone, Elevation: httpx.MetaElevationNone, Audit: []string{httpx.AuditTokenNone},
		RateLimit: httpx.MetaRateLimitExempt, Concurrency: httpx.MetaConcurrencyNone, Idempotency: httpx.MetaIdempotencyNone,
	}
	fragmentRoute := httpx.RouteMeta{
		ID: "fragment.environment.panel", Method: http.MethodGet, Path: "/partials/environment/panel",
		Surface: httpx.MetaSurfaceFragment, Auth: httpx.MetaAuthSession, Module: "",
		Permission: "container:list", Scope: httpx.MetaScopeEnvironment,
		CSRF: httpx.MetaCSRFNone, Elevation: httpx.MetaElevationNone, Audit: []string{httpx.AuditTokenNone},
		RateLimit: httpx.MetaRateLimitExempt, Concurrency: httpx.MetaConcurrencyNone, Idempotency: httpx.MetaIdempotencyNone,
	}
	machine := httpx.RouteMeta{
		ID: "machine.agent.status", OperationID: "getAgentStatus", Method: http.MethodGet, Path: "/api/v1/agent/status",
		Surface: httpx.MetaSurfaceMachine, Auth: httpx.MetaAuthMachineToken, Module: "",
		Permission: "", Scope: httpx.MetaScopeNone, CSRF: httpx.MetaCSRFNone, Elevation: httpx.MetaElevationNone,
		Audit: []string{httpx.AuditTokenNone}, RateLimit: httpx.MetaRateLimitAPIDefault,
		Concurrency: httpx.MetaConcurrencyNone, Idempotency: httpx.MetaIdempotencyNone,
	}
	internal := httpx.RouteMeta{
		ID: "internal.forward.status", Method: http.MethodGet, Path: "/internal/forward/status",
		Surface: httpx.MetaSurfaceInternal, Auth: httpx.MetaAuthInternalToken, Module: "",
		Permission: "", Scope: httpx.MetaScopeNone, CSRF: httpx.MetaCSRFNone, Elevation: httpx.MetaElevationNone,
		Audit: []string{httpx.AuditTokenNone}, RateLimit: httpx.MetaRateLimitExempt,
		Concurrency: httpx.MetaConcurrencyNone, Idempotency: httpx.MetaIdempotencyNone,
	}
	homePage := httpx.RouteMeta{
		ID: "page.home", Method: http.MethodGet, Path: "/",
		Surface: httpx.MetaSurfacePage, Auth: httpx.MetaAuthPublic, Module: "",
		Permission: "", Scope: httpx.MetaScopeNone, CSRF: httpx.MetaCSRFNone,
		Elevation: httpx.MetaElevationNone, Audit: []string{httpx.AuditTokenNone},
		RateLimit: httpx.MetaRateLimitExempt, Concurrency: httpx.MetaConcurrencyNone,
		Idempotency: httpx.MetaIdempotencyNone,
	}
	extras := []httpx.RouteMeta{homePage, pageHelm, pageDisabledModule, pageSessionOnly, apiHighPerm, fragmentRoute, machine, internal}

	// 未认证 -> 401 + Bearer 挑战。
	hNoAuth, _ := newAPITestHandler(t, httpx.RegistryOptions{}, extras...)
	rec := httptest.NewRecorder()
	hNoAuth.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/access-surface", nil))
	if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") != core.BearerChallenge {
		t.Fatalf("access-surface unauth = %d challenge=%q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}
	if env := decodeAPIEnvelope(t, rec); env.Code != core.CodeUnauthenticated {
		t.Fatalf("access-surface unauth envelope = %+v", env)
	}

	// 认证成功但无授权上下文：platform 无角色 -> 422 required；选择作用域不可访问 -> 403。
	hNoAuthz, _ := newAPITestHandler(t, httpx.RegistryOptions{
		Services: httpx.GateServices{Authenticator: validSessionAuth()},
	}, extras...)
	do := func(h http.Handler, target string, headers map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		req.AddCookie(&http.Cookie{Name: "__Host-containix_session", Value: "session-secret"})
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	rec = do(hNoAuthz, "http://example.test/api/v1/access-surface", nil)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("no platform role = %d body=%s", rec.Code, rec.Body.String())
	}
	env := decodeAPIEnvelope(t, rec)
	if env.Code != core.CodeValidationError {
		t.Fatalf("no platform role code = %+v", env)
	}
	fields := envelopeFields(t, env)
	if len(fields) != 1 || fields[0].Field != "team_id" || fields[0].Code != core.FieldRequired {
		t.Fatalf("no platform role fields = %+v", fields)
	}
	rec = do(hNoAuthz, "http://example.test/api/v1/access-surface?team_id="+testUUIDv7, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("nil authz selected scope = %d body=%s", rec.Code, rec.Body.String())
	}
	if env := decodeAPIEnvelope(t, rec); env.Code != core.CodeForbidden || len(env.Data) != 0 || env.Message != "Forbidden." {
		t.Fatalf("nil authz forbidden = %+v", env)
	}

	// 有授权上下文：平台作用域过滤模块/权限/作用域，排除 machine/internal/probe。
	audit := &auditRecorder{}
	modules := map[string]bool{"modules.helm": true, "modules.kubernetes": false}
	h, _ := newAPITestHandler(t, httpx.RegistryOptions{
		PublicOrigin: "https://app.example.com",
		Services: httpx.GateServices{
			Authenticator: validSessionAuth(),
			ModuleGate: moduleGateFunc(func(ctx context.Context, module string) (bool, error) {
				enabled, ok := modules[module]
				if !ok {
					return false, errors.New("unknown module")
				}
				return enabled, nil
			}),
			Authorizer: authorizerFunc{
				surface: func(ctx context.Context, r *http.Request, sel httpx.ScopeSelection, p httpx.Principal) (httpx.AccessSurfaceDecision, error) {
					if p.ActorID != "u1" {
						return httpx.AccessSurfaceDecision{}, errors.New("unexpected principal")
					}
					switch sel.Kind {
					case httpx.AccessScopePlatform:
						return httpx.AccessSurfaceDecision{HasPlatformRole: true, Permissions: []string{"registry:read", "container:list", "registry:read", ""}}, nil
					case httpx.AccessScopeTeam:
						if sel.TeamID == testUUIDv7 {
							return httpx.AccessSurfaceDecision{ScopeAllowed: true, Permissions: []string{"container:list"}}, nil
						}
					case httpx.AccessScopeEnvironment:
						if sel.EnvID == testUUIDv7 {
							return httpx.AccessSurfaceDecision{ScopeAllowed: true, Permissions: []string{"registry:read", "container:list"}}, nil
						}
					}
					return httpx.AccessSurfaceDecision{ScopeAllowed: false}, nil
				},
			},
			AuditSink: audit,
		},
	}, extras...)

	rec = do(h, "http://app.example.com/api/v1/access-surface", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("platform surface = %d body=%s", rec.Code, rec.Body.String())
	}
	env = decodeAPIEnvelope(t, rec)
	if !env.Success || env.Code != core.CodeOK {
		t.Fatalf("platform surface envelope = %+v", env)
	}
	var data struct {
		Scope       string   `json:"scope"`
		TeamID      *string  `json:"team_id"`
		EnvID       *string  `json:"env_id"`
		Allowed     []string `json:"allowed"`
		Permissions []string `json:"permissions"`
		Menu        []struct {
			ID         string `json:"id"`
			Method     string `json:"method"`
			Path       string `json:"path"`
			Module     string `json:"module"`
			Permission string `json:"permission"`
			Scope      string `json:"scope"`
		} `json:"menu"`
	}
	if err := json.Unmarshal(env.Data, &data); err != nil {
		t.Fatalf("decode access surface data: %v data=%s", err, env.Data)
	}
	if data.Scope != "platform" || data.TeamID != nil || data.EnvID != nil {
		t.Fatalf("platform scope data = %+v", data)
	}
	if strings.Join(data.Permissions, ",") != "container:list,registry:read" {
		t.Fatalf("permissions = %v", data.Permissions)
	}
	allowed := strings.Join(data.Allowed, ",")
	for _, want := range []string{"api.access_surface.get", "api.version.get", "page.home", "page.environment.helm", "page.session.only", "fragment.environment.panel"} {
		if !strings.Contains(allowed, want) {
			t.Errorf("allowed missing %q: %s", want, allowed)
		}
	}
	for _, unwanted := range []string{"page.environment.k8s", "api.legacy.settings", "machine.agent.status", "internal.forward.status", "probe.", "metrics", "pprof"} {
		if strings.Contains(allowed, unwanted) {
			t.Errorf("allowed must exclude %q: %s", unwanted, allowed)
		}
	}
	if len(data.Menu) != 3 || data.Menu[0].ID != "page.environment.helm" || data.Menu[1].ID != "page.home" || data.Menu[2].ID != "page.session.only" {
		t.Fatalf("menu = %+v", data.Menu)
	}
	if data.Menu[0].Method != "GET" || data.Menu[0].Path != "/environments/helm" || data.Menu[0].Module != "modules.helm" ||
		data.Menu[0].Permission != "registry:read" || data.Menu[0].Scope != "environment" {
		t.Fatalf("menu item = %+v", data.Menu[0])
	}
	if data.Menu[1].Path != "/" || data.Menu[1].Module != "" || data.Menu[1].Permission != "" || data.Menu[1].Scope != "none" {
		t.Fatalf("home menu item = %+v", data.Menu[1])
	}
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("access surface headers = %v", rec.Header())
	}
	// API Key 主体看不到仅会话可用的页面路由（认证过滤）。
	hKey, _ := newAPITestHandler(t, httpx.RegistryOptions{
		Services: httpx.GateServices{
			Authenticator: validAPIKeyAuth(),
			ModuleGate: moduleGateFunc(func(ctx context.Context, module string) (bool, error) {
				return true, nil
			}),
			Authorizer: authorizerFunc{surface: func(context.Context, *http.Request, httpx.ScopeSelection, httpx.Principal) (httpx.AccessSurfaceDecision, error) {
				return httpx.AccessSurfaceDecision{HasPlatformRole: true, Permissions: []string{"registry:read", "container:list"}}, nil
			}},
		},
	}, extras...)
	reqKey := httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/access-surface", nil)
	reqKey.Header.Set("Authorization", "Bearer cnx_test")
	recKey := httptest.NewRecorder()
	hKey.ServeHTTP(recKey, reqKey)
	if recKey.Code != 200 {
		t.Fatalf("api key access-surface = %d body=%s", recKey.Code, recKey.Body.String())
	}
	var keyData struct {
		Allowed []string `json:"allowed"`
		Menu    []struct {
			ID string `json:"id"`
		} `json:"menu"`
	}
	if err := json.Unmarshal(decodeAPIEnvelope(t, recKey).Data, &keyData); err != nil {
		t.Fatal(err)
	}
	keyAllowed := strings.Join(keyData.Allowed, ",")
	for _, want := range []string{"api.version.get", "api.access_surface.get", "page.home"} {
		if !strings.Contains(keyAllowed, want) {
			t.Errorf("api key allowed missing %q: %s", want, keyAllowed)
		}
	}
	for _, unwanted := range []string{"page.environment.helm", "page.session.only", "fragment.environment.panel"} {
		if strings.Contains(keyAllowed, unwanted) {
			t.Errorf("api key allowed must exclude session-only route %q: %s", unwanted, keyAllowed)
		}
	}
	if len(keyData.Menu) != 1 || keyData.Menu[0].ID != "page.home" {
		t.Fatalf("api key menu = %+v", keyData.Menu)
	}

	// 互斥参数 -> 422 team_id conflict；未知参数 -> unknown_parameter；非法 UUID -> invalid_format。
	rec = do(h, "http://app.example.com/api/v1/access-surface?team_id="+testUUIDv7+"&env_id="+testUUIDv7, nil)
	if rec.Code != 422 {
		t.Fatalf("both scope params = %d", rec.Code)
	}
	fields = envelopeFields(t, decodeAPIEnvelope(t, rec))
	if len(fields) != 1 || fields[0].Field != "team_id" || fields[0].Code != core.FieldConflict {
		t.Fatalf("both scope fields = %+v", fields)
	}
	rec = do(h, "http://app.example.com/api/v1/access-surface?foo=1", nil)
	if rec.Code != 422 {
		t.Fatalf("unknown query = %d", rec.Code)
	}
	fields = envelopeFields(t, decodeAPIEnvelope(t, rec))
	if len(fields) != 1 || fields[0].Field != "foo" || fields[0].Code != core.FieldUnknownParameter {
		t.Fatalf("unknown query fields = %+v", fields)
	}
	rec = do(h, "http://app.example.com/api/v1/access-surface?team_id=not-a-uuid", nil)
	if rec.Code != 422 {
		t.Fatalf("invalid team_id = %d", rec.Code)
	}
	fields = envelopeFields(t, decodeAPIEnvelope(t, rec))
	if len(fields) != 1 || fields[0].Field != "team_id" || fields[0].Code != core.FieldInvalidFormat {
		t.Fatalf("invalid team fields = %+v", fields)
	}

	// 团队作用域：仅 team/environment/self/none 路由；排除 platform 路由。
	rec = do(h, "http://app.example.com/api/v1/access-surface?team_id="+testUUIDv7, nil)
	if rec.Code != 200 {
		t.Fatalf("team scope = %d body=%s", rec.Code, rec.Body.String())
	}
	data = struct {
		Scope       string   `json:"scope"`
		TeamID      *string  `json:"team_id"`
		EnvID       *string  `json:"env_id"`
		Allowed     []string `json:"allowed"`
		Permissions []string `json:"permissions"`
		Menu        []struct {
			ID         string `json:"id"`
			Method     string `json:"method"`
			Path       string `json:"path"`
			Module     string `json:"module"`
			Permission string `json:"permission"`
			Scope      string `json:"scope"`
		} `json:"menu"`
	}{}
	if err := json.Unmarshal(decodeAPIEnvelope(t, rec).Data, &data); err != nil {
		t.Fatal(err)
	}
	if data.Scope != "team" || data.TeamID == nil || *data.TeamID != testUUIDv7 || data.EnvID != nil {
		t.Fatalf("team scope data = %+v", data)
	}
	if strings.Join(data.Permissions, ",") != "container:list" {
		t.Fatalf("team permissions = %v", data.Permissions)
	}
	for _, unwanted := range []string{"api.access_surface.get", "api.legacy.settings", "page.environment.helm"} {
		if strings.Contains(strings.Join(data.Allowed, ","), unwanted) {
			t.Errorf("team scope must exclude %q: %v", unwanted, data.Allowed)
		}
	}
	if !strings.Contains(strings.Join(data.Allowed, ","), "fragment.environment.panel") {
		t.Errorf("team scope missing environment fragment: %v", data.Allowed)
	}

	// 环境作用域：包含 environment/object/self/none 路由；环境不可访问 403 并写拒绝审计。
	audit.events = nil
	rec = do(h, "http://app.example.com/api/v1/access-surface?env_id="+testUUIDv7, nil)
	if rec.Code != 200 {
		t.Fatalf("env scope = %d body=%s", rec.Code, rec.Body.String())
	}
	env = decodeAPIEnvelope(t, rec)
	data = struct {
		Scope       string   `json:"scope"`
		TeamID      *string  `json:"team_id"`
		EnvID       *string  `json:"env_id"`
		Allowed     []string `json:"allowed"`
		Permissions []string `json:"permissions"`
		Menu        []struct {
			ID         string `json:"id"`
			Method     string `json:"method"`
			Path       string `json:"path"`
			Module     string `json:"module"`
			Permission string `json:"permission"`
			Scope      string `json:"scope"`
		} `json:"menu"`
	}{}
	if err := json.Unmarshal(env.Data, &data); err != nil {
		t.Fatal(err)
	}
	if data.Scope != "environment" || data.EnvID == nil || *data.EnvID != testUUIDv7 || data.TeamID != nil {
		t.Fatalf("env scope data = %+v", data)
	}
	if got, want := strings.Join(data.Allowed, ","), "api.apikeys.create,api.apikeys.list,api.apikeys.revoke,api.auth.csrf,api.auth.login,api.auth.logout,api.auth.logout_all,api.auth.me,api.auth.register,api.auth.verify_mfa,api.profile.avatar.delete,api.profile.avatar.upload,api.profile.password.change,api.profile.update,api.settings.public.get,api.totp.disable,api.totp.enable,api.totp.setup,api.totp.verify,api.version.get,fragment.environment.panel,page.environment.helm,page.home,page.session.only"; got != want {
		t.Fatalf("env scope allowed = %v, want %s", data.Allowed, want)
	}
	otherID := "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a11"
	rec = do(h, "http://app.example.com/api/v1/access-surface?env_id="+otherID, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("inaccessible env = %d body=%s", rec.Code, rec.Body.String())
	}
	if env := decodeAPIEnvelope(t, rec); env.Code != core.CodeForbidden || len(env.Data) != 0 || env.Message != "Forbidden." {
		t.Fatalf("inaccessible env envelope = %+v", env)
	}
	if len(audit.events) != 1 || audit.events[0].Outcome != "denied" || audit.events[0].Reason != "scope_forbidden" || audit.events[0].RouteID != api.RouteIDAccessSurface {
		t.Fatalf("scope denial audit = %+v", audit.events)
	}
	// 授权器返回任意错误 -> 403，不泄露内部文案。
	broken := authorizerFunc{surface: func(context.Context, *http.Request, httpx.ScopeSelection, httpx.Principal) (httpx.AccessSurfaceDecision, error) {
		return httpx.AccessSurfaceDecision{}, errors.New("db host secret")
	}}
	hBroken, _ := newAPITestHandler(t, httpx.RegistryOptions{
		Services: httpx.GateServices{Authenticator: validSessionAuth(), Authorizer: broken},
	}, extras...)
	rec = do(hBroken, "http://example.test/api/v1/access-surface?team_id="+testUUIDv7, nil)
	if rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "db host secret") {
		t.Fatalf("broken authorizer = %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestAccessSurfaceSameOriginChecks(t *testing.T) {
	audit := &auditRecorder{}
	h, _ := newAPITestHandler(t, httpx.RegistryOptions{
		PublicOrigin: "https://app.example.com",
		Services: httpx.GateServices{
			Authenticator: validAPIKeyAuth(),
			Authorizer: authorizerFunc{surface: func(context.Context, *http.Request, httpx.ScopeSelection, httpx.Principal) (httpx.AccessSurfaceDecision, error) {
				return httpx.AccessSurfaceDecision{HasPlatformRole: true}, nil
			}},
			AuditSink: audit,
		},
	})
	do := func(headers map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "http://app.example.com/api/v1/access-surface", nil)
		req.Header.Set("Authorization", "Bearer cnx_test")
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	cases := []struct {
		name    string
		headers map[string]string
		want    int
		code    core.Code
	}{
		{"no origin headers allowed for API clients", nil, 200, core.CodeOK},
		{"matching origin", map[string]string{"Origin": "https://app.example.com"}, 200, core.CodeOK},
		{"cross origin rejected", map[string]string{"Origin": "https://evil.example"}, 403, core.CodeCSRFailed},
		{"null origin rejected", map[string]string{"Origin": "null"}, 403, core.CodeCSRFailed},
		{"matching referer", map[string]string{"Referer": "https://app.example.com/page"}, 200, core.CodeOK},
		{"cross referer rejected", map[string]string{"Referer": "https://evil.example/page"}, 403, core.CodeCSRFailed},
		{"fetch metadata same-origin", map[string]string{"Sec-Fetch-Site": "same-origin"}, 200, core.CodeOK},
		{"fetch metadata none", map[string]string{"Sec-Fetch-Site": "none"}, 200, core.CodeOK},
		{"fetch metadata cross-site rejected", map[string]string{"Sec-Fetch-Site": "cross-site"}, 403, core.CodeCSRFailed},
		{"fetch metadata same-site rejected", map[string]string{"Sec-Fetch-Site": "same-site"}, 403, core.CodeCSRFailed},
	}
	denials := 0
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := len(audit.events)
			rec := do(tc.headers)
			if rec.Code != tc.want {
				t.Fatalf("status = %d want %d body=%s", rec.Code, tc.want, rec.Body.String())
			}
			if tc.want == 200 {
				if env := decodeAPIEnvelope(t, rec); env.Code != core.CodeOK {
					t.Fatalf("envelope = %+v", env)
				}
				return
			}
			env := decodeAPIEnvelope(t, rec)
			if env.Code != tc.code || env.Success {
				t.Fatalf("error envelope = %+v", env)
			}
			if len(audit.events) != before+1 || audit.events[len(audit.events)-1].Outcome != "denied" {
				t.Fatalf("origin denial audit = %+v", audit.events)
			}
			denials++
		})
	}
	if denials == 0 || len(audit.events) != denials {
		t.Fatalf("aud denial count = %d events=%+v", denials, audit.events)
	}
}

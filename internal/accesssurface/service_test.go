package accesssurface_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/imleafz/containix/internal/accesssurface"
	"github.com/imleafz/containix/internal/authz"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
)

type moduleGateFunc func(context.Context, string) (bool, error)

func (f moduleGateFunc) Enabled(ctx context.Context, module string) (bool, error) {
	return f(ctx, module)
}

func TestServiceResolveReusableFilteringWithoutHTTP(t *testing.T) {
	reg := httpx.NewRegistry(httpx.RegistryOptions{})
	register := func(meta httpx.RouteMeta) {
		t.Helper()
		if err := reg.Register(meta, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})); err != nil {
			t.Fatal(err)
		}
	}
	register(httpx.RouteMeta{
		ID: "page.home", Method: http.MethodGet, Path: "/", Surface: httpx.MetaSurfacePage,
		Auth: httpx.MetaAuthPublic, Scope: httpx.MetaScopeNone, CSRF: httpx.MetaCSRFNone,
		Elevation: httpx.MetaElevationNone, Audit: []string{httpx.AuditTokenNone},
		RateLimit: httpx.MetaRateLimitExempt, Concurrency: httpx.MetaConcurrencyNone,
		Idempotency: httpx.MetaIdempotencyNone,
	})
	register(httpx.RouteMeta{
		ID: "page.helm", Method: http.MethodGet, Path: "/environments/helm", Surface: httpx.MetaSurfacePage,
		Auth: httpx.MetaAuthSession, Module: "modules.helm", Permission: "registry:read",
		Scope: httpx.MetaScopeEnvironment, CSRF: httpx.MetaCSRFNone,
		Elevation: httpx.MetaElevationNone, Audit: []string{httpx.AuditTokenNone},
		RateLimit: httpx.MetaRateLimitExempt, Concurrency: httpx.MetaConcurrencyNone,
		Idempotency: httpx.MetaIdempotencyNone,
	})
	register(httpx.RouteMeta{
		ID: "api.items.list", OperationID: "listItems", Method: http.MethodGet, Path: "/api/v1/items",
		Surface: httpx.MetaSurfaceAPI, Auth: httpx.MetaAuthSessionOrAPIKey, Permission: "container:list",
		Scope: httpx.MetaScopePlatform, CSRF: httpx.MetaCSRFNone, Elevation: httpx.MetaElevationNone,
		Audit: []string{httpx.AuditTokenNone}, RateLimit: httpx.MetaRateLimitAPIDefault,
		Concurrency: httpx.MetaConcurrencyNone, Idempotency: httpx.MetaIdempotencyNone,
	})
	modules := map[string]bool{"modules.helm": true}
	svc := accesssurface.Service{
		Registry: reg,
		Modules: moduleGateFunc(func(ctx context.Context, module string) (bool, error) {
			return modules[module], nil
		}),
	}
	session := httpx.Principal{Method: httpx.AuthMethodSession, ActorType: "user", ActorID: "u1"}
	data, appErr := svc.Resolve(context.Background(), session, httpx.ScopeSelection{Kind: httpx.AccessScopePlatform}, httpx.AccessSurfaceDecision{
		HasPlatformRole: true,
		Permissions:     []string{"registry:read", "container:list", "registry:read", ""},
	})
	if appErr != nil {
		t.Fatalf("resolve platform: %v", appErr)
	}
	if data.Scope != "platform" || data.TeamID != nil || data.EnvID != nil {
		t.Fatalf("platform data = %+v", data)
	}
	if len(data.Permissions) != 2 || data.Permissions[0] != "container:list" || data.Permissions[1] != "registry:read" {
		t.Fatalf("permissions = %v", data.Permissions)
	}
	if len(data.Allowed) != 3 || len(data.Menu) != 2 {
		t.Fatalf("allowed/menu = %v / %+v", data.Allowed, data.Menu)
	}
	// 模块关闭后条目省略。
	modules["modules.helm"] = false
	data, appErr = svc.Resolve(context.Background(), session, httpx.ScopeSelection{Kind: httpx.AccessScopePlatform}, httpx.AccessSurfaceDecision{
		HasPlatformRole: true, Permissions: []string{"registry:read", "container:list"},
	})
	if appErr != nil {
		t.Fatal(appErr)
	}
	if len(data.Allowed) != 2 || data.Menu[0].ID != "page.home" {
		t.Fatalf("module gate not applied: allowed=%v menu=%+v", data.Allowed, data.Menu)
	}
	// API Key 主体看不到仅会话可用的页面路由。
	apiKey := httpx.Principal{Method: httpx.AuthMethodAPIKey, ActorType: "api_key", ActorID: "k1"}
	data, appErr = svc.Resolve(context.Background(), apiKey, httpx.ScopeSelection{Kind: httpx.AccessScopePlatform}, httpx.AccessSurfaceDecision{
		HasPlatformRole: true, Permissions: []string{"registry:read", "container:list"},
	})
	if appErr != nil {
		t.Fatal(appErr)
	}
	if len(data.Allowed) != 2 || data.Allowed[0] != "api.items.list" || data.Allowed[1] != "page.home" {
		t.Fatalf("api key allowed = %v", data.Allowed)
	}
	if len(data.Menu) != 1 || data.Menu[0].ID != "page.home" {
		t.Fatalf("api key menu = %+v", data.Menu)
	}
	// 作用域校验 fail-closed。
	_, appErr = svc.Resolve(context.Background(), session, httpx.ScopeSelection{Kind: httpx.AccessScopePlatform}, httpx.AccessSurfaceDecision{})
	if appErr == nil || appErr.Code != core.CodeValidationError || len(appErr.Fields) != 1 || appErr.Fields[0].Field != "team_id" || appErr.Fields[0].Code != core.FieldRequired {
		t.Fatalf("platform required error = %+v", appErr)
	}
	_, appErr = svc.Resolve(context.Background(), session, httpx.ScopeSelection{Kind: httpx.AccessScopeTeam, TeamID: "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a10"}, httpx.AccessSurfaceDecision{})
	if appErr == nil || appErr.Code != core.CodeForbidden {
		t.Fatalf("forbidden scope error = %+v", appErr)
	}
}

func TestServiceResolveWildcardNormalizationAndEnvironmentScopeLevels(t *testing.T) {
	reg := httpx.NewRegistry(httpx.RegistryOptions{})
	register := func(meta httpx.RouteMeta) {
		t.Helper()
		if err := reg.Register(meta, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})); err != nil {
			t.Fatal(err)
		}
	}
	register(httpx.RouteMeta{
		ID: "api.environment.get", OperationID: "getEnvironment", Method: http.MethodGet,
		Path: "/api/v1/environments/{envId}", Surface: httpx.MetaSurfaceAPI,
		Auth: httpx.MetaAuthSessionOrAPIKey, Permission: "environment:read",
		Scope: httpx.MetaScopeEnvironment, CSRF: httpx.MetaCSRFNone,
		Elevation: httpx.MetaElevationNone, Audit: []string{httpx.AuditTokenDenial},
		RateLimit: httpx.MetaRateLimitAPIDefault, Concurrency: httpx.MetaConcurrencyNone,
		Idempotency: httpx.MetaIdempotencyNone,
	})
	register(httpx.RouteMeta{
		ID: "api.environment.tags.get", OperationID: "getEnvironmentTags", Method: http.MethodGet,
		Path: "/api/v1/environments/{envId}/tags", Surface: httpx.MetaSurfaceAPI,
		Auth: httpx.MetaAuthSessionOrAPIKey, Permission: "environment:read",
		Scope: httpx.MetaScopeEnvironment, CSRF: httpx.MetaCSRFNone,
		Elevation: httpx.MetaElevationNone, Audit: []string{httpx.AuditTokenDenial},
		RateLimit: httpx.MetaRateLimitAPIDefault, Concurrency: httpx.MetaConcurrencyNone,
		Idempotency: httpx.MetaIdempotencyNone,
	})
	register(httpx.RouteMeta{
		ID: "api.environment.access.get", OperationID: "getEnvironmentAccess", Method: http.MethodGet,
		Path: "/api/v1/environments/{envId}/access", Surface: httpx.MetaSurfaceAPI,
		Auth: httpx.MetaAuthSessionOrAPIKey, Permission: "",
		Scope: httpx.MetaScopeEnvironment, CSRF: httpx.MetaCSRFNone,
		Elevation: httpx.MetaElevationNone, Audit: []string{httpx.AuditTokenNone},
		RateLimit: httpx.MetaRateLimitAPIDefault, Concurrency: httpx.MetaConcurrencyNone,
		Idempotency: httpx.MetaIdempotencyNone,
	})
	svc := accesssurface.Service{Registry: reg}
	session := httpx.Principal{Method: httpx.AuthMethodSession, ActorType: "user", ActorID: "u1"}

	// 防御性折叠：权限集合含 "*" 时规范为 ["*"]。
	data, appErr := svc.Resolve(context.Background(), session, httpx.ScopeSelection{Kind: httpx.AccessScopePlatform}, httpx.AccessSurfaceDecision{
		HasPlatformRole: true,
		Permissions:     []string{"settings:read", "*", "container:list", "*"},
	})
	if appErr != nil {
		t.Fatal(appErr)
	}
	if len(data.Permissions) != 1 || data.Permissions[0] != "*" {
		t.Fatalf("wildcard permissions not folded: %v", data.Permissions)
	}

	envSel := httpx.ScopeSelection{Kind: httpx.AccessScopeEnvironment, EnvID: "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a01"}
	readDecision := httpx.AccessSurfaceDecision{
		ScopeAllowed:          true,
		Permissions:           []string{"environment:read"},
		EnvironmentScopeLevel: authz.ScopeLevelRead,
		PermissionLevels:      map[string]authz.ScopeLevel{"environment:read": authz.ScopeLevelRead},
	}
	data, appErr = svc.Resolve(context.Background(), session, envSel, readDecision)
	if appErr != nil {
		t.Fatal(appErr)
	}
	if len(data.Allowed) != 1 || data.Allowed[0] != "api.environment.get" {
		t.Fatalf("read-level allowed = %v, want only normal environment route", data.Allowed)
	}
	manageDecision := httpx.AccessSurfaceDecision{
		ScopeAllowed:          true,
		Permissions:           []string{"environment:read"},
		EnvironmentScopeLevel: authz.ScopeLevelManage,
		PermissionLevels:      map[string]authz.ScopeLevel{"environment:read": authz.ScopeLevelManage},
	}
	data, appErr = svc.Resolve(context.Background(), session, envSel, manageDecision)
	if appErr != nil {
		t.Fatal(appErr)
	}
	if len(data.Allowed) != 3 {
		t.Fatalf("manage-level allowed = %v, want normal + tags + access", data.Allowed)
	}
	// 旧式决策（未携带环境级别元数据）保持向后兼容。
	data, appErr = svc.Resolve(context.Background(), session, envSel, httpx.AccessSurfaceDecision{
		ScopeAllowed: true, Permissions: []string{"environment:read"},
	})
	if appErr != nil || len(data.Allowed) != 3 {
		t.Fatalf("legacy decision allowed=%v err=%v", data.Allowed, appErr)
	}
}

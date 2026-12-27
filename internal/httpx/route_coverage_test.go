package httpx

import (
	"net/http"
	"strings"
	"testing"
)

func coverageAPI(permission string, scope MetaScope, auth MetaAuth) RouteMeta {
	return RouteMeta{
		ID: "api.test.coverage", OperationID: "getTestCoverage", Method: http.MethodGet,
		Path: "/api/v1/test-coverage", Surface: MetaSurfaceAPI, Auth: auth,
		Permission: permission, Scope: scope, CSRF: MetaCSRFNone, Elevation: MetaElevationNone,
		Audit: []string{AuditTokenDenial}, RateLimit: MetaRateLimitAPIDefault,
		Concurrency: MetaConcurrencyNone, Idempotency: MetaIdempotencyNone,
	}
}

func TestValidateRouteCoverageAcceptsCanonicalRoutes(t *testing.T) {
	sse := validMeta(MetaSurfaceSSE)
	sse.Permission = "container:list"
	wsMachine := validMeta(MetaSurfaceWS)
	wsMachine.ID, wsMachine.OperationID, wsMachine.Path = "api.test.tunnel", "tunnelTest", "/api/v1/agent/tunnel"
	wsMachine.Auth = MetaAuthMachineToken
	routes := []RouteMeta{
		validMeta(MetaSurfacePage),
		validMeta(MetaSurfaceFragment),
		coverageAPI("settings:read", MetaScopePlatform, MetaAuthSessionOrAPIKey),
		sse,
		validMeta(MetaSurfaceWS),
		wsMachine,
		validMeta(MetaSurfaceMachine),
		validMeta(MetaSurfaceInternal),
		validMeta(MetaSurfaceProbe),
	}
	// self-scope authenticated route is an explicit self exception form.
	selfRoute := coverageAPI("", MetaScopeSelf, MetaAuthSession)
	selfRoute.ID, selfRoute.OperationID, selfRoute.Path = "api.test.self", "getTestSelf", "/api/v1/test-self"
	routes = append(routes, selfRoute)
	if problems := ValidateRouteCoverage(routes, nil); len(problems) != 0 {
		t.Fatalf("canonical routes rejected: %v", problems)
	}
	// 显式文档化的权限例外精确匹配时通过。
	exceptions := []RoutePermissionException{{
		ID: "api.test.coverage", Auth: MetaAuthSessionOrAPIKey, Surface: MetaSurfaceAPI, Scope: MetaScopePlatform,
		Reason: "only auth; scope validated by service",
	}}
	noPerm := coverageAPI("", MetaScopePlatform, MetaAuthSessionOrAPIKey)
	if problems := ValidateRouteCoverage([]RouteMeta{noPerm}, exceptions); len(problems) != 0 {
		t.Fatalf("documented exception rejected: %v", problems)
	}
}

func TestValidateRouteCoverageRejectsGapsAndStaleExceptions(t *testing.T) {
	cases := []struct {
		name       string
		routes     []RouteMeta
		exceptions []RoutePermissionException
		want       string
	}{
		{
			name:   "authenticated platform route without permission",
			routes: []RouteMeta{coverageAPI("", MetaScopePlatform, MetaAuthSessionOrAPIKey)},
			want:   "authenticated route without permission",
		},
		{
			name: "public route with platform scope",
			routes: []RouteMeta{func() RouteMeta {
				m := coverageAPI("", MetaScopePlatform, MetaAuthPublic)
				m.ID = "api.test.public"
				m.OperationID = "getPublic"
				return m
			}()},
			want: "public/none auth route must use scope self or none",
		},
		{
			name: "machine route with catalog permission",
			routes: []RouteMeta{func() RouteMeta {
				m := validMeta(MetaSurfaceMachine)
				m.Permission = "settings:read"
				return m
			}()},
			want: "machine surface must not declare catalog permission",
		},
		{
			name: "machine route with non-none scope",
			routes: []RouteMeta{func() RouteMeta {
				m := validMeta(MetaSurfaceMachine)
				m.Scope = MetaScopePlatform
				return m
			}()},
			want: "machine surface requires scope=none",
		},
		{
			name: "internal route with catalog permission",
			routes: []RouteMeta{func() RouteMeta {
				m := validMeta(MetaSurfaceInternal)
				m.Permission = "settings:read"
				return m
			}()},
			want: "permission requires an authenticated route",
		},
		{
			name: "internal route with non-none scope",
			routes: []RouteMeta{func() RouteMeta {
				m := validMeta(MetaSurfaceInternal)
				m.Scope = MetaScopePlatform
				return m
			}()},
			want: "internal surface requires scope=none",
		},
		{
			name:       "stale exception",
			routes:     []RouteMeta{coverageAPI("settings:read", MetaScopePlatform, MetaAuthSessionOrAPIKey)},
			exceptions: []RoutePermissionException{{ID: "api.access_surface.get", Auth: MetaAuthSessionOrAPIKey, Surface: MetaSurfaceAPI, Scope: MetaScopePlatform, Reason: "stale"}},
			want:       "does not match an authenticated permission-less route",
		},
		{
			name:   "exception metadata mismatch",
			routes: []RouteMeta{noPermMeta("api.test.coverage", MetaAuthSessionOrAPIKey, MetaScopePlatform, "/api/v1/test-coverage")},
			exceptions: []RoutePermissionException{{
				ID: "api.test.coverage", Auth: MetaAuthSession, Surface: MetaSurfaceAPI, Scope: MetaScopePlatform, Reason: "mismatch",
			}},
			want: "permission exception metadata mismatch",
		},
		{
			name:   "empty route metadata",
			routes: []RouteMeta{{}},
			want:   "id must match",
		},
		{
			name: "api route missing operation_id",
			routes: []RouteMeta{func() RouteMeta {
				m := coverageAPI("settings:read", MetaScopePlatform, MetaAuthSessionOrAPIKey)
				m.OperationID = ""
				return m
			}()},
			want: "operation_id is required",
		},
		{
			name: "probe metadata drifted",
			routes: []RouteMeta{func() RouteMeta {
				m := validMeta(MetaSurfaceProbe)
				m.OperationID = "getWrongHealth"
				return m
			}()},
			want: "probe metadata does not match fixed operations baseline",
		},
		{
			name: "ws machine token with permission",
			routes: []RouteMeta{func() RouteMeta {
				m := validMeta(MetaSurfaceWS)
				m.ID, m.OperationID, m.Path = "api.test.tunnel", "tunnelTest", "/api/v1/agent/tunnel"
				m.Auth = MetaAuthMachineToken
				m.Permission = "container:list"
				return m
			}()},
			want: "ws machine_token route must not declare catalog permission",
		},
		{
			name: "ws machine token with platform scope",
			routes: []RouteMeta{func() RouteMeta {
				m := validMeta(MetaSurfaceWS)
				m.ID, m.OperationID, m.Path = "api.test.tunnel", "tunnelTest", "/api/v1/agent/tunnel"
				m.Auth = MetaAuthMachineToken
				m.Scope = MetaScopePlatform
				return m
			}()},
			want: "ws machine_token route requires scope=none",
		},
		{
			name:   "duplicate exception",
			routes: []RouteMeta{noPermMeta("api.test.coverage", MetaAuthSessionOrAPIKey, MetaScopePlatform, "/api/v1/test-coverage")},
			exceptions: []RoutePermissionException{
				{ID: "api.test.coverage", Auth: MetaAuthSessionOrAPIKey, Surface: MetaSurfaceAPI, Scope: MetaScopePlatform, Reason: "first"},
				{ID: "api.test.coverage", Auth: MetaAuthSessionOrAPIKey, Surface: MetaSurfaceAPI, Scope: MetaScopePlatform, Reason: "second"},
			},
			want: "duplicate entry",
		},
		{
			name:   "exception missing reason",
			routes: []RouteMeta{noPermMeta("api.test.coverage", MetaAuthSessionOrAPIKey, MetaScopePlatform, "/api/v1/test-coverage")},
			exceptions: []RoutePermissionException{
				{ID: "api.test.coverage", Auth: MetaAuthSessionOrAPIKey, Surface: MetaSurfaceAPI, Scope: MetaScopePlatform, Reason: ""},
			},
			want: "reason must be documented",
		},
		{
			name: "duplicate route id",
			routes: []RouteMeta{
				coverageAPI("settings:read", MetaScopePlatform, MetaAuthSessionOrAPIKey),
				coverageAPI("settings:update", MetaScopePlatform, MetaAuthSessionOrAPIKey),
			},
			want: "duplicate route id",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			problems := ValidateRouteCoverage(tc.routes, tc.exceptions)
			joined := strings.Join(problems, "\n")
			if !strings.Contains(joined, tc.want) {
				t.Fatalf("problems = %q, want substring %q", joined, tc.want)
			}
		})
	}
}

func noPermMeta(id string, auth MetaAuth, scope MetaScope, path string) RouteMeta {
	m := coverageAPI("", scope, auth)
	m.ID = id
	m.OperationID = "op" + strings.NewReplacer(".", "", "_", "").Replace(id)
	m.Path = path
	return m
}

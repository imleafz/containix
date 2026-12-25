package httpx

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/imleafz/containix/internal/opsbaseline"
)

func validMeta(surface MetaSurface) RouteMeta {
	switch surface {
	case MetaSurfacePage:
		return RouteMeta{
			ID: "page.test.get", Method: http.MethodGet, Path: "/page/test",
			Surface: MetaSurfacePage, Auth: MetaAuthPublic, Scope: MetaScopeNone,
			CSRF: MetaCSRFNone, Elevation: MetaElevationNone, Audit: []string{AuditTokenNone},
			RateLimit: MetaRateLimitExempt, Concurrency: MetaConcurrencyNone, Idempotency: MetaIdempotencyNone,
		}
	case MetaSurfaceFragment:
		return RouteMeta{
			ID: "fragment.test.get", Method: http.MethodGet, Path: "/partials/test",
			Surface: MetaSurfaceFragment, Auth: MetaAuthPublic, Scope: MetaScopeNone,
			CSRF: MetaCSRFNone, Elevation: MetaElevationNone, Audit: []string{AuditTokenNone},
			RateLimit: MetaRateLimitExempt, Concurrency: MetaConcurrencyNone, Idempotency: MetaIdempotencyNone,
		}
	case MetaSurfaceAPI:
		return RouteMeta{
			ID: "api.test.get", OperationID: "getTest", Method: http.MethodGet, Path: "/api/v1/test",
			Surface: MetaSurfaceAPI, Auth: MetaAuthPublic, Scope: MetaScopeNone,
			CSRF: MetaCSRFNone, Elevation: MetaElevationNone, Audit: []string{AuditTokenNone},
			RateLimit: MetaRateLimitAPIDefault, Concurrency: MetaConcurrencyNone, Idempotency: MetaIdempotencyNone,
		}
	case MetaSurfaceSSE:
		return RouteMeta{
			ID: "api.test.stream", OperationID: "streamTest", Method: http.MethodGet, Path: "/api/v1/stream",
			Surface: MetaSurfaceSSE, Auth: MetaAuthSession, Scope: MetaScopeEnvironment,
			CSRF: MetaCSRFNone, Elevation: MetaElevationNone, Audit: []string{AuditTokenNone},
			RateLimit: MetaRateLimitExempt, Concurrency: MetaConcurrencyNone, Idempotency: MetaIdempotencyNone,
		}
	case MetaSurfaceWS:
		return RouteMeta{
			ID: "api.test.socket", OperationID: "socketTest", Method: http.MethodGet, Path: "/api/v1/socket",
			Surface: MetaSurfaceWS, Auth: MetaAuthSession, Scope: MetaScopeNone,
			CSRF: MetaCSRFNone, Elevation: MetaElevationNone, Audit: []string{AuditTokenNone},
			RateLimit: MetaRateLimitExempt, Concurrency: MetaConcurrencyNone, Idempotency: MetaIdempotencyNone,
		}
	case MetaSurfaceMachine:
		return RouteMeta{
			ID: "machine.test.get", OperationID: "machineTest", Method: http.MethodGet, Path: "/api/v1/agent/test",
			Surface: MetaSurfaceMachine, Auth: MetaAuthMachineToken, Scope: MetaScopeNone,
			CSRF: MetaCSRFNone, Elevation: MetaElevationNone, Audit: []string{AuditTokenNone},
			RateLimit: MetaRateLimitAPIDefault, Concurrency: MetaConcurrencyNone, Idempotency: MetaIdempotencyNone,
		}
	case MetaSurfaceInternal:
		return RouteMeta{
			ID: "internal.test.get", Method: http.MethodGet, Path: "/internal/test",
			Surface: MetaSurfaceInternal, Auth: MetaAuthInternalToken, Scope: MetaScopeNone,
			CSRF: MetaCSRFNone, Elevation: MetaElevationNone, Audit: []string{AuditTokenNone},
			RateLimit: MetaRateLimitExempt, Concurrency: MetaConcurrencyNone, Idempotency: MetaIdempotencyNone,
		}
	case MetaSurfaceProbe:
		return RouteMeta{
			ID: "probe.health.get", OperationID: "getHealth", Method: http.MethodGet, Path: "/health",
			Surface: MetaSurfaceProbe, Auth: MetaAuthPublic, Scope: MetaScopeNone,
			CSRF: MetaCSRFNone, Elevation: MetaElevationNone, Audit: []string{AuditTokenNone},
			RateLimit: MetaRateLimitExempt, Concurrency: MetaConcurrencyNone, Idempotency: MetaIdempotencyNone,
		}
	}
	return RouteMeta{}
}

func TestRouteMetaValidateAcceptsAllSurfaces(t *testing.T) {
	surfaces := []MetaSurface{
		MetaSurfacePage, MetaSurfaceFragment, MetaSurfaceAPI, MetaSurfaceSSE,
		MetaSurfaceWS, MetaSurfaceMachine, MetaSurfaceInternal, MetaSurfaceProbe,
	}
	for _, surface := range surfaces {
		m := validMeta(surface)
		if err := m.Validate(); err != nil {
			t.Errorf("%s valid meta rejected: %v", surface, err)
		}
	}
	// 写方法 + session_or_api_key + CSRF + elevation + 并发/幂等/审计组合。
	write := RouteMeta{
		ID: "api.node_files.content.put", OperationID: "putNodeFileContent",
		Method: http.MethodPut, Path: "/api/v1/environments/{envId}/files/content",
		Surface: MetaSurfaceAPI, Auth: MetaAuthSessionOrAPIKey, Module: "modules.node_files_write",
		Permission: "node_file:update", Scope: MetaScopeObject, CSRF: MetaCSRFRequired,
		Elevation: MetaElevationRequired, Audit: []string{AuditTokenSuccess, AuditTokenDenial},
		RateLimit: MetaRateLimitAPIDefault, Concurrency: MetaConcurrencyETagRequired,
		Idempotency: MetaIdempotencyNone,
	}
	if err := write.Validate(); err != nil {
		t.Fatalf("representative write route rejected: %v", err)
	}
	idem := RouteMeta{
		ID: "api.images.pull", OperationID: "pullImage", Method: http.MethodPost,
		Path: "/api/v1/docker/{envId}/images/pull", Surface: MetaSurfaceAPI,
		Auth: MetaAuthSessionOrAPIKey, Module: "modules.docker_standalone",
		Permission: "image:create", Scope: MetaScopeEnvironment, CSRF: MetaCSRFRequired,
		Elevation: MetaElevationNone, Audit: []string{AuditTokenSuccess, AuditTokenDenial},
		RateLimit: MetaRateLimitAPIDefault, Concurrency: MetaConcurrencyNone,
		Idempotency: MetaIdempotencyIdempotencyKey,
	}
	if err := idem.Validate(); err != nil {
		t.Fatalf("idempotent POST route rejected: %v", err)
	}
	settings := RouteMeta{
		ID: "api.settings.update", OperationID: "updateSettings", Method: http.MethodPatch,
		Path: "/api/v1/settings", Surface: MetaSurfaceAPI, Auth: MetaAuthSessionOrAPIKey,
		Permission: "settings:update", Scope: MetaScopePlatform, CSRF: MetaCSRFRequired,
		Elevation: MetaElevationNone, Audit: []string{AuditTokenSuccess, AuditTokenDenial},
		RateLimit: MetaRateLimitAPIDefault, Concurrency: MetaConcurrencyVersionRequired,
		Idempotency: MetaIdempotencyNone,
	}
	if err := settings.Validate(); err != nil {
		t.Fatalf("version_required settings route rejected: %v", err)
	}
	// 根页面路径 / 唯一豁免（仅 page/fragment GET/HEAD）。
	root := validMeta(MetaSurfacePage)
	root.ID, root.Path = "page.home", "/"
	if err := root.Validate(); err != nil {
		t.Fatalf("root page route rejected: %v", err)
	}
	// 可选 operation_id 的 page/fragment/internal；提供时合法即可。
	frag := validMeta(MetaSurfaceFragment)
	frag.OperationID = "fragmentTest"
	if err := frag.Validate(); err != nil {
		t.Fatalf("fragment with operation_id rejected: %v", err)
	}
	// 页面/片段写路由不能使用 exempt，使用 auth/api_default 合法。
	pageWrite := validMeta(MetaSurfacePage)
	pageWrite.ID, pageWrite.Method, pageWrite.Path, pageWrite.CSRF = "page.form.submit", "POST", "/form/submit", MetaCSRFRequired
	pageWrite.RateLimit = MetaRateLimitAuth
	if err := pageWrite.Validate(); err != nil {
		t.Fatalf("page write auth-tier route rejected: %v", err)
	}
	pageWrite.RateLimit = MetaRateLimitAPIDefault
	if err := pageWrite.Validate(); err != nil {
		t.Fatalf("page write api-default route rejected: %v", err)
	}
	// 固定 pprof 前缀模板与运维端点。
	for _, ep := range opsbaseline.OpsEndpoints {
		m := probeMetaFromEndpoint(ep)
		if err := m.Validate(); err != nil {
			t.Errorf("fixed probe %s rejected: %v", ep.Path, err)
		}
	}
}

func probeMetaFromEndpoint(ep opsbaseline.Endpoint) RouteMeta {
	return RouteMeta{
		ID: ep.ID, OperationID: ep.OperationID, Method: ep.Method, Path: ep.Path,
		Surface: MetaSurface(ep.Surface), Auth: MetaAuth(ep.Auth), Scope: MetaScopeNone,
		CSRF: MetaCSRFNone, Elevation: MetaElevationNone, Audit: []string{AuditTokenNone},
		RateLimit: MetaRateLimitExempt, Concurrency: MetaConcurrencyNone, Idempotency: MetaIdempotencyNone,
	}
}

func TestRouteMetaValidateRejectsInvalidAndCombinations(t *testing.T) {
	cases := []struct {
		name string
		base func() RouteMeta
		mut  func(*RouteMeta)
	}{
		{"empty id", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.ID = "" }},
		{"id uppercase", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.ID = "api.Test.get" }},
		{"id single segment", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.ID = "version" }},
		{"id bad char", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.ID = "api.test/get" }},
		{"missing op for api", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.OperationID = "" }},
		{"missing op for probe", func() RouteMeta { return validMeta(MetaSurfaceProbe) }, func(m *RouteMeta) { m.OperationID = "" }},
		{"bad op pattern", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.OperationID = "get_test" }},
		{"bad op uppercase start", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.OperationID = "GetTest" }},
		{"empty method", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.Method = "" }},
		{"options method", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.Method = "OPTIONS" }},
		{"query method", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.Method = "QUERY" }},
		{"lowercase method", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.Method = "get" }},
		{"path no slash", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.Path = "api/v1/test" }},
		{"trailing slash", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.Path = "/api/v1/test/" }},
		{"catch-all star", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.Path = "/api/v1/*" }},
		{"catch-all param suffix", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.Path = "/api/v1/{path...}" }},
		{"partial param segment", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.Path = "/api/v1/x{id}" }},
		{"empty param", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.Path = "/api/v1/{}" }},
		{"duplicate param", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.Path = "/api/v1/{id}/x/{id}" }},
		{"query string in path", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.Path = "/api/v1/test?x=1" }},
		{"fragment in path", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.Path = "/api/v1/test#x" }},
		{"double slash", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.Path = "/api/v1//test" }},
		{"dot segment", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.Path = "/api/v1/./test" }},
		{"dotdot segment", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.Path = "/api/v1/../test" }},
		{"percent encoding", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.Path = "/api/v1/%2e%2e" }},
		{"control character", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.Path = "/api/v1/test\x7f" }},
		{"backslash", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.Path = "/api/v1\\test" }},
		{"root non-page", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.Path = "/" }},
		{"root page post", func() RouteMeta { return validMeta(MetaSurfacePage) }, func(m *RouteMeta) { m.Method = "POST"; m.Path = "/"; m.CSRF = MetaCSRFRequired }},
		{"unknown surface", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.Surface = "static" }},
		{"empty surface", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.Surface = "" }},
		{"unknown auth", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.Auth = "jwt" }},
		{"empty auth", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.Auth = "" }},
		{"api not under /api/v1", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.Path = "/api/v2/test" }},
		{"internal not under /internal", func() RouteMeta { return validMeta(MetaSurfaceInternal) }, func(m *RouteMeta) { m.Path = "/api/v1/internal" }},
		{"page under api", func() RouteMeta { return validMeta(MetaSurfacePage) }, func(m *RouteMeta) { m.Path = "/api/v1/page" }},
		{"page under static", func() RouteMeta { return validMeta(MetaSurfacePage) }, func(m *RouteMeta) { m.Path = "/static/app" }},
		{"page under pprof", func() RouteMeta { return validMeta(MetaSurfacePage) }, func(m *RouteMeta) { m.Path = "/debug/pprof/x" }},
		{"unknown module", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.Module = "modules.unknown" }},
		{"module raw key", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.Module = "helm" }},
		{"unknown permission", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.Auth = MetaAuthSession; m.Permission = "settings:delete" }},
		{"permission wildcard", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.Auth = MetaAuthSession; m.Permission = "*" }},
		{"permission malformed", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.Auth = MetaAuthSession; m.Permission = "settings" }},
		{"permission on public", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.Permission = "settings:update" }},
		{"permission on internal", func() RouteMeta { return validMeta(MetaSurfaceInternal) }, func(m *RouteMeta) { m.Permission = "settings:update" }},
		{"unknown scope", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.Scope = "tenant" }},
		{"empty scope", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.Scope = "" }},
		{"unknown csrf", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.CSRF = "maybe" }},
		{"get csrf required", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.CSRF = MetaCSRFRequired }},
		{"post session csrf none", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) {
			m.Method = "POST"
			m.Auth = MetaAuthSession
			m.CSRF = MetaCSRFNone
		}},
		{"post public csrf none", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) {
			m.Method = "POST"
			m.CSRF = MetaCSRFNone
		}},
		{"post api_key csrf required", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) {
			m.Method = "POST"
			m.Auth = MetaAuthAPIKey
			m.CSRF = MetaCSRFRequired
		}},
		{"unknown elevation", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.Elevation = "always" }},
		{"elevation on public", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) {
			m.Method = "PUT"
			m.CSRF = MetaCSRFRequired
			m.Elevation = MetaElevationRequired
		}},
		{"elevation on api_key", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) {
			m.Method = "PUT"
			m.Auth = MetaAuthAPIKey
			m.CSRF = MetaCSRFNone
			m.Elevation = MetaElevationRequired
		}},
		{"empty audit", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.Audit = nil }},
		{"unknown audit token", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.Audit = []string{"all"} }},
		{"audit none mixed", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.Audit = []string{AuditTokenNone, AuditTokenDenial} }},
		{"audit duplicate", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.Audit = []string{AuditTokenSuccess, AuditTokenSuccess} }},
		{"audit empty string", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.Audit = []string{""} }},
		{"unknown rate limit", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.RateLimit = "global" }},
		{"probe non-exempt", func() RouteMeta { return validMeta(MetaSurfaceProbe) }, func(m *RouteMeta) { m.RateLimit = MetaRateLimitAPIDefault }},
		{"sse non-exempt", func() RouteMeta { return validMeta(MetaSurfaceSSE) }, func(m *RouteMeta) { m.RateLimit = MetaRateLimitAPIDefault }},
		{"ws non-exempt", func() RouteMeta { return validMeta(MetaSurfaceWS) }, func(m *RouteMeta) { m.RateLimit = MetaRateLimitAPIDefault }},
		{"internal non-exempt", func() RouteMeta { return validMeta(MetaSurfaceInternal) }, func(m *RouteMeta) { m.RateLimit = MetaRateLimitAPIDefault }},
		{"page get non-exempt", func() RouteMeta { return validMeta(MetaSurfacePage) }, func(m *RouteMeta) { m.RateLimit = MetaRateLimitAPIDefault }},
		{"tool on page", func() RouteMeta { return validMeta(MetaSurfacePage) }, func(m *RouteMeta) {
			m.Method = "POST"
			m.CSRF = MetaCSRFRequired
			m.RateLimit = MetaRateLimitTool
		}},
		{"api exempt rate limit", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.RateLimit = MetaRateLimitExempt }},
		{"machine exempt rate limit", func() RouteMeta { return validMeta(MetaSurfaceMachine) }, func(m *RouteMeta) { m.RateLimit = MetaRateLimitExempt }},
		{"tool on GET", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.RateLimit = MetaRateLimitTool }},
		{"version_required non-settings", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) {
			m.Method = "PATCH"
			m.Auth = MetaAuthSession
			m.CSRF = MetaCSRFRequired
			m.Concurrency = MetaConcurrencyVersionRequired
		}},
		{"unknown concurrency", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.Concurrency = "if_match" }},
		{"get concurrency", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.Concurrency = MetaConcurrencyETagOptional }},
		{"post concurrency", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) {
			m.Method = "POST"
			m.CSRF = MetaCSRFRequired
			m.Concurrency = MetaConcurrencyETagRequired
		}},
		{"unknown idempotency", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.Idempotency = "always" }},
		{"get idempotency", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.Idempotency = MetaIdempotencyIdempotencyKey }},
		{"machine idempotency post", func() RouteMeta { return validMeta(MetaSurfaceMachine) }, func(m *RouteMeta) {
			m.Method = "POST"
			m.CSRF = MetaCSRFNone
			m.Idempotency = MetaIdempotencyIdempotencyKey
		}},
		{"machine public auth", func() RouteMeta { return validMeta(MetaSurfaceMachine) }, func(m *RouteMeta) { m.Auth = MetaAuthPublic }},
		{"machine session auth", func() RouteMeta { return validMeta(MetaSurfaceMachine) }, func(m *RouteMeta) { m.Auth = MetaAuthSession }},
		{"api machine token", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.Auth = MetaAuthMachineToken }},
		{"api internal token", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.Auth = MetaAuthInternalToken }},
		{"api ops token", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.Auth = MetaAuthOpsToken }},
		{"api none", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.Auth = MetaAuthNone }},
		{"sse public", func() RouteMeta { return validMeta(MetaSurfaceSSE) }, func(m *RouteMeta) { m.Auth = MetaAuthPublic }},
		{"sse post", func() RouteMeta { return validMeta(MetaSurfaceSSE) }, func(m *RouteMeta) {
			m.Method = "POST"
			m.CSRF = MetaCSRFRequired
		}},
		{"ws post", func() RouteMeta { return validMeta(MetaSurfaceWS) }, func(m *RouteMeta) {
			m.Method = "POST"
			m.CSRF = MetaCSRFRequired
		}},
		{"page post exempt", func() RouteMeta { return validMeta(MetaSurfacePage) }, func(m *RouteMeta) {
			m.Method = "POST"
			m.CSRF = MetaCSRFRequired
		}},
		{"fragment post exempt", func() RouteMeta { return validMeta(MetaSurfaceFragment) }, func(m *RouteMeta) {
			m.Method = "POST"
			m.CSRF = MetaCSRFRequired
		}},
		{"sse api key", func() RouteMeta { return validMeta(MetaSurfaceSSE) }, func(m *RouteMeta) { m.Auth = MetaAuthAPIKey }},
		{"ws public", func() RouteMeta { return validMeta(MetaSurfaceWS) }, func(m *RouteMeta) { m.Auth = MetaAuthPublic }},
		{"ws api key", func() RouteMeta { return validMeta(MetaSurfaceWS) }, func(m *RouteMeta) { m.Auth = MetaAuthAPIKey }},
		{"internal session", func() RouteMeta { return validMeta(MetaSurfaceInternal) }, func(m *RouteMeta) { m.Auth = MetaAuthSession }},
		{"page session_or_api_key", func() RouteMeta { return validMeta(MetaSurfacePage) }, func(m *RouteMeta) { m.Auth = MetaAuthSessionOrAPIKey }},
		{"api_key on page", func() RouteMeta { return validMeta(MetaSurfacePage) }, func(m *RouteMeta) { m.Auth = MetaAuthAPIKey }},
		{"ops token non-probe", func() RouteMeta { return validMeta(MetaSurfaceAPI) }, func(m *RouteMeta) { m.Auth = MetaAuthOpsToken }},
		{"probe unknown path", func() RouteMeta { return validMeta(MetaSurfaceProbe) }, func(m *RouteMeta) {
			m.Path = "/debug/pprof/heap"
			m.ID = "probe.pprof.heap.get"
			m.OperationID = "getPprofHeap"
		}},
		{"probe trailing slash non-pprof", func() RouteMeta { return validMeta(MetaSurfaceProbe) }, func(m *RouteMeta) {
			m.Path = "/health/"
		}},
		{"probe wrong id", func() RouteMeta { return validMeta(MetaSurfaceProbe) }, func(m *RouteMeta) { m.ID = "probe.health.head" }},
		{"probe wrong op", func() RouteMeta { return validMeta(MetaSurfaceProbe) }, func(m *RouteMeta) { m.OperationID = "healthGet" }},
		{"probe wrong auth", func() RouteMeta { return validMeta(MetaSurfaceProbe) }, func(m *RouteMeta) { m.Auth = MetaAuthOpsToken }},
		{"probe module set", func() RouteMeta { return validMeta(MetaSurfaceProbe) }, func(m *RouteMeta) { m.Module = "modules.helm" }},
		{"probe audit success", func() RouteMeta { return validMeta(MetaSurfaceProbe) }, func(m *RouteMeta) { m.Audit = []string{AuditTokenSuccess} }},
		{"non-probe pprof path", func() RouteMeta { return validMeta(MetaSurfacePage) }, func(m *RouteMeta) {
			m.Path = "/debug/pprof/"
		}},
		{"pprof prefix wrong auth", func() RouteMeta { return validMeta(MetaSurfaceProbe) }, func(m *RouteMeta) {
			m.Path = "/debug/pprof/"
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := tc.base()
			tc.mut(&m)
			err := m.Validate()
			if err == nil {
				t.Fatalf("expected validation error for %s: %+v", tc.name, m)
			}
			if !errors.Is(err, ErrInvalidRouteMeta) {
				t.Fatalf("error %v is not ErrInvalidRouteMeta", err)
			}
			if !strings.Contains(err.Error(), m.ID) && m.ID != "" {
				t.Fatalf("error lacks route id context: %v", err)
			}
		})
	}
}

func TestRouteMetaDerivedHelpers(t *testing.T) {
	openAPI := map[MetaSurface]bool{
		MetaSurfaceAPI: true, MetaSurfaceSSE: true, MetaSurfaceWS: true, MetaSurfaceMachine: true,
		MetaSurfacePage: false, MetaSurfaceFragment: false, MetaSurfaceInternal: false, MetaSurfaceProbe: false,
	}
	responseSurface := map[MetaSurface]Surface{
		MetaSurfaceAPI: SurfaceAPI, MetaSurfaceSSE: SurfaceAPI, MetaSurfaceWS: SurfaceAPI,
		MetaSurfaceMachine: SurfaceAPI, MetaSurfaceInternal: SurfaceAPI,
		MetaSurfacePage: SurfaceHTML, MetaSurfaceFragment: SurfaceHTML, MetaSurfaceProbe: SurfaceProbe,
	}
	for surface, want := range openAPI {
		m := validMeta(surface)
		if got := m.InOpenAPI(); got != want {
			t.Errorf("%s InOpenAPI=%v want %v", surface, got, want)
		}
		if got := m.ResponseSurface(); got != responseSurface[surface] {
			t.Errorf("%s ResponseSurface=%v want %v", surface, got, responseSurface[surface])
		}
	}
	if !IsKnownPermission("node_file:update") || !IsKnownPermission("environment:manage") || !IsKnownPermission("secret:list") {
		t.Fatal("expected catalog permissions to be known")
	}
	for _, bad := range []string{"environment:use", "secret:read", "*", "foo:bar", "", "settings:read:extra"} {
		if IsKnownPermission(bad) {
			t.Errorf("permission %q unexpectedly known", bad)
		}
	}
	m := validMeta(MetaSurfaceAPI)
	m.Audit = []string{AuditTokenSuccess, AuditTokenDenial}
	if !m.HasAuditToken(AuditTokenDenial) || m.HasAuditToken(AuditTokenAuth) {
		t.Fatal("HasAuditToken incorrect")
	}
	clone := m.Clone()
	clone.Audit[0] = "changed"
	if m.Audit[0] != AuditTokenSuccess {
		t.Fatal("Clone shares audit slice")
	}
}

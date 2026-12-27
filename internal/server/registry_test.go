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
	"github.com/imleafz/containix/internal/settings"
	"github.com/imleafz/containix/internal/testutil/testdb"
	"github.com/imleafz/containix/internal/version"
	"github.com/imleafz/containix/internal/web"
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
	srv, err := server.New(serverTestConfig(config.RoleAll), slog.New(slog.NewTextHandler(io.Discard, nil)), server.WithAssets(testUIAssets()))
	if err != nil {
		t.Fatal(err)
	}
	reg := srv.Registry()
	if reg == nil {
		t.Fatal("server registry is nil")
	}
	metas := reg.Snapshot()
	if len(metas) != 170 {
		t.Fatalf("registered routes = %d, want 170: %+v", len(metas), metas)
	}
	if problems := httpx.ValidateRouteCoverage(metas, server.DocumentedRoutePermissionExceptions()); len(problems) != 0 {
		t.Fatalf("registered route coverage problems: %v", problems)
	}
	// 明确断言例外清单逐条提供理由并精确命中注册路由，防止孤儿/过期例外。
	for _, ex := range server.DocumentedRoutePermissionExceptions() {
		if ex.Reason == "" || ex.ID == "" || ex.Auth == "" || ex.Surface == "" || ex.Scope == "" {
			t.Errorf("documented route permission exception incomplete: %+v", ex)
		}
	}
	// 全部访问面均有生产路由（page/fragment/api/probe；machine/internal/SSE/WS 由
	// httpx.RouteCoverage 单测与合成注册覆盖，尚未有 M2 生产路由）。
	surfaces := map[httpx.MetaSurface]bool{}
	byID := map[string]httpx.RouteMeta{}
	byMethodPath := map[string]bool{}
	seenOp := map[string]bool{}
	for _, meta := range metas {
		surfaces[meta.Surface] = true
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
	for _, surface := range []httpx.MetaSurface{
		httpx.MetaSurfacePage, httpx.MetaSurfaceFragment, httpx.MetaSurfaceAPI, httpx.MetaSurfaceProbe,
	} {
		if !surfaces[surface] {
			t.Errorf("no registered production route for surface %q", surface)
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
	settingsGet, ok := byID[api.RouteIDSettingsGet]
	if !ok {
		t.Fatal("api.settings.get missing")
	}
	if settingsGet.OperationID != api.OperationSettingsGet || settingsGet.Method != "GET" || settingsGet.Path != "/api/v1/settings" ||
		settingsGet.Surface != httpx.MetaSurfaceAPI || settingsGet.Auth != httpx.MetaAuthSessionOrAPIKey ||
		settingsGet.Module != "" || settingsGet.Permission != "settings:read" || settingsGet.Scope != httpx.MetaScopePlatform ||
		settingsGet.CSRF != httpx.MetaCSRFNone || settingsGet.Elevation != httpx.MetaElevationNone ||
		settingsGet.RateLimit != httpx.MetaRateLimitAPIDefault || settingsGet.Concurrency != httpx.MetaConcurrencyNone ||
		len(settingsGet.Audit) != 1 || settingsGet.Audit[0] != httpx.AuditTokenDenial || !settingsGet.InOpenAPI() {
		t.Errorf("settings get meta drifted: %+v", settingsGet)
	}
	settingsUpdate, ok := byID[api.RouteIDSettingsUpdate]
	if !ok {
		t.Fatal("api.settings.update missing")
	}
	if settingsUpdate.OperationID != api.OperationSettingsUpdate || settingsUpdate.Method != "PATCH" || settingsUpdate.Path != "/api/v1/settings" ||
		settingsUpdate.Surface != httpx.MetaSurfaceAPI || settingsUpdate.Auth != httpx.MetaAuthSessionOrAPIKey ||
		settingsUpdate.Module != "" || settingsUpdate.Permission != "settings:update" || settingsUpdate.Scope != httpx.MetaScopePlatform ||
		settingsUpdate.CSRF != httpx.MetaCSRFRequired || settingsUpdate.Elevation != httpx.MetaElevationNone ||
		settingsUpdate.RateLimit != httpx.MetaRateLimitAPIDefault || settingsUpdate.Concurrency != httpx.MetaConcurrencyVersionRequired ||
		len(settingsUpdate.Audit) != 2 || settingsUpdate.Audit[0] != httpx.AuditTokenSuccess || settingsUpdate.Audit[1] != httpx.AuditTokenDenial ||
		!settingsUpdate.InOpenAPI() {
		t.Errorf("settings update meta drifted: %+v", settingsUpdate)
	}
	settingsPublic, ok := byID[api.RouteIDSettingsPublicGet]
	if !ok {
		t.Fatal("api.settings.public.get missing")
	}
	if settingsPublic.OperationID != api.OperationSettingsPublicGet || settingsPublic.Method != "GET" || settingsPublic.Path != "/api/v1/settings/public" ||
		settingsPublic.Surface != httpx.MetaSurfaceAPI || settingsPublic.Auth != httpx.MetaAuthPublic ||
		settingsPublic.Module != "" || settingsPublic.Permission != "" || settingsPublic.Scope != httpx.MetaScopeNone ||
		settingsPublic.CSRF != httpx.MetaCSRFNone || settingsPublic.Elevation != httpx.MetaElevationNone ||
		settingsPublic.RateLimit != httpx.MetaRateLimitAPIDefault || settingsPublic.Concurrency != httpx.MetaConcurrencyNone ||
		len(settingsPublic.Audit) != 1 || settingsPublic.Audit[0] != httpx.AuditTokenNone || !settingsPublic.InOpenAPI() {
		t.Errorf("settings public meta drifted: %+v", settingsPublic)
	}
	profileCases := []struct {
		id, op, path string
		method       string
		surface      httpx.MetaSurface
		csrf         httpx.MetaCSRF
		rate         httpx.MetaRateLimit
		concurrency  httpx.MetaConcurrency
	}{
		{api.RouteIDProfileUpdate, api.OperationProfileUpdate, "/api/v1/profile", "PATCH", httpx.MetaSurfaceAPI, httpx.MetaCSRFRequired, httpx.MetaRateLimitAPIDefault, httpx.MetaConcurrencyETagOptional},
		{api.RouteIDProfilePassword, api.OperationProfilePassword, "/api/v1/profile/password", "POST", httpx.MetaSurfaceAPI, httpx.MetaCSRFRequired, httpx.MetaRateLimitAuth, httpx.MetaConcurrencyNone},
		{api.RouteIDProfileAvatarUpload, api.OperationProfileAvatarUpload, "/api/v1/profile/avatar", "POST", httpx.MetaSurfaceAPI, httpx.MetaCSRFRequired, httpx.MetaRateLimitAPIDefault, httpx.MetaConcurrencyNone},
		{api.RouteIDProfileAvatarDelete, api.OperationProfileAvatarDelete, "/api/v1/profile/avatar", "DELETE", httpx.MetaSurfaceAPI, httpx.MetaCSRFRequired, httpx.MetaRateLimitAPIDefault, httpx.MetaConcurrencyETagOptional},
		{api.RouteIDFileAvatarGet, "", "/files/avatars/{name}", "GET", httpx.MetaSurfaceFragment, httpx.MetaCSRFNone, httpx.MetaRateLimitExempt, httpx.MetaConcurrencyNone},
	}
	for _, tc := range profileCases {
		meta, ok := byID[tc.id]
		if !ok {
			t.Fatalf("%s missing", tc.id)
		}
		if meta.OperationID != tc.op || meta.Method != tc.method || meta.Path != tc.path ||
			meta.Surface != tc.surface || meta.Auth != httpx.MetaAuthSession || meta.Module != "" ||
			meta.Permission != "" || meta.Scope != httpx.MetaScopeSelf || meta.CSRF != tc.csrf ||
			meta.Elevation != httpx.MetaElevationNone || meta.RateLimit != tc.rate ||
			meta.Concurrency != tc.concurrency || meta.Idempotency != httpx.MetaIdempotencyNone {
			t.Errorf("profile route meta drifted: %+v", meta)
		}
	}
	authCSRFMeta, ok := byID[api.RouteIDAuthCSRF]
	if !ok {
		t.Fatal("api.auth.csrf missing")
	}
	if authCSRFMeta.OperationID != api.OperationAuthCSRF || authCSRFMeta.Method != "GET" || authCSRFMeta.Path != "/api/v1/auth/csrf" ||
		authCSRFMeta.Surface != httpx.MetaSurfaceAPI || authCSRFMeta.Auth != httpx.MetaAuthPublic ||
		authCSRFMeta.Module != "" || authCSRFMeta.Permission != "" || authCSRFMeta.Scope != httpx.MetaScopeSelf ||
		authCSRFMeta.CSRF != httpx.MetaCSRFNone || authCSRFMeta.Elevation != httpx.MetaElevationNone ||
		authCSRFMeta.RateLimit != httpx.MetaRateLimitAuth || len(authCSRFMeta.Audit) != 1 || authCSRFMeta.Audit[0] != httpx.AuditTokenNone ||
		authCSRFMeta.Concurrency != httpx.MetaConcurrencyNone || authCSRFMeta.Idempotency != httpx.MetaIdempotencyNone ||
		!authCSRFMeta.InOpenAPI() {
		t.Errorf("auth csrf meta drifted: %+v", authCSRFMeta)
	}
	settingsGetPage, ok := byID[server.RouteIDSettingsPageGet]
	if !ok {
		t.Fatal("page.admin.settings.get missing")
	}
	if settingsGetPage.Method != "GET" || settingsGetPage.Path != "/admin/settings" ||
		settingsGetPage.Surface != httpx.MetaSurfacePage || settingsGetPage.Auth != httpx.MetaAuthSession ||
		settingsGetPage.Module != "" || settingsGetPage.Permission != "settings:read" ||
		settingsGetPage.Scope != httpx.MetaScopePlatform || settingsGetPage.CSRF != httpx.MetaCSRFNone ||
		settingsGetPage.Elevation != httpx.MetaElevationNone || settingsGetPage.RateLimit != httpx.MetaRateLimitExempt ||
		settingsGetPage.Concurrency != httpx.MetaConcurrencyNone || settingsGetPage.Idempotency != httpx.MetaIdempotencyNone ||
		len(settingsGetPage.Audit) != 1 || settingsGetPage.Audit[0] != httpx.AuditTokenDenial ||
		settingsGetPage.InOpenAPI() {
		t.Errorf("settings page get meta drifted: %+v", settingsGetPage)
	}
	settingsPostPage, ok := byID[server.RouteIDSettingsPagePost]
	if !ok {
		t.Fatal("page.admin.settings.post missing")
	}
	if settingsPostPage.Method != "POST" || settingsPostPage.Path != "/admin/settings" ||
		settingsPostPage.Surface != httpx.MetaSurfacePage || settingsPostPage.Auth != httpx.MetaAuthSession ||
		settingsPostPage.Module != "" || settingsPostPage.Permission != "settings:update" ||
		settingsPostPage.Scope != httpx.MetaScopePlatform || settingsPostPage.CSRF != httpx.MetaCSRFRequired ||
		settingsPostPage.Elevation != httpx.MetaElevationNone || settingsPostPage.RateLimit != httpx.MetaRateLimitAPIDefault ||
		settingsPostPage.Concurrency != httpx.MetaConcurrencyNone || settingsPostPage.Idempotency != httpx.MetaIdempotencyNone ||
		len(settingsPostPage.Audit) != 2 || settingsPostPage.Audit[0] != httpx.AuditTokenSuccess || settingsPostPage.Audit[1] != httpx.AuditTokenDenial ||
		settingsPostPage.InOpenAPI() {
		t.Errorf("settings page post meta drifted: %+v", settingsPostPage)
	}
	settingsFrag, ok := byID[server.RouteIDSettingsFragmentGet]
	if !ok {
		t.Fatal("fragment.admin.settings.form.get missing")
	}
	if settingsFrag.Method != "GET" || settingsFrag.Path != "/partials/admin/settings/form" ||
		settingsFrag.Surface != httpx.MetaSurfaceFragment || settingsFrag.Auth != httpx.MetaAuthSession ||
		settingsFrag.Module != "" || settingsFrag.Permission != "settings:read" ||
		settingsFrag.Scope != httpx.MetaScopePlatform || settingsFrag.CSRF != httpx.MetaCSRFNone ||
		settingsFrag.Elevation != httpx.MetaElevationNone || settingsFrag.RateLimit != httpx.MetaRateLimitExempt ||
		settingsFrag.Concurrency != httpx.MetaConcurrencyNone || settingsFrag.Idempotency != httpx.MetaIdempotencyNone ||
		len(settingsFrag.Audit) != 1 || settingsFrag.Audit[0] != httpx.AuditTokenDenial ||
		settingsFrag.InOpenAPI() {
		t.Errorf("settings fragment meta drifted: %+v", settingsFrag)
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
	auditPage, ok := byID[server.RouteIDAuditLogsPage]
	if !ok {
		t.Fatal("page.audit_logs missing")
	}
	if auditPage.OperationID != "" || auditPage.Method != "GET" || auditPage.Path != "/audit-logs" ||
		auditPage.Surface != httpx.MetaSurfacePage || auditPage.Auth != httpx.MetaAuthSession ||
		auditPage.Module != "" || auditPage.Permission != "audit:read" || auditPage.Scope != httpx.MetaScopePlatform ||
		auditPage.CSRF != httpx.MetaCSRFNone || auditPage.Elevation != httpx.MetaElevationNone ||
		auditPage.RateLimit != httpx.MetaRateLimitExempt || auditPage.Concurrency != httpx.MetaConcurrencyNone ||
		auditPage.Idempotency != httpx.MetaIdempotencyNone || len(auditPage.Audit) != 1 ||
		auditPage.Audit[0] != httpx.AuditTokenDenial || auditPage.InOpenAPI() {
		t.Errorf("audit page meta drifted: %+v", auditPage)
	}
	// #55 认证与个人中心页面/动作路由：页面不入 OpenAPI，但元数据完整登记。
	pageCases := []struct {
		id, path, method string
		auth             httpx.MetaAuth
		scope            httpx.MetaScope
		csrf             httpx.MetaCSRF
		rate             httpx.MetaRateLimit
		audit            []string
	}{
		{"page.auth.login", "/login", "GET", httpx.MetaAuthPublic, httpx.MetaScopeNone, httpx.MetaCSRFNone, httpx.MetaRateLimitExempt, []string{httpx.AuditTokenNone}},
		{"page.auth.login.post", "/login", "POST", httpx.MetaAuthPublic, httpx.MetaScopeSelf, httpx.MetaCSRFRequired, httpx.MetaRateLimitAuth, []string{httpx.AuditTokenAuth}},
		{"page.auth.login.mfa.post", "/login/verify-mfa", "POST", httpx.MetaAuthPublic, httpx.MetaScopeSelf, httpx.MetaCSRFRequired, httpx.MetaRateLimitAuth, []string{httpx.AuditTokenAuth}},
		{"page.auth.register", "/register", "GET", httpx.MetaAuthPublic, httpx.MetaScopeNone, httpx.MetaCSRFNone, httpx.MetaRateLimitExempt, []string{httpx.AuditTokenNone}},
		{"page.auth.register.post", "/register", "POST", httpx.MetaAuthPublic, httpx.MetaScopeSelf, httpx.MetaCSRFRequired, httpx.MetaRateLimitAuth, []string{httpx.AuditTokenAuth}},
		{"page.profile", "/profile", "GET", httpx.MetaAuthSession, httpx.MetaScopeSelf, httpx.MetaCSRFNone, httpx.MetaRateLimitExempt, []string{httpx.AuditTokenNone}},
		{"page.profile.update", "/profile", "POST", httpx.MetaAuthSession, httpx.MetaScopeSelf, httpx.MetaCSRFRequired, httpx.MetaRateLimitAPIDefault, []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}},
		{"page.profile.password.change", "/profile/password", "POST", httpx.MetaAuthSession, httpx.MetaScopeSelf, httpx.MetaCSRFRequired, httpx.MetaRateLimitAuth, []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}},
		{"page.profile.avatar.upload", "/profile/avatar", "POST", httpx.MetaAuthSession, httpx.MetaScopeSelf, httpx.MetaCSRFRequired, httpx.MetaRateLimitAPIDefault, []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}},
		{"page.profile.avatar.delete", "/profile/avatar/delete", "POST", httpx.MetaAuthSession, httpx.MetaScopeSelf, httpx.MetaCSRFRequired, httpx.MetaRateLimitAPIDefault, []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}},
		{"page.auth.logout", "/logout", "POST", httpx.MetaAuthPublic, httpx.MetaScopeSelf, httpx.MetaCSRFRequired, httpx.MetaRateLimitAuth, []string{httpx.AuditTokenAuth}},
		{"page.auth.logout_all", "/logout-all", "POST", httpx.MetaAuthPublic, httpx.MetaScopeSelf, httpx.MetaCSRFRequired, httpx.MetaRateLimitAuth, []string{httpx.AuditTokenAuth}},
		{"page.totp", "/totp", "GET", httpx.MetaAuthSession, httpx.MetaScopeSelf, httpx.MetaCSRFNone, httpx.MetaRateLimitExempt, []string{httpx.AuditTokenNone}},
		{"page.profile.totp.redirect", "/profile/totp", "GET", httpx.MetaAuthSession, httpx.MetaScopeSelf, httpx.MetaCSRFNone, httpx.MetaRateLimitExempt, []string{httpx.AuditTokenNone}},
		{"page.totp.setup", "/totp/setup", "POST", httpx.MetaAuthSession, httpx.MetaScopeSelf, httpx.MetaCSRFRequired, httpx.MetaRateLimitAPIDefault, []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}},
		{"page.totp.enable", "/totp/enable", "POST", httpx.MetaAuthSession, httpx.MetaScopeSelf, httpx.MetaCSRFRequired, httpx.MetaRateLimitAuth, []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}},
		{"page.totp.disable", "/totp/disable", "POST", httpx.MetaAuthSession, httpx.MetaScopeSelf, httpx.MetaCSRFRequired, httpx.MetaRateLimitAuth, []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}},
	}
	for _, tc := range pageCases {
		meta, ok := byID[tc.id]
		if !ok {
			t.Fatalf("page route %s missing", tc.id)
		}
		if meta.Method != tc.method || meta.Path != tc.path || meta.Surface != httpx.MetaSurfacePage ||
			meta.Auth != tc.auth || meta.Module != "" || meta.Permission != "" || meta.Scope != tc.scope ||
			meta.CSRF != tc.csrf || meta.Elevation != httpx.MetaElevationNone || meta.RateLimit != tc.rate ||
			meta.Concurrency != httpx.MetaConcurrencyNone || meta.Idempotency != httpx.MetaIdempotencyNone ||
			meta.InOpenAPI() || strings.Join(meta.Audit, ",") != strings.Join(tc.audit, ",") {
			t.Errorf("page route %s meta drifted: %+v", tc.id, meta)
		}
	}

	// #61 页面/片段路由元数据与非公开契约断言。
	authzPages := []struct {
		id         string
		path       string
		permission string
		scope      httpx.MetaScope
		surface    httpx.MetaSurface
		csrf       httpx.MetaCSRF
	}{
		{server.RouteIDTeamsList, "/admin/teams", "team:list", httpx.MetaScopePlatform, httpx.MetaSurfacePage, httpx.MetaCSRFNone},
		{server.RouteIDTeamsCreate, "/admin/teams", "team:create", httpx.MetaScopePlatform, httpx.MetaSurfacePage, httpx.MetaCSRFRequired},
		{server.RouteIDTeamsDetail, "/admin/teams/{id}", "team:read", httpx.MetaScopeTeam, httpx.MetaSurfacePage, httpx.MetaCSRFNone},
		{server.RouteIDTeamsUpdate, "/admin/teams/{id}/update", "team:update", httpx.MetaScopeTeam, httpx.MetaSurfacePage, httpx.MetaCSRFRequired},
		{server.RouteIDTeamsDelete, "/admin/teams/{id}/delete", "team:delete", httpx.MetaScopeTeam, httpx.MetaSurfacePage, httpx.MetaCSRFRequired},
		{server.RouteIDTeamMembersAdd, "/admin/teams/{id}/members", "membership:manage", httpx.MetaScopeTeam, httpx.MetaSurfacePage, httpx.MetaCSRFRequired},
		{server.RouteIDTeamMembersUpdate, "/admin/teams/{id}/members/{userId}/update", "membership:manage", httpx.MetaScopeTeam, httpx.MetaSurfacePage, httpx.MetaCSRFRequired},
		{server.RouteIDTeamMembersRemove, "/admin/teams/{id}/members/{userId}/delete", "membership:manage", httpx.MetaScopeTeam, httpx.MetaSurfacePage, httpx.MetaCSRFRequired},
		{server.RouteIDRolesList, "/admin/roles", "role:list", httpx.MetaScopeSelf, httpx.MetaSurfacePage, httpx.MetaCSRFNone},
		{server.RouteIDRolesCreate, "/admin/roles", "membership:manage", httpx.MetaScopeSelf, httpx.MetaSurfacePage, httpx.MetaCSRFRequired},
		{server.RouteIDRolesUpdate, "/admin/roles/{id}/update", "membership:manage", httpx.MetaScopeSelf, httpx.MetaSurfacePage, httpx.MetaCSRFRequired},
		{server.RouteIDRolesDelete, "/admin/roles/{id}/delete", "membership:manage", httpx.MetaScopeSelf, httpx.MetaSurfacePage, httpx.MetaCSRFRequired},
		{server.RouteIDEnvAccessGet, "/environments/{envId}/access", "environment:read", httpx.MetaScopeEnvironment, httpx.MetaSurfacePage, httpx.MetaCSRFNone},
		{server.RouteIDEnvAccessGrantsAdd, "/environments/{envId}/access/grants", "environment:manage", httpx.MetaScopeEnvironment, httpx.MetaSurfacePage, httpx.MetaCSRFRequired},
		{server.RouteIDEnvAccessGrantsBatch, "/environments/{envId}/access/grants/batch", "environment:manage", httpx.MetaScopeEnvironment, httpx.MetaSurfacePage, httpx.MetaCSRFRequired},
		{server.RouteIDEnvAccessGrantsDel, "/environments/{envId}/access/grants/{grantId}/delete", "environment:manage", httpx.MetaScopeEnvironment, httpx.MetaSurfacePage, httpx.MetaCSRFRequired},
		{server.RouteIDEnvAccessExcAdd, "/environments/{envId}/access/exceptions", "environment:manage", httpx.MetaScopeEnvironment, httpx.MetaSurfacePage, httpx.MetaCSRFRequired},
		{server.RouteIDEnvAccessExcDel, "/environments/{envId}/access/exceptions/{exceptionId}/delete", "environment:manage", httpx.MetaScopeEnvironment, httpx.MetaSurfacePage, httpx.MetaCSRFRequired},
		{server.RouteIDEnvAccessTagsPut, "/environments/{envId}/access/tags", "environment:update", httpx.MetaScopeEnvironment, httpx.MetaSurfacePage, httpx.MetaCSRFRequired},
		{server.RouteIDObjectClaimPost, "/partials/objects/{kind}/{objectId}/claim", "environment:claim", httpx.MetaScopeObject, httpx.MetaSurfaceFragment, httpx.MetaCSRFRequired},
	}
	for _, want := range authzPages {
		meta, ok := byID[want.id]
		if !ok {
			t.Errorf("missing #61 route %q", want.id)
			continue
		}
		if meta.Path != want.path || meta.Permission != want.permission || meta.Scope != want.scope ||
			meta.Surface != want.surface || meta.CSRF != want.csrf || meta.Auth != httpx.MetaAuthSession ||
			meta.Module != "" || meta.Elevation != httpx.MetaElevationNone || meta.InOpenAPI() {
			t.Errorf("#61 route %q meta drifted: %+v", want.id, meta)
		}
	}
	for _, kind := range []string{"container", "image", "volume", "network", "config", "secret"} {
		objPage := byID[server.RouteIDObjectAccessPage+"."+kind]
		if objPage.Path != "/environments/{envId}/objects/"+kind+"/{objectId}/access" || objPage.Permission != kind+":list" ||
			objPage.Scope != httpx.MetaScopeObject || objPage.Surface != httpx.MetaSurfacePage || objPage.InOpenAPI() {
			t.Errorf("#61 object access page meta drifted for %s: %+v", kind, objPage)
		}
		fragment := byID[server.RouteIDObjectAccessFragment+"."+kind]
		if fragment.Path != "/partials/objects/"+kind+"/{objectId}/access" || fragment.Permission != kind+":list" ||
			fragment.Scope != httpx.MetaScopeObject || fragment.Surface != httpx.MetaSurfaceFragment || fragment.InOpenAPI() {
			t.Errorf("#61 object access fragment meta drifted for %s: %+v", kind, fragment)
		}
		post := byID[server.RouteIDObjectSharesPost+"."+kind]
		if post.Path != "/partials/objects/"+kind+"/{objectId}/shares" || post.Permission != kind+":share" ||
			post.Surface != httpx.MetaSurfaceFragment || post.CSRF != httpx.MetaCSRFRequired || post.InOpenAPI() {
			t.Errorf("#61 object share post meta drifted for %s: %+v", kind, post)
		}
		del := byID[server.RouteIDObjectSharesDelete+"."+kind]
		if del.Path != "/partials/objects/"+kind+"/{objectId}/shares/{shareId}/delete" || del.Permission != kind+":share" ||
			del.Surface != httpx.MetaSurfaceFragment || del.CSRF != httpx.MetaCSRFRequired || del.InOpenAPI() {
			t.Errorf("#61 object share delete meta drifted for %s: %+v", kind, del)
		}
	}

	// #56 管理后台用户列表与详情页面/动作路由：全部为 page 面、平台作用域、完整 user:* 权限，
	// 不进入公开 OpenAPI，写路由 CSRF 必需且带成功/拒绝审计令牌。
	adminUserCases := []struct {
		id, path, method, permission string
		csrf                         httpx.MetaCSRF
		rate                         httpx.MetaRateLimit
		audit                        []string
	}{
		{"page.admin.users.list", "/admin/users", "GET", "user:list", httpx.MetaCSRFNone, httpx.MetaRateLimitExempt, []string{httpx.AuditTokenDenial}},
		{"page.admin.users.create", "/admin/users", "POST", "user:create", httpx.MetaCSRFRequired, httpx.MetaRateLimitAPIDefault, []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}},
		{"page.admin.users.detail", "/admin/users/{id}", "GET", "user:read", httpx.MetaCSRFNone, httpx.MetaRateLimitExempt, []string{httpx.AuditTokenDenial}},
		{"page.admin.users.edit", "/admin/users/{id}/edit", "POST", "user:update", httpx.MetaCSRFRequired, httpx.MetaRateLimitAPIDefault, []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}},
		{"page.admin.users.enable", "/admin/users/{id}/enable", "POST", "user:update", httpx.MetaCSRFRequired, httpx.MetaRateLimitAPIDefault, []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}},
		{"page.admin.users.disable", "/admin/users/{id}/disable", "POST", "user:update", httpx.MetaCSRFRequired, httpx.MetaRateLimitAPIDefault, []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}},
		{"page.admin.users.password.reset", "/admin/users/{id}/reset-password", "POST", "user:update", httpx.MetaCSRFRequired, httpx.MetaRateLimitAuth, []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}},
		{"page.admin.users.roles.assign", "/admin/users/{id}/roles", "POST", "user:update", httpx.MetaCSRFRequired, httpx.MetaRateLimitAPIDefault, []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}},
		{"page.admin.users.roles.revoke", "/admin/users/{id}/roles/{roleId}/revoke", "POST", "user:update", httpx.MetaCSRFRequired, httpx.MetaRateLimitAPIDefault, []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}},
		{"page.admin.users.totp.revoke", "/admin/users/{id}/totp/revoke", "POST", "user:update", httpx.MetaCSRFRequired, httpx.MetaRateLimitAPIDefault, []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}},
		{"page.admin.users.delete", "/admin/users/{id}/delete", "POST", "user:delete", httpx.MetaCSRFRequired, httpx.MetaRateLimitAPIDefault, []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}},
	}
	for _, tc := range adminUserCases {
		meta, ok := byID[tc.id]
		if !ok {
			t.Fatalf("admin users route %s missing", tc.id)
		}
		if meta.Method != tc.method || meta.Path != tc.path || meta.Surface != httpx.MetaSurfacePage ||
			meta.Auth != httpx.MetaAuthSession || meta.Module != "" || meta.Permission != tc.permission ||
			meta.Scope != httpx.MetaScopePlatform || meta.CSRF != tc.csrf ||
			meta.Elevation != httpx.MetaElevationNone || meta.RateLimit != tc.rate ||
			meta.Concurrency != httpx.MetaConcurrencyNone || meta.Idempotency != httpx.MetaIdempotencyNone ||
			meta.InOpenAPI() || strings.Join(meta.Audit, ",") != strings.Join(tc.audit, ",") {
			t.Errorf("admin users route %s meta drifted: %+v", tc.id, meta)
		}
	}

	// #65 个人与团队 API Key 页面写路由：仅用户会话、不入 OpenAPI、完整 RouteMeta。
	apiKeyPages := []struct {
		id         string
		path       string
		permission string
		scope      httpx.MetaScope
	}{
		{web.RouteIDProfileAPIKeysCreate, "/profile/api-keys", "", httpx.MetaScopeSelf},
		{web.RouteIDProfileAPIKeysRevoke, "/profile/api-keys/{id}/revoke", "", httpx.MetaScopeSelf},
		{server.RouteIDTeamAPIKeysCreate, "/admin/teams/{id}/api-keys", "membership:manage", httpx.MetaScopeTeam},
		{server.RouteIDTeamAPIKeysRevoke, "/admin/teams/{id}/api-keys/{keyId}/revoke", "membership:manage", httpx.MetaScopeTeam},
	}
	for _, want := range apiKeyPages {
		meta, ok := byID[want.id]
		if !ok {
			t.Errorf("missing #65 route %q", want.id)
			continue
		}
		if meta.Method != http.MethodPost || meta.Path != want.path || meta.Permission != want.permission ||
			meta.Scope != want.scope || meta.Surface != httpx.MetaSurfacePage || meta.Auth != httpx.MetaAuthSession ||
			meta.Module != "" || meta.CSRF != httpx.MetaCSRFRequired || meta.Elevation != httpx.MetaElevationNone ||
			meta.RateLimit != httpx.MetaRateLimitAPIDefault || meta.Concurrency != httpx.MetaConcurrencyNone ||
			meta.Idempotency != httpx.MetaIdempotencyNone ||
			strings.Join(meta.Audit, ",") != httpx.AuditTokenSuccess+","+httpx.AuditTokenDenial || meta.InOpenAPI() {
			t.Errorf("#65 route %q meta drifted: %+v", want.id, meta)
		}
	}

	// Worker 角色只登记固定探针，不暴露用户路由。
	worker, err := server.New(serverTestConfig(config.RoleWorker), slog.New(slog.NewTextHandler(io.Discard, nil)), server.WithAssets(testUIAssets()))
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
	}), server.WithAssets(testUIAssets())); !errors.Is(err, httpx.ErrDuplicateRouteMeta) {
		t.Fatalf("duplicate route setup err = %v, want ErrDuplicateRouteMeta", err)
	}
	// 非法元数据 -> 启动失败。
	if _, err := server.NewHandler(cfg, logger, server.WithRouteSetup(func(reg *httpx.Registry) error {
		bad := api.VersionRouteMeta
		bad.ID = "api.bad"
		bad.Method = http.MethodOptions
		return reg.Register(bad, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	}), server.WithAssets(testUIAssets())); !errors.Is(err, httpx.ErrInvalidRouteMeta) {
		t.Fatalf("invalid route setup err = %v, want ErrInvalidRouteMeta", err)
	}
}

func TestServerVersionEnvelopeAccessSurfaceDefaultsAndStaticExemption(t *testing.T) {
	cfg := serverTestConfig(config.RoleAll)
	h, err := server.NewHandler(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), server.WithAssets(testUIAssets()))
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
	if rec.Code != 405 || rec.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("version POST = %d Allow=%q", rec.Code, rec.Header().Get("Allow"))
	}
	// HEAD 隐式映射到 GET：/health、/ready、/version、/ 均返回与 GET 一致状态且无响应体。
	for _, tc := range []struct {
		path     string
		wantCode int
		wantCT   string
	}{
		{"/health", http.StatusOK, "text/plain"},
		{"/ready", http.StatusServiceUnavailable, "text/plain"},
		{"/api/v1/version", http.StatusOK, "application/json"},
		{"/", http.StatusOK, "text/html"},
	} {
		recHead := do(h, http.MethodHead, tc.path, nil)
		if recHead.Code != tc.wantCode || recHead.Body.Len() != 0 {
			t.Fatalf("HEAD %s = %d body=%q, want %d empty", tc.path, recHead.Code, recHead.Body.String(), tc.wantCode)
		}
		if !strings.HasPrefix(recHead.Header().Get("Content-Type"), tc.wantCT) {
			t.Fatalf("HEAD %s Content-Type = %q, want prefix %q", tc.path, recHead.Header().Get("Content-Type"), tc.wantCT)
		}
		if recHead.Header().Get(httpx.RequestIDHeader) == "" || recHead.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("HEAD %s missing security/request headers: %v", tc.path, recHead.Header())
		}
	}
	// /metrics 与 pprof 自身保持既有 HEAD 405 Allow GET。
	for _, target := range []string{"/metrics", "/debug/pprof/"} {
		recHead := do(h, http.MethodHead, target, map[string]string{"Authorization": "Bearer " + token32})
		if recHead.Code != 405 || recHead.Header().Get("Allow") != "GET" {
			t.Fatalf("HEAD %s = %d Allow=%q", target, recHead.Code, recHead.Header().Get("Allow"))
		}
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
	srv, err := server.New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), server.WithAssets(testUIAssets()))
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
	if rec.Code != 405 || rec.Header().Get("Allow") != "GET, HEAD" {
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

type moduleGateFunc func(ctx context.Context, module string) (bool, error)

func (f moduleGateFunc) Enabled(ctx context.Context, module string) (bool, error) {
	return f(ctx, module)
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
	}), server.WithAssets(testUIAssets()))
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
	for _, unwanted := range []string{"probe.", "machine.", "internal.", "page.admin.settings.get", "fragment.admin.settings.form.get"} {
		if strings.Contains(allowed, unwanted) {
			t.Errorf("API key principal must not see session-only settings routes, found %q in %s", unwanted, allowed)
		}
	}
	if len(data.Menu) != 3 || data.Menu[0].ID != "page.auth.login" ||
		data.Menu[1].ID != "page.auth.register" || data.Menu[2].ID != "page.home" {
		t.Fatalf("menu = %+v", data.Menu)
	}
	// 会话主体（settings:read）访问面包含设置页面与刷新片段，写路由仍需 settings:update。
	hSession, err := server.NewHandler(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), server.WithGateServices(httpx.GateServices{
		Authenticator: testAuthFunc(func(context.Context, *http.Request, httpx.RouteMeta, httpx.AuthMethod) (httpx.Principal, error) {
			return httpx.Principal{Method: httpx.AuthMethodSession, ActorType: "user", ActorID: "u1", PrincipalID: "s1"}, nil
		}),
		Authorizer: testAuthorizer{},
	}), server.WithAssets(testUIAssets()))
	if err != nil {
		t.Fatal(err)
	}
	sessReq := httptest.NewRequest(http.MethodGet, "https://app.example.com/api/v1/access-surface", nil)
	sessReq.AddCookie(&http.Cookie{Name: "__Host-containix_session", Value: "cnxs_" + strings.Repeat("a", 43)})
	sessRec := httptest.NewRecorder()
	hSession.ServeHTTP(sessRec, sessReq)
	if sessRec.Code != 200 {
		t.Fatalf("session access-surface = %d body=%s", sessRec.Code, sessRec.Body.String())
	}
	var sessEnv core.Envelope
	if err := json.Unmarshal(sessRec.Body.Bytes(), &sessEnv); err != nil {
		t.Fatal(err)
	}
	var sessData struct {
		Allowed []string `json:"allowed"`
		Menu    []struct {
			ID string `json:"id"`
		} `json:"menu"`
	}
	if err := json.Unmarshal(sessEnv.Data, &sessData); err != nil {
		t.Fatal(err)
	}
	sessAllowed := strings.Join(sessData.Allowed, ",")
	for _, want := range []string{"page.admin.settings.get", "fragment.admin.settings.form.get"} {
		if !strings.Contains(sessAllowed, want) {
			t.Errorf("session allowed missing %q: %s", want, sessAllowed)
		}
	}
	if strings.Contains(sessAllowed, "page.admin.settings.post") {
		t.Errorf("session with settings:read must not see settings update route: %s", sessAllowed)
	}
	wantMenu := []string{"page.admin.settings.get", "page.auth.login", "page.auth.register", "page.home", "page.profile", "page.profile.totp.redirect", "page.totp"}
	if len(sessData.Menu) != len(wantMenu) {
		t.Fatalf("session menu = %+v, want %v", sessData.Menu, wantMenu)
	}
	for i, want := range wantMenu {
		if sessData.Menu[i].ID != want {
			t.Fatalf("session menu[%d] = %q, want %q (full=%+v)", i, sessData.Menu[i].ID, want, sessData.Menu)
		}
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

func TestProbeMixedCredentialsAlwaysRejected(t *testing.T) {
	cfg := serverTestConfig(config.RoleAll)
	h, err := server.NewHandler(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), server.WithAssets(testUIAssets()))
	if err != nil {
		t.Fatal(err)
	}
	sessionCookie := &http.Cookie{Name: "__Host-containix_session", Value: "cnxs_" + strings.Repeat("a", 43)}
	authHeaders := []struct {
		name    string
		headers map[string]string
	}{
		{"cookie+valid bearer token", map[string]string{"Authorization": "Bearer " + token32}},
		{"cookie+wrong bearer token", map[string]string{"Authorization": "Bearer wrong-token"}},
		{"cookie+lowercase bearer", map[string]string{"Authorization": "bearer " + token32}},
		{"cookie+internal token", map[string]string{"X-Containix-Internal-Token": token32}},
		{"cookie+x-api-key", map[string]string{"X-API-Key": "legacy-key"}},
	}
	for _, path := range []string{"/health", "/metrics", "/debug/pprof/"} {
		for _, tc := range authHeaders {
			t.Run(path+" "+tc.name, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodGet, "http://example.test"+path, nil)
				req.AddCookie(sessionCookie)
				for k, v := range tc.headers {
					req.Header.Set(k, v)
				}
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				if rec.Code != http.StatusUnauthorized {
					t.Fatalf("mixed credentials = %d body=%q, want 401", rec.Code, rec.Body.String())
				}
				if rec.Header().Get("WWW-Authenticate") != core.BearerChallenge {
					t.Fatalf("mixed probe 401 challenge = %q", rec.Header().Get("WWW-Authenticate"))
				}
				if !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain") {
					t.Fatalf("mixed probe Content-Type = %q", rec.Header().Get("Content-Type"))
				}
				body := rec.Body.String()
				if strings.Contains(body, "{") || strings.Contains(body, `"code"`) || strings.Contains(body, `"request_id"`) {
					t.Fatalf("mixed probe 401 must be plain text without JSON envelope: %q", body)
				}
				if rec.Header().Get(httpx.RequestIDHeader) == "" || rec.Header().Get("Cache-Control") != "no-store" ||
					rec.Header().Get("X-Content-Type-Options") != "nosniff" {
					t.Fatalf("mixed probe 401 missing headers: %v", rec.Header())
				}
			})
		}
	}
	// 探针 HEAD 混合凭据同样 401（/health 隐式 HEAD；/metrics 与 pprof 仍为 405）。
	req := httptest.NewRequest(http.MethodHead, "http://example.test/health", nil)
	req.AddCookie(sessionCookie)
	req.Header.Set("Authorization", "Bearer "+token32)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") != core.BearerChallenge || rec.Body.Len() != 0 {
		t.Fatalf("HEAD /health mixed = %d challenge=%q bodyLen=%d", rec.Code, rec.Header().Get("WWW-Authenticate"), rec.Body.Len())
	}
	// 单一凭据（无混合）保持原有行为：有效 ops token 200、/health 200。
	rec = do(h, http.MethodGet, "/metrics", map[string]string{"Authorization": "Bearer " + token32})
	if rec.Code != 200 {
		t.Fatalf("metrics single valid token = %d", rec.Code)
	}
	rec = do(h, http.MethodGet, "/health", nil)
	if rec.Code != 200 || rec.Body.String() != "ok\n" {
		t.Fatalf("/health single = %d %q", rec.Code, rec.Body.String())
	}
}

func TestProbeBearerSchemeCaseInsensitiveAndSpacing(t *testing.T) {
	cfg := serverTestConfig(config.RoleAll)
	h, err := server.NewHandler(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), server.WithAssets(testUIAssets()))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/metrics", "/debug/pprof/"} {
		for _, scheme := range []string{"Bearer", "bearer", "BEARER", "bEaReR"} {
			rec := do(h, http.MethodGet, path, map[string]string{"Authorization": scheme + " " + token32})
			if rec.Code != 200 {
				t.Fatalf("%s with scheme %q = %d body=%q", path, scheme, rec.Code, rec.Body.String())
			}
		}
		for _, header := range []string{
			"Bearer  " + token32, // 两个空格
			"Bearer\t" + token32,
			"Bearer" + token32,
			"Basic " + token32,
			"Bearer ",
			"Bearer wrong",
		} {
			rec := do(h, http.MethodGet, path, map[string]string{"Authorization": header})
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("%s with Authorization %q = %d, want 401", path, header, rec.Code)
			}
		}
	}
}

func TestServerSettingsCompositionRootInjectionAndDefaultModuleGate(t *testing.T) {
	st := testdb.SQLite(t).Open(t)
	svc, err := settings.NewService(st)
	if err != nil {
		t.Fatal(err)
	}
	cfg := serverTestConfig(config.RoleAll)
	cfg.PublicOrigin = "https://app.example.com"
	authCalls := 0
	h, err := server.NewHandler(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)),
		server.WithSettingsService(svc),
		server.WithGateServices(httpx.GateServices{
			Authenticator: testAuthFunc(func(ctx context.Context, r *http.Request, meta httpx.RouteMeta, mode httpx.AuthMethod) (httpx.Principal, error) {
				authCalls++
				if mode == httpx.AuthMethodAPIKey && r.Header.Get("Authorization") == "Bearer cnx_test" {
					return httpx.Principal{Method: httpx.AuthMethodAPIKey, ActorType: "api_key", ActorID: "k1", PrincipalID: "k1"}, nil
				}
				return httpx.Principal{}, httpx.ErrUnauthenticated
			}),
			Authorizer: testAuthorizer{},
		}),
		server.WithAssets(testUIAssets()),
		server.WithRouteSetup(func(reg *httpx.Registry) error {
			meta := httpx.RouteMeta{
				ID: "api.gated.demo", OperationID: "getGatedDemo", Method: http.MethodGet, Path: "/api/v1/gated-demo",
				Surface: httpx.MetaSurfaceAPI, Auth: httpx.MetaAuthAPIKey, Module: "modules.notifications",
				Permission: "", Scope: httpx.MetaScopeNone, CSRF: httpx.MetaCSRFNone, Elevation: httpx.MetaElevationNone,
				Audit: []string{httpx.AuditTokenNone}, RateLimit: httpx.MetaRateLimitAPIDefault,
				Concurrency: httpx.MetaConcurrencyNone, Idempotency: httpx.MetaIdempotencyNone,
			}
			return reg.Register(meta, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
		}),
	)
	if err != nil {
		t.Fatal(err)
	}
	rec := do(h, http.MethodGet, "/api/v1/settings", map[string]string{"Authorization": "Bearer cnx_test"})
	if rec.Code != http.StatusOK || rec.Header().Get("ETag") != `"1"` {
		t.Fatalf("settings with composition root injection = %d ETag=%q body=%s", rec.Code, rec.Header().Get("ETag"), rec.Body.String())
	}
	if authCalls != 1 {
		t.Fatalf("settings GET authCalls = %d", authCalls)
	}
	authCalls = 0
	rec = do(h, http.MethodGet, "/api/v1/gated-demo", map[string]string{"Authorization": "Bearer cnx_test"})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("default module gate route = %d body=%s", rec.Code, rec.Body.String())
	}
	if authCalls != 0 {
		t.Fatalf("default module gate ran after authentication: authCalls=%d", authCalls)
	}
	// 显式注入的 ModuleGate 优先于默认 settings gate（不覆盖调用方配置）。
	overrideCalls := 0
	hOverride, err := server.NewHandler(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)),
		server.WithSettingsService(svc),
		server.WithGateServices(httpx.GateServices{
			Authenticator: testAuthFunc(func(context.Context, *http.Request, httpx.RouteMeta, httpx.AuthMethod) (httpx.Principal, error) {
				return httpx.Principal{Method: httpx.AuthMethodAPIKey, ActorType: "api_key", ActorID: "k1", PrincipalID: "k1"}, nil
			}),
			Authorizer: testAuthorizer{},
			ModuleGate: moduleGateFunc(func(context.Context, string) (bool, error) {
				overrideCalls++
				return true, nil
			}),
		}),
		server.WithAssets(testUIAssets()),
		server.WithRouteSetup(func(reg *httpx.Registry) error {
			meta := httpx.RouteMeta{
				ID: "api.gated.demo", OperationID: "getGatedDemo", Method: http.MethodGet, Path: "/api/v1/gated-demo",
				Surface: httpx.MetaSurfaceAPI, Auth: httpx.MetaAuthAPIKey, Module: "modules.notifications",
				Permission: "", Scope: httpx.MetaScopeNone, CSRF: httpx.MetaCSRFNone, Elevation: httpx.MetaElevationNone,
				Audit: []string{httpx.AuditTokenNone}, RateLimit: httpx.MetaRateLimitAPIDefault,
				Concurrency: httpx.MetaConcurrencyNone, Idempotency: httpx.MetaIdempotencyNone,
			}
			return reg.Register(meta, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
		}),
	)
	if err != nil {
		t.Fatal(err)
	}
	rec = do(hOverride, http.MethodGet, "/api/v1/gated-demo", map[string]string{"Authorization": "Bearer cnx_test"})
	if rec.Code != http.StatusOK || overrideCalls != 1 {
		t.Fatalf("explicit module gate override = %d calls=%d body=%s", rec.Code, overrideCalls, rec.Body.String())
	}
}

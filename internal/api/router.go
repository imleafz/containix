// 包 api 注册版本化 JSON API 与访问面端点。
// 页面与 API 共用 service 层，handler 不得复制业务逻辑；所有路由必须经
// httpx.Registry 注册完整 RouteMeta（#43）。
package api

import (
	"net/http"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/settings"
	"github.com/imleafz/containix/internal/version"
)

// 已注册 API 路由 id / operation_id（供测试与下游契约引用）。
const (
	RouteIDVersion         = "api.version.get"
	OperationVersion       = "getVersion"
	RouteIDAccessSurface   = "api.access_surface.get"
	OperationAccessSurface = "getAccessSurface"
)

// VersionRouteMeta 是 GET /api/v1/version 的路由元数据（API 契约 §8.4）。
var VersionRouteMeta = httpx.RouteMeta{
	ID:          RouteIDVersion,
	OperationID: OperationVersion,
	Method:      http.MethodGet,
	Path:        "/api/v1/version",
	Surface:     httpx.MetaSurfaceAPI,
	Auth:        httpx.MetaAuthPublic,
	Module:      "",
	Permission:  "",
	Scope:       httpx.MetaScopeNone,
	CSRF:        httpx.MetaCSRFNone,
	Elevation:   httpx.MetaElevationNone,
	Audit:       []string{httpx.AuditTokenNone},
	RateLimit:   httpx.MetaRateLimitAPIDefault,
	Concurrency: httpx.MetaConcurrencyNone,
	Idempotency: httpx.MetaIdempotencyNone,
}

// AccessSurfaceRouteMeta 是 GET /api/v1/access-surface 的路由元数据（API 契约 §8.4/§8.5）。
var AccessSurfaceRouteMeta = httpx.RouteMeta{
	ID:          RouteIDAccessSurface,
	OperationID: OperationAccessSurface,
	Method:      http.MethodGet,
	Path:        "/api/v1/access-surface",
	Surface:     httpx.MetaSurfaceAPI,
	Auth:        httpx.MetaAuthSessionOrAPIKey,
	Module:      "",
	Permission:  "",
	Scope:       httpx.MetaScopePlatform,
	CSRF:        httpx.MetaCSRFNone,
	Elevation:   httpx.MetaElevationNone,
	Audit:       []string{httpx.AuditTokenDenial},
	RateLimit:   httpx.MetaRateLimitAPIDefault,
	Concurrency: httpx.MetaConcurrencyNone,
	Idempotency: httpx.MetaIdempotencyNone,
}

// Register 把 API 路由注册到统一路由注册表（含元数据校验，失败返回错误由启动 fail-closed）。
// 认证/设置路由以 nil 服务注册（handler 在无服务时 fail-closed 返回 503）；生产组合根使用
// RegisterWithIdentity / RegisterWithServices 注入身份与设置服务。
func Register(reg *httpx.Registry) error {
	return RegisterWithServices(reg, nil, nil)
}

// RegisterWithIdentity 注册全部 API 路由并注入本地认证服务（AUTH-01）。
func RegisterWithIdentity(reg *httpx.Registry, identitySvc *identity.Service) error {
	return RegisterWithServices(reg, identitySvc, nil)
}

// RegisterWithServices 注册全部 API 路由并注入本地认证与系统设置服务。
func RegisterWithServices(reg *httpx.Registry, identitySvc *identity.Service, settingsSvc *settings.Service) error {
	if err := reg.Register(VersionRouteMeta, versionHandler()); err != nil {
		return err
	}
	if err := reg.Register(AccessSurfaceRouteMeta, accessSurfaceHandler(reg)); err != nil {
		return err
	}
	if err := registerAuthRoutes(reg, identitySvc); err != nil {
		return err
	}
	if err := RegisterWithSettings(reg, settingsSvc); err != nil {
		return err
	}
	return nil
}

func versionHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		env, err := core.NewSuccessEnvelope(httpx.RequestID(r.Context()), map[string]string{
			"version": version.Version,
		}, core.NowMillis())
		if err != nil {
			httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
			return
		}
		core.WriteEnvelope(w, http.StatusOK, env, nil)
	}
}

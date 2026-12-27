// 包 api 注册版本化 JSON API 与访问面端点。
// 页面与 API 共用 service 层，handler 不得复制业务逻辑；所有路由必须经
// httpx.Registry 注册完整 RouteMeta（#43）。
package api

import (
	"net/http"

	"github.com/imleafz/containix/internal/audit"
	"github.com/imleafz/containix/internal/authzadmin"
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

	RouteIDAuditList          = "api.audit.list"
	OperationAuditList        = "listAuditLogs"
	RouteIDAuditGet           = "api.audit.get"
	OperationAuditGet         = "getAuditLog"
	RouteIDAuditActions       = "api.audit.actions"
	OperationAuditActions     = "listAuditActions"
	RouteIDAuditResourceTypes = "api.audit.resource_types"
	OperationAuditResource    = "listAuditResourceTypes"
	RouteIDAuditExport        = "api.audit.export"
	OperationAuditExport      = "exportAuditLogs"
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

// 审计查询路由的共享元数据（AUD-01；平台 audit:read，只读不写成功审计）。
func auditReadMeta(id, operationID, path string) httpx.RouteMeta {
	return httpx.RouteMeta{
		ID:          id,
		OperationID: operationID,
		Method:      http.MethodGet,
		Path:        path,
		Surface:     httpx.MetaSurfaceAPI,
		Auth:        httpx.MetaAuthSessionOrAPIKey,
		Module:      "",
		Permission:  "audit:read",
		Scope:       httpx.MetaScopePlatform,
		CSRF:        httpx.MetaCSRFNone,
		Elevation:   httpx.MetaElevationNone,
		Audit:       []string{httpx.AuditTokenDenial},
		RateLimit:   httpx.MetaRateLimitAPIDefault,
		Concurrency: httpx.MetaConcurrencyNone,
		Idempotency: httpx.MetaIdempotencyNone,
	}
}

var (
	AuditListRouteMeta          = auditReadMeta(RouteIDAuditList, OperationAuditList, "/api/v1/audit")
	AuditGetRouteMeta           = auditReadMeta(RouteIDAuditGet, OperationAuditGet, "/api/v1/audit/{id}")
	AuditActionsRouteMeta       = auditReadMeta(RouteIDAuditActions, OperationAuditActions, "/api/v1/audit/actions")
	AuditResourceTypesRouteMeta = auditReadMeta(RouteIDAuditResourceTypes, OperationAuditResource, "/api/v1/audit/resource-types")
	AuditExportRouteMeta        = auditReadMeta(RouteIDAuditExport, OperationAuditExport, "/api/v1/audit/export")
)

// Option 配置 API 路由注册的可注入依赖。
type Option func(*apiOptions)

type apiOptions struct {
	auditService AuditService
	authzAdmin   *authzadmin.Service
}

// WithAuditService 注入 AUD-01 共用 service；未注入时默认 fail-closed（503）。
func WithAuditService(svc AuditService) Option {
	return func(o *apiOptions) { o.auditService = svc }
}

// WithAuthzAdminService 注入 #59 团队/角色/环境授权/对象归属共用 service；
// 未注入时相关路由处理器 fail-closed 返回 503。
func WithAuthzAdminService(svc *authzadmin.Service) Option {
	return func(o *apiOptions) { o.authzAdmin = svc }
}

// Register 注册公开 OpenAPI 业务路由（不含非 /api/v1 的受控文件 fragment 路由）；
// 认证/资料/设置/审计路由以 nil 服务注册（handler 在无服务时 fail-closed 返回 503），
// 生产组合根使用 RegisterWithIdentity / RegisterWithServices 注入服务，并可通过 opts 注入 AUD-01 审计服务。
func Register(reg *httpx.Registry, opts ...Option) error {
	return registerPublicRoutes(reg, nil, nil, opts...)
}

// RegisterWithIdentity 注册全部公开 API 路由并注入本地认证服务（AUTH-01/03），
// 同时注册非 /api/v1 的受控头像读取 fragment 路由（GET /files/avatars/{name}）。
func RegisterWithIdentity(reg *httpx.Registry, identitySvc *identity.Service, opts ...Option) error {
	return RegisterWithServices(reg, identitySvc, nil, opts...)
}

// RegisterWithServices 注册全部 API 路由并注入本地认证、系统设置与可选审计服务，
// 同时注册非 /api/v1 的受控头像读取 fragment 路由（生产组合根使用）。
func RegisterWithServices(reg *httpx.Registry, identitySvc *identity.Service, settingsSvc *settings.Service, opts ...Option) error {
	if err := registerPublicRoutes(reg, identitySvc, settingsSvc, opts...); err != nil {
		return err
	}
	return RegisterFileAvatarRoute(reg, identitySvc)
}

func registerPublicRoutes(reg *httpx.Registry, identitySvc *identity.Service, settingsSvc *settings.Service, opts ...Option) error {
	o := apiOptions{auditService: &audit.Service{}}
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	if err := reg.Register(VersionRouteMeta, versionHandler()); err != nil {
		return err
	}
	if err := reg.Register(AccessSurfaceRouteMeta, accessSurfaceHandler(reg)); err != nil {
		return err
	}
	if err := registerAuthRoutes(reg, identitySvc); err != nil {
		return err
	}
	if err := registerTOTPRoutes(reg, identitySvc); err != nil {
		return err
	}
	if err := registerProfileRoutes(reg, identitySvc); err != nil {
		return err
	}
	if err := registerUserRoutes(reg, identitySvc); err != nil {
		return err
	}
	if err := registerAPIKeyRoutes(reg, identitySvc); err != nil {
		return err
	}
	if err := RegisterWithSettings(reg, settingsSvc); err != nil {
		return err
	}
	if err := registerAuthzAdminRoutes(reg, o.authzAdmin); err != nil {
		return err
	}
	if err := reg.Register(AuditListRouteMeta, auditListHandler(o.auditService)); err != nil {
		return err
	}
	if err := reg.Register(AuditGetRouteMeta, auditGetHandler(o.auditService)); err != nil {
		return err
	}
	if err := reg.Register(AuditActionsRouteMeta, auditActionsHandler(o.auditService)); err != nil {
		return err
	}
	if err := reg.Register(AuditResourceTypesRouteMeta, auditResourceTypesHandler(o.auditService)); err != nil {
		return err
	}
	if err := reg.Register(AuditExportRouteMeta, auditExportHandler(o.auditService)); err != nil {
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

// Package web 实现认证与个人中心页面的薄 handler 层：只做表单绑定、
// 调用与 JSON API 相同的 identity/settings service、构造 ViewModel 与选择
// 整页/片段表示；不直接访问数据库、不复制业务规则或授权判定。
package web

import (
	"net/http"

	"github.com/imleafz/containix/internal/httpx"
)

// 页面/片段路由 id（不进入公开 OpenAPI，均经 RouteMeta.Validate 注册校验）。
const (
	RouteIDLoginGet             = "page.auth.login"
	RouteIDLoginPost            = "page.auth.login.post"
	RouteIDLoginMFAPost         = "page.auth.login.mfa.post"
	RouteIDRegisterGet          = "page.auth.register"
	RouteIDRegisterPost         = "page.auth.register.post"
	RouteIDProfileGet           = "page.profile"
	RouteIDProfilePost          = "page.profile.update"
	RouteIDPasswordPost         = "page.profile.password.change"
	RouteIDAvatarUploadPost     = "page.profile.avatar.upload"
	RouteIDAvatarDeletePost     = "page.profile.avatar.delete"
	RouteIDLogoutPost           = "page.auth.logout"
	RouteIDLogoutAllPost        = "page.auth.logout_all"
	RouteIDTOTPGet              = "page.totp"
	RouteIDProfileTOTPGet       = "page.profile.totp.redirect"
	RouteIDTOTPSetupPost        = "page.totp.setup"
	RouteIDTOTPEnablePost       = "page.totp.enable"
	RouteIDTOTPDisablePost      = "page.totp.disable"
	RouteIDProfileAPIKeysCreate = "page.profile.api_keys.create"
	RouteIDProfileAPIKeysRevoke = "page.profile.api_keys.revoke"
	// 团队 API Key 页面写路由 id 由 server 层注册，常量放此供访问面显隐判定共用。
	RouteIDTeamAPIKeysCreate = "page.admin.teams.apikeys.create"
	RouteIDTeamAPIKeysRevoke = "page.admin.teams.apikeys.revoke"
)

// 公开页面 GET：只读页面豁免阶段一限流，csrf=none，audit=["none"]。
func publicPageGet(id, path string) httpx.RouteMeta {
	return httpx.RouteMeta{
		ID: id, Method: http.MethodGet, Path: path,
		Surface: httpx.MetaSurfacePage, Auth: httpx.MetaAuthPublic,
		Module: "", Permission: "", Scope: httpx.MetaScopeNone,
		CSRF: httpx.MetaCSRFNone, Elevation: httpx.MetaElevationNone,
		Audit: []string{httpx.AuditTokenNone}, RateLimit: httpx.MetaRateLimitExempt,
		Concurrency: httpx.MetaConcurrencyNone, Idempotency: httpx.MetaIdempotencyNone,
	}
}

// 公开认证表单 POST：CSRF/Origin 必需，认证档限流，审计 auth。
func publicAuthPost(id, path string) httpx.RouteMeta {
	return httpx.RouteMeta{
		ID: id, Method: http.MethodPost, Path: path,
		Surface: httpx.MetaSurfacePage, Auth: httpx.MetaAuthPublic,
		Module: "", Permission: "", Scope: httpx.MetaScopeSelf,
		CSRF: httpx.MetaCSRFRequired, Elevation: httpx.MetaElevationNone,
		Audit: []string{httpx.AuditTokenAuth}, RateLimit: httpx.MetaRateLimitAuth,
		Concurrency: httpx.MetaConcurrencyNone, Idempotency: httpx.MetaIdempotencyNone,
	}
}

// 会话自助页面 GET：只读、豁免限流。
func sessionPageGet(id, path string) httpx.RouteMeta {
	return httpx.RouteMeta{
		ID: id, Method: http.MethodGet, Path: path,
		Surface: httpx.MetaSurfacePage, Auth: httpx.MetaAuthSession,
		Module: "", Permission: "", Scope: httpx.MetaScopeSelf,
		CSRF: httpx.MetaCSRFNone, Elevation: httpx.MetaElevationNone,
		Audit: []string{httpx.AuditTokenNone}, RateLimit: httpx.MetaRateLimitExempt,
		Concurrency: httpx.MetaConcurrencyNone, Idempotency: httpx.MetaIdempotencyNone,
	}
}

// 会话自助写路由 POST：CSRF 必需，审计 success/denial，按档限流。
func sessionWritePost(id, path string, rate httpx.MetaRateLimit, audit []string) httpx.RouteMeta {
	return httpx.RouteMeta{
		ID: id, Method: http.MethodPost, Path: path,
		Surface: httpx.MetaSurfacePage, Auth: httpx.MetaAuthSession,
		Module: "", Permission: "", Scope: httpx.MetaScopeSelf,
		CSRF: httpx.MetaCSRFRequired, Elevation: httpx.MetaElevationNone,
		Audit: audit, RateLimit: rate,
		Concurrency: httpx.MetaConcurrencyNone, Idempotency: httpx.MetaIdempotencyNone,
	}
}

var (
	LoginGetRouteMeta     = publicPageGet(RouteIDLoginGet, "/login")
	LoginPostRouteMeta    = publicAuthPost(RouteIDLoginPost, "/login")
	LoginMFAPostRouteMeta = publicAuthPost(RouteIDLoginMFAPost, "/login/verify-mfa")
	RegisterGetRouteMeta  = publicPageGet(RouteIDRegisterGet, "/register")
	RegisterPostRouteMeta = publicAuthPost(RouteIDRegisterPost, "/register")

	ProfileGetRouteMeta       = sessionPageGet(RouteIDProfileGet, "/profile")
	ProfilePostRouteMeta      = sessionWritePost(RouteIDProfilePost, "/profile", httpx.MetaRateLimitAPIDefault, []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial})
	PasswordPostRouteMeta     = sessionWritePost(RouteIDPasswordPost, "/profile/password", httpx.MetaRateLimitAuth, []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial})
	AvatarUploadPostRouteMeta = sessionWritePost(RouteIDAvatarUploadPost, "/profile/avatar", httpx.MetaRateLimitAPIDefault, []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial})
	AvatarDeletePostRouteMeta = sessionWritePost(RouteIDAvatarDeletePost, "/profile/avatar/delete", httpx.MetaRateLimitAPIDefault, []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial})
	LogoutPostRouteMeta       = publicAuthPost(RouteIDLogoutPost, "/logout")
	LogoutAllPostRouteMeta    = publicAuthPost(RouteIDLogoutAllPost, "/logout-all")

	TOTPGetRouteMeta         = sessionPageGet(RouteIDTOTPGet, "/totp")
	ProfileTOTPGetRouteMeta  = sessionPageGet(RouteIDProfileTOTPGet, "/profile/totp")
	TOTPSetupPostRouteMeta   = sessionWritePost(RouteIDTOTPSetupPost, "/totp/setup", httpx.MetaRateLimitAPIDefault, []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial})
	TOTPEnablePostRouteMeta  = sessionWritePost(RouteIDTOTPEnablePost, "/totp/enable", httpx.MetaRateLimitAuth, []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial})
	TOTPDisablePostRouteMeta = sessionWritePost(RouteIDTOTPDisablePost, "/totp/disable", httpx.MetaRateLimitAuth, []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial})

	ProfileAPIKeysCreateRouteMeta = sessionWritePost(RouteIDProfileAPIKeysCreate, "/profile/api-keys", httpx.MetaRateLimitAPIDefault, []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial})
	ProfileAPIKeysRevokeRouteMeta = sessionWritePost(RouteIDProfileAPIKeysRevoke, "/profile/api-keys/{id}/revoke", httpx.MetaRateLimitAPIDefault, []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial})
)

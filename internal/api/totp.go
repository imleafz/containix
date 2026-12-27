package api

import (
	"net/http"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/identity"
)

// TOTP / MFA 路由 id 与 operation_id（AUTH-02；API 契约 §8.4）。
const (
	RouteIDTOTPSetup      = "api.totp.setup"
	RouteIDTOTPVerify     = "api.totp.verify"
	RouteIDTOTPEnable     = "api.totp.enable"
	RouteIDTOTPDisable    = "api.totp.disable"
	RouteIDAuthVerifyMFA  = "api.auth.verify_mfa"
	RouteIDUserTOTPDelete = "api.users.totp.delete"

	OperationTOTPSetup      = "setupTOTP"
	OperationTOTPVerify     = "verifyTOTP"
	OperationTOTPEnable     = "enableTOTP"
	OperationTOTPDisable    = "disableTOTP"
	OperationAuthVerifyMFA  = "verifyMFA"
	OperationUserTOTPDelete = "deleteUserTOTP"
)

// TOTPSetupRouteMeta 是 POST /api/v1/totp/setup 的路由元数据（自助、CSRF、返回一次性 secret/URI/二维码）。
var TOTPSetupRouteMeta = httpx.RouteMeta{
	ID:          RouteIDTOTPSetup,
	OperationID: OperationTOTPSetup,
	Method:      http.MethodPost,
	Path:        "/api/v1/totp/setup",
	Surface:     httpx.MetaSurfaceAPI,
	Auth:        httpx.MetaAuthSession,
	Module:      "",
	Permission:  "",
	Scope:       httpx.MetaScopeSelf,
	CSRF:        httpx.MetaCSRFRequired,
	Elevation:   httpx.MetaElevationNone,
	Audit:       []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial},
	RateLimit:   httpx.MetaRateLimitAPIDefault,
	Concurrency: httpx.MetaConcurrencyNone,
	Idempotency: httpx.MetaIdempotencyNone,
}

// TOTPVerifyRouteMeta 是 POST /api/v1/totp/verify 的路由元数据（认证档限流）。
var TOTPVerifyRouteMeta = httpx.RouteMeta{
	ID:          RouteIDTOTPVerify,
	OperationID: OperationTOTPVerify,
	Method:      http.MethodPost,
	Path:        "/api/v1/totp/verify",
	Surface:     httpx.MetaSurfaceAPI,
	Auth:        httpx.MetaAuthSession,
	Module:      "",
	Permission:  "",
	Scope:       httpx.MetaScopeSelf,
	CSRF:        httpx.MetaCSRFRequired,
	Elevation:   httpx.MetaElevationNone,
	Audit:       []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial},
	RateLimit:   httpx.MetaRateLimitAuth,
	Concurrency: httpx.MetaConcurrencyNone,
	Idempotency: httpx.MetaIdempotencyNone,
}

// TOTPEnableRouteMeta 是 POST /api/v1/totp/enable 的路由元数据（认证档限流）。
var TOTPEnableRouteMeta = httpx.RouteMeta{
	ID:          RouteIDTOTPEnable,
	OperationID: OperationTOTPEnable,
	Method:      http.MethodPost,
	Path:        "/api/v1/totp/enable",
	Surface:     httpx.MetaSurfaceAPI,
	Auth:        httpx.MetaAuthSession,
	Module:      "",
	Permission:  "",
	Scope:       httpx.MetaScopeSelf,
	CSRF:        httpx.MetaCSRFRequired,
	Elevation:   httpx.MetaElevationNone,
	Audit:       []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial},
	RateLimit:   httpx.MetaRateLimitAuth,
	Concurrency: httpx.MetaConcurrencyNone,
	Idempotency: httpx.MetaIdempotencyNone,
}

// TOTPDisableRouteMeta 是 POST /api/v1/totp/disable 的路由元数据（认证档限流）。
var TOTPDisableRouteMeta = httpx.RouteMeta{
	ID:          RouteIDTOTPDisable,
	OperationID: OperationTOTPDisable,
	Method:      http.MethodPost,
	Path:        "/api/v1/totp/disable",
	Surface:     httpx.MetaSurfaceAPI,
	Auth:        httpx.MetaAuthSession,
	Module:      "",
	Permission:  "",
	Scope:       httpx.MetaScopeSelf,
	CSRF:        httpx.MetaCSRFRequired,
	Elevation:   httpx.MetaElevationNone,
	Audit:       []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial},
	RateLimit:   httpx.MetaRateLimitAuth,
	Concurrency: httpx.MetaConcurrencyNone,
	Idempotency: httpx.MetaIdempotencyNone,
}

// AuthVerifyMFARouteMeta 是 POST /api/v1/auth/verify-mfa 的路由元数据
// （公开预认证表单、认证档限流、CSRF/Origin 必需；挑战令牌可来自 Cookie 或响应字段）。
var AuthVerifyMFARouteMeta = httpx.RouteMeta{
	ID:          RouteIDAuthVerifyMFA,
	OperationID: OperationAuthVerifyMFA,
	Method:      http.MethodPost,
	Path:        "/api/v1/auth/verify-mfa",
	Surface:     httpx.MetaSurfaceAPI,
	Auth:        httpx.MetaAuthPublic,
	Module:      "",
	Permission:  "",
	Scope:       httpx.MetaScopeSelf,
	CSRF:        httpx.MetaCSRFRequired,
	Elevation:   httpx.MetaElevationNone,
	Audit:       []string{httpx.AuditTokenAuth},
	RateLimit:   httpx.MetaRateLimitAuth,
	Concurrency: httpx.MetaConcurrencyNone,
	Idempotency: httpx.MetaIdempotencyNone,
}

// UserTOTPDeleteRouteMeta 是 DELETE /api/v1/users/{id}/totp 的路由元数据
// （管理员解绑；平台 user:update 权限；不受 security.otp_enabled 限制）。
var UserTOTPDeleteRouteMeta = httpx.RouteMeta{
	ID:          RouteIDUserTOTPDelete,
	OperationID: OperationUserTOTPDelete,
	Method:      http.MethodDelete,
	Path:        "/api/v1/users/{id}/totp",
	Surface:     httpx.MetaSurfaceAPI,
	Auth:        httpx.MetaAuthSession,
	Module:      "",
	Permission:  "user:update",
	Scope:       httpx.MetaScopePlatform,
	CSRF:        httpx.MetaCSRFRequired,
	Elevation:   httpx.MetaElevationNone,
	Audit:       []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial},
	RateLimit:   httpx.MetaRateLimitAPIDefault,
	Concurrency: httpx.MetaConcurrencyNone,
	Idempotency: httpx.MetaIdempotencyNone,
}

func registerTOTPRoutes(reg *httpx.Registry, svc *identity.Service) error {
	routes := []struct {
		meta    httpx.RouteMeta
		handler http.Handler
	}{
		{TOTPSetupRouteMeta, totpSetupHandler(svc)},
		{TOTPVerifyRouteMeta, totpVerifyHandler(svc)},
		{TOTPEnableRouteMeta, totpEnableHandler(svc)},
		{TOTPDisableRouteMeta, totpDisableHandler(svc)},
		{AuthVerifyMFARouteMeta, authVerifyMFAHandler(svc)},
		{UserTOTPDeleteRouteMeta, userTOTPDeleteHandler(svc)},
	}
	for _, rt := range routes {
		if err := reg.Register(rt.meta, rt.handler); err != nil {
			return err
		}
	}
	return nil
}

type totpCodeRequest struct {
	TOTPCode string `json:"totp_code"`
}

type totpDisableRequest struct {
	CurrentPassword string `json:"current_password"`
	TOTPCode        string `json:"totp_code"`
}

type authVerifyMFARequest struct {
	ChallengeToken string `json:"challenge_token"`
	TOTPCode       string `json:"totp_code"`
}

type totpSetupDataDTO struct {
	Secret     string `json:"secret"`
	OTPAuthURI string `json:"otpauth_uri"`
	QRCode     string `json:"qr_code"`
}

type totpVerifyDataDTO struct {
	Valid       bool        `json:"valid"`
	Enabled     bool        `json:"enabled"`
	ConfirmedAt core.Millis `json:"confirmed_at"`
}

type totpStatusDataDTO struct {
	Enabled     bool        `json:"enabled"`
	ConfirmedAt core.Millis `json:"confirmed_at"`
}

type authVerifyMFADataDTO struct {
	User identity.User `json:"user"`
}

func totpSetupHandler(svc *identity.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if appErr := rejectUnknownAuthQuery(r); appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		principal, ok := requireSessionPrincipal(r)
		if !ok {
			writeAuthError(w, r, core.New(core.CodeUnauthenticated), "auth_failed")
			return
		}
		if svc == nil {
			writeAuthError(w, r, core.New(core.CodeServiceUnavailable), "")
			return
		}
		result, appErr := svc.SetupTOTP(r.Context(), principal.ActorID)
		if appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		w.Header().Set("Cache-Control", core.CacheControlNoStore)
		writeAuthSuccess(w, r, http.StatusOK, totpSetupDataDTO{
			Secret: result.Secret, OTPAuthURI: result.OTPAuthURI, QRCode: result.QRCodeDataURI,
		}, "")
	})
}

func totpVerifyHandler(svc *identity.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if appErr := rejectUnknownAuthQuery(r); appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		principal, ok := requireSessionPrincipal(r)
		if !ok {
			writeAuthError(w, r, core.New(core.CodeUnauthenticated), "auth_failed")
			return
		}
		if svc == nil {
			writeAuthError(w, r, core.New(core.CodeServiceUnavailable), "")
			return
		}
		var req totpCodeRequest
		if appErr := decodeProfileJSON(w, r, &req, authMaxBodyBytes); appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		result, appErr := svc.VerifySetupTOTP(r.Context(), principal.ActorID, req.TOTPCode)
		if appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		w.Header().Set("Cache-Control", core.CacheControlNoStore)
		writeAuthSuccess(w, r, http.StatusOK, totpVerifyDataDTO{
			Valid: result.Valid, Enabled: result.Enabled, ConfirmedAt: result.ConfirmedAt,
		}, "")
	})
}

func totpEnableHandler(svc *identity.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if appErr := rejectUnknownAuthQuery(r); appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		principal, ok := requireSessionPrincipal(r)
		if !ok {
			writeAuthError(w, r, core.New(core.CodeUnauthenticated), "auth_failed")
			return
		}
		if svc == nil {
			writeAuthError(w, r, core.New(core.CodeServiceUnavailable), "")
			return
		}
		var req totpCodeRequest
		if appErr := decodeProfileJSON(w, r, &req, authMaxBodyBytes); appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		result, appErr := svc.EnableTOTP(r.Context(), principal.ActorID, principal.PrincipalID, req.TOTPCode)
		if appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		// 启用 TOTP 递增代际并轮换当前会话与 CSRF（新会话令牌写入 HttpOnly Cookie）。
		identity.ClearPreAuthCookieIfPresent(w, r)
		identity.SetSessionCookies(w, result.Session.Token)
		w.Header().Set("Cache-Control", core.CacheControlNoStore)
		writeAuthSuccess(w, r, http.StatusOK, totpStatusDataDTO{
			Enabled: result.Enabled, ConfirmedAt: result.ConfirmedAt,
		}, "")
	})
}

func totpDisableHandler(svc *identity.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if appErr := rejectUnknownAuthQuery(r); appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		principal, ok := requireSessionPrincipal(r)
		if !ok {
			writeAuthError(w, r, core.New(core.CodeUnauthenticated), "auth_failed")
			return
		}
		if svc == nil {
			writeAuthError(w, r, core.New(core.CodeServiceUnavailable), "")
			return
		}
		var req totpDisableRequest
		if appErr := decodeProfileJSON(w, r, &req, authMaxBodyBytes); appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		result, appErr := svc.DisableTOTP(r.Context(), principal.ActorID, principal.PrincipalID, req.CurrentPassword, req.TOTPCode)
		if appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		identity.ClearPreAuthCookieIfPresent(w, r)
		identity.SetSessionCookies(w, result.Session.Token)
		w.Header().Set("Cache-Control", core.CacheControlNoStore)
		writeAuthSuccess(w, r, http.StatusOK, totpStatusDataDTO{
			Enabled: result.Enabled, ConfirmedAt: result.ConfirmedAt,
		}, "")
	})
}

// extractPreAuthChallengeToken 读取预认证挑战令牌：响应字段 challenge_token 优先，
// 否则读取单一 __Host-containix_preauth Cookie；两者同时存在但不同/多值 Cookie 时返回 false。
func extractPreAuthChallengeToken(r *http.Request, fieldToken string) (string, bool) {
	cookieCount := 0
	cookieToken := ""
	if r != nil {
		for _, c := range r.Cookies() {
			if c.Name == identity.PreAuthCookieName {
				cookieCount++
				cookieToken = c.Value
			}
		}
	}
	if cookieCount > 1 {
		return "", false
	}
	if fieldToken != "" {
		if cookieToken != "" && cookieToken != fieldToken {
			return "", false
		}
		return fieldToken, true
	}
	if cookieCount == 1 && cookieToken != "" {
		return cookieToken, true
	}
	return "", true
}

func authVerifyMFAHandler(svc *identity.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if appErr := rejectUnknownAuthQuery(r); appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		// 既有有效会话不得用于消费预认证挑战（挑战不可跨会话复用）；登录 MFA 分支
		// 已清除旧会话 Cookie，正常预认证请求在此为匿名。
		if principal, ok := httpx.PrincipalFromContext(r.Context()); ok &&
			principal.Authenticated() && principal.Method == httpx.AuthMethodSession {
			identity.ClearCookie(w, identity.PreAuthCookieName, true)
			writeAuthError(w, r, core.New(core.CodeUnauthenticated), "auth_failed")
			return
		}
		if svc == nil {
			writeAuthError(w, r, core.New(core.CodeServiceUnavailable), "")
			return
		}
		var req authVerifyMFARequest
		if appErr := decodeProfileJSON(w, r, &req, authMaxBodyBytes); appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		challengeToken, ok := extractPreAuthChallengeToken(r, req.ChallengeToken)
		if !ok {
			identity.ClearCookie(w, identity.PreAuthCookieName, true)
			writeAuthError(w, r, core.New(core.CodeUnauthenticated), "auth_failed")
			return
		}
		result, appErr := svc.VerifyMFA(r.Context(), identity.VerifyMFAInput{
			ChallengeToken: challengeToken, TOTPCode: req.TOTPCode,
		})
		if appErr != nil {
			if appErr.Code == core.CodeUnauthenticated || appErr.Code == core.CodeFeatureDisabled {
				identity.ClearCookie(w, identity.PreAuthCookieName, true)
			}
			outcome := ""
			if appErr.Code == core.CodeUnauthenticated {
				outcome = "auth_failed"
			}
			writeAuthError(w, r, appErr, outcome)
			return
		}
		// 成功：清除预认证 Cookie，写入全新会话与由其派生的 CSRF Cookie（轮换）。
		identity.ClearCookie(w, identity.PreAuthCookieName, true)
		identity.SetSessionCookies(w, result.Session.Token)
		w.Header().Set("Cache-Control", core.CacheControlNoStore)
		writeAuthSuccess(w, r, http.StatusOK, authVerifyMFADataDTO{User: result.User}, "")
	})
}

func userTOTPDeleteHandler(svc *identity.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if appErr := rejectUnknownAuthQuery(r); appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		principal, ok := requireSessionPrincipal(r)
		if !ok {
			writeAuthError(w, r, core.New(core.CodeUnauthenticated), "auth_failed")
			return
		}
		if svc == nil {
			writeAuthError(w, r, core.New(core.CodeServiceUnavailable), "")
			return
		}
		targetID := r.PathValue("id")
		if appErr := svc.AdminUnbindTOTP(r.Context(), principal.ActorID, targetID); appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		if targetID == principal.ActorID {
			// 管理员解绑自身 TOTP：不签发新会话，清除当前浏览器 Cookie。
			identity.ClearAuthCookies(w)
			w.Header().Set("Clear-Site-Data", identity.ClearSiteDataValue)
		}
		w.Header().Set("Cache-Control", core.CacheControlNoStore)
		w.WriteHeader(http.StatusNoContent)
	})
}

package api

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/identity"
)

// 认证路由 id 与 operation_id（API 契约 §8.1/§8.4；AUTH-01）。
const (
	RouteIDAuthRegister  = "api.auth.register"
	RouteIDAuthLogin     = "api.auth.login"
	RouteIDAuthCSRF      = "api.auth.csrf"
	RouteIDAuthMe        = "api.auth.me"
	RouteIDAuthLogout    = "api.auth.logout"
	RouteIDAuthLogoutAll = "api.auth.logout_all"

	OperationAuthRegister  = "register"
	OperationAuthLogin     = "login"
	OperationAuthCSRF      = "getAuthCSRF"
	OperationAuthMe        = "getMe"
	OperationAuthLogout    = "logout"
	OperationAuthLogoutAll = "logoutAll"
)

// authMaxBodyBytes 是认证端点请求体上限（安全基线 §9：认证端点 64 KiB）。
const authMaxBodyBytes = 64 << 10

// AuthRegisterRouteMeta 是 POST /api/v1/auth/register 的路由元数据（公开、认证档限流、CSRF/Origin 必需）。
var AuthRegisterRouteMeta = httpx.RouteMeta{
	ID:          RouteIDAuthRegister,
	OperationID: OperationAuthRegister,
	Method:      http.MethodPost,
	Path:        "/api/v1/auth/register",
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

// AuthLoginRouteMeta 是 POST /api/v1/auth/login 的路由元数据。
var AuthLoginRouteMeta = httpx.RouteMeta{
	ID:          RouteIDAuthLogin,
	OperationID: OperationAuthLogin,
	Method:      http.MethodPost,
	Path:        "/api/v1/auth/login",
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

// AuthCSRFRouteMeta 是 GET /api/v1/auth/csrf 的路由元数据（公开预认证 CSRF 令牌获取；
// 返回 32 字节随机 double-submit token 并初始化/刷新 __Host-containix_csrf Cookie；
// 已认证会话请求返回会话派生 HMAC token，不泄露会话明文令牌）。
var AuthCSRFRouteMeta = httpx.RouteMeta{
	ID:          RouteIDAuthCSRF,
	OperationID: OperationAuthCSRF,
	Method:      http.MethodGet,
	Path:        "/api/v1/auth/csrf",
	Surface:     httpx.MetaSurfaceAPI,
	Auth:        httpx.MetaAuthPublic,
	Module:      "",
	Permission:  "",
	Scope:       httpx.MetaScopeSelf,
	CSRF:        httpx.MetaCSRFNone,
	Elevation:   httpx.MetaElevationNone,
	Audit:       []string{httpx.AuditTokenNone},
	RateLimit:   httpx.MetaRateLimitAuth,
	Concurrency: httpx.MetaConcurrencyNone,
	Idempotency: httpx.MetaIdempotencyNone,
}

// AuthMeRouteMeta 是 GET /api/v1/auth/me 的路由元数据（仅会话认证）。
var AuthMeRouteMeta = httpx.RouteMeta{
	ID:          RouteIDAuthMe,
	OperationID: OperationAuthMe,
	Method:      http.MethodGet,
	Path:        "/api/v1/auth/me",
	Surface:     httpx.MetaSurfaceAPI,
	Auth:        httpx.MetaAuthSession,
	Module:      "",
	Permission:  "",
	Scope:       httpx.MetaScopeSelf,
	CSRF:        httpx.MetaCSRFNone,
	Elevation:   httpx.MetaElevationNone,
	Audit:       []string{httpx.AuditTokenAuth},
	RateLimit:   httpx.MetaRateLimitAPIDefault,
	Concurrency: httpx.MetaConcurrencyNone,
	Idempotency: httpx.MetaIdempotencyNone,
}

// AuthLogoutRouteMeta 是 POST /api/v1/auth/logout 的路由元数据（公开；有效会话时网关要求
// CSRF/Origin，无有效会话由网关按 ADR 0016 豁免 CSRF 并幂等返回 204）。
var AuthLogoutRouteMeta = httpx.RouteMeta{
	ID:          RouteIDAuthLogout,
	OperationID: OperationAuthLogout,
	Method:      http.MethodPost,
	Path:        "/api/v1/auth/logout",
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

// AuthLogoutAllRouteMeta 是 POST /api/v1/auth/logout-all 的路由元数据。
var AuthLogoutAllRouteMeta = httpx.RouteMeta{
	ID:          RouteIDAuthLogoutAll,
	OperationID: OperationAuthLogoutAll,
	Method:      http.MethodPost,
	Path:        "/api/v1/auth/logout-all",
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

func registerAuthRoutes(reg *httpx.Registry, svc *identity.Service) error {
	routes := []struct {
		meta    httpx.RouteMeta
		handler http.Handler
	}{
		{AuthRegisterRouteMeta, authRegisterHandler(svc)},
		{AuthLoginRouteMeta, authLoginHandler(svc)},
		{AuthCSRFRouteMeta, authCSRFHandler(svc)},
		{AuthMeRouteMeta, authMeHandler(svc)},
		{AuthLogoutRouteMeta, authLogoutHandler(svc)},
		{AuthLogoutAllRouteMeta, authLogoutAllHandler(svc)},
	}
	for _, rt := range routes {
		if err := reg.Register(rt.meta, rt.handler); err != nil {
			return err
		}
	}
	return nil
}

type authRegisterRequest struct {
	Email       string `json:"email"`
	Password    string `json:"password"`
	DisplayName string `json:"display_name"`
}

type authLoginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

// authCSRFDataDTO 是 GET /api/v1/auth/csrf 的成功 data：返回当前可提交的 CSRF token
// （预认证为随机 double-submit 值；已认证会话为会话派生 HMAC 值），同时写入对应 Cookie。
type authCSRFDataDTO struct {
	CSRFToken string `json:"csrf_token"`
}

// authLoginDataDTO 是 POST /api/v1/auth/login 的成功 data：
// 普通登录返回 user；MFA 分支返回 challenge_token/challenge_expires_at（不返回 user，
// 也不创建会话）。条件字段使用 omitempty，与契约 DTO 的可选字段一致。
type authLoginDataDTO struct {
	MFARequired        bool           `json:"mfa_required"`
	User               *identity.User `json:"user,omitempty"`
	ChallengeToken     string         `json:"challenge_token,omitempty"`
	ChallengeExpiresAt *core.Millis   `json:"challenge_expires_at,omitempty"`
}

func authRegisterHandler(svc *identity.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if appErr := rejectUnknownAuthQuery(r); appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		if svc == nil {
			writeAuthError(w, r, core.New(core.CodeServiceUnavailable), "")
			return
		}
		var req authRegisterRequest
		if appErr := decodeAuthJSON(w, r, &req); appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		result, appErr := svc.Register(r.Context(), identity.RegisterInput{
			Email: req.Email, Password: req.Password, DisplayName: req.DisplayName,
		})
		if appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		writeAuthSuccess(w, r, http.StatusCreated, result.User, "/api/v1/auth/me")
	})
}

func authLoginHandler(svc *identity.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if appErr := rejectUnknownAuthQuery(r); appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		if svc == nil {
			writeAuthError(w, r, core.New(core.CodeServiceUnavailable), "")
			return
		}
		var req authLoginRequest
		if appErr := decodeAuthJSON(w, r, &req); appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		result, appErr := svc.Login(r.Context(), req.Email, req.Password)
		if appErr != nil {
			writeAuthError(w, r, appErr, "auth_failed")
			return
		}
		if result.MFARequired {
			// 认证状态变化（签发预认证挑战）：清除已有会话 Cookie，避免后续公开表单
			// （如 verify-mfa）被旧会话按会话派生 HMAC 校验；轮换预认证 CSRF Cookie，
			// 随机源失败 pop 500 且不写任何认证 Cookie。
			csrfToken, csrfErr := svc.PreAuthCSRFToken()
			if csrfErr != nil {
				writeAuthError(w, r, core.New(core.CodeInternalError), "error")
				return
			}
			identity.ClearCookie(w, identity.SessionCookieName, true)
			identity.SetPreAuthCookie(w, result.ChallengeToken)
			identity.SetCSRFCookie(w, csrfToken)
			expiresAt := result.ChallengeExpiresAt
			writeAuthSuccess(w, r, http.StatusOK, authLoginDataDTO{
				MFARequired: true, ChallengeToken: result.ChallengeToken, ChallengeExpiresAt: &expiresAt,
			}, "")
			return
		}
		if result.Session == nil {
			writeAuthError(w, r, core.New(core.CodeInternalError), "error")
			return
		}
		identity.ClearPreAuthCookieIfPresent(w, r)
		identity.SetSessionCookies(w, result.Session.Token)
		user := result.User
		writeAuthSuccess(w, r, http.StatusOK, authLoginDataDTO{MFARequired: false, User: &user}, "")
	})
}

// authCSRFHandler 提供公开的预认证 CSRF 预令牌获取入口，确保公开登录/注册表单与
// htmx 请求可先取得 double-submit token（同源读取 Cookie 值或响应字段）；随机源
// 统一经 identity.Service 的 CryptoSuite，失败返回 500 且不写 Cookie。
func authCSRFHandler(svc *identity.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if appErr := rejectUnknownAuthQuery(r); appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		if svc == nil {
			writeAuthError(w, r, core.New(core.CodeServiceUnavailable), "")
			return
		}
		token := svc.ResolveCSRFToken(r)
		if token == "" {
			writeAuthError(w, r, core.New(core.CodeInternalError), "error")
			return
		}
		// 始终显式写 Cookie：即使请求携带失效会话被网关清理，也确保响应中的 token
		// 与浏览器最终 Cookie 一致（覆盖同响应中的删除指令）。
		identity.SetCSRFCookie(w, token)
		writeAuthSuccess(w, r, http.StatusOK, authCSRFDataDTO{CSRFToken: token}, "")
	})
}

func authMeHandler(svc *identity.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if appErr := rejectUnknownAuthQuery(r); appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		principal, ok := httpx.PrincipalFromContext(r.Context())
		if !ok || principal.Method != httpx.AuthMethodSession || !principal.Authenticated() {
			writeAuthError(w, r, core.New(core.CodeUnauthenticated), "auth_failed")
			return
		}
		if svc == nil {
			writeAuthError(w, r, core.New(core.CodeServiceUnavailable), "")
			return
		}
		user, appErr := svc.UserByID(r.Context(), principal.ActorID)
		if appErr != nil {
			if appErr.Code == core.CodeNotFound {
				writeAuthError(w, r, core.New(core.CodeUnauthenticated), "auth_failed")
				return
			}
			writeAuthError(w, r, appErr, "")
			return
		}
		if user.ETag() != "" {
			w.Header().Set("ETag", user.ETag())
		}
		writeAuthSuccess(w, r, http.StatusOK, user, "")
	})
}

func authLogoutHandler(svc *identity.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleLogout(w, r, svc, false)
	})
}

func authLogoutAllHandler(svc *identity.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleLogout(w, r, svc, true)
	})
}

func handleLogout(w http.ResponseWriter, r *http.Request, svc *identity.Service, all bool) {
	if appErr := rejectUnknownAuthQuery(r); appErr != nil {
		writeAuthError(w, r, appErr, "")
		return
	}
	// 无有效会话：幂等 204（网关已豁免 CSRF），清除残留 Cookie，不写审计、不做数据库状态变更。
	principal, ok := httpx.PrincipalFromContext(r.Context())
	if ok && principal.Method == httpx.AuthMethodSession && principal.Authenticated() {
		if svc == nil {
			writeAuthError(w, r, core.New(core.CodeServiceUnavailable), "")
			return
		}
		var appErr *core.Error
		if all {
			appErr = svc.LogoutAll(r.Context(), principal.ActorID)
		} else {
			appErr = svc.Logout(r.Context(), principal.PrincipalID)
		}
		if appErr != nil {
			writeAuthError(w, r, appErr, "error")
			return
		}
	}
	identity.ClearAuthCookies(w)
	w.Header().Set("Clear-Site-Data", identity.ClearSiteDataValue)
	w.Header().Set("Cache-Control", core.CacheControlNoStore)
	w.WriteHeader(http.StatusNoContent)
}

func writeAuthSuccess(w http.ResponseWriter, r *http.Request, status int, data any, location string) {
	env, err := core.NewSuccessEnvelope(httpx.RequestID(r.Context()), data, core.NowMillis())
	if err != nil {
		httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
		return
	}
	var headers http.Header
	if location != "" {
		headers = make(http.Header)
		headers.Set("Location", location)
	}
	core.WriteEnvelope(w, status, env, headers)
}

func writeAuthError(w http.ResponseWriter, r *http.Request, appErr *core.Error, outcome string) {
	if appErr == nil {
		appErr = core.New(core.CodeInternalError)
	}
	if outcome != "" {
		if st := httpx.StateFromContext(r.Context()); st != nil {
			st.SetOutcome(outcome)
		}
	}
	httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
}

func rejectUnknownAuthQuery(r *http.Request) *core.Error {
	if r == nil || r.URL == nil || r.URL.RawQuery == "" {
		return nil
	}
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return core.ValidationError(core.FieldError{
			Field: "query", Code: core.FieldInvalidFormat, Message: "invalid query string",
		})
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	fields := make([]core.FieldError, 0, len(keys))
	for _, key := range keys {
		fields = append(fields, core.FieldError{
			Field: key, Code: core.FieldUnknownParameter, Message: "unknown query parameter",
		})
	}
	return core.ValidationError(fields...)
}

func decodeAuthJSON(w http.ResponseWriter, r *http.Request, dst any) *core.Error {
	contentType := r.Header.Get("Content-Type")
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil || !strings.EqualFold(mediaType, "application/json") {
		return core.New(core.CodeUnsupportedMediaType)
	}
	body := http.MaxBytesReader(w, r.Body, authMaxBodyBytes)
	dec := json.NewDecoder(body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return authJSONDecodeError(err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return core.New(core.CodeInvalidRequest)
	}
	return nil
}

func authJSONDecodeError(err error) *core.Error {
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		return core.New(core.CodePayloadTooLarge, core.WithData(core.MaxBytesData{MaxBytes: authMaxBodyBytes}))
	}
	var typeErr *json.UnmarshalTypeError
	if errors.As(err, &typeErr) {
		return core.ValidationError(core.FieldError{
			Field: normalizeJSONFieldPath(typeErr.Field), Code: core.FieldInvalidType,
			Message: "field has invalid type",
		})
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return core.New(core.CodeInvalidRequest)
	}
	var syntaxErr *json.SyntaxError
	if errors.As(err, &syntaxErr) {
		return core.New(core.CodeInvalidRequest)
	}
	msg := err.Error()
	const unknownPrefix = "json: unknown field "
	if strings.HasPrefix(msg, unknownPrefix) {
		raw := strings.TrimSpace(strings.TrimPrefix(msg, unknownPrefix))
		if field, unquoteErr := strconv.Unquote(raw); unquoteErr == nil && field != "" {
			return core.ValidationError(core.FieldError{
				Field: field, Code: core.FieldUnknownField, Message: "unknown field",
			})
		}
	}
	return core.New(core.CodeInvalidRequest)
}

func normalizeJSONFieldPath(field string) string {
	if idx := strings.LastIndexByte(field, '.'); idx >= 0 {
		field = field[idx+1:]
	}
	if field == "" {
		return "body"
	}
	var b strings.Builder
	for i, rn := range field {
		if unicode.IsUpper(rn) {
			if i > 0 {
				b.WriteByte('_')
			}
			b.WriteRune(unicode.ToLower(rn))
			continue
		}
		b.WriteRune(rn)
	}
	return b.String()
}

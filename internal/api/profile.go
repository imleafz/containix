package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/identity"
)

// 资料/头像路由 id 与 operation_id（AUTH-03/AUTH-12；API 契约 §8.4）。
const (
	RouteIDProfileUpdate       = "api.profile.update"
	RouteIDProfilePassword     = "api.profile.password.change"
	RouteIDProfileAvatarUpload = "api.profile.avatar.upload"
	RouteIDProfileAvatarDelete = "api.profile.avatar.delete"
	RouteIDFileAvatarGet       = "file.avatar.get"

	OperationProfileUpdate       = "updateProfile"
	OperationProfilePassword     = "changePassword"
	OperationProfileAvatarUpload = "uploadProfileAvatar"
	OperationProfileAvatarDelete = "deleteProfileAvatar"
)

// ProfileUpdateRouteMeta 是 PATCH /api/v1/profile 的路由元数据（会话自助、CSRF、
// 可选 If-Match 强 ETag 并发控制）。
var ProfileUpdateRouteMeta = httpx.RouteMeta{
	ID:          RouteIDProfileUpdate,
	OperationID: OperationProfileUpdate,
	Method:      http.MethodPatch,
	Path:        "/api/v1/profile",
	Surface:     httpx.MetaSurfaceAPI,
	Auth:        httpx.MetaAuthSession,
	Module:      "",
	Permission:  "",
	Scope:       httpx.MetaScopeSelf,
	CSRF:        httpx.MetaCSRFRequired,
	Elevation:   httpx.MetaElevationNone,
	Audit:       []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial},
	RateLimit:   httpx.MetaRateLimitAPIDefault,
	Concurrency: httpx.MetaConcurrencyETagOptional,
	Idempotency: httpx.MetaIdempotencyNone,
}

// ProfilePasswordRouteMeta 是 POST /api/v1/profile/password 的路由元数据（自助改密
// 属认证/凭据类端点，使用认证限流档位）。
var ProfilePasswordRouteMeta = httpx.RouteMeta{
	ID:          RouteIDProfilePassword,
	OperationID: OperationProfilePassword,
	Method:      http.MethodPost,
	Path:        "/api/v1/profile/password",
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

// ProfileAvatarUploadRouteMeta 是 POST /api/v1/profile/avatar 的路由元数据。
var ProfileAvatarUploadRouteMeta = httpx.RouteMeta{
	ID:          RouteIDProfileAvatarUpload,
	OperationID: OperationProfileAvatarUpload,
	Method:      http.MethodPost,
	Path:        "/api/v1/profile/avatar",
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

// ProfileAvatarDeleteRouteMeta 是 DELETE /api/v1/profile/avatar 的路由元数据。
var ProfileAvatarDeleteRouteMeta = httpx.RouteMeta{
	ID:          RouteIDProfileAvatarDelete,
	OperationID: OperationProfileAvatarDelete,
	Method:      http.MethodDelete,
	Path:        "/api/v1/profile/avatar",
	Surface:     httpx.MetaSurfaceAPI,
	Auth:        httpx.MetaAuthSession,
	Module:      "",
	Permission:  "",
	Scope:       httpx.MetaScopeSelf,
	CSRF:        httpx.MetaCSRFRequired,
	Elevation:   httpx.MetaElevationNone,
	Audit:       []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial},
	RateLimit:   httpx.MetaRateLimitAPIDefault,
	Concurrency: httpx.MetaConcurrencyETagOptional,
	Idempotency: httpx.MetaIdempotencyNone,
}

// FileAvatarGetRouteMeta 是 GET /files/avatars/{name} 的路由元数据：非 /api/v1
// 文件资源不进入公开 OpenAPI/页面菜单，按只读 fragment 登记，需要已认证会话；
// 路由层仍完成认证，service 按严格名称模式与数据库引用查找受控读取。
var FileAvatarGetRouteMeta = httpx.RouteMeta{
	ID:          RouteIDFileAvatarGet,
	OperationID: "",
	Method:      http.MethodGet,
	Path:        "/files/avatars/{name}",
	Surface:     httpx.MetaSurfaceFragment,
	Auth:        httpx.MetaAuthSession,
	Module:      "",
	Permission:  "",
	Scope:       httpx.MetaScopeSelf,
	CSRF:        httpx.MetaCSRFNone,
	Elevation:   httpx.MetaElevationNone,
	Audit:       []string{httpx.AuditTokenNone},
	RateLimit:   httpx.MetaRateLimitExempt,
	Concurrency: httpx.MetaConcurrencyNone,
	Idempotency: httpx.MetaIdempotencyNone,
}

func registerProfileRoutes(reg *httpx.Registry, svc *identity.Service) error {
	routes := []struct {
		meta    httpx.RouteMeta
		handler http.Handler
	}{
		{ProfileUpdateRouteMeta, profileUpdateHandler(svc)},
		{ProfilePasswordRouteMeta, profilePasswordHandler(svc)},
		{ProfileAvatarUploadRouteMeta, profileAvatarUploadHandler(svc)},
		{ProfileAvatarDeleteRouteMeta, profileAvatarDeleteHandler(svc)},
	}
	for _, rt := range routes {
		if err := reg.Register(rt.meta, rt.handler); err != nil {
			return err
		}
	}
	return nil
}

// RegisterFileAvatarRoute 注册非 /api/v1 的受控头像读取 fragment 路由
// （GET /files/avatars/{name}）；生产组合根与测试可通过该入口登记，
// 不进入公开 OpenAPI 契约与 /access-surface 页面菜单。
func RegisterFileAvatarRoute(reg *httpx.Registry, svc *identity.Service) error {
	return reg.Register(FileAvatarGetRouteMeta, fileAvatarHandler(svc))
}

type profileUpdateRequest struct {
	Email       json.RawMessage `json:"email"`
	DisplayName json.RawMessage `json:"display_name"`
}

type profilePasswordRequest struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
	TOTPCode        string `json:"totp_code"`
}

func decodeProfileJSON(w http.ResponseWriter, r *http.Request, dst any, maxBytes int64) *core.Error {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || !strings.EqualFold(mediaType, "application/json") {
		return core.New(core.CodeUnsupportedMediaType)
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBytes))
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return core.New(core.CodePayloadTooLarge, core.WithData(core.MaxBytesData{MaxBytes: maxBytes}))
		}
		return core.New(core.CodeInvalidRequest)
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return core.New(core.CodeInvalidRequest)
	}
	if trimmed[0] != '{' {
		return core.ValidationError(core.FieldError{
			Field: "body", Code: core.FieldInvalidType, Message: "request body must be a JSON object",
		})
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return authJSONDecodeError(err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return core.New(core.CodeInvalidRequest)
	}
	return nil
}

func parseOptionalStringRaw(raw json.RawMessage, field string) (*string, *core.FieldError) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, nil
	}
	if bytes.Equal(trimmed, []byte("null")) {
		return nil, &core.FieldError{Field: field, Code: core.FieldInvalidType, Message: "field has invalid type"}
	}
	var value string
	if err := json.Unmarshal(trimmed, &value); err != nil {
		return nil, &core.FieldError{Field: field, Code: core.FieldInvalidType, Message: "field has invalid type"}
	}
	return &value, nil
}

func ifMatchFromRequest(r *http.Request) *string {
	values := r.Header.Values("If-Match")
	if len(values) == 0 {
		return nil
	}
	joined := strings.Join(values, ",")
	return &joined
}

func requireSessionPrincipal(r *http.Request) (httpx.Principal, bool) {
	principal, ok := httpx.PrincipalFromContext(r.Context())
	if !ok || !principal.Authenticated() || principal.Method != httpx.AuthMethodSession || principal.ActorID == "" {
		return httpx.Principal{}, false
	}
	return principal, true
}

func profileUpdateHandler(svc *identity.Service) http.Handler {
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
		var req profileUpdateRequest
		if appErr := decodeProfileJSON(w, r, &req, authMaxBodyBytes); appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		email, emailErr := parseOptionalStringRaw(req.Email, "email")
		displayName, displayErr := parseOptionalStringRaw(req.DisplayName, "display_name")
		fieldErrs := make([]core.FieldError, 0, 2)
		if emailErr != nil {
			fieldErrs = append(fieldErrs, *emailErr)
		}
		if displayErr != nil {
			fieldErrs = append(fieldErrs, *displayErr)
		}
		if len(fieldErrs) > 0 {
			writeAuthError(w, r, core.ValidationError(fieldErrs...), "")
			return
		}
		user, appErr := svc.UpdateProfile(r.Context(), principal.ActorID, identity.ProfileUpdateInput{
			Email: email, DisplayName: displayName, IfMatch: ifMatchFromRequest(r),
		})
		if appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		writeProfileUser(w, r, http.StatusOK, user)
	})
}

func profilePasswordHandler(svc *identity.Service) http.Handler {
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
		var req profilePasswordRequest
		if appErr := decodeProfileJSON(w, r, &req, authMaxBodyBytes); appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		_, appErr := svc.ChangePassword(r.Context(), principal.ActorID, identity.ChangePasswordInput{
			CurrentPassword: req.CurrentPassword,
			NewPassword:     req.NewPassword,
			TOTPCode:        req.TOTPCode,
		})
		if appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		// 自助改密：递增代际并吊销全部旧会话，不签发新会话，清除 Cookie 要求重新登录。
		identity.ClearAuthCookies(w)
		w.Header().Set("Clear-Site-Data", identity.ClearSiteDataValue)
		w.Header().Set("Cache-Control", core.CacheControlNoStore)
		w.WriteHeader(http.StatusNoContent)
	})
}

func allowedAvatarUploadContentType(header string) bool {
	mediaType, _, err := mime.ParseMediaType(header)
	if err != nil {
		return false
	}
	switch strings.ToLower(mediaType) {
	case "image/png", "image/jpeg", "application/octet-stream":
		return true
	default:
		return false
	}
}

func profileAvatarUploadHandler(svc *identity.Service) http.Handler {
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
		if !allowedAvatarUploadContentType(r.Header.Get("Content-Type")) {
			writeAuthError(w, r, core.New(core.CodeUnsupportedMediaType), "")
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, identity.MaxAvatarUploadBytes))
		if err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				writeAuthError(w, r, core.New(core.CodePayloadTooLarge,
					core.WithData(core.MaxBytesData{MaxBytes: identity.MaxAvatarUploadBytes})), "")
				return
			}
			writeAuthError(w, r, core.New(core.CodeInvalidRequest), "")
			return
		}
		user, appErr := svc.UpdateAvatar(r.Context(), principal.ActorID, body)
		if appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		writeProfileUser(w, r, http.StatusOK, user)
	})
}

func profileAvatarDeleteHandler(svc *identity.Service) http.Handler {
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
		user, appErr := svc.DeleteAvatar(r.Context(), principal.ActorID, ifMatchFromRequest(r))
		if appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		if etag := user.ETag(); etag != "" {
			w.Header().Set("ETag", etag)
		}
		w.Header().Set("Cache-Control", core.CacheControlNoStore)
		w.WriteHeader(http.StatusNoContent)
	})
}

func fileAvatarHandler(svc *identity.Service) http.Handler {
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
		file, appErr := svc.ReadAvatar(r.Context(), principal.ActorID, r.PathValue("name"))
		if appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		w.Header().Set("Content-Type", file.ContentType)
		w.Header().Set("ETag", file.ETag)
		w.Header().Set("Cache-Control", "private, max-age=3600")
		if ifNoneMatchMatches(r.Header.Values("If-None-Match"), file.ETag) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Content-Length", strconv.FormatInt(int64(len(file.Data)), 10))
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write(file.Data)
		}
	})
}

func writeProfileUser(w http.ResponseWriter, r *http.Request, status int, user identity.User) {
	if etag := user.ETag(); etag != "" {
		w.Header().Set("ETag", etag)
	}
	writeAuthSuccess(w, r, status, user, "")
}

// ifNoneMatchMatches 按 RFC 9110 §13.1.2 对 If-None-Match 执行弱比较：剥离可选
// W/ 前缀后比较不透明标签；* 匹配任意现存表示。
func ifNoneMatchMatches(values []string, etag string) bool {
	if etag == "" || len(values) == 0 {
		return false
	}
	for _, raw := range values {
		for _, part := range strings.Split(raw, ",") {
			part = strings.TrimSpace(part)
			if part == "*" {
				return true
			}
			part = strings.TrimPrefix(part, "W/")
			if part == etag {
				return true
			}
		}
	}
	return false
}

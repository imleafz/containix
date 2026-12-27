package api

import (
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/settings"
)

// 系统设置相关路由 id / operation_id（OpenAPI 3.2.1 公开契约与测试引用）。
const (
	RouteIDSettingsGet         = "api.settings.get"
	OperationSettingsGet       = "getSettings"
	RouteIDSettingsUpdate      = "api.settings.update"
	OperationSettingsUpdate    = "updateSettings"
	RouteIDSettingsPublicGet   = "api.settings.public.get"
	OperationSettingsPublicGet = "getPublicSettings"
)

const settingsMaxBodyBytes int64 = 1 << 20

// SettingsGetRouteMeta 是 GET /api/v1/settings 的路由元数据。
var SettingsGetRouteMeta = httpx.RouteMeta{
	ID:          RouteIDSettingsGet,
	OperationID: OperationSettingsGet,
	Method:      http.MethodGet,
	Path:        "/api/v1/settings",
	Surface:     httpx.MetaSurfaceAPI,
	Auth:        httpx.MetaAuthSessionOrAPIKey,
	Module:      "",
	Permission:  "settings:read",
	Scope:       httpx.MetaScopePlatform,
	CSRF:        httpx.MetaCSRFNone,
	Elevation:   httpx.MetaElevationNone,
	Audit:       []string{httpx.AuditTokenDenial},
	RateLimit:   httpx.MetaRateLimitAPIDefault,
	Concurrency: httpx.MetaConcurrencyNone,
	Idempotency: httpx.MetaIdempotencyNone,
}

// SettingsUpdateRouteMeta 是 PATCH /api/v1/settings 的路由元数据（API 契约 §8.4）。
var SettingsUpdateRouteMeta = httpx.RouteMeta{
	ID:          RouteIDSettingsUpdate,
	OperationID: OperationSettingsUpdate,
	Method:      http.MethodPatch,
	Path:        "/api/v1/settings",
	Surface:     httpx.MetaSurfaceAPI,
	Auth:        httpx.MetaAuthSessionOrAPIKey,
	Module:      "",
	Permission:  "settings:update",
	Scope:       httpx.MetaScopePlatform,
	CSRF:        httpx.MetaCSRFRequired,
	Elevation:   httpx.MetaElevationNone,
	Audit:       []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial},
	RateLimit:   httpx.MetaRateLimitAPIDefault,
	Concurrency: httpx.MetaConcurrencyVersionRequired,
	Idempotency: httpx.MetaIdempotencyNone,
}

// SettingsPublicRouteMeta 是 GET /api/v1/settings/public 的路由元数据（匿名白名单）。
var SettingsPublicRouteMeta = httpx.RouteMeta{
	ID:          RouteIDSettingsPublicGet,
	OperationID: OperationSettingsPublicGet,
	Method:      http.MethodGet,
	Path:        "/api/v1/settings/public",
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

// RegisterWithSettings 注册 API 路由并注入复用的 settings.Service（页面与 API 共用）。
// svc 为 nil 时仍注册路由以维持 OpenAPI 契约覆盖，但 handler 对写/读设置请求
// fail-closed 返回 503，不会回退默认配置或绕过 service 校验。
func RegisterWithSettings(reg *httpx.Registry, svc *settings.Service) error {
	if err := reg.Register(SettingsGetRouteMeta, settingsGetHandler(svc)); err != nil {
		return err
	}
	if err := reg.Register(SettingsUpdateRouteMeta, settingsUpdateHandler(svc)); err != nil {
		return err
	}
	if err := reg.Register(SettingsPublicRouteMeta, settingsPublicHandler(svc)); err != nil {
		return err
	}
	return nil
}

func settingsGetHandler(svc *settings.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if appErr := rejectSettingsQuery(r); appErr != nil {
			writeSettingsError(w, r, appErr)
			return
		}
		if svc == nil {
			writeSettingsError(w, r, core.New(core.CodeServiceUnavailable))
			return
		}
		view, appErr := svc.Get(r.Context())
		if appErr != nil {
			writeSettingsError(w, r, appErr)
			return
		}
		writeSettingsSuccess(w, r, view, settings.FormatETag(view.Version))
	}
}

func settingsUpdateHandler(svc *settings.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if appErr := rejectSettingsQuery(r); appErr != nil {
			writeSettingsError(w, r, appErr)
			return
		}
		principal, ok := httpx.PrincipalFromContext(r.Context())
		if !ok || !principal.Authenticated() {
			writeSettingsError(w, r, core.New(core.CodeUnauthenticated, core.WithBearerChallenge()))
			return
		}
		if svc == nil {
			writeSettingsError(w, r, core.New(core.CodeServiceUnavailable))
			return
		}
		if appErr := requireSettingsJSONContentType(r); appErr != nil {
			writeSettingsError(w, r, appErr)
			return
		}
		body, appErr := readSettingsBody(w, r)
		if appErr != nil {
			writeSettingsError(w, r, appErr)
			return
		}
		patch, appErr := settings.ParsePatchJSON(body)
		if appErr != nil {
			writeSettingsError(w, r, appErr)
			return
		}

		expected, present, ifMatchErr := settings.ParseIfMatchVersion(r.Header.Values("If-Match"))
		if ifMatchErr != nil {
			writeSettingsError(w, r, core.New(core.CodePreconditionFailed))
			return
		}
		if !present {
			expected = 0 // 缺失 If-Match：由 service 统一返回 428 PRECONDITION_REQUIRED。
		}
		routeID := RouteIDSettingsUpdate
		if meta, ok := httpx.RouteMetaFromContext(r.Context()); ok && meta.ID != "" {
			routeID = meta.ID
		}
		view, appErr := svc.Update(r.Context(), settings.UpdateInput{
			ExpectedVersion: expected,
			Patch:           patch,
			ActorType:       principal.ActorType,
			ActorID:         principal.ActorID,
			RequestID:       httpx.RequestID(r.Context()),
			RouteID:         routeID,
		})
		if appErr != nil {
			writeSettingsError(w, r, appErr)
			return
		}
		writeSettingsSuccess(w, r, view, settings.FormatETag(view.Version))
	}
}

func settingsPublicHandler(svc *settings.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if appErr := rejectSettingsQuery(r); appErr != nil {
			writeSettingsError(w, r, appErr)
			return
		}
		if svc == nil {
			writeSettingsError(w, r, core.New(core.CodeServiceUnavailable))
			return
		}
		data, appErr := svc.Public(r.Context())
		if appErr != nil {
			writeSettingsError(w, r, appErr)
			return
		}
		writeSettingsSuccess(w, r, data, "")
	}
}

func rejectSettingsQuery(r *http.Request) *core.Error {
	if r == nil || r.URL == nil || r.URL.RawQuery == "" {
		return nil
	}
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return core.ValidationError(core.FieldError{
			Field: "query", Code: core.FieldInvalidFormat, Message: "invalid query string",
		})
	}
	if len(values) == 0 {
		return nil
	}
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	fields := make([]core.FieldError, 0, len(keys))
	for _, key := range keys {
		fields = append(fields, core.FieldError{
			Field:   key,
			Code:    core.FieldUnknownParameter,
			Message: "unknown query parameter",
		})
	}
	return core.ValidationError(fields...)
}

func requireSettingsJSONContentType(r *http.Request) *core.Error {
	raw := strings.TrimSpace(r.Header.Get("Content-Type"))
	if raw == "" {
		return core.New(core.CodeUnsupportedMediaType)
	}
	mediaType, _, err := mime.ParseMediaType(raw)
	if err != nil || !strings.EqualFold(mediaType, "application/json") {
		return core.New(core.CodeUnsupportedMediaType)
	}
	return nil
}

func readSettingsBody(w http.ResponseWriter, r *http.Request) ([]byte, *core.Error) {
	if r.Body == nil {
		return nil, core.New(core.CodeInvalidRequest)
	}
	reader := http.MaxBytesReader(w, r.Body, settingsMaxBodyBytes)
	data, err := io.ReadAll(reader)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return nil, core.New(core.CodePayloadTooLarge, core.WithData(core.MaxBytesData{MaxBytes: settingsMaxBodyBytes}))
		}
		return nil, core.New(core.CodeInvalidRequest)
	}
	return data, nil
}

func writeSettingsSuccess(w http.ResponseWriter, r *http.Request, data any, etag string) {
	env, err := core.NewSuccessEnvelope(httpx.RequestID(r.Context()), data, core.NowMillis())
	if err != nil {
		writeSettingsError(w, r, core.New(core.CodeInternalError))
		return
	}
	headers := make(http.Header)
	if etag != "" {
		headers.Set("ETag", etag)
	}
	core.WriteEnvelope(w, http.StatusOK, env, headers)
}

func writeSettingsError(w http.ResponseWriter, r *http.Request, appErr *core.Error) {
	httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
}

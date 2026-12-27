package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/identity"
)

// API Key 管理路由 id / operation_id（AUTH-09；仅用户会话可管理）。
const (
	RouteIDAPIKeysList   = "api.apikeys.list"
	RouteIDAPIKeysCreate = "api.apikeys.create"
	RouteIDAPIKeysRevoke = "api.apikeys.revoke"

	OperationAPIKeysList   = "listAPIKeys"
	OperationAPIKeysCreate = "createAPIKey"
	OperationAPIKeysRevoke = "revokeAPIKey"
)

const apiKeyMaxBodyBytes int64 = 64 << 10

// APIKeysListRouteMeta 是 GET /api/v1/apikeys 的路由元数据（仅用户会话；
// 个人密钥仅本人可见，团队密钥需该团队 membership:manage）。
var APIKeysListRouteMeta = httpx.RouteMeta{
	ID:          RouteIDAPIKeysList,
	OperationID: OperationAPIKeysList,
	Method:      http.MethodGet,
	Path:        "/api/v1/apikeys",
	Surface:     httpx.MetaSurfaceAPI,
	Auth:        httpx.MetaAuthSession,
	Module:      "",
	Permission:  "",
	Scope:       httpx.MetaScopeSelf,
	CSRF:        httpx.MetaCSRFNone,
	Elevation:   httpx.MetaElevationNone,
	Audit:       []string{httpx.AuditTokenDenial},
	RateLimit:   httpx.MetaRateLimitAPIDefault,
	Concurrency: httpx.MetaConcurrencyNone,
	Idempotency: httpx.MetaIdempotencyNone,
}

// APIKeysCreateRouteMeta 是 POST /api/v1/apikeys 的路由元数据（仅用户会话 + CSRF；
// 响应仅本次返回明文 token 且 Cache-Control: no-store）。
var APIKeysCreateRouteMeta = httpx.RouteMeta{
	ID:          RouteIDAPIKeysCreate,
	OperationID: OperationAPIKeysCreate,
	Method:      http.MethodPost,
	Path:        "/api/v1/apikeys",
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

// APIKeysRevokeRouteMeta 是 DELETE /api/v1/apikeys/{id} 的路由元数据（仅用户会话 +
// CSRF；吊销保留历史行并立即生效）。
var APIKeysRevokeRouteMeta = httpx.RouteMeta{
	ID:          RouteIDAPIKeysRevoke,
	OperationID: OperationAPIKeysRevoke,
	Method:      http.MethodDelete,
	Path:        "/api/v1/apikeys/{id}",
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

func registerAPIKeyRoutes(reg *httpx.Registry, svc *identity.Service) error {
	routes := []struct {
		meta    httpx.RouteMeta
		handler http.Handler
	}{
		{APIKeysListRouteMeta, apiKeyListHandler(svc)},
		{APIKeysCreateRouteMeta, apiKeyCreateHandler(svc)},
		{APIKeysRevokeRouteMeta, apiKeyRevokeHandler(svc)},
	}
	for _, rt := range routes {
		if err := reg.Register(rt.meta, rt.handler); err != nil {
			return err
		}
	}
	return nil
}

type apiKeyCreateRequest struct {
	Name        string          `json:"name"`
	Scope       string          `json:"scope"`
	TeamID      *string         `json:"team_id"`
	Permissions []string        `json:"permissions"`
	ExpiresAt   json.RawMessage `json:"expires_at"`
}

func apiKeyListHandler(svc *identity.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, ok := requireSessionPrincipal(r)
		if !ok {
			writeAuthError(w, r, core.New(core.CodeUnauthenticated), "auth_failed")
			return
		}
		if svc == nil {
			writeAuthError(w, r, core.New(core.CodeServiceUnavailable), "")
			return
		}
		input, appErr := parseAPIKeyListQuery(r)
		if appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		data, appErr := svc.ListAPIKeys(r.Context(), principal.ActorID, input)
		if appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		writeAuthSuccess(w, r, http.StatusOK, data, "")
	})
}

func parseAPIKeyListQuery(r *http.Request) (identity.ListAPIKeysInput, *core.Error) {
	input := identity.ListAPIKeysInput{}
	if r == nil || r.URL == nil || r.URL.RawQuery == "" {
		return input, nil
	}
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return input, core.ValidationError(core.FieldError{
			Field: "query", Code: core.FieldInvalidFormat, Message: "invalid query string",
		})
	}
	allowed := map[string]bool{"scope": true, "team_id": true, "limit": true, "offset": true}
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	fields := make([]core.FieldError, 0, len(keys))
	var rawLimit, rawOffset string
	for _, key := range keys {
		vals := values[key]
		if !allowed[key] {
			fields = append(fields, core.FieldError{
				Field: key, Code: core.FieldUnknownParameter, Message: "unknown query parameter",
			})
			continue
		}
		if len(vals) != 1 {
			fields = append(fields, core.FieldError{
				Field: key, Code: core.FieldInvalidFormat, Message: "must be a single value",
			})
			continue
		}
		switch key {
		case "scope":
			input.Scope = vals[0]
			if input.Scope != "" && input.Scope != "personal" && input.Scope != "team" {
				fields = append(fields, core.FieldError{
					Field: "scope", Code: core.FieldUnsupportedValue, Message: "scope must be personal or team",
				})
			}
		case "team_id":
			input.TeamID = vals[0]
			if !core.ValidateUUIDv7(input.TeamID) {
				fields = append(fields, core.FieldError{
					Field: "team_id", Code: core.FieldInvalidFormat, Message: "team_id must be a valid UUIDv7",
				})
			}
		case "limit":
			rawLimit = vals[0]
		case "offset":
			rawOffset = vals[0]
		}
	}
	if input.Scope == "personal" && input.TeamID != "" {
		fields = append(fields, core.FieldError{
			Field: "team_id", Code: core.FieldConflict, Message: "team_id conflicts with scope=personal",
		})
	}
	page, pageFields := core.ParseOffsetPage(rawLimit, rawOffset)
	fields = append(fields, pageFields...)
	if len(fields) > 0 {
		return input, core.ValidationError(fields...)
	}
	input.Limit = page.Limit
	input.Offset = page.Offset
	return input, nil
}

func apiKeyCreateHandler(svc *identity.Service) http.Handler {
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
		var req apiKeyCreateRequest
		if appErr := decodeProfileJSON(w, r, &req, apiKeyMaxBodyBytes); appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		expiresAt, fieldErr := parseAPIKeyExpiresAt(req.ExpiresAt)
		if fieldErr != nil {
			writeAuthError(w, r, core.ValidationError(*fieldErr), "")
			return
		}
		created, appErr := svc.CreateAPIKey(r.Context(), principal.ActorID, identity.CreateAPIKeyInput{
			Name:        req.Name,
			Scope:       req.Scope,
			TeamID:      req.TeamID,
			Permissions: req.Permissions,
			ExpiresAt:   expiresAt,
		})
		if appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		w.Header().Set("Cache-Control", core.CacheControlNoStore)
		writeAuthSuccess(w, r, http.StatusCreated, created, "/api/v1/apikeys")
	})
}

func parseAPIKeyExpiresAt(raw json.RawMessage) (*core.Millis, *core.FieldError) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	if trimmed[0] != '"' {
		return nil, &core.FieldError{
			Field: "expires_at", Code: core.FieldInvalidType, Message: "field has invalid type",
		}
	}
	var value string
	if err := json.Unmarshal(trimmed, &value); err != nil {
		return nil, &core.FieldError{
			Field: "expires_at", Code: core.FieldInvalidType, Message: "field has invalid type",
		}
	}
	parsed, err := core.ParseRFC3339Millis(value)
	if err != nil {
		return nil, &core.FieldError{
			Field: "expires_at", Code: core.FieldInvalidFormat,
			Message: "must be an RFC 3339 UTC timestamp with milliseconds",
		}
	}
	return &parsed, nil
}

func apiKeyRevokeHandler(svc *identity.Service) http.Handler {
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
		id := strings.TrimSpace(r.PathValue("id"))
		if appErr := svc.RevokeAPIKey(r.Context(), principal.ActorID, id); appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		w.Header().Set("Cache-Control", core.CacheControlNoStore)
		w.WriteHeader(http.StatusNoContent)
	})
}

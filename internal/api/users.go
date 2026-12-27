package api

import (
	"encoding/json"
	"net/http"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/identity"
)

// 管理后台用户管理路由 id 与 operation_id（AUTH-04；API 契约 §8.4）。
const (
	RouteIDUsersList            = "api.users.list"
	OperationUsersList          = "listUsers"
	RouteIDUsersCreate          = "api.users.create"
	OperationUsersCreate        = "createUser"
	RouteIDUsersGet             = "api.users.get"
	OperationUsersGet           = "getUser"
	RouteIDUsersUpdate          = "api.users.update"
	OperationUsersUpdate        = "updateUser"
	RouteIDUsersDelete          = "api.users.delete"
	OperationUsersDelete        = "deleteUser"
	RouteIDUsersEnable          = "api.users.enable"
	OperationUsersEnable        = "enableUser"
	RouteIDUsersDisable         = "api.users.disable"
	OperationUsersDisable       = "disableUser"
	RouteIDUsersPasswordReset   = "api.users.password.reset"
	OperationUsersPasswordReset = "resetUserPassword"
	RouteIDUsersRolesAssign     = "api.users.roles.assign"
	OperationUsersRolesAssign   = "assignUserRole"
	RouteIDUsersRolesRevoke     = "api.users.roles.revoke"
	OperationUsersRolesRevoke   = "revokeUserRole"
	RouteIDUsersTeamsList       = "api.users.teams.list"
	OperationUsersTeamsList     = "listUserTeams"
)

func userManagementMeta(id, operationID, method, path, permission string, csrf httpx.MetaCSRF,
	auditTokens []string, rateLimit httpx.MetaRateLimit, concurrency httpx.MetaConcurrency) httpx.RouteMeta {
	return httpx.RouteMeta{
		ID:          id,
		OperationID: operationID,
		Method:      method,
		Path:        path,
		Surface:     httpx.MetaSurfaceAPI,
		Auth:        httpx.MetaAuthSession,
		Module:      "",
		Permission:  permission,
		Scope:       httpx.MetaScopePlatform,
		CSRF:        csrf,
		Elevation:   httpx.MetaElevationNone,
		Audit:       auditTokens,
		RateLimit:   rateLimit,
		Concurrency: concurrency,
		Idempotency: httpx.MetaIdempotencyNone,
	}
}

var (
	// UsersListRouteMeta 是 GET /api/v1/users 的路由元数据（偏移分页、筛选/排序）。
	UsersListRouteMeta = userManagementMeta(RouteIDUsersList, OperationUsersList, http.MethodGet,
		"/api/v1/users", "user:list", httpx.MetaCSRFNone, []string{httpx.AuditTokenDenial},
		httpx.MetaRateLimitAPIDefault, httpx.MetaConcurrencyNone)
	// UsersCreateRouteMeta 是 POST /api/v1/users 的路由元数据。
	UsersCreateRouteMeta = userManagementMeta(RouteIDUsersCreate, OperationUsersCreate, http.MethodPost,
		"/api/v1/users", "user:create", httpx.MetaCSRFRequired,
		[]string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial},
		httpx.MetaRateLimitAPIDefault, httpx.MetaConcurrencyNone)
	// UsersGetRouteMeta 是 GET /api/v1/users/{id} 的路由元数据（返回强 ETag）。
	UsersGetRouteMeta = userManagementMeta(RouteIDUsersGet, OperationUsersGet, http.MethodGet,
		"/api/v1/users/{id}", "user:read", httpx.MetaCSRFNone, []string{httpx.AuditTokenDenial},
		httpx.MetaRateLimitAPIDefault, httpx.MetaConcurrencyNone)
	// UsersUpdateRouteMeta 是 PATCH /api/v1/users/{id} 的路由元数据（可选 If-Match）。
	UsersUpdateRouteMeta = userManagementMeta(RouteIDUsersUpdate, OperationUsersUpdate, http.MethodPatch,
		"/api/v1/users/{id}", "user:update", httpx.MetaCSRFRequired,
		[]string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial},
		httpx.MetaRateLimitAPIDefault, httpx.MetaConcurrencyETagOptional)
	// UsersDeleteRouteMeta 是 DELETE /api/v1/users/{id} 的路由元数据（软删除）。
	UsersDeleteRouteMeta = userManagementMeta(RouteIDUsersDelete, OperationUsersDelete, http.MethodDelete,
		"/api/v1/users/{id}", "user:delete", httpx.MetaCSRFRequired,
		[]string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial},
		httpx.MetaRateLimitAPIDefault, httpx.MetaConcurrencyETagOptional)
	// UsersEnableRouteMeta 是 POST /api/v1/users/{id}/enable 的路由元数据。
	UsersEnableRouteMeta = userManagementMeta(RouteIDUsersEnable, OperationUsersEnable, http.MethodPost,
		"/api/v1/users/{id}/enable", "user:update", httpx.MetaCSRFRequired,
		[]string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial},
		httpx.MetaRateLimitAPIDefault, httpx.MetaConcurrencyNone)
	// UsersDisableRouteMeta 是 POST /api/v1/users/{id}/disable 的路由元数据。
	UsersDisableRouteMeta = userManagementMeta(RouteIDUsersDisable, OperationUsersDisable, http.MethodPost,
		"/api/v1/users/{id}/disable", "user:update", httpx.MetaCSRFRequired,
		[]string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial},
		httpx.MetaRateLimitAPIDefault, httpx.MetaConcurrencyNone)
	// UsersPasswordResetRouteMeta 是 POST /api/v1/users/{id}/reset-password 的路由元数据
	// （凭据修改端点使用认证档限流）。
	UsersPasswordResetRouteMeta = userManagementMeta(RouteIDUsersPasswordReset, OperationUsersPasswordReset,
		http.MethodPost, "/api/v1/users/{id}/reset-password", "user:update", httpx.MetaCSRFRequired,
		[]string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial},
		httpx.MetaRateLimitAuth, httpx.MetaConcurrencyNone)
	// UsersRolesAssignRouteMeta 是 POST /api/v1/users/{id}/roles 的路由元数据。
	UsersRolesAssignRouteMeta = userManagementMeta(RouteIDUsersRolesAssign, OperationUsersRolesAssign,
		http.MethodPost, "/api/v1/users/{id}/roles", "user:update", httpx.MetaCSRFRequired,
		[]string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial},
		httpx.MetaRateLimitAPIDefault, httpx.MetaConcurrencyNone)
	// UsersRolesRevokeRouteMeta 是 DELETE /api/v1/users/{id}/roles/{roleId} 的路由元数据。
	UsersRolesRevokeRouteMeta = userManagementMeta(RouteIDUsersRolesRevoke, OperationUsersRolesRevoke,
		http.MethodDelete, "/api/v1/users/{id}/roles/{roleId}", "user:update", httpx.MetaCSRFRequired,
		[]string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial},
		httpx.MetaRateLimitAPIDefault, httpx.MetaConcurrencyNone)
	// UsersTeamsListRouteMeta 是 GET /api/v1/users/{id}/teams 的路由元数据。
	UsersTeamsListRouteMeta = userManagementMeta(RouteIDUsersTeamsList, OperationUsersTeamsList, http.MethodGet,
		"/api/v1/users/{id}/teams", "user:read", httpx.MetaCSRFNone, []string{httpx.AuditTokenDenial},
		httpx.MetaRateLimitAPIDefault, httpx.MetaConcurrencyNone)
)

func registerUserRoutes(reg *httpx.Registry, svc *identity.Service) error {
	routes := []struct {
		meta    httpx.RouteMeta
		handler http.Handler
	}{
		{UsersListRouteMeta, usersListHandler(svc)},
		{UsersCreateRouteMeta, usersCreateHandler(svc)},
		{UsersGetRouteMeta, usersGetHandler(svc)},
		{UsersUpdateRouteMeta, usersUpdateHandler(svc)},
		{UsersDeleteRouteMeta, usersDeleteHandler(svc)},
		{UsersEnableRouteMeta, usersEnableHandler(svc)},
		{UsersDisableRouteMeta, usersDisableHandler(svc)},
		{UsersPasswordResetRouteMeta, usersPasswordResetHandler(svc)},
		{UsersRolesAssignRouteMeta, usersRolesAssignHandler(svc)},
		{UsersRolesRevokeRouteMeta, usersRolesRevokeHandler(svc)},
		{UsersTeamsListRouteMeta, usersTeamsListHandler(svc)},
	}
	for _, rt := range routes {
		if err := reg.Register(rt.meta, rt.handler); err != nil {
			return err
		}
	}
	return nil
}

type userCreateRequest struct {
	Email       string   `json:"email"`
	Password    string   `json:"password"`
	DisplayName string   `json:"display_name"`
	RoleIDs     []string `json:"role_ids"`
}

type userUpdateRequest struct {
	Email       json.RawMessage `json:"email"`
	DisplayName json.RawMessage `json:"display_name"`
}

type userPasswordResetRequest struct {
	NewPassword string `json:"new_password"`
}

type userRoleAssignRequest struct {
	RoleID string `json:"role_id"`
}

func requireUserAdminSession(w http.ResponseWriter, r *http.Request) (httpx.Principal, bool) {
	principal, ok := requireSessionPrincipal(r)
	if !ok {
		writeAuthError(w, r, core.New(core.CodeUnauthenticated), "auth_failed")
		return httpx.Principal{}, false
	}
	return principal, true
}

func writeUserDetailResponse(w http.ResponseWriter, r *http.Request, status int, detail identity.AdminUserDetail, location string) {
	if etag := detail.ETag(); etag != "" {
		w.Header().Set("ETag", etag)
	}
	writeAuthSuccess(w, r, status, detail, location)
}

func clearActorCookiesIfSelf(w http.ResponseWriter, r *http.Request, actorID, targetID string) {
	if actorID != "" && actorID == targetID {
		identity.ClearAuthCookies(w)
		w.Header().Set("Clear-Site-Data", identity.ClearSiteDataValue)
	}
}

func usersListHandler(svc *identity.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, ok := requireUserAdminSession(w, r)
		if !ok {
			return
		}
		if svc == nil {
			writeAuthError(w, r, core.New(core.CodeServiceUnavailable), "")
			return
		}
		query, fieldErrs := identity.ParseUserListQuery(r.URL.Query())
		if len(fieldErrs) > 0 {
			writeAuthError(w, r, core.ValidationError(fieldErrs...), "")
			return
		}
		data, appErr := svc.ListUsers(r.Context(), principal.ActorID, query)
		if appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		writeAuthSuccess(w, r, http.StatusOK, data, "")
	})
}

func usersCreateHandler(svc *identity.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if appErr := rejectUnknownAuthQuery(r); appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		principal, ok := requireUserAdminSession(w, r)
		if !ok {
			return
		}
		if svc == nil {
			writeAuthError(w, r, core.New(core.CodeServiceUnavailable), "")
			return
		}
		var req userCreateRequest
		if appErr := decodeProfileJSON(w, r, &req, authMaxBodyBytes); appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		detail, appErr := svc.CreateUser(r.Context(), principal.ActorID, identity.CreateUserInput{
			Email: req.Email, Password: req.Password, DisplayName: req.DisplayName, RoleIDs: req.RoleIDs,
		})
		if appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		writeUserDetailResponse(w, r, http.StatusCreated, detail, "/api/v1/users/"+detail.ID)
	})
}

func usersGetHandler(svc *identity.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if appErr := rejectUnknownAuthQuery(r); appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		principal, ok := requireUserAdminSession(w, r)
		if !ok {
			return
		}
		if svc == nil {
			writeAuthError(w, r, core.New(core.CodeServiceUnavailable), "")
			return
		}
		detail, appErr := svc.GetUser(r.Context(), principal.ActorID, r.PathValue("id"))
		if appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		writeUserDetailResponse(w, r, http.StatusOK, detail, "")
	})
}

func usersUpdateHandler(svc *identity.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if appErr := rejectUnknownAuthQuery(r); appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		principal, ok := requireUserAdminSession(w, r)
		if !ok {
			return
		}
		if svc == nil {
			writeAuthError(w, r, core.New(core.CodeServiceUnavailable), "")
			return
		}
		var req userUpdateRequest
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
		detail, appErr := svc.UpdateUser(r.Context(), principal.ActorID, r.PathValue("id"), identity.UpdateUserInput{
			Email: email, DisplayName: displayName, IfMatch: ifMatchFromRequest(r),
		})
		if appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		writeUserDetailResponse(w, r, http.StatusOK, detail, "")
	})
}

func usersDeleteHandler(svc *identity.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if appErr := rejectUnknownAuthQuery(r); appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		principal, ok := requireUserAdminSession(w, r)
		if !ok {
			return
		}
		if svc == nil {
			writeAuthError(w, r, core.New(core.CodeServiceUnavailable), "")
			return
		}
		targetID := r.PathValue("id")
		if appErr := svc.DeleteUser(r.Context(), principal.ActorID, targetID, ifMatchFromRequest(r)); appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		clearActorCookiesIfSelf(w, r, principal.ActorID, targetID)
		w.Header().Set("Cache-Control", core.CacheControlNoStore)
		w.WriteHeader(http.StatusNoContent)
	})
}

func usersEnableHandler(svc *identity.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if appErr := rejectUnknownAuthQuery(r); appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		principal, ok := requireUserAdminSession(w, r)
		if !ok {
			return
		}
		if svc == nil {
			writeAuthError(w, r, core.New(core.CodeServiceUnavailable), "")
			return
		}
		detail, appErr := svc.EnableUser(r.Context(), principal.ActorID, r.PathValue("id"))
		if appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		writeUserDetailResponse(w, r, http.StatusOK, detail, "")
	})
}

func usersDisableHandler(svc *identity.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if appErr := rejectUnknownAuthQuery(r); appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		principal, ok := requireUserAdminSession(w, r)
		if !ok {
			return
		}
		if svc == nil {
			writeAuthError(w, r, core.New(core.CodeServiceUnavailable), "")
			return
		}
		targetID := r.PathValue("id")
		detail, appErr := svc.DisableUser(r.Context(), principal.ActorID, targetID)
		if appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		clearActorCookiesIfSelf(w, r, principal.ActorID, targetID)
		writeUserDetailResponse(w, r, http.StatusOK, detail, "")
	})
}

func usersPasswordResetHandler(svc *identity.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if appErr := rejectUnknownAuthQuery(r); appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		principal, ok := requireUserAdminSession(w, r)
		if !ok {
			return
		}
		if svc == nil {
			writeAuthError(w, r, core.New(core.CodeServiceUnavailable), "")
			return
		}
		var req userPasswordResetRequest
		if appErr := decodeProfileJSON(w, r, &req, authMaxBodyBytes); appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		targetID := r.PathValue("id")
		if appErr := svc.ResetUserPassword(r.Context(), principal.ActorID, targetID, req.NewPassword); appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		clearActorCookiesIfSelf(w, r, principal.ActorID, targetID)
		w.Header().Set("Cache-Control", core.CacheControlNoStore)
		w.WriteHeader(http.StatusNoContent)
	})
}

func usersRolesAssignHandler(svc *identity.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if appErr := rejectUnknownAuthQuery(r); appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		principal, ok := requireUserAdminSession(w, r)
		if !ok {
			return
		}
		if svc == nil {
			writeAuthError(w, r, core.New(core.CodeServiceUnavailable), "")
			return
		}
		var req userRoleAssignRequest
		if appErr := decodeProfileJSON(w, r, &req, authMaxBodyBytes); appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		detail, appErr := svc.AssignUserRole(r.Context(), principal.ActorID, r.PathValue("id"), req.RoleID)
		if appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		writeUserDetailResponse(w, r, http.StatusOK, detail, "")
	})
}

func usersRolesRevokeHandler(svc *identity.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if appErr := rejectUnknownAuthQuery(r); appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		principal, ok := requireUserAdminSession(w, r)
		if !ok {
			return
		}
		if svc == nil {
			writeAuthError(w, r, core.New(core.CodeServiceUnavailable), "")
			return
		}
		if appErr := svc.RevokeUserRole(r.Context(), principal.ActorID,
			r.PathValue("id"), r.PathValue("roleId")); appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		w.Header().Set("Cache-Control", core.CacheControlNoStore)
		w.WriteHeader(http.StatusNoContent)
	})
}

func usersTeamsListHandler(svc *identity.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if appErr := rejectUnknownAuthQuery(r); appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		principal, ok := requireUserAdminSession(w, r)
		if !ok {
			return
		}
		if svc == nil {
			writeAuthError(w, r, core.New(core.CodeServiceUnavailable), "")
			return
		}
		data, appErr := svc.ListUserTeams(r.Context(), principal.ActorID, r.PathValue("id"))
		if appErr != nil {
			writeAuthError(w, r, appErr, "")
			return
		}
		writeAuthSuccess(w, r, http.StatusOK, data, "")
	})
}

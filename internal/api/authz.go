package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/imleafz/containix/internal/authzadmin"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
)

// #59 团队/角色/环境授权/对象归属路由 id 与 operation_id。
const (
	RouteIDTeamsList    = "api.teams.list"
	OperationTeamsList  = "listTeams"
	RouteIDTeamsCreate  = "api.teams.create"
	OperationTeamCreate = "createTeam"
	RouteIDTeamsGet     = "api.teams.get"
	OperationTeamGet    = "getTeam"
	RouteIDTeamsUpdate  = "api.teams.update"
	OperationTeamUpdate = "updateTeam"
	RouteIDTeamsDelete  = "api.teams.delete"
	OperationTeamDelete = "deleteTeam"

	RouteIDTeamMembersCreate  = "api.teams.members.create"
	OperationTeamMemberCreate = "addTeamMember"
	RouteIDTeamMembersUpdate  = "api.teams.members.update"
	OperationTeamMemberUpdate = "updateTeamMember"
	RouteIDTeamMembersDelete  = "api.teams.members.delete"
	OperationTeamMemberDelete = "removeTeamMember"

	RouteIDRolesList    = "api.roles.list"
	OperationRolesList  = "listRoles"
	RouteIDRolesCreate  = "api.roles.create"
	OperationRoleCreate = "createRole"
	RouteIDRolesGet     = "api.roles.get"
	OperationRoleGet    = "getRole"
	RouteIDRolesUpdate  = "api.roles.update"
	OperationRoleUpdate = "updateRole"
	RouteIDRolesDelete  = "api.roles.delete"
	OperationRoleDelete = "deleteRole"

	RouteIDGrantsList    = "api.environments.grants.list"
	OperationGrantsList  = "listEnvironmentGrants"
	RouteIDGrantsCreate  = "api.environments.grants.create"
	OperationGrantCreate = "createEnvironmentGrant"
	RouteIDGrantsBatch   = "api.environments.grants.batch"
	OperationGrantsBatch = "batchEnvironmentGrants"
	RouteIDGrantsDelete  = "api.environments.grants.delete"
	OperationGrantDelete = "deleteEnvironmentGrant"

	RouteIDExceptionsList    = "api.environments.exceptions.list"
	OperationExceptionsList  = "listEnvironmentGrantExceptions"
	RouteIDExceptionsCreate  = "api.environments.exceptions.create"
	OperationExceptionCreate = "createEnvironmentGrantException"
	RouteIDExceptionsRevoke  = "api.environments.exceptions.revoke"
	OperationExceptionRevoke = "revokeEnvironmentGrantException"

	RouteIDEnvTagsGet   = "api.environments.tags.get"
	OperationEnvTagsGet = "listEnvironmentTags"
	RouteIDEnvTagsPut   = "api.environments.tags.put"
	OperationEnvTagsPut = "replaceEnvironmentTags"

	RouteIDObjectClaim         = "api.objects.claim"
	OperationObjectClaim       = "claimObject"
	RouteIDObjectSharesList    = "api.objects.shares.list"
	OperationObjectSharesList  = "listObjectShares"
	RouteIDObjectSharesCreate  = "api.objects.shares.create"
	OperationObjectShareCreate = "createObjectShare"
	RouteIDObjectSharesDelete  = "api.objects.shares.delete"
	OperationObjectShareDelete = "deleteObjectShare"
)

const authzAdminMaxBodyBytes int64 = 1 << 20

func authzRouteMeta(id, op, method, path string, auth httpx.MetaAuth, permission string, scope httpx.MetaScope,
	csrf httpx.MetaCSRF, auditTokens []string, concurrency httpx.MetaConcurrency) httpx.RouteMeta {
	return httpx.RouteMeta{
		ID:          id,
		OperationID: op,
		Method:      method,
		Path:        path,
		Surface:     httpx.MetaSurfaceAPI,
		Auth:        auth,
		Module:      "",
		Permission:  permission,
		Scope:       scope,
		CSRF:        csrf,
		Elevation:   httpx.MetaElevationNone,
		Audit:       auditTokens,
		RateLimit:   httpx.MetaRateLimitAPIDefault,
		Concurrency: concurrency,
		Idempotency: httpx.MetaIdempotencyNone,
	}
}

var (
	TeamsListRouteMeta = authzRouteMeta(RouteIDTeamsList, OperationTeamsList, http.MethodGet, "/api/v1/teams",
		httpx.MetaAuthSessionOrAPIKey, "team:list", httpx.MetaScopePlatform, httpx.MetaCSRFNone,
		[]string{httpx.AuditTokenDenial}, httpx.MetaConcurrencyNone)
	TeamsCreateRouteMeta = authzRouteMeta(RouteIDTeamsCreate, OperationTeamCreate, http.MethodPost, "/api/v1/teams",
		httpx.MetaAuthSessionOrAPIKey, "team:create", httpx.MetaScopePlatform, httpx.MetaCSRFRequired,
		[]string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}, httpx.MetaConcurrencyNone)
	TeamsGetRouteMeta = authzRouteMeta(RouteIDTeamsGet, OperationTeamGet, http.MethodGet, "/api/v1/teams/{id}",
		httpx.MetaAuthSessionOrAPIKey, "team:read", httpx.MetaScopeTeam, httpx.MetaCSRFNone,
		[]string{httpx.AuditTokenDenial}, httpx.MetaConcurrencyNone)
	TeamsUpdateRouteMeta = authzRouteMeta(RouteIDTeamsUpdate, OperationTeamUpdate, http.MethodPatch, "/api/v1/teams/{id}",
		httpx.MetaAuthSessionOrAPIKey, "team:update", httpx.MetaScopeTeam, httpx.MetaCSRFRequired,
		[]string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}, httpx.MetaConcurrencyETagOptional)
	TeamsDeleteRouteMeta = authzRouteMeta(RouteIDTeamsDelete, OperationTeamDelete, http.MethodDelete, "/api/v1/teams/{id}",
		httpx.MetaAuthSessionOrAPIKey, "team:delete", httpx.MetaScopeTeam, httpx.MetaCSRFRequired,
		[]string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}, httpx.MetaConcurrencyETagOptional)
	TeamMembersCreateRouteMeta = authzRouteMeta(RouteIDTeamMembersCreate, OperationTeamMemberCreate, http.MethodPost,
		"/api/v1/teams/{id}/members", httpx.MetaAuthSessionOrAPIKey, "membership:manage", httpx.MetaScopeTeam,
		httpx.MetaCSRFRequired, []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}, httpx.MetaConcurrencyNone)
	TeamMembersUpdateRouteMeta = authzRouteMeta(RouteIDTeamMembersUpdate, OperationTeamMemberUpdate, http.MethodPatch,
		"/api/v1/teams/{id}/members/{userId}", httpx.MetaAuthSessionOrAPIKey, "membership:manage", httpx.MetaScopeTeam,
		httpx.MetaCSRFRequired, []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}, httpx.MetaConcurrencyNone)
	TeamMembersDeleteRouteMeta = authzRouteMeta(RouteIDTeamMembersDelete, OperationTeamMemberDelete, http.MethodDelete,
		"/api/v1/teams/{id}/members/{userId}", httpx.MetaAuthSessionOrAPIKey, "membership:manage", httpx.MetaScopeTeam,
		httpx.MetaCSRFRequired, []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}, httpx.MetaConcurrencyNone)

	RolesListRouteMeta = authzRouteMeta(RouteIDRolesList, OperationRolesList, http.MethodGet, "/api/v1/roles",
		httpx.MetaAuthSessionOrAPIKey, "role:list", httpx.MetaScopeSelf, httpx.MetaCSRFNone,
		[]string{httpx.AuditTokenDenial}, httpx.MetaConcurrencyNone)
	RolesCreateRouteMeta = authzRouteMeta(RouteIDRolesCreate, OperationRoleCreate, http.MethodPost, "/api/v1/roles",
		httpx.MetaAuthSessionOrAPIKey, "membership:manage", httpx.MetaScopeSelf, httpx.MetaCSRFRequired,
		[]string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}, httpx.MetaConcurrencyNone)
	RolesGetRouteMeta = authzRouteMeta(RouteIDRolesGet, OperationRoleGet, http.MethodGet, "/api/v1/roles/{id}",
		httpx.MetaAuthSessionOrAPIKey, "role:list", httpx.MetaScopeSelf, httpx.MetaCSRFNone,
		[]string{httpx.AuditTokenDenial}, httpx.MetaConcurrencyNone)
	RolesUpdateRouteMeta = authzRouteMeta(RouteIDRolesUpdate, OperationRoleUpdate, http.MethodPatch, "/api/v1/roles/{id}",
		httpx.MetaAuthSessionOrAPIKey, "membership:manage", httpx.MetaScopeSelf, httpx.MetaCSRFRequired,
		[]string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}, httpx.MetaConcurrencyETagOptional)
	RolesDeleteRouteMeta = authzRouteMeta(RouteIDRolesDelete, OperationRoleDelete, http.MethodDelete, "/api/v1/roles/{id}",
		httpx.MetaAuthSessionOrAPIKey, "membership:manage", httpx.MetaScopeSelf, httpx.MetaCSRFRequired,
		[]string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}, httpx.MetaConcurrencyETagOptional)

	GrantsListRouteMeta = authzRouteMeta(RouteIDGrantsList, OperationGrantsList, http.MethodGet,
		"/api/v1/environments/{envId}/grants", httpx.MetaAuthSessionOrAPIKey, "environment:read",
		httpx.MetaScopeEnvironment, httpx.MetaCSRFNone, []string{httpx.AuditTokenDenial}, httpx.MetaConcurrencyNone)
	GrantsCreateRouteMeta = authzRouteMeta(RouteIDGrantsCreate, OperationGrantCreate, http.MethodPost,
		"/api/v1/environments/{envId}/grants", httpx.MetaAuthSessionOrAPIKey, "environment:manage",
		httpx.MetaScopeEnvironment, httpx.MetaCSRFRequired,
		[]string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}, httpx.MetaConcurrencyNone)
	GrantsBatchRouteMeta = authzRouteMeta(RouteIDGrantsBatch, OperationGrantsBatch, http.MethodPost,
		"/api/v1/environments/{envId}/grants/batch", httpx.MetaAuthSessionOrAPIKey, "environment:manage",
		httpx.MetaScopeEnvironment, httpx.MetaCSRFRequired,
		[]string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}, httpx.MetaConcurrencyNone)
	GrantsDeleteRouteMeta = authzRouteMeta(RouteIDGrantsDelete, OperationGrantDelete, http.MethodDelete,
		"/api/v1/environments/{envId}/grants/{grantId}", httpx.MetaAuthSessionOrAPIKey, "environment:manage",
		httpx.MetaScopeEnvironment, httpx.MetaCSRFRequired,
		[]string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}, httpx.MetaConcurrencyNone)

	ExceptionsListRouteMeta = authzRouteMeta(RouteIDExceptionsList, OperationExceptionsList, http.MethodGet,
		"/api/v1/environments/{envId}/exceptions", httpx.MetaAuthSessionOrAPIKey, "environment:read",
		httpx.MetaScopeEnvironment, httpx.MetaCSRFNone, []string{httpx.AuditTokenDenial}, httpx.MetaConcurrencyNone)
	ExceptionsCreateRouteMeta = authzRouteMeta(RouteIDExceptionsCreate, OperationExceptionCreate, http.MethodPost,
		"/api/v1/environments/{envId}/exceptions", httpx.MetaAuthSessionOrAPIKey, "environment:manage",
		httpx.MetaScopeEnvironment, httpx.MetaCSRFRequired,
		[]string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}, httpx.MetaConcurrencyNone)
	ExceptionsRevokeRouteMeta = authzRouteMeta(RouteIDExceptionsRevoke, OperationExceptionRevoke, http.MethodDelete,
		"/api/v1/environments/{envId}/exceptions/{id}", httpx.MetaAuthSessionOrAPIKey, "environment:manage",
		httpx.MetaScopeEnvironment, httpx.MetaCSRFRequired,
		[]string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}, httpx.MetaConcurrencyNone)

	EnvTagsGetRouteMeta = authzRouteMeta(RouteIDEnvTagsGet, OperationEnvTagsGet, http.MethodGet,
		"/api/v1/environments/{envId}/tags", httpx.MetaAuthSessionOrAPIKey, "environment:read",
		httpx.MetaScopeEnvironment, httpx.MetaCSRFNone, []string{httpx.AuditTokenDenial}, httpx.MetaConcurrencyNone)
	EnvTagsPutRouteMeta = authzRouteMeta(RouteIDEnvTagsPut, OperationEnvTagsPut, http.MethodPut,
		"/api/v1/environments/{envId}/tags", httpx.MetaAuthSessionOrAPIKey, "environment:update",
		httpx.MetaScopeEnvironment, httpx.MetaCSRFRequired,
		[]string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}, httpx.MetaConcurrencyETagRequired)

	ObjectClaimRouteMeta = authzRouteMeta(RouteIDObjectClaim, OperationObjectClaim, http.MethodPost,
		"/api/v1/docker/{envId}/objects/{kind}/{objectId}/claim", httpx.MetaAuthSessionOrAPIKey,
		"environment:claim", httpx.MetaScopeObject, httpx.MetaCSRFRequired,
		[]string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}, httpx.MetaConcurrencyNone)
	// 对象共享仅注册六类规范字面量路径（container/image/volume/network/config/secret），
	// 每类 RouteMeta.Permission 精确声明对应 <kind>:share；不再注册通用 {kind} 路径，
	// 避免固定 container:share 元数据与 service 按 kind 动态授权不一致或造成状态码 oracle。
)

type objectShareKindSpec struct {
	Kind      string
	Operation string // 首字母大写用于 operation_id 后缀
}

var objectShareKinds = []objectShareKindSpec{
	{Kind: "container", Operation: "Container"},
	{Kind: "image", Operation: "Image"},
	{Kind: "volume", Operation: "Volume"},
	{Kind: "network", Operation: "Network"},
	{Kind: "config", Operation: "Config"},
	{Kind: "secret", Operation: "Secret"},
}

func objectShareLiteralMetas() []httpx.RouteMeta {
	metas := make([]httpx.RouteMeta, 0, len(objectShareKinds)*3)
	for _, spec := range objectShareKinds {
		permission := spec.Kind + ":share"
		metas = append(metas,
			authzRouteMeta(RouteIDObjectSharesList+"."+spec.Kind, OperationObjectSharesList+spec.Operation,
				http.MethodGet, "/api/v1/docker/{envId}/objects/"+spec.Kind+"/{objectId}/shares",
				httpx.MetaAuthSessionOrAPIKey, permission, httpx.MetaScopeObject, httpx.MetaCSRFNone,
				[]string{httpx.AuditTokenDenial}, httpx.MetaConcurrencyNone),
			authzRouteMeta(RouteIDObjectSharesCreate+"."+spec.Kind, OperationObjectShareCreate+spec.Operation,
				http.MethodPost, "/api/v1/docker/{envId}/objects/"+spec.Kind+"/{objectId}/shares",
				httpx.MetaAuthSessionOrAPIKey, permission, httpx.MetaScopeObject, httpx.MetaCSRFRequired,
				[]string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}, httpx.MetaConcurrencyNone),
			authzRouteMeta(RouteIDObjectSharesDelete+"."+spec.Kind, OperationObjectShareDelete+spec.Operation,
				http.MethodDelete, "/api/v1/docker/{envId}/objects/"+spec.Kind+"/{objectId}/shares/{shareId}",
				httpx.MetaAuthSessionOrAPIKey, permission, httpx.MetaScopeObject, httpx.MetaCSRFRequired,
				[]string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}, httpx.MetaConcurrencyNone),
		)
	}
	return metas
}

func withObjectKindPath(kind string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.SetPathValue("kind", kind)
		next.ServeHTTP(w, r)
	})
}

func registerAuthzAdminRoutes(reg *httpx.Registry, svc *authzadmin.Service) error {
	routes := []struct {
		meta    httpx.RouteMeta
		handler http.Handler
	}{
		{TeamsListRouteMeta, teamsListHandler(svc)},
		{TeamsCreateRouteMeta, teamsCreateHandler(svc)},
		{TeamsGetRouteMeta, teamsGetHandler(svc)},
		{TeamsUpdateRouteMeta, teamsUpdateHandler(svc)},
		{TeamsDeleteRouteMeta, teamsDeleteHandler(svc)},
		{TeamMembersCreateRouteMeta, teamMembersCreateHandler(svc)},
		{TeamMembersUpdateRouteMeta, teamMembersUpdateHandler(svc)},
		{TeamMembersDeleteRouteMeta, teamMembersDeleteHandler(svc)},
		{RolesListRouteMeta, rolesListHandler(svc)},
		{RolesCreateRouteMeta, rolesCreateHandler(svc)},
		{RolesGetRouteMeta, rolesGetHandler(svc)},
		{RolesUpdateRouteMeta, rolesUpdateHandler(svc)},
		{RolesDeleteRouteMeta, rolesDeleteHandler(svc)},
		{GrantsListRouteMeta, grantsListHandler(svc)},
		{GrantsCreateRouteMeta, grantsCreateHandler(svc)},
		{GrantsBatchRouteMeta, grantsBatchHandler(svc)},
		{GrantsDeleteRouteMeta, grantsDeleteHandler(svc)},
		{ExceptionsListRouteMeta, exceptionsListHandler(svc)},
		{ExceptionsCreateRouteMeta, exceptionsCreateHandler(svc)},
		{ExceptionsRevokeRouteMeta, exceptionsRevokeHandler(svc)},
		{EnvTagsGetRouteMeta, envTagsGetHandler(svc)},
		{EnvTagsPutRouteMeta, envTagsPutHandler(svc)},
		{ObjectClaimRouteMeta, objectClaimHandler(svc)},
	}
	for _, rt := range routes {
		if err := reg.Register(rt.meta, rt.handler); err != nil {
			return err
		}
	}
	literalHandlers := map[string]http.Handler{
		"list":   objectSharesListHandler(svc),
		"create": objectSharesCreateHandler(svc),
		"delete": objectSharesDeleteHandler(svc),
	}
	for _, meta := range objectShareLiteralMetas() {
		kind := ""
		for _, spec := range objectShareKinds {
			if strings.HasPrefix(meta.ID, RouteIDObjectSharesList+"."+spec.Kind) ||
				strings.HasPrefix(meta.ID, RouteIDObjectSharesCreate+"."+spec.Kind) ||
				strings.HasPrefix(meta.ID, RouteIDObjectSharesDelete+"."+spec.Kind) {
				kind = spec.Kind
				break
			}
		}
		var next http.Handler
		switch {
		case strings.HasPrefix(meta.ID, RouteIDObjectSharesList+"."):
			next = literalHandlers["list"]
		case strings.HasPrefix(meta.ID, RouteIDObjectSharesCreate+"."):
			next = literalHandlers["create"]
		default:
			next = literalHandlers["delete"]
		}
		if err := reg.Register(meta, withObjectKindPath(kind, next)); err != nil {
			return err
		}
	}
	return nil
}

// ---- 通用请求解析/响应辅助 ----

func requireAuthzPrincipal(w http.ResponseWriter, r *http.Request) (httpx.Principal, bool) {
	principal, ok := httpx.PrincipalFromContext(r.Context())
	if !ok || !principal.Authenticated() {
		httpx.WriteError(w, r, core.New(core.CodeUnauthenticated), httpx.RequestID(r.Context()))
		return httpx.Principal{}, false
	}
	return principal, true
}

func writeAuthzServiceError(w http.ResponseWriter, r *http.Request, appErr *core.Error) {
	if appErr == nil {
		appErr = core.New(core.CodeInternalError)
	}
	httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
}

func writeAuthzSuccess(w http.ResponseWriter, r *http.Request, status int, data any, location, etag string) {
	if etag != "" {
		w.Header().Set("ETag", etag)
	}
	writeAuthSuccess(w, r, status, data, location)
}

func writeAuthzNoContent(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", core.CacheControlNoStore)
	w.WriteHeader(http.StatusNoContent)
}

func parseSingleQueryValues(r *http.Request, allowed map[string]bool) (map[string]string, *core.Error) {
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, core.ValidationError(core.FieldError{
			Field: "query", Code: core.FieldInvalidFormat, Message: "invalid query string",
		})
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var fields []core.FieldError
	out := make(map[string]string, len(values))
	for _, key := range keys {
		if !allowed[key] {
			fields = append(fields, core.FieldError{
				Field: key, Code: core.FieldUnknownParameter, Message: "unknown query parameter",
			})
			continue
		}
		if len(values[key]) != 1 {
			fields = append(fields, core.FieldError{
				Field: key, Code: core.FieldDuplicate, Message: "query parameter must appear once",
			})
			continue
		}
		out[key] = values[key][0]
	}
	if len(fields) > 0 {
		return nil, core.ValidationError(fields...)
	}
	return out, nil
}

func parseAuthzPagination(r *http.Request, extra map[string]string) (limit, offset int, appErr *core.Error) {
	allowed := map[string]bool{"limit": true, "offset": true}
	for key := range extra {
		allowed[key] = true
	}
	values, appErr := parseSingleQueryValues(r, allowed)
	if appErr != nil {
		return 0, 0, appErr
	}
	page, pageErrs := core.ParseOffsetPage(values["limit"], values["offset"])
	if len(pageErrs) > 0 {
		return 0, 0, core.ValidationError(pageErrs...)
	}
	return page.Limit, page.Offset, nil
}

func parseIfMatchHeader(r *http.Request, required bool) (*string, *core.Error) {
	value, present, ok := authzadmin.ParseIfMatch(r.Header.Values("If-Match"))
	if required && !present {
		return nil, core.New(core.CodePreconditionRequired)
	}
	if present && !ok {
		return nil, core.New(core.CodePreconditionFailed)
	}
	if !present {
		return nil, nil
	}
	return &value, nil
}

func decodeAuthzJSON(w http.ResponseWriter, r *http.Request, dst any, maxBytes int64) *core.Error {
	contentType := r.Header.Get("Content-Type")
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil || !strings.EqualFold(mediaType, "application/json") {
		return core.New(core.CodeUnsupportedMediaType)
	}
	body, appErr := readAuthzBody(w, r, maxBytes)
	if appErr != nil {
		return appErr
	}
	return decodeAuthzBytes(body, dst)
}

func readAuthzBody(w http.ResponseWriter, r *http.Request, maxBytes int64) ([]byte, *core.Error) {
	if r.Body == nil {
		return nil, core.New(core.CodeInvalidRequest)
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBytes))
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return nil, core.New(core.CodePayloadTooLarge, core.WithData(core.MaxBytesData{MaxBytes: maxBytes}))
		}
		return nil, core.New(core.CodeInvalidRequest)
	}
	return data, nil
}

func decodeAuthzBytes(body []byte, dst any) *core.Error {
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
		appErr := authJSONDecodeError(err)
		if appErr.Code == core.CodePayloadTooLarge {
			return core.New(core.CodePayloadTooLarge, core.WithData(core.MaxBytesData{MaxBytes: authzAdminMaxBodyBytes}))
		}
		return appErr
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return core.New(core.CodeInvalidRequest)
	}
	return nil
}

// decodeOptionalAuthzJSON 用于可省略请求体的动作端点（如对象认领）：空体返回 nil；
// 非空体必须是严格 JSON 对象且声明 application/json。
func decodeOptionalAuthzJSON(w http.ResponseWriter, r *http.Request, dst any, maxBytes int64) *core.Error {
	body, appErr := readAuthzBody(w, r, maxBytes)
	if appErr != nil {
		return appErr
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		if strings.TrimSpace(r.Header.Get("Content-Type")) != "" {
			mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil || !strings.EqualFold(mediaType, "application/json") {
				return core.New(core.CodeUnsupportedMediaType)
			}
		}
		return nil
	}
	contentType := r.Header.Get("Content-Type")
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil || !strings.EqualFold(mediaType, "application/json") {
		return core.New(core.CodeUnsupportedMediaType)
	}
	return decodeAuthzBytes(trimmed, dst)
}

func parseOptionalStringSliceRaw(raw json.RawMessage, field string) (*[]string, *core.FieldError) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, nil
	}
	if bytes.Equal(trimmed, []byte("null")) {
		return nil, &core.FieldError{Field: field, Code: core.FieldInvalidType, Message: "field has invalid type"}
	}
	var values []string
	if err := json.Unmarshal(trimmed, &values); err != nil {
		return nil, &core.FieldError{Field: field, Code: core.FieldInvalidType, Message: "field has invalid type"}
	}
	if values == nil {
		values = []string{}
	}
	return &values, nil
}

// ---- 团队与成员 ----

type teamCreateRequest struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

type teamUpdateRequest struct {
	Name        json.RawMessage `json:"name"`
	Description json.RawMessage `json:"description"`
}

type teamMemberAddRequest struct {
	UserID  string          `json:"user_id"`
	Role    string          `json:"role"`
	RoleIDs json.RawMessage `json:"role_ids"`
}

type teamMemberUpdateRequest struct {
	Role    json.RawMessage `json:"role"`
	RoleIDs json.RawMessage `json:"role_ids"`
}

func teamsListHandler(svc *authzadmin.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, ok := requireAuthzPrincipal(w, r)
		if !ok {
			return
		}
		if svc == nil {
			writeAuthzServiceError(w, r, core.New(core.CodeServiceUnavailable))
			return
		}
		limit, offset, appErr := parseAuthzPagination(r, nil)
		if appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		data, appErr := svc.ListTeams(r.Context(), principal, limit, offset)
		if appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		writeAuthzSuccess(w, r, http.StatusOK, data, "", "")
	})
}

func teamsCreateHandler(svc *authzadmin.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, ok := requireAuthzPrincipal(w, r)
		if !ok {
			return
		}
		if _, appErr := parseSingleQueryValues(r, nil); appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		if svc == nil {
			writeAuthzServiceError(w, r, core.New(core.CodeServiceUnavailable))
			return
		}
		var req teamCreateRequest
		if appErr := decodeAuthzJSON(w, r, &req, authzAdminMaxBodyBytes); appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		detail, appErr := svc.CreateTeam(r.Context(), principal, authzadmin.CreateTeamInput{
			Name: req.Name, Description: req.Description,
		})
		if appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		writeAuthzSuccess(w, r, http.StatusCreated, detail, "/api/v1/teams/"+detail.ID, authzadmin.TeamDetailETag(detail))
	})
}

func teamsGetHandler(svc *authzadmin.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, ok := requireAuthzPrincipal(w, r)
		if !ok {
			return
		}
		if _, appErr := parseSingleQueryValues(r, nil); appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		if svc == nil {
			writeAuthzServiceError(w, r, core.New(core.CodeServiceUnavailable))
			return
		}
		detail, etag, appErr := svc.GetTeam(r.Context(), principal, r.PathValue("id"))
		if appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		writeAuthzSuccess(w, r, http.StatusOK, detail, "", etag)
	})
}

func teamsUpdateHandler(svc *authzadmin.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, ok := requireAuthzPrincipal(w, r)
		if !ok {
			return
		}
		if _, appErr := parseSingleQueryValues(r, nil); appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		if svc == nil {
			writeAuthzServiceError(w, r, core.New(core.CodeServiceUnavailable))
			return
		}
		var req teamUpdateRequest
		if appErr := decodeAuthzJSON(w, r, &req, authzAdminMaxBodyBytes); appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		name, nameErr := parseOptionalStringRaw(req.Name, "name")
		desc, descErr := parseOptionalStringRaw(req.Description, "description")
		var fields []core.FieldError
		if nameErr != nil {
			fields = append(fields, *nameErr)
		}
		if descErr != nil {
			fields = append(fields, *descErr)
		}
		if len(fields) > 0 {
			writeAuthzServiceError(w, r, core.ValidationError(fields...))
			return
		}
		ifMatch, appErr := parseIfMatchHeader(r, false)
		if appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		detail, etag, appErr := svc.UpdateTeam(r.Context(), principal, r.PathValue("id"), authzadmin.UpdateTeamInput{
			Name: name, Description: desc, IfMatch: ifMatch,
		})
		if appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		writeAuthzSuccess(w, r, http.StatusOK, detail, "", etag)
	})
}

func teamsDeleteHandler(svc *authzadmin.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, ok := requireAuthzPrincipal(w, r)
		if !ok {
			return
		}
		if _, appErr := parseSingleQueryValues(r, nil); appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		if svc == nil {
			writeAuthzServiceError(w, r, core.New(core.CodeServiceUnavailable))
			return
		}
		ifMatch, appErr := parseIfMatchHeader(r, false)
		if appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		if appErr := svc.DeleteTeam(r.Context(), principal, r.PathValue("id"), ifMatch); appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		writeAuthzNoContent(w)
	})
}

func teamMembersCreateHandler(svc *authzadmin.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, ok := requireAuthzPrincipal(w, r)
		if !ok {
			return
		}
		if _, appErr := parseSingleQueryValues(r, nil); appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		if svc == nil {
			writeAuthzServiceError(w, r, core.New(core.CodeServiceUnavailable))
			return
		}
		var req teamMemberAddRequest
		if appErr := decodeAuthzJSON(w, r, &req, authzAdminMaxBodyBytes); appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		roleIDs, roleErr := parseOptionalStringSliceRaw(req.RoleIDs, "role_ids")
		if roleErr != nil {
			writeAuthzServiceError(w, r, core.ValidationError(*roleErr))
			return
		}
		teamID := r.PathValue("id")
		member, appErr := svc.AddTeamMember(r.Context(), principal, teamID, authzadmin.AddTeamMemberInput{
			UserID: req.UserID, Role: req.Role, RoleIDs: roleIDs,
		})
		if appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		location := "/api/v1/teams/" + teamID + "/members/" + member.UserID
		writeAuthzSuccess(w, r, http.StatusCreated, member, location, "")
	})
}

func teamMembersUpdateHandler(svc *authzadmin.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, ok := requireAuthzPrincipal(w, r)
		if !ok {
			return
		}
		if _, appErr := parseSingleQueryValues(r, nil); appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		if svc == nil {
			writeAuthzServiceError(w, r, core.New(core.CodeServiceUnavailable))
			return
		}
		var req teamMemberUpdateRequest
		if appErr := decodeAuthzJSON(w, r, &req, authzAdminMaxBodyBytes); appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		role, roleErr := parseOptionalStringRaw(req.Role, "role")
		roleIDs, roleIDsErr := parseOptionalStringSliceRaw(req.RoleIDs, "role_ids")
		var fields []core.FieldError
		if roleErr != nil {
			fields = append(fields, *roleErr)
		}
		if roleIDsErr != nil {
			fields = append(fields, *roleIDsErr)
		}
		if len(fields) > 0 {
			writeAuthzServiceError(w, r, core.ValidationError(fields...))
			return
		}
		member, appErr := svc.UpdateTeamMember(r.Context(), principal, r.PathValue("id"), r.PathValue("userId"), authzadmin.UpdateTeamMemberInput{
			Role: role, RoleIDs: roleIDs,
		})
		if appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		writeAuthzSuccess(w, r, http.StatusOK, member, "", "")
	})
}

func teamMembersDeleteHandler(svc *authzadmin.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, ok := requireAuthzPrincipal(w, r)
		if !ok {
			return
		}
		if _, appErr := parseSingleQueryValues(r, nil); appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		if svc == nil {
			writeAuthzServiceError(w, r, core.New(core.CodeServiceUnavailable))
			return
		}
		if appErr := svc.RemoveTeamMember(r.Context(), principal, r.PathValue("id"), r.PathValue("userId")); appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		writeAuthzNoContent(w)
	})
}

// ---- 角色 ----

type roleCreateRequest struct {
	TeamID      *string   `json:"team_id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Permissions *[]string `json:"permissions"`
}

type roleUpdateRequest struct {
	Name        json.RawMessage `json:"name"`
	Description json.RawMessage `json:"description"`
	Permissions json.RawMessage `json:"permissions"`
}

func rolesListHandler(svc *authzadmin.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, ok := requireAuthzPrincipal(w, r)
		if !ok {
			return
		}
		if svc == nil {
			writeAuthzServiceError(w, r, core.New(core.CodeServiceUnavailable))
			return
		}
		values, queryErr := parseSingleQueryValues(r, map[string]bool{
			"limit": true, "offset": true, "team_id": true,
		})
		if queryErr != nil {
			writeAuthzServiceError(w, r, queryErr)
			return
		}
		page, pageErrs := core.ParseOffsetPage(values["limit"], values["offset"])
		if len(pageErrs) > 0 {
			writeAuthzServiceError(w, r, core.ValidationError(pageErrs...))
			return
		}
		limit, offset := page.Limit, page.Offset
		var teamID *string
		if raw, exists := values["team_id"]; exists {
			if raw == "" {
				writeAuthzServiceError(w, r, core.ValidationError(core.FieldError{
					Field: "team_id", Code: core.FieldInvalidFormat, Message: "must not be empty",
				}))
				return
			}
			teamID = &raw
		}
		data, appErr := svc.ListRoles(r.Context(), principal, teamID, limit, offset)
		if appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		writeAuthzSuccess(w, r, http.StatusOK, data, "", "")
	})
}

func rolesCreateHandler(svc *authzadmin.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, ok := requireAuthzPrincipal(w, r)
		if !ok {
			return
		}
		if _, appErr := parseSingleQueryValues(r, nil); appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		if svc == nil {
			writeAuthzServiceError(w, r, core.New(core.CodeServiceUnavailable))
			return
		}
		var req roleCreateRequest
		if appErr := decodeAuthzJSON(w, r, &req, authzAdminMaxBodyBytes); appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		if req.Permissions == nil {
			writeAuthzServiceError(w, r, core.ValidationError(core.FieldError{
				Field: "permissions", Code: core.FieldRequired, Message: "is required",
			}))
			return
		}
		role, appErr := svc.CreateRole(r.Context(), principal, authzadmin.CreateRoleInput{
			TeamID: req.TeamID, Name: req.Name, Description: req.Description, Permissions: *req.Permissions,
		})
		if appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		writeAuthzSuccess(w, r, http.StatusCreated, role, "/api/v1/roles/"+role.ID, authzadmin.RoleETag(role))
	})
}

func rolesGetHandler(svc *authzadmin.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, ok := requireAuthzPrincipal(w, r)
		if !ok {
			return
		}
		if _, appErr := parseSingleQueryValues(r, nil); appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		if svc == nil {
			writeAuthzServiceError(w, r, core.New(core.CodeServiceUnavailable))
			return
		}
		role, etag, appErr := svc.GetRole(r.Context(), principal, r.PathValue("id"))
		if appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		writeAuthzSuccess(w, r, http.StatusOK, role, "", etag)
	})
}

func rolesUpdateHandler(svc *authzadmin.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, ok := requireAuthzPrincipal(w, r)
		if !ok {
			return
		}
		if _, appErr := parseSingleQueryValues(r, nil); appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		if svc == nil {
			writeAuthzServiceError(w, r, core.New(core.CodeServiceUnavailable))
			return
		}
		var req roleUpdateRequest
		if appErr := decodeAuthzJSON(w, r, &req, authzAdminMaxBodyBytes); appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		name, nameErr := parseOptionalStringRaw(req.Name, "name")
		desc, descErr := parseOptionalStringRaw(req.Description, "description")
		perms, permsErr := parseOptionalStringSliceRaw(req.Permissions, "permissions")
		var fields []core.FieldError
		if nameErr != nil {
			fields = append(fields, *nameErr)
		}
		if descErr != nil {
			fields = append(fields, *descErr)
		}
		if permsErr != nil {
			fields = append(fields, *permsErr)
		}
		if len(fields) > 0 {
			writeAuthzServiceError(w, r, core.ValidationError(fields...))
			return
		}
		ifMatch, appErr := parseIfMatchHeader(r, false)
		if appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		role, etag, appErr := svc.UpdateRole(r.Context(), principal, r.PathValue("id"), authzadmin.UpdateRoleInput{
			Name: name, Description: desc, Permissions: perms, IfMatch: ifMatch,
		})
		if appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		writeAuthzSuccess(w, r, http.StatusOK, role, "", etag)
	})
}

func rolesDeleteHandler(svc *authzadmin.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, ok := requireAuthzPrincipal(w, r)
		if !ok {
			return
		}
		if _, appErr := parseSingleQueryValues(r, nil); appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		if svc == nil {
			writeAuthzServiceError(w, r, core.New(core.CodeServiceUnavailable))
			return
		}
		ifMatch, appErr := parseIfMatchHeader(r, false)
		if appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		if appErr := svc.DeleteRole(r.Context(), principal, r.PathValue("id"), ifMatch); appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		writeAuthzNoContent(w)
	})
}

// ---- 环境授权/例外/标签 ----

type grantCreateRequest struct {
	SubjectType string `json:"subject_type"`
	SubjectID   string `json:"subject_id"`
	Permission  string `json:"permission"`
}

type grantBatchRequest struct {
	Tags        []string `json:"tags"`
	Tag         string   `json:"tag"`
	SubjectType string   `json:"subject_type"`
	SubjectID   string   `json:"subject_id"`
	Permission  string   `json:"permission"`
	Action      string   `json:"action"`
}

type exceptionCreateRequest struct {
	SubjectType string `json:"subject_type"`
	SubjectID   string `json:"subject_id"`
	Permission  string `json:"permission"`
	Reason      string `json:"reason"`
	ExpiresAt   string `json:"expires_at"`
}

type tagsPutRequest struct {
	Tags *[]string `json:"tags"`
}

func grantsListHandler(svc *authzadmin.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, ok := requireAuthzPrincipal(w, r)
		if !ok {
			return
		}
		if svc == nil {
			writeAuthzServiceError(w, r, core.New(core.CodeServiceUnavailable))
			return
		}
		limit, offset, appErr := parseAuthzPagination(r, nil)
		if appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		data, appErr := svc.ListGrants(r.Context(), principal, r.PathValue("envId"), limit, offset)
		if appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		writeAuthzSuccess(w, r, http.StatusOK, data, "", "")
	})
}

func grantsCreateHandler(svc *authzadmin.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, ok := requireAuthzPrincipal(w, r)
		if !ok {
			return
		}
		if _, appErr := parseSingleQueryValues(r, nil); appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		if svc == nil {
			writeAuthzServiceError(w, r, core.New(core.CodeServiceUnavailable))
			return
		}
		var req grantCreateRequest
		if appErr := decodeAuthzJSON(w, r, &req, authzAdminMaxBodyBytes); appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		envID := r.PathValue("envId")
		grant, appErr := svc.CreateGrant(r.Context(), principal, envID, authzadmin.CreateGrantInput{
			SubjectType: req.SubjectType, SubjectID: req.SubjectID, Permission: req.Permission,
		})
		if appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		writeAuthzSuccess(w, r, http.StatusCreated, grant, "/api/v1/environments/"+envID+"/grants/"+grant.ID, "")
	})
}

func grantsBatchHandler(svc *authzadmin.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, ok := requireAuthzPrincipal(w, r)
		if !ok {
			return
		}
		if _, appErr := parseSingleQueryValues(r, nil); appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		if svc == nil {
			writeAuthzServiceError(w, r, core.New(core.CodeServiceUnavailable))
			return
		}
		var req grantBatchRequest
		if appErr := decodeAuthzJSON(w, r, &req, authzAdminMaxBodyBytes); appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		data, appErr := svc.BatchGrants(r.Context(), principal, r.PathValue("envId"), authzadmin.BatchGrantsInput{
			Tags: req.Tags, Tag: req.Tag, SubjectType: req.SubjectType, SubjectID: req.SubjectID,
			Permission: req.Permission, Action: req.Action,
		})
		if appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		writeAuthzSuccess(w, r, http.StatusOK, data, "", "")
	})
}

func grantsDeleteHandler(svc *authzadmin.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, ok := requireAuthzPrincipal(w, r)
		if !ok {
			return
		}
		if _, appErr := parseSingleQueryValues(r, nil); appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		if svc == nil {
			writeAuthzServiceError(w, r, core.New(core.CodeServiceUnavailable))
			return
		}
		if appErr := svc.DeleteGrant(r.Context(), principal, r.PathValue("envId"), r.PathValue("grantId")); appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		writeAuthzNoContent(w)
	})
}

func exceptionsListHandler(svc *authzadmin.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, ok := requireAuthzPrincipal(w, r)
		if !ok {
			return
		}
		if svc == nil {
			writeAuthzServiceError(w, r, core.New(core.CodeServiceUnavailable))
			return
		}
		limit, offset, appErr := parseAuthzPagination(r, nil)
		if appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		data, appErr := svc.ListExceptions(r.Context(), principal, r.PathValue("envId"), limit, offset)
		if appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		writeAuthzSuccess(w, r, http.StatusOK, data, "", "")
	})
}

func exceptionsCreateHandler(svc *authzadmin.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, ok := requireAuthzPrincipal(w, r)
		if !ok {
			return
		}
		if _, appErr := parseSingleQueryValues(r, nil); appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		if svc == nil {
			writeAuthzServiceError(w, r, core.New(core.CodeServiceUnavailable))
			return
		}
		var req exceptionCreateRequest
		if appErr := decodeAuthzJSON(w, r, &req, authzAdminMaxBodyBytes); appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		var expiresAt core.Millis
		if strings.TrimSpace(req.ExpiresAt) != "" {
			parsed, err := core.ParseRFC3339Millis(req.ExpiresAt)
			if err != nil {
				writeAuthzServiceError(w, r, core.ValidationError(core.FieldError{
					Field: "expires_at", Code: core.FieldInvalidFormat, Message: "must be RFC 3339 UTC milliseconds",
				}))
				return
			}
			expiresAt = parsed
		}
		envID := r.PathValue("envId")
		exc, appErr := svc.CreateException(r.Context(), principal, envID, authzadmin.CreateExceptionInput{
			SubjectType: req.SubjectType, SubjectID: req.SubjectID, Permission: req.Permission,
			Reason: req.Reason, ExpiresAt: expiresAt,
		})
		if appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		writeAuthzSuccess(w, r, http.StatusCreated, exc, "/api/v1/environments/"+envID+"/exceptions/"+exc.ID, "")
	})
}

func exceptionsRevokeHandler(svc *authzadmin.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, ok := requireAuthzPrincipal(w, r)
		if !ok {
			return
		}
		if _, appErr := parseSingleQueryValues(r, nil); appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		if svc == nil {
			writeAuthzServiceError(w, r, core.New(core.CodeServiceUnavailable))
			return
		}
		if appErr := svc.RevokeException(r.Context(), principal, r.PathValue("envId"), r.PathValue("id")); appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		writeAuthzNoContent(w)
	})
}

func envTagsGetHandler(svc *authzadmin.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, ok := requireAuthzPrincipal(w, r)
		if !ok {
			return
		}
		if _, appErr := parseSingleQueryValues(r, nil); appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		if svc == nil {
			writeAuthzServiceError(w, r, core.New(core.CodeServiceUnavailable))
			return
		}
		data, etag, appErr := svc.GetTags(r.Context(), principal, r.PathValue("envId"))
		if appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		writeAuthzSuccess(w, r, http.StatusOK, data, "", etag)
	})
}

func envTagsPutHandler(svc *authzadmin.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, ok := requireAuthzPrincipal(w, r)
		if !ok {
			return
		}
		if _, appErr := parseSingleQueryValues(r, nil); appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		if svc == nil {
			writeAuthzServiceError(w, r, core.New(core.CodeServiceUnavailable))
			return
		}
		var req tagsPutRequest
		if appErr := decodeAuthzJSON(w, r, &req, authzAdminMaxBodyBytes); appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		if req.Tags == nil {
			writeAuthzServiceError(w, r, core.ValidationError(core.FieldError{
				Field: "tags", Code: core.FieldRequired, Message: "is required",
			}))
			return
		}
		ifMatch, appErr := parseIfMatchHeader(r, true)
		if appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		data, etag, appErr := svc.PutTags(r.Context(), principal, r.PathValue("envId"), authzadmin.PutTagsInput{
			Tags: *req.Tags, IfMatch: ifMatch,
		})
		if appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		writeAuthzSuccess(w, r, http.StatusOK, data, "", etag)
	})
}

// ---- 对象归属/共享 ----

type objectClaimRequest struct {
	OwnerType *string `json:"owner_type"`
	OwnerID   *string `json:"owner_id"`
}

type objectShareCreateRequest struct {
	GranteeType string `json:"grantee_type"`
	GranteeID   string `json:"grantee_id"`
	Permission  string `json:"permission"`
}

func objectClaimHandler(svc *authzadmin.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, ok := requireAuthzPrincipal(w, r)
		if !ok {
			return
		}
		if _, appErr := parseSingleQueryValues(r, nil); appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		if svc == nil {
			writeAuthzServiceError(w, r, core.New(core.CodeServiceUnavailable))
			return
		}
		var req objectClaimRequest
		if appErr := decodeOptionalAuthzJSON(w, r, &req, authzAdminMaxBodyBytes); appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		ownership, appErr := svc.ClaimObject(r.Context(), principal, r.PathValue("envId"),
			r.PathValue("kind"), r.PathValue("objectId"), authzadmin.ClaimObjectInput{
				OwnerType: req.OwnerType, OwnerID: req.OwnerID,
			})
		if appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		writeAuthzSuccess(w, r, http.StatusOK, ownership, "", "")
	})
}

func objectSharesListHandler(svc *authzadmin.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, ok := requireAuthzPrincipal(w, r)
		if !ok {
			return
		}
		if svc == nil {
			writeAuthzServiceError(w, r, core.New(core.CodeServiceUnavailable))
			return
		}
		limit, offset, appErr := parseAuthzPagination(r, nil)
		if appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		data, appErr := svc.ListObjectShares(r.Context(), principal, r.PathValue("envId"),
			r.PathValue("kind"), r.PathValue("objectId"), limit, offset)
		if appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		writeAuthzSuccess(w, r, http.StatusOK, data, "", "")
	})
}

func objectSharesCreateHandler(svc *authzadmin.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, ok := requireAuthzPrincipal(w, r)
		if !ok {
			return
		}
		if _, appErr := parseSingleQueryValues(r, nil); appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		if svc == nil {
			writeAuthzServiceError(w, r, core.New(core.CodeServiceUnavailable))
			return
		}
		var req objectShareCreateRequest
		if appErr := decodeAuthzJSON(w, r, &req, authzAdminMaxBodyBytes); appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		envID, kind, objectID := r.PathValue("envId"), r.PathValue("kind"), r.PathValue("objectId")
		share, appErr := svc.CreateObjectShare(r.Context(), principal, envID, kind, objectID, authzadmin.CreateShareInput{
			GranteeType: req.GranteeType, GranteeID: req.GranteeID, Permission: req.Permission,
		})
		if appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		location := "/api/v1/docker/" + envID + "/objects/" + kind + "/" + objectID + "/shares/" + share.ID
		writeAuthzSuccess(w, r, http.StatusCreated, share, location, "")
	})
}

func objectSharesDeleteHandler(svc *authzadmin.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, ok := requireAuthzPrincipal(w, r)
		if !ok {
			return
		}
		if _, appErr := parseSingleQueryValues(r, nil); appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		if svc == nil {
			writeAuthzServiceError(w, r, core.New(core.CodeServiceUnavailable))
			return
		}
		if appErr := svc.DeleteObjectShare(r.Context(), principal, r.PathValue("envId"),
			r.PathValue("kind"), r.PathValue("objectId"), r.PathValue("shareId")); appErr != nil {
			writeAuthzServiceError(w, r, appErr)
			return
		}
		writeAuthzNoContent(w)
	})
}

package web

import (
	"context"
	"errors"
	"mime"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/imleafz/containix/internal/api"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/i18n"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/ui/htmxresp"
	"github.com/imleafz/containix/internal/ui/layout"
	"github.com/imleafz/containix/internal/ui/page"
	"github.com/imleafz/containix/internal/ui/primitive"
)

// 管理后台用户列表与详情页面/动作路由 id（不进入公开 OpenAPI，全部经 RouteMeta.Validate 注册校验）。
const (
	RouteIDAdminUsersList       = "page.admin.users.list"
	RouteIDAdminUsersCreate     = "page.admin.users.create"
	RouteIDAdminUsersDetail     = "page.admin.users.detail"
	RouteIDAdminUsersEdit       = "page.admin.users.edit"
	RouteIDAdminUsersEnable     = "page.admin.users.enable"
	RouteIDAdminUsersDisable    = "page.admin.users.disable"
	RouteIDAdminUsersPassReset  = "page.admin.users.password.reset"
	RouteIDAdminUsersRoleAssign = "page.admin.users.roles.assign"
	RouteIDAdminUsersRoleRevoke = "page.admin.users.roles.revoke"
	RouteIDAdminUsersTOTPRevoke = "page.admin.users.totp.revoke"
	RouteIDAdminUsersDelete     = "page.admin.users.delete"

	adminUsersFormMaxBytes int64 = 64 << 10
)

func adminUsersPageGetMeta(id, path, permission string) httpx.RouteMeta {
	return httpx.RouteMeta{
		ID: id, Method: http.MethodGet, Path: path,
		Surface: httpx.MetaSurfacePage, Auth: httpx.MetaAuthSession,
		Module: "", Permission: permission, Scope: httpx.MetaScopePlatform,
		CSRF: httpx.MetaCSRFNone, Elevation: httpx.MetaElevationNone,
		Audit: []string{httpx.AuditTokenDenial}, RateLimit: httpx.MetaRateLimitExempt,
		Concurrency: httpx.MetaConcurrencyNone, Idempotency: httpx.MetaIdempotencyNone,
	}
}

func adminUsersPagePostMeta(id, path, permission string, rate httpx.MetaRateLimit) httpx.RouteMeta {
	return httpx.RouteMeta{
		ID: id, Method: http.MethodPost, Path: path,
		Surface: httpx.MetaSurfacePage, Auth: httpx.MetaAuthSession,
		Module: "", Permission: permission, Scope: httpx.MetaScopePlatform,
		CSRF: httpx.MetaCSRFRequired, Elevation: httpx.MetaElevationNone,
		Audit: []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}, RateLimit: rate,
		Concurrency: httpx.MetaConcurrencyNone, Idempotency: httpx.MetaIdempotencyNone,
	}
}

var (
	AdminUsersListRouteMeta       = adminUsersPageGetMeta(RouteIDAdminUsersList, page.AdminUsersListPath, "user:list")
	AdminUsersCreateRouteMeta     = adminUsersPagePostMeta(RouteIDAdminUsersCreate, page.AdminUsersListPath, "user:create", httpx.MetaRateLimitAPIDefault)
	AdminUsersDetailRouteMeta     = adminUsersPageGetMeta(RouteIDAdminUsersDetail, page.AdminUsersListPath+"/{id}", "user:read")
	AdminUsersEditRouteMeta       = adminUsersPagePostMeta(RouteIDAdminUsersEdit, page.AdminUsersListPath+"/{id}/edit", "user:update", httpx.MetaRateLimitAPIDefault)
	AdminUsersEnableRouteMeta     = adminUsersPagePostMeta(RouteIDAdminUsersEnable, page.AdminUsersListPath+"/{id}/enable", "user:update", httpx.MetaRateLimitAPIDefault)
	AdminUsersDisableRouteMeta    = adminUsersPagePostMeta(RouteIDAdminUsersDisable, page.AdminUsersListPath+"/{id}/disable", "user:update", httpx.MetaRateLimitAPIDefault)
	AdminUsersPassResetRouteMeta  = adminUsersPagePostMeta(RouteIDAdminUsersPassReset, page.AdminUsersListPath+"/{id}/reset-password", "user:update", httpx.MetaRateLimitAuth)
	AdminUsersRoleAssignRouteMeta = adminUsersPagePostMeta(RouteIDAdminUsersRoleAssign, page.AdminUsersListPath+"/{id}/roles", "user:update", httpx.MetaRateLimitAPIDefault)
	AdminUsersRoleRevokeRouteMeta = adminUsersPagePostMeta(RouteIDAdminUsersRoleRevoke, page.AdminUsersListPath+"/{id}/roles/{roleId}/revoke", "user:update", httpx.MetaRateLimitAPIDefault)
	AdminUsersTOTPRevokeRouteMeta = adminUsersPagePostMeta(RouteIDAdminUsersTOTPRevoke, page.AdminUsersListPath+"/{id}/totp/revoke", "user:update", httpx.MetaRateLimitAPIDefault)
	AdminUsersDeleteRouteMeta     = adminUsersPagePostMeta(RouteIDAdminUsersDelete, page.AdminUsersListPath+"/{id}/delete", "user:delete", httpx.MetaRateLimitAPIDefault)
)

func registerAdminUserRoutes(reg *httpx.Registry, d Deps) error {
	routes := []struct {
		meta    httpx.RouteMeta
		handler http.HandlerFunc
	}{
		{AdminUsersListRouteMeta, adminUsersListGetHandler(d)},
		{AdminUsersCreateRouteMeta, adminUsersCreatePostHandler(d)},
		{AdminUsersDetailRouteMeta, adminUsersDetailGetHandler(d)},
		{AdminUsersEditRouteMeta, adminUsersEditPostHandler(d)},
		{AdminUsersEnableRouteMeta, adminUsersEnablePostHandler(d)},
		{AdminUsersDisableRouteMeta, adminUsersDisablePostHandler(d)},
		{AdminUsersPassResetRouteMeta, adminUsersPasswordResetPostHandler(d)},
		{AdminUsersRoleAssignRouteMeta, adminUsersRoleAssignPostHandler(d)},
		{AdminUsersRoleRevokeRouteMeta, adminUsersRoleRevokePostHandler(d)},
		{AdminUsersTOTPRevokeRouteMeta, adminUsersTOTPRevokePostHandler(d)},
		{AdminUsersDeleteRouteMeta, adminUsersDeletePostHandler(d)},
	}
	for _, rt := range routes {
		if err := reg.Register(rt.meta, rt.handler); err != nil {
			return err
		}
	}
	return nil
}

// adminUserPerms 仅消费访问面结果决定菜单/按钮显隐；后端网关与 service 仍逐请求裁决。
func (d Deps) adminUserPerms(r *http.Request) (canList, canRead, canCreate, canUpdate, canDelete bool) {
	if d.AllowedRoutes == nil {
		return false, false, false, false, false
	}
	allowed := d.AllowedRoutes(r)
	return allowed[RouteIDAdminUsersList],
		allowed[RouteIDAdminUsersDetail],
		allowed[RouteIDAdminUsersCreate],
		allowed[RouteIDAdminUsersEdit],
		allowed[RouteIDAdminUsersDelete]
}

func (d Deps) adminUsersShell(w http.ResponseWriter, r *http.Request, ctx context.Context, locale, title, current string) (layout.ShellProps, bool) {
	shell, ok := d.shell(w, r, locale, title)
	if !ok {
		return layout.ShellProps{}, false
	}
	shell.Breadcrumbs = []layout.BreadcrumbItem{
		{Label: i18n.T(ctx, "nav.home"), Href: "/"},
		{Label: i18n.T(ctx, "nav.admin_users"), Href: page.AdminUsersListPath},
		{Label: current},
	}
	return shell, true
}

// adminUsersRoleOptions 复用 #59 authzadmin.ListRoles（与 GET /api/v1/roles 同源），
// 仅取平台作用域角色用于筛选、创建与角色分配。只读 GET 必须先经访问面确认允许
// api.roles.list（role:list），否则不调用 ListRoles，避免 GET 产生 role_list_forbidden 拒绝审计放大。
func (d Deps) adminUsersRoleOptions(r *http.Request) ([]page.AdminUsersRoleOption, bool) {
	if d.AuthzAdmin == nil || d.AllowedRoutes == nil || !d.AllowedRoutes(r)[api.RouteIDRolesList] {
		return nil, false
	}
	principal, ok := httpx.PrincipalFromContext(r.Context())
	if !ok {
		return nil, false
	}
	data, appErr := d.AuthzAdmin.ListRoles(r.Context(), principal, nil, 200, 0)
	if appErr != nil {
		return nil, false
	}
	out := make([]page.AdminUsersRoleOption, 0, len(data.Items))
	for _, role := range data.Items {
		if role.TeamID != nil {
			continue
		}
		out = append(out, page.AdminUsersRoleOption{
			ID: role.ID, Name: role.Name, Description: role.Description,
		})
	}
	return out, true
}

func (d Deps) adminUsersErrorAlert(ctx context.Context, appErr *core.Error, key string) *primitive.AlertProps {
	if appErr == nil {
		return nil
	}
	if key == "" {
		switch appErr.Code {
		case core.CodeConflict:
			if data, ok := appErr.Data.(core.ReasonData); ok && data.Reason == identity.ReasonLastPlatformAdmin {
				key = "admin_users.error.last_platform_admin"
			} else {
				key = "admin_users.error.conflict"
			}
		case core.CodePreconditionFailed, core.CodePreconditionRequired:
			key = "admin_users.error.stale"
		case core.CodeForbidden:
			key = "admin_users.error.forbidden"
		case core.CodeNotFound:
			key = "admin_users.error.not_found"
		case core.CodeRateLimitExceeded:
			key = "error.rate_limited"
		case core.CodeServiceUnavailable:
			key = "admin_users.error.service_unavailable"
		default:
			key = "toast.error"
		}
	}
	return d.errorAlert(ctx, key, appErr)
}

func adminUsersInvalidRoleError(fields []core.FieldError) bool {
	for _, f := range fields {
		if strings.HasPrefix(f.Field, "role") && f.Code == core.FieldNotAllowed {
			return true
		}
	}
	return false
}

func splitAdminUsersNotice(values url.Values) (url.Values, string) {
	rest := make(url.Values, len(values))
	for k, v := range values {
		rest[k] = append([]string(nil), v...)
	}
	vals, ok := rest["notice"]
	if !ok {
		return rest, ""
	}
	delete(rest, "notice")
	if len(vals) != 1 {
		return rest, ""
	}
	return rest, vals[0]
}

// adminUsersRefererListQuery 从同源 Referer 恢复列表面板筛选条件（POST 动作 URL 不含原筛选查询串）。
// 仅接受精确 /admin/users 路径与 identity.ParseUserListQuery 允许的查询键，剥离 notice 等页面提示参数；
// 解析失败或外部来源返回空集合，调用方不得将零值 query 传给 ListUsers。
func adminUsersRefererListQuery(r *http.Request) url.Values {
	ref := strings.TrimSpace(r.Header.Get("Referer"))
	if ref == "" {
		return url.Values{}
	}
	u, err := url.Parse(ref)
	if err != nil || u.Host != r.Host || (u.Scheme != "" && u.Scheme != "http" && u.Scheme != "https") {
		return url.Values{}
	}
	if u.Path != page.AdminUsersListPath {
		return url.Values{}
	}
	pathQuery := u.RequestURI()
	if _, err := core.ValidateReturnTo(pathQuery); err != nil {
		return url.Values{}
	}
	raw := u.Query()
	raw.Del("notice")
	allowed := map[string]bool{
		"limit": true, "offset": true, "sort": true,
		"status": true, "role_id": true, "q": true,
	}
	cleaned := url.Values{}
	for k, v := range raw {
		if !allowed[k] || len(v) != 1 {
			continue
		}
		cleaned[k] = v
	}
	// 先归一化表单已知空筛选字段（与列表 GET 同源），再校验解析；
	// 解析失败降级为空筛选，绝不把零值 query 传给 service。
	cleaned = normalizeAdminUsersQueryValues(cleaned)
	if _, fields := identity.ParseUserListQuery(cleaned); len(fields) > 0 {
		return url.Values{}
	}
	return cleaned
}

func normalizeAdminUsersQueryValues(values url.Values) url.Values {
	out := make(url.Values, len(values))
	for k, v := range values {
		if (k == "status" || k == "role_id" || k == "q") && len(v) == 1 && v[0] == "" {
			continue
		}
		out[k] = append([]string(nil), v...)
	}
	return out
}

func adminUsersFilterValues(values url.Values, query identity.UserListQuery) page.AdminUsersFilterValues {
	return page.AdminUsersFilterValues{
		Q:      values.Get("q"),
		Status: values.Get("status"),
		RoleID: values.Get("role_id"),
		Sort:   values.Get("sort"),
		Limit:  strconv.Itoa(query.Limit),
		Offset: strconv.Itoa(query.Offset),
	}
}

func adminUsersFilterQuery(values url.Values, query identity.UserListQuery) url.Values {
	out := make(url.Values, len(values)+2)
	for k, v := range values {
		out[k] = append([]string(nil), v...)
	}
	out.Del("notice")
	out.Set("limit", strconv.Itoa(query.Limit))
	out.Set("offset", strconv.Itoa(query.Offset))
	return out
}

func (d Deps) adminUsersListVM(w http.ResponseWriter, r *http.Request, ctx context.Context, locale string, shell layout.ShellProps, principal httpx.Principal,
	values url.Values, query identity.UserListQuery, data identity.AdminUserListData, notice string,
	filterErrors, createErrors []primitive.FieldErrorView, createEcho page.AdminUsersCreateEcho, alert *primitive.AlertProps) page.AdminUsersListView {
	_, canRead, canCreate, canUpdate, canDelete := d.adminUserPerms(r)
	roles, canRoleList := d.adminUsersRoleOptions(r)
	rows := make([]page.AdminUsersRowView, 0, len(data.Items))
	for _, item := range data.Items {
		createdDisplay, createdDatetime := page.FormatAdminUserTime(item.CreatedAt)
		base := page.AdminUsersListPath + "/" + item.ID
		roleNames := make([]string, 0, len(item.Roles))
		for _, role := range item.Roles {
			roleNames = append(roleNames, role.Name)
		}
		rows = append(rows, page.AdminUsersRowView{
			ID: item.ID, Email: item.Email, DisplayName: item.DisplayName,
			IsActive: item.IsActive, TOTPEnabled: item.TOTPEnabled, Roles: roleNames,
			CreatedDisplay: createdDisplay, CreatedDatetime: createdDatetime,
			DetailHref:    base,
			DisableAction: base + "/disable", EnableAction: base + "/enable",
			DeleteAction: base + "/delete", ResetPassAction: base + "/reset-password",
			DisableDialogID: "admin-users-disable-" + item.ID,
			DeleteDialogID:  "admin-users-delete-" + item.ID,
			EnableFormID:    "admin-users-enable-" + item.ID + "-form",
			CanUpdate:       canUpdate, CanDelete: canDelete,
			IsSelf: item.ID == principal.ActorID,
		})
	}
	state := primitive.StateReady
	if len(rows) == 0 {
		state = primitive.StateEmpty
	}
	createCSRF := ""
	if canCreate {
		createCSRF = shell.CSRF
	}
	return page.AdminUsersListView{
		Shell: shell, Filter: adminUsersFilterValues(values, query), RoleOptions: roles,
		Rows: rows, Total: int64(data.Pagination.Total), Limit: query.Limit, Offset: query.Offset,
		HasMore: data.Pagination.HasMore, PaginationQuery: adminUsersFilterQuery(values, query), State: state,
		Notice: notice, Alert: alert,
		CreateCSRF: createCSRF, CreateEcho: createEcho,
		CreateErrors: createErrors, FilterErrors: filterErrors,
		CanCreate: canCreate, CanUpdate: canUpdate, CanDelete: canDelete,
		CanRead: canRead, CanRoleList: canRoleList, ShowCreateForm: canCreate,
	}
}

func (d Deps) adminUsersListVMFromService(w http.ResponseWriter, r *http.Request, ctx context.Context, locale string, principal httpx.Principal,
	values url.Values, query identity.UserListQuery, notice string,
	filterErrors, createErrors []primitive.FieldErrorView, createEcho page.AdminUsersCreateEcho, alert *primitive.AlertProps) (page.AdminUsersListView, *core.Error) {
	shell, ok := d.adminUsersShell(w, r, ctx, locale, i18n.TFor(locale, "admin_users.list.title"), i18n.TFor(locale, "nav.admin_users"))
	if !ok {
		return page.AdminUsersListView{}, core.New(core.CodeInternalError)
	}
	if d.Identity == nil {
		return page.AdminUsersListView{}, core.New(core.CodeServiceUnavailable)
	}
	data, appErr := d.Identity.ListUsers(ctx, principal.ActorID, query)
	if appErr != nil {
		return page.AdminUsersListView{}, appErr
	}
	return d.adminUsersListVM(w, r, ctx, locale, shell, principal, values, query, data, notice, filterErrors, createErrors, createEcho, alert), nil
}

func adminUsersListRender(d Deps, ctx context.Context, w http.ResponseWriter, r *http.Request, status int, vm page.AdminUsersListView) {
	d.render(ctx, w, r, status, page.AdminUsersListPanel(vm), page.AdminUsersListPage(vm.Shell, vm))
}

func adminUsersListGetHandler(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		principal, ok := sessionActor(r)
		if !ok {
			httpx.WriteError(w, r, core.New(core.CodeUnauthenticated), httpx.RequestID(r.Context()))
			return
		}
		ctx, locale := d.ctx(r)
		values, notice := splitAdminUsersNotice(r.URL.Query())
		// HTML 筛选表单的“全部”选项与空白搜索框会提交空串；仅将这些已知筛选字段
		// 归一化为未提供，未知参数（含 ?evil=）与其它非法空值仍交由 ParseUserListQuery 422。
		values = normalizeAdminUsersQueryValues(values)
		query, fields := identity.ParseUserListQuery(values)
		labels := page.AdminUsersFieldLabels(locale)
		if len(fields) > 0 {
			if htmxresp.IsPartial(r) {
				d.writeValidation(ctx, w, r, page.AdminUsersFilterFormID, fields, labels)
				return
			}
			shell, shellOK := d.adminUsersShell(w, r, ctx, locale, i18n.TFor(locale, "admin_users.list.title"), i18n.TFor(locale, "nav.admin_users"))
			if !shellOK {
				httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(ctx))
				return
			}
			vm := d.adminUsersListVM(w, r, ctx, locale, shell, principal, values,
				identity.UserListQuery{Limit: core.DefaultLimit, Offset: 0, Q: values.Get("q"), Status: parseStatusEcho(values.Get("status"))},
				identity.AdminUserListData{}, "",
				d.validationFields(ctx, fields, labels, page.AdminUsersFilterFormID), nil, page.AdminUsersCreateEcho{}, nil)
			vm.State = primitive.StateError
			vm.ResultsError = &primitive.ErrorStateProps{
				ID:          "admin-users-results-error",
				Title:       i18n.TFor(locale, "admin_users.error.fix_filters_title"),
				Description: i18n.TFor(locale, "admin_users.error.fix_filters_description"),
				Action:      &primitive.ButtonProps{Label: i18n.TFor(locale, "common.reset"), Href: page.AdminUsersListPath},
			}
			adminUsersListRender(d, ctx, w, r, http.StatusUnprocessableEntity, vm)
			return
		}
		vm, appErr := d.adminUsersListVMFromService(w, r, ctx, locale, principal,
			values, query, page.AdminUsersNotice(locale, notice), nil, nil, page.AdminUsersCreateEcho{}, nil)
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(ctx))
			return
		}
		adminUsersListRender(d, ctx, w, r, http.StatusOK, vm)
	}
}

func parseStatusEcho(raw string) []string {
	if raw == "active" || raw == "disabled" {
		return []string{raw}
	}
	return nil
}

// parseAdminUsersForm 与 web.parseForm 一致，但允许 role_ids 多值复选框。
func parseAdminUsersForm(w http.ResponseWriter, r *http.Request, allowed []string, multi ...string) (url.Values, *core.Error) {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/x-www-form-urlencoded" {
		return nil, core.New(core.CodeUnsupportedMediaType)
	}
	r.Body = http.MaxBytesReader(w, r.Body, adminUsersFormMaxBytes)
	if err := r.ParseForm(); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return nil, core.New(core.CodePayloadTooLarge)
		}
		return nil, core.New(core.CodeInvalidRequest)
	}
	values := r.PostForm
	known := map[string]bool{identity.CSRFFieldName: true}
	for _, key := range allowed {
		known[key] = true
	}
	multiAllowed := make(map[string]bool, len(multi))
	for _, key := range multi {
		multiAllowed[key] = true
		known[key] = true
	}
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var fields []core.FieldError
	for _, k := range keys {
		if !known[k] {
			fields = append(fields, core.FieldError{Field: k, Code: core.FieldUnknownField})
			continue
		}
		if !multiAllowed[k] && len(values[k]) > 1 {
			fields = append(fields, core.FieldError{Field: k, Code: core.FieldInvalidType})
		}
	}
	if len(fields) > 0 {
		return nil, core.ValidationError(fields...)
	}
	return values, nil
}

func adminUsersCreatePostHandler(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		principal, ok := sessionActor(r)
		if !ok {
			httpx.WriteError(w, r, core.New(core.CodeUnauthenticated), httpx.RequestID(r.Context()))
			return
		}
		_, _, canCreate, _, _ := d.adminUserPerms(r)
		if !canCreate {
			httpx.WriteError(w, r, core.New(core.CodeForbidden), httpx.RequestID(r.Context()))
			return
		}
		ctx, locale := d.ctx(r)
		labels := page.AdminUsersFieldLabels(locale)
		renderCreateError := func(status int, fields []core.FieldError, appErr *core.Error) {
			fieldViews := d.validationFields(ctx, fields, labels, page.AdminUsersCreateFormID)
			alert := d.adminUsersErrorAlert(ctx, appErr, "")
			if appErr != nil && appErr.Code == core.CodeValidationError && adminUsersInvalidRoleError(core.ErrorFields(appErr)) {
				alert = d.adminUsersErrorAlert(ctx, appErr, "admin_users.error.invalid_role")
			}
			if htmxresp.IsPartial(r) {
				if status == http.StatusUnprocessableEntity {
					d.writeValidation(ctx, w, r, page.AdminUsersCreateFormID, fields, labels)
					return
				}
				shell, ok := d.adminUsersShell(w, r, ctx, locale, i18n.TFor(locale, "admin_users.list.title"), i18n.TFor(locale, "nav.admin_users"))
				if !ok {
					httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(ctx))
					return
				}
				vm := page.AdminUsersListView{
					Shell: shell, CreateCSRF: shell.CSRF, CanCreate: canCreate, Alert: alert, CreateErrors: fieldViews,
				}
				err := htmxresp.Render(ctx, w, status, page.AdminUsersCreateFormFragment(vm))
				if err != nil {
					httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(ctx))
				}
				return
			}
			shell, ok := d.adminUsersShell(w, r, ctx, locale, i18n.TFor(locale, "admin_users.list.title"), i18n.TFor(locale, "nav.admin_users"))
			if !ok {
				httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(ctx))
				return
			}
			vm := d.adminUsersListVM(w, r, ctx, locale, shell, principal, url.Values{},
				identity.UserListQuery{Limit: core.DefaultLimit}, identity.AdminUserListData{}, "",
				nil, fieldViews, page.AdminUsersCreateEcho{Email: r.PostFormValue("email"), DisplayName: r.PostFormValue("display_name"), RoleIDs: r.PostForm["role_ids"]}, alert)
			adminUsersListRender(d, ctx, w, r, status, vm)
		}
		if d.Identity == nil {
			httpx.WriteError(w, r, core.New(core.CodeServiceUnavailable), httpx.RequestID(ctx))
			return
		}
		values, appErr := parseAdminUsersForm(w, r, []string{"email", "display_name", "password"}, "role_ids")
		if appErr != nil {
			renderCreateError(appErr.StatusCode(), core.ErrorFields(appErr), appErr)
			return
		}
		_, appErr = d.Identity.CreateUser(ctx, principal.ActorID, identity.CreateUserInput{
			Email: scalar(values, "email"), DisplayName: scalar(values, "display_name"),
			Password: scalar(values, "password"), RoleIDs: values["role_ids"],
		})
		if appErr != nil {
			renderCreateError(appErr.StatusCode(), core.ErrorFields(appErr), appErr)
			return
		}
		successRedirect(w, r, page.AdminUsersListPath+"?notice=created")
	}
}

// ---------------- 详情 ViewModel 与公共响应辅助 ----------------

func (d Deps) adminUsersDetailVM(w http.ResponseWriter, r *http.Request, ctx context.Context, locale string, principal httpx.Principal,
	detail identity.AdminUserDetail) (page.AdminUsersDetailView, bool) {
	shell, ok := d.adminUsersShell(w, r, ctx, locale, i18n.TFor(locale, "admin_users.detail.title"), detail.DisplayName)
	if !ok {
		return page.AdminUsersDetailView{}, false
	}
	roles, canRoleList := d.adminUsersRoleOptions(r)
	createdDisplay, createdDatetime := page.FormatAdminUserTime(detail.CreatedAt)
	updatedDisplay, updatedDatetime := page.FormatAdminUserTime(detail.UpdatedAt)
	lastLoginDisplay, lastLoginDatetime := page.FormatAdminUserTime(detail.LastLoginAt)
	passChangedDisplay, passChangedDatetime := page.FormatAdminUserTime(detail.PasswordChangedAt)
	_, _, canCreate, canUpdate, canDelete := d.adminUserPerms(r)
	_ = canCreate
	profile := page.AdminUsersProfileView{
		ID: detail.ID, Email: detail.Email, DisplayName: detail.DisplayName,
		IsActive: detail.IsActive, TOTPEnabled: detail.TOTPEnabled,
		CreatedDisplay: createdDisplay, CreatedDatetime: createdDatetime,
		UpdatedDisplay: updatedDisplay, UpdatedDatetime: updatedDatetime,
		LastLoginDisplay: lastLoginDisplay, LastLoginDatetime: lastLoginDatetime,
		PasswordChangedDisplay: passChangedDisplay, PasswordChangedDatetime: passChangedDatetime,
		ETag: detail.ETag(),
	}
	for _, role := range detail.Roles {
		profile.Roles = append(profile.Roles, page.AdminUsersPlatformRoleView{
			ID: role.ID, Name: role.Name, Description: role.Description,
			RevokeAction: page.AdminUsersListPath + "/" + detail.ID + "/roles/" + role.ID + "/revoke",
		})
	}
	for _, team := range detail.Teams {
		memberDisplay, _ := page.FormatAdminUserTime(team.MemberSince)
		teamRoles := make([]string, 0, len(team.Roles))
		for _, tr := range team.Roles {
			teamRoles = append(teamRoles, tr.Name)
		}
		profile.Teams = append(profile.Teams, page.AdminUsersTeamView{
			ID: team.ID, Name: team.Name, Role: team.Role, Source: team.Source,
			Roles: teamRoles, MemberSinceDisplay: memberDisplay,
		})
	}
	csrf := ""
	if canUpdate || canDelete {
		csrf = shell.CSRF
	}
	return page.AdminUsersDetailView{
		Shell: shell, User: profile, RoleOptions: roles,
		EditEcho: page.AdminUsersEditEcho{Email: detail.Email, DisplayName: detail.DisplayName, ETag: detail.ETag()},
		EditCSRF: csrf, CanUpdate: canUpdate, CanDelete: canDelete,
		CanRoleList: canRoleList, IsSelf: detail.ID == principal.ActorID,
	}, true
}

func (d Deps) currentAdminUserDetailVM(w http.ResponseWriter, r *http.Request, ctx context.Context, locale string) (page.AdminUsersDetailView, *core.Error) {
	principal, ok := sessionActor(r)
	if !ok {
		return page.AdminUsersDetailView{}, core.New(core.CodeUnauthenticated)
	}
	if d.Identity == nil {
		return page.AdminUsersDetailView{}, core.New(core.CodeServiceUnavailable)
	}
	detail, appErr := d.Identity.GetUser(ctx, principal.ActorID, r.PathValue("id"))
	if appErr != nil {
		return page.AdminUsersDetailView{}, appErr
	}
	vm, ok := d.adminUsersDetailVM(w, r, ctx, locale, principal, detail)
	if !ok {
		return page.AdminUsersDetailView{}, core.New(core.CodeInternalError)
	}
	return vm, nil
}

func adminUsersDetailRender(d Deps, ctx context.Context, w http.ResponseWriter, r *http.Request, status int, vm page.AdminUsersDetailView) {
	d.render(ctx, w, r, status, page.AdminUsersDetailFragment(vm), page.AdminUsersDetailPage(vm.Shell, vm))
}

func (d Deps) writeAdminUsersDetailSuccess(w http.ResponseWriter, r *http.Request, ctx context.Context, vm page.AdminUsersDetailView, notice, noticeKey string) {
	vm.Notice = i18n.T(ctx, noticeKey)
	vm.Alert = nil
	vm.Conflict = false
	vm.EditErrors = nil
	vm.PasswordErrors = nil
	vm.PasswordAlert = nil
	vm.RoleAssignErrors = nil
	vm.RoleAssignAlert = nil
	if !htmxresp.IsPartial(r) {
		successRedirect(w, r, page.AdminUsersListPath+"/"+vm.User.ID+"?notice="+notice)
		return
	}
	if err := htmxresp.SetTrigger(w, http.StatusOK, map[string]any{
		"containix-toast": map[string]any{"level": "success", "message": vm.Notice},
	}); err != nil {
		httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(ctx))
		return
	}
	err := htmxresp.WritePartials(ctx, w, http.StatusOK, nil, []htmxresp.Partial{
		{Target: "#" + page.AdminUsersDetailID, Swap: "outerHTML", Content: page.AdminUsersDetailFragment(vm)},
	})
	if err != nil {
		w.Header().Del("HX-Trigger")
		httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(ctx))
	}
}

// writeAdminUsersFormError 对表单 htmx 错误返回与触发表单目标一致的片段（无 HX-Trigger，状态码保留）。
func (d Deps) writeAdminUsersFormError(ctx context.Context, w http.ResponseWriter, r *http.Request, status int,
	formID, action, submitLabel, cancelLabel, source string, danger bool, alert *primitive.AlertProps, vm page.AdminUsersDetailView) {
	if !htmxresp.IsPartial(r) {
		vm.Alert = alert
		adminUsersDetailRender(d, ctx, w, r, status, vm)
		return
	}
	csrf := vm.EditCSRF
	if csrf == "" {
		csrf = d.csrf(w, r)
	}
	err := htmxresp.Render(ctx, w, status, page.AdminUsersActionFormFragment(formID, action, csrf, submitLabel, cancelLabel, source, danger, alert))
	if err != nil {
		httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(ctx))
	}
}

// writeAdminUsersListPanelError 为列表行内联启用等以 #admin-users-panel 为 htmx 目标的动作
// 返回与 target 兼容的错误片段（或整页列表），避免把详情片段塞进面板造成嵌套重复根。
func (d Deps) writeAdminUsersListPanelError(ctx context.Context, w http.ResponseWriter, r *http.Request, status int, alert *primitive.AlertProps) {
	principal, ok := sessionActor(r)
	if !ok {
		httpx.WriteError(w, r, core.New(core.CodeUnauthenticated), httpx.RequestID(ctx))
		return
	}
	locale := i18n.LocaleFromContext(ctx)
	values := adminUsersRefererListQuery(r)
	values = normalizeAdminUsersQueryValues(values)
	query, _ := identity.ParseUserListQuery(values)
	vm, appErr := d.adminUsersListVMFromService(w, r, ctx, locale, principal, values, query, "", nil, nil, page.AdminUsersCreateEcho{}, alert)
	if appErr != nil {
		httpx.WriteError(w, r, appErr, httpx.RequestID(ctx))
		return
	}
	if htmxresp.IsPartial(r) {
		if err := htmxresp.Render(ctx, w, status, page.AdminUsersListPanel(vm)); err != nil {
			httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(ctx))
		}
		return
	}
	adminUsersListRender(d, ctx, w, r, status, vm)
}

func adminUsersDetailGetHandler(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, ok := sessionActor(r)
		if !ok {
			httpx.WriteError(w, r, core.New(core.CodeUnauthenticated), httpx.RequestID(r.Context()))
			return
		}
		ctx, locale := d.ctx(r)
		vm, appErr := d.currentAdminUserDetailVM(w, r, ctx, locale)
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(ctx))
			return
		}
		vm.Notice = page.AdminUsersNotice(locale, strings.TrimSpace(r.URL.Query().Get("notice")))
		adminUsersDetailRender(d, ctx, w, r, http.StatusOK, vm)
	}
}

// ---------------- 详情写操作 ----------------

func adminUsersEditPostHandler(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		principal, ok := sessionActor(r)
		if !ok {
			httpx.WriteError(w, r, core.New(core.CodeUnauthenticated), httpx.RequestID(r.Context()))
			return
		}
		ctx, locale := d.ctx(r)
		labels := page.AdminUsersFieldLabels(locale)
		_, _, _, canUpdate, _ := d.adminUserPerms(r)
		if !canUpdate || d.Identity == nil {
			httpx.WriteError(w, r, core.New(core.CodeForbidden), httpx.RequestID(ctx))
			return
		}
		values, appErr := parseForm(w, r, adminUsersFormMaxBytes, "display_name", "email", "_etag")
		if appErr != nil {
			if appErr.Code == core.CodeValidationError {
				if htmxresp.IsPartial(r) {
					d.writeValidation(ctx, w, r, page.AdminUsersEditFormID, core.ErrorFields(appErr), labels)
					return
				}
				vm, getErr := d.currentAdminUserDetailVM(w, r, ctx, locale)
				if getErr != nil {
					httpx.WriteError(w, r, getErr, httpx.RequestID(ctx))
					return
				}
				vm.EditErrors = d.validationFields(ctx, core.ErrorFields(appErr), labels, page.AdminUsersEditFormID)
				adminUsersDetailRender(d, ctx, w, r, http.StatusUnprocessableEntity, vm)
				return
			}
			httpx.WriteError(w, r, appErr, httpx.RequestID(ctx))
			return
		}
		name, email, etag := scalar(values, "display_name"), scalar(values, "email"), scalar(values, "_etag")
		vm, getErr := d.currentAdminUserDetailVM(w, r, ctx, locale)
		if getErr != nil {
			httpx.WriteError(w, r, getErr, httpx.RequestID(ctx))
			return
		}
		vm.EditEcho = page.AdminUsersEditEcho{DisplayName: name, Email: email, ETag: etag}
		renderEditError := func(status int, appErr *core.Error, conflict bool) {
			if conflict {
				vm.Conflict = true
				vm.CurrentETag = vm.User.ETag
			}
			vm.Alert = d.adminUsersErrorAlert(ctx, appErr, "")
			if htmxresp.IsPartial(r) {
				// 编辑表单 hx-target=#admin-users-edit-form；错误片段必须与表单根 id 对齐，
				// 不得将整块 #admin-users-detail 塞入表单造成嵌套重复根。
				if err := htmxresp.Render(ctx, w, status, page.AdminUsersEditFormFragment(vm)); err != nil {
					httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(ctx))
				}
				return
			}
			adminUsersDetailRender(d, ctx, w, r, status, vm)
		}
		if etag == "" {
			renderEditError(http.StatusPreconditionRequired, core.New(core.CodePreconditionRequired), true)
			return
		}
		detail, appErr := d.Identity.UpdateUser(ctx, principal.ActorID, r.PathValue("id"), identity.UpdateUserInput{
			DisplayName: &name, Email: &email, IfMatch: &etag,
		})
		if appErr != nil {
			switch appErr.Code {
			case core.CodeValidationError:
				if htmxresp.IsPartial(r) {
					d.writeValidation(ctx, w, r, page.AdminUsersEditFormID, core.ErrorFields(appErr), labels)
					return
				}
				vm.EditErrors = d.validationFields(ctx, core.ErrorFields(appErr), labels, page.AdminUsersEditFormID)
				adminUsersDetailRender(d, ctx, w, r, appErr.StatusCode(), vm)
			case core.CodePreconditionFailed, core.CodePreconditionRequired:
				renderEditError(appErr.StatusCode(), appErr, true)
			case core.CodeConflict, core.CodeForbidden, core.CodeNotFound, core.CodeRateLimitExceeded, core.CodeServiceUnavailable:
				renderEditError(appErr.StatusCode(), appErr, false)
			default:
				renderEditError(appErr.StatusCode(), appErr, false)
			}
			return
		}
		updated, ok := d.adminUsersDetailVM(w, r, ctx, locale, principal, detail)
		if !ok {
			httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(ctx))
			return
		}
		d.writeAdminUsersDetailSuccess(w, r, ctx, updated, "updated", "admin_users.notice.updated")
	}
}

func adminUsersEnablePostHandler(d Deps) http.HandlerFunc {
	return d.adminUsersStatusPostHandler(true)
}

func adminUsersDisablePostHandler(d Deps) http.HandlerFunc {
	return d.adminUsersStatusPostHandler(false)
}

func (d Deps) adminUsersStatusPostHandler(enable bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		principal, ok := sessionActor(r)
		if !ok {
			httpx.WriteError(w, r, core.New(core.CodeUnauthenticated), httpx.RequestID(r.Context()))
			return
		}
		ctx, locale := d.ctx(r)
		_, _, _, canUpdate, _ := d.adminUserPerms(r)
		if !canUpdate || d.Identity == nil {
			httpx.WriteError(w, r, core.New(core.CodeForbidden), httpx.RequestID(ctx))
			return
		}
		if _, appErr := parseForm(w, r, adminUsersFormMaxBytes, "_source"); appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(ctx))
			return
		}
		targetID := r.PathValue("id")
		source := r.PostFormValue("_source")
		if source == "" {
			source = "detail"
		}
		var (
			detail identity.AdminUserDetail
			appErr *core.Error
		)
		if enable {
			detail, appErr = d.Identity.EnableUser(ctx, principal.ActorID, targetID)
		} else {
			detail, appErr = d.Identity.DisableUser(ctx, principal.ActorID, targetID)
		}
		formID := "admin-users-enable-form"
		cancelLabel := ""
		submitLabel := i18n.T(ctx, "admin_users.action.enable")
		danger := false
		if !enable {
			formID = "admin-users-disable-dialog-form"
			if source == "list" {
				formID = "admin-users-disable-" + targetID + "-form"
			}
			cancelLabel = i18n.T(ctx, "common.cancel")
			submitLabel = i18n.T(ctx, "admin_users.disable.submit")
			danger = true
		} else if source == "list" {
			formID = "admin-users-enable-" + targetID + "-form"
		}
		action := page.AdminUsersListPath + "/" + targetID
		if enable {
			action += "/enable"
		} else {
			action += "/disable"
		}
		if appErr != nil {
			alert := d.adminUsersErrorAlert(ctx, appErr, "")
			if source == "list" && enable {
				// 列表行内联启用表单 hx-target=#admin-users-panel，错误片段须为列表面板根，
				// 非 htmx 回退同样返回整页列表并保留本地化错误。
				d.writeAdminUsersListPanelError(ctx, w, r, appErr.StatusCode(), alert)
				return
			}
			vm, vmErr := d.currentAdminUserDetailVM(w, r, ctx, locale)
			if vmErr != nil {
				// 目标不存在/已删除或服务不可用时不得用零值 ShellProps 渲染详情错误页（会退化为 500）。
				httpx.WriteError(w, r, appErr, httpx.RequestID(ctx))
				return
			}
			d.writeAdminUsersFormError(ctx, w, r, appErr.StatusCode(), formID, action,
				submitLabel, cancelLabel, source, danger, alert, vm)
			return
		}
		if !enable && targetID == principal.ActorID {
			d.Identity.ApplyAuthCookiesCleared(w)
			successRedirect(w, r, "/login?notice=self_disabled")
			return
		}
		vm, built := d.adminUsersDetailVM(w, r, ctx, locale, principal, detail)
		if !built {
			httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(ctx))
			return
		}
		if source == "list" {
			// 列表行操作通过整页重载刷新状态并关闭确认对话框（htmx 2xx HX-Redirect / 非 htmx 303 PRG）。
			successRedirect(w, r, page.AdminUsersListPath+"?notice="+noticeForStatus(enable))
			return
		}
		d.writeAdminUsersDetailSuccess(w, r, ctx, vm, noticeForStatus(enable), noticeKeyForStatus(enable))
	}
}

func noticeForStatus(enable bool) string {
	if enable {
		return "enabled"
	}
	return "disabled"
}

func noticeKeyForStatus(enable bool) string {
	if enable {
		return "admin_users.notice.enabled"
	}
	return "admin_users.notice.disabled"
}

func adminUsersPasswordResetPostHandler(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		principal, ok := sessionActor(r)
		if !ok {
			httpx.WriteError(w, r, core.New(core.CodeUnauthenticated), httpx.RequestID(r.Context()))
			return
		}
		ctx, locale := d.ctx(r)
		labels := page.AdminUsersFieldLabels(locale)
		_, _, _, canUpdate, _ := d.adminUserPerms(r)
		if !canUpdate || d.Identity == nil {
			httpx.WriteError(w, r, core.New(core.CodeForbidden), httpx.RequestID(ctx))
			return
		}
		values, appErr := parseForm(w, r, adminUsersFormMaxBytes, "new_password", "new_password_confirm")
		if appErr != nil {
			if appErr.Code == core.CodeValidationError && htmxresp.IsPartial(r) {
				d.writeValidation(ctx, w, r, page.AdminUsersPasswordFormID, core.ErrorFields(appErr), labels)
				return
			}
			vm, getErr := d.currentAdminUserDetailVM(w, r, ctx, locale)
			if getErr != nil {
				httpx.WriteError(w, r, getErr, httpx.RequestID(ctx))
				return
			}
			alert := d.adminUsersErrorAlert(ctx, appErr, "")
			if htmxresp.IsPartial(r) {
				vm.PasswordErrors = d.validationFields(ctx, core.ErrorFields(appErr), labels, page.AdminUsersPasswordFormID)
				vm.PasswordAlert = alert
				renderPasswordFormError(ctx, w, r, http.StatusUnprocessableEntity, vm)
			} else {
				vm.PasswordErrors = d.validationFields(ctx, core.ErrorFields(appErr), labels, page.AdminUsersPasswordFormID)
				vm.Alert = alert
				adminUsersDetailRender(d, ctx, w, r, appErr.StatusCode(), vm)
			}
			return
		}
		newPassword, confirm := scalar(values, "new_password"), scalar(values, "new_password_confirm")
		vm, getErr := d.currentAdminUserDetailVM(w, r, ctx, locale)
		if getErr != nil {
			httpx.WriteError(w, r, getErr, httpx.RequestID(ctx))
			return
		}
		if newPassword != confirm {
			fields := []core.FieldError{{Field: "new_password_confirm", Code: core.FieldConflict}}
			if htmxresp.IsPartial(r) {
				d.writeValidation(ctx, w, r, page.AdminUsersPasswordFormID, fields, labels)
				return
			}
			vm.PasswordErrors = d.validationFields(ctx, fields, labels, page.AdminUsersPasswordFormID)
			adminUsersDetailRender(d, ctx, w, r, http.StatusUnprocessableEntity, vm)
			return
		}
		targetID := r.PathValue("id")
		if appErr := d.Identity.ResetUserPassword(ctx, principal.ActorID, targetID, newPassword); appErr != nil {
			alert := d.adminUsersErrorAlert(ctx, appErr, "")
			if appErr.Code == core.CodeValidationError {
				if htmxresp.IsPartial(r) {
					d.writeValidation(ctx, w, r, page.AdminUsersPasswordFormID, core.ErrorFields(appErr), labels)
					return
				}
				vm.PasswordErrors = d.validationFields(ctx, core.ErrorFields(appErr), labels, page.AdminUsersPasswordFormID)
				adminUsersDetailRender(d, ctx, w, r, http.StatusUnprocessableEntity, vm)
				return
			}
			if htmxresp.IsPartial(r) {
				vm.PasswordAlert = alert
				renderPasswordFormError(ctx, w, r, appErr.StatusCode(), vm)
			} else {
				vm.Alert = alert
				adminUsersDetailRender(d, ctx, w, r, appErr.StatusCode(), vm)
			}
			return
		}
		if targetID == principal.ActorID {
			d.Identity.ApplyAuthCookiesCleared(w)
			successRedirect(w, r, "/login?notice=password_changed")
			return
		}
		if !htmxresp.IsPartial(r) {
			successRedirect(w, r, page.AdminUsersListPath+"/"+targetID+"?notice=password_reset")
			return
		}
		fresh, getErr := d.currentAdminUserDetailVM(w, r, ctx, locale)
		if getErr != nil {
			httpx.WriteError(w, r, getErr, httpx.RequestID(ctx))
			return
		}
		d.writeAdminUsersDetailSuccess(w, r, ctx, fresh, "password_reset", "admin_users.notice.password_reset")
	}
}

func renderPasswordFormError(ctx context.Context, w http.ResponseWriter, r *http.Request, status int, vm page.AdminUsersDetailView) {
	vm.Alert = nil
	if err := htmxresp.Render(ctx, w, status, page.AdminUsersPasswordFormFragment(vm)); err != nil {
		httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(ctx))
	}
}

// ---------------- 角色分配 / 撤销 / TOTP 解绑 / 删除 ----------------

func adminUsersRoleAssignPostHandler(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		principal, ok := sessionActor(r)
		if !ok {
			httpx.WriteError(w, r, core.New(core.CodeUnauthenticated), httpx.RequestID(r.Context()))
			return
		}
		ctx, locale := d.ctx(r)
		labels := page.AdminUsersFieldLabels(locale)
		_, _, _, canUpdate, _ := d.adminUserPerms(r)
		if !canUpdate || d.Identity == nil {
			httpx.WriteError(w, r, core.New(core.CodeForbidden), httpx.RequestID(ctx))
			return
		}
		values, appErr := parseForm(w, r, adminUsersFormMaxBytes, "role_id")
		if appErr != nil {
			if appErr.Code == core.CodeValidationError && htmxresp.IsPartial(r) {
				d.writeValidation(ctx, w, r, page.AdminUsersRoleAssignFormID, core.ErrorFields(appErr), labels)
				return
			}
			vm, getErr := d.currentAdminUserDetailVM(w, r, ctx, locale)
			if getErr != nil {
				httpx.WriteError(w, r, getErr, httpx.RequestID(ctx))
				return
			}
			vm.RoleAssignAlert = d.adminUsersErrorAlert(ctx, appErr, "")
			renderRoleAssignFormError(ctx, w, r, appErr.StatusCode(), vm)
			return
		}
		vm, getErr := d.currentAdminUserDetailVM(w, r, ctx, locale)
		if getErr != nil {
			httpx.WriteError(w, r, getErr, httpx.RequestID(ctx))
			return
		}
		detail, appErr := d.Identity.AssignUserRole(ctx, principal.ActorID, r.PathValue("id"), scalar(values, "role_id"))
		if appErr != nil {
			alert := d.adminUsersErrorAlert(ctx, appErr, "")
			if appErr.Code == core.CodeValidationError {
				if htmxresp.IsPartial(r) {
					d.writeValidation(ctx, w, r, page.AdminUsersRoleAssignFormID, core.ErrorFields(appErr), labels)
					return
				}
				vm.RoleAssignErrors = d.validationFields(ctx, core.ErrorFields(appErr), labels, page.AdminUsersRoleAssignFormID)
				adminUsersDetailRender(d, ctx, w, r, http.StatusUnprocessableEntity, vm)
				return
			}
			if htmxresp.IsPartial(r) {
				vm.RoleAssignAlert = alert
				renderRoleAssignFormError(ctx, w, r, appErr.StatusCode(), vm)
			} else {
				vm.Alert = alert
				adminUsersDetailRender(d, ctx, w, r, appErr.StatusCode(), vm)
			}
			return
		}
		updated, ok := d.adminUsersDetailVM(w, r, ctx, locale, principal, detail)
		if !ok {
			httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(ctx))
			return
		}
		d.writeAdminUsersDetailSuccess(w, r, ctx, updated, "role_assigned", "admin_users.notice.role_assigned")
	}
}

func renderRoleAssignFormError(ctx context.Context, w http.ResponseWriter, r *http.Request, status int, vm page.AdminUsersDetailView) {
	vm.Alert = nil
	vm.Notice = ""
	if err := htmxresp.Render(ctx, w, status, page.AdminUsersRoleAssignFormFragment(vm)); err != nil {
		httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(ctx))
	}
}

func adminUsersRoleRevokePostHandler(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		principal, ok := sessionActor(r)
		if !ok {
			httpx.WriteError(w, r, core.New(core.CodeUnauthenticated), httpx.RequestID(r.Context()))
			return
		}
		ctx, locale := d.ctx(r)
		_, _, _, canUpdate, _ := d.adminUserPerms(r)
		if !canUpdate || d.Identity == nil {
			httpx.WriteError(w, r, core.New(core.CodeForbidden), httpx.RequestID(ctx))
			return
		}
		if _, appErr := parseForm(w, r, adminUsersFormMaxBytes); appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(ctx))
			return
		}
		targetID, roleID := r.PathValue("id"), r.PathValue("roleId")
		vm, getErr := d.currentAdminUserDetailVM(w, r, ctx, locale)
		if getErr != nil {
			httpx.WriteError(w, r, getErr, httpx.RequestID(ctx))
			return
		}
		if appErr := d.Identity.RevokeUserRole(ctx, principal.ActorID, targetID, roleID); appErr != nil {
			vm.Alert = d.adminUsersErrorAlert(ctx, appErr, "")
			adminUsersDetailRender(d, ctx, w, r, appErr.StatusCode(), vm)
			return
		}
		if !htmxresp.IsPartial(r) {
			successRedirect(w, r, page.AdminUsersListPath+"/"+targetID+"?notice=role_revoked")
			return
		}
		fresh, getErr := d.currentAdminUserDetailVM(w, r, ctx, locale)
		if getErr != nil {
			httpx.WriteError(w, r, getErr, httpx.RequestID(ctx))
			return
		}
		d.writeAdminUsersDetailSuccess(w, r, ctx, fresh, "role_revoked", "admin_users.notice.role_revoked")
	}
}

func adminUsersTOTPRevokePostHandler(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		principal, ok := sessionActor(r)
		if !ok {
			httpx.WriteError(w, r, core.New(core.CodeUnauthenticated), httpx.RequestID(r.Context()))
			return
		}
		ctx, locale := d.ctx(r)
		_, _, _, canUpdate, _ := d.adminUserPerms(r)
		if !canUpdate || d.Identity == nil {
			httpx.WriteError(w, r, core.New(core.CodeForbidden), httpx.RequestID(ctx))
			return
		}
		if _, appErr := parseForm(w, r, adminUsersFormMaxBytes, "_source"); appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(ctx))
			return
		}
		targetID := r.PathValue("id")
		vm, getErr := d.currentAdminUserDetailVM(w, r, ctx, locale)
		if getErr != nil {
			if htmxresp.IsPartial(r) {
				d.writeAdminUsersFormError(ctx, w, r, getErr.StatusCode(), "admin-users-totp-dialog-form",
					page.AdminUsersListPath+"/"+targetID+"/totp/revoke",
					i18n.T(ctx, "admin_users.totp.revoke_submit"), i18n.T(ctx, "common.cancel"),
					"detail", true, d.adminUsersErrorAlert(ctx, getErr, ""), page.AdminUsersDetailView{})
				return
			}
			httpx.WriteError(w, r, getErr, httpx.RequestID(ctx))
			return
		}
		if appErr := d.Identity.AdminUnbindTOTP(ctx, principal.ActorID, targetID); appErr != nil {
			alert := d.adminUsersErrorAlert(ctx, appErr, "")
			if htmxresp.IsPartial(r) {
				d.writeAdminUsersFormError(ctx, w, r, appErr.StatusCode(), "admin-users-totp-dialog-form",
					page.AdminUsersListPath+"/"+targetID+"/totp/revoke",
					i18n.T(ctx, "admin_users.totp.revoke_submit"), i18n.T(ctx, "common.cancel"),
					"detail", true, alert, vm)
				return
			}
			vm.Alert = alert
			adminUsersDetailRender(d, ctx, w, r, appErr.StatusCode(), vm)
			return
		}
		if targetID == principal.ActorID {
			d.Identity.ApplyAuthCookiesCleared(w)
			successRedirect(w, r, "/login?notice=totp_admin_unbound")
			return
		}
		if !htmxresp.IsPartial(r) {
			successRedirect(w, r, page.AdminUsersListPath+"/"+targetID+"?notice=totp_unbound")
			return
		}
		fresh, getErr := d.currentAdminUserDetailVM(w, r, ctx, locale)
		if getErr != nil {
			httpx.WriteError(w, r, getErr, httpx.RequestID(ctx))
			return
		}
		d.writeAdminUsersDetailSuccess(w, r, ctx, fresh, "totp_unbound", "admin_users.notice.totp_unbound")
	}
}

func adminUsersDeletePostHandler(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		principal, ok := sessionActor(r)
		if !ok {
			httpx.WriteError(w, r, core.New(core.CodeUnauthenticated), httpx.RequestID(r.Context()))
			return
		}
		ctx, locale := d.ctx(r)
		_, _, _, _, canDelete := d.adminUserPerms(r)
		if !canDelete || d.Identity == nil {
			httpx.WriteError(w, r, core.New(core.CodeForbidden), httpx.RequestID(ctx))
			return
		}
		if _, appErr := parseForm(w, r, adminUsersFormMaxBytes, "_source"); appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(ctx))
			return
		}
		targetID := r.PathValue("id")
		source := r.PostFormValue("_source")
		if source == "" {
			source = "detail"
		}
		if appErr := d.Identity.DeleteUser(ctx, principal.ActorID, targetID, nil); appErr != nil {
			vm, getErr := d.currentAdminUserDetailVM(w, r, ctx, locale)
			if getErr != nil {
				httpx.WriteError(w, r, appErr, httpx.RequestID(ctx))
				return
			}
			alert := d.adminUsersErrorAlert(ctx, appErr, "")
			if htmxresp.IsPartial(r) {
				formID := "admin-users-delete-dialog-form"
				if source == "list" {
					formID = "admin-users-delete-" + targetID + "-form"
				}
				d.writeAdminUsersFormError(ctx, w, r, appErr.StatusCode(), formID,
					page.AdminUsersListPath+"/"+targetID+"/delete",
					i18n.T(ctx, "admin_users.delete.submit"), i18n.T(ctx, "common.cancel"),
					source, true, alert, vm)
				return
			}
			vm.Alert = alert
			adminUsersDetailRender(d, ctx, w, r, appErr.StatusCode(), vm)
			return
		}
		if targetID == principal.ActorID {
			d.Identity.ApplyAuthCookiesCleared(w)
			successRedirect(w, r, "/login?notice=self_deleted")
			return
		}
		successRedirect(w, r, page.AdminUsersListPath+"?notice=deleted")
	}
}

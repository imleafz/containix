package server

import (
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"github.com/imleafz/containix/internal/authzadmin"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/i18n"
	"github.com/imleafz/containix/internal/ui/htmxresp"
	"github.com/imleafz/containix/internal/ui/layout"
	"github.com/imleafz/containix/internal/ui/page"
	"github.com/imleafz/containix/internal/ui/primitive"
)

var (
	rolesListRouteMeta = authzUIRouteMeta(RouteIDRolesList, http.MethodGet, page.RolesPath,
		"role:list", httpx.MetaScopeSelf, httpx.MetaCSRFNone, authzUIDenyAudit)
	rolesCreateRouteMeta = authzUIRouteMeta(RouteIDRolesCreate, http.MethodPost, page.RolesPath,
		"membership:manage", httpx.MetaScopeSelf, httpx.MetaCSRFRequired, authzUIWriteAudit)
	rolesUpdateRouteMeta = authzUIRouteMeta(RouteIDRolesUpdate, http.MethodPost, page.RolesPath+"/{id}/update",
		"membership:manage", httpx.MetaScopeSelf, httpx.MetaCSRFRequired, authzUIWriteAudit)
	rolesDeleteRouteMeta = authzUIRouteMeta(RouteIDRolesDelete, http.MethodPost, page.RolesPath+"/{id}/delete",
		"membership:manage", httpx.MetaScopeSelf, httpx.MetaCSRFRequired, authzUIWriteAudit)
)

func registerRolesUIRoutes(reg *httpx.Registry, d uiDeps, svc *authzadmin.Service, log *slog.Logger) error {
	routes := []struct {
		meta    httpx.RouteMeta
		handler http.HandlerFunc
	}{
		{rolesListRouteMeta, uiRolesListHandler(d, svc, log)},
		{rolesCreateRouteMeta, uiRolesCreateHandler(d, svc, log)},
		{rolesUpdateRouteMeta, uiRolesUpdateHandler(d, svc, log)},
		{rolesDeleteRouteMeta, uiRolesDeleteHandler(d, svc, log)},
	}
	for _, rt := range routes {
		if err := reg.Register(rt.meta, rt.handler); err != nil {
			return err
		}
	}
	return nil
}

func rolesShell(p authzPage, w http.ResponseWriter, r *http.Request) layout.ShellProps {
	return p.d.shellProps(w, r.WithContext(p.ctx), p.locale, i18n.TFor(p.locale, "roles.title"), []layout.BreadcrumbItem{
		{Label: i18n.TFor(p.locale, "nav.home"), Href: "/"},
		{Label: i18n.TFor(p.locale, "roles.breadcrumb")},
	})
}

// roleScopeAllowed 从同一访问面服务按单个角色所属作用域判定编辑/删除能力，
// 绝不跨团队或跨通道并集。
func (p authzPage) roleScopeAllowed(r *http.Request, teamID *string, routeID string) bool {
	sel := httpx.ScopeSelection{Kind: httpx.AccessScopePlatform}
	if teamID != nil {
		sel = httpx.ScopeSelection{Kind: httpx.AccessScopeTeam, TeamID: *teamID}
	}
	return p.d.allowedRoutesFor(r, sel)[routeID]
}

func (p authzPage) buildRolesVM(w http.ResponseWriter, r *http.Request, limit, offset int, teamID *string, query url.Values) (page.RolesViewModel, *core.Error) {
	data, appErr := p.svc.ListRoles(p.ctx, p.principal, teamID, limit, offset)
	if appErr != nil {
		return page.RolesViewModel{}, appErr
	}
	teamFilter := ""
	if teamID != nil {
		teamFilter = *teamID
	}
	rows := page.RoleRows(data.Items, p.locale)
	for i, role := range data.Items {
		rows[i].CanEdit = p.roleScopeAllowed(r, role.TeamID, RouteIDRolesUpdate)
		rows[i].CanDelete = p.roleScopeAllowed(r, role.TeamID, RouteIDRolesDelete)
	}
	// 创建表单仅在平台作用域或显式 team_id 的团队作用域允许时出现；
	// 混合团队用户未选 team_id 时不得因某一团队的权力而误显全局创建表单。
	canCreate := p.roleScopeAllowed(r, teamID, RouteIDRolesCreate)
	createHint := ""
	if !canCreate {
		createHint = i18n.TFor(p.locale, "roles.create_requires_scope")
	}
	return page.RolesViewModel{
		Shell:          rolesShell(p, w, r),
		Roles:          rows,
		Catalog:        page.CatalogActionViews(),
		Pagination:     page.FormatAuthzPaginationQuery(page.RolesPath, data.Pagination, limit, offset, query),
		CanManage:      canCreate,
		CreateTeamID:   teamFilter,
		CreateTeamRole: teamFilter != "",
		CreateHint:     createHint,
	}, nil
}

func uiRolesListHandler(d uiDeps, svc *authzadmin.Service, log *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, appErr := newAuthzPage(w, r, d, svc, log)
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
			return
		}
		values, appErr := parseAuthzQuery(r, "limit", "offset", "team_id")
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(p.ctx))
			return
		}
		pg, pageErrs := core.ParseOffsetPage(values.Get("limit"), values.Get("offset"))
		if len(pageErrs) > 0 {
			httpx.WriteError(w, r, core.ValidationError(pageErrs...), httpx.RequestID(p.ctx))
			return
		}
		var teamID *string
		if raw := strings.TrimSpace(values.Get("team_id")); raw != "" {
			if !core.ValidateUUIDv7(raw) {
				httpx.WriteError(w, r, core.ValidationError(core.FieldError{
					Field: "team_id", Code: core.FieldInvalidFormat,
				}), httpx.RequestID(p.ctx))
				return
			}
			teamID = &raw
		}
		vm, appErr := p.buildRolesVM(w, r, pg.Limit, pg.Offset, teamID, values)
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(p.ctx))
			return
		}
		renderAuthzDual(p.ctx, w, r, log, "page.render_failed", page.RolesDocument(vm), page.RolesResultsFragment(vm))
	}
}

func (p authzPage) writeRolesError(w http.ResponseWriter, r *http.Request, formID string, appErr *core.Error, teamID *string, mutate func(*page.RolesViewModel)) {
	p.writeAuthzRequestError(w, r, formID, appErr, func(status int, pageErr *primitive.FormErrorsProps) {
		vm, reloadErr := p.buildRolesVM(w, r, core.DefaultLimit, 0, teamID, teamQuery(teamID))
		if reloadErr != nil {
			httpx.WriteError(w, r, reloadErr, httpx.RequestID(p.ctx))
			return
		}
		vm.PageErrors = pageErr
		if appErr != nil && appErr.Code == core.CodeValidationError {
			fields := primitive.TranslateFieldErrorsFor(p.locale, appErr.Fields, page.AuthzFieldLabels(p.locale), formID)
			summary := &primitive.FormErrorsProps{
				FormID:    formID,
				ErrorCode: string(appErr.Code),
				Title:     i18n.TFor(p.locale, "form.errors_title"),
				Fields:    fields,
			}
			if formID == page.RoleCreateFormID {
				vm.CreateState.Errors = summary
			} else if id, ok := strings.CutPrefix(formID, "role-edit-"); ok {
				if vm.RoleErrors == nil {
					vm.RoleErrors = map[string]*primitive.FormErrorsProps{}
				}
				vm.RoleErrors[id] = summary
			}
		}
		if mutate != nil {
			mutate(&vm)
		}
		if err := htmxresp.Render(p.ctx, w, status, page.RolesDocument(vm)); err != nil {
			p.writeRenderFailure(w, r, appErr)
		}
	})
}

func teamQuery(teamID *string) url.Values {
	q := url.Values{}
	if teamID != nil {
		q.Set("team_id", *teamID)
	}
	return q
}

func uiRolesCreateHandler(d uiDeps, svc *authzadmin.Service, log *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, appErr := newAuthzPage(w, r, d, svc, log)
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
			return
		}
		form, appErr := parseAuthzMultiForm(w, r, []string{"permissions"}, "name", "description", "team_id", "permissions")
		if appErr != nil {
			p.writeRolesError(w, r, page.RoleCreateFormID, appErr, nil, nil)
			return
		}
		name, description := form.Get("name"), form.Get("description")
		var teamID *string
		if raw := strings.TrimSpace(form.Get("team_id")); raw != "" {
			teamID = &raw
		}
		selected := append([]string(nil), form["permissions"]...)
		role, appErr := p.svc.CreateRole(p.ctx, p.principal, authzadmin.CreateRoleInput{
			TeamID: teamID, Name: name, Description: description, Permissions: selected,
		})
		if appErr != nil {
			p.writeRolesError(w, r, page.RoleCreateFormID, appErr, teamID, func(vm *page.RolesViewModel) {
				vm.CreateName = name
				vm.CreateDesc = description
				vm.CreateTeamID = form.Get("team_id")
				vm.SelectedPermissions = selected
			})
			return
		}
		vm, appErr := p.buildRolesVM(w, r, core.DefaultLimit, 0, role.TeamID, teamQuery(role.TeamID))
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(p.ctx))
			return
		}
		p.writeSuccess(w, r, "roles.saved", []htmxresp.Partial{
			{Target: "#" + page.RolesListID, Swap: "outerHTML", Content: page.RolesResultsFragment(vm)},
			{Target: "#" + page.RoleCreateFormID, Swap: "outerHTML", Content: page.RoleCreateForm(vm)},
		}, rolesRedirectURL(role.TeamID))
	}
}

func rolesRedirectURL(teamID *string) string {
	if teamID != nil {
		return page.RolesPath + "?team_id=" + *teamID
	}
	return page.RolesPath
}

func uiRolesUpdateHandler(d uiDeps, svc *authzadmin.Service, log *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, appErr := newAuthzPage(w, r, d, svc, log)
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
			return
		}
		id := r.PathValue("id")
		formID := "role-edit-" + page.SanitizeID(id)
		form, appErr := parseAuthzMultiForm(w, r, []string{"permissions"}, "_etag", "name", "description", "permissions")
		if appErr != nil {
			p.writeRolesError(w, r, formID, appErr, nil, nil)
			return
		}
		name, description := form.Get("name"), form.Get("description")
		perms := append([]string(nil), form["permissions"]...)
		role, _, appErr := p.svc.UpdateRole(p.ctx, p.principal, id, authzadmin.UpdateRoleInput{
			Name: &name, Description: &description, Permissions: &perms, IfMatch: authzIfMatch(form),
		})
		if appErr != nil {
			p.writeRolesError(w, r, formID, appErr, nil, nil)
			return
		}
		vm, appErr := p.buildRolesVM(w, r, core.DefaultLimit, 0, role.TeamID, teamQuery(role.TeamID))
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(p.ctx))
			return
		}
		p.writeSuccess(w, r, "roles.saved", []htmxresp.Partial{
			{Target: "#" + page.RolesListID, Swap: "outerHTML", Content: page.RolesResultsFragment(vm)},
		}, rolesRedirectURL(role.TeamID))
	}
}

func uiRolesDeleteHandler(d uiDeps, svc *authzadmin.Service, log *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, appErr := newAuthzPage(w, r, d, svc, log)
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
			return
		}
		id := r.PathValue("id")
		formID := "role-delete-" + page.SanitizeID(id) + "-dialog-form"
		if _, appErr := parseAuthzForm(w, r); appErr != nil {
			p.writeRolesError(w, r, formID, appErr, nil, nil)
			return
		}
		if appErr := p.svc.DeleteRole(p.ctx, p.principal, id, nil); appErr != nil {
			p.writeRolesError(w, r, formID, appErr, nil, nil)
			return
		}
		var teamID *string
		if raw := strings.TrimSpace(r.URL.Query().Get("team_id")); core.ValidateUUIDv7(raw) {
			teamID = &raw
		}
		vm, appErr := p.buildRolesVM(w, r, core.DefaultLimit, 0, teamID, r.URL.Query())
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(p.ctx))
			return
		}
		p.writeSuccess(w, r, "roles.saved", []htmxresp.Partial{
			{Target: "#" + page.RolesListID, Swap: "outerHTML", Content: page.RolesResultsFragment(vm)},
		}, rolesRedirectURL(teamID))
	}
}

package server

import (
	"log/slog"
	"net/http"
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

func (p authzPage) buildRolesVM(w http.ResponseWriter, r *http.Request, limit, offset int, teamID *string) (page.RolesViewModel, *core.Error) {
	data, appErr := p.svc.ListRoles(p.ctx, p.principal, teamID, limit, offset)
	if appErr != nil {
		return page.RolesViewModel{}, appErr
	}
	allowed := p.d.allowedRoutes(r)
	teamFilter := ""
	if teamID != nil {
		teamFilter = *teamID
	}
	return page.RolesViewModel{
		Shell:        rolesShell(p, w, r),
		Roles:        page.RoleRows(data.Items, p.locale),
		Catalog:      page.CatalogActionViews(),
		Pagination:   page.FormatAuthzPagination(page.RolesPath, data.Pagination, limit, offset),
		CanManage:    allowed[RouteIDRolesCreate],
		CreateTeamID: teamFilter,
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
		limit := page.ParseAuthzPageInt(values.Get("limit"), core.DefaultLimit)
		offset := page.ParseAuthzPageInt(values.Get("offset"), 0)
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
		vm, appErr := p.buildRolesVM(w, r, limit, offset, teamID)
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(p.ctx))
			return
		}
		renderAuthzDual(p.ctx, w, r, log, "page.render_failed", page.RolesDocument(vm), page.RolesResultsFragment(vm))
	}
}

func parseRolePermissions(raw string) []string {
	return authzSplitCSV(strings.NewReplacer("\n", ",", "\r", ",", ";", ",", "\t", ",").Replace(raw))
}

func (p authzPage) writeRolesError(w http.ResponseWriter, r *http.Request, formID string, appErr *core.Error, mutate func(*page.RolesViewModel)) {
	p.writeAuthzRequestError(w, r, formID, appErr, func(status int, pageErr *primitive.FormErrorsProps) {
		vm, reloadErr := p.buildRolesVM(w, r, core.DefaultLimit, 0, nil)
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

func uiRolesCreateHandler(d uiDeps, svc *authzadmin.Service, log *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, appErr := newAuthzPage(w, r, d, svc, log)
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
			return
		}
		form, appErr := parseAuthzForm(w, r, "name", "description", "team_id", "permissions")
		if appErr != nil {
			p.writeRolesError(w, r, page.RoleCreateFormID, appErr, nil)
			return
		}
		name, description := form.Get("name"), form.Get("description")
		var teamID *string
		if raw := strings.TrimSpace(form.Get("team_id")); raw != "" {
			teamID = &raw
		}
		_, appErr = p.svc.CreateRole(p.ctx, p.principal, authzadmin.CreateRoleInput{
			TeamID: teamID, Name: name, Description: description,
			Permissions: parseRolePermissions(form.Get("permissions")),
		})
		if appErr != nil {
			p.writeRolesError(w, r, page.RoleCreateFormID, appErr, func(vm *page.RolesViewModel) {
				vm.CreateName = name
				vm.CreateDesc = description
				vm.CreateTeamID = form.Get("team_id")
			})
			return
		}
		vm, appErr := p.buildRolesVM(w, r, core.DefaultLimit, 0, nil)
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(p.ctx))
			return
		}
		p.writeSuccess(w, r, "roles.saved", []htmxresp.Partial{
			{Target: "#" + page.RolesListID, Swap: "outerHTML", Content: page.RolesResultsFragment(vm)},
			{Target: "#" + page.RoleCreateFormID, Swap: "outerHTML", Content: page.RoleCreateForm(vm)},
		}, page.RolesPath)
	}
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
		form, appErr := parseAuthzForm(w, r, "_etag", "name", "description", "permissions")
		if appErr != nil {
			p.writeRolesError(w, r, formID, appErr, nil)
			return
		}
		name, description := form.Get("name"), form.Get("description")
		perms := parseRolePermissions(form.Get("permissions"))
		_, _, appErr = p.svc.UpdateRole(p.ctx, p.principal, id, authzadmin.UpdateRoleInput{
			Name: &name, Description: &description, Permissions: &perms, IfMatch: authzIfMatch(form),
		})
		if appErr != nil {
			p.writeRolesError(w, r, formID, appErr, nil)
			return
		}
		vm, appErr := p.buildRolesVM(w, r, core.DefaultLimit, 0, nil)
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(p.ctx))
			return
		}
		p.writeSuccess(w, r, "roles.saved", []htmxresp.Partial{
			{Target: "#" + page.RolesListID, Swap: "outerHTML", Content: page.RolesResultsFragment(vm)},
		}, page.RolesPath)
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
			p.writeRolesError(w, r, formID, appErr, nil)
			return
		}
		if appErr := p.svc.DeleteRole(p.ctx, p.principal, id, nil); appErr != nil {
			p.writeRolesError(w, r, formID, appErr, nil)
			return
		}
		vm, appErr := p.buildRolesVM(w, r, core.DefaultLimit, 0, nil)
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(p.ctx))
			return
		}
		p.writeSuccess(w, r, "roles.saved", []htmxresp.Partial{
			{Target: "#" + page.RolesListID, Swap: "outerHTML", Content: page.RolesResultsFragment(vm)},
		}, page.RolesPath)
	}
}

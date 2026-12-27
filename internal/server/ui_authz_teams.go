package server

import (
	"context"
	"log/slog"
	"net/http"
	"strings"

	"github.com/a-h/templ"
	"github.com/imleafz/containix/internal/authzadmin"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/i18n"
	"github.com/imleafz/containix/internal/ui/htmxresp"
	"github.com/imleafz/containix/internal/ui/layout"
	"github.com/imleafz/containix/internal/ui/page"
	"github.com/imleafz/containix/internal/ui/primitive"
	"github.com/imleafz/containix/internal/web"
)

var (
	teamsListRouteMeta = authzUIRouteMeta(RouteIDTeamsList, http.MethodGet, page.TeamsPath,
		"team:list", httpx.MetaScopePlatform, httpx.MetaCSRFNone, authzUIDenyAudit)
	teamsCreateRouteMeta = authzUIRouteMeta(RouteIDTeamsCreate, http.MethodPost, page.TeamsPath,
		"team:create", httpx.MetaScopePlatform, httpx.MetaCSRFRequired, authzUIWriteAudit)
	teamsDetailRouteMeta = authzUIRouteMeta(RouteIDTeamsDetail, http.MethodGet, page.TeamsPath+"/{id}",
		"team:read", httpx.MetaScopeTeam, httpx.MetaCSRFNone, authzUIDenyAudit)
	teamsUpdateRouteMeta = authzUIRouteMeta(RouteIDTeamsUpdate, http.MethodPost, page.TeamsPath+"/{id}/update",
		"team:update", httpx.MetaScopeTeam, httpx.MetaCSRFRequired, authzUIWriteAudit)
	teamsDeleteRouteMeta = authzUIRouteMeta(RouteIDTeamsDelete, http.MethodPost, page.TeamsPath+"/{id}/delete",
		"team:delete", httpx.MetaScopeTeam, httpx.MetaCSRFRequired, authzUIWriteAudit)
	teamMembersAddRouteMeta = authzUIRouteMeta(RouteIDTeamMembersAdd, http.MethodPost, page.TeamsPath+"/{id}/members",
		"membership:manage", httpx.MetaScopeTeam, httpx.MetaCSRFRequired, authzUIWriteAudit)
	teamMembersUpdateRouteMeta = authzUIRouteMeta(RouteIDTeamMembersUpdate, http.MethodPost, page.TeamsPath+"/{id}/members/{userId}/update",
		"membership:manage", httpx.MetaScopeTeam, httpx.MetaCSRFRequired, authzUIWriteAudit)
	teamMembersRemoveRouteMeta = authzUIRouteMeta(RouteIDTeamMembersRemove, http.MethodPost, page.TeamsPath+"/{id}/members/{userId}/delete",
		"membership:manage", httpx.MetaScopeTeam, httpx.MetaCSRFRequired, authzUIWriteAudit)
	teamAPIKeysCreateRouteMeta = authzUIRouteMeta(RouteIDTeamAPIKeysCreate, http.MethodPost, page.TeamsPath+"/{id}/api-keys",
		"membership:manage", httpx.MetaScopeTeam, httpx.MetaCSRFRequired, authzUIWriteAudit)
	teamAPIKeysRevokeRouteMeta = authzUIRouteMeta(RouteIDTeamAPIKeysRevoke, http.MethodPost, page.TeamsPath+"/{id}/api-keys/{keyId}/revoke",
		"membership:manage", httpx.MetaScopeTeam, httpx.MetaCSRFRequired, authzUIWriteAudit)
)

func registerTeamsUIRoutes(reg *httpx.Registry, d uiDeps, svc *authzadmin.Service, log *slog.Logger) error {
	routes := []struct {
		meta    httpx.RouteMeta
		handler http.HandlerFunc
	}{
		{teamsListRouteMeta, uiTeamsListHandler(d, svc, log)},
		{teamsCreateRouteMeta, uiTeamsCreateHandler(d, svc, log)},
		{teamsDetailRouteMeta, uiTeamsDetailHandler(d, svc, log)},
		{teamsUpdateRouteMeta, uiTeamsUpdateHandler(d, svc, log)},
		{teamsDeleteRouteMeta, uiTeamsDeleteHandler(d, svc, log)},
		{teamMembersAddRouteMeta, uiTeamMembersAddHandler(d, svc, log)},
		{teamMembersUpdateRouteMeta, uiTeamMembersUpdateHandler(d, svc, log)},
		{teamMembersRemoveRouteMeta, uiTeamMembersRemoveHandler(d, svc, log)},
		{teamAPIKeysCreateRouteMeta, uiTeamAPIKeysCreateHandler(d, svc, log)},
		{teamAPIKeysRevokeRouteMeta, uiTeamAPIKeysRevokeHandler(d, svc, log)},
	}
	for _, rt := range routes {
		if err := reg.Register(rt.meta, rt.handler); err != nil {
			return err
		}
	}
	return nil
}

func teamsShell(p *authzPage, w http.ResponseWriter, r *http.Request, title, current string) layout.ShellProps {
	return p.d.shellProps(w, r.WithContext(p.ctx), p.locale, title, []layout.BreadcrumbItem{
		{Label: i18n.TFor(p.locale, "nav.home"), Href: "/"},
		{Label: i18n.TFor(p.locale, "teams.breadcrumb"), Href: page.TeamsPath},
		{Label: current},
	})
}

func uiTeamsListHandler(d uiDeps, svc *authzadmin.Service, log *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, appErr := newAuthzPage(w, r, d, svc, log)
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
			return
		}
		values, appErr := parseAuthzQuery(r, "q", "limit", "offset")
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(p.ctx))
			return
		}
		pg, pageErrs := core.ParseOffsetPage(values.Get("limit"), values.Get("offset"))
		if len(pageErrs) > 0 {
			httpx.WriteError(w, r, core.ValidationError(pageErrs...), httpx.RequestID(p.ctx))
			return
		}
		limit, offset := pg.Limit, pg.Offset
		data, appErr := p.svc.ListTeamsFiltered(p.ctx, p.principal, limit, offset, values.Get("q"))
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(p.ctx))
			return
		}
		allowed := p.d.allowedRoutes(r)
		vm := page.BuildTeamsViewModel(page.TeamsViewModel{
			Shell:      teamsShell(p, w, r, i18n.TFor(p.locale, "teams.title"), i18n.TFor(p.locale, "authz.breadcrumb")),
			Query:      values.Get("q"),
			Items:      page.TeamRows(data.Items, p.locale),
			Pagination: page.FormatAuthzPaginationQuery(page.TeamsPath, data.Pagination, limit, offset, values),
			CanCreate:  allowed[RouteIDTeamsCreate],
		})
		renderAuthzDual(p.ctx, w, r, log, "page.render_failed", page.TeamsDocument(vm), page.TeamsResultsFragment(vm))
	}
}

func uiTeamsCreateHandler(d uiDeps, svc *authzadmin.Service, log *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, appErr := newAuthzPage(w, r, d, svc, log)
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
			return
		}
		form, appErr := parseAuthzForm(w, r, "name", "description")
		if appErr != nil {
			p.writeTeamListError(w, r, page.TeamCreateFormID, appErr, form.Get("name"), form.Get("description"))
			return
		}
		detail, appErr := p.svc.CreateTeam(p.ctx, p.principal, authzadmin.CreateTeamInput{
			Name: form.Get("name"), Description: form.Get("description"),
		})
		if appErr != nil {
			p.writeTeamListError(w, r, page.TeamCreateFormID, appErr, form.Get("name"), form.Get("description"))
			return
		}
		allowed := p.d.allowedRoutes(r)
		fresh, listErr := p.svc.ListTeamsFiltered(p.ctx, p.principal, core.DefaultLimit, 0, "")
		if listErr != nil {
			httpx.WriteError(w, r, listErr, httpx.RequestID(p.ctx))
			return
		}
		vm := page.BuildTeamsViewModel(page.TeamsViewModel{
			Shell:      teamsShell(p, w, r, i18n.TFor(p.locale, "teams.title"), i18n.TFor(p.locale, "authz.breadcrumb")),
			Items:      page.TeamRows(fresh.Items, p.locale),
			Pagination: page.FormatAuthzPagination(page.TeamsPath, fresh.Pagination, core.DefaultLimit, 0),
			CanCreate:  allowed[RouteIDTeamsCreate],
		})
		p.writeSuccess(w, r, "teams.detail.saved", []htmxresp.Partial{
			{Target: "#" + page.TeamsListID, Swap: "outerHTML", Content: page.TeamsResultsFragment(vm)},
			{Target: "#" + page.TeamCreateFormID, Swap: "outerHTML", Content: page.TeamsCreateForm(vm)},
		}, page.TeamsAction(detail.ID))
	}
}

func (p *authzPage) writeTeamListError(w http.ResponseWriter, r *http.Request, formID string, appErr *core.Error, name, description string) {
	p.writeAuthzRequestError(w, r, formID, appErr, func(status int, pageErr *primitive.FormErrorsProps) {
		allowed := p.d.allowedRoutes(r)
		var formErr *primitive.FormErrorsProps
		if appErr != nil && appErr.Code == core.CodeValidationError {
			fields := primitive.TranslateFieldErrorsFor(p.locale, appErr.Fields, page.AuthzFieldLabels(p.locale), formID)
			formErr = &primitive.FormErrorsProps{
				FormID:    formID,
				ErrorCode: string(appErr.Code),
				Title:     i18n.TFor(p.locale, "form.errors_title"),
				Fields:    fields,
			}
		}
		vm := page.BuildTeamsViewModel(page.TeamsViewModel{
			Shell:       teamsShell(p, w, r, i18n.TFor(p.locale, "teams.title"), i18n.TFor(p.locale, "authz.breadcrumb")),
			CanCreate:   allowed[RouteIDTeamsCreate],
			CreateName:  name,
			CreateDesc:  description,
			PageErrors:  pageErr,
			CreateState: page.AuthzFormState{Errors: formErr},
		})
		if err := htmxresp.Render(p.ctx, w, status, page.TeamsDocument(vm)); err != nil {
			p.writeRenderFailure(w, r, appErr)
		}
	})
}

func (p *authzPage) buildTeamDetailVM(w http.ResponseWriter, r *http.Request, id string) (page.TeamDetailViewModel, *core.Error) {
	detail, etag, appErr := p.svc.GetTeam(p.ctx, p.principal, id)
	if appErr != nil {
		return page.TeamDetailViewModel{}, appErr
	}
	teamID := id
	roles, rolesErr := p.svc.ListRoles(p.ctx, p.principal, &teamID, 200, 0)
	roleRows := []page.RoleRowView{}
	if rolesErr == nil {
		roleRows = page.RoleRows(roles.Items, p.locale)
	} else if rolesErr.Code != core.CodeForbidden {
		return page.TeamDetailViewModel{}, rolesErr
	}
	allowed := p.d.allowedRoutesFor(r, httpx.ScopeSelection{Kind: httpx.AccessScopeTeam, TeamID: id})
	roleOptions := make([]primitive.SelectOption, 0, len(roleRows))
	for _, role := range roleRows {
		roleOptions = append(roleOptions, primitive.SelectOption{Value: role.ID, Label: role.Name})
	}
	vm := page.TeamDetailViewModel{
		Shell:            teamsShell(p, w, r, i18n.TFor(p.locale, "teams.detail.title"), detail.Name),
		TeamRoleOptions:  roleOptions,
		Team:             authzadmin.Team{ID: detail.ID, Name: detail.Name, Description: detail.Description, CreatedAt: detail.CreatedAt, UpdatedAt: detail.UpdatedAt, DeletedAt: detail.DeletedAt},
		ETag:             etag,
		Members:          page.TeamMemberRows(detail.Members, p.locale),
		Roles:            roleRows,
		CanEdit:          allowed[RouteIDTeamsUpdate],
		CanDelete:        allowed[RouteIDTeamsDelete],
		CanManageMembers: allowed[RouteIDTeamMembersAdd],
		CanManageAPIKeys: allowed[RouteIDTeamAPIKeysCreate],
		EditName:         detail.Name,
		EditDesc:         detail.Description,
	}
	if vm.CanManageAPIKeys {
		section, ok := p.d.webDeps.TeamAPIKeysSection(p.ctx, p.csrf, p.locale, id, p.principal.ActorID, nil, "", nil, "", nil)
		if !ok {
			// 访问面允许但服务层无团队授予权限（如平台管理员非该团队成员）时整块隐藏，
			// 不展示空表单/空列表误导，与 service 403 裁决保持一致。
			vm.CanManageAPIKeys = false
		} else {
			vm.APIKeys = section
		}
	}
	return vm, nil
}

func uiTeamsDetailHandler(d uiDeps, svc *authzadmin.Service, log *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, appErr := newAuthzPage(w, r, d, svc, log)
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
			return
		}
		id := r.PathValue("id")
		if _, appErr := parseAuthzQuery(r); appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(p.ctx))
			return
		}
		vm, appErr := p.buildTeamDetailVM(w, r, id)
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(p.ctx))
			return
		}
		// 无论是否具备团队密钥管理权限，团队页 GET 一律读取并清除一次性令牌 Cookie。
		if token := web.ConsumeOneTimeAPIKeyCookie(w, r, p.principal.ActorID); token != "" && vm.CanManageAPIKeys {
			vm.APIKeys.Created = page.OneTimeAPIKeyCreatedView(token, p.locale)
		}
		renderAuthzDual(p.ctx, w, r, log, "page.render_failed", page.TeamDetailDocument(vm), page.TeamMembersFragment(vm))
	}
}

func (p authzPage) writeTeamDetailError(w http.ResponseWriter, r *http.Request, id, formID string, appErr *core.Error, mutate func(*page.TeamDetailViewModel)) {
	p.writeAuthzRequestError(w, r, formID, appErr, func(status int, pageErr *primitive.FormErrorsProps) {
		vm, reloadErr := p.buildTeamDetailVM(w, r, id)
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
			switch formID {
			case page.TeamEditFormID:
				vm.EditState.Errors = summary
			case page.TeamMemberAddFormID:
				vm.AddMemberState.Errors = summary
			}
		}
		if mutate != nil {
			mutate(&vm)
		}
		if err := htmxresp.Render(p.ctx, w, status, page.TeamDetailDocument(vm)); err != nil {
			p.writeRenderFailure(w, r, appErr)
		}
	})
}

func (p authzPage) writeTeamMembersSuccess(w http.ResponseWriter, r *http.Request, id, noticeKey string) {
	vm, appErr := p.buildTeamDetailVM(w, r, id)
	if appErr != nil {
		httpx.WriteError(w, r, appErr, httpx.RequestID(p.ctx))
		return
	}
	p.writeSuccess(w, r, noticeKey, []htmxresp.Partial{
		{Target: "#" + page.TeamMembersID, Swap: "outerHTML", Content: page.TeamMembersFragment(vm)},
		{Target: "#" + page.TeamEditFormID, Swap: "outerHTML", Content: page.TeamEditFormFragment(vm)},
	}, page.TeamsAction(id))
}

func uiTeamsUpdateHandler(d uiDeps, svc *authzadmin.Service, log *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, appErr := newAuthzPage(w, r, d, svc, log)
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
			return
		}
		id := r.PathValue("id")
		form, appErr := parseAuthzForm(w, r, "_etag", "name", "description")
		if appErr != nil {
			p.writeTeamDetailError(w, r, id, page.TeamEditFormID, appErr, nil)
			return
		}
		name := form.Get("name")
		description := form.Get("description")
		_, _, appErr = p.svc.UpdateTeam(p.ctx, p.principal, id, authzadmin.UpdateTeamInput{
			Name: &name, Description: &description, IfMatch: authzIfMatch(form),
		})
		if appErr != nil {
			p.writeTeamDetailError(w, r, id, page.TeamEditFormID, appErr, func(vm *page.TeamDetailViewModel) {
				vm.EditName = name
				vm.EditDesc = description
			})
			return
		}
		vm, appErr := p.buildTeamDetailVM(w, r, id)
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(p.ctx))
			return
		}
		vm.Notice = i18n.TFor(p.locale, "teams.detail.saved")
		p.writeSuccess(w, r, "teams.detail.saved", []htmxresp.Partial{
			{Target: "#" + page.TeamEditFormID, Swap: "outerHTML", Content: page.TeamEditFormFragment(vm)},
		}, page.TeamsAction(id))
	}
}

func uiTeamsDeleteHandler(d uiDeps, svc *authzadmin.Service, log *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, appErr := newAuthzPage(w, r, d, svc, log)
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
			return
		}
		id := r.PathValue("id")
		if _, appErr := parseAuthzForm(w, r); appErr != nil {
			p.writeTeamDetailError(w, r, id, page.TeamDeleteFormID+"-dialog-form", appErr, nil)
			return
		}
		if appErr := p.svc.DeleteTeam(p.ctx, p.principal, id, nil); appErr != nil {
			p.writeTeamDetailError(w, r, id, page.TeamDeleteFormID+"-dialog-form", appErr, nil)
			return
		}
		p.writeSuccess(w, r, "teams.detail.deleted", []htmxresp.Partial{
			{Target: "#team-detail-content", Swap: "outerHTML", Content: page.DeletedTeamFragment(i18n.TFor(p.locale, "teams.detail.deleted"))},
		}, page.TeamsPath)
	}
}

func uiTeamMembersAddHandler(d uiDeps, svc *authzadmin.Service, log *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, appErr := newAuthzPage(w, r, d, svc, log)
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
			return
		}
		id := r.PathValue("id")
		form, appErr := parseAuthzMultiForm(w, r, []string{"role_ids"}, "user_id", "role", "role_ids")
		if appErr != nil {
			p.writeTeamDetailError(w, r, id, page.TeamMemberAddFormID, appErr, nil)
			return
		}
		userID, role := form.Get("user_id"), form.Get("role")
		// 显式空切片表示清除已有团队角色（service 保留 owner 内置角色规则）。
		parsed := authzSplitCSV(strings.Join(form["role_ids"], ","))
		roleIDs := &parsed
		_, appErr = p.svc.AddTeamMember(p.ctx, p.principal, id, authzadmin.AddTeamMemberInput{
			UserID: userID, Role: role, RoleIDs: roleIDs,
		})
		if appErr != nil {
			p.writeTeamDetailError(w, r, id, page.TeamMemberAddFormID, appErr, func(vm *page.TeamDetailViewModel) {
				vm.AddUserID = userID
			})
			return
		}
		p.writeTeamMembersSuccess(w, r, id, "teams.detail.saved")
	}
}

func uiTeamMembersUpdateHandler(d uiDeps, svc *authzadmin.Service, log *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, appErr := newAuthzPage(w, r, d, svc, log)
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
			return
		}
		id, userID := r.PathValue("id"), r.PathValue("userId")
		formID := "team-member-role-" + page.SanitizeID(userID)
		form, appErr := parseAuthzMultiForm(w, r, []string{"role_ids"}, "role", "role_ids")
		if appErr != nil {
			p.writeTeamDetailError(w, r, id, formID, appErr, nil)
			return
		}
		role := form.Get("role")
		// 显式空切片表示清除已有团队角色（service 保留 owner 内置角色规则）。
		parsed := authzSplitCSV(strings.Join(form["role_ids"], ","))
		roleIDs := &parsed
		_, appErr = p.svc.UpdateTeamMember(p.ctx, p.principal, id, userID, authzadmin.UpdateTeamMemberInput{
			Role: &role, RoleIDs: roleIDs,
		})
		if appErr != nil {
			p.writeTeamDetailError(w, r, id, formID, appErr, nil)
			return
		}
		p.writeTeamMembersSuccess(w, r, id, "teams.detail.saved")
	}
}

func uiTeamMembersRemoveHandler(d uiDeps, svc *authzadmin.Service, log *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, appErr := newAuthzPage(w, r, d, svc, log)
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
			return
		}
		id, userID := r.PathValue("id"), r.PathValue("userId")
		formID := "team-member-remove-" + page.SanitizeID(userID) + "-dialog-form"
		if _, appErr := parseAuthzForm(w, r); appErr != nil {
			p.writeTeamDetailError(w, r, id, formID, appErr, nil)
			return
		}
		if appErr := p.svc.RemoveTeamMember(p.ctx, p.principal, id, userID); appErr != nil {
			p.writeTeamDetailError(w, r, id, formID, appErr, nil)
			return
		}
		p.writeTeamMembersSuccess(w, r, id, "teams.detail.saved")
	}
}

// renderAuthzDual 统一缓冲渲染整页或定向片段；渲染失败回退通用 500。
func renderAuthzDual(ctx context.Context, w http.ResponseWriter, r *http.Request, log *slog.Logger, event string, full, fragment templ.Component) {
	if err := htmxresp.RenderDual(ctx, w, r, full, fragment); err != nil {
		if log != nil {
			log.Error("render authz page failed", "event", event, "error_class", "render_failed")
		}
		httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(ctx))
	}
}

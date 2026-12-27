package server

import (
	"log/slog"
	"net/http"

	"github.com/imleafz/containix/internal/authzadmin"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/ui/htmxresp"
	"github.com/imleafz/containix/internal/ui/page"
	"github.com/imleafz/containix/internal/ui/primitive"
	"github.com/imleafz/containix/internal/web"
)

// 团队 API Key 页面/片段写 handler：仅做表单绑定、调用与 JSON API 相同的
// identity.Service（授权上限/审计/令牌生成）与定向片段响应，不重复 SQL/业务规则。

func uiTeamAPIKeysCreateHandler(d uiDeps, svc *authzadmin.Service, log *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, appErr := newAuthzPage(w, r, d, svc, log)
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
			return
		}
		id := r.PathValue("id")
		form, appErr := parseAuthzMultiForm(w, r, []string{"permissions"}, "name", "team_id", "permissions", "expires_at")
		if appErr != nil {
			p.writeTeamAPIKeyCreateError(w, r, id, appErr, "", nil, "")
			return
		}
		name := form.Get("name")
		perms := form["permissions"]
		expiresLocal := form.Get("expires_at")
		if teamID := form.Get("team_id"); teamID != id {
			appErr = core.ValidationError(core.FieldError{Field: "team_id", Code: core.FieldConflict})
			p.writeTeamAPIKeyCreateError(w, r, id, appErr, name, perms, expiresLocal)
			return
		}
		expiresAt, fieldErr := web.ParseAPIKeyExpiresLocal(expiresLocal)
		if fieldErr != nil {
			p.writeTeamAPIKeyCreateError(w, r, id, core.ValidationError(*fieldErr), name, perms, expiresLocal)
			return
		}
		teamID := id
		created, appErr := p.d.identity.CreateAPIKey(p.ctx, p.principal.ActorID, identity.CreateAPIKeyInput{
			Name:        name,
			Scope:       "team",
			TeamID:      &teamID,
			Permissions: perms,
			ExpiresAt:   expiresAt,
		})
		if appErr != nil {
			p.writeTeamAPIKeyCreateError(w, r, id, appErr, name, perms, expiresLocal)
			return
		}
		section, ok := p.d.webDeps.TeamAPIKeysSection(p.ctx, p.csrf, p.locale, id, p.principal.ActorID,
			&created, "", nil, "", nil)
		if !ok {
			httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(p.ctx))
			return
		}
		if !htmxresp.IsPartial(r) {
			vm, reloadErr := p.buildTeamDetailVM(w, r, id)
			if reloadErr != nil {
				httpx.WriteError(w, r, reloadErr, httpx.RequestID(p.ctx))
				return
			}
			if vm.CanManageAPIKeys {
				vm.APIKeys.Created = web.APIKeyCreatedViewModel(created, p.locale)
			}
			if err := htmxresp.Render(p.ctx, w, http.StatusOK, page.TeamDetailDocument(vm)); err != nil {
				p.writeRenderFailure(w, r, core.New(core.CodeInternalError))
			}
			return
		}
		p.writeSuccess(w, r, "apikeys.created_toast", []htmxresp.Partial{
			{Target: "#" + page.TeamAPIKeysID, Swap: "outerHTML", Content: page.TeamAPIKeysFragment(section)},
		}, page.TeamsAction(id))
	}
}

func (p *authzPage) writeTeamAPIKeyCreateError(w http.ResponseWriter, r *http.Request, id string,
	appErr *core.Error, name string, perms []string, expiresLocal string) {
	labels := page.APIKeyFieldLabels(p.locale)
	if htmxresp.IsPartial(r) {
		if appErr.Code == core.CodeValidationError {
			if err := htmxresp.WriteValidation(p.ctx, w, r, page.TeamAPIKeyFormID, appErr.Fields, labels); err != nil {
				p.writeRenderFailure(w, r, appErr)
			}
			return
		}
		summary := web.APIKeyFragmentError(p.locale, page.TeamAPIKeyFormID, appErr)
		if err := htmxresp.Render(p.ctx, w, appErr.StatusCode(), primitive.FormErrors(summary)); err != nil {
			p.writeRenderFailure(w, r, appErr)
		}
		return
	}
	vm, reloadErr := p.buildTeamDetailVM(w, r, id)
	if reloadErr != nil {
		httpx.WriteError(w, r, reloadErr, httpx.RequestID(p.ctx))
		return
	}
	if vm.CanManageAPIKeys {
		grantable := make([]string, 0, len(vm.APIKeys.PermissionOptions))
		for _, opt := range vm.APIKeys.PermissionOptions {
			if !opt.Disabled {
				grantable = append(grantable, opt.Expression)
			}
		}
		vm.APIKeys.Name = name
		vm.APIKeys.SelectedPermissions = perms
		vm.APIKeys.PermissionOptions = page.TeamPermissionOptions(grantable, perms, p.locale)
		if expiresLocal != "" {
			vm.APIKeys.ExpiresLocal = expiresLocal
		}
		vm.APIKeys.Errors = web.APIKeyFormErrorProps(p.locale, page.TeamAPIKeyFormID, appErr)
	}
	vm.PageErrors = web.APIKeyFormErrorProps(p.locale, "authz-page", appErr)
	if err := htmxresp.Render(p.ctx, w, appErr.StatusCode(), page.TeamDetailDocument(vm)); err != nil {
		p.writeRenderFailure(w, r, appErr)
	}
}

func uiTeamAPIKeysRevokeHandler(d uiDeps, svc *authzadmin.Service, log *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, appErr := newAuthzPage(w, r, d, svc, log)
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
			return
		}
		id, keyID := r.PathValue("id"), r.PathValue("keyId")
		if _, appErr := parseAuthzForm(w, r); appErr != nil {
			p.writeTeamAPIKeyRevokeError(w, r, id, keyID, appErr)
			return
		}
		// 路径绑定校验：团队路由只能吊销属于该团队的团队密钥。
		key, appErr := p.d.identity.APIKeyByID(p.ctx, keyID)
		if appErr != nil || key.Scope != "team" || key.TeamID == nil || *key.TeamID != id {
			p.writeTeamAPIKeyRevokeError(w, r, id, keyID, core.New(core.CodeNotFound))
			return
		}
		if appErr := p.d.identity.RevokeAPIKey(p.ctx, p.principal.ActorID, keyID); appErr != nil {
			p.writeTeamAPIKeyRevokeError(w, r, id, keyID, appErr)
			return
		}
		if !htmxresp.IsPartial(r) {
			if err := htmxresp.WriteSuccessRedirect(w, r, page.TeamsAction(id), htmxresp.RedirectFull); err != nil {
				httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(p.ctx))
			}
			return
		}
		section, ok := p.d.webDeps.TeamAPIKeysSection(p.ctx, p.csrf, p.locale, id, p.principal.ActorID, nil, "", nil, "", nil)
		if !ok {
			httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(p.ctx))
			return
		}
		p.writeSuccess(w, r, "apikeys.revoked_toast", []htmxresp.Partial{
			{Target: "#" + page.TeamAPIKeysID, Swap: "outerHTML", Content: page.TeamAPIKeysFragment(section)},
		}, page.TeamsAction(id))
	}
}

func (p *authzPage) writeTeamAPIKeyRevokeError(w http.ResponseWriter, r *http.Request, id, keyID string, appErr *core.Error) {
	dialogFormID := "apikeys-revoke-" + page.SanitizeID(keyID) + "-dialog-form"
	if htmxresp.IsPartial(r) {
		summary := web.APIKeyFragmentError(p.locale, dialogFormID, appErr)
		if err := htmxresp.Render(p.ctx, w, appErr.StatusCode(), primitive.FormErrors(summary)); err != nil {
			p.writeRenderFailure(w, r, appErr)
		}
		return
	}
	vm, reloadErr := p.buildTeamDetailVM(w, r, id)
	if reloadErr != nil {
		httpx.WriteError(w, r, reloadErr, httpx.RequestID(p.ctx))
		return
	}
	summary := web.APIKeyFragmentError(p.locale, "authz-page", appErr)
	vm.PageErrors = &summary
	if err := htmxresp.Render(p.ctx, w, appErr.StatusCode(), page.TeamDetailDocument(vm)); err != nil {
		p.writeRenderFailure(w, r, appErr)
	}
}

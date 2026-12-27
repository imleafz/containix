package server

import (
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
)

var objectClaimUIRouteMeta = authzUIFragmentMeta(RouteIDObjectClaimPost, http.MethodPost,
	"/partials/objects/{kind}/{objectId}/claim", "environment:claim", httpx.MetaScopeObject,
	httpx.MetaCSRFRequired, authzUIWriteAudit)

func objectAccessFragmentMetas() []httpx.RouteMeta {
	metas := make([]httpx.RouteMeta, 0, len(authzObjectKinds))
	for _, kind := range authzObjectKinds {
		metas = append(metas,
			authzUIFragmentMeta(RouteIDObjectAccessFragment+"."+kind, http.MethodGet,
				"/partials/objects/"+kind+"/{objectId}/access", kind+":list", httpx.MetaScopeObject,
				httpx.MetaCSRFNone, authzUIDenyAudit),
			authzUIFragmentMeta(RouteIDObjectSharesPost+"."+kind, http.MethodPost,
				"/partials/objects/"+kind+"/{objectId}/shares", kind+":share", httpx.MetaScopeObject,
				httpx.MetaCSRFRequired, authzUIWriteAudit),
			authzUIFragmentMeta(RouteIDObjectSharesDelete+"."+kind, http.MethodPost,
				"/partials/objects/"+kind+"/{objectId}/shares/{shareId}/delete", kind+":share", httpx.MetaScopeObject,
				httpx.MetaCSRFRequired, authzUIWriteAudit),
		)
	}
	return metas
}

func objectAccessPageMetas() []httpx.RouteMeta {
	metas := make([]httpx.RouteMeta, 0, len(authzObjectKinds))
	for _, kind := range authzObjectKinds {
		metas = append(metas, authzUIRouteMeta(RouteIDObjectAccessPage+"."+kind, http.MethodGet,
			"/environments/{envId}/objects/"+kind+"/{objectId}/access", kind+":list",
			httpx.MetaScopeObject, httpx.MetaCSRFNone, authzUIDenyAudit))
	}
	return metas
}

func registerObjectAccessUIRoutes(reg *httpx.Registry, d uiDeps, svc *authzadmin.Service, log *slog.Logger) error {
	if err := reg.Register(objectClaimUIRouteMeta, uiObjectClaimHandler(d, svc, log)); err != nil {
		return err
	}
	for _, meta := range objectAccessPageMetas() {
		kind := ""
		for _, candidate := range authzObjectKinds {
			if strings.Contains(meta.Path, "/objects/"+candidate+"/") {
				kind = candidate
				break
			}
		}
		if err := reg.Register(meta, uiObjectAccessPageHandler(d, svc, log, kind)); err != nil {
			return err
		}
	}
	for _, meta := range objectAccessFragmentMetas() {
		kind := ""
		for _, candidate := range authzObjectKinds {
			if strings.Contains(meta.Path, "/objects/"+candidate+"/") {
				kind = candidate
				break
			}
		}
		var handler http.HandlerFunc
		switch {
		case strings.HasPrefix(meta.ID, RouteIDObjectAccessFragment+"."):
			handler = uiObjectAccessFragmentHandler(d, svc, log, kind)
		case strings.HasPrefix(meta.ID, RouteIDObjectSharesPost+"."):
			handler = uiObjectShareCreateHandler(d, svc, log, kind)
		default:
			handler = uiObjectShareDeleteHandler(d, svc, log, kind)
		}
		if err := reg.Register(meta, handler); err != nil {
			return err
		}
	}
	return nil
}

func objectEnvID(r *http.Request) string {
	return strings.TrimSpace(r.URL.Query().Get("env_id"))
}

func objectFullPageURL(kind, envID, objectID string) string {
	return "/environments/" + envID + "/objects/" + kind + "/" + objectID + "/access"
}

func (p authzPage) objectAccessShell(w http.ResponseWriter, r *http.Request) layout.ShellProps {
	shell := p.d.shellProps(w, r.WithContext(p.ctx), p.locale, i18n.TFor(p.locale, "objectaccess.title"), []layout.BreadcrumbItem{
		{Label: i18n.TFor(p.locale, "nav.home"), Href: "/"},
		{Label: i18n.TFor(p.locale, "objectaccess.title")},
	})
	shell.CSRF = p.csrf
	return shell
}

func (p authzPage) buildObjectAccessCard(w http.ResponseWriter, r *http.Request, kind, envID, objectID string) (page.ObjectAccessCardProps, *core.Error) {
	view, appErr := p.svc.GetObjectAccess(p.ctx, p.principal, envID, kind, objectID)
	if appErr != nil {
		return page.ObjectAccessCardProps{}, appErr
	}
	card := page.ObjectAccessCardProps{
		EnvID:    envID,
		Kind:     kind,
		ObjectID: objectID,
		CSRF:     p.csrf,
		CanClaim: view.CanClaim,
		CanShare: view.CanShare,
	}
	if view.Found {
		card.Ownership = page.ObjectOwnershipViewFrom(view.Ownership, p.locale)
	}
	if view.CanShare {
		shares, appErr := p.svc.ListObjectShares(p.ctx, p.principal, envID, kind, objectID, 200, 0)
		if appErr != nil {
			return page.ObjectAccessCardProps{}, appErr
		}
		card.Shares = page.ObjectShareViews(shares.Items, p.locale)
	}
	return card, nil
}

func uiObjectAccessPageHandler(d uiDeps, svc *authzadmin.Service, log *slog.Logger, kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, appErr := newAuthzPage(w, r, d, svc, log)
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
			return
		}
		if _, appErr := parseAuthzQuery(r); appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(p.ctx))
			return
		}
		envID, objectID := r.PathValue("envId"), r.PathValue("objectId")
		if !core.ValidateUUIDv7(envID) || objectID == "" {
			httpx.WriteError(w, r, core.New(core.CodeNotFound), httpx.RequestID(p.ctx))
			return
		}
		card, appErr := p.buildObjectAccessCard(w, r, kind, envID, objectID)
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(p.ctx))
			return
		}
		node := page.ObjectAccessCard(card)
		if !htmxresp.IsPartial(r) {
			node = layout.AppShell(p.objectAccessShell(w, r), node)
		}
		if err := htmxresp.Render(p.ctx, w, http.StatusOK, node); err != nil {
			p.writeRenderFailure(w, r, core.New(core.CodeInternalError))
		}
	}
}

func uiObjectAccessFragmentHandler(d uiDeps, svc *authzadmin.Service, log *slog.Logger, kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, appErr := newAuthzPage(w, r, d, svc, log)
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
			return
		}
		if _, appErr := parseAuthzQuery(r, "env_id"); appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(p.ctx))
			return
		}
		envID, objectID := objectEnvID(r), r.PathValue("objectId")
		if !core.ValidateUUIDv7(envID) || objectID == "" {
			httpx.WriteError(w, r, core.New(core.CodeNotFound), httpx.RequestID(p.ctx))
			return
		}
		card, appErr := p.buildObjectAccessCard(w, r, kind, envID, objectID)
		if appErr != nil {
			// 对象层不存在与无权限统一 404 防枚举。
			httpx.WriteError(w, r, appErr, httpx.RequestID(p.ctx))
			return
		}
		if err := htmxresp.Render(p.ctx, w, http.StatusOK, page.ObjectAccessCard(card)); err != nil {
			p.writeRenderFailure(w, r, core.New(core.CodeInternalError))
		}
	}
}

func (p authzPage) writeObjectAccessError(w http.ResponseWriter, r *http.Request, kind, envID, objectID, formID string, appErr *core.Error) {
	labels := page.AuthzFieldLabels(p.locale)
	renderCard := func(status int, summary *primitive.FormErrorsProps) {
		card, reloadErr := p.buildObjectAccessCard(w, r, kind, envID, objectID)
		if reloadErr != nil {
			httpx.WriteError(w, r, reloadErr, httpx.RequestID(p.ctx))
			return
		}
		if summary != nil {
			if formID == page.ObjectAccessCardID(kind, objectID)+"-claim" {
				card.ClaimErr = summary
			} else {
				if !htmxresp.IsPartial(r) {
					copySummary := *summary
					copySummary.FormID = page.ObjectAccessCardID(kind, objectID) + "-share"
					summary = &copySummary
				}
				card.ShareErr = summary
			}
		}
		node := templ.Component(page.ObjectAccessCard(card))
		if !htmxresp.IsPartial(r) {
			node = layout.AppShell(p.objectAccessShell(w, r), node)
		}
		if err := htmxresp.Render(p.ctx, w, status, node); err != nil {
			p.writeRenderFailure(w, r, appErr)
		}
	}
	if appErr == nil {
		appErr = core.New(core.CodeInternalError)
	}
	if appErr.Code == core.CodeValidationError {
		if htmxresp.IsPartial(r) {
			if err := htmxresp.WriteValidation(p.ctx, w, r, formID, appErr.Fields, labels); err != nil {
				p.writeRenderFailure(w, r, appErr)
			}
			return
		}
		renderCard(http.StatusUnprocessableEntity, &primitive.FormErrorsProps{
			FormID:    formID,
			ErrorCode: string(appErr.Code),
			Title:     i18n.TFor(p.locale, "form.errors_title"),
			Fields:    primitive.TranslateFieldErrorsFor(p.locale, appErr.Fields, labels, formID),
		})
		return
	}
	summary := page.AuthzConflictFragment(p.locale, formID, string(appErr.Code), page.AuthzErrorKey(appErr), nil, nil)
	if htmxresp.IsPartial(r) {
		if err := htmxresp.Render(p.ctx, w, appErr.StatusCode(), primitive.FormErrors(summary)); err != nil {
			p.writeRenderFailure(w, r, appErr)
		}
		return
	}
	renderCard(appErr.StatusCode(), &summary)
}

func (p authzPage) writeObjectAccessSuccess(w http.ResponseWriter, r *http.Request, kind, envID, objectID, noticeKey string) {
	card, appErr := p.buildObjectAccessCard(w, r, kind, envID, objectID)
	if appErr != nil {
		httpx.WriteError(w, r, appErr, httpx.RequestID(p.ctx))
		return
	}
	card.Notice = i18n.TFor(p.locale, noticeKey)
	target := "#" + page.ObjectAccessCardID(kind, objectID)
	if !htmxresp.IsPartial(r) {
		if err := htmxresp.WriteSuccessRedirect(w, r, objectFullPageURL(kind, envID, objectID), htmxresp.RedirectFull); err != nil {
			httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(p.ctx))
		}
		return
	}
	if err := htmxresp.SetTrigger(w, http.StatusOK, map[string]any{
		"containix-toast": map[string]any{"level": "success", "message": i18n.T(p.ctx, noticeKey)},
	}); err != nil {
		httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(p.ctx))
		return
	}
	if err := htmxresp.WritePartials(p.ctx, w, http.StatusOK, nil, []htmxresp.Partial{
		{Target: target, Swap: "outerHTML", Content: page.ObjectAccessCard(card)},
	}); err != nil {
		w.Header().Del("HX-Trigger")
		p.writeRenderFailure(w, r, core.New(core.CodeInternalError))
	}
}

func uiObjectClaimHandler(d uiDeps, svc *authzadmin.Service, log *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, appErr := newAuthzPage(w, r, d, svc, log)
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
			return
		}
		if _, appErr := parseAuthzQuery(r, "env_id"); appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(p.ctx))
			return
		}
		envID := objectEnvID(r)
		kindRaw, objectID := r.PathValue("kind"), r.PathValue("objectId")
		kind, ok := authzadmin.NormalizeObjectKind(kindRaw)
		if !ok || !core.ValidateUUIDv7(envID) || objectID == "" {
			httpx.WriteError(w, r, core.New(core.CodeNotFound), httpx.RequestID(p.ctx))
			return
		}
		formID := page.ObjectAccessCardID(kind, objectID) + "-claim"
		form, appErr := parseAuthzForm(w, r, "owner_type", "owner_id")
		if appErr != nil {
			p.writeObjectAccessError(w, r, kind, envID, objectID, formID, appErr)
			return
		}
		ownerType, ownerID := form.Get("owner_type"), form.Get("owner_id")
		_, appErr = p.svc.ClaimObject(p.ctx, p.principal, envID, kind, objectID, authzadmin.ClaimObjectInput{
			OwnerType: &ownerType, OwnerID: &ownerID,
		})
		if appErr != nil {
			p.writeObjectAccessError(w, r, kind, envID, objectID, formID, appErr)
			return
		}
		p.writeObjectAccessSuccess(w, r, kind, envID, objectID, "objectaccess.saved")
	}
}

func uiObjectShareCreateHandler(d uiDeps, svc *authzadmin.Service, log *slog.Logger, kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, appErr := newAuthzPage(w, r, d, svc, log)
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
			return
		}
		if _, appErr := parseAuthzQuery(r, "env_id"); appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(p.ctx))
			return
		}
		envID, objectID := objectEnvID(r), r.PathValue("objectId")
		if !core.ValidateUUIDv7(envID) || objectID == "" {
			httpx.WriteError(w, r, core.New(core.CodeNotFound), httpx.RequestID(p.ctx))
			return
		}
		formID := page.ObjectAccessCardID(kind, objectID) + "-share"
		form, appErr := parseAuthzForm(w, r, "grantee_type", "grantee_id", "permission")
		if appErr != nil {
			p.writeObjectAccessError(w, r, kind, envID, objectID, formID, appErr)
			return
		}
		_, appErr = p.svc.CreateObjectShare(p.ctx, p.principal, envID, kind, objectID, authzadmin.CreateShareInput{
			GranteeType: form.Get("grantee_type"), GranteeID: form.Get("grantee_id"), Permission: form.Get("permission"),
		})
		if appErr != nil {
			p.writeObjectAccessError(w, r, kind, envID, objectID, formID, appErr)
			return
		}
		p.writeObjectAccessSuccess(w, r, kind, envID, objectID, "objectaccess.saved")
	}
}

func uiObjectShareDeleteHandler(d uiDeps, svc *authzadmin.Service, log *slog.Logger, kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, appErr := newAuthzPage(w, r, d, svc, log)
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
			return
		}
		if _, appErr := parseAuthzQuery(r, "env_id"); appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(p.ctx))
			return
		}
		envID, objectID, shareID := objectEnvID(r), r.PathValue("objectId"), r.PathValue("shareId")
		if !core.ValidateUUIDv7(envID) || objectID == "" {
			httpx.WriteError(w, r, core.New(core.CodeNotFound), httpx.RequestID(p.ctx))
			return
		}
		formID := page.ObjectAccessCardID(kind, objectID) + "-share-delete-" + page.SanitizeID(shareID)
		if _, appErr := parseAuthzForm(w, r); appErr != nil {
			p.writeObjectAccessError(w, r, kind, envID, objectID, formID, appErr)
			return
		}
		if appErr := p.svc.DeleteObjectShare(p.ctx, p.principal, envID, kind, objectID, shareID); appErr != nil {
			p.writeObjectAccessError(w, r, kind, envID, objectID, formID, appErr)
			return
		}
		p.writeObjectAccessSuccess(w, r, kind, envID, objectID, "objectaccess.saved")
	}
}

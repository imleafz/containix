package server

import (
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/imleafz/containix/internal/authzadmin"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/i18n"
	"github.com/imleafz/containix/internal/ui/htmxresp"
	"github.com/imleafz/containix/internal/ui/layout"
	"github.com/imleafz/containix/internal/ui/page"
	"github.com/imleafz/containix/internal/ui/primitive"
)

func envAccessPath(envID string) string { return page.EnvironmentAccessPath(envID) }

var (
	envAccessGetRouteMeta = authzUIRouteMeta(RouteIDEnvAccessGet, http.MethodGet, "/environments/{envId}/access",
		"environment:read", httpx.MetaScopeEnvironment, httpx.MetaCSRFNone, authzUIDenyAudit)
	envAccessGrantsAddRouteMeta = authzUIRouteMeta(RouteIDEnvAccessGrantsAdd, http.MethodPost, "/environments/{envId}/access/grants",
		"environment:manage", httpx.MetaScopeEnvironment, httpx.MetaCSRFRequired, authzUIWriteAudit)
	envAccessGrantsBatchRouteMeta = authzUIRouteMeta(RouteIDEnvAccessGrantsBatch, http.MethodPost, "/environments/{envId}/access/grants/batch",
		"environment:manage", httpx.MetaScopeEnvironment, httpx.MetaCSRFRequired, authzUIWriteAudit)
	envAccessGrantsDelRouteMeta = authzUIRouteMeta(RouteIDEnvAccessGrantsDel, http.MethodPost, "/environments/{envId}/access/grants/{grantId}/delete",
		"environment:manage", httpx.MetaScopeEnvironment, httpx.MetaCSRFRequired, authzUIWriteAudit)
	envAccessExcAddRouteMeta = authzUIRouteMeta(RouteIDEnvAccessExcAdd, http.MethodPost, "/environments/{envId}/access/exceptions",
		"environment:manage", httpx.MetaScopeEnvironment, httpx.MetaCSRFRequired, authzUIWriteAudit)
	envAccessExcDelRouteMeta = authzUIRouteMeta(RouteIDEnvAccessExcDel, http.MethodPost, "/environments/{envId}/access/exceptions/{exceptionId}/delete",
		"environment:manage", httpx.MetaScopeEnvironment, httpx.MetaCSRFRequired, authzUIWriteAudit)
	envAccessTagsPutRouteMeta = authzUIRouteMeta(RouteIDEnvAccessTagsPut, http.MethodPost, "/environments/{envId}/access/tags",
		"environment:update", httpx.MetaScopeEnvironment, httpx.MetaCSRFRequired, authzUIWriteAudit)
)

func registerEnvAccessUIRoutes(reg *httpx.Registry, d uiDeps, svc *authzadmin.Service, log *slog.Logger) error {
	routes := []struct {
		meta    httpx.RouteMeta
		handler http.HandlerFunc
	}{
		{envAccessGetRouteMeta, uiEnvAccessGetHandler(d, svc, log)},
		{envAccessGrantsAddRouteMeta, uiEnvAccessGrantsAddHandler(d, svc, log)},
		{envAccessGrantsBatchRouteMeta, uiEnvAccessGrantsBatchHandler(d, svc, log)},
		{envAccessGrantsDelRouteMeta, uiEnvAccessGrantsDelHandler(d, svc, log)},
		{envAccessExcAddRouteMeta, uiEnvAccessExceptionAddHandler(d, svc, log)},
		{envAccessExcDelRouteMeta, uiEnvAccessExceptionRevokeHandler(d, svc, log)},
		{envAccessTagsPutRouteMeta, uiEnvAccessTagsPutHandler(d, svc, log)},
	}
	for _, rt := range routes {
		if err := reg.Register(rt.meta, rt.handler); err != nil {
			return err
		}
	}
	return nil
}

func envAccessShell(p authzPage, w http.ResponseWriter, r *http.Request, envID string) layout.ShellProps {
	return p.d.shellProps(w, r.WithContext(p.ctx), p.locale, i18n.TFor(p.locale, "envaccess.title"), []layout.BreadcrumbItem{
		{Label: i18n.TFor(p.locale, "nav.home"), Href: "/"},
		{Label: i18n.TFor(p.locale, "envaccess.title"), Href: envAccessPath(envID)},
		{Label: i18n.TFor(p.locale, "envaccess.breadcrumb")},
	})
}

func (p authzPage) buildEnvAccessVM(w http.ResponseWriter, r *http.Request, envID string) (page.EnvAccessViewModel, *core.Error) {
	tags, etag, appErr := p.svc.GetTags(p.ctx, p.principal, envID)
	if appErr != nil {
		return page.EnvAccessViewModel{}, appErr
	}
	grants, appErr := p.svc.ListGrants(p.ctx, p.principal, envID, 200, 0)
	if appErr != nil {
		return page.EnvAccessViewModel{}, appErr
	}
	exceptions, appErr := p.svc.ListExceptions(p.ctx, p.principal, envID, 200, 0)
	if appErr != nil {
		return page.EnvAccessViewModel{}, appErr
	}
	allowed := p.d.allowedRoutesFor(r, httpx.ScopeSelection{Kind: httpx.AccessScopeEnvironment, EnvID: envID})
	now := time.Now().UTC().UnixMilli()
	return page.EnvAccessViewModel{
		Shell:               envAccessShell(p, w, r, envID),
		EnvID:               envID,
		Tags:                tags.Tags,
		TagsText:            strings.Join(tags.Tags, ", "),
		ETag:                etag,
		Grants:              page.EnvGrantRows(grants.Items),
		Exceptions:          page.EnvExceptionRows(exceptions.Items, now, p.locale),
		CanEditTags:         allowed[RouteIDEnvAccessTagsPut],
		CanManageGrants:     allowed[RouteIDEnvAccessGrantsAdd],
		CanBatchGrants:      allowed[RouteIDEnvAccessGrantsBatch],
		CanManageExceptions: allowed[RouteIDEnvAccessExcAdd],
		NowMillis:           now,
	}, nil
}

func uiEnvAccessGetHandler(d uiDeps, svc *authzadmin.Service, log *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, appErr := newAuthzPage(w, r, d, svc, log)
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
			return
		}
		envID := r.PathValue("envId")
		if _, appErr := parseAuthzQuery(r); appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(p.ctx))
			return
		}
		vm, appErr := p.buildEnvAccessVM(w, r, envID)
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(p.ctx))
			return
		}
		renderAuthzDual(p.ctx, w, r, log, "page.render_failed", page.EnvAccessDocument(vm), page.EnvGrantsFragment(vm))
	}
}

func (p authzPage) writeEnvAccessError(w http.ResponseWriter, r *http.Request, envID, formID string, appErr *core.Error, mutate func(*page.EnvAccessViewModel)) {
	p.writeAuthzRequestError(w, r, formID, appErr, func(status int, pageErr *primitive.FormErrorsProps) {
		vm, reloadErr := p.buildEnvAccessVM(w, r, envID)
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
			case page.EnvTagsFormID:
				vm.TagsState.Errors = summary
			case page.EnvGrantFormID:
				vm.GrantState.Errors = summary
			case page.EnvGrantBatchFormID:
				vm.BatchState.Errors = summary
			case page.EnvExceptionFormID:
				vm.ExceptionState.Errors = summary
			}
		}
		if mutate != nil {
			mutate(&vm)
		}
		if err := htmxresp.Render(p.ctx, w, status, page.EnvAccessDocument(vm)); err != nil {
			p.writeRenderFailure(w, r, appErr)
		}
	})
}

func (p authzPage) writeEnvAccessSuccess(w http.ResponseWriter, r *http.Request, envID, noticeKey, batchSummary string) {
	vm, appErr := p.buildEnvAccessVM(w, r, envID)
	if appErr != nil {
		httpx.WriteError(w, r, appErr, httpx.RequestID(p.ctx))
		return
	}
	vm.Notice = i18n.TFor(p.locale, noticeKey)
	vm.BatchSummary = batchSummary
	p.writeSuccess(w, r, noticeKey, []htmxresp.Partial{
		{Target: "#" + page.EnvTagsFormID, Swap: "outerHTML", Content: page.EnvTagsFormFragment(vm)},
		{Target: "#" + page.EnvGrantsID, Swap: "outerHTML", Content: page.EnvGrantsFragment(vm)},
		{Target: "#" + page.EnvExceptionsID, Swap: "outerHTML", Content: page.EnvExceptionsFragment(vm)},
	}, envAccessPath(envID))
}

func uiEnvAccessTagsPutHandler(d uiDeps, svc *authzadmin.Service, log *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, appErr := newAuthzPage(w, r, d, svc, log)
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
			return
		}
		envID := r.PathValue("envId")
		form, appErr := parseAuthzForm(w, r, "_etag", "tags")
		if appErr != nil {
			p.writeEnvAccessError(w, r, envID, page.EnvTagsFormID, appErr, nil)
			return
		}
		var ifMatch *string
		if raw := strings.TrimSpace(form.Get("_etag")); raw != "" {
			ifMatch = &raw
		}
		_, _, appErr = p.svc.PutTags(p.ctx, p.principal, envID, authzadmin.PutTagsInput{
			Tags: authzSplitCSV(form.Get("tags")), IfMatch: ifMatch,
		})
		if appErr != nil {
			p.writeEnvAccessError(w, r, envID, page.EnvTagsFormID, appErr, func(vm *page.EnvAccessViewModel) {
				vm.TagsText = form.Get("tags")
			})
			return
		}
		p.writeEnvAccessSuccess(w, r, envID, "envaccess.saved", "")
	}
}

func uiEnvAccessGrantsAddHandler(d uiDeps, svc *authzadmin.Service, log *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, appErr := newAuthzPage(w, r, d, svc, log)
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
			return
		}
		envID := r.PathValue("envId")
		form, appErr := parseAuthzForm(w, r, "subject_type", "subject_id", "permission")
		if appErr != nil {
			p.writeEnvAccessError(w, r, envID, page.EnvGrantFormID, appErr, nil)
			return
		}
		_, appErr = p.svc.CreateGrant(p.ctx, p.principal, envID, authzadmin.CreateGrantInput{
			SubjectType: form.Get("subject_type"), SubjectID: form.Get("subject_id"), Permission: form.Get("permission"),
		})
		if appErr != nil {
			p.writeEnvAccessError(w, r, envID, page.EnvGrantFormID, appErr, nil)
			return
		}
		p.writeEnvAccessSuccess(w, r, envID, "envaccess.saved", "")
	}
}

func uiEnvAccessGrantsBatchHandler(d uiDeps, svc *authzadmin.Service, log *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, appErr := newAuthzPage(w, r, d, svc, log)
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
			return
		}
		envID := r.PathValue("envId")
		form, appErr := parseAuthzForm(w, r, "tags", "tag", "action", "subject_type", "subject_id", "permission")
		if appErr != nil {
			p.writeEnvAccessError(w, r, envID, page.EnvGrantBatchFormID, appErr, nil)
			return
		}
		data, appErr := p.svc.BatchGrants(p.ctx, p.principal, envID, authzadmin.BatchGrantsInput{
			Tags: authzSplitCSV(form.Get("tags")), Tag: form.Get("tag"), Action: form.Get("action"),
			SubjectType: form.Get("subject_type"), SubjectID: form.Get("subject_id"), Permission: form.Get("permission"),
		})
		if appErr != nil {
			p.writeEnvAccessError(w, r, envID, page.EnvGrantBatchFormID, appErr, nil)
			return
		}
		summary := i18n.TFor(p.locale, "envaccess.batch_summary", i18n.Vars{
			"succeeded": strconv.Itoa(data.Summary.Succeeded), "total": strconv.Itoa(data.Summary.Total),
		})
		p.writeEnvAccessSuccess(w, r, envID, "envaccess.saved", summary)
	}
}

func uiEnvAccessGrantsDelHandler(d uiDeps, svc *authzadmin.Service, log *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, appErr := newAuthzPage(w, r, d, svc, log)
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
			return
		}
		envID, grantID := r.PathValue("envId"), r.PathValue("grantId")
		formID := "env-grant-delete-" + page.SanitizeID(grantID)
		if _, appErr := parseAuthzForm(w, r); appErr != nil {
			p.writeEnvAccessError(w, r, envID, formID, appErr, nil)
			return
		}
		if appErr := p.svc.DeleteGrant(p.ctx, p.principal, envID, grantID); appErr != nil {
			p.writeEnvAccessError(w, r, envID, formID, appErr, nil)
			return
		}
		p.writeEnvAccessSuccess(w, r, envID, "envaccess.saved", "")
	}
}

func uiEnvAccessExceptionAddHandler(d uiDeps, svc *authzadmin.Service, log *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, appErr := newAuthzPage(w, r, d, svc, log)
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
			return
		}
		envID := r.PathValue("envId")
		form, appErr := parseAuthzForm(w, r, "subject_type", "subject_id", "permission", "expires_at", "reason")
		if appErr != nil {
			p.writeEnvAccessError(w, r, envID, page.EnvExceptionFormID, appErr, nil)
			return
		}
		expiresAt, parseErr := core.ParseRFC3339Millis(strings.TrimSpace(form.Get("expires_at")))
		if parseErr != nil {
			p.writeEnvAccessError(w, r, envID, page.EnvExceptionFormID, core.ValidationError(core.FieldError{
				Field: "expires_at", Code: core.FieldInvalidFormat,
			}), nil)
			return
		}
		_, appErr = p.svc.CreateException(p.ctx, p.principal, envID, authzadmin.CreateExceptionInput{
			SubjectType: form.Get("subject_type"), SubjectID: form.Get("subject_id"),
			Permission: form.Get("permission"), Reason: form.Get("reason"), ExpiresAt: expiresAt,
		})
		if appErr != nil {
			p.writeEnvAccessError(w, r, envID, page.EnvExceptionFormID, appErr, nil)
			return
		}
		p.writeEnvAccessSuccess(w, r, envID, "envaccess.saved", "")
	}
}

func uiEnvAccessExceptionRevokeHandler(d uiDeps, svc *authzadmin.Service, log *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, appErr := newAuthzPage(w, r, d, svc, log)
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
			return
		}
		envID, excID := r.PathValue("envId"), r.PathValue("exceptionId")
		formID := "env-exception-delete-" + page.SanitizeID(excID)
		if _, appErr := parseAuthzForm(w, r); appErr != nil {
			p.writeEnvAccessError(w, r, envID, formID, appErr, nil)
			return
		}
		if appErr := p.svc.RevokeException(p.ctx, p.principal, envID, excID); appErr != nil {
			p.writeEnvAccessError(w, r, envID, formID, appErr, nil)
			return
		}
		p.writeEnvAccessSuccess(w, r, envID, "envaccess.saved", "")
	}
}

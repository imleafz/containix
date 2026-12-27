package server

import (
	"context"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/imleafz/containix/internal/authzadmin"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/i18n"
	"github.com/imleafz/containix/internal/opsbaseline"
	"github.com/imleafz/containix/internal/ui/htmxresp"
	"github.com/imleafz/containix/internal/ui/page"
	"github.com/imleafz/containix/internal/ui/primitive"
	"github.com/imleafz/containix/internal/web"
)

// #61 页面/片段路由元数据 id（页面与片段不进入公开 OpenAPI，但必须完整登记并进入访问面）。
const (
	RouteIDTeamsList         = "page.admin.teams.list"
	RouteIDTeamsCreate       = "page.admin.teams.create"
	RouteIDTeamsDetail       = "page.admin.teams.detail"
	RouteIDTeamsUpdate       = "page.admin.teams.update"
	RouteIDTeamsDelete       = "page.admin.teams.delete"
	RouteIDTeamMembersAdd    = "page.admin.teams.members.add"
	RouteIDTeamMembersUpdate = "page.admin.teams.members.update"
	RouteIDTeamMembersRemove = "page.admin.teams.members.remove"
	RouteIDTeamAPIKeysCreate = web.RouteIDTeamAPIKeysCreate
	RouteIDTeamAPIKeysRevoke = web.RouteIDTeamAPIKeysRevoke

	RouteIDRolesList   = "page.admin.roles.list"
	RouteIDRolesCreate = "page.admin.roles.create"
	RouteIDRolesUpdate = "page.admin.roles.update"
	RouteIDRolesDelete = "page.admin.roles.delete"

	RouteIDEnvAccessGet         = "page.environments.access.get"
	RouteIDEnvAccessGrantsAdd   = "page.environments.access.grants.create"
	RouteIDEnvAccessGrantsBatch = "page.environments.access.grants.batch"
	RouteIDEnvAccessGrantsDel   = "page.environments.access.grants.delete"
	RouteIDEnvAccessExcAdd      = "page.environments.access.exceptions.create"
	RouteIDEnvAccessExcDel      = "page.environments.access.exceptions.revoke"
	RouteIDEnvAccessTagsPut     = "page.environments.access.tags.put"

	RouteIDObjectClaimPost      = "fragment.objects.claim.post"
	RouteIDObjectAccessPage     = "page.objects.access.get"
	RouteIDObjectAccessFragment = "fragment.objects.access.get"
	RouteIDObjectSharesPost     = "fragment.objects.shares.post"
	RouteIDObjectSharesDelete   = "fragment.objects.shares.delete"
)

// authzObjectKinds 是六类规范对象访问字面量路径（与 /api/v1 六类共享路由一致）。
var authzObjectKinds = []string{"container", "image", "volume", "network", "config", "secret"}

func authzUIRouteMeta(id, method, pathTemplate, permission string, scope httpx.MetaScope, csrf httpx.MetaCSRF, auditTokens []string) httpx.RouteMeta {
	readOnly := method == http.MethodGet || method == http.MethodHead
	concurrency := httpx.MetaConcurrencyNone
	rateLimit := httpx.MetaRateLimitAPIDefault
	if readOnly {
		rateLimit = httpx.MetaRateLimitExempt
	}
	return httpx.RouteMeta{
		ID:          id,
		OperationID: "",
		Method:      method,
		Path:        pathTemplate,
		Surface:     httpx.MetaSurfacePage,
		Auth:        httpx.MetaAuthSession,
		Module:      "",
		Permission:  permission,
		Scope:       scope,
		CSRF:        csrf,
		Elevation:   httpx.MetaElevationNone,
		Audit:       auditTokens,
		RateLimit:   rateLimit,
		Concurrency: concurrency,
		Idempotency: httpx.MetaIdempotencyNone,
	}
}

func authzUIFragmentMeta(id, method, pathTemplate, permission string, scope httpx.MetaScope, csrf httpx.MetaCSRF, auditTokens []string) httpx.RouteMeta {
	meta := authzUIRouteMeta(id, method, pathTemplate, permission, scope, csrf, auditTokens)
	meta.Surface = httpx.MetaSurfaceFragment
	return meta
}

var authzUIDenyAudit = []string{httpx.AuditTokenDenial}
var authzUIWriteAudit = []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}

func registerAuthzUIRoutes(reg *httpx.Registry, d uiDeps, svc *authzadmin.Service, log *slog.Logger) error {
	if err := registerTeamsUIRoutes(reg, d, svc, log); err != nil {
		return err
	}
	if err := registerRolesUIRoutes(reg, d, svc, log); err != nil {
		return err
	}
	if err := registerEnvAccessUIRoutes(reg, d, svc, log); err != nil {
		return err
	}
	return registerObjectAccessUIRoutes(reg, d, svc, log)
}

// authzPage 封装单个页面/片段请求的已解析上下文；handler 仅做绑定、调用 service 与渲染。
type authzPage struct {
	d         uiDeps
	svc       *authzadmin.Service
	log       *slog.Logger
	ctx       context.Context
	locale    string
	principal httpx.Principal
	csrf      string
}

func newAuthzPage(w http.ResponseWriter, r *http.Request, d uiDeps, svc *authzadmin.Service, log *slog.Logger) (*authzPage, *core.Error) {
	locale := d.locale(r)
	ctx := i18n.WithLocale(r.Context(), locale)
	ctx = i18n.WithDefaultLocale(ctx, d.brand.DefaultLocale)
	principal, ok := httpx.PrincipalFromContext(ctx)
	if !ok || !principal.Authenticated() {
		return nil, core.New(core.CodeUnauthenticated)
	}
	if svc == nil {
		return nil, core.New(core.CodeServiceUnavailable)
	}
	csrf := d.csrf(w, r.WithContext(ctx))
	if csrf == "" {
		return nil, core.New(core.CodeInternalError)
	}
	return &authzPage{
		d:         d,
		svc:       svc,
		log:       log,
		ctx:       ctx,
		locale:    locale,
		principal: principal,
		csrf:      csrf,
	}, nil
}

// parseAuthzForm 严格校验表单 Content-Type、大小上限、未知字段与重复字段。
func parseAuthzForm(w http.ResponseWriter, r *http.Request, allowed ...string) (url.Values, *core.Error) {
	return parseAuthzMultiForm(w, r, nil, allowed...)
}

// parseAuthzMultiForm 在 parseAuthzForm 基础上允许指定字段出现多值（如权限复选框 permissions）。
func parseAuthzMultiForm(w http.ResponseWriter, r *http.Request, multi []string, allowed ...string) (url.Values, *core.Error) {
	ct, _, err := mime.ParseMediaType(strings.TrimSpace(r.Header.Get("Content-Type")))
	if err != nil || !strings.EqualFold(ct, "application/x-www-form-urlencoded") {
		return nil, core.New(core.CodeUnsupportedMediaType)
	}
	r.Body = http.MaxBytesReader(w, r.Body, opsbaseline.DefaultMaxBodyBytes)
	if err := r.ParseForm(); err != nil {
		if httpx.MaxBytesError(err) {
			return nil, core.New(core.CodePayloadTooLarge, core.WithData(core.MaxBytesData{MaxBytes: opsbaseline.DefaultMaxBodyBytes}))
		}
		return nil, core.New(core.CodeInvalidRequest)
	}
	allow := make(map[string]bool, len(allowed)+1)
	allow["_csrf"] = true
	for _, key := range allowed {
		allow[key] = true
	}
	multiSet := make(map[string]bool, len(multi))
	for _, key := range multi {
		multiSet[key] = true
	}
	keys := make([]string, 0, len(r.PostForm))
	for key := range r.PostForm {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var fields []core.FieldError
	for _, key := range keys {
		if !allow[key] {
			fields = append(fields, core.FieldError{Field: key, Code: core.FieldUnknownField})
			continue
		}
		if !multiSet[key] && len(r.PostForm[key]) > 1 {
			fields = append(fields, core.FieldError{Field: key, Code: core.FieldDuplicate})
		}
	}
	if len(fields) > 0 {
		return nil, core.ValidationError(core.NormalizeFieldErrors(fields)...)
	}
	return r.PostForm, nil
}

func parseAuthzQuery(r *http.Request, allowed ...string) (url.Values, *core.Error) {
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, core.ValidationError(core.FieldError{Field: "query", Code: core.FieldInvalidFormat})
	}
	allow := make(map[string]bool, len(allowed))
	for _, key := range allowed {
		allow[key] = true
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var fields []core.FieldError
	for _, key := range keys {
		if !allow[key] {
			fields = append(fields, core.FieldError{Field: key, Code: core.FieldUnknownParameter})
			continue
		}
		if len(values[key]) > 1 {
			fields = append(fields, core.FieldError{Field: key, Code: core.FieldDuplicate})
		}
	}
	if len(fields) > 0 {
		return nil, core.ValidationError(core.NormalizeFieldErrors(fields)...)
	}
	return values, nil
}

// writeAuthzRequestError 将类型化 service/校验错误映射为 htmx 422/409/412/428/403/404 片段
// 或非 htmx 整页回退；非 2xx 一律不带 HX-Trigger/HX-Redirect（由 htmxresp 保证）。
func (p authzPage) writeAuthzRequestError(w http.ResponseWriter, r *http.Request, formID string, appErr *core.Error, renderFull func(status int, pageErr *primitive.FormErrorsProps)) {
	if appErr == nil {
		appErr = core.New(core.CodeInternalError)
	}
	labels := page.AuthzFieldLabels(p.locale)
	if appErr.Code == core.CodeValidationError {
		if htmxresp.IsPartial(r) {
			if err := htmxresp.WriteValidation(p.ctx, w, r, formID, appErr.Fields, labels); err != nil {
				p.writeRenderFailure(w, r, appErr)
			}
			return
		}
		fields := primitive.TranslateFieldErrorsFor(p.locale, appErr.Fields, labels, formID)
		renderFull(http.StatusUnprocessableEntity, &primitive.FormErrorsProps{
			FormID:    "authz-page",
			ErrorCode: string(appErr.Code),
			Title:     i18n.TFor(p.locale, "form.errors_title"),
			Fields:    fields,
		})
		return
	}
	status := appErr.StatusCode()
	summary := page.AuthzConflictFragment(p.locale, formID, string(appErr.Code), page.AuthzErrorKey(appErr), nil, nil)
	if htmxresp.IsPartial(r) {
		if err := htmxresp.Render(p.ctx, w, status, primitive.FormErrors(summary)); err != nil {
			p.writeRenderFailure(w, r, appErr)
		}
		return
	}
	pageSummary := page.AuthzConflictFragment(p.locale, "authz-page", string(appErr.Code), page.AuthzErrorKey(appErr), nil, nil)
	renderFull(status, &pageSummary)
}

func (p authzPage) writeRenderFailure(w http.ResponseWriter, r *http.Request, appErr *core.Error) {
	if p.log != nil {
		p.log.Error("render authz page failed", "event", "page.render_failed", "error_code", string(appErr.Code))
	}
	httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(p.ctx))
}

func (p authzPage) writeSuccess(w http.ResponseWriter, r *http.Request, noticeKey string, partials []htmxresp.Partial, redirect string) {
	if !htmxresp.IsPartial(r) {
		if err := htmxresp.WriteSuccessRedirect(w, r, redirect, htmxresp.RedirectFull); err != nil {
			httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(p.ctx))
		}
		return
	}
	message := i18n.T(p.ctx, noticeKey)
	if err := htmxresp.SetTrigger(w, http.StatusOK, map[string]any{
		"containix-toast": map[string]any{"level": "success", "message": message},
	}); err != nil {
		httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(p.ctx))
		return
	}
	if err := htmxresp.WritePartials(p.ctx, w, http.StatusOK, nil, partials); err != nil {
		w.Header().Del("HX-Trigger")
		p.writeRenderFailure(w, r, core.New(core.CodeInternalError))
	}
}

// authzIfMatch 从表单隐藏字段 _etag 构造强 If-Match（仅接受合法强 ETag 语法）。
func authzIfMatch(form url.Values) *string {
	raw := strings.TrimSpace(form.Get("_etag"))
	value, present, ok := authzadmin.ParseIfMatch([]string{raw})
	if !present || !ok {
		return nil
	}
	return &value
}

func authzSplitCSV(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

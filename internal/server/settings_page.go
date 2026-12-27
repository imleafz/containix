package server

import (
	"context"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/i18n"
	"github.com/imleafz/containix/internal/opsbaseline"
	"github.com/imleafz/containix/internal/settings"
	"github.com/imleafz/containix/internal/ui/htmxresp"
	"github.com/imleafz/containix/internal/ui/layout"
	"github.com/imleafz/containix/internal/ui/page"
)

// 系统设置页面与片段的路由元数据 id（页面/片段不进入公开 OpenAPI）。
const (
	RouteIDSettingsPageGet     = "page.admin.settings.get"
	RouteIDSettingsPagePost    = "page.admin.settings.post"
	RouteIDSettingsFragmentGet = "fragment.admin.settings.form.get"
)

var settingsPageGetRouteMeta = httpx.RouteMeta{
	ID:          RouteIDSettingsPageGet,
	Method:      http.MethodGet,
	Path:        page.SettingsAction,
	Surface:     httpx.MetaSurfacePage,
	Auth:        httpx.MetaAuthSession,
	Module:      "",
	Permission:  "settings:read",
	Scope:       httpx.MetaScopePlatform,
	CSRF:        httpx.MetaCSRFNone,
	Elevation:   httpx.MetaElevationNone,
	Audit:       []string{httpx.AuditTokenDenial},
	RateLimit:   httpx.MetaRateLimitExempt,
	Concurrency: httpx.MetaConcurrencyNone,
	Idempotency: httpx.MetaIdempotencyNone,
}

var settingsPagePostRouteMeta = httpx.RouteMeta{
	ID:          RouteIDSettingsPagePost,
	Method:      http.MethodPost,
	Path:        page.SettingsAction,
	Surface:     httpx.MetaSurfacePage,
	Auth:        httpx.MetaAuthSession,
	Module:      "",
	Permission:  "settings:update",
	Scope:       httpx.MetaScopePlatform,
	CSRF:        httpx.MetaCSRFRequired,
	Elevation:   httpx.MetaElevationNone,
	Audit:       []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial},
	RateLimit:   httpx.MetaRateLimitAPIDefault,
	Concurrency: httpx.MetaConcurrencyNone, // 通过表单 version 隐藏字段复用 settings.Update 的 version 条件写
	Idempotency: httpx.MetaIdempotencyNone,
}

var settingsFragmentGetRouteMeta = httpx.RouteMeta{
	ID:          RouteIDSettingsFragmentGet,
	Method:      http.MethodGet,
	Path:        page.SettingsRefreshPath,
	Surface:     httpx.MetaSurfaceFragment,
	Auth:        httpx.MetaAuthSession,
	Module:      "",
	Permission:  "settings:read",
	Scope:       httpx.MetaScopePlatform,
	CSRF:        httpx.MetaCSRFNone,
	Elevation:   httpx.MetaElevationNone,
	Audit:       []string{httpx.AuditTokenDenial},
	RateLimit:   httpx.MetaRateLimitExempt,
	Concurrency: httpx.MetaConcurrencyNone,
	Idempotency: httpx.MetaIdempotencyNone,
}

func registerSettingsUIRoutes(reg *httpx.Registry, d uiDeps, svc *settings.Service, log *slog.Logger) error {
	routes := []struct {
		meta    httpx.RouteMeta
		handler http.HandlerFunc
	}{
		{settingsPageGetRouteMeta, uiSettingsGetHandler(d, svc, log)},
		{settingsPagePostRouteMeta, uiSettingsPostHandler(d, svc, log)},
		{settingsFragmentGetRouteMeta, uiSettingsFragmentHandler(d, svc, log)},
	}
	for _, rt := range routes {
		if err := reg.Register(rt.meta, rt.handler); err != nil {
			return err
		}
	}
	return nil
}

// settingsFormEcho 是非 htmx 422/409/428 整页回退时保留的用户输入（不含秘密）。
type settingsFormEcho struct {
	SystemName          string
	DefaultLocale       string
	RegistrationEnabled bool
	SingleSession       bool
	OTPEnabled          bool
	Modules             map[string]bool
}

type settingsFormParse struct {
	Version        int64
	VersionPresent bool
	VersionInvalid bool
	Patch          settings.Patch
	Echo           settingsFormEcho
	Fields         []core.FieldError
}

func parseSettingsForm(form url.Values) settingsFormParse {
	out := settingsFormParse{
		Echo: settingsFormEcho{Modules: map[string]bool{}},
	}
	add := func(field string, code core.FieldErrorCode) {
		out.Fields = append(out.Fields, core.FieldError{Field: field, Code: code})
	}
	keys := sortedFormKeys(form)
	for _, key := range keys {
		values := form[key]
		switch key {
		case "_csrf":
			continue
		case "version":
			if len(values) != 1 {
				out.VersionInvalid = true
				continue
			}
			v, err := strconv.ParseInt(strings.TrimSpace(values[0]), 10, 64)
			if err != nil || v < 1 {
				out.VersionInvalid = true
				continue
			}
			out.Version = v
			out.VersionPresent = true
		case "system_name":
			if len(values) != 1 {
				add(key, core.FieldDuplicate)
				continue
			}
			name := values[0]
			out.Echo.SystemName = name
			out.Patch.SystemName = &name
		case "default_locale":
			if len(values) != 1 {
				add(key, core.FieldDuplicate)
				continue
			}
			loc := values[0]
			out.Echo.DefaultLocale = loc
			out.Patch.DefaultLocale = &loc
		case "registration_enabled":
			b, ok := parseCheckboxValues(values)
			if !ok {
				add(key, core.FieldInvalidType)
				continue
			}
			out.Echo.RegistrationEnabled = b
			out.Patch.RegistrationEnabled = &b
		case "security.single_session", "security.otp_enabled":
			b, ok := parseCheckboxValues(values)
			if !ok {
				add(key, core.FieldInvalidType)
				continue
			}
			if out.Patch.Security == nil {
				out.Patch.Security = &settings.SecurityPatch{}
			}
			if key == "security.single_session" {
				out.Echo.SingleSession = b
				out.Patch.Security.SingleSession = &b
			} else {
				out.Echo.OTPEnabled = b
				out.Patch.Security.OTPEnabled = &b
			}
		default:
			short, ok := strings.CutPrefix(key, "modules.")
			if !ok || !isKnownSettingsModuleShort(short) {
				add(key, core.FieldUnknownField)
				continue
			}
			b, valid := parseCheckboxValues(values)
			if !valid {
				add(key, core.FieldInvalidType)
				continue
			}
			out.Echo.Modules[short] = b
			if out.Patch.Modules == nil {
				out.Patch.Modules = map[string]bool{}
			}
			out.Patch.Modules[short] = b
		}
	}
	out.Fields = core.NormalizeFieldErrors(out.Fields)
	return out
}

// parseCheckboxValues 接受模板的“复选框 true + 同名隐藏 false”组合：
// ["false"] → false，["true","false"] 或 ["false","true"] → true；其余均拒绝。
func parseCheckboxValues(values []string) (bool, bool) {
	switch len(values) {
	case 1:
		switch values[0] {
		case "false":
			return false, true
		case "true":
			return true, true
		default:
			return false, false
		}
	case 2:
		if values[0] == "false" && values[1] == "false" {
			return false, true
		}
		if (values[0] == "true" && values[1] == "false") || (values[0] == "false" && values[1] == "true") {
			return true, true
		}
	}
	return false, false
}

func isKnownSettingsModuleShort(key string) bool {
	for _, full := range settings.KnownModuleShortKeys() {
		if key == full {
			return true
		}
	}
	return false
}

func sortedFormKeys(form url.Values) []string {
	keys := make([]string, 0, len(form))
	for k := range form {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func settingsFieldLabels(locale string) map[string]string {
	return page.SettingsFieldLabels(locale, settings.KnownModuleShortKeys()...)
}

func settingsValuesFromView(view settings.View) page.SettingsValues {
	modules := make([]page.SettingsModuleValue, 0, len(settings.KnownModuleShortKeys()))
	for _, short := range settings.KnownModuleShortKeys() {
		enabled, _ := view.Modules.Enabled(settings.ModulePrefix + short)
		modules = append(modules, page.SettingsModuleValue{
			Key:     short,
			Enabled: enabled,
		})
	}
	return page.SettingsValues{
		Version:             view.Version,
		ETag:                settings.FormatETag(view.Version),
		SystemName:          view.SystemName,
		DefaultLocale:       view.DefaultLocale,
		RegistrationEnabled: view.RegistrationEnabled,
		SingleSession:       view.Security.SingleSession,
		OTPEnabled:          view.Security.OTPEnabled,
		Modules:             modules,
	}
}

// applySettingsEcho 保留用户提交字段与提交的 version/ETag：
// 整页 422/409/428 回退绝不推进隐藏 version 为最新值，避免无刷新的静默覆盖；
// 只有显式刷新片段或保存成功后才使用权威快照的新版本。
func applySettingsEcho(values page.SettingsValues, echo settingsFormEcho, submittedVersion int64) page.SettingsValues {
	out := values
	if submittedVersion > 0 {
		out.Version = submittedVersion
		out.ETag = settings.FormatETag(submittedVersion)
	} else {
		out.Version = 0
		out.ETag = settings.FormatETag(0)
	}
	out.SystemName = echo.SystemName
	out.DefaultLocale = echo.DefaultLocale
	out.RegistrationEnabled = echo.RegistrationEnabled
	out.SingleSession = echo.SingleSession
	out.OTPEnabled = echo.OTPEnabled
	for i := range out.Modules {
		if b, ok := echo.Modules[out.Modules[i].Key]; ok {
			out.Modules[i].Enabled = b
		}
	}
	return out
}

func wrapRequest(r *http.Request, ctx context.Context) *http.Request {
	return r.WithContext(ctx)
}

func settingsShell(d uiDeps, w http.ResponseWriter, r *http.Request, ctx context.Context, locale string) layout.ShellProps {
	shell := d.shellFor(w, wrapRequest(r, ctx), locale, i18n.TFor(locale, "settings.title"))
	shell.Breadcrumbs = []layout.BreadcrumbItem{
		{Label: i18n.TFor(locale, "nav.home"), Href: "/"},
		{Label: i18n.TFor(locale, "nav.settings")},
	}
	return shell
}

func settingsInput(d uiDeps, w http.ResponseWriter, r *http.Request, ctx context.Context, locale string, values page.SettingsValues, fields []core.FieldError, conflict *page.SettingsConflictView, notice string) page.SettingsInput {
	return page.SettingsInput{
		Shell:       settingsShell(d, w, r, ctx, locale),
		Values:      values,
		FieldErrors: fields,
		Conflict:    conflict,
		Notice:      notice,
		CanUpdate:   d.canUpdateSettings(r),
	}
}

func settingsSavedParam(r *http.Request) (bool, []core.FieldError) {
	if r == nil || r.URL == nil || r.URL.RawQuery == "" {
		return false, nil
	}
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return false, []core.FieldError{{Field: "query", Code: core.FieldInvalidFormat}}
	}
	saved := false
	var fields []core.FieldError
	for key, vals := range values {
		switch key {
		case "saved":
			if len(vals) != 1 || vals[0] != "1" {
				fields = append(fields, core.FieldError{Field: key, Code: core.FieldUnsupportedValue})
			} else {
				saved = true
			}
		default:
			fields = append(fields, core.FieldError{Field: key, Code: core.FieldUnknownParameter})
		}
	}
	return saved, core.NormalizeFieldErrors(fields)
}

func uiSettingsGetHandler(d uiDeps, svc *settings.Service, log *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		saved, queryFields := settingsSavedParam(r)
		locale := d.locale(r)
		ctx := i18n.WithLocale(r.Context(), locale)
		ctx = i18n.WithDefaultLocale(ctx, d.brand.DefaultLocale)
		if len(queryFields) > 0 {
			// 独立 422 校验错误页，不渲染空表单。
			httpx.WriteError(w, r, core.ValidationError(queryFields...), httpx.RequestID(r.Context()))
			return
		}
		if svc == nil {
			httpx.WriteError(w, r, core.New(core.CodeServiceUnavailable), httpx.RequestID(r.Context()))
			return
		}
		view, appErr := svc.Get(ctx)
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
			return
		}
		shell := settingsShell(d, w, r, ctx, locale)
		if shell.CSRF == "" {
			httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
			return
		}
		notice := ""
		if saved {
			notice = i18n.T(ctx, "settings.saved", i18n.Vars{"version": strconv.FormatInt(view.Version, 10)})
		}
		vm := page.BuildSettingsViewModel(settingsInput(d, w, r, ctx, locale, settingsValuesFromView(view), nil, nil, notice))
		if err := htmxresp.RenderDual(ctx, w, r, page.SettingsPage(vm), page.SettingsFragment(vm)); err != nil {
			log.Error("render settings page failed", "event", "page.render_failed", "error_class", "render_failed")
			httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
		}
	}
}

func uiSettingsFragmentHandler(d uiDeps, svc *settings.Service, log *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		locale := d.locale(r)
		ctx := i18n.WithLocale(r.Context(), locale)
		ctx = i18n.WithDefaultLocale(ctx, d.brand.DefaultLocale)
		if svc == nil {
			httpx.WriteError(w, r, core.New(core.CodeServiceUnavailable), httpx.RequestID(r.Context()))
			return
		}
		view, appErr := svc.Get(ctx)
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
			return
		}
		shell := settingsShell(d, w, r, ctx, locale)
		if shell.CSRF == "" {
			httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
			return
		}
		vm := page.BuildSettingsViewModel(settingsInput(d, w, r, ctx, locale, settingsValuesFromView(view), nil, nil, ""))
		if htmxresp.IsPartial(r) {
			err := htmxresp.WritePartials(ctx, w, http.StatusOK, nil, []htmxresp.Partial{
				{Target: "#" + page.SettingsFormID, Swap: "outerHTML", Content: page.SettingsFormFragment(vm)},
				{Target: "#" + page.SettingsConflictID, Swap: "outerHTML", Content: page.SettingsEmptyConflictFragment()},
			})
			if err != nil {
				httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
			}
			return
		}
		if err := htmxresp.Render(ctx, w, http.StatusOK, page.SettingsFormFragment(vm)); err != nil {
			log.Error("render settings fragment failed", "event", "page.render_failed", "error_class", "render_failed")
			httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
		}
	}
}

func uiSettingsPostHandler(d uiDeps, svc *settings.Service, log *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		locale := d.locale(r)
		ctx := i18n.WithLocale(r.Context(), locale)
		ctx = i18n.WithDefaultLocale(ctx, d.brand.DefaultLocale)
		if r.URL != nil && r.URL.RawQuery != "" {
			httpx.WriteError(w, r, core.ValidationError(core.FieldError{Field: "query", Code: core.FieldUnknownParameter}), httpx.RequestID(r.Context()))
			return
		}
		principal, ok := httpx.PrincipalFromContext(r.Context())
		if !ok || !principal.Authenticated() {
			httpx.WriteError(w, r, core.New(core.CodeUnauthenticated), httpx.RequestID(r.Context()))
			return
		}
		if svc == nil {
			httpx.WriteError(w, r, core.New(core.CodeServiceUnavailable), httpx.RequestID(r.Context()))
			return
		}
		rawCT := strings.TrimSpace(r.Header.Get("Content-Type"))
		ct, _, err := mime.ParseMediaType(rawCT)
		if err != nil || !strings.EqualFold(ct, "application/x-www-form-urlencoded") {
			httpx.WriteError(w, r, core.New(core.CodeUnsupportedMediaType), httpx.RequestID(r.Context()))
			return
		}
		if err := r.ParseForm(); err != nil {
			if httpx.MaxBytesError(err) {
				httpx.WriteError(w, r, core.New(core.CodePayloadTooLarge,
					core.WithData(core.MaxBytesData{MaxBytes: opsbaseline.DefaultMaxBodyBytes})), httpx.RequestID(r.Context()))
				return
			}
			httpx.WriteError(w, r, core.New(core.CodeInvalidRequest), httpx.RequestID(r.Context()))
			return
		}
		parsed := parseSettingsForm(r.PostForm)
		current, appErr := svc.Get(ctx)
		if appErr != nil {
			httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
			return
		}
		shell := settingsShell(d, w, r, ctx, locale)
		if shell.CSRF == "" {
			httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
			return
		}
		baseValues := applySettingsEcho(settingsValuesFromView(current), parsed.Echo, parsed.Version)
		canUpdate := d.canUpdateSettings(r)

		// 合并传输层字段错误（未知字段/重复/类型）与 service 共用校验规则的结果，
		// 与 JSON API 422 VALIDATION_ERROR 字段集合一致，且不提前截断。
		fields := core.NormalizeFieldErrors(append(append([]core.FieldError(nil), parsed.Fields...), settings.ValidatePatch(current, parsed.Patch)...))
		if len(fields) > 0 {
			writeSettingsPageValidation(w, r, ctx, d, baseValues, canUpdate, fields)
			return
		}
		if parsed.VersionInvalid || !parsed.VersionPresent {
			writeSettingsConflict(w, r, ctx, d, baseValues, canUpdate, page.SettingsConflictPrecondition, parsed.Version, current.Version)
			return
		}

		routeID := RouteIDSettingsPagePost
		if meta, ok := httpx.RouteMetaFromContext(r.Context()); ok && meta.ID != "" {
			routeID = meta.ID
		}
		expectedVersion, present, ifMatchErr := settings.ParseIfMatchVersion([]string{settings.FormatETag(parsed.Version)})
		if ifMatchErr != nil || !present {
			writeSettingsConflict(w, r, ctx, d, baseValues, canUpdate, page.SettingsConflictPrecondition, parsed.Version, current.Version)
			return
		}
		updated, appErr := svc.Update(ctx, settings.UpdateInput{
			ExpectedVersion: expectedVersion,
			Patch:           parsed.Patch,
			ActorType:       principal.ActorType,
			ActorID:         principal.ActorID,
			RequestID:       httpx.RequestID(r.Context()),
			RouteID:         routeID,
		})
		if appErr != nil {
			switch appErr.Code {
			case core.CodeValidationError:
				writeSettingsPageValidation(w, r, ctx, d, baseValues, canUpdate, appErr.Fields)
			case core.CodeVersionConflict:
				currentVersion := current.Version
				var rawVersion any
				switch data := appErr.Data.(type) {
				case core.CurrentVersionData:
					rawVersion = data.CurrentVersion
				case *core.CurrentVersionData:
					if data != nil {
						rawVersion = data.CurrentVersion
					}
				}
				if latest, ok := rawVersion.(int64); ok && latest > 0 {
					currentVersion = latest
				}
				writeSettingsConflict(w, r, ctx, d, baseValues, canUpdate, page.SettingsConflictVersion, parsed.Version, currentVersion)
			default:
				httpx.WriteError(w, r, appErr, httpx.RequestID(r.Context()))
			}
			return
		}

		toastMsg := i18n.T(ctx, "settings.saved", i18n.Vars{"version": strconv.FormatInt(updated.Version, 10)})
		if !htmxresp.IsPartial(r) {
			if err := htmxresp.WriteSuccessRedirect(w, r, page.SettingsAction+"?saved=1", htmxresp.RedirectFull); err != nil {
				httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
			}
			return
		}
		// HX-Trigger 仅 2xx，且在写响应头前设置；成功片段携带新 version 与干净错误态。
		if err := htmxresp.SetTrigger(w, http.StatusOK, map[string]any{
			"containix-toast": map[string]any{"level": "success", "message": toastMsg},
		}); err != nil {
			httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
			return
		}
		vm := page.BuildSettingsViewModel(settingsInput(d, w, r, ctx, locale, settingsValuesFromView(updated), nil, nil, toastMsg))
		err = htmxresp.WritePartials(ctx, w, http.StatusOK, nil, []htmxresp.Partial{
			{Target: "#" + page.SettingsFormID, Swap: "outerHTML", Content: page.SettingsFormFragment(vm)},
			{Target: "#" + page.SettingsConflictID, Swap: "outerHTML", Content: page.SettingsEmptyConflictFragment()},
		})
		if err != nil {
			w.Header().Del("HX-Trigger")
			log.Error("render settings success failed", "event", "page.render_failed", "error_class", "render_failed")
			httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
		}
	}
}

func writeSettingsPageValidation(w http.ResponseWriter, r *http.Request, ctx context.Context, d uiDeps, values page.SettingsValues, canUpdate bool, fields []core.FieldError) {
	locale := i18n.LocaleFromContext(ctx)
	if htmxresp.IsPartial(r) {
		if err := htmxresp.WriteValidation(ctx, w, r, page.SettingsFormID, fields, settingsFieldLabels(locale)); err != nil {
			httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
		}
		return
	}
	// 非 htmx 整页 422：保留非秘密用户输入、字段级错误关联与提交的 version。
	shell := settingsShell(d, w, r, ctx, locale)
	if shell.CSRF == "" {
		httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
		return
	}
	vm := page.BuildSettingsViewModel(page.SettingsInput{
		Shell:       shell,
		Values:      values,
		FieldErrors: fields,
		CanUpdate:   canUpdate,
	})
	if err := htmxresp.Render(ctx, w, http.StatusUnprocessableEntity, page.SettingsPage(vm)); err != nil {
		httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
	}
}

func writeSettingsConflict(w http.ResponseWriter, r *http.Request, ctx context.Context, d uiDeps, values page.SettingsValues, canUpdate bool, kind page.SettingsConflictKind, submitted, current int64) {
	conflict := &page.SettingsConflictView{
		Kind:             kind,
		SubmittedVersion: submitted,
		CurrentVersion:   current,
	}
	locale := i18n.LocaleFromContext(ctx)
	status := http.StatusConflict
	if kind == page.SettingsConflictPrecondition {
		status = http.StatusPreconditionRequired
	}
	if htmxresp.IsPartial(r) {
		vm := page.BuildSettingsViewModel(settingsInput(d, w, r, ctx, locale, values, nil, conflict, ""))
		if err := htmxresp.Render(ctx, w, status, page.SettingsConflictFragment(vm)); err != nil {
			httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
		}
		return
	}
	shell := settingsShell(d, w, r, ctx, locale)
	if shell.CSRF == "" {
		httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
		return
	}
	vm := page.BuildSettingsViewModel(page.SettingsInput{
		Shell:     shell,
		Values:    values,
		Conflict:  conflict,
		CanUpdate: canUpdate,
	})
	if err := htmxresp.Render(ctx, w, status, page.SettingsPage(vm)); err != nil {
		httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
	}
}

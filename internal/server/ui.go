package server

import (
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/i18n"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/ui"
	uicsrf "github.com/imleafz/containix/internal/ui/csrf"
	"github.com/imleafz/containix/internal/ui/errorpage"
	"github.com/imleafz/containix/internal/ui/htmxresp"
	"github.com/imleafz/containix/internal/ui/layout"
	"github.com/imleafz/containix/internal/ui/page"
	"github.com/imleafz/containix/internal/version"
)

// uiDeps 收集基础 UI 页面与错误页渲染所需的纯展示依赖（无 DB/业务服务）。
type uiDeps struct {
	brand        layout.BrandProps
	assets       ui.Assets
	csrfResolver *identity.CSRFResolver
}

func (d uiDeps) locale(r *http.Request) string {
	if r != nil {
		if c, err := r.Cookie(i18n.CookieName); err == nil {
			if loc, ok := i18n.NormalizeLocale(c.Value); ok {
				return loc
			}
		}
		if loc, ok := i18n.ParseAcceptLanguage(r.Header.Get("Accept-Language")); ok {
			return loc
		}
	}
	if loc, ok := i18n.NormalizeLocale(d.brand.DefaultLocale); ok {
		return loc
	}
	return i18n.DefaultLocale
}

func (d uiDeps) theme(r *http.Request) layout.Theme {
	if r == nil {
		return layout.ThemeSystem
	}
	if c, err := r.Cookie(layout.ThemeCookie); err == nil {
		return layout.NormalizeTheme(c.Value)
	}
	return layout.ThemeSystem
}

func (d uiDeps) csrf(w http.ResponseWriter, r *http.Request) string {
	return uicsrf.Ensure(d.csrfResolver, w, r)
}

func (d uiDeps) errorRenderer() httpx.HTMLErrorRenderer {
	return errorpage.Renderer(errorpage.Options{
		LocaleResolver: d.locale,
		ThemeResolver:  d.theme,
		CSRFResolver:   d.csrf,
		NavBuilder:     d.navSections,
		Brand:          d.brand,
		Assets:         d.assets,
	})
}

// navSections 是首页与错误页共用的导航构建器（访问面落地后替换为其结果）。
func (d uiDeps) navSections(locale, currentPath string) []layout.NavSection {
	active := strings.HasPrefix(currentPath, "/") && !strings.Contains(currentPath, "?")
	return []layout.NavSection{
		{
			ID:    "system",
			Title: i18n.TFor(locale, "nav.system"),
			Items: []layout.NavItem{
				{ID: "page.home", Label: i18n.TFor(locale, "system.nav_overview"), Href: "/", Active: active},
				{ID: "nav.components", Label: i18n.TFor(locale, "nav.components"), Href: "/#components"},
			},
		},
	}
}

func (d uiDeps) shellFor(w http.ResponseWriter, r *http.Request, locale, title string) layout.ShellProps {
	currentPath := currentRelativePath(r)
	return layout.ShellProps{
		Nonce:       httpx.CSPNonce(r.Context()),
		Title:       title,
		Locale:      locale,
		Theme:       d.theme(r),
		Brand:       d.brand,
		CSRF:        d.csrf(w, r),
		Assets:      d.assets,
		CurrentPath: currentPath,
		NavSections: d.navSections(locale, currentPath),
		Breadcrumbs: []layout.BreadcrumbItem{
			{Label: i18n.TFor(locale, "nav.home"), Href: "/"},
			{Label: i18n.TFor(locale, "system.breadcrumb_current")},
		},
	}
}

func currentRelativePath(r *http.Request) string {
	if r == nil || r.URL == nil {
		return "/"
	}
	target := r.URL.RequestURI()
	if safe, err := core.ValidateReturnTo(target); err == nil {
		return safe
	}
	return "/"
}

func registerUIRoutes(reg *httpx.Registry, d uiDeps, log *slog.Logger) error {
	routes := []struct {
		meta    httpx.RouteMeta
		handler http.HandlerFunc
	}{
		{
			meta:    homeRouteMeta,
			handler: uiHomeHandler(d, log),
		},
		{
			meta: httpx.RouteMeta{
				ID: "page.preferences.locale.post", Method: http.MethodPost, Path: "/preferences/locale",
				Surface: httpx.MetaSurfacePage, Auth: httpx.MetaAuthPublic, Scope: httpx.MetaScopeNone,
				CSRF: httpx.MetaCSRFRequired, Elevation: httpx.MetaElevationNone, Audit: []string{httpx.AuditTokenNone},
				RateLimit: httpx.MetaRateLimitAPIDefault, Concurrency: httpx.MetaConcurrencyNone, Idempotency: httpx.MetaIdempotencyNone,
			},
			handler: uiPreferencesLocaleHandler(d),
		},
		{
			meta: httpx.RouteMeta{
				ID: "page.preferences.theme.post", Method: http.MethodPost, Path: "/preferences/theme",
				Surface: httpx.MetaSurfacePage, Auth: httpx.MetaAuthPublic, Scope: httpx.MetaScopeNone,
				CSRF: httpx.MetaCSRFRequired, Elevation: httpx.MetaElevationNone, Audit: []string{httpx.AuditTokenNone},
				RateLimit: httpx.MetaRateLimitAPIDefault, Concurrency: httpx.MetaConcurrencyNone, Idempotency: httpx.MetaIdempotencyNone,
			},
			handler: uiPreferencesThemeHandler(d),
		},
		{
			meta: httpx.RouteMeta{
				ID: "page.demo.form.post", Method: http.MethodPost, Path: "/demo/form",
				Surface: httpx.MetaSurfacePage, Auth: httpx.MetaAuthPublic, Scope: httpx.MetaScopeNone,
				CSRF: httpx.MetaCSRFRequired, Elevation: httpx.MetaElevationNone, Audit: []string{httpx.AuditTokenNone},
				RateLimit: httpx.MetaRateLimitAPIDefault, Concurrency: httpx.MetaConcurrencyNone, Idempotency: httpx.MetaIdempotencyNone,
			},
			handler: uiDemoFormHandler(d, log),
		},
	}
	for _, rt := range routes {
		if err := reg.Register(rt.meta, rt.handler); err != nil {
			return err
		}
	}
	return nil
}

func uiHomeHandler(d uiDeps, log *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			notFound(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			methodNotAllowed(w, r)
			return
		}
		locale := d.locale(r)
		ctx := i18n.WithLocale(r.Context(), locale)
		ctx = i18n.WithDefaultLocale(ctx, d.brand.DefaultLocale)
		shell := d.shellFor(w, r.WithContext(ctx), locale, i18n.TFor(locale, "system.title"))
		if shell.CSRF == "" {
			httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
			return
		}
		query := r.URL.Query()
		vm := page.BuildSystemViewModel(page.SystemInput{
			Shell:       shell,
			Version:     version.Version,
			FilterQuery: query.Get("q"),
			Offset:      atoiNonNeg(query.Get("offset")),
			Limit:       atoiNonNeg(query.Get("limit")),
		})
		comp := page.SystemPage(vm)
		if htmxresp.IsPartial(r) {
			comp = page.SystemFragment(vm)
		}
		if err := htmxresp.Render(ctx, w, http.StatusOK, comp); err != nil {
			log.Error("render system page failed", "event", "page.render_failed", "error_class", "render_failed")
			httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
		}
	}
}

func uiPreferencesLocaleHandler(d uiDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		locale, ok := i18n.NormalizeLocale(r.PostFormValue("locale"))
		returnTo := returnToFromForm(r)
		if !ok {
			err := core.ValidationError(core.FieldError{
				Field: "locale", Code: core.FieldNotAllowed,
				Message: "unsupported locale",
			})
			httpx.WriteError(w, r, err, httpx.RequestID(r.Context()))
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name: i18n.CookieName, Value: locale, Path: "/", MaxAge: 31536000,
			Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
		})
		if err := htmxresp.WriteSuccessRedirect(w, r, returnTo, htmxresp.RedirectFull); err != nil {
			httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
		}
	}
}

func uiPreferencesThemeHandler(d uiDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		raw := strings.TrimSpace(r.PostFormValue("theme"))
		returnTo := returnToFromForm(r)
		if raw != "light" && raw != "dark" && raw != "system" {
			err := core.ValidationError(core.FieldError{
				Field: "theme", Code: core.FieldNotAllowed,
				Message: "unsupported theme",
			})
			httpx.WriteError(w, r, err, httpx.RequestID(r.Context()))
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name: layout.ThemeCookie, Value: raw, Path: "/", MaxAge: 31536000,
			Secure: true, SameSite: http.SameSiteLaxMode,
		})
		if err := htmxresp.WriteSuccessRedirect(w, r, returnTo, htmxresp.RedirectFull); err != nil {
			httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
		}
	}
}

func uiDemoFormHandler(d uiDeps, log *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		locale := d.locale(r)
		ctx := i18n.WithLocale(r.Context(), locale)
		ctx = i18n.WithDefaultLocale(ctx, d.brand.DefaultLocale)
		name := strings.TrimSpace(r.PostFormValue("display_name"))
		length := utf8.RuneCountInString(name)
		var fields []core.FieldError
		if length < 2 {
			fields = append(fields, core.FieldError{Field: "display_name", Code: core.FieldTooShort})
		}
		if length > 40 {
			fields = append(fields, core.FieldError{Field: "display_name", Code: core.FieldTooLong})
		}
		if len(fields) > 0 {
			if htmxresp.IsPartial(r) {
				if err := htmxresp.WriteValidation(ctx, w, r, page.DemoFormID, fields, demoLabels(locale)); err != nil {
					httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
				}
				return
			}
			shell := d.shellFor(w, r.WithContext(ctx), locale, i18n.TFor(locale, "system.title"))
			if shell.CSRF == "" {
				httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
				return
			}
			vm := page.BuildSystemViewModel(page.SystemInput{
				Shell:       shell,
				Version:     version.Version,
				DisplayName: name, // 仅回显非秘密字段，templ 自动转义
				FieldErrors: fields,
			})
			if err := htmxresp.Render(ctx, w, http.StatusUnprocessableEntity, page.SystemPage(vm)); err != nil {
				log.Error("render demo 422 failed", "event", "page.render_failed", "error_class", "render_failed")
				httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
			}
			return
		}
		if !htmxresp.IsPartial(r) {
			if err := htmxresp.WriteSuccessRedirect(w, r, "/", htmxresp.RedirectFull); err != nil {
				httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
			}
			return
		}
		result := i18n.T(ctx, "system.demo_success", i18n.Vars{"name": name})
		toastMsg := i18n.T(ctx, "system.demo_toast")
		csrfToken := d.csrf(w, r)
		if csrfToken == "" {
			httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
			return
		}
		// HX-Trigger 仅在 2xx 发送，且必须在 WriteHeader 之前设置（真实 net/http 会冻结响应头）。
		if err := htmxresp.SetTrigger(w, http.StatusOK, map[string]any{
			"containix-toast": map[string]any{"level": "success", "message": toastMsg},
		}); err != nil {
			httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
			return
		}
		err := htmxresp.WritePartials(ctx, w, http.StatusOK, nil, []htmxresp.Partial{
			{Target: "#demo-result", Swap: "outerHTML", Content: page.DemoResultFragment(result)},
			{Target: "#demo-last-submission", Swap: "outerHTML", Content: page.DemoLastSubmissionFragment(result)},
			{Target: "#demo-form", Swap: "outerHTML", Content: page.DemoFormFragment(csrfToken, locale)},
		})
		if err != nil {
			w.Header().Del("HX-Trigger")
			httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
			return
		}
	}
}

func demoLabels(locale string) map[string]string {
	return map[string]string{"display_name": i18n.TFor(locale, "form.display_name")}
}

func returnToFromForm(r *http.Request) string {
	raw := r.PostFormValue("return_to")
	if safe, err := core.ValidateReturnTo(raw); err == nil {
		return safe
	}
	return "/"
}

func atoiNonNeg(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

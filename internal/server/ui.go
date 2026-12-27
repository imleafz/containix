package server

import (
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/imleafz/containix/internal/accesssurface"
	"github.com/imleafz/containix/internal/api"
	"github.com/imleafz/containix/internal/authzadmin"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/i18n"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/settings"
	"github.com/imleafz/containix/internal/ui"
	uicsrf "github.com/imleafz/containix/internal/ui/csrf"
	"github.com/imleafz/containix/internal/ui/errorpage"
	"github.com/imleafz/containix/internal/ui/htmxresp"
	"github.com/imleafz/containix/internal/ui/layout"
	"github.com/imleafz/containix/internal/ui/page"
	"github.com/imleafz/containix/internal/version"
	"github.com/imleafz/containix/internal/web"
)

// uiDeps 收集基础 UI、认证/个人中心页面与错误页渲染所需的纯展示依赖；
// registry 只读用于按访问面过滤导航，webDeps 供 internal/web 薄 handler 层使用。
type uiDeps struct {
	brand        layout.BrandProps
	assets       ui.Assets
	csrfResolver *identity.CSRFResolver
	registry     *httpx.Registry
	settings     *settings.Service
	identity     *identity.Service
	webDeps      web.Deps
	authzAdmin   *authzadmin.Service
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
		if d.settings != nil {
			if pub, appErr := d.settings.Public(r.Context()); appErr == nil {
				if loc, ok := i18n.NormalizeLocale(pub.DefaultLocale); ok {
					return loc
				}
			}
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
	if httpx.SessionClearedFromContext(r.Context()) {
		if d.csrfResolver == nil {
			return ""
		}
		return d.csrfResolver.RotatePreAuthCSRFCookie(w)
	}
	return uicsrf.Ensure(d.csrfResolver, w, r)
}

func (d uiDeps) errorRenderer() httpx.HTMLErrorRenderer {
	return errorpage.Renderer(errorpage.Options{
		LocaleResolver:    d.locale,
		ThemeResolver:     d.theme,
		CSRFResolver:      d.csrf,
		NavBuilder:        d.navSections,
		NavRequestBuilder: d.navSectionsFor,
		Brand:             d.brand,
		Assets:            d.assets,
	})
}

// navSections 保留无请求上下文的导航构建入口（错误页/组件测试兼容）。
func (d uiDeps) navSections(locale, currentPath string) []layout.NavSection {
	return d.navSectionsFor(nil, locale, currentPath)
}

// navSectionsFor 按当前主体/访问面结果过滤侧边栏入口（与 /api/v1/access-surface 共用
// internal/accesssurface 过滤逻辑）；授权器缺失/失败/未认证时 fail-closed 仅保留公开首页。
func (d uiDeps) navSectionsFor(r *http.Request, locale, currentPath string) []layout.NavSection {
	allowed := d.navMenuAllowed(r)
	path := currentPath
	if idx := strings.IndexAny(path, "?#"); idx >= 0 {
		path = path[:idx]
	}
	sections := make([]layout.NavSection, 0, 2)
	if allowed["page.home"] || allowed[RouteIDSettingsPageGet] {
		sysSection := layout.NavSection{
			ID:    "system",
			Title: i18n.TFor(locale, "nav.system"),
		}
		if allowed["page.home"] {
			sysSection.Items = append(sysSection.Items,
				layout.NavItem{ID: "page.home", Label: i18n.TFor(locale, "system.nav_overview"), Href: "/", Active: path == "/"},
				layout.NavItem{ID: "nav.components", Label: i18n.TFor(locale, "nav.components"), Href: "/#components"},
			)
		}
		if allowed[RouteIDSettingsPageGet] {
			sysSection.Items = append(sysSection.Items, layout.NavItem{
				ID:     RouteIDSettingsPageGet,
				Label:  i18n.TFor(locale, "nav.settings"),
				Href:   page.SettingsAction,
				Active: path == page.SettingsAction,
			})
		}
		sections = append(sections, sysSection)
	}
	if allowed["page.profile"] || allowed["page.totp"] {
		items := make([]layout.NavItem, 0, 2)
		if allowed["page.profile"] {
			items = append(items, layout.NavItem{
				ID: "page.profile", Label: i18n.TFor(locale, "nav.profile"), Href: "/profile", Active: path == "/profile",
			})
		}
		if allowed["page.totp"] {
			items = append(items, layout.NavItem{
				ID: "page.totp", Label: i18n.TFor(locale, "profile.totp_entry"), Href: "/totp", Active: path == "/totp",
			})
		}
		sections = append(sections, layout.NavSection{
			ID:    "account",
			Title: i18n.TFor(locale, "nav.security"),
			Items: items,
		})
	}
	accessItems := make([]layout.NavItem, 0, 3)
	if allowed[RouteIDTeamsList] {
		accessItems = append(accessItems, layout.NavItem{
			ID: RouteIDTeamsList, Label: i18n.TFor(locale, "nav.teams"), Href: page.TeamsPath,
			Active: path == page.TeamsPath || strings.HasPrefix(path, page.TeamsPath+"/"),
		})
	}
	if allowed[RouteIDRolesList] {
		accessItems = append(accessItems, layout.NavItem{
			ID: RouteIDRolesList, Label: i18n.TFor(locale, "nav.roles"), Href: page.RolesPath,
			Active: path == page.RolesPath,
		})
	}
	if allowed[web.RouteIDAdminUsersList] {
		accessItems = append(accessItems, layout.NavItem{
			ID: web.RouteIDAdminUsersList, Label: i18n.TFor(locale, "nav.admin_users"), Href: page.AdminUsersListPath,
			Active: path == page.AdminUsersListPath || strings.HasPrefix(path, page.AdminUsersListPath+"/"),
		})
	}
	if len(accessItems) > 0 {
		sections = append(sections, layout.NavSection{
			ID:    "access",
			Title: i18n.TFor(locale, "nav.admin"),
			Items: accessItems,
		})
	}
	if allowed[RouteIDAuditLogsPage] {
		sections = append(sections, layout.NavSection{
			ID:    "audit",
			Title: i18n.TFor(locale, "nav.audit"),
			Items: []layout.NavItem{
				{ID: RouteIDAuditLogsPage, Label: i18n.TFor(locale, "nav.audit_logs"), Href: page.AuditLogsPath, Active: path == page.AuditLogsPath},
			},
		})
	}
	return sections
}

func (d uiDeps) navMenuAllowed(r *http.Request) map[string]bool {
	allowed := map[string]bool{}
	if r != nil && d.registry != nil {
		ctx := r.Context()
		principal, ok := httpx.PrincipalFromContext(ctx)
		services := httpx.ServicesFromContext(ctx)
		if ok && principal.Authenticated() && principal.Method == httpx.AuthMethodSession {
			// scope=self 自助页面不依赖平台角色，已认证会话始终可见；
			// 其余平台/团队入口仍由访问面结果严格过滤（API Key 主体不加入）。
			for _, id := range []string{"page.profile", "page.totp"} {
				if meta, found := d.registry.Lookup(id); found && meta.Surface == httpx.MetaSurfacePage && meta.Method == http.MethodGet {
					allowed[id] = true
				}
			}
		}
		if ok && principal.Authenticated() && services.Authorizer != nil {
			sel := httpx.ScopeSelection{Kind: httpx.AccessScopePlatform}
			decision, err := services.Authorizer.AccessSurface(ctx, r, sel, principal)
			if err == nil {
				svc := accesssurface.Service{Registry: d.registry, Modules: services.ModuleGate}
				if data, appErr := svc.Resolve(ctx, principal, sel, decision); appErr == nil {
					for _, item := range data.Menu {
						allowed[item.ID] = true
					}
					return allowed
				}
			}
		}
	}
	// fail-closed：未认证、授权器缺失/失败或非平台作用域时只展示公开首页入口与会话自助页面。
	allowed["page.home"] = true
	return allowed
}

// allowedRoutes 从同一注册表与访问面决策返回平台作用域可访问的全部路由 id（含页面写路由，fail-closed 返回 nil）。
func (d uiDeps) allowedRoutes(r *http.Request) map[string]bool {
	return d.allowedRoutesFor(r, httpx.ScopeSelection{Kind: httpx.AccessScopePlatform})
}

// allowedRoutesFor 按指定作用域从同一注册表/访问面服务解析允许路由与有效权限，
// 供团队/环境/对象页面驱动操作按钮显隐（隐藏不等于授权，service 仍逐请求判定）。
func (d uiDeps) allowedRoutesFor(r *http.Request, sel httpx.ScopeSelection) map[string]bool {
	data := d.accessSurfaceDataFor(r, sel)
	if data == nil {
		return nil
	}
	out := make(map[string]bool, len(data.Allowed))
	for _, id := range data.Allowed {
		out[id] = true
	}
	return out
}

func (d uiDeps) accessSurfaceDataFor(r *http.Request, sel httpx.ScopeSelection) *accesssurface.Data {
	if r == nil || d.registry == nil {
		return nil
	}
	ctx := r.Context()
	principal, ok := httpx.PrincipalFromContext(ctx)
	services := httpx.ServicesFromContext(ctx)
	if !ok || !principal.Authenticated() || services.Authorizer == nil {
		return nil
	}
	decision, err := services.Authorizer.AccessSurface(ctx, r, sel, principal)
	if err != nil {
		return nil
	}
	data, appErr := (accesssurface.Service{Registry: d.registry, Modules: services.ModuleGate}).Resolve(ctx, principal, sel, decision)
	if appErr != nil {
		return nil
	}
	return &data
}

func (d uiDeps) canUpdateSettings(r *http.Request) bool {
	return d.allowedRoutes(r)[RouteIDSettingsPagePost]
}

func (d uiDeps) shellFor(w http.ResponseWriter, r *http.Request, locale, title string) layout.ShellProps {
	return d.shellProps(w, r, locale, title, nil)
}

func (d uiDeps) shellProps(w http.ResponseWriter, r *http.Request, locale, title string, breadcrumbs []layout.BreadcrumbItem) layout.ShellProps {
	currentPath := currentRelativePath(r)
	if len(breadcrumbs) == 0 {
		breadcrumbs = []layout.BreadcrumbItem{
			{Label: i18n.TFor(locale, "nav.home"), Href: "/"},
			{Label: i18n.TFor(locale, "system.breadcrumb_current")},
		}
	}
	return layout.ShellProps{
		Nonce:       httpx.CSPNonce(r.Context()),
		Title:       title,
		Locale:      locale,
		Theme:       d.theme(r),
		Brand:       d.brand,
		CSRF:        d.csrf(w, r),
		Assets:      d.assets,
		CurrentPath: currentPath,
		NavSections: d.navSectionsFor(r, locale, currentPath),
		Breadcrumbs: breadcrumbs,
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

func registerUIRoutes(reg *httpx.Registry, d uiDeps, svc *settings.Service, auditSvc api.AuditService, log *slog.Logger) error {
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
	if err := registerSettingsUIRoutes(reg, d, svc, log); err != nil {
		return err
	}
	if err := registerAuditUIPages(reg, d, auditSvc, log); err != nil {
		return err
	}
	if err := registerAuthzUIRoutes(reg, d, d.authzAdmin, log); err != nil {
		return err
	}
	return web.RegisterRoutes(reg, d.webDeps)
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
		if d.identity != nil {
			if hasUsers, err := d.identity.HasUsers(r.Context()); err == nil && !hasUsers {
				vm.FirstAdmin = true
			}
		}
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

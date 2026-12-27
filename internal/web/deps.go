package web

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/a-h/templ"
	"github.com/imleafz/containix/internal/authzadmin"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/i18n"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/settings"
	"github.com/imleafz/containix/internal/ui"
	uicsrf "github.com/imleafz/containix/internal/ui/csrf"
	"github.com/imleafz/containix/internal/ui/htmxresp"
	"github.com/imleafz/containix/internal/ui/layout"
	"github.com/imleafz/containix/internal/ui/page"
	"github.com/imleafz/containix/internal/ui/primitive"
)

const (
	// authFormMaxBytes 是普通认证/资料表单请求体上限（与 API authMaxBodyBytes 对齐）。
	authFormMaxBytes int64 = 64 << 10
	// AvatarFormMaxBodyBytes 允许 1 MiB 头像数据及 multipart 包装开销；
	// 实际头像字节上限由 identity.MaxAvatarUploadBytes（与 API 共用）裁决。
	AvatarFormMaxBodyBytes int64 = identity.MaxAvatarUploadBytes + 64<<10
)

// Deps 是页面 handler 所需的纯展示与 service 依赖（无 store/数据库句柄）。
type Deps struct {
	Brand        layout.BrandProps
	Assets       ui.Assets
	CSRFResolver *identity.CSRFResolver
	Identity     *identity.Service
	Settings     *settings.Service
	AuthzAdmin   *authzadmin.Service
	Logger       *slog.Logger
	// NavSections 由组合根注入访问面驱动的导航构建器（与首页/审计页共用）。
	NavSections func(*http.Request, string, string) []layout.NavSection
	// AllowedRoutes 由组合根注入 /api/v1/access-surface 同源的当前主体可访问路由 id 集合，
	// 驱动管理页面菜单与各操作按钮显隐（不代替后端逐请求授权）。
	AllowedRoutes func(*http.Request) map[string]bool
}

func (d Deps) log() *slog.Logger {
	if d.Logger != nil {
		return d.Logger
	}
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func (d Deps) locale(r *http.Request) string {
	if c, err := r.Cookie(i18n.CookieName); err == nil {
		if loc, ok := i18n.NormalizeLocale(c.Value); ok {
			return loc
		}
	}
	if loc, ok := i18n.ParseAcceptLanguage(r.Header.Get("Accept-Language")); ok {
		return loc
	}
	if loc, ok := i18n.NormalizeLocale(d.Brand.DefaultLocale); ok {
		return loc
	}
	return i18n.DefaultLocale
}

func (d Deps) theme(r *http.Request) layout.Theme {
	if c, err := r.Cookie(layout.ThemeCookie); err == nil {
		return layout.NormalizeTheme(c.Value)
	}
	return layout.ThemeSystem
}

func (d Deps) csrf(w http.ResponseWriter, r *http.Request) string {
	// 网关已清除失效会话与旧 CSRF Cookie 时，必须轮换并重发新的预认证 CSRF Cookie，
	// 否则页面隐藏 _csrf/继承头仍沿用已失效的旧 Cookie，后续表单提交必然 403。
	if httpx.SessionClearedFromContext(r.Context()) {
		if d.CSRFResolver == nil {
			return ""
		}
		return d.CSRFResolver.RotatePreAuthCSRFCookie(w)
	}
	return uicsrf.Ensure(d.CSRFResolver, w, r)
}

func (d Deps) ctx(r *http.Request) (context.Context, string) {
	locale := d.locale(r)
	ctx := i18n.WithLocale(r.Context(), locale)
	ctx = i18n.WithDefaultLocale(ctx, d.Brand.DefaultLocale)
	return ctx, locale
}

// navSectionsFor 优先使用组合根注入的访问面驱动导航构建器（与首页/审计页一致）；
// 未注入时 fail-closed 仅展示公开首页入口。
func (d Deps) navSectionsFor(r *http.Request, locale, currentPath string) []layout.NavSection {
	if d.NavSections != nil {
		return d.NavSections(r, locale, currentPath)
	}
	return []layout.NavSection{
		{
			ID:    "system",
			Title: i18n.TFor(locale, "nav.system"),
			Items: []layout.NavItem{
				{ID: "page.home", Label: i18n.TFor(locale, "system.nav_overview"), Href: "/", Active: currentPath == "/"},
				{ID: "nav.components", Label: i18n.TFor(locale, "nav.components"), Href: "/#components"},
			},
		},
	}
}

func (d Deps) userMenu(r *http.Request) *layout.UserMenu {
	p, ok := httpx.PrincipalFromContext(r.Context())
	if !ok || !p.Authenticated() || p.Method != httpx.AuthMethodSession || d.Identity == nil {
		return nil
	}
	user, appErr := d.Identity.UserByID(r.Context(), p.ActorID)
	if appErr != nil {
		return nil
	}
	name := user.DisplayName
	if name == "" {
		name = user.Email
	}
	return &layout.UserMenu{
		DisplayName:  name,
		ProfileHref:  "/profile",
		LogoutAction: "/logout",
	}
}

func (d Deps) shell(w http.ResponseWriter, r *http.Request, locale, title string) (layout.ShellProps, bool) {
	csrf := d.csrf(w, r)
	if csrf == "" {
		return layout.ShellProps{}, false
	}
	currentPath := safeCurrentPath(r)
	return layout.ShellProps{
		Nonce:       httpx.CSPNonce(r.Context()),
		Title:       title,
		Locale:      locale,
		Theme:       d.theme(r),
		Brand:       d.Brand,
		CSRF:        csrf,
		Assets:      d.Assets,
		CurrentPath: currentPath,
		NavSections: d.navSectionsFor(r, locale, currentPath),
		User:        d.userMenu(r),
	}, true
}

func safeCurrentPath(r *http.Request) string {
	if r == nil || r.URL == nil {
		return "/"
	}
	if safe, err := core.ValidateReturnTo(r.URL.RequestURI()); err == nil {
		return safe
	}
	return "/"
}

// render 先渲染到缓冲再写状态码/头/体；htmx 片段与整页复用同一 ViewModel。
func (d Deps) render(ctx context.Context, w http.ResponseWriter, r *http.Request, status int, fragment, page templ.Component) {
	comp := page
	if htmxresp.IsPartial(r) {
		comp = fragment
	}
	if err := htmxresp.Render(ctx, w, status, comp); err != nil {
		d.log().Error("render auth page failed", "event", "page.render_failed", "error_class", "render_failed")
		httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
	}
}

func (d Deps) writeValidation(ctx context.Context, w http.ResponseWriter, r *http.Request, formID string, fields []core.FieldError, labels map[string]string) {
	if err := htmxresp.WriteValidation(ctx, w, r, formID, fields, labels); err != nil {
		httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
	}
}

func (d Deps) validationFields(ctx context.Context, fields []core.FieldError, labels map[string]string, formID string) []primitive.FieldErrorView {
	return primitive.TranslateFieldErrors(ctx, fields, labels, formID)
}

func (d Deps) errorAlert(ctx context.Context, key string, appErr *core.Error) *primitive.AlertProps {
	msg := i18n.T(ctx, key)
	if msg == key {
		msg = i18n.T(ctx, "toast.error")
	}
	if appErr != nil && appErr.RetryAfter >= 1 {
		msg += " " + i18n.T(ctx, "error.retry_after", i18n.Vars{"seconds": itoa(appErr.RetryAfter)})
	}
	return &primitive.AlertProps{Level: primitive.LevelDanger, Message: msg}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

// parseForm 严格解析同源表单：限制体积、拒绝未知字段与重复标量字段。
func parseForm(w http.ResponseWriter, r *http.Request, maxBytes int64, allowed ...string) (url.Values, *core.Error) {
	return parseMultiForm(w, r, maxBytes, nil, allowed...)
}

// parseMultiForm 在 parseForm 基础上允许指定字段出现多值（如权限复选框 permissions）。
func parseMultiForm(w http.ResponseWriter, r *http.Request, maxBytes int64, multi []string, allowed ...string) (url.Values, *core.Error) {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || (mediaType != "application/x-www-form-urlencoded" && mediaType != "multipart/form-data") {
		return nil, core.New(core.CodeUnsupportedMediaType)
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	if mediaType == "multipart/form-data" {
		err = r.ParseMultipartForm(maxBytes)
	} else {
		err = r.ParseForm()
	}
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return nil, core.New(core.CodePayloadTooLarge)
		}
		return nil, core.New(core.CodeInvalidRequest)
	}
	values := r.PostForm
	known := make(map[string]bool, len(allowed)+1)
	known[identity.CSRFFieldName] = true
	for _, key := range allowed {
		known[key] = true
	}
	multiSet := make(map[string]bool, len(multi))
	for _, key := range multi {
		multiSet[key] = true
	}
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var fields []core.FieldError
	valid := true
	for _, k := range keys {
		if !known[k] {
			valid = false
			fields = append(fields, core.FieldError{Field: k, Code: core.FieldUnknownField})
			continue
		}
		if !multiSet[k] && len(values[k]) > 1 {
			valid = false
			fields = append(fields, core.FieldError{Field: k, Code: core.FieldInvalidType})
		}
	}
	if !valid {
		return nil, core.ValidationError(fields...)
	}
	return values, nil
}

func scalar(values url.Values, key string) string {
	return values.Get(key)
}

func returnToFromForm(r *http.Request) string {
	raw := r.PostFormValue("return_to")
	if safe, err := core.ValidateReturnTo(raw); err == nil {
		return safe
	}
	return "/"
}

// successRedirect 仅 2xx/非 htmx 303 语义下跳转，同源相对路径由 htmxresp 严格校验。
func successRedirect(w http.ResponseWriter, r *http.Request, target string) {
	if err := htmxresp.WriteSuccessRedirect(w, r, target, htmxresp.RedirectFull); err != nil {
		httpx.WriteError(w, r, core.New(core.CodeInternalError), httpx.RequestID(r.Context()))
	}
}

func setToast(w http.ResponseWriter, r *http.Request, message string) {
	if !htmxresp.IsPartial(r) {
		return
	}
	if err := htmxresp.SetTrigger(w, http.StatusOK, map[string]any{
		"containix-toast": map[string]any{"level": "success", "message": message},
	}); err != nil {
		w.Header().Del("HX-Trigger")
	}
}

func noticeFromQuery(r *http.Request, locale string) string {
	return page.AuthNoticeMessage(locale, strings.TrimSpace(r.URL.Query().Get("notice")))
}

// labelsFor 将字段名 -> i18n 键映射翻译为本地化字段标签（供 422 错误汇总使用）。
func labelsFor(ctx context.Context, pairs map[string]string) map[string]string {
	out := make(map[string]string, len(pairs))
	for field, key := range pairs {
		out[field] = i18n.T(ctx, key)
	}
	return out
}

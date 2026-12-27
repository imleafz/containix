// Package errorpage 用 templ 布局与基础组件渲染 HTTP 错误页/htmx 错误片段，
// 供 internal/httpx.WriteError 通过 HTMLErrorRenderer 注入（#45）。
package errorpage

import (
	"context"
	"fmt"
	"net/http"
	"strconv"

	"github.com/a-h/templ"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/i18n"
	"github.com/imleafz/containix/internal/ui"
	"github.com/imleafz/containix/internal/ui/htmxresp"
	"github.com/imleafz/containix/internal/ui/layout"
	"github.com/imleafz/containix/internal/ui/primitive"
)

// Options 由组合根注入 locale/主题/白标/资产、CSRF 读取器与导航构建器（均不访问数据库）。
type Options struct {
	LocaleResolver    func(*http.Request) string
	ThemeResolver     func(*http.Request) layout.Theme
	CSRFResolver      func(http.ResponseWriter, *http.Request) string
	NavBuilder        func(locale, currentPath string) []layout.NavSection
	NavRequestBuilder func(r *http.Request, locale, currentPath string) []layout.NavSection
	Brand             layout.BrandProps
	Assets            ui.Assets
}

// Renderer 返回可注入 httpx.Options.HTMLErrorRenderer 的渲染函数。
func Renderer(opts Options) httpx.HTMLErrorRenderer {
	brand := layout.ValidateBrand(opts.Brand)
	assets := opts.Assets
	return func(w http.ResponseWriter, r *http.Request, e core.HTMLError) {
		locale := i18n.DefaultLocale
		if opts.LocaleResolver != nil {
			if loc, ok := i18n.NormalizeLocale(opts.LocaleResolver(r)); ok {
				locale = loc
			}
		} else if loc, ok := i18n.ParseAcceptLanguage(r.Header.Get("Accept-Language")); ok {
			locale = loc
		}
		theme := layout.ThemeSystem
		if opts.ThemeResolver != nil {
			theme = opts.ThemeResolver(r)
		}
		csrf := ""
		if opts.CSRFResolver != nil {
			csrf = opts.CSRFResolver(w, r)
		}
		if csrf == "" {
			// CSRF 随机源不可用/解析失败时 fail-closed 返回 500，不能把原错误码
			// （如 404）当成成功渲染；writeFallback 同时清除错误页重定向/重试头。
			writeFallback(w, http.StatusInternalServerError)
			return
		}
		ctx := i18n.WithLocale(r.Context(), locale)
		ctx = i18n.WithDefaultLocale(ctx, brand.DefaultLocale)

		title := htmxresp.StatusText(ctx, e.Status)
		message := localizedMessage(ctx, e)
		retryAfter := ""
		if e.RetryAfter >= 1 {
			retryAfter = i18n.T(ctx, "error.retry_after", i18n.Vars{"seconds": strconv.Itoa(e.RetryAfter)})
		}
		home := primitive.ButtonProps{
			Label: i18n.T(ctx, "error.return_home"),
			Href:  "/",
		}
		currentPath := safeCurrentPath(r)
		retry := primitive.ButtonProps{
			Label: i18n.T(ctx, "common.retry"),
			Href:  currentPath,
		}
		// 描述与标题相同则不重复渲染，避免 h1/p/h3 输出同一句文案。
		description := ""
		if message != title {
			description = message
		}
		// 片段外层 error.templ 提供唯一 id="error-fragment"；内部 ErrorState 不重复同 id。
		fragmentState := primitive.ErrorStateProps{
			Title:       title,
			Description: description,
			Action:      &home,
		}
		// 完整页已有 <h1>{title}</h1>，ErrorState 不再重复标题。
		pageState := primitive.ErrorStateProps{
			Description: description,
			Action:      &home,
		}
		var formErrors templ.Component
		if len(e.Fields) > 0 {
			formErrors = primitive.FormErrors(primitive.FormErrorsProps{
				FormID:    "error",
				ErrorCode: string(e.Code),
				Title:     i18n.T(ctx, "form.errors_title"),
				Fields:    primitive.TranslateFieldErrors(ctx, e.Fields, nil, "error"),
			})
		}

		if htmxresp.IsPartial(r) {
			// 422/其它 htmx 错误片段：带唯一稳定根 id="error-fragment"、Vary/no-store，
			// 不含 HX-Trigger/HX-Redirect。
			comp := errorFragment(fragmentState, formErrors, retryAfter, retry)
			if err := htmxresp.Render(ctx, w, e.Status, comp); err != nil {
				writeFallback(w, e.Status)
			}
			return
		}
		var nav []layout.NavSection
		if opts.NavRequestBuilder != nil {
			nav = opts.NavRequestBuilder(r, locale, currentPath)
		} else if opts.NavBuilder != nil {
			nav = opts.NavBuilder(locale, currentPath)
		}
		shell := layout.ShellProps{
			Nonce:       httpx.CSPNonce(ctx),
			Title:       title,
			Locale:      locale,
			Theme:       theme,
			Brand:       brand,
			CSRF:        csrf,
			Assets:      assets,
			CurrentPath: currentPath,
			NavSections: nav,
			Breadcrumbs: []layout.BreadcrumbItem{
				{Label: i18n.T(ctx, "nav.home"), Href: "/"},
				{Label: title},
			},
		}
		comp := errorPage(shell, title, pageState, formErrors, retryAfter, e.RequestID, retry)
		if err := htmxresp.Render(ctx, w, e.Status, layout.AppShell(shell, comp)); err != nil {
			writeFallback(w, e.Status)
		}
	}
}

func localizedMessage(ctx context.Context, e core.HTMLError) string {
	// 仅按稳定错误码生成安全本地化文案，不回显 API message/堆栈/SQL/内部路径。
	switch e.Code {
	case core.CodeNotFound:
		return i18n.T(ctx, "error.not_found")
	case core.CodeUnauthenticated:
		return i18n.T(ctx, "error.unauthenticated")
	case core.CodeForbidden, core.CodeCSRFailed, core.CodeElevationRequired:
		return i18n.T(ctx, "error.forbidden")
	case core.CodeRateLimitExceeded:
		return i18n.T(ctx, "error.rate_limited")
	case core.CodeInternalError:
		return i18n.T(ctx, "error.internal")
	default:
		return i18n.T(ctx, "error.title", i18n.Vars{"status": strconv.Itoa(e.Status)})
	}
}

func safeCurrentPath(r *http.Request) string {
	if r == nil || r.URL == nil {
		return "/"
	}
	if p, err := core.ValidateReturnTo(r.URL.RequestURI()); err == nil {
		return p
	}
	return "/"
}

func writeFallback(w http.ResponseWriter, status int) {
	w.Header().Del("HX-Trigger")
	w.Header().Del("HX-Redirect")
	w.Header().Del("HX-Location")
	w.Header().Del("Retry-After")
	w.Header().Del("WWW-Authenticate")
	w.Header().Del("Location")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, "%d\n", status)
}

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

// Options 由组合根注入 locale/主题/白标/资产与 CSRF 读取器（均不访问数据库）。
type Options struct {
	LocaleResolver func(*http.Request) string
	ThemeResolver  func(*http.Request) layout.Theme
	CSRFResolver   func(http.ResponseWriter, *http.Request) string
	Brand          layout.BrandProps
	Assets         ui.Assets
}

// Renderer 返回可注入 httpx.Options.HTMLErrorRenderer 的渲染函数。
func Renderer(opts Options) httpx.HTMLErrorRenderer {
	brand := layout.ValidateBrand(opts.Brand)
	assets := opts.Assets
	if assets.JS == "" || assets.CSS == "" {
		assets = ui.DefaultAssets()
	}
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
		retry := primitive.ButtonProps{
			Label: i18n.T(ctx, "common.retry"),
			Href:  safeCurrentPath(r),
		}
		state := primitive.ErrorStateProps{
			ID:          "error-fragment",
			Title:       title,
			Description: message,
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
			// 422/其它 htmx 错误片段：带稳定根 id、Vary/no-store，不含 HX-Trigger/HX-Redirect。
			comp := errorFragment(state, formErrors, retryAfter, retry)
			if err := htmxresp.Render(ctx, w, e.Status, comp); err != nil {
				writeFallback(w, e.Status)
			}
			return
		}
		shell := layout.ShellProps{
			Nonce:       httpx.CSPNonce(ctx),
			Title:       title,
			Locale:      locale,
			Theme:       theme,
			Brand:       brand,
			CSRF:        csrf,
			Assets:      assets,
			CurrentPath: safeCurrentPath(r),
			Breadcrumbs: []layout.BreadcrumbItem{
				{Label: i18n.T(ctx, "nav.home"), Href: "/"},
				{Label: title},
			},
		}
		comp := errorPage(shell, state, formErrors, retryAfter, e.RequestID, retry)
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
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, "%d\n", status)
}

package layout

import (
	"context"
	"io"

	"github.com/a-h/templ"
	"github.com/imleafz/containix/internal/i18n"
	"github.com/imleafz/containix/internal/ui"
)

func normalizeProps(p ShellProps) ShellProps {
	p.Brand = ValidateBrand(p.Brand)
	if norm, ok := i18n.NormalizeLocale(p.Locale); ok {
		p.Locale = norm
	} else {
		p.Locale = i18n.DefaultLocale
	}
	p.Theme = NormalizeTheme(string(p.Theme))
	if p.Assets.JS == "" || p.Assets.CSS == "" {
		p.Assets = ui.DefaultAssets()
	}
	p.CurrentPath = safeReturnPath(p.CurrentPath)
	return p
}

// AppShell 返回带 locale context 的完整文档组件；页面内容通过 children 组合。
func AppShell(p ShellProps, children templ.Component) templ.Component {
	p = normalizeProps(p)
	return templ.ComponentFunc(func(ctx context.Context, w io.Writer) error {
		ctx = i18n.WithLocale(ctx, p.Locale)
		return appShellDocument(p, children).Render(ctx, w)
	})
}

// AuthShell 是未认证/登录骨架页使用的精简文档壳（同样注入 nonce/主题/locale/白标）。
func AuthShell(p ShellProps, children templ.Component) templ.Component {
	p = normalizeProps(p)
	return templ.ComponentFunc(func(ctx context.Context, w io.Writer) error {
		ctx = i18n.WithLocale(ctx, p.Locale)
		return authShellDocument(p, children).Render(ctx, w)
	})
}

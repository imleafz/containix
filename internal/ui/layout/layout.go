package layout

import (
	"context"
	"fmt"
	"io"

	"github.com/a-h/templ"
	"github.com/imleafz/containix/internal/i18n"
)

func normalizeProps(p ShellProps) (ShellProps, error) {
	p.Brand = ValidateBrand(p.Brand)
	if norm, ok := i18n.NormalizeLocale(p.Locale); ok {
		p.Locale = norm
	} else {
		p.Locale = i18n.DefaultLocale
	}
	p.Theme = NormalizeTheme(string(p.Theme))
	if err := p.Assets.Validate(); err != nil {
		return p, fmt.Errorf("layout: invalid assets: %w", err)
	}
	p.CurrentPath = safeReturnPath(p.CurrentPath)
	return p, nil
}

func renderError(err error) templ.Component {
	return templ.ComponentFunc(func(context.Context, io.Writer) error { return err })
}

// AppShell 返回带 locale context 的完整文档组件；页面内容通过 children 组合。
// 资源 manifest 缺失/非法时渲染失败（fail-closed），不输出空或未哈希链接。
func AppShell(p ShellProps, children templ.Component) templ.Component {
	normalized, err := normalizeProps(p)
	if err != nil {
		return renderError(err)
	}
	p = normalized
	return templ.ComponentFunc(func(ctx context.Context, w io.Writer) error {
		ctx = i18n.WithLocale(ctx, p.Locale)
		return appShellDocument(p, children).Render(ctx, w)
	})
}

// AuthShell 是未认证/登录骨架页使用的精简文档壳（同样注入 nonce/主题/locale/白标）。
func AuthShell(p ShellProps, children templ.Component) templ.Component {
	normalized, err := normalizeProps(p)
	if err != nil {
		return renderError(err)
	}
	p = normalized
	return templ.ComponentFunc(func(ctx context.Context, w io.Writer) error {
		ctx = i18n.WithLocale(ctx, p.Locale)
		return authShellDocument(p, children).Render(ctx, w)
	})
}

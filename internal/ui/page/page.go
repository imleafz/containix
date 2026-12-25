package page

import (
	"context"
	"io"

	"github.com/a-h/templ"
	"github.com/imleafz/containix/internal/i18n"
	"github.com/imleafz/containix/internal/ui/layout"
	"github.com/imleafz/containix/internal/ui/primitive"
)

// SystemPage 渲染完整 HTML 文档（layout + 系统内容）。
func SystemPage(vm SystemViewModel) templ.Component {
	return templ.ComponentFunc(func(ctx context.Context, w io.Writer) error {
		ctx = i18n.WithLocale(ctx, vm.Shell.Locale)
		return layout.AppShell(vm.Shell, systemContent(vm)).Render(ctx, w)
	})
}

// SystemFragment 渲染 HX-Request-Type: partial 的定向片段（稳定根 id = system-content）。
func SystemFragment(vm SystemViewModel) templ.Component {
	return templ.ComponentFunc(func(ctx context.Context, w io.Writer) error {
		ctx = i18n.WithLocale(ctx, vm.Shell.Locale)
		return systemContent(vm).Render(ctx, w)
	})
}

func accordionItems(ctx context.Context) []primitive.AccordionItem {
	return []primitive.AccordionItem{
		{
			ID:      "accordion-htmx",
			Title:   i18n.T(ctx, "nav.components"),
			Content: accordionBody(i18n.T(ctx, "system.gallery_intro")),
		},
	}
}

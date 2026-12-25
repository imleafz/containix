package page

import (
	"context"
	"encoding/json"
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

type islandChartProps struct {
	Label  string `json:"label"`
	Values []int  `json:"values"`
}

type islandUploadProps struct {
	Hint string `json:"hint"`
}

func chartIslandProps(ctx context.Context) string {
	return mustJSON(islandChartProps{
		Label:  i18n.T(ctx, "island.chart_label"),
		Values: []int{3, 5, 2, 8},
	})
}

func demoResultChartProps(ctx context.Context) string {
	return mustJSON(islandChartProps{
		Label:  i18n.T(ctx, "island.chart_label"),
		Values: []int{2, 4, 6},
	})
}

func uploadIslandProps(ctx context.Context) string {
	return mustJSON(islandUploadProps{Hint: i18n.T(ctx, "island.upload_hint")})
}

// exampleYAML 通过表达式输出多行 YAML，避免 templ 字面文本折叠换行成非法单行。
func exampleYAML() string {
	return "name: demo\nimage: nginx:latest\n"
}

// mustJSON 仅序列化服务端静态/本地化数据；encoding/json 默认转义 HTML 敏感字符。
func mustJSON(v any) string {
	data, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return string(data)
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

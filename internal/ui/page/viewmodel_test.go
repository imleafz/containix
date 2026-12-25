package page

import (
	"context"
	"io"
	"strings"
	"testing"

	"github.com/a-h/templ"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/i18n"
	"github.com/imleafz/containix/internal/ui"
	"github.com/imleafz/containix/internal/ui/layout"
)

func TestBuildSystemViewModelLocalizationAndStates(t *testing.T) {
	for _, locale := range []string{"en", "zh-CN"} {
		vm := BuildSystemViewModel(SystemInput{
			Shell: layout.ShellProps{
				Locale: locale, Theme: layout.ThemeLight,
				Assets: testAssets(),
				CSRF:   "tok", CurrentPath: "/?q=abc",
			},
			Version:     "0.1.0",
			DisplayName: "a",
			FieldErrors: []core.FieldError{{Field: "display_name", Code: core.FieldTooShort}},
		})
		if vm.Form.Errors == nil || len(vm.Form.Errors.Fields) != 1 {
			t.Fatalf("locale=%s errors missing", locale)
		}
		if vm.Form.Errors.Fields[0].Anchor != "demo-form-display_name" {
			t.Fatalf("anchor = %q", vm.Form.Errors.Fields[0].Anchor)
		}
		if vm.NameField.Value != "a" || !vm.NameField.Invalid || vm.NameField.Error == "" {
			t.Fatalf("input state not preserved: %+v", vm.NameField)
		}
		if len(vm.Table.Rows) < 2 || vm.Table.Rows[1].Cells[2].Known {
			t.Fatal("unknown vs known 0 state mismatch")
		}
		if vm.Filter.Action != "/" || vm.Table.Columns[0].SortHref != "/?limit=10&offset=0&q=&sort=-name" {
			t.Fatalf("base path query leaked/doubled: filter=%q sort=%q", vm.Filter.Action, vm.Table.Columns[0].SortHref)
		}
		clean := CleanDemoForm(locale, "tok2")
		ctx := i18n.WithLocale(context.Background(), locale)
		var cleanOut strings.Builder
		if err := DemoFormFragment("tok2", locale).Render(ctx, &cleanOut); err != nil {
			t.Fatal(err)
		}
		if clean.NameField.Error != "" || clean.NameField.Invalid || clean.Form.Errors != nil ||
			strings.Contains(cleanOut.String(), `aria-invalid="true"`) || strings.Contains(cleanOut.String(), "请修正以下错误") {
			t.Fatal("clean demo form fragment retained error state")
		}
		var b strings.Builder
		if err := SystemPage(vm).Render(ctx, &b); err != nil {
			t.Fatal(err)
		}
		out := b.String()
		if !strings.Contains(out, "<!doctype html>") || !strings.Contains(out, `<div id="system-content"`) {
			t.Fatalf("locale=%s page missing root", locale)
		}
		for _, want := range []string{`data-island="chart"`, `data-island="yaml-editor"`, `data-island="upload"`, `data-island-props="{&#34;label&#34;`, `hx-morph-skip`} {
			if !strings.Contains(out, want) {
				t.Fatalf("locale=%s page missing %q", locale, want)
			}
		}
		if strings.Contains(out, `style="`) || strings.Contains(out, "hx-on") {
			t.Fatalf("locale=%s page contains inline style/hx-on", locale)
		}
		if !strings.Contains(out, "name: demo\nimage: nginx:latest\n</textarea>") {
			t.Fatalf("locale=%s YAML sample lost newline separation", locale)
		}
		if locale == "zh-CN" && !strings.Contains(out, "显示名称: 长度过短。") {
			t.Fatal("zh-CN field error not localized")
		}
		if locale == "en" && !strings.Contains(out, "Display name: Too short.") {
			t.Fatal("en field error not localized")
		}
		frag := templ.ComponentFunc(func(c context.Context, w io.Writer) error {
			return SystemFragment(vm).Render(c, w)
		})
		var fb strings.Builder
		if err := frag.Render(ctx, &fb); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(fb.String(), "<!doctype") || !strings.Contains(fb.String(), `<div id="system-content"`) {
			t.Fatal("fragment should not include document shell")
		}
		if err := DemoResultFragment("Hello").Render(ctx, &fb); err != nil || !strings.Contains(fb.String(), `id="demo-result"`) {
			t.Fatal("result fragment missing stable id")
		}
	}
}

func testAssets() ui.Assets {
	return ui.Assets{
		JS:  "/static/generated/app-0123456789abcdef.js",
		CSS: "/static/generated/app-abcdef012345.css",
		Islands: map[string]string{
			"chart":       "/static/generated/chart-0123456789ab.js",
			"upload":      "/static/generated/upload-0123456789cd.js",
			"yaml-editor": "/static/generated/yaml-editor-abcdef012345.js",
		},
	}
}

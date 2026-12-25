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
				Assets: ui.Assets{JS: "/static/app.js", CSS: "/static/app.css"},
				CSRF:   "tok", CurrentPath: "/",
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
		var b strings.Builder
		ctx := i18n.WithLocale(context.Background(), locale)
		if err := SystemPage(vm).Render(ctx, &b); err != nil {
			t.Fatal(err)
		}
		out := b.String()
		if !strings.Contains(out, "<!doctype html>") || !strings.Contains(out, `<div id="system-content"`) {
			t.Fatalf("locale=%s page missing root", locale)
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

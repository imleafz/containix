package page

import (
	"context"
	"strings"
	"testing"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/i18n"
	"github.com/imleafz/containix/internal/ui/layout"
)

func TestBuildSettingsViewModelLocalizationAndA11y(t *testing.T) {
	for _, locale := range []string{"en", "zh-CN"} {
		in := SettingsInput{
			Shell: layout.ShellProps{Locale: locale, Assets: testAssets(), CSRF: "tok", CurrentPath: SettingsAction},
			Values: SettingsValues{
				Version: 4, ETag: `"4"`, SystemName: "Containix", DefaultLocale: "en",
				Modules: []SettingsModuleValue{{Key: "kubernetes", Enabled: false}},
			},
			FieldErrors: []core.FieldError{
				{Field: "system_name", Code: core.FieldRequired},
				{Field: "modules.kubernetes", Code: core.FieldInvalidType},
				{Field: "evil_field", Code: core.FieldUnknownField},
			},
			Conflict:  &SettingsConflictView{Kind: SettingsConflictVersion, SubmittedVersion: 3, CurrentVersion: 4},
			CanUpdate: true,
		}
		vm := BuildSettingsViewModel(in)
		if vm.FormErrors == nil || len(vm.FormErrors.Fields) != 3 {
			t.Fatalf("locale=%s form errors missing", locale)
		}
		if vm.FormErrors.Fields[0].Anchor != "settings-form-system_name" ||
			vm.FormErrors.Fields[1].Anchor != "settings-form-moduleskubernetes" {
			t.Fatalf("locale=%s anchors wrong: %+v", locale, vm.FormErrors.Fields)
		}
		if !vm.SystemNameField.Invalid || vm.SystemNameField.Error == "" {
			t.Fatalf("locale=%s system_name not marked invalid", locale)
		}
		if vm.ModuleFields[0].Error == "" || !strings.Contains(vm.FormErrors.Fields[1].Message, "Kubernetes:") {
			t.Fatalf("locale=%s module label missing: %+v", locale, vm.FormErrors.Fields[1])
		}
		if vm.FormErrors.Fields[2].Message == "validation.generic" {
			t.Fatalf("locale=%s unknown field fell back to key", locale)
		}
		ctx := i18n.WithLocale(context.Background(), locale)
		var full strings.Builder
		if err := SettingsPage(vm).Render(ctx, &full); err != nil {
			t.Fatal(err)
		}
		html := full.String()
		if !strings.Contains(html, `<div id="settings-content"`) || !strings.Contains(html, `id="settings-form-errors"`) ||
			!strings.Contains(html, `data-conflict-kind="version_conflict"`) || !strings.Contains(html, `aria-invalid="true"`) ||
			!strings.Contains(html, `hx-status:409="swap:outerHTML target:#settings-conflict"`) {
			t.Fatalf("locale=%s settings page missing expected structure", locale)
		}
		var conflict strings.Builder
		if err := SettingsConflictFragment(vm).Render(ctx, &conflict); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(conflict.String(), `id="settings-conflict"`) ||
			!strings.Contains(conflict.String(), `hx-get="/partials/admin/settings/form"`) {
			t.Fatalf("locale=%s conflict fragment wrong: %s", locale, conflict.String())
		}
		var emptyConflict strings.Builder
		if err := SettingsEmptyConflictFragment().Render(ctx, &emptyConflict); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(emptyConflict.String(), `id="settings-conflict"`) ||
			strings.Contains(emptyConflict.String(), "hx-get") ||
			strings.Contains(emptyConflict.String(), `class="cx-panel"`) {
			t.Fatal("empty conflict fragment must retain root id and clear content without panel class")
		}
	}
}

func TestBuildSettingsViewModelReadOnly(t *testing.T) {
	for _, locale := range []string{"en", "zh-CN"} {
		in := SettingsInput{
			Shell: layout.ShellProps{Locale: locale, Assets: testAssets(), CSRF: "tok", CurrentPath: SettingsAction},
			Values: SettingsValues{
				Version: 3, ETag: `"3"`, SystemName: "Containix", DefaultLocale: "en",
				Modules: []SettingsModuleValue{{Key: "kubernetes", Enabled: true}},
			},
			CanUpdate: false,
		}
		vm := BuildSettingsViewModel(in)
		if vm.CanUpdate || !vm.SystemNameField.Disabled || !vm.DefaultLocaleField.Disabled ||
			!vm.RegistrationField.Disabled || !vm.SingleSessionField.Disabled || !vm.OTPField.Disabled ||
			len(vm.ModuleFields) != 1 || !vm.ModuleFields[0].Disabled {
			t.Fatalf("locale=%s read-only controls not disabled", locale)
		}
		ctx := i18n.WithLocale(context.Background(), locale)
		var out strings.Builder
		if err := SettingsPage(vm).Render(ctx, &out); err != nil {
			t.Fatal(err)
		}
		html := out.String()
		start := strings.Index(html, `<form id="settings-form"`)
		if start < 0 {
			t.Fatalf("locale=%s settings form missing", locale)
		}
		form := html[start:]
		if end := strings.Index(form, "</form>"); end >= 0 {
			form = form[:end]
		}
		if strings.Contains(form, `id="settings-save"`) || strings.Contains(form, `name="version"`) ||
			strings.Contains(form, `name="_csrf"`) || !strings.Contains(form, `id="settings-readonly-note"`) ||
			!strings.Contains(form, `id="settings-notice" class="" role="status"`) ||
			!strings.Contains(html, `id="settings-conflict" class="" role="alert"`) {
			t.Fatalf("locale=%s read-only page wrong: form=%.400s", locale, form)
		}
	}
}

package server

import (
	"net/url"
	"testing"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/settings"
)

func TestParseSettingsFormCheckboxPairsAndFields(t *testing.T) {
	form := url.Values{
		"_csrf":                                {"tok"},
		"version":                              {"7"},
		"system_name":                          {"Containix Ops"},
		"default_locale":                       {"zh-CN"},
		"registration_enabled":                 {"true", "false"},
		"security.single_session":              {"false"},
		"security.otp_enabled":                 {"false", "true"},
		"modules." + settings.ModuleKubernetes: {"true", "false"},
		"modules." + settings.ModuleHelm:       {"false"},
	}
	got := parseSettingsForm(form)
	if len(got.Fields) != 0 || got.Version != 7 || !got.VersionPresent || got.VersionInvalid {
		t.Fatalf("unexpected parse fields=%+v version=%d present=%v invalid=%v", got.Fields, got.Version, got.VersionPresent, got.VersionInvalid)
	}
	if got.Patch.SystemName == nil || *got.Patch.SystemName != "Containix Ops" ||
		got.Patch.DefaultLocale == nil || *got.Patch.DefaultLocale != "zh-CN" ||
		got.Patch.RegistrationEnabled == nil || !*got.Patch.RegistrationEnabled ||
		got.Patch.Security == nil || got.Patch.Security.SingleSession == nil || *got.Patch.Security.SingleSession ||
		got.Patch.Security.OTPEnabled == nil || !*got.Patch.Security.OTPEnabled ||
		got.Patch.Modules[settings.ModuleKubernetes] != true || got.Patch.Modules[settings.ModuleHelm] != false {
		t.Fatalf("patch mismatch: %+v", got.Patch)
	}
	if !got.Echo.RegistrationEnabled || got.Echo.SingleSession || !got.Echo.OTPEnabled ||
		!got.Echo.Modules[settings.ModuleKubernetes] || got.Echo.Modules[settings.ModuleHelm] {
		t.Fatalf("echo mismatch: %+v", got.Echo)
	}
	// 校验规则与 service 共用：非法 locale/空系统名与 JSON API 字段集合一致。
	view := settings.View{
		Version: 7, SystemName: "Containix", DefaultLocale: "en",
		Theme: settings.DefaultDocument().Theme, Modules: settings.DefaultModules(),
	}
	patch := got.Patch
	empty := ""
	patch.SystemName = &empty
	fr := "fr"
	patch.DefaultLocale = &fr
	fields := settings.ValidatePatch(view, patch)
	found := map[string]bool{}
	for _, f := range fields {
		found[f.Field] = true
	}
	if !found["system_name"] || !found["default_locale"] {
		t.Fatalf("ValidatePatch missing shared field errors: %+v", fields)
	}
}

func TestParseSettingsFormRejectsUnknownDuplicateAndInvalidValues(t *testing.T) {
	form := url.Values{
		"version":                 {"abc"},
		"system_name":             {"A", "B"},
		"security.single_session": {"yes"},
		"modules.unknown_module":  {"false"},
		"evil":                    {"1"},
	}
	got := parseSettingsForm(form)
	if !got.VersionInvalid || got.VersionPresent {
		t.Fatal("invalid version must not be present")
	}
	want := map[string]core.FieldErrorCode{
		"system_name":             core.FieldDuplicate,
		"security.single_session": core.FieldInvalidType,
		"modules.unknown_module":  core.FieldUnknownField,
		"evil":                    core.FieldUnknownField,
	}
	seen := map[string]core.FieldErrorCode{}
	for _, f := range got.Fields {
		seen[f.Field] = f.Code
	}
	if len(seen) != len(want) {
		t.Fatalf("field errors = %+v, want %+v", seen, want)
	}
	for field, code := range want {
		if seen[field] != code {
			t.Errorf("field %q code = %q, want %q", field, seen[field], code)
		}
	}
}

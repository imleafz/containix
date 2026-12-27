package page

import (
	"context"
	"io"

	"github.com/a-h/templ"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/i18n"
	"github.com/imleafz/containix/internal/ui/layout"
	"github.com/imleafz/containix/internal/ui/primitive"
)

// 系统设置页面与片段的固定路径和稳定 DOM id。
const (
	SettingsAction      = "/admin/settings"
	SettingsRefreshPath = "/partials/admin/settings/form"
	SettingsContentID   = "settings-content"
	SettingsFormID      = "settings-form"
	SettingsConflictID  = "settings-conflict"
	SettingsNoticeID    = "settings-notice"
	SettingsReadonlyID  = "settings-readonly-note"
)

// SettingsModuleValue 是单个模块开关的展示值（键来自 settings.KnownModuleShortKeys）。
type SettingsModuleValue struct {
	Key     string
	Enabled bool
}

// SettingsValues 是 handler 从 settings.View 映射出的纯展示值（不含 DB/服务句柄）。
type SettingsValues struct {
	Version             int64
	ETag                string
	SystemName          string
	DefaultLocale       string
	RegistrationEnabled bool
	SingleSession       bool
	OTPEnabled          bool
	Modules             []SettingsModuleValue
}

// SettingsConflictKind 区分 409 版本冲突与 428 缺失版本前置条件。
type SettingsConflictKind string

const (
	SettingsConflictVersion      SettingsConflictKind = "version_conflict"
	SettingsConflictPrecondition SettingsConflictKind = "precondition_required"
)

// SettingsConflictView 是版本冲突/前置条件缺失的展示模型；不覆盖用户输入，仅提供显式刷新。
type SettingsConflictView struct {
	Kind             SettingsConflictKind
	SubmittedVersion int64
	CurrentVersion   int64
}

// SettingsInput 是系统设置页面 ViewModel 的构造输入；CanUpdate 来自同一访问面决策。
type SettingsInput struct {
	Shell       layout.ShellProps
	Values      SettingsValues
	FieldErrors []core.FieldError
	Conflict    *SettingsConflictView
	Notice      string
	CanUpdate   bool
}

// SettingsViewModel 是系统设置整页与所有片段的唯一参数模型。
type SettingsViewModel struct {
	Shell              layout.ShellProps
	Values             SettingsValues
	Notice             string
	Conflict           *SettingsConflictView
	CanUpdate          bool
	FormErrors         *primitive.FormErrorsProps
	SystemNameField    primitive.InputProps
	DefaultLocaleField primitive.SelectProps
	RegistrationField  primitive.CheckboxProps
	SingleSessionField primitive.CheckboxProps
	OTPField           primitive.CheckboxProps
	ModuleFields       []primitive.CheckboxProps
}

// SettingsPage 渲染完整 HTML 文档（layout + 设置内容）。
func SettingsPage(vm SettingsViewModel) templ.Component {
	return templ.ComponentFunc(func(ctx context.Context, w io.Writer) error {
		ctx = i18n.WithLocale(ctx, vm.Shell.Locale)
		ctx = i18n.WithDefaultLocale(ctx, vm.Shell.Brand.DefaultLocale)
		return layout.AppShell(vm.Shell, settingsContent(vm)).Render(ctx, w)
	})
}

// SettingsFragment 渲染 HX-Request-Type: partial 的整块定向片段（根 id = settings-content）。
func SettingsFragment(vm SettingsViewModel) templ.Component {
	return templ.ComponentFunc(func(ctx context.Context, w io.Writer) error {
		ctx = i18n.WithLocale(ctx, vm.Shell.Locale)
		ctx = i18n.WithDefaultLocale(ctx, vm.Shell.Brand.DefaultLocale)
		return settingsContent(vm).Render(ctx, w)
	})
}

// SettingsFormFragment 渲染刷新/保存成功后的表单片段（根 id = settings-form）。
func SettingsFormFragment(vm SettingsViewModel) templ.Component {
	return templ.ComponentFunc(func(ctx context.Context, w io.Writer) error {
		ctx = i18n.WithLocale(ctx, vm.Shell.Locale)
		ctx = i18n.WithDefaultLocale(ctx, vm.Shell.Brand.DefaultLocale)
		return settingsForm(vm).Render(ctx, w)
	})
}

// SettingsEmptyConflictFragment 渲染清空版本冲突提示的容器片段（根 id = settings-conflict）。
func SettingsEmptyConflictFragment() templ.Component {
	return templ.ComponentFunc(func(ctx context.Context, w io.Writer) error {
		return settingsConflictContainer(nil).Render(ctx, w)
	})
}

// SettingsConflictFragment 渲染 409/428 版本冲突提示片段（根 id = settings-conflict）。
func SettingsConflictFragment(vm SettingsViewModel) templ.Component {
	return templ.ComponentFunc(func(ctx context.Context, w io.Writer) error {
		ctx = i18n.WithLocale(ctx, vm.Shell.Locale)
		ctx = i18n.WithDefaultLocale(ctx, vm.Shell.Brand.DefaultLocale)
		return settingsConflictContainer(vm.Conflict).Render(ctx, w)
	})
}

// BuildSettingsViewModel 构造系统设置展示模型；错误文案按 locale 与 FieldError 映射，不输出原始 message。
// CanUpdate=false 时保留所有字段的可读展示但禁用编辑控件并隐藏保存入口（与后端 settings:update 门控一致）。
func BuildSettingsViewModel(in SettingsInput) SettingsViewModel {
	locale := in.Shell.Locale
	if _, ok := i18n.NormalizeLocale(locale); !ok {
		locale = i18n.DefaultLocale
	}
	moduleKeys := make([]string, 0, len(in.Values.Modules))
	for _, m := range in.Values.Modules {
		moduleKeys = append(moduleKeys, m.Key)
	}
	views := primitive.TranslateFieldErrorsFor(locale, in.FieldErrors, SettingsFieldLabels(locale, moduleKeys...), SettingsFormID)
	errByField := make(map[string]string, len(views))
	for _, view := range views {
		if _, seen := errByField[view.Field]; !seen {
			errByField[view.Field] = view.Message
		}
	}
	v := in.Values
	readOnly := !in.CanUpdate
	vm := SettingsViewModel{
		Shell:     in.Shell,
		Values:    v,
		Notice:    in.Notice,
		Conflict:  in.Conflict,
		CanUpdate: in.CanUpdate,
		SystemNameField: primitive.InputProps{
			ID:        primitive.FieldID(SettingsFormID, "system_name"),
			Name:      "system_name",
			Label:     i18n.TFor(locale, "settings.field.system_name"),
			Value:     v.SystemName,
			Help:      i18n.TFor(locale, "settings.field.system_name_help"),
			Required:  true,
			MaxLength: 120,
			Disabled:  readOnly,
			Invalid:   errByField["system_name"] != "",
			Error:     errByField["system_name"],
		},
		DefaultLocaleField: primitive.SelectProps{
			ID:       primitive.FieldID(SettingsFormID, "default_locale"),
			Name:     "default_locale",
			Label:    i18n.TFor(locale, "settings.field.default_locale"),
			Disabled: readOnly,
			Options: []primitive.SelectOption{
				{Value: "en", Label: i18n.TFor(locale, "locale.en"), Selected: v.DefaultLocale == "en"},
				{Value: "zh-CN", Label: i18n.TFor(locale, "locale.zh_cn"), Selected: v.DefaultLocale == "zh-CN"},
			},
			Error: errByField["default_locale"],
		},
		RegistrationField: settingsCheckboxProps("registration_enabled",
			i18n.TFor(locale, "settings.field.registration_enabled"),
			i18n.TFor(locale, "settings.field.registration_enabled_help"),
			v.RegistrationEnabled, errByField["registration_enabled"], readOnly),
		SingleSessionField: settingsCheckboxProps("security.single_session",
			i18n.TFor(locale, "settings.field.single_session"),
			i18n.TFor(locale, "settings.field.single_session_help"),
			v.SingleSession, errByField["security.single_session"], readOnly),
		OTPField: settingsCheckboxProps("security.otp_enabled",
			i18n.TFor(locale, "settings.field.otp_enabled"),
			i18n.TFor(locale, "settings.field.otp_enabled_help"),
			v.OTPEnabled, errByField["security.otp_enabled"], readOnly),
		ModuleFields: make([]primitive.CheckboxProps, 0, len(v.Modules)),
	}
	for _, m := range v.Modules {
		path := "modules." + m.Key
		vm.ModuleFields = append(vm.ModuleFields, settingsCheckboxProps(path,
			i18n.TFor(locale, "settings.module."+m.Key), "", m.Enabled, errByField[path], readOnly))
	}
	if len(views) > 0 {
		vm.FormErrors = &primitive.FormErrorsProps{
			FormID:    SettingsFormID,
			ErrorCode: string(core.CodeValidationError),
			Title:     i18n.TFor(locale, "form.errors_title"),
			Fields:    views,
		}
	}
	return vm
}

// SettingsFieldLabels 返回 422 片段与整页共用的稳定字段路径→本地化标签映射；
// moduleKeys 为 short key 列表（页面从 Values.Modules 取得，handler 从 settings.KnownModuleShortKeys 取得）。
func SettingsFieldLabels(locale string, moduleKeys ...string) map[string]string {
	labels := map[string]string{
		"system_name":                   i18n.TFor(locale, "settings.field.system_name"),
		"default_locale":                i18n.TFor(locale, "settings.field.default_locale"),
		"registration_enabled":          i18n.TFor(locale, "settings.field.registration_enabled"),
		"security.registration_enabled": i18n.TFor(locale, "settings.field.registration_enabled"),
		"security.single_session":       i18n.TFor(locale, "settings.field.single_session"),
		"security.otp_enabled":          i18n.TFor(locale, "settings.field.otp_enabled"),
		"version":                       i18n.TFor(locale, "settings.field.version"),
	}
	for _, key := range moduleKeys {
		labels["modules."+key] = i18n.TFor(locale, "settings.module."+key)
	}
	return labels
}

func settingsCheckboxProps(field, label, help string, checked bool, errMsg string, disabled bool) primitive.CheckboxProps {
	return primitive.CheckboxProps{
		ID:       primitive.FieldID(SettingsFormID, field),
		Name:     field,
		Label:    label,
		Checked:  checked,
		Help:     help,
		Error:    errMsg,
		Disabled: disabled,
	}
}

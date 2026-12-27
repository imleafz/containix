package page

import (
	"strconv"

	"github.com/imleafz/containix/internal/i18n"
	"github.com/imleafz/containix/internal/ui/layout"
	"github.com/imleafz/containix/internal/ui/primitive"
	qrcode "github.com/skip2/go-qrcode"
)

// Auth 页面 ViewModel 只含展示数据，不含服务句柄、请求对象或任何秘密。
// 口令、TOTP 验证码、挑战令牌以外的会话/CSRF 令牌仅用于表单隐藏字段与继承头。

const (
	LoginFormID       = "login-form"
	RegisterFormID    = "register-form"
	ProfileFormID     = "profile-form"
	PasswordFormID    = "password-form"
	AvatarFormID      = "avatar-form"
	AvatarDeleteID    = "avatar-delete-form"
	TOTPEnableFormID  = "totp-enable-form"
	TOTPDisableFormID = "totp-disable-form"
)

// LoginView 是登录密码步骤与 MFA 步骤共用的展示模型。
type LoginView struct {
	CSRF                string
	ReturnTo            string
	Email               string // 仅非秘密字段回显
	MFA                 bool
	ChallengeToken      string // MFA 表单隐藏字段，服务端生成并转义
	Alert               *primitive.AlertProps
	Notice              string
	RegistrationEnabled bool
	HasUsers            bool
	InitialFieldErrors  []primitive.FieldErrorView
}

// RegisterView 是注册页展示模型。
type RegisterView struct {
	CSRF                string
	Email               string
	DisplayName         string
	FirstAdmin          bool
	RegistrationEnabled bool
	Alert               *primitive.AlertProps
	Notice              string
	InitialFieldErrors  []primitive.FieldErrorView
}

// ProfileUserView 是个人资料展示所需的安全用户字段（不含 password_hash）。
type ProfileUserView struct {
	Email       string
	DisplayName string
	AvatarURL   string
	ETag        string
}

// ProfileView 是个人中心整页与片段展示模型。
type ProfileView struct {
	CSRF          string
	User          ProfileUserView
	APIKeys       APIKeySectionView
	Alert         *primitive.AlertProps
	Notice        string
	TOTPState     string
	ShowTOTP      bool
	InitialErrors []primitive.FieldErrorView
}

// PasswordView 是修改口令表单展示模型。
type PasswordView struct {
	CSRF          string
	RequireTOTP   bool
	Alert         *primitive.AlertProps
	InitialErrors []primitive.FieldErrorView
}

// AvatarView 是头像卡片展示模型。
type AvatarView struct {
	CSRF        string
	ETag        string
	URL         string
	Alert       *primitive.AlertProps
	FieldErrors []primitive.FieldErrorView
}

// TOTPView 是 TOTP 设置页展示模型。
type TOTPView struct {
	CSRF           string
	FeatureEnabled bool
	Enabled        bool
	Configured     bool
	Setup          *TOTPSetupView
	Alert          *primitive.AlertProps
	Notice         string
	InitialErrors  []primitive.FieldErrorView
}

// TOTPSetupView 仅存在于 setup 当次响应中；Secret/OTPAuthURI 仅展示一次。
// 二维码由 otpauth URI 在服务端即时渲染为 SVG（不使用 data: URI 或内联样式）。
type TOTPSetupView struct {
	Secret     string
	OTPAuthURI string
}

// TOTPQRModules 按与 identity 相同的纠错级别生成二维码点阵；失败返回 nil。
func TOTPQRModules(uri string) [][]bool {
	qr, err := qrcode.New(uri, qrcode.Medium)
	if err != nil {
		return nil
	}
	return qr.Bitmap()
}

// TOTPQRViewBox 返回 QR 点阵的 SVG viewBox 字符串。
func TOTPQRViewBox(modules [][]bool) string {
	return "0 0 " + strconv.Itoa(len(modules)) + " " + strconv.Itoa(len(modules))
}

// AuthNoticeMessage 将受控的 notice 查询值翻译为本地化提示（未知值返回空串）。
func AuthNoticeMessage(locale, notice string) string {
	key := ""
	switch notice {
	case "registered":
		key = "register.success_notice"
	case "password_changed":
		key = "profile.password_changed_notice"
	case "totp_enabled":
		key = "totp.enable_notice"
	case "totp_disabled":
		key = "totp.disable_notice"
	case "self_disabled":
		key = "auth.notice.self_disabled"
	case "self_deleted":
		key = "auth.notice.self_deleted"
	case "totp_admin_unbound":
		key = "auth.notice.totp_admin_unbound"
	default:
		return ""
	}
	return i18n.TFor(locale, key)
}

// AuthFieldError 返回给定字段的本地化错误文案（无错误时为空串），
// 供整页 422 在服务端直接输出 aria-invalid 与 aria-describedby（无需 JS）。
func AuthFieldError(views []primitive.FieldErrorView, field string) string {
	for _, v := range views {
		if v.Field == field {
			return v.Message
		}
	}
	return ""
}

// AuthTOTPAlertSummaryFields 将 TOTP 表单级错误（401/403/409）映射为带字段锚点的
// 错误汇总项，使 htmx 非 422 错误也能由服务端与小助手正确设置 aria-invalid/焦点。
func AuthTOTPAlertSummaryFields(formID, message string) []primitive.FieldErrorView {
	field := "totp_code"
	if formID == TOTPDisableFormID {
		field = "current_password"
	}
	return []primitive.FieldErrorView{{
		Field: field, Code: "invalid_format", Message: message, Anchor: primitive.FieldID(formID, field),
	}}
}

// AuthTOTPFieldError 返回 TOTP 字段的内联错误文案（含表单级 401/403/409 Alert），
// 供整页与 htmx 片段在服务端输出 aria-invalid/aria-describedby。
func AuthTOTPFieldError(formID string, vm TOTPView, field string) string {
	if msg := AuthFieldError(vm.InitialErrors, field); msg != "" {
		return msg
	}
	if vm.Alert != nil && AuthTOTPAlertSummaryFields(formID, vm.Alert.Message)[0].Field == field {
		return vm.Alert.Message
	}
	return ""
}

// AuthTOTPErrorFields 合并字段级 422 错误与表单级 Alert 汇总项。
func AuthTOTPErrorFields(formID string, vm TOTPView) []primitive.FieldErrorView {
	if len(vm.InitialErrors) > 0 {
		return vm.InitialErrors
	}
	if vm.Alert != nil {
		return AuthTOTPAlertSummaryFields(formID, vm.Alert.Message)
	}
	return nil
}

// AuthFormErrorsProps 为非 htmx 整页 422 回退构造错误汇总 Props。
func AuthFormErrorsProps(formID, locale string, fields []primitive.FieldErrorView) *primitive.FormErrorsProps {
	if len(fields) == 0 {
		return nil
	}
	return &primitive.FormErrorsProps{
		FormID:    formID,
		ErrorCode: "VALIDATION_ERROR",
		Title:     i18n.TFor(locale, "form.errors_title"),
		Fields:    fields,
	}
}

// AuthShellProps 为认证页构造布局 Props（精简 AuthShell）。
func AuthShellProps(base layout.ShellProps, title string) layout.ShellProps {
	base.Title = title
	return base
}

// Package layout 提供 HTML5 文档壳、导航、主题/locale/白标注入与 aria-live 区域。
// 布局不导入 feature/page，不访问数据库，所有输入均来自显式 Props。
package layout

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/a-h/templ"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/i18n"
	"github.com/imleafz/containix/internal/ui"
)

// Theme 是服务端解析后的主题模式（containix_theme cookie）。
type Theme string

const (
	ThemeSystem Theme = "system"
	ThemeLight  Theme = "light"
	ThemeDark   Theme = "dark"
	ThemeCookie       = "containix_theme"
)

func NormalizeTheme(s string) Theme {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "light":
		return ThemeLight
	case "dark":
		return ThemeDark
	default:
		return ThemeSystem
	}
}

// BrandTheme 是白标主题可覆盖字段（仅经服务端校验的 6 位十六进制色与 0..32 圆角）。
// RadiusProvided 显式区分“未提供”与“显式 0px”，避免零值歧义。
type BrandTheme struct {
	PrimaryLight   string
	PrimaryDark    string
	RadiusProvided bool
	RadiusPX       int
}

// LoginCopy 是白标登录文案（语言中立覆盖，空时回退文案目录）。
type LoginCopy struct {
	Title    string
	Subtitle string
	Footer   string
}

// BrandProps 严格对应 /api/v1/settings/public 的公开白名单字段，不含内部路径/模块/安全字段。
type BrandProps struct {
	SystemName          string
	LogoURL             string
	DefaultLocale       string
	RegistrationEnabled bool
	Theme               BrandTheme
	Login               LoginCopy
}

var (
	hexColor        = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)
	nonceAlphabet   = regexp.MustCompile(`^[A-Za-z0-9+/_=-]{16,128}$`)
	brandLogoString = regexp.MustCompile(`^/files/branding/[A-Za-z0-9][A-Za-z0-9_-]*\.(?:png|jpg|jpeg|webp)$`)
)

// ValidateBrand 规范化白标字段，拒绝非法颜色/圆角/外链 Logo，返回安全值。
// 主色亮暗要求成对有效：仅一侧有效时双双回退默认 token，不产生半套主题。
func ValidateBrand(b BrandProps) BrandProps {
	out := BrandProps{
		SystemName:          strings.TrimSpace(b.SystemName),
		LogoURL:             SafeBrandLogoURL(b.LogoURL),
		RegistrationEnabled: b.RegistrationEnabled,
	}
	if out.SystemName == "" {
		out.SystemName = i18n.TFor(i18n.DefaultLocale, "app.name")
	}
	if runes := []rune(out.SystemName); len(runes) > 120 {
		out.SystemName = string(runes[:120])
	}
	if norm, ok := i18n.NormalizeLocale(b.DefaultLocale); ok {
		out.DefaultLocale = norm
	}
	lightOK := hexColor.MatchString(b.Theme.PrimaryLight)
	darkOK := hexColor.MatchString(b.Theme.PrimaryDark)
	if lightOK && darkOK {
		out.Theme.PrimaryLight = strings.ToLower(b.Theme.PrimaryLight)
		out.Theme.PrimaryDark = strings.ToLower(b.Theme.PrimaryDark)
	}
	if b.Theme.RadiusProvided && b.Theme.RadiusPX >= 0 && b.Theme.RadiusPX <= 32 {
		out.Theme.RadiusProvided = true
		out.Theme.RadiusPX = b.Theme.RadiusPX
	}
	out.Login = LoginCopy{
		Title:    trimText(b.Login.Title, 200),
		Subtitle: trimText(b.Login.Subtitle, 400),
		Footer:   trimText(b.Login.Footer, 400),
	}
	return out
}

func trimText(s string, max int) string {
	s = strings.TrimSpace(s)
	if runes := []rune(s); len(runes) > max {
		return string(runes[:max])
	}
	return s
}

// SafeBrandLogoURL 仅允许同源单层安全文件名 /files/branding/<name>.<ext>；
// 拒绝百分号编码（%2e%2e / %252e / %2f 等）、点段、嵌套路径、外链与查询/片段。
func SafeBrandLogoURL(raw string) string {
	if raw == "" || !strings.HasPrefix(raw, ui.BrandingFilePrefix) {
		return ""
	}
	if strings.ContainsAny(raw, "%?#\\") || strings.Contains(raw, "..") {
		return ""
	}
	// 先按字符串白名单严格匹配，再归一化确认前缀未被绕过。
	if !brandLogoString.MatchString(raw) {
		return ""
	}
	clean, err := core.ValidateReturnTo(raw)
	if err != nil || !strings.HasPrefix(clean, ui.BrandingFilePrefix) {
		return ""
	}
	return clean
}

// BrandTokensCSS 只输出固定 token 名的已校验声明；无覆盖时返回空字符串（不产生 <style>）。
func BrandTokensCSS(b BrandProps) string {
	b = ValidateBrand(b)
	var lines []string
	if b.Theme.PrimaryLight != "" && b.Theme.PrimaryDark != "" {
		lines = append(lines, "--cx-brand-primary-light: "+b.Theme.PrimaryLight+";")
		lines = append(lines, "--cx-brand-primary-dark: "+b.Theme.PrimaryDark+";")
	}
	if b.Theme.RadiusProvided {
		lines = append(lines, "--cx-radius-brand: "+strconv.Itoa(b.Theme.RadiusPX)+"px;")
	}
	if len(lines) == 0 {
		return ""
	}
	return fmt.Sprintf(":root {%s}", strings.Join(lines, " "))
}

// BrandTokensStyle 输出唯一允许的 nonce <style> 块（Web UI 工程规范 §7.2）：
// 仅当 nonce 为合法 base64url 且白标 token 全部经校验时才渲染，绝不拼接任意 CSS。
func BrandTokensStyle(nonce string, b BrandProps) templ.Component {
	tokens := BrandTokensCSS(b)
	if tokens == "" || !nonceAlphabet.MatchString(nonce) {
		return nil
	}
	return templ.Raw(`<style nonce="` + nonce + `">` + tokens + `</style>`)
}

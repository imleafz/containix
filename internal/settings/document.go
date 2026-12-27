// Package settings 实现 system_settings 单行 JSON 文档的读取、版本化更新、
// 公开设置白名单投影与 modules.* 门控。
//
// 事实源是既有 system_settings 表（id=1、version、document、updated_by、
// created_at、updated_at）；本包不新增表/列，也不做跨请求缓存。页面与 JSON API
// 必须共用本 service，不在 handler 复制校验、版本条件写或公开字段投影规则。
package settings

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/i18n"
)

// 模块键（document.modules 的子键，RouteMeta.Module 使用 modules.<key>）。
const (
	ModuleDockerStandalone = "docker_standalone"
	ModuleDockerSwarm      = "docker_swarm"
	ModuleKubernetes       = "kubernetes"
	ModuleHelm             = "helm"
	ModuleNodeFiles        = "node_files"
	ModuleNodeFilesWrite   = "node_files_write"
	ModuleImageScan        = "image_scan"
	ModuleNotifications    = "notifications"
)

// ModulePrefix 是 RouteMeta.Module 与 httpx.ModuleGate 使用的完整模块前缀。
const ModulePrefix = "modules."

// KnownModuleKeys 是唯一允许的模块键（完整 modules.* 形式），按字典序返回副本。
func KnownModuleKeys() []string {
	out := make([]string, 0, len(moduleKeyOrder))
	for _, key := range moduleKeyOrder {
		out = append(out, ModulePrefix+key)
	}
	sort.Strings(out)
	return out
}

// KnownModuleShortKeys 返回模块子键（字典序副本）。
func KnownModuleShortKeys() []string {
	out := append([]string(nil), moduleKeyOrder...)
	sort.Strings(out)
	return out
}

var moduleKeyOrder = []string{
	ModuleDockerStandalone,
	ModuleDockerSwarm,
	ModuleKubernetes,
	ModuleHelm,
	ModuleNodeFiles,
	ModuleNodeFilesWrite,
	ModuleImageScan,
	ModuleNotifications,
}

// IsKnownModuleKey 报告完整 modules.* 键是否受支持。
func IsKnownModuleKey(module string) bool {
	if !strings.HasPrefix(module, ModulePrefix) {
		return false
	}
	return isKnownModuleShortKey(strings.TrimPrefix(module, ModulePrefix))
}

func isKnownModuleShortKey(key string) bool {
	for _, known := range moduleKeyOrder {
		if key == known {
			return true
		}
	}
	return false
}

// DefaultSystemName 是未配置时的产品名（与 i18n app.name 一致）。
const DefaultSystemName = "Containix"

const (
	// MaxSystemNameRunes 是 system_name 长度上限。
	MaxSystemNameRunes = 120
	// MaxLoginTitleRunes / MaxLoginSubtitleRunes / MaxLoginFooterRunes 是登录文案上限。
	MaxLoginTitleRunes    = 200
	MaxLoginSubtitleRunes = 400
	MaxLoginFooterRunes   = 400
	// DefaultThemeRadius 是主题圆角默认值（px，0..32）。
	DefaultThemeRadius = 6
	// MaxThemeRadius 是主题圆角上限。
	MaxThemeRadius = 32
)

var (
	hexColorPattern = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)
	// 共享存储相对对象键只允许固定类别与单层安全文件名，拒绝路径分隔符/点段/控制字符。
	brandingObjectKey   = regexp.MustCompile(`^branding/[A-Za-z0-9][A-Za-z0-9._-]*\.(?:png|jpg|jpeg)$`)
	loginBGObjectKey    = regexp.MustCompile(`^login-background/[A-Za-z0-9][A-Za-z0-9._-]*\.(?:png|jpg|jpeg)$`)
	logoFileNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*\.(?:png|jpg|jpeg)$`)
)

// Theme 是白标主题设置（亮/暗主色成对 + 圆角 0..32）。
// 空字符串表示未覆盖；主色必须同时设置或同时为空。
type Theme struct {
	PrimaryLight string `json:"primary_light"`
	PrimaryDark  string `json:"primary_dark"`
	Radius       int    `json:"radius"`
}

// Login 是登录页定制设置。BackgroundPath 为相对存储键，只允许由上传端点变更，
// 公开读取响应不包含该字段。
type Login struct {
	Title          string `json:"title"`
	Subtitle       string `json:"subtitle"`
	Footer         string `json:"footer"`
	BackgroundPath string `json:"background_path"`
}

// PublicLogin 是公开设置中的登录文案子集（不含 background_path）。
type PublicLogin struct {
	Title    string `json:"title"`
	Subtitle string `json:"subtitle"`
	Footer   string `json:"footer"`
}

// Security 是安全相关开关。RegistrationEnabled 同时保留顶层镜像字段
// （document.registration_enabled 与 document.security.registration_enabled 保持同步）。
type Security struct {
	RegistrationEnabled bool `json:"registration_enabled"`
	SingleSession       bool `json:"single_session"`
	OTPEnabled          bool `json:"otp_enabled"`
}

// Agent 是保留的 Agent 设置对象（当前 slice 无影响运行时的子字段）；
// 严格校验对象形状，未知子字段在 PATCH 中拒绝。
type Agent struct{}

// UnmarshalJSON 严格校验 Agent 为 JSON 对象且不含未知字段。
func (a *Agent) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	if raw == nil {
		return errors.New("settings: agent must be a JSON object")
	}
	if len(raw) != 0 {
		keys := make([]string, 0, len(raw))
		for k := range raw {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		return fmt.Errorf("settings: unknown agent field %q", keys[0])
	}
	*a = Agent{}
	return nil
}

// Modules 是唯一运营门控开关（所有模块默认关闭，fail-closed）。
type Modules struct {
	DockerStandalone bool `json:"docker_standalone"`
	DockerSwarm      bool `json:"docker_swarm"`
	Kubernetes       bool `json:"kubernetes"`
	Helm             bool `json:"helm"`
	NodeFiles        bool `json:"node_files"`
	NodeFilesWrite   bool `json:"node_files_write"`
	ImageScan        bool `json:"image_scan"`
	Notifications    bool `json:"notifications"`
}

// UnmarshalJSON 严格校验模块键：未知键或非布尔值均返回错误（fail-closed）。
// 缺失键保留接收者当前值（默认全部 false）。
func (m *Modules) UnmarshalJSON(data []byte) error {
	raw, err := decodeJSONObject(data)
	if err != nil {
		return fmt.Errorf("settings: modules must be a JSON object: %w", err)
	}
	out := *m
	keys := sortedRawKeys(raw)
	for _, key := range keys {
		if !isKnownModuleShortKey(key) {
			return fmt.Errorf("settings: unknown module key %q", key)
		}
		value, ok := parseJSONBool(raw[key])
		if !ok {
			return fmt.Errorf("settings: modules.%s must be a boolean", key)
		}
		setModuleShort(&out, key, value)
	}
	*m = out
	return nil
}

// DefaultModules 返回默认模块开关（全部关闭）。
func DefaultModules() Modules { return Modules{} }

func (m Modules) isEnabledShort(key string) bool {
	switch key {
	case ModuleDockerStandalone:
		return m.DockerStandalone
	case ModuleDockerSwarm:
		return m.DockerSwarm
	case ModuleKubernetes:
		return m.Kubernetes
	case ModuleHelm:
		return m.Helm
	case ModuleNodeFiles:
		return m.NodeFiles
	case ModuleNodeFilesWrite:
		return m.NodeFilesWrite
	case ModuleImageScan:
		return m.ImageScan
	case ModuleNotifications:
		return m.Notifications
	default:
		return false
	}
}

func setModuleShort(m *Modules, key string, value bool) {
	switch key {
	case ModuleDockerStandalone:
		m.DockerStandalone = value
	case ModuleDockerSwarm:
		m.DockerSwarm = value
	case ModuleKubernetes:
		m.Kubernetes = value
	case ModuleHelm:
		m.Helm = value
	case ModuleNodeFiles:
		m.NodeFiles = value
	case ModuleNodeFilesWrite:
		m.NodeFilesWrite = value
	case ModuleImageScan:
		m.ImageScan = value
	case ModuleNotifications:
		m.Notifications = value
	}
}

// Enabled 返回完整 modules.* 键是否开启；未知键返回 false。
func (m Modules) Enabled(module string) (bool, bool) {
	if !IsKnownModuleKey(module) {
		return false, false
	}
	return m.isEnabledShort(strings.TrimPrefix(module, ModulePrefix)), true
}

// Document 是 system_settings.document 的完整持久化 JSON 文档。
type Document struct {
	SystemName          string   `json:"system_name"`
	LogoPath            string   `json:"logo_path"`
	DefaultLocale       string   `json:"default_locale"`
	RegistrationEnabled bool     `json:"registration_enabled"`
	Theme               Theme    `json:"theme"`
	Login               Login    `json:"login"`
	Security            Security `json:"security"`
	Agent               Agent    `json:"agent"`
	Modules             Modules  `json:"modules"`
}

// DefaultDocument 返回缺失 system_settings 行时使用的默认文档。
// 所有 modules.* 与 security.* 开关默认关闭（ADR 0016 fail-closed）；
// registration_enabled 顶层字段与 security.registration_enabled 保持同步为 false。
func DefaultDocument() Document {
	return Document{
		SystemName:          DefaultSystemName,
		LogoPath:            "",
		DefaultLocale:       i18n.DefaultLocale,
		RegistrationEnabled: false,
		Theme: Theme{
			PrimaryLight: "",
			PrimaryDark:  "",
			Radius:       DefaultThemeRadius,
		},
		Login: Login{},
		Security: Security{
			RegistrationEnabled: false,
			SingleSession:       false,
			OTPEnabled:          false,
		},
		Agent:   Agent{},
		Modules: DefaultModules(),
	}
}

// View 是 GET /api/v1/settings 与 PATCH /api/v1/settings 的 data 结构
// （文档字段扁平化 + version + 元数据 + 派生 logo_url）。
type View struct {
	Version             int64        `json:"version"`
	SystemName          string       `json:"system_name"`
	LogoURL             string       `json:"logo_url"`
	LogoPath            string       `json:"logo_path"`
	DefaultLocale       string       `json:"default_locale"`
	RegistrationEnabled bool         `json:"registration_enabled"`
	Theme               Theme        `json:"theme"`
	Login               Login        `json:"login"`
	Security            Security     `json:"security"`
	Agent               Agent        `json:"agent"`
	Modules             Modules      `json:"modules"`
	UpdatedBy           *string      `json:"updated_by"`
	UpdatedAt           *core.Millis `json:"updated_at"`
}

// Public 是 GET /api/v1/settings/public 的固定 6 字段白名单响应 data。
// 严禁包含 modules/security/agent/updated_by/logo_path/login.background_path。
type Public struct {
	SystemName          string      `json:"system_name"`
	LogoURL             string      `json:"logo_url"`
	DefaultLocale       string      `json:"default_locale"`
	RegistrationEnabled bool        `json:"registration_enabled"`
	Theme               Theme       `json:"theme"`
	Login               PublicLogin `json:"login"`
}

// LogoURLFromPath 由共享存储相对键推导同源公开品牌素材 URL（/files/branding/<name>）。
// 空键或不符合固定相对键模式时返回空字符串（不泄露内部路径）。
func LogoURLFromPath(logoPath string) string {
	if logoPath == "" || strings.Contains(logoPath, "..") || !brandingObjectKey.MatchString(logoPath) {
		return ""
	}
	name := strings.TrimPrefix(logoPath, "branding/")
	if strings.Contains(name, "..") || !logoFileNamePattern.MatchString(name) {
		return ""
	}
	return "/files/branding/" + name
}

// Validate checks the document values and returns normalized field errors
// (field paths relative to the settings document, e.g. "theme.primary_light").
func (d Document) validate() []core.FieldError {
	fields := make([]core.FieldError, 0, 8)
	add := func(field string, code core.FieldErrorCode, msg string) {
		fields = append(fields, core.FieldError{Field: field, Code: code, Message: msg})
	}

	if strings.TrimSpace(d.SystemName) == "" {
		add("system_name", core.FieldRequired, "system_name must not be empty")
	} else if utf8.RuneCountInString(d.SystemName) > MaxSystemNameRunes {
		add("system_name", core.FieldTooLong, "system_name must be at most 120 characters")
	} else if hasDisallowedTextControl(d.SystemName) {
		add("system_name", core.FieldInvalidFormat, "system_name contains control characters")
	}

	if _, ok := i18n.NormalizeLocale(d.DefaultLocale); !ok || d.DefaultLocale != normalizeLocale(d.DefaultLocale) {
		add("default_locale", core.FieldUnsupportedValue, "default_locale must be one of en, zh-CN")
	}

	if d.RegistrationEnabled != d.Security.RegistrationEnabled {
		add("registration_enabled", core.FieldConflict, "registration_enabled must match security.registration_enabled")
	}

	if d.LogoPath != "" && (strings.Contains(d.LogoPath, "..") || !brandingObjectKey.MatchString(d.LogoPath)) {
		add("logo_path", core.FieldInvalidFormat, "logo_path must be an empty string or a branding relative object key")
	}
	if d.Login.BackgroundPath != "" && (strings.Contains(d.Login.BackgroundPath, "..") || !loginBGObjectKey.MatchString(d.Login.BackgroundPath)) {
		add("login.background_path", core.FieldInvalidFormat, "background_path must be an empty string or a login-background relative object key")
	}

	light := d.Theme.PrimaryLight
	dark := d.Theme.PrimaryDark
	if light != "" && !hexColorPattern.MatchString(light) {
		add("theme.primary_light", core.FieldInvalidFormat, "primary_light must be a 6-digit hex color")
	}
	if dark != "" && !hexColorPattern.MatchString(dark) {
		add("theme.primary_dark", core.FieldInvalidFormat, "primary_dark must be a 6-digit hex color")
	}
	if (light == "") != (dark == "") {
		missing := "theme.primary_dark"
		if dark == "" && light == "" {
			missing = "theme.primary_light"
		} else if light == "" {
			missing = "theme.primary_light"
		}
		add(missing, core.FieldRequired, "primary_light and primary_dark must be set as a pair")
	}
	if d.Theme.Radius < 0 || d.Theme.Radius > MaxThemeRadius {
		add("theme.radius", core.FieldOutOfRange, "radius must be between 0 and 32")
	}

	validateCopy := func(field, value string, max int) {
		if hasDisallowedTextControl(value) {
			add(field, core.FieldInvalidFormat, "contains control characters")
			return
		}
		if utf8.RuneCountInString(value) > max {
			add(field, core.FieldTooLong, fmt.Sprintf("must be at most %d characters", max))
		}
	}
	validateCopy("login.title", d.Login.Title, MaxLoginTitleRunes)
	validateCopy("login.subtitle", d.Login.Subtitle, MaxLoginSubtitleRunes)
	validateCopy("login.footer", d.Login.Footer, MaxLoginFooterRunes)

	return core.NormalizeFieldErrors(fields)
}

func normalizeLocale(locale string) string {
	if normalized, ok := i18n.NormalizeLocale(locale); ok {
		return normalized
	}
	return ""
}

// hasDisallowedTextControl 拒绝 NUL/C0/C1 控制字符，但允许登录文案中的换行与制表符。
func hasDisallowedTextControl(s string) bool {
	for _, r := range s {
		if r == '\n' || r == '\t' {
			continue
		}
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

// decodeDocument 严格解析持久化文档：允许字段缺失（兼容旧文档沿用默认），
// 但显式 JSON null、非法类型、未知字段、未知模块键与非法取值一律视为损坏文档
// （fail-closed）。顶层与嵌套的显式 null 不再被 encoding/json 静默忽略。
func decodeDocument(raw string) (Document, error) {
	if strings.TrimSpace(raw) == "" {
		return Document{}, errors.New("settings: empty document")
	}
	top, err := decodeJSONObject([]byte(raw))
	if err != nil {
		return Document{}, fmt.Errorf("settings: invalid document: %w", err)
	}
	doc := DefaultDocument()
	for _, key := range sortedRawKeys(top) {
		value := top[key]
		switch key {
		case "system_name":
			s, ok := parseJSONString(value)
			if !ok {
				return Document{}, invalidDocumentField(key, "must be a string")
			}
			doc.SystemName = s
		case "logo_path":
			s, ok := parseJSONString(value)
			if !ok {
				return Document{}, invalidDocumentField(key, "must be a string")
			}
			doc.LogoPath = s
		case "default_locale":
			s, ok := parseJSONString(value)
			if !ok {
				return Document{}, invalidDocumentField(key, "must be a string")
			}
			doc.DefaultLocale = s
		case "registration_enabled":
			b, ok := parseJSONBool(value)
			if !ok {
				return Document{}, invalidDocumentField(key, "must be a boolean")
			}
			doc.RegistrationEnabled = b
		case "theme":
			if err := decodeThemeObject(&doc.Theme, value); err != nil {
				return Document{}, err
			}
		case "login":
			if err := decodeLoginObject(&doc.Login, value); err != nil {
				return Document{}, err
			}
		case "security":
			if err := decodeSecurityObject(&doc.Security, value); err != nil {
				return Document{}, err
			}
		case "agent":
			obj, err := decodeJSONObject(value)
			if err != nil {
				return Document{}, invalidDocumentField(key, "must be a JSON object")
			}
			if len(obj) != 0 {
				keys := sortedRawKeys(obj)
				return Document{}, invalidDocumentField("agent."+keys[0], "unknown field")
			}
			doc.Agent = Agent{}
		case "modules":
			if err := decodeModulesObject(&doc.Modules, value); err != nil {
				return Document{}, err
			}
		default:
			return Document{}, invalidDocumentField(key, "unknown field")
		}
	}
	if err := reconcileRegistration(&doc, raw); err != nil {
		return Document{}, err
	}
	if fields := doc.validate(); len(fields) > 0 {
		return Document{}, fmt.Errorf("settings: invalid document field %s (%s)", fields[0].Field, fields[0].Code)
	}
	normalizeDocument(&doc)
	return doc, nil
}

func invalidDocumentField(field, reason string) error {
	return fmt.Errorf("settings: invalid document field %s: %s", field, reason)
}

func decodeThemeObject(theme *Theme, raw json.RawMessage) error {
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return invalidDocumentField("theme", "must be a JSON object")
	}
	for _, key := range sortedRawKeys(obj) {
		value := obj[key]
		field := "theme." + key
		switch key {
		case "primary_light":
			s, ok := parseJSONString(value)
			if !ok {
				return invalidDocumentField(field, "must be a string")
			}
			theme.PrimaryLight = s
		case "primary_dark":
			s, ok := parseJSONString(value)
			if !ok {
				return invalidDocumentField(field, "must be a string")
			}
			theme.PrimaryDark = s
		case "radius":
			n, ok, code := parseJSONInt(value)
			if !ok {
				if code == core.FieldOutOfRange {
					return invalidDocumentField(field, "must be between 0 and 32")
				}
				return invalidDocumentField(field, "must be an integer")
			}
			theme.Radius = int(n)
		default:
			return invalidDocumentField(field, "unknown field")
		}
	}
	return nil
}

func decodeLoginObject(login *Login, raw json.RawMessage) error {
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return invalidDocumentField("login", "must be a JSON object")
	}
	for _, key := range sortedRawKeys(obj) {
		value := obj[key]
		field := "login." + key
		switch key {
		case "title", "subtitle", "footer", "background_path":
			s, ok := parseJSONString(value)
			if !ok {
				return invalidDocumentField(field, "must be a string")
			}
			switch key {
			case "title":
				login.Title = s
			case "subtitle":
				login.Subtitle = s
			case "footer":
				login.Footer = s
			case "background_path":
				login.BackgroundPath = s
			}
		default:
			return invalidDocumentField(field, "unknown field")
		}
	}
	return nil
}

func decodeSecurityObject(security *Security, raw json.RawMessage) error {
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return invalidDocumentField("security", "must be a JSON object")
	}
	for _, key := range sortedRawKeys(obj) {
		value := obj[key]
		field := "security." + key
		switch key {
		case "registration_enabled", "single_session", "otp_enabled":
			b, ok := parseJSONBool(value)
			if !ok {
				return invalidDocumentField(field, "must be a boolean")
			}
			switch key {
			case "registration_enabled":
				security.RegistrationEnabled = b
			case "single_session":
				security.SingleSession = b
			case "otp_enabled":
				security.OTPEnabled = b
			}
		default:
			return invalidDocumentField(field, "unknown field")
		}
	}
	return nil
}

func decodeModulesObject(modules *Modules, raw json.RawMessage) error {
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return invalidDocumentField("modules", "must be a JSON object")
	}
	out := *modules
	for _, key := range sortedRawKeys(obj) {
		field := "modules." + key
		if !isKnownModuleShortKey(key) {
			return invalidDocumentField(field, "unknown module key")
		}
		b, ok := parseJSONBool(obj[key])
		if !ok {
			return invalidDocumentField(field, "must be a boolean")
		}
		setModuleShort(&out, key, b)
	}
	*modules = out
	return nil
}

// reconcileRegistration 保证顶层 registration_enabled 与 security.registration_enabled
// 同步：仅一侧出现时以出现侧为准并镜像；同时出现但不一致按损坏文档拒绝。
func reconcileRegistration(doc *Document, raw string) error {
	var top map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &top); err != nil {
		return fmt.Errorf("settings: invalid document: %w", err)
	}
	_, hasTop := top["registration_enabled"]
	var hasSecurity bool
	if secRaw, ok := top["security"]; ok {
		var sec map[string]json.RawMessage
		if err := json.Unmarshal(secRaw, &sec); err != nil {
			return fmt.Errorf("settings: invalid document security: %w", err)
		}
		_, hasSecurity = sec["registration_enabled"]
	}
	switch {
	case hasTop && !hasSecurity:
		doc.Security.RegistrationEnabled = doc.RegistrationEnabled
	case hasSecurity && !hasTop:
		doc.RegistrationEnabled = doc.Security.RegistrationEnabled
	}
	return nil
}

// normalizeDocument 规范化持久化值（主色小写、locale 规范形式、去首尾空白）。
func normalizeDocument(doc *Document) {
	doc.SystemName = strings.TrimSpace(doc.SystemName)
	if loc := normalizeLocale(doc.DefaultLocale); loc != "" {
		doc.DefaultLocale = loc
	}
	doc.Theme.PrimaryLight = strings.ToLower(doc.Theme.PrimaryLight)
	doc.Theme.PrimaryDark = strings.ToLower(doc.Theme.PrimaryDark)
	doc.RegistrationEnabled = doc.Security.RegistrationEnabled
}

// publicOf 构造公开白名单投影；只含固定 6 字段，绝不暴露内部字段。
func publicOf(doc Document) Public {
	return Public{
		SystemName:          doc.SystemName,
		LogoURL:             LogoURLFromPath(doc.LogoPath),
		DefaultLocale:       doc.DefaultLocale,
		RegistrationEnabled: doc.RegistrationEnabled,
		Theme:               doc.Theme,
		Login: PublicLogin{
			Title:    doc.Login.Title,
			Subtitle: doc.Login.Subtitle,
			Footer:   doc.Login.Footer,
		},
	}
}

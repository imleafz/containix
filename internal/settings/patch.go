package settings

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/i18n"
)

// ThemePatch / LoginPatch / SecurityPatch / AgentPatch 是 PATCH 的可选子字段。
// nil 指针表示未提供（保留既有值）；显式空字符串用于清空可清空字段。
type ThemePatch struct {
	PrimaryLight *string
	PrimaryDark  *string
	Radius       *int
}

type LoginPatch struct {
	Title    *string
	Subtitle *string
	Footer   *string
}

type SecurityPatch struct {
	RegistrationEnabled *bool
	SingleSession       *bool
	OTPEnabled          *bool
}

type AgentPatch struct{}

// Patch 是系统设置的部分更新（PATCH /api/v1/settings 与页面共用）。
// Modules 的键为 document.modules 的子键（短键）；未知键由服务层拒绝。
type Patch struct {
	SystemName          *string
	DefaultLocale       *string
	RegistrationEnabled *bool
	Theme               *ThemePatch
	Login               *LoginPatch
	Security            *SecurityPatch
	Agent               *AgentPatch
	Modules             map[string]bool
}

// Empty 报告补丁是否未包含任何可写字段。
func (p Patch) Empty() bool {
	return p.SystemName == nil && p.DefaultLocale == nil && p.RegistrationEnabled == nil &&
		p.Theme == nil && p.Login == nil && p.Security == nil && p.Agent == nil && len(p.Modules) == 0
}

var integerJSONPattern = regexp.MustCompile(`^-?[0-9]+$`)

// ParsePatchJSON 严格解析 PATCH 请求体：JSON 语法/尾随数据/非对象返回
// 400 INVALID_REQUEST；未知字段/只读字段/类型与取值问题返回 422 VALIDATION_ERROR
// 并经 data.fields 返回全部可判定字段错误（排序由 core 规范化）。
func ParsePatchJSON(data []byte) (Patch, *core.Error) {
	raw, err := decodeJSONObject(data)
	if err != nil {
		return Patch{}, core.New(core.CodeInvalidRequest)
	}
	var patch Patch
	fields := make([]core.FieldError, 0, 4)
	add := func(field string, code core.FieldErrorCode, msg string) {
		fields = append(fields, core.FieldError{Field: field, Code: code, Message: msg})
	}

	keys := sortedRawKeys(raw)
	for _, key := range keys {
		value := raw[key]
		switch key {
		case "system_name":
			if s, ok := parseJSONString(value); ok {
				patch.SystemName = &s
			} else {
				add("system_name", core.FieldInvalidType, "must be a string")
			}
		case "default_locale":
			if s, ok := parseJSONString(value); ok {
				patch.DefaultLocale = &s
			} else {
				add("default_locale", core.FieldInvalidType, "must be a string")
			}
		case "registration_enabled":
			if b, ok := parseJSONBool(value); ok {
				patch.RegistrationEnabled = &b
			} else {
				add("registration_enabled", core.FieldInvalidType, "must be a boolean")
			}
		case "theme":
			patch.Theme = parseThemePatch(value, add)
		case "login":
			patch.Login = parseLoginPatch(value, add)
		case "security":
			patch.Security = parseSecurityPatch(value, add)
		case "agent":
			patch.Agent = parseAgentPatch(value, add)
		case "modules":
			patch.Modules = parseModulesPatch(value, add)
		case "version", "logo_path", "logo_url", "updated_by", "updated_at", "created_at", "id":
			add(key, core.FieldNotAllowed, "field is read-only")
		default:
			add(key, core.FieldUnknownField, "unknown field")
		}
	}
	if len(fields) > 0 {
		return Patch{}, core.ValidationError(fields...)
	}
	return patch, nil
}

func decodeJSONObject(data []byte) (map[string]json.RawMessage, error) {
	if hasDuplicateJSONKeys(data) {
		return nil, errors.New("duplicate JSON key")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	// Decode into RawMessage map: syntax errors and non-object top-level values fail.
	var raw map[string]json.RawMessage
	if err := dec.Decode(&raw); err != nil {
		return nil, err
	}
	if raw == nil {
		return nil, errors.New("json null is not an object")
	}
	if err := ensureNoTrailingJSON(dec); err != nil {
		return nil, err
	}
	return raw, nil
}

// hasDuplicateJSONKeys 递归检测重复 JSON 对象键（严格解码拒绝歧义输入）。
func hasDuplicateJSONKeys(data []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(data))
	var walk func() (bool, error)
	walk = func() (bool, error) {
		tok, err := dec.Token()
		if err != nil {
			return false, err
		}
		delim, ok := tok.(json.Delim)
		if !ok {
			return false, nil
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return false, err
				}
				key := fmt.Sprint(keyTok)
				if seen[key] {
					return true, nil
				}
				seen[key] = true
				dup, err := walk()
				if err != nil || dup {
					return dup, err
				}
			}
			_, err := dec.Token()
			return false, err
		case '[':
			for dec.More() {
				dup, err := walk()
				if err != nil || dup {
					return dup, err
				}
			}
			_, err := dec.Token()
			return false, err
		}
		return false, nil
	}
	dup, err := walk()
	return err != nil || dup
}

func ensureNoTrailingJSON(dec *json.Decoder) error {
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("trailing JSON value")
		}
		return err
	}
	return nil
}

func sortedRawKeys(raw map[string]json.RawMessage) []string {
	keys := make([]string, 0, len(raw))
	for k := range raw {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func isJSONNull(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

func jsonFirstByte(raw json.RawMessage) byte {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return 0
	}
	return trimmed[0]
}

func parseJSONString(raw json.RawMessage) (string, bool) {
	if jsonFirstByte(raw) != '"' {
		return "", false
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", false
	}
	if !utf8.ValidString(s) {
		return "", false
	}
	return s, true
}

func parseJSONBool(raw json.RawMessage) (bool, bool) {
	switch string(bytes.TrimSpace(raw)) {
	case "true":
		return true, true
	case "false":
		return false, true
	default:
		return false, false
	}
}

func parseJSONInt(raw json.RawMessage) (int64, bool, core.FieldErrorCode) {
	trimmed := strings.TrimSpace(string(raw))
	if isJSONNull(raw) || !integerJSONPattern.MatchString(trimmed) {
		return 0, false, core.FieldInvalidType
	}
	value, err := strconv.ParseInt(trimmed, 10, 64)
	if err != nil {
		return 0, false, core.FieldOutOfRange
	}
	if value > int64(^uint(0)>>1) || value < -int64(^uint(0)>>1)-1 {
		return 0, false, core.FieldOutOfRange
	}
	return value, true, ""
}

func parseNestedObject(raw json.RawMessage, field string, add func(string, core.FieldErrorCode, string)) (map[string]json.RawMessage, bool) {
	if jsonFirstByte(raw) != '{' {
		add(field, core.FieldInvalidType, "must be an object")
		return nil, false
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		add(field, core.FieldInvalidType, "must be an object")
		return nil, false
	}
	return obj, true
}

func parseThemePatch(raw json.RawMessage, add func(string, core.FieldErrorCode, string)) *ThemePatch {
	obj, ok := parseNestedObject(raw, "theme", add)
	if !ok {
		return nil
	}
	patch := &ThemePatch{}
	for _, key := range sortedRawKeys(obj) {
		value := obj[key]
		field := "theme." + key
		switch key {
		case "primary_light":
			if s, ok := parseJSONString(value); ok {
				if s != "" && !hexColorPattern.MatchString(s) {
					add(field, core.FieldInvalidFormat, "must be a 6-digit hex color")
				} else {
					patch.PrimaryLight = &s
				}
			} else {
				add(field, core.FieldInvalidType, "must be a string")
			}
		case "primary_dark":
			if s, ok := parseJSONString(value); ok {
				if s != "" && !hexColorPattern.MatchString(s) {
					add(field, core.FieldInvalidFormat, "must be a 6-digit hex color")
				} else {
					patch.PrimaryDark = &s
				}
			} else {
				add(field, core.FieldInvalidType, "must be a string")
			}
		case "radius":
			n, ok, code := parseJSONInt(value)
			if !ok {
				msg := "must be an integer"
				if code == core.FieldOutOfRange {
					msg = "must be between 0 and 32"
				}
				add(field, code, msg)
				continue
			}
			if n < 0 || n > MaxThemeRadius {
				add(field, core.FieldOutOfRange, "must be between 0 and 32")
				continue
			}
			v := int(n)
			patch.Radius = &v
		default:
			add(field, core.FieldUnknownField, "unknown field")
		}
	}
	return patch
}

func parseLoginPatch(raw json.RawMessage, add func(string, core.FieldErrorCode, string)) *LoginPatch {
	obj, ok := parseNestedObject(raw, "login", add)
	if !ok {
		return nil
	}
	patch := &LoginPatch{}
	for _, key := range sortedRawKeys(obj) {
		value := obj[key]
		field := "login." + key
		switch key {
		case "title", "subtitle", "footer":
			s, ok := parseJSONString(value)
			if !ok {
				add(field, core.FieldInvalidType, "must be a string")
				continue
			}
			if hasDisallowedTextControl(s) {
				add(field, core.FieldInvalidFormat, "contains control characters")
				continue
			}
			var max int
			switch key {
			case "subtitle":
				max = MaxLoginSubtitleRunes
			case "footer":
				max = MaxLoginFooterRunes
			default:
				max = MaxLoginTitleRunes
			}
			if utf8.RuneCountInString(s) > max {
				add(field, core.FieldTooLong, fmt.Sprintf("must be at most %d characters", max))
				continue
			}
			switch key {
			case "title":
				patch.Title = &s
			case "subtitle":
				patch.Subtitle = &s
			case "footer":
				patch.Footer = &s
			}
		case "background_path":
			add(field, core.FieldNotAllowed, "background_path is only changed by the upload endpoint")
		default:
			add(field, core.FieldUnknownField, "unknown field")
		}
	}
	return patch
}

func parseSecurityPatch(raw json.RawMessage, add func(string, core.FieldErrorCode, string)) *SecurityPatch {
	obj, ok := parseNestedObject(raw, "security", add)
	if !ok {
		return nil
	}
	patch := &SecurityPatch{}
	for _, key := range sortedRawKeys(obj) {
		value := obj[key]
		field := "security." + key
		switch key {
		case "registration_enabled", "single_session", "otp_enabled":
			b, ok := parseJSONBool(value)
			if !ok {
				add(field, core.FieldInvalidType, "must be a boolean")
				continue
			}
			switch key {
			case "registration_enabled":
				patch.RegistrationEnabled = &b
			case "single_session":
				patch.SingleSession = &b
			case "otp_enabled":
				patch.OTPEnabled = &b
			}
		default:
			add(field, core.FieldUnknownField, "unknown field")
		}
	}
	return patch
}

func parseAgentPatch(raw json.RawMessage, add func(string, core.FieldErrorCode, string)) *AgentPatch {
	obj, ok := parseNestedObject(raw, "agent", add)
	if !ok {
		return nil
	}
	for _, key := range sortedRawKeys(obj) {
		add("agent."+key, core.FieldUnknownField, "unknown field")
	}
	return &AgentPatch{}
}

func parseModulesPatch(raw json.RawMessage, add func(string, core.FieldErrorCode, string)) map[string]bool {
	obj, ok := parseNestedObject(raw, "modules", add)
	if !ok {
		return nil
	}
	modules := make(map[string]bool, len(obj))
	for _, key := range sortedRawKeys(obj) {
		field := "modules." + key
		if !isKnownModuleShortKey(key) {
			add(field, core.FieldUnknownField, "unknown module key")
			continue
		}
		b, ok := parseJSONBool(obj[key])
		if !ok {
			add(field, core.FieldInvalidType, "must be a boolean")
			continue
		}
		modules[key] = b
	}
	return modules
}

// ValidatePatch 对补丁执行与 Update 完全相同的字段校验（不写库、不做版本比较），
// 返回与 JSON API 422 一致的规范化 FieldError 集合。
// HTML 表单 handler 用它合并传输层错误与业务字段错误，不在 handler 复制校验规则。
func ValidatePatch(current View, patch Patch) []core.FieldError {
	_, fields, _ := applyPatch(documentFromView(current), patch)
	return fields
}

// documentFromView 从 View 重建等价 Document（用于只读校验，不参与持久化）。
func documentFromView(view View) Document {
	return Document{
		SystemName:          view.SystemName,
		LogoPath:            view.LogoPath,
		DefaultLocale:       view.DefaultLocale,
		RegistrationEnabled: view.RegistrationEnabled,
		Theme:               view.Theme,
		Login:               view.Login,
		Security:            view.Security,
		Agent:               view.Agent,
		Modules:             view.Modules,
	}
}

// applyPatch 将补丁合并进当前文档副本并返回更新后的文档、变更字段路径与字段错误。
// 字段错误使用相对于设置文档的路径（如 theme.primary_dark）。
func applyPatch(current Document, patch Patch) (Document, []core.FieldError, []string) {
	doc := current
	fields := make([]core.FieldError, 0, 4)
	add := func(field string, code core.FieldErrorCode, msg string) {
		fields = append(fields, core.FieldError{Field: field, Code: code, Message: msg})
	}

	if patch.SystemName != nil {
		name := strings.TrimSpace(*patch.SystemName)
		switch {
		case name == "":
			add("system_name", core.FieldRequired, "system_name must not be empty")
		case utf8.RuneCountInString(name) > MaxSystemNameRunes:
			add("system_name", core.FieldTooLong, "system_name must be at most 120 characters")
		case hasDisallowedTextControl(name):
			add("system_name", core.FieldInvalidFormat, "system_name contains control characters")
		default:
			doc.SystemName = name
		}
	}
	if patch.DefaultLocale != nil {
		if normalized, ok := i18n.NormalizeLocale(*patch.DefaultLocale); ok {
			doc.DefaultLocale = normalized
		} else {
			add("default_locale", core.FieldUnsupportedValue, "default_locale must be one of en, zh-CN")
		}
	}
	if patch.RegistrationEnabled != nil {
		doc.RegistrationEnabled = *patch.RegistrationEnabled
		doc.Security.RegistrationEnabled = *patch.RegistrationEnabled
	}
	if patch.Security != nil {
		if patch.Security.RegistrationEnabled != nil {
			value := *patch.Security.RegistrationEnabled
			if patch.RegistrationEnabled != nil && *patch.RegistrationEnabled != value {
				add("security.registration_enabled", core.FieldConflict, "conflicts with top-level registration_enabled")
			} else {
				doc.RegistrationEnabled = value
				doc.Security.RegistrationEnabled = value
			}
		}
		if patch.Security.SingleSession != nil {
			doc.Security.SingleSession = *patch.Security.SingleSession
		}
		if patch.Security.OTPEnabled != nil {
			doc.Security.OTPEnabled = *patch.Security.OTPEnabled
		}
	}
	if patch.Theme != nil {
		if patch.Theme.PrimaryLight != nil {
			doc.Theme.PrimaryLight = strings.ToLower(*patch.Theme.PrimaryLight)
		}
		if patch.Theme.PrimaryDark != nil {
			doc.Theme.PrimaryDark = strings.ToLower(*patch.Theme.PrimaryDark)
		}
		if patch.Theme.Radius != nil {
			if *patch.Theme.Radius < 0 || *patch.Theme.Radius > MaxThemeRadius {
				add("theme.radius", core.FieldOutOfRange, "radius must be between 0 and 32")
			} else {
				doc.Theme.Radius = *patch.Theme.Radius
			}
		}
	}
	if patch.Login != nil {
		if patch.Login.Title != nil {
			if utf8.RuneCountInString(*patch.Login.Title) > MaxLoginTitleRunes {
				add("login.title", core.FieldTooLong, "must be at most 200 characters")
			} else if hasDisallowedTextControl(*patch.Login.Title) {
				add("login.title", core.FieldInvalidFormat, "contains control characters")
			} else {
				doc.Login.Title = *patch.Login.Title
			}
		}
		if patch.Login.Subtitle != nil {
			if utf8.RuneCountInString(*patch.Login.Subtitle) > MaxLoginSubtitleRunes {
				add("login.subtitle", core.FieldTooLong, "must be at most 400 characters")
			} else if hasDisallowedTextControl(*patch.Login.Subtitle) {
				add("login.subtitle", core.FieldInvalidFormat, "contains control characters")
			} else {
				doc.Login.Subtitle = *patch.Login.Subtitle
			}
		}
		if patch.Login.Footer != nil {
			if utf8.RuneCountInString(*patch.Login.Footer) > MaxLoginFooterRunes {
				add("login.footer", core.FieldTooLong, "must be at most 400 characters")
			} else if hasDisallowedTextControl(*patch.Login.Footer) {
				add("login.footer", core.FieldInvalidFormat, "contains control characters")
			} else {
				doc.Login.Footer = *patch.Login.Footer
			}
		}
	}
	moduleKeys := make([]string, 0, len(patch.Modules))
	for key := range patch.Modules {
		moduleKeys = append(moduleKeys, key)
	}
	sort.Strings(moduleKeys)
	for _, key := range moduleKeys {
		if !isKnownModuleShortKey(key) {
			add("modules."+key, core.FieldUnknownField, "unknown module key")
			continue
		}
		setModuleShort(&doc.Modules, key, patch.Modules[key])
	}
	if patch.Agent != nil {
		doc.Agent = Agent{}
	}

	if len(fields) > 0 {
		return current, core.NormalizeFieldErrors(fields), nil
	}
	if docFields := doc.validate(); len(docFields) > 0 {
		return current, docFields, nil
	}
	normalizeDocument(&doc)
	changes := changedFields(current, doc)
	return doc, nil, changes
}

// changedFields 返回相对当前文档发生变化的字段路径（脱敏：仅字段路径，不含值）。
func changedFields(oldDoc, newDoc Document) []string {
	changes := make([]string, 0, 8)
	if oldDoc.SystemName != newDoc.SystemName {
		changes = append(changes, "system_name")
	}
	if oldDoc.LogoPath != newDoc.LogoPath {
		changes = append(changes, "logo_path")
	}
	if oldDoc.DefaultLocale != newDoc.DefaultLocale {
		changes = append(changes, "default_locale")
	}
	if oldDoc.RegistrationEnabled != newDoc.RegistrationEnabled {
		changes = append(changes, "registration_enabled")
	}
	if oldDoc.Theme.PrimaryLight != newDoc.Theme.PrimaryLight {
		changes = append(changes, "theme.primary_light")
	}
	if oldDoc.Theme.PrimaryDark != newDoc.Theme.PrimaryDark {
		changes = append(changes, "theme.primary_dark")
	}
	if oldDoc.Theme.Radius != newDoc.Theme.Radius {
		changes = append(changes, "theme.radius")
	}
	if oldDoc.Login.Title != newDoc.Login.Title {
		changes = append(changes, "login.title")
	}
	if oldDoc.Login.Subtitle != newDoc.Login.Subtitle {
		changes = append(changes, "login.subtitle")
	}
	if oldDoc.Login.Footer != newDoc.Login.Footer {
		changes = append(changes, "login.footer")
	}
	if oldDoc.Login.BackgroundPath != newDoc.Login.BackgroundPath {
		changes = append(changes, "login.background_path")
	}
	if oldDoc.Security.RegistrationEnabled != newDoc.Security.RegistrationEnabled {
		changes = append(changes, "security.registration_enabled")
	}
	if oldDoc.Security.SingleSession != newDoc.Security.SingleSession {
		changes = append(changes, "security.single_session")
	}
	if oldDoc.Security.OTPEnabled != newDoc.Security.OTPEnabled {
		changes = append(changes, "security.otp_enabled")
	}
	for _, key := range KnownModuleShortKeys() {
		if oldDoc.Modules.isEnabledShort(key) != newDoc.Modules.isEnabledShort(key) {
			changes = append(changes, "modules."+key)
		}
	}
	sort.Strings(changes)
	return changes
}

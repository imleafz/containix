package page

import (
	"strings"
	"time"

	"github.com/imleafz/containix/internal/authz"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/i18n"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/ui/primitive"
)

// API Key 管理页面的稳定区域/表单 id（htmx 目标、422 与 4xx 错误容器共用）。
const (
	APIKeysSectionID       = "api-keys"
	PersonalAPIKeyFormID   = "personal-api-key-form"
	PersonalAPIKeyListID   = "personal-api-key-list"
	TeamAPIKeyFormID       = "team-api-key-form"
	TeamAPIKeyListID       = "team-api-key-list"
	APIKeyCreatedPanelID   = "apikey-created"
	APIKeyDateTimeLocalFmt = "2006-01-02T15:04" // UTC 语义的 datetime-local 输入格式
)

// APIKeyCreatedView 仅在创建当次响应中出现；Token 为一次性明文，绝不持久化或再展示。
type APIKeyCreatedView struct {
	PanelID         string
	Name            string
	Token           string
	TokenPrefix     string
	ExpiresText     string
	Notice          string
	CopyLabel       string
	CopiedLabel     string
	CopyFailedLabel string
	DismissLabel    string
}

// OneTimeAPIKeyCreatedView 为非 htmx 303 PRG 后重定向 GET 构造一次性明文展示视图
// （令牌来自短时一次性 Cookie，读取后即清除；不含名称/过期等持久化信息）。
func OneTimeAPIKeyCreatedView(token, locale string) *APIKeyCreatedView {
	if token == "" {
		return nil
	}
	return &APIKeyCreatedView{
		PanelID:         APIKeyCreatedPanelID,
		Name:            i18n.TFor(locale, "apikeys.created_token_only"),
		Token:           token,
		Notice:          i18n.TFor(locale, "apikeys.created_notice"),
		CopyLabel:       i18n.TFor(locale, "apikeys.copy"),
		CopiedLabel:     i18n.TFor(locale, "apikeys.copied"),
		CopyFailedLabel: i18n.TFor(locale, "apikeys.copy_failed"),
		DismissLabel:    i18n.TFor(locale, "apikeys.dismiss"),
	}
}

// APIKeyRowView 是 API Key 列表的安全展示视图：只含 token_prefix 掩码与元数据，
// 绝不含完整 token 或 token_hash。
type APIKeyRowView struct {
	ID             string
	Name           string
	TokenPrefix    string // 已有 12 字符展示前缀，模板追加省略号掩码
	Permissions    string
	ExpiresAt      string
	ExpiresText    string
	LastUsedAt     string
	LastUsedText   string
	StatusKey      string
	StatusLabel    string
	RevokedAt      string
	RevokedText    string
	RevokeAction   string
	RevokeDialogID string
	CanRevoke      bool
}

// PermissionOptionView 是权限选择复选框视图；Disabled 由签发人权限上限与团队禁用集合驱动。
type PermissionOptionView struct {
	Expression string
	Label      string
	Checked    bool
	Disabled   bool
}

// APIKeySectionView 是个人/团队 API Key 区块的只读展示模型。
type APIKeySectionView struct {
	Scope               string // personal / team
	SectionID           string
	Title               string
	SectionHint         string
	FormID              string
	Action              string
	CSRF                string
	ListID              string
	Created             *APIKeyCreatedView
	Items               []APIKeyRowView
	EmptyTitle          string
	EmptyDesc           string
	PermissionLabel     string
	PermissionHint      string
	PermissionOptions   []PermissionOptionView
	SelectedPermissions []string
	Name                string
	ExpiresLocal        string
	ExpiresHelp         string
	TeamID              string
	Notice              string
	Errors              *primitive.FormErrorsProps
	CanManage           bool
}

// APIKeyFieldError 返回给定字段的本地化错误文案（无错误时为空串），
// 供非 htmx 整页 422 回退在服务端直接输出 aria-invalid 与 aria-describedby。
func APIKeyFieldError(views []primitive.FieldErrorView, field string) string {
	for _, v := range views {
		if v.Field == field {
			return v.Message
		}
	}
	return ""
}

// APIKeyFieldLabels 提供 API Key 表单的 422 字段标签目录（与 JSON API 字段集合一致）。
func APIKeyFieldLabels(locale string) map[string]string {
	return map[string]string{
		"name":        i18n.TFor(locale, "authz.field.name"),
		"permissions": i18n.TFor(locale, "apikeys.field.permissions"),
		"expires_at":  i18n.TFor(locale, "apikeys.field.expires_at"),
		"team_id":     i18n.TFor(locale, "authz.field.team_id"),
		"scope":       i18n.TFor(locale, "apikeys.field.scope"),
	}
}

// FormatAPIKeyDateTimeLocal 将 UTC 毫秒格式化为 datetime-local 值（明确按 UTC 解释）。
func FormatAPIKeyDateTimeLocal(m core.Millis) string {
	if m.IsZero() {
		return ""
	}
	return m.Time().Format(APIKeyDateTimeLocalFmt)
}

// DefaultAPIKeyExpiresLocal 返回默认 90 天的 UTC datetime-local 预填值。
func DefaultAPIKeyExpiresLocal(now time.Time) string {
	return now.UTC().Add(identity.APIKeyDefaultTTL).Format(APIKeyDateTimeLocalFmt)
}

// APIKeyMaskedPrefix 返回列表展示用的掩码前缀（12 字符前缀 + 省略号，不含完整令牌）。
func APIKeyMaskedPrefix(prefix string) string {
	if prefix == "" {
		return ""
	}
	return prefix + "…"
}

func apiKeyStatus(key identity.APIKey, now core.Millis, locale string) (string, string) {
	if !key.RevokedAt.IsZero() {
		return "revoked", i18n.TFor(locale, "apikeys.status.revoked")
	}
	if !key.ExpiresAt.IsZero() && key.ExpiresAt <= now {
		return "expired", i18n.TFor(locale, "apikeys.status.expired")
	}
	return "active", i18n.TFor(locale, "apikeys.status.active")
}

// APIKeyRows 将 identity.APIKey 元数据映射为安全行视图；revokeBase 为经服务端校验的路径前缀。
func APIKeyRows(items []identity.APIKey, locale string, now core.Millis, revokeBase string, canRevoke bool) []APIKeyRowView {
	out := make([]APIKeyRowView, 0, len(items))
	for _, key := range items {
		statusKey, statusLabel := apiKeyStatus(key, now, locale)
		row := APIKeyRowView{
			ID:           key.ID,
			Name:         key.Name,
			TokenPrefix:  APIKeyMaskedPrefix(key.TokenPrefix),
			Permissions:  strings.Join(key.Permissions, ", "),
			ExpiresAt:    key.ExpiresAt.String(),
			ExpiresText:  apiKeyDisplayTime(key.ExpiresAt, locale),
			LastUsedAt:   key.LastUsedAt.String(),
			LastUsedText: apiKeyDisplayTime(key.LastUsedAt, locale),
			StatusKey:    statusKey,
			StatusLabel:  statusLabel,
			RevokedAt:    key.RevokedAt.String(),
			RevokedText:  apiKeyDisplayTime(key.RevokedAt, locale),
			CanRevoke:    canRevoke && statusKey == "active" && core.ValidateUUIDv7(key.ID) && revokeBase != "",
		}
		if row.CanRevoke {
			row.RevokeAction = strings.TrimSuffix(revokeBase, "/") + "/" + key.ID + "/revoke"
			row.RevokeDialogID = "apikeys-revoke-" + SanitizeID(key.ID) + "-dialog"
		}
		out = append(out, row)
	}
	return out
}

func apiKeyDisplayTime(m core.Millis, locale string) string {
	if m.IsZero() {
		if norm, ok := i18n.NormalizeLocale(locale); ok {
			locale = norm
		}
		return i18n.TFor(locale, "apikeys.never")
	}
	return m.Time().UTC().Format("2006-01-02 15:04 UTC")
}

// PersonalPermissionOptions 返回个人密钥可勾选的全量静态目录动作（空集合 = 不额外收窄）。
func PersonalPermissionOptions(selected []string, locale string) []PermissionOptionView {
	chosen := make(map[string]bool, len(selected))
	for _, s := range selected {
		chosen[s] = true
	}
	actions := authz.AllActions()
	out := make([]PermissionOptionView, 0, len(actions))
	for _, action := range actions {
		out = append(out, PermissionOptionView{
			Expression: action.Expression(),
			Label:      action.Expression(),
			Checked:    chosen[action.Expression()],
		})
	}
	return out
}

// TeamPermissionOptions 返回团队密钥权限勾选视图：只允许 grantable 内的动作，
// 其余目录动作（平台专属、config:share、secret:share 或超出签发人上限）禁用并标注。
func TeamPermissionOptions(grantable, selected []string, locale string) []PermissionOptionView {
	allowed := make(map[string]bool, len(grantable))
	for _, p := range grantable {
		allowed[p] = true
	}
	chosen := make(map[string]bool, len(selected))
	for _, p := range selected {
		chosen[p] = true
	}
	unavailable := i18n.TFor(locale, "apikeys.permission_unavailable")
	actions := authz.AllActions()
	out := make([]PermissionOptionView, 0, len(actions))
	for _, action := range actions {
		expr := action.Expression()
		can := allowed[expr]
		label := expr
		if !can {
			label = expr + " (" + unavailable + ")"
		}
		out = append(out, PermissionOptionView{
			Expression: expr,
			Label:      label,
			Checked:    can && chosen[expr],
			Disabled:   !can,
		})
	}
	return out
}

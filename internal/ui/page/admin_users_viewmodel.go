package page

import (
	"net/url"
	"time"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/i18n"
	"github.com/imleafz/containix/internal/ui/layout"
	"github.com/imleafz/containix/internal/ui/primitive"
)

// 管理后台用户列表与详情页面的稳定元素 id 与规范路径（页面/片段不进入公开 OpenAPI）。
const (
	AdminUsersListPath         = "/admin/users"
	AdminUsersContentID        = "admin-users-content"
	AdminUsersPanelID          = "admin-users-panel"
	AdminUsersDetailID         = "admin-users-detail"
	AdminUsersFilterFormID     = "admin-users-filter"
	AdminUsersCreateFormID     = "admin-users-create-form"
	AdminUsersEditFormID       = "admin-users-edit-form"
	AdminUsersPasswordFormID   = "admin-users-password-form"
	AdminUsersRoleAssignFormID = "admin-users-role-assign-form"
	AdminUsersReadonlyID       = "admin-users-readonly-note"
	AdminUsersConflictID       = "admin-users-conflict"
	AdminUsersNoticeID         = "admin-users-notice"
)

const adminUsersTimeDisplayLayout = "2006-01-02 15:04:05.000 UTC"

// AdminUsersFilterValues 是列表筛选/排序/分页的展示回显（与 identity.ParseUserListQuery 同语义）。
type AdminUsersFilterValues struct {
	Q      string
	Status string
	RoleID string
	Sort   string
	Limit  string
	Offset string
}

// AdminUsersRoleOption 是可分配平台角色或筛选角色选项。
type AdminUsersRoleOption struct {
	ID          string
	Name        string
	Description string
}

// AdminUsersRowView 是列表单行展示模型（只含非秘密字段）。
type AdminUsersRowView struct {
	ID                string
	Email             string
	DisplayName       string
	IsActive          bool
	TOTPEnabled       bool
	Roles             []string
	CreatedDisplay    string
	CreatedDatetime   string
	DetailHref        string
	DisableAction     string
	EnableAction      string
	DeleteAction      string
	ResetPassAction   string
	CanUpdate         bool
	CanDelete         bool
	IsSelf            bool
	DisableDialogID   string
	DeleteDialogID    string
	EnableFormID      string
	ResetPassDialogID string
}

// AdminUsersCreateEcho 保留创建失败时的非秘密输入；Password 永远为空。
type AdminUsersCreateEcho struct {
	Email       string
	DisplayName string
	RoleIDs     []string
}

// AdminUsersListView 是列表整页与片段共用的 ViewModel。
type AdminUsersListView struct {
	Shell           layout.ShellProps
	Filter          AdminUsersFilterValues
	RoleOptions     []AdminUsersRoleOption
	Rows            []AdminUsersRowView
	Total           int64
	Limit           int
	Offset          int
	HasMore         bool
	PaginationQuery url.Values
	State           primitive.ViewState
	Empty           *primitive.EmptyStateProps
	ResultsError    *primitive.ErrorStateProps
	Notice          string
	Alert           *primitive.AlertProps
	CreateCSRF      string
	CreateEcho      AdminUsersCreateEcho
	CreateErrors    []primitive.FieldErrorView
	FilterErrors    []primitive.FieldErrorView
	CanCreate       bool
	CanUpdate       bool
	CanDelete       bool
	CanRead         bool
	CanRoleList     bool
	ShowCreateForm  bool
}

// AdminUsersPlatformRoleView 是详情中的平台角色展示。
type AdminUsersPlatformRoleView struct {
	ID           string
	Name         string
	Description  string
	RevokeAction string
}

// AdminUsersTeamView 是详情中的团队关系展示。
type AdminUsersTeamView struct {
	ID                 string
	Name               string
	Role               string
	Source             string
	Roles              []string
	MemberSinceDisplay string
}

// AdminUsersProfileView 是详情主体的安全字段展示（无 password_hash/TOTP secret）。
type AdminUsersProfileView struct {
	ID                      string
	Email                   string
	DisplayName             string
	IsActive                bool
	TOTPEnabled             bool
	Roles                   []AdminUsersPlatformRoleView
	Teams                   []AdminUsersTeamView
	CreatedDisplay          string
	CreatedDatetime         string
	UpdatedDisplay          string
	UpdatedDatetime         string
	LastLoginDisplay        string
	LastLoginDatetime       string
	PasswordChangedDisplay  string
	PasswordChangedDatetime string
	ETag                    string
}

// AdminUsersEditEcho 保留编辑 422/412 时的非秘密输入与提交的 ETag。
type AdminUsersEditEcho struct {
	Email       string
	DisplayName string
	ETag        string
}

// AdminUsersDetailView 是详情整页与片段共用的 ViewModel。
type AdminUsersDetailView struct {
	Shell            layout.ShellProps
	User             AdminUsersProfileView
	RoleOptions      []AdminUsersRoleOption
	Notice           string
	Alert            *primitive.AlertProps
	Conflict         bool
	CurrentETag      string
	EditEcho         AdminUsersEditEcho
	EditErrors       []primitive.FieldErrorView
	EditCSRF         string
	PasswordErrors   []primitive.FieldErrorView
	PasswordAlert    *primitive.AlertProps
	RoleAssignErrors []primitive.FieldErrorView
	RoleAssignAlert  *primitive.AlertProps
	CanUpdate        bool
	CanDelete        bool
	CanRoleList      bool
	IsSelf           bool
	ShowTOTPRevoke   bool
}

// AdminUsersFieldLabels 返回字段路径到本地化标签的映射（422 错误汇总使用）。
func AdminUsersFieldLabels(locale string) map[string]string {
	return map[string]string{
		"q":                    i18n.TFor(locale, "admin_users.filter.q"),
		"status":               i18n.TFor(locale, "admin_users.filter.status"),
		"role_id":              i18n.TFor(locale, "admin_users.field.role_id"),
		"role_ids":             i18n.TFor(locale, "admin_users.field.role_ids"),
		"sort":                 i18n.TFor(locale, "admin_users.filter.sort"),
		"limit":                i18n.TFor(locale, "admin_users.filter.limit"),
		"offset":               i18n.TFor(locale, "admin_users.filter.offset"),
		"email":                i18n.TFor(locale, "form.email"),
		"display_name":         i18n.TFor(locale, "form.display_name"),
		"password":             i18n.TFor(locale, "form.password"),
		"new_password":         i18n.TFor(locale, "form.new_password"),
		"new_password_confirm": i18n.TFor(locale, "admin_users.field.new_password_confirm"),
		"_etag":                i18n.TFor(locale, "admin_users.field.etag"),
	}
}

// AdminUsersNotice 将受控 notice 查询值翻译为本地化提示（未知值返回空串）。
func AdminUsersNotice(locale, notice string) string {
	key := ""
	switch notice {
	case "created":
		key = "admin_users.notice.created"
	case "updated":
		key = "admin_users.notice.updated"
	case "deleted":
		key = "admin_users.notice.deleted"
	case "enabled":
		key = "admin_users.notice.enabled"
	case "disabled":
		key = "admin_users.notice.disabled"
	case "password_reset":
		key = "admin_users.notice.password_reset"
	case "role_assigned":
		key = "admin_users.notice.role_assigned"
	case "role_revoked":
		key = "admin_users.notice.role_revoked"
	case "totp_unbound":
		key = "admin_users.notice.totp_unbound"
	default:
		return ""
	}
	return i18n.TFor(locale, key)
}

// AdminUsersFieldError 返回给定字段的本地化错误文案（无错误时为空串）。
func AdminUsersFieldError(views []primitive.FieldErrorView, field string) string {
	for _, v := range views {
		if v.Field == field {
			return v.Message
		}
	}
	return ""
}

// AdminUsersFormErrorsProps 构造 422 整页回退所需的错误汇总 props。
func AdminUsersFormErrorsProps(formID, locale string, views []primitive.FieldErrorView) *primitive.FormErrorsProps {
	if len(views) == 0 {
		return nil
	}
	return &primitive.FormErrorsProps{
		FormID:    formID,
		ErrorCode: string(core.CodeValidationError),
		Title:     i18n.TFor(locale, "form.errors_title"),
		Fields:    views,
	}
}

// FormatAdminUserTime 将 API 毫秒时间戳格式化为页面 UTC 展示文本与 <time datetime> 值。
// 零值返回空串（不使用零值暗示已知时间 0）。
func FormatAdminUserTime(m core.Millis) (display, datetime string) {
	if m.IsZero() {
		return "", ""
	}
	t := m.Time().UTC()
	return t.Format(adminUsersTimeDisplayLayout), t.Format(time.RFC3339Nano)
}

package page

import (
	"net/url"
	"strconv"
	"strings"

	"github.com/imleafz/containix/internal/authz"
	"github.com/imleafz/containix/internal/authzadmin"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/i18n"
	"github.com/imleafz/containix/internal/ui/layout"
	"github.com/imleafz/containix/internal/ui/primitive"
)

// 团队、角色、环境访问与对象归属共享页面的规范路径（页面不带 locale 前缀）。
const (
	TeamsPath = "/admin/teams"
	RolesPath = "/admin/roles"
)

// TeamsAction 返回团队详情路径（由服务端校验的 UUIDv7 拼接）。
func TeamsAction(id string) string {
	if !core.ValidateUUIDv7(id) {
		return TeamsPath
	}
	return TeamsPath + "/" + id
}

// EnvironmentAccessPath 返回环境访问页路径。
func EnvironmentAccessPath(envID string) string {
	if !core.ValidateUUIDv7(envID) {
		return "/"
	}
	return "/environments/" + envID + "/access"
}

// 页面/片段表单与区域稳定 id（htmx 目标与 422/409/412/428 错误容器共用）。
const (
	TeamsListID         = "teams-list"
	TeamCreateFormID    = "team-create-form"
	TeamEditFormID      = "team-edit-form"
	TeamDeleteFormID    = "team-delete-form"
	TeamMembersID       = "team-members"
	TeamMemberAddFormID = "team-member-add-form"
	TeamRolesID         = "team-roles"
	TeamAPIKeysID       = "team-apikeys"

	RolesListID      = "roles-list"
	RoleCreateFormID = "role-create-form"
	RoleEditFormID   = "role-edit-form"
	RoleDeleteFormID = "role-delete-form"

	EnvAccessContentID  = "env-access-content"
	EnvTagsFormID       = "env-tags-form"
	EnvGrantsID         = "env-grants"
	EnvGrantFormID      = "env-grant-form"
	EnvGrantBatchFormID = "env-grant-batch-form"
	EnvExceptionsID     = "env-exceptions"
	EnvExceptionFormID  = "env-exception-form"

	ObjectAccessCardPrefix = "object-access-"
	AuthzPageErrorsID      = "authz-page-errors"
)

// AuthzPageErrorProps 为非 htmx 整页回退生成页面级错误汇总（根 id=authz-page-errors）。
func AuthzPageErrorProps(locale, errorCode, messageKey string, fields []core.FieldError) *primitive.FormErrorsProps {
	props := AuthzConflictFragment(locale, "authz-page", errorCode, messageKey, fields, AuthzFieldLabels(locale))
	return &props
}

// ObjectAccessCardID 为六类对象访问卡片生成稳定根 id（供 M4 详情页复用）。
func ObjectAccessCardID(kind, objectID string) string {
	return ObjectAccessCardPrefix + strings.ToLower(kind) + "-" + SanitizeID(objectID)
}

func SanitizeID(raw string) string {
	var b strings.Builder
	for _, r := range raw {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// AuthzFormState 表示单个表单的校验/冲突/通知状态（只读视图模型）。
type AuthzFormState struct {
	Errors *primitive.FormErrorsProps
	Notice string
}

// AuthzConflictFragment 返回 409/412/428/403/404 的本地化错误片段；
// 根 id 与触发表单的 hx-status 目标一致，仅包含安全分类文案，不回显内部错误。
func AuthzConflictFragment(locale, formID, errorCode, messageKey string, formErrors []core.FieldError, labels map[string]string) primitive.FormErrorsProps {
	if loc, ok := i18n.NormalizeLocale(locale); ok {
		locale = loc
	} else {
		locale = i18n.DefaultLocale
	}
	title := i18n.TFor(locale, "authz.error.conflict_title")
	message := i18n.TFor(locale, messageKey)
	if messageKey == "" || message == messageKey {
		message = i18n.TFor(locale, "authz.error.generic")
	}
	fields := make([]primitive.FieldErrorView, 0, 1)
	if len(formErrors) > 0 {
		fields = primitive.TranslateFieldErrorsFor(locale, formErrors, labels, formID)
	} else {
		fields = append(fields, primitive.FieldErrorView{Message: message})
	}
	return primitive.FormErrorsProps{
		FormID:    formID,
		ErrorCode: errorCode,
		Title:     title,
		Fields:    fields,
	}
}

// AuthzFieldLabels 提供所有授权页面共享的 422 字段标签目录（与 JSON API 字段集合一致）。
func AuthzFieldLabels(locale string) map[string]string {
	keys := []string{
		"name", "description", "user_id", "role", "role_ids", "permissions", "team_id",
		"subject_type", "subject_id", "permission", "expires_at", "reason", "tags",
		"tag", "action", "grantee_type", "grantee_id", "owner_type", "owner_id",
		"etag", "q", "limit", "offset",
	}
	out := make(map[string]string, len(keys))
	for _, key := range keys {
		out[key] = i18n.TFor(locale, "authz.field."+key)
	}
	return out
}

// ---- 团队页面 ViewModel ----

type TeamRowView struct {
	ID          string
	Name        string
	Description string
	CreatedAt   string
	CreatedText string
	Href        string
}

type TeamMemberView struct {
	UserID         string
	Email          string
	DisplayName    string
	Role           string
	RoleLabel      string
	TeamRoles      string
	TeamRoleIDs    string
	TeamRoleIDList []string
	UpdateHref     string
	RemoveHref     string
}

type TeamsViewModel struct {
	Shell       layout.ShellProps
	Query       string
	Items       []TeamRowView
	Pagination  primitive.PaginationProps
	CanCreate   bool
	CreateState AuthzFormState
	CreateName  string
	CreateDesc  string
	PageErrors  *primitive.FormErrorsProps
}

func BuildTeamsViewModel(in TeamsViewModel) TeamsViewModel {
	if in.Items == nil {
		in.Items = []TeamRowView{}
	}
	return in
}

func TeamRows(items []authzadmin.Team, locale string) []TeamRowView {
	out := make([]TeamRowView, 0, len(items))
	for _, item := range items {
		out = append(out, TeamRowView{
			ID:          item.ID,
			Name:        item.Name,
			Description: item.Description,
			CreatedAt:   formatAuthzMillis(item.CreatedAt),
			CreatedText: formatAuthzDisplay(item.CreatedAt, locale),
			Href:        TeamsAction(item.ID),
		})
	}
	return out
}

func TeamMemberRows(items []authzadmin.TeamMember, locale string) []TeamMemberView {
	out := make([]TeamMemberView, 0, len(items))
	for _, item := range items {
		roleKey := "teams.member.role." + item.Role
		roleLabel := i18n.TFor(locale, roleKey)
		if roleLabel == roleKey {
			roleLabel = item.Role
		}
		names := make([]string, 0, len(item.Roles))
		ids := make([]string, 0, len(item.Roles))
		for _, role := range item.Roles {
			names = append(names, role.Name)
			ids = append(ids, role.ID)
		}
		userID := SanitizeID(item.UserID)
		out = append(out, TeamMemberView{
			UserID:         item.UserID,
			Email:          item.Email,
			DisplayName:    item.DisplayName,
			Role:           item.Role,
			RoleLabel:      roleLabel,
			TeamRoles:      strings.Join(names, ", "),
			TeamRoleIDs:    strings.Join(ids, ","),
			TeamRoleIDList: ids,
			UpdateHref:     "#" + TeamMemberAddFormID + "-" + userID,
			RemoveHref:     "#" + TeamMemberAddFormID + "-" + userID,
		})
	}
	return out
}

type TeamDetailViewModel struct {
	Shell            layout.ShellProps
	Team             authzadmin.Team
	ETag             string
	Members          []TeamMemberView
	Roles            []RoleRowView
	CanEdit          bool
	CanDelete        bool
	CanManageMembers bool
	CanManageAPIKeys bool
	APIKeys          APIKeySectionView
	Notice           string
	EditState        AuthzFormState
	EditName         string
	EditDesc         string
	AddMemberState   AuthzFormState
	MemberErrors     map[string]*primitive.FormErrorsProps
	TeamRoleOptions  []primitive.SelectOption
	AddUserID        string
	AddRole          string
	PageErrors       *primitive.FormErrorsProps
}

// ---- 角色页面 ViewModel ----

type RoleRowView struct {
	ID              string
	Name            string
	Description     string
	TeamID          string
	ScopeLabel      string
	TemplateLabel   string
	Permissions     string
	PermissionsList []string
	ETag            string
	IsBuiltin       bool
	CanEdit         bool
	CanDelete       bool
	EditHref        string
	DeleteFormID    string
}

type CatalogActionView struct {
	Expression    string
	PlatformOnly  bool
	TeamForbidden bool
}

type RolesViewModel struct {
	Shell               layout.ShellProps
	Roles               []RoleRowView
	Catalog             []CatalogActionView
	Pagination          primitive.PaginationProps
	CanManage           bool
	CreateState         AuthzFormState
	RoleErrors          map[string]*primitive.FormErrorsProps
	CreateName          string
	CreateDesc          string
	CreateTeamID        string
	SelectedPermissions []string
	CreateTeamRole      bool
	CreateHint          string
	PageErrors          *primitive.FormErrorsProps
}

func RoleRows(items []authzadmin.Role, locale string) []RoleRowView {
	out := make([]RoleRowView, 0, len(items))
	for _, item := range items {
		scopeKey := "roles.scope.platform"
		teamID := ""
		if item.TeamID != nil {
			scopeKey = "roles.scope.team"
			teamID = *item.TeamID
		}
		tmplKey := "roles.template." + item.TemplateKey
		tmplLabel := ""
		if item.TemplateKey != "" {
			tmplLabel = i18n.TFor(locale, tmplKey)
			if tmplLabel == tmplKey {
				tmplLabel = item.TemplateKey
			}
		}
		out = append(out, RoleRowView{
			ID:              item.ID,
			Name:            item.Name,
			Description:     item.Description,
			TeamID:          teamID,
			ScopeLabel:      i18n.TFor(locale, scopeKey),
			TemplateLabel:   tmplLabel,
			Permissions:     strings.Join(item.Permissions, ", "),
			PermissionsList: item.Permissions,
			ETag:            authzadmin.RoleETag(item),
			IsBuiltin:       item.IsBuiltin,
			EditHref:        "#" + RoleEditFormID,
			DeleteFormID:    RoleDeleteFormID + "-" + SanitizeID(item.ID),
		})
	}
	return out
}

func CatalogActionViews() []CatalogActionView {
	actions := authz.AllActions()
	out := make([]CatalogActionView, 0, len(actions))
	for _, a := range actions {
		out = append(out, CatalogActionView{
			Expression:    a.Expression(),
			PlatformOnly:  a.PlatformOnly,
			TeamForbidden: a.TeamForbidden,
		})
	}
	return out
}

// ---- 环境访问页面 ViewModel ----

type EnvGrantView struct {
	ID          string
	SubjectType string
	SubjectID   string
	Permission  string
	DeleteHref  string
}

type EnvExceptionView struct {
	ID          string
	SubjectType string
	SubjectID   string
	Permission  string
	Reason      string
	ExpiresAt   string
	ExpiresText string
	Status      string
	StatusKey   string
	DeleteHref  string
}

type EnvAccessViewModel struct {
	Shell               layout.ShellProps
	EnvID               string
	Tags                []string
	TagsText            string
	ETag                string
	Grants              []EnvGrantView
	Exceptions          []EnvExceptionView
	CanEditTags         bool
	CanManageGrants     bool
	CanBatchGrants      bool
	CanManageExceptions bool
	NowMillis           int64
	TagsState           AuthzFormState
	GrantState          AuthzFormState
	BatchState          AuthzFormState
	ExceptionState      AuthzFormState
	Notice              string
	BatchSummary        string
	PageErrors          *primitive.FormErrorsProps
}

func EnvGrantRows(items []authzadmin.EnvironmentGrant) []EnvGrantView {
	out := make([]EnvGrantView, 0, len(items))
	for _, item := range items {
		out = append(out, EnvGrantView{
			ID:          item.ID,
			SubjectType: item.SubjectType,
			SubjectID:   item.SubjectID,
			Permission:  item.Permission,
			DeleteHref:  "/environments/" + item.EnvID + "/access/grants/" + item.ID + "/delete",
		})
	}
	return out
}

func EnvExceptionRows(items []authzadmin.EnvironmentGrantException, now int64, locale string) []EnvExceptionView {
	out := make([]EnvExceptionView, 0, len(items))
	for _, item := range items {
		statusKey := "envaccess.exception.active"
		if !item.RevokedAt.IsZero() {
			statusKey = "envaccess.exception.revoked"
		} else if int64(item.ExpiresAt) <= now {
			statusKey = "envaccess.exception.expired"
		}
		out = append(out, EnvExceptionView{
			ID:          item.ID,
			SubjectType: item.SubjectType,
			SubjectID:   item.SubjectID,
			Permission:  item.Permission,
			Reason:      item.Reason,
			ExpiresAt:   formatAuthzMillis(item.ExpiresAt),
			ExpiresText: formatAuthzDisplay(item.ExpiresAt, locale),
			Status:      i18n.TFor(locale, statusKey),
			StatusKey:   statusKey,
			DeleteHref:  "/environments/" + item.EnvID + "/access/exceptions/" + item.ID + "/delete",
		})
	}
	return out
}

// ---- 对象归属/共享卡片 ViewModel（供 M4 详情页复用） ----

type ObjectOwnershipView struct {
	OwnerType string
	OwnerID   string
	ClaimedAt string
	ClaimText string
}

type ObjectShareView struct {
	ID          string
	GranteeType string
	GranteeID   string
	Permission  string
	CreatedText string
	DeleteHref  string
}

type ObjectAccessCardProps struct {
	EnvID     string
	Kind      string
	ObjectID  string
	CSRF      string
	Ownership *ObjectOwnershipView
	Shares    []ObjectShareView
	CanClaim  bool
	CanShare  bool
	Notice    string
	ClaimErr  *primitive.FormErrorsProps
	ShareErr  *primitive.FormErrorsProps
}

func ObjectOwnershipViewFrom(o authzadmin.ObjectOwnership, locale string) *ObjectOwnershipView {
	return &ObjectOwnershipView{
		OwnerType: o.OwnerType,
		OwnerID:   o.OwnerID,
		ClaimedAt: formatAuthzMillis(o.ClaimedAt),
		ClaimText: formatAuthzDisplay(o.ClaimedAt, locale),
	}
}

func ObjectShareViews(items []authzadmin.ObjectShare, locale string) []ObjectShareView {
	out := make([]ObjectShareView, 0, len(items))
	for _, item := range items {
		out = append(out, ObjectShareView{
			ID:          item.ID,
			GranteeType: item.GranteeType,
			GranteeID:   item.GranteeID,
			Permission:  item.Permission,
			CreatedText: formatAuthzDisplay(item.CreatedAt, locale),
			DeleteHref:  "/partials/objects/" + item.ObjectKind + "/" + item.ObjectID + "/shares/" + item.ID + "/delete?env_id=" + item.EnvID,
		})
	}
	return out
}

// ObjectAccessRoutes 返回六类规范对象访问片段/动作路径（供 handler 注册与模板构造）。
func ObjectAccessRoutes(kind, objectID, envID string) (get, claim, shares, shareDelete string) {
	if envID == "" {
		envID = "ENV"
	}
	base := "/partials/objects/" + kind + "/" + objectID
	return base + "/access?env_id=" + envID,
		base + "/claim?env_id=" + envID,
		base + "/shares?env_id=" + envID,
		base + "/shares/{shareId}/delete?env_id=" + envID
}

// ---- 通用格式化与错误文案 ----

func formatAuthzMillis(m core.Millis) string {
	if m.IsZero() {
		return ""
	}
	return m.Time().UTC().Format("2006-01-02T15:04:05.000Z")
}

func formatAuthzDisplay(m core.Millis, locale string) string {
	if m.IsZero() {
		return ""
	}
	return m.Time().UTC().Format("2006-01-02 15:04:05.000 UTC")
}

func FormatAuthzPagination(base string, pagination core.OffsetPagination, limit, offset int) primitive.PaginationProps {
	return FormatAuthzPaginationQuery(base, pagination, limit, offset, nil)
}

// FormatAuthzPaginationQuery 保留筛选参数（team_id、q、limit 等）于分页链接。
func FormatAuthzPaginationQuery(base string, pagination core.OffsetPagination, limit, offset int, query url.Values) primitive.PaginationProps {
	return primitive.PaginationProps{
		Mode:     primitive.PaginationOffset,
		BasePath: base,
		Query:    query,
		Limit:    limit,
		Offset:   offset,
		Total:    int64(pagination.Total),
		HasMore:  pagination.HasMore,
	}
}

func AuthzErrorKey(appErr *core.Error) string {
	if appErr == nil {
		return "authz.error.generic"
	}
	if appErr.Code == core.CodeConflict {
		switch reason := appErr.Data.(type) {
		case core.ReasonData:
			switch reason.Reason {
			case authzadmin.ReasonLastTeamOwner:
				return "authz.error.last_team_owner"
			case authzadmin.ReasonRoleInUse:
				return "authz.error.role_in_use"
			}
		case *core.ReasonData:
			if reason != nil {
				switch reason.Reason {
				case authzadmin.ReasonLastTeamOwner:
					return "authz.error.last_team_owner"
				case authzadmin.ReasonRoleInUse:
					return "authz.error.role_in_use"
				}
			}
		}
	}
	switch appErr.Code {
	case core.CodePreconditionRequired:
		return "authz.error.precondition_required"
	case core.CodePreconditionFailed:
		return "authz.error.precondition_failed"
	case core.CodeVersionConflict:
		return "authz.error.version_conflict"
	case core.CodeNotFound:
		return "authz.error.not_found"
	case core.CodeForbidden:
		return "authz.error.forbidden"
	default:
		return "authz.error.generic"
	}
}

func ParseAuthzPageInt(raw string, fallback int) int {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n < 0 {
		return fallback
	}
	return n
}

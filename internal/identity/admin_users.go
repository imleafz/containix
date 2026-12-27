package identity

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/imleafz/containix/internal/audit"
	"github.com/imleafz/containix/internal/authz"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/store"
)

// 管理后台用户管理（AUTH-04）审计事件名，与 internal/audit #66 闭集逐字一致。
const (
	AuditActionUserCreated        = "user.created"
	AuditActionUserUpdated        = "user.updated"
	AuditActionUserDeleted        = "user.deleted"
	AuditActionUserDisabled       = "user.disabled"
	AuditActionUserEnabled        = "user.enabled"
	AuditActionUserPasswordReset  = "user.password.admin_reset"
	AuditActionUserRoleAssigned   = "user.role.assigned"
	AuditActionUserRoleRevoked    = "user.role.revoked"
	AuditActionAuthorizationDeny  = "authorization.denied"
	adminProtectionAdvisoryLockID = int64(0x434f4e5458495802)
)

// ReasonLastPlatformAdmin 是最后活跃平台管理员保护拒绝的 409 data.reason。
const ReasonLastPlatformAdmin = "last_platform_admin"

// RoleSummary 是平台/团队角色及其权限的安全公开视图（无秘密）。
type RoleSummary struct {
	ID          string   `json:"id"`
	TemplateKey string   `json:"template_key"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	IsBuiltin   bool     `json:"is_builtin"`
	Permissions []string `json:"permissions"`
}

// UserTeam 是用户团队关系与团队角色视图。
type UserTeam struct {
	ID          string        `json:"id"`
	Name        string        `json:"name"`
	Description string        `json:"description"`
	Role        string        `json:"role"`
	Source      string        `json:"source"`
	MemberSince core.Millis   `json:"member_since"`
	Roles       []RoleSummary `json:"roles"`
}

// AdminUser 是管理后台列表条目（非秘密字段 + 平台角色 + TOTP 启用状态）。
type AdminUser struct {
	ID                string        `json:"id"`
	Email             string        `json:"email"`
	DisplayName       string        `json:"display_name"`
	IsActive          bool          `json:"is_active"`
	AvatarKey         *string       `json:"avatar_key"`
	AvatarURL         *string       `json:"avatar_url"`
	LastLoginAt       core.Millis   `json:"last_login_at"`
	PasswordChangedAt core.Millis   `json:"password_changed_at"`
	CreatedAt         core.Millis   `json:"created_at"`
	UpdatedAt         core.Millis   `json:"updated_at"`
	TOTPEnabled       bool          `json:"totp_enabled"`
	Roles             []RoleSummary `json:"roles"`
}

// AdminUserDetail 是管理后台用户详情（含平台角色、TOTP 状态与团队关系）。
type AdminUserDetail struct {
	ID                string        `json:"id"`
	Email             string        `json:"email"`
	DisplayName       string        `json:"display_name"`
	IsActive          bool          `json:"is_active"`
	AvatarKey         *string       `json:"avatar_key"`
	AvatarURL         *string       `json:"avatar_url"`
	LastLoginAt       core.Millis   `json:"last_login_at"`
	PasswordChangedAt core.Millis   `json:"password_changed_at"`
	CreatedAt         core.Millis   `json:"created_at"`
	UpdatedAt         core.Millis   `json:"updated_at"`
	TOTPEnabled       bool          `json:"totp_enabled"`
	Roles             []RoleSummary `json:"roles"`
	Teams             []UserTeam    `json:"teams"`
	etag              string
}

// ETag 返回基于当前持久化用户行的强 ETag（含双引号）。
func (d AdminUserDetail) ETag() string { return d.etag }

// AdminUserListData 是 GET /api/v1/users 的 data。
type AdminUserListData struct {
	Items      []AdminUser           `json:"items"`
	Pagination core.OffsetPagination `json:"pagination"`
}

// UserTeamsData 是 GET /api/v1/users/{id}/teams 的 data。
type UserTeamsData struct {
	Items []UserTeam `json:"items"`
}

// CreateUserInput 是 POST /api/v1/users 的输入。
type CreateUserInput struct {
	Email       string
	Password    string
	DisplayName string
	RoleIDs     []string
}

// UpdateUserInput 是 PATCH /api/v1/users/{id} 的输入；nil 表示字段未提供。
type UpdateUserInput struct {
	Email       *string
	DisplayName *string
	IfMatch     *string
}

// UserListQuery 是经校验的用户列表查询条件。
type UserListQuery struct {
	Limit  int
	Offset int
	Sort   []core.SortTerm
	Status []string
	RoleID string
	Q      string
}

var userListAllowedParams = map[string]bool{
	"limit": true, "offset": true, "sort": true,
	"status": true, "role_id": true, "q": true,
}

var userSortColumns = map[string]string{
	"email":         "u.email",
	"display_name":  "u.display_name",
	"created_at":    "u.created_at",
	"updated_at":    "u.updated_at",
	"last_login_at": "COALESCE(u.last_login_at, 0)",
}

var userSortAllowed = map[string]bool{
	"email": true, "display_name": true, "created_at": true,
	"updated_at": true, "last_login_at": true,
}

// ParseUserListQuery 严格解析 GET /api/v1/users 查询参数（未知参数 422 unknown_parameter）。
func ParseUserListQuery(values url.Values) (UserListQuery, []core.FieldError) {
	var fields []core.FieldError
	unknown := make([]string, 0)
	for key := range values {
		if !userListAllowedParams[key] {
			unknown = append(unknown, key)
		}
	}
	sort.Strings(unknown)
	for _, key := range unknown {
		fields = append(fields, core.FieldError{
			Field: key, Code: core.FieldUnknownParameter, Message: "unknown query parameter",
		})
	}
	single := func(key string) (string, bool) {
		vals, ok := values[key]
		if !ok {
			return "", true
		}
		if len(vals) != 1 {
			fields = append(fields, core.FieldError{
				Field: key, Code: core.FieldInvalidFormat, Message: "must be a single value",
			})
			return "", false
		}
		return vals[0], true
	}
	limitRaw, okLimit := single("limit")
	offsetRaw, okOffset := single("offset")
	sortRaw, okSort := single("sort")
	statusRaw, okStatus := single("status")
	roleRaw, okRole := single("role_id")
	qRaw, okQ := single("q")
	_, hasStatus := values["status"]
	_, hasRole := values["role_id"]
	_, hasQ := values["q"]

	q := UserListQuery{Limit: core.DefaultLimit, Offset: 0}
	if okLimit && okOffset {
		page, pageErrs := core.ParseOffsetPage(limitRaw, offsetRaw)
		fields = append(fields, pageErrs...)
		q.Limit = page.Limit
		q.Offset = page.Offset
	}
	if okSort {
		if strings.TrimSpace(sortRaw) == "" {
			sortRaw = "-created_at"
		}
		terms, sortErrs := core.ParseSort(sortRaw, userSortAllowed)
		fields = append(fields, sortErrs...)
		if len(sortErrs) == 0 {
			q.Sort = terms
		}
	} else {
		q.Sort = []core.SortTerm{{Field: "created_at", Descending: true}, {Field: "id"}}
	}
	if okStatus && hasStatus && statusRaw != "" {
		parts := strings.Split(statusRaw, ",")
		if len(parts) > 2 {
			fields = append(fields, core.FieldError{Field: "status", Code: core.FieldTooLong, Message: "at most 2 values"})
		} else {
			seen := make(map[string]bool, len(parts))
			valid := true
			for _, part := range parts {
				if part != "active" && part != "disabled" {
					fields = append(fields, core.FieldError{
						Field: "status", Code: core.FieldUnsupportedValue, Message: "must be active or disabled",
					})
					valid = false
					break
				}
				if seen[part] {
					fields = append(fields, core.FieldError{
						Field: "status", Code: core.FieldDuplicate, Message: "duplicate value",
					})
					valid = false
					break
				}
				seen[part] = true
			}
			if valid {
				q.Status = append([]string(nil), parts...)
			}
		}
	} else if okStatus && hasStatus && statusRaw == "" {
		fields = append(fields, core.FieldError{Field: "status", Code: core.FieldInvalidFormat, Message: "must not be empty"})
	}
	if okRole && hasRole && roleRaw != "" {
		if !core.ValidateUUIDv7(roleRaw) {
			fields = append(fields, core.FieldError{Field: "role_id", Code: core.FieldInvalidFormat, Message: "must be a UUIDv7"})
		} else {
			q.RoleID = roleRaw
		}
	} else if okRole && hasRole && roleRaw == "" {
		fields = append(fields, core.FieldError{Field: "role_id", Code: core.FieldInvalidFormat, Message: "must not be empty"})
	}
	if okQ && hasQ && qRaw != "" {
		parsed, qErrs := core.ParseSearchText(qRaw)
		fields = append(fields, qErrs...)
		if len(qErrs) == 0 {
			q.Q = parsed
		}
	} else if okQ && hasQ && qRaw == "" {
		fields = append(fields, core.FieldError{Field: "q", Code: core.FieldTooShort, Message: "must not be empty"})
	}
	if len(fields) > 0 {
		return UserListQuery{}, core.NormalizeFieldErrors(fields)
	}
	return q, nil
}

type adminAuditRecord struct {
	action     string
	outcome    string
	actorID    string
	resourceID string
	details    map[string]any
}

func (s *Service) emitAdminAudit(ctx context.Context, rec adminAuditRecord) error {
	details := rec.details
	if details != nil {
		copied := make(map[string]any, len(details))
		for k, v := range details {
			copied[k] = v
		}
		details = copied
	}
	return s.recordAudit(ctx, AuditEvent{
		Action: rec.action, Outcome: rec.outcome, ActorType: "user", ActorID: rec.actorID,
		ResourceType: "user", ResourceID: rec.resourceID, Details: details,
	})
}

func (s *Service) adminAuditEntry(ctx context.Context, rec adminAuditRecord) audit.Entry {
	entry := audit.Entry{
		Action: rec.action, Outcome: rec.outcome, ActorType: audit.ActorUser,
		ResourceType: string(audit.ResourceUser), ResourceID: rec.resourceID,
		Details: rec.details, RequestID: httpx.RequestID(ctx),
	}
	if rec.actorID != "" {
		actor := rec.actorID
		entry.ActorID = &actor
	}
	return entry
}

// appendAdminAuditTx 在业务事务内追加审计（配置了 audit.Writer 时 fail-closed）。
func (s *Service) appendAdminAuditTx(ctx context.Context, tx store.Tx, rec adminAuditRecord) *core.Error {
	if s.auditWriter == nil {
		return nil
	}
	if _, err := s.auditWriter.AppendTx(ctx, tx, s.adminAuditEntry(ctx, rec)); err != nil {
		return errServiceUnavailable(err)
	}
	return nil
}

// commitAdminTx 提交事务；若配置了 audit.Writer 且本事务写入审计，经 Writer.Commit 计数。
func (s *Service) commitAdminTx(ctx context.Context, tx store.Tx, audited bool) error {
	if s.auditWriter != nil && audited {
		return s.auditWriter.Commit(ctx, tx)
	}
	return tx.Commit(ctx)
}

// denyAdmin 对服务层策略拒绝（permission_denied/privilege_escalation/
// invalid_role_definition/last_platform_admin）写 #66 闭集 authorization.denied 并返回原错误；
// 普通 404/重复 409/412/422 校验错误不调用本函数。
// 调用方必须保证此时不在打开的数据库事务内（SQLite 单连接下避免重入死锁）。
func (s *Service) denyAdmin(ctx context.Context, actorID, targetID string, appErr *core.Error, reason string) *core.Error {
	if appErr == nil {
		appErr = core.New(core.CodeForbidden)
	}
	rec := adminAuditRecord{
		action: AuditActionAuthorizationDeny, outcome: audit.OutcomeDenied,
		actorID: actorID, resourceID: targetID, details: map[string]any{"reason": reason},
	}
	if err := s.emitAdminAudit(ctx, rec); err != nil {
		return errServiceUnavailable(err)
	}
	if s.auditWriter != nil {
		if _, err := s.auditWriter.Record(ctx, s.adminAuditEntry(ctx, rec)); err != nil {
			return errServiceUnavailable(err)
		}
	}
	return appErr
}

func lastPlatformAdminConflict() *core.Error {
	return core.New(core.CodeConflict, core.WithData(core.ReasonData{Reason: ReasonLastPlatformAdmin}))
}

func adminRoleValidationError(field, message string) *core.Error {
	return core.ValidationError(core.FieldError{
		Field: field, Code: core.FieldNotAllowed, Message: message,
	})
}

func hasPlatformPermission(perms []string, permission string) bool {
	for _, p := range perms {
		if p == authz.Wildcard || p == permission {
			return true
		}
	}
	return false
}

// validatePlatformRoleDefinition 校验可分配平台角色的定义完整性（fail-closed）：
//   - 内置角色（is_builtin=1）必须是平台通道内置模板且权限集合与模板精确一致；
//   - 自定义平台角色（is_builtin=0）不得复用内置模板键，且权限集合须通过静态
//     目录校验（拒绝 `*`、未知表达式、重复/非法结构）。
func validatePlatformRoleDefinition(role RoleSummary) error {
	key := authz.TemplateKey(role.TemplateKey)
	if role.IsBuiltin {
		tpl, ok := authz.LookupTemplate(key)
		if !ok {
			return fmt.Errorf("identity: unknown builtin role template %q", role.TemplateKey)
		}
		if tpl.Channel != authz.ChannelPlatform {
			return fmt.Errorf("identity: builtin template %q is not a platform role", role.TemplateKey)
		}
		if err := authz.ValidateBuiltinTemplatePermissions(key, role.Permissions); err != nil {
			return fmt.Errorf("identity: builtin role %q permissions invalid: %w", role.TemplateKey, err)
		}
		return nil
	}
	if authz.IsBuiltinTemplate(key) {
		return fmt.Errorf("identity: custom role %q must not reuse builtin template key %q", role.ID, role.TemplateKey)
	}
	if _, err := authz.ValidatePlatformRolePermissions(role.Permissions); err != nil {
		return fmt.Errorf("identity: custom role %q permissions invalid: %w", role.ID, err)
	}
	return nil
}

// actorPlatformState 读取操作者的平台通道有效权限（仅未删除/活跃用户，平台角色）。
// 返回 found=false 表示操作者不存在、已停用或已软删除。任何操作者角色的定义损坏/
// 非法（未知模板、内置模板权限被篡改、自定义角色含 `*`/未知表达式等）均 fail-closed
// 视为无权限。
func (s *Service) actorPlatformState(ctx context.Context, q querier, actorID string) ([]string, bool, error) {
	if actorID == "" {
		return nil, false, nil
	}
	var active int64
	var deletedAt core.Millis
	err := q.QueryRow(ctx, "SELECT is_active, deleted_at FROM users WHERE id = ?", actorID).Scan(&active, &deletedAt)
	if errors.Is(err, store.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if active != 1 || !deletedAt.IsZero() {
		return nil, false, nil
	}
	roles, err := s.loadRoleSummaries(ctx, q, actorID, nil)
	if err != nil {
		return nil, false, err
	}
	permSet := make(map[string]bool, 8)
	for _, role := range roles {
		if err := validatePlatformRoleDefinition(role); err != nil {
			// 损坏/非法角色定义 fail-closed：不授予任何权限。
			return nil, true, nil
		}
		for _, perm := range role.Permissions {
			permSet[perm] = true
		}
	}
	perms := make([]string, 0, len(permSet))
	for perm := range permSet {
		perms = append(perms, perm)
	}
	sort.Strings(perms)
	return perms, true, nil
}

func (s *Service) requireActorPermission(ctx context.Context, q querier, actorID, permission string) ([]string, *core.Error) {
	perms, active, err := s.actorPlatformState(ctx, q, actorID)
	if err != nil {
		return nil, errInternal(err)
	}
	if !active || !hasPlatformPermission(perms, permission) {
		return nil, core.New(core.CodeForbidden)
	}
	return perms, nil
}

// lockAdminProtectionTx 串行化可能改变活跃平台管理员数量的写事务：
// PostgreSQL 事务级 advisory lock；SQLite 由 BEGIN IMMEDIATE 单写者串行化。
func (s *Service) lockAdminProtectionTx(ctx context.Context, tx store.Tx) error {
	if s.db.Dialect() != store.DialectPostgres {
		return nil
	}
	_, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(?)", adminProtectionAdvisoryLockID)
	return err
}

func (s *Service) lockActiveUserTx(ctx context.Context, tx store.Tx, userID string) (userRecord, error) {
	suffix := ""
	if s.db.Dialect() == store.DialectPostgres {
		suffix = " FOR UPDATE"
	}
	row := tx.QueryRow(ctx, "SELECT "+userSelectColumns+" FROM users WHERE id = ? AND deleted_at IS NULL"+suffix, userID)
	return scanUserRecord(row)
}

func (s *Service) activePlatformAdminCount(ctx context.Context, q querier) (int64, error) {
	var n int64
	err := q.QueryRow(ctx, `SELECT COUNT(DISTINCT u.id)
		FROM users u
		JOIN user_roles ur ON ur.user_id = u.id
		JOIN roles r ON r.id = ur.role_id AND r.team_id IS NULL AND r.template_key = ?
		WHERE u.deleted_at IS NULL AND u.is_active = 1`, roleTemplatePlatformAdmin).Scan(&n)
	return n, err
}

func (s *Service) userHasPlatformAdminRole(ctx context.Context, q querier, userID string) (bool, error) {
	var n int64
	err := q.QueryRow(ctx, `SELECT COUNT(*)
		FROM user_roles ur
		JOIN roles r ON r.id = ur.role_id AND r.team_id IS NULL AND r.template_key = ?
		WHERE ur.user_id = ?`, roleTemplatePlatformAdmin, userID).Scan(&n)
	return n > 0, err
}

func (s *Service) loadRolePermissions(ctx context.Context, q querier, roleID string) ([]string, error) {
	rows, err := q.Query(ctx, "SELECT permission FROM role_permissions WHERE role_id = ? ORDER BY permission", roleID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	perms := make([]string, 0, 4)
	for rows.Next() {
		var perm string
		if err := rows.Scan(&perm); err != nil {
			return nil, err
		}
		perms = append(perms, perm)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return perms, nil
}

// findPlatformRole 查找平台作用域角色（team_id IS NULL）。found=false 表示角色不存在；
// teamScoped=true 表示角色存在但属于团队（不可用于平台角色分配）。
func (s *Service) findPlatformRole(ctx context.Context, q querier, roleID string) (role RoleSummary, found, teamScoped bool, err error) {
	var (
		teamID  sql.NullString
		builtin int64
	)
	err = q.QueryRow(ctx,
		"SELECT id, team_id, template_key, name, description, is_builtin FROM roles WHERE id = ?", roleID).
		Scan(&role.ID, &teamID, &role.TemplateKey, &role.Name, &role.Description, &builtin)
	if errors.Is(err, store.ErrNoRows) {
		return RoleSummary{}, false, false, nil
	}
	if err != nil {
		return RoleSummary{}, false, false, err
	}
	if teamID.Valid && teamID.String != "" {
		return RoleSummary{}, true, true, nil
	}
	role.IsBuiltin = builtin == 1
	perms, err := s.loadRolePermissions(ctx, q, role.ID)
	if err != nil {
		return RoleSummary{}, false, false, err
	}
	role.Permissions = perms
	return role, true, false, nil
}

func (s *Service) loadRoleSummaries(ctx context.Context, q querier, userID string, teamID *string) ([]RoleSummary, error) {
	var (
		rows store.Rows
		err  error
	)
	if teamID == nil {
		rows, err = q.Query(ctx, `SELECT r.id, r.template_key, r.name, r.description, r.is_builtin
			FROM user_roles ur JOIN roles r ON r.id = ur.role_id
			WHERE ur.user_id = ? AND r.team_id IS NULL
			ORDER BY r.template_key, r.id`, userID)
	} else {
		rows, err = q.Query(ctx, `SELECT r.id, r.template_key, r.name, r.description, r.is_builtin
			FROM user_roles ur JOIN roles r ON r.id = ur.role_id
			WHERE ur.user_id = ? AND r.team_id = ?
			ORDER BY r.template_key, r.id`, userID, *teamID)
	}
	if err != nil {
		return nil, err
	}
	type roleRow struct {
		summary RoleSummary
		builtin int64
	}
	var list []roleRow
	for rows.Next() {
		var rr roleRow
		if err := rows.Scan(&rr.summary.ID, &rr.summary.TemplateKey, &rr.summary.Name, &rr.summary.Description, &rr.builtin); err != nil {
			_ = rows.Close()
			return nil, err
		}
		rr.summary.IsBuiltin = rr.builtin == 1
		list = append(list, rr)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	out := make([]RoleSummary, 0, len(list))
	for _, rr := range list {
		perms, err := s.loadRolePermissions(ctx, q, rr.summary.ID)
		if err != nil {
			return nil, err
		}
		rr.summary.Permissions = perms
		out = append(out, rr.summary)
	}
	return out, nil
}

func (s *Service) loadTOTPEnabled(ctx context.Context, q querier, userID string) (bool, error) {
	var enabled int64
	err := q.QueryRow(ctx, "SELECT enabled FROM user_totp WHERE user_id = ?", userID).Scan(&enabled)
	if errors.Is(err, store.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return enabled == 1, nil
}

func (s *Service) loadUserTeams(ctx context.Context, q querier, userID string) ([]UserTeam, error) {
	rows, err := q.Query(ctx, `SELECT t.id, t.name, t.description, tm.role, tm.source, tm.created_at
		FROM team_members tm JOIN teams t ON t.id = tm.team_id
		WHERE tm.user_id = ? AND t.deleted_at IS NULL
		ORDER BY t.name, t.id`, userID)
	if err != nil {
		return nil, err
	}
	type teamRow struct {
		team UserTeam
	}
	var list []teamRow
	for rows.Next() {
		var tr teamRow
		if err := rows.Scan(&tr.team.ID, &tr.team.Name, &tr.team.Description, &tr.team.Role, &tr.team.Source, &tr.team.MemberSince); err != nil {
			_ = rows.Close()
			return nil, err
		}
		list = append(list, tr)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	out := make([]UserTeam, 0, len(list))
	for _, tr := range list {
		teamID := tr.team.ID
		roles, err := s.loadRoleSummaries(ctx, q, userID, &teamID)
		if err != nil {
			return nil, err
		}
		tr.team.Roles = roles
		out = append(out, tr.team)
	}
	return out, nil
}

func adminUserBaseFromRecord(rec userRecord, roles []RoleSummary, totpEnabled bool) AdminUser {
	public := rec.public()
	return AdminUser{
		ID: public.ID, Email: public.Email, DisplayName: public.DisplayName,
		IsActive: public.IsActive, AvatarKey: public.AvatarKey, AvatarURL: public.AvatarURL,
		LastLoginAt: public.LastLoginAt, PasswordChangedAt: public.PasswordChangedAt,
		CreatedAt: public.CreatedAt, UpdatedAt: public.UpdatedAt,
		TOTPEnabled: totpEnabled, Roles: roles,
	}
}

func (s *Service) loadAdminUser(ctx context.Context, q querier, rec userRecord) (AdminUser, error) {
	roles, err := s.loadRoleSummaries(ctx, q, rec.ID, nil)
	if err != nil {
		return AdminUser{}, err
	}
	totpEnabled, err := s.loadTOTPEnabled(ctx, q, rec.ID)
	if err != nil {
		return AdminUser{}, err
	}
	return adminUserBaseFromRecord(rec, roles, totpEnabled), nil
}

// detailETag 计算详情 ETag：覆盖 users 行持久化状态、TOTP 启用状态、平台角色与
// 团队关系/团队角色，任一详情可见状态变化都会改变 ETag（同状态同值）。
func detailETag(rec userRecord, roles []RoleSummary, teams []UserTeam, totpEnabled bool) string {
	h := sha256.New()
	writeString := func(s string) {
		var lenBuf [8]byte
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(s)))
		_, _ = h.Write(lenBuf[:])
		_, _ = h.Write([]byte(s))
	}
	writeBool := func(v bool) {
		if v {
			writeString("1")
		} else {
			writeString("0")
		}
	}
	writeRoles := func(tag string, list []RoleSummary) {
		for _, role := range list {
			writeString(tag)
			writeString(role.ID)
			writeString(role.TemplateKey)
			writeString(role.Name)
			writeString(role.Description)
			writeBool(role.IsBuiltin)
			for _, perm := range role.Permissions {
				writeString("permission")
				writeString(perm)
			}
		}
	}
	writeString("containix-admin-user-detail-etag-v1")
	writeString(rec.etag())
	writeBool(totpEnabled)
	writeRoles("role", roles)
	for _, team := range teams {
		writeString("team")
		writeString(team.ID)
		writeString(team.Name)
		writeString(team.Description)
		writeString(team.Role)
		writeString(team.Source)
		writeString(strconv.FormatInt(int64(team.MemberSince), 10))
		writeRoles("team_role", team.Roles)
	}
	return `"` + hex.EncodeToString(h.Sum(nil)) + `"`
}

func (s *Service) loadAdminUserDetail(ctx context.Context, q querier, rec userRecord) (AdminUserDetail, error) {
	base, err := s.loadAdminUser(ctx, q, rec)
	if err != nil {
		return AdminUserDetail{}, err
	}
	teams, err := s.loadUserTeams(ctx, q, rec.ID)
	if err != nil {
		return AdminUserDetail{}, err
	}
	return AdminUserDetail{
		ID: base.ID, Email: base.Email, DisplayName: base.DisplayName,
		IsActive: base.IsActive, AvatarKey: base.AvatarKey, AvatarURL: base.AvatarURL,
		LastLoginAt: base.LastLoginAt, PasswordChangedAt: base.PasswordChangedAt,
		CreatedAt: base.CreatedAt, UpdatedAt: base.UpdatedAt,
		TOTPEnabled: base.TOTPEnabled, Roles: base.Roles, Teams: teams,
		etag: detailETag(rec, base.Roles, teams, base.TOTPEnabled),
	}, nil
}

func escapeLikePattern(raw string) string {
	var b strings.Builder
	b.Grow(len(raw) + 8)
	for _, r := range raw {
		switch r {
		case '\\', '%', '_':
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

const adminUserSelectColumns = `u.id, u.email, u.display_name, u.password_hash, u.session_generation, u.is_active,
	u.avatar_key, u.last_login_at, u.password_changed_at, u.created_at, u.updated_at, u.deleted_at`

// ListUsers 返回用户分页列表（排除软删除）；要求操作者具备 user:list（或 *）。
func (s *Service) ListUsers(ctx context.Context, actorID string, q UserListQuery) (AdminUserListData, *core.Error) {
	if _, appErr := s.requireActorPermission(ctx, s.db, actorID, "user:list"); appErr != nil {
		return AdminUserListData{}, s.denyAdmin(ctx, actorID, "", appErr, "permission_denied")
	}
	if q.Limit < core.MinLimit || q.Limit > core.MaxLimit || q.Offset < 0 || q.Offset > core.MaxOffsetPlusLimit-q.Limit {
		return AdminUserListData{}, core.ValidationError(core.FieldError{
			Field: "limit", Code: core.FieldOutOfRange, Message: "invalid pagination range",
		})
	}
	for _, term := range q.Sort {
		if term.Field != "id" && !userSortAllowed[term.Field] {
			return AdminUserListData{}, core.ValidationError(core.FieldError{
				Field: "sort", Code: core.FieldNotAllowed, Message: "sort field not allowed",
			})
		}
	}

	where := "u.deleted_at IS NULL"
	args := make([]any, 0, 6)
	if len(q.Status) > 0 {
		placeholders := make([]string, 0, len(q.Status))
		for _, status := range q.Status {
			switch status {
			case "active":
				placeholders = append(placeholders, "?")
				args = append(args, 1)
			case "disabled":
				placeholders = append(placeholders, "?")
				args = append(args, 0)
			default:
				return AdminUserListData{}, core.ValidationError(core.FieldError{
					Field: "status", Code: core.FieldUnsupportedValue, Message: "must be active or disabled",
				})
			}
		}
		where += " AND u.is_active IN (" + strings.Join(placeholders, ", ") + ")"
	}
	if q.RoleID != "" {
		if !core.ValidateUUIDv7(q.RoleID) {
			return AdminUserListData{}, core.ValidationError(core.FieldError{
				Field: "role_id", Code: core.FieldInvalidFormat, Message: "must be a UUIDv7",
			})
		}
		where += " AND EXISTS (SELECT 1 FROM user_roles ur WHERE ur.user_id = u.id AND ur.role_id = ?)"
		args = append(args, q.RoleID)
	}
	if q.Q != "" {
		if utf8.RuneCountInString(q.Q) > core.MaxSearchLength {
			return AdminUserListData{}, core.ValidationError(core.FieldError{
				Field: "q", Code: core.FieldTooLong, Message: "must contain at most 200 characters",
			})
		}
		pattern := "%" + escapeLikePattern(strings.ToLower(q.Q)) + "%"
		where += ` AND (LOWER(u.email) LIKE ? ESCAPE '\' OR LOWER(u.display_name) LIKE ? ESCAPE '\')`
		args = append(args, pattern, pattern)
	}

	var total int64
	if err := s.db.QueryRow(ctx, "SELECT COUNT(*) FROM users u WHERE "+where, args...).Scan(&total); err != nil {
		return AdminUserListData{}, errInternal(err)
	}

	sortTerms := q.Sort
	if len(sortTerms) == 0 {
		sortTerms = []core.SortTerm{{Field: "created_at", Descending: true}, {Field: "id"}}
	}
	hasID := false
	for _, term := range sortTerms {
		if term.Field == "id" {
			hasID = true
			if term.Descending {
				return AdminUserListData{}, core.ValidationError(core.FieldError{
					Field: "sort", Code: core.FieldNotAllowed, Message: "-id is not allowed",
				})
			}
		}
	}
	if !hasID {
		sortTerms = append(append([]core.SortTerm(nil), sortTerms...), core.SortTerm{Field: "id"})
	}
	orderParts := make([]string, 0, len(sortTerms))
	for _, term := range sortTerms {
		if term.Field == "id" {
			if term.Descending {
				orderParts = append(orderParts, "u.id DESC")
			} else {
				orderParts = append(orderParts, "u.id ASC")
			}
			continue
		}
		col, ok := userSortColumns[term.Field]
		if !ok {
			return AdminUserListData{}, core.ValidationError(core.FieldError{
				Field: "sort", Code: core.FieldNotAllowed, Message: "sort field not allowed",
			})
		}
		if term.Descending {
			orderParts = append(orderParts, col+" DESC")
		} else {
			orderParts = append(orderParts, col+" ASC")
		}
	}
	pageArgs := append(append([]any(nil), args...), q.Limit, q.Offset)
	pageQuery := fmt.Sprintf("SELECT %s FROM users u WHERE %s ORDER BY %s LIMIT ? OFFSET ?",
		adminUserSelectColumns, where, strings.Join(orderParts, ", "))
	rows, err := s.db.Query(ctx, pageQuery, pageArgs...)
	if err != nil {
		return AdminUserListData{}, errInternal(err)
	}
	records := make([]userRecord, 0, q.Limit)
	for rows.Next() {
		rec, err := scanUserRecord(rows)
		if err != nil {
			_ = rows.Close()
			return AdminUserListData{}, errInternal(err)
		}
		records = append(records, rec)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return AdminUserListData{}, errInternal(err)
	}
	if err := rows.Close(); err != nil {
		return AdminUserListData{}, errInternal(err)
	}

	items := make([]AdminUser, 0, len(records))
	for _, rec := range records {
		item, err := s.loadAdminUser(ctx, s.db, rec)
		if err != nil {
			return AdminUserListData{}, errInternal(err)
		}
		items = append(items, item)
	}
	return AdminUserListData{
		Items: items,
		Pagination: core.NewOffsetPagination(
			core.OffsetPageRequest{Limit: q.Limit, Offset: q.Offset}, int(total), len(items)),
	}, nil
}

// GetUser 返回用户详情（角色、TOTP 状态、团队关系，不含任何秘密）。
func (s *Service) GetUser(ctx context.Context, actorID, targetID string) (AdminUserDetail, *core.Error) {
	if _, appErr := s.requireActorPermission(ctx, s.db, actorID, "user:read"); appErr != nil {
		return AdminUserDetail{}, s.denyAdmin(ctx, actorID, targetID, appErr, "permission_denied")
	}
	rec, err := s.findUserByIDWith(ctx, s.db, targetID)
	if errors.Is(err, store.ErrNoRows) || (err == nil && !rec.DeletedAt.IsZero()) {
		return AdminUserDetail{}, core.New(core.CodeNotFound)
	}
	if err != nil {
		return AdminUserDetail{}, errInternal(err)
	}
	detail, err := s.loadAdminUserDetail(ctx, s.db, rec)
	if err != nil {
		return AdminUserDetail{}, errInternal(err)
	}
	return detail, nil
}

// CreateUser 创建本地用户（邮箱归一化唯一、口令策略、可选平台角色、防提权）。
func (s *Service) CreateUser(ctx context.Context, actorID string, in CreateUserInput) (AdminUserDetail, *core.Error) {
	if _, appErr := s.requireActorPermission(ctx, s.db, actorID, "user:create"); appErr != nil {
		return AdminUserDetail{}, s.denyAdmin(ctx, actorID, "", appErr, "permission_denied")
	}
	fields := make([]core.FieldError, 0, 4)
	email, ok := NormalizeEmail(in.Email)
	if !ok {
		fields = append(fields, core.FieldError{
			Field: "email", Code: core.FieldInvalidFormat, Message: "must be a valid email address",
		})
	}
	fields = append(fields, passwordPolicyFields(in.Password)...)
	displayName, nameFields := validateDisplayName(in.DisplayName)
	fields = append(fields, nameFields...)
	roleIDs := make([]string, 0, len(in.RoleIDs))
	seenRoles := make(map[string]bool, len(in.RoleIDs))
	for _, roleID := range in.RoleIDs {
		if !core.ValidateUUIDv7(roleID) {
			fields = append(fields, core.FieldError{
				Field: "role_ids", Code: core.FieldInvalidFormat, Message: "role_ids must contain UUIDv7 values",
			})
			continue
		}
		if seenRoles[roleID] {
			fields = append(fields, core.FieldError{
				Field: "role_ids", Code: core.FieldDuplicate, Message: "duplicate role id",
			})
			continue
		}
		seenRoles[roleID] = true
		roleIDs = append(roleIDs, roleID)
	}
	if len(fields) > 0 {
		return AdminUserDetail{}, core.ValidationError(fields...)
	}

	passwordHash, appErr := s.hashPassword(ctx, in.Password)
	if appErr != nil {
		return AdminUserDetail{}, appErr
	}

	tx, err := s.db.Begin(ctx, nil)
	if err != nil {
		return AdminUserDetail{}, errInternal(err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(ctx)
		}
	}()
	if err := s.lockAdminProtectionTx(ctx, tx); err != nil {
		return AdminUserDetail{}, errInternal(err)
	}
	actorPerms, appErr := s.requireActorPermission(ctx, tx, actorID, "user:create")
	if appErr != nil {
		_ = tx.Rollback(ctx)
		return AdminUserDetail{}, s.denyAdmin(ctx, actorID, "", appErr, "permission_denied")
	}
	resolvedRoles := make([]RoleSummary, 0, len(roleIDs))
	for _, roleID := range roleIDs {
		role, found, teamScoped, err := s.findPlatformRole(ctx, tx, roleID)
		if err != nil {
			return AdminUserDetail{}, errInternal(err)
		}
		if !found {
			return AdminUserDetail{}, core.New(core.CodeNotFound)
		}
		if teamScoped {
			return AdminUserDetail{}, adminRoleValidationError("role_ids", "role is not assignable to a user platform role")
		}
		if err := validatePlatformRoleDefinition(role); err != nil {
			_ = tx.Rollback(ctx)
			return AdminUserDetail{}, s.denyAdmin(ctx, actorID, "",
				adminRoleValidationError("role_ids", "role definition is invalid"), "invalid_role_definition")
		}
		if err := authz.ValidateRoleAssignment(actorPerms, role.Permissions); err != nil {
			_ = tx.Rollback(ctx)
			return AdminUserDetail{}, s.denyAdmin(ctx, actorID, "", core.New(core.CodeForbidden), "privilege_escalation")
		}
		resolvedRoles = append(resolvedRoles, role)
	}

	uid, err := core.NewUUIDv7()
	if err != nil {
		return AdminUserDetail{}, errInternal(err)
	}
	userID := uid.String()
	nowMS, err := s.currentMillis(ctx, tx)
	if err != nil {
		return AdminUserDetail{}, errInternal(err)
	}
	if _, err := tx.Exec(ctx,
		`INSERT INTO users (id, email, display_name, password_hash, session_generation, is_active, avatar_key, last_login_at, password_changed_at, created_at, updated_at, deleted_at)
			VALUES (?, ?, ?, ?, 1, 1, NULL, NULL, ?, ?, ?, NULL)`,
		userID, email, displayName, passwordHash, nowMS, nowMS, nowMS); err != nil {
		if errors.Is(err, store.ErrUniqueViolation) {
			return AdminUserDetail{}, core.New(core.CodeConflict)
		}
		return AdminUserDetail{}, errInternal(err)
	}
	assignedRoleIDs := make([]string, 0, len(resolvedRoles))
	for _, role := range resolvedRoles {
		if _, err := tx.Exec(ctx,
			"INSERT INTO user_roles (user_id, role_id, assigned_by, created_at) VALUES (?, ?, ?, ?)",
			userID, role.ID, actorID, nowMS); err != nil {
			if errors.Is(err, store.ErrUniqueViolation) {
				return AdminUserDetail{}, core.New(core.CodeConflict)
			}
			return AdminUserDetail{}, errInternal(err)
		}
		assignedRoleIDs = append(assignedRoleIDs, role.ID)
	}
	rec := userRecord{
		ID: userID, Email: email, DisplayName: displayName, PasswordHash: passwordHash,
		SessionGeneration: 1, IsActive: true, PasswordChangedAt: core.Millis(nowMS),
		CreatedAt: core.Millis(nowMS), UpdatedAt: core.Millis(nowMS),
	}
	detail, err := s.loadAdminUserDetail(ctx, tx, rec)
	if err != nil {
		return AdminUserDetail{}, errInternal(err)
	}
	auditRec := adminAuditRecord{
		action: AuditActionUserCreated, outcome: audit.OutcomeSuccess,
		actorID: actorID, resourceID: userID,
		details: map[string]any{"role_ids": assignedRoleIDs},
	}
	if appErr := s.appendAdminAuditTx(ctx, tx, auditRec); appErr != nil {
		return AdminUserDetail{}, appErr
	}
	if err := s.commitAdminTx(ctx, tx, s.auditWriter != nil); err != nil {
		if errors.Is(err, store.ErrUniqueViolation) {
			return AdminUserDetail{}, core.New(core.CodeConflict)
		}
		return AdminUserDetail{}, errInternal(err)
	}
	committed = true
	if err := s.emitAdminAudit(ctx, auditRec); err != nil {
		return AdminUserDetail{}, errServiceUnavailable(err)
	}
	return detail, nil
}

// UpdateUser 部分更新用户显示名/邮箱（唯一冲突 409，可选 If-Match 强 ETag）。
func (s *Service) UpdateUser(ctx context.Context, actorID, targetID string, in UpdateUserInput) (AdminUserDetail, *core.Error) {
	if _, appErr := s.requireActorPermission(ctx, s.db, actorID, "user:update"); appErr != nil {
		return AdminUserDetail{}, s.denyAdmin(ctx, actorID, targetID, appErr, "permission_denied")
	}
	fields := make([]core.FieldError, 0, 2)
	var normalizedEmail string
	if in.Email != nil {
		normalized, ok := NormalizeEmail(*in.Email)
		if !ok {
			fields = append(fields, core.FieldError{
				Field: "email", Code: core.FieldInvalidFormat, Message: "must be a valid email address",
			})
		} else {
			normalizedEmail = normalized
		}
	}
	var trimmedDisplay string
	if in.DisplayName != nil {
		display, displayFields := validateDisplayName(*in.DisplayName)
		if len(displayFields) > 0 {
			fields = append(fields, displayFields...)
		} else {
			trimmedDisplay = display
		}
	}
	if len(fields) > 0 {
		return AdminUserDetail{}, core.ValidationError(fields...)
	}
	var wantETag string
	if in.IfMatch != nil {
		parsed, ok := parseIfMatch(*in.IfMatch)
		if !ok {
			return AdminUserDetail{}, core.New(core.CodePreconditionFailed)
		}
		wantETag = parsed
	}

	tx, err := s.db.Begin(ctx, nil)
	if err != nil {
		return AdminUserDetail{}, errInternal(err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(ctx)
		}
	}()
	rec, err := s.lockUserByIDTx(ctx, tx, targetID)
	if errors.Is(err, store.ErrNoRows) {
		return AdminUserDetail{}, core.New(core.CodeNotFound)
	}
	if err != nil {
		return AdminUserDetail{}, errInternal(err)
	}
	if wantETag != "" {
		preDetail, detailErr := s.loadAdminUserDetail(ctx, tx, rec)
		if detailErr != nil {
			return AdminUserDetail{}, errInternal(detailErr)
		}
		if !etagMatches(wantETag, preDetail.ETag()) {
			return AdminUserDetail{}, core.New(core.CodePreconditionFailed)
		}
	}
	newEmail := rec.Email
	newDisplay := rec.DisplayName
	changed := make([]string, 0, 2)
	if in.Email != nil && normalizedEmail != rec.Email {
		newEmail = normalizedEmail
		changed = append(changed, "email")
	}
	if in.DisplayName != nil && trimmedDisplay != rec.DisplayName {
		newDisplay = trimmedDisplay
		changed = append(changed, "display_name")
	}
	sort.Strings(changed)
	var auditRec *adminAuditRecord
	if len(changed) > 0 {
		nowMS, err := s.currentMillis(ctx, tx)
		if err != nil {
			return AdminUserDetail{}, errInternal(err)
		}
		if _, err := tx.Exec(ctx,
			"UPDATE users SET email = ?, display_name = ?, updated_at = ? WHERE id = ? AND deleted_at IS NULL",
			newEmail, newDisplay, nowMS, targetID); err != nil {
			if errors.Is(err, store.ErrUniqueViolation) {
				return AdminUserDetail{}, core.New(core.CodeConflict)
			}
			return AdminUserDetail{}, errInternal(err)
		}
		rec.Email = newEmail
		rec.DisplayName = newDisplay
		rec.UpdatedAt = core.Millis(nowMS)
		auditRec = &adminAuditRecord{
			action: AuditActionUserUpdated, outcome: audit.OutcomeSuccess,
			actorID: actorID, resourceID: targetID,
			details: map[string]any{"changed_fields": changed},
		}
		if appErr := s.appendAdminAuditTx(ctx, tx, *auditRec); appErr != nil {
			return AdminUserDetail{}, appErr
		}
	}
	detail, err := s.loadAdminUserDetail(ctx, tx, rec)
	if err != nil {
		return AdminUserDetail{}, errInternal(err)
	}
	if err := s.commitAdminTx(ctx, tx, auditRec != nil && s.auditWriter != nil); err != nil {
		if errors.Is(err, store.ErrUniqueViolation) {
			return AdminUserDetail{}, core.New(core.CodeConflict)
		}
		return AdminUserDetail{}, errInternal(err)
	}
	committed = true
	if auditRec != nil {
		if err := s.emitAdminAudit(ctx, *auditRec); err != nil {
			return AdminUserDetail{}, errServiceUnavailable(err)
		}
	}
	return detail, nil
}

// DeleteUser 软删除用户：递增代际、吊销全部会话、解除角色，禁止删除最后活跃平台管理员。
func (s *Service) DeleteUser(ctx context.Context, actorID, targetID string, ifMatch *string) *core.Error {
	if _, appErr := s.requireActorPermission(ctx, s.db, actorID, "user:delete"); appErr != nil {
		return s.denyAdmin(ctx, actorID, targetID, appErr, "permission_denied")
	}
	var wantETag string
	if ifMatch != nil {
		parsed, ok := parseIfMatch(*ifMatch)
		if !ok {
			return core.New(core.CodePreconditionFailed)
		}
		wantETag = parsed
	}
	tx, err := s.db.Begin(ctx, nil)
	if err != nil {
		return errInternal(err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(ctx)
		}
	}()
	if err := s.lockAdminProtectionTx(ctx, tx); err != nil {
		return errInternal(err)
	}
	rec, err := s.lockActiveUserTx(ctx, tx, targetID)
	if errors.Is(err, store.ErrNoRows) {
		return core.New(core.CodeNotFound)
	}
	if err != nil {
		return errInternal(err)
	}
	if wantETag != "" {
		preDetail, detailErr := s.loadAdminUserDetail(ctx, tx, rec)
		if detailErr != nil {
			return errInternal(detailErr)
		}
		if !etagMatches(wantETag, preDetail.ETag()) {
			return core.New(core.CodePreconditionFailed)
		}
	}
	if rec.IsActive {
		isAdmin, err := s.userHasPlatformAdminRole(ctx, tx, targetID)
		if err != nil {
			return errInternal(err)
		}
		if isAdmin {
			count, err := s.activePlatformAdminCount(ctx, tx)
			if err != nil {
				return errInternal(err)
			}
			if count <= 1 {
				_ = tx.Rollback(ctx)
				return s.denyAdmin(ctx, actorID, targetID, lastPlatformAdminConflict(), ReasonLastPlatformAdmin)
			}
		}
	}
	nowMS, err := s.currentMillis(ctx, tx)
	if err != nil {
		return errInternal(err)
	}
	res, err := tx.Exec(ctx, `UPDATE users
		SET is_active = 0, deleted_at = ?, updated_at = ?, session_generation = session_generation + 1
		WHERE id = ? AND deleted_at IS NULL`, nowMS, nowMS, targetID)
	if err != nil {
		return errInternal(err)
	}
	if affected, _ := res.RowsAffected(); affected != 1 {
		return core.New(core.CodeNotFound)
	}
	revoked, err := s.revokeUserSessionsTx(ctx, tx, targetID, string(RevokeReasonUserDisabled), nowMS)
	if err != nil {
		return errInternal(err)
	}
	roleRes, err := tx.Exec(ctx, "DELETE FROM user_roles WHERE user_id = ?", targetID)
	if err != nil {
		return errInternal(err)
	}
	removedRoles, _ := roleRes.RowsAffected()
	auditRec := adminAuditRecord{
		action: AuditActionUserDeleted, outcome: audit.OutcomeSuccess,
		actorID: actorID, resourceID: targetID,
		details: map[string]any{
			"revoked_sessions": revoked, "removed_roles": removedRoles,
			"reason": string(RevokeReasonUserDisabled),
		},
	}
	if appErr := s.appendAdminAuditTx(ctx, tx, auditRec); appErr != nil {
		return appErr
	}
	if err := s.commitAdminTx(ctx, tx, s.auditWriter != nil); err != nil {
		return errInternal(err)
	}
	committed = true
	if err := s.emitAdminAudit(ctx, auditRec); err != nil {
		return errServiceUnavailable(err)
	}
	return nil
}

// EnableUser 启用用户（重新启用不恢复旧会话；已启用时幂等无审计）。
func (s *Service) EnableUser(ctx context.Context, actorID, targetID string) (AdminUserDetail, *core.Error) {
	if _, appErr := s.requireActorPermission(ctx, s.db, actorID, "user:update"); appErr != nil {
		return AdminUserDetail{}, s.denyAdmin(ctx, actorID, targetID, appErr, "permission_denied")
	}
	tx, err := s.db.Begin(ctx, nil)
	if err != nil {
		return AdminUserDetail{}, errInternal(err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(ctx)
		}
	}()
	rec, err := s.lockActiveUserTx(ctx, tx, targetID)
	if errors.Is(err, store.ErrNoRows) {
		return AdminUserDetail{}, core.New(core.CodeNotFound)
	}
	if err != nil {
		return AdminUserDetail{}, errInternal(err)
	}
	var auditRec *adminAuditRecord
	if !rec.IsActive {
		nowMS, err := s.currentMillis(ctx, tx)
		if err != nil {
			return AdminUserDetail{}, errInternal(err)
		}
		if _, err := tx.Exec(ctx,
			"UPDATE users SET is_active = 1, updated_at = ? WHERE id = ? AND deleted_at IS NULL",
			nowMS, targetID); err != nil {
			return AdminUserDetail{}, errInternal(err)
		}
		rec.IsActive = true
		rec.UpdatedAt = core.Millis(nowMS)
		auditRec = &adminAuditRecord{
			action: AuditActionUserEnabled, outcome: audit.OutcomeSuccess,
			actorID: actorID, resourceID: targetID,
		}
		if appErr := s.appendAdminAuditTx(ctx, tx, *auditRec); appErr != nil {
			return AdminUserDetail{}, appErr
		}
	}
	detail, err := s.loadAdminUserDetail(ctx, tx, rec)
	if err != nil {
		return AdminUserDetail{}, errInternal(err)
	}
	if err := s.commitAdminTx(ctx, tx, auditRec != nil && s.auditWriter != nil); err != nil {
		return AdminUserDetail{}, errInternal(err)
	}
	committed = true
	if auditRec != nil {
		if err := s.emitAdminAudit(ctx, *auditRec); err != nil {
			return AdminUserDetail{}, errServiceUnavailable(err)
		}
	}
	return detail, nil
}

// DisableUser 停用用户：递增会话代际、吊销全部会话；禁止停用最后活跃平台管理员。
func (s *Service) DisableUser(ctx context.Context, actorID, targetID string) (AdminUserDetail, *core.Error) {
	if _, appErr := s.requireActorPermission(ctx, s.db, actorID, "user:update"); appErr != nil {
		return AdminUserDetail{}, s.denyAdmin(ctx, actorID, targetID, appErr, "permission_denied")
	}
	tx, err := s.db.Begin(ctx, nil)
	if err != nil {
		return AdminUserDetail{}, errInternal(err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(ctx)
		}
	}()
	if err := s.lockAdminProtectionTx(ctx, tx); err != nil {
		return AdminUserDetail{}, errInternal(err)
	}
	rec, err := s.lockActiveUserTx(ctx, tx, targetID)
	if errors.Is(err, store.ErrNoRows) {
		return AdminUserDetail{}, core.New(core.CodeNotFound)
	}
	if err != nil {
		return AdminUserDetail{}, errInternal(err)
	}
	var auditRec *adminAuditRecord
	if rec.IsActive {
		isAdmin, err := s.userHasPlatformAdminRole(ctx, tx, targetID)
		if err != nil {
			return AdminUserDetail{}, errInternal(err)
		}
		if isAdmin {
			count, err := s.activePlatformAdminCount(ctx, tx)
			if err != nil {
				return AdminUserDetail{}, errInternal(err)
			}
			if count <= 1 {
				_ = tx.Rollback(ctx)
				return AdminUserDetail{}, s.denyAdmin(ctx, actorID, targetID, lastPlatformAdminConflict(), ReasonLastPlatformAdmin)
			}
		}
		nowMS, err := s.currentMillis(ctx, tx)
		if err != nil {
			return AdminUserDetail{}, errInternal(err)
		}
		res, err := tx.Exec(ctx, `UPDATE users
			SET is_active = 0, updated_at = ?, session_generation = session_generation + 1
			WHERE id = ? AND deleted_at IS NULL`, nowMS, targetID)
		if err != nil {
			return AdminUserDetail{}, errInternal(err)
		}
		if affected, _ := res.RowsAffected(); affected != 1 {
			return AdminUserDetail{}, core.New(core.CodeNotFound)
		}
		revoked, err := s.revokeUserSessionsTx(ctx, tx, targetID, string(RevokeReasonUserDisabled), nowMS)
		if err != nil {
			return AdminUserDetail{}, errInternal(err)
		}
		var newGeneration int64
		if err := tx.QueryRow(ctx, "SELECT session_generation FROM users WHERE id = ?", targetID).Scan(&newGeneration); err != nil {
			return AdminUserDetail{}, errInternal(err)
		}
		rec.IsActive = false
		rec.UpdatedAt = core.Millis(nowMS)
		rec.SessionGeneration = newGeneration
		auditRec = &adminAuditRecord{
			action: AuditActionUserDisabled, outcome: audit.OutcomeSuccess,
			actorID: actorID, resourceID: targetID,
			details: map[string]any{
				"revoked_sessions": revoked, "new_generation": newGeneration,
				"reason": string(RevokeReasonUserDisabled),
			},
		}
		if appErr := s.appendAdminAuditTx(ctx, tx, *auditRec); appErr != nil {
			return AdminUserDetail{}, appErr
		}
	}
	detail, err := s.loadAdminUserDetail(ctx, tx, rec)
	if err != nil {
		return AdminUserDetail{}, errInternal(err)
	}
	if err := s.commitAdminTx(ctx, tx, auditRec != nil && s.auditWriter != nil); err != nil {
		return AdminUserDetail{}, errInternal(err)
	}
	committed = true
	if auditRec != nil {
		if err := s.emitAdminAudit(ctx, *auditRec); err != nil {
			return AdminUserDetail{}, errServiceUnavailable(err)
		}
	}
	return detail, nil
}

// ResetUserPassword 管理员重置目标用户口令：要求 user:update，强制审计，
// 递增代际、吊销全部会话、不签发新会话、不返回口令/哈希。
func (s *Service) ResetUserPassword(ctx context.Context, actorID, targetID, newPassword string) *core.Error {
	if _, appErr := s.requireActorPermission(ctx, s.db, actorID, "user:update"); appErr != nil {
		return s.denyAdmin(ctx, actorID, targetID, appErr, "permission_denied")
	}
	if fields := newPasswordPolicyFields(newPassword); len(fields) > 0 {
		return core.ValidationError(fields...)
	}
	return s.AdminResetPassword(ctx, actorID, targetID, newPassword)
}

// AssignUserRole 为用户分配平台角色：要求 user:update，校验角色存在/平台作用域、
// 防提权（不得授予超出操作者当前可授予范围的权限，platform_admin 需具备 *）。
func (s *Service) AssignUserRole(ctx context.Context, actorID, targetID, roleID string) (AdminUserDetail, *core.Error) {
	if _, appErr := s.requireActorPermission(ctx, s.db, actorID, "user:update"); appErr != nil {
		return AdminUserDetail{}, s.denyAdmin(ctx, actorID, targetID, appErr, "permission_denied")
	}
	if roleID == "" {
		return AdminUserDetail{}, core.ValidationError(core.FieldError{
			Field: "role_id", Code: core.FieldRequired, Message: "role_id is required",
		})
	}
	if !core.ValidateUUIDv7(roleID) {
		return AdminUserDetail{}, core.ValidationError(core.FieldError{
			Field: "role_id", Code: core.FieldInvalidFormat, Message: "role_id must be a UUIDv7",
		})
	}
	tx, err := s.db.Begin(ctx, nil)
	if err != nil {
		return AdminUserDetail{}, errInternal(err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(ctx)
		}
	}()
	if err := s.lockAdminProtectionTx(ctx, tx); err != nil {
		return AdminUserDetail{}, errInternal(err)
	}
	rec, err := s.lockActiveUserTx(ctx, tx, targetID)
	if errors.Is(err, store.ErrNoRows) {
		return AdminUserDetail{}, core.New(core.CodeNotFound)
	}
	if err != nil {
		return AdminUserDetail{}, errInternal(err)
	}
	role, found, teamScoped, err := s.findPlatformRole(ctx, tx, roleID)
	if err != nil {
		return AdminUserDetail{}, errInternal(err)
	}
	if !found {
		return AdminUserDetail{}, core.New(core.CodeNotFound)
	}
	if teamScoped {
		return AdminUserDetail{}, adminRoleValidationError("role_id", "role is not assignable as a platform role")
	}
	if err := validatePlatformRoleDefinition(role); err != nil {
		_ = tx.Rollback(ctx)
		return AdminUserDetail{}, s.denyAdmin(ctx, actorID, targetID,
			adminRoleValidationError("role_id", "role definition is invalid"), "invalid_role_definition")
	}
	actorPerms, appErr := s.requireActorPermission(ctx, tx, actorID, "user:update")
	if appErr != nil {
		_ = tx.Rollback(ctx)
		return AdminUserDetail{}, s.denyAdmin(ctx, actorID, targetID, appErr, "permission_denied")
	}
	if err := authz.ValidateRoleAssignment(actorPerms, role.Permissions); err != nil {
		_ = tx.Rollback(ctx)
		return AdminUserDetail{}, s.denyAdmin(ctx, actorID, targetID, core.New(core.CodeForbidden), "privilege_escalation")
	}
	var existing int64
	if err := tx.QueryRow(ctx, "SELECT COUNT(*) FROM user_roles WHERE user_id = ? AND role_id = ?", targetID, role.ID).Scan(&existing); err != nil {
		return AdminUserDetail{}, errInternal(err)
	}
	if existing > 0 {
		return AdminUserDetail{}, core.New(core.CodeConflict)
	}
	nowMS, err := s.currentMillis(ctx, tx)
	if err != nil {
		return AdminUserDetail{}, errInternal(err)
	}
	if _, err := tx.Exec(ctx,
		"INSERT INTO user_roles (user_id, role_id, assigned_by, created_at) VALUES (?, ?, ?, ?)",
		targetID, role.ID, actorID, nowMS); err != nil {
		if errors.Is(err, store.ErrUniqueViolation) {
			return AdminUserDetail{}, core.New(core.CodeConflict)
		}
		return AdminUserDetail{}, errInternal(err)
	}
	if _, err := tx.Exec(ctx, "UPDATE users SET updated_at = ? WHERE id = ? AND deleted_at IS NULL", nowMS, targetID); err != nil {
		return AdminUserDetail{}, errInternal(err)
	}
	rec.UpdatedAt = core.Millis(nowMS)
	detail, err := s.loadAdminUserDetail(ctx, tx, rec)
	if err != nil {
		return AdminUserDetail{}, errInternal(err)
	}
	auditRec := adminAuditRecord{
		action: AuditActionUserRoleAssigned, outcome: audit.OutcomeSuccess,
		actorID: actorID, resourceID: targetID,
		details: map[string]any{"role_id": role.ID, "template_key": role.TemplateKey},
	}
	if appErr := s.appendAdminAuditTx(ctx, tx, auditRec); appErr != nil {
		return AdminUserDetail{}, appErr
	}
	if err := s.commitAdminTx(ctx, tx, s.auditWriter != nil); err != nil {
		return AdminUserDetail{}, errInternal(err)
	}
	committed = true
	if err := s.emitAdminAudit(ctx, auditRec); err != nil {
		return AdminUserDetail{}, errServiceUnavailable(err)
	}
	return detail, nil
}

// RevokeUserRole 移除用户平台角色：角色须存在且已分配；不得移除最后活跃平台管理员角色。
// 移除仅缩减权限，不执行授予侧防提权/角色定义完整性校验（损坏角色应允许被移除清理）；
// 操作者仍须具备 user:update，且不得移除最后活跃 platform_admin 角色。
func (s *Service) RevokeUserRole(ctx context.Context, actorID, targetID, roleID string) *core.Error {
	if _, appErr := s.requireActorPermission(ctx, s.db, actorID, "user:update"); appErr != nil {
		return s.denyAdmin(ctx, actorID, targetID, appErr, "permission_denied")
	}
	if roleID == "" || !core.ValidateUUIDv7(roleID) {
		return core.New(core.CodeNotFound)
	}
	tx, err := s.db.Begin(ctx, nil)
	if err != nil {
		return errInternal(err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(ctx)
		}
	}()
	if err := s.lockAdminProtectionTx(ctx, tx); err != nil {
		return errInternal(err)
	}
	rec, err := s.lockActiveUserTx(ctx, tx, targetID)
	if errors.Is(err, store.ErrNoRows) {
		return core.New(core.CodeNotFound)
	}
	if err != nil {
		return errInternal(err)
	}
	role, found, teamScoped, err := s.findPlatformRole(ctx, tx, roleID)
	if err != nil {
		return errInternal(err)
	}
	if !found {
		return core.New(core.CodeNotFound)
	}
	if teamScoped {
		return adminRoleValidationError("role_id", "role is not a platform role")
	}
	var assigned int64
	if err := tx.QueryRow(ctx, "SELECT COUNT(*) FROM user_roles WHERE user_id = ? AND role_id = ?", targetID, role.ID).Scan(&assigned); err != nil {
		return errInternal(err)
	}
	if assigned == 0 {
		return core.New(core.CodeNotFound)
	}
	if role.TemplateKey == roleTemplatePlatformAdmin && rec.IsActive {
		count, err := s.activePlatformAdminCount(ctx, tx)
		if err != nil {
			return errInternal(err)
		}
		if count <= 1 {
			_ = tx.Rollback(ctx)
			return s.denyAdmin(ctx, actorID, targetID, lastPlatformAdminConflict(), ReasonLastPlatformAdmin)
		}
	}
	nowMS, err := s.currentMillis(ctx, tx)
	if err != nil {
		return errInternal(err)
	}
	if _, err := tx.Exec(ctx, "DELETE FROM user_roles WHERE user_id = ? AND role_id = ?", targetID, role.ID); err != nil {
		return errInternal(err)
	}
	if _, err := tx.Exec(ctx, "UPDATE users SET updated_at = ? WHERE id = ? AND deleted_at IS NULL", nowMS, targetID); err != nil {
		return errInternal(err)
	}
	auditRec := adminAuditRecord{
		action: AuditActionUserRoleRevoked, outcome: audit.OutcomeSuccess,
		actorID: actorID, resourceID: targetID,
		details: map[string]any{"role_id": role.ID, "template_key": role.TemplateKey},
	}
	if appErr := s.appendAdminAuditTx(ctx, tx, auditRec); appErr != nil {
		return appErr
	}
	if err := s.commitAdminTx(ctx, tx, s.auditWriter != nil); err != nil {
		return errInternal(err)
	}
	committed = true
	if err := s.emitAdminAudit(ctx, auditRec); err != nil {
		return errServiceUnavailable(err)
	}
	return nil
}

// ListUserTeams 返回用户团队关系与团队角色。
func (s *Service) ListUserTeams(ctx context.Context, actorID, targetID string) (UserTeamsData, *core.Error) {
	if _, appErr := s.requireActorPermission(ctx, s.db, actorID, "user:read"); appErr != nil {
		return UserTeamsData{}, s.denyAdmin(ctx, actorID, targetID, appErr, "permission_denied")
	}
	rec, err := s.findUserByIDWith(ctx, s.db, targetID)
	if errors.Is(err, store.ErrNoRows) || (err == nil && !rec.DeletedAt.IsZero()) {
		return UserTeamsData{}, core.New(core.CodeNotFound)
	}
	if err != nil {
		return UserTeamsData{}, errInternal(err)
	}
	teams, err := s.loadUserTeams(ctx, s.db, targetID)
	if err != nil {
		return UserTeamsData{}, errInternal(err)
	}
	return UserTeamsData{Items: teams}, nil
}

package authzadmin

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/imleafz/containix/internal/audit"
	"github.com/imleafz/containix/internal/authz"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/store"
)

const customRoleTemplatePrefix = "custom_"

func builtinRoleName(key authz.TemplateKey) string {
	switch key {
	case authz.TemplatePlatformAdmin:
		return "Platform Admin"
	case authz.TemplatePlatformOperator:
		return "Platform Operator"
	case authz.TemplatePlatformViewer:
		return "Platform Viewer"
	case authz.TemplateTeamOwner:
		return "Team Owner"
	case authz.TemplateTeamOperator:
		return "Team Operator"
	case authz.TemplateTeamViewer:
		return "Team Viewer"
	default:
		return string(key)
	}
}

// ensurePlatformBuiltinRoles 幂等物化平台内置模板角色与精确权限集合。
func (s *Service) ensurePlatformBuiltinRoles(ctx context.Context) error {
	tx, err := s.db.Begin(ctx, nil)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(ctx)
		}
	}()
	now, err := s.dbNow(ctx, tx)
	if err != nil {
		return err
	}
	for _, tmpl := range authz.AllTemplates() {
		if tmpl.Channel != authz.ChannelPlatform {
			continue
		}
		if err := s.ensureBuiltinRoleRowTx(ctx, tx, nil, tmpl, now); err != nil {
			return err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	committed = true
	return nil
}

// ensureTeamBuiltinRolesTx 在给定团队内幂等物化三个团队内置模板角色。
func (s *Service) ensureTeamBuiltinRolesTx(ctx context.Context, tx store.Tx, teamID string, now int64) error {
	for _, tmpl := range authz.AllTemplates() {
		if tmpl.Channel != authz.ChannelTeam {
			continue
		}
		if err := s.ensureBuiltinRoleRowTx(ctx, tx, &teamID, tmpl, now); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) ensureBuiltinRoleRowTx(ctx context.Context, tx store.Tx, teamID *string, tmpl authz.RoleTemplate, now int64) error {
	var existingID string
	var err error
	if teamID == nil {
		err = tx.QueryRow(ctx,
			"SELECT id FROM roles WHERE team_id IS NULL AND template_key = ?", string(tmpl.Key),
		).Scan(&existingID)
	} else {
		err = tx.QueryRow(ctx,
			"SELECT id FROM roles WHERE team_id = ? AND template_key = ?", *teamID, string(tmpl.Key),
		).Scan(&existingID)
	}
	if err == nil {
		return nil
	}
	if !errors.Is(err, store.ErrNoRows) {
		return err
	}
	uid, err := core.NewUUIDv7()
	if err != nil {
		return err
	}
	roleID := uid.String()
	var teamArg any
	if teamID != nil {
		teamArg = *teamID
	}
	res, err := tx.Exec(ctx,
		`INSERT INTO roles (id, team_id, template_key, name, description, is_builtin, created_at, updated_at)
		 VALUES (?, ?, ?, ?, '', 1, ?, ?) ON CONFLICT DO NOTHING`,
		roleID, teamArg, string(tmpl.Key), builtinRoleName(tmpl.Key), now, now)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return nil // 并发启动的另一实例已创建；权限由其同事务写入
	}
	for _, perm := range tmpl.Permissions() {
		if _, err := tx.Exec(ctx,
			"INSERT INTO role_permissions (role_id, permission) VALUES (?, ?)", roleID, perm,
		); err != nil {
			return err
		}
	}
	return nil
}

func scanRoleRow(scan func(dest ...any) error) (Role, error) {
	var (
		role      Role
		teamID    sql.NullString
		isBuiltin int64
		createdAt int64
		updatedAt int64
	)
	if err := scan(&role.ID, &teamID, &role.TemplateKey, &role.Name, &role.Description,
		&isBuiltin, &createdAt, &updatedAt); err != nil {
		return Role{}, err
	}
	role.TeamID = nullStringPtr(teamID)
	role.IsBuiltin = isBuiltin == 1
	role.CreatedAt = core.Millis(createdAt)
	role.UpdatedAt = core.Millis(updatedAt)
	role.Permissions = []string{}
	return role, nil
}

const roleSelectColumns = "id, team_id, template_key, name, description, is_builtin, created_at, updated_at"

func loadRoleByID(ctx context.Context, q querier, roleID string) (Role, bool, error) {
	row := q.QueryRow(ctx, "SELECT "+roleSelectColumns+" FROM roles WHERE id = ?", roleID)
	role, err := scanRoleRow(row.Scan)
	if err != nil {
		if errors.Is(err, store.ErrNoRows) {
			return Role{}, false, nil
		}
		return Role{}, false, err
	}
	perms, err := loadRolePermissions(ctx, q, roleID)
	if err != nil {
		return Role{}, false, err
	}
	role.Permissions = perms
	return role, true, nil
}

func (s *Service) lockRoleByIDTx(ctx context.Context, tx store.Tx, roleID string) (Role, bool, error) {
	row := tx.QueryRow(ctx,
		"SELECT "+roleSelectColumns+" FROM roles WHERE id = ?"+s.lockSuffix(), roleID)
	role, err := scanRoleRow(row.Scan)
	if err != nil {
		if errors.Is(err, store.ErrNoRows) {
			return Role{}, false, nil
		}
		return Role{}, false, err
	}
	perms, err := loadRolePermissions(ctx, tx, roleID)
	if err != nil {
		return Role{}, false, err
	}
	role.Permissions = perms
	return role, true, nil
}

func loadRolePermissions(ctx context.Context, q querier, roleID string) ([]string, error) {
	rows, err := q.Query(ctx, "SELECT permission FROM role_permissions WHERE role_id = ? ORDER BY permission", roleID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	perms := make([]string, 0, 8)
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

func roleETag(role Role) string {
	fields := []string{
		"containix-role-etag-v1", role.ID, boolTag(role.TeamID != nil),
	}
	if role.TeamID != nil {
		fields = append(fields, *role.TeamID)
	} else {
		fields = append(fields, "")
	}
	fields = append(fields,
		role.TemplateKey, role.Name, role.Description, boolTag(role.IsBuiltin),
		strings.Join(role.Permissions, "\n"),
		intTag(int64(role.CreatedAt)), intTag(int64(role.UpdatedAt)),
	)
	return formatETag(fields...)
}

// RoleETag 返回角色对象的强 ETag（供 API handler 设置响应头）。
func RoleETag(role Role) string { return roleETag(role) }

// ListRoles 列出当前作用域可管理的角色（含内置模板与自定义角色/权限）：
//   - 指定 team_id：返回该团队角色（团队内置模板 + 自定义角色），需要该团队 role:list；
//   - 省略 team_id：拥有平台 role:list 时返回全部角色（平台内置模板/自定义平台角色与
//     各团队已物化角色），否则返回调用者拥有 role:list 的团队角色（按团队单独校验，
//     不跨团队并集）；没有任何 role:list 作用域时 403。
func (s *Service) ListRoles(ctx context.Context, actor httpx.Principal, teamID *string, limit, offset int) (RoleListData, *core.Error) {
	ac, appErr := s.contextFor(ctx, actor)
	if appErr != nil {
		return RoleListData{}, appErr
	}
	limit, offset = normalizePage(limit, offset)
	var (
		where string
		args  []any
	)
	if teamID != nil {
		if !core.ValidateUUIDv7(*teamID) {
			return RoleListData{}, core.ValidationError(core.FieldError{
				Field: "team_id", Code: core.FieldInvalidFormat, Message: "must be a UUIDv7",
			})
		}
		if appErr := s.requireTeam(ctx, ac, *teamID, "role:list"); appErr != nil {
			if appErr.Code == core.CodeForbidden {
				return RoleListData{}, s.deny(ctx, actor, appErr, "role_list_forbidden", teamID, nil)
			}
			return RoleListData{}, appErr
		}
		where = " WHERE team_id = ?"
		args = append(args, *teamID)
	} else if appErr := s.requirePlatform(ctx, ac, "role:list"); appErr == nil {
		where = ""
	} else {
		if appErr.Code == core.CodeNotFound {
			return RoleListData{}, appErr
		}
		// 无平台 role:list：仅列出调用者在对应团队通道独立拥有 role:list 的团队角色。
		userID := ac.ActorUserID()
		if userID == "" {
			return RoleListData{}, s.deny(ctx, actor, appErr, "role_list_forbidden", nil, nil)
		}
		rows, err := s.db.Query(ctx,
			`SELECT tm.team_id FROM team_members tm JOIN teams t ON t.id = tm.team_id
			 WHERE tm.user_id = ? AND t.deleted_at IS NULL ORDER BY tm.team_id`, userID)
		if err != nil {
			return RoleListData{}, errInternal(err)
		}
		var accessible []string
		for rows.Next() {
			var candidate string
			if err := rows.Scan(&candidate); err != nil {
				_ = rows.Close()
				return RoleListData{}, errInternal(err)
			}
			if perms, ok := ac.TeamPermissions(candidate); ok && permissionListAllows(perms, "role:list") {
				accessible = append(accessible, candidate)
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return RoleListData{}, errInternal(err)
		}
		_ = rows.Close()
		if len(accessible) == 0 {
			return RoleListData{}, s.deny(ctx, actor, appErr, "role_list_forbidden", nil, nil)
		}
		placeholders := strings.TrimSuffix(strings.Repeat("?,", len(accessible)), ",")
		where = " WHERE team_id IN (" + placeholders + ")"
		for _, id := range accessible {
			args = append(args, id)
		}
	}
	var total int
	if err := s.db.QueryRow(ctx, "SELECT COUNT(*) FROM roles"+where, args...).Scan(&total); err != nil {
		return RoleListData{}, errInternal(err)
	}
	query := "SELECT " + roleSelectColumns + " FROM roles" + where +
		" ORDER BY CASE WHEN team_id IS NULL THEN 0 ELSE 1 END, team_id ASC, template_key ASC, id ASC LIMIT ? OFFSET ?"
	rows, err := s.db.Query(ctx, query, append(args, limit, offset)...)
	if err != nil {
		return RoleListData{}, errInternal(err)
	}
	var items []Role
	for rows.Next() {
		role, err := scanRoleRow(rows.Scan)
		if err != nil {
			_ = rows.Close()
			return RoleListData{}, errInternal(err)
		}
		items = append(items, role)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return RoleListData{}, errInternal(err)
	}
	_ = rows.Close()
	if items == nil {
		items = []Role{}
	}
	for i := range items {
		perms, err := loadRolePermissions(ctx, s.db, items[i].ID)
		if err != nil {
			return RoleListData{}, errInternal(err)
		}
		items[i].Permissions = perms
	}
	return RoleListData{
		Items:      items,
		Pagination: core.NewOffsetPagination(core.OffsetPageRequest{Limit: limit, Offset: offset}, total, len(items)),
	}, nil
}

// GetRole 返回单个角色（含权限）与强 ETag；跨团队不可访问返回 403，角色不存在 404。
func (s *Service) GetRole(ctx context.Context, actor httpx.Principal, roleID string) (Role, string, *core.Error) {
	if !core.ValidateUUIDv7(roleID) {
		return Role{}, "", errNotFound()
	}
	ac, appErr := s.contextFor(ctx, actor)
	if appErr != nil {
		return Role{}, "", appErr
	}
	role, found, err := loadRoleByID(ctx, s.db, roleID)
	if err != nil {
		return Role{}, "", errInternal(err)
	}
	if !found {
		return Role{}, "", errNotFound()
	}
	if role.TeamID == nil {
		if appErr := s.requirePlatform(ctx, ac, "role:list"); appErr != nil {
			return Role{}, "", s.deny(ctx, actor, appErr, "role_read_forbidden", nil, nil)
		}
	} else {
		if appErr := s.requireTeam(ctx, ac, *role.TeamID, "role:list"); appErr != nil {
			if appErr.Code == core.CodeForbidden {
				return Role{}, "", s.deny(ctx, actor, appErr, "role_read_forbidden", role.TeamID, nil)
			}
			return Role{}, "", appErr
		}
	}
	return role, roleETag(role), nil
}

func validateRolePermissionsForChannel(channel authz.Channel, permissions []string, candidates [][]string) ([]string, *core.Error) {
	var (
		normalized []string
		err        error
	)
	if channel == authz.ChannelTeam {
		normalized, err = authz.ValidateTeamPermissionList(permissions)
	} else {
		normalized, err = authz.ValidatePlatformRolePermissions(permissions)
	}
	if err != nil {
		return nil, core.ValidationError(authzFieldError("permissions", err))
	}
	if err := permissionSetsCover(candidates, normalized); err != nil {
		return nil, core.ValidationError(authzFieldError("permissions", err))
	}
	return normalized, nil
}

// CreateRole 创建自定义角色（team_id 为空创建平台自定义角色；否则创建团队自定义角色）。
// 内置模板只读不可通过本接口修改；权限表达式按通道校验并防提权。
func (s *Service) CreateRole(ctx context.Context, actor httpx.Principal, in CreateRoleInput) (Role, *core.Error) {
	ac, appErr := s.contextFor(ctx, actor)
	if appErr != nil {
		return Role{}, appErr
	}
	var teamID *string
	if in.TeamID != nil {
		if !core.ValidateUUIDv7(*in.TeamID) {
			return Role{}, core.ValidationError(core.FieldError{
				Field: "team_id", Code: core.FieldInvalidFormat, Message: "must be a UUIDv7",
			})
		}
		teamID = in.TeamID
	}
	var candidates [][]string
	if teamID == nil {
		if appErr := s.requirePlatform(ctx, ac, "membership:manage"); appErr != nil {
			return Role{}, s.deny(ctx, actor, appErr, "role_create_forbidden", nil, nil)
		}
		candidates = [][]string{ac.PlatformPermissions()}
	} else {
		_, err := s.authorizeTeamGovernance(ctx, actor, *teamID)
		if err != nil {
			if err.Code == core.CodeForbidden {
				return Role{}, s.deny(ctx, actor, err, "role_create_forbidden", teamID, nil)
			}
			return Role{}, err
		}
		candidates = teamGrantablePermissionSets(ac, *teamID)
	}
	var fields []core.FieldError
	name, nameErr := validateRoleName(in.Name)
	if nameErr != nil {
		fields = append(fields, *nameErr)
	}
	desc, descErr := validateRoleDescription(in.Description)
	if descErr != nil {
		fields = append(fields, *descErr)
	}
	if len(fields) > 0 {
		return Role{}, validationFrom(fields)
	}
	channel := authz.ChannelPlatform
	if teamID != nil {
		channel = authz.ChannelTeam
	}
	normalizedPerms, appErr := validateRolePermissionsForChannel(channel, in.Permissions, candidates)
	if appErr != nil {
		return Role{}, appErr
	}

	tx, err := s.db.Begin(ctx, nil)
	if err != nil {
		return Role{}, errInternal(err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(ctx)
		}
	}()
	now, err := s.dbNow(ctx, tx)
	if err != nil {
		return Role{}, errInternal(err)
	}
	if teamID != nil {
		var deletedAt sql.NullInt64
		err = tx.QueryRow(ctx, "SELECT deleted_at FROM teams WHERE id = ?", *teamID).Scan(&deletedAt)
		if errors.Is(err, store.ErrNoRows) || (err == nil && deletedAt.Valid) {
			return Role{}, errNotFound()
		}
		if err != nil {
			return Role{}, errInternal(err)
		}
	}
	uid, err := core.NewUUIDv7()
	if err != nil {
		return Role{}, errInternal(err)
	}
	roleID := uid.String()
	templateKey := customRoleTemplatePrefix + strings.ReplaceAll(roleID, "-", "")
	var teamArg any
	if teamID != nil {
		teamArg = *teamID
	}
	if _, err := tx.Exec(ctx,
		`INSERT INTO roles (id, team_id, template_key, name, description, is_builtin, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, 0, ?, ?)`,
		roleID, teamArg, templateKey, name, desc, now, now); err != nil {
		if errors.Is(err, store.ErrUniqueViolation) {
			return Role{}, errConflict()
		}
		return Role{}, errInternal(err)
	}
	for _, perm := range normalizedPerms {
		if _, err := tx.Exec(ctx, "INSERT INTO role_permissions (role_id, permission) VALUES (?, ?)", roleID, perm); err != nil {
			return Role{}, errInternal(err)
		}
	}
	entry := s.auditEntry(ctx, actor, audit.ActionRoleCreated, audit.ResourceRole, roleID, teamID, nil,
		map[string]any{"template_key": templateKey, "name": name, "permissions": normalizedPerms})
	if appErr := s.appendAuditTx(ctx, tx, entry); appErr != nil {
		return Role{}, appErr
	}
	if err := s.commitTx(ctx, tx, s.audit != nil); err != nil {
		if errors.Is(err, store.ErrUniqueViolation) {
			return Role{}, errConflict()
		}
		return Role{}, errInternal(err)
	}
	committed = true
	role, _, err := loadRoleByID(ctx, s.db, roleID)
	if err != nil {
		return Role{}, errInternal(err)
	}
	return role, nil
}

// UpdateRole 部分更新自定义角色（name/description/permissions）；内置模板只读返回 403。
func (s *Service) UpdateRole(ctx context.Context, actor httpx.Principal, roleID string, in UpdateRoleInput) (Role, string, *core.Error) {
	if !core.ValidateUUIDv7(roleID) {
		return Role{}, "", errNotFound()
	}
	ac, appErr := s.contextFor(ctx, actor)
	if appErr != nil {
		return Role{}, "", appErr
	}
	current, found, err := loadRoleByID(ctx, s.db, roleID)
	if err != nil {
		return Role{}, "", errInternal(err)
	}
	if !found {
		return Role{}, "", errNotFound()
	}
	var candidates [][]string
	if current.TeamID == nil {
		if appErr := s.requirePlatform(ctx, ac, "membership:manage"); appErr != nil {
			return Role{}, "", s.deny(ctx, actor, appErr, "role_update_forbidden", nil, nil)
		}
		candidates = [][]string{ac.PlatformPermissions()}
	} else {
		if _, err := s.authorizeTeamGovernance(ctx, actor, *current.TeamID); err != nil {
			if err.Code == core.CodeForbidden {
				return Role{}, "", s.deny(ctx, actor, err, "role_update_forbidden", current.TeamID, nil)
			}
			return Role{}, "", err
		}
		candidates = teamGrantablePermissionSets(ac, *current.TeamID)
	}
	if current.IsBuiltin {
		return Role{}, "", s.deny(ctx, actor, errForbidden(), "builtin_role_readonly", current.TeamID, nil)
	}
	var fields []core.FieldError
	newName := current.Name
	if in.Name != nil {
		value, fe := validateRoleName(*in.Name)
		if fe != nil {
			fields = append(fields, *fe)
		} else {
			newName = value
		}
	}
	newDesc := current.Description
	if in.Description != nil {
		value, fe := validateRoleDescription(*in.Description)
		if fe != nil {
			fields = append(fields, *fe)
		} else {
			newDesc = value
		}
	}
	if len(fields) > 0 {
		return Role{}, "", validationFrom(fields)
	}
	newPerms := current.Permissions
	if in.Permissions != nil {
		channel := authz.ChannelPlatform
		if current.TeamID != nil {
			channel = authz.ChannelTeam
		}
		var permErr *core.Error
		newPerms, permErr = validateRolePermissionsForChannel(channel, *in.Permissions, candidates)
		if permErr != nil {
			return Role{}, "", permErr
		}
	}
	var expectedETag string
	if in.IfMatch != nil {
		parsed, ok := parseStrongETagValue(*in.IfMatch)
		if !ok {
			return Role{}, "", core.New(core.CodePreconditionFailed)
		}
		expectedETag = parsed
	}

	tx, err := s.db.Begin(ctx, nil)
	if err != nil {
		return Role{}, "", errInternal(err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(ctx)
		}
	}()
	locked, found, err := s.lockRoleByIDTx(ctx, tx, roleID)
	if err != nil {
		return Role{}, "", errInternal(err)
	}
	if !found {
		return Role{}, "", errNotFound()
	}
	if locked.IsBuiltin {
		return Role{}, "", errForbidden()
	}
	if expectedETag != "" && !etagMatches(expectedETag, roleETag(locked)) {
		return Role{}, "", core.New(core.CodePreconditionFailed)
	}
	finalName := locked.Name
	if in.Name != nil {
		finalName = newName
	}
	finalDesc := locked.Description
	if in.Description != nil {
		finalDesc = newDesc
	}
	finalPerms := locked.Permissions
	if in.Permissions != nil {
		finalPerms = newPerms
	}
	changed := make([]string, 0, 3)
	if finalName != locked.Name {
		changed = append(changed, "name")
	}
	if finalDesc != locked.Description {
		changed = append(changed, "description")
	}
	permsChanged := in.Permissions != nil && !stringSlicesEqual(finalPerms, locked.Permissions)
	if permsChanged {
		changed = append(changed, "permissions")
	}
	now, err := s.dbNow(ctx, tx)
	if err != nil {
		return Role{}, "", errInternal(err)
	}
	if len(changed) > 0 {
		if _, err := tx.Exec(ctx,
			"UPDATE roles SET name = ?, description = ?, updated_at = ? WHERE id = ?",
			finalName, finalDesc, now, roleID); err != nil {
			return Role{}, "", errInternal(err)
		}
		if permsChanged {
			if _, err := tx.Exec(ctx, "DELETE FROM role_permissions WHERE role_id = ?", roleID); err != nil {
				return Role{}, "", errInternal(err)
			}
			for _, perm := range finalPerms {
				if _, err := tx.Exec(ctx,
					"INSERT INTO role_permissions (role_id, permission) VALUES (?, ?)", roleID, perm); err != nil {
					return Role{}, "", errInternal(err)
				}
			}
		}
		entry := s.auditEntry(ctx, actor, audit.ActionRoleUpdated, audit.ResourceRole, roleID, locked.TeamID, nil,
			map[string]any{"changed": changed, "permissions": finalPerms})
		if appErr := s.appendAuditTx(ctx, tx, entry); appErr != nil {
			return Role{}, "", appErr
		}
	}
	if err := s.commitTx(ctx, tx, len(changed) > 0 && s.audit != nil); err != nil {
		return Role{}, "", errInternal(err)
	}
	committed = true
	role, _, err := loadRoleByID(ctx, s.db, roleID)
	if err != nil {
		return Role{}, "", errInternal(err)
	}
	return role, roleETag(role), nil
}

// DeleteRole 删除自定义角色；内置模板不可删除（403），仍被用户角色引用时返回
// 409 CONFLICT（data.reason=role_in_use），不静默撤销既有角色分配。
func (s *Service) DeleteRole(ctx context.Context, actor httpx.Principal, roleID string, ifMatch *string) *core.Error {
	if !core.ValidateUUIDv7(roleID) {
		return errNotFound()
	}
	ac, appErr := s.contextFor(ctx, actor)
	if appErr != nil {
		return appErr
	}
	current, found, err := loadRoleByID(ctx, s.db, roleID)
	if err != nil {
		return errInternal(err)
	}
	if !found {
		return errNotFound()
	}
	if current.TeamID == nil {
		if appErr := s.requirePlatform(ctx, ac, "membership:manage"); appErr != nil {
			return s.deny(ctx, actor, appErr, "role_delete_forbidden", nil, nil)
		}
	} else {
		if _, err := s.authorizeTeamGovernance(ctx, actor, *current.TeamID); err != nil {
			if err.Code == core.CodeForbidden {
				return s.deny(ctx, actor, err, "role_delete_forbidden", current.TeamID, nil)
			}
			return err
		}
	}
	if current.IsBuiltin {
		return s.deny(ctx, actor, errForbidden(), "builtin_role_readonly", current.TeamID, nil)
	}
	var expectedETag string
	if ifMatch != nil {
		parsed, ok := parseStrongETagValue(*ifMatch)
		if !ok {
			return core.New(core.CodePreconditionFailed)
		}
		expectedETag = parsed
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
	locked, found, err := s.lockRoleByIDTx(ctx, tx, roleID)
	if err != nil {
		return errInternal(err)
	}
	if !found {
		return errNotFound()
	}
	if locked.IsBuiltin {
		return errForbidden()
	}
	if expectedETag != "" && !etagMatches(expectedETag, roleETag(locked)) {
		return core.New(core.CodePreconditionFailed)
	}
	var refs int
	if err := tx.QueryRow(ctx, "SELECT COUNT(*) FROM user_roles WHERE role_id = ?", roleID).Scan(&refs); err != nil {
		return errInternal(err)
	}
	if refs > 0 {
		_ = tx.Rollback(ctx)
		committed = true // 已显式回滚，防止 defer 再次回滚
		return conflictReason(ReasonRoleInUse)
	}
	if _, err := tx.Exec(ctx, "DELETE FROM roles WHERE id = ?", roleID); err != nil {
		return errInternal(err)
	}
	entry := s.auditEntry(ctx, actor, audit.ActionRoleDeleted, audit.ResourceRole, roleID, locked.TeamID, nil,
		map[string]any{"template_key": locked.TemplateKey, "name": locked.Name})
	if appErr := s.appendAuditTx(ctx, tx, entry); appErr != nil {
		return appErr
	}
	if err := s.commitTx(ctx, tx, s.audit != nil); err != nil {
		return errInternal(err)
	}
	committed = true
	return nil
}

// teamRoleIDsForUser 返回用户在某团队已分配的角色 ID 列表（按字典序）。
func teamRoleIDsForUser(ctx context.Context, q querier, teamID, userID string) ([]string, error) {
	rows, err := q.Query(ctx,
		`SELECT ur.role_id FROM user_roles ur JOIN roles r ON r.id = ur.role_id
		 WHERE r.team_id = ? AND ur.user_id = ? ORDER BY ur.role_id`, teamID, userID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]string, 0, 4)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// resolveRolePermissionSets 汇总一组角色权限并做防提权校验（任何单一通道覆盖全部权限）。
func validateRolePermissionUnion(candidates [][]string, perms []string) *core.Error {
	if err := permissionSetsCover(candidates, perms); err != nil {
		return core.ValidationError(authzFieldError("role_ids", err))
	}
	return nil
}

// rolePermissionsUnion 合并角色权限集合（去重排序）。
func rolePermissionsUnion(roles []Role) []string {
	set := make(map[string]struct{})
	for _, role := range roles {
		for _, perm := range role.Permissions {
			set[perm] = struct{}{}
		}
	}
	out := make([]string, 0, len(set))
	for perm := range set {
		out = append(out, perm)
	}
	sortStrings(out)
	return out
}

func sortStrings(values []string) {
	for i := 1; i < len(values); i++ {
		for j := i; j > 0 && values[j] < values[j-1]; j-- {
			values[j], values[j-1] = values[j-1], values[j]
		}
	}
}

// validateRoleDefinition 校验角色定义完整性（fail-closed，对齐 #53 用户管理）：
//   - 内置角色必须属于对应通道内置模板且权限集合与模板精确一致（篡改如注入 `*` 即拒绝）；
//   - 自定义角色不得复用内置模板键，权限须通过对应通道静态校验（拒绝 `*`/未知表达式等）。
func validateRoleDefinition(role Role) error {
	key := authz.TemplateKey(role.TemplateKey)
	if role.IsBuiltin {
		tpl, ok := authz.LookupTemplate(key)
		if !ok {
			return fmt.Errorf("authzadmin: unknown builtin role template %q", role.TemplateKey)
		}
		if role.TeamID == nil && tpl.Channel != authz.ChannelPlatform {
			return fmt.Errorf("authzadmin: builtin template %q is not a platform role", role.TemplateKey)
		}
		if role.TeamID != nil && tpl.Channel != authz.ChannelTeam {
			return fmt.Errorf("authzadmin: builtin template %q is not a team role", role.TemplateKey)
		}
		return authz.ValidateBuiltinTemplatePermissions(key, role.Permissions)
	}
	if authz.IsBuiltinTemplate(key) {
		return fmt.Errorf("authzadmin: custom role %q must not reuse builtin template key %q", role.ID, role.TemplateKey)
	}
	if role.TeamID != nil {
		_, err := authz.ValidateTeamPermissionList(role.Permissions)
		return err
	}
	_, err := authz.ValidatePlatformRolePermissions(role.Permissions)
	return err
}

// resolveTeamRoleAssignmentsTx 校验 role_ids 均属于目标团队、角色定义完整并返回角色行；
// 同时校验角色分配不超过操作者当前通道有效权限。invalidDefinition=true 表示角色定义
// 损坏（调用方需回滚事务后在事务外写 invalid_role_definition 拒绝审计并返回 422）。
func resolveTeamRoleAssignmentsTx(ctx context.Context, tx store.Tx, teamID string, roleIDs []string, candidates [][]string) ([]Role, bool, *core.Error) {
	roles := make([]Role, 0, len(roleIDs))
	for _, id := range roleIDs {
		role, found, err := loadRoleByID(ctx, tx, id)
		if err != nil {
			return nil, false, errInternal(err)
		}
		if !found || role.TeamID == nil || *role.TeamID != teamID {
			return nil, false, core.ValidationError(core.FieldError{
				Field: "role_ids", Code: core.FieldNotAllowed,
				Message: "role is not assignable to this team membership",
			})
		}
		if err := validateRoleDefinition(role); err != nil {
			return nil, true, core.ValidationError(core.FieldError{
				Field: "role_ids", Code: core.FieldNotAllowed,
				Message: "role definition is invalid",
			})
		}
		roles = append(roles, role)
	}
	perms := rolePermissionsUnion(roles)
	if appErr := validateRolePermissionUnion(candidates, perms); appErr != nil {
		return nil, false, appErr
	}
	return roles, false, nil
}

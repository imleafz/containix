package authzadmin

import (
	"context"
	"database/sql"
	"errors"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/imleafz/containix/internal/audit"
	"github.com/imleafz/containix/internal/authz"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/store"
)

const teamSelectColumns = "id, name, description, created_at, updated_at, deleted_at"

func scanTeam(scan func(dest ...any) error) (Team, error) {
	var team Team
	if err := scan(&team.ID, &team.Name, &team.Description, &team.CreatedAt, &team.UpdatedAt, &team.DeletedAt); err != nil {
		return Team{}, err
	}
	return team, nil
}

func loadMemberRoles(ctx context.Context, q querier, teamID string) (map[string][]Role, error) {
	rows, err := q.Query(ctx,
		`SELECT ur.user_id, r.id, r.team_id, r.template_key, r.name, r.description, r.is_builtin,
		        r.created_at, r.updated_at, rp.permission
		 FROM user_roles ur
		 JOIN roles r ON r.id = ur.role_id AND r.team_id = ?
		 JOIN team_members tm ON tm.team_id = r.team_id AND tm.user_id = ur.user_id
		 LEFT JOIN role_permissions rp ON rp.role_id = r.id
		 ORDER BY ur.user_id ASC, r.template_key ASC, r.id ASC, rp.permission ASC`, teamID)
	if err != nil {
		return nil, err
	}
	type roleState struct {
		role        Role
		permissions []string
	}
	byUser := make(map[string]map[string]*roleState)
	order := make(map[string][]string)
	for rows.Next() {
		var (
			userID     string
			teamIDVal  sql.NullString
			isBuiltin  int64
			createdAt  int64
			updatedAt  int64
			permission sql.NullString
		)
		var role Role
		if err := rows.Scan(&userID, &role.ID, &teamIDVal, &role.TemplateKey, &role.Name, &role.Description,
			&isBuiltin, &createdAt, &updatedAt, &permission); err != nil {
			_ = rows.Close()
			return nil, err
		}
		role.TeamID = nullStringPtr(teamIDVal)
		role.IsBuiltin = isBuiltin == 1
		role.CreatedAt = core.Millis(createdAt)
		role.UpdatedAt = core.Millis(updatedAt)
		userRoles := byUser[userID]
		if userRoles == nil {
			userRoles = make(map[string]*roleState)
			byUser[userID] = userRoles
		}
		state := userRoles[role.ID]
		if state == nil {
			state = &roleState{role: role}
			userRoles[role.ID] = state
			order[userID] = append(order[userID], role.ID)
		}
		if permission.Valid && permission.String != "" {
			state.permissions = append(state.permissions, permission.String)
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close()
	out := make(map[string][]Role, len(byUser))
	for userID, userRoles := range byUser {
		roles := make([]Role, 0, len(order[userID]))
		for _, roleID := range order[userID] {
			state := userRoles[roleID]
			state.role.Permissions = state.permissions
			if state.role.Permissions == nil {
				state.role.Permissions = []string{}
			}
			roles = append(roles, state.role)
		}
		out[userID] = roles
	}
	return out, nil
}

func loadTeamMembers(ctx context.Context, q querier, teamID string) ([]TeamMember, error) {
	roleMap, err := loadMemberRoles(ctx, q, teamID)
	if err != nil {
		return nil, err
	}
	rows, err := q.Query(ctx,
		`SELECT tm.user_id, u.email, u.display_name, tm.role, tm.source,
		        tm.identity_provider_id, tm.created_at, tm.updated_at
		 FROM team_members tm
		 JOIN users u ON u.id = tm.user_id
		 WHERE tm.team_id = ?
		 ORDER BY tm.created_at ASC, tm.user_id ASC`, teamID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	members := make([]TeamMember, 0, 4)
	for rows.Next() {
		var (
			member  TeamMember
			prov    sql.NullString
			created int64
			updated int64
		)
		if err := rows.Scan(&member.UserID, &member.Email, &member.DisplayName, &member.Role, &member.Source,
			&prov, &created, &updated); err != nil {
			return nil, err
		}
		member.IdentityProviderID = nullStringPtr(prov)
		member.CreatedAt = core.Millis(created)
		member.UpdatedAt = core.Millis(updated)
		member.Roles = roleMap[member.UserID]
		if member.Roles == nil {
			member.Roles = []Role{}
		}
		members = append(members, member)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return members, nil
}

func loadTeamDetail(ctx context.Context, q querier, teamID string) (TeamDetail, bool, error) {
	row := q.QueryRow(ctx,
		"SELECT "+teamSelectColumns+" FROM teams WHERE id = ? AND deleted_at IS NULL", teamID)
	team, err := scanTeam(row.Scan)
	if err != nil {
		if errors.Is(err, store.ErrNoRows) {
			return TeamDetail{}, false, nil
		}
		return TeamDetail{}, false, err
	}
	members, err := loadTeamMembers(ctx, q, teamID)
	if err != nil {
		return TeamDetail{}, false, err
	}
	return TeamDetail{
		ID: team.ID, Name: team.Name, Description: team.Description,
		CreatedAt: team.CreatedAt, UpdatedAt: team.UpdatedAt, DeletedAt: team.DeletedAt,
		Members: members,
	}, true, nil
}

func teamDetailETag(detail TeamDetail) string {
	fields := []string{
		"containix-team-detail-etag-v1", detail.ID, detail.Name, detail.Description,
		intTag(int64(detail.CreatedAt)), intTag(int64(detail.UpdatedAt)), intTag(int64(detail.DeletedAt)),
		intTag(int64(len(detail.Members))),
	}
	members := append([]TeamMember(nil), detail.Members...)
	sort.SliceStable(members, func(i, j int) bool { return members[i].UserID < members[j].UserID })
	for _, member := range members {
		fields = append(fields, member.UserID, member.Email, member.DisplayName, member.Role, member.Source)
		if member.IdentityProviderID != nil {
			fields = append(fields, *member.IdentityProviderID)
		} else {
			fields = append(fields, "")
		}
		fields = append(fields, intTag(int64(member.CreatedAt)), intTag(int64(member.UpdatedAt)),
			intTag(int64(len(member.Roles))))
		roles := append([]Role(nil), member.Roles...)
		sort.SliceStable(roles, func(i, j int) bool {
			if roles[i].ID != roles[j].ID {
				return roles[i].ID < roles[j].ID
			}
			return roleETag(roles[i]) < roleETag(roles[j])
		})
		for _, role := range roles {
			fields = append(fields, roleETag(role))
		}
	}
	return formatETag(fields...)
}

// TeamDetailETag 返回团队详情的强 ETag（供 API handler 设置响应头）。
func TeamDetailETag(detail TeamDetail) string { return teamDetailETag(detail) }

func loadTeamMember(ctx context.Context, q querier, teamID, userID string) (TeamMember, bool, error) {
	roleMap, err := loadMemberRoles(ctx, q, teamID)
	if err != nil {
		return TeamMember{}, false, err
	}
	var (
		member  TeamMember
		prov    sql.NullString
		created int64
		updated int64
	)
	err = q.QueryRow(ctx,
		`SELECT tm.user_id, u.email, u.display_name, tm.role, tm.source,
		        tm.identity_provider_id, tm.created_at, tm.updated_at
		 FROM team_members tm JOIN users u ON u.id = tm.user_id
		 WHERE tm.team_id = ? AND tm.user_id = ?`, teamID, userID).
		Scan(&member.UserID, &member.Email, &member.DisplayName, &member.Role, &member.Source,
			&prov, &created, &updated)
	if err != nil {
		if errors.Is(err, store.ErrNoRows) {
			return TeamMember{}, false, nil
		}
		return TeamMember{}, false, err
	}
	member.IdentityProviderID = nullStringPtr(prov)
	member.CreatedAt = core.Millis(created)
	member.UpdatedAt = core.Millis(updated)
	member.Roles = roleMap[userID]
	if member.Roles == nil {
		member.Roles = []Role{}
	}
	return member, true, nil
}

func lockTeamTx(ctx context.Context, tx store.Tx, teamID string, suffix string) (Team, bool, error) {
	row := tx.QueryRow(ctx,
		"SELECT "+teamSelectColumns+" FROM teams WHERE id = ? AND deleted_at IS NULL"+suffix, teamID)
	team, err := scanTeam(row.Scan)
	if err != nil {
		if errors.Is(err, store.ErrNoRows) {
			return Team{}, false, nil
		}
		return Team{}, false, err
	}
	return team, true, nil
}

// ListTeams 列出未删除团队（平台 team:list）。
func (s *Service) ListTeams(ctx context.Context, actor httpx.Principal, limit, offset int) (TeamListData, *core.Error) {
	return s.ListTeamsFiltered(ctx, actor, limit, offset, "")
}

// escapeLike 转义 SQL LIKE 通配符，避免用户输入改变匹配语义。
func escapeLike(raw string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(raw)
}

// ListTeamsFiltered 在平台 team:list 授权下按名称/描述大小写不敏感关键词过滤团队，
// 供 #61 团队列表页面复用同一 service（JSON API 仍调用 ListTeams 不传 q）。
func (s *Service) ListTeamsFiltered(ctx context.Context, actor httpx.Principal, limit, offset int, q string) (TeamListData, *core.Error) {
	ac, appErr := s.contextFor(ctx, actor)
	if appErr != nil {
		return TeamListData{}, appErr
	}
	if appErr := s.requirePlatform(ctx, ac, "team:list"); appErr != nil {
		return TeamListData{}, s.deny(ctx, actor, appErr, "team_list_forbidden", nil, nil)
	}
	q = strings.TrimSpace(q)
	if utf8.RuneCountInString(q) > 200 {
		return TeamListData{}, validationFrom([]core.FieldError{{Field: "q", Code: core.FieldTooLong}})
	}
	limit, offset = normalizePage(limit, offset)
	where := "deleted_at IS NULL"
	var args []any
	if q != "" {
		pattern := "%" + escapeLike(strings.ToLower(q)) + "%"
		where += " AND (LOWER(name) LIKE ? ESCAPE '\\' OR LOWER(description) LIKE ? ESCAPE '\\')"
		args = append(args, pattern, pattern)
	}
	var total int
	if err := s.db.QueryRow(ctx, "SELECT COUNT(*) FROM teams WHERE "+where, args...).Scan(&total); err != nil {
		return TeamListData{}, errInternal(err)
	}
	rows, err := s.db.Query(ctx,
		"SELECT "+teamSelectColumns+" FROM teams WHERE "+where+" ORDER BY name ASC, id ASC LIMIT ? OFFSET ?",
		append(append([]any(nil), args...), limit, offset)...)
	if err != nil {
		return TeamListData{}, errInternal(err)
	}
	defer func() { _ = rows.Close() }()
	items := make([]Team, 0, limit)
	for rows.Next() {
		team, err := scanTeam(rows.Scan)
		if err != nil {
			return TeamListData{}, errInternal(err)
		}
		items = append(items, team)
	}
	if err := rows.Err(); err != nil {
		return TeamListData{}, errInternal(err)
	}
	return TeamListData{
		Items:      items,
		Pagination: core.NewOffsetPagination(core.OffsetPageRequest{Limit: limit, Offset: offset}, total, len(items)),
	}, nil
}

// CreateTeam 创建团队并在同一事务内物化三个团队内置角色模板。
func (s *Service) CreateTeam(ctx context.Context, actor httpx.Principal, in CreateTeamInput) (TeamDetail, *core.Error) {
	ac, appErr := s.contextFor(ctx, actor)
	if appErr != nil {
		return TeamDetail{}, appErr
	}
	if appErr := s.requirePlatform(ctx, ac, "team:create"); appErr != nil {
		return TeamDetail{}, s.deny(ctx, actor, appErr, "team_create_forbidden", nil, nil)
	}
	name, nameErr := validateTeamName(in.Name)
	desc, descErr := validateDescription(in.Description)
	var fields []core.FieldError
	if nameErr != nil {
		fields = append(fields, *nameErr)
	}
	if descErr != nil {
		fields = append(fields, *descErr)
	}
	if len(fields) > 0 {
		return TeamDetail{}, validationFrom(fields)
	}
	tx, err := s.db.Begin(ctx, nil)
	if err != nil {
		return TeamDetail{}, errInternal(err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(ctx)
		}
	}()
	now, err := s.dbNow(ctx, tx)
	if err != nil {
		return TeamDetail{}, errInternal(err)
	}
	uid, err := core.NewUUIDv7()
	if err != nil {
		return TeamDetail{}, errInternal(err)
	}
	teamID := uid.String()
	if _, err := tx.Exec(ctx,
		`INSERT INTO teams (id, name, description, created_at, updated_at, deleted_at)
		 VALUES (?, ?, ?, ?, ?, NULL)`, teamID, name, desc, now, now); err != nil {
		if errors.Is(err, store.ErrUniqueViolation) {
			return TeamDetail{}, errConflict()
		}
		return TeamDetail{}, errInternal(err)
	}
	if err := s.ensureTeamBuiltinRolesTx(ctx, tx, teamID, now); err != nil {
		return TeamDetail{}, errInternal(err)
	}
	entry := s.auditEntry(ctx, actor, audit.ActionTeamCreated, audit.ResourceTeam, teamID, &teamID, nil,
		map[string]any{"name": name})
	if appErr := s.appendAuditTx(ctx, tx, entry); appErr != nil {
		return TeamDetail{}, appErr
	}
	if err := s.commitTx(ctx, tx, s.audit != nil); err != nil {
		if errors.Is(err, store.ErrUniqueViolation) {
			return TeamDetail{}, errConflict()
		}
		return TeamDetail{}, errInternal(err)
	}
	committed = true
	detail, found, err := loadTeamDetail(ctx, s.db, teamID)
	if err != nil {
		return TeamDetail{}, errInternal(err)
	}
	if !found {
		return TeamDetail{}, errNotFound()
	}
	return detail, nil
}

// GetTeam 返回团队详情（含成员与团队角色）。
func (s *Service) GetTeam(ctx context.Context, actor httpx.Principal, teamID string) (TeamDetail, string, *core.Error) {
	ac, appErr := s.contextFor(ctx, actor)
	if appErr != nil {
		return TeamDetail{}, "", appErr
	}
	if appErr := s.requireTeam(ctx, ac, teamID, "team:read"); appErr != nil {
		if appErr.Code == core.CodeForbidden {
			return TeamDetail{}, "", s.deny(ctx, actor, appErr, "team_read_forbidden", &teamID, nil)
		}
		return TeamDetail{}, "", appErr
	}
	detail, found, err := loadTeamDetail(ctx, s.db, teamID)
	if err != nil {
		return TeamDetail{}, "", errInternal(err)
	}
	if !found {
		return TeamDetail{}, "", errNotFound()
	}
	return detail, teamDetailETag(detail), nil
}

// UpdateTeam 部分更新团队名称/描述（可选 If-Match 强 ETag；唯一名冲突 409）。
func (s *Service) UpdateTeam(ctx context.Context, actor httpx.Principal, teamID string, in UpdateTeamInput) (TeamDetail, string, *core.Error) {
	ac, appErr := s.contextFor(ctx, actor)
	if appErr != nil {
		return TeamDetail{}, "", appErr
	}
	if appErr := s.requireTeam(ctx, ac, teamID, "team:update"); appErr != nil {
		if appErr.Code == core.CodeForbidden {
			return TeamDetail{}, "", s.deny(ctx, actor, appErr, "team_update_forbidden", &teamID, nil)
		}
		return TeamDetail{}, "", appErr
	}
	var fields []core.FieldError
	var newName, newDesc *string
	if in.Name != nil {
		value, fe := validateTeamName(*in.Name)
		if fe != nil {
			fields = append(fields, *fe)
		} else {
			newName = &value
		}
	}
	if in.Description != nil {
		value, fe := validateDescription(*in.Description)
		if fe != nil {
			fields = append(fields, *fe)
		} else {
			newDesc = &value
		}
	}
	if in.Name == nil && in.Description == nil {
		fields = append(fields, core.FieldError{
			Field: "body", Code: core.FieldRequired, Message: "at least one of name or description is required",
		})
	}
	if len(fields) > 0 {
		return TeamDetail{}, "", validationFrom(fields)
	}
	var expectedETag string
	if in.IfMatch != nil {
		parsed, ok := parseStrongETagValue(*in.IfMatch)
		if !ok {
			return TeamDetail{}, "", core.New(core.CodePreconditionFailed)
		}
		expectedETag = parsed
	}

	tx, err := s.db.Begin(ctx, nil)
	if err != nil {
		return TeamDetail{}, "", errInternal(err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(ctx)
		}
	}()
	team, found, err := lockTeamTx(ctx, tx, teamID, s.lockSuffix())
	if err != nil {
		return TeamDetail{}, "", errInternal(err)
	}
	if !found {
		return TeamDetail{}, "", errNotFound()
	}
	if expectedETag != "" {
		currentDetail, found, err := loadTeamDetail(ctx, tx, teamID)
		if err != nil {
			return TeamDetail{}, "", errInternal(err)
		}
		if !found {
			return TeamDetail{}, "", errNotFound()
		}
		if !etagMatches(expectedETag, teamDetailETag(currentDetail)) {
			return TeamDetail{}, "", core.New(core.CodePreconditionFailed)
		}
	}
	now, err := s.dbNow(ctx, tx)
	if err != nil {
		return TeamDetail{}, "", errInternal(err)
	}
	finalName, finalDesc := team.Name, team.Description
	changed := make([]string, 0, 2)
	if newName != nil && *newName != team.Name {
		finalName = *newName
		changed = append(changed, "name")
	}
	if newDesc != nil && *newDesc != team.Description {
		finalDesc = *newDesc
		changed = append(changed, "description")
	}
	if len(changed) > 0 {
		if _, err := tx.Exec(ctx,
			"UPDATE teams SET name = ?, description = ?, updated_at = ? WHERE id = ? AND deleted_at IS NULL",
			finalName, finalDesc, now, teamID); err != nil {
			if errors.Is(err, store.ErrUniqueViolation) {
				return TeamDetail{}, "", errConflict()
			}
			return TeamDetail{}, "", errInternal(err)
		}
		entry := s.auditEntry(ctx, actor, audit.ActionTeamUpdated, audit.ResourceTeam, teamID, &teamID, nil,
			map[string]any{"changed": changed})
		if appErr := s.appendAuditTx(ctx, tx, entry); appErr != nil {
			return TeamDetail{}, "", appErr
		}
	}
	if err := s.commitTx(ctx, tx, len(changed) > 0 && s.audit != nil); err != nil {
		if errors.Is(err, store.ErrUniqueViolation) {
			return TeamDetail{}, "", errConflict()
		}
		return TeamDetail{}, "", errInternal(err)
	}
	committed = true
	detail, found, err := loadTeamDetail(ctx, s.db, teamID)
	if err != nil {
		return TeamDetail{}, "", errInternal(err)
	}
	if !found {
		return TeamDetail{}, "", errNotFound()
	}
	return detail, teamDetailETag(detail), nil
}

// DeleteTeam 软删除团队：同一事务吊销全部团队 API Key（保留历史行）、清理成员/
// 角色/环境授权/例外/团队共享关系并写审计；重复删除返回 404。
func (s *Service) DeleteTeam(ctx context.Context, actor httpx.Principal, teamID string, ifMatch *string) *core.Error {
	ac, appErr := s.contextFor(ctx, actor)
	if appErr != nil {
		return appErr
	}
	if appErr := s.requireTeam(ctx, ac, teamID, "team:delete"); appErr != nil {
		if appErr.Code == core.CodeForbidden {
			return s.deny(ctx, actor, appErr, "team_delete_forbidden", &teamID, nil)
		}
		return appErr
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
	team, found, err := lockTeamTx(ctx, tx, teamID, s.lockSuffix())
	if err != nil {
		return errInternal(err)
	}
	if !found {
		return errNotFound()
	}
	if expectedETag != "" {
		currentDetail, found, err := loadTeamDetail(ctx, tx, teamID)
		if err != nil {
			return errInternal(err)
		}
		if !found {
			return errNotFound()
		}
		if !etagMatches(expectedETag, teamDetailETag(currentDetail)) {
			return core.New(core.CodePreconditionFailed)
		}
	}
	now, err := s.dbNow(ctx, tx)
	if err != nil {
		return errInternal(err)
	}
	// 1. 通过 #63 identity.Service.RevokeTeamAPIKeysWithAuditTx 在同一事务吊销
	// 全部活跃团队 API Key（revoked_reason=team_deleted，保留历史行）并逐条追加
	// auth.api_key.batch_revoked 审计（恰好一次，本服务不再重复写）；任何失败整体回滚 503。
	revokedKeys, err := s.teamAPIKeyRevoker.RevokeTeamAPIKeysWithAuditTx(ctx, tx, ac.ActorUserID(), teamID, now)
	if err != nil {
		return errServiceUnavailable(err)
	}
	// 2. 清理团队关系：成员、团队角色（级联 role_permissions/user_roles）、
	// 环境授权边/例外（subject_type=team）、以该团队为受让方的对象共享。
	if _, err := tx.Exec(ctx, "DELETE FROM object_shares WHERE grantee_type = 'team' AND grantee_id = ?", teamID); err != nil {
		return errInternal(err)
	}
	if _, err := tx.Exec(ctx, "DELETE FROM environment_grant_exceptions WHERE subject_type = 'team' AND subject_id = ?", teamID); err != nil {
		return errInternal(err)
	}
	if _, err := tx.Exec(ctx, "DELETE FROM environment_grants WHERE subject_type = 'team' AND subject_id = ?", teamID); err != nil {
		return errInternal(err)
	}
	if _, err := tx.Exec(ctx, "DELETE FROM user_roles WHERE role_id IN (SELECT id FROM roles WHERE team_id = ?)", teamID); err != nil {
		return errInternal(err)
	}
	if _, err := tx.Exec(ctx, "DELETE FROM roles WHERE team_id = ?", teamID); err != nil {
		return errInternal(err)
	}
	if _, err := tx.Exec(ctx, "DELETE FROM team_members WHERE team_id = ?", teamID); err != nil {
		return errInternal(err)
	}
	res, err := tx.Exec(ctx, "UPDATE teams SET deleted_at = ?, updated_at = ? WHERE id = ? AND deleted_at IS NULL", now, now, teamID)
	if err != nil {
		return errInternal(err)
	}
	if affected, err := res.RowsAffected(); err != nil || affected != 1 {
		return errNotFound()
	}
	entry := s.auditEntry(ctx, actor, audit.ActionTeamDeleted, audit.ResourceTeam, teamID, &teamID, nil,
		map[string]any{"revoked_api_keys": len(revokedKeys), "team_name": team.Name})
	if appErr := s.appendAuditTx(ctx, tx, entry); appErr != nil {
		return appErr
	}
	if err := s.commitTx(ctx, tx, s.audit != nil); err != nil {
		return errInternal(err)
	}
	committed = true
	return nil
}

func validateMemberRole(raw string) (string, *core.FieldError) {
	switch raw {
	case "owner", "member":
		return raw, nil
	case "":
		return "", &core.FieldError{Field: "role", Code: core.FieldRequired, Message: "is required"}
	default:
		return "", &core.FieldError{Field: "role", Code: core.FieldUnsupportedValue, Message: "must be owner or member"}
	}
}

func teamOwnerRoleIDTx(ctx context.Context, tx store.Tx, teamID string) (string, error) {
	var id string
	err := tx.QueryRow(ctx,
		"SELECT id FROM roles WHERE team_id = ? AND template_key = ?", teamID, string(authz.TemplateTeamOwner)).Scan(&id)
	return id, err
}

func containsString(values []string, target string) bool {
	for _, v := range values {
		if v == target {
			return true
		}
	}
	return false
}

func removeString(values []string, target string) []string {
	out := make([]string, 0, len(values))
	for _, v := range values {
		if v != target {
			out = append(out, v)
		}
	}
	return out
}

func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	x := append([]string(nil), a...)
	y := append([]string(nil), b...)
	sort.Strings(x)
	sort.Strings(y)
	for i := range x {
		if x[i] != y[i] {
			return false
		}
	}
	return true
}

// AddTeamMember 添加团队成员并分配团队角色。团队 owner 成员自动包含内置 team_owner
// 角色；显式 role_ids 必须属于该团队且不得超过操作者当前通道有效权限。
func (s *Service) AddTeamMember(ctx context.Context, actor httpx.Principal, teamID string, in AddTeamMemberInput) (TeamMember, *core.Error) {
	ac, appErr := s.authorizeTeamGovernance(ctx, actor, teamID)
	if appErr != nil {
		if appErr.Code == core.CodeForbidden {
			return TeamMember{}, s.deny(ctx, actor, appErr, "member_manage_forbidden", &teamID, nil)
		}
		return TeamMember{}, appErr
	}
	var fields []core.FieldError
	if fe := validateUUIDField("user_id", in.UserID); fe != nil {
		fields = append(fields, *fe)
	}
	role := in.Role
	if role == "" {
		role = "member"
	}
	if _, fe := validateMemberRole(role); fe != nil {
		fields = append(fields, *fe)
	}
	var explicitRoleIDs []string
	hasExplicitRoles := in.RoleIDs != nil
	if hasExplicitRoles {
		ids, idErrs := validateRoleIDList(*in.RoleIDs)
		fields = append(fields, idErrs...)
		explicitRoleIDs = ids
	}
	if len(fields) > 0 {
		return TeamMember{}, validationFrom(core.NormalizeFieldErrors(fields))
	}
	candidates := teamGrantablePermissionSets(ac, teamID)

	tx, err := s.db.Begin(ctx, nil)
	if err != nil {
		return TeamMember{}, errInternal(err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(ctx)
		}
	}()
	team, found, err := lockTeamTx(ctx, tx, teamID, s.lockSuffix())
	if err != nil {
		return TeamMember{}, errInternal(err)
	}
	if !found {
		return TeamMember{}, errNotFound()
	}
	_ = team
	now, err := s.dbNow(ctx, tx)
	if err != nil {
		return TeamMember{}, errInternal(err)
	}
	var exists int
	if err := tx.QueryRow(ctx, "SELECT 1 FROM users WHERE id = ? AND deleted_at IS NULL", in.UserID).Scan(&exists); err != nil {
		if errors.Is(err, store.ErrNoRows) {
			return TeamMember{}, core.ValidationError(core.FieldError{
				Field: "user_id", Code: core.FieldUnsupportedValue, Message: "user does not exist or is deleted",
			})
		}
		return TeamMember{}, errInternal(err)
	}
	if err := s.ensureTeamBuiltinRolesTx(ctx, tx, teamID, now); err != nil {
		return TeamMember{}, errInternal(err)
	}
	ownerRoleID, err := teamOwnerRoleIDTx(ctx, tx, teamID)
	if err != nil {
		return TeamMember{}, errInternal(err)
	}
	effectiveRoleIDs := explicitRoleIDs
	if !hasExplicitRoles {
		if role == "owner" {
			effectiveRoleIDs = []string{ownerRoleID}
		} else {
			effectiveRoleIDs = []string{}
		}
	} else if role == "owner" && !containsString(effectiveRoleIDs, ownerRoleID) {
		effectiveRoleIDs = append(effectiveRoleIDs, ownerRoleID)
		sort.Strings(effectiveRoleIDs)
	}
	if role == "member" && containsString(effectiveRoleIDs, ownerRoleID) {
		return TeamMember{}, core.ValidationError(core.FieldError{
			Field: "role_ids", Code: core.FieldNotAllowed, Message: "team_owner role requires owner membership role",
		})
	}
	roles, invalidDefinition, appErr := resolveTeamRoleAssignmentsTx(ctx, tx, teamID, effectiveRoleIDs, candidates)
	if appErr != nil {
		if invalidDefinition {
			_ = tx.Rollback(ctx)
			committed = true
			return TeamMember{}, s.deny(ctx, actor, appErr, "invalid_role_definition", &teamID, nil)
		}
		return TeamMember{}, appErr
	}
	_ = roles
	if _, err := tx.Exec(ctx,
		`INSERT INTO team_members (team_id, user_id, role, source, identity_provider_id, created_at, updated_at)
		 VALUES (?, ?, ?, 'manual', NULL, ?, ?)`, teamID, in.UserID, role, now, now); err != nil {
		if errors.Is(err, store.ErrUniqueViolation) {
			return TeamMember{}, errConflict()
		}
		return TeamMember{}, errInternal(err)
	}
	// 清理可能残留的团队角色分配后写入本次分配（idempotent 语义）。
	if _, err := tx.Exec(ctx,
		"DELETE FROM user_roles WHERE user_id = ? AND role_id IN (SELECT id FROM roles WHERE team_id = ?)",
		in.UserID, teamID); err != nil {
		return TeamMember{}, errInternal(err)
	}
	actorUserID := ac.ActorUserID()
	var assignedBy any
	if actorUserID != "" {
		assignedBy = actorUserID
	}
	for _, roleID := range effectiveRoleIDs {
		if _, err := tx.Exec(ctx,
			"INSERT INTO user_roles (user_id, role_id, assigned_by, created_at) VALUES (?, ?, ?, ?)",
			in.UserID, roleID, assignedBy, now); err != nil {
			return TeamMember{}, errInternal(err)
		}
	}
	entry := s.auditEntry(ctx, actor, audit.ActionTeamMemberAdded, audit.ResourceMembership, in.UserID, &teamID, nil,
		map[string]any{"role": role, "role_ids": effectiveRoleIDs})
	if appErr := s.appendAuditTx(ctx, tx, entry); appErr != nil {
		return TeamMember{}, appErr
	}
	member, ok, err := loadTeamMember(ctx, tx, teamID, in.UserID)
	if err != nil {
		return TeamMember{}, errInternal(err)
	}
	if !ok {
		return TeamMember{}, errInternal(errors.New("authzadmin: inserted member not found"))
	}
	if err := s.commitTx(ctx, tx, s.audit != nil); err != nil {
		if errors.Is(err, store.ErrUniqueViolation) {
			return TeamMember{}, errConflict()
		}
		return TeamMember{}, errInternal(err)
	}
	committed = true
	return member, nil
}

// UpdateTeamMember 更新成员角色/团队角色分配；降级或移除最后一个团队 owner
// 返回 409 CONFLICT（data.reason=last_team_owner）。
func (s *Service) UpdateTeamMember(ctx context.Context, actor httpx.Principal, teamID, userID string, in UpdateTeamMemberInput) (TeamMember, *core.Error) {
	ac, appErr := s.authorizeTeamGovernance(ctx, actor, teamID)
	if appErr != nil {
		if appErr.Code == core.CodeForbidden {
			return TeamMember{}, s.deny(ctx, actor, appErr, "member_manage_forbidden", &teamID, nil)
		}
		return TeamMember{}, appErr
	}
	if !core.ValidateUUIDv7(userID) {
		return TeamMember{}, errNotFound()
	}
	var fields []core.FieldError
	var newRolePtr *string
	if in.Role != nil {
		value, fe := validateMemberRole(*in.Role)
		if fe != nil {
			fields = append(fields, *fe)
		} else {
			newRolePtr = &value
		}
	}
	var explicitRoleIDs []string
	hasExplicitRoles := in.RoleIDs != nil
	if hasExplicitRoles {
		ids, idErrs := validateRoleIDList(*in.RoleIDs)
		fields = append(fields, idErrs...)
		explicitRoleIDs = ids
	}
	if in.Role == nil && in.RoleIDs == nil {
		fields = append(fields, core.FieldError{
			Field: "body", Code: core.FieldRequired, Message: "at least one of role or role_ids is required",
		})
	}
	if len(fields) > 0 {
		return TeamMember{}, validationFrom(core.NormalizeFieldErrors(fields))
	}
	candidates := teamGrantablePermissionSets(ac, teamID)

	tx, err := s.db.Begin(ctx, nil)
	if err != nil {
		return TeamMember{}, errInternal(err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(ctx)
		}
	}()
	if _, found, err := lockTeamTx(ctx, tx, teamID, s.lockSuffix()); err != nil {
		return TeamMember{}, errInternal(err)
	} else if !found {
		return TeamMember{}, errNotFound()
	}
	var existingRole string
	if err := tx.QueryRow(ctx,
		"SELECT role FROM team_members WHERE team_id = ? AND user_id = ?", teamID, userID).Scan(&existingRole); err != nil {
		if errors.Is(err, store.ErrNoRows) {
			return TeamMember{}, errNotFound()
		}
		return TeamMember{}, errInternal(err)
	}
	now, err := s.dbNow(ctx, tx)
	if err != nil {
		return TeamMember{}, errInternal(err)
	}
	if err := s.ensureTeamBuiltinRolesTx(ctx, tx, teamID, now); err != nil {
		return TeamMember{}, errInternal(err)
	}
	ownerRoleID, err := teamOwnerRoleIDTx(ctx, tx, teamID)
	if err != nil {
		return TeamMember{}, errInternal(err)
	}
	newRole := existingRole
	if newRolePtr != nil {
		newRole = *newRolePtr
	}
	if existingRole == "owner" && newRole != "owner" {
		var owners int
		if err := tx.QueryRow(ctx,
			"SELECT COUNT(*) FROM team_members WHERE team_id = ? AND role = 'owner'", teamID).Scan(&owners); err != nil {
			return TeamMember{}, errInternal(err)
		}
		if owners <= 1 {
			_ = tx.Rollback(ctx)
			committed = true
			return TeamMember{}, conflictReason(ReasonLastTeamOwner)
		}
	}
	existingRoleIDs, err := teamRoleIDsForUser(ctx, tx, teamID, userID)
	if err != nil {
		return TeamMember{}, errInternal(err)
	}
	effectiveRoleIDs := existingRoleIDs
	if hasExplicitRoles {
		effectiveRoleIDs = explicitRoleIDs
	}
	if newRole == "owner" {
		if !containsString(effectiveRoleIDs, ownerRoleID) {
			effectiveRoleIDs = append(effectiveRoleIDs, ownerRoleID)
			sort.Strings(effectiveRoleIDs)
		}
	} else {
		if hasExplicitRoles && containsString(effectiveRoleIDs, ownerRoleID) {
			return TeamMember{}, core.ValidationError(core.FieldError{
				Field: "role_ids", Code: core.FieldNotAllowed, Message: "team_owner role requires owner membership role",
			})
		}
		if !hasExplicitRoles {
			effectiveRoleIDs = removeString(effectiveRoleIDs, ownerRoleID)
		}
	}
	if _, invalidDefinition, appErr := resolveTeamRoleAssignmentsTx(ctx, tx, teamID, effectiveRoleIDs, candidates); appErr != nil {
		if invalidDefinition {
			_ = tx.Rollback(ctx)
			committed = true
			return TeamMember{}, s.deny(ctx, actor, appErr, "invalid_role_definition", &teamID, nil)
		}
		return TeamMember{}, appErr
	}
	roleChanged := newRole != existingRole
	rolesChanged := !stringSlicesEqual(effectiveRoleIDs, existingRoleIDs)
	if roleChanged || rolesChanged {
		if _, err := tx.Exec(ctx,
			"UPDATE team_members SET role = ?, updated_at = ? WHERE team_id = ? AND user_id = ?",
			newRole, now, teamID, userID); err != nil {
			return TeamMember{}, errInternal(err)
		}
		if _, err := tx.Exec(ctx,
			"DELETE FROM user_roles WHERE user_id = ? AND role_id IN (SELECT id FROM roles WHERE team_id = ?)",
			userID, teamID); err != nil {
			return TeamMember{}, errInternal(err)
		}
		actorUserID := ac.ActorUserID()
		var assignedBy any
		if actorUserID != "" {
			assignedBy = actorUserID
		}
		for _, roleID := range effectiveRoleIDs {
			if _, err := tx.Exec(ctx,
				"INSERT INTO user_roles (user_id, role_id, assigned_by, created_at) VALUES (?, ?, ?, ?)",
				userID, roleID, assignedBy, now); err != nil {
				return TeamMember{}, errInternal(err)
			}
		}
		entry := s.auditEntry(ctx, actor, audit.ActionTeamMemberRoleChanged, audit.ResourceMembership, userID, &teamID, nil,
			map[string]any{"old_role": existingRole, "new_role": newRole, "role_ids": effectiveRoleIDs})
		if appErr := s.appendAuditTx(ctx, tx, entry); appErr != nil {
			return TeamMember{}, appErr
		}
	}
	member, ok, err := loadTeamMember(ctx, tx, teamID, userID)
	if err != nil {
		return TeamMember{}, errInternal(err)
	}
	if !ok {
		return TeamMember{}, errNotFound()
	}
	if err := s.commitTx(ctx, tx, (roleChanged || rolesChanged) && s.audit != nil); err != nil {
		return TeamMember{}, errInternal(err)
	}
	committed = true
	return member, nil
}

// RemoveTeamMember 移除团队成员并清理其团队角色分配；不得移除最后一个团队 owner。
func (s *Service) RemoveTeamMember(ctx context.Context, actor httpx.Principal, teamID, userID string) *core.Error {
	if _, appErr := s.authorizeTeamGovernance(ctx, actor, teamID); appErr != nil {
		if appErr.Code == core.CodeForbidden {
			return s.deny(ctx, actor, appErr, "member_manage_forbidden", &teamID, nil)
		}
		return appErr
	}
	if !core.ValidateUUIDv7(userID) {
		return errNotFound()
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
	if _, found, err := lockTeamTx(ctx, tx, teamID, s.lockSuffix()); err != nil {
		return errInternal(err)
	} else if !found {
		return errNotFound()
	}
	var memberRole string
	if err := tx.QueryRow(ctx,
		"SELECT role FROM team_members WHERE team_id = ? AND user_id = ?", teamID, userID).Scan(&memberRole); err != nil {
		if errors.Is(err, store.ErrNoRows) {
			return errNotFound()
		}
		return errInternal(err)
	}
	if memberRole == "owner" {
		var owners int
		if err := tx.QueryRow(ctx,
			"SELECT COUNT(*) FROM team_members WHERE team_id = ? AND role = 'owner'", teamID).Scan(&owners); err != nil {
			return errInternal(err)
		}
		if owners <= 1 {
			_ = tx.Rollback(ctx)
			committed = true
			return conflictReason(ReasonLastTeamOwner)
		}
	}
	if _, err := tx.Exec(ctx,
		"DELETE FROM user_roles WHERE user_id = ? AND role_id IN (SELECT id FROM roles WHERE team_id = ?)",
		userID, teamID); err != nil {
		return errInternal(err)
	}
	if _, err := tx.Exec(ctx, "DELETE FROM team_members WHERE team_id = ? AND user_id = ?", teamID, userID); err != nil {
		return errInternal(err)
	}
	entry := s.auditEntry(ctx, actor, audit.ActionTeamMemberRemoved, audit.ResourceMembership, userID, &teamID, nil,
		map[string]any{"role": memberRole})
	if appErr := s.appendAuditTx(ctx, tx, entry); appErr != nil {
		return appErr
	}
	if err := s.commitTx(ctx, tx, s.audit != nil); err != nil {
		return errInternal(err)
	}
	committed = true
	return nil
}

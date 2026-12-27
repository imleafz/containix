package authzadmin

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"github.com/imleafz/containix/internal/audit"
	"github.com/imleafz/containix/internal/authz"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/store"
)

func validateSubjectExists(ctx context.Context, q querier, subjectType, subjectID string) *core.FieldError {
	var table string
	switch subjectType {
	case "user":
		table = "users"
	case "team":
		table = "teams"
	default:
		return &core.FieldError{Field: "subject_type", Code: core.FieldUnsupportedValue, Message: "must be user or team"}
	}
	var one int
	err := q.QueryRow(ctx, "SELECT 1 FROM "+table+" WHERE id = ? AND deleted_at IS NULL", subjectID).Scan(&one)
	if errors.Is(err, store.ErrNoRows) {
		return &core.FieldError{Field: "subject_id", Code: core.FieldUnsupportedValue, Message: "subject does not exist or is deleted"}
	}
	if err != nil {
		return &core.FieldError{Field: "subject_id", Code: core.FieldInvalidFormat, Message: "subject lookup failed"}
	}
	return nil
}

func validateSubjectForGrant(ctx context.Context, q querier, subjectType, subjectID string) []core.FieldError {
	var fields []core.FieldError
	if _, fe := validateSubjectType(subjectType); fe != nil {
		fields = append(fields, *fe)
	}
	if fe := validateUUIDField("subject_id", subjectID); fe != nil {
		fields = append(fields, *fe)
	}
	if len(fields) > 0 {
		return core.NormalizeFieldErrors(fields)
	}
	if fe := validateSubjectExists(ctx, q, subjectType, subjectID); fe != nil {
		fields = append(fields, *fe)
	}
	return fields
}

func scanGrant(scan func(dest ...any) error) (EnvironmentGrant, error) {
	var (
		grant     EnvironmentGrant
		grantedBy sql.NullString
		createdAt int64
		updatedAt int64
	)
	if err := scan(&grant.ID, &grant.EnvID, &grant.SubjectType, &grant.SubjectID, &grant.Permission,
		&grantedBy, &createdAt, &updatedAt); err != nil {
		return EnvironmentGrant{}, err
	}
	grant.GrantedBy = nullStringPtr(grantedBy)
	grant.CreatedAt = core.Millis(createdAt)
	grant.UpdatedAt = core.Millis(updatedAt)
	return grant, nil
}

const grantSelectColumns = "id, env_id, subject_type, subject_id, permission, granted_by, created_at, updated_at"

// ListGrants 列出环境授权边（需要环境范围 manage 级别 + environment:read 动作，
// 平台内置角色按全局范围与只读动作）。
func (s *Service) ListGrants(ctx context.Context, actor httpx.Principal, envID string, limit, offset int) (EnvironmentGrantListData, *core.Error) {
	ac, appErr := s.contextFor(ctx, actor)
	if appErr != nil {
		return EnvironmentGrantListData{}, appErr
	}
	if appErr := s.requireEnvironment(ctx, ac, envID, "environment:read", authz.ScopeLevelManage); appErr != nil {
		if appErr.Code == core.CodeForbidden {
			return EnvironmentGrantListData{}, s.deny(ctx, actor, appErr, "grant_list_forbidden", nil, &envID)
		}
		return EnvironmentGrantListData{}, appErr
	}
	limit, offset = normalizePage(limit, offset)
	var total int
	if err := s.db.QueryRow(ctx, "SELECT COUNT(*) FROM environment_grants WHERE env_id = ?", envID).Scan(&total); err != nil {
		return EnvironmentGrantListData{}, errInternal(err)
	}
	rows, err := s.db.Query(ctx,
		"SELECT "+grantSelectColumns+" FROM environment_grants WHERE env_id = ? ORDER BY created_at ASC, id ASC LIMIT ? OFFSET ?",
		envID, limit, offset)
	if err != nil {
		return EnvironmentGrantListData{}, errInternal(err)
	}
	defer func() { _ = rows.Close() }()
	items := make([]EnvironmentGrant, 0, limit)
	for rows.Next() {
		grant, err := scanGrant(rows.Scan)
		if err != nil {
			return EnvironmentGrantListData{}, errInternal(err)
		}
		items = append(items, grant)
	}
	if err := rows.Err(); err != nil {
		return EnvironmentGrantListData{}, errInternal(err)
	}
	return EnvironmentGrantListData{
		Items:      items,
		Pagination: core.NewOffsetPagination(core.OffsetPageRequest{Limit: limit, Offset: offset}, total, len(items)),
	}, nil
}

// CreateGrant 创建环境授权边（范围级别只接受 environment:read/use/manage；
// 写授权边需要平台专属 environment:manage 动作）。
func (s *Service) CreateGrant(ctx context.Context, actor httpx.Principal, envID string, in CreateGrantInput) (EnvironmentGrant, *core.Error) {
	ac, appErr := s.contextFor(ctx, actor)
	if appErr != nil {
		return EnvironmentGrant{}, appErr
	}
	if appErr := s.requireEnvironment(ctx, ac, envID, "environment:manage", authz.ScopeLevelManage); appErr != nil {
		if appErr.Code == core.CodeForbidden {
			return EnvironmentGrant{}, s.deny(ctx, actor, appErr, "grant_manage_forbidden", nil, &envID)
		}
		return EnvironmentGrant{}, appErr
	}
	var fields []core.FieldError
	fields = append(fields, validateSubjectForGrant(ctx, s.db, in.SubjectType, in.SubjectID)...)
	level, permErr := validateScopeLevelField(in.Permission)
	if permErr != nil {
		fields = append(fields, *permErr)
	}
	if len(fields) > 0 {
		return EnvironmentGrant{}, validationFrom(core.NormalizeFieldErrors(fields))
	}
	tx, err := s.db.Begin(ctx, nil)
	if err != nil {
		return EnvironmentGrant{}, errInternal(err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(ctx)
		}
	}()
	now, err := s.dbNow(ctx, tx)
	if err != nil {
		return EnvironmentGrant{}, errInternal(err)
	}
	uid, err := core.NewUUIDv7()
	if err != nil {
		return EnvironmentGrant{}, errInternal(err)
	}
	grantID := uid.String()
	var grantedBy any
	if actorUserID := ac.ActorUserID(); actorUserID != "" {
		grantedBy = actorUserID
	}
	if _, err := tx.Exec(ctx,
		`INSERT INTO environment_grants (id, env_id, subject_type, subject_id, permission, granted_by, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		grantID, envID, in.SubjectType, in.SubjectID, string(level), grantedBy, now, now); err != nil {
		if errors.Is(err, store.ErrUniqueViolation) {
			return EnvironmentGrant{}, errConflict()
		}
		return EnvironmentGrant{}, errInternal(err)
	}
	entry := s.auditEntry(ctx, actor, audit.ActionEnvironmentGrantCreated, audit.ResourceEnvironmentGrant,
		grantID, nil, &envID, map[string]any{
			"subject_type": in.SubjectType, "subject_id": in.SubjectID, "permission": string(level),
		})
	if appErr := s.appendAuditTx(ctx, tx, entry); appErr != nil {
		return EnvironmentGrant{}, appErr
	}
	if err := s.commitTx(ctx, tx, s.audit != nil); err != nil {
		if errors.Is(err, store.ErrUniqueViolation) {
			return EnvironmentGrant{}, errConflict()
		}
		return EnvironmentGrant{}, errInternal(err)
	}
	committed = true
	grant, found, err := loadGrant(ctx, s.db, envID, grantID)
	if err != nil {
		return EnvironmentGrant{}, errInternal(err)
	}
	if !found {
		return EnvironmentGrant{}, errInternal(errors.New("authzadmin: inserted grant not found"))
	}
	return grant, nil
}

func loadGrant(ctx context.Context, q querier, envID, grantID string) (EnvironmentGrant, bool, error) {
	row := q.QueryRow(ctx,
		"SELECT "+grantSelectColumns+" FROM environment_grants WHERE id = ? AND env_id = ?", grantID, envID)
	grant, err := scanGrant(row.Scan)
	if err != nil {
		if errors.Is(err, store.ErrNoRows) {
			return EnvironmentGrant{}, false, nil
		}
		return EnvironmentGrant{}, false, err
	}
	return grant, true, nil
}

// DeleteGrant 删除环境授权边（仅平台 environment:manage 动作）。
func (s *Service) DeleteGrant(ctx context.Context, actor httpx.Principal, envID, grantID string) *core.Error {
	ac, appErr := s.contextFor(ctx, actor)
	if appErr != nil {
		return appErr
	}
	if appErr := s.requireEnvironment(ctx, ac, envID, "environment:manage", authz.ScopeLevelManage); appErr != nil {
		if appErr.Code == core.CodeForbidden {
			return s.deny(ctx, actor, appErr, "grant_manage_forbidden", nil, &envID)
		}
		return appErr
	}
	if !core.ValidateUUIDv7(grantID) {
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
	res, err := tx.Exec(ctx, "DELETE FROM environment_grants WHERE id = ? AND env_id = ?", grantID, envID)
	if err != nil {
		return errInternal(err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return errInternal(err)
	}
	if affected == 0 {
		return errNotFound()
	}
	entry := s.auditEntry(ctx, actor, audit.ActionEnvironmentGrantDeleted, audit.ResourceEnvironmentGrant,
		grantID, nil, &envID, nil)
	if appErr := s.appendAuditTx(ctx, tx, entry); appErr != nil {
		return appErr
	}
	if err := s.commitTx(ctx, tx, s.audit != nil); err != nil {
		return errInternal(err)
	}
	committed = true
	return nil
}

func normalizeBatchTags(in BatchGrantsInput) ([]string, []core.FieldError) {
	raw := append([]string(nil), in.Tags...)
	if strings.TrimSpace(in.Tag) != "" {
		raw = append(raw, in.Tag)
	}
	if len(raw) == 0 {
		return nil, []core.FieldError{{Field: "tags", Code: core.FieldRequired, Message: "at least one tag selector is required"}}
	}
	tags, errs := validateNormalizedTags("tags", raw, 100)
	return tags, errs
}

// BatchGrants 按 environment_tags 选择器批量物化或撤销 environment_grants 行。
// 运行时授权从不读取 environment_tags；本接口只写入/删除 environment_grants 行。
// 语义为原子批量：预检全部匹配环境可管理后才在单事务内变更并逐环境写审计。
func (s *Service) BatchGrants(ctx context.Context, actor httpx.Principal, anchorEnvID string, in BatchGrantsInput) (EnvironmentGrantBatchData, *core.Error) {
	ac, appErr := s.contextFor(ctx, actor)
	if appErr != nil {
		return EnvironmentGrantBatchData{}, appErr
	}
	if appErr := s.requireEnvironment(ctx, ac, anchorEnvID, "environment:manage", authz.ScopeLevelManage); appErr != nil {
		if appErr.Code == core.CodeForbidden {
			return EnvironmentGrantBatchData{}, s.deny(ctx, actor, appErr, "grant_batch_forbidden", nil, &anchorEnvID)
		}
		return EnvironmentGrantBatchData{}, appErr
	}
	var fields []core.FieldError
	tags, tagErrs := normalizeBatchTags(in)
	fields = append(fields, tagErrs...)
	fields = append(fields, validateSubjectForGrant(ctx, s.db, in.SubjectType, in.SubjectID)...)
	level, permErr := validateScopeLevelField(in.Permission)
	if permErr != nil {
		fields = append(fields, *permErr)
	}
	switch in.Action {
	case "grant", "revoke":
	case "":
		fields = append(fields, core.FieldError{Field: "action", Code: core.FieldRequired, Message: "is required"})
	default:
		fields = append(fields, core.FieldError{Field: "action", Code: core.FieldUnsupportedValue, Message: "must be grant or revoke"})
	}
	if len(fields) > 0 {
		return EnvironmentGrantBatchData{}, validationFrom(core.NormalizeFieldErrors(fields))
	}
	// 按任一标签匹配未删除环境（OR 语义）。
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(tags)), ",")
	args := make([]any, 0, len(tags))
	for _, tag := range tags {
		args = append(args, tag)
	}
	rows, err := s.db.Query(ctx,
		`SELECT DISTINCT et.env_id
		 FROM environment_tags et
		 JOIN environments e ON e.id = et.env_id AND e.deleted_at IS NULL
		 WHERE et.tag IN (`+placeholders+`)
		 ORDER BY et.env_id ASC`, args...)
	if err != nil {
		return EnvironmentGrantBatchData{}, errInternal(err)
	}
	var envIDs []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return EnvironmentGrantBatchData{}, errInternal(err)
		}
		envIDs = append(envIDs, id)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return EnvironmentGrantBatchData{}, errInternal(err)
	}
	_ = rows.Close()
	// 统一预检：每个匹配环境都必须满足 environment:manage 动作与 manage 范围级别。
	for _, envID := range envIDs {
		if appErr := s.requireEnvironment(ctx, ac, envID, "environment:manage", authz.ScopeLevelManage); appErr != nil {
			if appErr.Code == core.CodeForbidden {
				envCopy := envID
				return EnvironmentGrantBatchData{}, s.deny(ctx, actor, appErr, "grant_batch_forbidden", nil, &envCopy)
			}
			return EnvironmentGrantBatchData{}, appErr
		}
	}
	items := make([]GrantBatchItem, 0, len(envIDs))
	summary := BatchSummary{Total: len(envIDs)}
	if len(envIDs) == 0 {
		return EnvironmentGrantBatchData{Items: items, Summary: summary}, nil
	}
	tx, err := s.db.Begin(ctx, nil)
	if err != nil {
		return EnvironmentGrantBatchData{}, errInternal(err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(ctx)
		}
	}()
	now, err := s.dbNow(ctx, tx)
	if err != nil {
		return EnvironmentGrantBatchData{}, errInternal(err)
	}
	actorUserID := ac.ActorUserID()
	var grantedBy any
	if actorUserID != "" {
		grantedBy = actorUserID
	}
	for _, envID := range envIDs {
		item := GrantBatchItem{ID: envID, Status: "succeeded"}
		if in.Action == "grant" {
			var existingID string
			err := tx.QueryRow(ctx,
				`SELECT id FROM environment_grants
				 WHERE env_id = ? AND subject_type = ? AND subject_id = ? AND permission = ?`,
				envID, in.SubjectType, in.SubjectID, string(level)).Scan(&existingID)
			if errors.Is(err, store.ErrNoRows) {
				uid, genErr := core.NewUUIDv7()
				if genErr != nil {
					return EnvironmentGrantBatchData{}, errInternal(genErr)
				}
				existingID = uid.String()
				if _, err := tx.Exec(ctx,
					`INSERT INTO environment_grants (id, env_id, subject_type, subject_id, permission, granted_by, created_at, updated_at)
					 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
					existingID, envID, in.SubjectType, in.SubjectID, string(level), grantedBy, now, now); err != nil {
					if errors.Is(err, store.ErrUniqueViolation) {
						return EnvironmentGrantBatchData{}, errConflict()
					}
					return EnvironmentGrantBatchData{}, errInternal(err)
				}
			} else if err != nil {
				return EnvironmentGrantBatchData{}, errInternal(err)
			} else {
				if _, err := tx.Exec(ctx,
					"UPDATE environment_grants SET granted_by = ?, updated_at = ? WHERE id = ?",
					grantedBy, now, existingID); err != nil {
					return EnvironmentGrantBatchData{}, errInternal(err)
				}
			}
			item.GrantID = existingID
			entry := s.auditEntry(ctx, actor, audit.ActionEnvironmentGrantBatchApplied, audit.ResourceEnvironmentGrant,
				existingID, nil, &envID, map[string]any{
					"batch": true, "action": in.Action, "subject_type": in.SubjectType,
					"subject_id": in.SubjectID, "permission": string(level), "tags": tags,
				})
			if appErr := s.appendAuditTx(ctx, tx, entry); appErr != nil {
				return EnvironmentGrantBatchData{}, appErr
			}
		} else {
			var existingID string
			err := tx.QueryRow(ctx,
				`SELECT id FROM environment_grants
				 WHERE env_id = ? AND subject_type = ? AND subject_id = ? AND permission = ?`,
				envID, in.SubjectType, in.SubjectID, string(level)).Scan(&existingID)
			if err != nil && !errors.Is(err, store.ErrNoRows) {
				return EnvironmentGrantBatchData{}, errInternal(err)
			}
			if err == nil {
				if _, err := tx.Exec(ctx, "DELETE FROM environment_grants WHERE id = ?", existingID); err != nil {
					return EnvironmentGrantBatchData{}, errInternal(err)
				}
				item.GrantID = existingID
			}
			entry := s.auditEntry(ctx, actor, audit.ActionEnvironmentGrantBatchApplied, audit.ResourceEnvironmentGrant,
				item.GrantID, nil, &envID, map[string]any{
					"batch": true, "action": in.Action, "subject_type": in.SubjectType,
					"subject_id": in.SubjectID, "permission": string(level), "tags": tags,
				})
			if appErr := s.appendAuditTx(ctx, tx, entry); appErr != nil {
				return EnvironmentGrantBatchData{}, appErr
			}
		}
		items = append(items, item)
		summary.Succeeded++
	}
	if err := s.commitTx(ctx, tx, s.audit != nil); err != nil {
		return EnvironmentGrantBatchData{}, errInternal(err)
	}
	committed = true
	return EnvironmentGrantBatchData{Items: items, Summary: summary}, nil
}

func scanException(scan func(dest ...any) error) (EnvironmentGrantException, error) {
	var (
		exc       EnvironmentGrantException
		grantedBy sql.NullString
		revokedAt sql.NullInt64
		revokedBy sql.NullString
		createdAt int64
		updatedAt int64
	)
	if err := scan(&exc.ID, &exc.EnvID, &exc.SubjectType, &exc.SubjectID, &exc.Permission,
		&exc.Reason, &exc.ExpiresAt, &grantedBy, &revokedAt, &revokedBy, &createdAt, &updatedAt); err != nil {
		return EnvironmentGrantException{}, err
	}
	exc.GrantedBy = nullStringPtr(grantedBy)
	if revokedAt.Valid {
		exc.RevokedAt = core.Millis(revokedAt.Int64)
	}
	exc.RevokedBy = nullStringPtr(revokedBy)
	exc.CreatedAt = core.Millis(createdAt)
	exc.UpdatedAt = core.Millis(updatedAt)
	return exc, nil
}

const exceptionSelectColumns = "id, env_id, subject_type, subject_id, permission, reason, expires_at, granted_by, revoked_at, revoked_by, created_at, updated_at"

// ListExceptions 列出环境限时例外（包含已过期与已撤销行）。
func (s *Service) ListExceptions(ctx context.Context, actor httpx.Principal, envID string, limit, offset int) (EnvironmentGrantExceptionListData, *core.Error) {
	ac, appErr := s.contextFor(ctx, actor)
	if appErr != nil {
		return EnvironmentGrantExceptionListData{}, appErr
	}
	if appErr := s.requireEnvironment(ctx, ac, envID, "environment:read", authz.ScopeLevelManage); appErr != nil {
		if appErr.Code == core.CodeForbidden {
			return EnvironmentGrantExceptionListData{}, s.deny(ctx, actor, appErr, "exception_list_forbidden", nil, &envID)
		}
		return EnvironmentGrantExceptionListData{}, appErr
	}
	limit, offset = normalizePage(limit, offset)
	var total int
	if err := s.db.QueryRow(ctx, "SELECT COUNT(*) FROM environment_grant_exceptions WHERE env_id = ?", envID).Scan(&total); err != nil {
		return EnvironmentGrantExceptionListData{}, errInternal(err)
	}
	rows, err := s.db.Query(ctx,
		"SELECT "+exceptionSelectColumns+" FROM environment_grant_exceptions WHERE env_id = ? ORDER BY created_at DESC, id ASC LIMIT ? OFFSET ?",
		envID, limit, offset)
	if err != nil {
		return EnvironmentGrantExceptionListData{}, errInternal(err)
	}
	defer func() { _ = rows.Close() }()
	items := make([]EnvironmentGrantException, 0, limit)
	for rows.Next() {
		exc, err := scanException(rows.Scan)
		if err != nil {
			return EnvironmentGrantExceptionListData{}, errInternal(err)
		}
		items = append(items, exc)
	}
	if err := rows.Err(); err != nil {
		return EnvironmentGrantExceptionListData{}, errInternal(err)
	}
	return EnvironmentGrantExceptionListData{
		Items:      items,
		Pagination: core.NewOffsetPagination(core.OffsetPageRequest{Limit: limit, Offset: offset}, total, len(items)),
	}, nil
}

// CreateException 创建限时例外：expires_at 必须晚于数据库当前时间，reason 必填；
// 写环境授权/例外需要平台专属 environment:manage 动作。
func (s *Service) CreateException(ctx context.Context, actor httpx.Principal, envID string, in CreateExceptionInput) (EnvironmentGrantException, *core.Error) {
	ac, appErr := s.contextFor(ctx, actor)
	if appErr != nil {
		return EnvironmentGrantException{}, appErr
	}
	if appErr := s.requireEnvironment(ctx, ac, envID, "environment:manage", authz.ScopeLevelManage); appErr != nil {
		if appErr.Code == core.CodeForbidden {
			return EnvironmentGrantException{}, s.deny(ctx, actor, appErr, "exception_manage_forbidden", nil, &envID)
		}
		return EnvironmentGrantException{}, appErr
	}
	var fields []core.FieldError
	fields = append(fields, validateSubjectForGrant(ctx, s.db, in.SubjectType, in.SubjectID)...)
	level, permErr := validateScopeLevelField(in.Permission)
	if permErr != nil {
		fields = append(fields, *permErr)
	}
	reason, reasonErr := validateReason(in.Reason)
	if reasonErr != nil {
		fields = append(fields, *reasonErr)
	}
	if in.ExpiresAt.IsZero() {
		fields = append(fields, core.FieldError{Field: "expires_at", Code: core.FieldRequired, Message: "is required"})
	}
	if len(fields) > 0 {
		return EnvironmentGrantException{}, validationFrom(core.NormalizeFieldErrors(fields))
	}
	tx, err := s.db.Begin(ctx, nil)
	if err != nil {
		return EnvironmentGrantException{}, errInternal(err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(ctx)
		}
	}()
	now, err := s.dbNow(ctx, tx)
	if err != nil {
		return EnvironmentGrantException{}, errInternal(err)
	}
	if int64(in.ExpiresAt) <= now {
		return EnvironmentGrantException{}, core.ValidationError(core.FieldError{
			Field: "expires_at", Code: core.FieldOutOfRange, Message: "must be later than the current database time",
		})
	}
	uid, err := core.NewUUIDv7()
	if err != nil {
		return EnvironmentGrantException{}, errInternal(err)
	}
	excID := uid.String()
	var grantedBy any
	if actorUserID := ac.ActorUserID(); actorUserID != "" {
		grantedBy = actorUserID
	}
	if _, err := tx.Exec(ctx,
		`INSERT INTO environment_grant_exceptions
		 (id, env_id, subject_type, subject_id, permission, reason, expires_at, granted_by, revoked_at, revoked_by, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?)`,
		excID, envID, in.SubjectType, in.SubjectID, string(level), reason, int64(in.ExpiresAt), grantedBy, now, now); err != nil {
		return EnvironmentGrantException{}, errInternal(err)
	}
	entry := s.auditEntry(ctx, actor, audit.ActionEnvironmentExceptionCreated, audit.ResourceEnvironmentException,
		excID, nil, &envID, map[string]any{
			"subject_type": in.SubjectType, "subject_id": in.SubjectID,
			"permission": string(level), "expires_at": in.ExpiresAt.Format(),
		})
	if appErr := s.appendAuditTx(ctx, tx, entry); appErr != nil {
		return EnvironmentGrantException{}, appErr
	}
	if err := s.commitTx(ctx, tx, s.audit != nil); err != nil {
		return EnvironmentGrantException{}, errInternal(err)
	}
	committed = true
	exc, found, err := loadException(ctx, s.db, envID, excID)
	if err != nil {
		return EnvironmentGrantException{}, errInternal(err)
	}
	if !found {
		return EnvironmentGrantException{}, errInternal(errors.New("authzadmin: inserted exception not found"))
	}
	return exc, nil
}

func loadException(ctx context.Context, q querier, envID, excID string) (EnvironmentGrantException, bool, error) {
	row := q.QueryRow(ctx,
		"SELECT "+exceptionSelectColumns+" FROM environment_grant_exceptions WHERE id = ? AND env_id = ?", excID, envID)
	exc, err := scanException(row.Scan)
	if err != nil {
		if errors.Is(err, store.ErrNoRows) {
			return EnvironmentGrantException{}, false, nil
		}
		return EnvironmentGrantException{}, false, err
	}
	return exc, true, nil
}

// RevokeException 软撤销限时例外（写 revoked_at/revoked_by，保留历史行）；
// 已撤销的例外重复撤销幂等返回成功且不重复写审计。
func (s *Service) RevokeException(ctx context.Context, actor httpx.Principal, envID, excID string) *core.Error {
	ac, appErr := s.contextFor(ctx, actor)
	if appErr != nil {
		return appErr
	}
	if appErr := s.requireEnvironment(ctx, ac, envID, "environment:manage", authz.ScopeLevelManage); appErr != nil {
		if appErr.Code == core.CodeForbidden {
			return s.deny(ctx, actor, appErr, "exception_manage_forbidden", nil, &envID)
		}
		return appErr
	}
	if !core.ValidateUUIDv7(excID) {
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
	var revokedAt sql.NullInt64
	err = tx.QueryRow(ctx,
		"SELECT revoked_at FROM environment_grant_exceptions WHERE id = ? AND env_id = ?"+s.lockSuffix(),
		excID, envID).Scan(&revokedAt)
	if err != nil {
		if errors.Is(err, store.ErrNoRows) {
			return errNotFound()
		}
		return errInternal(err)
	}
	if revokedAt.Valid {
		if err := tx.Commit(ctx); err != nil {
			return errInternal(err)
		}
		committed = true
		return nil
	}
	now, err := s.dbNow(ctx, tx)
	if err != nil {
		return errInternal(err)
	}
	var revokedBy any
	if actorUserID := ac.ActorUserID(); actorUserID != "" {
		revokedBy = actorUserID
	}
	res, err := tx.Exec(ctx,
		"UPDATE environment_grant_exceptions SET revoked_at = ?, revoked_by = ?, updated_at = ? WHERE id = ? AND env_id = ? AND revoked_at IS NULL",
		now, revokedBy, now, excID, envID)
	if err != nil {
		return errInternal(err)
	}
	if affected, err := res.RowsAffected(); err != nil {
		return errInternal(err)
	} else if affected == 0 {
		// 并发撤销：已由其他请求设置 revoked_at，幂等成功。
		if err := tx.Commit(ctx); err != nil {
			return errInternal(err)
		}
		committed = true
		return nil
	}
	entry := s.auditEntry(ctx, actor, audit.ActionEnvironmentExceptionRevoked, audit.ResourceEnvironmentException,
		excID, nil, &envID, nil)
	if appErr := s.appendAuditTx(ctx, tx, entry); appErr != nil {
		return appErr
	}
	if err := s.commitTx(ctx, tx, s.audit != nil); err != nil {
		return errInternal(err)
	}
	committed = true
	return nil
}

func environmentTags(ctx context.Context, q querier, envID string) ([]string, error) {
	rows, err := q.Query(ctx, "SELECT tag FROM environment_tags WHERE env_id = ? ORDER BY tag ASC", envID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	tags := make([]string, 0, 4)
	for rows.Next() {
		var tag string
		if err := rows.Scan(&tag); err != nil {
			return nil, err
		}
		tags = append(tags, tag)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return tags, nil
}

func envTagsETag(envID string, tags []string) string {
	return formatETag("containix-environment-tags-etag-v1", envID, strings.Join(tags, "\n"))
}

// GetTags 返回环境标签与强 ETag（只读敏感页要求 manage 范围级别 + environment:read 动作）。
func (s *Service) GetTags(ctx context.Context, actor httpx.Principal, envID string) (EnvironmentTags, string, *core.Error) {
	ac, appErr := s.contextFor(ctx, actor)
	if appErr != nil {
		return EnvironmentTags{}, "", appErr
	}
	if appErr := s.requireEnvironment(ctx, ac, envID, "environment:read", authz.ScopeLevelManage); appErr != nil {
		if appErr.Code == core.CodeForbidden {
			return EnvironmentTags{}, "", s.deny(ctx, actor, appErr, "environment_tags_forbidden", nil, &envID)
		}
		return EnvironmentTags{}, "", appErr
	}
	tags, err := environmentTags(ctx, s.db, envID)
	if err != nil {
		return EnvironmentTags{}, "", errInternal(err)
	}
	return EnvironmentTags{EnvID: envID, Tags: tags}, envTagsETag(envID, tags), nil
}

// PutTags 完整替换环境标签（etag_required：缺失 If-Match 428、非法/不匹配 412）。
// environment_tags 只作为批量授权选择器，绝不作为运行时授权事实源。
func (s *Service) PutTags(ctx context.Context, actor httpx.Principal, envID string, in PutTagsInput) (EnvironmentTags, string, *core.Error) {
	ac, appErr := s.contextFor(ctx, actor)
	if appErr != nil {
		return EnvironmentTags{}, "", appErr
	}
	if appErr := s.requireEnvironment(ctx, ac, envID, "environment:update", authz.ScopeLevelManage); appErr != nil {
		if appErr.Code == core.CodeForbidden {
			return EnvironmentTags{}, "", s.deny(ctx, actor, appErr, "environment_tags_forbidden", nil, &envID)
		}
		return EnvironmentTags{}, "", appErr
	}
	normalized, tagErrs := validateNormalizedTags("tags", in.Tags, 100)
	if len(tagErrs) > 0 {
		return EnvironmentTags{}, "", validationFrom(tagErrs)
	}
	if in.IfMatch == nil {
		return EnvironmentTags{}, "", core.New(core.CodePreconditionRequired)
	}
	expectedETag, ok := parseStrongETagValue(*in.IfMatch)
	if !ok {
		return EnvironmentTags{}, "", core.New(core.CodePreconditionFailed)
	}
	tx, err := s.db.Begin(ctx, nil)
	if err != nil {
		return EnvironmentTags{}, "", errInternal(err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(ctx)
		}
	}()
	var deletedAt sql.NullInt64
	if err := tx.QueryRow(ctx,
		"SELECT deleted_at FROM environments WHERE id = ?"+s.lockSuffix(), envID).Scan(&deletedAt); err != nil {
		if errors.Is(err, store.ErrNoRows) {
			return EnvironmentTags{}, "", errNotFound()
		}
		return EnvironmentTags{}, "", errInternal(err)
	}
	if deletedAt.Valid {
		return EnvironmentTags{}, "", errNotFound()
	}
	currentTags, err := environmentTags(ctx, tx, envID)
	if err != nil {
		return EnvironmentTags{}, "", errInternal(err)
	}
	if !etagMatches(expectedETag, envTagsETag(envID, currentTags)) {
		return EnvironmentTags{}, "", core.New(core.CodePreconditionFailed)
	}
	now, err := s.dbNow(ctx, tx)
	if err != nil {
		return EnvironmentTags{}, "", errInternal(err)
	}
	if _, err := tx.Exec(ctx, "DELETE FROM environment_tags WHERE env_id = ?", envID); err != nil {
		return EnvironmentTags{}, "", errInternal(err)
	}
	for _, tag := range normalized {
		if _, err := tx.Exec(ctx, "INSERT INTO environment_tags (env_id, tag, created_at) VALUES (?, ?, ?)",
			envID, tag, now); err != nil {
			return EnvironmentTags{}, "", errInternal(err)
		}
	}
	entry := s.auditEntry(ctx, actor, audit.ActionEnvironmentTagsUpdated, audit.ResourceEnvironment,
		envID, nil, &envID, map[string]any{"tags": normalized})
	if appErr := s.appendAuditTx(ctx, tx, entry); appErr != nil {
		return EnvironmentTags{}, "", appErr
	}
	if err := s.commitTx(ctx, tx, s.audit != nil); err != nil {
		return EnvironmentTags{}, "", errInternal(err)
	}
	committed = true
	return EnvironmentTags{EnvID: envID, Tags: normalized}, envTagsETag(envID, normalized), nil
}

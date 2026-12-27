package authzadmin

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"github.com/imleafz/containix/internal/audit"
	"github.com/imleafz/containix/internal/authz"
	"github.com/imleafz/containix/internal/authzengine"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/store"
)

// NormalizeObjectKind 归一化对象种类（仅允许六类可共享/认领对象：
// container/image/volume/network/config/secret；接受单数或复数路径段）。
func NormalizeObjectKind(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "container", "containers":
		return "container", true
	case "image", "images":
		return "image", true
	case "volume", "volumes":
		return "volume", true
	case "network", "networks":
		return "network", true
	case "config", "configs":
		return "config", true
	case "secret", "secrets":
		return "secret", true
	default:
		return "", false
	}
}

func scanOwnership(scan func(dest ...any) error) (ObjectOwnership, error) {
	var (
		o          ObjectOwnership
		claimedBy  sql.NullString
		claimedAt  int64
		lastSeenAt sql.NullInt64
		createdAt  int64
		updatedAt  int64
	)
	if err := scan(&o.EnvID, &o.ObjectKind, &o.ObjectID, &o.OwnerType, &o.OwnerID,
		&claimedBy, &claimedAt, &lastSeenAt, &createdAt, &updatedAt); err != nil {
		return ObjectOwnership{}, err
	}
	o.ClaimedBy = nullStringPtr(claimedBy)
	o.ClaimedAt = core.Millis(claimedAt)
	if lastSeenAt.Valid {
		o.LastSeenAt = core.Millis(lastSeenAt.Int64)
	}
	o.CreatedAt = core.Millis(createdAt)
	o.UpdatedAt = core.Millis(updatedAt)
	return o, nil
}

const ownershipSelectColumns = "env_id, object_kind, object_id, owner_type, owner_id, claimed_by, claimed_at, last_seen_at, created_at, updated_at"

func loadOwnership(ctx context.Context, q querier, envID, kind, objectID string) (ObjectOwnership, bool, error) {
	row := q.QueryRow(ctx,
		"SELECT "+ownershipSelectColumns+" FROM object_ownership WHERE env_id = ? AND object_kind = ? AND object_id = ?",
		envID, kind, objectID)
	o, err := scanOwnership(row.Scan)
	if err != nil {
		if errors.Is(err, store.ErrNoRows) {
			return ObjectOwnership{}, false, nil
		}
		return ObjectOwnership{}, false, err
	}
	return o, true, nil
}

func validateOwnerTarget(ctx context.Context, q querier, ownerType, ownerID string) []core.FieldError {
	var fields []core.FieldError
	switch ownerType {
	case "user", "team":
	case "":
		fields = append(fields, core.FieldError{Field: "owner_type", Code: core.FieldRequired, Message: "is required"})
	default:
		fields = append(fields, core.FieldError{Field: "owner_type", Code: core.FieldUnsupportedValue, Message: "must be user or team"})
	}
	if fe := validateUUIDField("owner_id", ownerID); fe != nil {
		fields = append(fields, *fe)
	}
	if len(fields) > 0 {
		return core.NormalizeFieldErrors(fields)
	}
	var table string
	if ownerType == "user" {
		table = "users"
	} else {
		table = "teams"
	}
	var one int
	err := q.QueryRow(ctx, "SELECT 1 FROM "+table+" WHERE id = ? AND deleted_at IS NULL", ownerID).Scan(&one)
	if errors.Is(err, store.ErrNoRows) {
		fields = append(fields, core.FieldError{
			Field: "owner_id", Code: core.FieldUnsupportedValue, Message: "owner does not exist or is deleted",
		})
	} else if err != nil {
		fields = append(fields, core.FieldError{
			Field: "owner_id", Code: core.FieldInvalidFormat, Message: "owner lookup failed",
		})
	}
	return fields
}

// ClaimObject 认领无归属对象或转移既有对象归属（需要平台专属 environment:claim 动作）。
// 对象归属唯一事实源为 object_ownership；不读取/信任任何标签。
func (s *Service) ClaimObject(ctx context.Context, actor httpx.Principal, envID, kindRaw, objectID string, in ClaimObjectInput) (ObjectOwnership, *core.Error) {
	ac, appErr := s.contextFor(ctx, actor)
	if appErr != nil {
		return ObjectOwnership{}, appErr
	}
	if appErr := s.requireEnvironment(ctx, ac, envID, "environment:claim", authz.ScopeLevelManage); appErr != nil {
		if appErr.Code == core.CodeForbidden {
			return ObjectOwnership{}, s.deny(ctx, actor, appErr, "object_claim_forbidden", nil, &envID)
		}
		return ObjectOwnership{}, appErr
	}
	if objectID == "" {
		return ObjectOwnership{}, s.deny(ctx, actor, errNotFound(), "object_denied", nil, &envID)
	}
	kind, ok := NormalizeObjectKind(kindRaw)
	if !ok {
		return ObjectOwnership{}, s.deny(ctx, actor, errNotFound(), "object_denied", nil, &envID)
	}
	actorUserID := ac.ActorUserID()
	ownerType := "user"
	ownerID := actorUserID
	if in.OwnerType != nil && strings.TrimSpace(*in.OwnerType) != "" {
		ownerType = strings.ToLower(strings.TrimSpace(*in.OwnerType))
	}
	if in.OwnerID != nil && strings.TrimSpace(*in.OwnerID) != "" {
		ownerID = strings.TrimSpace(*in.OwnerID)
	} else if ownerType != "user" {
		ownerID = ""
	}
	if in.OwnerType != nil || in.OwnerID != nil {
		if fields := validateOwnerTarget(ctx, s.db, ownerType, ownerID); len(fields) > 0 {
			return ObjectOwnership{}, validationFrom(fields)
		}
	}
	if actorUserID == "" {
		return ObjectOwnership{}, errForbidden()
	}
	tx, err := s.db.Begin(ctx, nil)
	if err != nil {
		return ObjectOwnership{}, errInternal(err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(ctx)
		}
	}()
	now, err := s.dbNow(ctx, tx)
	if err != nil {
		return ObjectOwnership{}, errInternal(err)
	}
	var existingType, existingID string
	err = tx.QueryRow(ctx,
		`SELECT owner_type, owner_id FROM object_ownership
		 WHERE env_id = ? AND object_kind = ? AND object_id = ?`+s.lockSuffix(),
		envID, kind, objectID).Scan(&existingType, &existingID)
	switch {
	case errors.Is(err, store.ErrNoRows):
		if _, err := tx.Exec(ctx,
			`INSERT INTO object_ownership
			 (env_id, object_kind, object_id, owner_type, owner_id, claimed_by, claimed_at, last_seen_at, created_at, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)`,
			envID, kind, objectID, ownerType, ownerID, actorUserID, now, now, now); err != nil {
			if errors.Is(err, store.ErrUniqueViolation) {
				return ObjectOwnership{}, errConflict()
			}
			return ObjectOwnership{}, errInternal(err)
		}
		entry := s.auditEntry(ctx, actor, audit.ActionObjectClaimed, audit.ResourceObjectOwnership,
			objectID, nil, &envID, map[string]any{
				"object_kind": kind, "object_id": objectID,
				"owner_type": ownerType, "owner_id": ownerID,
			})
		if appErr := s.appendAuditTx(ctx, tx, entry); appErr != nil {
			return ObjectOwnership{}, appErr
		}
	case err != nil:
		return ObjectOwnership{}, errInternal(err)
	default:
		if existingType != ownerType || existingID != ownerID {
			if _, err := tx.Exec(ctx,
				`UPDATE object_ownership
				 SET owner_type = ?, owner_id = ?, claimed_by = ?, claimed_at = ?, updated_at = ?
				 WHERE env_id = ? AND object_kind = ? AND object_id = ?`,
				ownerType, ownerID, actorUserID, now, now, envID, kind, objectID); err != nil {
				return ObjectOwnership{}, errInternal(err)
			}
			entry := s.auditEntry(ctx, actor, audit.ActionObjectOwnershipTransferred, audit.ResourceObjectOwnership,
				objectID, nil, &envID, map[string]any{
					"object_kind": kind, "object_id": objectID,
					"previous_owner_type": existingType, "previous_owner_id": existingID,
					"owner_type": ownerType, "owner_id": ownerID,
				})
			if appErr := s.appendAuditTx(ctx, tx, entry); appErr != nil {
				return ObjectOwnership{}, appErr
			}
		}
	}
	ownership, found, err := loadOwnership(ctx, tx, envID, kind, objectID)
	if err != nil {
		return ObjectOwnership{}, errInternal(err)
	}
	if !found {
		return ObjectOwnership{}, errInternal(errors.New("authzadmin: ownership row missing after claim"))
	}
	auditChanged := existingType != ownerType || existingID != ownerID || existingType == ""
	if err := s.commitTx(ctx, tx, auditChanged && s.audit != nil); err != nil {
		return ObjectOwnership{}, errInternal(err)
	}
	committed = true
	return ownership, nil
}

func (s *Service) authorizeObjectShare(ctx context.Context, actor httpx.Principal, envID, kindRaw, objectID string) (*authzengine.AuthzContext, string, *core.Error) {
	ac, appErr := s.contextFor(ctx, actor)
	if appErr != nil {
		return nil, "", appErr
	}
	if objectID == "" {
		return nil, "", s.deny(ctx, actor, errNotFound(), "object_denied", nil, &envID)
	}
	kind, ok := NormalizeObjectKind(kindRaw)
	if !ok {
		// 保持范围层优先：无环境读范围先 403；范围满足但对象种类非法按对象不存在 404。
		if appErr := ac.AuthorizeEnvironment(ctx, envID, "", authz.ScopeLevelRead); appErr != nil {
			mapped := asCoreError(appErr)
			if mapped.Code == core.CodeForbidden {
				return nil, "", s.deny(ctx, actor, mapped, "object_share_forbidden", nil, &envID)
			}
			return nil, "", mapped
		}
		return nil, "", s.deny(ctx, actor, errNotFound(), "object_denied", nil, &envID)
	}
	action := kind + ":share"
	if err := ac.AuthorizeObject(ctx, envID, kind, objectID, action); err != nil {
		mapped := asCoreError(err)
		switch mapped.Code {
		case core.CodeNotFound:
			return nil, "", s.deny(ctx, actor, mapped, "object_denied", nil, &envID)
		case core.CodeForbidden:
			return nil, "", s.deny(ctx, actor, mapped, "object_share_forbidden", nil, &envID)
		default:
			return nil, "", mapped
		}
	}
	return ac, kind, nil
}

func scanShare(scan func(dest ...any) error) (ObjectShare, error) {
	var (
		share     ObjectShare
		grantedBy sql.NullString
		createdAt int64
	)
	if err := scan(&share.ID, &share.EnvID, &share.ObjectKind, &share.ObjectID,
		&share.GranteeType, &share.GranteeID, &share.Permission, &grantedBy, &createdAt); err != nil {
		return ObjectShare{}, err
	}
	share.GrantedBy = nullStringPtr(grantedBy)
	share.CreatedAt = core.Millis(createdAt)
	return share, nil
}

const shareSelectColumns = "id, env_id, object_kind, object_id, grantee_type, grantee_id, permission, granted_by, created_at"

func loadShare(ctx context.Context, q querier, envID, kind, objectID, shareID string) (ObjectShare, bool, error) {
	row := q.QueryRow(ctx,
		"SELECT "+shareSelectColumns+" FROM object_shares WHERE id = ? AND env_id = ? AND object_kind = ? AND object_id = ?",
		shareID, envID, kind, objectID)
	share, err := scanShare(row.Scan)
	if err != nil {
		if errors.Is(err, store.ErrNoRows) {
			return ObjectShare{}, false, nil
		}
		return ObjectShare{}, false, err
	}
	return share, true, nil
}

// ObjectAccessView 是对象访问卡片的只读视图：归属行（可为空）、共享管理能力与认领能力。
type ObjectAccessView struct {
	Ownership ObjectOwnership
	Found     bool
	CanShare  bool
	CanClaim  bool
}

// GetObjectAccess 为 #61 对象访问卡片提供与引擎授权一致的能力判定：
//   - 读卡片要求对象 <kind>:list 目录动作 + 环境 read 范围（读类动作不按归属隐藏，
//     允许未认领对象返回 Found=false，以便展示认领表单）；
//   - CanShare 由 <kind>:share 的 AuthorizeObject 判定（归属者/管理者且平台专属通道）；
//   - CanClaim 由平台专属 environment:claim + 环境 manage 范围与对象认领规则判定。
//
// 环境不存在/软删除与对象层无权限统一返回 404 防枚举；范围/动作不足返回 403。
func (s *Service) GetObjectAccess(ctx context.Context, actor httpx.Principal, envID, kindRaw, objectID string) (ObjectAccessView, *core.Error) {
	ac, appErr := s.contextFor(ctx, actor)
	if appErr != nil {
		return ObjectAccessView{}, appErr
	}
	kind, ok := NormalizeObjectKind(kindRaw)
	if !ok || objectID == "" {
		if appErr := ac.AuthorizeEnvironment(ctx, envID, "", authz.ScopeLevelRead); appErr != nil {
			return ObjectAccessView{}, asCoreError(appErr)
		}
		return ObjectAccessView{}, s.deny(ctx, actor, errNotFound(), "object_denied", nil, &envID)
	}
	if err := ac.AuthorizeObject(ctx, envID, kind, objectID, kind+":list"); err != nil {
		mapped := asCoreError(err)
		if mapped.Code == core.CodeForbidden {
			return ObjectAccessView{}, s.deny(ctx, actor, mapped, "object_access_forbidden", nil, &envID)
		}
		return ObjectAccessView{}, s.deny(ctx, actor, mapped, "object_denied", nil, &envID)
	}
	ownership, found, err := loadOwnership(ctx, s.db, envID, kind, objectID)
	if err != nil {
		return ObjectAccessView{}, errInternal(err)
	}
	view := ObjectAccessView{Ownership: ownership, Found: found}
	view.CanShare = ac.AuthorizeObject(ctx, envID, kind, objectID, kind+":share") == nil
	if ac.AuthorizeEnvironment(ctx, envID, "environment:claim", authz.ScopeLevelManage) == nil &&
		(!found || ac.AuthorizeObject(ctx, envID, kind, objectID, "environment:claim") == nil) {
		view.CanClaim = true
	}
	return view, nil
}

// ListObjectShares 列出对象引用共享（仅归属者/管理者且具备资源 :share 动作可读）。
func (s *Service) ListObjectShares(ctx context.Context, actor httpx.Principal, envID, kindRaw, objectID string, limit, offset int) (ObjectShareListData, *core.Error) {
	_, kind, appErr := s.authorizeObjectShare(ctx, actor, envID, kindRaw, objectID)
	if appErr != nil {
		return ObjectShareListData{}, appErr
	}
	limit, offset = normalizePage(limit, offset)
	var total int
	if err := s.db.QueryRow(ctx,
		"SELECT COUNT(*) FROM object_shares WHERE env_id = ? AND object_kind = ? AND object_id = ?",
		envID, kind, objectID).Scan(&total); err != nil {
		return ObjectShareListData{}, errInternal(err)
	}
	rows, err := s.db.Query(ctx,
		"SELECT "+shareSelectColumns+" FROM object_shares WHERE env_id = ? AND object_kind = ? AND object_id = ? ORDER BY created_at ASC, id ASC LIMIT ? OFFSET ?",
		envID, kind, objectID, limit, offset)
	if err != nil {
		return ObjectShareListData{}, errInternal(err)
	}
	defer func() { _ = rows.Close() }()
	items := make([]ObjectShare, 0, limit)
	for rows.Next() {
		share, err := scanShare(rows.Scan)
		if err != nil {
			return ObjectShareListData{}, errInternal(err)
		}
		items = append(items, share)
	}
	if err := rows.Err(); err != nil {
		return ObjectShareListData{}, errInternal(err)
	}
	return ObjectShareListData{
		Items:      items,
		Pagination: core.NewOffsetPagination(core.OffsetPageRequest{Limit: limit, Offset: offset}, total, len(items)),
	}, nil
}

// CreateObjectShare 创建对象引用共享（permission 仅允许 reference；不授予对象操作权）。
func (s *Service) CreateObjectShare(ctx context.Context, actor httpx.Principal, envID, kindRaw, objectID string, in CreateShareInput) (ObjectShare, *core.Error) {
	ac, kind, appErr := s.authorizeObjectShare(ctx, actor, envID, kindRaw, objectID)
	if appErr != nil {
		return ObjectShare{}, appErr
	}
	var fields []core.FieldError
	granteeType, typeErr := validateSubjectType(in.GranteeType)
	if typeErr != nil {
		typeErr.Field = "grantee_type"
		fields = append(fields, *typeErr)
	}
	if fe := validateUUIDField("grantee_id", in.GranteeID); fe != nil {
		fields = append(fields, *fe)
	}
	permission := in.Permission
	if permission == "" {
		permission = "reference"
	}
	if permission != "reference" {
		fields = append(fields, core.FieldError{
			Field: "permission", Code: core.FieldUnsupportedValue, Message: "object shares only grant reference permission",
		})
	}
	if len(fields) == 0 {
		if fe := validateSubjectExists(ctx, s.db, granteeType, in.GranteeID); fe != nil {
			fe.Field = "grantee_id"
			fields = append(fields, *fe)
		}
	}
	if len(fields) > 0 {
		return ObjectShare{}, validationFrom(core.NormalizeFieldErrors(fields))
	}
	tx, err := s.db.Begin(ctx, nil)
	if err != nil {
		return ObjectShare{}, errInternal(err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(ctx)
		}
	}()
	now, err := s.dbNow(ctx, tx)
	if err != nil {
		return ObjectShare{}, errInternal(err)
	}
	uid, err := core.NewUUIDv7()
	if err != nil {
		return ObjectShare{}, errInternal(err)
	}
	shareID := uid.String()
	var grantedBy any
	if actorUserID := ac.ActorUserID(); actorUserID != "" {
		grantedBy = actorUserID
	}
	if _, err := tx.Exec(ctx,
		`INSERT INTO object_shares
		 (id, env_id, object_kind, object_id, grantee_type, grantee_id, permission, granted_by, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, 'reference', ?, ?)`,
		shareID, envID, kind, objectID, granteeType, in.GranteeID, grantedBy, now); err != nil {
		if errors.Is(err, store.ErrUniqueViolation) {
			return ObjectShare{}, errConflict()
		}
		if errors.Is(err, store.ErrForeignKeyViolation) {
			return ObjectShare{}, errNotFound()
		}
		return ObjectShare{}, errInternal(err)
	}
	entry := s.auditEntry(ctx, actor, audit.ActionObjectShareCreated, audit.ResourceObjectShare,
		shareID, nil, &envID, map[string]any{
			"object_kind": kind, "object_id": objectID,
			"grantee_type": granteeType, "grantee_id": in.GranteeID, "permission": "reference",
		})
	if appErr := s.appendAuditTx(ctx, tx, entry); appErr != nil {
		return ObjectShare{}, appErr
	}
	if err := s.commitTx(ctx, tx, s.audit != nil); err != nil {
		if errors.Is(err, store.ErrUniqueViolation) {
			return ObjectShare{}, errConflict()
		}
		return ObjectShare{}, errInternal(err)
	}
	committed = true
	share, found, err := loadShare(ctx, s.db, envID, kind, objectID, shareID)
	if err != nil {
		return ObjectShare{}, errInternal(err)
	}
	if !found {
		return ObjectShare{}, errInternal(errors.New("authzadmin: inserted share not found"))
	}
	return share, nil
}

// DeleteObjectShare 撤回对象共享（仅删除 object_shares 行；不拆除既有引用）。
func (s *Service) DeleteObjectShare(ctx context.Context, actor httpx.Principal, envID, kindRaw, objectID, shareID string) *core.Error {
	_, kind, appErr := s.authorizeObjectShare(ctx, actor, envID, kindRaw, objectID)
	if appErr != nil {
		return appErr
	}
	if !core.ValidateUUIDv7(shareID) {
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
	res, err := tx.Exec(ctx,
		"DELETE FROM object_shares WHERE id = ? AND env_id = ? AND object_kind = ? AND object_id = ?",
		shareID, envID, kind, objectID)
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
	entry := s.auditEntry(ctx, actor, audit.ActionObjectShareRevoked, audit.ResourceObjectShare,
		shareID, nil, &envID, map[string]any{"object_kind": kind, "object_id": objectID})
	if appErr := s.appendAuditTx(ctx, tx, entry); appErr != nil {
		return appErr
	}
	if err := s.commitTx(ctx, tx, s.audit != nil); err != nil {
		return errInternal(err)
	}
	committed = true
	return nil
}

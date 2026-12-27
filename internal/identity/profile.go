package identity

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"sort"
	"strconv"
	"strings"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/crypto"
	"github.com/imleafz/containix/internal/storage"
	"github.com/imleafz/containix/internal/store"
)

// 资料/密码/头像审计事件名（#66 审计服务落地后按此映射到稳定事件名）。
const (
	AuditActionProfileUpdate        = "profile.update"
	AuditActionProfilePassword      = "auth.password.changed"
	AuditActionProfilePasswordFail  = "auth.password.change_failed"
	AuditActionProfileAvatarUpload  = "profile.avatar.updated"
	AuditActionProfileAvatarDeleted = "profile.avatar.deleted"
)

// AvatarStore 是资料服务所需的最小共享存储接口（生产注入 internal/storage.Store）。
type AvatarStore interface {
	Put(ctx context.Context, kind storage.Kind, ext string, r io.Reader, maxBytes int64) (string, int64, error)
	ReadObject(ctx context.Context, kind storage.Kind, key string, authorize storage.Authorizer) (*storage.Object, error)
	Delete(key string) error
}

// ProfileUpdateInput 是 PATCH /api/v1/profile 的可改字段（仅 display_name/email；
// schema users 表无 phone 列，v0.1.0 不接受 phone/其它未知字段）。
// IfMatch 非 nil 时按强度校验单个强 ETag；为空/nil 表示缺省 last-write-wins。
type ProfileUpdateInput struct {
	Email       *string
	DisplayName *string
	IfMatch     *string
}

// ChangePasswordInput 是 POST /api/v1/profile/password 的输入。
// TOTPCode 仅在 security.otp_enabled=true 且用户已启用 TOTP 时必须为 6 位数字。
type ChangePasswordInput struct {
	CurrentPassword string
	NewPassword     string
	TOTPCode        string
}

func nullStringValue(v sql.NullString) string {
	if v.Valid {
		return v.String
	}
	return ""
}

// public 生成安全公开用户视图：仅当 avatar_key 通过 storage 严格校验且属于
// avatars/ 类别时输出 avatar_key 与同源 avatar_url，否则两者均为 null。
func (u userRecord) public() User {
	out := User{
		ID:                u.ID,
		Email:             u.Email,
		DisplayName:       u.DisplayName,
		IsActive:          u.IsActive,
		LastLoginAt:       u.LastLoginAt,
		PasswordChangedAt: u.PasswordChangedAt,
		CreatedAt:         u.CreatedAt,
		UpdatedAt:         u.UpdatedAt,
	}
	if u.AvatarKey != "" {
		if parsed, err := storage.ParseObjectKey(u.AvatarKey); err == nil && parsed.Kind == storage.KindAvatar {
			key := parsed.Key
			url := "/files/avatars/" + parsed.Name
			out.AvatarKey = &key
			out.AvatarURL = &url
		}
	}
	out.etag = u.etag()
	return out
}

// etag 基于持久化用户行计算强 ETag（不新增列；状态变化值变化，相同状态相同值）。
func (u userRecord) etag() string {
	h := sha256.New()
	writeETagField := func(value string) {
		var lenBuf [8]byte
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(value)))
		_, _ = h.Write(lenBuf[:])
		_, _ = h.Write([]byte(value))
	}
	writeETagInt := func(value int64) { writeETagField(strconv.FormatInt(value, 10)) }
	writeETagBool := func(value bool) {
		if value {
			writeETagField("1")
		} else {
			writeETagField("0")
		}
	}
	writeETagField("containix-user-etag-v1")
	writeETagField(u.ID)
	writeETagField(u.Email)
	writeETagField(u.DisplayName)
	writeETagField(u.PasswordHash)
	writeETagField(u.AvatarKey)
	writeETagInt(u.SessionGeneration)
	writeETagBool(u.IsActive)
	writeETagInt(int64(u.LastLoginAt))
	writeETagInt(int64(u.PasswordChangedAt))
	writeETagInt(int64(u.CreatedAt))
	writeETagInt(int64(u.UpdatedAt))
	writeETagInt(int64(u.DeletedAt))
	return `"` + hex.EncodeToString(h.Sum(nil)) + `"`
}

func parseIfMatch(raw string) (string, bool) {
	if len(raw) < 3 || raw[0] != '"' || raw[len(raw)-1] != '"' {
		return "", false
	}
	inner := raw[1 : len(raw)-1]
	if inner == "" || strings.ContainsAny(inner, "\"\\, \t\r\n") {
		return "", false
	}
	// 仅接受单个强 ETag：拒绝 W/ 前缀、*、多值逗号与空白。
	if strings.HasPrefix(raw, "W/") || strings.HasPrefix(raw, "w/") {
		return "", false
	}
	return raw, true
}

func etagMatches(want, got string) bool {
	if want == "" || got == "" || len(want) != len(got) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(want), []byte(got)) == 1
}

// lockUserByIDTx 在事务内读取并锁定未软删除用户行（PostgreSQL FOR UPDATE；
// SQLite 写事务默认 BEGIN IMMEDIATE 已串行化写者）。
func (s *Service) lockUserByIDTx(ctx context.Context, tx store.Tx, userID string) (userRecord, error) {
	suffix := ""
	if s.db.Dialect() == store.DialectPostgres {
		suffix = " FOR UPDATE"
	}
	row := tx.QueryRow(ctx, "SELECT "+userSelectColumns+" FROM users WHERE id = ? AND deleted_at IS NULL"+suffix, userID)
	return scanUserRecord(row)
}

// UpdateProfile 实现个人资料部分更新（display_name/email）：
//   - email 归一化小写（与注册一致）且唯一，冲突 409 CONFLICT；
//   - display_name 去首尾空白、≤100 Unicode 标量值；空串允许用于清空；
//   - 事务内行锁 + 可选 If-Match 强 ETag 校验（不匹配/非法 412 PRECONDITION_FAILED）；
//   - 并发更新不同字段互不覆盖（只更新显式提供的字段）；审计仅记录字段名不含值。
func (s *Service) UpdateProfile(ctx context.Context, userID string, in ProfileUpdateInput) (User, *core.Error) {
	fields := make([]core.FieldError, 0, 2)
	var normalizedEmail string
	emailPresent := in.Email != nil
	if emailPresent {
		if normalized, ok := NormalizeEmail(*in.Email); !ok {
			fields = append(fields, core.FieldError{
				Field: "email", Code: core.FieldInvalidFormat, Message: "must be a valid email address",
			})
		} else {
			normalizedEmail = normalized
		}
	}
	var trimmedDisplay string
	displayPresent := in.DisplayName != nil
	if displayPresent {
		display, displayFields := validateDisplayName(*in.DisplayName)
		if len(displayFields) > 0 {
			fields = append(fields, displayFields...)
		} else {
			trimmedDisplay = display
		}
	}
	if len(fields) > 0 {
		return User{}, core.ValidationError(fields...)
	}
	if in.IfMatch != nil {
		if _, ok := parseIfMatch(*in.IfMatch); !ok {
			return User{}, core.New(core.CodePreconditionFailed)
		}
	}

	tx, err := s.db.Begin(ctx, nil)
	if err != nil {
		return User{}, errInternal(err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(ctx)
		}
	}()
	rec, err := s.lockUserByIDTx(ctx, tx, userID)
	if errors.Is(err, store.ErrNoRows) {
		return User{}, core.New(core.CodeNotFound)
	}
	if err != nil {
		return User{}, errInternal(err)
	}
	if in.IfMatch != nil && !etagMatches(*in.IfMatch, rec.etag()) {
		return User{}, core.New(core.CodePreconditionFailed)
	}

	newEmail := rec.Email
	newDisplay := rec.DisplayName
	changed := make([]string, 0, 2)
	if emailPresent && normalizedEmail != rec.Email {
		newEmail = normalizedEmail
		changed = append(changed, "email")
	}
	if displayPresent && trimmedDisplay != rec.DisplayName {
		newDisplay = trimmedDisplay
		changed = append(changed, "display_name")
	}
	sort.Strings(changed)

	if len(changed) > 0 {
		nowMS, nowErr := s.currentMillis(ctx, tx)
		if nowErr != nil {
			return User{}, errInternal(nowErr)
		}
		res, execErr := tx.Exec(ctx,
			"UPDATE users SET email = ?, display_name = ?, updated_at = ? WHERE id = ? AND deleted_at IS NULL",
			newEmail, newDisplay, nowMS, userID)
		if errors.Is(execErr, store.ErrUniqueViolation) {
			return User{}, core.New(core.CodeConflict)
		}
		if execErr != nil {
			return User{}, errInternal(execErr)
		}
		if affected, _ := res.RowsAffected(); affected != 1 {
			return User{}, core.New(core.CodeNotFound)
		}
		rec, err = s.findUserByIDWith(ctx, tx, userID)
		if err != nil {
			return User{}, errInternal(err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		if errors.Is(err, store.ErrUniqueViolation) {
			return User{}, core.New(core.CodeConflict)
		}
		return User{}, errInternal(err)
	}
	committed = true

	details := map[string]any{"changed_fields": changed}
	if err := s.recordAudit(ctx, AuditEvent{
		Action: AuditActionProfileUpdate, Outcome: "success", ActorType: "user", ActorID: userID,
		ResourceType: "user", ResourceID: userID, Details: details,
	}); err != nil {
		return User{}, errServiceUnavailable(err)
	}
	return rec.public(), nil
}

// newPasswordPolicyFields 复用安全基线 §3.1 新口令策略并把字段路径映射为 new_password。
func newPasswordPolicyFields(password string) []core.FieldError {
	fields := passwordPolicyFields(password)
	for i := range fields {
		fields[i].Field = "new_password"
	}
	return fields
}

func validTOTPCode(code string) bool {
	if len(code) != 6 {
		return false
	}
	for i := 0; i < len(code); i++ {
		if code[i] < '0' || code[i] > '9' {
			return false
		}
	}
	return true
}

func (s *Service) recordPasswordFailure(ctx context.Context, userID, reason string) error {
	actorType := "user"
	if userID == "" {
		actorType = "anonymous"
	}
	return s.recordAudit(ctx, AuditEvent{
		Action: AuditActionProfilePasswordFail, Outcome: "failure", ActorType: actorType, ActorID: userID,
		ResourceType: "user", ResourceID: userID, Details: map[string]any{"reason": reason},
	})
}

func (s *Service) passwordFailure(ctx context.Context, userID, reason string) (int64, *core.Error) {
	if err := s.recordPasswordFailure(ctx, userID, reason); err != nil {
		return 0, errServiceUnavailable(err)
	}
	return 0, invalidCredentialsError()
}

// ChangePassword 实现 POST /api/v1/profile/password 自助改密：
//   - 当前口令按 Argon2id 验证（无效/停用/软删除/SSO 空口令统一 dummy 验证并返回 401）；
//   - 新口令执行 12–128 Unicode 标量/≤1024 字节策略（422 字段 new_password）；
//   - security.otp_enabled=true 且用户已启用 TOTP 时必须经 TOTPVerifier 验证；
//     未注入校验器/校验器错误按 503 fail-closed，不能绕过；
//   - 单事务条件更新 password_hash（WHERE password_hash=旧哈希，防并发双改）、
//     递增 session_generation、吊销全部旧会话（reason=password_changed）、不签发新会话；
//   - 成功写强制审计事件（不含任何口令/哈希），由 handler 清除 Cookie 并返回 204。
func (s *Service) ChangePassword(ctx context.Context, userID string, in ChangePasswordInput) (int64, *core.Error) {
	fields := make([]core.FieldError, 0, 4)
	if in.CurrentPassword == "" {
		fields = append(fields, core.FieldError{
			Field: "current_password", Code: core.FieldRequired, Message: "current_password is required",
		})
	} else if len(in.CurrentPassword) > crypto.MaxPasswordBytes {
		fields = append(fields, core.FieldError{
			Field: "current_password", Code: core.FieldTooLong, Message: "current_password must not exceed 1024 UTF-8 bytes",
		})
	}
	fields = append(fields, newPasswordPolicyFields(in.NewPassword)...)
	if in.TOTPCode != "" && !validTOTPCode(in.TOTPCode) {
		fields = append(fields, core.FieldError{
			Field: "totp_code", Code: core.FieldInvalidFormat, Message: "totp_code must be 6 digits",
		})
	}
	if len(fields) > 0 {
		return 0, core.ValidationError(fields...)
	}

	settings, appErr := s.loadSettings(ctx)
	if appErr != nil {
		return 0, appErr
	}

	rec, err := s.findUserByIDWith(ctx, s.db, userID)
	if errors.Is(err, store.ErrNoRows) {
		if dummyErr := s.verifyDummyPassword(ctx, []byte(in.CurrentPassword)); dummyErr != nil {
			return 0, dummyErr
		}
		return s.passwordFailure(ctx, userID, "invalid_credentials")
	}
	if err != nil {
		return 0, errInternal(err)
	}
	if !rec.IsActive || !rec.DeletedAt.IsZero() || rec.PasswordHash == "" {
		if dummyErr := s.verifyDummyPassword(ctx, []byte(in.CurrentPassword)); dummyErr != nil {
			return 0, dummyErr
		}
		return s.passwordFailure(ctx, userID, "invalid_credentials")
	}
	ok, _, verifyErr := s.verifyPassword(ctx, []byte(in.CurrentPassword), rec.PasswordHash)
	if verifyErr != nil {
		return 0, verifyErr
	}
	if !ok {
		return s.passwordFailure(ctx, userID, "invalid_credentials")
	}

	if settings.OTPEnabled {
		requiresMFA, mfaErr := s.mfa.RequiresMFA(ctx, userID)
		if mfaErr != nil {
			if err := s.recordPasswordFailure(ctx, userID, "totp_unavailable"); err != nil {
				return 0, errServiceUnavailable(err)
			}
			return 0, errServiceUnavailable(mfaErr)
		}
		if requiresMFA {
			if s.totp == nil {
				if err := s.recordPasswordFailure(ctx, userID, "totp_unavailable"); err != nil {
					return 0, errServiceUnavailable(err)
				}
				return 0, errServiceUnavailable(errors.New("identity: totp verifier not configured"))
			}
			if in.TOTPCode == "" {
				return 0, core.ValidationError(core.FieldError{
					Field: "totp_code", Code: core.FieldRequired, Message: "totp_code is required",
				})
			}
			if !validTOTPCode(in.TOTPCode) {
				return 0, core.ValidationError(core.FieldError{
					Field: "totp_code", Code: core.FieldInvalidFormat, Message: "totp_code must be 6 digits",
				})
			}
			totpOK, totpErr := s.totp.VerifyTOTP(ctx, userID, in.TOTPCode)
			if totpErr != nil {
				if err := s.recordPasswordFailure(ctx, userID, "totp_unavailable"); err != nil {
					return 0, errServiceUnavailable(err)
				}
				return 0, errServiceUnavailable(totpErr)
			}
			if !totpOK {
				return s.passwordFailure(ctx, userID, "totp_invalid")
			}
		}
	}

	newHash, hashErr := s.hashPassword(ctx, in.NewPassword)
	if hashErr != nil {
		return 0, hashErr
	}

	tx, err := s.db.Begin(ctx, nil)
	if err != nil {
		return 0, errInternal(err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(ctx)
		}
	}()
	nowMS, err := s.currentMillis(ctx, tx)
	if err != nil {
		return 0, errInternal(err)
	}
	res, err := tx.Exec(ctx,
		`UPDATE users SET password_hash = ?, password_changed_at = ?,
			session_generation = session_generation + 1, updated_at = ?
			WHERE id = ? AND password_hash = ? AND deleted_at IS NULL`,
		newHash, nowMS, nowMS, userID, rec.PasswordHash)
	if err != nil {
		return 0, errInternal(err)
	}
	// 并发改密/管理员重置时旧哈希已变化，条件更新影响 0 行即失败（仅一个成功）。
	// 失败审计必须在显式回滚释放事务连接之后调用，避免 DB-backed AuditSink 重入死锁。
	if affected, _ := res.RowsAffected(); affected != 1 {
		_ = tx.Rollback(ctx)
		return s.passwordFailure(ctx, userID, "invalid_credentials")
	}
	revoked, err := s.revokeUserSessionsTx(ctx, tx, userID, string(RevokeReasonPasswordChanged), nowMS)
	if err != nil {
		return 0, errInternal(err)
	}
	var newGeneration int64
	if err := tx.QueryRow(ctx, "SELECT session_generation FROM users WHERE id = ?", userID).Scan(&newGeneration); err != nil {
		return 0, errInternal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, errInternal(err)
	}
	committed = true

	if err := s.recordAudit(ctx, AuditEvent{
		Action: AuditActionProfilePassword, Outcome: "success", ActorType: "user", ActorID: userID,
		ResourceType: "user", ResourceID: userID,
		Details: map[string]any{
			"reason":           string(RevokeReasonPasswordChanged),
			"revoked_sessions": revoked,
			"new_generation":   newGeneration,
		},
	}); err != nil {
		return 0, errServiceUnavailable(err)
	}
	return revoked, nil
}

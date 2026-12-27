package identity

import (
	"bytes"
	"context"
	"errors"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/storage"
	"github.com/imleafz/containix/internal/store"
)

// MaxAvatarUploadBytes 是头像上传原始字节上限（安全基线 §7.2：1 MiB）。
const MaxAvatarUploadBytes int64 = storage.MaxAvatarBytes

// AvatarFile 是受控头像读取结果（服务端 Content-Type、强 ETag 与重编码后内容）。
type AvatarFile struct {
	ContentType string
	ETag        string
	Size        int64
	Data        []byte
}

func avatarValidationError(err error) *core.Error {
	switch {
	case errors.Is(err, storage.ErrTooLarge):
		return core.New(core.CodePayloadTooLarge,
			core.WithData(core.MaxBytesData{MaxBytes: storage.MaxAvatarBytes}))
	case errors.Is(err, storage.ErrUnsupportedImage), errors.Is(err, storage.ErrAnimatedImage):
		return core.ValidationError(core.FieldError{
			Field: "avatar", Code: core.FieldUnsupportedValue,
			Message: "avatar must be a static PNG or JPEG image",
		})
	case errors.Is(err, storage.ErrImageDimensions):
		return core.ValidationError(core.FieldError{
			Field: "avatar", Code: core.FieldOutOfRange,
			Message: "avatar must be at most 1024x1024 pixels",
		})
	case errors.Is(err, storage.ErrInvalidImage):
		return core.ValidationError(core.FieldError{
			Field: "avatar", Code: core.FieldInvalidFormat,
			Message: "avatar must be a valid PNG or JPEG image",
		})
	default:
		return errServiceUnavailable(err)
	}
}

func avatarStorageError(err error) *core.Error {
	if errors.Is(err, storage.ErrTooLarge) {
		return core.New(core.CodePayloadTooLarge,
			core.WithData(core.MaxBytesData{MaxBytes: storage.MaxAvatarBytes}))
	}
	return errServiceUnavailable(err)
}

// UpdateAvatar 校验并替换当前用户头像：
//   - 仅接受 PNG/JPEG（魔数 + 完整解码 + 1 MiB/单边≤1024/总像素≤1,048,576，
//     拒绝 APNG/GIF/WebP/SVG/动画），重编码剥离元数据后原子写入 UUIDv7 对象键；
//   - 事务内行锁读取旧键、更新 users.avatar_key 与 updated_at 并提交；
//     任一步失败删除刚写入的新对象，成功后删除旧对象（旧对象缺失/清理失败不影响结果）；
//   - 返回更新后的安全用户视图（含 avatar_key/avatar_url），审计不含图片内容/键。
func (s *Service) UpdateAvatar(ctx context.Context, userID string, data []byte) (User, *core.Error) {
	if s.avatar == nil {
		return User{}, errServiceUnavailable(errors.New("identity: avatar store not configured"))
	}
	if ctx == nil {
		ctx = context.Background()
	}
	validated, err := storage.ValidateImageBytes(ctx, storage.KindAvatar, data)
	if err != nil {
		return User{}, avatarValidationError(err)
	}
	newKey, _, err := s.avatar.Put(ctx, storage.KindAvatar, validated.Extension, bytes.NewReader(validated.Data), storage.MaxAvatarBytes)
	if err != nil {
		return User{}, avatarStorageError(err)
	}
	cleanupNew := true
	defer func() {
		if cleanupNew {
			_ = s.avatar.Delete(newKey)
		}
	}()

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
	oldKey := rec.AvatarKey
	nowMS, err := s.currentMillis(ctx, tx)
	if err != nil {
		return User{}, errInternal(err)
	}
	res, err := tx.Exec(ctx,
		"UPDATE users SET avatar_key = ?, updated_at = ? WHERE id = ? AND deleted_at IS NULL",
		newKey, nowMS, userID)
	if err != nil {
		return User{}, errInternal(err)
	}
	if affected, _ := res.RowsAffected(); affected != 1 {
		return User{}, core.New(core.CodeNotFound)
	}
	updated, err := s.findUserByIDWith(ctx, tx, userID)
	if err != nil {
		return User{}, errInternal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		return User{}, errInternal(err)
	}
	committed = true
	cleanupNew = false

	if oldKey != "" && oldKey != newKey {
		_ = s.avatar.Delete(oldKey)
	}
	if err := s.recordAudit(ctx, AuditEvent{
		Action: AuditActionProfileAvatarUpload, Outcome: "success", ActorType: "user", ActorID: userID,
		ResourceType: "user", ResourceID: userID,
		Details: map[string]any{
			"format":     string(validated.Format),
			"size_bytes": validated.Size,
			"replaced":   oldKey != "",
		},
	}); err != nil {
		return User{}, errServiceUnavailable(err)
	}
	return updated.public(), nil
}

// DeleteAvatar 删除当前用户头像并清空 users.avatar_key：
//   - 未设置头像返回 404 NOT_FOUND；If-Match 不匹配/非法返回 412 PRECONDITION_FAILED；
//   - 事务内清空 avatar_key 与更新 updated_at 后删除旧对象（缺失/清理失败不阻塞）；
//   - 返回更新后的安全用户视图供响应设置新 ETag。
func (s *Service) DeleteAvatar(ctx context.Context, userID string, ifMatch *string) (User, *core.Error) {
	if s.avatar == nil {
		return User{}, errServiceUnavailable(errors.New("identity: avatar store not configured"))
	}
	if ifMatch != nil {
		if _, ok := parseIfMatch(*ifMatch); !ok {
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
	// API 契约 §5.3：If-Match 前置条件先于方法语义校验（缺失资源前也先判定 412）。
	if ifMatch != nil && !etagMatches(*ifMatch, rec.etag()) {
		return User{}, core.New(core.CodePreconditionFailed)
	}
	if rec.AvatarKey == "" {
		return User{}, core.New(core.CodeNotFound)
	}
	oldKey := rec.AvatarKey
	nowMS, err := s.currentMillis(ctx, tx)
	if err != nil {
		return User{}, errInternal(err)
	}
	res, err := tx.Exec(ctx,
		"UPDATE users SET avatar_key = NULL, updated_at = ? WHERE id = ? AND deleted_at IS NULL",
		nowMS, userID)
	if err != nil {
		return User{}, errInternal(err)
	}
	if affected, _ := res.RowsAffected(); affected != 1 {
		return User{}, core.New(core.CodeNotFound)
	}
	updated, err := s.findUserByIDWith(ctx, tx, userID)
	if err != nil {
		return User{}, errInternal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		return User{}, errInternal(err)
	}
	committed = true

	_ = s.avatar.Delete(oldKey)
	if err := s.recordAudit(ctx, AuditEvent{
		Action: AuditActionProfileAvatarDeleted, Outcome: "success", ActorType: "user", ActorID: userID,
		ResourceType: "user", ResourceID: userID,
	}); err != nil {
		return User{}, errServiceUnavailable(err)
	}
	return updated.public(), nil
}

// ReadAvatar 实现 GET /files/avatars/{name} 的受控读取：
//   - 调用方必须已完成会话认证（viewerID 非空），仅返回数据库 users.avatar_key
//     引用的头像对象；
//   - 先严格校验单层名称 <UUIDv7>.(png|jpg)，再按完整对象键查询数据库引用，
//     不把用户输入拼接为宿主路径；未引用/非法/缺失/完整性错误统一 404；
//   - 经 internal/storage.ReadObject 读取并返回服务端 Content-Type 与强 ETag。
func (s *Service) ReadAvatar(ctx context.Context, viewerID, name string) (AvatarFile, *core.Error) {
	if viewerID == "" {
		return AvatarFile{}, core.New(core.CodeUnauthenticated)
	}
	if s.avatar == nil {
		return AvatarFile{}, errServiceUnavailable(errors.New("identity: avatar store not configured"))
	}
	if err := storage.ValidateObjectName(storage.KindAvatar, name); err != nil {
		return AvatarFile{}, core.New(core.CodeNotFound)
	}
	key := string(storage.KindAvatar) + "/" + name
	var one int64
	err := s.db.QueryRow(ctx,
		"SELECT 1 FROM users WHERE avatar_key = ? AND deleted_at IS NULL LIMIT 1", key).Scan(&one)
	if errors.Is(err, store.ErrNoRows) {
		return AvatarFile{}, core.New(core.CodeNotFound)
	}
	if err != nil {
		return AvatarFile{}, errInternal(err)
	}
	obj, err := s.avatar.ReadObject(ctx, storage.KindAvatar, key, func(_ context.Context, kind storage.Kind, gotKey string) error {
		if kind != storage.KindAvatar || gotKey != key {
			return storage.ErrAccessDenied
		}
		return nil
	})
	if err != nil {
		switch {
		case errors.Is(err, storage.ErrNotFound), errors.Is(err, storage.ErrInvalidKey),
			errors.Is(err, storage.ErrUnsafePath), errors.Is(err, storage.ErrNotRegular),
			errors.Is(err, storage.ErrInvalidImage), errors.Is(err, storage.ErrAccessDenied),
			errors.Is(err, storage.ErrTooLarge):
			return AvatarFile{}, core.New(core.CodeNotFound)
		default:
			return AvatarFile{}, errServiceUnavailable(err)
		}
	}
	return AvatarFile{
		ContentType: obj.ContentType,
		ETag:        obj.ETag,
		Size:        obj.Size,
		Data:        obj.Data,
	}, nil
}

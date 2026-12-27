package identity_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"hash/crc32"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/crypto"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/storage"
)

var pngSignature = []byte{0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a}

func testPNGBytes(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.SetNRGBA(x, y, color.NRGBA{R: uint8(x * 5), G: uint8(y * 7), B: uint8((x + y) * 3), A: 255})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encode png: %v", err)
	}
	return buf.Bytes()
}

func testJPEGBytes(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.SetRGBA(x, y, color.RGBA{R: uint8(x * 7), G: uint8(y * 9), B: uint8((x + y) * 5), A: 255})
		}
	}
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: 80}); err != nil {
		t.Fatalf("encode jpeg: %v", err)
	}
	return buf.Bytes()
}

func makePNGChunk(typ string, data []byte) []byte {
	var out bytes.Buffer
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(data)))
	out.Write(lenBuf[:])
	out.WriteString(typ)
	out.Write(data)
	crc := crc32.NewIEEE()
	_, _ = crc.Write([]byte(typ))
	_, _ = crc.Write(data)
	var crcBuf [4]byte
	binary.BigEndian.PutUint32(crcBuf[:], crc.Sum32())
	out.Write(crcBuf[:])
	return out.Bytes()
}

func insertPNGChunkBeforeIEND(t *testing.T, data []byte, typ string, payload []byte) []byte {
	t.Helper()
	iendOffset := -1
	off := len(pngSignature)
	for off+12 <= len(data) {
		length := int(binary.BigEndian.Uint32(data[off : off+4]))
		if string(data[off+4:off+8]) == "IEND" {
			iendOffset = off
			break
		}
		next := off + 12 + length
		if next > len(data) {
			t.Fatal("malformed png in test helper")
		}
		off = next
	}
	if iendOffset < 0 {
		t.Fatal("IEND not found")
	}
	out := make([]byte, 0, len(data)+len(payload)+12)
	out = append(out, data[:iendOffset]...)
	out = append(out, makePNGChunk(typ, payload)...)
	out = append(out, data[iendOffset:]...)
	return out
}

func insertJPEGSegmentAfterSOI(t *testing.T, data []byte, payload []byte) []byte {
	t.Helper()
	if len(data) < 2 || data[0] != 0xFF || data[1] != 0xD8 {
		t.Fatal("not a jpeg")
	}
	segLen := len(payload) + 2
	out := make([]byte, 0, len(data)+4+len(payload))
	out = append(out, 0xFF, 0xD8, 0xFF, 0xE1, byte(segLen>>8), byte(segLen))
	out = append(out, payload...)
	out = append(out, data[2:]...)
	return out
}

func avatarEntries(t *testing.T, root string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(root, string(storage.KindAvatar)))
	if err != nil {
		t.Fatalf("read avatars dir: %v", err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

func avatarKeyName(t *testing.T, key string) string {
	t.Helper()
	parsed, err := storage.ParseObjectKey(key)
	if err != nil {
		t.Fatalf("ParseObjectKey(%q): %v", key, err)
	}
	return parsed.Name
}

func TestAvatarUploadReplaceDeleteReadAndBoundaries(t *testing.T) {
	eachProfileDialect(t, func(t *testing.T, env *profileEnv) {
		owner := env.mustRegister("owner@example.com", testPassword, "Owner")
		env.writeSettings(`{"security":{"registration_enabled":true}}`)
		viewer := env.mustRegister("viewer@example.com", testPassword, "Viewer")
		env.audit.reset()

		// 替换与读取边界：无头像但携带结构合法且不匹配的 If-Match 先返回 412，匹配的
		// 当前 ETag 才进入方法语义返回 404。
		noAvatar, appErr := env.svc.UserByID(env.ctx, owner.User.ID)
		if appErr != nil || noAvatar.ETag() == "" {
			t.Fatalf("UserByID before avatar: %+v err=%v", noAvatar, appErr)
		}
		mismatchedETag := `"` + strings.Repeat("f", 64) + `"`
		if mismatchedETag == noAvatar.ETag() {
			t.Fatal("test ETag collision")
		}
		if _, appErr := env.svc.DeleteAvatar(env.ctx, owner.User.ID, &mismatchedETag); appErr == nil || appErr.Code != core.CodePreconditionFailed {
			t.Fatalf("DeleteAvatar no avatar + mismatched If-Match = %+v, want 412", appErr)
		}
		matchedETag := noAvatar.ETag()
		if _, appErr := env.svc.DeleteAvatar(env.ctx, owner.User.ID, &matchedETag); appErr == nil || appErr.Code != core.CodeNotFound {
			t.Fatalf("DeleteAvatar no avatar + matching If-Match = %+v, want 404", appErr)
		}

		// 上传带 PNG 元数据块的头像：重编码剥离元数据、写入 UUIDv7 对象键、更新 avatar_key。
		marker := []byte("containix-secret-avatar-metadata")
		pngWithMeta := insertPNGChunkBeforeIEND(t, testPNGBytes(t, 24, 18), "tEXt", append([]byte("Comment\x00"), marker...))
		user, appErr := env.svc.UpdateAvatar(env.ctx, owner.User.ID, pngWithMeta)
		if appErr != nil {
			t.Fatalf("UpdateAvatar png: %v", appErr)
		}
		if user.AvatarKey == nil || user.AvatarURL == nil {
			t.Fatalf("avatar fields missing: %+v", user)
		}
		key1 := *user.AvatarKey
		parsed1, err := storage.ParseObjectKey(key1)
		if err != nil || parsed1.Kind != storage.KindAvatar || parsed1.Extension != "png" {
			t.Fatalf("avatar key = %q parsed=%+v err=%v", key1, parsed1, err)
		}
		if *user.AvatarURL != "/files/avatars/"+parsed1.Name || user.ETag() == "" {
			t.Fatalf("avatar url/etag = %q / %q", *user.AvatarURL, user.ETag())
		}
		if stored := env.queryString("SELECT avatar_key FROM users WHERE id = ?", owner.User.ID); stored != key1 {
			t.Fatalf("stored avatar_key = %q, want %q", stored, key1)
		}
		entries := avatarEntries(t, env.avatarRoot)
		if len(entries) != 1 || entries[0] != parsed1.Name {
			t.Fatalf("avatar storage entries = %v", entries)
		}
		diskBytes, err := os.ReadFile(filepath.Join(env.avatarRoot, key1))
		if err != nil {
			t.Fatalf("read stored avatar: %v", err)
		}
		if bytes.Contains(diskBytes, marker) || bytes.Contains(diskBytes, []byte("tEXt")) {
			t.Fatal("stored avatar still contains metadata chunk")
		}
		events := env.audit.snapshot()
		if len(events) != 1 || events[0].Action != identity.AuditActionProfileAvatarUpload ||
			events[0].Outcome != "success" || events[0].Details["format"] != "png" {
			t.Fatalf("avatar upload audit = %+v", events)
		}
		rawAudit, _ := json.Marshal(events)
		for _, leaked := range []string{parsed1.Name, key1, string(marker), "tEXt"} {
			if strings.Contains(string(rawAudit), leaked) {
				t.Fatalf("avatar audit leaked %q: %s", leaked, rawAudit)
			}
		}

		// 受控读取：已认证任意用户可读数据库引用的头像；返回服务端类型/强 ETag/内容字节。
		file, appErr := env.svc.ReadAvatar(env.ctx, viewer.User.ID, parsed1.Name)
		if appErr != nil {
			t.Fatalf("ReadAvatar: %v", appErr)
		}
		if file.ContentType != "image/png" || file.ETag == "" || file.Size != int64(len(diskBytes)) ||
			!bytes.Equal(file.Data, diskBytes) {
			t.Fatalf("avatar read = ct=%q etag=%q size=%d", file.ContentType, file.ETag, file.Size)
		}
		// 未认证/非法名称/未引用名称均拒绝（404/401），空 viewer 401。
		if _, appErr = env.svc.ReadAvatar(env.ctx, "", parsed1.Name); appErr == nil || appErr.Code != core.CodeUnauthenticated {
			t.Fatalf("read without viewer = %v", appErr)
		}
		invalidNames := []string{
			"", "..", "../" + parsed1.Name, "avatars/" + parsed1.Name, "foo.png",
			strings.ToUpper(parsed1.Name), strings.TrimSuffix(parsed1.Name, ".png") + ".gif",
			"019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a99.png", parsed1.Name + ".png",
			"019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a10/../../x.png",
		}
		for _, name := range invalidNames {
			if _, appErr := env.svc.ReadAvatar(env.ctx, viewer.User.ID, name); appErr == nil || appErr.Code != core.CodeNotFound {
				t.Fatalf("ReadAvatar(%q) = %v, want 404", name, appErr)
			}
		}
		// 合法名称但数据库未引用 -> 404。
		if _, appErr := env.svc.ReadAvatar(env.ctx, viewer.User.ID, "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a99.png"); appErr == nil || appErr.Code != core.CodeNotFound {
			t.Fatalf("unreferenced avatar read = %v", appErr)
		}

		// 跨用户防护：viewer 的资料/头像操作只作用于 viewer，不影响 owner（owner 文件与引用保持）。
		viewerAvatar, appErr := env.svc.UpdateAvatar(env.ctx, viewer.User.ID, testPNGBytes(t, 12, 12))
		if appErr != nil || viewerAvatar.AvatarKey == nil || *viewerAvatar.AvatarKey == key1 {
			t.Fatalf("viewer upload = %+v err=%v", viewerAvatar, appErr)
		}
		if _, appErr := env.svc.DeleteAvatar(env.ctx, viewer.User.ID, nil); appErr != nil {
			t.Fatalf("viewer delete own avatar: %v", appErr)
		}
		if got := env.queryString("SELECT avatar_key FROM users WHERE id = ?", owner.User.ID); got != key1 {
			t.Fatalf("owner avatar changed by viewer operations: %q", got)
		}
		if _, err := os.Stat(filepath.Join(env.avatarRoot, key1)); err != nil {
			t.Fatalf("owner avatar file removed by viewer operations: %v", err)
		}
		// viewer 删除自己后再次删除 -> 404；owner 头像仍可读。
		if _, appErr := env.svc.DeleteAvatar(env.ctx, viewer.User.ID, nil); appErr == nil || appErr.Code != core.CodeNotFound {
			t.Fatalf("second viewer delete = %v", appErr)
		}
		if _, appErr := env.svc.ReadAvatar(env.ctx, viewer.User.ID, parsed1.Name); appErr != nil {
			t.Fatalf("owner avatar unreadable after viewer operations: %v", appErr)
		}

		// 替换为带 APP1 元数据的 JPEG：新键 .jpg，旧 PNG 文件被删除且旧名称不再可读。
		jpegMarker := []byte("Exif\x00\x00containix-secret-jpeg")
		jpegWithMeta := insertJPEGSegmentAfterSOI(t, testJPEGBytes(t, 20, 16), jpegMarker)
		replaced, appErr := env.svc.UpdateAvatar(env.ctx, owner.User.ID, jpegWithMeta)
		if appErr != nil {
			t.Fatalf("replace avatar jpeg: %v", appErr)
		}
		if replaced.AvatarKey == nil || replaced.AvatarURL == nil {
			t.Fatalf("replaced avatar fields missing: %+v", replaced)
		}
		key2 := *replaced.AvatarKey
		parsed2, err := storage.ParseObjectKey(key2)
		if err != nil || parsed2.Extension != "jpg" || key2 == key1 {
			t.Fatalf("replacement key = %q parsed=%+v err=%v", key2, parsed2, err)
		}
		if entries := avatarEntries(t, env.avatarRoot); len(entries) != 1 || entries[0] != parsed2.Name {
			t.Fatalf("after replace storage entries = %v", entries)
		}
		if _, appErr := env.svc.ReadAvatar(env.ctx, owner.User.ID, parsed1.Name); appErr == nil || appErr.Code != core.CodeNotFound {
			t.Fatalf("old avatar still readable: %v", appErr)
		}
		jpegFile, appErr := env.svc.ReadAvatar(env.ctx, owner.User.ID, parsed2.Name)
		if appErr != nil || jpegFile.ContentType != "image/jpeg" {
			t.Fatalf("new jpeg read = %+v err=%v", jpegFile, appErr)
		}
		if bytes.Contains(jpegFile.Data, []byte("containix-secret-jpeg")) || bytes.Contains(jpegFile.Data, []byte("Exif")) {
			t.Fatal("stored jpeg still contains metadata segment")
		}

		// 删除：If-Match 不匹配/非法 412 且保留；匹配后清空 avatar_key、删除对象；重复删除 404。
		current, appErr := env.svc.UserByID(env.ctx, owner.User.ID)
		if appErr != nil || current.ETag() == "" {
			t.Fatalf("UserByID: %+v %v", current, appErr)
		}
		for _, bad := range []string{`"wrong"`, "*", `W/"x"`, `"a","b"`} {
			bad := bad
			if _, appErr := env.svc.DeleteAvatar(env.ctx, owner.User.ID, &bad); appErr == nil || appErr.Code != core.CodePreconditionFailed {
				t.Fatalf("DeleteAvatar bad If-Match %q = %v", bad, appErr)
			}
		}
		if got := env.queryString("SELECT avatar_key FROM users WHERE id = ?", owner.User.ID); got != key2 {
			t.Fatalf("avatar_key changed after failed precondition: %q", got)
		}
		etag := current.ETag()
		env.audit.reset()
		deleted, appErr := env.svc.DeleteAvatar(env.ctx, owner.User.ID, &etag)
		if appErr != nil {
			t.Fatalf("DeleteAvatar: %v", appErr)
		}
		if deleted.AvatarKey != nil || deleted.AvatarURL != nil || deleted.ETag() == "" {
			t.Fatalf("deleted user view = %+v", deleted)
		}
		if n := env.queryInt("SELECT COUNT(*) FROM users WHERE id = ? AND avatar_key IS NULL", owner.User.ID); n != 1 {
			t.Fatalf("avatar_key not cleared: %d", n)
		}
		if entries := avatarEntries(t, env.avatarRoot); len(entries) != 0 {
			t.Fatalf("avatar storage not cleaned: %v", entries)
		}
		if _, appErr := env.svc.ReadAvatar(env.ctx, owner.User.ID, parsed2.Name); appErr == nil || appErr.Code != core.CodeNotFound {
			t.Fatalf("deleted avatar still readable: %v", appErr)
		}
		if _, appErr := env.svc.DeleteAvatar(env.ctx, owner.User.ID, nil); appErr == nil || appErr.Code != core.CodeNotFound {
			t.Fatalf("second DeleteAvatar = %v", appErr)
		}
		events = env.audit.snapshot()
		if len(events) != 1 || events[0].Action != identity.AuditActionProfileAvatarDeleted || events[0].Outcome != "success" {
			t.Fatalf("delete avatar audit = %+v", events)
		}
	})
}

func TestAvatarUploadRejectsInvalidImagesAndCleansUp(t *testing.T) {
	eachProfileDialect(t, func(t *testing.T, env *profileEnv) {
		user := env.mustRegister("owner@example.com", testPassword, "Owner")
		env.audit.reset()

		cases := []struct {
			name     string
			data     []byte
			wantCode core.Code
			field    core.FieldErrorCode
		}{
			{"empty", nil, core.CodeValidationError, core.FieldInvalidFormat},
			{"svg", []byte(`<svg xmlns="http://www.w3.org/2000/svg"></svg>`), core.CodeValidationError, core.FieldUnsupportedValue},
			{"gif", []byte("GIF89a\x01\x00\x01\x00"), core.CodeValidationError, core.FieldUnsupportedValue},
			{"webp", []byte("RIFF\x00\x00\x00\x00WEBPVP8 "), core.CodeValidationError, core.FieldUnsupportedValue},
			{"text", []byte("not an image"), core.CodeValidationError, core.FieldUnsupportedValue},
			{"apng_acTL", insertPNGChunkBeforeIEND(t, testPNGBytes(t, 8, 8), "acTL", []byte{0, 0, 0, 1, 0, 0, 0, 0}), core.CodeValidationError, core.FieldUnsupportedValue},
			{"apng_fcTL", insertPNGChunkBeforeIEND(t, testPNGBytes(t, 8, 8), "fcTL", make([]byte, 26)), core.CodeValidationError, core.FieldUnsupportedValue},
			{"side_1025", testPNGBytes(t, 1025, 1), core.CodeValidationError, core.FieldOutOfRange},
			{"truncated_png", testPNGBytes(t, 8, 8)[:16], core.CodeValidationError, core.FieldInvalidFormat},
			{"truncated_jpeg", testJPEGBytes(t, 8, 8)[:24], core.CodeValidationError, core.FieldInvalidFormat},
		}
		for _, tc := range cases {
			_, appErr := env.svc.UpdateAvatar(env.ctx, user.User.ID, tc.data)
			if appErr == nil || appErr.Code != tc.wantCode || len(appErr.Fields) != 1 ||
				appErr.Fields[0].Field != "avatar" || appErr.Fields[0].Code != tc.field {
				t.Fatalf("UpdateAvatar(%s) = %+v", tc.name, appErr)
			}
		}
		oversized := bytes.Repeat([]byte("A"), int(identity.MaxAvatarUploadBytes)+1)
		_, appErr := env.svc.UpdateAvatar(env.ctx, user.User.ID, oversized)
		if appErr == nil || appErr.Code != core.CodePayloadTooLarge || appErr.StatusCode() != 413 {
			t.Fatalf("oversized avatar = %+v", appErr)
		}
		if n := env.queryInt("SELECT COUNT(*) FROM users WHERE id = ? AND avatar_key IS NULL", user.User.ID); n != 1 {
			t.Fatal("invalid upload changed avatar_key")
		}
		if entries := avatarEntries(t, env.avatarRoot); len(entries) != 0 {
			t.Fatalf("invalid uploads left storage entries: %v", entries)
		}
		if len(env.audit.snapshot()) != 0 {
			t.Fatalf("invalid upload wrote audit: %+v", env.audit.snapshot())
		}

		// 存储写入成功但数据库用户不存在：清理刚写入的对象（无孤儿）。
		missing := "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a99"
		_, appErr = env.svc.UpdateAvatar(env.ctx, missing, testPNGBytes(t, 12, 12))
		requireCode(t, appErr, core.CodeNotFound)
		if entries := avatarEntries(t, env.avatarRoot); len(entries) != 0 {
			t.Fatalf("failed upload left orphan object: %v", entries)
		}

		// 未注入头像存储时所有头像操作 fail-closed 503。
		svcNoAvatar := env.serviceWithNoAvatar()
		if _, appErr := svcNoAvatar.UpdateAvatar(env.ctx, user.User.ID, testPNGBytes(t, 8, 8)); appErr == nil || appErr.Code != core.CodeServiceUnavailable {
			t.Fatalf("nil avatar store upload = %v", appErr)
		}
		if _, appErr := svcNoAvatar.DeleteAvatar(env.ctx, user.User.ID, nil); appErr == nil || appErr.Code != core.CodeServiceUnavailable {
			t.Fatalf("nil avatar store delete = %v", appErr)
		}
		if _, appErr := svcNoAvatar.ReadAvatar(env.ctx, user.User.ID, "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a10.png"); appErr == nil || appErr.Code != core.CodeServiceUnavailable {
			t.Fatalf("nil avatar store read = %v", appErr)
		}

		// 软删除用户的头像引用失效（不可读）。
		avatar, appErr := env.svc.UpdateAvatar(env.ctx, user.User.ID, testPNGBytes(t, 10, 10))
		if appErr != nil || avatar.AvatarKey == nil {
			t.Fatalf("upload before soft delete: %+v err=%v", avatar, appErr)
		}
		name := avatarKeyName(t, *avatar.AvatarKey)
		env.exec("UPDATE users SET deleted_at = ? WHERE id = ?", env.nowMillis(), user.User.ID)
		if _, appErr := env.svc.ReadAvatar(env.ctx, user.User.ID, name); appErr == nil || appErr.Code != core.CodeNotFound {
			t.Fatalf("soft-deleted user's avatar read = %v", appErr)
		}
	})
}

func (e *profileEnv) serviceWithNoAvatar() *identity.Service {
	e.t.Helper()
	suite, err := crypto.NewDefaultSuite("")
	if err != nil {
		e.t.Fatalf("crypto.NewDefaultSuite: %v", err)
	}
	svc, err := identity.New(e.st, suite, identity.WithPasswordHasher(e.fh), identity.WithAuditSink(e.audit))
	if err != nil {
		e.t.Fatalf("identity.New without avatar store: %v", err)
	}
	return svc
}

func TestAvatarConcurrentReplacementKeepsSingleObject(t *testing.T) {
	eachProfileDialect(t, func(t *testing.T, env *profileEnv) {
		user := env.mustRegister("owner@example.com", testPassword, "Owner")
		if _, appErr := env.svc.UpdateAvatar(env.ctx, user.User.ID, testPNGBytes(t, 10, 10)); appErr != nil {
			t.Fatalf("initial avatar: %v", appErr)
		}
		start := make(chan struct{})
		errs := make(chan *core.Error, 2)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			_, e := env.svc.UpdateAvatar(env.ctx, user.User.ID, testPNGBytes(t, 12, 12))
			errs <- e
		}()
		go func() {
			defer wg.Done()
			<-start
			_, e := env.svc.UpdateAvatar(env.ctx, user.User.ID, testJPEGBytes(t, 14, 14))
			errs <- e
		}()
		close(start)
		wg.Wait()
		close(errs)
		for e := range errs {
			if e != nil {
				t.Fatalf("concurrent avatar upload failed: %v", e)
			}
		}
		key := env.queryString("SELECT avatar_key FROM users WHERE id = ?", user.User.ID)
		parsed, err := storage.ParseObjectKey(key)
		if err != nil {
			t.Fatalf("final avatar key %q: %v", key, err)
		}
		entries := avatarEntries(t, env.avatarRoot)
		if len(entries) != 1 || entries[0] != parsed.Name {
			t.Fatalf("concurrent replacement left objects: %v (db=%s)", entries, parsed.Name)
		}
		if _, appErr := env.svc.ReadAvatar(env.ctx, user.User.ID, parsed.Name); appErr != nil {
			t.Fatalf("final avatar unreadable: %v", appErr)
		}
	})
}

func TestReadAvatarStorageFailureIsSafe(t *testing.T) {
	eachProfileDialect(t, func(t *testing.T, env *profileEnv) {
		user := env.mustRegister("owner@example.com", testPassword, "Owner")
		uploaded, appErr := env.svc.UpdateAvatar(env.ctx, user.User.ID, testPNGBytes(t, 10, 10))
		if appErr != nil || uploaded.AvatarKey == nil {
			t.Fatalf("upload: %+v err=%v", uploaded, appErr)
		}
		name := avatarKeyName(t, *uploaded.AvatarKey)
		// 文件在磁盘上被移除：返回 404 且不泄露任何宿主路径。
		if err := os.Remove(filepath.Join(env.avatarRoot, *uploaded.AvatarKey)); err != nil {
			t.Fatalf("remove stored object: %v", err)
		}
		_, appErr = env.svc.ReadAvatar(env.ctx, user.User.ID, name)
		if appErr == nil || appErr.Code != core.CodeNotFound {
			t.Fatalf("missing storage object read = %+v", appErr)
		}
		if strings.Contains(appErr.Error(), env.avatarRoot) || strings.Contains(appErr.Message, "avatars/") {
			t.Fatalf("read error leaked storage path: %v", appErr)
		}
		// 存储根上出现符号链接场景由 storage 包测试覆盖；service 侧确保任意 storage 错误
		// 映射为 404/503 且 context 取消不会当作成功。
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, appErr := env.svc.ReadAvatar(ctx, user.User.ID, name); appErr == nil {
			t.Fatal("canceled context read succeeded")
		}
	})
}

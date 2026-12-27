package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testAvatarKey     = "avatars/019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a10.png"
	testBrandingKey   = "branding/019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a11.jpg"
	testBackgroundKey = "login-background/019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a12.png"
	testExportKey     = "audit-exports/019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a13.ndjson"
)

func mustNewStore(t *testing.T) (*Store, string) {
	t.Helper()
	root := t.TempDir()
	s, err := New(root)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, root
}

func countEntries(t *testing.T, dir string) int {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	return len(entries)
}

func TestNewCreatesLayoutAndRejectsInvalidRoot(t *testing.T) {
	root := filepath.Join(t.TempDir(), "nested", "storage")
	s, err := New(root)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = s.Close() }()
	for _, kind := range KnownKinds() {
		info, err := os.Lstat(filepath.Join(root, string(kind)))
		if err != nil {
			t.Fatalf("layout dir %s missing: %v", kind, err)
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			t.Fatalf("layout %s not a real dir: %v", kind, info.Mode())
		}
		if runtime.GOOS != "windows" && info.Mode().Perm() != 0o750 {
			t.Fatalf("layout %s perm = %o, want 750", kind, info.Mode().Perm())
		}
	}
	for _, bad := range []string{"", "relative/storage", "/tmp/\x00bad", "/tmp/a\nb"} {
		if _, err := New(bad); err == nil {
			t.Fatalf("New(%q) accepted", bad)
		}
	}
	// 根路径是普通文件。
	fileRoot := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(fileRoot, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(fileRoot); err == nil {
		t.Fatal("New accepted a regular file as root")
	}
}

func TestNewRejectsExistingLayoutSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink semantics differ on windows")
	}
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, string(KindAvatar))); err != nil {
		t.Fatal(err)
	}
	if _, err := New(root); !errors.Is(err, ErrSymlink) {
		t.Fatalf("New with symlink layout = %v, want ErrSymlink", err)
	}
}

func TestPutReadRoundTripAndPermissions(t *testing.T) {
	ctx := context.Background()
	s, root := mustNewStore(t)
	pngData := testPNG(t, 12, 10)
	key, n, err := s.Put(ctx, KindAvatar, "png", bytes.NewReader(pngData), MaxAvatarBytes)
	if err != nil {
		t.Fatalf("Put avatar: %v", err)
	}
	if n != int64(len(pngData)) {
		t.Fatalf("written = %d", n)
	}
	parsed, err := ParseObjectKey(key)
	if err != nil || parsed.Kind != KindAvatar || parsed.Extension != "png" {
		t.Fatalf("parsed key %q: %+v, %v", key, parsed, err)
	}
	diskPath := filepath.Join(root, string(KindAvatar), parsed.Name)
	info, err := os.Lstat(diskPath)
	if err != nil || !info.Mode().IsRegular() {
		t.Fatalf("stored file: %v, %v", info, err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o640 {
		t.Fatalf("file perm = %o, want 640", info.Mode().Perm())
	}
	if countEntries(t, filepath.Dir(diskPath)) != 1 {
		t.Fatalf("temp files left behind: %v", mustReadDirNames(t, filepath.Dir(diskPath)))
	}

	// 鉴权回调缺失拒绝；回调通过后返回内容、ETag 与元数据。
	if _, err := s.ReadObject(ctx, KindAvatar, key, nil); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("avatar read without authorizer = %v", err)
	}
	var sawKind Kind
	var sawKey string
	obj, err := s.ReadObject(ctx, KindAvatar, key, func(_ context.Context, k Kind, k2 string) error {
		sawKind, sawKey = k, k2
		return nil
	})
	if err != nil {
		t.Fatalf("ReadObject: %v", err)
	}
	if sawKind != KindAvatar || sawKey != key {
		t.Fatalf("authorizer args = %s %s", sawKind, sawKey)
	}
	if !bytes.Equal(obj.Data, pngData) {
		t.Fatal("roundtrip data mismatch")
	}
	sum := sha256.Sum256(pngData)
	if obj.ETag != `"`+hex.EncodeToString(sum[:])+`"` || obj.ContentType != "image/png" ||
		obj.Size != int64(len(pngData)) || obj.Access != AccessAuthenticated ||
		obj.Name != parsed.Name || obj.Kind != KindAvatar || obj.Key != key {
		t.Fatalf("unexpected object metadata: %+v", obj)
	}
	// OpenObject 同样要求鉴权回调并支持流式/Seek 读取。
	if _, err := s.OpenObject(ctx, KindAvatar, key, nil); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("OpenObject without authorizer = %v", err)
	}
	if _, err := s.OpenObject(ctx, KindAvatar, key, func(context.Context, Kind, string) error {
		return errors.New("denied")
	}); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("OpenObject denied = %v", err)
	}
	stream, err := s.OpenObject(ctx, KindAvatar, key, func(context.Context, Kind, string) error { return nil })
	if err != nil {
		t.Fatalf("OpenObject: %v", err)
	}
	if stream.ContentType != "image/png" || stream.Size != int64(len(pngData)) ||
		stream.Access != AccessAuthenticated || stream.Key != key || stream.Name != parsed.Name ||
		stream.Kind != KindAvatar || stream.ModTime.IsZero() {
		_ = stream.Close()
		t.Fatalf("unexpected stream metadata: %+v", stream)
	}
	streamData, err := io.ReadAll(stream)
	if err != nil || !bytes.Equal(streamData, pngData) {
		_ = stream.Close()
		t.Fatalf("OpenObject read = %d bytes, %v", len(streamData), err)
	}
	if _, err := stream.Seek(0, io.SeekStart); err != nil {
		_ = stream.Close()
		t.Fatalf("OpenObject seek: %v", err)
	}
	streamData, err = io.ReadAll(stream)
	if err != nil || !bytes.Equal(streamData, pngData) {
		_ = stream.Close()
		t.Fatalf("OpenObject reread = %d bytes, %v", len(streamData), err)
	}
	if err := stream.Close(); err != nil {
		t.Fatalf("OpenObject close: %v", err)
	}

	// 公开品牌素材允许 nil authorizer；错误类别拒绝访问。
	logo := testJPEG(t, 16, 16)
	if err := writeKeyForTest(t, s, ctx, testBrandingKey, logo, MaxLogoBytes); err != nil {
		t.Fatalf("write branding: %v", err)
	}
	obj, err = s.ReadObject(ctx, KindBranding, testBrandingKey, nil)
	if err != nil || obj.ContentType != "image/jpeg" || obj.Access != AccessPublic || !bytes.Equal(obj.Data, logo) {
		t.Fatalf("public branding read: %+v, %v", obj, err)
	}
	if _, err := s.ReadObject(ctx, KindAvatar, testBrandingKey, func(context.Context, Kind, string) error { return nil }); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("kind mismatch = %v", err)
	}
	if _, err := s.ReadObject(ctx, KindBranding, testBrandingKey, func(context.Context, Kind, string) error {
		return errors.New("denied")
	}); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("denied authorizer = %v", err)
	}

	// 非图片审计导出需业务授权。
	exportData := []byte("{\"a\":1}\n")
	if err := writeKeyForTest(t, s, ctx, testExportKey, exportData, MaxObjectReadBytes); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReadObject(ctx, KindAuditExport, testExportKey, nil); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("audit export without authorizer = %v", err)
	}
	obj, err = s.ReadObject(ctx, KindAuditExport, testExportKey, func(context.Context, Kind, string) error { return nil })
	if err != nil || !bytes.Equal(obj.Data, exportData) || obj.ContentType != "application/x-ndjson" {
		t.Fatalf("audit export read: %+v, %v", obj, err)
	}
}

func TestPutLimitsAndCleanupOnFailure(t *testing.T) {
	ctx := context.Background()
	s, root := mustNewStore(t)
	avatarDir := filepath.Join(root, string(KindAvatar))
	data := testPNG(t, 8, 8)
	if len(data) > 100 {
		t.Fatalf("test png unexpectedly large: %d", len(data))
	}
	max := int64(len(data))
	key, n, err := s.Put(ctx, KindAvatar, "png", bytes.NewReader(data), max)
	if err != nil || n != max {
		t.Fatalf("exact max Put = %q, %d, %v", key, n, err)
	}
	if _, _, err := s.Put(ctx, KindAvatar, "png", bytes.NewReader(append(data, 0)), max); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversized Put = %v", err)
	}
	if countEntries(t, avatarDir) != 1 {
		t.Fatalf("oversized Put left temp files: %v", mustReadDirNames(t, avatarDir))
	}
	if _, _, err := s.Put(ctx, KindAvatar, "png", bytes.NewReader(data), 0); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("zero max Put = %v", err)
	}
	if _, _, err := s.Put(ctx, KindAvatar, "png", nil, 10); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("nil reader Put = %v", err)
	}
	if _, _, err := s.Put(ctx, KindAvatar, "gif", bytes.NewReader(data), 10); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("bad ext Put = %v", err)
	}
	// reader 中途失败：不留下最终对象或临时文件。
	if _, _, err := s.Put(ctx, KindAvatar, "png", io.MultiReader(bytes.NewReader(data[:4]), errorReader{}), MaxAvatarBytes); !errors.Is(err, ErrIO) {
		t.Fatalf("reader error Put = %v", err)
	}
	if countEntries(t, avatarDir) != 1 {
		t.Fatalf("reader error left temp files: %v", mustReadDirNames(t, avatarDir))
	}
	// 上下文在写入过程中取消。
	cctx, cancel := context.WithCancel(ctx)
	cancelAfter := &cancelReader{r: bytes.NewReader(data), cancel: cancel}
	if _, _, err := s.Put(cctx, KindAvatar, "png", cancelAfter, MaxAvatarBytes); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled Put = %v", err)
	}
	if countEntries(t, avatarDir) != 1 {
		t.Fatalf("canceled Put left temp files: %v", mustReadDirNames(t, avatarDir))
	}
}

type errorReader struct{}

func (errorReader) Read([]byte) (int, error) { return 0, errors.New("boom /secret/path") }

type cancelReader struct {
	r      io.Reader
	cancel context.CancelFunc
	once   sync.Once
}

func (c *cancelReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if n > 0 {
		c.once.Do(c.cancel)
	}
	return n, err
}

func TestWriteKeyNoOverwriteAndConcurrentSameKey(t *testing.T) {
	ctx := context.Background()
	s, root := mustNewStore(t)
	avatarDir := filepath.Join(root, string(KindAvatar))
	first := testPNG(t, 8, 8)
	if err := writeKeyForTest(t, s, ctx, testAvatarKey, first, MaxAvatarBytes); err != nil {
		t.Fatalf("first write: %v", err)
	}
	if err := writeKeyForTest(t, s, ctx, testAvatarKey, []byte("other"), MaxAvatarBytes); !errors.Is(err, ErrAlreadyExists) {
		t.Fatalf("second write = %v, want ErrAlreadyExists", err)
	}
	obj, err := s.ReadObject(ctx, KindAvatar, testAvatarKey, func(context.Context, Kind, string) error { return nil })
	if err != nil || !bytes.Equal(obj.Data, first) {
		t.Fatalf("existing object overwritten: %v", err)
	}
	if countEntries(t, avatarDir) != 1 {
		t.Fatalf("duplicate write left temp files: %v", mustReadDirNames(t, avatarDir))
	}

	// 并发写同一键：恰好一个成功，其余 ErrAlreadyExists；最终内容完整且无残留临时文件。
	const workers = 16
	key := "avatars/019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a20.png"
	payloads := make([][]byte, workers)
	for i := range payloads {
		payloads[i] = append(append([]byte(nil), pngSignature...), byte('a'+i))
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	var wins atomic.Int32
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			err := writeKeyForTest(t, s, ctx, key, payloads[i], MaxAvatarBytes)
			if err == nil {
				wins.Add(1)
				return
			}
			errs <- err
		}(i)
	}
	close(start)
	wg.Wait()
	close(errs)
	if wins.Load() != 1 {
		t.Fatalf("concurrent same-key winners = %d, want 1", wins.Load())
	}
	for err := range errs {
		if !errors.Is(err, ErrAlreadyExists) {
			t.Fatalf("concurrent same-key error = %v, want ErrAlreadyExists", err)
		}
	}
	got, err := os.ReadFile(filepath.Join(avatarDir, "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a20.png"))
	if err != nil {
		t.Fatal(err)
	}
	matched := 0
	for _, p := range payloads {
		if bytes.Equal(got, p) {
			matched++
		}
	}
	if matched != 1 {
		t.Fatalf("final content is not exactly one winner payload (matched=%d)", matched)
	}
	if countEntries(t, avatarDir) != 2 {
		t.Fatalf("concurrent writes left temp files: %v", mustReadDirNames(t, avatarDir))
	}
}

func TestConcurrentPutDistinctKeys(t *testing.T) {
	ctx := context.Background()
	s, root := mustNewStore(t)
	data := testPNG(t, 8, 8)
	const workers = 24
	keys := make(chan string, workers)
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			key, _, err := s.Put(ctx, KindAvatar, "png", bytes.NewReader(data), MaxAvatarBytes)
			if err != nil {
				errs <- err
				return
			}
			keys <- key
		}()
	}
	wg.Wait()
	close(keys)
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent Put: %v", err)
	}
	seen := make(map[string]bool)
	for key := range keys {
		if seen[key] {
			t.Fatalf("duplicate key %q", key)
		}
		seen[key] = true
		obj, err := s.ReadObject(ctx, KindAvatar, key, func(context.Context, Kind, string) error { return nil })
		if err != nil || !bytes.Equal(obj.Data, data) {
			t.Fatalf("read %q: %v", key, err)
		}
	}
	if len(seen) != workers || countEntries(t, filepath.Join(root, string(KindAvatar))) != workers {
		t.Fatalf("keys=%d entries=%d", len(seen), countEntries(t, filepath.Join(root, string(KindAvatar))))
	}
}

func TestSymlinkRejectedAtEveryLevel(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink semantics differ on windows")
	}
	ctx := context.Background()

	t.Run("replaced subdirectory symlink", func(t *testing.T) {
		s, root := mustNewStore(t)
		outside := t.TempDir()
		if err := os.WriteFile(filepath.Join(outside, filepath.Base(testAvatarKey)), testPNG(t, 8, 8), 0o640); err != nil {
			t.Fatal(err)
		}
		if err := os.RemoveAll(filepath.Join(root, string(KindAvatar))); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(root, string(KindAvatar))); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.Put(ctx, KindAvatar, "png", bytes.NewReader(testPNG(t, 8, 8)), MaxAvatarBytes); !errors.Is(err, ErrSymlink) {
			t.Fatalf("Put through symlink subdir = %v", err)
		}
		if _, err := s.ReadObject(ctx, KindAvatar, testAvatarKey, func(context.Context, Kind, string) error { return nil }); !errors.Is(err, ErrSymlink) {
			t.Fatalf("ReadObject through symlink subdir = %v", err)
		}
		if err := os.WriteFile(filepath.Join(outside, "proof"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		_ = s.Delete(testAvatarKey)
		if _, err := os.Stat(filepath.Join(outside, filepath.Base(testAvatarKey))); err != nil {
			t.Fatalf("outside file removed or missing: %v", err)
		}
	})

	t.Run("final file symlink", func(t *testing.T) {
		s, root := mustNewStore(t)
		outside := t.TempDir()
		secret := filepath.Join(outside, "secret.png")
		if err := os.WriteFile(secret, append(append([]byte(nil), pngSignature...), []byte("OUTSIDE")...), 0o640); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(root, string(KindAvatar), filepath.Base(testAvatarKey))
		if err := os.Symlink(secret, target); err != nil {
			t.Fatal(err)
		}
		if _, err := s.ReadObject(ctx, KindAvatar, testAvatarKey, func(context.Context, Kind, string) error { return nil }); !errors.Is(err, ErrSymlink) {
			t.Fatalf("ReadObject final symlink = %v, want ErrSymlink", err)
		}
		if _, err := s.Open(testAvatarKey); !errors.Is(err, ErrSymlink) {
			t.Fatalf("Open final symlink = %v, want ErrSymlink", err)
		}
		if err := s.Delete(testAvatarKey); !errors.Is(err, ErrSymlink) {
			t.Fatalf("Delete final symlink = %v, want ErrSymlink", err)
		}
		if _, err := os.Stat(secret); err != nil {
			t.Fatalf("symlink target removed: %v", err)
		}
		if _, err := os.Lstat(target); err != nil {
			t.Fatalf("symlink itself was removed: %v", err)
		}
	})

	t.Run("in-root symlink still rejected", func(t *testing.T) {
		s, root := mustNewStore(t)
		realDir := filepath.Join(root, "elsewhere")
		if err := os.Mkdir(realDir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(realDir, filepath.Base(testAvatarKey)), testPNG(t, 8, 8), 0o640); err != nil {
			t.Fatal(err)
		}
		if err := os.RemoveAll(filepath.Join(root, string(KindAvatar))); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realDir, filepath.Join(root, string(KindAvatar))); err != nil {
			t.Fatal(err)
		}
		if _, err := s.ReadObject(ctx, KindAvatar, testAvatarKey, func(context.Context, Kind, string) error { return nil }); !errors.Is(err, ErrSymlink) {
			t.Fatalf("ReadObject through in-root symlink = %v, want ErrSymlink", err)
		}
		if _, _, err := s.Put(ctx, KindAvatar, "png", bytes.NewReader(testPNG(t, 8, 8)), MaxAvatarBytes); !errors.Is(err, ErrSymlink) {
			t.Fatalf("Put through in-root symlink = %v, want ErrSymlink", err)
		}
	})

	t.Run("non-regular object rejected", func(t *testing.T) {
		s, root := mustNewStore(t)
		target := filepath.Join(root, string(KindAvatar), filepath.Base(testAvatarKey))
		if err := os.Mkdir(target, 0o750); err != nil {
			t.Fatal(err)
		}
		if _, err := s.ReadObject(ctx, KindAvatar, testAvatarKey, func(context.Context, Kind, string) error { return nil }); !errors.Is(err, ErrNotRegular) {
			t.Fatalf("ReadObject dir = %v, want ErrNotRegular", err)
		}
		if err := s.Delete(testAvatarKey); !errors.Is(err, ErrNotRegular) {
			t.Fatalf("Delete dir = %v, want ErrNotRegular", err)
		}
	})
}

func TestReadObjectRejectsSymlinkSwapTOCTOU(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("strict no-follow path only on linux/darwin")
	}
	ctx := context.Background()
	s, root := mustNewStore(t)
	inside := testPNG(t, 8, 8)
	if err := writeKeyForTest(t, s, ctx, testAvatarKey, inside, MaxAvatarBytes); err != nil {
		t.Fatalf("seed: %v", err)
	}
	avatarDir := filepath.Join(root, string(KindAvatar))
	target := filepath.Join(avatarDir, filepath.Base(testAvatarKey))
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "secret.png")
	outsideData := append(append([]byte(nil), pngSignature...), []byte("OUTSIDE-SECRET")...)
	if err := os.WriteFile(outsideFile, outsideData, 0o640); err != nil {
		t.Fatal(err)
	}
	insideTmp := filepath.Join(avatarDir, ".swap-inside")
	symlinkTmp := filepath.Join(avatarDir, ".swap-symlink")
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			_ = os.Remove(target)
			if i%2 == 0 {
				_ = os.Remove(symlinkTmp)
				if err := os.Symlink(outsideFile, symlinkTmp); err == nil {
					_ = os.Rename(symlinkTmp, target)
				}
			} else {
				if err := os.WriteFile(insideTmp, inside, 0o640); err == nil {
					_ = os.Rename(insideTmp, target)
				}
			}
		}
	}()
	allow := func(context.Context, Kind, string) error { return nil }
	deadline := time.Now().Add(300 * time.Millisecond)
	reads := 0
	for time.Now().Before(deadline) {
		obj, err := s.ReadObject(ctx, KindAvatar, testAvatarKey, allow)
		if err != nil {
			if errors.Is(err, ErrNotFound) || errors.Is(err, ErrSymlink) || errors.Is(err, ErrUnsafePath) {
				continue
			}
			close(stop)
			wg.Wait()
			t.Fatalf("unexpected read error during symlink swap: %v", err)
		}
		reads++
		if !bytes.Equal(obj.Data, inside) {
			close(stop)
			wg.Wait()
			t.Fatalf("TOCTOU escaped: read symlink target data %q", obj.Data)
		}
	}
	close(stop)
	wg.Wait()
	if reads == 0 {
		t.Fatal("swap test never completed a successful read")
	}
	// 恢复现场后可正常读取。
	_ = os.Remove(target)
	if err := os.WriteFile(target, inside, 0o640); err != nil {
		t.Fatal(err)
	}
	obj, err := s.ReadObject(ctx, KindAvatar, testAvatarKey, allow)
	if err != nil || !bytes.Equal(obj.Data, inside) {
		t.Fatalf("post-swap read: %v", err)
	}
}

func TestDeleteAndClosedStore(t *testing.T) {
	ctx := context.Background()
	s, root := mustNewStore(t)
	if err := writeKeyForTest(t, s, ctx, testAvatarKey, testPNG(t, 8, 8), MaxAvatarBytes); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(testAvatarKey); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if err := s.Delete(testAvatarKey); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second Delete = %v, want ErrNotFound", err)
	}
	if _, err := os.Stat(filepath.Join(root, string(KindAvatar), filepath.Base(testAvatarKey))); !os.IsNotExist(err) {
		t.Fatalf("file still exists: %v", err)
	}
	if err := s.Delete("../avatars/x.png"); !errors.Is(err, ErrUnsafePath) && !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("unsafe Delete = %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if _, err := s.Open(testAvatarKey); !errors.Is(err, ErrClosed) {
		t.Fatalf("Open after Close = %v", err)
	}
	if _, _, err := s.Put(ctx, KindAvatar, "png", bytes.NewReader(testPNG(t, 8, 8)), MaxAvatarBytes); !errors.Is(err, ErrClosed) {
		t.Fatalf("Put after Close = %v", err)
	}
	if err := s.Delete(testAvatarKey); !errors.Is(err, ErrClosed) {
		t.Fatalf("Delete after Close = %v", err)
	}
	if err := s.Probe(ctx); !errors.Is(err, ErrClosed) {
		t.Fatalf("Probe after Close = %v", err)
	}
}

func TestProbeDirAndStoreProbe(t *testing.T) {
	ctx := context.Background()
	s, root := mustNewStore(t)
	business := filepath.Join(root, "business.txt")
	if err := os.WriteFile(business, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if err := ProbeDir(ctx, root); err != nil {
			t.Fatalf("ProbeDir %d: %v", i, err)
		}
		if err := s.Probe(ctx); err != nil {
			t.Fatalf("Store.Probe %d: %v", i, err)
		}
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	allowed := map[string]bool{"business.txt": true}
	for _, kind := range KnownKinds() {
		allowed[string(kind)] = true
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), probeFilePrefix) || strings.HasPrefix(e.Name(), tempObjectPrefix) {
			t.Fatalf("probe/temp file left behind: %q", e.Name())
		}
		if !allowed[e.Name()] {
			t.Fatalf("unexpected entry %q", e.Name())
		}
	}
	got, err := os.ReadFile(business)
	if err != nil || string(got) != "keep" {
		t.Fatalf("business file altered: %q, %v", got, err)
	}
	missing := filepath.Join(root, "missing")
	if err := ProbeDir(ctx, missing); err == nil {
		t.Fatal("probe on missing dir succeeded")
	}
	if err := ProbeDir(ctx, ""); err == nil {
		t.Fatal("probe on empty dir succeeded")
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if err := ProbeDir(cctx, root); !errors.Is(err, context.Canceled) {
		t.Fatalf("probe canceled = %v", err)
	}
}

func TestErrorsDoNotLeakHostPaths(t *testing.T) {
	ctx := context.Background()
	root := filepath.Join(t.TempDir(), "secret-storage-root-marker")
	s, err := New(root)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = s.Close() }()
	var errs []error
	_, err = s.Open(testAvatarKey)
	errs = append(errs, err)
	_, err = s.ReadObject(ctx, KindAvatar, testAvatarKey, func(context.Context, Kind, string) error { return nil })
	errs = append(errs, err)
	_, _, err = s.Put(ctx, KindAvatar, "png", bytes.NewReader(bytes.Repeat([]byte("x"), int(MaxAvatarBytes)+1)), MaxAvatarBytes)
	errs = append(errs, err)
	_, _, err = s.Put(ctx, KindAvatar, "png", io.MultiReader(bytes.NewReader([]byte("x")), errorReader{}), MaxAvatarBytes)
	errs = append(errs, err)
	err = ProbeDir(ctx, filepath.Join(root, "absent", "secret-probe-path"))
	errs = append(errs, err)
	_, err = ValidateImageBytes(ctx, KindAvatar, []byte("not an image"))
	errs = append(errs, err)
	_, err = New("relative/secret-root")
	errs = append(errs, err)
	for _, e := range errs {
		if e == nil {
			t.Fatal("expected error")
		}
		msg := e.Error()
		for _, secret := range []string{root, "secret-storage-root-marker", "secret-probe-path", "/var/", "/tmp/"} {
			if strings.Contains(msg, secret) {
				t.Fatalf("error leaked path marker %q: %q", secret, msg)
			}
		}
	}
}

func writeKeyForTest(t *testing.T, s *Store, ctx context.Context, key string, data []byte, maxBytes int64) error {
	t.Helper()
	_, err := s.writeKey(ctx, key, bytes.NewReader(data), maxBytes)
	return err
}

func mustReadDirNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

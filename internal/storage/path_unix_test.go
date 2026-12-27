//go:build linux || darwin

package storage

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// within 在限定时间内执行 fn，防止 FIFO 回归若缺少 O_NONBLOCK 时测试永久挂起。
// newStoreNoCleanup 构造 Store，但 Close 在后台限时执行，避免回归用例在持锁阻塞时
// 被 t.Cleanup 拖住而无法快速失败。
func newStoreNoCleanup(t *testing.T) (*Store, string) {
	t.Helper()
	root := t.TempDir()
	s, err := New(root)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() {
		done := make(chan struct{})
		go func() {
			_ = s.Close()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Errorf("Store.Close blocked (operation likely stuck holding read lock)")
		}
	})
	return s, root
}

func within(t *testing.T, limit time.Duration, fn func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- fn() }()
	select {
	case err := <-done:
		return err
	case <-time.After(limit):
		t.Fatalf("operation blocked for more than %s (FIFO regression)", limit)
		return nil
	}
}

func TestFIFOAtObjectKeyDoesNotBlockOpenDeleteRead(t *testing.T) {
	ctx := context.Background()
	s, root := newStoreNoCleanup(t)
	fifoPath := filepath.Join(root, string(KindAvatar), filepath.Base(testAvatarKey))
	if err := unix.Mkfifo(fifoPath, 0o640); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	allow := func(context.Context, Kind, string) error { return nil }

	if err := within(t, 2*time.Second, func() error {
		_, err := s.Open(testAvatarKey)
		return err
	}); !errors.Is(err, ErrNotRegular) {
		t.Fatalf("Open FIFO = %v, want ErrNotRegular", err)
	}
	if err := within(t, 2*time.Second, func() error {
		_, err := s.ReadObject(ctx, KindAvatar, testAvatarKey, allow)
		return err
	}); !errors.Is(err, ErrNotRegular) {
		t.Fatalf("ReadObject FIFO = %v, want ErrNotRegular", err)
	}
	if err := within(t, 2*time.Second, func() error {
		_, err := s.OpenObject(ctx, KindAvatar, testAvatarKey, allow)
		return err
	}); !errors.Is(err, ErrNotRegular) {
		t.Fatalf("OpenObject FIFO = %v, want ErrNotRegular", err)
	}
	if err := within(t, 2*time.Second, func() error {
		return s.Delete(testAvatarKey)
	}); !errors.Is(err, ErrNotRegular) {
		t.Fatalf("Delete FIFO = %v, want ErrNotRegular", err)
	}
	// FIFO 本身未被删除。
	info, err := os.Lstat(fifoPath)
	if err != nil || info.Mode()&os.ModeNamedPipe == 0 {
		t.Fatalf("FIFO should remain intact after rejected operations: %v, %v", info, err)
	}
}

func TestFIFODoesNotBlockProbeDirOrReadback(t *testing.T) {
	ctx := context.Background()
	s, root := newStoreNoCleanup(t)
	// 合法对象键路径上的 FIFO 不应影响 /ready 写探测。
	fifoPath := filepath.Join(root, string(KindAvatar), filepath.Base(testAvatarKey))
	if err := unix.Mkfifo(fifoPath, 0o640); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	if err := within(t, 2*time.Second, func() error { return s.Probe(ctx) }); err != nil {
		t.Fatalf("Store.Probe with FIFO present = %v", err)
	}
	if err := within(t, 2*time.Second, func() error { return ProbeDir(ctx, root) }); err != nil {
		t.Fatalf("ProbeDir with FIFO present = %v", err)
	}

	// 直接覆盖 ProbeDir 读回所用的普通文件检查：FIFO 必须立即返回 ErrNotRegular。
	dirFD, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open dir: %v", err)
	}
	defer func() { _ = unix.Close(dirFD) }()
	avatarDirFD, err := unix.Open(filepath.Join(root, string(KindAvatar)),
		unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open avatar dir: %v", err)
	}
	defer func() { _ = unix.Close(avatarDirFD) }()
	if err := within(t, 2*time.Second, func() error {
		_, err := readRegularFileAt(avatarDirFD, filepath.Base(testAvatarKey), 128)
		return err
	}); !errors.Is(err, ErrNotRegular) {
		t.Fatalf("readRegularFileAt FIFO = %v, want ErrNotRegular", err)
	}
}

func TestLinkNoReplaceFallback(t *testing.T) {
	dir := t.TempDir()
	dirFD, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open dir: %v", err)
	}
	defer func() { _ = unix.Close(dirFD) }()
	if err := os.WriteFile(filepath.Join(dir, ".tmp-1"), []byte("payload"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := linkNoReplace(dirFD, ".tmp-1", "final.png"); err != nil {
		t.Fatalf("linkNoReplace: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, ".tmp-1")); !os.IsNotExist(err) {
		t.Fatalf("temp entry not removed after link publish: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "final.png"))
	if err != nil || string(got) != "payload" {
		t.Fatalf("published content = %q, %v", got, err)
	}
	// 目标已存在时返回 ErrAlreadyExists 且不覆盖既有内容。
	if err := os.WriteFile(filepath.Join(dir, ".tmp-2"), []byte("new"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := linkNoReplace(dirFD, ".tmp-2", "final.png"); !errors.Is(err, ErrAlreadyExists) {
		t.Fatalf("duplicate linkNoReplace = %v, want ErrAlreadyExists", err)
	}
	got, err = os.ReadFile(filepath.Join(dir, "final.png"))
	if err != nil || string(got) != "payload" {
		t.Fatalf("existing file overwritten: %q, %v", got, err)
	}
}

//go:build linux || darwin

package storage

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// platformState 持有已打开的 STORAGE_DIR 根目录描述符，所有相对键操作都相对于它。
type platformState struct {
	rootFD int
}

func newPlatformState() platformState { return platformState{rootFD: -1} }

func (s *Store) initPlatform() error {
	fd, err := unix.Open(s.root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return ErrInvalidRoot
	}
	s.plat.rootFD = fd
	for _, kind := range layoutKinds {
		dfd, err := s.openDirFD(string(kind), true)
		if err != nil {
			_ = unix.Close(fd)
			s.plat.rootFD = -1
			return err
		}
		_ = unix.Close(dfd)
	}
	return nil
}

func (s *Store) closePlatform() error {
	if s.plat.rootFD >= 0 {
		err := unix.Close(s.plat.rootFD)
		s.plat.rootFD = -1
		if err != nil {
			return ErrIO
		}
	}
	return nil
}

func isRegularStat(st *unix.Stat_t) bool {
	return uint32(st.Mode)&unix.S_IFMT == unix.S_IFREG
}

func isSymlinkStat(st *unix.Stat_t) bool {
	return uint32(st.Mode)&unix.S_IFMT == unix.S_IFLNK
}

// mapUnixError 将 errno 映射为不含路径的稳定哨兵错误。
func mapUnixError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, unix.ENOENT):
		return ErrNotFound
	case errors.Is(err, unix.EEXIST):
		return ErrAlreadyExists
	case errors.Is(err, unix.ELOOP):
		return ErrSymlink
	case errors.Is(err, unix.EXDEV):
		return ErrUnsafePath
	case errors.Is(err, unix.ENAMETOOLONG):
		return ErrInvalidKey
	case errors.Is(err, unix.EACCES), errors.Is(err, unix.EPERM):
		return fmt.Errorf("%w: permission denied", ErrIO)
	case errors.Is(err, unix.ENOSPC):
		return fmt.Errorf("%w: insufficient space", ErrIO)
	case errors.Is(err, unix.EROFS):
		return fmt.Errorf("%w: read-only storage", ErrIO)
	default:
		return ErrIO
	}
}

// classifyAtError 在 openat/renameat 失败时进一步区分符号链接与非目录/普通文件。
// 仅用于错误分类，安全边界始终是 O_NOFOLLOW/openat2 本身。
func classifyAtError(dirFD int, name string, err error) error {
	if errors.Is(err, unix.ENOTDIR) {
		var st unix.Stat_t
		if ferr := unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); ferr == nil {
			if isSymlinkStat(&st) {
				return ErrSymlink
			}
			return ErrUnsafePath
		}
		return ErrUnsafePath
	}
	return mapUnixError(err)
}

// openDirFD 相对于根目录 fd 打开一级子目录（O_DIRECTORY|O_NOFOLLOW，拒绝符号链接）。
// create=true 时先 mkdirat（0750），仅对新建目录 fchmod 强制权限。
func (s *Store) openDirFD(name string, create bool) (int, error) {
	if !validComponent(name) {
		return -1, ErrInvalidKey
	}
	created := false
	if create {
		err := unix.Mkdirat(s.plat.rootFD, name, dirPerm)
		switch {
		case err == nil:
			created = true
		case errors.Is(err, unix.EEXIST):
		default:
			return -1, mapUnixError(err)
		}
	}
	fd, err := unix.Openat(s.plat.rootFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if created {
			_ = unix.Unlinkat(s.plat.rootFD, name, unix.AT_REMOVEDIR)
		}
		return -1, classifyAtError(s.plat.rootFD, name, err)
	}
	if created {
		if err := unix.Fchmod(fd, dirPerm); err != nil {
			_ = unix.Close(fd)
			_ = unix.Unlinkat(s.plat.rootFD, name, unix.AT_REMOVEDIR)
			return -1, mapUnixError(err)
		}
	}
	return fd, nil
}

func validComponent(name string) bool {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\") {
		return false
	}
	for i := 0; i < len(name); i++ {
		if name[i] < 0x20 || name[i] == 0x7f {
			return false
		}
	}
	return true
}

func (s *Store) openPlatform(key string) (*os.File, error) {
	fd, err := openReadNoFollow(s.plat.rootFD, key)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return nil, mapUnixError(err)
	}
	if !isRegularStat(&st) {
		_ = unix.Close(fd)
		return nil, ErrNotRegular
	}
	f := os.NewFile(uintptr(fd), key)
	if f == nil {
		_ = unix.Close(fd)
		return nil, ErrIO
	}
	return f, nil
}

// openReadStepwise 逐级 openat+O_NOFOLLOW 打开子目录与最终文件（Darwin 主路径与 Linux 回退）。
func openReadStepwise(rootFD int, rel string) (int, error) {
	subdir, name, ok := strings.Cut(rel, "/")
	if !ok || strings.Contains(name, "/") || !validComponent(subdir) || !validComponent(name) {
		return -1, ErrInvalidKey
	}
	dirFD, err := unix.Openat(rootFD, subdir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, classifyAtError(rootFD, subdir, err)
	}
	fd, err := unix.Openat(dirFD, name,
		unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		mapped := classifyAtError(dirFD, name, err)
		_ = unix.Close(dirFD)
		return -1, mapped
	}
	_ = unix.Close(dirFD)
	return fd, nil
}

// openRegularNoFollowAt 以 O_NONBLOCK|O_NOFOLLOW 打开最终文件并立即用 fstat 拒绝 FIFO、
// 设备、目录等非普通文件：即使路径在检查后被替换为 FIFO 也不会阻塞（普通文件忽略
// O_NONBLOCK），因此调用方可以在持有 Store.mu.RLock 或探测锁期间安全调用。
func openRegularNoFollowAt(dirFD int, name string) (int, error) {
	fd, err := unix.Openat(dirFD, name,
		unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, classifyAtError(dirFD, name, err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return -1, mapUnixError(err)
	}
	if !isRegularStat(&st) {
		_ = unix.Close(fd)
		return -1, ErrNotRegular
	}
	return fd, nil
}

// readRegularFileAt 读取一个普通文件（最多 maxBytes）；FIFO/设备等非普通文件立即返回
// ErrNotRegular，不阻塞 ProbeDir 读回路径。
func readRegularFileAt(dirFD int, name string, maxBytes int) ([]byte, error) {
	if maxBytes <= 0 {
		return nil, ErrInvalidArgument
	}
	fd, err := openRegularNoFollowAt(dirFD, name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(fd) }()
	out := make([]byte, 0, minInt(maxBytes, 4096))
	chunk := make([]byte, 4096)
	for {
		nr, rerr := unix.Read(fd, chunk)
		if nr > 0 {
			if len(out)+nr > maxBytes {
				return nil, ErrIO
			}
			out = append(out, chunk[:nr]...)
		}
		if rerr != nil {
			if errors.Is(rerr, unix.EINTR) {
				continue
			}
			return nil, mapUnixError(rerr)
		}
		if nr == 0 {
			return out, nil
		}
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func (s *Store) writePlatform(ctx context.Context, parsed ParsedKey, r io.Reader, maxBytes int64) (int64, error) {
	dirFD, err := s.openDirFD(string(parsed.Kind), true)
	if err != nil {
		return 0, err
	}
	defer func() { _ = unix.Close(dirFD) }()

	tmpName, err := newUniqueName(tempObjectPrefix)
	if err != nil {
		return 0, err
	}
	fd, err := unix.Openat(dirFD, tmpName,
		unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, uint32(filePerm))
	if err != nil {
		return 0, mapUnixError(err)
	}
	closed := false
	removeTemp := true
	defer func() {
		if !closed {
			_ = unix.Close(fd)
		}
		if removeTemp {
			_ = unix.Unlinkat(dirFD, tmpName, 0)
		}
	}()
	if err := unix.Fchmod(fd, uint32(filePerm)); err != nil {
		return 0, mapUnixError(err)
	}
	total, err := writeAllLimited(ctx, fd, r, maxBytes)
	if err != nil {
		return 0, err
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if err := unix.Fsync(fd); err != nil {
		return 0, mapUnixError(err)
	}
	if err := unix.Close(fd); err != nil {
		closed = true
		return 0, mapUnixError(err)
	}
	closed = true
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if err := publishNoReplace(dirFD, tmpName, parsed.Name); err != nil {
		return 0, err
	}
	removeTemp = false // rename 已移除临时名，或 link 回退已在 publish 内清理
	if err := syncDirFD(dirFD); err != nil {
		_ = unix.Unlinkat(dirFD, parsed.Name, 0)
		return 0, err
	}
	return total, nil
}

func writeAllLimited(ctx context.Context, fd int, r io.Reader, maxBytes int64) (int64, error) {
	buf := make([]byte, 32*1024)
	var total int64
	var emptyReads int
	for {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		n, rerr := r.Read(buf)
		if n > 0 {
			emptyReads = 0
			if int64(n) > maxBytes-total {
				return 0, ErrTooLarge
			}
			off := 0
			for off < n {
				nw, werr := unix.Write(fd, buf[off:n])
				if nw > 0 {
					off += nw
				}
				if werr != nil {
					if errors.Is(werr, unix.EINTR) {
						continue
					}
					return 0, mapUnixError(werr)
				}
				if nw == 0 {
					return 0, ErrIO
				}
			}
			total += int64(n)
		} else if rerr == nil {
			emptyReads++
			if emptyReads >= 100 {
				return 0, ErrIO
			}
		}
		if errors.Is(rerr, io.EOF) {
			return total, nil
		}
		if rerr != nil {
			return 0, ErrIO
		}
	}
}

func (s *Store) deletePlatform(parsed ParsedKey) error {
	dirFD, err := s.openDirFD(string(parsed.Kind), false)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(dirFD) }()
	fd, err := openRegularNoFollowAt(dirFD, parsed.Name)
	if err != nil {
		return err
	}
	_ = unix.Close(fd)
	if err := unix.Unlinkat(dirFD, parsed.Name, 0); err != nil {
		return classifyAtError(dirFD, parsed.Name, err)
	}
	return syncDirFD(dirFD)
}

// linkNoReplace 以 linkat+unlinkat 实现原子无覆盖发布，用于 renameat2/renameatx_np 不可用时的回退。
func linkNoReplace(dirFD int, tmpName, name string) error {
	if err := unix.Linkat(dirFD, tmpName, dirFD, name, 0); err != nil {
		if errors.Is(err, unix.EEXIST) {
			return ErrAlreadyExists
		}
		return mapUnixError(err)
	}
	if err := unix.Unlinkat(dirFD, tmpName, 0); err != nil {
		_ = unix.Unlinkat(dirFD, name, 0)
		return mapUnixError(err)
	}
	return nil
}

func syncDirFD(dirFD int) error {
	if err := unix.Fsync(dirFD); err != nil {
		if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOTSUP) {
			return nil
		}
		return mapUnixError(err)
	}
	return nil
}

// ProbeDir 在 dir 下原子写入唯一探测文件、fsync、读回校验并删除；失败清理临时文件。
// 始终保持上下文错误（errors.Is(err, context.Canceled/DeadlineExceeded)），其他错误不含路径。
func ProbeDir(ctx context.Context, dir string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	clean, err := cleanAbsDirPath(dir)
	if err != nil {
		return ErrInvalidRoot
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	dirFD, err := unix.Open(clean, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return mapUnixError(err)
	}
	defer func() { _ = unix.Close(dirFD) }()
	name, err := newUniqueName(probeFilePrefix)
	if err != nil {
		return err
	}
	payload := []byte("containix-ready-probe\n")
	fd, err := unix.Openat(dirFD, name,
		unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, uint32(filePerm))
	if err != nil {
		return mapUnixError(err)
	}
	closed := false
	removed := false
	defer func() {
		if !closed {
			_ = unix.Close(fd)
		}
		if !removed {
			_ = unix.Unlinkat(dirFD, name, 0)
		}
	}()
	if err := ctx.Err(); err != nil {
		return err
	}
	off := 0
	for off < len(payload) {
		nw, werr := unix.Write(fd, payload[off:])
		if nw > 0 {
			off += nw
		}
		if werr != nil {
			if errors.Is(werr, unix.EINTR) {
				continue
			}
			return mapUnixError(werr)
		}
		if nw == 0 {
			return ErrIO
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := unix.Fsync(fd); err != nil {
		return mapUnixError(err)
	}
	if err := unix.Close(fd); err != nil {
		closed = true
		return mapUnixError(err)
	}
	closed = true
	if err := ctx.Err(); err != nil {
		return err
	}
	got, err := readRegularFileAt(dirFD, name, len(payload))
	if err != nil {
		return err
	}
	if string(got) != string(payload) {
		return ErrIO
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := unix.Unlinkat(dirFD, name, 0); err != nil {
		return mapUnixError(err)
	}
	removed = true
	return syncDirFD(dirFD)
}

//go:build linux

package storage

import (
	"errors"

	"golang.org/x/sys/unix"
)

// openReadNoFollow 在 Linux 上优先使用 openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)
// 一次性解析整条相对路径；内核/文件系统不支持时回退到逐级 openat+O_NOFOLLOW。
func openReadNoFollow(rootFD int, rel string) (int, error) {
	how := &unix.OpenHow{
		Flags: uint64(unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW |
			unix.O_NONBLOCK | unix.O_NOCTTY),
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
	}
	for attempt := 0; attempt < 3; attempt++ {
		fd, err := unix.Openat2(rootFD, rel, how)
		if err == nil {
			return fd, nil
		}
		if errors.Is(err, unix.EAGAIN) {
			continue
		}
		if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EINVAL) {
			break
		}
		switch {
		case errors.Is(err, unix.ENOENT):
			return -1, ErrNotFound
		case errors.Is(err, unix.ELOOP):
			return -1, ErrSymlink
		case errors.Is(err, unix.EXDEV):
			return -1, ErrUnsafePath
		case errors.Is(err, unix.ENAMETOOLONG):
			return -1, ErrInvalidKey
		case errors.Is(err, unix.ENOTDIR):
			return -1, ErrUnsafePath
		default:
			return -1, mapUnixError(err)
		}
	}
	return openReadStepwise(rootFD, rel)
}

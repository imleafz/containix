//go:build darwin

package storage

import (
	"errors"

	"golang.org/x/sys/unix"
)

// publishNoReplace 使用 renameatx_np(RENAME_EXCL) 原子发布且不覆盖已存在目标；
// 文件系统不支持时回退到 linkat+unlinkat。
func publishNoReplace(dirFD int, tmpName, name string) error {
	err := unix.RenameatxNp(dirFD, tmpName, dirFD, name, unix.RENAME_EXCL)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, unix.EEXIST):
		return ErrAlreadyExists
	case errors.Is(err, unix.ENOTSUP), errors.Is(err, unix.EINVAL), errors.Is(err, unix.ENOSYS):
		return linkNoReplace(dirFD, tmpName, name)
	default:
		return mapUnixError(err)
	}
}

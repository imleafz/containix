//go:build linux

package storage

import (
	"errors"

	"golang.org/x/sys/unix"
)

// publishNoReplace 使用 renameat2(RENAME_NOREPLACE) 原子发布且不覆盖已存在目标；
// 不支持该标志的文件系统回退到 linkat+unlinkat。
func publishNoReplace(dirFD int, tmpName, name string) error {
	err := unix.Renameat2(dirFD, tmpName, dirFD, name, unix.RENAME_NOREPLACE)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, unix.EEXIST):
		return ErrAlreadyExists
	case errors.Is(err, unix.ENOSYS), errors.Is(err, unix.EINVAL), errors.Is(err, unix.EOPNOTSUPP):
		return linkNoReplace(dirFD, tmpName, name)
	default:
		return mapUnixError(err)
	}
}

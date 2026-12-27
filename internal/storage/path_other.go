//go:build !linux && !darwin

package storage

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
)

// platformState 在非 Linux/macOS 平台没有根目录 fd，使用 os.Root 作为根包含防线，
// 并额外对每一级组件做显式 Lstat 符号链接拒绝（该平台路径对 TOCTOU 的防护弱于
// Linux/macOS 的 openat2/openat+O_NOFOLLOW）。
type platformState struct{}

func newPlatformState() platformState { return platformState{} }

func mapOSError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, fs.ErrNotExist):
		return ErrNotFound
	case errors.Is(err, fs.ErrExist):
		return ErrAlreadyExists
	case errors.Is(err, fs.ErrPermission):
		return fmt.Errorf("%w: permission denied", ErrIO)
	default:
		return ErrIO
	}
}

func (s *Store) initPlatform() error {
	for _, kind := range layoutKinds {
		if err := s.ensureDirFallback(string(kind)); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) closePlatform() error { return nil }

func (s *Store) ensureDirFallback(name string) error {
	info, err := s.lexical.Lstat(name)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return ErrSymlink
		}
		if !info.IsDir() {
			return ErrUnsafePath
		}
		return nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return mapOSError(err)
	}
	if err := s.lexical.Mkdir(name, dirPerm); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return s.ensureDirFallback(name)
		}
		return mapOSError(err)
	}
	return nil
}

func (s *Store) openPlatform(key string) (*os.File, error) {
	subdir, _, _ := strings.Cut(key, "/")
	if err := s.ensureDirFallback(subdir); err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	info, err := s.lexical.Lstat(key)
	if err != nil {
		return nil, mapOSError(err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, ErrSymlink
	}
	if !info.Mode().IsRegular() {
		return nil, ErrNotRegular
	}
	f, err := s.lexical.OpenFile(key, os.O_RDONLY|openReadFlagsFallback, 0)
	if err != nil {
		return nil, mapOSError(err)
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		_ = f.Close()
		return nil, ErrNotRegular
	}
	return f, nil
}

func (s *Store) writePlatform(ctx context.Context, parsed ParsedKey, r io.Reader, maxBytes int64) (int64, error) {
	if err := s.ensureDirFallback(string(parsed.Kind)); err != nil {
		return 0, err
	}
	tmpName, err := newUniqueName(tempObjectPrefix)
	if err != nil {
		return 0, err
	}
	tmpKey := string(parsed.Kind) + "/" + tmpName
	f, err := s.lexical.OpenFile(tmpKey, os.O_WRONLY|os.O_CREATE|os.O_EXCL, filePerm)
	if err != nil {
		return 0, mapOSError(err)
	}
	closed := false
	removeTemp := true
	defer func() {
		if !closed {
			_ = f.Close()
		}
		if removeTemp {
			_ = s.lexical.Remove(tmpKey)
		}
	}()
	if err := f.Chmod(filePerm); err != nil {
		return 0, mapOSError(err)
	}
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
			if _, werr := f.Write(buf[:n]); werr != nil {
				return 0, mapOSError(werr)
			}
			total += int64(n)
		} else if rerr == nil {
			emptyReads++
			if emptyReads >= 100 {
				return 0, ErrIO
			}
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return 0, ErrIO
		}
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if err := f.Sync(); err != nil {
		return 0, mapOSError(err)
	}
	if err := f.Close(); err != nil {
		closed = true
		return 0, mapOSError(err)
	}
	closed = true
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if err := s.lexical.Link(tmpKey, parsed.Key); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return 0, ErrAlreadyExists
		}
		return 0, mapOSError(err)
	}
	if err := s.lexical.Remove(tmpKey); err != nil {
		_ = s.lexical.Remove(parsed.Key)
		return 0, mapOSError(err)
	}
	removeTemp = false
	return total, nil
}

func (s *Store) deletePlatform(parsed ParsedKey) error {
	info, err := s.lexical.Lstat(parsed.Key)
	if err != nil {
		return mapOSError(err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return ErrSymlink
	}
	if !info.Mode().IsRegular() {
		return ErrNotRegular
	}
	if err := s.lexical.Remove(parsed.Key); err != nil {
		return mapOSError(err)
	}
	return nil
}

// ProbeDir 在非 Linux/macOS 平台使用 os.CreateTemp 实现同样的写/fsync/读回/删除探测。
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
	f, err := os.CreateTemp(clean, probeFilePrefix+"*")
	if err != nil {
		return mapOSError(err)
	}
	name := f.Name()
	closed := false
	removed := false
	defer func() {
		if !closed {
			_ = f.Close()
		}
		if !removed {
			_ = os.Remove(name)
		}
	}()
	payload := []byte("containix-ready-probe\n")
	if _, err := f.Write(payload); err != nil {
		return mapOSError(err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return mapOSError(err)
	}
	if err := f.Close(); err != nil {
		closed = true
		return mapOSError(err)
	}
	closed = true
	if err := ctx.Err(); err != nil {
		return err
	}
	rf, err := os.OpenFile(name, os.O_RDONLY|openReadFlagsFallback, 0)
	if err != nil {
		return mapOSError(err)
	}
	st, err := rf.Stat()
	if err != nil {
		_ = rf.Close()
		return mapOSError(err)
	}
	if !st.Mode().IsRegular() {
		_ = rf.Close()
		return ErrNotRegular
	}
	got, err := io.ReadAll(io.LimitReader(rf, int64(len(payload))+1))
	_ = rf.Close()
	if err != nil {
		return mapOSError(err)
	}
	if string(got) != string(payload) {
		return ErrIO
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := os.Remove(name); err != nil {
		return mapOSError(err)
	}
	removed = true
	return nil
}

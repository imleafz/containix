package storage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/imleafz/containix/internal/core"
)

const (
	dirPerm          = 0o750
	filePerm         = 0o640
	tempObjectPrefix = ".containix-tmp-"
	probeFilePrefix  = ".containix-ready-"
	// MaxObjectReadBytes 是 ReadObject 对非图片对象的统一读取上限（64 MiB）；
	// 图片类别使用各自更严格的上传上限。
	MaxObjectReadBytes int64 = 64 << 20
)

// Authorizer 是受控读取的业务鉴权回调；返回非 nil 即按 ErrAccessDenied 拒绝。
type Authorizer func(ctx context.Context, kind Kind, key string) error

// Object 是受控读取返回的对象内容与元数据（强 ETag、服务端确定的内容类型）。
type Object struct {
	Key         string
	Kind        Kind
	Name        string
	Access      AccessClass
	ContentType string
	Size        int64
	ETag        string
	Data        []byte
}

// ObjectStream 是 OpenObject 返回的受控流式读取句柄（实现 io.ReadSeekCloser）。
// 调用方必须在使用完毕后关闭；元数据与 ReadObject 一致（无 ETag，流式读取不预读全文）。
type ObjectStream struct {
	Key         string
	Kind        Kind
	Name        string
	Access      AccessClass
	ContentType string
	Size        int64
	ModTime     time.Time
	file        *os.File
}

// Read 实现 io.Reader。
func (o *ObjectStream) Read(p []byte) (int, error) {
	if o == nil || o.file == nil {
		return 0, ErrClosed
	}
	return o.file.Read(p)
}

// Seek 实现 io.Seeker。
func (o *ObjectStream) Seek(offset int64, whence int) (int64, error) {
	if o == nil || o.file == nil {
		return 0, ErrClosed
	}
	return o.file.Seek(offset, whence)
}

// Close 实现 io.Closer；重复调用返回底层 *os.File 的关闭结果。
func (o *ObjectStream) Close() error {
	if o == nil || o.file == nil {
		return nil
	}
	return o.file.Close()
}

// Store 是 STORAGE_DIR 上的并发安全文件存储句柄。
// 根目录 fd/句柄由 New 打开，Close 之后所有操作返回 ErrClosed。
type Store struct {
	root    string
	mu      sync.RWMutex
	closed  bool
	lexical *os.Root // 额外的根包含/词法防线（不单独依赖）
	plat    platformState
}

// New 创建并打开 STORAGE_DIR，校验根目录、创建固定子目录布局并拒绝子目录符号链接。
// 根目录缺失时以 0750 创建；错误不包含宿主路径。
func New(root string) (*Store, error) {
	clean, err := cleanAbsDirPath(root)
	if err != nil {
		return nil, ErrInvalidRoot
	}
	if err := os.MkdirAll(clean, dirPerm); err != nil {
		return nil, ErrInvalidRoot
	}
	info, err := os.Stat(clean)
	if err != nil || !info.IsDir() {
		return nil, ErrInvalidRoot
	}
	lexical, err := os.OpenRoot(clean)
	if err != nil {
		return nil, ErrInvalidRoot
	}
	s := &Store{root: clean, lexical: lexical, plat: newPlatformState()}
	if err := s.initPlatform(); err != nil {
		_ = lexical.Close()
		return nil, err
	}
	return s, nil
}

// Close 释放根目录句柄；重复调用幂等。
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	var first error
	if err := s.closePlatform(); err != nil {
		first = err
	}
	if s.lexical != nil {
		if err := s.lexical.Close(); err != nil && first == nil {
			first = ErrIO
		}
		s.lexical = nil
	}
	return first
}

// Probe 对 Store 的 STORAGE_DIR 执行写/fsync/读回/删除探测。
func (s *Store) Probe(ctx context.Context) error {
	if err := s.rlock(); err != nil {
		return err
	}
	defer s.mu.RUnlock()
	return ProbeDir(ctx, s.root)
}

// Put 以服务端生成的对象键原子写入一个对象，返回对象键与写入字节数。
// maxBytes 必须为正；读取超过上限返回 ErrTooLarge；目标键已存在返回 ErrAlreadyExists
// 且绝不覆盖；上下文取消返回 ctx.Err()；其他失败返回不含路径的哨兵错误。
func (s *Store) Put(ctx context.Context, kind Kind, ext string, r io.Reader, maxBytes int64) (string, int64, error) {
	if maxBytes <= 0 || r == nil {
		return "", 0, ErrInvalidArgument
	}
	key, err := GenerateObjectKey(kind, ext)
	if err != nil {
		return "", 0, err
	}
	n, err := s.writeKey(ctx, key, r, maxBytes)
	if err != nil {
		return "", 0, err
	}
	return key, n, nil
}

// writeKey 写入指定的合法对象键（供测试与受控内部路径使用，不覆盖已有对象）。
func (s *Store) writeKey(ctx context.Context, key string, r io.Reader, maxBytes int64) (int64, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if maxBytes <= 0 || r == nil {
		return 0, ErrInvalidArgument
	}
	parsed, err := ParseObjectKey(key)
	if err != nil {
		return 0, err
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if err := s.rlock(); err != nil {
		return 0, err
	}
	defer s.mu.RUnlock()
	if err := s.lexicalCheckForWrite(parsed.Key); err != nil {
		return 0, err
	}
	return s.writePlatform(ctx, parsed, r, maxBytes)
}

// Open 返回经严格校验且消除符号链接 TOCTOU 的只读文件句柄（调用方负责关闭）。
//
// 该低层接口不执行任何鉴权，仅供已完成鉴权的内部调用或受控服务层使用；
// 面向头像/品牌素材等用户可触达读取必须使用 ReadObject 或 OpenObject（按类别
// 要求业务鉴权回调），不得直接用 Open 绕过鉴权。
func (s *Store) Open(key string) (*os.File, error) {
	if err := s.rlock(); err != nil {
		return nil, err
	}
	defer s.mu.RUnlock()
	parsed, err := ParseObjectKey(key)
	if err != nil {
		return nil, err
	}
	return s.openSecureFile(parsed)
}

// ReadObject 是供头像与公开品牌素材使用的受控读取接口。
//
//   - key 必须属于 kind 的固定子目录与允许扩展名；
//   - AccessPublic（branding/login-background）允许 authorize 为 nil；
//   - AccessAuthenticated/AccessAuthorized 必须提供非 nil 且返回 nil 的 authorize，
//     否则返回 ErrAccessDenied（调用方/路由仍须完成实际认证与授权）；
//   - 返回内容、Content-Type（由服务端扩展名决定）、大小与强 ETag（内容 SHA-256）；
//   - 缺失对象返回 ErrNotFound，符号链接/非普通文件/篡改内容返回对应哨兵错误，不泄露路径。
func (s *Store) ReadObject(ctx context.Context, kind Kind, key string, authorize Authorizer) (*Object, error) {
	parsed, err := authorizeObjectRead(ctx, kind, key, authorize)
	if err != nil {
		return nil, err
	}
	if err := s.rlock(); err != nil {
		return nil, err
	}
	defer s.mu.RUnlock()
	f, err := s.openSecureFile(parsed)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := ReadBounded(ctx, f, maxReadBytes(kind))
	if err != nil {
		return nil, err
	}
	if isImageKind(kind) && !imageMatchesExtension(data, parsed.Extension) {
		return nil, ErrInvalidImage
	}
	sum := sha256.Sum256(data)
	return &Object{
		Key:         parsed.Key,
		Kind:        parsed.Kind,
		Name:        parsed.Name,
		Access:      kind.Access(),
		ContentType: contentTypeForExtension(parsed.Extension),
		Size:        int64(len(data)),
		ETag:        `"` + hex.EncodeToString(sum[:]) + `"`,
		Data:        data,
	}, nil
}

// OpenObject 是带业务鉴权回调的受控流式读取接口（供大对象/下载使用）：
// 校验规则与 ReadObject 完全一致（对象键/类别匹配 + 公开/已认证/资源授权回调 +
// 符号链接/非普通文件拒绝），返回实现 io.ReadSeekCloser 的 ObjectStream，调用方
// 负责 Close。流式读取不预读全量内容，因此不计算 ETag；需要强 ETag 的图片素材
// 请使用 ReadObject。
func (s *Store) OpenObject(ctx context.Context, kind Kind, key string, authorize Authorizer) (*ObjectStream, error) {
	parsed, err := authorizeObjectRead(ctx, kind, key, authorize)
	if err != nil {
		return nil, err
	}
	if err := s.rlock(); err != nil {
		return nil, err
	}
	defer s.mu.RUnlock()
	f, err := s.openSecureFile(parsed)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, ErrIO
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, ErrNotRegular
	}
	return &ObjectStream{
		Key:         parsed.Key,
		Kind:        parsed.Kind,
		Name:        parsed.Name,
		Access:      kind.Access(),
		ContentType: contentTypeForExtension(parsed.Extension),
		Size:        info.Size(),
		ModTime:     info.ModTime(),
		file:        f,
	}, nil
}

// authorizeObjectRead 统一校验对象键/类别与访问类别鉴权回调，并检查上下文。
func authorizeObjectRead(ctx context.Context, kind Kind, key string, authorize Authorizer) (ParsedKey, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return ParsedKey{}, err
	}
	parsed, err := ParseObjectKey(key)
	if err != nil {
		return ParsedKey{}, err
	}
	if parsed.Kind != kind {
		return ParsedKey{}, ErrInvalidKey
	}
	if kind.Access() != AccessPublic || authorize != nil {
		if authorize == nil {
			return ParsedKey{}, ErrAccessDenied
		}
		if err := authorize(ctx, kind, key); err != nil {
			return ParsedKey{}, ErrAccessDenied
		}
	}
	if err := ctx.Err(); err != nil {
		return ParsedKey{}, err
	}
	return parsed, nil
}

// Delete 删除一个合法对象键对应的普通文件；失败清理孤儿文件或旧素材替换时使用。
// 目标不存在返回 ErrNotFound；符号链接/目录返回 ErrSymlink/ErrNotRegular。
func (s *Store) Delete(key string) error {
	parsed, err := ParseObjectKey(key)
	if err != nil {
		return err
	}
	if err := s.rlock(); err != nil {
		return err
	}
	defer s.mu.RUnlock()
	return s.deletePlatform(parsed)
}

func (s *Store) rlock() error {
	s.mu.RLock()
	if s.closed {
		s.mu.RUnlock()
		return ErrClosed
	}
	return nil
}

// openSecureFile 在已持有读锁时调用：先经 os.Root 做额外词法/包含检查，
// 再交由平台安全打开实现（Linux openat2 / 逐级 openat+O_NOFOLLOW）。
func (s *Store) openSecureFile(parsed ParsedKey) (*os.File, error) {
	if s.lexical != nil {
		info, err := s.lexical.Lstat(parsed.Key)
		if err == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return nil, ErrSymlink
			}
			if !info.Mode().IsRegular() {
				return nil, ErrNotRegular
			}
		}
	}
	return s.openPlatform(parsed.Key)
}

func (s *Store) lexicalCheckForWrite(key string) error {
	if s.lexical == nil {
		return nil
	}
	info, err := s.lexical.Lstat(key)
	if err != nil {
		return nil // 不存在或含越界符号链接：由平台逐级 no-follow 打开决定
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return ErrSymlink
	}
	if !info.Mode().IsRegular() {
		return ErrUnsafePath
	}
	return nil
}

func cleanAbsDirPath(raw string) (string, error) {
	if raw == "" || len(raw) > 4096 {
		return "", ErrInvalidRoot
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] == 0x7f {
			return "", ErrInvalidRoot
		}
	}
	if !filepath.IsAbs(raw) {
		return "", ErrInvalidRoot
	}
	return filepath.Clean(raw), nil
}

func newUniqueName(prefix string) (string, error) {
	id, err := core.NewUUIDv7()
	if err != nil {
		return "", ErrIO
	}
	return prefix + id.String(), nil
}

func isImageKind(kind Kind) bool {
	return kind == KindAvatar || kind == KindBranding || kind == KindLoginBackground
}

func maxReadBytes(kind Kind) int64 {
	switch kind {
	case KindAvatar:
		return MaxAvatarBytes
	case KindBranding:
		return MaxLogoBytes
	case KindLoginBackground:
		return MaxLoginBackgroundBytes
	default:
		return MaxObjectReadBytes
	}
}

// ReadBounded 在 maxBytes 上限内读取 r，并在读取循环中响应上下文取消。
// 超过上限返回 ErrTooLarge；r 读取失败返回 ErrIO；maxBytes <= 0 返回 ErrInvalidArgument。
func ReadBounded(ctx context.Context, r io.Reader, maxBytes int64) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if r == nil || maxBytes <= 0 {
		return nil, ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	buf := make([]byte, 0, 32*1024)
	chunk := make([]byte, 32*1024)
	var emptyReads int
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		n, err := r.Read(chunk)
		if n > 0 {
			emptyReads = 0
			if int64(n) > maxBytes-int64(len(buf)) {
				return nil, ErrTooLarge
			}
			buf = append(buf, chunk[:n]...)
		} else if err == nil {
			emptyReads++
			if emptyReads >= 100 {
				return nil, ErrIO
			}
		}
		if errors.Is(err, io.EOF) {
			return buf, nil
		}
		if err != nil {
			return nil, ErrIO
		}
	}
}

// CheckDeclaredSize 校验声明的 Content-Length 是否超过端点上限；-1（未知）视为合法，
// 小于 -1 的非法长度返回 ErrInvalidArgument，超过上限返回 ErrTooLarge。
func CheckDeclaredSize(contentLength, maxBytes int64) error {
	if maxBytes <= 0 {
		return ErrInvalidArgument
	}
	if contentLength < -1 {
		return fmt.Errorf("%w: content length must be -1 or non-negative", ErrInvalidArgument)
	}
	if contentLength > maxBytes {
		return ErrTooLarge
	}
	return nil
}

package core

import (
	"errors"
	"fmt"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	// MaxRelativePathBytes 是单个相对路径允许的最大 UTF-8 字节数。
	MaxRelativePathBytes = 4096
)

var (
	// ErrUnsafePath 表示路径包含遍历、绝对路径、控制字符或其它不允许的成分。
	ErrUnsafePath = errors.New("core: unsafe path")
	// ErrPathNotContained 表示路径不在允许的根目录内（含前缀混淆与符号链接越界）。
	ErrPathNotContained = errors.New("core: path not contained in root")

	storageKeyPattern = regexp.MustCompile(`^([a-z0-9_-]+)/([0-9a-f-]{36})\.([a-z0-9]+)$`)
)

// CleanRelativePath 严格校验并规范化相对于受控根目录的 POSIX 路径。
//
// 拒绝：空路径、绝对路径、反斜杠、NUL/ASCII 控制字符、'.'/'..' 段、
// 空段（含连续斜杠与尾随斜杠）以及超过 MaxRelativePathBytes 的路径。
// 该函数只做词法校验；符号链接与 TOCTOU 必须由调用方在 OS 层使用
// openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS) 或逐级 openat+O_NOFOLLOW 处理。
func CleanRelativePath(input string) (string, error) {
	if input == "" || len(input) > MaxRelativePathBytes {
		return "", fmt.Errorf("%w: empty or oversized path", ErrUnsafePath)
	}
	if strings.HasPrefix(input, "/") || strings.Contains(input, `\`) {
		return "", fmt.Errorf("%w: absolute path or backslash", ErrUnsafePath)
	}
	for i := 0; i < len(input); i++ {
		c := input[i]
		if c == 0 || c < 0x20 || c == 0x7f {
			return "", fmt.Errorf("%w: NUL or control character", ErrUnsafePath)
		}
	}
	for _, seg := range strings.Split(input, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("%w: forbidden path segment", ErrUnsafePath)
		}
	}
	cleaned := path.Clean(input)
	if cleaned != input || path.IsAbs(cleaned) {
		return "", fmt.Errorf("%w: non-canonical path", ErrUnsafePath)
	}
	return cleaned, nil
}

// ValidateRootPath 校验管理员配置的允许根目录（节点本地绝对路径）。
func ValidateRootPath(root string) error {
	if root == "" || len(root) > MaxRelativePathBytes {
		return fmt.Errorf("%w: empty or oversized root", ErrUnsafePath)
	}
	if !filepath.IsAbs(root) {
		return fmt.Errorf("%w: root must be absolute", ErrUnsafePath)
	}
	for i := 0; i < len(root); i++ {
		c := root[i]
		if c == 0 || c < 0x20 || c == 0x7f || c == '\\' {
			return fmt.Errorf("%w: root contains forbidden character", ErrUnsafePath)
		}
	}
	if filepath.Clean(root) != root {
		return fmt.Errorf("%w: root is not canonical", ErrUnsafePath)
	}
	return nil
}

// ContainedInRoot 以词法方式判断 candidate 是否位于 root 内。
// 使用完整路径分隔符边界比较，避免 /root 与 /root2 之类前缀混淆；
// 不解析符号链接，不得单独作为安全边界。
func ContainedInRoot(root, candidate string) bool {
	if root == "" || candidate == "" {
		return false
	}
	cleanRoot := filepath.Clean(root)
	cleanCandidate := filepath.Clean(candidate)
	if cleanCandidate == cleanRoot {
		return true
	}
	prefix := cleanRoot
	if !strings.HasSuffix(prefix, string(filepath.Separator)) {
		prefix += string(filepath.Separator)
	}
	return strings.HasPrefix(cleanCandidate, prefix)
}

// ResolveWithinRoot 校验相对路径并安全拼接到根目录，返回绝对路径。
// 拒绝任何逃逸、前缀混淆或非规范根目录；符号链接与 TOCTOU 由调用方 OS 层保证。
func ResolveWithinRoot(root, rel string) (string, error) {
	if err := ValidateRootPath(root); err != nil {
		return "", err
	}
	cleanRel, err := CleanRelativePath(rel)
	if err != nil {
		return "", err
	}
	full := filepath.Join(root, filepath.FromSlash(cleanRel))
	if !ContainedInRoot(root, full) {
		return "", fmt.Errorf("%w: %q escapes %q", ErrPathNotContained, cleanRel, root)
	}
	return full, nil
}

// ValidateReturnTo 校验登录跳转与 OIDC/SAML return_to：
// URL 解码一次后必须是单前导 '/' 的同源相对路径，拒绝 '//host'、'/\'、
// 反斜杠、控制字符与绝对 URI（安全基线 §2.3）。
func ValidateReturnTo(raw string) (string, error) {
	decoded, err := url.QueryUnescape(raw)
	if err != nil {
		return "", fmt.Errorf("%w: invalid return_to encoding", ErrUnsafePath)
	}
	if !strings.HasPrefix(decoded, "/") || strings.HasPrefix(decoded, "//") ||
		strings.HasPrefix(decoded, "/\\") || strings.Contains(decoded, `\`) {
		return "", fmt.Errorf("%w: unsafe return_to", ErrUnsafePath)
	}
	for i := 0; i < len(decoded); i++ {
		c := decoded[i]
		if c == 0 || c < 0x20 || c == 0x7f {
			return "", fmt.Errorf("%w: control character in return_to", ErrUnsafePath)
		}
	}
	return decoded, nil
}

// LoginRedirectPath 构造带安全 return_to 参数的登录跳转路径。
// 校验失败时回退到 "/"（不泄露用户输入）。
func LoginRedirectPath(returnTo string) string {
	safe, err := ValidateReturnTo(returnTo)
	if err != nil || safe == "" {
		safe = "/"
	}
	return "/login?return_to=" + url.QueryEscape(safe)
}

// ValidateStorageObjectKey 校验共享存储对象键：
// "<顶层目录>/<36 字符 UUIDv7>.<服务端选定扩展名>"。
// allowedExts 为空时仅允许 png/jpg（安全基线头像/品牌素材白名单）。
func ValidateStorageObjectKey(key string, allowedExts ...string) error {
	if len(allowedExts) == 0 {
		allowedExts = []string{"png", "jpg"}
	}
	cleaned, err := CleanRelativePath(key)
	if err != nil {
		return err
	}
	m := storageKeyPattern.FindStringSubmatch(cleaned)
	if m == nil {
		return fmt.Errorf("%w: invalid storage object key pattern", ErrUnsafePath)
	}
	if strings.Count(cleaned, "/") != 1 {
		return fmt.Errorf("%w: storage object key must have exactly one slash", ErrUnsafePath)
	}
	for _, ext := range allowedExts {
		if m[3] == ext {
			return nil
		}
	}
	return fmt.Errorf("%w: disallowed storage object extension %q", ErrUnsafePath, m[3])
}

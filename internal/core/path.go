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
	// MaxReturnToBytes 是 ValidateReturnTo/ValidateEncodedReturnTo 接受的最大字节数；
	// 超限与无法在有限预算内完成解码的输入一律 fail-closed 拒绝（调用方回退 "/"）。
	MaxReturnToBytes = 4096
)

const (
	// maxReturnToDecodeRounds 限定百分号解码的最大轮数；超过后仍存在可解码
	// %xx 序列即拒绝，阻断深层嵌套编码绕过与 O(n^2) CPU/分配放大 DoS。
	maxReturnToDecodeRounds = 8
	// maxReturnToDecodeWork 限定所有解码轮次累计扫描的字节数上限。
	maxReturnToDecodeWork = MaxReturnToBytes * (maxReturnToDecodeRounds + 1)
)

var (
	// ErrUnsafePath 表示路径包含遍历、绝对路径、控制字符或其它不允许的成分。
	ErrUnsafePath = errors.New("core: unsafe path")
	// ErrPathNotContained 表示路径不在允许的根目录内（含前缀混淆与符号链接越界）。
	ErrPathNotContained = errors.New("core: path not contained in root")

	storageKeyPattern = regexp.MustCompile(`^([a-z0-9_-]+)/([0-9a-f-]{36})\.([a-z0-9]+)$`)
)

// hasForbiddenPathChars 拒绝 NUL、ASCII 控制字符与反斜杠。
func hasForbiddenPathChars(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == 0 || c < 0x20 || c == 0x7f || c == '\\' {
			return true
		}
	}
	return false
}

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
	if strings.HasPrefix(input, "/") || hasForbiddenPathChars(input) {
		return "", fmt.Errorf("%w: absolute path, backslash or control character", ErrUnsafePath)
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
	if hasForbiddenPathChars(root) {
		return fmt.Errorf("%w: root contains forbidden character", ErrUnsafePath)
	}
	if filepath.Clean(root) != root {
		return fmt.Errorf("%w: root is not canonical", ErrUnsafePath)
	}
	return nil
}

// ContainedInRoot 以词法方式判断 candidate 是否位于 root 内。
// 内部先校验 root 为规范绝对路径、candidate 为规范路径且均无 NUL/控制字符/反斜杠，
// 再使用完整路径分隔符边界比较，避免 /root 与 /root2 之类前缀混淆及非规范路径绕过；
// 不解析符号链接，不得单独作为安全边界。
func ContainedInRoot(root, candidate string) bool {
	if root == "" || candidate == "" ||
		ValidateRootPath(root) != nil ||
		hasForbiddenPathChars(candidate) ||
		filepath.Clean(candidate) != candidate {
		return false
	}
	if candidate == root {
		return true
	}
	prefix := root
	if !strings.HasSuffix(prefix, string(filepath.Separator)) {
		prefix += string(filepath.Separator)
	}
	return strings.HasPrefix(candidate, prefix)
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

// ValidateReturnTo 校验登录跳转与 OIDC/SAML return_to（安全基线 §2.3）。
//
// 入参契约：只接受**已解码一次**的值（如 url.Values.Get / r.FormValue 的结果），
// 不做任何再次解码，字面 '+' 保持不变；若持有仍在百分号编码中的原始值，
// 先调用 ValidateEncodedReturnTo，不得混用两者。
// 要求单前导 '/' 的同源相对路径，拒绝 '//host'、'/\'、反斜杠、控制字符、绝对 URI，
// 以及会二次解码出分隔符/控制字符的 '%xx' 序列（如 %2F/%5C/%00）。
// 输入超过 MaxReturnToBytes，或百分号解码超过有限轮数/总工作量预算仍未稳定时，
// fail-closed 返回错误，防止嵌套编码造成 CPU/分配放大。
func ValidateReturnTo(decoded string) (string, error) {
	if len(decoded) > MaxReturnToBytes {
		return "", fmt.Errorf("%w: oversized return_to", ErrUnsafePath)
	}
	if decoded == "" || !strings.HasPrefix(decoded, "/") || strings.HasPrefix(decoded, "//") ||
		strings.HasPrefix(decoded, "/\\") || strings.Contains(decoded, `\`) {
		return "", fmt.Errorf("%w: unsafe return_to", ErrUnsafePath)
	}
	if hasForbiddenPathChars(decoded) {
		return "", fmt.Errorf("%w: control character in return_to", ErrUnsafePath)
	}
	if hasUnsafePercentEscape(decoded) {
		return "", fmt.Errorf("%w: encoded control character or delimiter in return_to", ErrUnsafePath)
	}
	return decoded, nil
}

func hexNibble(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

// hasUnsafePercentEscape 逐轮检查 %xx 序列（大小写不敏感）：
// 拒绝解码字节 <0x20、0x7f、'/' 与 '\'，并在有限轮数/工作量预算内解码有效
// %xx 以阻断 %2509 / %252F / 多层 %2525252F 等编码绕过；任一预算耗尽或仍可
// 继续解码时 fail-closed 返回 true（拒绝）。字面 '+' 与不合法百分号字面量
// 保持不变（不因局部非法 % 跳过其余有效序列的检查）。
func hasUnsafePercentEscape(input string) bool {
	cur := input
	work := 0
	for round := 0; ; round++ {
		if len(cur) > MaxReturnToBytes || work > maxReturnToDecodeWork-len(cur) {
			return true
		}
		work += len(cur)
		hasValidEscape := false
		for i := 0; i+2 < len(cur); i++ {
			if cur[i] != '%' {
				continue
			}
			hi, ok1 := hexNibble(cur[i+1])
			lo, ok2 := hexNibble(cur[i+2])
			if !ok1 || !ok2 {
				continue
			}
			hasValidEscape = true
			b := hi<<4 | lo
			if b < 0x20 || b == 0x7f || b == '/' || b == '\\' {
				return true
			}
		}
		if !hasValidEscape {
			return false
		}
		if round >= maxReturnToDecodeRounds {
			return true
		}
		next, changed := decodePercentOnce(cur)
		if !changed {
			return false
		}
		cur = next
	}
}

// decodePercentOnce 将所有合法 %xx 解码一次并保留不合法百分号字面量。
func decodePercentOnce(s string) (string, bool) {
	if !strings.Contains(s, "%") {
		return s, false
	}
	var b strings.Builder
	b.Grow(len(s))
	changed := false
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			hi, ok1 := hexNibble(s[i+1])
			lo, ok2 := hexNibble(s[i+2])
			if ok1 && ok2 {
				b.WriteByte(hi<<4 | lo)
				i += 2
				changed = true
				continue
			}
		}
		b.WriteByte(s[i])
	}
	if !changed {
		return s, false
	}
	return b.String(), true
}

// ValidateEncodedReturnTo 校验仍为百分号编码的 return_to：
// 先用 url.PathUnescape 解码一次（不把字面 '+' 改写为空格），再交给 ValidateReturnTo。
// 原始编码值与解码结果均受 MaxReturnToBytes 限制。
func ValidateEncodedReturnTo(encoded string) (string, error) {
	if len(encoded) > MaxReturnToBytes {
		return "", fmt.Errorf("%w: oversized encoded return_to", ErrUnsafePath)
	}
	decoded, err := url.PathUnescape(encoded)
	if err != nil {
		return "", fmt.Errorf("%w: invalid return_to encoding", ErrUnsafePath)
	}
	return ValidateReturnTo(decoded)
}

// LoginRedirectPath 构造带安全 return_to 参数的登录跳转路径。
// 入参为已解码一次的路径（同 ValidateReturnTo）；校验失败回退到 "/" 不泄露用户输入。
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

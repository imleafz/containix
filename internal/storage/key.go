package storage

import (
	"strings"

	"github.com/imleafz/containix/internal/core"
)

// Kind 是 STORAGE_DIR 下的固定一级子目录（对象类别）。
type Kind string

const (
	KindAvatar          Kind = "avatars"
	KindBranding        Kind = "branding"
	KindLoginBackground Kind = "login-background"
	KindAuditExport     Kind = "audit-exports"
)

// layoutKinds 是启动时创建并固定的子目录布局；新增类别必须同步扩展名白名单与测试。
var layoutKinds = []Kind{
	KindAvatar,
	KindBranding,
	KindLoginBackground,
	KindAuditExport,
}

var kindExtensions = map[Kind][]string{
	KindAvatar:          {"png", "jpg"},
	KindBranding:        {"png", "jpg"},
	KindLoginBackground: {"png", "jpg"},
	KindAuditExport:     {"csv", "json", "ndjson"},
}

// AccessClass 描述读取对象所需的鉴权级别（由路由/service 层执行实际鉴权）。
type AccessClass string

const (
	// AccessPublic 可匿名读取（公开品牌素材与登录背景）。
	AccessPublic AccessClass = "public"
	// AccessAuthenticated 需要已认证会话（头像）。
	AccessAuthenticated AccessClass = "authenticated"
	// AccessAuthorized 需要资源级业务授权（审计导出等）。
	AccessAuthorized AccessClass = "authorized"
)

// ParsedKey 是严格校验后的对象键分解结果。
type ParsedKey struct {
	Kind      Kind
	Key       string
	Name      string // UUIDv7.扩展名（单层安全文件名，用于 /files/.../{name} 路由匹配）
	Extension string // 小写扩展名，不含点
}

// KnownKinds 返回固定子目录布局的副本。
func KnownKinds() []Kind {
	out := make([]Kind, len(layoutKinds))
	copy(out, layoutKinds)
	return out
}

// Valid 报告是否为已知类别。
func (k Kind) Valid() bool {
	_, ok := kindExtensions[k]
	return ok
}

// Extensions 返回该类别允许的扩展名副本（小写，不含点）。
func (k Kind) Extensions() []string {
	exts, ok := kindExtensions[k]
	if !ok {
		return nil
	}
	out := make([]string, len(exts))
	copy(out, exts)
	return out
}

// Access 返回该类别的读取访问级别。
func (k Kind) Access() AccessClass {
	switch k {
	case KindBranding, KindLoginBackground:
		return AccessPublic
	case KindAvatar:
		return AccessAuthenticated
	default:
		return AccessAuthorized
	}
}

func allowedExtension(kind Kind, ext string) bool {
	for _, e := range kindExtensions[kind] {
		if e == ext {
			return true
		}
	}
	return false
}

// GenerateObjectKey 生成服务端相对对象键：<kind>/<UUIDv7>.<ext>。
// 扩展名必须属于该类别白名单且为小写；随机源失败返回 ErrIO。
func GenerateObjectKey(kind Kind, ext string) (string, error) {
	if !kind.Valid() || !allowedExtension(kind, ext) {
		return "", ErrInvalidKey
	}
	id, err := core.NewUUIDv7()
	if err != nil {
		return "", ErrIO
	}
	return string(kind) + "/" + id.String() + "." + ext, nil
}

// ParseObjectKey 严格校验对象键并返回分解结果。
//
// 拒绝空/超长键、绝对路径、反斜杠、NUL/ASCII 控制字符、. / .. / 空段、额外层级、
// 未知子目录、不符合 UUIDv7 版本/变体的主体、大写字符及类别不允许的扩展名。
func ParseObjectKey(key string) (ParsedKey, error) {
	if key == "" || len(key) > 256 {
		return ParsedKey{}, ErrInvalidKey
	}
	cleaned, err := core.CleanRelativePath(key)
	if err != nil {
		return ParsedKey{}, ErrUnsafePath
	}
	subdir, name, ok := strings.Cut(cleaned, "/")
	if !ok || strings.Contains(name, "/") {
		return ParsedKey{}, ErrInvalidKey
	}
	kind := Kind(subdir)
	if !kind.Valid() {
		return ParsedKey{}, ErrInvalidKey
	}
	if err := ValidateObjectName(kind, name); err != nil {
		return ParsedKey{}, err
	}
	_, ext, ok := strings.Cut(name, ".")
	if !ok || strings.Contains(ext, ".") {
		return ParsedKey{}, ErrInvalidKey
	}
	return ParsedKey{
		Kind:      kind,
		Key:       cleaned,
		Name:      name,
		Extension: ext,
	}, nil
}

// ValidateObjectKey 校验对象键并返回其类别。
func ValidateObjectKey(key string) (Kind, error) {
	parsed, err := ParseObjectKey(key)
	if err != nil {
		return "", err
	}
	return parsed.Kind, nil
}

// ValidateObjectName 校验 URL 路由中的单层对象名（<UUIDv7>.<ext>），不拼接任何路径。
// 调用方仍应按数据库引用查找对象键，不得直接用用户输入构造文件路径。
func ValidateObjectName(kind Kind, name string) error {
	if !kind.Valid() || name == "" || len(name) > 64 {
		return ErrInvalidKey
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c == '/' || c == '\\' || c < 0x20 || c == 0x7f {
			return ErrUnsafePath
		}
	}
	uuidPart, ext, ok := strings.Cut(name, ".")
	if !ok || strings.Contains(ext, ".") || !allowedExtension(kind, ext) {
		return ErrInvalidKey
	}
	if len(ext) == 0 {
		return ErrInvalidKey
	}
	if _, err := core.ParseUUIDv7(uuidPart); err != nil {
		return ErrInvalidKey
	}
	return nil
}

func contentTypeForExtension(ext string) string {
	switch ext {
	case "png":
		return "image/png"
	case "jpg":
		return "image/jpeg"
	case "csv":
		return "text/csv; charset=utf-8"
	case "json":
		return "application/json"
	case "ndjson":
		return "application/x-ndjson"
	default:
		return "application/octet-stream"
	}
}

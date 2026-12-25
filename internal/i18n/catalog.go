// Package i18n 提供服务端渲染用的双语文案目录、locale 解析与缺键回退。
// v0.1.0 仅支持 en 与 zh-CN；URL 不带 locale 前缀（Web UI 工程规范 §8）。
package i18n

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"regexp"
	"strings"
	"sync"
)

const (
	// DefaultLocale 是最终回退语言。
	DefaultLocale = "en"
	// CookieName 是服务端写入的 locale Cookie 名称（Secure; HttpOnly; SameSite=Lax）。
	CookieName = "__Host-containix_locale"
)

var (
	//go:embed locales/*.json
	files embed.FS

	supportedLocales = []string{"en", "zh-CN"}

	keyPattern         = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$`)
	placeholderNamePat = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)
	placeholderPattern = regexp.MustCompile(`\{([a-zA-Z0-9_]+)\}`)
)

// ErrCatalog 表示文案目录文件非法（JSON、重复键、空值、非法键或占位符）。
var ErrCatalog = errors.New("i18n: invalid catalog")

// Catalog 是单个 locale 的扁平文案表；所有值均为纯文本（自动转义由 templ 完成）。
type Catalog map[string]string

var (
	catalogsOnce sync.Once
	catalogs     map[string]Catalog
	warningsOnce sync.Map
)

// SupportedLocales 返回固定支持的语言列表（副本）。
func SupportedLocales() []string {
	return append([]string(nil), supportedLocales...)
}

// NormalizeLocale 按 BCP 47 大小写规范化输入并报告是否受支持。
func NormalizeLocale(input string) (string, bool) {
	input = strings.TrimSpace(input)
	if input == "" {
		return "", false
	}
	lower := strings.ToLower(input)
	// §8.1：zh* 匹配 zh-CN，en* 匹配 en。
	switch {
	case strings.HasPrefix(lower, "zh"):
		return "zh-CN", true
	case strings.HasPrefix(lower, "en"):
		return "en", true
	default:
		return "", false
	}
}

// ParseAcceptLanguage 按 q 权重从 Accept-Language 中选择支持的语言；
// 忽略 q=0、非法条目；zh* 匹配 zh-CN、en* 匹配 en；无匹配返回 ("", false)。
func ParseAcceptLanguage(header string) (string, bool) {
	type candidate struct {
		tag string
		q   float64
		idx int
	}
	var items []candidate
	for idx, part := range strings.Split(header, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		segs := strings.Split(part, ";")
		tag := strings.TrimSpace(segs[0])
		q := 1.0
		for _, param := range segs[1:] {
			param = strings.TrimSpace(param)
			if strings.HasPrefix(strings.ToLower(param), "q=") {
				var err error
				_, err = fmt.Sscanf(strings.TrimPrefix(strings.ToLower(param), "q="), "%f", &q)
				if err != nil || q < 0 || q > 1 {
					q = 0
				}
			}
		}
		if q == 0 || tag == "" || tag == "*" {
			continue
		}
		items = append(items, candidate{tag: tag, q: q, idx: idx})
	}
	// 稳定排序：q 降序，原序升序。
	for i := 1; i < len(items); i++ {
		for j := i; j > 0 && items[j].q > items[j-1].q; j-- {
			items[j], items[j-1] = items[j-1], items[j]
		}
	}
	for _, item := range items {
		if loc, ok := NormalizeLocale(item.tag); ok {
			return loc, true
		}
	}
	return "", false
}

// ParseCatalog 严格解析单个 locale 的 JSON 目录：拒绝重复键、非字符串值、
// 空/空白值、非法键名与非法占位符。
func ParseCatalog(data []byte) (Catalog, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCatalog, err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, fmt.Errorf("%w: root must be an object", ErrCatalog)
	}
	out := make(Catalog)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrCatalog, err)
		}
		key, ok := keyTok.(string)
		if !ok || !keyPattern.MatchString(key) {
			return nil, fmt.Errorf("%w: invalid key %q", ErrCatalog, key)
		}
		if _, dup := out[key]; dup {
			return nil, fmt.Errorf("%w: duplicate key %q", ErrCatalog, key)
		}
		var value string
		if err := dec.Decode(&value); err != nil {
			return nil, fmt.Errorf("%w: key %q must be a string: %v", ErrCatalog, key, err)
		}
		if strings.TrimSpace(value) == "" {
			return nil, fmt.Errorf("%w: empty value for key %q", ErrCatalog, key)
		}
		if strings.Count(value, "{") != strings.Count(value, "}") {
			return nil, fmt.Errorf("%w: unbalanced braces in %q", ErrCatalog, key)
		}
		for _, m := range placeholderPattern.FindAllStringSubmatch(value, -1) {
			if !placeholderNamePat.MatchString(m[1]) {
				return nil, fmt.Errorf("%w: invalid placeholder {%s} in %q", ErrCatalog, m[1], key)
			}
		}
		// 拒绝非占位符形态的花括号（如 {a-b}、{}、{ x }）。
		withoutPlaceholders := placeholderPattern.ReplaceAllString(value, "")
		if strings.ContainsAny(withoutPlaceholders, "{}") {
			return nil, fmt.Errorf("%w: malformed placeholder in %q", ErrCatalog, key)
		}
		out[key] = value
	}
	if _, err := dec.Token(); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: %v", ErrCatalog, err)
	}
	// 拒绝尾部多余内容。
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("%w: trailing content", ErrCatalog)
	}
	return out, nil
}

// EmbeddedCatalogs 加载并缓存所有内嵌文案目录（仅只读使用）。
func EmbeddedCatalogs() (map[string]Catalog, error) {
	var loadErr error
	catalogsOnce.Do(func() {
		catalogs = make(map[string]Catalog, len(supportedLocales))
		for _, locale := range supportedLocales {
			data, err := files.ReadFile("locales/" + locale + ".json")
			if err != nil {
				loadErr = fmt.Errorf("%w: read %s: %v", ErrCatalog, locale, err)
				return
			}
			cat, err := ParseCatalog(data)
			if err != nil {
				loadErr = fmt.Errorf("%w: %s", err, locale)
				return
			}
			catalogs[locale] = cat
		}
	})
	if loadErr != nil {
		return nil, loadErr
	}
	copied := make(map[string]Catalog, len(catalogs))
	for k, v := range catalogs {
		inner := make(Catalog, len(v))
		for key, val := range v {
			inner[key] = val
		}
		copied[k] = inner
	}
	return copied, nil
}

// Vars 是 {name} 占位符的纯文本替换表。
type Vars map[string]string

// lookup 实现 locale → defaultLocale → en → false 的回退链。
func lookup(cats map[string]Catalog, locale, defaultLocale, key string) (string, bool) {
	for _, candidate := range []string{locale, defaultLocale, DefaultLocale} {
		if candidate == "" {
			continue
		}
		if value, ok := cats[candidate][key]; ok {
			return value, true
		}
	}
	return "", false
}

// TFor 按 locale → en → key 的顺序查找文案并替换占位符（纯函数，不读 context）。
// 仍缺键时返回 key 本身（不 panic、不拼接用户数据）；上报由 T 完成。
func TFor(locale, key string, vars ...Vars) string {
	return TForWithDefault(locale, "", key, vars...)
}

// TForWithDefault 按 locale → defaultLocale → en → key 回退（纯函数）。
func TForWithDefault(locale, defaultLocale, key string, vars ...Vars) string {
	cats, err := EmbeddedCatalogs()
	if err != nil {
		return key
	}
	value, ok := lookup(cats, locale, defaultLocale, key)
	if !ok {
		return key
	}
	return substitute(value, vars...)
}

func substitute(value string, vars ...Vars) string {
	if len(vars) == 0 || len(vars[0]) == 0 {
		return value
	}
	for name, v := range vars[0] {
		if isPlaceholderName(name) {
			value = strings.ReplaceAll(value, "{"+name+"}", v)
		}
	}
	return value
}

func isPlaceholderName(name string) bool {
	if name == "" {
		return false
	}
	for i, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == '_' || (i > 0 && r >= '0' && r <= '9') {
			continue
		}
		return false
	}
	return true
}

// T 从 context 读取 locale、默认 locale 与缺键报告器后返回本地化文案。
func T(ctx context.Context, key string, vars ...Vars) string {
	locale, defaultLocale := localeFromContext(ctx)
	cats, err := EmbeddedCatalogs()
	if err != nil {
		return key
	}
	if _, ok := lookup(cats, locale, defaultLocale, key); !ok {
		reportMissing(ctx, locale, key)
		return key
	}
	if !hasKey(cats, locale, key) {
		reportMissing(ctx, locale, key)
	}
	return TForWithDefault(locale, defaultLocale, key, vars...)
}

func hasKey(cats map[string]Catalog, locale, key string) bool {
	_, ok := cats[locale][key]
	return ok
}

type (
	localeKey        struct{}
	defaultLocaleKey struct{}
	missingReportKey struct{}
)

// WithLocale 将已规范化的 locale 放入 context（组件渲染前由 handler/layout 调用）。
func WithLocale(ctx context.Context, locale string) context.Context {
	if norm, ok := NormalizeLocale(locale); ok {
		locale = norm
	} else {
		locale = DefaultLocale
	}
	return context.WithValue(ctx, localeKey{}, locale)
}

// WithDefaultLocale 配置回退链中的 default_locale（来自 /settings/public）。
func WithDefaultLocale(ctx context.Context, locale string) context.Context {
	if norm, ok := NormalizeLocale(locale); ok {
		return context.WithValue(ctx, defaultLocaleKey{}, norm)
	}
	return ctx
}

// MissingReporter 接收缺键事件；用于测试与发布前检查。
type MissingReporter func(locale, key string)

// WithMissingReporter 注入缺键报告器。
func WithMissingReporter(ctx context.Context, fn MissingReporter) context.Context {
	return context.WithValue(ctx, missingReportKey{}, fn)
}

// LocaleFromContext 返回 context 中的 locale（缺失时返回 DefaultLocale）。
func LocaleFromContext(ctx context.Context) string {
	locale, _ := localeFromContext(ctx)
	return locale
}

func localeFromContext(ctx context.Context) (locale, def string) {
	if ctx != nil {
		locale, _ = ctx.Value(localeKey{}).(string)
		def, _ = ctx.Value(defaultLocaleKey{}).(string)
	}
	if locale == "" {
		locale = DefaultLocale
	}
	return locale, def
}

func reportMissing(ctx context.Context, locale, key string) {
	if ctx != nil {
		if fn, ok := ctx.Value(missingReportKey{}).(MissingReporter); ok && fn != nil {
			fn(locale, key)
			return
		}
	}
	cacheKey := locale + "\x00" + key
	if _, loaded := warningsOnce.LoadOrStore(cacheKey, struct{}{}); loaded {
		return
	}
	slog.Warn("i18n missing catalog key", "event", "i18n.missing_key", "locale", locale, "key", key)
}

// ValidateEmbeddedCatalogs 校验所有内嵌目录键集合、占位符与非空值一致（供测试调用）。
func ValidateEmbeddedCatalogs() error {
	cats, err := EmbeddedCatalogs()
	if err != nil {
		return err
	}
	base, ok := cats[DefaultLocale]
	if !ok {
		return fmt.Errorf("%w: missing baseline catalog %s", ErrCatalog, DefaultLocale)
	}
	for locale, cat := range cats {
		if len(cat) != len(base) {
			return fmt.Errorf("%w: %s key count %d != baseline %d", ErrCatalog, locale, len(cat), len(base))
		}
		for key, enVal := range base {
			val, ok := cat[key]
			if !ok {
				return fmt.Errorf("%w: %s missing key %q", ErrCatalog, locale, key)
			}
			enPlaceholders := sortedPlaceholders(enVal)
			gotPlaceholders := sortedPlaceholders(val)
			if strings.Join(enPlaceholders, ",") != strings.Join(gotPlaceholders, ",") {
				return fmt.Errorf("%w: %s key %q placeholders mismatch", ErrCatalog, locale, key)
			}
		}
	}
	return nil
}

func sortedPlaceholders(value string) []string {
	seen := map[string]bool{}
	for _, m := range placeholderPattern.FindAllStringSubmatch(value, -1) {
		seen[m[1]] = true
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	// 单元素或少量占位符按字典序稳定比较。
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

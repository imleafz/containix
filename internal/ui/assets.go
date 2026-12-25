package ui

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"
)

// Assets 是页面引用的本地静态资源集合（由服务端原子加载的 manifest 构造）。
// 模板只通过该结构获取带内容哈希的同源 URL，禁止硬编码旧固定入口路径或外链。
type Assets struct {
	JS           string
	CSS          string
	JSIntegrity  string
	CSSIntegrity string
	// Islands 映射封闭清单中的岛名到按需分块 URL。
	Islands map[string]string
	// Files 以公开 URL 为键索引 manifest 中的全部静态文件（仅 JS/CSS）。
	Files map[string]Asset
}

// Asset 是单个内容哈希静态资源的清单条目。
type Asset struct {
	File      string
	URL       string
	SHA256    string
	Integrity string
}

// Manifest 是 internal/ui/static/generated/manifest.json 的严格结构（version=1）。
// 除 entry/islands/files 外保留清单规范要求的 app.js/app.css 哈希 URL 顶层键。
type Manifest struct {
	Version int                       `json:"version"`
	AppJS   string                    `json:"app.js"`
	AppCSS  string                    `json:"app.css"`
	Entry   ManifestEntry             `json:"entry"`
	Islands map[string]string         `json:"islands"`
	Files   map[string]ManifestDigest `json:"files"`
}

// ManifestEntry 是入口 JS/CSS 的文件名（相对 generated/）。
type ManifestEntry struct {
	JS  string `json:"js"`
	CSS string `json:"css"`
}

// ManifestDigest 是文件内容的 SHA-256 十六进制与 SRI 摘要。
type ManifestDigest struct {
	SHA256    string `json:"sha256"`
	Integrity string `json:"integrity"`
}

const (
	// ManifestPath 是嵌入 static/ 下的清单路径。
	ManifestPath = "static/generated/manifest.json"
	// GeneratedDir 是内容哈希资源的公开 URL 前缀。
	GeneratedDir = "/static/generated/"
	// BrandingFilePrefix 是白标品牌素材的同源前缀（由 layout 校验使用）。
	BrandingFilePrefix = "/files/branding/"
	// GeneratedManifestURL 是清单的公开路径（不应作为静态资源暴露）。
	GeneratedManifestURL = "/static/generated/manifest.json"
	// NoticesFile 是随嵌入产物保留的第三方许可声明文件名。
	NoticesFile = "THIRD_PARTY_NOTICES.txt"

	manifestVersion   = 1
	generatedDirName  = "generated"
	maxManifestBytes  = 1 << 20
	maxNoticesBytes   = 4 << 20
	maxAssetFileBytes = 64 << 20
	maxJSONNesting    = 64
)

var (
	generatedFilePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*-[A-Za-z0-9]{8,64}\.(js|css)$`)
	sha256HexPattern     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	integrityPattern     = regexp.MustCompile(`^sha256-[A-Za-z0-9+/]{43}=$`)
	// closedIslandNames 是封闭清单（与 web/scripts/build-assets.mjs、运行时静态映射一致）。
	// 新增/移除岛必须先更新规格/ADR 与此处，并同步构建脚本与测试夹具。
	closedIslandNames = []string{"chart", "upload", "yaml-editor"}
)

func isClosedIslandName(name string) bool {
	for _, candidate := range closedIslandNames {
		if name == candidate {
			return true
		}
	}
	return false
}

// DefaultAssets 严格加载嵌入二进制的静态资源清单；缺失/损坏/额外文件均失败（fail-closed）。
func DefaultAssets() (Assets, error) {
	sub, err := fs.Sub(Static, "static")
	if err != nil {
		return Assets{}, fmt.Errorf("ui: embedded static root: %w", err)
	}
	assets, err := LoadAssets(sub)
	if err != nil {
		return Assets{}, fmt.Errorf("ui: embedded assets unavailable: %w", err)
	}
	return assets, nil
}

// ManifestAssets 是 DefaultAssets 的显式命名别名。
func ManifestAssets() (Assets, error) { return DefaultAssets() }

// LoadAssets 从根为 static/ 的 fsys 中读取 generated/manifest.json，严格校验：
// 清单字节上限与重复 JSON 键、未知字段、版本、required app.js/app.css/entry、
// 封闭岛集合、sha256/integrity 重算、普通文件（拒绝符号链接/目录/设备）、生成目录
// 仅包含 manifest/notices/已列文件，且必需非空 THIRD_PARTY_NOTICES.txt。
func LoadAssets(fsys fs.FS) (Assets, error) {
	if fsys == nil {
		return Assets{}, errors.New("nil filesystem")
	}
	entries, err := fs.ReadDir(fsys, generatedDirName)
	if err != nil {
		return Assets{}, fmt.Errorf("read generated dir: %w", err)
	}
	entryNames := make(map[string]bool, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if name != path.Base(name) || name == "" || strings.ContainsAny(name, "/\\") {
			return Assets{}, fmt.Errorf("unsafe entry name in generated assets: %q", name)
		}
		if !entry.Type().IsRegular() {
			return Assets{}, fmt.Errorf("non-regular file in generated assets (symlink/dir/device rejected): %q", name)
		}
		if entryNames[name] {
			return Assets{}, fmt.Errorf("duplicate generated entry: %q", name)
		}
		entryNames[name] = true
	}
	if !entryNames["manifest.json"] {
		return Assets{}, errors.New("missing asset manifest")
	}
	manifestBytes, err := readRegularFileBounded(fsys, path.Join(generatedDirName, "manifest.json"), maxManifestBytes)
	if err != nil {
		return Assets{}, fmt.Errorf("invalid asset manifest: %w", err)
	}
	if err := detectDuplicateJSONKeys(manifestBytes); err != nil {
		return Assets{}, fmt.Errorf("invalid asset manifest: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(manifestBytes))
	dec.DisallowUnknownFields()
	var manifest Manifest
	if err := dec.Decode(&manifest); err != nil {
		return Assets{}, fmt.Errorf("invalid asset manifest: %w", err)
	}
	if err := ensureJSONEOF(dec); err != nil {
		return Assets{}, err
	}
	if manifest.Version != manifestVersion {
		return Assets{}, fmt.Errorf("unsupported manifest version %d", manifest.Version)
	}
	if !generatedFilePattern.MatchString(manifest.Entry.JS) || !strings.HasSuffix(manifest.Entry.JS, ".js") {
		return Assets{}, fmt.Errorf("invalid entry js %q", manifest.Entry.JS)
	}
	if !generatedFilePattern.MatchString(manifest.Entry.CSS) || !strings.HasSuffix(manifest.Entry.CSS, ".css") {
		return Assets{}, fmt.Errorf("invalid entry css %q", manifest.Entry.CSS)
	}
	if manifest.AppJS != GeneratedDir+manifest.Entry.JS {
		return Assets{}, fmt.Errorf("missing or mismatched app.js manifest URL %q", manifest.AppJS)
	}
	if manifest.AppCSS != GeneratedDir+manifest.Entry.CSS {
		return Assets{}, fmt.Errorf("missing or mismatched app.css manifest URL %q", manifest.AppCSS)
	}
	if len(manifest.Files) == 0 {
		return Assets{}, errors.New("manifest has no files")
	}
	if len(manifest.Islands) != len(closedIslandNames) {
		return Assets{}, fmt.Errorf("manifest islands must be exactly the closed list %v, got %v", closedIslandNames, sortedKeys(manifest.Islands))
	}
	for _, name := range closedIslandNames {
		file, ok := manifest.Islands[name]
		if !ok {
			return Assets{}, fmt.Errorf("manifest islands missing %q", name)
		}
		if !generatedFilePattern.MatchString(file) || !strings.HasSuffix(file, ".js") {
			return Assets{}, fmt.Errorf("invalid island chunk %q for %s", file, name)
		}
		if _, ok := manifest.Files[file]; !ok {
			return Assets{}, fmt.Errorf("island %s references unlisted file %q", name, file)
		}
	}
	for name := range manifest.Islands {
		if !isClosedIslandName(name) {
			return Assets{}, fmt.Errorf("island %q not in closed list %v", name, closedIslandNames)
		}
	}
	for file, digest := range manifest.Files {
		if !generatedFilePattern.MatchString(file) {
			return Assets{}, fmt.Errorf("invalid asset file name %q", file)
		}
		if strings.HasSuffix(file, ".map") {
			return Assets{}, fmt.Errorf("source maps are forbidden: %q", file)
		}
		if !sha256HexPattern.MatchString(digest.SHA256) {
			return Assets{}, fmt.Errorf("invalid sha256 for %q", file)
		}
		if !integrityPattern.MatchString(digest.Integrity) {
			return Assets{}, fmt.Errorf("invalid integrity for %q", file)
		}
		rawHash, err := hex.DecodeString(digest.SHA256)
		if err != nil || len(rawHash) != sha256.Size {
			return Assets{}, fmt.Errorf("invalid sha256 hex for %q", file)
		}
		wantIntegrity := "sha256-" + base64.StdEncoding.EncodeToString(rawHash)
		if digest.Integrity != wantIntegrity {
			return Assets{}, fmt.Errorf("integrity mismatch for %q", file)
		}
		data, err := readRegularFileBounded(fsys, path.Join(generatedDirName, file), maxAssetFileBytes)
		if err != nil {
			return Assets{}, fmt.Errorf("missing asset file %q: %w", file, err)
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != digest.SHA256 {
			return Assets{}, fmt.Errorf("sha256 mismatch for %q", file)
		}
	}
	for _, required := range []string{manifest.Entry.JS, manifest.Entry.CSS} {
		if _, ok := manifest.Files[required]; !ok {
			return Assets{}, fmt.Errorf("entry %q not listed in files", required)
		}
	}
	// 生成目录只允许清单、许可声明与被清单列出的文件（防止陈旧文件/.map/源码进入嵌入物）。
	allowed := map[string]bool{"manifest.json": true, NoticesFile: true}
	for file := range manifest.Files {
		allowed[file] = true
	}
	for name := range entryNames {
		if !allowed[name] {
			return Assets{}, fmt.Errorf("unexpected file in generated assets: %q", name)
		}
	}
	if !entryNames[NoticesFile] {
		return Assets{}, errors.New("missing third-party notices in generated assets")
	}
	notices, err := readRegularFileBounded(fsys, path.Join(generatedDirName, NoticesFile), maxNoticesBytes)
	if err != nil {
		return Assets{}, fmt.Errorf("missing third-party notices in generated assets: %w", err)
	}
	if len(bytes.TrimSpace(notices)) == 0 {
		return Assets{}, errors.New("empty third-party notices in generated assets")
	}

	assets := Assets{
		JS:           GeneratedDir + manifest.Entry.JS,
		CSS:          GeneratedDir + manifest.Entry.CSS,
		JSIntegrity:  manifest.Files[manifest.Entry.JS].Integrity,
		CSSIntegrity: manifest.Files[manifest.Entry.CSS].Integrity,
		Islands:      make(map[string]string, len(manifest.Islands)),
		Files:        make(map[string]Asset, len(manifest.Files)),
	}
	names := make([]string, 0, len(manifest.Files))
	for file := range manifest.Files {
		names = append(names, file)
	}
	sort.Strings(names)
	for _, file := range names {
		digest := manifest.Files[file]
		url := GeneratedDir + file
		assets.Files[url] = Asset{File: file, URL: url, SHA256: digest.SHA256, Integrity: digest.Integrity}
	}
	for name, file := range manifest.Islands {
		assets.Islands[name] = GeneratedDir + file
	}
	if err := assets.Validate(); err != nil {
		return Assets{}, err
	}
	return assets, nil
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func readRegularFileBounded(fsys fs.FS, name string, limit int64) ([]byte, error) {
	file, err := fsys.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("non-regular file: %q", name)
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("file exceeds size limit: %q", name)
	}
	return data, nil
}

// detectDuplicateJSONKeys 在解码前用 json.Decoder token 遍历，拒绝任意对象中的重复键
// （encoding/json 默认静默覆盖重复键）与过深嵌套。
func detectDuplicateJSONKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := scanJSONValue(dec, 0); err != nil {
		return err
	}
	if tok, err := dec.Token(); err == nil {
		return fmt.Errorf("unexpected trailing token %v", tok)
	} else if !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

func scanJSONValue(dec *json.Decoder, depth int) error {
	if depth > maxJSONNesting {
		return errors.New("json nesting too deep")
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := keyTok.(string)
			if !ok {
				return errors.New("object key is not a string")
			}
			if seen[key] {
				return fmt.Errorf("duplicate json key %q", key)
			}
			seen[key] = true
			if err := scanJSONValue(dec, depth+1); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil {
			return err
		}
		if d, ok := end.(json.Delim); !ok || d != '}' {
			return errors.New("malformed object")
		}
		return nil
	case '[':
		for dec.More() {
			if err := scanJSONValue(dec, depth+1); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil {
			return err
		}
		if d, ok := end.(json.Delim); !ok || d != ']' {
			return errors.New("malformed array")
		}
		return nil
	default:
		return fmt.Errorf("unexpected delimiter %q", delim)
	}
}

func ensureJSONEOF(dec *json.Decoder) error {
	var extra any
	if err := dec.Decode(&extra); err == nil {
		return errors.New("invalid asset manifest: trailing data")
	} else if !errors.Is(err, io.EOF) {
		return fmt.Errorf("invalid asset manifest: %w", err)
	}
	return nil
}

// IslandURL 返回岛的按需分块 URL；未登记时返回空字符串（调用方须 fail-closed）。
func (a Assets) IslandURL(name string) string {
	if a.Islands == nil {
		return ""
	}
	return a.Islands[name]
}

// Island 返回岛对应的清单资产（含 sha256/integrity）。
func (a Assets) Island(name string) (Asset, bool) {
	url := a.IslandURL(name)
	if url == "" || a.Files == nil {
		return Asset{}, false
	}
	asset, ok := a.Files[url]
	return asset, ok
}

// Validate 校验入口/分块 URL 为同源、带内容哈希的 /static/generated/ 路径；拒绝旧固定名与 CDN。
func (a Assets) Validate() error {
	if a.JS == "" || a.CSS == "" {
		return errors.New("ui: empty asset URL")
	}
	if err := validateGeneratedURL(a.JS, ".js"); err != nil {
		return fmt.Errorf("ui: invalid js asset: %w", err)
	}
	if err := validateGeneratedURL(a.CSS, ".css"); err != nil {
		return fmt.Errorf("ui: invalid css asset: %w", err)
	}
	if a.JSIntegrity != "" && !integrityPattern.MatchString(a.JSIntegrity) {
		return errors.New("ui: invalid js integrity")
	}
	if a.CSSIntegrity != "" && !integrityPattern.MatchString(a.CSSIntegrity) {
		return errors.New("ui: invalid css integrity")
	}
	if len(a.Islands) != len(closedIslandNames) {
		return fmt.Errorf("ui: islands must be exactly the closed list %v, got %v", closedIslandNames, sortedKeys(a.Islands))
	}
	for _, required := range closedIslandNames {
		if _, ok := a.Islands[required]; !ok {
			return fmt.Errorf("ui: missing island %q", required)
		}
	}
	for name, url := range a.Islands {
		if !isClosedIslandName(name) {
			return fmt.Errorf("ui: island %q not in closed list %v", name, closedIslandNames)
		}
		if err := validateGeneratedURL(url, ".js"); err != nil {
			return fmt.Errorf("ui: invalid island %q: %w", name, err)
		}
	}
	if len(a.Files) > 0 {
		if _, ok := a.Files[a.JS]; !ok {
			return fmt.Errorf("ui: js asset %q missing from manifest files", a.JS)
		}
		if _, ok := a.Files[a.CSS]; !ok {
			return fmt.Errorf("ui: css asset %q missing from manifest files", a.CSS)
		}
		for url, asset := range a.Files {
			if err := validateGeneratedURL(url, path.Ext(url)); err != nil {
				return fmt.Errorf("ui: invalid manifest file URL: %w", err)
			}
			if asset.URL != url || asset.File != path.Base(url) {
				return fmt.Errorf("ui: inconsistent manifest asset entry %q", url)
			}
			if !sha256HexPattern.MatchString(asset.SHA256) || !integrityPattern.MatchString(asset.Integrity) {
				return fmt.Errorf("ui: invalid digest for %q", url)
			}
		}
		for name, url := range a.Islands {
			if _, ok := a.Files[url]; !ok {
				return fmt.Errorf("ui: island %q url %q missing from manifest files", name, url)
			}
		}
		if a.JSIntegrity != "" && a.Files[a.JS].Integrity != a.JSIntegrity {
			return errors.New("ui: js integrity mismatch")
		}
		if a.CSSIntegrity != "" && a.Files[a.CSS].Integrity != a.CSSIntegrity {
			return errors.New("ui: css integrity mismatch")
		}
	}
	return nil
}

func validateGeneratedURL(url, wantExt string) error {
	if !strings.HasPrefix(url, GeneratedDir) {
		return fmt.Errorf("not under %s: %q", GeneratedDir, url)
	}
	name := strings.TrimPrefix(url, GeneratedDir)
	if name == "" || strings.ContainsAny(name, "/\\?#%") || strings.Contains(name, "..") {
		return fmt.Errorf("unsafe asset path: %q", url)
	}
	if !generatedFilePattern.MatchString(name) {
		return fmt.Errorf("asset name is not content-hashed: %q", url)
	}
	if wantExt != "" && !strings.HasSuffix(name, wantExt) {
		return fmt.Errorf("unexpected extension for %q", url)
	}
	return nil
}

// AssetURL 读取嵌入清单并返回指定入口/岛的带哈希 URL（供非模板调用方使用）。
// key 支持 "app.js"、"app.css" 与 "island:<name>"。
func AssetURL(key string) (string, error) {
	assets, err := DefaultAssets()
	if err != nil {
		return "", err
	}
	switch key {
	case "app.js":
		return assets.JS, nil
	case "app.css":
		return assets.CSS, nil
	default:
		if name, ok := strings.CutPrefix(key, "island:"); ok {
			if url := assets.IslandURL(name); url != "" {
				return url, nil
			}
		}
		return "", fmt.Errorf("ui: unknown asset %q", key)
	}
}

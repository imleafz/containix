package ui

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
)

func digestFixture(data []byte) ManifestDigest {
	sum := sha256.Sum256(data)
	return ManifestDigest{
		SHA256:    hex.EncodeToString(sum[:]),
		Integrity: "sha256-" + base64.StdEncoding.EncodeToString(sum[:]),
	}
}

func validManifestFixture(t *testing.T) (fstest.MapFS, Manifest) {
	t.Helper()
	fsys, manifest, _ := validManifestFixtureData()
	return fsys, manifest
}

func validManifestFixtureData() (fstest.MapFS, Manifest, []byte) {
	js := []byte("console.log('ok');\n")
	css := []byte(".cx-island{}\n")
	chart := []byte("export const chart = true;\n")
	yaml := []byte("export const yaml = true;\n")
	upload := []byte("export const upload = true;\n")
	manifest := Manifest{
		Version: 1,
		AppJS:   "/static/generated/app-0123456789ab.js",
		AppCSS:  "/static/generated/app-abcdef012345.css",
		Entry:   ManifestEntry{JS: "app-0123456789ab.js", CSS: "app-abcdef012345.css"},
		Islands: map[string]string{
			"chart":       "chart-0123456789ab.js",
			"yaml-editor": "yaml-editor-abcdef012345.js",
			"upload":      "upload-0123456789cd.js",
		},
		Files: map[string]ManifestDigest{
			"app-0123456789ab.js":         digestFixture(js),
			"app-abcdef012345.css":        digestFixture(css),
			"chart-0123456789ab.js":       digestFixture(chart),
			"yaml-editor-abcdef012345.js": digestFixture(yaml),
			"upload-0123456789cd.js":      digestFixture(upload),
		},
	}
	data, err := json.Marshal(manifest)
	if err != nil {
		panic(err)
	}
	fsys := fstest.MapFS{
		"generated/manifest.json":               {Data: data},
		"generated/THIRD_PARTY_NOTICES.txt":     {Data: []byte("MIT License\n")},
		"generated/app-0123456789ab.js":         {Data: js},
		"generated/app-abcdef012345.css":        {Data: css},
		"generated/chart-0123456789ab.js":       {Data: chart},
		"generated/yaml-editor-abcdef012345.js": {Data: yaml},
		"generated/upload-0123456789cd.js":      {Data: upload},
	}
	return fsys, manifest, data
}

func manifestRawMap(t *testing.T, manifest Manifest) map[string]any {
	t.Helper()
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	return raw
}

func cloneMapFS(base fstest.MapFS) fstest.MapFS {
	out := fstest.MapFS{}
	for k, v := range base {
		out[k] = &fstest.MapFile{Data: append([]byte(nil), v.Data...), Mode: v.Mode, ModTime: v.ModTime, Sys: v.Sys}
	}
	return out
}

func TestLoadAssetsValid(t *testing.T) {
	fsys, _ := validManifestFixture(t)
	assets, err := LoadAssets(fsys)
	if err != nil {
		t.Fatalf("LoadAssets: %v", err)
	}
	if assets.JS != "/static/generated/app-0123456789ab.js" || assets.CSS != "/static/generated/app-abcdef012345.css" {
		t.Fatalf("entry URLs wrong: %+v", assets)
	}
	if got := assets.IslandURL("chart"); got != "/static/generated/chart-0123456789ab.js" {
		t.Fatalf("island url = %q", got)
	}
	for _, name := range closedIslandNames {
		if assets.IslandURL(name) == "" {
			t.Fatalf("missing closed island %q", name)
		}
	}
	if got := assets.IslandURL("terminal"); got != "" {
		t.Fatalf("unexpected terminal island: %q", got)
	}
	if _, ok := assets.Island("chart"); !ok {
		t.Fatal("chart island asset missing")
	}
	if assets.JSIntegrity == "" || assets.CSSIntegrity == "" {
		t.Fatal("entry integrity missing")
	}
	if len(assets.Files) != 5 {
		t.Fatalf("files count = %d", len(assets.Files))
	}
	if err := assets.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
}

func TestAssetsValidateRejectsMissingOrExtraIslands(t *testing.T) {
	base := Assets{
		JS:  "/static/generated/app-0123456789ab.js",
		CSS: "/static/generated/app-abcdef012345.css",
		Islands: map[string]string{
			"chart":       "/static/generated/chart-0123456789ab.js",
			"yaml-editor": "/static/generated/yaml-editor-abcdef012345.js",
			"upload":      "/static/generated/upload-0123456789cd.js",
		},
	}
	if err := base.Validate(); err != nil {
		t.Fatalf("valid fixture rejected: %v", err)
	}
	noIslands := base
	noIslands.Islands = nil
	if err := noIslands.Validate(); err == nil {
		t.Fatal("nil islands accepted")
	}
	extra := base
	extra.Islands = map[string]string{
		"chart":       base.Islands["chart"],
		"yaml-editor": base.Islands["yaml-editor"],
		"upload":      base.Islands["upload"],
		"terminal":    "/static/generated/terminal-0123456789ab.js",
	}
	if err := extra.Validate(); err == nil {
		t.Fatal("extra terminal island accepted")
	}
	missing := base
	missing.Islands = map[string]string{
		"chart":  base.Islands["chart"],
		"upload": base.Islands["upload"],
	}
	if err := missing.Validate(); err == nil {
		t.Fatal("missing yaml-editor island accepted")
	}
}

func TestLoadAssetsFailClosed(t *testing.T) {
	base, manifest, manifestBytes := validManifestFixtureData()
	marshal := func(t *testing.T, m any) []byte {
		t.Helper()
		data, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	raw := func(t *testing.T) map[string]any { return manifestRawMap(t, manifest) }
	setManifest := func(t *testing.T, fsys fstest.MapFS, m any) {
		t.Helper()
		fsys["generated/manifest.json"].Data = marshal(t, m)
	}
	cases := []struct {
		name   string
		mutate func(t *testing.T, fsys fstest.MapFS)
	}{
		{"missing manifest", func(t *testing.T, fsys fstest.MapFS) { delete(fsys, "generated/manifest.json") }},
		{"invalid json", func(t *testing.T, fsys fstest.MapFS) { fsys["generated/manifest.json"].Data = []byte("{") }},
		{"trailing data", func(t *testing.T, fsys fstest.MapFS) {
			fsys["generated/manifest.json"].Data = append(fsys["generated/manifest.json"].Data, []byte(" {}")...)
		}},
		{"unknown field", func(t *testing.T, fsys fstest.MapFS) {
			m := raw(t)
			m["extra"] = true
			setManifest(t, fsys, m)
		}},
		{"wrong version", func(t *testing.T, fsys fstest.MapFS) {
			m := manifest
			m.Version = 2
			setManifest(t, fsys, m)
		}},
		{"missing app.js top-level key", func(t *testing.T, fsys fstest.MapFS) {
			m := raw(t)
			delete(m, "app.js")
			setManifest(t, fsys, m)
		}},
		{"missing app.css top-level key", func(t *testing.T, fsys fstest.MapFS) {
			m := raw(t)
			delete(m, "app.css")
			setManifest(t, fsys, m)
		}},
		{"empty app.js top-level key", func(t *testing.T, fsys fstest.MapFS) {
			m := manifest
			m.AppJS = ""
			setManifest(t, fsys, m)
		}},
		{"app.js url mismatch", func(t *testing.T, fsys fstest.MapFS) {
			m := manifest
			m.AppJS = "/static/generated/app-ffffffffffff.js"
			setManifest(t, fsys, m)
		}},
		{"missing islands key", func(t *testing.T, fsys fstest.MapFS) {
			m := raw(t)
			delete(m, "islands")
			setManifest(t, fsys, m)
		}},
		{"null islands", func(t *testing.T, fsys fstest.MapFS) {
			m := raw(t)
			m["islands"] = nil
			setManifest(t, fsys, m)
		}},
		{"empty islands", func(t *testing.T, fsys fstest.MapFS) {
			m := manifest
			m.Islands = map[string]string{}
			setManifest(t, fsys, m)
		}},
		{"missing closed island", func(t *testing.T, fsys fstest.MapFS) {
			m := manifest
			m.Islands = map[string]string{"chart": manifest.Islands["chart"], "upload": manifest.Islands["upload"]}
			setManifest(t, fsys, m)
		}},
		{"extra terminal island", func(t *testing.T, fsys fstest.MapFS) {
			m := raw(t)
			islands := m["islands"].(map[string]any)
			islands["terminal"] = "terminal-0123456789ab.js"
			setManifest(t, fsys, m)
		}},
		{"unlisted island file", func(t *testing.T, fsys fstest.MapFS) {
			m := manifest
			m.Islands = map[string]string{
				"chart": "chunk-ffffffffffff.js", "yaml-editor": manifest.Islands["yaml-editor"], "upload": manifest.Islands["upload"],
			}
			setManifest(t, fsys, m)
		}},
		{"island path traversal", func(t *testing.T, fsys fstest.MapFS) {
			m := manifest
			m.Islands = map[string]string{
				"chart": "../chart-0123456789ab.js", "yaml-editor": manifest.Islands["yaml-editor"], "upload": manifest.Islands["upload"],
			}
			setManifest(t, fsys, m)
		}},
		{"legacy entry name", func(t *testing.T, fsys fstest.MapFS) {
			m := manifest
			m.Entry.JS = "app.js"
			setManifest(t, fsys, m)
		}},
		{"file path traversal", func(t *testing.T, fsys fstest.MapFS) {
			m := raw(t)
			files := m["files"].(map[string]any)
			files["../evil.js"] = files["app-0123456789ab.js"]
			setManifest(t, fsys, m)
		}},
		{"source map listed", func(t *testing.T, fsys fstest.MapFS) {
			m := raw(t)
			files := m["files"].(map[string]any)
			files["app-0123456789ab.js.map"] = files["app-0123456789ab.js"]
			setManifest(t, fsys, m)
		}},
		{"tampered asset bytes", func(t *testing.T, fsys fstest.MapFS) {
			fsys["generated/app-0123456789ab.js"].Data = []byte("console.log('evil');\n")
		}},
		{"missing asset file", func(t *testing.T, fsys fstest.MapFS) { delete(fsys, "generated/app-abcdef012345.css") }},
		{"extra source map", func(t *testing.T, fsys fstest.MapFS) {
			fsys["generated/app-0123456789ab.js.map"] = &fstest.MapFile{Data: []byte("{}")}
		}},
		{"extra stale asset", func(t *testing.T, fsys fstest.MapFS) {
			fsys["generated/app-legacy.js"] = &fstest.MapFile{Data: []byte("old")}
		}},
		{"missing notices", func(t *testing.T, fsys fstest.MapFS) { delete(fsys, "generated/THIRD_PARTY_NOTICES.txt") }},
		{"empty notices", func(t *testing.T, fsys fstest.MapFS) {
			fsys["generated/THIRD_PARTY_NOTICES.txt"].Data = []byte(" \n")
		}},
		{"bad integrity", func(t *testing.T, fsys fstest.MapFS) {
			m := manifest
			m.Files = map[string]ManifestDigest{}
			for k, v := range manifest.Files {
				m.Files[k] = v
			}
			d := m.Files["app-0123456789ab.js"]
			d.Integrity = "sha256-" + strings.Repeat("A", 43) + "="
			m.Files["app-0123456789ab.js"] = d
			setManifest(t, fsys, m)
		}},
		{"duplicate version key", func(t *testing.T, fsys fstest.MapFS) {
			// encoding/json 默认会让后一个 version=1 覆盖前一个 9；严格 token 扫描必须拒绝。
			dup := strings.Replace(string(manifestBytes), `"version":1`, `"version":9,"version":1`, 1)
			if dup == string(manifestBytes) {
				t.Fatal("fixture did not contain version key")
			}
			fsys["generated/manifest.json"].Data = []byte(dup)
		}},
		{"duplicate nested key", func(t *testing.T, fsys fstest.MapFS) {
			dup := strings.Replace(string(manifestBytes), `"sha256":`, `"sha256":"deadbeef","sha256":`, 1)
			fsys["generated/manifest.json"].Data = []byte(dup)
		}},
		{"oversized manifest", func(t *testing.T, fsys fstest.MapFS) {
			fsys["generated/manifest.json"].Data = bytes.Repeat([]byte(" "), maxManifestBytes+1)
		}},
		{"directory in generated", func(t *testing.T, fsys fstest.MapFS) {
			fsys["generated/sub"] = &fstest.MapFile{Mode: fs.ModeDir | 0o755}
		}},
		{"symlink in generated", func(t *testing.T, fsys fstest.MapFS) {
			fsys["generated/app-0123456789ab.js"] = &fstest.MapFile{Mode: fs.ModeSymlink | 0o777, Data: []byte("/etc/passwd")}
		}},
		{"device in generated", func(t *testing.T, fsys fstest.MapFS) {
			fsys["generated/app-evil-01234567.js"] = &fstest.MapFile{Mode: fs.ModeDevice | 0o600}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fsys := cloneMapFS(base)
			tc.mutate(t, fsys)
			if _, err := LoadAssets(fsys); err == nil {
				t.Fatalf("LoadAssets accepted invalid fixture (%s)", tc.name)
			}
		})
	}
}

func FuzzLoadAssetsManifest(f *testing.F) {
	_, _, manifestBytes := validManifestFixtureData()
	base, _, _ := validManifestFixtureData()
	f.Add(manifestBytes)
	f.Add([]byte("{}"))
	f.Add([]byte(`{"version":1,"version":2}`))
	f.Add([]byte(`null`))
	f.Add([]byte(`{"version":1,"entry":null}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		fsys := cloneMapFS(base)
		fsys["generated/manifest.json"] = &fstest.MapFile{Data: data}
		_, _ = LoadAssets(fsys)
	})
}

func TestGeneratedAssetsEmbeddedIntegrity(t *testing.T) {
	root := repoRoot(t)
	if _, err := os.Stat(filepath.Join(root, "internal", "ui", "static", "generated", "manifest.json")); err != nil {
		t.Skip("generated assets not built (clean checkout); run `mise run assets` to verify embedded manifest")
	}
	sub, err := fs.Sub(Static, "static")
	if err != nil {
		t.Fatal(err)
	}
	assets, err := LoadAssets(sub)
	if err != nil {
		t.Fatalf("embedded manifest invalid: %v", err)
	}
	if err := assets.Validate(); err != nil {
		t.Fatalf("embedded assets validate: %v", err)
	}
	// 嵌入文件与仓库磁盘构建产物逐字节一致。
	manifestData, err := fs.ReadFile(sub, "generated/manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	diskManifest, err := os.ReadFile(filepath.Join(root, "internal", "ui", "static", "generated", "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	if string(manifestData) != string(diskManifest) {
		t.Fatal("embedded manifest differs from disk")
	}
	for url, asset := range assets.Files {
		embedded, err := fs.ReadFile(sub, filepath.ToSlash(filepath.Join("generated", asset.File)))
		if err != nil {
			t.Fatalf("embedded %s: %v", url, err)
		}
		disk, err := os.ReadFile(filepath.Join(root, "internal", "ui", "static", "generated", asset.File))
		if err != nil {
			t.Fatalf("disk %s: %v", url, err)
		}
		if !reflect.DeepEqual(embedded, disk) {
			t.Fatalf("embedded %s differs from disk", asset.File)
		}
		sum := sha256.Sum256(embedded)
		if hex.EncodeToString(sum[:]) != asset.SHA256 {
			t.Fatalf("sha256 mismatch for %s", asset.File)
		}
	}
	if _, err := fs.ReadFile(sub, "generated/THIRD_PARTY_NOTICES.txt"); err != nil {
		t.Fatalf("notices missing from embed: %v", err)
	}
}

func TestGeneratedAssetsContent(t *testing.T) {
	root := repoRoot(t)
	if _, err := os.Stat(filepath.Join(root, "internal", "ui", "static", "generated", "manifest.json")); err != nil {
		t.Skip("generated assets not built; run `mise run assets` before embedded content checks")
	}
	sub, err := fs.Sub(Static, "static")
	if err != nil {
		t.Fatal(err)
	}
	assets, err := LoadAssets(sub)
	if err != nil {
		t.Fatalf("embedded manifest invalid (run `mise run assets`): %v", err)
	}
	// 封闭清单：实现三个岛，terminal 因严格 CSP 准入未满足而禁用。
	for _, name := range []string{"chart", "yaml-editor", "upload"} {
		if assets.IslandURL(name) == "" {
			t.Fatalf("missing island chunk for %s", name)
		}
	}
	if got := assets.IslandURL("terminal"); got != "" {
		t.Fatalf("terminal island must remain disabled until strict-CSP admission is met: %q", got)
	}
	cssData, err := fs.ReadFile(sub, filepath.Join("generated", filepath.Base(assets.CSS)))
	if err != nil {
		t.Fatal(err)
	}
	css := string(cssData)
	remoteURL := regexp.MustCompile(`(?i)(?:url\(\s*["']?https?://|@import\s+(?:url\()?\s*["']?https?://|@font-face[^}]*https?://)`)
	for _, want := range []string{".cx-island", ".cx-chart-svg", ".cx-chart-bar", ".cx-upload", ".htmx-indicator", "var(--cx-color-background)"} {
		if !strings.Contains(css, want) {
			t.Fatalf("generated CSS missing %q", want)
		}
	}
	if remoteURL.MatchString(css) {
		t.Fatal("generated CSS must not reference remote URLs")
	}
	notices, err := fs.ReadFile(sub, "generated/"+NoticesFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"htmx.org", "codemirror", "tailwindcss", "Zero-Clause BSD", "MIT"} {
		if !strings.Contains(string(notices), want) {
			t.Fatalf("third-party notices missing %q", want)
		}
	}
	for url := range assets.Files {
		if strings.HasSuffix(url, ".map") {
			t.Fatalf("source map exposed in manifest: %s", url)
		}
		data, err := fs.ReadFile(sub, filepath.Join("generated", filepath.Base(url)))
		if err != nil {
			t.Fatal(err)
		}
		lower := strings.ToLower(string(data))
		if strings.HasSuffix(url, ".js") && strings.Contains(lower, "xterm") {
			t.Fatalf("deferred xterm code leaked into %s", url)
		}
	}
	if got, err := AssetURL("app.js"); err != nil || got != assets.JS {
		t.Fatalf("AssetURL(app.js) = %q, %v", got, err)
	}
	if got, err := AssetURL("app.css"); err != nil || got != assets.CSS {
		t.Fatalf("AssetURL(app.css) = %q, %v", got, err)
	}
	if got, err := AssetURL("island:chart"); err != nil || got != assets.IslandURL("chart") {
		t.Fatalf("AssetURL(island:chart) = %q, %v", got, err)
	}
	if _, err := AssetURL("island:terminal"); err == nil {
		t.Fatal("AssetURL accepted disabled terminal island")
	}
}

func TestIslandLoaderClosedMap(t *testing.T) {
	root := repoRoot(t)
	indexTS, err := os.ReadFile(filepath.Join(root, "web", "src", "islands", "index.ts"))
	if err != nil {
		t.Fatal(err)
	}
	content := string(indexTS)
	for _, want := range []string{`chart: () => import("./chart")`, `"yaml-editor": () => import("./yaml-editor")`, `upload: () => import("./upload")`} {
		if !strings.Contains(content, want) {
			t.Fatalf("islands/index.ts missing static loader %q", want)
		}
	}
	codeLines := []string{}
	for _, line := range strings.Split(content, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "//") {
			continue
		}
		codeLines = append(codeLines, line)
	}
	code := strings.Join(codeLines, "\n")
	if strings.Contains(code, "terminal") || strings.Contains(code, "xterm") {
		t.Fatal("terminal/xterm must not be registered while CSP admission is unmet")
	}
	// 动态 import 只能使用静态字面量，禁止由 URL/用户输入构造。
	dynamic := regexp.MustCompile(`import\s*\(\s*([^)]*?)\s*\)`)
	matches := dynamic.FindAllStringSubmatch(content, -1)
	if len(matches) < 3 {
		t.Fatalf("expected static dynamic imports, got %d", len(matches))
	}
	for _, m := range matches {
		if !regexp.MustCompile(`^"\./[A-Za-z0-9_-]+"$`).MatchString(m[1]) {
			t.Fatalf("non-literal dynamic import in islands/index.ts: %q", m[0])
		}
	}
	runtimeTS, err := os.ReadFile(filepath.Join(root, "web", "src", "islands", "runtime.ts"))
	if err != nil {
		t.Fatal(err)
	}
	runtime := string(runtimeTS)
	for _, forbidden := range []string{`from "htmx`, "import(", ".innerHTML", "setAttribute(\"style\"", "new Function", "eval("} {
		if strings.Contains(runtime, forbidden) {
			t.Fatalf("island runtime must stay independent and CSP-safe; found %q", forbidden)
		}
	}
	for _, event := range []string{"htmx:after:process", "htmx:after:swap", "htmx:before:cleanup", "MutationObserver", "pagehide"} {
		if !strings.Contains(runtime, event) {
			t.Fatalf("island runtime missing lifecycle hook %q", event)
		}
	}
}

func TestAssetBuildDeterministicWhenToolchainPresent(t *testing.T) {
	root := repoRoot(t)
	if _, err := os.Stat(filepath.Join(root, "web", "node_modules", "esbuild")); err != nil {
		t.Skip("web dependencies not installed (clean checkout)")
	}
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not available")
	}
	if err := os.MkdirAll(filepath.Join(root, ".tmp"), 0o755); err != nil {
		t.Fatal(err)
	}
	tmpBase, err := os.MkdirTemp(filepath.Join(root, ".tmp"), "assets-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmpBase) })
	build := func(name string) string {
		out := filepath.Join(tmpBase, name, "static", "generated")
		cmd := exec.Command("node", filepath.Join(root, "web", "scripts", "build-assets.mjs"), "--outdir", out)
		cmd.Dir = filepath.Join(root, "web")
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build-assets %s failed: %v\n%s", name, err, output)
		}
		return out
	}
	dirA := build("a")
	dirB := build("b")
	readAll := func(dir string) map[string][]byte {
		out := map[string][]byte{}
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if entry.IsDir() {
				t.Fatalf("unexpected directory %s", entry.Name())
			}
			data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
			if err != nil {
				t.Fatal(err)
			}
			out[entry.Name()] = data
		}
		return out
	}
	a := readAll(dirA)
	b := readAll(dirB)
	if len(a) == 0 || len(a) != len(b) {
		t.Fatalf("deterministic build file sets differ: %d vs %d", len(a), len(b))
	}
	names := make([]string, 0, len(a))
	for name := range a {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if string(b[name]) != string(a[name]) {
			t.Fatalf("deterministic rebuild differs at %s", name)
		}
		if strings.HasSuffix(name, ".map") {
			t.Fatalf("forbidden source map emitted: %s", name)
		}
	}
	assets, err := LoadAssets(os.DirFS(filepath.Join(tmpBase, "a", "static")))
	if err != nil {
		t.Fatalf("deterministic build manifest invalid: %v", err)
	}
	if assets.IslandURL("chart") == "" || assets.IslandURL("yaml-editor") == "" || assets.IslandURL("upload") == "" {
		t.Fatal("deterministic build missing expected island chunks")
	}
	if assets.IslandURL("terminal") != "" {
		t.Fatal("deterministic build unexpectedly includes terminal island")
	}
	var manifest Manifest
	if err := json.Unmarshal(a["manifest.json"], &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.Version != 1 || manifest.Entry.JS == "" || manifest.Entry.CSS == "" {
		t.Fatalf("manifest shape wrong: %+v", manifest)
	}
	if manifest.AppJS != "/static/generated/"+manifest.Entry.JS || manifest.AppCSS != "/static/generated/"+manifest.Entry.CSS {
		t.Fatalf("manifest app.js/app.css top-level URLs wrong: %+v", manifest)
	}
}

func TestAssetPublishRollbackAndConcurrencyWhenToolchainPresent(t *testing.T) {
	root := repoRoot(t)
	if _, err := os.Stat(filepath.Join(root, "web", "node_modules", "esbuild")); err != nil {
		t.Skip("web dependencies not installed (clean checkout)")
	}
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not available")
	}
	if err := os.MkdirAll(filepath.Join(root, ".tmp"), 0o755); err != nil {
		t.Fatal(err)
	}
	tmpBase, err := os.MkdirTemp(filepath.Join(root, ".tmp"), "assets-publish-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmpBase) })
	script := filepath.Join(root, "web", "scripts", "build-assets.mjs")
	outDir := filepath.Join(tmpBase, "static", "generated")
	run := func(extraEnv ...string) error {
		cmd := exec.Command("node", script, "--outdir", outDir)
		cmd.Dir = filepath.Join(root, "web")
		cmd.Env = append(os.Environ(), extraEnv...)
		output, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("%w: %s", err, output)
		}
		return nil
	}
	snapshot := func() map[string][]byte {
		entries, err := os.ReadDir(outDir)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string][]byte{}
		for _, entry := range entries {
			if entry.IsDir() {
				t.Fatalf("unexpected directory in published target: %s", entry.Name())
			}
			data, err := os.ReadFile(filepath.Join(outDir, entry.Name()))
			if err != nil {
				t.Fatal(err)
			}
			out[entry.Name()] = data
		}
		return out
	}
	assertCleanParent := func() {
		t.Helper()
		parent := filepath.Dir(outDir)
		entries, err := os.ReadDir(parent)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			name := entry.Name()
			if strings.Contains(name, ".backup-") || strings.Contains(name, ".publish.lock") {
				t.Fatalf("publish leftover in %s: %s", parent, name)
			}
		}
	}
	if err := run(); err != nil {
		t.Fatalf("initial build failed: %v", err)
	}
	before := snapshot()
	if len(before) == 0 {
		t.Fatal("initial build produced no files")
	}
	info, err := os.Stat(outDir)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o755 {
		t.Fatalf("published dir mode = %o, want 0755 (mkdtemp 0700 must be chmodded)", info.Mode().Perm())
	}
	assertCleanParent()

	// 失败注入：旧 manifest 与所有资产字节必须保持完全不变，且无备份/锁残留。
	if err := run("CONTAINIX_ASSETS_TEST_FAIL_PUBLISH=1"); err == nil {
		t.Fatal("expected injected publish failure")
	} else if !strings.Contains(err.Error(), "injected publish failure") {
		t.Fatalf("unexpected failure output: %v", err)
	}
	afterFailure := snapshot()
	if !reflect.DeepEqual(before, afterFailure) {
		t.Fatalf("failed publish changed target contents: before=%d files after=%d files", len(before), len(afterFailure))
	}
	assertCleanParent()

	// 并发发布：两个构建进程同时发布到同一目录，必须都成功且最终产物完整、无残留。
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- run()
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent publish failed: %v", err)
		}
	}
	afterConcurrent := snapshot()
	if !reflect.DeepEqual(before, afterConcurrent) {
		t.Fatal("concurrent publish changed deterministic target bytes")
	}
	assertCleanParent()
	if _, err := LoadAssets(os.DirFS(filepath.Join(tmpBase, "static"))); err != nil {
		t.Fatalf("published target invalid after concurrency: %v", err)
	}
}

func TestEmbeddedPlaceholderMentionsGeneratedManifest(t *testing.T) {
	data, err := fs.ReadFile(Static, "static/placeholder.txt")
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if !strings.Contains(text, "generated") || !strings.Contains(text, "manifest") {
		t.Fatalf("placeholder.txt must document generated manifest path: %q", text)
	}
}

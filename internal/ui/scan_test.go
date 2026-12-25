package ui

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestUITemplatesStaticSafety 静态扫描模板与浏览器入口，防止 CDN、内联样式/脚本、
// 事件处理器、js:/javascript: URL 与 templ.Raw 滥用。
func TestUITemplatesStaticSafety(t *testing.T) {
	root := repoRoot(t)
	var files []string
	for _, dir := range []string{"internal/ui", "web/src"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			if strings.HasSuffix(p, ".templ") || strings.HasSuffix(p, ".ts") || strings.HasSuffix(p, ".css") {
				files = append(files, p)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(files) < 10 {
		t.Fatalf("too few UI source files scanned: %d", len(files))
	}
	patterns := map[string]*regexp.Regexp{
		"external CDN/script URL": regexp.MustCompile(`(?i)https?://(?:cdn\.|unpkg\.|jsdelivr\.|fonts\.googleapis\.)`),
		"inline style attribute":  regexp.MustCompile(`(?i)\s+style\s*=`),
		"inline event handler":    regexp.MustCompile(`(?i)\s+on[a-z]+\s*=`),
		"hx-on eval":              regexp.MustCompile(`(?i)\bhx-on(?:[:=]|\s)`),
		"javascript URL":          regexp.MustCompile(`(?i)\bjavascript:`),
		"templ.Raw":               regexp.MustCompile(`\btempl\.Raw\b`),
		"window.confirm":          regexp.MustCompile(`\bwindow\.confirm\b`),
		"innerHTML":               regexp.MustCompile(`\binnerHTML\b`),
		"setAttribute(style)":     regexp.MustCompile(`setAttribute\(\s*["']style["']`),
		"eval":                    regexp.MustCompile(`\beval\s*\(`),
		"new Function":            regexp.MustCompile(`\bnew\s+Function\b`),
		"document.write":          regexp.MustCompile(`\bdocument\.write\s*\(`),
	}
	// 禁止内联 <script>/<style>（外部脚本必须带 src 与 nonce；
	// 品牌 nonce <style> 仅由 layout/brand.go 严格生成，不在 .templ 中）。
	scriptTag := regexp.MustCompile(`(?i)<script\b[^>]*>`)
	styleTag := regexp.MustCompile(`(?i)<\s*style\b`)
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		rel, _ := filepath.Rel(root, file)
		content := string(data)
		// 允许 web/src/app.ts 的注释提及禁用特性，以及 layout/brand.go（.go 不在扫描范围）。
		if strings.HasSuffix(file, ".ts") {
			content = stripLineComments(content)
		}
		for name, re := range patterns {
			if loc := re.FindStringIndex(content); loc != nil {
				t.Fatalf("%s: forbidden %q near %q", rel, name, excerpt(content, loc[0]))
			}
		}
		// 模板不得含内联 <script>/<style>；外部脚本必须带 nonce。
		if strings.HasSuffix(file, ".templ") {
			if loc := styleTag.FindStringIndex(content); loc != nil {
				t.Fatalf("%s: forbidden style tag near %q", rel, excerpt(content, loc[0]))
			}
			for _, tag := range scriptTag.FindAllString(content, -1) {
				if !strings.Contains(strings.ToLower(tag), "src=") || !strings.Contains(strings.ToLower(tag), "nonce=") {
					t.Fatalf("%s: script tag must be external with nonce: %q", rel, tag)
				}
			}
		}
	}
	// hx-sse 的 `event: reset` 派发 DOM 事件 "reset"，小助手必须监听该名称。
	appTS, err := os.ReadFile(filepath.Join(root, "web", "src", "app.ts"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(appTS), `addEventListener("reset"`) {
		t.Fatal("app.ts must listen for the hx-sse 'reset' DOM event")
	}
}

func TestAssetsValidationRejectsUnsafeURLs(t *testing.T) {
	for _, bad := range []Assets{
		{},
		{JS: "https://cdn.example/app.js", CSS: "/static/generated/app-abcdef012345.css"},
		{JS: "/static/app.js", CSS: "/static/generated/app-abcdef012345.css"},
		{JS: "/static/generated/app.js", CSS: "/static/generated/app-abcdef012345.css"},
		{JS: "/static/generated/app-01234567.js", CSS: "/static/app.css"},
		{JS: "/static/generated/app-01234567.js", CSS: "/static/generated/app-abcdef012345.css", Islands: map[string]string{"bad/name": "/static/generated/chunk-01234567.js"}},
		{JS: "/static/generated/app-01234567.js", CSS: "/static/generated/app-abcdef012345.css", Islands: map[string]string{"chart": "https://cdn.example/chunk.js"}},
		{JS: "/static/generated/../app-01234567.js", CSS: "/static/generated/app-abcdef012345.css"},
	} {
		if err := bad.Validate(); err == nil {
			t.Fatalf("unsafe assets accepted: %+v", bad)
		}
	}
}

func TestNoLegacyFixedAssetReferences(t *testing.T) {
	root := repoRoot(t)
	for _, dir := range []string{"internal/ui", "web/src"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			if !strings.HasSuffix(p, ".templ") && !strings.HasSuffix(p, ".ts") && !strings.HasSuffix(p, ".go") && !strings.HasSuffix(p, ".css") {
				return nil
			}
			if strings.HasSuffix(p, "_test.go") {
				return nil
			}
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			content := string(data)
			for _, legacy := range []string{`/static/app.js`, `"/static/app.js"`, `"/static/app.css"`} {
				if strings.Contains(content, legacy) {
					t.Fatalf("%s: legacy fixed asset reference %q", p, legacy)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		dir = filepath.Dir(dir)
	}
	t.Fatal("go.mod not found")
	return ""
}

func stripLineComments(s string) string {
	var lines []string
	for _, line := range strings.Split(s, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "//") {
			continue
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}

func excerpt(s string, idx int) string {
	start := max(0, idx-30)
	end := min(len(s), idx+60)
	return strings.ReplaceAll(s[start:end], "\n", " ")
}

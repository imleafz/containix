// 命令 tools/docscheck：校验双语文档镜像、语言切换链接、相对链接与 ADR 索引。
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	linkPattern    = regexp.MustCompile(`\[[^\]]*\]\(([^)]+)\)`)
	adrFilePattern = regexp.MustCompile(`^\d{4}-.*\.md$`)
)

func main() {
	root, err := os.Getwd()
	if err != nil {
		fail("无法取得工作目录: %v", err)
	}

	problems := []string{}
	enDir := filepath.Join(root, "docs", "en")
	zhDir := filepath.Join(root, "docs", "zh-CN")

	checkRootPair(filepath.Join(root, "README.md"), filepath.Join(root, "README.zh-CN.md"), &problems)
	if _, err := os.Stat(filepath.Join(root, "AGENTS.zh-CN.md")); err == nil {
		problems = append(problems, "AGENTS.md 仅保留一份，不应存在 AGENTS.zh-CN.md")
	}
	if _, err := os.Stat(filepath.Join(root, "AGENTS.md")); err != nil {
		problems = append(problems, "缺少根目录 AGENTS.md")
	}

	enFiles := markdownFiles(enDir)
	zhFiles := markdownFiles(zhDir)
	enSet := toSet(enFiles, enDir)
	zhSet := toSet(zhFiles, zhDir)

	for _, file := range enFiles {
		rel, _ := filepath.Rel(enDir, file)
		if _, ok := zhSet[rel]; !ok {
			problems = append(problems, fmt.Sprintf("缺少中文镜像: docs/zh-CN/%s", rel))
		}
		checkDoc(file, "zh-CN/", &problems)
		checkLinks(file, &problems)
	}
	for _, file := range zhFiles {
		rel, _ := filepath.Rel(zhDir, file)
		if _, ok := enSet[rel]; !ok {
			problems = append(problems, fmt.Sprintf("缺少英文镜像: docs/en/%s", rel))
		}
		checkDoc(file, "/en/", &problems)
		checkLinks(file, &problems)
	}

	checkADRIndex(filepath.Join(enDir, "adr", "README.md"), enFiles, enDir, &problems)
	checkADRIndex(filepath.Join(zhDir, "adr", "README.md"), zhFiles, zhDir, &problems)

	if len(problems) > 0 {
		for _, p := range problems {
			fmt.Fprintln(os.Stderr, "docs-check:", p)
		}
		os.Exit(1)
	}
	fmt.Printf("docs-check: %d 个英文文档、%d 个中文文档通过校验\n", len(enFiles), len(zhFiles))
}

func markdownFiles(dir string) []string {
	var files []string
	if _, err := os.Stat(dir); err != nil {
		return files
	}
	_ = filepath.WalkDir(dir, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".md") {
			files = append(files, path)
		}
		return nil
	})
	return files
}

func toSet(files []string, base string) map[string]bool {
	set := make(map[string]bool, len(files))
	for _, file := range files {
		rel, _ := filepath.Rel(base, file)
		set[rel] = true
	}
	return set
}

func checkRootPair(en, zh string, problems *[]string) {
	enData, err := os.ReadFile(en)
	if err != nil {
		*problems = append(*problems, fmt.Sprintf("缺少 %s", en))
		return
	}
	zhData, err := os.ReadFile(zh)
	if err != nil {
		*problems = append(*problems, fmt.Sprintf("缺少 %s", zh))
		return
	}
	enName := filepath.Base(en)
	zhName := filepath.Base(zh)
	if !strings.Contains(string(enData), zhName) {
		*problems = append(*problems, fmt.Sprintf("%s 缺少 %s 入口链接", enName, zhName))
	}
	if !strings.Contains(string(zhData), enName) {
		*problems = append(*problems, fmt.Sprintf("%s 缺少 %s 入口链接", zhName, enName))
	}
}

func checkDoc(file, switcher string, problems *[]string) {
	data, err := os.ReadFile(file)
	if err != nil {
		*problems = append(*problems, fmt.Sprintf("读取失败: %s", file))
		return
	}
	content := string(data)
	if !strings.Contains(content, switcher) || !strings.Contains(content, ".md") {
		*problems = append(*problems, fmt.Sprintf("%s 缺少语言切换链接", file))
	}
}

func checkLinks(file string, problems *[]string) {
	data, err := os.ReadFile(file)
	if err != nil {
		return
	}
	for _, match := range linkPattern.FindAllStringSubmatch(string(data), -1) {
		target := match[1]
		if target == "" || strings.HasPrefix(target, "http") || strings.HasPrefix(target, "mailto:") || strings.HasPrefix(target, "#") {
			continue
		}
		if hash := strings.Index(target, "#"); hash >= 0 {
			target = target[:hash]
		}
		if target == "" {
			continue
		}
		resolved := filepath.Join(filepath.Dir(file), target)
		if _, err := os.Stat(resolved); err != nil {
			*problems = append(*problems, fmt.Sprintf("%s 的链接不存在: %s", file, target))
		}
	}
}

func checkADRIndex(index string, files []string, base string, problems *[]string) {
	data, err := os.ReadFile(index)
	if err != nil {
		*problems = append(*problems, fmt.Sprintf("缺少 ADR 索引: %s", index))
		return
	}
	content := string(data)
	for _, file := range files {
		name := filepath.Base(file)
		if !adrFilePattern.MatchString(name) {
			continue
		}
		if !strings.Contains(content, name) {
			*problems = append(*problems, fmt.Sprintf("%s 未登记 %s", index, name))
		}
	}
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "docs-check: "+format+"\n", args...)
	os.Exit(1)
}

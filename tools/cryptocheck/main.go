// 命令 tools/cryptocheck 校验公开仓库与默认构建产物不包含国密/私有密码实现。
//
// 状态：草案（待评审，issue #37）。默认模式扫描 go.mod/go.sum/go.work/vendor、
// Go 源码 import 与构建约束、构建配置（mise.toml/Dockerfile/CI 工作流）；
// -binary 模式额外检查二进制 build info、禁用的模块依赖、原始字符串与符号表。
// 规则、通过/失败语义与防误报例外见 docs/zh-CN/specs/crypto-suite-and-keyring.md §7。
package main

import (
	"bufio"
	"bytes"
	"debug/buildinfo"
	"flag"
	"fmt"
	"go/build/constraint"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

const (
	expectedModulePath = "github.com/imleafz/containix"
	privateBuildTag    = "containix_private_crypto"
	privateModulePath  = "github.com/imleafz/containix-private"
)

// forbiddenModulePrefixes 是公开仓库/公开二进制禁止依赖和导入的模块/包路径。
// 同步 docs/zh-CN/specs/crypto-suite-and-keyring.md §7.3 与英文镜像。
var forbiddenModulePrefixes = []string{
	privateModulePath,
	"github.com/tjfoc/gmsm",
	"github.com/emmansun/gmsm",
	"github.com/deatil/go-cryptobin",
	"github.com/ZZMarquis/gm",
	"github.com/need-being/gmcrypto",
	"github.com/GmSSL/GmSSL-Go",
	"github.com/xlcetc/cryptogm",
	"github.com/rongzer/gm",
	"github.com/weiji-bilibili/SMGo",
}

var forbiddenImports = []string{"C", "plugin"}

var (
	flagPattern      = regexp.MustCompile(`(^|[\s"'])-tags([=\s"']|$)`)
	cgoMisePattern   = regexp.MustCompile(`(?m)^\s*CGO_ENABLED\s*=\s*"0"\s*(?:#.*)?$`)
	cgoDockerPattern = regexp.MustCompile(`(?m)^\s*ENV\s+CGO_ENABLED=0\s*$`)
)

type issue struct {
	Rule   string
	Path   string
	Line   int
	Detail string
}

func (i issue) String() string {
	if i.Line > 0 {
		return fmt.Sprintf("%s:%d: %s: %s", i.Path, i.Line, i.Rule, i.Detail)
	}
	return fmt.Sprintf("%s: %s: %s", i.Path, i.Rule, i.Detail)
}

type binaryFlag []string

func (b *binaryFlag) String() string { return strings.Join(*b, ",") }
func (b *binaryFlag) Set(v string) error {
	if v == "" {
		return fmt.Errorf("binary path must not be empty")
	}
	*b = append(*b, v)
	return nil
}

func main() {
	root := flag.String("root", ".", "repository root to scan")
	var binaries binaryFlag
	flag.Var(&binaries, "binary", "built binary to verify (repeatable)")
	flag.Parse()

	code := run(*root, binaries, os.Stdout, os.Stderr)
	os.Exit(code)
}

func run(root string, binaries []string, stdout, stderr io.Writer) int {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "cryptocheck: resolve root: %v\n", err)
		return 2
	}
	var issues []issue

	modulePath, modIssues := checkGoMod(filepath.Join(absRoot, "go.mod"))
	issues = append(issues, modIssues...)
	if modulePath != "" && modulePath != expectedModulePath {
		issues = append(issues, issue{Rule: "module-path", Path: "go.mod", Detail: fmt.Sprintf("module path %q, want %q", modulePath, expectedModulePath)})
	}
	issues = append(issues, checkGoSum(filepath.Join(absRoot, "go.sum"))...)
	if _, err := os.Stat(filepath.Join(absRoot, "go.work")); err == nil {
		issues = append(issues, issue{Rule: "go-work", Path: "go.work", Detail: "go.work is forbidden in the public repository"})
	}
	if info, err := os.Stat(filepath.Join(absRoot, "vendor")); err == nil && info.IsDir() {
		issues = append(issues, issue{Rule: "vendor-dir", Path: "vendor", Detail: "vendor directory is forbidden in the public repository"})
	}

	files, fileIssues := checkGoFiles(absRoot)
	issues = append(issues, fileIssues...)
	configIssues := checkBuildConfigs(absRoot, modulePath == expectedModulePath)
	issues = append(issues, configIssues...)

	for _, binary := range binaries {
		bIssues, err := checkBinary(binary)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "cryptocheck: read binary %s: %v\n", binary, err)
			return 2
		}
		issues = append(issues, bIssues...)
	}

	if len(issues) > 0 {
		for _, item := range issues {
			_, _ = fmt.Fprintln(stderr, "cryptocheck:", item.String())
		}
		_, _ = fmt.Fprintf(stderr, "cryptocheck: FAILED: %d issue(s) across %d Go files, %d binaries\n", len(issues), files, len(binaries))
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "cryptocheck: OK: %d Go files%s; no SM/private implementation found\n", files, binarySummary(binaries))
	return 0
}

func binarySummary(binaries []string) string {
	if len(binaries) == 0 {
		return ""
	}
	return fmt.Sprintf(", %d binaries", len(binaries))
}

func checkGoMod(path string) (string, []issue) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", []issue{{Rule: "go-mod-missing", Path: "go.mod", Detail: err.Error()}}
	}
	var issues []issue
	modulePath := ""
	block := ""
	scanner := bufio.NewScanner(bytes.NewReader(data))
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(stripLineComment(scanner.Text()))
		if line == "" {
			continue
		}
		if line == ")" {
			block = ""
			continue
		}
		if block != "" {
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			switch block {
			case "require":
				if bad, ok := forbiddenModule(fields[0]); ok {
					issues = append(issues, issue{Rule: "forbidden-module", Path: "go.mod", Line: lineNo, Detail: fmt.Sprintf("require %s matches forbidden %s", fields[0], bad)})
				}
			case "replace":
				issues = append(issues, issue{Rule: "replace-directive", Path: "go.mod", Line: lineNo, Detail: "replace directives are forbidden in the public repository"})
				if bad, ok := forbiddenModule(fields[0]); ok {
					issues = append(issues, issue{Rule: "forbidden-module", Path: "go.mod", Line: lineNo, Detail: fmt.Sprintf("replace %s matches forbidden %s", fields[0], bad)})
				}
			}
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(fields) == 2 && fields[1] == "(" {
			block = fields[0]
			continue
		}
		switch fields[0] {
		case "module":
			if len(fields) >= 2 {
				modulePath = strings.Trim(fields[1], `"`)
			}
		case "require":
			if len(fields) >= 2 {
				mod := strings.Trim(fields[1], `"`)
				if bad, ok := forbiddenModule(mod); ok {
					issues = append(issues, issue{Rule: "forbidden-module", Path: "go.mod", Line: lineNo, Detail: fmt.Sprintf("require %s matches forbidden %s", mod, bad)})
				}
			}
		case "replace":
			issues = append(issues, issue{Rule: "replace-directive", Path: "go.mod", Line: lineNo, Detail: "replace directives are forbidden in the public repository"})
			for _, field := range fields[1:] {
				if field == "=>" {
					continue
				}
				if bad, ok := forbiddenModule(strings.Trim(field, `"`)); ok {
					issues = append(issues, issue{Rule: "forbidden-module", Path: "go.mod", Line: lineNo, Detail: fmt.Sprintf("replace target matches forbidden %s", bad)})
					break
				}
			}
		}
	}
	if err := scanner.Err(); err != nil {
		issues = append(issues, issue{Rule: "go-mod-read", Path: "go.mod", Detail: err.Error()})
	}
	return modulePath, issues
}

func stripLineComment(line string) string {
	if idx := strings.Index(line, "//"); idx >= 0 {
		return line[:idx]
	}
	return line
}

func checkGoSum(path string) []issue {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return []issue{{Rule: "go-sum-read", Path: "go.sum", Detail: err.Error()}}
	}
	var issues []issue
	scanner := bufio.NewScanner(bytes.NewReader(data))
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		fields := strings.Fields(scanner.Text())
		if len(fields) == 0 {
			continue
		}
		if bad, ok := forbiddenModule(fields[0]); ok {
			issues = append(issues, issue{Rule: "forbidden-module", Path: "go.sum", Line: lineNo, Detail: fmt.Sprintf("module %s matches forbidden %s", fields[0], bad)})
		}
	}
	return issues
}

func forbiddenModule(path string) (string, bool) {
	for _, bad := range forbiddenModulePrefixes {
		if path == bad || strings.HasPrefix(path, bad+"/") {
			return bad, true
		}
	}
	return "", false
}

func forbiddenImport(path string) (string, bool) {
	for _, bad := range forbiddenImports {
		if path == bad {
			return bad, true
		}
	}
	return "", false
}

func checkGoFiles(root string) (int, []issue) {
	var issues []issue
	count := 0
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			name := entry.Name()
			if path != root && (name == ".git" || name == ".tmp" || name == "dist" || name == "bin" ||
				name == "node_modules" || name == ".worktrees" || name == ".openchamber" ||
				name == ".mise" || name == ".playwright" || name == ".playwright-cli" ||
				name == "vendor" || name == "crypto-gm") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(entry.Name(), ".go") {
			return nil
		}
		count++
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			rel = path
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			issues = append(issues, issue{Rule: "read-error", Path: rel, Detail: readErr.Error()})
			return nil
		}
		parsed, parseErr := parser.ParseFile(fset, path, data, parser.ImportsOnly)
		if parseErr != nil {
			issues = append(issues, issue{Rule: "parse-error", Path: rel, Detail: parseErr.Error()})
			return nil
		}
		for _, spec := range parsed.Imports {
			importPath, unquoteErr := strconv.Unquote(spec.Path.Value)
			if unquoteErr != nil {
				issues = append(issues, issue{Rule: "parse-error", Path: rel, Detail: fmt.Sprintf("invalid import path %s", spec.Path.Value)})
				continue
			}
			if bad, ok := forbiddenModule(importPath); ok {
				issues = append(issues, issue{Rule: "forbidden-import", Path: rel, Line: fset.Position(spec.Pos()).Line, Detail: fmt.Sprintf("import %q matches forbidden %s", importPath, bad)})
			}
			if bad, ok := forbiddenImport(importPath); ok {
				issues = append(issues, issue{Rule: "forbidden-import", Path: rel, Line: fset.Position(spec.Pos()).Line, Detail: fmt.Sprintf("import %q is forbidden in the public build", bad)})
			}
		}
		issues = append(issues, checkBuildConstraint(rel, data)...)
		return nil
	})
	if err != nil {
		issues = append(issues, issue{Rule: "walk-error", Path: root, Detail: err.Error()})
	}
	return count, issues
}

func checkBuildConstraint(rel string, data []byte) []issue {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	var goBuild string
	var plusBuild []string
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		trimmed := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(trimmed, "package ") {
			break
		}
		if strings.HasPrefix(trimmed, "//go:build ") {
			goBuild = strings.TrimSpace(strings.TrimPrefix(trimmed, "//go:build "))
		} else if strings.HasPrefix(trimmed, "// +build ") {
			plusBuild = append(plusBuild, strings.TrimSpace(strings.TrimPrefix(trimmed, "// +build ")))
		}
	}
	if goBuild == "" && len(plusBuild) == 0 {
		return nil
	}
	if goBuild != "" {
		if !strings.Contains(goBuild, privateBuildTag) {
			return nil
		}
		expr, err := constraint.Parse("//go:build " + goBuild)
		if err != nil {
			return []issue{{Rule: "build-constraint", Path: rel, Line: 1, Detail: err.Error()}}
		}
		// 仅允许在私有标签为真时恒为假的守卫（如 !containix_private_crypto 或
		// linux && !containix_private_crypto）：同时以“其他标签全真/全假”求值，
		// 任一为真都说明私有构建下该文件可能被编译，公开仓库必须拒绝。
		withPrivateOthersTrue := expr.Eval(func(tag string) bool { return true })
		withPrivateOthersFalse := expr.Eval(func(tag string) bool { return tag == privateBuildTag })
		if withPrivateOthersTrue || withPrivateOthersFalse {
			return []issue{{Rule: "private-build-tag", Path: rel, Line: 1, Detail: "positive use of " + privateBuildTag + " is forbidden in the public repository"}}
		}
		return nil
	}
	for _, line := range plusBuild {
		if strings.Contains(line, privateBuildTag) {
			return []issue{{Rule: "private-build-tag", Path: rel, Line: 1, Detail: "legacy +build tag references " + privateBuildTag}}
		}
	}
	return nil
}

func checkBuildConfigs(root string, expectedModule bool) []issue {
	var issues []issue
	checkFile := func(rel string, required bool, checks func(string, string) []issue) {
		path := filepath.Join(root, rel)
		data, err := os.ReadFile(path)
		if err != nil {
			if os.IsNotExist(err) {
				if required {
					issues = append(issues, issue{Rule: "missing-build-config", Path: rel, Detail: "required build configuration file is missing"})
				}
				return
			}
			issues = append(issues, issue{Rule: "read-error", Path: rel, Detail: err.Error()})
			return
		}
		issues = append(issues, checks(rel, string(data))...)
	}

	checkFile("mise.toml", expectedModule, func(rel, content string) []issue {
		var out []issue
		out = append(out, scanBuildFile(rel, content)...)
		if !cgoMisePattern.MatchString(content) {
			out = append(out, issue{Rule: "cgo-disabled", Path: rel, Detail: `mise.toml must set CGO_ENABLED = "0"`})
		}
		return out
	})
	checkFile("Dockerfile", expectedModule, func(rel, content string) []issue {
		var out []issue
		out = append(out, scanBuildFile(rel, content)...)
		if !cgoDockerPattern.MatchString(content) {
			out = append(out, issue{Rule: "cgo-disabled", Path: rel, Detail: "Dockerfile must set ENV CGO_ENABLED=0"})
		}
		if !strings.Contains(content, "tools/cryptocheck") {
			out = append(out, issue{Rule: "binary-check-missing", Path: rel, Detail: "Dockerfile build must run tools/cryptocheck on built binaries"})
		}
		return out
	})

	workflowDir := filepath.Join(root, ".github", "workflows")
	entries, err := os.ReadDir(workflowDir)
	if err != nil {
		if os.IsNotExist(err) && !expectedModule {
			return issues
		}
		if os.IsNotExist(err) {
			return append(issues, issue{Rule: "missing-build-config", Path: ".github/workflows", Detail: "workflows directory is missing"})
		}
		return append(issues, issue{Rule: "read-error", Path: ".github/workflows", Detail: err.Error()})
	}
	ciFound := false
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(entry.Name()))
		if ext != ".yml" && ext != ".yaml" {
			continue
		}
		rel := filepath.Join(".github", "workflows", entry.Name())
		data, readErr := os.ReadFile(filepath.Join(workflowDir, entry.Name()))
		if readErr != nil {
			issues = append(issues, issue{Rule: "read-error", Path: rel, Detail: readErr.Error()})
			continue
		}
		content := string(data)
		issues = append(issues, scanBuildFile(rel, content)...)
		if entry.Name() == "ci.yml" {
			ciFound = true
			if !strings.Contains(content, "mise run crypto-check") {
				issues = append(issues, issue{Rule: "binary-check-missing", Path: rel, Detail: "CI must run mise run crypto-check"})
			}
			if !strings.Contains(content, "mise run build") {
				issues = append(issues, issue{Rule: "binary-check-missing", Path: rel, Detail: "CI must run mise run build"})
			}
		}
	}
	if expectedModule && !ciFound {
		issues = append(issues, issue{Rule: "missing-build-config", Path: ".github/workflows/ci.yml", Detail: "ci workflow is missing"})
	}
	return issues
}

func scanBuildFile(rel, content string) []issue {
	var issues []issue
	lines := strings.Split(content, "\n")
	for idx, line := range lines {
		lineNo := idx + 1
		lower := strings.ToLower(line)
		if strings.Contains(line, privateBuildTag) || strings.Contains(lower, strings.ToLower(privateModulePath)) {
			issues = append(issues, issue{Rule: "private-build-config", Path: rel, Line: lineNo, Detail: "public build config must not reference private build tag or module"})
		}
		for _, bad := range forbiddenModulePrefixes {
			if strings.Contains(line, bad) {
				issues = append(issues, issue{Rule: "forbidden-module", Path: rel, Line: lineNo, Detail: fmt.Sprintf("public build config references forbidden module %s", bad)})
			}
		}
		if flagPattern.MatchString(line) {
			issues = append(issues, issue{Rule: "build-tags", Path: rel, Line: lineNo, Detail: "public build configuration must not pass -tags"})
		}
	}
	return issues
}

func checkBinary(path string) ([]issue, error) {
	var issues []issue
	info, err := buildinfo.ReadFile(path)
	if err != nil {
		return nil, err
	}
	issues = append(issues, checkBuildInfo(path, info)...)

	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	for _, bad := range forbiddenModulePrefixes {
		if bytes.Contains(raw, []byte(bad)) {
			issues = append(issues, issue{Rule: "binary-forbidden-string", Path: path, Detail: fmt.Sprintf("binary contains forbidden module path %q", bad)})
		}
	}
	if bytes.Contains(raw, []byte("internal/crypto/private")) {
		issues = append(issues, issue{Rule: "binary-forbidden-string", Path: path, Detail: "binary contains private crypto package path"})
	}

	nmIssues := checkSymbols(path)
	issues = append(issues, nmIssues...)
	return issues, nil
}

func checkBuildInfo(path string, info *buildinfo.BuildInfo) []issue {
	var issues []issue
	if info.Main.Path != "" && info.Main.Path != expectedModulePath {
		issues = append(issues, issue{Rule: "binary-module", Path: path, Detail: fmt.Sprintf("main module %q, want %q", info.Main.Path, expectedModulePath)})
	}
	for _, dep := range info.Deps {
		modPath := dep.Path
		if bad, ok := forbiddenModule(modPath); ok {
			issues = append(issues, issue{Rule: "binary-forbidden-dep", Path: path, Detail: fmt.Sprintf("dependency %s matches forbidden %s", modPath, bad)})
		}
		if dep.Replace != nil {
			replacement := dep.Replace.Path
			if bad, ok := forbiddenModule(replacement); ok {
				issues = append(issues, issue{Rule: "binary-forbidden-dep", Path: path, Detail: fmt.Sprintf("replaced dependency %s matches forbidden %s", replacement, bad)})
			}
		}
	}
	tags := ""
	cgo := ""
	for _, setting := range info.Settings {
		switch setting.Key {
		case "-tags":
			tags = setting.Value
		case "CGO_ENABLED":
			cgo = setting.Value
		}
	}
	if tags != "" {
		for _, tag := range strings.FieldsFunc(tags, func(r rune) bool { return r == ',' || r == ' ' }) {
			if tag == privateBuildTag {
				issues = append(issues, issue{Rule: "binary-private-tag", Path: path, Detail: "binary was built with " + privateBuildTag})
			}
		}
		issues = append(issues, issue{Rule: "binary-tags", Path: path, Detail: fmt.Sprintf("public binary must not be built with -tags (got %q)", tags)})
	}
	if cgo != "0" {
		issues = append(issues, issue{Rule: "binary-cgo-enabled", Path: path, Detail: fmt.Sprintf("binary must be built with CGO_ENABLED=0 (got %q)", cgo)})
	}
	return issues
}

func checkSymbols(path string) []issue {
	cmd := exec.Command("go", "tool", "nm", path)
	out, err := cmd.Output()
	if err != nil {
		// 剥离符号表的发布二进制（-ldflags "-s -w"）没有符号段，跳过符号扫描；
		// build info 与原始字符串扫描仍然生效。
		return nil
	}
	var issues []issue
	seen := make(map[string]bool)
	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		line := scanner.Text()
		for _, bad := range forbiddenModulePrefixes {
			if strings.Contains(line, bad) && !seen[line] {
				seen[line] = true
				issues = append(issues, issue{Rule: "binary-forbidden-symbol", Path: path, Detail: fmt.Sprintf("symbol references forbidden module %s", bad)})
			}
		}
		if strings.Contains(line, "internal/crypto/private") && !seen[line] {
			seen[line] = true
			issues = append(issues, issue{Rule: "binary-forbidden-symbol", Path: path, Detail: "symbol references internal/crypto/private"})
		}
		if strings.Contains(line, "containix-private") && !seen[line] {
			seen[line] = true
			issues = append(issues, issue{Rule: "binary-forbidden-symbol", Path: path, Detail: "symbol references private module"})
		}
	}
	return issues
}

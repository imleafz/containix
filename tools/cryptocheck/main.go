// 命令 tools/cryptocheck 校验公开仓库与默认构建产物不包含国密/私有密码实现。
//
// 状态：草案（待评审，issue #37）。默认模式扫描 go.mod/go.sum/go.work/vendor、
// 仓库内 Go 源码 import 与构建约束、构建配置（mise.toml/Dockerfile/CI 工作流）；
// -binary 模式额外检查二进制 build info、禁用的模块依赖、原始字符串与符号表。
// -binary-only 仅检查 -binary 产物（供最小化 Docker 构建阶段使用，跳过源码/配置
// 检查）；-local-dev 仅在 Git 确认 crypto-gm/ 被忽略且未被跟踪时允许跳过它；
// -forbid-module 可追加私有模块/包禁用前缀（真实私有路径不写入公开仓库）。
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
	// privateModulePlaceholder 是 RFC 2606 .invalid 保留占位标识符，代表“任何真实
	// 私有模块前缀”的禁用占位，不是真实私有仓库路径；真实前缀由 -forbid-module 注入。
	privateModulePlaceholder = "private.containix.invalid/containix-private"
	maxConstraintTags        = 16
)

// baseForbiddenModulePrefixes 是公开仓库/公开二进制禁止依赖和导入的模块/包路径。
// 同步 docs/zh-CN/specs/crypto-suite-and-keyring.md §7.3 与英文镜像。
var baseForbiddenModulePrefixes = []string{
	privateModulePlaceholder,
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

// forbiddenImports 是公开源码禁止导入的标准库/伪包；unsafe 按 conventions 全仓禁用。
var forbiddenImports = []string{"C", "plugin", "unsafe"}

var (
	flagPattern         = regexp.MustCompile(`(^|[\s"'=])-tags([=\s"']|$)`)
	cgoMisePattern      = regexp.MustCompile(`(?m)^\s*CGO_ENABLED\s*=\s*"0"\s*(?:#.*)?$`)
	cgoDockerPattern    = regexp.MustCompile(`(?m)^\s*ENV\s+CGO_ENABLED=0\s*$`)
	tagTokenPattern     = regexp.MustCompile(`[A-Za-z0-9_.\-]+`)
	workflowRunPattern  = regexp.MustCompile(`^(\s*)(?:-\s*)?run:\s*(.*)$`)
	goflagsPattern      = regexp.MustCompile(`(?i)^(?:-\s*)?GOFLAGS\s*[:=]`)
	tagChar             = regexp.MustCompile(`^[A-Za-z0-9_.\-]$`)
	noSymbolSectionText = []string{"no symbol section", "no symbols"}
	utf8BOM             = []byte{0xEF, 0xBB, 0xBF}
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
	if strings.TrimSpace(v) == "" {
		return fmt.Errorf("value must not be empty")
	}
	*b = append(*b, v)
	return nil
}

type config struct {
	root          string
	binaries      []string
	forbidModules []string
	binaryOnly    bool
	localDev      bool
}

type checker struct {
	root           string
	forbidden      []string
	localDev       bool
	checkedGoFiles int
}

type commandLine struct {
	line int
	text string
}

type dockerInstruction struct {
	line int
	verb string
	text string
}

func main() {
	root := flag.String("root", ".", "repository root to scan")
	binaryOnly := flag.Bool("binary-only", false, "only check -binary artifacts and skip repository source/config checks (for minimal Docker build stages)")
	localDev := flag.Bool("local-dev", false, "allow skipping crypto-gm/ only when git confirms it is ignored and untracked")
	var binaries binaryFlag
	flag.Var(&binaries, "binary", "built binary to verify (repeatable)")
	var forbid binaryFlag
	flag.Var(&forbid, "forbid-module", "additional forbidden module/package prefix (repeatable)")
	flag.Parse()

	cfg := config{
		root:          *root,
		binaries:      binaries,
		forbidModules: forbid,
		binaryOnly:    *binaryOnly,
		localDev:      *localDev,
	}
	os.Exit(run(cfg, os.Stdout, os.Stderr))
}

func run(cfg config, stdout, stderr io.Writer) int {
	if cfg.binaryOnly && len(cfg.binaries) == 0 {
		_, _ = fmt.Fprintln(stderr, "cryptocheck: -binary-only requires at least one -binary")
		return 2
	}
	c, err := newChecker(cfg)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "cryptocheck: resolve root: %v\n", err)
		return 2
	}
	var issues []issue

	if !cfg.binaryOnly {
		modulePath, modIssues := c.checkGoMod()
		issues = append(issues, modIssues...)
		if modulePath != "" && modulePath != expectedModulePath {
			issues = append(issues, issue{Rule: "module-path", Path: "go.mod", Detail: fmt.Sprintf("module path %q, want %q", modulePath, expectedModulePath)})
		}
		issues = append(issues, c.checkGoSum()...)
		if _, err := os.Stat(filepath.Join(c.root, "go.work")); err == nil {
			issues = append(issues, issue{Rule: "go-work", Path: "go.work", Detail: "go.work is forbidden in the public repository"})
		}
		if info, err := os.Stat(filepath.Join(c.root, "vendor")); err == nil && info.IsDir() {
			issues = append(issues, issue{Rule: "vendor-dir", Path: "vendor", Detail: "vendor directory is forbidden in the public repository"})
		}
		issues = append(issues, c.checkGoFiles()...)
		issues = append(issues, c.checkBuildConfigs(modulePath == expectedModulePath)...)
	}

	for _, binary := range cfg.binaries {
		bIssues, err := c.checkBinary(binary)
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
		_, _ = fmt.Fprintf(stderr, "cryptocheck: FAILED: %d issue(s) across %d Go files, %d binaries\n", len(issues), c.checkedGoFiles, len(cfg.binaries))
		return 1
	}
	if cfg.binaryOnly {
		_, _ = fmt.Fprintf(stdout, "cryptocheck: OK: %d binaries (binary-only); no SM/private implementation found\n", len(cfg.binaries))
		return 0
	}
	_, _ = fmt.Fprintf(stdout, "cryptocheck: OK: %d Go files%s; no SM/private implementation found\n", c.checkedGoFiles, binarySummary(cfg.binaries))
	return 0
}

func binarySummary(binaries []string) string {
	if len(binaries) == 0 {
		return ""
	}
	return fmt.Sprintf(", %d binaries", len(binaries))
}

func newChecker(cfg config) (*checker, error) {
	root := cfg.root
	if root == "" {
		root = "."
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	forbidden := make([]string, 0, len(baseForbiddenModulePrefixes)+len(cfg.forbidModules))
	seen := make(map[string]bool)
	for _, prefix := range append(append([]string{}, baseForbiddenModulePrefixes...), cfg.forbidModules...) {
		prefix = strings.TrimSuffix(strings.TrimSpace(prefix), "/")
		if prefix == "" || seen[prefix] {
			continue
		}
		seen[prefix] = true
		forbidden = append(forbidden, prefix)
	}
	return &checker{root: absRoot, forbidden: forbidden, localDev: cfg.localDev}, nil
}

func (c *checker) checkGoMod() (string, []issue) {
	path := filepath.Join(c.root, "go.mod")
	data, err := os.ReadFile(path)
	if err != nil {
		return "", []issue{{Rule: "go-mod-missing", Path: "go.mod", Detail: err.Error()}}
	}
	var issues []issue
	modulePath := ""
	block := ""
	for i, raw := range bytes.Split(data, []byte("\n")) {
		lineNo := i + 1
		line := strings.TrimSpace(stripLineComment(strings.TrimSuffix(string(raw), "\r")))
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
				if bad, ok := c.forbiddenModule(fields[0]); ok {
					issues = append(issues, issue{Rule: "forbidden-module", Path: "go.mod", Line: lineNo, Detail: fmt.Sprintf("require %s matches forbidden %s", fields[0], bad)})
				}
			case "replace":
				issues = append(issues, issue{Rule: "replace-directive", Path: "go.mod", Line: lineNo, Detail: "replace directives are forbidden in the public repository"})
				for _, field := range fields {
					if field == "=>" {
						continue
					}
					if bad, ok := c.forbiddenModule(strings.Trim(field, `"`)); ok {
						issues = append(issues, issue{Rule: "forbidden-module", Path: "go.mod", Line: lineNo, Detail: fmt.Sprintf("replace target matches forbidden %s", bad)})
						break
					}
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
				if bad, ok := c.forbiddenModule(mod); ok {
					issues = append(issues, issue{Rule: "forbidden-module", Path: "go.mod", Line: lineNo, Detail: fmt.Sprintf("require %s matches forbidden %s", mod, bad)})
				}
			}
		case "replace":
			issues = append(issues, issue{Rule: "replace-directive", Path: "go.mod", Line: lineNo, Detail: "replace directives are forbidden in the public repository"})
			for _, field := range fields[1:] {
				if field == "=>" {
					continue
				}
				if bad, ok := c.forbiddenModule(strings.Trim(field, `"`)); ok {
					issues = append(issues, issue{Rule: "forbidden-module", Path: "go.mod", Line: lineNo, Detail: fmt.Sprintf("replace target matches forbidden %s", bad)})
					break
				}
			}
		}
	}
	return modulePath, issues
}

func stripLineComment(line string) string {
	if idx := strings.Index(line, "//"); idx >= 0 {
		return line[:idx]
	}
	return line
}

func (c *checker) checkGoSum() []issue {
	path := filepath.Join(c.root, "go.sum")
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return []issue{{Rule: "go-sum-read", Path: "go.sum", Detail: err.Error()}}
	}
	var issues []issue
	for i, raw := range bytes.Split(data, []byte("\n")) {
		lineNo := i + 1
		fields := strings.Fields(strings.TrimSuffix(string(raw), "\r"))
		if len(fields) == 0 {
			continue
		}
		if bad, ok := c.forbiddenModule(fields[0]); ok {
			issues = append(issues, issue{Rule: "forbidden-module", Path: "go.sum", Line: lineNo, Detail: fmt.Sprintf("module %s matches forbidden %s", fields[0], bad)})
		}
	}
	return issues
}

// unescapeModulePath 反转 Go 模块路径的大小写转义：`!x` -> `X`。
func unescapeModulePath(path string) string {
	var b strings.Builder
	b.Grow(len(path))
	for i := 0; i < len(path); i++ {
		if path[i] == '!' && i+1 < len(path) && path[i+1] >= 'a' && path[i+1] <= 'z' {
			b.WriteByte(path[i+1] - 'a' + 'A')
			i++
			continue
		}
		b.WriteByte(path[i])
	}
	return b.String()
}

// escapeModulePath 按 Go 模块缓存/go.sum 的大小写编码规则转义大写字母：`X` -> `!x`。
func escapeModulePath(path string) string {
	var b strings.Builder
	b.Grow(len(path))
	for i := 0; i < len(path); i++ {
		ch := path[i]
		if ch >= 'A' && ch <= 'Z' {
			b.WriteByte('!')
			b.WriteByte(ch - 'A' + 'a')
			continue
		}
		b.WriteByte(ch)
	}
	return b.String()
}

func (c *checker) forbiddenModule(path string) (string, bool) {
	candidates := []string{path}
	if unescaped := unescapeModulePath(path); unescaped != path {
		candidates = append(candidates, unescaped)
	}
	for _, candidate := range candidates {
		for _, bad := range c.forbidden {
			normalizedBad := unescapeModulePath(bad)
			if candidate == normalizedBad || strings.HasPrefix(candidate, normalizedBad+"/") {
				return bad, true
			}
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

func (c *checker) checkGoFiles() []issue {
	var issues []issue
	fset := token.NewFileSet()
	err := filepath.WalkDir(c.root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if path == c.root {
				return nil
			}
			name := entry.Name()
			if name == ".git" || name == "node_modules" {
				return filepath.SkipDir
			}
			rel, relErr := filepath.Rel(c.root, path)
			if relErr == nil && rel == "crypto-gm" && c.localDev && c.canSkipLocalCryptoGM() {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(entry.Name(), ".go") {
			return nil
		}
		c.checkedGoFiles++
		rel, relErr := filepath.Rel(c.root, path)
		if relErr != nil {
			rel = path
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			issues = append(issues, issue{Rule: "read-error", Path: rel, Detail: readErr.Error()})
			return nil
		}
		source := bytes.TrimPrefix(data, utf8BOM)
		parsed, parseErr := parser.ParseFile(fset, path, source, parser.ImportsOnly)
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
			if bad, ok := c.forbiddenModule(importPath); ok {
				issues = append(issues, issue{Rule: "forbidden-import", Path: rel, Line: fset.Position(spec.Pos()).Line, Detail: fmt.Sprintf("import %q matches forbidden %s", importPath, bad)})
			}
			if bad, ok := forbiddenImport(importPath); ok {
				issues = append(issues, issue{Rule: "forbidden-import", Path: rel, Line: fset.Position(spec.Pos()).Line, Detail: fmt.Sprintf("import %q is forbidden in the public build", bad)})
			}
		}
		issues = append(issues, checkBuildConstraint(rel, source)...)
		return nil
	})
	if err != nil {
		issues = append(issues, issue{Rule: "walk-error", Path: c.root, Detail: err.Error()})
	}
	return issues
}

// canSkipLocalCryptoGM 仅在以下条件全部满足时返回 true：存在 git、位于工作树中、
// crypto-gm 下没有任何已跟踪文件、且 git 确认 crypto-gm 被 .gitignore 忽略。
func (c *checker) canSkipLocalCryptoGM() bool {
	if _, err := exec.LookPath("git"); err != nil {
		return false
	}
	inside, err := exec.Command("git", "-C", c.root, "rev-parse", "--is-inside-work-tree").Output()
	if err != nil || strings.TrimSpace(string(inside)) != "true" {
		return false
	}
	tracked, err := exec.Command("git", "-C", c.root, "ls-files", "--", "crypto-gm").Output()
	if err != nil || strings.TrimSpace(string(tracked)) != "" {
		return false
	}
	for _, candidate := range []string{"crypto-gm", "crypto-gm/"} {
		if err := exec.Command("git", "-C", c.root, "check-ignore", "-q", "--", candidate).Run(); err == nil {
			return true
		}
	}
	return false
}

func checkBuildConstraint(rel string, data []byte) []issue {
	var goBuilds []commandLine
	var plusBuild []commandLine
	inBlock := false
	lines := bytes.Split(data, []byte("\n"))
header:
	for i, raw := range lines {
		lineNo := i + 1
		line := strings.TrimSuffix(string(raw), "\r")
		for pos := 0; pos < len(line); {
			if inBlock {
				end := strings.Index(line[pos:], "*/")
				if end < 0 {
					pos = len(line)
					continue
				}
				pos += end + 2
				inBlock = false
				continue
			}
			for pos < len(line) && (line[pos] == ' ' || line[pos] == '\t' || line[pos] == '\r') {
				pos++
			}
			if pos >= len(line) {
				break
			}
			if strings.HasPrefix(line[pos:], "//") {
				comment := strings.TrimSpace(line[pos:])
				switch {
				case strings.HasPrefix(comment, "//go:build") && commentBoundary(comment, len("//go:build")):
					goBuilds = append(goBuilds, commandLine{line: lineNo, text: strings.TrimSpace(comment[len("//go:build"):])})
				case strings.HasPrefix(comment, "// +build") && commentBoundary(comment, len("// +build")):
					plusBuild = append(plusBuild, commandLine{line: lineNo, text: strings.TrimSpace(comment[len("// +build"):])})
				}
				break
			}
			if strings.HasPrefix(line[pos:], "/*") {
				inBlock = true
				pos += 2
				continue
			}
			// 首个非注释 token（如真正的 package 子句）结束文件头；块注释/行注释中的
			// "package " 不会触发提前结束。
			break header
		}
	}
	var issues []issue
	for _, gb := range goBuilds {
		if !strings.Contains(gb.text, privateBuildTag) {
			continue
		}
		expr, err := constraint.Parse("//go:build " + gb.text)
		if err != nil {
			issues = append(issues, issue{Rule: "build-constraint", Path: rel, Line: gb.line, Detail: err.Error()})
			continue
		}
		if reason := validatePrivateGuard(expr, gb.text); reason != "" {
			issues = append(issues, issue{Rule: "private-build-tag", Path: rel, Line: gb.line, Detail: reason})
		}
	}
	for _, line := range plusBuild {
		if strings.Contains(line.text, privateBuildTag) {
			issues = append(issues, issue{Rule: "private-build-tag", Path: rel, Line: line.line, Detail: "legacy +build tag references " + privateBuildTag})
		}
	}
	return issues
}

func commentBoundary(comment string, prefixLen int) bool {
	if len(comment) == prefixLen {
		return true
	}
	next := comment[prefixLen]
	return next == ' ' || next == '\t'
}

// validatePrivateGuard 严格限制私有构建标签：每个出现都必须是否定形式
// !containix_private_crypto，且枚举其余所有标签赋值时，私有标签为真时表达式恒假。
// 因此混合条件、析取、嵌套取反或正向出现都会被拒绝。
func validatePrivateGuard(expr constraint.Expr, raw string) (reason string) {
	sawExact := false
	// 先在原始表达式文本上做语法级检查，避免 constraint.String() 规范化后
	// 吞掉括号/嵌套取反差异（如 !(containix_private_crypto)）。
	for pos := 0; pos < len(raw); {
		idx := strings.Index(raw[pos:], privateBuildTag)
		if idx < 0 {
			break
		}
		at := pos + idx
		beforeOK := at == 0 || !isTagChar(raw[at-1])
		afterIdx := at + len(privateBuildTag)
		afterOK := afterIdx == len(raw) || !isTagChar(raw[afterIdx])
		if !beforeOK || !afterOK {
			pos = afterIdx
			continue
		}
		sawExact = true
		if at == 0 || raw[at-1] != '!' || (at >= 2 && raw[at-2] == '!') {
			return fmt.Sprintf("private tag %q must only appear as negated !%s", privateBuildTag, privateBuildTag)
		}
		pos = afterIdx
	}
	if !sawExact {
		return ""
	}
	canonical := expr.String()

	tags := tagTokenPattern.FindAllString(canonical, -1)
	otherIndex := make(map[string]int)
	for _, tag := range tags {
		if tag == privateBuildTag {
			continue
		}
		if _, ok := otherIndex[tag]; !ok {
			otherIndex[tag] = len(otherIndex)
		}
	}
	if len(otherIndex) > maxConstraintTags {
		return fmt.Sprintf("build constraint references %d other tags; only simple !%s guards are allowed", len(otherIndex), privateBuildTag)
	}
	total := 1 << len(otherIndex)
	for mask := 0; mask < total; mask++ {
		truth := expr.Eval(func(tag string) bool {
			if tag == privateBuildTag {
				return true
			}
			if idx, ok := otherIndex[tag]; ok {
				return mask&(1<<idx) != 0
			}
			return false
		})
		if truth {
			return fmt.Sprintf("build constraint can be true when %s is set; only pure !%s guards are allowed", privateBuildTag, privateBuildTag)
		}
	}
	return ""
}

func isTagChar(ch byte) bool {
	return tagChar.MatchString(string(ch))
}

func (c *checker) checkBuildConfigs(expectedModule bool) []issue {
	var issues []issue
	checkConfig := func(rel string, required bool, check func(string) []issue) {
		data, err := os.ReadFile(filepath.Join(c.root, rel))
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
		issues = append(issues, check(string(data))...)
	}

	checkConfig("mise.toml", expectedModule, func(content string) []issue {
		var out []issue
		if !cgoMisePattern.MatchString(content) {
			out = append(out, issue{Rule: "cgo-disabled", Path: "mise.toml", Detail: `mise.toml must set CGO_ENABLED = "0"`})
		}
		for _, cl := range miseCommandLines(content) {
			out = append(out, c.scanCommandLine("mise.toml", cl.line, cl.text)...)
		}
		return out
	})

	checkConfig("Dockerfile", expectedModule, func(content string) []issue {
		var out []issue
		if !cgoDockerPattern.MatchString(content) {
			out = append(out, issue{Rule: "cgo-disabled", Path: "Dockerfile", Detail: "Dockerfile must set ENV CGO_ENABLED=0"})
		}
		hasCryptoCheck := false
		hasBinaryOnly := false
		for _, ins := range dockerInstructions(content) {
			switch ins.verb {
			case "RUN", "ENV", "ARG", "COPY", "ADD":
				out = append(out, c.scanCommandLine("Dockerfile", ins.line, ins.text)...)
			}
			if ins.verb == "RUN" && strings.Contains(ins.text, "tools/cryptocheck") {
				hasCryptoCheck = true
				if strings.Contains(ins.text, "-binary-only") {
					hasBinaryOnly = true
				}
			}
		}
		if !hasCryptoCheck {
			out = append(out, issue{Rule: "binary-check-missing", Path: "Dockerfile", Detail: "Dockerfile RUN must invoke tools/cryptocheck"})
		} else if !hasBinaryOnly {
			out = append(out, issue{Rule: "binary-check-mode", Path: "Dockerfile", Detail: "Dockerfile cryptocheck RUN must use -binary-only"})
		}
		return out
	})

	workflowDir := filepath.Join(c.root, ".github", "workflows")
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
		commands := workflowCommands(content)
		for _, cl := range commands {
			issues = append(issues, c.scanCommandLine(rel, cl.line, cl.text)...)
		}
		if entry.Name() == "ci.yml" {
			ciFound = true
			joined := joinCommandTexts(commands)
			if !strings.Contains(joined, "mise run crypto-check") {
				issues = append(issues, issue{Rule: "binary-check-missing", Path: rel, Detail: "CI must run mise run crypto-check"})
			}
			if !strings.Contains(joined, "mise run build") {
				issues = append(issues, issue{Rule: "binary-check-missing", Path: rel, Detail: "CI must run mise run build"})
			}
		}
	}
	if expectedModule && !ciFound {
		issues = append(issues, issue{Rule: "missing-build-config", Path: ".github/workflows/ci.yml", Detail: "ci workflow is missing"})
	}
	return issues
}

func (c *checker) scanCommandLine(rel string, lineNo int, text string) []issue {
	var issues []issue
	clean := stripInlineComment(text)
	lower := strings.ToLower(clean)
	if strings.Contains(clean, privateBuildTag) || strings.Contains(lower, strings.ToLower(privateModulePlaceholder)) {
		issues = append(issues, issue{Rule: "private-build-config", Path: rel, Line: lineNo, Detail: "public build config must not reference private build tag or module placeholder"})
	}
	for _, bad := range c.forbidden {
		if bad == privateModulePlaceholder {
			continue
		}
		if strings.Contains(clean, bad) || strings.Contains(clean, escapeModulePath(bad)) {
			issues = append(issues, issue{Rule: "forbidden-module", Path: rel, Line: lineNo, Detail: fmt.Sprintf("public build config references forbidden module %s", bad)})
		}
	}
	if flagPattern.MatchString(clean) {
		issues = append(issues, issue{Rule: "build-tags", Path: rel, Line: lineNo, Detail: "public build configuration must not pass -tags"})
	}
	return issues
}

func stripInlineComment(line string) string {
	for i := 0; i < len(line); i++ {
		if line[i] == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			return line[:i]
		}
	}
	return line
}

func miseCommandLines(content string) []commandLine {
	var out []commandLine
	lines := strings.Split(content, "\n")
	inRunArray := false
	for i, raw := range lines {
		lineNo := i + 1
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if inRunArray {
			out = append(out, commandLine{line: lineNo, text: stripInlineComment(trimmed)})
			if strings.Contains(trimmed, "]") {
				inRunArray = false
			}
			continue
		}
		if strings.HasPrefix(trimmed, "run") && strings.Contains(trimmed, "[") {
			out = append(out, commandLine{line: lineNo, text: stripInlineComment(trimmed)})
			if !strings.Contains(trimmed, "]") {
				inRunArray = true
			}
			continue
		}
		if strings.HasPrefix(trimmed, "run") {
			out = append(out, commandLine{line: lineNo, text: stripInlineComment(trimmed)})
			continue
		}
		if goflagsPattern.MatchString(trimmed) {
			out = append(out, commandLine{line: lineNo, text: stripInlineComment(trimmed)})
		}
	}
	return out
}

func dockerInstructions(content string) []dockerInstruction {
	var out []dockerInstruction
	lines := strings.Split(content, "\n")
	var cur strings.Builder
	startLine := 0
	flush := func() {
		text := strings.TrimSpace(cur.String())
		cur.Reset()
		if text == "" {
			return
		}
		fields := strings.Fields(text)
		if len(fields) < 2 {
			return
		}
		out = append(out, dockerInstruction{line: startLine, verb: strings.ToUpper(fields[0]), text: text})
	}
	for i, raw := range lines {
		lineNo := i + 1
		trimmed := strings.TrimSpace(raw)
		if cur.Len() == 0 {
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			startLine = lineNo
		}
		if strings.HasSuffix(trimmed, "\\") {
			cur.WriteString(strings.TrimSpace(strings.TrimSuffix(trimmed, "\\")))
			cur.WriteString(" ")
			continue
		}
		cur.WriteString(trimmed)
		flush()
	}
	flush()
	return out
}

func workflowCommands(content string) []commandLine {
	var out []commandLine
	lines := strings.Split(content, "\n")
	for i := 0; i < len(lines); i++ {
		raw := lines[i]
		lineNo := i + 1
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if goflagsPattern.MatchString(trimmed) {
			out = append(out, commandLine{line: lineNo, text: stripInlineComment(trimmed)})
		}
		match := workflowRunPattern.FindStringSubmatch(raw)
		if match == nil {
			continue
		}
		indent := len(match[1])
		value := strings.TrimSpace(match[2])
		if value == "" || strings.HasPrefix(value, "#") {
			continue
		}
		if strings.HasPrefix(value, "|") || strings.HasPrefix(value, ">") {
			for j := i + 1; j < len(lines); j++ {
				next := lines[j]
				if strings.TrimSpace(next) == "" {
					continue
				}
				nextIndent := len(next) - len(strings.TrimLeft(next, " \t"))
				if nextIndent <= indent {
					break
				}
				nt := strings.TrimSpace(next)
				if strings.HasPrefix(nt, "#") {
					continue
				}
				out = append(out, commandLine{line: j + 1, text: stripInlineComment(nt)})
			}
			continue
		}
		out = append(out, commandLine{line: lineNo, text: stripInlineComment(value)})
	}
	return out
}

func joinCommandTexts(commands []commandLine) string {
	texts := make([]string, 0, len(commands))
	for _, cl := range commands {
		texts = append(texts, cl.text)
	}
	return strings.Join(texts, "\n")
}

func (c *checker) checkBinary(path string) ([]issue, error) {
	info, err := buildinfo.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var issues []issue
	issues = append(issues, c.checkBuildInfo(path, info)...)

	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	markers := make([]string, 0, len(c.forbidden)*2+1)
	for _, bad := range c.forbidden {
		markers = append(markers, bad, escapeModulePath(bad))
	}
	markers = append(markers, "internal/crypto/private")
	seen := make(map[string]bool)
	for _, marker := range markers {
		if marker == "" || seen[marker] {
			continue
		}
		seen[marker] = true
		if bytes.Contains(raw, []byte(marker)) {
			issues = append(issues, issue{Rule: "binary-forbidden-string", Path: path, Detail: fmt.Sprintf("binary contains forbidden marker %q", marker)})
		}
	}

	issues = append(issues, c.checkSymbols(path)...)
	return issues, nil
}

func (c *checker) checkBuildInfo(path string, info *buildinfo.BuildInfo) []issue {
	var issues []issue
	if info.Main.Path != "" && info.Main.Path != expectedModulePath {
		issues = append(issues, issue{Rule: "binary-module", Path: path, Detail: fmt.Sprintf("main module %q, want %q", info.Main.Path, expectedModulePath)})
	}
	for _, dep := range info.Deps {
		if bad, ok := c.forbiddenModule(dep.Path); ok {
			issues = append(issues, issue{Rule: "binary-forbidden-dep", Path: path, Detail: fmt.Sprintf("dependency %s matches forbidden %s", dep.Path, bad)})
		}
		if dep.Replace != nil {
			if bad, ok := c.forbiddenModule(dep.Replace.Path); ok {
				issues = append(issues, issue{Rule: "binary-forbidden-dep", Path: path, Detail: fmt.Sprintf("replaced dependency %s matches forbidden %s", dep.Replace.Path, bad)})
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

func isNoSymbolSectionOutput(text string) bool {
	lower := strings.ToLower(text)
	for _, marker := range noSymbolSectionText {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func (c *checker) checkSymbols(path string) []issue {
	cmd := exec.Command("go", "tool", "nm", path)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		output := strings.TrimSpace(stderr.String() + "\n" + stdout.String())
		if isNoSymbolSectionOutput(output) {
			// 剥离符号表的发布二进制（-ldflags "-s -w"）没有符号段，跳过符号扫描；
			// build info 与原始字符串扫描仍然生效，跳过不算失败。
			return nil
		}
		detail := firstLine(output)
		if detail == "" {
			detail = err.Error()
		}
		if len(detail) > 256 {
			detail = detail[:256]
		}
		return []issue{{Rule: "binary-symbol-check", Path: path, Detail: fmt.Sprintf("go tool nm failed: %v: %s", err, detail)}}
	}
	var issues []issue
	seen := make(map[string]bool)
	scanner := bufio.NewScanner(&stdout)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		for _, bad := range c.forbidden {
			if strings.Contains(line, bad) && !seen[line] {
				seen[line] = true
				issues = append(issues, issue{Rule: "binary-forbidden-symbol", Path: path, Detail: fmt.Sprintf("symbol references forbidden module %s", bad)})
			}
		}
		if strings.Contains(line, "internal/crypto/private") && !seen[line] {
			seen[line] = true
			issues = append(issues, issue{Rule: "binary-forbidden-symbol", Path: path, Detail: "symbol references internal/crypto/private"})
		}
	}
	if err := scanner.Err(); err != nil {
		issues = append(issues, issue{Rule: "binary-symbol-check", Path: path, Detail: fmt.Sprintf("scan go tool nm output: %v", err)})
	}
	return issues
}

func firstLine(text string) string {
	if idx := strings.IndexByte(text, '\n'); idx >= 0 {
		return strings.TrimSpace(text[:idx])
	}
	return strings.TrimSpace(text)
}

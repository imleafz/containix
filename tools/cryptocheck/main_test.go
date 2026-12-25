package main

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
)

func minimalRepo(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	writeFixture(t, root, "go.mod", "module "+expectedModulePath+"\n\ngo 1.27.0\n")
	writeFixture(t, root, "go.sum", "")
	writeFixture(t, root, "mise.toml", "[env]\nCGO_ENABLED = \"0\"\n")
	writeFixture(t, root, "Dockerfile", "FROM scratch\nENV CGO_ENABLED=0\nRUN go run ./tools/cryptocheck -binary /out/containix\n")
	writeFixture(t, root, ".github/workflows/ci.yml", "jobs:\n  go:\n    steps:\n      - run: mise run crypto-check\n      - run: mise run build\n")
	return root
}

func writeFixture(t *testing.T, root, rel, content string) {
	t.Helper()
	path := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", rel, err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", rel, err)
	}
}

func runFixture(t *testing.T, root string, binaries ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(root, binaries, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestCleanFixturePasses(t *testing.T) {
	root := minimalRepo(t)
	code, stdout, stderr := runFixture(t, root)
	if code != 0 {
		t.Fatalf("clean fixture failed: code=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "cryptocheck: OK") {
		t.Fatalf("unexpected stdout: %s", stdout)
	}
}

func TestRepositoryPasses(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runFixture(t, root)
	if code != 0 {
		t.Fatalf("repository failed cryptocheck: code=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
}

func TestForbiddenImportFails(t *testing.T) {
	root := minimalRepo(t)
	writeFixture(t, root, "bad.go", "package bad\n\nimport _ \"github.com/tjfoc/gmsm/sm4\"\n")
	code, _, stderr := runFixture(t, root)
	if code != 1 {
		t.Fatalf("code=%d stderr=%s, want 1", code, stderr)
	}
	if !strings.Contains(stderr, "forbidden-import") {
		t.Fatalf("missing forbidden-import: %s", stderr)
	}
}

func TestForbiddenStdlibImportsFail(t *testing.T) {
	root := minimalRepo(t)
	writeFixture(t, root, "plugin.go", "package bad\n\nimport _ \"plugin\"\n")
	code, _, stderr := runFixture(t, root)
	if code != 1 || !strings.Contains(stderr, "forbidden-import") {
		t.Fatalf("plugin import not rejected: code=%d stderr=%s", code, stderr)
	}
}

func TestSubstringsAndDocsDoNotFalsePositive(t *testing.T) {
	root := minimalRepo(t)
	writeFixture(t, root, "good.go", "package good\n\n// SM2/SM3/SM4 and gmsm are mentioned only in comments and strings.\nvar small = \"gmsm sm2 sm3 sm4\"\n")
	writeFixture(t, root, "docs/zh-CN/specs/crypto-suite-and-keyring.md", "国密 SM2/SM3/SM4 与 github.com/tjfoc/gmsm 仅作为规范文本出现。\n")
	code, stdout, stderr := runFixture(t, root)
	if code != 0 {
		t.Fatalf("false positive: code=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
}

func TestForbiddenModuleFails(t *testing.T) {
	root := minimalRepo(t)
	writeFixture(t, root, "go.mod", "module "+expectedModulePath+"\n\ngo 1.27.0\n\nrequire github.com/emmansun/gmsm v1.0.0\n")
	code, _, stderr := runFixture(t, root)
	if code != 1 || !strings.Contains(stderr, "forbidden-module") {
		t.Fatalf("forbidden module not rejected: code=%d stderr=%s", code, stderr)
	}
}

func TestReplaceDirectiveFails(t *testing.T) {
	root := minimalRepo(t)
	writeFixture(t, root, "go.mod", "module "+expectedModulePath+"\n\ngo 1.27.0\n\nreplace "+privateModulePath+" => ../private\n")
	code, _, stderr := runFixture(t, root)
	if code != 1 || !strings.Contains(stderr, "replace-directive") {
		t.Fatalf("replace directive not rejected: code=%d stderr=%s", code, stderr)
	}
}

func TestPositivePrivateBuildTagFailsNegativeGuardAllowed(t *testing.T) {
	root := minimalRepo(t)
	writeFixture(t, root, "guard_standard.go", "//go:build !"+privateBuildTag+"\n\npackage good\n")
	code, stdout, stderr := runFixture(t, root)
	if code != 0 {
		t.Fatalf("negative guard should pass: code=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	writeFixture(t, root, "guard_private.go", "//go:build "+privateBuildTag+"\n\npackage good\n")
	code, _, stderr = runFixture(t, root)
	if code != 1 || !strings.Contains(stderr, "private-build-tag") {
		t.Fatalf("positive private tag not rejected: code=%d stderr=%s", code, stderr)
	}

	writeFixture(t, root, "guard_private.go", "//go:build !"+privateBuildTag+" || linux\n\npackage good\n")
	code, _, stderr = runFixture(t, root)
	if code != 1 || !strings.Contains(stderr, "private-build-tag") {
		t.Fatalf("disjunctive private tag not rejected: code=%d stderr=%s", code, stderr)
	}
}

func TestBuildConfigRules(t *testing.T) {
	root := minimalRepo(t)
	writeFixture(t, root, "mise.toml", "[env]\nCGO_ENABLED = \"0\"\n[tasks.build]\nrun = \"go build -tags foo ./...\"\n")
	code, _, stderr := runFixture(t, root)
	if code != 1 || !strings.Contains(stderr, "build-tags") {
		t.Fatalf("-tags in mise not rejected: code=%d stderr=%s", code, stderr)
	}

	root = minimalRepo(t)
	writeFixture(t, root, "Dockerfile", "FROM scratch\nENV CGO_ENABLED=0\n")
	code, _, stderr = runFixture(t, root)
	if code != 1 || !strings.Contains(stderr, "binary-check-missing") {
		t.Fatalf("missing Dockerfile cryptocheck not rejected: code=%d stderr=%s", code, stderr)
	}

	root = minimalRepo(t)
	writeFixture(t, root, ".github/workflows/ci.yml", "jobs:\n  go:\n    steps:\n      - run: mise run build\n")
	code, _, stderr = runFixture(t, root)
	if code != 1 || !strings.Contains(stderr, "binary-check-missing") {
		t.Fatalf("missing CI crypto-check not rejected: code=%d stderr=%s", code, stderr)
	}

	root = minimalRepo(t)
	writeFixture(t, root, "mise.toml", "[env]\nCGO_ENABLED = \"1\"\n")
	code, _, stderr = runFixture(t, root)
	if code != 1 || !strings.Contains(stderr, "cgo-disabled") {
		t.Fatalf("CGO_ENABLED=1 not rejected: code=%d stderr=%s", code, stderr)
	}
}

func TestGoWorkAndVendorRejected(t *testing.T) {
	root := minimalRepo(t)
	writeFixture(t, root, "go.work", "go 1.27\n")
	code, _, stderr := runFixture(t, root)
	if code != 1 || !strings.Contains(stderr, "go-work") {
		t.Fatalf("go.work not rejected: code=%d stderr=%s", code, stderr)
	}

	root = minimalRepo(t)
	if err := os.MkdirAll(filepath.Join(root, "vendor"), 0o755); err != nil {
		t.Fatal(err)
	}
	code, _, stderr = runFixture(t, root)
	if code != 1 || !strings.Contains(stderr, "vendor-dir") {
		t.Fatalf("vendor dir not rejected: code=%d stderr=%s", code, stderr)
	}
}

func TestBuildInfoChecks(t *testing.T) {
	clean := &debug.BuildInfo{
		Main: debug.Module{Path: expectedModulePath},
		Settings: []debug.BuildSetting{
			{Key: "CGO_ENABLED", Value: "0"},
		},
	}
	if issues := checkBuildInfo("bin", clean); len(issues) != 0 {
		t.Fatalf("unexpected benign build info issues: %v", issues)
	}

	badDep := *clean
	badDep.Deps = []*debug.Module{{Path: "github.com/tjfoc/gmsm"}}
	if issues := checkBuildInfo("bin", &badDep); len(issues) != 1 || issues[0].Rule != "binary-forbidden-dep" {
		t.Fatalf("unexpected forbidden dep issues: %v", issues)
	}

	badTag := *clean
	badTag.Settings = []debug.BuildSetting{{Key: "CGO_ENABLED", Value: "0"}, {Key: "-tags", Value: privateBuildTag}}
	issues := checkBuildInfo("bin", &badTag)
	if len(issues) < 2 || issues[0].Rule != "binary-private-tag" {
		t.Fatalf("unexpected private tag issues: %v", issues)
	}

	badCGO := *clean
	badCGO.Settings = []debug.BuildSetting{{Key: "CGO_ENABLED", Value: "1"}}
	if issues := checkBuildInfo("bin", &badCGO); len(issues) != 1 || issues[0].Rule != "binary-cgo-enabled" {
		t.Fatalf("unexpected cgo issues: %v", issues)
	}

	badModule := *clean
	badModule.Main = debug.Module{Path: "example.com/other"}
	if issues := checkBuildInfo("bin", &badModule); len(issues) != 1 || issues[0].Rule != "binary-module" {
		t.Fatalf("unexpected module issues: %v", issues)
	}
}

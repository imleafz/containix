package main

import (
	"bytes"
	"os"
	"os/exec"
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
	writeFixture(t, root, "mise.toml", "[env]\nCGO_ENABLED = \"0\"\n\n[tasks.crypto-check]\nrun = \"go run ./tools/cryptocheck\"\n\n[tasks.build]\nrun = [\n  \"go build -o dist/app ./cmd/app\",\n]\n")
	writeFixture(t, root, "Dockerfile", "FROM scratch\nENV CGO_ENABLED=0\nRUN go run ./tools/cryptocheck -binary-only -binary /out/containix\n")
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

func runCfg(t *testing.T, cfg config) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(cfg, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func runRoot(t *testing.T, root string) (int, string, string) {
	t.Helper()
	return runCfg(t, config{root: root})
}

func requireGit(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
}

func runCommand(t *testing.T, dir string, name string, args ...string) string {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s failed: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return string(out)
}

func buildProbeBinary(t *testing.T, root, outRel string, files map[string]string, ldflags string) string {
	t.Helper()
	for rel, content := range files {
		writeFixture(t, root, rel, content)
	}
	args := []string{"build", "-trimpath"}
	if ldflags != "" {
		args = append(args, "-ldflags", ldflags)
	}
	args = append(args, "-o", outRel, "./cmd/probe")
	runCommand(t, root, "go", args...)
	return filepath.Join(root, outRel)
}

func TestCleanFixturePasses(t *testing.T) {
	root := minimalRepo(t)
	code, stdout, stderr := runRoot(t, root)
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
	code, stdout, stderr := runRoot(t, root)
	if code != 0 {
		t.Fatalf("repository failed cryptocheck: code=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
}

func TestDockerfileUsesBinaryOnly(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(root, "Dockerfile"))
	if err != nil {
		t.Fatal(err)
	}
	content := string(data)
	if !strings.Contains(content, "tools/cryptocheck -binary-only -binary /out/containix -binary /out/containix-agent") {
		t.Fatalf("Dockerfile must invoke cryptocheck with -binary-only on both binaries:\n%s", content)
	}
}

func TestDockerBuildStageSimulation(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "go.mod", "module "+expectedModulePath+"\n\ngo 1.27.0\n")
	writeFixture(t, root, "go.sum", "")
	writeFixture(t, root, "cmd/probe/main.go", "package main\n\nfunc main() {}\n")
	toolSource, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	writeFixture(t, root, "tools/cryptocheck/main.go", string(toolSource))
	runCommand(t, root, "go", "build", "-trimpath", "-o", "out/probe", "./cmd/probe")
	// 该目录精确模拟 Dockerfile build stage 的 COPY 集合：只有 go.mod/go.sum/
	// cmd/tools/cryptocheck（无 mise.toml/Dockerfile/.github/workflows）。
	cmd := exec.Command("go", "run", "./tools/cryptocheck", "-binary-only", "-binary", "out/probe")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("binary-only mode must pass in minimal Docker build stage: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "binary-only") {
		t.Fatalf("unexpected binary-only output: %s", out)
	}
	// 无 -binary-only 时应当因缺少构建配置失败，证明显式模式是必需的。
	cmd = exec.Command("go", "run", "./tools/cryptocheck", "-binary", "out/probe")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	out, err = cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("full mode unexpectedly passed without build configs:\n%s", out)
	}
	if !strings.Contains(string(out), "missing-build-config") {
		t.Fatalf("expected missing-build-config failure, got:\n%s", out)
	}
}

func TestBinaryOnlyRequiresBinary(t *testing.T) {
	root := minimalRepo(t)
	code, _, stderr := runCfg(t, config{root: root, binaryOnly: true})
	if code != 2 || !strings.Contains(stderr, "requires at least one -binary") {
		t.Fatalf("binary-only without binary: code=%d stderr=%s", code, stderr)
	}
}

func TestForbiddenImportFails(t *testing.T) {
	root := minimalRepo(t)
	writeFixture(t, root, "bad.go", "package bad\n\nimport _ \"github.com/tjfoc/gmsm/sm4\"\n")
	code, _, stderr := runRoot(t, root)
	if code != 1 {
		t.Fatalf("code=%d stderr=%s, want 1", code, stderr)
	}
	if !strings.Contains(stderr, "forbidden-import") {
		t.Fatalf("missing forbidden-import: %s", stderr)
	}
}

func TestForbiddenStdlibImportsFail(t *testing.T) {
	for _, imp := range []string{"plugin", "unsafe", "C"} {
		t.Run(imp, func(t *testing.T) {
			root := minimalRepo(t)
			writeFixture(t, root, "bad.go", "package bad\n\nimport _ \""+imp+"\"\n")
			code, _, stderr := runRoot(t, root)
			if code != 1 || !strings.Contains(stderr, "forbidden-import") {
				t.Fatalf("import %q not rejected: code=%d stderr=%s", imp, code, stderr)
			}
		})
	}
}

func TestSubstringsAndDocsDoNotFalsePositive(t *testing.T) {
	root := minimalRepo(t)
	writeFixture(t, root, "good.go", "package good\n\n// SM2/SM3/SM4 and gmsm are mentioned only in comments and strings.\nvar small = \"gmsm sm2 sm3 sm4\"\n")
	writeFixture(t, root, "docs/zh-CN/specs/crypto-suite-and-keyring.md", "国密 SM2/SM3/SM4 与 github.com/tjfoc/gmsm 仅作为规范文本出现。\n")
	code, stdout, stderr := runRoot(t, root)
	if code != 0 {
		t.Fatalf("false positive: code=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
}

func TestForbiddenModuleFails(t *testing.T) {
	root := minimalRepo(t)
	writeFixture(t, root, "go.mod", "module "+expectedModulePath+"\n\ngo 1.27.0\n\nrequire github.com/emmansun/gmsm v1.0.0\n")
	code, _, stderr := runRoot(t, root)
	if code != 1 || !strings.Contains(stderr, "forbidden-module") {
		t.Fatalf("forbidden module not rejected: code=%d stderr=%s", code, stderr)
	}
}

func TestGoSumUppercaseEscaping(t *testing.T) {
	cases := []string{
		"github.com/ZZMarquis/gm v1.0.0 h1:abc",
		"github.com/!z!z!marquis/gm v1.0.0 h1:abc",
	}
	for _, line := range cases {
		t.Run(line, func(t *testing.T) {
			root := minimalRepo(t)
			writeFixture(t, root, "go.sum", line+"\n")
			code, _, stderr := runRoot(t, root)
			if code != 1 || !strings.Contains(stderr, "forbidden-module") {
				t.Fatalf("escaped/original forbidden module not rejected: code=%d stderr=%s", code, stderr)
			}
		})
	}
	t.Run("overlong go.sum line does not hide following module", func(t *testing.T) {
		root := minimalRepo(t)
		writeFixture(t, root, "go.sum", strings.Repeat("x", 70*1024)+"\n"+cases[0]+"\n")
		code, _, stderr := runRoot(t, root)
		if code != 1 || !strings.Contains(stderr, "forbidden-module") {
			t.Fatalf("forbidden module after overlong go.sum line not rejected: code=%d stderr=%s", code, stderr)
		}
	})
	root := minimalRepo(t)
	writeFixture(t, root, "go.sum", "github.com/smallstep/certificates v1.0.0 h1:abc\n")
	if code, _, stderr := runRoot(t, root); code != 0 {
		t.Fatalf("legitimate lowercase module rejected: code=%d stderr=%s", code, stderr)
	}
	if got, want := unescapeModulePath("github.com/!z!z!marquis/gm"), "github.com/ZZMarquis/gm"; got != want {
		t.Fatalf("unescapeModulePath = %q, want %q", got, want)
	}
	if got, want := escapeModulePath("github.com/ZZMarquis/gm"), "github.com/!z!z!marquis/gm"; got != want {
		t.Fatalf("escapeModulePath = %q, want %q", got, want)
	}
}

func TestGoModUppercaseEscaping(t *testing.T) {
	for _, mod := range []string{"github.com/!z!z!marquis/gm", "github.com/ZZMarquis/gm"} {
		t.Run(mod, func(t *testing.T) {
			root := minimalRepo(t)
			writeFixture(t, root, "go.mod", "module "+expectedModulePath+"\n\ngo 1.27.0\n\nrequire "+mod+" v1.0.0\n")
			code, _, stderr := runRoot(t, root)
			if code != 1 || !strings.Contains(stderr, "forbidden-module") {
				t.Fatalf("go.mod module %q not rejected: code=%d stderr=%s", mod, code, stderr)
			}
		})
	}
}

func TestReplaceDirectiveFails(t *testing.T) {
	root := minimalRepo(t)
	writeFixture(t, root, "go.mod", "module "+expectedModulePath+"\n\ngo 1.27.0\n\nreplace "+privateModulePlaceholder+" => ../private\n")
	code, _, stderr := runRoot(t, root)
	if code != 1 || !strings.Contains(stderr, "replace-directive") {
		t.Fatalf("replace directive not rejected: code=%d stderr=%s", code, stderr)
	}
}

func TestPrivatePlaceholderAndConfigurableForbiddenModule(t *testing.T) {
	root := minimalRepo(t)
	writeFixture(t, root, "bad.go", "package bad\n\nimport _ \"private.containix.invalid/containix-private/sm4\"\n")
	code, _, stderr := runRoot(t, root)
	if code != 1 || !strings.Contains(stderr, "forbidden-import") {
		t.Fatalf("reserved private placeholder not rejected: code=%d stderr=%s", code, stderr)
	}

	root = minimalRepo(t)
	writeFixture(t, root, "bad.go", "package bad\n\nimport _ \"example.invalid/custom-private/sm4\"\n")
	if code, _, stderr := runRoot(t, root); code != 0 {
		t.Fatalf("custom prefix should pass without config: code=%d stderr=%s", code, stderr)
	}
	code, _, stderr = runCfg(t, config{root: root, forbidModules: []string{"example.invalid/custom-private"}})
	if code != 1 || !strings.Contains(stderr, "forbidden-import") {
		t.Fatalf("configured forbidden prefix not rejected: code=%d stderr=%s", code, stderr)
	}
	code, _, stderr = runCfg(t, config{root: root, forbidModules: []string{"example.invalid/custom-private/"}})
	if code != 1 || !strings.Contains(stderr, "forbidden-import") {
		t.Fatalf("trailing-slash forbidden prefix not normalized: code=%d stderr=%s", code, stderr)
	}
}

func TestBuildConstraintHeaderEdgeCases(t *testing.T) {
	t.Run("BOM positive build tag rejected", func(t *testing.T) {
		root := minimalRepo(t)
		writeFixture(t, root, "bom.go", "\xEF\xBB\xBF//go:build "+privateBuildTag+"\n\npackage bad\n")
		code, _, stderr := runRoot(t, root)
		if code != 1 || !strings.Contains(stderr, "private-build-tag") {
			t.Fatalf("BOM positive tag not rejected: code=%d stderr=%s", code, stderr)
		}
	})
	t.Run("BOM negative guard allowed", func(t *testing.T) {
		root := minimalRepo(t)
		writeFixture(t, root, "bom.go", "\xEF\xBB\xBF//go:build !"+privateBuildTag+"\n\npackage good\n")
		if code, stdout, stderr := runRoot(t, root); code != 0 {
			t.Fatalf("BOM negative guard rejected: code=%d stdout=%s stderr=%s", code, stdout, stderr)
		}
	})
	t.Run("overlong first line does not hide following tag", func(t *testing.T) {
		root := minimalRepo(t)
		content := "// " + strings.Repeat("x", 70*1024) + "\n//go:build " + privateBuildTag + "\n\npackage bad\n"
		writeFixture(t, root, "long.go", content)
		code, _, stderr := runRoot(t, root)
		if code != 1 || !strings.Contains(stderr, "private-build-tag") {
			t.Fatalf("tag after overlong first line not rejected: code=%d stderr=%s", code, stderr)
		}
	})
	t.Run("block comment containing package does not stop header", func(t *testing.T) {
		root := minimalRepo(t)
		writeFixture(t, root, "block.go", "/*\npackage fake\n*/\n//go:build "+privateBuildTag+"\n\npackage bad\n")
		code, _, stderr := runRoot(t, root)
		if code != 1 || !strings.Contains(stderr, "private-build-tag") {
			t.Fatalf("block comment package text hid tag: code=%d stderr=%s", code, stderr)
		}
	})
	t.Run("line comment containing package does not stop header", func(t *testing.T) {
		root := minimalRepo(t)
		writeFixture(t, root, "line.go", "// package fake\n//go:build "+privateBuildTag+"\n\npackage bad\n")
		code, _, stderr := runRoot(t, root)
		if code != 1 || !strings.Contains(stderr, "private-build-tag") {
			t.Fatalf("line comment package text hid tag: code=%d stderr=%s", code, stderr)
		}
	})
	t.Run("tag inside block comment is not a build constraint", func(t *testing.T) {
		root := minimalRepo(t)
		writeFixture(t, root, "comment.go", "/*\n//go:build "+privateBuildTag+"\npackage fake\n*/\npackage good\n")
		if code, stdout, stderr := runRoot(t, root); code != 0 {
			t.Fatalf("tag inside block comment false-positive: code=%d stdout=%s stderr=%s", code, stdout, stderr)
		}
	})
	t.Run("block comment with package only is allowed", func(t *testing.T) {
		root := minimalRepo(t)
		writeFixture(t, root, "comment.go", "/* package fake */\npackage good\n")
		if code, stdout, stderr := runRoot(t, root); code != 0 {
			t.Fatalf("block comment package false-positive: code=%d stdout=%s stderr=%s", code, stdout, stderr)
		}
	})
}

func TestBuildConstraintsStrictPrivateGuard(t *testing.T) {
	allowed := []string{
		"//go:build !" + privateBuildTag,
		"//go:build linux && !" + privateBuildTag,
		"//go:build !" + privateBuildTag + " && (linux || darwin)",
	}
	for _, constraint := range allowed {
		t.Run("allow_"+constraint, func(t *testing.T) {
			root := minimalRepo(t)
			writeFixture(t, root, "guard.go", constraint+"\n\npackage good\n")
			if code, stdout, stderr := runRoot(t, root); code != 0 {
				t.Fatalf("negative guard should pass: code=%d stdout=%s stderr=%s", code, stdout, stderr)
			}
		})
	}
	rejected := []string{
		"//go:build " + privateBuildTag,
		"//go:build " + privateBuildTag + " && amd64 && !arm64",
		"//go:build !" + privateBuildTag + " || linux",
		"//go:build !(" + privateBuildTag + ")",
		"//go:build " + privateBuildTag + " || amd64",
		"//go:build linux && (" + privateBuildTag + " || arm64)",
		"//go:build amd64 && (" + privateBuildTag + " && !arm64)",
		"//go:build !(" + privateBuildTag + " && linux)",
		"//go:build !(!(" + privateBuildTag + "))",
	}
	for _, constraint := range rejected {
		t.Run("reject_"+constraint, func(t *testing.T) {
			root := minimalRepo(t)
			writeFixture(t, root, "guard.go", constraint+"\n\npackage good\n")
			code, _, stderr := runRoot(t, root)
			if code != 1 || !strings.Contains(stderr, "private-build-tag") {
				t.Fatalf("constraint %q not rejected: code=%d stderr=%s", constraint, code, stderr)
			}
		})
	}
}

func TestGoFilesInCryptoGMAndDistAreScannedByDefault(t *testing.T) {
	cases := []string{"crypto-gm/sm4.go", "dist/evil.go", "bin/evil.go", ".tmp/evil.go"}
	for _, rel := range cases {
		t.Run(rel, func(t *testing.T) {
			root := minimalRepo(t)
			writeFixture(t, root, rel, "package bad\n\nimport _ \"github.com/tjfoc/gmsm/sm4\"\n")
			code, _, stderr := runRoot(t, root)
			if code != 1 || !strings.Contains(stderr, "forbidden-import") || !strings.Contains(stderr, rel) {
				t.Fatalf("%s not scanned: code=%d stderr=%s", rel, code, stderr)
			}
		})
	}
}

func TestLocalDevSkipsCryptoGMOnlyWhenIgnoredAndUntracked(t *testing.T) {
	requireGit(t)
	root := minimalRepo(t)
	runCommand(t, root, "git", "init", "-q")
	writeFixture(t, root, ".gitignore", "crypto-gm/\n")
	writeFixture(t, root, "crypto-gm/sm4.go", "package bad\n\nimport _ \"github.com/tjfoc/gmsm/sm4\"\n")

	if code, _, stderr := runRoot(t, root); code != 1 || !strings.Contains(stderr, "forbidden-import") {
		t.Fatalf("default mode must scan untracked crypto-gm: code=%d stderr=%s", code, stderr)
	}
	if code, stdout, stderr := runCfg(t, config{root: root, localDev: true}); code != 0 {
		t.Fatalf("local-dev should skip ignored+untracked crypto-gm: code=%d stdout=%s stderr=%s", code, stdout, stderr)
	}

	// 强制跟踪后即使带 -local-dev 也必须扫描并失败。
	runCommand(t, root, "git", "add", "-f", "crypto-gm/sm4.go")
	code, _, stderr := runCfg(t, config{root: root, localDev: true})
	if code != 1 || !strings.Contains(stderr, "forbidden-import") {
		t.Fatalf("tracked crypto-gm must be scanned even with -local-dev: code=%d stderr=%s", code, stderr)
	}

	root = minimalRepo(t)
	runCommand(t, root, "git", "init", "-q")
	writeFixture(t, root, "crypto-gm/sm4.go", "package bad\n\nimport _ \"github.com/tjfoc/gmsm/sm4\"\n")
	code, _, stderr = runCfg(t, config{root: root, localDev: true})
	if code != 1 || !strings.Contains(stderr, "forbidden-import") {
		t.Fatalf("not-ignored crypto-gm must be scanned even with -local-dev: code=%d stderr=%s", code, stderr)
	}
}

func TestBuildConfigRules(t *testing.T) {
	t.Run("mise -tags rejected", func(t *testing.T) {
		root := minimalRepo(t)
		writeFixture(t, root, "mise.toml", "[env]\nCGO_ENABLED = \"0\"\n[tasks.build]\nrun = \"go build -tags foo ./...\"\n")
		code, _, stderr := runRoot(t, root)
		if code != 1 || !strings.Contains(stderr, "build-tags") {
			t.Fatalf("-tags in mise not rejected: code=%d stderr=%s", code, stderr)
		}
	})
	t.Run("GOFLAGS -tags rejected", func(t *testing.T) {
		for _, rel := range []string{"mise.toml", "Dockerfile", ".github/workflows/ci.yml"} {
			t.Run(rel, func(t *testing.T) {
				root := minimalRepo(t)
				switch rel {
				case "mise.toml":
					writeFixture(t, root, rel, "[env]\nCGO_ENABLED = \"0\"\nGOFLAGS = \"-tags=foo\"\n[tasks.build]\nrun = \"go build ./...\"\n")
				case "Dockerfile":
					writeFixture(t, root, rel, "FROM scratch\nENV CGO_ENABLED=0\nENV GOFLAGS=-tags=foo\nRUN go run ./tools/cryptocheck -binary-only -binary /out/containix\n")
				case ".github/workflows/ci.yml":
					writeFixture(t, root, rel, "jobs:\n  go:\n    steps:\n      - run: mise run crypto-check\n      - run: mise run build\n      - run: GOFLAGS=-tags=foo go build ./...\n")
				}
				code, _, stderr := runRoot(t, root)
				if code != 1 || !strings.Contains(stderr, "build-tags") {
					t.Fatalf("GOFLAGS -tags in %s not rejected: code=%d stderr=%s", rel, code, stderr)
				}
			})
		}
	})
	t.Run("comments do not trigger", func(t *testing.T) {
		root := minimalRepo(t)
		writeFixture(t, root, "mise.toml", "[env]\nCGO_ENABLED = \"0\"\n# run = \"go build -tags foo "+privateModulePlaceholder+" github.com/tjfoc/gmsm\"\n[tasks.build]\nrun = \"go build ./...\"\n")
		writeFixture(t, root, "Dockerfile", "FROM scratch\nENV CGO_ENABLED=0\n# RUN go run ./tools/cryptocheck -binary -tags foo "+privateBuildTag+"\nRUN go run ./tools/cryptocheck -binary-only -binary /out/containix\n")
		writeFixture(t, root, ".github/workflows/ci.yml", "jobs:\n  go:\n    steps:\n      - run: mise run crypto-check\n      - run: mise run build\n      # - run: go build -tags foo "+privateModulePlaceholder+"\n")
		if code, stdout, stderr := runRoot(t, root); code != 0 {
			t.Fatalf("comment lines caused false positive: code=%d stdout=%s stderr=%s", code, stdout, stderr)
		}
	})
	t.Run("comments cannot satisfy required commands", func(t *testing.T) {
		root := minimalRepo(t)
		writeFixture(t, root, ".github/workflows/ci.yml", "jobs:\n  go:\n    steps:\n      # - run: mise run crypto-check\n      - run: mise run build\n")
		code, _, stderr := runRoot(t, root)
		if code != 1 || !strings.Contains(stderr, "binary-check-missing") {
			t.Fatalf("commented crypto-check should not satisfy CI requirement: code=%d stderr=%s", code, stderr)
		}

		root = minimalRepo(t)
		writeFixture(t, root, "Dockerfile", "FROM scratch\nENV CGO_ENABLED=0\n# RUN go run ./tools/cryptocheck -binary-only -binary /out/containix\n")
		code, _, stderr = runRoot(t, root)
		if code != 1 || !strings.Contains(stderr, "binary-check-missing") {
			t.Fatalf("commented Dockerfile check should not satisfy requirement: code=%d stderr=%s", code, stderr)
		}
	})
	t.Run("Dockerfile cryptocheck requires binary-only", func(t *testing.T) {
		root := minimalRepo(t)
		writeFixture(t, root, "Dockerfile", "FROM scratch\nENV CGO_ENABLED=0\nRUN go run ./tools/cryptocheck -binary /out/containix\n")
		code, _, stderr := runRoot(t, root)
		if code != 1 || !strings.Contains(stderr, "binary-check-mode") {
			t.Fatalf("Dockerfile missing -binary-only not rejected: code=%d stderr=%s", code, stderr)
		}
	})
	t.Run("Dockerfile missing cryptocheck", func(t *testing.T) {
		root := minimalRepo(t)
		writeFixture(t, root, "Dockerfile", "FROM scratch\nENV CGO_ENABLED=0\n")
		code, _, stderr := runRoot(t, root)
		if code != 1 || !strings.Contains(stderr, "binary-check-missing") {
			t.Fatalf("missing Dockerfile cryptocheck not rejected: code=%d stderr=%s", code, stderr)
		}
	})
	t.Run("CI missing build", func(t *testing.T) {
		root := minimalRepo(t)
		writeFixture(t, root, ".github/workflows/ci.yml", "jobs:\n  go:\n    steps:\n      - run: mise run crypto-check\n")
		code, _, stderr := runRoot(t, root)
		if code != 1 || !strings.Contains(stderr, "binary-check-missing") {
			t.Fatalf("missing CI build not rejected: code=%d stderr=%s", code, stderr)
		}
	})
	t.Run("CGO enabled rejected", func(t *testing.T) {
		root := minimalRepo(t)
		writeFixture(t, root, "mise.toml", "[env]\nCGO_ENABLED = \"1\"\n")
		code, _, stderr := runRoot(t, root)
		if code != 1 || !strings.Contains(stderr, "cgo-disabled") {
			t.Fatalf("CGO_ENABLED=1 not rejected: code=%d stderr=%s", code, stderr)
		}
	})
	t.Run("forbidden module in build config", func(t *testing.T) {
		root := minimalRepo(t)
		writeFixture(t, root, "mise.toml", "[env]\nCGO_ENABLED = \"0\"\n[tasks.build]\nrun = \"go build github.com/emmansun/gmsm ./...\"\n")
		code, _, stderr := runRoot(t, root)
		if code != 1 || !strings.Contains(stderr, "forbidden-module") {
			t.Fatalf("forbidden module in mise not rejected: code=%d stderr=%s", code, stderr)
		}
	})
}

func TestGoWorkAndVendorRejected(t *testing.T) {
	root := minimalRepo(t)
	writeFixture(t, root, "go.work", "go 1.27\n")
	code, _, stderr := runRoot(t, root)
	if code != 1 || !strings.Contains(stderr, "go-work") {
		t.Fatalf("go.work not rejected: code=%d stderr=%s", code, stderr)
	}

	root = minimalRepo(t)
	if err := os.MkdirAll(filepath.Join(root, "vendor"), 0o755); err != nil {
		t.Fatal(err)
	}
	code, _, stderr = runRoot(t, root)
	if code != 1 || !strings.Contains(stderr, "vendor-dir") {
		t.Fatalf("vendor dir not rejected: code=%d stderr=%s", code, stderr)
	}
}

func TestBuildInfoChecks(t *testing.T) {
	c, err := newChecker(config{root: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	clean := &debug.BuildInfo{
		Main: debug.Module{Path: expectedModulePath},
		Settings: []debug.BuildSetting{
			{Key: "CGO_ENABLED", Value: "0"},
		},
	}
	if issues := c.checkBuildInfo("bin", clean); len(issues) != 0 {
		t.Fatalf("unexpected benign build info issues: %v", issues)
	}

	badDep := *clean
	badDep.Deps = []*debug.Module{{Path: "github.com/tjfoc/gmsm"}}
	if issues := c.checkBuildInfo("bin", &badDep); len(issues) != 1 || issues[0].Rule != "binary-forbidden-dep" {
		t.Fatalf("unexpected forbidden dep issues: %v", issues)
	}

	escapedDep := *clean
	escapedDep.Deps = []*debug.Module{{Path: "github.com/!z!z!marquis/gm"}}
	if issues := c.checkBuildInfo("bin", &escapedDep); len(issues) != 1 || issues[0].Rule != "binary-forbidden-dep" {
		t.Fatalf("escaped forbidden dep not detected: %v", issues)
	}

	badTag := *clean
	badTag.Settings = []debug.BuildSetting{{Key: "CGO_ENABLED", Value: "0"}, {Key: "-tags", Value: privateBuildTag}}
	issues := c.checkBuildInfo("bin", &badTag)
	if len(issues) < 2 || issues[0].Rule != "binary-private-tag" {
		t.Fatalf("unexpected private tag issues: %v", issues)
	}

	badCGO := *clean
	badCGO.Settings = []debug.BuildSetting{{Key: "CGO_ENABLED", Value: "1"}}
	if issues := c.checkBuildInfo("bin", &badCGO); len(issues) != 1 || issues[0].Rule != "binary-cgo-enabled" {
		t.Fatalf("unexpected cgo issues: %v", issues)
	}

	badModule := *clean
	badModule.Main = debug.Module{Path: "example.com/other"}
	if issues := c.checkBuildInfo("bin", &badModule); len(issues) != 1 || issues[0].Rule != "binary-module" {
		t.Fatalf("unexpected module issues: %v", issues)
	}
}

func TestBinaryRawStringAndSymbolChecks(t *testing.T) {
	t.Run("raw forbidden string fails binary-only", func(t *testing.T) {
		root := t.TempDir()
		writeFixture(t, root, "go.mod", "module "+expectedModulePath+"\n\ngo 1.27.0\n")
		bin := buildProbeBinary(t, root, "out/probe", map[string]string{
			"cmd/probe/main.go": "package main\n\nimport \"fmt\"\n\nvar marker = \"github.com/tjfoc/gmsm\"\n\nfunc main() { fmt.Println(marker) }\n",
		}, "")
		code, stdout, stderr := runCfg(t, config{root: root, binaries: []string{bin}, binaryOnly: true})
		if code != 1 || !strings.Contains(stderr, "binary-forbidden-string") {
			t.Fatalf("raw forbidden string not detected: code=%d stdout=%s stderr=%s", code, stdout, stderr)
		}
	})

	t.Run("forbidden private symbol detected and stripped binary skipped cleanly", func(t *testing.T) {
		root := t.TempDir()
		writeFixture(t, root, "go.mod", "module "+expectedModulePath+"\n\ngo 1.27.0\n")
		files := map[string]string{
			"internal/crypto/private/demo/demo.go": "package demo\n\n//go:noinline\nfunc Marker() string { return \"ok\" }\n",
			"cmd/probe/main.go":                    "package main\n\nimport (\n\t\"fmt\"\n\n\t\"" + expectedModulePath + "/internal/crypto/private/demo\"\n)\n\nfunc main() { fmt.Println(demo.Marker()) }\n",
		}
		unstripped := buildProbeBinary(t, root, "out/unstripped", files, "")
		code, _, stderr := runCfg(t, config{root: root, binaries: []string{unstripped}, binaryOnly: true})
		if code != 1 || !strings.Contains(stderr, "binary-forbidden-symbol") {
			t.Fatalf("forbidden symbol not detected: code=%d stderr=%s", code, stderr)
		}

		stripped := buildProbeBinary(t, root, "out/stripped", nil, "-s -w")
		c, err := newChecker(config{root: root})
		if err != nil {
			t.Fatal(err)
		}
		if issues := c.checkSymbols(stripped); len(issues) != 0 {
			t.Fatalf("stripped binary should skip symbol scan cleanly: %v", issues)
		}

		text := filepath.Join(root, "not-a-binary.txt")
		if err := os.WriteFile(text, []byte("hello\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		issues := c.checkSymbols(text)
		if len(issues) != 1 || issues[0].Rule != "binary-symbol-check" {
			t.Fatalf("go tool nm execution error must be reported: %v", issues)
		}
		if !isNoSymbolSectionOutput("reading x: no symbol section\nreading x: no symbols") {
			t.Fatal("no-symbol output not recognized")
		}
		if isNoSymbolSectionOutput("open x: unrecognized object file") {
			t.Fatal("unrecognized object file must not be treated as no-symbol section")
		}
	})
}

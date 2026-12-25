package fakehelm

import (
	"bufio"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

//go:embed testdata/fakehelmbinary.go
var fakeBinarySource []byte

// Config 是假 helm 可执行文件的行为配置（JSON 写入后经 FAKE_HELM_CONFIG 传入）。
// 规则按声明顺序匹配，首个命中生效；未命中时使用 Default，再否则内置 version
// 默认响应（version --short/--template/默认），其他子命令退出 1 并写 stderr。
type Config struct {
	Rules   []ExecRule    `json:"rules,omitempty"`
	Default *ExecResponse `json:"default,omitempty"`
	LogFile string        `json:"logFile,omitempty"`
	Version string        `json:"version,omitempty"`
}

// ExecRule 是假可执行文件的匹配规则（与进程内 Rule 语义一致）。
type ExecRule struct {
	Name        string       `json:"name,omitempty"`
	ArgsPrefix  []string     `json:"argsPrefix,omitempty"`
	ArgsContain []string     `json:"argsContain,omitempty"`
	ArgsEqual   []string     `json:"argsEqual,omitempty"`
	Response    ExecResponse `json:"response"`
}

// ExecResponse 是假可执行文件的响应模板。
type ExecResponse struct {
	Stdout   string `json:"stdout,omitempty"`
	Stderr   string `json:"stderr,omitempty"`
	ExitCode int    `json:"exitCode,omitempty"`
	// DelayMs 在输出前休眠（毫秒）；适配器超时应能终止进程。
	DelayMs int `json:"delayMs,omitempty"`
	// Hang 为 true 时进程一直休眠直到被信号/父进程终止（模拟卡死与进程组清理）。
	Hang bool `json:"hang,omitempty"`
}

// Invocation 是假可执行文件记录的一次真实进程调用。
type Invocation struct {
	Time string   `json:"time"`
	Argv []string `json:"argv"`
	Env  []string `json:"env"`
	Cwd  string   `json:"cwd"`
}

// Args 返回去掉 argv[0] 后的 Helm 参数数组。
func (inv Invocation) Args() []string {
	if len(inv.Argv) <= 1 {
		return nil
	}
	return inv.Argv[1:]
}

// EnvValue 返回给定环境变量的值（后出现者覆盖先出现者）。
func (inv Invocation) EnvValue(key string) (string, bool) {
	prefix := key + "="
	value := ""
	found := false
	for _, entry := range inv.Env {
		if strings.HasPrefix(entry, prefix) {
			value = strings.TrimPrefix(entry, prefix)
			found = true
		}
	}
	return value, found
}

// DefaultConfig 返回带离线 `helm version` 行为与日志路径的初始配置。
func DefaultConfig(logFile string) Config {
	return Config{
		Version: DefaultVersion,
		LogFile: logFile,
	}
}

// WriteConfig 将配置以 0600 写入 path 并返回 path；调用方通常传 t.TempDir() 下路径。
func WriteConfig(t testing.TB, path string, cfg Config) string {
	t.Helper()
	if filepath.Dir(path) != "." {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("fakehelm: mkdir config dir: %v", err)
		}
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatalf("fakehelm: marshal config: %v", err)
	}
	data = append(data, '\n')
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("fakehelm: write config %s: %v", path, err)
	}
	return path
}

// ExecEnv 返回运行假可执行文件所需的最小环境变量集合；下游适配器若净化环境，
// 必须显式放行这两个变量（或把 LogFile 写入配置文件）。
func ExecEnv(configPath, logPath string) []string {
	env := []string{}
	if configPath != "" {
		env = append(env, "FAKE_HELM_CONFIG="+configPath)
	}
	if logPath != "" {
		env = append(env, "FAKE_HELM_LOG="+logPath)
	}
	return env
}

// BuildExecutable 在 dir 下构建独立的假 helm 可执行文件（纯 Go、CGO_ENABLED=0、
// 无网络/模块下载）并返回二进制路径。构建需要本机 go 工具链；缺失时跳过测试。
func BuildExecutable(t testing.TB, dir string) string {
	t.Helper()
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skipf("fakehelm: go toolchain not found in PATH: %v", err)
	}
	srcDir := filepath.Join(dir, "fakehelm-src")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatalf("fakehelm: mkdir build dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "main.go"), fakeBinarySource, 0o644); err != nil {
		t.Fatalf("fakehelm: write fake source: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "go.mod"), []byte("module fakehelm\n\ngo 1.27\n"), 0o644); err != nil {
		t.Fatalf("fakehelm: write fake go.mod: %v", err)
	}
	bin := filepath.Join(dir, "helm")
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, goBin, "build", "-trimpath", "-o", bin, ".")
	cmd.Dir = srcDir
	env := append([]string{}, os.Environ()...)
	env = append(env,
		"CGO_ENABLED=0",
		"GOWORK=off",
		"GOFLAGS=",
		"GOPROXY=off",
		"GOTOOLCHAIN=local",
	)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("fakehelm: build fake binary: %v\n%s", err, out)
	}
	info, err := os.Stat(bin)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		t.Fatalf("fakehelm: built binary %s not executable: %v", bin, err)
	}
	return bin
}

// ReadLog 读取假可执行文件写入的 JSONL 调用日志；文件不存在时返回空切片。
func ReadLog(t testing.TB, path string) []Invocation {
	t.Helper()
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatalf("fakehelm: open log %s: %v", path, err)
	}
	defer func() { _ = f.Close() }()
	var out []Invocation
	scanner := bufio.NewScanner(f)
	// 环境可能较大，放宽单行上限（默认 64 KiB）。
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	line := 0
	for scanner.Scan() {
		line++
		raw := strings.TrimSpace(scanner.Text())
		if raw == "" {
			continue
		}
		var inv Invocation
		if err := json.Unmarshal([]byte(raw), &inv); err != nil {
			t.Fatalf("fakehelm: decode log line %d: %v", line, err)
		}
		out = append(out, inv)
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("fakehelm: scan log %s: %v", path, err)
	}
	return out
}

// 与 Helm 4.3.3 固定版本一致的测试默认值。
const (
	DefaultVersion   = "v4.3.3"
	DefaultCommit    = "0123456789abcdef0123456789abcdef01234567"
	DefaultGoVersion = "go1.27.5"
)

func normalizeVersion(version string) string {
	version = strings.TrimSpace(version)
	if version == "" {
		return DefaultVersion
	}
	if !strings.HasPrefix(version, "v") {
		return "v" + version
	}
	return version
}

// VersionShort 返回 `helm version --short` 的固定格式输出（含换行）：
// v4.3.3+g0123456。
func VersionShort(version string) string {
	v := normalizeVersion(version)
	commit := DefaultCommit
	if len(commit) >= 7 {
		commit = commit[:7]
	}
	return fmt.Sprintf("%s+g%s\n", v, commit)
}

// VersionBuildInfo 返回不带 --short 时 `helm version` 的 BuildInfo 文本格式（含换行）。
func VersionBuildInfo(version string) string {
	v := normalizeVersion(version)
	return fmt.Sprintf("version.BuildInfo{Version:%q, GitCommit:%q, GitTreeState:%q, GoVersion:%q}\n",
		v, DefaultCommit, "clean", DefaultGoVersion)
}

// VersionPlain 返回 `helm version --template '{{.Version}}'` 风格的纯版本输出（含换行）。
func VersionPlain(version string) string {
	return normalizeVersion(version) + "\n"
}

// ReleaseSummary 对齐 `helm list -o json` 的单个元素（revision 为字符串）。
type ReleaseSummary struct {
	Name       string `json:"name"`
	Namespace  string `json:"namespace"`
	Revision   string `json:"revision"`
	Updated    string `json:"updated"`
	Status     string `json:"status"`
	Chart      string `json:"chart"`
	AppVersion string `json:"app_version"`
}

// ListJSON 生成 `helm list -o json` 输出（空列表为 []，含换行）。
func ListJSON(releases ...ReleaseSummary) string {
	if releases == nil {
		releases = []ReleaseSummary{}
	}
	data, err := json.Marshal(releases)
	if err != nil {
		panic(err)
	}
	return string(data) + "\n"
}

// HistoryEntry 对齐 `helm history -o json` 的单个元素。
type HistoryEntry struct {
	Revision         int    `json:"revision"`
	Updated          string `json:"updated,omitempty"`
	Status           string `json:"status"`
	Chart            string `json:"chart"`
	AppVersion       string `json:"app_version"`
	RollbackRevision int    `json:"rollback_revision,omitempty"`
	Description      string `json:"description"`
}

// HistoryJSON 生成 `helm history -o json` 输出（含换行）。
func HistoryJSON(entries ...HistoryEntry) string {
	if entries == nil {
		entries = []HistoryEntry{}
	}
	data, err := json.Marshal(entries)
	if err != nil {
		panic(err)
	}
	return string(data) + "\n"
}

// StatusText 生成 `helm status` 表格输出（NAME/NAMESPACE/STATUS/REVISION 等固定行）。
func StatusText(name, namespace string, revision int, status, lastDeployed string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "NAME: %s\n", name)
	if lastDeployed != "" {
		fmt.Fprintf(&b, "LAST DEPLOYED: %s\n", lastDeployed)
	}
	fmt.Fprintf(&b, "NAMESPACE: %s\n", namespace)
	fmt.Fprintf(&b, "STATUS: %s\n", status)
	fmt.Fprintf(&b, "REVISION: %d\n", revision)
	return b.String()
}

// InstallOutput 生成安装/升级成功的命令输出。
func InstallOutput(name, namespace, revision, status string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "NAME: %s\n", name)
	fmt.Fprintf(&b, "LAST DEPLOYED: %s\n", time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Format(time.ANSIC))
	fmt.Fprintf(&b, "NAMESPACE: %s\n", namespace)
	fmt.Fprintf(&b, "STATUS: %s\n", status)
	fmt.Fprintf(&b, "REVISION: %s\n", revision)
	return b.String()
}

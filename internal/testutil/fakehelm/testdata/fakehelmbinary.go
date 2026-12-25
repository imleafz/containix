// Command fakehelm 是 internal/testutil/fakehelm 生成的可执行假 Helm 进程源码。
// 它只使用 Go 标准库、不访问网络，通过 FAKE_HELM_CONFIG/FAKE_HELM_LOG 控制行为：
// 记录每次调用（JSONL argv/env/cwd）、按规则返回 stdout/stderr/退出码/延迟/挂起。
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"text/template"
	"time"
)

const (
	defaultVersion    = "v4.3.3"
	defaultCommit     = "0123456789abcdef0123456789abcdef01234567"
	defaultGo         = "go1.27.5"
	defaultKubeClient = "v1.37"
)

// versionBuildInfo 与 Helm 4.3.3 internal/version.BuildInfo 字段一致，
// 供 --template 访问 .Version/.GitCommit/.GitTreeState/.GoVersion/.KubeClientVersion。
type versionBuildInfo struct {
	Version           string
	GitCommit         string
	GitTreeState      string
	GoVersion         string
	KubeClientVersion string
}

type responseConfig struct {
	Stdout   string `json:"stdout,omitempty"`
	Stderr   string `json:"stderr,omitempty"`
	ExitCode int    `json:"exitCode,omitempty"`
	DelayMs  int    `json:"delayMs,omitempty"`
	Hang     bool   `json:"hang,omitempty"`
}

type ruleConfig struct {
	Name        string         `json:"name,omitempty"`
	ArgsPrefix  []string       `json:"argsPrefix,omitempty"`
	ArgsContain []string       `json:"argsContain,omitempty"`
	ArgsEqual   []string       `json:"argsEqual,omitempty"`
	Response    responseConfig `json:"response"`
}

type execConfig struct {
	Rules   []ruleConfig    `json:"rules,omitempty"`
	Default *responseConfig `json:"default,omitempty"`
	LogFile string          `json:"logFile,omitempty"`
	Version string          `json:"version,omitempty"`
}

type logRecord struct {
	Time string   `json:"time"`
	Argv []string `json:"argv"`
	Env  []string `json:"env"`
	Cwd  string   `json:"cwd"`
}

func main() {
	cfg := loadConfig()
	args := os.Args[1:]
	if logPath := os.Getenv("FAKE_HELM_LOG"); logPath != "" {
		cfg.LogFile = logPath
	}
	if cfg.Version == "" {
		cfg.Version = defaultVersion
	}
	recordInvocation(cfg.LogFile, os.Args)

	resp, ok := match(cfg, args)
	if !ok {
		if cfg.Default != nil {
			resp = *cfg.Default
		} else {
			resp = defaultResponse(cfg.Version, args)
		}
	}
	if resp.DelayMs > 0 {
		time.Sleep(time.Duration(resp.DelayMs) * time.Millisecond)
	}
	if resp.Hang {
		for {
			time.Sleep(time.Hour)
		}
	}
	if resp.Stdout != "" {
		_, _ = fmt.Fprint(os.Stdout, resp.Stdout)
	}
	if resp.Stderr != "" {
		_, _ = fmt.Fprint(os.Stderr, resp.Stderr)
	}
	os.Exit(resp.ExitCode)
}

func loadConfig() execConfig {
	path := os.Getenv("FAKE_HELM_CONFIG")
	if path == "" {
		return execConfig{}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fakehelm: read config: %v\n", err)
		os.Exit(2)
	}
	var cfg execConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		fmt.Fprintf(os.Stderr, "fakehelm: decode config: %v\n", err)
		os.Exit(2)
	}
	return cfg
}

func match(cfg execConfig, args []string) (responseConfig, bool) {
	for _, rule := range cfg.Rules {
		if ruleMatches(rule, args) {
			return rule.Response, true
		}
	}
	return responseConfig{}, false
}

func ruleMatches(rule ruleConfig, args []string) bool {
	if rule.Name != "" {
		base := filepath.Base(os.Args[0])
		if base != rule.Name && os.Args[0] != rule.Name {
			return false
		}
	}
	if len(rule.ArgsEqual) > 0 && !slices.Equal(args, rule.ArgsEqual) {
		return false
	}
	if len(rule.ArgsPrefix) > 0 {
		if len(args) < len(rule.ArgsPrefix) {
			return false
		}
		for i, want := range rule.ArgsPrefix {
			if args[i] != want {
				return false
			}
		}
	}
	for _, want := range rule.ArgsContain {
		found := false
		for _, arg := range args {
			if strings.Contains(arg, want) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func defaultResponse(version string, args []string) responseConfig {
	if len(args) > 0 && args[0] == "version" {
		bi := versionBuildInfo{
			Version:           version,
			GitCommit:         defaultCommit,
			GitTreeState:      "clean",
			GoVersion:         defaultGo,
			KubeClientVersion: defaultKubeClient,
		}
		short, tmpl, err := parseVersionFlags(args[1:])
		if err != nil {
			return responseConfig{ExitCode: 1, Stderr: "fakehelm: " + err.Error() + "\n"}
		}
		if tmpl != "" {
			t, err := template.New("_").Parse(tmpl)
			if err != nil {
				return responseConfig{ExitCode: 1, Stderr: "fakehelm: parse version template: " + err.Error() + "\n"}
			}
			var out strings.Builder
			if err := t.Execute(&out, bi); err != nil {
				return responseConfig{ExitCode: 1, Stderr: "fakehelm: execute version template: " + err.Error() + "\n"}
			}
			return responseConfig{Stdout: out.String()}
		}
		if short {
			commit := bi.GitCommit
			if len(commit) >= 7 {
				commit = commit[:7]
			}
			return responseConfig{Stdout: bi.Version + "+g" + commit + "\n"}
		}
		return responseConfig{Stdout: fmt.Sprintf("version.BuildInfo{Version:%q, GitCommit:%q, GitTreeState:%q, GoVersion:%q, KubeClientVersion:%q}\n",
			bi.Version, bi.GitCommit, bi.GitTreeState, bi.GoVersion, bi.KubeClientVersion)}
	}
	return responseConfig{ExitCode: 1, Stderr: "fakehelm: unexpected invocation: " + strings.Join(args, " ") + "\n"}
}

func parseVersionFlags(args []string) (short bool, tmpl string, err error) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--short" || arg == "-s":
			short = true
		case arg == "--template":
			if i+1 >= len(args) {
				return false, "", fmt.Errorf("flag needs an argument: --template")
			}
			i++
			tmpl = args[i]
		case strings.HasPrefix(arg, "--template="):
			tmpl = strings.TrimPrefix(arg, "--template=")
		default:
			// 忽略其它（全局）flag；版本输出只依赖 --short/--template。
		}
	}
	return short, tmpl, nil
}

func recordInvocation(logPath string, argv []string) {
	if logPath == "" {
		return
	}
	cwd, _ := os.Getwd()
	rec := logRecord{
		Time: time.Now().UTC().Format(time.RFC3339Nano),
		Argv: slices.Clone(argv),
		Env:  os.Environ(),
		Cwd:  cwd,
	}
	line, err := json.Marshal(rec)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fakehelm: encode log: %v\n", err)
		os.Exit(90)
	}
	line = append(line, '\n')
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fakehelm: open log: %v\n", err)
		os.Exit(90)
	}
	if _, err := f.Write(line); err != nil {
		_ = f.Close()
		fmt.Fprintf(os.Stderr, "fakehelm: write log: %v\n", err)
		os.Exit(90)
	}
	if err := f.Close(); err != nil {
		fmt.Fprintf(os.Stderr, "fakehelm: close log: %v\n", err)
		os.Exit(90)
	}
}

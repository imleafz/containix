package fakehelm_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/imleafz/containix/internal/testutil/fakehelm"
)

func TestFakeRunnerRulesAndRecords(t *testing.T) {
	runner := fakehelm.NewFakeRunner()
	runner.On([]string{"version"}, fakehelm.Response{Stdout: "v4.3.3\n"})
	runner.Once(fakehelm.Rule{
		Name:        "helm",
		ArgsPrefix:  []string{"upgrade", "--install"},
		ArgsContain: []string{"demo"},
		Response:    fakehelm.Response{Stdout: "upgraded", ExitCode: 0},
	})
	runner.AddRule(fakehelm.Rule{
		ArgsEqual: []string{"uninstall", "demo"},
		Response:  fakehelm.Response{Stderr: "permission denied", ExitCode: 1},
	})
	runner.AddRule(fakehelm.Rule{
		Match:    func(cmd fakehelm.Command) bool { return cmd.Dir == "/special" },
		Response: fakehelm.Response{Stdout: "matched-by-predicate"},
	})
	runner.SetFallback(fakehelm.Response{Stderr: "fallback", ExitCode: 3})

	ctx := context.Background()
	res, err := runner.Run(ctx, fakehelm.Command{Name: "/usr/local/bin/helm", Args: []string{"version", "--short"}})
	if err != nil || string(res.Stdout) != "v4.3.3\n" || res.ExitCode != 0 {
		t.Fatalf("version run = %+v, %v", res, err)
	}
	res, err = runner.Run(ctx, fakehelm.Command{Name: "helm", Args: []string{"upgrade", "--install", "demo", "chart"}})
	if err != nil || string(res.Stdout) != "upgraded" {
		t.Fatalf("once run = %+v, %v", res, err)
	}
	// Once 规则已消耗，下一次相同调用落到 fallback。
	res, err = runner.Run(ctx, fakehelm.Command{Name: "helm", Args: []string{"upgrade", "--install", "demo", "chart"}})
	if err != nil || res.ExitCode != 3 || string(res.Stderr) != "fallback" {
		t.Fatalf("second upgrade run = %+v, %v", res, err)
	}
	res, err = runner.Run(ctx, fakehelm.Command{Name: "helm", Args: []string{"uninstall", "demo"}})
	if err != nil || res.ExitCode != 1 || string(res.Stderr) != "permission denied" {
		t.Fatalf("uninstall run = %+v, %v", res, err)
	}
	res, err = runner.Run(ctx, fakehelm.Command{Name: "helm", Dir: "/special", Args: []string{"other"}})
	if err != nil || string(res.Stdout) != "matched-by-predicate" {
		t.Fatalf("predicate run = %+v, %v", res, err)
	}
	// Name 不匹配时不应命中 once（已消耗）但会落到 fallback。
	res, err = runner.Run(ctx, fakehelm.Command{Name: "trivy", Args: []string{"image"}})
	if err != nil || res.ExitCode != 3 {
		t.Fatalf("other binary run = %+v, %v", res, err)
	}

	calls := runner.Calls()
	if len(calls) != 6 {
		t.Fatalf("recorded calls = %d, want 6", len(calls))
	}
	if calls[1].Args[0] != "upgrade" || calls[1].Name != "helm" {
		t.Fatalf("unexpected recorded call: %+v", calls[1])
	}
	// 返回副本：修改不影响内部记录。
	calls[0].Args[0] = "mutated"
	if again := runner.Calls(); again[0].Args[0] != "version" {
		t.Fatalf("Calls did not return a copy: %+v", again[0])
	}
	runner.ResetCalls()
	if len(runner.Calls()) != 0 {
		t.Fatal("ResetCalls did not clear calls")
	}
	runner.Reset()
	res, err = runner.Run(ctx, fakehelm.Command{Name: "helm", Args: []string{"unknown"}})
	if err != nil || res.ExitCode != 1 || !strings.Contains(string(res.Stderr), "unexpected invocation") {
		t.Fatalf("default unexpected run = %+v, %v", res, err)
	}
}

func TestFakeRunnerTimeoutBlockAndStartError(t *testing.T) {
	runner := fakehelm.NewFakeRunner()
	runner.On([]string{"slow"}, fakehelm.Response{Delay: time.Second, Stdout: "late"})
	runner.On([]string{"hang"}, fakehelm.Response{Block: true})
	runner.On([]string{"broken"}, fakehelm.Response{StartErr: fakehelm.ErrSimulatedStart})

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := runner.Run(ctx, fakehelm.Command{Args: []string{"slow"}}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("slow run error = %v, want deadline exceeded", err)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("slow run blocked too long: %v", elapsed)
	}

	ctx2, cancel2 := context.WithCancel(context.Background())
	go func() {
		time.Sleep(15 * time.Millisecond)
		cancel2()
	}()
	if _, err := runner.Run(ctx2, fakehelm.Command{Args: []string{"hang"}}); !errors.Is(err, context.Canceled) {
		t.Fatalf("hang run error = %v, want canceled", err)
	}

	if _, err := runner.Run(context.Background(), fakehelm.Command{Args: []string{"broken"}}); !errors.Is(err, fakehelm.ErrSimulatedStart) {
		t.Fatalf("broken run error = %v", err)
	}
	// 已取消的 ctx 即使有匹配规则也不返回输出。
	canceled, cancel3 := context.WithCancel(context.Background())
	cancel3()
	if _, err := runner.Run(canceled, fakehelm.Command{Args: []string{"version"}}); !errors.Is(err, context.Canceled) {
		t.Fatalf("pre-canceled run error = %v", err)
	}
	if got := len(runner.Calls()); got != 4 {
		t.Fatalf("calls recorded = %d, want 4", got)
	}
}

func TestFakeRunnerMatchCallbackReentrant(t *testing.T) {
	runner := fakehelm.NewFakeRunner()
	runner.AddRule(fakehelm.Rule{
		Match: func(cmd fakehelm.Command) bool {
			// 锁外执行：回调内访问 Runner 不应死锁。
			_ = runner.Calls()
			return len(cmd.Args) > 0 && cmd.Args[0] == "reentrant"
		},
		Response: fakehelm.Response{Stdout: "ok"},
	})
	type outcome struct {
		res fakehelm.Result
		err error
	}
	ch := make(chan outcome, 1)
	go func() {
		res, err := runner.Run(context.Background(), fakehelm.Command{Name: "helm", Args: []string{"reentrant"}})
		ch <- outcome{res, err}
	}()
	select {
	case out := <-ch:
		if out.err != nil || string(out.res.Stdout) != "ok" {
			t.Fatalf("reentrant match run = %+v err=%v", out.res, out.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("FakeRunner.Run deadlocked calling Rule.Match while holding mutex")
	}
}

func TestFakeRunnerConcurrent(t *testing.T) {
	runner := fakehelm.NewFakeRunner()
	runner.On([]string{"version"}, fakehelm.Response{Stdout: "ok"})
	runner.Once(fakehelm.Rule{ArgsContain: []string{"once"}, Response: fakehelm.Response{Stdout: "once"}})
	runner.SetFallback(fakehelm.Response{Stdout: "fallback"})

	const workers = 16
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				args := []string{"version"}
				if j == 0 {
					args = []string{"once"}
				}
				if _, err := runner.Run(context.Background(), fakehelm.Command{Args: args}); err != nil {
					t.Errorf("Run: %v", err)
					return
				}
			}
		}(i)
	}
	wg.Wait()
	if got := len(runner.Calls()); got != workers*20 {
		t.Fatalf("calls = %d, want %d", got, workers*20)
	}
}

func buildAndRun(t *testing.T, cfgPath, logPath string, timeout time.Duration, args ...string) (string, string, int, error) {
	t.Helper()
	bin := fakehelm.BuildExecutable(t, filepath.Dir(cfgPath))
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = append([]string{"PATH=/usr/bin:/bin", "HOME=/nonexistent"}, fakehelm.ExecEnv(cfgPath, logPath)...)
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
			if ctx.Err() != nil {
				// 超时杀死进程时 ExitCode 可能为 -1；保留 ctx 错误供调用方判断。
				return stdout.String(), stderr.String(), exitCode, ctx.Err()
			}
		} else {
			return stdout.String(), stderr.String(), exitCode, err
		}
	}
	return stdout.String(), stderr.String(), exitCode, nil
}

func TestFakeExecutable(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	logPath := filepath.Join(dir, "requests.jsonl")
	cfg := fakehelm.Config{
		Version: fakehelm.DefaultVersion,
		Rules: []fakehelm.ExecRule{
			{
				ArgsPrefix: []string{"install"},
				Response: fakehelm.ExecResponse{
					Stdout: fakehelm.InstallOutput("demo", "default", "1", "deployed"),
					Stderr: "warning: fake install\n",
				},
			},
			{
				ArgsEqual: []string{"upgrade", "demo"},
				Response:  fakehelm.ExecResponse{ExitCode: 2, Stderr: "upgrade failed"},
			},
			{
				ArgsContain: []string{"list"},
				Response: fakehelm.ExecResponse{Stdout: fakehelm.ListJSON(
					fakehelm.ReleaseSummary{Name: "demo", Namespace: "default", Revision: "1", Updated: "2026-01-01 00:00:00 +0000 UTC", Status: "deployed", Chart: "demo-1.0.0", AppVersion: "1.0"},
				)},
			},
		},
	}
	fakehelm.WriteConfig(t, cfgPath, cfg)
	info, err := os.Stat(cfgPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("config mode = %v, %v", info, err)
	}

	stdout, stderr, code, err := buildAndRun(t, cfgPath, logPath, 30*time.Second, "version", "--short")
	if err != nil || code != 0 {
		t.Fatalf("version --short: code=%d err=%v stderr=%q", code, err, stderr)
	}
	if stdout != fakehelm.VersionShort("") {
		t.Fatalf("version --short stdout = %q, want %q", stdout, fakehelm.VersionShort(""))
	}
	stdout, _, code, err = buildAndRun(t, cfgPath, logPath, 30*time.Second, "version")
	if err != nil || code != 0 || stdout != fakehelm.VersionBuildInfo("") || !strings.Contains(stdout, `KubeClientVersion:"v1.37"`) {
		t.Fatalf("version: code=%d err=%v stdout=%q", code, err, stdout)
	}
	// --template 输出与 Helm 4.3.3 一致：直接 Execute 模板、无额外换行，并暴露 KubeClientVersion。
	stdout, _, code, err = buildAndRun(t, cfgPath, logPath, 30*time.Second, "version", "--template", "{{.Version}}")
	if err != nil || code != 0 || stdout != "v4.3.3" {
		t.Fatalf("version --template: code=%d err=%v stdout=%q", code, err, stdout)
	}
	stdout, _, code, err = buildAndRun(t, cfgPath, logPath, 30*time.Second, "version", "--template={{.KubeClientVersion}}:{{.GitTreeState}}")
	if err != nil || code != 0 || stdout != "v1.37:clean" {
		t.Fatalf("version --template=: code=%d err=%v stdout=%q", code, err, stdout)
	}
	stdout, stderr, code, err = buildAndRun(t, cfgPath, logPath, 30*time.Second, "install", "demo", "chart.tgz", "--namespace", "default")
	if err != nil || code != 0 || !strings.Contains(stdout, "NAME: demo") || !strings.Contains(stderr, "fake install") {
		t.Fatalf("install: code=%d err=%v stdout=%q stderr=%q", code, err, stdout, stderr)
	}
	stdout, stderr, code, err = buildAndRun(t, cfgPath, logPath, 30*time.Second, "list", "-o", "json")
	if err != nil || code != 0 {
		t.Fatalf("list: code=%d err=%v stderr=%q", code, err, stderr)
	}
	var releases []fakehelm.ReleaseSummary
	if err := json.Unmarshal([]byte(stdout), &releases); err != nil || len(releases) != 1 || releases[0].Name != "demo" {
		t.Fatalf("list JSON = %q err=%v", stdout, err)
	}
	_, stderr, code, err = buildAndRun(t, cfgPath, logPath, 30*time.Second, "upgrade", "demo")
	if err != nil || code != 2 || stderr != "upgrade failed" {
		t.Fatalf("upgrade failure: code=%d err=%v stderr=%q", code, err, stderr)
	}
	_, stderr, code, err = buildAndRun(t, cfgPath, logPath, 30*time.Second, "unexpected")
	if err != nil || code != 1 || !strings.Contains(stderr, "unexpected invocation") {
		t.Fatalf("unexpected: code=%d err=%v stderr=%q", code, err, stderr)
	}

	logs := fakehelm.ReadLog(t, logPath)
	if len(logs) != 8 {
		t.Fatalf("logged invocations = %d, want 8", len(logs))
	}
	first := logs[0]
	if len(first.Args()) != 2 || first.Args()[0] != "version" || first.Args()[1] != "--short" {
		t.Fatalf("first invocation args = %v", first.Args())
	}
	if v, ok := first.EnvValue("FAKE_HELM_CONFIG"); !ok || v != cfgPath {
		t.Fatalf("logged FAKE_HELM_CONFIG = %q, %v", v, ok)
	}
	if _, ok := first.EnvValue("HTTP_PROXY"); ok {
		t.Fatal("sanitized env unexpectedly contained HTTP_PROXY")
	}
	if _, err := time.Parse(time.RFC3339Nano, first.Time); err != nil {
		t.Fatalf("logged time %q: %v", first.Time, err)
	}
	if first.Cwd == "" {
		t.Fatal("logged cwd is empty")
	}
}

func TestFakeExecutableTimeoutAndHang(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	logPath := filepath.Join(dir, "requests.jsonl")
	fakehelm.WriteConfig(t, cfgPath, fakehelm.Config{
		Rules: []fakehelm.ExecRule{
			{ArgsPrefix: []string{"delay"}, Response: fakehelm.ExecResponse{Stdout: "late", DelayMs: 5000}},
			{ArgsPrefix: []string{"hang"}, Response: fakehelm.ExecResponse{Hang: true}},
		},
	})
	start := time.Now()
	_, _, _, err := buildAndRun(t, cfgPath, logPath, 300*time.Millisecond, "delay")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("delay timeout error = %v, want deadline exceeded", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("delay process was not terminated promptly: %v", time.Since(start))
	}
	start = time.Now()
	_, _, _, err = buildAndRun(t, cfgPath, logPath, 300*time.Millisecond, "hang")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("hang timeout error = %v, want deadline exceeded", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("hang process was not terminated promptly: %v", time.Since(start))
	}
	// 进程被杀死前仍写入调用日志。
	logs := fakehelm.ReadLog(t, logPath)
	if len(logs) != 2 || logs[0].Args()[0] != "delay" || logs[1].Args()[0] != "hang" {
		t.Fatalf("timeout logs = %+v", logs)
	}
}

func TestFakeExecutableSignalExit(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	logPath := filepath.Join(dir, "requests.jsonl")
	fakehelm.WriteConfig(t, cfgPath, fakehelm.Config{
		Rules: []fakehelm.ExecRule{{ArgsPrefix: []string{"hang"}, Response: fakehelm.ExecResponse{Hang: true}}},
	})
	bin := fakehelm.BuildExecutable(t, dir)
	cmd := exec.Command(bin, "hang")
	cmd.Env = append([]string{"PATH=/usr/bin:/bin"}, fakehelm.ExecEnv(cfgPath, logPath)...)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start fake helm: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	recorded := false
	for time.Now().Before(deadline) {
		// 进程可能在写日志行中途被读取：容忍半行 JSONL，先按原始字节等待关键内容。
		data, _ := os.ReadFile(logPath)
		if strings.Contains(string(data), `"hang"`) {
			recorded = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !recorded {
		_ = cmd.Process.Kill()
		t.Fatal("fake helm did not record invocation before SIGTERM")
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("signal fake helm: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected non-zero exit after SIGTERM")
		}
	case <-time.After(3 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("fake helm did not exit after SIGTERM")
	}
	logs := fakehelm.ReadLog(t, logPath)
	if len(logs) != 1 || len(logs[0].Args()) != 1 || logs[0].Args()[0] != "hang" {
		t.Fatalf("signal exit log = %+v", logs)
	}
}

func TestTemplates(t *testing.T) {
	if got := fakehelm.VersionShort("4.3.3"); got != "v4.3.3+g0123456\n" {
		t.Fatalf("VersionShort = %q", got)
	}
	if got := fakehelm.VersionPlain("v4.3.3"); got != "v4.3.3" {
		t.Fatalf("VersionPlain = %q, want no trailing newline", got)
	}
	buildInfo := fakehelm.VersionBuildInfo("")
	if !strings.Contains(buildInfo, `Version:"v4.3.3"`) || !strings.Contains(buildInfo, `GitTreeState:"clean"`) ||
		!strings.Contains(buildInfo, `KubeClientVersion:"v1.37"`) {
		t.Fatalf("VersionBuildInfo = %q", buildInfo)
	}
	if custom := fakehelm.VersionBuildInfo("v4.4.0", "v2.0"); !strings.Contains(custom, `Version:"v4.4.0"`) || !strings.Contains(custom, `KubeClientVersion:"v2.0"`) {
		t.Fatalf("VersionBuildInfo custom = %q", custom)
	}
	var list []fakehelm.ReleaseSummary
	if err := json.Unmarshal([]byte(fakehelm.ListJSON()), &list); err != nil || len(list) != 0 {
		t.Fatalf("empty ListJSON = %q err=%v", fakehelm.ListJSON(), err)
	}
	var history []fakehelm.HistoryEntry
	raw := fakehelm.HistoryJSON(fakehelm.HistoryEntry{Revision: 1, Updated: "2026-01-01T00:00:00Z", Status: "deployed", Chart: "demo-1.0.0", AppVersion: "1.0", Description: "Install complete"})
	if err := json.Unmarshal([]byte(raw), &history); err != nil || len(history) != 1 || history[0].Revision != 1 || history[0].Status != "deployed" {
		t.Fatalf("HistoryJSON = %q err=%v", raw, err)
	}
	statusText := fakehelm.StatusText("demo", "default", 2, "failed", "Thu Jan  1 00:00:00 2026")
	for _, want := range []string{"NAME: demo", "LAST DEPLOYED: Thu Jan  1 00:00:00 2026", "NAMESPACE: default", "STATUS: failed", "REVISION: 2", "DESCRIPTION: ", "TEST SUITE: None"} {
		if !strings.Contains(statusText, want) {
			t.Fatalf("StatusText missing %q: %q", want, statusText)
		}
	}
	install := fakehelm.InstallOutput("demo", "default", "1", "deployed")
	for _, want := range []string{"NAME: demo", "NAMESPACE: default", "STATUS: deployed", "REVISION: 1", "DESCRIPTION: Install complete", "TEST SUITE: None"} {
		if !strings.Contains(install, want) {
			t.Fatalf("InstallOutput missing %q: %q", want, install)
		}
	}
	full := fakehelm.StatusOutput(fakehelm.ReleaseOutput{
		Name: "demo", Namespace: "team", Status: "deployed", Revision: "3",
		LastDeployed: "Thu Jan  1 00:00:00 2026", ShowMetadata: true,
		ChartName: "demo", ChartVersion: "1.2.3", AppVersion: "4.5.6",
		Description: "Upgrade complete", TestSuite: "demo-test", Notes: "visit https://example.invalid\n",
	})
	for _, want := range []string{"CHART: demo", "VERSION: 1.2.3", "APP_VERSION: 4.5.6", "DESCRIPTION: Upgrade complete", "TEST SUITE: demo-test", "NOTES:\nvisit https://example.invalid"} {
		if !strings.Contains(full, want) {
			t.Fatalf("StatusOutput missing %q: %q", want, full)
		}
	}
	hidden := fakehelm.StatusOutput(fakehelm.ReleaseOutput{Name: "demo", Notes: "secret-ish note", HideNotes: true})
	if strings.Contains(hidden, "NOTES:") {
		t.Fatalf("HideNotes did not suppress NOTES: %q", hidden)
	}
}

func TestWriteConfigTightensExistingFileMode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("setup mode = %v %v", info, err)
	}
	fakehelm.WriteConfig(t, path, fakehelm.DefaultConfig(filepath.Join(dir, "log.jsonl")))
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("WriteConfig did not tighten existing file mode: got %o, want 600", info.Mode().Perm())
	}
}

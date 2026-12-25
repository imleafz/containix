// Package fakehelm 提供不依赖真实 Helm 二进制的测试替身：
//
//   - FakeRunner：实现 Runner 接口的进程内假 CLI，支持按子命令/参数匹配规则、
//     可控 stdout/stderr/退出码/延迟/挂起直到 ctx 取消/启动错误，并记录调用；
//   - BuildExecutable/WriteConfig/ReadLog：生成并配置真实可执行的假 helm 进程
//     （纯 Go 标准库、无外部依赖），通过 FAKE_HELM_CONFIG/FAKE_HELM_LOG 控制行为，
//     供服务端以 exec.Command 直调 Helm CLI 的路径做端到端线级测试；
//   - 结构化响应模板：与锁定 Helm 4.3.3 输出格式对齐的 version/list/history/
//     status/install 测试数据构造器。
//
// 该包仅用于测试，不进入生产二进制；真实 Helm 二进制依赖测试由下游
// （#119 等）以显式环境变量开关（如 CONTAINIX_TEST_REAL_HELM=1）单独跳过/运行，
// 不属于本包的默认路径。离线行为：所有夹具不访问网络、不要求本机安装 helm。
package fakehelm

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// Command 描述一次外部命令调用（参数数组直调；Env 为适配器净化后的完整环境）。
type Command struct {
	Name  string
	Args  []string
	Env   []string
	Dir   string
	Stdin []byte
}

// Result 是一次假运行的结果。非零 ExitCode 通过 Result 返回且 error 为 nil；
// error 仅用于 ctx 取消/超时或模拟启动失败（StartErr）。
type Result struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
	Duration time.Duration
}

// Runner 是外部 CLI 执行的最小可注入接口（下游适配器可包装为自己定义的接口）。
type Runner interface {
	Run(ctx context.Context, cmd Command) (Result, error)
}

// Response 描述 FakeRunner 对一条规则匹配的响应。
type Response struct {
	Stdout   string
	Stderr   string
	ExitCode int
	// Delay 在返回前等待；期间 ctx 取消/超时立即返回 ctx.Err()。
	Delay time.Duration
	// Block 为 true 时等待 ctx 取消/超时并返回 ctx.Err()（模拟超时）。
	Block bool
	// StartErr 非 nil 时模拟进程启动失败（不返回输出）。
	StartErr error
}

// Rule 匹配一次命令调用；所有已设置条件必须同时满足，首个匹配规则生效。
type Rule struct {
	// Match 为可选自定义谓词（与其余条件同时生效）。
	Match func(Command) bool
	// Name 匹配 Command.Name 或其 basename；空表示任意。
	Name string
	// ArgsPrefix 要求 Args 以这些元素开头。
	ArgsPrefix []string
	// ArgsContain 要求每个元素都出现在 Args 的某个参数中（子串匹配）。
	ArgsContain []string
	// ArgsEqual 要求 Args 与给定切片完全相等（通常与 ArgsPrefix 二选一）。
	ArgsEqual []string
	// Once 使用一次后移除规则。
	Once     bool
	Response Response
}

type ruleEntry struct {
	rule Rule
	used bool
}

// FakeRunner 是并发安全的进程内假 CLI。
type FakeRunner struct {
	mu       sync.Mutex
	rules    []*ruleEntry
	calls    []Command
	fallback *Response
	now      func() time.Time
}

var _ Runner = (*FakeRunner)(nil)

// NewFakeRunner 创建空的假运行器；未匹配调用默认返回退出码 1 与说明性 stderr。
func NewFakeRunner() *FakeRunner {
	return &FakeRunner{now: time.Now}
}

// WithClock 注入时间源（测试 Duration/记录时间使用）。
func (f *FakeRunner) WithClock(now func() time.Time) *FakeRunner {
	f.mu.Lock()
	defer f.mu.Unlock()
	if now != nil {
		f.now = now
	}
	return f
}

// AddRule 追加匹配规则并返回 f（便于链式调用）。
func (f *FakeRunner) AddRule(rule Rule) *FakeRunner {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rules = append(f.rules, &ruleEntry{rule: rule})
	return f
}

// On 追加一条按 argsContain 匹配的规则（对 Helm 通常传子命令如 "version"/"install"）。
func (f *FakeRunner) On(argsContain []string, resp Response) *FakeRunner {
	return f.AddRule(Rule{ArgsContain: argsContain, Response: resp})
}

// Once 追加一条一次性规则，使用后自动移除。
func (f *FakeRunner) Once(rule Rule) *FakeRunner {
	rule.Once = true
	return f.AddRule(rule)
}

// SetFallback 覆盖无规则匹配时的默认响应。
func (f *FakeRunner) SetFallback(resp Response) *FakeRunner {
	f.mu.Lock()
	defer f.mu.Unlock()
	copied := resp
	f.fallback = &copied
	return f
}

// Calls 返回已记录调用的副本（调用开始即记录，包含因延迟/超时失败的调用）。
func (f *FakeRunner) Calls() []Command {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]Command, len(f.calls))
	for i, c := range f.calls {
		out[i] = cloneCommand(c)
	}
	return out
}

// ResetCalls 清空调用记录（不清除规则）。
func (f *FakeRunner) ResetCalls() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = nil
}

// Reset 清空规则、调用记录与 fallback。
func (f *FakeRunner) Reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rules = nil
	f.calls = nil
	f.fallback = nil
}

// Run 记录调用、匹配规则并模拟输出/退出码/延迟/超时/启动错误。
// 用户 Rule.Match 谓词在锁外执行，允许安全回调 Runner 的 Calls/Reset 等方法。
func (f *FakeRunner) Run(ctx context.Context, cmd Command) (Result, error) {
	start := time.Now()
	f.mu.Lock()
	if f.now != nil {
		start = f.now()
	}
	f.calls = append(f.calls, cloneCommand(cmd))
	snapshot := make([]*ruleEntry, 0, len(f.rules))
	for _, entry := range f.rules {
		if entry.rule.Once && entry.used {
			continue
		}
		snapshot = append(snapshot, entry)
	}
	var fallback *Response
	if f.fallback != nil {
		cp := *f.fallback
		fallback = &cp
	}
	f.mu.Unlock()

	var (
		resp    Response
		matched bool
	)
	for _, entry := range snapshot {
		if !ruleMatches(entry.rule, cmd) {
			continue
		}
		f.mu.Lock()
		if entry.rule.Once {
			if entry.used {
				f.mu.Unlock()
				continue
			}
			entry.used = true
			for i, cur := range f.rules {
				if cur == entry {
					f.rules = slices.Delete(f.rules, i, i+1)
					break
				}
			}
		}
		resp = entry.rule.Response
		f.mu.Unlock()
		matched = true
		break
	}

	if ctxErr := ctx.Err(); ctxErr != nil {
		return Result{Duration: f.since(start)}, ctxErr
	}
	if !matched {
		if fallback != nil {
			resp = *fallback
		} else {
			resp = Response{
				ExitCode: 1,
				Stderr:   "fakehelm: unexpected invocation: " + strings.Join(append([]string{cmd.Name}, cmd.Args...), " ") + "\n",
			}
		}
	}
	if resp.StartErr != nil {
		return Result{Duration: f.since(start)}, resp.StartErr
	}
	if resp.Block {
		<-ctx.Done()
		return Result{Duration: f.since(start)}, ctx.Err()
	}
	if resp.Delay > 0 {
		timer := time.NewTimer(resp.Delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return Result{Duration: f.since(start)}, ctx.Err()
		case <-timer.C:
		}
	}
	return Result{
		Stdout:   []byte(resp.Stdout),
		Stderr:   []byte(resp.Stderr),
		ExitCode: resp.ExitCode,
		Duration: f.since(start),
	}, nil
}

func (f *FakeRunner) since(start time.Time) time.Duration {
	f.mu.Lock()
	now := f.now
	f.mu.Unlock()
	if now == nil {
		now = time.Now
	}
	d := now().Sub(start)
	if d < 0 {
		return 0
	}
	return d
}

func ruleMatches(rule Rule, cmd Command) bool {
	if rule.Match != nil && !rule.Match(cmd) {
		return false
	}
	if rule.Name != "" {
		base := filepath.Base(cmd.Name)
		if cmd.Name != rule.Name && base != rule.Name {
			return false
		}
	}
	if len(rule.ArgsEqual) > 0 && !slices.Equal(cmd.Args, rule.ArgsEqual) {
		return false
	}
	if len(rule.ArgsPrefix) > 0 {
		if len(cmd.Args) < len(rule.ArgsPrefix) {
			return false
		}
		for i, want := range rule.ArgsPrefix {
			if cmd.Args[i] != want {
				return false
			}
		}
	}
	for _, want := range rule.ArgsContain {
		found := false
		for _, arg := range cmd.Args {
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

func cloneCommand(cmd Command) Command {
	out := cmd
	out.Args = slices.Clone(cmd.Args)
	out.Env = slices.Clone(cmd.Env)
	out.Stdin = slices.Clone(cmd.Stdin)
	return out
}

// ErrSimulatedStart 可包装为 Response.StartErr 用于模拟可执行文件缺失等启动失败。
var ErrSimulatedStart = errors.New("fakehelm: simulated start failure")

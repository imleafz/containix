package e2e

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/log"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"

	"github.com/imleafz/containix/internal/audit"
	"github.com/imleafz/containix/internal/config"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/server"
	"github.com/imleafz/containix/internal/settings"
	"github.com/imleafz/containix/internal/store"
	"github.com/imleafz/containix/internal/testutil/fakedocker"
	"github.com/imleafz/containix/internal/testutil/fakehelm"
	"github.com/imleafz/containix/internal/testutil/fakek8s"
	"github.com/imleafz/containix/internal/testutil/testdb"
	"github.com/imleafz/containix/internal/ui"
)

// 本文件是 #47 提供的 chromedp E2E harness 与测试夹具：
//   - requireE2E / requireUIAssets：统一跳过条件与真实嵌入资产校验；
//   - NewAppFixture：启动注入资产/可选 Store/假 Docker/假 K8s/假 Helm Runner 的
//     测试 server，并预留 Seed 扩展点（当前不写任何业务表/业务模型）；
//   - NewBrowser：统一 Chrome 启动器（复用 CONTAINIX_E2E_NO_SANDBOX、DevTools
//     超时、控制台/CSP/网络错误收集、失败自动截图/HTML 转储、等待与截图辅助）。
//
// 下游 #151 等关键流程 E2E 通过组合 NewAppFixture + NewBrowser + SeedFunc 编写，
// 截图放 .tmp/screenshots/、失败产物放 .tmp/artifacts/（均在 .gitignore 内）。

const harnessPageScript = `(() => {
  window.__containixHarness = { cspViolations: [], pageErrors: [] };
  document.addEventListener('securitypolicyviolation', function (e) {
    window.__containixHarness.cspViolations.push({ directive: e.violatedDirective, blocked: e.blockedURI });
  });
  window.addEventListener('error', function (e) {
    window.__containixHarness.pageErrors.push(String(e.message || 'error'));
  });
  window.addEventListener('unhandledrejection', function (e) {
    window.__containixHarness.pageErrors.push('unhandledrejection:' + String(e.reason));
  });
})();`

// requireE2E 在未设置 CONTAINIX_E2E=1 时跳过浏览器测试。
func requireE2E(t testing.TB) {
	t.Helper()
	if os.Getenv("CONTAINIX_E2E") != "1" {
		t.Skip("set CONTAINIX_E2E=1 to run browser tests")
	}
}

// requireUIAssets 检查 //go:embed 所需的哈希资产与清单是否在编译前已生成。
func requireUIAssets(t testing.TB) {
	t.Helper()
	assets, err := ui.ManifestAssets()
	if err != nil {
		t.Fatalf("missing/invalid embedded web assets (%v); run `mise run test-e2e` (or `pnpm -C web install --frozen-lockfile && mise run assets`) before `go test`", err)
	}
	for _, island := range []string{"chart", "yaml-editor", "upload"} {
		if assets.IslandURL(island) == "" {
			t.Fatalf("embedded manifest missing island chunk %q; rebuild assets", island)
		}
	}
}

// syntheticUIAssets 是不依赖构建产物的测试资产夹具（与 internal/server 测试夹具一致）。
func syntheticUIAssets() ui.Assets {
	return ui.Assets{
		JS:  "/static/generated/app-0123456789abcdef.js",
		CSS: "/static/generated/app-abcdef012345.css",
		Islands: map[string]string{
			"chart":       "/static/generated/chart-0123456789ab.js",
			"upload":      "/static/generated/upload-0123456789cd.js",
			"yaml-editor": "/static/generated/yaml-editor-abcdef012345.js",
		},
	}
}

// SeedFunc 是夹具启动后的种子钩子；为后续 #151 等写入用户/环境/权限等业务数据
// 预留最小扩展点（当前 #47 不实现未存在的业务模型或表数据）。
type SeedFunc func(ctx context.Context, f *Fixture) error

// Fixture 是启动好的测试 server 与可选假服务集合。
type Fixture struct {
	T       testing.TB
	URL     string
	Server  *httptest.Server
	Handler http.Handler
	Client  *http.Client
	Config  config.Config
	// Store 仅在 WithFixtureStore() 时非空（SQLite 临时文件库并完成 Initialize）。
	Store *store.Store
	// Docker 与 DockerURL 仅在 WithFakeDocker() 时非空/已监听 TCP。
	Docker    *fakedocker.Server
	DockerURL string
	// K8s、K8sURL、Kubeconfig 仅在 WithFakeK8s() 时非空/已监听 TCP。
	K8s        *fakek8s.Server
	K8sURL     string
	Kubeconfig []byte
	// Helm 仅在 WithFakeHelm() 时非空。
	Helm *fakehelm.FakeRunner
	// AuditWriter 与 AuditService 仅在 WithAuditLogs()（同时需要 WithFixtureStore）时非空。
	AuditWriter  *audit.Writer
	AuditService *audit.Service
}

type fixtureConfig struct {
	cfg         config.Config
	cfgTouched  bool
	assets      ui.Assets
	assetsMode  string // "", "real", "synthetic"
	srvOpts     []server.Option
	routes      []func(*Fixture, *httpx.Registry) error
	seeds       []SeedFunc
	seedTimeout time.Duration
	withStore   bool
	withAudit   bool
	dockerOpts  []fakedocker.Option
	withDocker  bool
	k8sOpts     []fakek8s.Option
	kubeconfig  fakek8s.KubeconfigOptions
	withK8s     bool
	withHelm    bool
	logger      *slog.Logger
}

// FixtureOption 配置 NewAppFixture。
type FixtureOption func(*fixtureConfig)

// WithFixtureConfig 覆盖测试 server 配置（默认 config.Config{Role: config.RoleAll}）。
func WithFixtureConfig(cfg config.Config) FixtureOption {
	return func(c *fixtureConfig) {
		c.cfg = cfg
		c.cfgTouched = true
	}
}

// WithFixtureAssets 显式注入 ui.Assets 夹具。
func WithFixtureAssets(assets ui.Assets) FixtureOption {
	return func(c *fixtureConfig) {
		c.assets = assets
		c.assetsMode = "explicit"
	}
}

// WithRealAssets 强制使用嵌入的真实资源清单；缺失/非法时测试失败。
func WithRealAssets() FixtureOption {
	return func(c *fixtureConfig) { c.assetsMode = "real" }
}

// WithSyntheticAssets 强制使用占位资源夹具（不依赖构建产物，但页面不会加载真实 JS）。
func WithSyntheticAssets() FixtureOption {
	return func(c *fixtureConfig) { c.assetsMode = "synthetic" }
}

// WithServerOptions 追加传给 server.NewHandler 的选项。
func WithServerOptions(opts ...server.Option) FixtureOption {
	return func(c *fixtureConfig) { c.srvOpts = append(c.srvOpts, opts...) }
}

// WithFixtureRoutes 在默认路由之后注册经 RouteMeta 校验的路由（可访问 Fixture 假服务）。
func WithFixtureRoutes(fn func(*Fixture, *httpx.Registry) error) FixtureOption {
	return func(c *fixtureConfig) { c.routes = append(c.routes, fn) }
}

// WithFixtureSeed 追加夹具启动后的种子钩子（按注册顺序执行，每次调用受
// WithFixtureSeedTimeout 限制，默认 30s）。
func WithFixtureSeed(fn SeedFunc) FixtureOption {
	return func(c *fixtureConfig) { c.seeds = append(c.seeds, fn) }
}

// WithFixtureSeedTimeout 设置每个 SeedFunc 的执行超时（默认 30s）。
func WithFixtureSeedTimeout(d time.Duration) FixtureOption {
	return func(c *fixtureConfig) {
		if d > 0 {
			c.seedTimeout = d
		}
	}
}

// WithFixtureStore 启动 SQLite 临时文件库 Store 并注入 server.WithDB（/ready 可用）。
func WithFixtureStore() FixtureOption {
	return func(c *fixtureConfig) { c.withStore = true }
}

// WithAuditLogs 在 WithFixtureStore 基础上创建 AUD-01 审计查询服务/写入器（页面与 API
// 共用同一 service）并注入 server.WithAuditService；测试可用 Fixture.AuditWriter 播种。
func WithAuditLogs() FixtureOption {
	return func(c *fixtureConfig) { c.withAudit = true }
}

// WithFakeDocker 启动假 Docker daemon（TCP 监听，Fixture.DockerURL 可访问）。
func WithFakeDocker(opts ...fakedocker.Option) FixtureOption {
	return func(c *fixtureConfig) {
		c.withDocker = true
		c.dockerOpts = append(c.dockerOpts, opts...)
	}
}

// WithFakeK8s 启动假 Kubernetes API server（TCP 监听，Fixture.K8sURL/Kubeconfig 可用）。
// Kubeconfig 默认使用 fake-k8s-token（假 server 未开启鉴权时仍可读取）；若通过
// fakek8s.WithToken 开启鉴权，请同时用 WithFixtureKubeconfig 同步 token，
// 或直接使用便捷选项 WithFakeK8sAuth。
func WithFakeK8s(opts ...fakek8s.Option) FixtureOption {
	return func(c *fixtureConfig) {
		c.withK8s = true
		c.k8sOpts = append(c.k8sOpts, opts...)
	}
}

// WithFakeK8sAuth 启动假 Kubernetes API server，启用 Bearer token 鉴权，并把
// 相同 token 写入 Fixture.Kubeconfig（无需再单独调用 WithFakeK8s/WithFixtureKubeconfig）。
func WithFakeK8sAuth(token string) FixtureOption {
	return func(c *fixtureConfig) {
		c.withK8s = true
		c.k8sOpts = append(c.k8sOpts, fakek8s.WithToken(token))
		c.kubeconfig.Token = token
	}
}

// WithFixtureKubeconfig 覆盖 Fixture.Kubeconfig 的生成选项（token/CA/namespace 等）；
// 与 WithFakeK8s 配合时应保持 token 与 fakek8s.WithToken 一致。
func WithFixtureKubeconfig(opts fakek8s.KubeconfigOptions) FixtureOption {
	return func(c *fixtureConfig) {
		c.kubeconfig = opts
	}
}

// WithFakeHelm 启动假 Helm 进程内 Runner（Fixture.Helm）。
func WithFakeHelm() FixtureOption {
	return func(c *fixtureConfig) { c.withHelm = true }
}

// WithFixtureLogger 注入服务端日志器（默认丢弃）。
func WithFixtureLogger(l *slog.Logger) FixtureOption {
	return func(c *fixtureConfig) { c.logger = l }
}

// NewAppFixture 启动测试 server（真实 handler 栈 + 注入资产/可选 Store/假服务）。
func NewAppFixture(t testing.TB, opts ...FixtureOption) *Fixture {
	t.Helper()
	cfg := fixtureConfig{
		cfg:         config.Config{Role: config.RoleAll},
		seedTimeout: 30 * time.Second,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	logger := cfg.logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	f := &Fixture{T: t, Config: cfg.cfg}
	// 假服务在 server.NewHandler 之前启动，供路由/种子钩子使用。
	if cfg.withDocker {
		f.Docker = fakedocker.New(cfg.dockerOpts...)
		dockerSrv := f.Docker.ServeTCP(t)
		f.DockerURL = dockerSrv.URL
	}
	if cfg.withK8s {
		f.K8s = fakek8s.New(cfg.k8sOpts...)
		k8sSrv := f.K8s.ServeTCP(t)
		f.K8sURL = k8sSrv.URL
		f.Kubeconfig = fakek8s.Kubeconfig(k8sSrv.URL, cfg.kubeconfig)
	}
	if cfg.withHelm {
		f.Helm = fakehelm.NewFakeRunner()
	}

	// 资源：real 强制成功；默认优先真实嵌入清单，干净检出回退占位夹具。
	var assets ui.Assets
	switch cfg.assetsMode {
	case "explicit":
		assets = cfg.assets
	case "real":
		requireUIAssets(t)
		realAssets, err := ui.ManifestAssets()
		if err != nil {
			t.Fatalf("fixture: load embedded assets: %v", err)
		}
		assets = realAssets
	case "synthetic":
		assets = syntheticUIAssets()
	default:
		if realAssets, err := ui.ManifestAssets(); err == nil {
			assets = realAssets
		} else {
			assets = syntheticUIAssets()
		}
	}

	serverOpts := []server.Option{server.WithAssets(assets)}
	if cfg.withStore {
		if !cfg.cfgTouched || f.Config.StorageDir == "" {
			f.Config.StorageDir = t.TempDir()
		}
		db := testdb.SQLite(t)
		st := db.Open(t)
		f.Store = st
		settingsSvc, err := settings.NewService(st)
		if err != nil {
			t.Fatalf("fixture: settings service: %v", err)
		}
		serverOpts = append(serverOpts, server.WithDB(st), server.WithSettingsService(settingsSvc))
	}
	if cfg.withAudit {
		if f.Store == nil {
			t.Fatal("fixture: WithAuditLogs requires WithFixtureStore")
		}
		writer, err := audit.NewWriter(f.Store, audit.WriterOptions{ReplicaID: "replica-e2e"})
		if err != nil {
			t.Fatalf("fixture: audit writer: %v", err)
		}
		signer, err := audit.NewCursorSigner(nil)
		if err != nil {
			t.Fatalf("fixture: audit cursor signer: %v", err)
		}
		svc := &audit.Service{DB: f.Store, CursorSigner: signer}
		f.AuditWriter = writer
		f.AuditService = svc
		serverOpts = append(serverOpts, server.WithAuditService(svc))
	}
	serverOpts = append(serverOpts, cfg.srvOpts...)
	if len(cfg.routes) > 0 {
		routes := append([]func(*Fixture, *httpx.Registry) error(nil), cfg.routes...)
		serverOpts = append(serverOpts, server.WithRouteSetup(func(reg *httpx.Registry) error {
			for _, fn := range routes {
				if err := fn(f, reg); err != nil {
					return err
				}
			}
			return nil
		}))
	}
	handler, err := server.NewHandler(f.Config, logger, serverOpts...)
	if err != nil {
		t.Fatalf("fixture: server.NewHandler: %v", err)
	}
	f.Handler = handler
	f.Server = httptest.NewServer(handler)
	t.Cleanup(f.Server.Close)
	f.URL = f.Server.URL

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("fixture: cookie jar: %v", err)
	}
	f.Client = &http.Client{Jar: jar}

	for i, seed := range cfg.seeds {
		seedCtx, cancel := context.WithTimeout(context.Background(), cfg.seedTimeout)
		err := seed(seedCtx, f)
		cancel()
		if err != nil {
			t.Fatalf("fixture: seed %d failed: %v", i, err)
		}
	}
	return f
}

// ---------------- Browser harness ----------------

type browserConfig struct {
	timeout       time.Duration
	screenshotDir string
	artifactDir   string
	allow         []string
	allocOpts     []chromedp.ExecAllocatorOption
}

// BrowserOption 配置 NewBrowser。
type BrowserOption func(*browserConfig)

// WithBrowserTimeout 设置单次浏览器操作的默认超时（默认 30s）。
func WithBrowserTimeout(d time.Duration) BrowserOption {
	return func(c *browserConfig) {
		if d > 0 {
			c.timeout = d
		}
	}
}

// WithBrowserScreenshotDir 设置截图输出目录（默认 ../.tmp/screenshots）。
func WithBrowserScreenshotDir(dir string) BrowserOption {
	return func(c *browserConfig) { c.screenshotDir = dir }
}

// WithBrowserArtifactDir 设置失败产物输出目录（默认 ../.tmp/artifacts）。
func WithBrowserArtifactDir(dir string) BrowserOption {
	return func(c *browserConfig) { c.artifactDir = dir }
}

// WithBrowserAllowProblem 允许一个预期的浏览器问题：默认精确匹配完整问题文本；
// 包含 `*` 时按锚定通配符匹配（如 `console.error:*expected*`）。不再默认做子串匹配，
// 避免过宽规则掩盖无关错误。可在用例运行中调用 Browser.AllowProblem 追加。
func WithBrowserAllowProblem(pattern string) BrowserOption {
	return func(c *browserConfig) { c.allow = append(c.allow, pattern) }
}

// WithBrowserExecAllocatorOptions 追加 chromedp allocator 选项（在默认/管道开关之后）。
func WithBrowserExecAllocatorOptions(opts ...chromedp.ExecAllocatorOption) BrowserOption {
	return func(c *browserConfig) { c.allocOpts = append(c.allocOpts, opts...) }
}

// Browser 是统一的 chromedp 浏览器会话：
//   - headless 默认，CONTAINIX_E2E_NO_SANDBOX=1 追加 NoSandbox；
//     CONTAINIX_E2E_HEADFUL=1 可临时开启有头调试；CONTAINIX_E2E_CHROME_PATH 指定浏览器路径；
//   - 监听 Log/Runtime/Network 与页面级 CSP/error/unhandledrejection 探针；
//   - 收集 CSP violation、console.error、未捕获异常、HTTP 5xx 与网络加载失败
//     （4xx 视为业务响应，如 422/401，由用例显式断言，不计为浏览器错误）；
//   - 测试失败自动写 .tmp/artifacts/<test>-failure.{png,html,txt}；
//   - 未显式调用 AssertNoProblems 时也在清理阶段对未允许的问题报错。
type Browser struct {
	T   testing.TB
	cfg browserConfig
	ctx context.Context

	cancel      context.CancelFunc
	allocCancel context.CancelFunc
	closeOnce   sync.Once

	mu       sync.Mutex
	problems []string
	allow    []string
	reported bool
	requests map[network.RequestID]string
}

// NewBrowser 启动 Chrome 并启用诊断域；CONTAINIX_E2E!=1 时跳过。
func NewBrowser(t testing.TB, opts ...BrowserOption) *Browser {
	t.Helper()
	requireE2E(t)
	cfg := browserConfig{
		timeout:       30 * time.Second,
		screenshotDir: filepath.Join("..", ".tmp", "screenshots"),
		artifactDir:   filepath.Join("..", ".tmp", "artifacts"),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	allocOpts := append([]chromedp.ExecAllocatorOption{}, chromedp.DefaultExecAllocatorOptions[:]...)
	if os.Getenv("CONTAINIX_E2E_NO_SANDBOX") == "1" {
		allocOpts = append(allocOpts, chromedp.NoSandbox)
	}
	if os.Getenv("CONTAINIX_E2E_HEADFUL") == "1" {
		allocOpts = append(allocOpts, chromedp.Flag("headless", false))
	}
	if chromePath := os.Getenv("CONTAINIX_E2E_CHROME_PATH"); chromePath != "" {
		allocOpts = append(allocOpts, chromedp.ExecPath(chromePath))
	}
	allocOpts = append(allocOpts, cfg.allocOpts...)

	b := &Browser{
		T:        t,
		cfg:      cfg,
		allow:    append([]string(nil), cfg.allow...),
		requests: map[network.RequestID]string{},
	}
	allocCtx, allocCancel := chromedp.NewExecAllocator(context.Background(), allocOpts...)
	ctx, cancel := chromedp.NewContext(allocCtx, chromedp.WithListener(b.onEvent))
	b.ctx = ctx
	b.cancel = cancel
	b.allocCancel = allocCancel
	// LIFO：finalize 先于 Close 执行（可从存活浏览器抓取失败产物）。
	t.Cleanup(b.Close)
	t.Cleanup(b.finalize)

	// 首次 Run 启动浏览器且不设 chromedp 上下文超时（避免超时杀死整个浏览器），
	// 但外层用 WithBrowserTimeout（默认 30s）看门狗防止错误 Chrome 路径/挂起。
	setupDone := make(chan error, 1)
	go func() {
		setupDone <- chromedp.Do(b.ctx, chromedp.Func(func(ctx context.Context, target *chromedp.Target) error {
			if _, err := cdp.Call(ctx, target, log.Enable, cdp.Empty{}); err != nil {
				return err
			}
			if _, err := cdp.Call(ctx, target, network.Enable, network.EnableParams{}); err != nil {
				return err
			}
			_, err := cdp.Call(ctx, target, page.AddScriptToEvaluateOnNewDocument, page.AddScriptToEvaluateOnNewDocumentParams{Source: harnessPageScript})
			return err
		}))
	}()
	select {
	case err := <-setupDone:
		if err != nil {
			b.Close()
			t.Fatalf("browser init failed: %v (check Chrome install / CONTAINIX_E2E_CHROME_PATH)", err)
		}
	case <-time.After(cfg.timeout):
		b.Close()
		t.Fatalf("browser startup timed out after %s (check Chrome install / CONTAINIX_E2E_CHROME_PATH)", cfg.timeout)
	}
	return b
}

// Close 关闭浏览器与分配器；幂等。通常由测试清理自动调用。
func (b *Browser) Close() {
	b.closeOnce.Do(func() {
		b.cancel()
		b.allocCancel()
	})
}

// Context 返回浏览器基础上下文（生命周期随测试结束）；谨慎直接使用，优先 ActionContext/Do。
func (b *Browser) Context() context.Context { return b.ctx }

// ActionContext 返回带默认单次操作超时的上下文；调用方负责 cancel。
func (b *Browser) ActionContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(b.ctx, b.cfg.timeout)
}

func (b *Browser) withTimeout(d time.Duration) (context.Context, context.CancelFunc) {
	if d <= 0 || d > b.cfg.timeout {
		d = b.cfg.timeout
	}
	return context.WithTimeout(b.ctx, d)
}

// Do 在带默认超时的上下文中顺序执行 chromedp 动作；失败立即使测试失败。
func (b *Browser) Do(actions ...chromedp.Action[chromedp.Void]) {
	b.T.Helper()
	ctx, cancel := b.ActionContext()
	defer cancel()
	if err := chromedp.Do(ctx, actions...); err != nil {
		b.T.Fatalf("browser actions failed: %v (problems=%v)", err, b.Problems())
	}
}

// Navigate 打开 URL（首次调用前浏览器已由 NewBrowser 启动）。
func (b *Browser) Navigate(rawURL string) {
	b.T.Helper()
	b.Do(chromedp.Navigate(rawURL))
}

// WaitVisible 等待 CSS 选择器可见。
func (b *Browser) WaitVisible(selector string) {
	b.T.Helper()
	b.Do(chromedp.WaitVisible(chromedp.CSS(selector)))
}

// Sleep 在浏览器动作上下文内等待。
func (b *Browser) Sleep(d time.Duration) {
	b.T.Helper()
	b.Do(chromedp.Sleep(d))
}

// WaitForPageReload 执行 trigger 触发的整页导航，并等待新文档加载完成、小助手就绪。
// 旧文档被打上一次性的页面标记，只有离开旧文档且新文档 readyState=complete、
// dataset.uiReady=true 时才返回；相比仅检查可能与旧文档相同的 lang/theme 或固定 sleep，
// 可确定性避免后续 Navigate 与进行中的偏好重载竞争（net::ERR_ABORTED）。
func (b *Browser) WaitForPageReload(trigger func()) {
	b.T.Helper()
	token := fmt.Sprintf("cx-reload-%d", time.Now().UnixNano())
	if !b.EvalBool(fmt.Sprintf(`(() => { window.__cxPageSentinel = %q; return true; })()`, token)) {
		b.T.Fatal("failed to install page reload sentinel")
	}
	if trigger != nil {
		trigger()
	}
	b.WaitPredicate(fmt.Sprintf(`window.__cxPageSentinel !== %q && document.readyState === 'complete' && document.documentElement.dataset.uiReady === 'true'`, token))
}

// Cookie 返回当前页面可见的指定 Cookie 值（含 HttpOnly）；不存在时返回空字符串。
func (b *Browser) Cookie(name string) string {
	b.T.Helper()
	ctx, cancel := b.ActionContext()
	defer cancel()
	var value string
	if err := chromedp.Do(ctx, chromedp.Func(func(ctx context.Context, target *chromedp.Target) error {
		res, err := cdp.Call(ctx, target, network.GetCookies, network.GetCookiesParams{})
		if err != nil {
			return err
		}
		for _, c := range res.Cookies {
			if c != nil && c.Name == name {
				value = c.Value
				break
			}
		}
		return nil
	})); err != nil {
		b.T.Fatalf("get cookie %q: %v", name, err)
	}
	return value
}

// Click 点击 CSS 选择器匹配的元素。
func (b *Browser) Click(selector string) {
	b.T.Helper()
	b.Do(chromedp.Click(chromedp.CSS(selector)))
}

// SetValue 设置输入元素的值并触发 input/change。
func (b *Browser) SetValue(selector, value string) {
	b.T.Helper()
	b.Do(chromedp.SetValue(chromedp.CSS(selector), value))
}

// Text 返回 CSS 选择器匹配元素的 textContent。
func (b *Browser) Text(selector string) string {
	b.T.Helper()
	var out string
	ctx, cancel := b.ActionContext()
	defer cancel()
	val, err := chromedp.Run(ctx, chromedp.TextContent(chromedp.CSS(selector)))
	if err != nil {
		b.T.Fatalf("text content %q: %v", selector, err)
	}
	out = val
	return out
}

// EvalString 求值 JS 表达式并返回字符串。
func (b *Browser) EvalString(expr string) string {
	b.T.Helper()
	return b.eval[string](expr)
}

// EvalBool 求值 JS 表达式并返回布尔值。
func (b *Browser) EvalBool(expr string) bool {
	b.T.Helper()
	return b.eval[bool](expr)
}

// EvalInt 求值 JS 表达式并返回整数。
func (b *Browser) EvalInt(expr string) int {
	b.T.Helper()
	return b.eval[int](expr)
}

func (b *Browser) eval[T any](expr string) T {
	b.T.Helper()
	var out T
	ctx, cancel := b.ActionContext()
	defer cancel()
	val, err := chromedp.Run(ctx, chromedp.Evaluate[T](expr))
	if err != nil {
		b.T.Fatalf("evaluate %q: %v", expr, err)
	}
	out = val
	return out
}

// evalValue 是带显式上下文的泛型求值辅助（供需要在长流程中复用 ActionContext 的测试）。
func evalValue[T any](t testing.TB, ctx context.Context, expr string) T {
	t.Helper()
	val, err := chromedp.Run(ctx, chromedp.Evaluate[T](expr))
	if err != nil {
		t.Fatalf("evaluate %q: %v", expr, err)
	}
	return val
}

// WaitPredicate 轮询 JS 布尔表达式直至为真或超时（容忍表单提交/导航竞态）。
func (b *Browser) WaitPredicate(expr string) {
	b.T.Helper()
	deadline := time.Now().Add(b.cfg.timeout)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			b.T.Fatalf("predicate timed out: %s\n%s\nproblems=%v", expr, b.debugSnapshot(), b.Problems())
		}
		wait := 2 * time.Second
		if remaining < wait {
			wait = remaining
		}
		ctx, cancel := context.WithTimeout(b.ctx, wait)
		ok, err := chromedp.Run(ctx, chromedp.Evaluate[bool](expr))
		cancel()
		if err == nil && ok {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func (b *Browser) debugSnapshot() string {
	ctx, cancel := context.WithTimeout(b.ctx, 2*time.Second)
	defer cancel()
	out, err := chromedp.Run(ctx, chromedp.Evaluate[string](`(() => {
		const u = String(document.location.href);
		const h = (document.documentElement && document.documentElement.outerHTML) || '';
		return u + "\n" + h.slice(0, 1200);
	})()`))
	if err != nil {
		return fmt.Sprintf("(debug snapshot failed: %v)", err)
	}
	return out
}

// Screenshot 截取当前页面并写入截图目录，返回文件路径；name 无 .png 自动补全。
func (b *Browser) Screenshot(name string) string {
	b.T.Helper()
	if !strings.HasSuffix(name, ".png") {
		name += ".png"
	}
	ctx, cancel := b.ActionContext()
	defer cancel()
	shot, err := chromedp.Run(ctx, chromedp.CaptureScreenshot())
	if err != nil {
		b.T.Fatalf("screenshot %q: %v", name, err)
	}
	if err := os.MkdirAll(b.cfg.screenshotDir, 0o755); err != nil {
		b.T.Fatalf("screenshot dir: %v", err)
	}
	path := filepath.Join(b.cfg.screenshotDir, name)
	if err := os.WriteFile(path, shot, 0o644); err != nil {
		b.T.Fatalf("write screenshot: %v", err)
	}
	b.T.Logf("screenshot: %s", path)
	return path
}

// AllowProblem 允许一个预期的浏览器问题：默认精确匹配完整问题文本；包含 `*`
// 时按锚定通配符匹配（`*` 匹配任意字符序列）。可在任何时刻调用。
func (b *Browser) AllowProblem(pattern string) {
	if pattern == "" {
		return
	}
	b.mu.Lock()
	b.allow = append(b.allow, pattern)
	b.mu.Unlock()
}

// Problems 返回当前未允许的浏览器问题（CDP 事件 + 页面级探针，去重稳定）。
func (b *Browser) Problems() []string {
	b.mu.Lock()
	recorded := append([]string(nil), b.problems...)
	allow := append([]string(nil), b.allow...)
	b.mu.Unlock()
	page := b.pageProblems()
	return filterProblems(append(recorded, page...), allow)
}

func filterProblems(problems, allow []string) []string {
	seen := make(map[string]bool, len(problems))
	out := make([]string, 0, len(problems))
	for _, p := range problems {
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		allowed := false
		for _, pattern := range allow {
			if problemAllowed(p, pattern) {
				allowed = true
				break
			}
		}
		if !allowed {
			out = append(out, p)
		}
	}
	return out
}

func problemAllowed(problem, pattern string) bool {
	if pattern == "" {
		return false
	}
	if !strings.Contains(pattern, "*") {
		return problem == pattern
	}
	parts := strings.Split(pattern, "*")
	if !strings.HasPrefix(problem, parts[0]) {
		return false
	}
	rest := problem[len(parts[0]):]
	for i, part := range parts[1:] {
		if i == len(parts)-2 {
			return strings.HasSuffix(rest, part)
		}
		idx := strings.Index(rest, part)
		if idx < 0 {
			return false
		}
		rest = rest[idx+len(part):]
	}
	return true
}

// AssertNoProblems 断言无未允许的 CSP/控制台/异常/网络问题；失败时停止当前测试。
func (b *Browser) AssertNoProblems() {
	b.T.Helper()
	problems := b.Problems()
	if len(problems) == 0 {
		return
	}
	b.mu.Lock()
	b.reported = true
	b.mu.Unlock()
	b.T.Fatalf("browser problems (%d): %v", len(problems), problems)
}

func (b *Browser) record(msg string) {
	b.mu.Lock()
	b.problems = append(b.problems, msg)
	b.mu.Unlock()
}

func (b *Browser) onEvent(ev any) {
	switch e := ev.(type) {
	case *log.EventEntryAdded:
		text := e.Entry.Text
		if e.Entry.Source == log.EntrySourceViolation ||
			(e.Entry.Source == log.EntrySourceSecurity && strings.Contains(strings.ToLower(text), "csp")) {
			b.record("log:" + string(e.Entry.Source) + ":" + text)
		}
	case *runtime.EventExceptionThrown:
		detail := e.ExceptionDetails.Text
		if e.ExceptionDetails.Exception != nil && e.ExceptionDetails.Exception.Description != "" {
			detail += " " + e.ExceptionDetails.Exception.Description
		}
		b.record("exception:" + detail)
	case *runtime.EventConsoleAPICalled:
		if e.Type == runtime.ConsoleAPICalledTypeError {
			parts := make([]string, 0, len(e.Args))
			for _, arg := range e.Args {
				parts = append(parts, arg.Description)
			}
			b.record("console.error:" + strings.Join(parts, " "))
		}
	case *network.EventRequestWillBeSent:
		if e.Request != nil {
			b.mu.Lock()
			b.requests[e.RequestID] = e.Request.URL
			b.mu.Unlock()
		}
	case *network.EventResponseReceived:
		if e.Response != nil && e.Response.Status >= 500 {
			b.record(fmt.Sprintf("network:http%d:%s", e.Response.Status, e.Response.URL))
		}
	case *network.EventLoadingFailed:
		if e.Canceled || strings.Contains(e.ErrorText, "ERR_ABORTED") {
			return
		}
		b.mu.Lock()
		url := b.requests[e.RequestID]
		b.mu.Unlock()
		b.record(fmt.Sprintf("network:failed:%s:%s", url, e.ErrorText))
	}
}

func (b *Browser) pageProblems() []string {
	ctx, cancel := context.WithTimeout(b.ctx, 2*time.Second)
	defer cancel()
	vals, err := chromedp.Run(ctx, chromedp.Evaluate[[]string](`(() => {
		const h = window.__containixHarness;
		if (!h) return [];
		const out = [];
		for (const v of (h.cspViolations || [])) out.push('page:csp:' + String(v.directive || '') + ':' + String(v.blocked || ''));
		for (const e of (h.pageErrors || [])) out.push('page:error:' + String(e));
		return out;
	})()`))
	if err != nil {
		return nil
	}
	return vals
}

// finalize 在清理阶段运行：未显式断言的问题仍会报错；失败时转储截图/HTML/问题。
func (b *Browser) finalize() {
	problems := b.Problems()
	b.mu.Lock()
	reported := b.reported
	b.mu.Unlock()
	if len(problems) > 0 && !reported {
		b.mu.Lock()
		b.reported = true
		b.mu.Unlock()
		b.T.Errorf("browser reported %d problem(s): %v", len(problems), problems)
	}
	if b.T.Failed() {
		b.captureFailureArtifacts(problems)
	}
}

func (b *Browser) captureFailureArtifacts(problems []string) {
	name := sanitizeTestName(b.T.Name())
	if err := os.MkdirAll(b.cfg.artifactDir, 0o755); err != nil {
		b.T.Logf("failure artifact dir: %v", err)
		return
	}
	ctx, cancel := b.withTimeout(3 * time.Second)
	defer cancel()
	if shot, err := chromedp.Run(ctx, chromedp.CaptureScreenshot()); err == nil {
		path := filepath.Join(b.cfg.artifactDir, name+"-failure.png")
		if err := os.WriteFile(path, shot, 0o644); err == nil {
			b.T.Logf("failure screenshot: %s", path)
		}
	}
	htmlCtx, htmlCancel := b.withTimeout(3 * time.Second)
	defer htmlCancel()
	if html, err := chromedp.Run(htmlCtx, chromedp.Evaluate[string](`(() => {
		const u = String(document.location.href);
		const h = (document.documentElement && document.documentElement.outerHTML) || '';
		return "URL: " + u + "\n\n" + h;
	})()`)); err == nil {
		path := filepath.Join(b.cfg.artifactDir, name+"-failure.html")
		if err := os.WriteFile(path, []byte(html), 0o644); err == nil {
			b.T.Logf("failure HTML: %s", path)
		}
	}
	var summary strings.Builder
	summary.WriteString("test: " + b.T.Name() + "\n")
	summary.WriteString("problems:\n")
	if len(problems) == 0 {
		summary.WriteString("  (none)\n")
	}
	for _, p := range problems {
		summary.WriteString("  - " + p + "\n")
	}
	path := filepath.Join(b.cfg.artifactDir, name+"-failure.txt")
	if err := os.WriteFile(path, []byte(summary.String()), 0o644); err == nil {
		b.T.Logf("failure problems: %s", path)
	}
}

func sanitizeTestName(name string) string {
	replacer := strings.NewReplacer("/", "_", " ", "_", "\\", "_", ":", "_", "..", "_")
	return replacer.Replace(name)
}

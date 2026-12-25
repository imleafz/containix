package e2e

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chromedp/cdproto/log"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"
	"github.com/imleafz/containix/internal/config"
	"github.com/imleafz/containix/internal/server"
	"github.com/imleafz/containix/internal/ui"
)

// waitPredicate 轮询页面 JS 布尔条件，容忍表单提交导致的导航竞态。
// requireUIAssets 检查 //go:embed 所需的哈希资产与清单是否在编译前已生成。
// 资产必须在 go test 编译之前存在（使用 `mise run test-e2e`，或先执行
// `pnpm -C web install --frozen-lockfile && mise run assets`）。
func requireUIAssets(t *testing.T) {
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

func waitPredicate(ctx context.Context, expr string) error {
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		ok, err := chromedp.Run(ctx, chromedp.Evaluate[bool](expr))
		if err == nil && ok {
			return nil
		}
		time.Sleep(150 * time.Millisecond)
	}
	return fmt.Errorf("predicate timed out: %s", expr)
}

// TestUIFlow 用真实 Chrome（chromedp）验证 #45 基础 UI 关键流程：
// 严格 CSP 零违规/零控制台错误、主题/locale 切换、htmx 422 聚焦与 ARIA 关联、
// <hx-partial> 多区域更新与 HX-Trigger Toast、原生 <dialog> 焦点管理。
func TestUIFlow(t *testing.T) {
	if os.Getenv("CONTAINIX_E2E") != "1" {
		t.Skip("set CONTAINIX_E2E=1 to run browser tests")
	}
	requireUIAssets(t)
	cfg := config.Config{Role: config.RoleAll}
	h, err := server.NewHandler(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()

	var (
		mu       sync.Mutex
		problems []string
	)
	onEvent := func(ev any) {
		switch e := ev.(type) {
		case *log.EventEntryAdded:
			text := e.Entry.Text
			// 仅失败于 CSP 违规/安全日志；HTTP 404/422 由网络层报告，不属于浏览器错误。
			if e.Entry.Source == log.EntrySourceViolation ||
				(e.Entry.Source == log.EntrySourceSecurity && strings.Contains(strings.ToLower(text), "csp")) {
				mu.Lock()
				problems = append(problems, "log:"+string(e.Entry.Source)+":"+text)
				mu.Unlock()
			}
		case *runtime.EventExceptionThrown:
			mu.Lock()
			problems = append(problems, "exception:"+e.ExceptionDetails.Text)
			mu.Unlock()
		case *runtime.EventConsoleAPICalled:
			if e.Type == runtime.ConsoleAPICalledTypeError {
				var parts []string
				for _, arg := range e.Args {
					parts = append(parts, arg.Description)
				}
				mu.Lock()
				problems = append(problems, "console.error:"+strings.Join(parts, " "))
				mu.Unlock()
			}
		}
	}

	opts := append([]chromedp.ExecAllocatorOption{}, chromedp.DefaultExecAllocatorOptions[:]...)
	if os.Getenv("CONTAINIX_E2E_NO_SANDBOX") == "1" {
		opts = append(opts, chromedp.NoSandbox)
	}
	allocCtx, cancelAlloc := chromedp.NewExecAllocator(context.Background(), opts...)
	defer cancelAlloc()
	ctx, cancel := chromedp.NewContext(allocCtx, chromedp.WithListener(onEvent))
	defer cancel()

	// 首次 Run 启动浏览器，不设超时。
	if _, err := chromedp.Run(ctx, chromedp.Navigate(srv.URL+"/")); err != nil {
		t.Fatalf("navigate failed: %v", err)
	}
	actCtx, cancelAct := context.WithTimeout(ctx, 60*time.Second)
	defer cancelAct()

	if err := chromedp.Do(actCtx, chromedp.WaitVisible(chromedp.CSS("h1"))); err != nil {
		t.Fatalf("wait for h1 failed: %v", err)
	}
	// 等待本地 app.ts 小助手装载完成，避免 change 事件早于监听器注册。
	if err := waitPredicate(actCtx, `document.documentElement.dataset.uiReady === 'true'`); err != nil {
		t.Fatalf("ui helpers not ready: %v", err)
	}
	nonce, err := chromedp.Run(actCtx, chromedp.Evaluate[string](`document.querySelector('script[nonce]')?.nonce || ''`))
	if err != nil {
		t.Fatal(err)
	}
	// CodeMirror 通过 CSSOM 属性赋值（非 setAttribute("style")）产生 style 序列化；
	// 其余服务端模板/岛不得出现内联 style 属性（CSP style-src-attr 'none' 仍强制）。
	hasStyle, err := chromedp.Run(actCtx, chromedp.Evaluate[bool](`Array.from(document.querySelectorAll('[style]')).some((el) => !el.closest('.cm-editor'))`))
	if err != nil {
		t.Fatal(err)
	}
	skipText, err := chromedp.Run(actCtx, chromedp.TextContent(chromedp.CSS(".cx-skip-link")))
	if err != nil {
		t.Fatal(err)
	}
	csrfHeader, err := chromedp.Run(actCtx, chromedp.Evaluate[string](`document.body.getAttribute('hx-headers:inherited') || ''`))
	if err != nil {
		t.Fatal(err)
	}
	if nonce == "" || hasStyle || skipText == "" || !strings.Contains(csrfHeader, "X-CSRF-Token") {
		t.Fatalf("initial page state wrong: nonce=%q hasStyle=%v skip=%q csrf=%q", nonce, hasStyle, skipText, csrfHeader)
	}
	t.Logf("initial Accept-Language locale skip link: %q", skipText)

	// 先显式切到 en，再切到 zh-CN，验证无 locale 前缀 URL 下的服务端语言切换。
	_, err = chromedp.Run(actCtx, chromedp.Evaluate[bool](`(() => { const s = document.querySelector('#pref-locale'); s.value = 'en'; s.dispatchEvent(new Event('change', {bubbles:true})); return true; })()`))
	if err != nil {
		t.Fatalf("locale en switch failed: %v", err)
	}
	if err := waitPredicate(actCtx, `document.documentElement.lang === 'en'`); err != nil {
		t.Fatalf("locale en not applied: %v", err)
	}
	enSkip, err := chromedp.Run(actCtx, chromedp.TextContent(chromedp.CSS(".cx-skip-link")))
	if err != nil || enSkip != "Skip to main content" {
		t.Fatalf("en skip link = %q err=%v", enSkip, err)
	}

	// 主题切换（渐进增强表单，小助手在 select change 时提交）。
	_, err = chromedp.Run(actCtx, chromedp.Evaluate[bool](`(() => { const s = document.querySelector('#pref-theme'); s.value = 'dark'; s.dispatchEvent(new Event('change', {bubbles:true})); return true; })()`))
	if err != nil {
		t.Fatalf("theme toggle failed: %v", err)
	}
	if err := waitPredicate(actCtx, `document.documentElement.dataset.theme === 'dark'`); err != nil {
		t.Fatalf("theme not switched: %v", err)
	}

	// 语言切换（无 locale 前缀 URL，服务端 cookie 决定文案）。
	_, err = chromedp.Run(actCtx, chromedp.Evaluate[bool](`(() => { const s = document.querySelector('#pref-locale'); s.value = 'zh-CN'; s.dispatchEvent(new Event('change', {bubbles:true})); return true; })()`))
	if err != nil {
		t.Fatalf("locale switch failed: %v", err)
	}
	if err := waitPredicate(actCtx, `document.documentElement.lang === 'zh-CN'`); err != nil {
		t.Fatalf("locale not switched: %v", err)
	}
	zhSkip, err := chromedp.Run(actCtx, chromedp.TextContent(chromedp.CSS(".cx-skip-link")))
	if err != nil || zhSkip != "跳转到主内容" {
		t.Fatalf("zh-CN skip link = %q err=%v", zhSkip, err)
	}

	// 422 校验：htmx 定向交换错误容器、aria-invalid、焦点落到错误汇总。
	if err := chromedp.Do(actCtx,
		chromedp.SetValue(chromedp.CSS("#demo-form-display_name"), "a"),
		chromedp.Click(chromedp.CSS(`#demo-form button[type="submit"]`)),
	); err != nil {
		t.Fatalf("422 trigger failed: %v", err)
	}
	if err := waitPredicate(actCtx, `document.querySelector('#demo-form-errors')?.textContent.includes('长度过短') === true`); err != nil {
		dbg, _ := chromedp.Run(actCtx, chromedp.Evaluate[string](`document.querySelector('#demo-form-errors')?.outerHTML || 'missing'`))
		t.Fatalf("422 fragment not swapped: %v; errors=%s; problems=%v", err, dbg, problems)
	}
	invalid, err := chromedp.Run(actCtx, chromedp.Evaluate[string](`document.querySelector('#demo-form-display_name')?.getAttribute('aria-invalid') || ''`))
	if err != nil {
		t.Fatal(err)
	}
	focused, err := chromedp.Run(actCtx, chromedp.Evaluate[string](`document.activeElement?.id || ''`))
	if err != nil {
		t.Fatal(err)
	}
	if invalid != "true" || focused != "demo-form-errors" {
		t.Fatalf("422 a11y state wrong: aria-invalid=%q focus=%q", invalid, focused)
	}

	// 成功提交：<hx-partial> 多区域更新 + HX-Trigger containix-toast + Toast 文本。
	_, err = chromedp.Run(actCtx, chromedp.Evaluate[bool](`(() => { window.__toastCount = 0; document.addEventListener('containix-toast', () => { window.__toastCount += 1; }); return true; })()`))
	if err != nil {
		t.Fatal(err)
	}
	if err := chromedp.Do(actCtx,
		chromedp.SetValue(chromedp.CSS("#demo-form-display_name"), "Alice"),
		chromedp.Click(chromedp.CSS(`#demo-form button[type="submit"]`)),
	); err != nil {
		t.Fatalf("success trigger failed: %v", err)
	}
	if err := waitPredicate(actCtx, `document.querySelector('#demo-result')?.textContent.includes('你好，Alice！') === true`); err != nil {
		t.Fatalf("partial result not updated: %v", err)
	}
	toastCount, err := chromedp.Run(actCtx, chromedp.Evaluate[int](`window.__toastCount || 0`))
	if err != nil {
		t.Fatal(err)
	}
	toastText, err := chromedp.Run(actCtx, chromedp.TextContent(chromedp.CSS("#toast-region")))
	if err != nil {
		t.Fatal(err)
	}
	if toastCount < 1 || !strings.Contains(toastText, "示例表单已保存") {
		t.Fatalf("HX-Trigger/toast wrong: count=%d text=%q", toastCount, toastText)
	}
	// 成功后旧错误块与 ARIA 状态必须清除，焦点不留在旧错误汇总。
	errorsText, err := chromedp.Run(actCtx, chromedp.TextContent(chromedp.CSS("#demo-form-errors")))
	if err != nil {
		t.Fatal(err)
	}
	stillInvalid, err := chromedp.Run(actCtx, chromedp.Evaluate[bool](`!!document.querySelector('#demo-form [aria-invalid="true"]')`))
	if err != nil {
		t.Fatal(err)
	}
	focusedAfter, err := chromedp.Run(actCtx, chromedp.Evaluate[string](`document.activeElement?.id || ''`))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(errorsText) != "" || stillInvalid || focusedAfter == "demo-form-errors" {
		t.Fatalf("stale 422 state after success: errors=%q aria-invalid=%v focus=%q", errorsText, stillInvalid, focusedAfter)
	}

	// 原生 <dialog> 打开与 Esc 关闭。
	if err := chromedp.Do(actCtx,
		chromedp.Click(chromedp.CSS(`[data-dialog-open="demo-confirm"]`)),
		chromedp.WaitVisible(chromedp.CSS("#demo-confirm")),
	); err != nil {
		t.Fatalf("dialog open failed: %v", err)
	}
	dialogOpen, err := chromedp.Run(actCtx, chromedp.Evaluate[bool](`document.querySelector('#demo-confirm')?.open === true`))
	if err != nil || !dialogOpen {
		t.Fatalf("dialog not open: %v err=%v", dialogOpen, err)
	}
	if err := chromedp.Do(actCtx, chromedp.KeyEvent("\u001b")); err != nil {
		t.Fatalf("dialog escape failed: %v", err)
	}
	if err := waitPredicate(actCtx, `document.querySelector('#demo-confirm')?.open === false`); err != nil {
		t.Fatalf("dialog not closed: %v", err)
	}

	// 截图仅放 .tmp/，不入库。
	shots := filepath.Join("..", ".tmp", "screenshots")
	if err := os.MkdirAll(shots, 0o755); err != nil {
		t.Fatal(err)
	}
	shot, err := chromedp.Run(actCtx, chromedp.CaptureScreenshot())
	if err != nil {
		t.Fatalf("screenshot failed: %v", err)
	}
	path := filepath.Join(shots, "ui-flow.png")
	if err := os.WriteFile(path, shot, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("screenshot: %s", path)

	mu.Lock()
	defer mu.Unlock()
	if len(problems) > 0 {
		t.Fatalf("browser CSP/console problems (%d): %v", len(problems), problems)
	}
}

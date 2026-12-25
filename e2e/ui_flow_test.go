package e2e

import (
	"strings"
	"testing"

	"github.com/chromedp/chromedp"
)

// TestUIFlow 用真实 Chrome（chromedp harness）验证 #45 基础 UI 关键流程：
// 严格 CSP 零违规/零控制台错误、主题/locale 切换、htmx 422 聚焦与 ARIA 关联、
// <hx-partial> 多区域更新与 HX-Trigger Toast、原生 <dialog> 焦点管理。
func TestUIFlow(t *testing.T) {
	requireE2E(t)
	requireUIAssets(t)
	f := NewAppFixture(t, WithRealAssets())
	b := NewBrowser(t)

	b.Navigate(f.URL + "/")
	b.WaitVisible("h1")
	// 等待本地 app.ts 小助手装载完成，避免 change 事件早于监听器注册。
	b.WaitPredicate(`document.documentElement.dataset.uiReady === 'true'`)

	nonce := b.EvalString(`document.querySelector('script[nonce]')?.nonce || ''`)
	// CodeMirror 通过 CSSOM 属性赋值（非 setAttribute("style")）产生 style 序列化；
	// 其余服务端模板/岛不得出现内联 style 属性（CSP style-src-attr 'none' 仍强制）。
	hasStyle := b.EvalBool(`Array.from(document.querySelectorAll('[style]')).some((el) => !el.closest('.cm-editor'))`)
	skipText := b.Text(".cx-skip-link")
	csrfHeader := b.EvalString(`document.body.getAttribute('hx-headers:inherited') || ''`)
	if nonce == "" || hasStyle || skipText == "" || !strings.Contains(csrfHeader, "X-CSRF-Token") {
		t.Fatalf("initial page state wrong: nonce=%q hasStyle=%v skip=%q csrf=%q", nonce, hasStyle, skipText, csrfHeader)
	}
	t.Logf("initial Accept-Language locale skip link: %q", skipText)

	// 先显式切到 en，再切到 zh-CN，验证无 locale 前缀 URL 下的服务端语言切换。
	if !b.EvalBool(`(() => { const s = document.querySelector('#pref-locale'); s.value = 'en'; s.dispatchEvent(new Event('change', {bubbles:true})); return true; })()`) {
		t.Fatal("failed to trigger locale en change")
	}
	b.WaitPredicate(`document.documentElement.lang === 'en'`)
	if enSkip := b.Text(".cx-skip-link"); enSkip != "Skip to main content" {
		t.Fatalf("en skip link = %q", enSkip)
	}

	// 主题切换（渐进增强表单，小助手在 select change 时提交）。
	if !b.EvalBool(`(() => { const s = document.querySelector('#pref-theme'); s.value = 'dark'; s.dispatchEvent(new Event('change', {bubbles:true})); return true; })()`) {
		t.Fatal("failed to trigger theme change")
	}
	b.WaitPredicate(`document.documentElement.dataset.theme === 'dark'`)

	// 语言切换（无 locale 前缀 URL，服务端 cookie 决定文案）。
	if !b.EvalBool(`(() => { const s = document.querySelector('#pref-locale'); s.value = 'zh-CN'; s.dispatchEvent(new Event('change', {bubbles:true})); return true; })()`) {
		t.Fatal("failed to trigger locale zh-CN change")
	}
	b.WaitPredicate(`document.documentElement.lang === 'zh-CN'`)
	if zhSkip := b.Text(".cx-skip-link"); zhSkip != "跳转到主内容" {
		t.Fatalf("zh-CN skip link = %q", zhSkip)
	}

	// 422 校验：htmx 定向交换错误容器、aria-invalid、焦点落到错误汇总。
	b.SetValue("#demo-form-display_name", "a")
	b.Click(`#demo-form button[type="submit"]`)
	b.WaitPredicate(`document.querySelector('#demo-form-errors')?.textContent.includes('长度过短') === true`)
	invalid := b.EvalString(`document.querySelector('#demo-form-display_name')?.getAttribute('aria-invalid') || ''`)
	focused := b.EvalString(`document.activeElement?.id || ''`)
	if invalid != "true" || focused != "demo-form-errors" {
		t.Fatalf("422 a11y state wrong: aria-invalid=%q focus=%q", invalid, focused)
	}

	// 成功提交：<hx-partial> 多区域更新 + HX-Trigger containix-toast + Toast 文本。
	if !b.EvalBool(`(() => { window.__toastCount = 0; document.addEventListener('containix-toast', () => { window.__toastCount += 1; }); return true; })()`) {
		t.Fatal("failed to install toast listener")
	}
	b.SetValue("#demo-form-display_name", "Alice")
	b.Click(`#demo-form button[type="submit"]`)
	b.WaitPredicate(`document.querySelector('#demo-result')?.textContent.includes('你好，Alice！') === true`)
	toastCount := b.EvalInt(`window.__toastCount || 0`)
	toastText := b.Text("#toast-region")
	if toastCount < 1 || !strings.Contains(toastText, "示例表单已保存") {
		t.Fatalf("HX-Trigger/toast wrong: count=%d text=%q", toastCount, toastText)
	}
	// 成功后旧错误块与 ARIA 状态必须清除，焦点不留在旧错误汇总。
	errorsText := b.Text("#demo-form-errors")
	stillInvalid := b.EvalBool(`!!document.querySelector('#demo-form [aria-invalid="true"]')`)
	focusedAfter := b.EvalString(`document.activeElement?.id || ''`)
	if strings.TrimSpace(errorsText) != "" || stillInvalid || focusedAfter == "demo-form-errors" {
		t.Fatalf("stale 422 state after success: errors=%q aria-invalid=%v focus=%q", errorsText, stillInvalid, focusedAfter)
	}

	// 原生 <dialog> 打开与 Esc 关闭。
	b.Click(`[data-dialog-open="demo-confirm"]`)
	b.WaitVisible("#demo-confirm")
	if !b.EvalBool(`document.querySelector('#demo-confirm')?.open === true`) {
		t.Fatal("dialog not open")
	}
	b.Do(chromedp.KeyEvent("\u001b"))
	b.WaitPredicate(`document.querySelector('#demo-confirm')?.open === false`)

	// 截图仅放 .tmp/，不入库。
	b.Screenshot("ui-flow")
	b.AssertNoProblems()
}

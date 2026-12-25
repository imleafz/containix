package e2e

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/input"
	"github.com/chromedp/cdproto/log"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"
	"github.com/imleafz/containix/internal/config"
	"github.com/imleafz/containix/internal/server"
	"github.com/imleafz/containix/internal/ui"
)

func evalValue[T any](t *testing.T, ctx context.Context, expr string) T {
	t.Helper()
	val, err := chromedp.Run(ctx, chromedp.Evaluate[T](expr))
	if err != nil {
		t.Fatalf("evaluate %q: %v", expr, err)
	}
	return val
}

func waitFor(t *testing.T, ctx context.Context, expr string) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		ok, err := chromedp.Run(ctx, chromedp.Evaluate[bool](expr))
		if err == nil && ok {
			return
		}
		time.Sleep(120 * time.Millisecond)
	}
	debug, _ := chromedp.Run(ctx, chromedp.Evaluate[string](`document.documentElement.outerHTML.slice(0, 800)`))
	t.Fatalf("condition timed out: %s\n%s", expr, debug)
}

func cdpAction(fn func(ctx context.Context, t *chromedp.Target) error) chromedp.Action[chromedp.Void] {
	return chromedp.Func(fn)
}

// TestIslandsRuntimeFlow 在真实 Chrome 中验证 #46 资源清单/严格 CSP 与岛运行时：
// 哈希 JS/chunk 加载、nonce、生命周期（mount/update/destroy）、htmx 片段换入换出、
// 错误隔离、重复初始化防护、运行时独立卸载与缓存/安全头。
func TestIslandsRuntimeFlow(t *testing.T) {
	if os.Getenv("CONTAINIX_E2E") != "1" {
		t.Skip("set CONTAINIX_E2E=1 to run browser tests")
	}
	requireUIAssets(t)
	assets, err := ui.ManifestAssets()
	if err != nil {
		t.Fatal(err)
	}

	// ---- 服务端响应头、清单 URL 与缓存校验（真实 handler） ----
	h, err := server.NewHandler(config.Config{Role: config.RoleAll}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()

	pageResp, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	pageBody, _ := io.ReadAll(pageResp.Body)
	_ = pageResp.Body.Close()
	if pageResp.StatusCode != http.StatusOK || pageResp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("page status/cache = %d %q", pageResp.StatusCode, pageResp.Header.Get("Cache-Control"))
	}
	csp := pageResp.Header.Get("Content-Security-Policy")
	for _, want := range []string{"script-src 'self' 'nonce-", "'strict-dynamic'", "script-src-attr 'none'", "style-src 'self' 'nonce-", "style-src-attr 'none'"} {
		if !strings.Contains(csp, want) {
			t.Fatalf("page CSP missing %q: %s", want, csp)
		}
	}
	if strings.Contains(csp, "unsafe-inline") || strings.Contains(csp, "unsafe-eval") {
		t.Fatalf("CSP must stay strict: %s", csp)
	}
	nonceMatch := regexp.MustCompile(`'nonce-([A-Za-z0-9+/=_-]{16,})'`).FindStringSubmatch(csp)
	if len(nonceMatch) != 2 {
		t.Fatalf("missing CSP nonce: %s", csp)
	}
	html := string(pageBody)
	htmlNonceMatch := regexp.MustCompile(`<script type="module" src="[^"]+" nonce="([^"]+)"></script>`).FindStringSubmatch(html)
	if len(htmlNonceMatch) != 2 || htmlNonceMatch[1] != nonceMatch[1] {
		t.Fatalf("HTML script nonce %v does not match CSP nonce %q", htmlNonceMatch, nonceMatch[1])
	}
	for _, want := range []string{
		`<script type="module" src="` + assets.JS + `" nonce="` + nonceMatch[1] + `"></script>`,
		`<link rel="stylesheet" href="` + assets.CSS + `">`,
		`data-island="chart"`, `data-island="yaml-editor"`, `data-island="upload"`,
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("HTML missing %q", want)
		}
	}
	for _, banned := range []string{`/static/app.js`, `/static/app.css`, `style="`, `hx-on`, `onclick=`} {
		if strings.Contains(html, banned) {
			t.Fatalf("HTML contains forbidden %q", banned)
		}
	}
	// 清单资产：Content-Type/强 ETag/immutable/304/HEAD；旧固定名与 manifest 本身不可公开读取。
	for _, tc := range []struct {
		path     string
		wantType string
	}{
		{assets.JS, "text/javascript; charset=utf-8"},
		{assets.CSS, "text/css; charset=utf-8"},
	} {
		resp, err := http.Get(srv.URL + tc.path)
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != tc.wantType ||
			resp.Header.Get("Cache-Control") != "public, max-age=31536000, immutable" {
			t.Fatalf("%s headers wrong: status=%d ct=%q cache=%q", tc.path, resp.StatusCode, resp.Header.Get("Content-Type"), resp.Header.Get("Cache-Control"))
		}
		sum := sha256.Sum256(data)
		wantETag := `"` + hex.EncodeToString(sum[:]) + `"`
		if resp.Header.Get("ETag") != wantETag {
			t.Fatalf("%s ETag = %q, want strong %q", tc.path, resp.Header.Get("ETag"), wantETag)
		}
		condReq, _ := http.NewRequest(http.MethodGet, srv.URL+tc.path, nil)
		condReq.Header.Set("If-None-Match", wantETag)
		condResp, err := http.DefaultClient.Do(condReq)
		if err != nil {
			t.Fatal(err)
		}
		condBody, _ := io.ReadAll(condResp.Body)
		_ = condResp.Body.Close()
		if condResp.StatusCode != http.StatusNotModified || len(condBody) != 0 {
			t.Fatalf("%s conditional GET = %d body=%d", tc.path, condResp.StatusCode, len(condBody))
		}
		headResp, err := http.Head(srv.URL + tc.path)
		if err != nil {
			t.Fatal(err)
		}
		headBody, _ := io.ReadAll(headResp.Body)
		_ = headResp.Body.Close()
		if headResp.StatusCode != http.StatusOK || len(headBody) != 0 || headResp.Header.Get("Cache-Control") != "public, max-age=31536000, immutable" {
			t.Fatalf("%s HEAD = %d body=%d cache=%q", tc.path, headResp.StatusCode, len(headBody), headResp.Header.Get("Cache-Control"))
		}
	}
	for _, path := range []string{"/static/app.js", "/static/app.css", "/static/generated/manifest.json", "/static/generated/missing.js"} {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s = %d, want 404", path, resp.StatusCode)
		}
	}

	// ---- 浏览器验证 ----
	var (
		mu       sync.Mutex
		problems []string
	)
	record := func(s string) {
		mu.Lock()
		problems = append(problems, s)
		mu.Unlock()
	}
	onEvent := func(ev any) {
		switch e := ev.(type) {
		case *log.EventEntryAdded:
			text := e.Entry.Text
			if e.Entry.Source == log.EntrySourceViolation ||
				(e.Entry.Source == log.EntrySourceSecurity && strings.Contains(strings.ToLower(text), "csp")) {
				record("log:" + string(e.Entry.Source) + ":" + text)
			}
		case *runtime.EventExceptionThrown:
			detail := e.ExceptionDetails.Text
			if e.ExceptionDetails.Exception != nil {
				detail += " " + e.ExceptionDetails.Exception.Description
			}
			record("exception:" + detail)
		case *runtime.EventConsoleAPICalled:
			if e.Type == runtime.ConsoleAPICalledTypeError {
				parts := []string{}
				for _, arg := range e.Args {
					parts = append(parts, arg.Description)
				}
				record("console.error:" + strings.Join(parts, " "))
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

	// 首次 Run 启动浏览器，不设超时；启用 Log 域并在每个新文档注入 CSP/错误探针。
	if err := chromedp.Do(ctx,
		cdpAction(func(ctx context.Context, t *chromedp.Target) error {
			if _, err := cdp.Call(ctx, t, log.Enable, cdp.Empty{}); err != nil {
				return err
			}
			tracker := `window.__cspViolations = []; window.__pageErrors = [];
document.addEventListener('securitypolicyviolation', (e) => window.__cspViolations.push({directive: e.violatedDirective, blocked: e.blockedURI}));
window.addEventListener('error', (e) => window.__pageErrors.push(String(e.message || 'error')));
window.addEventListener('unhandledrejection', (e) => window.__pageErrors.push('unhandledrejection:' + String(e.reason)));`
			_, err := cdp.Call(ctx, t, page.AddScriptToEvaluateOnNewDocument, page.AddScriptToEvaluateOnNewDocumentParams{Source: tracker})
			return err
		}),
	); err != nil {
		t.Fatalf("browser init failed: %v", err)
	}
	actCtx, cancelAct := context.WithTimeout(ctx, 90*time.Second)
	defer cancelAct()

	if err := chromedp.Do(actCtx, chromedp.Navigate(srv.URL+"/")); err != nil {
		t.Fatalf("navigate failed: %v", err)
	}
	waitFor(t, actCtx, `document.documentElement.dataset.uiReady === 'true'`)
	waitFor(t, actCtx, `['chart','yaml-editor','upload'].every((name) => {
		const el = document.querySelector('[data-island="' + name + '"]');
		return el && el.dataset.islandState === 'mounted' && el.dataset.islandReady === 'true';
	})`)
	waitFor(t, actCtx, `!!document.querySelector('#sample-yaml-editor .cm-editor') && document.querySelectorAll('#sample-chart svg rect.cx-chart-bar').length === 4`)
	// 初始 YAML 示例必须保留换行（不能被模板折叠成非法单行）。
	waitFor(t, actCtx, `document.querySelector('#sample-yaml-input')?.value === "name: demo\nimage: nginx:latest\n" && document.querySelector('#sample-yaml-editor .cm-content')?.innerText.includes('name: demo') === true`)

	// 哈希入口/chunk 与无外链：仅同源 /static/generated/ 资源。
	resources := evalValue[[]string](t, actCtx, `performance.getEntriesByType('resource').map((r) => r.name)`)
	sawApp, sawChunk := false, false
	for _, raw := range resources {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("bad resource URL %q: %v", raw, err)
		}
		base, _ := url.Parse(srv.URL)
		if u.Scheme != base.Scheme || u.Host != base.Host {
			t.Fatalf("external resource requested: %s", raw)
		}
		if u.Path == assets.JS {
			sawApp = true
		}
		if strings.HasPrefix(u.Path, "/static/generated/chunk-") && strings.HasSuffix(u.Path, ".js") {
			sawChunk = true
		}
		if u.Path == "/static/app.js" || u.Path == "/static/app.css" {
			t.Fatalf("legacy asset requested: %s", raw)
		}
	}
	if !sawApp || !sawChunk {
		t.Fatalf("expected hashed app + dynamic chunk requests, saw app=%v chunk=%v resources=%v", sawApp, sawChunk, resources)
	}

	// nonce、无内联脚本/样式属性（CodeMirror 的 CSSOM 属性赋值除外）与运行时状态。
	scriptNonce := evalValue[string](t, actCtx, `document.querySelector('script[type="module"][src]')?.nonce || ''`)
	if scriptNonce == "" {
		t.Fatal("module script nonce is empty")
	}
	if got := evalValue[int](t, actCtx, `document.querySelectorAll('script:not([src])').length`); got != 0 {
		t.Fatalf("inline scripts present: %d", got)
	}
	if got := evalValue[int](t, actCtx, `Array.from(document.querySelectorAll('[style]')).filter((el) => !el.closest('.cm-editor')).length`); got != 0 {
		t.Fatalf("unexpected inline style attributes outside CodeMirror: %d", got)
	}
	styleInfo := evalValue[[]map[string]any](t, actCtx, `Array.from(document.querySelectorAll('style')).map((s) => ({nonce: s.nonce, cm: s.textContent.includes('.cm-')}))`)
	if len(styleInfo) == 0 {
		t.Fatal("expected CodeMirror nonce style element")
	}
	for _, st := range styleInfo {
		if st["nonce"] != scriptNonce {
			t.Fatalf("style element nonce mismatch: %+v", st)
		}
	}
	if got := evalValue[bool](t, actCtx, `window.ContainixIslands.isRunning() === true && window.ContainixIslands.activeCount() === 3 && document.querySelector('#sample-upload').dataset.uploadReady === 'true'`); !got {
		t.Fatal("island runtime initial state wrong")
	}

	// 事件通信：点击柱状图派发 containix-chart-select。
	if _, err := chromedp.Run(actCtx, chromedp.Evaluate[bool](`(() => {
		window.__chartEvents = [];
		document.addEventListener('containix-chart-select', (e) => window.__chartEvents.push(e.detail));
		const bar = document.querySelector('#sample-chart rect.cx-chart-bar');
		bar.dispatchEvent(new MouseEvent('click', {bubbles: true}));
		return true;
	})()`)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, actCtx, `window.__chartEvents.length === 1 && window.__chartEvents[0].value === 3 && window.__chartEvents[0].index === 0`)
	// 图表键盘可访问性：Enter/Space 激活柱条并派发同一事件。
	if _, err := chromedp.Run(actCtx, chromedp.Evaluate[bool](`(() => {
		const bars = document.querySelectorAll('#sample-chart rect.cx-chart-bar');
		bars[0].focus();
		bars[0].dispatchEvent(new KeyboardEvent('keydown', {key: 'Enter', bubbles: true}));
		bars[1].dispatchEvent(new KeyboardEvent('keydown', {key: ' ', bubbles: true}));
		return true;
	})()`)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, actCtx, `window.__chartEvents.length === 3 && window.__chartEvents[1].value === 3 && window.__chartEvents[2].value === 5 && window.__chartEvents[2].index === 1`)

	// 上传骨架：文件选择与拖拽事件转发（不发请求），仅记录纯元数据。
	if _, err := chromedp.Run(actCtx, chromedp.Evaluate[bool](`(() => {
		window.__uploadEvents = [];
		document.addEventListener('containix-upload-files', (e) => window.__uploadEvents.push(e.detail));
		const dt = new DataTransfer();
		dt.items.add(new File(['hello'], 'demo.txt', {type: 'text/plain'}));
		const input = document.querySelector('#sample-upload-input');
		input.files = dt.files;
		input.dispatchEvent(new Event('change', {bubbles: true}));
		return true;
	})()`)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, actCtx, `window.__uploadEvents.length === 1 && window.__uploadEvents[0].source === 'input' && window.__uploadEvents[0].files.length === 1 && window.__uploadEvents[0].files[0].name === 'demo.txt' && window.__uploadEvents[0].files[0].size === 5`)
	if _, err := chromedp.Run(actCtx, chromedp.Evaluate[bool](`(() => {
		const dt = new DataTransfer();
		dt.items.add(new File(['world!'], 'drop.txt', {type: 'text/plain'}));
		const root = document.querySelector('#sample-upload');
		root.dispatchEvent(new DragEvent('dragover', {bubbles: true, cancelable: true, dataTransfer: dt}));
		const hadClass = root.classList.contains('cx-upload-dragover');
		root.dispatchEvent(new DragEvent('drop', {bubbles: true, cancelable: true, dataTransfer: dt}));
		window.__uploadDragHadClass = hadClass && !root.classList.contains('cx-upload-dragover');
		return true;
	})()`)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, actCtx, `window.__uploadEvents.length === 2 && window.__uploadEvents[1].source === 'drop' && window.__uploadEvents[1].files[0].name === 'drop.txt' && window.__uploadEvents[1].files[0].size === 6 && window.__uploadDragHadClass === true`)

	// 生命周期记录器（document 级；detached 销毁事件也在 document 派发）。
	if _, err := chromedp.Run(actCtx, chromedp.Evaluate[bool](`(() => {
		window.__lifecycle = [];
		for (const name of ['containix-island-mounted','containix-island-updated','containix-island-destroyed','containix-island-error','containix-island-unavailable']) {
			document.addEventListener(name, (e) => window.__lifecycle.push(Object.assign({type: name}, e.detail || {})));
		}
		return true;
	})()`)); err != nil {
		t.Fatal(err)
	}

	// update 生命周期：修改 data-island-props 触发同一实例 update（不重新 mount）。
	if _, err := chromedp.Run(actCtx, chromedp.Evaluate[bool](`(() => {
		const el = document.querySelector('#sample-chart');
		el.setAttribute('data-island-props', JSON.stringify({label: 'Updated chart', values: [1, 9, 4]}));
		return true;
	})()`)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, actCtx, `document.querySelectorAll('#sample-chart svg rect.cx-chart-bar').length === 3 && window.__lifecycle.some((e) => e.type === 'containix-island-updated' && e.id === 'sample-chart')`)
	if got := evalValue[int](t, actCtx, `window.__lifecycle.filter((e) => e.type === 'containix-island-mounted' && e.id === 'sample-chart').length`); got != 0 {
		t.Fatalf("update should not remount sample chart, mounted events=%d", got)
	}
	if got := evalValue[bool](t, actCtx, `document.querySelector('#sample-chart').dataset.islandState === 'mounted' && window.ContainixIslands.activeCount() === 3`); !got {
		t.Fatal("chart state after update wrong")
	}

	// 重复初始化防护：重复 htmx:after:process / scan 不产生第二个 mount。
	if _, err := chromedp.Run(actCtx, chromedp.Evaluate[bool](`(() => {
		const el = document.querySelector('#sample-chart');
		for (let i = 0; i < 3; i++) el.dispatchEvent(new CustomEvent('htmx:after:process', {bubbles: true}));
		window.ContainixIslands.scan();
		return true;
	})()`)); err != nil {
		t.Fatal(err)
	}
	if err := chromedp.Do(actCtx, chromedp.Sleep(250*time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if got := evalValue[int](t, actCtx, `window.__lifecycle.filter((e) => e.type === 'containix-island-mounted' && e.id === 'sample-chart').length`); got != 0 {
		t.Fatalf("duplicate init remounted sample chart: %d", got)
	}
	if got := evalValue[bool](t, actCtx, `document.querySelectorAll('#sample-chart svg').length === 1 && window.ContainixIslands.activeCount() === 3`); !got {
		t.Fatal("duplicate init produced duplicate island DOM or records")
	}

	// 错误隔离 + 非 htmx DOM 动态插入/移除 + terminal 延期 + 重复 scan 事件去重 + 修复重试。
	if _, err := chromedp.Run(actCtx, chromedp.Evaluate[bool](`(() => {
		const bad = document.createElement('div');
		bad.id = 'bad-island';
		bad.dataset.island = 'chart';
		bad.setAttribute('data-island-props', '{not-json');
		const good = document.createElement('div');
		good.id = 'late-chart';
		good.dataset.island = 'chart';
		good.setAttribute('data-island-props', JSON.stringify({label: 'Late', values: [1, 2]}));
		const term = document.createElement('div');
		term.id = 'terminal-island';
		term.dataset.island = 'terminal';
		const unknown = document.createElement('div');
		unknown.id = 'unknown-island';
		unknown.dataset.island = 'unknown-island';
		document.body.append(bad, good, term, unknown);
		return true;
	})()`)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, actCtx, `document.querySelector('#bad-island')?.dataset.islandState === 'error' && document.querySelector('#late-chart')?.dataset.islandState === 'mounted' && document.querySelector('#terminal-island')?.dataset.islandState === 'deferred' && document.querySelector('#unknown-island')?.dataset.islandState === 'error' && window.ContainixIslands.activeCount() === 4`)
	if got := evalValue[bool](t, actCtx, `window.__lifecycle.some((e) => e.type === 'containix-island-error' && e.id === 'bad-island' && e.reason === 'invalid_props') && window.__lifecycle.some((e) => e.type === 'containix-island-unavailable' && e.id === 'terminal-island') && window.__lifecycle.some((e) => e.type === 'containix-island-unavailable' && e.id === 'unknown-island') && document.querySelectorAll('#late-chart svg rect.cx-chart-bar').length === 2`); !got {
		t.Fatal("error isolation/deferred terminal state wrong")
	}
	// 重复 scan/htmx:after:process 不得重复派发 invalid_props/未知岛/terminal deferred 事件，也不得重复更新已挂载岛。
	if _, err := chromedp.Run(actCtx, chromedp.Evaluate[bool](`(() => {
		for (let i = 0; i < 3; i++) {
			window.ContainixIslands.scan();
			document.dispatchEvent(new CustomEvent('htmx:after:process', {bubbles: true}));
		}
		return true;
	})()`)); err != nil {
		t.Fatal(err)
	}
	if err := chromedp.Do(actCtx, chromedp.Sleep(250*time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if got := evalValue[bool](t, actCtx, `(() => {
		const count = (type, id) => window.__lifecycle.filter((e) => e.type === type && e.id === id).length;
		return count('containix-island-error', 'bad-island') === 1 &&
			count('containix-island-unavailable', 'terminal-island') === 1 &&
			count('containix-island-unavailable', 'unknown-island') === 1 &&
			count('containix-island-mounted', 'late-chart') === 1 &&
			window.ContainixIslands.activeCount() === 4;
	})()`); !got {
		t.Fatal("repeated scan duplicated invalid/unknown/deferred/mount events")
	}
	// 修正非法 props（属性变更解除已处理标记）后应可重新挂载。
	if _, err := chromedp.Run(actCtx, chromedp.Evaluate[bool](`(() => {
		document.querySelector('#bad-island').setAttribute('data-island-props', JSON.stringify({label: 'Fixed', values: [4, 4]}));
		return true;
	})()`)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, actCtx, `document.querySelector('#bad-island')?.dataset.islandState === 'mounted' && window.ContainixIslands.activeCount() === 5 && document.querySelectorAll('#bad-island svg rect.cx-chart-bar').length === 2`)
	// 移除动态岛根：MutationObserver 销毁（非 powered 根主路径）。
	if _, err := chromedp.Run(actCtx, chromedp.Evaluate[bool](`(() => {
		window.__lateRoot = document.querySelector('#late-chart');
		window.__lateRoot.remove();
		document.querySelector('#bad-island').remove();
		document.querySelector('#terminal-island').remove();
		document.querySelector('#unknown-island').remove();
		return true;
	})()`)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, actCtx, `window.__lateRoot.dataset.islandState === 'destroyed' && window.__lateRoot.dataset.islandReady === 'false' && window.ContainixIslands.activeCount() === 3 && window.__lifecycle.some((e) => e.type === 'containix-island-destroyed' && e.id === 'late-chart' && e.reason === 'removed')`)

	// CodeMirror 输入事件、CSP nonce 与 textarea 同步。
	if _, err := chromedp.Run(actCtx, chromedp.Evaluate[bool](`(() => {
		window.__editorEvents = [];
		document.addEventListener('containix-editor-change', (e) => window.__editorEvents.push(e.detail.value));
		const content = document.querySelector('#sample-yaml-editor .cm-content');
		content.focus();
		return true;
	})()`)); err != nil {
		t.Fatal(err)
	}
	if _, err := chromedp.Call(actCtx, input.InsertText, input.InsertTextParams{Text: "abc"}); err != nil {
		t.Fatalf("insert text into CodeMirror failed: %v", err)
	}
	waitFor(t, actCtx, `document.querySelector('#sample-yaml-editor textarea')?.value.includes('abc') === true && window.__editorEvents.length > 0`)
	if got := evalValue[bool](t, actCtx, `document.querySelector('#sample-yaml-editor textarea').hidden === true`); !got {
		t.Fatal("CodeMirror should hide source textarea while mounted")
	}

	// htmx 片段交换换入/换出岛根：旧非 powered 根销毁、新根挂载。
	if err := chromedp.Do(actCtx,
		chromedp.SetValue(chromedp.CSS("#demo-form-display_name"), "Alice"),
		chromedp.Click(chromedp.CSS(`#demo-form button[type="submit"]`)),
	); err != nil {
		t.Fatalf("submit demo form failed: %v", err)
	}
	waitFor(t, actCtx, `document.querySelector('#demo-result #demo-result-chart')?.dataset.islandState === 'mounted' && document.querySelectorAll('#demo-result #demo-result-chart svg rect.cx-chart-bar').length === 3 && window.__lifecycle.some((e) => e.type === 'containix-island-mounted' && e.id === 'demo-result-chart')`)
	if _, err := chromedp.Run(actCtx, chromedp.Evaluate[bool](`(() => {
		window.__oldResultChart = document.querySelector('#demo-result [data-island]');
		return true;
	})()`)); err != nil {
		t.Fatal(err)
	}
	if err := chromedp.Do(actCtx,
		chromedp.SetValue(chromedp.CSS("#demo-form-display_name"), "Bob"),
		chromedp.Click(chromedp.CSS(`#demo-form button[type="submit"]`)),
	); err != nil {
		t.Fatalf("second demo form submit failed: %v", err)
	}
	waitFor(t, actCtx, `document.querySelector('#demo-result [data-island]') && document.querySelector('#demo-result [data-island]') !== window.__oldResultChart && document.querySelector('#demo-result [data-island]')?.dataset.islandState === 'mounted' && window.__oldResultChart.dataset.islandState === 'destroyed' && !window.__oldResultChart.isConnected && window.__lifecycle.some((e) => e.type === 'containix-island-destroyed' && e.id === 'demo-result-chart' && e.reason === 'removed')`)

	// bfcache 持久化 pagehide 不得销毁岛；pageshow 恢复时保持/重扫。
	if _, err := chromedp.Run(actCtx, chromedp.Evaluate[bool](`(() => {
		const before = window.ContainixIslands.activeCount();
		window.dispatchEvent(new PageTransitionEvent('pagehide', {persisted: true}));
		window.dispatchEvent(new PageTransitionEvent('pageshow', {persisted: true}));
		return window.ContainixIslands.activeCount() === before && document.querySelector('#sample-chart')?.dataset.islandState === 'mounted';
	})()`)); err != nil {
		t.Fatal(err)
	}

	// 截图（仅 .tmp/）。
	shots := filepath.Join("..", ".tmp", "screenshots")
	if err := os.MkdirAll(shots, 0o755); err != nil {
		t.Fatal(err)
	}
	shot, err := chromedp.Run(actCtx, chromedp.CaptureScreenshot())
	if err != nil {
		t.Fatalf("screenshot failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(shots, "islands-runtime.png"), shot, 0o644); err != nil {
		t.Fatal(err)
	}

	// 运行时独立卸载：stop 销毁全部岛并断开 observer/监听；新岛不再挂载。
	beforeStop := evalValue[int](t, actCtx, `window.ContainixIslands.activeCount()`)
	if beforeStop != 4 {
		t.Fatalf("active islands before stop = %d, want 4", beforeStop)
	}
	if _, err := chromedp.Run(actCtx, chromedp.Evaluate[bool](`(() => {
		window.ContainixIslands.stop();
		const el = document.createElement('div');
		el.id = 'stopped-island';
		el.dataset.island = 'chart';
		el.setAttribute('data-island-props', JSON.stringify({label: 'Stopped', values: [5]}));
		document.body.append(el);
		return window.ContainixIslands.isRunning() === false && window.ContainixIslands.activeCount() === 0;
	})()`)); err != nil {
		t.Fatal(err)
	}
	if err := chromedp.Do(actCtx, chromedp.Sleep(300*time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if got := evalValue[bool](t, actCtx, `document.querySelector('#stopped-island').dataset.islandState === undefined && document.querySelectorAll('#stopped-island svg').length === 0 && document.querySelector('#sample-chart').dataset.islandState === 'destroyed'`); !got {
		t.Fatal("runtime stop did not unload islands/ignore new roots")
	}
	// 最后一个 CodeMirror 实例销毁后不应遗留 style-mod 注入的 <style>。
	if got := evalValue[bool](t, actCtx, `Array.from(document.querySelectorAll('style')).every((s) => !s.textContent.includes('.cm-'))`); !got {
		t.Fatal("CodeMirror style element leaked after destroy")
	}
	// 重新 start 可恢复扫描（独立生命周期）。
	if _, err := chromedp.Run(actCtx, chromedp.Evaluate[bool](`(() => { window.ContainixIslands.start(); return true; })()`)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, actCtx, `document.querySelector('#sample-chart').dataset.islandState === 'mounted' && document.querySelector('#sample-yaml-editor').dataset.islandState === 'mounted'`)

	// 隔离运行时（通过动态 import 同一入口模块取得 createIslandRuntime 测试工厂）：
	// 1) mount 抛错时逆序执行已注册 cleanupFns；2) 加载中 props 变更新值在挂载后应用。
	if _, err := chromedp.Run(actCtx, chromedp.Evaluate[bool](`(() => {
		window.__islandModuleReady = false;
		import(document.querySelector('script[type="module"][src]').src).then((mod) => {
			window.__islandModule = mod;
			window.__islandModuleReady = true;
		}).catch(() => { window.__islandModuleReady = 'error'; });
		return true;
	})()`)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, actCtx, `window.__islandModuleReady === true && typeof window.__islandModule.createIslandRuntime === 'function'`)
	if _, err := chromedp.Run(actCtx, chromedp.Evaluate[bool](`(() => {
		window.ContainixIslands.stop();
		window.__cleanupOrder = [];
		const rt = window.__islandModule.createIslandRuntime((name) =>
			name === 'test-fail'
				? () => Promise.resolve({
						mount(root, ctx) {
							ctx.onCleanup(() => window.__cleanupOrder.push('first'));
							ctx.onCleanup(() => window.__cleanupOrder.push('second'));
							throw new Error('boom');
						},
					})
				: null
		);
		window.__failRuntime = rt;
		const root = document.createElement('div');
		root.id = 'test-fail-island';
		root.dataset.island = 'test-fail';
		document.body.append(root);
		rt.start();
		return true;
	})()`)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, actCtx, `document.querySelector('#test-fail-island')?.dataset.islandState === 'error' && window.__cleanupOrder.length === 2`)
	if got := evalValue[string](t, actCtx, `window.__cleanupOrder.join(',')`); got != "second,first" {
		t.Fatalf("mount failure cleanup order = %q, want second,first", got)
	}
	if _, err := chromedp.Run(actCtx, chromedp.Evaluate[bool](`(() => {
		window.__failRuntime.stop();
		document.querySelector('#test-fail-island')?.remove();
		window.__slowMounts = 0;
		window.__slowUpdates = [];
		window.__slowInitial = null;
		const rt = window.__islandModule.createIslandRuntime((name) =>
			name === 'test-slow'
				? () => new Promise((resolve) => {
						window.__resolveSlow = () => resolve({
							mount(root, ctx) {
								window.__slowMounts += 1;
								window.__slowInitial = ctx.props;
								return { update(props) { window.__slowUpdates.push(props); } };
							},
						});
					})
				: null
		);
		window.__slowRuntime = rt;
		const root = document.createElement('div');
		root.id = 'test-slow-island';
		root.dataset.island = 'test-slow';
		root.setAttribute('data-island-props', JSON.stringify({v: 1}));
		document.body.append(root);
		rt.start();
		return true;
	})()`)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, actCtx, `document.querySelector('#test-slow-island')?.dataset.islandState === 'loading' && typeof window.__resolveSlow === 'function'`)
	if _, err := chromedp.Run(actCtx, chromedp.Evaluate[bool](`(() => {
		document.querySelector('#test-slow-island').setAttribute('data-island-props', JSON.stringify({v: 2}));
		return true;
	})()`)); err != nil {
		t.Fatal(err)
	}
	if err := chromedp.Do(actCtx, chromedp.Sleep(150*time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, err := chromedp.Run(actCtx, chromedp.Evaluate[bool](`(() => { window.__resolveSlow(); return true; })()`)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, actCtx, `document.querySelector('#test-slow-island')?.dataset.islandState === 'mounted' && window.__slowMounts === 1 && window.__slowUpdates.length === 1 && window.__slowUpdates[0].v === 2 && window.__slowInitial.v === 1`)
	if _, err := chromedp.Run(actCtx, chromedp.Evaluate[bool](`(() => {
		window.__slowRuntime.stop();
		document.querySelector('#test-slow-island')?.remove();
		return true;
	})()`)); err != nil {
		t.Fatal(err)
	}

	pageViolations := evalValue[[]map[string]any](t, actCtx, `window.__cspViolations || []`)
	pageErrors := evalValue[[]string](t, actCtx, `window.__pageErrors || []`)
	if len(pageViolations) > 0 || len(pageErrors) > 0 {
		t.Fatalf("page CSP violations/errors: violations=%v errors=%v", pageViolations, pageErrors)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(problems) > 0 {
		t.Fatalf("browser CSP/console problems (%d): %v", len(problems), problems)
	}
	t.Logf("islands runtime flow verified; resources=%s", fmt.Sprintf("%v", resources))
}

package htmxresp

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/a-h/templ"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/i18n"
	"github.com/imleafz/containix/internal/ui/primitive"
)

func fixedComponent(s string) templ.Component {
	return templ.ComponentFunc(func(_ context.Context, w io.Writer) error {
		_, err := w.Write([]byte(s))
		return err
	})
}

func TestRequestModeAndVary(t *testing.T) {
	cases := []struct {
		name, hx, reqType string
		partial           bool
	}{
		{"partial", "true", "partial", true},
		{"mixed case", "TRUE", "Partial", true},
		{"full", "true", "full", false},
		{"missing type", "true", "", false},
		{"unknown type", "true", "morph", false},
		{"type only", "", "partial", false},
		{"not htmx", "", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			if tc.hx != "" {
				r.Header.Set("HX-Request", tc.hx)
			}
			if tc.reqType != "" {
				r.Header.Set("HX-Request-Type", tc.reqType)
			}
			if got := IsPartial(r); got != tc.partial {
				t.Fatalf("IsPartial = %v, want %v", got, tc.partial)
			}
		})
	}
	if got := Vary(); got != "HX-Request, HX-Request-Type, Accept-Language, Cookie" {
		t.Fatalf("Vary = %q", got)
	}
	if got := Vary("HX-Boosted, Accept-Language"); got != "HX-Request, HX-Request-Type, Accept-Language, Cookie, HX-Boosted" {
		t.Fatalf("Vary extra = %q", got)
	}
}

func TestRenderBuffersOnError(t *testing.T) {
	bad := templ.ComponentFunc(func(context.Context, io.Writer) error {
		return errors.New("boom")
	})
	rec := httptest.NewRecorder()
	err := Render(context.Background(), rec, http.StatusOK, bad)
	if err == nil {
		t.Fatal("expected render error")
	}
	if rec.Body.Len() != 0 || rec.Flushed || rec.Header().Get("Content-Type") != "" {
		t.Fatalf("partial response written on render error: code=%d body=%q header=%v", rec.Code, rec.Body.String(), rec.Header())
	}
}

func TestRenderDualAndFragmentSafety(t *testing.T) {
	ctx := i18n.WithLocale(context.Background(), "en")
	page := fixedComponent("<!doctype html><html><body><h1>page</h1></body></html>")
	fragment := fixedComponent(`<section id="system-content">fragment</section>`)
	for _, tc := range []struct {
		partial bool
		want    string
	}{
		{false, "page"},
		{true, "fragment"},
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		if tc.partial {
			r.Header.Set("HX-Request", "true")
			r.Header.Set("HX-Request-Type", "partial")
		}
		rec := httptest.NewRecorder()
		if err := RenderDual(ctx, rec, r, page, fragment); err != nil {
			t.Fatalf("render dual: %v", err)
		}
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), tc.want) {
			t.Fatalf("code=%d body=%s", rec.Code, rec.Body.String())
		}
		if rec.Header().Get("Vary") != Vary() || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("missing contract headers: %v", rec.Header())
		}
	}
	for _, bad := range []string{
		`<div style="color:red">x</div>`,
		`<button onclick="alert(1)">x</button>`,
		`<a hx-on::after-request="alert(1)">x</a>`,
		`<a href="javascript:alert(1)">x</a>`,
		`<img src='  JaVaScRiPt:alert(1)'>`,
		`<div><script>alert(1)</script></div>`,
		`<style nonce="abc">a{}</style>`,
		`<input value="ok" onerror="alert(1)">`,
		`<svg><a xlink:href="javascript:alert(1)">x</a></svg>`,
		`<svg><use xlink:href=" data:text/html,<script>alert(1)</script>"></use></svg>`,
		`<a xml:base="JaVaScRiPt:alert(1)" href="/x">x</a>`,
	} {
		if err := AssertFragmentSafe([]byte(bad)); !errors.Is(err, ErrFragmentUnsafe) {
			t.Fatalf("unsafe fragment accepted: %s", bad)
		}
	}
	// 已转义的用户输入（含 on*=/style= 字样）只是属性值文本，不应误报 500。
	for _, safe := range []string{
		`<input type="text" value="&lt;img src=x onerror=alert(1)&gt;">`,
		`<input value="style=&quot;color:red&quot; onclick=alert(1)">`,
	} {
		if err := AssertHTMLSafe([]byte(safe)); err != nil {
			t.Fatalf("escaped attribute text rejected: %s: %v", safe, err)
		}
	}
	// 真实未转义内联处理器仍须拒绝。
	for _, bad := range []string{
		`<input value="ok" onclick="alert(1)">`,
		`<div style="color:red">x</div>`,
		`<a hx-on:click="alert(1)">x</a>`,
	} {
		if err := AssertHTMLSafe([]byte(bad)); !errors.Is(err, ErrFragmentUnsafe) {
			t.Fatalf("real inline handler accepted: %s", bad)
		}
	}
	// 实体/控制字符混淆的危险 URL（浏览器会按 javascript: 等解析）必须拒绝。
	for _, bad := range []string{
		`<a href="java&#115;cript:alert(1)">x</a>`,
		`<a href="java&#x09;script:alert(1)">x</a>`,
		"<a href=\"java\nscript:alert(1)\">x</a>",
		"<a href=\"java\tscript:alert(1)\">x</a>",
		`<a href="&Tab;javascript:alert(1)">x</a>`,
		`<a href="vbscript:msgbox(1)">x</a>`,
		`<img src="data:text/html,<script>alert(1)</script>">`,
		`<a hx-get="java&#115;cript:alert(1)">x</a>`,
	} {
		if err := AssertHTMLSafe([]byte(bad)); !errors.Is(err, ErrFragmentUnsafe) {
			t.Fatalf("obfuscated dangerous URL accepted: %s", bad)
		}
	}
	for _, safe := range []string{
		`<a href="https://example.com/a?b=1&amp;c=2">x</a>`,
		`<a href="/admin/teams?team_id=1">x</a>`,
		`<a href="#main">x</a>`,
	} {
		if err := AssertHTMLSafe([]byte(safe)); err != nil {
			t.Fatalf("safe URL rejected: %s: %v", safe, err)
		}
	}
}

func TestAssertHTMLSafeIgnoresEscapedPayloads(t *testing.T) {
	// 合法显示名/团队名中含 " onerror=" 等危险字样，经 templ 转义后只是文本或属性值，必须放行。
	for _, safe := range []string{
		`<input id="x" name="display_name" type="text" value="' onerror=&#39;alert(1)&#39;">`,
		`<input id="x" name="display_name" type="text" value="&#39; onerror=&#39;alert(1)&quot;">`,
		`<td>&#39; onerror=&#39;alert(1)</td>`,
		`<p>a &lt;img src=x onerror=alert(1)&gt; style=none</p>`,
		`<div data-note="a < b style=none onclick=noop">text</div>`,
		`<!-- <button onclick="x"> --> <p>ok</p>`,
		`<p>1 < 2 and 3 > 2</p>`,
		`<svg><a xlink:href="https://example.com/docs">docs</a><use xlink:href="#icon"></use></svg>`,
	} {
		if err := AssertHTMLSafe([]byte(safe)); err != nil {
			t.Fatalf("safe escaped HTML rejected: %s: %v", safe, err)
		}
		if err := AssertFragmentSafe([]byte(safe)); err != nil {
			t.Fatalf("safe escaped fragment rejected: %s: %v", safe, err)
		}
	}
}

func TestWriteValidation422Contract(t *testing.T) {
	ctx := i18n.WithLocale(context.Background(), "zh-CN")
	fields := []core.FieldError{
		{Field: "display_name", Code: core.FieldRequired},
		{Field: "evil<script>", Code: core.FieldUnknownField},
	}
	r := httptest.NewRequest(http.MethodPost, "/demo/form", nil)
	r.Header.Set("HX-Request", "true")
	r.Header.Set("HX-Request-Type", "partial")
	rec := httptest.NewRecorder()
	rec.Header().Set("HX-Trigger", `{"containix-toast":{}}`)
	rec.Header().Set("HX-Redirect", "/other")
	if err := WriteValidation(ctx, rec, r, "demo-form", fields, map[string]string{"display_name": "显示名称"}); err != nil {
		t.Fatal(err)
	}
	body := rec.Body.String()
	for _, want := range []string{
		`id="demo-form-errors"`, `role="alert"`, `aria-live="assertive"`, `tabindex="-1"`,
		`<ul data-error-fields>`, `data-field="display_name"`, `href="#demo-form-display_name"`,
		`显示名称: 此字段为必填项。`, `evil&lt;script&gt;`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q in %s", want, body)
		}
	}
	if rec.Code != 422 || rec.Header().Get("HX-Trigger") != "" || rec.Header().Get("HX-Redirect") != "" {
		t.Fatalf("bad 422 headers/state: code=%d headers=%v", rec.Code, rec.Header())
	}
	if rec.Header().Get("Vary") != Vary() || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("missing vary/no-store: %v", rec.Header())
	}
}

func TestWritePartialsPureAndSetTrigger2xxOnly(t *testing.T) {
	ctx := i18n.WithLocale(context.Background(), "en")
	r := httptest.NewRequest(http.MethodPost, "/demo/form", nil)
	r.Header.Set("HX-Request", "true")
	r.Header.Set("HX-Request-Type", "partial")
	rec := httptest.NewRecorder()
	err := WritePartials(ctx, rec, http.StatusOK, nil, []Partial{
		{Target: "#demo-result", Swap: "outerHTML", Content: fixedComponent(`<section id="demo-result">ok</section>`)},
		{Target: "#toast-region", Swap: "innerHTML", Content: primitive.Toast(primitive.ToastProps{Level: primitive.LevelSuccess, Message: "Saved"})},
	})
	if err != nil {
		t.Fatal(err)
	}
	body := rec.Body.String()
	// 纯 partial 响应不含主内容；htmx 4.0.2 默认跳过主交换。
	if strings.Count(body, `<hx-partial hx-target="#demo-result" hx-swap="outerHTML">`) != 1 ||
		strings.Count(body, `<hx-partial hx-target="#toast-region" hx-swap="innerHTML">`) != 1 ||
		!strings.Contains(body, `</hx-partial>`) {
		t.Fatalf("partial response malformed: %s", body)
	}
	if err := SetTrigger(rec, http.StatusOK, map[string]any{"containix-toast": map[string]any{"level": "success", "message": "Saved"}}); err != nil {
		t.Fatal(err)
	}
	if got := rec.Header().Get("HX-Trigger"); !strings.Contains(got, `"containix-toast"`) {
		t.Fatalf("HX-Trigger = %q", got)
	}
	if err := SetTrigger(rec, http.StatusUnprocessableEntity, map[string]any{"containix-toast": "no"}); err != nil {
		t.Fatal(err)
	}
	if rec.Header().Get("HX-Trigger") != "" {
		t.Fatal("non-2xx HX-Trigger not cleared")
	}
	if err := SetTrigger(rec, http.StatusOK, map[string]any{"evil": 1}); err == nil {
		t.Fatal("non containix- event accepted")
	}
	if err := SetTrigger(rec, http.StatusOK, map[string]any{"containix-x": map[string]any{"target": "#x"}}); err == nil {
		t.Fatal("target selector accepted")
	}
	// 非 2xx 的 WritePartials/Render 必须清理 HX-Trigger/HX-Redirect/HX-Location。
	bad := httptest.NewRecorder()
	bad.Header().Set("HX-Trigger", `{"containix-toast":{}}`)
	bad.Header().Set("HX-Redirect", "/login")
	bad.Header().Set("HX-Location", "/other")
	if err := WritePartials(ctx, bad, http.StatusUnprocessableEntity, nil, []Partial{
		{Target: "#demo-errors", Content: fixedComponent("error")},
	}); err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"HX-Trigger", "HX-Redirect", "HX-Location"} {
		if bad.Header().Get(h) != "" {
			t.Fatalf("non-2xx WritePartials kept %s", h)
		}
	}
	bad2 := httptest.NewRecorder()
	bad2.Header().Set("HX-Redirect", "/login")
	if err := Render(ctx, bad2, http.StatusForbidden, fixedComponent("<p>denied</p>")); err != nil {
		t.Fatal(err)
	}
	if bad2.Header().Get("HX-Redirect") != "" {
		t.Fatal("non-2xx Render kept HX-Redirect")
	}
	rec = httptest.NewRecorder()
	if err := SetTrigger(rec, http.StatusOK, map[string]any{"containix-toast": map[string]any{"message": "示例表单已保存 🎉"}}); err != nil {
		t.Fatal(err)
	}
	ascii := rec.Header().Get("HX-Trigger")
	for _, r := range ascii {
		if r > 0x7e {
			t.Fatalf("non-ASCII HX-Trigger header: %q", ascii)
		}
	}
	if !strings.Contains(ascii, `\u793a\u4f8b`) {
		t.Fatalf("unicode not escaped in HX-Trigger: %q", ascii)
	}
}

func TestRedirectsAndUnauthorized(t *testing.T) {
	htmxReq := httptest.NewRequest(http.MethodPost, "/demo/form", nil)
	htmxReq.Header.Set("HX-Request", "true")
	rec := httptest.NewRecorder()
	if err := WriteSuccessRedirect(rec, htmxReq, "/", RedirectFull); err != nil {
		t.Fatal(err)
	}
	if rec.Code != 200 || rec.Header().Get("HX-Redirect") != "/" || rec.Header().Get("Location") != "" {
		t.Fatalf("htmx redirect wrong: code=%d headers=%v", rec.Code, rec.Header())
	}
	plainReq := httptest.NewRequest(http.MethodPost, "/demo/form", nil)
	rec = httptest.NewRecorder()
	if err := WriteSuccessRedirect(rec, plainReq, "/?a=1", RedirectFull); err != nil {
		t.Fatal(err)
	}
	if rec.Code != 303 || rec.Header().Get("Location") != "/?a=1" || rec.Header().Get("HX-Redirect") != "" {
		t.Fatalf("non-htmx PRG wrong: code=%d headers=%v", rec.Code, rec.Header())
	}
	if err := WriteSuccessRedirect(httptest.NewRecorder(), plainReq, "https://evil.example", RedirectFull); err == nil {
		t.Fatal("open redirect accepted")
	}

	unauthHTMX := httptest.NewRequest(http.MethodGet, "/admin?x=1", nil)
	unauthHTMX.Header.Set("HX-Request", "true")
	rec = httptest.NewRecorder()
	if !WriteUnauthorized(rec, unauthHTMX, "/admin?x=1") {
		t.Fatal("htmx 401 not handled")
	}
	if rec.Code != 401 || rec.Header().Get("HX-Redirect") != "/login?return_to=%2Fadmin%3Fx%3D1" ||
		rec.Header().Get("WWW-Authenticate") != "" || rec.Header().Get("HX-Trigger") != "" {
		t.Fatalf("htmx 401 wrong: code=%d headers=%v", rec.Code, rec.Header())
	}
	unauthGet := httptest.NewRequest(http.MethodGet, "/admin?x=1", nil)
	rec = httptest.NewRecorder()
	if !WriteUnauthorized(rec, unauthGet, "/admin?x=1") || rec.Code != 303 {
		t.Fatalf("non-htmx GET 401 redirect wrong: code=%d", rec.Code)
	}
	unauthPost := httptest.NewRequest(http.MethodPost, "/admin", nil)
	rec = httptest.NewRecorder()
	if WriteUnauthorized(rec, unauthPost, "//evil.example") {
		t.Fatal("non-htmx POST should not auto-redirect")
	}
}

func TestSSEHTMLPartialSkeletonAndReset(t *testing.T) {
	ctx := i18n.WithLocale(context.Background(), "en")
	rec := httptest.NewRecorder()
	comp := fixedComponent("<hx-partial hx-target=\"#activity\"><p>line1</p>\n<p>line2</p></hx-partial>")
	if err := WriteSSEHTMLPartial(rec, "cursor-1", ctx, comp); err != nil {
		t.Fatal(err)
	}
	body := rec.Body.String()
	if !strings.HasPrefix(body, "id: cursor-1\n") ||
		!strings.Contains(body, "data: <hx-partial hx-target=\"#activity\"><p>line1</p>\n") ||
		!strings.Contains(body, "data: <p>line2</p></hx-partial>\n\n") {
		t.Fatalf("SSE frame wrong: %q", body)
	}
	if rec.Header().Get("Content-Type") != ContentTypeSSE {
		t.Fatalf("SSE content type = %q", rec.Header().Get("Content-Type"))
	}
	oversize := fixedComponent(strings.Repeat("x", MaxSSEFragmentBytes+1))
	rec = httptest.NewRecorder()
	if err := WriteSSEHTMLPartial(rec, "cursor-2", ctx, oversize); err == nil || rec.Body.Len() != 0 {
		t.Fatalf("oversized SSE fragment should not write truncated body: err=%v len=%d", err, rec.Body.Len())
	}
	rec = httptest.NewRecorder()
	if err := WriteSSEReset(rec, "cursor-3", SSEResetData{Reason: "cursor_expired"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rec.Body.String(), "event: reset\n") || !strings.Contains(rec.Body.String(), `"reason":"cursor_expired"`) {
		t.Fatalf("reset frame wrong: %q", rec.Body.String())
	}
}

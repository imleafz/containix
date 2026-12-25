// Package htmxresp 封装 htmx 4 页面/片段响应约定（Web UI 工程规范 §2–§3、
// API 契约 §6），供 #58/#70 等页面复用；与 internal/httpx、internal/core 协同，
// 不读取数据库或全局请求状态。
package htmxresp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/a-h/templ"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/i18n"
	"github.com/imleafz/containix/internal/ui/primitive"
)

const (
	ContentTypeHTML = "text/html; charset=utf-8"
	ContentTypeSSE  = "text/event-stream; charset=utf-8"
	// MaxSSEFragmentBytes 限制单条 SSE HTML 片段渲染缓冲；超限不发送截断 HTML。
	MaxSSEFragmentBytes = 64 * 1024
)

// ErrFragmentUnsafe 表示片段包含 CSP 禁用结构或不完整 HTML。
var ErrFragmentUnsafe = errors.New("htmxresp: unsafe html fragment")

// IsHTMX 报告请求是否由 htmx 发出（仅 HX-Request: true）。
func IsHTMX(r *http.Request) bool {
	return r != nil && strings.EqualFold(strings.TrimSpace(r.Header.Get("HX-Request")), "true")
}

// IsPartial 按 API 契约 §6.1 判断片段表示：必须同时满足 HX-Request: true
// 且 HX-Request-Type: partial；full、缺失、未知值一律按整页处理。
func IsPartial(r *http.Request) bool {
	return IsHTMX(r) && strings.EqualFold(strings.TrimSpace(r.Header.Get("HX-Request-Type")), "partial")
}

// Vary 返回双表示与语言/cookie 依赖的 Vary 值，并去重合并额外来源。
func Vary(extra ...string) string {
	parts := []string{}
	seen := map[string]bool{}
	add := func(s string) {
		for _, p := range strings.Split(s, ",") {
			p = strings.TrimSpace(p)
			if p == "" || strings.EqualFold(p, "*") || seen[strings.ToLower(p)] {
				continue
			}
			seen[strings.ToLower(p)] = true
			parts = append(parts, p)
		}
	}
	add(core.HTMLVaryHeader)
	add("Accept-Language, Cookie")
	for _, e := range extra {
		add(e)
	}
	return strings.Join(parts, ", ")
}

// Render 先把 templ 组件渲染到内存缓冲，成功后再写状态码、响应头与响应体；
// 渲染失败时不写任何字节，调用方可安全回退到通用 500（不会输出半截 HTML）。
func Render(ctx context.Context, w http.ResponseWriter, status int, c templ.Component, vary ...string) error {
	var buf bytes.Buffer
	if err := c.Render(ctx, &buf); err != nil {
		return fmt.Errorf("htmxresp: render: %w", err)
	}
	if err := AssertHTMLSafe(buf.Bytes()); err != nil {
		return err
	}
	if !hasDocumentShell(buf.Bytes()) {
		if err := AssertFragmentSafe(buf.Bytes()); err != nil {
			return err
		}
	}
	w.Header().Set("Content-Type", ContentTypeHTML)
	w.Header().Set("Cache-Control", core.CacheControlNoStore)
	clearNon2xxHeaders(w, status) // 非 2xx 绝不携带 HX-Trigger/HX-Redirect/HX-Location
	w.Header().Set("Vary", Vary(vary...))
	w.WriteHeader(status)
	_, err := w.Write(buf.Bytes())
	return err
}

// RenderDual 按 HX-Request + HX-Request-Type 选择整页或定向片段，复用同一 ctx。
func RenderDual(ctx context.Context, w http.ResponseWriter, r *http.Request, page, fragment templ.Component) error {
	if IsPartial(r) {
		return Render(ctx, w, http.StatusOK, fragment)
	}
	return Render(ctx, w, http.StatusOK, page)
}

// WriteValidation 返回 HTTP 422 与仅含错误汇总的片段（根 id = <formID>-errors）。
// 不返回 JSON 外壳、不改 200、不发送 HX-Trigger/HX-Redirect；用户输入由未替换的表单 DOM 或整页保留。
func WriteValidation(ctx context.Context, w http.ResponseWriter, r *http.Request, formID string, fields []core.FieldError, labels map[string]string) error {
	views := primitive.TranslateFieldErrors(ctx, fields, labels, formID)
	comp := primitive.FormErrors(primitive.FormErrorsProps{
		FormID:    formID,
		ErrorCode: string(core.CodeValidationError),
		Title:     i18n.T(ctx, "form.errors_title"),
		Fields:    views,
	})
	var buf bytes.Buffer
	if err := comp.Render(ctx, &buf); err != nil {
		return err
	}
	if err := AssertFragmentSafe(buf.Bytes()); err != nil {
		return err
	}
	clearNon2xxHeaders(w, http.StatusUnprocessableEntity)
	w.Header().Set("Content-Type", ContentTypeHTML)
	w.Header().Set("Cache-Control", core.CacheControlNoStore)
	w.Header().Set("Vary", Vary())
	w.WriteHeader(http.StatusUnprocessableEntity)
	_, err := w.Write(buf.Bytes())
	return err
}

// Partial 是 <hx-partial> 多区域更新中的单个区域。
type Partial struct {
	Target  string
	Swap    string
	Content templ.Component
}

// WritePartials 输出一个或多个 <hx-partial hx-target="..." hx-swap="..."> 元素。
// main 为 nil 时仅输出 partial 区域：htmx 4.0.2 纯 partial 响应默认跳过主交换
// （swapEmpty ?? !hasPartials），无需依赖 swapEmpty:true 覆盖。
func WritePartials(ctx context.Context, w http.ResponseWriter, status int, main templ.Component, partials []Partial) error {
	var buf bytes.Buffer
	if main != nil {
		if err := main.Render(ctx, &buf); err != nil {
			return err
		}
	}
	for _, p := range partials {
		if !validTargetSelector(p.Target) {
			return fmt.Errorf("%w: invalid partial target", ErrFragmentUnsafe)
		}
		writeAll := func(s string) error {
			_, err := buf.WriteString(s)
			return err
		}
		if err := writeAll(`<hx-partial hx-target="`); err != nil {
			return err
		}
		if err := writeEscaped(&buf, p.Target); err != nil {
			return err
		}
		if err := writeAll(`"`); err != nil {
			return err
		}
		if p.Swap != "" {
			if err := writeAll(` hx-swap="`); err != nil {
				return err
			}
			if err := writeEscaped(&buf, p.Swap); err != nil {
				return err
			}
			if err := writeAll(`"`); err != nil {
				return err
			}
		}
		if err := writeAll(`>`); err != nil {
			return err
		}
		if p.Content != nil {
			if err := p.Content.Render(ctx, &buf); err != nil {
				return err
			}
		}
		if err := writeAll(`</hx-partial>`); err != nil {
			return err
		}
	}
	if err := AssertFragmentSafe(buf.Bytes()); err != nil {
		return err
	}
	clearNon2xxHeaders(w, status)
	w.Header().Set("Content-Type", ContentTypeHTML)
	w.Header().Set("Cache-Control", core.CacheControlNoStore)
	w.Header().Set("Vary", Vary())
	w.WriteHeader(status)
	_, err := w.Write(buf.Bytes())
	return err
}

func clearNon2xxHeaders(w http.ResponseWriter, status int) {
	if status < 200 || status >= 300 {
		w.Header().Del("HX-Trigger")
		// 401 登录跳转是唯一允许的非 2xx HX-Redirect 例外（API 契约 §6.4）。
		if status != http.StatusUnauthorized {
			w.Header().Del("HX-Redirect")
		}
		w.Header().Del("HX-Location")
	}
}

// validTargetSelector 只接受稳定的 #id 选择器（htmx 4 partial hx-target）。
func validTargetSelector(target string) bool {
	if len(target) < 2 || len(target) > 128 || target[0] != '#' {
		return false
	}
	for i := 1; i < len(target); i++ {
		c := target[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

func writeEscaped(buf *bytes.Buffer, s string) error {
	_, err := buf.WriteString(html.EscapeString(s))
	return err
}

// SetTrigger 仅在 2xx 响应设置 HX-Trigger；事件名必须以 containix- 开头，
// 值为合法 JSON 对象（不含用户构造的 target 选择器），非 2xx 一律删除该头。
func SetTrigger(w http.ResponseWriter, status int, events map[string]any) error {
	if status < 200 || status >= 300 {
		w.Header().Del("HX-Trigger")
		return nil
	}
	if len(events) == 0 {
		return nil
	}
	for name := range events {
		if !strings.HasPrefix(name, "containix-") || strings.ContainsAny(name, " \t\r\n,:<>\"'") {
			return fmt.Errorf("htmxresp: invalid trigger event name %q", name)
		}
		if _, hasTarget := events[name].(map[string]any); hasTarget {
			if _, ok := events[name].(map[string]any)["target"]; ok {
				// target 是 htmx 选择器特殊键，不允许由业务事件传入。
				return errors.New("htmxresp: trigger payload must not contain target selector")
			}
		}
	}
	encoded, err := json.Marshal(events)
	if err != nil {
		return err
	}
	// HTTP 头按 Latin-1 解释，非 ASCII 文本在浏览器端会乱码；
	// 将非 ASCII 字节编码为 \uXXXX（JSON.parse/HCON 会还原为原 Unicode 文本）。
	w.Header().Set("HX-Trigger", asciiJSON(string(encoded)))
	return nil
}

func asciiJSON(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r >= 0x20 && r <= 0x7e {
			b.WriteRune(r)
			continue
		}
		for _, unit := range utf16.Encode([]rune{r}) {
			fmt.Fprintf(&b, `\u%04x`, unit)
		}
	}
	return b.String()
}

// RedirectMode 区分整页重载与站内 GET 导航。
type RedirectMode string

const (
	RedirectFull     RedirectMode = "full"     // HX-Redirect
	RedirectLocation RedirectMode = "location" // HX-Location（仅同源 GET）
)

// WriteSuccessRedirect 仅在 2xx/非 htmx 303 语义下发送重定向：
// htmx 请求使用 2xx + HX-Redirect/HX-Location；非 htmx 使用 303 See Other；
// 目标必须是经 core.ValidateReturnTo 校验的同源相对路径（禁止开放重定向）。
func WriteSuccessRedirect(w http.ResponseWriter, r *http.Request, target string, mode RedirectMode) error {
	safe, err := core.ValidateReturnTo(target)
	if err != nil {
		return fmt.Errorf("%w: unsafe redirect target", err)
	}
	w.Header().Set("Cache-Control", core.CacheControlNoStore)
	w.Header().Set("Vary", Vary())
	if IsHTMX(r) {
		if mode == RedirectLocation {
			w.Header().Set("HX-Location", safe)
		} else {
			w.Header().Set("HX-Redirect", safe)
		}
		w.WriteHeader(http.StatusOK)
		return nil
	}
	w.Header().Set("Location", safe)
	w.WriteHeader(http.StatusSeeOther)
	return nil
}

// WriteUnauthorized 按 API 契约 §6.4 处理未认证 HTML/htmx 响应：
// htmx 请求返回 401 + HX-Redirect 到登录页（唯一非 2xx 例外，不带 WWW-Authenticate）；
// 非 htmx 页面 GET 返回 303 到登录页，其余由调用方渲染 401 错误页。
// 返回 handled=true 表示响应已写出。
func WriteUnauthorized(w http.ResponseWriter, r *http.Request, returnTo string) (handled bool) {
	if r == nil {
		return false
	}
	login := core.LoginRedirectPath(returnTo)
	w.Header().Set("Cache-Control", core.CacheControlNoStore)
	w.Header().Set("Vary", Vary())
	w.Header().Del("WWW-Authenticate")
	w.Header().Del("HX-Trigger")
	if IsHTMX(r) {
		w.Header().Set("HX-Redirect", login)
		w.WriteHeader(http.StatusUnauthorized)
		return true
	}
	if r.Method == http.MethodGet {
		w.Header().Set("Location", login)
		w.WriteHeader(http.StatusSeeOther)
		return true
	}
	return false
}

// LoginPath 构造安全的登录跳转路径（供错误页渲染“前往登录”链接）。
func LoginPath(returnTo string) string {
	return core.LoginRedirectPath(returnTo)
}

// StatusText 返回本地化的状态说明（用于错误片段）。
func StatusText(ctx context.Context, status int) string {
	switch status {
	case http.StatusUnauthorized:
		return i18n.T(ctx, "error.unauthenticated")
	case http.StatusForbidden:
		return i18n.T(ctx, "error.forbidden")
	case http.StatusNotFound:
		return i18n.T(ctx, "error.not_found")
	case http.StatusTooManyRequests:
		return i18n.T(ctx, "error.rate_limited")
	case http.StatusInternalServerError:
		return i18n.T(ctx, "error.internal")
	default:
		return i18n.T(ctx, "error.title", i18n.Vars{"status": strconv.Itoa(status)})
	}
}

package httpx

import (
	"crypto/subtle"
	"html"
	"net/http"
	"strings"

	"github.com/imleafz/containix/internal/core"
)

const (
	contentTypeHTML  = "text/html; charset=utf-8"
	contentTypePlain = "text/plain; charset=utf-8"
)

// WriteError 按请求响应面写出统一的错误响应：
//   - API（/api/v1、/internal/*）：JSON 错误外壳（含 request_id）；
//   - Probe/静态（/health、/ready、/metrics、pprof、/static）：纯文本（404 与
//     未注册路由的 http.NotFound 响应体统一为 "404 page not found\n"）；
//   - HTML/htmx：仅当 HX-Request: true 且 HX-Request-Type: partial（大小写不敏感）
//     返回错误片段，其余（full/缺失/未知）返回整页 HTML。
//
// 安全头与 X-Request-Id 由外层中间件设置；本函数同时补齐安全头/CORS/缓存与
// core.HTMLError.Headers() 的契约头（Vary/Allow/Retry-After 等）。
func WriteError(w http.ResponseWriter, r *http.Request, appErr *core.Error, requestID string) {
	if w == nil {
		return
	}
	if appErr == nil {
		appErr = core.New(core.CodeInternalError)
	}
	scheme := "http"
	if r != nil {
		scheme = EffectiveScheme(r)
	}
	// 错误响应同样保证安全头/无 CORS/no-store，即使调用方此前修改过头或绕过内层 writer。
	applyStaticSecurityHeaders(w, scheme)
	w.Header().Set("Cache-Control", core.CacheControlNoStore)
	status := appErr.StatusCode()
	if r != nil {
		if st := StateFromContext(r.Context()); st != nil {
			st.SetErrorCode(string(appErr.Code))
			if status >= http.StatusBadRequest {
				st.MarkNonRoutine()
			}
		}
	}
	if requestID == "" && r != nil {
		requestID = RequestID(r.Context())
	}
	if requestID == "" {
		requestID = NewRequestID()
	}
	surface := SurfaceHTML
	if r != nil {
		surface = surfaceOf(r)
	}
	switch surface {
	case SurfaceAPI:
		env := core.NewErrorEnvelope(appErr, requestID, core.NowMillis())
		headers := appErr.Headers()
		core.WriteEnvelope(w, status, env, headers)
	case SurfaceProbe:
		headers := appErr.Headers()
		headers.Del("WWW-Authenticate")
		if status == http.StatusUnauthorized {
			// ops_token 纯文本 401 例外由探针处理器自行设置挑战头；此处通用兜底。
			headers.Set("WWW-Authenticate", core.BearerChallenge)
		}
		for k, vals := range headers {
			w.Header().Del(k)
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		if status == http.StatusNotFound {
			writePlainError(w, status, "404 page not found\n")
			return
		}
		statusText := strings.ToLower(http.StatusText(status))
		if statusText == "" {
			statusText = "error"
		}
		writePlainError(w, status, statusText+"\n")
	default:
		mapping := core.HTMLMappingOf(appErr, requestID)
		if mapping.Code == core.CodeUnauthenticated && isHTMXRequest(r) {
			mapping.SetLoginRedirect(r.URL.RequestURI())
		}
		for k, vals := range mapping.Headers() {
			w.Header().Del(k)
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		w.Header().Set("Content-Type", contentTypeHTML)
		w.Header().Set("Cache-Control", core.CacheControlNoStore)
		w.Header().Del("WWW-Authenticate")
		if r != nil {
			if render := htmlErrorRenderer(r.Context()); render != nil {
				render(w, r, mapping)
				return
			}
		}
		message := SanitizeText(mapping.Message, 256)
		if strings.TrimSpace(message) == "" {
			message = http.StatusText(status)
		}
		code := string(mapping.Code)
		fieldsHTML := renderHTMLFieldErrors(mapping.Fields)
		w.WriteHeader(status)
		if isHTMXFragmentRequest(r) {
			_, _ = w.Write([]byte(`<div role="alert" data-error-code="` + html.EscapeString(code) + `">` +
				html.EscapeString(message) + fieldsHTML + `</div>` + "\n"))
			return
		}
		title := html.EscapeString(http.StatusText(status))
		_, _ = w.Write([]byte("<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><title>" +
			title + "</title></head><body><main id=\"app\"><h1>" + title + "</h1><p>" +
			html.EscapeString(message) + "</p>" + fieldsHTML + "</main></body></html>\n"))
	}
}

// renderHTMLFieldErrors 将与 API data.fields 同源的字段错误渲染为转义后的 HTML 列表，
// 保证页面/片段与 JSON 外壳字段集合一致且不回显未转义输入/秘密。
func renderHTMLFieldErrors(fields []core.FieldError) string {
	if len(fields) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString(`<ul data-error-fields>`)
	for _, field := range fields {
		name := html.EscapeString(SanitizeText(field.Field, 128))
		code := html.EscapeString(SanitizeText(string(field.Code), 64))
		msg := html.EscapeString(SanitizeText(field.Message, 256))
		b.WriteString(`<li data-field="` + name + `" data-code="` + code + `">` + msg + `</li>`)
	}
	b.WriteString(`</ul>`)
	return b.String()
}

// isHTMXFragmentRequest 按 API 契约 §6.1 判断 htmx 片段表示：必须同时满足
// HX-Request: true 且 HX-Request-Type: partial（大小写不敏感）；full/缺失/未知值
// 一律按整页处理，不得仅凭 HX-Request 判断。
func isHTMXFragmentRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(r.Header.Get("HX-Request")), "true") {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("HX-Request-Type")), "partial")
}

func writePlainError(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", contentTypePlain)
	w.Header().Set("Cache-Control", core.CacheControlNoStore)
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

// BearerTokenEqual 常量时间比较 Bearer 令牌（等长；空值恒假）。
func BearerTokenEqual(got, want string) bool {
	if got == "" || want == "" || len(got) != len(want) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

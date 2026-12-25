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
//   - Probe/静态（/health、/ready、/metrics、pprof、/static）：纯文本；
//   - HTML/htmx：最小 HTML 错误页或片段，不泄露内部细节。
//
// 安全头与 X-Request-Id 由外层中间件设置；本函数只补 Content-Type/Cache-Control。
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
		w.Header().Del("WWW-Authenticate")
		if status == http.StatusUnauthorized {
			// ops_token 纯文本 401 例外由探针处理器自行设置挑战头；此处通用兜底。
			w.Header().Set("WWW-Authenticate", core.BearerChallenge)
		}
		statusText := strings.ToLower(http.StatusText(status))
		if statusText == "" {
			statusText = "error"
		}
		writePlainError(w, status, statusText+"\n")
	default:
		w.Header().Set("Content-Type", contentTypeHTML)
		w.Header().Set("Cache-Control", core.CacheControlNoStore)
		w.Header().Set("Vary", core.HTMLVaryHeader)
		if appErr.RetryAfter >= 1 {
			w.Header().Set("Retry-After", integerString(appErr.RetryAfter))
		}
		w.Header().Del("WWW-Authenticate")
		message := appErr.Message
		if strings.TrimSpace(message) == "" {
			message = http.StatusText(status)
		}
		message = SanitizeText(message, 256)
		code := string(appErr.Code)
		w.WriteHeader(status)
		if r != nil && strings.EqualFold(r.Header.Get("HX-Request"), "true") {
			_, _ = w.Write([]byte(`<div role="alert" data-error-code="` + html.EscapeString(code) + `">` + html.EscapeString(message) + `</div>` + "\n"))
			return
		}
		title := html.EscapeString(http.StatusText(status))
		_, _ = w.Write([]byte("<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><title>" +
			title + "</title></head><body><main id=\"app\"><h1>" + title + "</h1><p>" +
			html.EscapeString(message) + "</p></main></body></html>\n"))
	}
}

func writePlainError(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", contentTypePlain)
	w.Header().Set("Cache-Control", core.CacheControlNoStore)
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

func integerString(v int) string {
	if v <= 0 {
		return "1"
	}
	var digits [20]byte
	i := len(digits)
	for v > 0 {
		i--
		digits[i] = byte('0' + v%10)
		v /= 10
	}
	return string(digits[i:])
}

// BearerTokenEqual 常量时间比较 Bearer 令牌（等长；空值恒假）。
func BearerTokenEqual(got, want string) bool {
	if got == "" || want == "" || len(got) != len(want) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

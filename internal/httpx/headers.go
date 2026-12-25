package httpx

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"strings"

	"github.com/imleafz/containix/internal/core"
)

const (
	// HSTSValue 是有效 HTTPS 请求的 HSTS 值（默认不 preload）。
	HSTSValue = "max-age=31536000; includeSubDomains"
	// PermissionsPolicyValue 是受限的 Permissions-Policy 响应头值。
	PermissionsPolicyValue = "accelerometer=(), camera=(), display-capture=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), midi=(), payment=(), usb=(), xr-spatial-tracking=()"
	// CSPNonHTML 是非 HTML 响应（JSON/SSE/文件/错误/探针/指标/pprof）的 CSP。
	CSPNonHTML = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'"
)

// CSPHTML 返回带每响应随机 nonce 的严格 HTML CSP（禁止 unsafe-inline/unsafe-eval）。
func CSPHTML(nonce string) string {
	return "default-src 'none'; script-src 'self' 'nonce-" + nonce + "' 'strict-dynamic'; script-src-attr 'none'; " +
		"style-src 'self' 'nonce-" + nonce + "'; style-src-attr 'none'; img-src 'self' data:; " +
		"font-src 'self'; connect-src 'self'; media-src 'none'; object-src 'none'; base-uri 'none'; " +
		"form-action 'self'; frame-ancestors 'none'; manifest-src 'self'; worker-src 'none'"
}

// CSPNonce 返回当前响应生成的 CSP nonce（仅 HTML 页面/片段模板使用）。
func CSPNonce(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	nonce, _ := ctx.Value(ctxKeyNonce).(string)
	return nonce
}

// HTMLErrorRenderer 渲染 HTML/htmx 错误页或片段；WriteError 已先设置状态码、
// 安全头与 core.HTMLError.Headers()，渲染器只写出响应体。
type HTMLErrorRenderer func(w http.ResponseWriter, r *http.Request, e core.HTMLError)

func htmlErrorRenderer(ctx context.Context) HTMLErrorRenderer {
	if ctx == nil {
		return nil
	}
	fn, _ := ctx.Value(ctxKeyHTMLErrorRenderer).(HTMLErrorRenderer)
	return fn
}

// SecurityHeadersMiddleware 设置安全基线 §8.1 的通用安全头、CSP、HSTS 与默认
// no-store；CSP 依据响应 Content-Type 在 WriteHeader 时选择 HTML nonce 版本或非
// HTML 默认版本；CORS 恒同源，剥离任何 Access-Control-Allow-*/Expose/Max-Age 头。
func SecurityHeadersMiddleware(opts Options) Middleware {
	return securityHeaders(newMiddlewareEnv(opts))
}

func securityHeaders(env *middlewareEnv) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			applyStaticSecurityHeaders(w, EffectiveScheme(r))
			nonce, err := newNonce(env.rand)
			if err != nil {
				log := env.opts.Logger
				if id := RequestID(r.Context()); id != "" {
					log = log.With("request_id", id)
				}
				log.Error("csp nonce generation failed", "event", "http.csp_nonce_failed", "error_class", "csprng_unavailable")
				WriteError(w, r, core.New(core.CodeInternalError), RequestID(r.Context()))
				return
			}
			ctx := context.WithValue(r.Context(), ctxKeyNonce, nonce)
			if env.opts.HTMLErrorRenderer != nil {
				ctx = context.WithValue(ctx, ctxKeyHTMLErrorRenderer, env.opts.HTMLErrorRenderer)
			}
			writer := &securityHeadersWriter{
				ResponseWriter: w,
				htmlCSP:        CSPHTML(nonce),
				allowHTML:      !isQuietPath(r.URL.Path),
			}
			next.ServeHTTP(writer, r.WithContext(ctx))
		})
	}
}

func applyStaticSecurityHeaders(w http.ResponseWriter, scheme string) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
	h.Set("Permissions-Policy", PermissionsPolicyValue)
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("X-XSS-Protection", "0")
	h.Set("Content-Security-Policy", CSPNonHTML)
	if h.Get("Cache-Control") == "" {
		h.Set("Cache-Control", core.CacheControlNoStore)
	}
	if scheme == "https" {
		h.Set("Strict-Transport-Security", HSTSValue)
	} else {
		h.Del("Strict-Transport-Security")
	}
	h.Del("Server")
	h.Del("X-Powered-By")
	stripCORSHeaders(h)
}

func stripCORSHeaders(h http.Header) {
	for _, name := range []string{
		"Access-Control-Allow-Origin",
		"Access-Control-Allow-Credentials",
		"Access-Control-Allow-Headers",
		"Access-Control-Allow-Methods",
		"Access-Control-Expose-Headers",
		"Access-Control-Max-Age",
	} {
		h.Del(name)
	}
}

type securityHeadersWriter struct {
	http.ResponseWriter
	htmlCSP   string
	allowHTML bool
	applied   bool
}

func (w *securityHeadersWriter) apply() {
	if w.applied {
		return
	}
	w.applied = true
	h := w.Header()
	h.Del("Server")
	h.Del("X-Powered-By")
	stripCORSHeaders(h)
	ct := strings.ToLower(strings.TrimSpace(h.Get("Content-Type")))
	if w.allowHTML && strings.HasPrefix(ct, "text/html") {
		h.Set("Content-Security-Policy", w.htmlCSP)
	} else {
		h.Set("Content-Security-Policy", CSPNonHTML)
	}
	if h.Get("Cache-Control") == "" {
		h.Set("Cache-Control", core.CacheControlNoStore)
	}
}

func (w *securityHeadersWriter) WriteHeader(code int) {
	w.apply()
	w.ResponseWriter.WriteHeader(code)
}

func (w *securityHeadersWriter) Write(p []byte) (int, error) {
	w.apply()
	return w.ResponseWriter.Write(p)
}

func (w *securityHeadersWriter) Flush() {
	w.apply()
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *securityHeadersWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	w.apply()
	h, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, http.ErrNotSupported
	}
	return h.Hijack()
}

func (w *securityHeadersWriter) Push(target string, opts *http.PushOptions) error {
	w.apply()
	if p, ok := w.ResponseWriter.(http.Pusher); ok {
		return p.Push(target, opts)
	}
	return http.ErrNotSupported
}

func (w *securityHeadersWriter) ReadFrom(src io.Reader) (int64, error) {
	w.apply()
	if rf, ok := w.ResponseWriter.(io.ReaderFrom); ok {
		return rf.ReadFrom(src)
	}
	return io.Copy(struct{ io.Writer }{w}, src)
}

func (w *securityHeadersWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

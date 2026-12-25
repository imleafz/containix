package server_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/imleafz/containix/internal/config"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/metrics"
	"github.com/imleafz/containix/internal/opsbaseline"
	"github.com/imleafz/containix/internal/server"
	"github.com/imleafz/containix/internal/store"
	"github.com/imleafz/containix/internal/version"
)

type syncLogBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncLogBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncLogBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func newServerLogger() (*slog.Logger, *syncLogBuffer) {
	buf := &syncLogBuffer{}
	handler := slog.NewJSONHandler(buf, &slog.HandlerOptions{
		Level: slog.LevelDebug,
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if len(groups) == 0 && a.Key == slog.TimeKey {
				if tm, ok := a.Value.Any().(time.Time); ok {
					a.Value = slog.TimeValue(tm.UTC())
				}
			}
			return a
		},
	})
	return slog.New(handler), buf
}

type pingerFunc func(context.Context) error

func (f pingerFunc) Ping(ctx context.Context) error { return f(ctx) }

func testBaseline() *metrics.Baseline {
	return metrics.NewBaseline(version.Version, string(config.RoleAll), "1.27.5")
}

func parseJSONLines(t *testing.T, raw string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("log line is not JSON: %v: %q", err, line)
		}
		out = append(out, m)
	}
	return out
}

func findLogEvent(lines []map[string]any, event string) map[string]any {
	for _, line := range lines {
		if line["event"] == event {
			return line
		}
	}
	return nil
}

func serverRequest(t *testing.T, h http.Handler, method, target string, body io.Reader, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, body)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestReadyWithRealSQLiteStoreAndStorageProbe(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	storageDir := t.TempDir()
	dbPath := filepath.Join(dataDir, store.SQLiteDatabaseFileName)
	st, err := store.Open(ctx, store.DialectSQLite, dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	if err := st.Initialize(ctx); err != nil {
		t.Fatalf("initialize store: %v", err)
	}
	defer func() { _ = st.Close() }()

	logger, buf := newServerLogger()
	base := testBaseline()
	now := time.Unix(1700000000, 0).UTC()
	var clockMu sync.Mutex
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	cfg := config.Config{
		Role:           config.RoleAll,
		StorageDir:     storageDir,
		MetricsEnabled: true,
	}
	h, err := server.NewHandler(cfg, logger, server.WithDB(st), server.WithMetrics(base), server.WithClock(clock), server.WithAssets(testUIAssets()))
	if err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 2; i++ {
		rec := serverRequest(t, h, http.MethodGet, "http://example.test/ready", nil, nil)
		if rec.Code != http.StatusOK || rec.Body.String() != "ready\n" {
			t.Fatalf("/ready #%d = %d %q", i, rec.Code, rec.Body.String())
		}
		if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get(httpx.RequestIDHeader) == "" {
			t.Fatalf("/ready headers missing: %v", rec.Header())
		}
	}
	entries, err := os.ReadDir(storageDir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("storage probe left files: %v err=%v", entries, err)
	}
	if base.Ready.Value() != 1 || base.DBUp.Value() != 1 {
		t.Fatalf("ready/db gauges = %v/%v", base.Ready.Value(), base.DBUp.Value())
	}
	if base.ReadyProbeDuration.Count("database") != 1 || base.ReadyProbeDuration.Count("storage") != 1 {
		t.Fatalf("cache did not prevent duplicate probes: db=%d storage=%d",
			base.ReadyProbeDuration.Count("database"), base.ReadyProbeDuration.Count("storage"))
	}

	// 关闭存储后数据库探测失败；缓存 5s 后重新探测并返回 503，不泄露路径。
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	clockMu.Lock()
	now = now.Add(5 * time.Second)
	clockMu.Unlock()
	rec := serverRequest(t, h, http.MethodGet, "http://example.test/ready", nil, nil)
	if rec.Code != http.StatusServiceUnavailable || rec.Body.String() != "not ready\n" {
		t.Fatalf("/ready after store close = %d %q", rec.Code, rec.Body.String())
	}
	for _, secret := range []string{storageDir, dataDir, dbPath} {
		if strings.Contains(rec.Body.String(), secret) || strings.Contains(buf.String(), secret) {
			t.Fatalf("/ready leaked path %q: body=%q logs=%s", secret, rec.Body.String(), buf.String())
		}
	}
	if base.Ready.Value() != 0 || base.DBUp.Value() != 0 || base.ReadyProbeFailures.Value("database") != 1 {
		t.Fatalf("failure metrics wrong: ready=%v db_up=%v failures=%v",
			base.Ready.Value(), base.DBUp.Value(), base.ReadyProbeFailures.Value("database"))
	}
	// 失败结果缓存窗口内不重复探测。
	rec = serverRequest(t, h, http.MethodGet, "http://example.test/ready", nil, nil)
	if rec.Code != http.StatusServiceUnavailable || base.ReadyProbeFailures.Value("database") != 1 {
		t.Fatalf("failure cache not applied: code=%d failures=%v", rec.Code, base.ReadyProbeFailures.Value("database"))
	}
	// /health 不依赖数据库/存储。
	rec = serverRequest(t, h, http.MethodGet, "http://example.test/health", nil, nil)
	if rec.Code != http.StatusOK || rec.Body.String() != "ok\n" {
		t.Fatalf("/health = %d %q", rec.Code, rec.Body.String())
	}
}

func TestReadyWithoutStoreStays503AndNoFalseReady(t *testing.T) {
	logger, _ := newServerLogger()
	base := testBaseline()
	cfg := config.Config{Role: config.RoleAll, StorageDir: t.TempDir(), MetricsEnabled: true}
	h, err := server.NewHandler(cfg, logger, server.WithMetrics(base), server.WithAssets(testUIAssets()))
	if err != nil {
		t.Fatal(err)
	}
	rec := serverRequest(t, h, http.MethodGet, "http://example.test/ready", nil, nil)
	if rec.Code != http.StatusServiceUnavailable || rec.Body.String() != "not ready\n" {
		t.Fatalf("/ready without store = %d %q", rec.Code, rec.Body.String())
	}
	if base.Ready.Value() != 0 || base.ReadyProbeFailures.Value("database") != 1 {
		t.Fatalf("no-store readiness metrics wrong: ready=%v failures=%v", base.Ready.Value(), base.ReadyProbeFailures.Value("database"))
	}
	// /health 仍然 200。
	rec = serverRequest(t, h, http.MethodGet, "http://example.test/health", nil, nil)
	if rec.Code != http.StatusOK || rec.Body.String() != "ok\n" {
		t.Fatalf("/health = %d %q", rec.Code, rec.Body.String())
	}
}

func TestMetricsEndpointProtectionExpositionAndNoDBQuery(t *testing.T) {
	logger, buf := newServerLogger()
	base := testBaseline()
	var pingCalls atomic.Int64
	pinger := pingerFunc(func(ctx context.Context) error {
		pingCalls.Add(1)
		return nil
	})
	cfg := config.Config{
		Role:           config.RoleAll,
		StorageDir:     t.TempDir(),
		MetricsEnabled: true,
		MetricsToken:   config.Secret(token32),
	}
	h, err := server.NewHandler(cfg, logger, server.WithDB(pinger), server.WithMetrics(base), server.WithAssets(testUIAssets()))
	if err != nil {
		t.Fatal(err)
	}
	url := "http://example.test" + opsbaseline.PathMetrics
	// 认证失败：缺失/错误/空/多值全部纯文本 401 + WWW-Authenticate，无 JSON 外壳。
	reqCases := []struct {
		name    string
		headers map[string][]string
	}{
		{"missing", nil},
		{"wrong bearer", map[string][]string{"Authorization": {"Bearer wrong-token"}}},
		{"empty bearer", map[string][]string{"Authorization": {"Bearer "}}},
		{"non bearer scheme", map[string][]string{"Authorization": {"Basic " + token32}}},
		{"duplicate authorization", map[string][]string{"Authorization": {"Bearer " + token32, "Bearer " + token32}}},
		{"query token ignored", nil},
	}
	for _, tc := range reqCases {
		t.Run(tc.name, func(t *testing.T) {
			target := url
			if tc.name == "query token ignored" {
				target += "?token=" + token32
			}
			req := httptest.NewRequest(http.MethodGet, target, nil)
			for k, vals := range tc.headers {
				for _, v := range vals {
					req.Header.Add(k, v)
				}
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", rec.Code)
			}
			if rec.Header().Get("WWW-Authenticate") != `Bearer realm="containix"` {
				t.Fatalf("WWW-Authenticate = %q", rec.Header().Get("WWW-Authenticate"))
			}
			if !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain") {
				t.Fatalf("content type = %q", rec.Header().Get("Content-Type"))
			}
			body := rec.Body.String()
			if strings.Contains(body, `"code"`) || strings.Contains(body, `"request_id"`) || strings.Contains(body, "{") {
				t.Fatalf("401 must be plain text without JSON envelope: %q", body)
			}
			if rec.Header().Get(httpx.RequestIDHeader) == "" || rec.Header().Get("Cache-Control") != "no-store" ||
				rec.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Fatalf("401 missing security/request headers: %v", rec.Header())
			}
		})
	}

	// 未配置令牌 / 显式禁用 -> 404（与未注册一致）。
	for _, disabledCfg := range []config.Config{
		{Role: config.RoleAll, StorageDir: t.TempDir(), MetricsEnabled: false, MetricsToken: config.Secret(token32)},
		{Role: config.RoleAll, StorageDir: t.TempDir(), MetricsEnabled: true},
	} {
		dh, err := server.NewHandler(disabledCfg, logger, server.WithAssets(testUIAssets()))
		if err != nil {
			t.Fatal(err)
		}
		for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPost} {
			rec := serverRequest(t, dh, method, url, nil, map[string]string{"Authorization": "Bearer " + token32})
			if rec.Code != http.StatusNotFound || rec.Header().Get("Location") != "" {
				t.Fatalf("disabled metrics %s = %d Location=%q", method, rec.Code, rec.Header().Get("Location"))
			}
		}
	}
	// 启用时非 GET -> 405 Allow GET。
	for _, method := range []string{http.MethodHead, http.MethodPost} {
		rec := serverRequest(t, h, method, url, nil, map[string]string{"Authorization": "Bearer " + token32})
		if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != http.MethodGet {
			t.Fatalf("metrics %s = %d Allow=%q", method, rec.Code, rec.Header().Get("Allow"))
		}
	}

	// 先探测 readiness（一次 DB ping），再抓取指标多次；抓取不触发 DB 查询。
	rec := serverRequest(t, h, http.MethodGet, "http://example.test/ready", nil, nil)
	if rec.Code != 200 {
		t.Fatalf("/ready = %d %q", rec.Code, rec.Body.String())
	}
	if pingCalls.Load() != 1 {
		t.Fatalf("ready ping calls = %d, want 1", pingCalls.Load())
	}
	auth := map[string]string{"Authorization": "Bearer " + token32}
	for i := 0; i < 3; i++ {
		rec = serverRequest(t, h, http.MethodGet, url, nil, auth)
		if rec.Code != http.StatusOK {
			t.Fatalf("metrics scrape = %d %q", rec.Code, rec.Body.String())
		}
	}
	if pingCalls.Load() != 1 {
		t.Fatalf("metrics scrape queried DB: ping calls = %d", pingCalls.Load())
	}
	rec = serverRequest(t, h, http.MethodGet, url, nil, auth)
	if rec.Header().Get("Content-Type") != "text/plain; version=0.0.4; charset=utf-8" {
		t.Fatalf("metrics content type = %q", rec.Header().Get("Content-Type"))
	}
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get(httpx.RequestIDHeader) == "" {
		t.Fatalf("metrics headers missing: %v", rec.Header())
	}
	body := rec.Body.String()
	if !strings.HasSuffix(body, "\n") || strings.Contains(body, "# EOF") {
		t.Fatalf("invalid exposition termination")
	}
	for _, want := range []string{
		"# HELP containix_build_info",
		`containix_build_info{version="` + version.Version + `",role="all",go_version="1.27.5"} 1`,
		"containix_http_in_flight_requests 0",
		"containix_ready 1",
		"containix_db_up 1",
		"containix_ready_probe_failures_total{check=\"database\"} 0",
		"containix_ready_probe_duration_seconds_count{check=\"storage\"} 1",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics body missing %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "containix_http_requests_total{") {
		t.Errorf("probe requests must be excluded from HTTP counters:\n%s", body)
	}
	if strings.Contains(body, "token=") || strings.Contains(body, token32) || strings.Contains(buf.String(), token32) {
		t.Fatal("metrics token leaked into exposition or logs")
	}

	// 普通 API 请求计数：命中注册路由 id，记录 route 模板而非原始路径。
	rec = serverRequest(t, h, http.MethodGet, "http://example.test/api/v1/version?token=query-secret", nil, map[string]string{"User-Agent": "test user@example.com"})
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/v1/version = %d", rec.Code)
	}
	rec = serverRequest(t, h, http.MethodGet, url, nil, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("metrics scrape = %d", rec.Code)
	}
	body = rec.Body.String()
	if !strings.Contains(body, `containix_http_requests_total{method="GET",route="api.version.get",status="200"} 1`) {
		t.Fatalf("HTTP request counter missing:\n%s", body)
	}
	if !strings.Contains(body, `containix_http_request_duration_seconds_count{method="GET",route="api.version.get"} 1`) {
		t.Fatalf("HTTP duration histogram missing:\n%s", body)
	}
	for _, forbidden := range []string{"/api/v1/version", "query-secret", "test user", "client_ip", `request_id="`} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("metrics leaked forbidden label/value %q:\n%s", forbidden, body)
		}
	}
}

func TestServerObservabilityMiddlewareIntegration(t *testing.T) {
	logger, buf := newServerLogger()
	base := testBaseline()
	_, trustedNet, err := net.ParseCIDR("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{
		Role:                 config.RoleAll,
		StorageDir:           t.TempDir(),
		LogRequestSampleRate: 1.0,
		MetricsEnabled:       true,
		TrustedProxies:       []*net.IPNet{trustedNet},
	}
	cfg.PublicOrigin = "https://app.example.com"
	h, err := server.NewHandler(cfg, logger, server.WithMetrics(base), server.WithAssets(testUIAssets()))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.LogRequestSampleRate; got != 1.0 {
		t.Fatalf("test config LogRequestSampleRate = %v", got)
	}

	// /health：请求 ID 覆盖、安全头、无 HSTS（明文），静默不写访问 INFO 日志。
	supplied := "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a99"
	rec := serverRequest(t, h, http.MethodGet, "http://example.test/health", nil, map[string]string{httpx.RequestIDHeader: supplied})
	if rec.Code != 200 || rec.Body.String() != "ok\n" {
		t.Fatalf("/health = %d %q", rec.Code, rec.Body.String())
	}
	gotID := rec.Header().Get(httpx.RequestIDHeader)
	if gotID == supplied || !regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(gotID) {
		t.Fatalf("request id not generated/overridden: %q", gotID)
	}
	for k, v := range map[string]string{
		"X-Content-Type-Options":       "nosniff",
		"X-Frame-Options":              "DENY",
		"Referrer-Policy":              "strict-origin-when-cross-origin",
		"Permissions-Policy":           httpx.PermissionsPolicyValue,
		"Cross-Origin-Opener-Policy":   "same-origin",
		"Cross-Origin-Resource-Policy": "same-origin",
		"X-XSS-Protection":             "0",
		"Content-Security-Policy":      httpx.CSPNonHTML,
		"Cache-Control":                "no-store",
	} {
		if got := rec.Header().Get(k); got != v {
			t.Errorf("/health header %s = %q, want %q", k, got, v)
		}
	}
	if rec.Header().Get("Strict-Transport-Security") != "" {
		t.Fatal("plain HTTP /health must not carry HSTS")
	}

	// 受信代理 proto=https -> HSTS；非受信直连伪造 proto=https 被忽略。
	req := httptest.NewRequest(http.MethodGet, "http://example.test/health", nil)
	req.RemoteAddr = "10.0.0.5:1234"
	req.Header.Set("X-Forwarded-Proto", "https")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Header().Get("Strict-Transport-Security") != httpx.HSTSValue {
		t.Fatalf("trusted https proxy HSTS = %q", rec.Header().Get("Strict-Transport-Security"))
	}
	req = httptest.NewRequest(http.MethodGet, "http://example.test/health", nil)
	req.RemoteAddr = "203.0.113.9:1234"
	req.Header.Set("X-Forwarded-Proto", "https")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Header().Get("Strict-Transport-Security") != "" {
		t.Fatal("untrusted forwarded proto must not enable HSTS")
	}

	// 内置 TLS（r.TLS）-> HSTS。
	req = httptest.NewRequest(http.MethodGet, "https://example.test/health", nil)
	req.TLS = &tls.ConnectionState{}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Header().Get("Strict-Transport-Security") != httpx.HSTSValue {
		t.Fatal("built-in TLS /health missing HSTS")
	}

	// HTML 页面：严格 CSP nonce。
	rec = serverRequest(t, h, http.MethodGet, "http://example.test/", nil, nil)
	if rec.Code != 200 || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("/ = %d ct=%q", rec.Code, rec.Header().Get("Content-Type"))
	}
	csp := rec.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self' 'nonce-") || !strings.Contains(csp, "style-src 'self' 'nonce-") ||
		!strings.Contains(csp, "frame-ancestors 'none'") || strings.Contains(csp, "unsafe-inline") || strings.Contains(csp, "unsafe-eval") {
		t.Fatalf("unexpected page CSP: %s", csp)
	}
	if !regexp.MustCompile(`'nonce-[A-Za-z0-9+/=]{16,}'`).MatchString(csp) {
		t.Fatalf("invalid CSP nonce: %s", csp)
	}

	// 静态占位资源：ETag/缓存/安全头/304。
	rec = serverRequest(t, h, http.MethodGet, "http://example.test/static/placeholder.txt", nil, nil)
	if rec.Code != 200 || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("static = %d ct=%q", rec.Code, rec.Header().Get("Content-Type"))
	}
	etag := rec.Header().Get("ETag")
	if !strings.HasPrefix(etag, `"`) || !strings.HasSuffix(etag, `"`) || strings.HasPrefix(etag, "W/") {
		t.Fatalf("static ETag not strong: %q", etag)
	}
	if rec.Header().Get("Cache-Control") != "public, max-age=3600" {
		t.Fatalf("static cache = %q", rec.Header().Get("Cache-Control"))
	}
	if rec.Header().Get("Content-Security-Policy") != httpx.CSPNonHTML {
		t.Fatalf("static CSP = %q", rec.Header().Get("Content-Security-Policy"))
	}
	rec304 := serverRequest(t, h, http.MethodGet, "http://example.test/static/placeholder.txt", nil, map[string]string{"If-None-Match": etag})
	if rec304.Code != http.StatusNotModified || rec304.Body.Len() != 0 || rec304.Header().Get("ETag") != etag {
		t.Fatalf("static 304 = %d body=%q etag=%q", rec304.Code, rec304.Body.String(), rec304.Header().Get("ETag"))
	}
	if rec304.Header().Get("Cache-Control") != "public, max-age=3600" {
		t.Fatalf("304 cache = %q", rec304.Header().Get("Cache-Control"))
	}

	// /ready 无 store -> 503 纯文本。
	rec = serverRequest(t, h, http.MethodGet, "http://example.test/ready", nil, nil)
	if rec.Code != 503 || rec.Body.String() != "not ready\n" {
		t.Fatalf("/ready = %d %q", rec.Code, rec.Body.String())
	}
	if !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain") ||
		rec.Header().Get("Content-Security-Policy") != httpx.CSPNonHTML {
		t.Fatalf("/ready headers: %v", rec.Header())
	}

	// 请求体超限：API JSON 413 外壳 + 安全头；不泄露请求体。
	big := bytes.Repeat([]byte("s3cr3t-body-"), 100000)
	rec = serverRequest(t, h, http.MethodPost, "http://example.test/api/v1/version", bytes.NewReader(big), nil)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized API request = %d %q", rec.Code, rec.Body.String())
	}
	if !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("413 content type = %q", rec.Header().Get("Content-Type"))
	}
	var env core.Envelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("413 envelope decode: %v body=%s", err, rec.Body.String())
	}
	if env.Code != core.CodePayloadTooLarge || env.RequestID != rec.Header().Get(httpx.RequestIDHeader) ||
		env.Success || !strings.Contains(string(env.Data), `"max_bytes":1048576`) {
		t.Fatalf("unexpected 413 envelope: %+v data=%s", env, env.Data)
	}
	assertNoBodyLeak(t, rec.Body.String())

	// API GET 正常响应带安全头与 no-store；访问日志不含原始路径/查询串。
	rec = serverRequest(t, h, http.MethodGet, "http://example.test/api/v1/version?token=leak-me", nil, nil)
	if rec.Code != 200 || rec.Header().Get("Cache-Control") != "no-store" ||
		rec.Header().Get("Content-Security-Policy") != httpx.CSPNonHTML {
		t.Fatalf("API GET = %d headers=%v", rec.Code, rec.Header())
	}
	// 禁用状态下的 /metrics 与 pprof 404。
	for _, path := range []string{"/metrics", "/debug/pprof/", "/debug/pprof/heap"} {
		rec = serverRequest(t, h, http.MethodGet, "http://example.test"+path, nil, nil)
		if rec.Code != 404 {
			t.Fatalf("disabled %s = %d", path, rec.Code)
		}
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("disabled %s missing security headers: %v", path, rec.Header())
		}
	}

	logs := buf.String()
	if strings.Contains(logs, "leak-me") || strings.Contains(logs, "s3cr3t-body") {
		t.Fatalf("access logs leaked raw query/body: %s", logs)
	}
	if !strings.Contains(logs, `"route_id":"api.version.get"`) {
		t.Fatalf("registered route id missing from access log: %s", logs)
	}
	lines := map[string]map[string]any{}
	for _, line := range strings.Split(strings.TrimSpace(logs), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("non-JSON log line: %v %q", err, line)
		}
		if event, _ := m["event"].(string); event != "" {
			lines[event] = m
		}
	}
	// 探针/静态成功不写常规访问 INFO 日志。
	if _, ok := lines["http.request"]; !ok {
		t.Fatalf("expected access log for API/page requests: %s", logs)
	}
	if strings.Contains(logs, `"event":"http.request"`) {
		for _, line := range strings.Split(strings.TrimSpace(logs), "\n") {
			var m map[string]any
			_ = json.Unmarshal([]byte(line), &m)
			if m["event"] != "http.request" {
				continue
			}
			if m["level"] == "INFO" && (m["route_id"] == "probe.health.get" || m["route_id"] == "probe.ready.get") {
				t.Fatalf("probe success emitted routine INFO access log: %v", m)
			}
			if m["level"] == "INFO" {
				if ts, _ := m["time"].(string); !strings.HasSuffix(ts, "Z") {
					t.Fatalf("access log time not UTC: %q", ts)
				}
				if id, _ := m["request_id"].(string); id == "" {
					t.Fatalf("access log missing request_id: %v", m)
				}
			}
		}
	}
	if base.HTTPRequests.Value("POST", "unmatched", "413") != 1 {
		t.Fatalf("413 metric = %v", base.HTTPRequests.Value("POST", "unmatched", "413"))
	}
}

func assertNoBodyLeak(t *testing.T, body string) {
	t.Helper()
	if strings.Contains(body, "s3cr3t-body") {
		t.Fatalf("response leaked request body: %s", body)
	}
}

func TestReadyStorageProbeFailureDoesNotLeakPath(t *testing.T) {
	logger, buf := newServerLogger()
	base := testBaseline()
	secretDir := "/private/secret-storage-path"
	pinger := pingerFunc(func(ctx context.Context) error { return nil })
	h, err := server.NewHandler(config.Config{
		Role:           config.RoleAll,
		StorageDir:     secretDir,
		MetricsEnabled: true,
	}, logger,
		server.WithDB(pinger),
		server.WithMetrics(base),
		server.WithClock(func() time.Time { return time.Unix(1700000000, 0).UTC() }),
		server.WithStorageProbe(func(ctx context.Context, dir string) error {
			return context.DeadlineExceeded
		}),
		server.WithAssets(testUIAssets()))
	if err != nil {
		t.Fatal(err)
	}
	rec := serverRequest(t, h, http.MethodGet, "http://example.test/ready", nil, nil)
	if rec.Code != http.StatusServiceUnavailable || rec.Body.String() != "not ready\n" {
		t.Fatalf("/ready = %d %q", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), secretDir) || strings.Contains(buf.String(), secretDir) ||
		strings.Contains(rec.Body.String(), "timeout") || strings.Contains(buf.String(), "deadline") {
		t.Fatalf("probe failure leaked internal details: body=%q logs=%s", rec.Body.String(), buf.String())
	}
	if base.Ready.Value() != 0 || base.DBUp.Value() != 1 ||
		base.ReadyProbeFailures.Value("storage") != 1 || base.ReadyProbeFailures.Value("database") != 0 {
		t.Fatalf("storage probe metrics wrong: ready=%v db_up=%v storage_fail=%v db_fail=%v",
			base.Ready.Value(), base.DBUp.Value(),
			base.ReadyProbeFailures.Value("storage"), base.ReadyProbeFailures.Value("database"))
	}
	lines := parseJSONLines(t, buf.String())
	entry := findLogEvent(lines, "ready.probe_failed")
	if entry == nil || entry["check"] != "storage" || entry["reason"] != "timeout" {
		t.Fatalf("expected sanitized storage probe failure log, got %#v", lines)
	}
	if entry["request_id"] == nil || entry["request_id"] != rec.Header().Get(httpx.RequestIDHeader) {
		t.Fatalf("ready probe failure log must carry request_id %q, got %#v", rec.Header().Get(httpx.RequestIDHeader), entry)
	}
}

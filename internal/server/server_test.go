package server_test

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"

	"github.com/imleafz/containix/internal/config"
	"github.com/imleafz/containix/internal/opsbaseline"
	"github.com/imleafz/containix/internal/server"
	"github.com/imleafz/containix/internal/ui"
)

var uuidv7 = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

const token32 = "0123456789abcdef0123456789abcdef"

func newTestHandler(t *testing.T, cfg config.Config) http.Handler {
	t.Helper()
	h, err := server.NewHandler(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), server.WithAssets(testUIAssets()))
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func do(h http.Handler, method, path string, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestRequestIDOverridesClientHeader(t *testing.T) {
	h := newTestHandler(t, config.Config{Role: config.RoleAll})
	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	req.Header.Set("X-Request-Id", "client-supplied-value")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("status: %d", rec.Code)
	}
	got := rec.Header().Get("X-Request-Id")
	if got == "client-supplied-value" || !uuidv7.MatchString(got) {
		t.Fatalf("expected generated UUIDv7, got %q", got)
	}
	if server.RequestID(req.Context()) != "" {
		t.Fatal("original request context unexpectedly carried request id")
	}
}

func TestWorkerHandlerOnlyExposesOpsRoutes(t *testing.T) {
	h := newTestHandler(t, config.Config{Role: config.RoleWorker})
	for _, path := range []string{"/api/v1/version", "/", "/static/placeholder.txt", "/internal/tunnel/x/stream"} {
		if rec := do(h, http.MethodGet, path, nil); rec.Code != 404 {
			t.Fatalf("worker path %s: expected 404, got %d", path, rec.Code)
		}
	}
}

func TestDisabledOpsEndpointsReturnConsistent404(t *testing.T) {
	cases := []struct {
		name string
		cfg  config.Config
	}{
		{"pprof off and no metrics token", config.Config{Role: config.RoleAll, MetricsEnabled: true}},
		{"metrics disabled and pprof off", config.Config{Role: config.RoleAll, MetricsEnabled: false, MetricsToken: config.Secret(token32)}},
		{"direct handler with enabled pprof but empty token", config.Config{Role: config.RoleAll, MetricsEnabled: true, PprofEnabled: true}},
	}
	methods := []string{http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut}
	paths := []string{
		"/metrics",
		"/debug/pprof",
		opsbaseline.PathPprofPrefix,
		"/debug/pprof/heap",
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newTestHandler(t, tc.cfg)
			for _, method := range methods {
				for _, path := range paths {
					rec := do(h, method, path, map[string]string{"Authorization": "Bearer "})
					if rec.Code != http.StatusNotFound || rec.Header().Get("Location") != "" {
						t.Fatalf("%s %s: expected 404 without redirect, got %d Location=%q", method, path, rec.Code, rec.Header().Get("Location"))
					}
				}
			}
		})
	}
}

func TestEnabledOpsEndpointsMethodHandling(t *testing.T) {
	h := newTestHandler(t, config.Config{
		Role:           config.RoleAll,
		MetricsEnabled: true,
		MetricsToken:   config.Secret(token32),
		PprofEnabled:   true,
		PprofToken:     config.Secret(token32),
	})
	auth := map[string]string{"Authorization": "Bearer " + token32}
	for _, method := range []string{http.MethodHead, http.MethodPost, http.MethodPut} {
		for _, path := range []string{"/metrics", opsbaseline.PathPprofPrefix, "/debug/pprof/heap"} {
			rec := do(h, method, path, auth)
			if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != http.MethodGet {
				t.Fatalf("%s %s: expected 405 Allow GET, got %d Allow=%q", method, path, rec.Code, rec.Header().Get("Allow"))
			}
		}
	}
	// 启用后精确 /debug/pprof（无尾斜杠）也不应被重定向。
	rec := do(h, http.MethodGet, "/debug/pprof", auth)
	if rec.Code != http.StatusNotFound || rec.Header().Get("Location") != "" {
		t.Fatalf("GET /debug/pprof: expected 404 without redirect, got %d Location=%q", rec.Code, rec.Header().Get("Location"))
	}
	// 空 Bearer 值必须 401，不得通过常量时间比较。
	for _, path := range []string{"/metrics", opsbaseline.PathPprofPrefix} {
		rec := do(h, http.MethodGet, path, map[string]string{"Authorization": "Bearer "})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("empty bearer on %s: expected 401, got %d", path, rec.Code)
		}
	}
}

// testUIAssets 是单元测试夹具（不依赖未入库的构建产物，fail-closed 逻辑由 ui 包测试覆盖）。
func testUIAssets() ui.Assets {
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

func TestServerRejectsInvalidInjectedAssets(t *testing.T) {
	cfg := config.Config{Role: config.RoleAll}
	_, err := server.NewHandler(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), server.WithAssets(ui.Assets{
		JS:  "https://cdn.example/app.js",
		CSS: "/static/app.css",
	}))
	if err == nil {
		t.Fatal("NewHandler accepted unsafe assets")
	}
}

package server_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/imleafz/containix/internal/config"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/crypto"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/metrics"
	"github.com/imleafz/containix/internal/ratelimit"
	"github.com/imleafz/containix/internal/server"
	"github.com/imleafz/containix/internal/testutil/testdb"
)

func discardTestLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestServerDefaultRateLimiterAuthIPAndExemptProbes(t *testing.T) {
	fixed := time.Unix(1_700_000_000, 0)
	base := metrics.NewBaseline("test", "all", "1.27.5")
	cfg := serverTestConfig(config.RoleAll)
	h, err := server.NewHandler(cfg, discardTestLogger(),
		server.WithAssets(testUIAssets()),
		server.WithMetrics(base),
		server.WithClock(func() time.Time { return fixed }),
	)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	const client = "203.0.113.10:1234"
	get := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "https://app.example.com"+path, nil)
		req.RemoteAddr = client
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	for i := 0; i < 20; i++ {
		rec := get("/api/v1/auth/csrf")
		if rec.Code == http.StatusTooManyRequests {
			t.Fatalf("request %d unexpectedly rate limited: %s", i+1, rec.Body.String())
		}
	}
	rec := get("/api/v1/auth/csrf")
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "3" {
		t.Fatalf("21st auth csrf = %d Retry-After=%q body=%s", rec.Code, rec.Header().Get("Retry-After"), rec.Body.String())
	}
	var env core.Envelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode 429: %v body=%s", err, rec.Body.String())
	}
	if env.Success || env.Code != core.CodeRateLimitExceeded {
		t.Fatalf("429 envelope = %+v", env)
	}
	if got := base.RateLimitRejected.Value("auth_ip"); got != 1 {
		t.Fatalf("auth_ip rejected = %v, want 1", got)
	}

	// 探针豁免：重复请求不建桶、不限流、不计拒绝。
	probeBase := metrics.NewBaseline("test", "all", "1.27.5")
	probeCfg := serverTestConfig(config.RoleAll)
	probeCfg.MetricsEnabled = false
	probeCfg.PprofEnabled = false
	probeHandler, err := server.NewHandler(probeCfg, discardTestLogger(),
		server.WithAssets(testUIAssets()),
		server.WithMetrics(probeBase),
		server.WithClock(func() time.Time { return fixed }),
	)
	if err != nil {
		t.Fatalf("NewHandler probes: %v", err)
	}
	for i := 0; i < 100; i++ {
		for _, path := range []string{"/health", "/ready", "/metrics"} {
			req := httptest.NewRequest(http.MethodGet, "https://app.example.com"+path, nil)
			req.RemoteAddr = client
			rec := httptest.NewRecorder()
			probeHandler.ServeHTTP(rec, req)
			if rec.Code == http.StatusTooManyRequests {
				t.Fatalf("exempt probe %s request %d got 429", path, i+1)
			}
		}
	}
	if probeBase.RateLimitBuckets.Value() != 0 {
		t.Fatalf("exempt probes created buckets: %v", probeBase.RateLimitBuckets.Value())
	}
	if got := probeBase.RateLimitRejected.Value("auth_ip"); got != 0 {
		t.Fatalf("exempt probes rejected auth_ip = %v", got)
	}
}

type injectedRateLimiter struct {
	allow          bool
	retryAfter     int
	preCalls       atomic.Int64
	principalCalls atomic.Int64
}

func (l *injectedRateLimiter) AllowPreAuth(context.Context, *http.Request, httpx.RouteMeta, httpx.ClientInfo) httpx.RateLimitResult {
	l.preCalls.Add(1)
	if !l.allow {
		return httpx.RateLimitResult{Allowed: false, RetryAfter: l.retryAfter}
	}
	return httpx.RateLimitResult{Allowed: true}
}

func (l *injectedRateLimiter) AllowPrincipal(context.Context, *http.Request, httpx.RouteMeta, httpx.Principal) httpx.RateLimitResult {
	l.principalCalls.Add(1)
	return httpx.RateLimitResult{Allowed: true}
}

func TestServerGateServicesNilRateLimiterFieldDefaultsToRealLimiter(t *testing.T) {
	fixed := time.Unix(1_700_000_000, 0)
	base := metrics.NewBaseline("test", "all", "1.27.5")
	cfg := serverTestConfig(config.RoleAll)
	// GateServices.RateLimiter 为普通 nil 接口字段：按未提供处理，默认注入真实限流器。
	h, err := server.NewHandler(cfg, discardTestLogger(),
		server.WithAssets(testUIAssets()),
		server.WithMetrics(base),
		server.WithClock(func() time.Time { return fixed }),
		server.WithGateServices(httpx.GateServices{RateLimiter: nil}),
	)
	if err != nil {
		t.Fatalf("NewHandler nil field default: %v", err)
	}
	const client = "203.0.113.15:1234"
	get := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "https://app.example.com/api/v1/auth/csrf", nil)
		req.RemoteAddr = client
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	for i := 0; i < 20; i++ {
		if rec := get(); rec.Code == http.StatusTooManyRequests {
			t.Fatalf("request %d unexpectedly rate limited: %s", i+1, rec.Body.String())
		}
	}
	rec := get()
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "3" {
		t.Fatalf("21st auth csrf = %d Retry-After=%q body=%s", rec.Code, rec.Header().Get("Retry-After"), rec.Body.String())
	}
	if got := base.RateLimitRejected.Value("auth_ip"); got != 1 {
		t.Fatalf("auth_ip rejected = %v, want 1", got)
	}
}

func TestServerRateLimiterAuthAccountMatchesJSONHandlerSemantics(t *testing.T) {
	st := testdb.SQLite(t).Open(t)
	suite, err := crypto.NewDefaultSuite("")
	if err != nil {
		t.Fatal(err)
	}
	svc, err := identity.New(st, suite)
	if err != nil {
		t.Fatalf("identity.New: %v", err)
	}
	fixed := time.Unix(1_700_000_000, 0)
	cfg := serverTestConfig(config.RoleAll)
	cfg.PublicOrigin = "https://app.example.com"
	h, err := server.NewHandler(cfg, discardTestLogger(),
		server.WithAssets(testUIAssets()),
		server.WithIdentity(svc),
		server.WithClock(func() time.Time { return fixed }),
	)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	if _, appErr := svc.Register(context.Background(), identity.RegisterInput{
		Email: "victim@example.com", Password: "correct horse battery staple", DisplayName: "Victim",
	}); appErr != nil {
		t.Fatalf("Register: %v", appErr)
	}
	const client = "203.0.113.230:1234"
	getCSRF := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "https://app.example.com/api/v1/auth/csrf", nil)
		req.RemoteAddr = client
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	csrfRec := getCSRF()
	if csrfRec.Code != http.StatusOK {
		t.Fatalf("GET auth csrf = %d body=%s", csrfRec.Code, csrfRec.Body.String())
	}
	var csrfEnv core.Envelope
	if err := json.Unmarshal(csrfRec.Body.Bytes(), &csrfEnv); err != nil {
		t.Fatalf("decode csrf envelope: %v", err)
	}
	var csrfData struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(csrfEnv.Data, &csrfData); err != nil || csrfData.CSRFToken == "" {
		t.Fatalf("csrf data = %+v err=%v", csrfData, err)
	}
	var csrfCookieValue string
	for _, c := range csrfRec.Result().Cookies() {
		if c.Name == identity.CSRFCookieName {
			csrfCookieValue = c.Value
		}
	}
	if csrfCookieValue == "" {
		t.Fatalf("csrf response missing %s cookie", identity.CSRFCookieName)
	}
	postLogin := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "https://app.example.com/api/v1/auth/login", strings.NewReader(body))
		req.RemoteAddr = client
		req.Header.Set("Origin", "https://app.example.com")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(identity.CSRFHeaderName, csrfData.CSRFToken)
		req.AddCookie(&http.Cookie{Name: identity.CSRFCookieName, Value: csrfCookieValue})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	// 9 次混合大小写键登录 + 1 次诱饵后写 victim 的重复键登录：handler 均解析到
	// victim@example.com（encoding/json 大小写不敏感且后写覆盖），账号档应计满 10 次。
	bodies := []string{
		`{"email":"victim@example.com","password":"wrong-password"}`,
		`{"EMAIL":"victim@example.com","password":"wrong-password"}`,
		`{"Email":"Victim@Example.COM","password":"wrong-password"}`,
		`{"eMaIl":"  victim@example.com  ","password":"wrong-password"}`,
	}
	for i := 0; i < 9; i++ {
		rec := postLogin(bodies[i%len(bodies)])
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("mixed-case login %d = %d body=%s", i+1, rec.Code, rec.Body.String())
		}
	}
	rec := postLogin(`{"email":"decoy@example.com","EMAIL":"victim@example.com","password":"wrong-password"}`)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("duplicate-key decoy then victim login = %d body=%s", rec.Code, rec.Body.String())
	}
	// 第 11 次请求 IP 仍在 20/min 突发内，但 victim 账号档已满 -> 429 auth_account。
	rec = postLogin(`{"email":"victim@example.com","password":"wrong-password"}`)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "6" {
		t.Fatalf("11th victim login = %d Retry-After=%q body=%s", rec.Code, rec.Header().Get("Retry-After"), rec.Body.String())
	}
	var env core.Envelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil || env.Code != core.CodeRateLimitExceeded {
		t.Fatalf("11th login envelope = %+v err=%v", env, err)
	}
	// decoy 从未被计数：仍可正常进入凭据校验（401 而非 429）。
	rec = postLogin(`{"email":"decoy@example.com","password":"wrong-password"}`)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("decoy login after duplicate-key request = %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestServerRateLimiterInjectionAndFailClosed(t *testing.T) {
	cfg := serverTestConfig(config.RoleAll)
	h, err := server.NewHandler(cfg, discardTestLogger(),
		server.WithAssets(testUIAssets()),
		server.WithRateLimiter(&injectedRateLimiter{allow: false, retryAfter: 5}),
	)
	if err != nil {
		t.Fatalf("NewHandler injected: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "https://app.example.com/api/v1/version", nil)
	req.RemoteAddr = "203.0.113.20:1234"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "5" {
		t.Fatalf("injected deny = %d Retry-After=%q body=%s", rec.Code, rec.Header().Get("Retry-After"), rec.Body.String())
	}

	counted := &injectedRateLimiter{allow: true}
	h2, err := server.NewHandler(cfg, discardTestLogger(),
		server.WithAssets(testUIAssets()),
		server.WithGateServices(httpx.GateServices{RateLimiter: counted}),
	)
	if err != nil {
		t.Fatalf("NewHandler gate limiter: %v", err)
	}
	rec = httptest.NewRecorder()
	h2.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://app.example.com/api/v1/version", nil))
	if rec.Code != http.StatusOK || counted.preCalls.Load() != 1 || counted.principalCalls.Load() != 0 {
		t.Fatalf("gate limiter integration: status=%d pre=%d principal=%d", rec.Code, counted.preCalls.Load(), counted.principalCalls.Load())
	}

	// WithRateLimiter 覆盖 GateServices.RateLimiter。
	override := &injectedRateLimiter{allow: false, retryAfter: 9}
	h3, err := server.NewHandler(cfg, discardTestLogger(),
		server.WithAssets(testUIAssets()),
		server.WithGateServices(httpx.GateServices{RateLimiter: counted}),
		server.WithRateLimiter(override),
	)
	if err != nil {
		t.Fatalf("NewHandler override: %v", err)
	}
	rec = httptest.NewRecorder()
	h3.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://app.example.com/api/v1/version", nil))
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "9" {
		t.Fatalf("override limiter = %d Retry-After=%q", rec.Code, rec.Header().Get("Retry-After"))
	}

	// 生产组合根启动时强制校验：WithRateLimiter(nil)/typed nil 与 GateServices 中的
	// typed-nil 接口 fail-closed；普通 nil GateServices 字段由上方测试确认默认注入真实限流器。
	var typedNil *ratelimit.Limiter
	badCases := []struct {
		name string
		opt  server.Option
	}{
		{"WithRateLimiter(nil)", server.WithRateLimiter(nil)},
		{"WithRateLimiter(typed nil)", server.WithRateLimiter(typedNil)},
		{"GateServices typed nil", server.WithGateServices(httpx.GateServices{RateLimiter: typedNil})},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := server.NewHandler(cfg, discardTestLogger(), server.WithAssets(testUIAssets()), tc.opt)
			if err == nil || !strings.Contains(err.Error(), "rate limiter") {
				t.Fatalf("NewHandler err = %v, want rate limiter fail-closed error", err)
			}
			_, err = server.New(cfg, discardTestLogger(), server.WithAssets(testUIAssets()), tc.opt)
			if err == nil || !strings.Contains(err.Error(), "rate limiter") {
				t.Fatalf("New err = %v, want rate limiter fail-closed error", err)
			}
		})
	}
}

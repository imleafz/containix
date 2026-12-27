package ratelimit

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
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/metrics"
)

const testOrigin = "https://app.example.com"

type gatewayAuthFunc func(ctx context.Context, r *http.Request, meta httpx.RouteMeta, mode httpx.AuthMethod) (httpx.Principal, error)

func (f gatewayAuthFunc) Authenticate(ctx context.Context, r *http.Request, meta httpx.RouteMeta, mode httpx.AuthMethod) (httpx.Principal, error) {
	return f(ctx, r, meta, mode)
}

type allowCSRF struct{}

func (allowCSRF) Validate(context.Context, *http.Request, httpx.Principal) bool { return true }

type allowAuthorizer struct{}

func (allowAuthorizer) Authorize(context.Context, *http.Request, httpx.RouteMeta, httpx.Principal) error {
	return nil
}

func (allowAuthorizer) AccessSurface(context.Context, *http.Request, httpx.ScopeSelection, httpx.Principal) (httpx.AccessSurfaceDecision, error) {
	return httpx.AccessSurfaceDecision{}, nil
}

type gatewayAuditRecorder struct {
	mu     sync.Mutex
	events []httpx.AuditEvent
}

func (r *gatewayAuditRecorder) Record(_ context.Context, ev httpx.AuditEvent) {
	r.mu.Lock()
	r.events = append(r.events, ev)
	r.mu.Unlock()
}

func (r *gatewayAuditRecorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.events)
}

func standardGatewayAuth() gatewayAuthFunc {
	return func(_ context.Context, r *http.Request, _ httpx.RouteMeta, mode httpx.AuthMethod) (httpx.Principal, error) {
		switch mode {
		case httpx.AuthMethodSession:
			if _, err := r.Cookie("__Host-containix_session"); err != nil {
				return httpx.Principal{}, httpx.ErrUnauthenticated
			}
			return httpx.Principal{Method: httpx.AuthMethodSession, ActorType: "user", ActorID: "user-1", PrincipalID: "session-1"}, nil
		case httpx.AuthMethodAPIKey:
			token, ok := httpx.ParseBearerToken(r)
			if !ok || !strings.HasPrefix(token, "key-") {
				return httpx.Principal{}, httpx.ErrUnauthenticated
			}
			return httpx.Principal{Method: httpx.AuthMethodAPIKey, ActorType: "api_key", ActorID: token, PrincipalID: token}, nil
		case httpx.AuthMethodInternalToken:
			if r.Header.Get("X-Containix-Internal-Token") != "internal-token" {
				return httpx.Principal{}, httpx.ErrUnauthenticated
			}
			return httpx.Principal{Method: httpx.AuthMethodInternalToken, ActorType: "internal", ActorID: "internal"}, nil
		case httpx.AuthMethodMachineToken:
			if r.Header.Get("Authorization") != "Bearer node-token" {
				return httpx.Principal{}, httpx.ErrUnauthenticated
			}
			return httpx.Principal{Method: httpx.AuthMethodMachineToken, ActorType: "agent", ActorID: "node-1", PrincipalID: "node-1"}, nil
		default:
			return httpx.Principal{}, httpx.ErrUnauthenticated
		}
	}
}

func testRouteMetas() map[string]httpx.RouteMeta {
	return map[string]httpx.RouteMeta{
		"auth_login": {
			ID: "api.auth.login", OperationID: "login", Method: http.MethodPost, Path: "/api/v1/auth/login",
			Surface: httpx.MetaSurfaceAPI, Auth: httpx.MetaAuthPublic, Scope: httpx.MetaScopeSelf,
			CSRF: httpx.MetaCSRFRequired, Elevation: httpx.MetaElevationNone,
			Audit: []string{httpx.AuditTokenAuth}, RateLimit: httpx.MetaRateLimitAuth,
			Concurrency: httpx.MetaConcurrencyNone, Idempotency: httpx.MetaIdempotencyNone,
		},
		"profile_password": {
			ID: "api.profile.password.change", OperationID: "changePassword", Method: http.MethodPost, Path: "/api/v1/profile/password",
			Surface: httpx.MetaSurfaceAPI, Auth: httpx.MetaAuthSession, Scope: httpx.MetaScopeSelf,
			CSRF: httpx.MetaCSRFRequired, Elevation: httpx.MetaElevationNone,
			Audit: []string{httpx.AuditTokenSuccess, httpx.AuditTokenDenial}, RateLimit: httpx.MetaRateLimitAuth,
			Concurrency: httpx.MetaConcurrencyNone, Idempotency: httpx.MetaIdempotencyNone,
		},
		"api_default": {
			ID: "api.items.get", OperationID: "getItems", Method: http.MethodGet, Path: "/api/v1/items",
			Surface: httpx.MetaSurfaceAPI, Auth: httpx.MetaAuthSessionOrAPIKey, Scope: httpx.MetaScopeNone,
			CSRF: httpx.MetaCSRFNone, Elevation: httpx.MetaElevationNone,
			Audit: []string{httpx.AuditTokenDenial}, RateLimit: httpx.MetaRateLimitAPIDefault,
			Concurrency: httpx.MetaConcurrencyNone, Idempotency: httpx.MetaIdempotencyNone,
		},
		"tool": {
			ID: "api.utils.git_test", OperationID: "gitTest", Method: http.MethodPost, Path: "/api/v1/utils/git-test",
			Surface: httpx.MetaSurfaceAPI, Auth: httpx.MetaAuthAPIKey, Scope: httpx.MetaScopeNone,
			CSRF: httpx.MetaCSRFNone, Elevation: httpx.MetaElevationNone,
			Audit: []string{httpx.AuditTokenDenial}, RateLimit: httpx.MetaRateLimitTool,
			Concurrency: httpx.MetaConcurrencyNone, Idempotency: httpx.MetaIdempotencyNone,
		},
		"page_post": {
			ID: "page.demo.form.post", Method: http.MethodPost, Path: "/demo/form",
			Surface: httpx.MetaSurfacePage, Auth: httpx.MetaAuthPublic, Scope: httpx.MetaScopeNone,
			CSRF: httpx.MetaCSRFRequired, Elevation: httpx.MetaElevationNone,
			Audit: []string{httpx.AuditTokenNone}, RateLimit: httpx.MetaRateLimitAPIDefault,
			Concurrency: httpx.MetaConcurrencyNone, Idempotency: httpx.MetaIdempotencyNone,
		},
		"internal": {
			ID: "internal.test.stream", OperationID: "internalTestStream", Method: http.MethodGet, Path: "/internal/test/stream",
			Surface: httpx.MetaSurfaceInternal, Auth: httpx.MetaAuthInternalToken, Scope: httpx.MetaScopeNone,
			CSRF: httpx.MetaCSRFNone, Elevation: httpx.MetaElevationNone,
			Audit: []string{httpx.AuditTokenNone}, RateLimit: httpx.MetaRateLimitExempt,
			Concurrency: httpx.MetaConcurrencyNone, Idempotency: httpx.MetaIdempotencyNone,
		},
		"probe": {
			ID: "probe.health.get", OperationID: "getHealth", Method: http.MethodGet, Path: "/health",
			Surface: httpx.MetaSurfaceProbe, Auth: httpx.MetaAuthPublic, Scope: httpx.MetaScopeNone,
			CSRF: httpx.MetaCSRFNone, Elevation: httpx.MetaElevationNone,
			Audit: []string{httpx.AuditTokenNone}, RateLimit: httpx.MetaRateLimitExempt,
			Concurrency: httpx.MetaConcurrencyNone, Idempotency: httpx.MetaIdempotencyNone,
		},
		"sse": {
			ID: "api.events.stream", OperationID: "streamEvents", Method: http.MethodGet, Path: "/api/v1/events",
			Surface: httpx.MetaSurfaceSSE, Auth: httpx.MetaAuthSession, Scope: httpx.MetaScopeNone,
			CSRF: httpx.MetaCSRFNone, Elevation: httpx.MetaElevationNone,
			Audit: []string{httpx.AuditTokenDenial}, RateLimit: httpx.MetaRateLimitExempt,
			Concurrency: httpx.MetaConcurrencyNone, Idempotency: httpx.MetaIdempotencyNone,
		},
		"ws_machine": {
			ID: "api.agent.tunnel", OperationID: "agentTunnel", Method: http.MethodGet, Path: "/api/v1/agent/tunnel",
			Surface: httpx.MetaSurfaceWS, Auth: httpx.MetaAuthMachineToken, Scope: httpx.MetaScopeNone,
			CSRF: httpx.MetaCSRFNone, Elevation: httpx.MetaElevationNone,
			Audit: []string{httpx.AuditTokenNone}, RateLimit: httpx.MetaRateLimitExempt,
			Concurrency: httpx.MetaConcurrencyNone, Idempotency: httpx.MetaIdempotencyNone,
		},
	}
}

type gatewayHarness struct {
	t            *testing.T
	handler      http.Handler
	limiter      *Limiter
	base         *metrics.Baseline
	audit        *gatewayAuditRecorder
	handlerCalls *atomic.Int64
	authCalls    *atomic.Int64
	buf          *syncBuffer
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type gatewayConfig struct {
	limiter *Limiter
	metrics *metrics.Baseline
	trusted []*net.IPNet
	routes  []string
	auth    gatewayAuthFunc
}

func newGatewayHarness(t *testing.T, cfg gatewayConfig) *gatewayHarness {
	t.Helper()
	metas := testRouteMetas()
	baseAuth := cfg.auth
	if baseAuth == nil {
		baseAuth = standardGatewayAuth()
	}
	audit := &gatewayAuditRecorder{}
	base := cfg.metrics
	if base == nil {
		base = newTestMetrics()
	}
	limiter := cfg.limiter
	if limiter == nil {
		clock := newFakeClock()
		var err error
		limiter, err = New(Options{Now: clock.Now, Metrics: base})
		if err != nil {
			t.Fatal(err)
		}
	}
	buf := &syncBuffer{}
	logger := slog.New(slog.NewJSONHandler(buf, nil))
	var authCalls, handlerCalls atomic.Int64
	wrappedAuth := gatewayAuthFunc(func(ctx context.Context, r *http.Request, meta httpx.RouteMeta, mode httpx.AuthMethod) (httpx.Principal, error) {
		authCalls.Add(1)
		return baseAuth(ctx, r, meta, mode)
	})
	reg := httpx.NewRegistry(httpx.RegistryOptions{
		Logger:       logger,
		PublicOrigin: testOrigin,
		Services: httpx.GateServices{
			Authenticator: wrappedAuth,
			Authorizer:    allowAuthorizer{},
			RateLimiter:   limiter,
			CSRFValidator: allowCSRF{},
			AuditSink:     audit,
		},
	})
	routes := cfg.routes
	if len(routes) == 0 {
		routes = []string{"auth_login", "profile_password", "api_default", "tool", "page_post", "internal", "probe", "sse", "ws_machine"}
	}
	for _, name := range routes {
		meta, ok := metas[name]
		if !ok {
			t.Fatalf("unknown route %q", name)
		}
		if err := meta.Validate(); err != nil {
			t.Fatalf("meta %s invalid: %v", name, err)
		}
		handlerName := name
		if err := reg.Register(meta, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			handlerCalls.Add(1)
			if handlerName == "auth_login" || handlerName == "profile_password" {
				body, _ := io.ReadAll(r.Body)
				if len(body) == 0 {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
			}
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		})); err != nil {
			t.Fatalf("register %s: %v", name, err)
		}
	}
	stack := httpx.New(httpx.Options{
		Logger:         logger,
		PublicOrigin:   testOrigin,
		LogSampleRate:  0,
		TrustedProxies: cfg.trusted,
	}).Wrap(reg)
	return &gatewayHarness{
		t: t, handler: stack, limiter: limiter, base: base, audit: audit,
		handlerCalls: &handlerCalls, authCalls: &authCalls, buf: buf,
	}
}

func (g *gatewayHarness) do(req *http.Request) *httptest.ResponseRecorder {
	g.t.Helper()
	rec := httptest.NewRecorder()
	g.handler.ServeHTTP(rec, req)
	return rec
}

func metricsRejected(base *metrics.Baseline, tier string) float64 {
	if base == nil || base.RateLimitRejected == nil {
		return 0
	}
	return base.RateLimitRejected.Value(tier)
}

func loginGatewayRequest(email, remoteAddr string) *http.Request {
	body := `{"email":"` + email + `","password":"correct horse battery staple"}`
	req := httptest.NewRequest(http.MethodPost, testOrigin+"/api/v1/auth/login", strings.NewReader(body))
	req.RemoteAddr = remoteAddr
	req.Header.Set("Origin", testOrigin)
	req.Header.Set("Content-Type", "application/json")
	return req
}

func decodeJSONEnvelope(t *testing.T, rec *httptest.ResponseRecorder) core.Envelope {
	t.Helper()
	var env core.Envelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode envelope: %v body=%s", err, rec.Body.String())
	}
	return env
}

func TestGatewayAuthIPAccountAndNoStacking(t *testing.T) {
	g := newGatewayHarness(t, gatewayConfig{routes: []string{"auth_login"}})
	const ip = "203.0.113.100:4321"
	for i := 0; i < 10; i++ {
		rec := g.do(loginGatewayRequest("user@example.com", ip))
		if rec.Code != http.StatusOK {
			t.Fatalf("login %d = %d body=%s", i+1, rec.Code, rec.Body.String())
		}
	}
	rec := g.do(loginGatewayRequest("user@example.com", ip))
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "6" {
		t.Fatalf("11th account = %d Retry-After=%q body=%s", rec.Code, rec.Header().Get("Retry-After"), rec.Body.String())
	}
	env := decodeJSONEnvelope(t, rec)
	if env.Success || env.Code != core.CodeRateLimitExceeded {
		t.Fatalf("429 envelope = %+v", env)
	}
	if g.handlerCalls.Load() != 10 || g.audit.count() != 0 {
		t.Fatalf("handler=%d audit=%d, want 10/0", g.handlerCalls.Load(), g.audit.count())
	}
	if got := metricsRejected(g.base, "auth_account"); got != 1 {
		t.Fatalf("auth_account rejected = %v, want 1", got)
	}

	// 同 IP 不同合法账号各自使用独立账号桶；IP 已消耗 11 个令牌，剩余 9 个。
	for i := 0; i < 9; i++ {
		email := "other" + string(rune('a'+i)) + "@example.com"
		if rec := g.do(loginGatewayRequest(email, ip)); rec.Code != http.StatusOK {
			t.Fatalf("other email %d = %d body=%s", i+1, rec.Code, rec.Body.String())
		}
	}
	rec = g.do(loginGatewayRequest("another@example.com", ip))
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "3" {
		t.Fatalf("IP over limit = %d Retry-After=%q body=%s", rec.Code, rec.Header().Get("Retry-After"), rec.Body.String())
	}
	if got := metricsRejected(g.base, "auth_ip"); got != 1 {
		t.Fatalf("auth_ip rejected = %v, want 1", got)
	}
	if g.handlerCalls.Load() != 19 || g.audit.count() != 0 {
		t.Fatalf("handler=%d audit=%d, want 19/0", g.handlerCalls.Load(), g.audit.count())
	}
}

func TestGatewayMalformedAccountStillConsumesIPAndRestoresBody(t *testing.T) {
	g := newGatewayHarness(t, gatewayConfig{routes: []string{"auth_login"}})
	const ip = "203.0.113.101:4321"
	rec := g.do(loginGatewayRequest("not-an-email", ip))
	if rec.Code != http.StatusOK {
		t.Fatalf("malformed email request = %d body=%s", rec.Code, rec.Body.String())
	}
	if g.limiter.Len() != 1 {
		t.Fatalf("buckets = %d, want 1 (no account bucket for malformed email)", g.limiter.Len())
	}
	// 畸形标识仍消耗 IP 桶：再来 19 次（每次仍无账号桶），第 21 次被 IP 档拒绝。
	for i := 0; i < 19; i++ {
		if rec := g.do(loginGatewayRequest("not-an-email", ip)); rec.Code != http.StatusOK {
			t.Fatalf("request %d = %d body=%s", i+2, rec.Code, rec.Body.String())
		}
	}
	rec = g.do(loginGatewayRequest("not-an-email", ip))
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "3" {
		t.Fatalf("21st malformed = %d Retry-After=%q", rec.Code, rec.Header().Get("Retry-After"))
	}
	if g.limiter.Len() != 1 {
		t.Fatalf("buckets after malformed flood = %d, want 1", g.limiter.Len())
	}
	if got := metricsRejected(g.base, "auth_account"); got != 0 {
		t.Fatalf("malformed identifiers must not create account rejections: %v", got)
	}
}

func TestGatewaySessionCredentialAuthAccountNoAPIDefaultStacking(t *testing.T) {
	g := newGatewayHarness(t, gatewayConfig{routes: []string{"profile_password"}})
	doPassword := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, testOrigin+"/api/v1/profile/password",
			strings.NewReader(`{"current_password":"old","new_password":"new"}`))
		req.RemoteAddr = "203.0.113.102:4321"
		req.Header.Set("Origin", testOrigin)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", "csrf")
		req.AddCookie(&http.Cookie{Name: "__Host-containix_session", Value: "cnxs_" + strings.Repeat("a", 43)})
		return g.do(req)
	}
	for i := 0; i < 10; i++ {
		if rec := doPassword(); rec.Code != http.StatusOK {
			t.Fatalf("password change %d = %d body=%s", i+1, rec.Code, rec.Body.String())
		}
	}
	rec := doPassword()
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "6" {
		t.Fatalf("11th password change = %d Retry-After=%q body=%s", rec.Code, rec.Header().Get("Retry-After"), rec.Body.String())
	}
	if g.handlerCalls.Load() != 10 || g.audit.count() != 0 {
		t.Fatalf("handler=%d audit=%d, want 10/0", g.handlerCalls.Load(), g.audit.count())
	}
	if g.authCalls.Load() != 11 {
		t.Fatalf("auth calls = %d, want 11 (post-auth account check after auth)", g.authCalls.Load())
	}
	if g.limiter.Len() != 2 {
		t.Fatalf("buckets = %d, want 2 (auth_ip + auth_account, no api_default)", g.limiter.Len())
	}
	if got := metricsRejected(g.base, "auth_account"); got != 1 {
		t.Fatalf("auth_account rejected = %v, want 1", got)
	}
	if got := metricsRejected(g.base, "api_default"); got != 0 {
		t.Fatalf("api_default rejected = %v, want 0", got)
	}
}

func TestGatewayPrincipalPhaseUsesResolvedClientIPAndCustomLimits(t *testing.T) {
	_, trusted, err := net.ParseCIDR("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	clock := newFakeClock()
	limits := DefaultLimits()
	limits.APIDefault = TierLimit{PerMinute: 5, Burst: 3}
	base := newTestMetrics()
	limiter, err := New(Options{Limits: limits, Now: clock.Now, Metrics: base})
	if err != nil {
		t.Fatal(err)
	}
	g := newGatewayHarness(t, gatewayConfig{limiter: limiter, metrics: base, routes: []string{"api_default"}, trusted: []*net.IPNet{trusted}})
	doAPI := func(clientIP, token string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, testOrigin+"/api/v1/items", nil)
		req.RemoteAddr = "10.0.0.5:1234"
		req.Header.Set("X-Forwarded-For", clientIP)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		return g.do(req)
	}
	// 同一主体（API Key key-A）来自 3 个不同客户端 IP：每次阶段一 IP 桶都新鲜（burst 3），
	// 第 4 次触发阶段二主体档（burst 3，5/min => Retry-After 12）。
	for i, ip := range []string{"198.51.100.11", "198.51.100.12", "198.51.100.13"} {
		if rec := doAPI(ip, "key-A"); rec.Code != http.StatusOK {
			t.Fatalf("request %d = %d body=%s", i+1, rec.Code, rec.Body.String())
		}
	}
	rec := doAPI("198.51.100.14", "key-A")
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "12" {
		t.Fatalf("principal over limit = %d Retry-After=%q body=%s", rec.Code, rec.Header().Get("Retry-After"), rec.Body.String())
	}
	if g.handlerCalls.Load() != 3 || g.authCalls.Load() != 4 || g.audit.count() != 0 {
		t.Fatalf("handler=%d auth=%d audit=%d, want 3/4/0", g.handlerCalls.Load(), g.authCalls.Load(), g.audit.count())
	}
	if got := base.RateLimitRejected.Value("api_default"); got != 1 {
		t.Fatalf("api_default rejected = %v, want 1", got)
	}

	// 同一客户端 IP 不同主体：阶段一 IP 桶 burst 3 用尽，第 4 次在认证前被 IP 兜底拒绝。
	clock2 := newFakeClock()
	limiter2, err := New(Options{Limits: limits, Now: clock2.Now, Metrics: newTestMetrics()})
	if err != nil {
		t.Fatal(err)
	}
	g2 := newGatewayHarness(t, gatewayConfig{limiter: limiter2, routes: []string{"api_default"}, trusted: []*net.IPNet{trusted}})
	doAPI2 := func(token string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, testOrigin+"/api/v1/items", nil)
		req.RemoteAddr = "10.0.0.5:1234"
		req.Header.Set("X-Forwarded-For", "198.51.100.20")
		req.Header.Set("Authorization", "Bearer "+token)
		return g2.do(req)
	}
	for i, token := range []string{"key-1", "key-2", "key-3"} {
		if rec := doAPI2(token); rec.Code != http.StatusOK {
			t.Fatalf("same IP request %d = %d body=%s", i+1, rec.Code, rec.Body.String())
		}
	}
	rec = doAPI2("key-4")
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "12" {
		t.Fatalf("same IP over limit = %d Retry-After=%q body=%s", rec.Code, rec.Header().Get("Retry-After"), rec.Body.String())
	}
	if g2.authCalls.Load() != 3 || g2.handlerCalls.Load() != 3 || g2.audit.count() != 0 {
		t.Fatalf("IP phase1 reject must happen before auth: auth=%d handler=%d audit=%d", g2.authCalls.Load(), g2.handlerCalls.Load(), g2.audit.count())
	}

	// 未认证 API 仅走阶段一 IP 兜底：3 次 401 后第 4 次 429（不进入认证/不建主体桶）。
	clock3 := newFakeClock()
	limiter3, err := New(Options{Limits: limits, Now: clock3.Now, Metrics: newTestMetrics()})
	if err != nil {
		t.Fatal(err)
	}
	g3 := newGatewayHarness(t, gatewayConfig{limiter: limiter3, routes: []string{"api_default"}})
	newUnauthReq := func() *http.Request {
		req := httptest.NewRequest(http.MethodGet, testOrigin+"/api/v1/items", nil)
		req.RemoteAddr = "203.0.113.200:1234"
		req.Header.Set("Authorization", "Bearer bad-token")
		return req
	}
	for i := 0; i < 3; i++ {
		if rec := g3.do(newUnauthReq()); rec.Code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated request %d = %d body=%s", i+1, rec.Code, rec.Body.String())
		}
	}
	rec = g3.do(newUnauthReq())
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "12" {
		t.Fatalf("unauthenticated over limit = %d Retry-After=%q", rec.Code, rec.Header().Get("Retry-After"))
	}
	if g3.authCalls.Load() != 3 {
		t.Fatalf("unauthenticated 429 must not reach auth: calls=%d", g3.authCalls.Load())
	}
	if limiter3.Len() != 1 {
		t.Fatalf("unauthenticated API buckets = %d, want 1 IP bucket only", limiter3.Len())
	}
}

func TestGatewayToolTierPhaseOneAndPhaseTwo(t *testing.T) {
	_, trusted, _ := net.ParseCIDR("10.0.0.0/8")
	limits := DefaultLimits()
	limits.Tool = TierLimit{PerMinute: 5, Burst: 2}
	clock := newFakeClock()
	base := newTestMetrics()
	limiter, err := New(Options{Limits: limits, Now: clock.Now, Metrics: base})
	if err != nil {
		t.Fatal(err)
	}
	g := newGatewayHarness(t, gatewayConfig{limiter: limiter, metrics: base, routes: []string{"tool"}, trusted: []*net.IPNet{trusted}})
	doTool := func(clientIP, token string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, testOrigin+"/api/v1/utils/git-test", nil)
		req.RemoteAddr = "10.0.0.6:1234"
		req.Header.Set("X-Forwarded-For", clientIP)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		return g.do(req)
	}
	for i, ip := range []string{"198.51.100.31", "198.51.100.32"} {
		if rec := doTool(ip, "key-tool"); rec.Code != http.StatusOK {
			t.Fatalf("tool %d = %d body=%s", i+1, rec.Code, rec.Body.String())
		}
	}
	rec := doTool("198.51.100.33", "key-tool")
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "12" {
		t.Fatalf("tool phase2 = %d Retry-After=%q body=%s", rec.Code, rec.Header().Get("Retry-After"), rec.Body.String())
	}
	if got := base.RateLimitRejected.Value("tool"); got != 1 {
		t.Fatalf("tool rejected = %v, want 1", got)
	}

	// 工具档阶段一 IP 兜底：未认证请求第 3 次在认证前 429。
	clock2 := newFakeClock()
	limiter2, err := New(Options{Limits: limits, Now: clock2.Now, Metrics: newTestMetrics()})
	if err != nil {
		t.Fatal(err)
	}
	g2 := newGatewayHarness(t, gatewayConfig{limiter: limiter2, routes: []string{"tool"}})
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodPost, testOrigin+"/api/v1/utils/git-test", nil)
		req.RemoteAddr = "203.0.113.201:1234"
		if rec := g2.do(req); rec.Code != http.StatusUnauthorized {
			t.Fatalf("unauth tool %d = %d", i+1, rec.Code)
		}
	}
	req := httptest.NewRequest(http.MethodPost, testOrigin+"/api/v1/utils/git-test", nil)
	req.RemoteAddr = "203.0.113.201:1234"
	rec = g2.do(req)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "12" {
		t.Fatalf("unauth tool over limit = %d Retry-After=%q", rec.Code, rec.Header().Get("Retry-After"))
	}
	if g2.authCalls.Load() != 2 {
		t.Fatalf("tool phase1 reject reached auth: calls=%d", g2.authCalls.Load())
	}
}

func TestGateway429ResponseSurfacesAndNoAudit(t *testing.T) {
	limits := DefaultLimits()
	limits.APIDefault = TierLimit{PerMinute: 300, Burst: 1}
	runPage := func(headers map[string]string) *httptest.ResponseRecorder {
		clock := newFakeClock()
		base := newTestMetrics()
		limiter, err := New(Options{Limits: limits, Now: clock.Now, Metrics: base})
		if err != nil {
			t.Fatal(err)
		}
		g := newGatewayHarness(t, gatewayConfig{limiter: limiter, metrics: base, routes: []string{"page_post"}})
		do := func() *httptest.ResponseRecorder {
			req := httptest.NewRequest(http.MethodPost, testOrigin+"/demo/form", strings.NewReader("x=1"))
			req.RemoteAddr = "203.0.113.150:1234"
			req.Header.Set("Origin", testOrigin)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			for k, v := range headers {
				req.Header.Set(k, v)
			}
			return g.do(req)
		}
		if rec := do(); rec.Code != http.StatusOK {
			t.Fatalf("first page write = %d body=%s", rec.Code, rec.Body.String())
		}
		rec := do()
		if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "1" {
			t.Fatalf("429 page = %d Retry-After=%q", rec.Code, rec.Header().Get("Retry-After"))
		}
		if g.audit.count() != 0 {
			t.Fatalf("429 must not write audit: %+v", g.audit.events)
		}
		if g.handlerCalls.Load() != 1 {
			t.Fatalf("handler calls = %d, want 1", g.handlerCalls.Load())
		}
		if limiter.Len() != 1 {
			t.Fatalf("page write buckets = %d, want 1 (phase-one IP only)", limiter.Len())
		}
		return rec
	}

	t.Run("html full page", func(t *testing.T) {
		rec := runPage(nil)
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
			t.Fatalf("content-type = %q", ct)
		}
		if !strings.Contains(rec.Body.String(), "<!DOCTYPE html>") || !strings.Contains(rec.Body.String(), "Too Many Requests") {
			t.Fatalf("HTML 429 body = %q", rec.Body.String())
		}
	})

	t.Run("htmx partial fragment", func(t *testing.T) {
		rec := runPage(map[string]string{"HX-Request": "true", "HX-Request-Type": "partial"})
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
			t.Fatalf("content-type = %q", ct)
		}
		body := rec.Body.String()
		if !strings.Contains(body, `role="alert"`) || !strings.Contains(body, `data-error-code="RATE_LIMIT_EXCEEDED"`) || strings.Contains(body, "<!DOCTYPE html>") {
			t.Fatalf("htmx partial 429 body = %q", body)
		}
	})
}

func TestGatewayExemptRoutesNeverConsumeBuckets(t *testing.T) {
	g := newGatewayHarness(t, gatewayConfig{routes: []string{"internal", "probe", "sse", "ws_machine"}})
	const ip = "203.0.113.160:4321"
	// 探针 /health 100 次。
	for i := 0; i < 100; i++ {
		req := httptest.NewRequest(http.MethodGet, testOrigin+"/health", nil)
		req.RemoteAddr = ip
		if rec := g.do(req); rec.Code != http.StatusOK {
			t.Fatalf("probe %d = %d", i+1, rec.Code)
		}
	}
	// 内部端点 100 次。
	for i := 0; i < 100; i++ {
		req := httptest.NewRequest(http.MethodGet, testOrigin+"/internal/test/stream", nil)
		req.RemoteAddr = ip
		req.Header.Set("X-Containix-Internal-Token", "internal-token")
		if rec := g.do(req); rec.Code != http.StatusOK {
			t.Fatalf("internal %d = %d body=%s", i+1, rec.Code, rec.Body.String())
		}
	}
	// SSE 握手 100 次（同源 Cookie 会话 + 安全传输）。
	for i := 0; i < 100; i++ {
		req := httptest.NewRequest(http.MethodGet, testOrigin+"/api/v1/events", nil)
		req.RemoteAddr = ip
		req.TLS = &tls.ConnectionState{}
		req.Header.Set("Origin", testOrigin)
		req.AddCookie(&http.Cookie{Name: "__Host-containix_session", Value: "cnxs_" + strings.Repeat("a", 43)})
		if rec := g.do(req); rec.Code != http.StatusOK {
			t.Fatalf("sse %d = %d body=%s", i+1, rec.Code, rec.Body.String())
		}
	}
	// 机器 WS 端点 100 次（无 Origin 要求）。
	for i := 0; i < 100; i++ {
		req := httptest.NewRequest(http.MethodGet, testOrigin+"/api/v1/agent/tunnel", nil)
		req.RemoteAddr = ip
		req.TLS = &tls.ConnectionState{}
		req.Header.Set("Authorization", "Bearer node-token")
		if rec := g.do(req); rec.Code != http.StatusOK {
			t.Fatalf("ws machine %d = %d body=%s", i+1, rec.Code, rec.Body.String())
		}
	}
	if g.limiter.Len() != 0 {
		t.Fatalf("exempt routes created buckets: %d", g.limiter.Len())
	}
	if g.handlerCalls.Load() != 400 {
		t.Fatalf("handler calls = %d, want 400", g.handlerCalls.Load())
	}
	// 元数据校验要求 SSE/WS/internal/probe 必须 exempt。
	metas := testRouteMetas()
	for _, name := range []string{"internal", "probe", "sse", "ws_machine"} {
		meta := metas[name]
		meta.RateLimit = httpx.MetaRateLimitAPIDefault
		if err := meta.Validate(); err == nil {
			t.Fatalf("metadata %s with non-exempt rate_limit unexpectedly validated", name)
		}
	}
}

func TestGatewayTrustedProxyMultiIPAndSpoofedHeader(t *testing.T) {
	_, trusted, _ := net.ParseCIDR("10.0.0.0/8")
	limits := DefaultLimits()
	limits.AuthIP = TierLimit{PerMinute: 20, Burst: 1}
	// 可信代理：不同 X-Forwarded-For 客户端 IP 使用独立桶。
	clock := newFakeClock()
	limiter, err := New(Options{Limits: limits, Now: clock.Now, Metrics: newTestMetrics()})
	if err != nil {
		t.Fatal(err)
	}
	trustedHarness := newGatewayHarness(t, gatewayConfig{limiter: limiter, routes: []string{"auth_login"}, trusted: []*net.IPNet{trusted}})
	doTrusted := func(xff string) *httptest.ResponseRecorder {
		req := loginGatewayRequest("user@example.com", "10.0.0.9:1234")
		req.Header.Set("X-Forwarded-For", xff)
		return trustedHarness.do(req)
	}
	if rec := doTrusted("198.51.100.50"); rec.Code != http.StatusOK {
		t.Fatalf("trusted client 1 = %d body=%s", rec.Code, rec.Body.String())
	}
	if rec := doTrusted("198.51.100.50"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("same trusted client over limit = %d", rec.Code)
	}
	if rec := doTrusted("198.51.100.51"); rec.Code != http.StatusOK {
		t.Fatalf("distinct trusted client should have own bucket = %d body=%s", rec.Code, rec.Body.String())
	}

	// 非可信直连 peer：伪造 X-Forwarded-For 被忽略，全部计入 peer IP 同一桶。
	clock2 := newFakeClock()
	limiter2, err := New(Options{Limits: limits, Now: clock2.Now, Metrics: newTestMetrics()})
	if err != nil {
		t.Fatal(err)
	}
	untrustedHarness := newGatewayHarness(t, gatewayConfig{limiter: limiter2, routes: []string{"auth_login"}})
	doUntrusted := func(xff string) *httptest.ResponseRecorder {
		req := loginGatewayRequest("user@example.com", "203.0.113.77:1234")
		req.Header.Set("X-Forwarded-For", xff)
		return untrustedHarness.do(req)
	}
	if rec := doUntrusted("198.51.100.60"); rec.Code != http.StatusOK {
		t.Fatalf("first peer = %d body=%s", rec.Code, rec.Body.String())
	}
	if rec := doUntrusted("198.51.100.61"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("spoofed XFF must share peer bucket = %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestGatewayLimiterErrorFailsOpenWithWarningAndMetric(t *testing.T) {
	base := newTestMetrics()
	limiter, err := New(Options{Now: func() time.Time { return time.Unix(-1, 0) }, Metrics: base})
	if err != nil {
		t.Fatal(err)
	}
	g := newGatewayHarness(t, gatewayConfig{limiter: limiter, metrics: base, routes: []string{"api_default"}})
	req := httptest.NewRequest(http.MethodGet, testOrigin+"/api/v1/items", nil)
	req.RemoteAddr = "203.0.113.180:1234"
	req.Header.Set("Authorization", "Bearer key-1")
	rec := g.do(req)
	if rec.Code != http.StatusOK || g.handlerCalls.Load() != 1 || g.audit.count() != 0 {
		t.Fatalf("fail-open response = %d handler=%d audit=%d body=%s", rec.Code, g.handlerCalls.Load(), g.audit.count(), rec.Body.String())
	}
	if got := base.RateLimitErrors.Value(); got != 2 {
		t.Fatalf("limiter errors metric = %v, want 2 (pre_auth + principal)", got)
	}
	logs := g.buf.String()
	if strings.Count(logs, `"event":"http.rate_limit_error"`) != 2 ||
		!strings.Contains(logs, `"phase":"pre_auth"`) || !strings.Contains(logs, `"phase":"principal"`) ||
		!strings.Contains(logs, `"error_class":"limiter_unavailable"`) {
		t.Fatalf("missing fail-open warning logs:\n%s", logs)
	}
	if limiter.Len() != 0 {
		t.Fatalf("buckets = %d, want 0", limiter.Len())
	}
}

package httpx

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/opsbaseline"
)

type recordingAuth struct {
	fn    func(ctx context.Context, r *http.Request, meta RouteMeta, mode AuthMethod) (Principal, error)
	calls []AuthMethod
}

func (a *recordingAuth) Authenticate(ctx context.Context, r *http.Request, meta RouteMeta, mode AuthMethod) (Principal, error) {
	a.calls = append(a.calls, mode)
	if a.fn == nil {
		return Principal{}, ErrUnauthenticated
	}
	return a.fn(ctx, r, meta, mode)
}

type moduleGateFunc func(ctx context.Context, module string) (bool, error)

func (f moduleGateFunc) Enabled(ctx context.Context, module string) (bool, error) {
	return f(ctx, module)
}

type rateLimitRecorder struct {
	mu             sync.Mutex
	events         *[]string
	pre            func(ctx context.Context, r *http.Request, meta RouteMeta, info ClientInfo) RateLimitResult
	principal      func(ctx context.Context, r *http.Request, meta RouteMeta, p Principal) RateLimitResult
	preCalls       int
	principalCalls int
}

func (r *rateLimitRecorder) record(event string) {
	if r.events != nil {
		r.mu.Lock()
		*r.events = append(*r.events, event)
		r.mu.Unlock()
	}
}

func (r *rateLimitRecorder) AllowPreAuth(ctx context.Context, req *http.Request, meta RouteMeta, info ClientInfo) RateLimitResult {
	r.record("limit_pre")
	r.mu.Lock()
	r.preCalls++
	r.mu.Unlock()
	if r.pre != nil {
		return r.pre(ctx, req, meta, info)
	}
	return RateLimitResult{Allowed: true}
}

func (r *rateLimitRecorder) AllowPrincipal(ctx context.Context, req *http.Request, meta RouteMeta, p Principal) RateLimitResult {
	r.record("limit_principal")
	r.mu.Lock()
	r.principalCalls++
	r.mu.Unlock()
	if r.principal != nil {
		return r.principal(ctx, req, meta, p)
	}
	return RateLimitResult{Allowed: true}
}

type csrfFunc struct {
	fn     func(ctx context.Context, r *http.Request, p Principal) bool
	calls  int
	onCall func()
}

func (c *csrfFunc) Validate(ctx context.Context, r *http.Request, p Principal) bool {
	c.calls++
	if c.onCall != nil {
		c.onCall()
	}
	if c.fn == nil {
		return false
	}
	return c.fn(ctx, r, p)
}

type authorizerFunc struct {
	fn func(ctx context.Context, r *http.Request, meta RouteMeta, p Principal) error
}

func (a authorizerFunc) Authorize(ctx context.Context, r *http.Request, meta RouteMeta, p Principal) error {
	if a.fn == nil {
		return nil
	}
	return a.fn(ctx, r, meta, p)
}

func (a authorizerFunc) AccessSurface(ctx context.Context, r *http.Request, sel ScopeSelection, p Principal) (AccessSurfaceDecision, error) {
	return AccessSurfaceDecision{}, nil
}

type auditRecorder struct {
	events []AuditEvent
}

func (a *auditRecorder) Record(ctx context.Context, event AuditEvent) {
	a.events = append(a.events, event)
}

type failingAuditSink struct {
	events []AuditEvent
	err    error
}

func (f *failingAuditSink) Record(ctx context.Context, event AuditEvent) {
	f.events = append(f.events, event)
}

func (f *failingAuditSink) RecordWithError(ctx context.Context, event AuditEvent) error {
	f.events = append(f.events, event)
	return f.err
}

type orderRecorder struct {
	mu     sync.Mutex
	events []string
}

func (o *orderRecorder) add(event string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.events = append(o.events, event)
}

func (o *orderRecorder) list() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]string(nil), o.events...)
}

func decodeEnvelope(t *testing.T, rec *httptest.ResponseRecorder) core.Envelope {
	t.Helper()
	var env core.Envelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode envelope failed: %v body=%q", err, rec.Body.String())
	}
	return env
}

func assertNoEnvelopeLeak(t *testing.T, body string, secrets ...string) {
	t.Helper()
	for _, secret := range secrets {
		if secret != "" && strings.Contains(body, secret) {
			t.Fatalf("response leaked %q: %s", secret, body)
		}
	}
}

func TestRegistryRegisterValidationDuplicatesAndSnapshot(t *testing.T) {
	reg := NewRegistry(RegistryOptions{})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })

	if err := reg.Register(validMeta(MetaSurfaceAPI), nil); !errors.Is(err, ErrInvalidRouteMeta) {
		t.Fatalf("nil handler err = %v", err)
	}
	bad := validMeta(MetaSurfaceAPI)
	bad.ID = "api.Bad.get"
	if err := reg.Register(bad, handler); !errors.Is(err, ErrInvalidRouteMeta) {
		t.Fatalf("invalid meta err = %v", err)
	}
	if err := reg.RegisterEnabled(validMeta(MetaSurfaceAPI), nil, handler); !errors.Is(err, ErrInvalidRouteMeta) {
		t.Fatalf("nil predicate err = %v", err)
	}

	metaAPI := validMeta(MetaSurfaceAPI)
	if err := reg.Register(metaAPI, handler); err != nil {
		t.Fatal(err)
	}
	// 重复 id。
	dupID := validMeta(MetaSurfacePage)
	dupID.ID = metaAPI.ID
	if err := reg.Register(dupID, handler); !errors.Is(err, ErrDuplicateRouteMeta) {
		t.Fatalf("duplicate id err = %v", err)
	}
	// 重复 operation_id。
	dupOp := validMeta(MetaSurfaceSSE)
	dupOp.OperationID = metaAPI.OperationID
	if err := reg.Register(dupOp, handler); !errors.Is(err, ErrDuplicateRouteMeta) {
		t.Fatalf("duplicate op err = %v", err)
	}
	// 重复 method+path。
	dupPath := validMeta(MetaSurfaceSSE)
	dupPath.ID, dupPath.OperationID, dupPath.Path = "api.test.stream", "streamTest", metaAPI.Path
	if err := reg.Register(dupPath, handler); !errors.Is(err, ErrDuplicateRouteMeta) {
		t.Fatalf("duplicate method+path err = %v", err)
	}
	if err := reg.Register(validMeta(MetaSurfacePage), handler); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(validMeta(MetaSurfaceProbe), handler); err != nil {
		t.Fatal(err)
	}
	if reg.Len() != 3 {
		t.Fatalf("len = %d, want 3", reg.Len())
	}

	snap := reg.Snapshot()
	if len(snap) != 3 || snap[0].ID > snap[1].ID || snap[1].ID > snap[2].ID {
		t.Fatalf("snapshot not sorted: %+v", snap)
	}
	// 只读快照深拷贝。
	for i := range snap {
		if snap[i].ID == metaAPI.ID {
			snap[i].Audit[0] = "mutated"
		}
	}
	got, ok := reg.Lookup(metaAPI.ID)
	if !ok || got.Audit[0] != AuditTokenNone || got.Method != http.MethodGet || got.Path != "/api/v1/test" {
		t.Fatalf("lookup after snapshot mutation = %+v ok=%v", got, ok)
	}
	if byOp, ok := reg.LookupOperation(metaAPI.OperationID); !ok || byOp.ID != metaAPI.ID {
		t.Fatalf("lookup operation = %+v ok=%v", byOp, ok)
	}
	if _, ok := reg.Lookup("missing"); ok {
		t.Fatal("lookup missing unexpectedly ok")
	}
	if m := validMeta(MetaSurfaceAPI); !m.InOpenAPI() {
		t.Fatal("api route must be in OpenAPI")
	}
}

func TestRegistryRoutingPathParamsMethods404And405(t *testing.T) {
	logger, _ := newTestLogger(t)
	reg := NewRegistry(RegistryOptions{Logger: logger, Services: GateServices{
		Authenticator: authFunc(func(ctx context.Context, r *http.Request, meta RouteMeta, mode AuthMethod) (Principal, error) {
			if mode == AuthMethodOpsToken {
				return Principal{Method: AuthMethodOpsToken, ActorType: "ops", ActorID: "ops"}, nil
			}
			return Principal{}, ErrUnauthenticated
		}),
	}})

	register := func(meta RouteMeta, fn http.HandlerFunc) {
		t.Helper()
		if err := reg.Register(meta, fn); err != nil {
			t.Fatal(err)
		}
	}
	param := validMeta(MetaSurfaceAPI)
	param.ID, param.OperationID, param.Path = "api.file.get", "getFile", "/api/v1/environments/{envId}/files/{name}"
	register(param, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(r.PathValue("envId") + "|" + r.PathValue("name")))
	})
	literal := validMeta(MetaSurfaceAPI)
	literal.ID, literal.OperationID, literal.Path = "api.environments.special", "getSpecialEnvironment", "/api/v1/environments/special"
	register(literal, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("literal"))
	})
	getSeg := validMeta(MetaSurfaceAPI)
	getSeg.ID, getSeg.OperationID, getSeg.Path = "api.multi.get", "getMulti", "/api/v1/multi"
	register(getSeg, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	postSeg := validMeta(MetaSurfaceAPI)
	postSeg.ID, postSeg.OperationID, postSeg.Path = "api.multi.create", "createMulti", "/api/v1/multi"
	postSeg.Method, postSeg.CSRF = http.MethodPost, MetaCSRFRequired
	register(postSeg, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusCreated) })

	page := validMeta(MetaSurfacePage)
	register(page, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<p>page</p>"))
	})
	// pprof 固定前缀 + enabled 谓词。
	enabled := true
	if err := reg.RegisterEnabled(probeMetaFromEndpoint(opsEndpointByID(t, "probe.pprof.index.get")), func(*http.Request) bool { return enabled }, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("pprof:" + r.URL.Path))
	})); err != nil {
		t.Fatal(err)
	}

	h := New(Options{Logger: logger, LogSampleRate: 0}).Wrap(reg)
	do := func(method, target string, headers map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, nil)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	rec := do(http.MethodGet, "http://example.test/api/v1/environments/env-1/files/a%20b", nil)
	if rec.Code != 200 || rec.Body.String() != "env-1|a b" {
		t.Fatalf("param route = %d %q", rec.Code, rec.Body.String())
	}
	rec = do(http.MethodGet, "http://example.test/api/v1/environments/special", nil)
	if rec.Code != 200 || rec.Body.String() != "literal" {
		t.Fatalf("literal route = %d %q", rec.Code, rec.Body.String())
	}
	// 尾斜杠 404 且不重定向。
	for _, target := range []string{
		"http://example.test/api/v1/environments/env-1/files/a/",
		"http://example.test/api/v1/multi/",
		"http://example.test/page/test/",
	} {
		rec = do(http.MethodGet, target, nil)
		if rec.Code != http.StatusNotFound || rec.Header().Get("Location") != "" {
			t.Fatalf("%s = %d Location=%q, want 404 no redirect", target, rec.Code, rec.Header().Get("Location"))
		}
	}
	// 未注册 API 路径 404 JSON 外壳。
	rec = do(http.MethodGet, "http://example.test/api/v1/missing", nil)
	if rec.Code != 404 || rec.Header().Get("Content-Type") != core.ContentTypeJSON || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("unknown API = %d headers=%v", rec.Code, rec.Header())
	}
	env := decodeEnvelope(t, rec)
	if env.Success || env.Code != core.CodeNotFound || env.Message != "Not found." || len(env.Data) != 0 || env.RequestID != rec.Header().Get(RequestIDHeader) {
		t.Fatalf("unknown API envelope = %+v", env)
	}
	// 未注册 HTML 页面 404 整页 HTML。
	rec = do(http.MethodGet, "http://example.test/missing-page", nil)
	if rec.Code != 404 || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") || !strings.Contains(rec.Body.String(), "Not found.") {
		t.Fatalf("unknown HTML = %d ct=%q body=%q", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
	}
	// 未注册探针路径 404 纯文本且与 http.NotFound 文案一致。
	rec = do(http.MethodGet, "http://example.test/debug/pprof", nil)
	if rec.Code != 404 || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain") || rec.Body.String() != "404 page not found\n" {
		t.Fatalf("unknown probe = %d ct=%q body=%q", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
	}

	// 405 API JSON + Allow 排序。
	rec = do(http.MethodPut, "http://example.test/api/v1/multi", nil)
	if rec.Code != 405 || rec.Header().Get("Allow") != "GET, HEAD, POST" {
		t.Fatalf("API 405 = %d Allow=%q", rec.Code, rec.Header().Get("Allow"))
	}
	env = decodeEnvelope(t, rec)
	if env.Code != core.CodeMethodNotAllowed || env.Success {
		t.Fatalf("API 405 envelope = %+v", env)
	}
	// 405 HTML + Allow + Vary。
	rec = do(http.MethodDelete, "http://example.test/page/test", nil)
	if rec.Code != 405 || rec.Header().Get("Allow") != "GET, HEAD" || rec.Header().Get("Vary") != core.HTMLVaryHeader {
		t.Fatalf("HTML 405 = %d Allow=%q Vary=%q", rec.Code, rec.Header().Get("Allow"), rec.Header().Get("Vary"))
	}
	if !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("HTML 405 ct = %q", rec.Header().Get("Content-Type"))
	}

	// pprof 单一固定前缀 RouteMeta 匹配索引与子路径；无尾斜杠不重定向。
	for _, target := range []string{"http://example.test/debug/pprof/", "http://example.test/debug/pprof/heap", "http://example.test/debug/pprof/cmdline"} {
		rec = do(http.MethodGet, target, nil)
		if rec.Code != 200 || !strings.HasPrefix(rec.Body.String(), "pprof:") {
			t.Fatalf("pprof %s = %d %q", target, rec.Code, rec.Body.String())
		}
	}
	rec = do(http.MethodGet, "http://example.test/debug/pprof", nil)
	if rec.Code != 404 || rec.Header().Get("Location") != "" {
		t.Fatalf("pprof no slash = %d Location=%q", rec.Code, rec.Header().Get("Location"))
	}
	rec = do(http.MethodPost, "http://example.test/debug/pprof/heap", nil)
	if rec.Code != 405 || rec.Header().Get("Allow") != "GET" {
		t.Fatalf("pprof POST = %d Allow=%q", rec.Code, rec.Header().Get("Allow"))
	}
	// 禁用谓词：任意方法均 404（与未注册一致）。
	enabled = false
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		for _, target := range []string{"http://example.test/debug/pprof/", "http://example.test/debug/pprof/heap"} {
			rec = do(method, target, nil)
			if rec.Code != 404 || rec.Header().Get("Location") != "" || rec.Header().Get("Allow") != "" {
				t.Fatalf("disabled pprof %s %s = %d Allow=%q", method, target, rec.Code, rec.Header().Get("Allow"))
			}
		}
	}
}

func opsEndpointByID(t *testing.T, id string) opsbaseline.Endpoint {
	t.Helper()
	for _, ep := range opsbaseline.OpsEndpoints {
		if ep.ID == id {
			return ep
		}
	}
	t.Fatalf("ops endpoint %q not found", id)
	return opsbaseline.Endpoint{}
}

func TestRegistryGateOrderAndAudit(t *testing.T) {
	order := &orderRecorder{}
	auth := &recordingAuth{fn: func(ctx context.Context, r *http.Request, meta RouteMeta, mode AuthMethod) (Principal, error) {
		order.add("auth:" + string(mode))
		return Principal{Method: mode, ActorType: "user", ActorID: "u1", PrincipalID: "s1"}, nil
	}}
	authForLogout := &recordingAuth{}
	_ = authForLogout
	mod := moduleGateFunc(func(ctx context.Context, module string) (bool, error) {
		order.add("module:" + module)
		return true, nil
	})
	limiter := &rateLimitRecorder{events: &order.events}
	csrf := &csrfFunc{fn: func(ctx context.Context, r *http.Request, p Principal) bool {
		order.add("csrf")
		return true
	}}
	az := authorizerFunc{fn: func(ctx context.Context, r *http.Request, meta RouteMeta, p Principal) error {
		order.add("authz")
		return nil
	}}
	audit := &auditRecorder{}
	meta := RouteMeta{
		ID: "api.test.update", OperationID: "updateTest", Method: http.MethodPatch,
		Path: "/api/v1/test", Surface: MetaSurfaceAPI, Auth: MetaAuthSessionOrAPIKey,
		Module: "modules.helm", Permission: "settings:update", Scope: MetaScopePlatform,
		CSRF: MetaCSRFRequired, Elevation: MetaElevationNone,
		Audit: []string{AuditTokenSuccess, AuditTokenDenial}, RateLimit: MetaRateLimitAPIDefault,
		Concurrency: MetaConcurrencyETagOptional, Idempotency: MetaIdempotencyNone,
	}
	logger, buf := newTestLogger(t)
	reg := NewRegistry(RegistryOptions{
		Logger: logger, PublicOrigin: "https://app.example.com",
		Services: GateServices{Authenticator: auth, ModuleGate: mod, RateLimiter: limiter, CSRFValidator: csrf, Authorizer: az, AuditSink: audit},
	})
	if err := reg.Register(meta, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		order.add("handler")
		if p, ok := PrincipalFromContext(r.Context()); !ok || p.Method != AuthMethodSession || p.ActorID != "u1" {
			t.Errorf("handler principal = %+v ok=%v", p, ok)
		}
		if m, ok := RouteMetaFromContext(r.Context()); !ok || m.ID != meta.ID {
			t.Errorf("handler route meta = %+v ok=%v", m, ok)
		}
		w.WriteHeader(http.StatusNoContent)
	})); err != nil {
		t.Fatal(err)
	}
	h := New(Options{Logger: logger, LogSampleRate: 1, PublicOrigin: "https://app.example.com"}).Wrap(reg)
	req := httptest.NewRequest(http.MethodPatch, "http://app.example.com/api/v1/test", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "session-secret"})
	req.Header.Set("Origin", "https://app.example.com")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	want := []string{"module:modules.helm", "limit_pre", "auth:session", "csrf", "limit_principal", "authz", "handler"}
	got := order.list()
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("gate order = %v, want %v", got, want)
	}
	if len(audit.events) != 0 {
		t.Fatalf("unexpected audit events on success: %+v", audit.events)
	}
	if !strings.Contains(buf.String(), `"route_id":"api.test.update"`) {
		t.Fatalf("access log missing registered route id: %s", buf.String())
	}
}

func TestRegistryModuleGateBeforeAuthAndAntiEnumeration(t *testing.T) {
	authCalled := 0
	limitCalled := 0
	audit := &auditRecorder{}
	meta := validMeta(MetaSurfaceAPI)
	meta.ID, meta.OperationID, meta.Path = "api.module.get", "getModule", "/api/v1/module"
	meta.Auth = MetaAuthSession
	meta.Module = "modules.kubernetes"
	meta.Audit = []string{AuditTokenDenial}

	logger, _ := newTestLogger(t)
	reg := NewRegistry(RegistryOptions{
		Logger: logger,
		Services: GateServices{
			Authenticator: authFunc(func(context.Context, *http.Request, RouteMeta, AuthMethod) (Principal, error) {
				authCalled++
				return Principal{Method: AuthMethodSession, ActorID: "u1"}, nil
			}),
			ModuleGate: moduleGateFunc(func(ctx context.Context, module string) (bool, error) {
				if module != "modules.kubernetes" {
					t.Errorf("unexpected module %q", module)
				}
				return false, nil
			}),
			RateLimiter: &rateLimitRecorder{pre: func(context.Context, *http.Request, RouteMeta, ClientInfo) RateLimitResult {
				limitCalled++
				return RateLimitResult{Allowed: true}
			}},
			AuditSink: audit,
		},
	})
	if err := reg.Register(meta, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("handler must not run when module is closed")
	})); err != nil {
		t.Fatal(err)
	}
	h := New(Options{Logger: logger, LogSampleRate: 0}).Wrap(reg)
	req := httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/module", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "x"})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("closed module status = %d body=%s", rec.Code, rec.Body.String())
	}
	if authCalled != 0 || limitCalled != 0 {
		t.Fatalf("module gate order wrong: auth=%d limit=%d", authCalled, limitCalled)
	}
	if len(audit.events) != 0 {
		t.Fatalf("module 404 should not audit: %+v", audit.events)
	}
	envClosed := decodeEnvelope(t, rec)
	// 与未注册路由响应体一致（除 request_id/timestamp）。
	req2 := httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/not-registered", nil)
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	envUnknown := decodeEnvelope(t, rec2)
	if rec2.Code != 404 || envClosed.Success != envUnknown.Success || envClosed.Code != envUnknown.Code ||
		envClosed.Message != envUnknown.Message || string(envClosed.Data) != string(envUnknown.Data) {
		t.Fatalf("module closed response differs from unknown route: closed=%+v unknown=%+v", envClosed, envUnknown)
	}

	// 模块读取错误按关闭 fail-closed；未注入 ModuleGate 同样 fail-closed 404。
	for _, gm := range []func(context.Context, string) (bool, error){
		func(context.Context, string) (bool, error) { return true, errors.New("settings unreadable") },
		nil,
	} {
		r2 := NewRegistry(RegistryOptions{Logger: logger})
		if gm != nil {
			r2 = NewRegistry(RegistryOptions{Logger: logger, Services: GateServices{ModuleGate: moduleGateFunc(gm)}})
		}
		if err := r2.Register(meta, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Fatal("handler called") })); err != nil {
			t.Fatal(err)
		}
		hh := New(Options{Logger: logger, LogSampleRate: 0}).Wrap(r2)
		req := httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/module", nil)
		rec := httptest.NewRecorder()
		hh.ServeHTTP(rec, req)
		if rec.Code != 404 {
			t.Fatalf("module error/nil gate status = %d", rec.Code)
		}
	}
}

type authFunc func(ctx context.Context, r *http.Request, meta RouteMeta, mode AuthMethod) (Principal, error)

func (f authFunc) Authenticate(ctx context.Context, r *http.Request, meta RouteMeta, mode AuthMethod) (Principal, error) {
	return f(ctx, r, meta, mode)
}

func TestRegistryRateLimitPhases(t *testing.T) {
	logger, buf := newTestLogger(t)
	// 阶段一拒绝：认证与后续均不执行。
	authCalls := 0
	limiter := &rateLimitRecorder{
		pre: func(context.Context, *http.Request, RouteMeta, ClientInfo) RateLimitResult {
			return RateLimitResult{Allowed: false, RetryAfter: 7}
		},
	}
	audit := &auditRecorder{}
	meta := validMeta(MetaSurfaceAPI)
	meta.ID, meta.OperationID, meta.Path = "api.limit.get", "getLimit", "/api/v1/limit"
	meta.Auth = MetaAuthSession
	meta.Audit = []string{AuditTokenDenial}
	reg := NewRegistry(RegistryOptions{Logger: logger, Services: GateServices{
		Authenticator: authFunc(func(context.Context, *http.Request, RouteMeta, AuthMethod) (Principal, error) {
			authCalls++
			return Principal{Method: AuthMethodSession, ActorID: "u1"}, nil
		}),
		RateLimiter: limiter,
		AuditSink:   audit,
	}})
	if err := reg.Register(meta, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Fatal("handler called") })); err != nil {
		t.Fatal(err)
	}
	h := New(Options{Logger: logger, LogSampleRate: 0}).Wrap(reg)
	req := httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/limit", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "x"})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "7" {
		t.Fatalf("phase1 429 = %d Retry-After=%q", rec.Code, rec.Header().Get("Retry-After"))
	}
	env := decodeEnvelope(t, rec)
	if env.Code != core.CodeRateLimitExceeded || env.Success {
		t.Fatalf("phase1 envelope = %+v", env)
	}
	if authCalls != 0 || len(audit.events) != 0 {
		t.Fatalf("phase1 reject must not authenticate/audit: auth=%d audit=%+v", authCalls, audit.events)
	}

	// 限流器内部错误 fail-open 并记录 warning。
	authCalls = 0
	handlerCalled := false
	regErr := NewRegistry(RegistryOptions{Logger: logger, Services: GateServices{
		Authenticator: authFunc(func(context.Context, *http.Request, RouteMeta, AuthMethod) (Principal, error) {
			authCalls++
			return Principal{Method: AuthMethodSession, ActorID: "u1"}, nil
		}),
		RateLimiter: &rateLimitRecorder{pre: func(context.Context, *http.Request, RouteMeta, ClientInfo) RateLimitResult {
			return RateLimitResult{Err: errors.New("limiter down")}
		}},
	}})
	if err := regErr.Register(meta, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handlerCalled = true
		w.WriteHeader(http.StatusOK)
	})); err != nil {
		t.Fatal(err)
	}
	hErr := New(Options{Logger: logger, LogSampleRate: 0}).Wrap(regErr)
	req = httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/limit", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "x"})
	rec = httptest.NewRecorder()
	hErr.ServeHTTP(rec, req)
	if rec.Code != 200 || !handlerCalled || authCalls != 1 {
		t.Fatalf("limiter error must fail open: status=%d handler=%v auth=%d", rec.Code, handlerCalled, authCalls)
	}
	if !strings.Contains(buf.String(), `"event":"http.rate_limit_error"`) || !strings.Contains(buf.String(), `"error_class":"limiter_unavailable"`) {
		t.Fatalf("missing limiter error warning: %s", buf.String())
	}

	// 阶段二拒绝（认证后、授权前）且不写审计；Retry-After 最小 1。
	azCalled := false
	principalLimiter := &rateLimitRecorder{principal: func(context.Context, *http.Request, RouteMeta, Principal) RateLimitResult {
		return RateLimitResult{Allowed: false, RetryAfter: 0}
	}}
	meta2 := validMeta(MetaSurfaceAPI)
	meta2.ID, meta2.OperationID, meta2.Path = "api.limit2.get", "getLimit2", "/api/v1/limit2"
	meta2.Auth = MetaAuthAPIKey
	meta2.Permission = "settings:read"
	meta2.Scope = MetaScopePlatform
	meta2.Audit = []string{AuditTokenDenial}
	audit2 := &auditRecorder{}
	reg2 := NewRegistry(RegistryOptions{Logger: logger, Services: GateServices{
		Authenticator: authFunc(func(context.Context, *http.Request, RouteMeta, AuthMethod) (Principal, error) {
			return Principal{Method: AuthMethodAPIKey, ActorType: "api_key", ActorID: "k1"}, nil
		}),
		RateLimiter: principalLimiter,
		Authorizer: authorizerFunc{fn: func(context.Context, *http.Request, RouteMeta, Principal) error {
			azCalled = true
			return nil
		}},
		AuditSink: audit2,
	}})
	if err := reg2.Register(meta2, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Fatal("handler called") })); err != nil {
		t.Fatal(err)
	}
	h2 := New(Options{Logger: logger, LogSampleRate: 0}).Wrap(reg2)
	req = httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/limit2", nil)
	req.Header.Set("Authorization", "Bearer cnx_test")
	rec = httptest.NewRecorder()
	h2.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "1" {
		t.Fatalf("phase2 429 = %d Retry-After=%q", rec.Code, rec.Header().Get("Retry-After"))
	}
	if principalLimiter.preCalls != 1 || principalLimiter.principalCalls != 1 || azCalled || len(audit2.events) != 0 {
		t.Fatalf("phase2 ordering/audit wrong: pre=%d principal=%d az=%v audit=%+v",
			principalLimiter.preCalls, principalLimiter.principalCalls, azCalled, audit2.events)
	}

	// 认证档只走阶段一，不叠加阶段二。
	authTierLimiter := &rateLimitRecorder{}
	logoutMeta := validMeta(MetaSurfaceAPI)
	logoutMeta.ID, logoutMeta.OperationID = "api.auth.login", "login"
	logoutMeta.Method, logoutMeta.Path = http.MethodPost, "/api/v1/auth/login"
	logoutMeta.Auth, logoutMeta.Scope, logoutMeta.CSRF = MetaAuthPublic, MetaScopeSelf, MetaCSRFRequired
	logoutMeta.Audit, logoutMeta.RateLimit = []string{AuditTokenAuth}, MetaRateLimitAuth
	loginHandlerCalled := false
	reg3 := NewRegistry(RegistryOptions{
		Logger:       logger,
		PublicOrigin: "https://app.example.com",
		Services: GateServices{
			RateLimiter:   authTierLimiter,
			CSRFValidator: &csrfFunc{fn: func(context.Context, *http.Request, Principal) bool { return true }},
		},
	})
	if err := reg3.Register(logoutMeta, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		loginHandlerCalled = true
		w.WriteHeader(http.StatusOK)
	})); err != nil {
		t.Fatal(err)
	}
	h3 := New(Options{Logger: logger, LogSampleRate: 0, PublicOrigin: "https://app.example.com"}).Wrap(reg3)
	req = httptest.NewRequest(http.MethodPost, "http://app.example.com/api/v1/auth/login", nil)
	req.Header.Set("Origin", "https://app.example.com")
	rec = httptest.NewRecorder()
	h3.ServeHTTP(rec, req)
	if rec.Code != 200 || !loginHandlerCalled {
		t.Fatalf("auth tier route failed: %d %s", rec.Code, rec.Body.String())
	}
	if authTierLimiter.preCalls != 1 || authTierLimiter.principalCalls != 0 {
		t.Fatalf("auth tier limiter counts pre=%d principal=%d", authTierLimiter.preCalls, authTierLimiter.principalCalls)
	}
}

func TestRegistryAuthenticationSurfacesAndMixedCredentials(t *testing.T) {
	logger, _ := newTestLogger(t)
	// 默认无认证器 fail-closed。
	sessionMeta := validMeta(MetaSurfaceAPI)
	sessionMeta.ID, sessionMeta.OperationID, sessionMeta.Path = "api.session.get", "getSession", "/api/v1/session"
	sessionMeta.Auth = MetaAuthSession
	apiKeyMeta := validMeta(MetaSurfaceAPI)
	apiKeyMeta.ID, apiKeyMeta.OperationID, apiKeyMeta.Path = "api.apikey.get", "getAPIKey", "/api/v1/apikey"
	apiKeyMeta.Auth = MetaAuthAPIKey
	orMeta := validMeta(MetaSurfaceAPI)
	orMeta.ID, orMeta.OperationID, orMeta.Path = "api.either.get", "getEither", "/api/v1/either"
	orMeta.Auth = MetaAuthSessionOrAPIKey
	machineMeta := validMeta(MetaSurfaceMachine)
	internalMeta := validMeta(MetaSurfaceInternal)

	reg := NewRegistry(RegistryOptions{Logger: logger})
	for _, meta := range []RouteMeta{sessionMeta, apiKeyMeta, orMeta, machineMeta, internalMeta} {
		if err := reg.Register(meta, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })); err != nil {
			t.Fatal(err)
		}
	}
	// ops token 探针元数据。
	if err := reg.Register(probeMetaFromEndpoint(opsEndpointByID(t, "probe.metrics.get")), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Fatal("ops handler called") })); err != nil {
		t.Fatal(err)
	}

	h := New(Options{Logger: logger, LogSampleRate: 0}).Wrap(reg)
	do := func(method, target string, headers map[string]string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, nil)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	rec := do(http.MethodGet, "http://example.test/api/v1/session", nil)
	if rec.Code != 401 || rec.Header().Get("WWW-Authenticate") != "" {
		t.Fatalf("session 401 = %d challenge=%q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}
	if env := decodeEnvelope(t, rec); env.Code != core.CodeUnauthenticated || env.Success || len(env.Data) != 0 {
		t.Fatalf("session 401 envelope = %+v", env)
	}
	rec = do(http.MethodGet, "http://example.test/api/v1/apikey", nil)
	if rec.Code != 401 || rec.Header().Get("WWW-Authenticate") != core.BearerChallenge {
		t.Fatalf("api_key 401 = %d challenge=%q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}
	rec = do(http.MethodGet, "http://example.test/api/v1/either", nil)
	if rec.Code != 401 || rec.Header().Get("WWW-Authenticate") != core.BearerChallenge {
		t.Fatalf("either 401 = %d challenge=%q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}
	rec = do(http.MethodGet, "http://example.test/api/v1/agent/test", nil)
	if rec.Code != 401 || rec.Header().Get("WWW-Authenticate") != core.BearerChallenge {
		t.Fatalf("machine 401 = %d challenge=%q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}
	rec = do(http.MethodGet, "http://example.test/internal/test", nil)
	if rec.Code != 401 || rec.Header().Get("WWW-Authenticate") != "" {
		t.Fatalf("internal 401 = %d challenge=%q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}
	// ops_token 探针纯文本 401 + 挑战头，不套 JSON 外壳。
	rec = do(http.MethodGet, "http://example.test/metrics", nil)
	if rec.Code != 401 || rec.Header().Get("WWW-Authenticate") != core.BearerChallenge ||
		!strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain") ||
		strings.Contains(rec.Body.String(), `"code"`) || strings.Contains(rec.Body.String(), "{") {
		t.Fatalf("ops probe 401 = %d ct=%q challenge=%q body=%q", rec.Code, rec.Header().Get("Content-Type"), rec.Header().Get("WWW-Authenticate"), rec.Body.String())
	}
	if rec.Header().Get(RequestIDHeader) == "" || rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("ops 401 missing headers: %v", rec.Header())
	}

	// 使用可注入认证器验证 session/api_key/session_or_api_key 与混合凭据。
	auth := &recordingAuth{fn: func(ctx context.Context, r *http.Request, meta RouteMeta, mode AuthMethod) (Principal, error) {
		switch mode {
		case AuthMethodSession:
			return Principal{Method: AuthMethodSession, ActorType: "user", ActorID: "u1", PrincipalID: "s1"}, nil
		case AuthMethodAPIKey:
			return Principal{Method: AuthMethodAPIKey, ActorType: "api_key", ActorID: "k1", PrincipalID: "k1"}, nil
		default:
			return Principal{}, ErrUnauthenticated
		}
	}}
	reg2 := NewRegistry(RegistryOptions{Logger: logger, Services: GateServices{Authenticator: auth}})
	for _, meta := range []RouteMeta{sessionMeta, apiKeyMeta, orMeta} {
		if err := reg2.Register(meta, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p, _ := PrincipalFromContext(r.Context())
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(string(p.Method) + ":" + p.ActorID))
		})); err != nil {
			t.Fatal(err)
		}
	}
	h2 := New(Options{Logger: logger, LogSampleRate: 0}).Wrap(reg2)
	do2 := func(target string, headers map[string]string, cookie bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		if cookie {
			req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "session-secret"})
		}
		rec := httptest.NewRecorder()
		h2.ServeHTTP(rec, req)
		return rec
	}
	session := &http.Cookie{Name: sessionCookieName, Value: "x"}
	_ = session
	rec = do2("http://example.test/api/v1/either", map[string]string{"Authorization": "Bearer cnx_x"}, true)
	if rec.Code != 401 {
		t.Fatalf("mixed credentials = %d, want 401", rec.Code)
	}
	if len(auth.calls) != 0 {
		t.Fatalf("mixed credentials must not call authenticator: %v", auth.calls)
	}
	rec = do2("http://example.test/api/v1/either", nil, true)
	if rec.Code != 200 || rec.Body.String() != "session:u1" {
		t.Fatalf("session cookie branch = %d %q", rec.Code, rec.Body.String())
	}
	rec = do2("http://example.test/api/v1/either", map[string]string{"Authorization": "Bearer cnx_x"}, false)
	if rec.Code != 200 || rec.Body.String() != "api_key:k1" {
		t.Fatalf("api key bearer branch = %d %q", rec.Code, rec.Body.String())
	}
	rec = do2("http://example.test/api/v1/either", map[string]string{"Authorization": "Bearer cnx_x"}, true)
	if rec.Code != 401 {
		t.Fatalf("mixed credentials after auth calls = %d", rec.Code)
	}
	// 认证器返回错误模式按未认证 fail-closed。
	wrongMode := NewRegistry(RegistryOptions{Logger: logger, Services: GateServices{
		Authenticator: authFunc(func(context.Context, *http.Request, RouteMeta, AuthMethod) (Principal, error) {
			return Principal{Method: AuthMethodAPIKey, ActorID: "k1"}, nil // 声称 api_key 但期望 session
		}),
	}})
	if err := wrongMode.Register(sessionMeta, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Fatal("handler called") })); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	New(Options{Logger: logger, LogSampleRate: 0}).Wrap(wrongMode).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/session", nil))
	if rec.Code != 401 {
		t.Fatalf("wrong mode auth = %d, want 401", rec.Code)
	}
}

func TestRegistryHTMLAuthResponses(t *testing.T) {
	logger, _ := newTestLogger(t)
	page := validMeta(MetaSurfacePage)
	page.ID, page.Path, page.Auth = "page.admin", "/admin", MetaAuthSession
	fragment := validMeta(MetaSurfaceFragment)
	fragment.ID, fragment.Path, fragment.Auth = "fragment.admin", "/partials/admin", MetaAuthSession
	reg := NewRegistry(RegistryOptions{Logger: logger})
	for _, meta := range []RouteMeta{page, fragment} {
		if err := reg.Register(meta, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte("ok"))
		})); err != nil {
			t.Fatal(err)
		}
	}
	h := New(Options{Logger: logger, LogSampleRate: 0}).Wrap(reg)

	// 非 htmx 整页 GET -> 303 同源登录跳转。
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.test/admin?x=1", nil))
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login?return_to=%2Fadmin%3Fx%3D1" {
		t.Fatalf("page GET unauth = %d Location=%q", rec.Code, rec.Header().Get("Location"))
	}
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("WWW-Authenticate") != "" || rec.Header().Get("HX-Redirect") != "" {
		t.Fatalf("page GET unauth headers = %v", rec.Header())
	}

	// 片段路由非 htmx GET 不走整页 303，返回 401 HTML 全页错误（无 HX-Redirect）。
	reqFragDirect := httptest.NewRequest(http.MethodGet, "http://example.test/partials/admin", nil)
	recFragDirect := httptest.NewRecorder()
	h.ServeHTTP(recFragDirect, reqFragDirect)
	if recFragDirect.Code != http.StatusUnauthorized || recFragDirect.Header().Get("Location") != "" ||
		recFragDirect.Header().Get("HX-Redirect") != "" || recFragDirect.Header().Get("Vary") != core.HTMLVaryHeader {
		t.Fatalf("direct fragment GET = %d Location=%q HX-Redirect=%q Vary=%q",
			recFragDirect.Code, recFragDirect.Header().Get("Location"), recFragDirect.Header().Get("HX-Redirect"), recFragDirect.Header().Get("Vary"))
	}
	if !strings.HasPrefix(recFragDirect.Body.String(), "<!DOCTYPE html>") ||
		!strings.Contains(recFragDirect.Body.String(), "Authentication required.") {
		t.Fatalf("direct fragment GET body = %q", recFragDirect.Body.String())
	}

	// htmx 片段 -> 401 片段 + HX-Redirect + Vary，无 Bearer 挑战。
	req := httptest.NewRequest(http.MethodGet, "http://example.test/partials/admin", nil)
	req.Header.Set("HX-Request", "true")
	req.Header.Set("HX-Request-Type", "partial")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 401 || rec.Header().Get("HX-Redirect") != "/login?return_to=%2Fpartials%2Fadmin" ||
		rec.Header().Get("Vary") != core.HTMLVaryHeader || rec.Header().Get("WWW-Authenticate") != "" {
		t.Fatalf("htmx 401 = %d HX-Redirect=%q Vary=%q challenge=%q", rec.Code, rec.Header().Get("HX-Redirect"), rec.Header().Get("Vary"), rec.Header().Get("WWW-Authenticate"))
	}
	if !strings.HasPrefix(rec.Body.String(), `<div role="alert"`) || strings.Contains(rec.Body.String(), "<!DOCTYPE") {
		t.Fatalf("htmx 401 body = %q", rec.Body.String())
	}
	// HX-Request-Type full/缺失按整页返回（不是片段）。
	req = httptest.NewRequest(http.MethodGet, "http://example.test/admin", nil)
	req.Header.Set("HX-Request", "true")
	req.Header.Set("HX-Request-Type", "full")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 401 || !strings.HasPrefix(rec.Body.String(), "<!DOCTYPE html>") {
		t.Fatalf("htmx full 401 = %d body=%q", rec.Code, rec.Body.String())
	}
}

func TestRegistryCSRFOriginAndLogoutException(t *testing.T) {
	logger, _ := newTestLogger(t)
	meta := RouteMeta{
		ID: "api.test.update", OperationID: "updateTest", Method: http.MethodPost,
		Path: "/api/v1/csrf", Surface: MetaSurfaceAPI, Auth: MetaAuthSession,
		Permission: "", Scope: MetaScopeNone, CSRF: MetaCSRFRequired, Elevation: MetaElevationNone,
		Audit: []string{AuditTokenDenial}, RateLimit: MetaRateLimitAPIDefault,
		Concurrency: MetaConcurrencyNone, Idempotency: MetaIdempotencyNone,
	}
	auth := &recordingAuth{fn: func(ctx context.Context, r *http.Request, meta RouteMeta, mode AuthMethod) (Principal, error) {
		if r.Header.Get("X-Test-Valid-Session") == "1" || r.Header.Get("Authorization") == "Bearer cnx_test" {
			return Principal{Method: mode, ActorType: "user", ActorID: "u1", PrincipalID: "s1"}, nil
		}
		if mode == AuthMethodAPIKey {
			return Principal{Method: AuthMethodAPIKey, ActorType: "api_key", ActorID: "k1", PrincipalID: "k1"}, nil
		}
		return Principal{Method: AuthMethodSession, ActorType: "user", ActorID: "u1", PrincipalID: "s1"}, nil
	}}
	csrfCalls := 0
	csrf := &csrfFunc{fn: func(ctx context.Context, r *http.Request, p Principal) bool { return true }, onCall: func() { csrfCalls++ }}
	audit := &auditRecorder{}
	reg := NewRegistry(RegistryOptions{Logger: logger, PublicOrigin: "https://app.example.com", Services: GateServices{
		Authenticator: auth, CSRFValidator: csrf, AuditSink: audit,
	}})
	handlerCalled := false
	if err := reg.Register(meta, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handlerCalled = true
		w.WriteHeader(http.StatusOK)
	})); err != nil {
		t.Fatal(err)
	}
	h := New(Options{Logger: logger, LogSampleRate: 0, PublicOrigin: "https://app.example.com"}).Wrap(reg)
	do := func(headers map[string]string, csrfOff bool) *httptest.ResponseRecorder {
		if csrfOff {
			csrf.fn = func(context.Context, *http.Request, Principal) bool { return false }
		} else {
			csrf.fn = func(context.Context, *http.Request, Principal) bool { return true }
		}
		req := httptest.NewRequest(http.MethodPost, "http://app.example.com/api/v1/csrf", nil)
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "sess"})
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	// 缺少 Origin/Referer 且 CSRF 校验失败 -> 403 CSRF_FAILED。
	handlerCalled = false
	rec := do(nil, true)
	if rec.Code != 403 || handlerCalled {
		t.Fatalf("csrf missing/invalid = %d handler=%v", rec.Code, handlerCalled)
	}
	if env := decodeEnvelope(t, rec); env.Code != core.CodeCSRFailed || env.Success || len(env.Data) != 0 {
		t.Fatalf("csrf envelope = %+v", env)
	}
	if len(audit.events) != 1 || audit.events[0].Outcome != "csrf_failed" {
		t.Fatalf("csrf denial audit = %+v", audit.events)
	}
	// 跨源 Origin 即使 CSRF 校验器会通过也拒绝。
	handlerCalled = false
	csrfCalls = 0
	rec = do(map[string]string{"Origin": "https://evil.example"}, false)
	if rec.Code != 403 || handlerCalled {
		t.Fatalf("cross origin = %d handler=%v", rec.Code, handlerCalled)
	}
	if env := decodeEnvelope(t, rec); env.Code != core.CodeCSRFailed {
		t.Fatalf("cross origin code = %+v", env)
	}
	if csrfCalls != 0 {
		t.Fatalf("cross origin must reject before CSRF token validation, calls=%d", csrfCalls)
	}
	// 同源 Origin + CSRF 通过 -> handler。
	handlerCalled = false
	rec = do(map[string]string{"Origin": "https://app.example.com"}, false)
	if rec.Code != 200 || !handlerCalled {
		t.Fatalf("valid origin+csrf = %d handler=%v body=%s", rec.Code, handlerCalled, rec.Body.String())
	}
	// Fetch Metadata cross-site 拒绝。
	handlerCalled = false
	rec = do(map[string]string{"Sec-Fetch-Site": "cross-site"}, false)
	if rec.Code != 403 {
		t.Fatalf("sec-fetch-site cross-site = %d body=%s", rec.Code, rec.Body.String())
	}
	// 缺省未注入 CSRF 校验器时 fail-closed 403。
	regNoCSRF := NewRegistry(RegistryOptions{Logger: logger, PublicOrigin: "https://app.example.com", Services: GateServices{Authenticator: auth}})
	if err := regNoCSRF.Register(meta, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Fatal("handler called") })); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "http://app.example.com/api/v1/csrf", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "sess"})
	req.Header.Set("Origin", "https://app.example.com")
	New(Options{Logger: logger, LogSampleRate: 0, PublicOrigin: "https://app.example.com"}).Wrap(regNoCSRF).ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Fatalf("nil csrf validator = %d, want 403", rec.Code)
	}

	// API Key 生效认证跳过 CSRF/Origin（即使 Origin 跨源且未注册校验器）。
	eitherMeta := meta
	eitherMeta.ID = "api.either.update"
	eitherMeta.Auth = MetaAuthSessionOrAPIKey
	regKey := NewRegistry(RegistryOptions{Logger: logger, PublicOrigin: "https://app.example.com", Services: GateServices{Authenticator: auth}})
	if err := regKey.Register(eitherMeta, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })); err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest(http.MethodPost, "http://app.example.com/api/v1/csrf", nil)
	req.Header.Set("Authorization", "Bearer cnx_test")
	req.Header.Set("Origin", "https://evil.example")
	rec = httptest.NewRecorder()
	New(Options{Logger: logger, LogSampleRate: 0, PublicOrigin: "https://app.example.com"}).Wrap(regKey).ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("api key write skip csrf = %d body=%s", rec.Code, rec.Body.String())
	}

	// 登出无有效会话例外：匿名通过；有效会话仍要求 CSRF。
	logoutMeta := RouteMeta{
		ID: "api.auth.logout", OperationID: "logout", Method: http.MethodPost,
		Path: "/api/v1/auth/logout", Surface: MetaSurfaceAPI, Auth: MetaAuthPublic,
		Scope: MetaScopeSelf, CSRF: MetaCSRFRequired, Elevation: MetaElevationNone,
		Audit: []string{AuditTokenAuth}, RateLimit: MetaRateLimitAuth,
		Concurrency: MetaConcurrencyNone, Idempotency: MetaIdempotencyNone,
	}
	logoutAuth := &recordingAuth{}
	logoutReg := NewRegistry(RegistryOptions{Logger: logger, Services: GateServices{Authenticator: logoutAuth}})
	if err := logoutReg.Register(logoutMeta, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p, ok := PrincipalFromContext(r.Context()); ok && p.Authenticated() {
			t.Errorf("anonymous logout has principal: %+v", p)
		}
		w.WriteHeader(http.StatusNoContent)
	})); err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest(http.MethodPost, "http://example.test/api/v1/auth/logout", nil)
	rec = httptest.NewRecorder()
	New(Options{Logger: logger, LogSampleRate: 0}).Wrap(logoutReg).ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("anonymous logout = %d body=%s", rec.Code, rec.Body.String())
	}
	// 有效会话：auth public 解析到会话，但 CSRF 校验器缺失 -> 403 且不吊销。
	logoutAuth.fn = func(ctx context.Context, r *http.Request, meta RouteMeta, mode AuthMethod) (Principal, error) {
		return Principal{Method: AuthMethodSession, ActorType: "user", ActorID: "u1", PrincipalID: "s1"}, nil
	}
	logoutHandlerCalled := false
	logoutReg2 := NewRegistry(RegistryOptions{Logger: logger, Services: GateServices{Authenticator: logoutAuth}})
	if err := logoutReg2.Register(logoutMeta, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		logoutHandlerCalled = true
		w.WriteHeader(http.StatusNoContent)
	})); err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest(http.MethodPost, "http://example.test/api/v1/auth/logout", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "valid"})
	rec = httptest.NewRecorder()
	New(Options{Logger: logger, LogSampleRate: 0}).Wrap(logoutReg2).ServeHTTP(rec, req)
	if rec.Code != 403 || logoutHandlerCalled {
		t.Fatalf("valid-session logout without csrf = %d handler=%v", rec.Code, logoutHandlerCalled)
	}
}

func TestRegistryAuthorizationDenialAndAntiEnumeration(t *testing.T) {
	logger, _ := newTestLogger(t)
	auth := &recordingAuth{fn: func(ctx context.Context, r *http.Request, meta RouteMeta, mode AuthMethod) (Principal, error) {
		return Principal{Method: mode, ActorType: map[AuthMethod]string{AuthMethodSession: "user", AuthMethodAPIKey: "api_key"}[mode], ActorID: "id1", PrincipalID: "id1"}, nil
	}}
	audit := &auditRecorder{}
	meta := validMeta(MetaSurfaceAPI)
	meta.ID, meta.OperationID, meta.Path = "api.deny.get", "getDeny", "/api/v1/deny"
	meta.Auth, meta.Permission, meta.Scope = MetaAuthAPIKey, "settings:update", MetaScopePlatform
	meta.Audit = []string{AuditTokenDenial}
	// 未注入授权器：带权限路由 fail-closed 403 且记录 denial 审计。
	reg := NewRegistry(RegistryOptions{Logger: logger, Services: GateServices{Authenticator: auth, AuditSink: audit}})
	if err := reg.Register(meta, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Fatal("handler called") })); err != nil {
		t.Fatal(err)
	}
	h := New(Options{Logger: logger, LogSampleRate: 0}).Wrap(reg)
	req := httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/deny", nil)
	req.Header.Set("Authorization", "Bearer cnx_x")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Fatalf("nil authorizer = %d", rec.Code)
	}
	env := decodeEnvelope(t, rec)
	if env.Code != core.CodeForbidden || env.Success || len(env.Data) != 0 {
		t.Fatalf("forbidden envelope = %+v", env)
	}
	if len(audit.events) != 1 || audit.events[0].Outcome != "denied" || audit.events[0].RouteID != meta.ID ||
		audit.events[0].Principal.Method != AuthMethodAPIKey {
		t.Fatalf("denial audit = %+v", audit.events)
	}

	// 授权器返回防枚举 404（与未知路由同体）且不泄露内部错误。
	audit.events = nil
	reg2 := NewRegistry(RegistryOptions{Logger: logger, Services: GateServices{
		Authenticator: auth,
		Authorizer: authorizerFunc{fn: func(context.Context, *http.Request, RouteMeta, Principal) error {
			return core.New(core.CodeNotFound)
		}},
		AuditSink: audit,
	}})
	if err := reg2.Register(meta, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Fatal("handler called") })); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	New(Options{Logger: logger, LogSampleRate: 0}).Wrap(reg2).ServeHTTP(rec, req.Clone(req.Context()))
	if rec.Code != 404 {
		t.Fatalf("hidden resource = %d", rec.Code)
	}
	envHidden := decodeEnvelope(t, rec)
	if envHidden.Code != core.CodeNotFound || envHidden.Message != "Not found." || len(envHidden.Data) != 0 {
		t.Fatalf("hidden 404 envelope = %+v", envHidden)
	}
	recUnknown := httptest.NewRecorder()
	New(Options{Logger: logger, LogSampleRate: 0}).Wrap(reg2).ServeHTTP(recUnknown, httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/unknown", nil))
	envUnknown := decodeEnvelope(t, recUnknown)
	if envUnknown.Code != envHidden.Code || envUnknown.Message != envHidden.Message || string(envUnknown.Data) != string(envHidden.Data) {
		t.Fatalf("hidden resource differs from unknown: hidden=%+v unknown=%+v", envHidden, envUnknown)
	}
	if len(audit.events) != 1 || audit.events[0].Reason != "object_denied" {
		t.Fatalf("hidden denial audit = %+v", audit.events)
	}
	// 授权器返回任意内部错误 -> 403 FORBIDDEN，不泄露原因。
	reg3 := NewRegistry(RegistryOptions{Logger: logger, Services: GateServices{
		Authenticator: auth,
		Authorizer: authorizerFunc{fn: func(context.Context, *http.Request, RouteMeta, Principal) error {
			return errors.New("sql secret host=/var/lib/db")
		}},
	}})
	if err := reg3.Register(meta, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Fatal("handler called") })); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	New(Options{Logger: logger, LogSampleRate: 0}).Wrap(reg3).ServeHTTP(rec, req.Clone(req.Context()))
	if rec.Code != 403 {
		t.Fatalf("authorizer error = %d", rec.Code)
	}
	assertNoEnvelopeLeak(t, rec.Body.String(), "sql secret", "/var/lib/db")
}

func TestRegistryElevationPlatformAdminAuthorizationAndHeaders(t *testing.T) {
	logger, _ := newTestLogger(t)
	elevAuth := authFunc(func(ctx context.Context, r *http.Request, meta RouteMeta, mode AuthMethod) (Principal, error) {
		if mode == AuthMethodAPIKey {
			return Principal{Method: AuthMethodAPIKey, ActorType: "api_key", ActorID: "k1", PrincipalID: "k1"}, nil
		}
		actor := r.Header.Get("X-Test-Actor")
		if actor == "" {
			actor = "user"
		}
		return Principal{Method: AuthMethodSession, ActorType: "user", ActorID: actor, PrincipalID: actor}, nil
	})
	validCSRF := &csrfFunc{fn: func(context.Context, *http.Request, Principal) bool { return true }}
	elevMeta := RouteMeta{
		ID: "api.elev.put", OperationID: "putElevation", Method: http.MethodPut,
		Path: "/api/v1/elevation", Surface: MetaSurfaceAPI, Auth: MetaAuthSessionOrAPIKey,
		Permission: "", Scope: MetaScopeNone, CSRF: MetaCSRFRequired, Elevation: MetaElevationRequired,
		Audit: []string{AuditTokenDenial}, RateLimit: MetaRateLimitAPIDefault,
		Concurrency: MetaConcurrencyNone, Idempotency: MetaIdempotencyNone,
	}
	var authzActors []string
	elevAuthorizer := authorizerFunc{fn: func(ctx context.Context, r *http.Request, meta RouteMeta, p Principal) error {
		authzActors = append(authzActors, p.ActorID)
		// 模拟 #57/#58 授权引擎：elevation=required 路由必须验证 platform_admin 资格。
		if meta.Elevation == MetaElevationRequired && p.Method == AuthMethodSession && p.ActorID != "admin" {
			return core.New(core.CodeForbidden)
		}
		return nil
	}}
	elevAudit := &auditRecorder{}
	elevReg := NewRegistry(RegistryOptions{Logger: logger, PublicOrigin: "https://app.example.com", Services: GateServices{
		Authenticator: elevAuth, CSRFValidator: validCSRF, Authorizer: elevAuthorizer, AuditSink: elevAudit,
	}})
	handlerCalled := false
	if err := elevReg.Register(elevMeta, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handlerCalled = true
		elev, ok := ElevationFromContext(r.Context())
		if !ok {
			t.Error("missing elevation context")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(elev.Reason + "|" + itoa(elev.Seconds)))
	})); err != nil {
		t.Fatal(err)
	}
	hElev := New(Options{Logger: logger, LogSampleRate: 0, PublicOrigin: "https://app.example.com"}).Wrap(elevReg)

	// API Key：授权通过后仍因非会话凭据被 elevation 拒绝（ELEVATION_REQUIRED）。
	reqApiKey := httptest.NewRequest(http.MethodPut, "http://app.example.com/api/v1/elevation", nil)
	reqApiKey.Header.Set("Authorization", "Bearer cnx_x")
	reqApiKey.Header.Set("X-Containix-Elevation-Reason", "maintenance")
	rec := httptest.NewRecorder()
	hElev.ServeHTTP(rec, reqApiKey)
	if rec.Code != 403 || handlerCalled {
		t.Fatalf("api key elevation = %d handler=%v", rec.Code, handlerCalled)
	}
	if env := decodeEnvelope(t, rec); env.Code != core.CodeElevationRequired {
		t.Fatalf("api key elevation code = %+v", env)
	}
	if len(authzActors) != 1 || authzActors[0] != "k1" {
		t.Fatalf("api key elevation skipped authorization: actors=%v", authzActors)
	}
	if len(elevAudit.events) != 1 || elevAudit.events[0].Outcome != "elevation_denied" {
		t.Fatalf("api key elevation audit = %+v", elevAudit.events)
	}

	adminHTTP := func(actor string, headers map[string]string) *httptest.ResponseRecorder {
		handlerCalled = false
		req := httptest.NewRequest(http.MethodPut, "http://app.example.com/api/v1/elevation", nil)
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "sess"})
		req.Header.Set("Origin", "https://app.example.com")
		req.Header.Set("X-Test-Actor", actor)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		hElev.ServeHTTP(rec, req)
		return rec
	}
	// 非 platform_admin（授权拒绝）即使携带合法 elevation 头也返回 403 FORBIDDEN；
	// 授权先于 elevation，审计记录授权拒绝而非 elevation_denied，且不泄露权限细节。
	elevAudit.events = nil
	rec = adminHTTP("operator", map[string]string{"X-Containix-Elevation-Reason": "maintenance"})
	if rec.Code != 403 || handlerCalled {
		t.Fatalf("non-admin valid elevation = %d handler=%v", rec.Code, handlerCalled)
	}
	env := decodeEnvelope(t, rec)
	if env.Code != core.CodeForbidden || strings.Contains(rec.Body.String(), "platform_admin") ||
		strings.Contains(rec.Body.String(), "ELEVATION") || strings.Contains(rec.Body.String(), "operator") {
		t.Fatalf("non-admin rejection leaked or wrong code: %+v body=%s", env, rec.Body.String())
	}
	if len(elevAudit.events) != 1 || elevAudit.events[0].Outcome != "denied" || elevAudit.events[0].Reason != "forbidden" {
		t.Fatalf("non-admin audit priority = %+v", elevAudit.events)
	}
	// 非 platform_admin 且缺失/非法 elevation 头仍先被授权拒绝（不是 ELEVATION_REQUIRED）。
	rec = adminHTTP("operator", nil)
	if rec.Code != 403 || decodeEnvelope(t, rec).Code != core.CodeForbidden {
		t.Fatalf("non-admin missing elevation = %d body=%s", rec.Code, rec.Body.String())
	}

	// admin 会话：非法 elevation 头 -> 通过授权后返回 ELEVATION_REQUIRED。
	elevAudit.events = nil
	authzActors = nil
	for _, hdr := range []map[string]string{
		nil,
		{"X-Containix-Elevation-Reason": "   "},
		{"X-Containix-Elevation-Reason": strings.Repeat("a", 201)},
		{"X-Containix-Elevation-Reason": "bad\x01reason"},
		{"X-Containix-Elevation-Reason": "ok", "X-Containix-Elevation-Seconds": ""},
		{"X-Containix-Elevation-Reason": "ok", "X-Containix-Elevation-Seconds": "0"},
		{"X-Containix-Elevation-Reason": "ok", "X-Containix-Elevation-Seconds": "901"},
		{"X-Containix-Elevation-Reason": "ok", "X-Containix-Elevation-Seconds": "abc"},
		{"X-Containix-Elevation-Reason": "ok", "X-Containix-Elevation-Seconds": "-5"},
	} {
		rec := adminHTTP("admin", hdr)
		if rec.Code != 403 {
			t.Fatalf("admin invalid elevation headers %v = %d body=%s", hdr, rec.Code, rec.Body.String())
		}
		if env := decodeEnvelope(t, rec); env.Code != core.CodeElevationRequired {
			t.Fatalf("admin invalid elevation code = %+v", env)
		}
	}
	// 多值 header 拒绝。
	reqMulti := httptest.NewRequest(http.MethodPut, "http://app.example.com/api/v1/elevation", nil)
	reqMulti.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "sess"})
	reqMulti.Header.Set("Origin", "https://app.example.com")
	reqMulti.Header.Set("X-Test-Actor", "admin")
	reqMulti.Header.Add("X-Containix-Elevation-Reason", "a")
	reqMulti.Header.Add("X-Containix-Elevation-Reason", "b")
	rec = httptest.NewRecorder()
	hElev.ServeHTTP(rec, reqMulti)
	if rec.Code != 403 || decodeEnvelope(t, rec).Code != core.CodeElevationRequired {
		t.Fatalf("multi elevation reason = %d body=%s", rec.Code, rec.Body.String())
	}
	// admin 会话合法 header：缺省 300 秒、reason 去空白；最大 900 秒。
	rec = adminHTTP("admin", map[string]string{"X-Containix-Elevation-Reason": "  maintenance window  "})
	if rec.Code != 200 || rec.Body.String() != "maintenance window|300" {
		t.Fatalf("valid elevation = %d %q", rec.Code, rec.Body.String())
	}
	rec = adminHTTP("admin", map[string]string{"X-Containix-Elevation-Reason": "x", "X-Containix-Elevation-Seconds": "900"})
	if rec.Code != 200 || rec.Body.String() != "x|900" {
		t.Fatalf("max seconds elevation = %d %q", rec.Code, rec.Body.String())
	}
	for _, actor := range authzActors {
		if actor != "admin" && actor != "k1" {
			t.Fatalf("unexpected authorizer actor %q", actor)
		}
	}

	// elevation-only 路由未注入 Authorizer：即使携带合法 elevation 头也必须 fail-closed 403，
	// 不能跳过授权或 fail-open 进入 handler。
	noAuthzReg := NewRegistry(RegistryOptions{Logger: logger, PublicOrigin: "https://app.example.com", Services: GateServices{
		Authenticator: elevAuth, CSRFValidator: validCSRF,
	}})
	noAuthzHandler := false
	if err := noAuthzReg.Register(elevMeta, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		noAuthzHandler = true
		w.WriteHeader(http.StatusOK)
	})); err != nil {
		t.Fatal(err)
	}
	hNoAuthz := New(Options{Logger: logger, LogSampleRate: 0, PublicOrigin: "https://app.example.com"}).Wrap(noAuthzReg)
	for _, req := range []*http.Request{
		func() *http.Request {
			r := httptest.NewRequest(http.MethodPut, "http://app.example.com/api/v1/elevation", nil)
			r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "sess"})
			r.Header.Set("Origin", "https://app.example.com")
			r.Header.Set("X-Test-Actor", "admin")
			r.Header.Set("X-Containix-Elevation-Reason", "maintenance")
			return r
		}(),
		func() *http.Request {
			r := httptest.NewRequest(http.MethodPut, "http://app.example.com/api/v1/elevation", nil)
			r.Header.Set("Authorization", "Bearer cnx_x")
			r.Header.Set("X-Containix-Elevation-Reason", "maintenance")
			return r
		}(),
	} {
		rec := httptest.NewRecorder()
		hNoAuthz.ServeHTTP(rec, req)
		if rec.Code != 403 || noAuthzHandler || decodeEnvelope(t, rec).Code != core.CodeForbidden {
			t.Fatalf("elevation without authorizer = %d handler=%v body=%s", rec.Code, noAuthzHandler, rec.Body.String())
		}
	}
}

func TestRegistryElevationAuthorizationOrderWithPermissionScope(t *testing.T) {
	logger, _ := newTestLogger(t)
	order := &orderRecorder{}
	auth := &recordingAuth{fn: func(ctx context.Context, r *http.Request, meta RouteMeta, mode AuthMethod) (Principal, error) {
		order.add("auth:" + string(mode))
		actor := r.Header.Get("X-Test-Actor")
		if actor == "" {
			actor = "operator"
		}
		return Principal{Method: mode, ActorType: "user", ActorID: actor, PrincipalID: actor}, nil
	}}
	limiter := &rateLimitRecorder{events: &order.events}
	csrf := &csrfFunc{fn: func(context.Context, *http.Request, Principal) bool {
		order.add("csrf")
		return true
	}}
	allow := false
	az := authorizerFunc{fn: func(ctx context.Context, r *http.Request, meta RouteMeta, p Principal) error {
		order.add("authz")
		if meta.Permission != "settings:update" || meta.Scope != MetaScopePlatform {
			t.Errorf("authorizer meta missing permission/scope: %+v", meta)
		}
		if !allow {
			return core.New(core.CodeForbidden)
		}
		return nil
	}}
	audit := &auditRecorder{}
	meta := RouteMeta{
		ID: "api.elev.settings.put", OperationID: "putElevationSettings", Method: http.MethodPut,
		Path: "/api/v1/elevation/settings", Surface: MetaSurfaceAPI, Auth: MetaAuthSession,
		Permission: "settings:update", Scope: MetaScopePlatform, CSRF: MetaCSRFRequired,
		Elevation: MetaElevationRequired, Audit: []string{AuditTokenSuccess, AuditTokenDenial},
		RateLimit: MetaRateLimitAPIDefault, Concurrency: MetaConcurrencyNone, Idempotency: MetaIdempotencyNone,
	}
	reg := NewRegistry(RegistryOptions{Logger: logger, PublicOrigin: "https://app.example.com", Services: GateServices{
		Authenticator: auth, RateLimiter: limiter, CSRFValidator: csrf, Authorizer: az, AuditSink: audit,
	}})
	handlerCalled := false
	if err := reg.Register(meta, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		order.add("handler")
		handlerCalled = true
		w.WriteHeader(http.StatusNoContent)
	})); err != nil {
		t.Fatal(err)
	}
	h := New(Options{Logger: logger, LogSampleRate: 0, PublicOrigin: "https://app.example.com"}).Wrap(reg)
	do := func(headers map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPut, "http://app.example.com/api/v1/elevation/settings", nil)
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "sess"})
		req.Header.Set("Origin", "https://app.example.com")
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	// 越权（授权拒绝）优先于 elevation：即使缺少/非法 elevation 头，也返回 403 FORBIDDEN
	// 并记录授权拒绝审计，不进入 elevation 校验。
	rec := do(map[string]string{"X-Test-Actor": "operator"})
	if rec.Code != 403 || handlerCalled {
		t.Fatalf("order deny = %d handler=%v", rec.Code, handlerCalled)
	}
	if env := decodeEnvelope(t, rec); env.Code != core.CodeForbidden {
		t.Fatalf("order deny code = %+v", env)
	}
	if len(audit.events) != 1 || audit.events[0].Outcome != "denied" || audit.events[0].Reason != "forbidden" {
		t.Fatalf("order deny audit = %+v", audit.events)
	}
	wantDeny := []string{"limit_pre", "auth:session", "csrf", "limit_principal", "authz"}
	if got := order.list(); strings.Join(got, ",") != strings.Join(wantDeny, ",") {
		t.Fatalf("deny order = %v, want %v", got, wantDeny)
	}
	// 授权通过后 elevation 头非法 -> ELEVATION_REQUIRED，handler 仍不执行。
	allow = true
	audit.events = nil
	order.events = nil
	rec = do(map[string]string{"X-Test-Actor": "admin"})
	if rec.Code != 403 || handlerCalled || decodeEnvelope(t, rec).Code != core.CodeElevationRequired {
		t.Fatalf("order elevation invalid = %d handler=%v body=%s", rec.Code, handlerCalled, rec.Body.String())
	}
	wantElev := []string{"limit_pre", "auth:session", "csrf", "limit_principal", "authz"}
	if got := order.list(); strings.Join(got, ",") != strings.Join(wantElev, ",") {
		t.Fatalf("elevation-invalid order = %v, want %v", got, wantElev)
	}
	if len(audit.events) != 1 || audit.events[0].Outcome != "elevation_denied" {
		t.Fatalf("order elevation audit = %+v", audit.events)
	}
	// 授权通过且 elevation 合法 -> handler；顺序 authz 在 handler 前。
	order.events = nil
	audit.events = nil
	rec = do(map[string]string{
		"X-Test-Actor":                  "admin",
		"X-Containix-Elevation-Reason":  "maintenance",
		"X-Containix-Elevation-Seconds": "30",
	})
	if rec.Code != http.StatusNoContent || !handlerCalled || len(audit.events) != 1 ||
		audit.events[0].Outcome != "elevation_granted" || audit.events[0].Elevation.Reason != "maintenance" ||
		audit.events[0].Elevation.Seconds != 30 {
		t.Fatalf("order success = %d handler=%v audit=%+v", rec.Code, handlerCalled, audit.events)
	}
	wantOK := []string{"limit_pre", "auth:session", "csrf", "limit_principal", "authz", "handler"}
	if got := order.list(); strings.Join(got, ",") != strings.Join(wantOK, ",") {
		t.Fatalf("success order = %v, want %v", got, wantOK)
	}
}

func TestRegistryAuthFailureAuditClassification(t *testing.T) {
	logger, _ := newTestLogger(t)
	failAuth := &recordingAuth{fn: func(context.Context, *http.Request, RouteMeta, AuthMethod) (Principal, error) {
		return Principal{}, errors.New("invalid credential")
	}}
	audit := &auditRecorder{}
	meta := validMeta(MetaSurfaceAPI)
	meta.ID, meta.OperationID, meta.Path = "api.auth.fail", "getAuthFail", "/api/v1/authfail"
	meta.Auth, meta.Audit = MetaAuthAPIKey, []string{AuditTokenAuth}
	reg := NewRegistry(RegistryOptions{Logger: logger, Services: GateServices{Authenticator: failAuth, AuditSink: audit}})
	if err := reg.Register(meta, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Fatal("handler called") })); err != nil {
		t.Fatal(err)
	}
	h := New(Options{Logger: logger, LogSampleRate: 0}).Wrap(reg)
	do := func(target string, headers map[string]string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	validAPIKey := "Bearer " + testAPIKeyToken()
	// 缺失/非法格式/非 Bearer scheme/重复 Authorization 均不写逐次审计。
	for _, hdr := range []map[string]string{
		nil,
		{"Authorization": "Bearer short"},
		{"Authorization": "Basic " + testAPIKeyToken()},
		{"Authorization": "Bearer " + strings.Repeat("a", 43)},
		{"Authorization": "Bearer " + testAPIKeyToken() + " extra"},
		{"Authorization": ""},
	} {
		audit.events = nil
		rec := do("http://example.test/api/v1/authfail", hdr)
		if rec.Code != 401 || len(audit.events) != 0 {
			t.Fatalf("missing/malformed auth %v = %d audit=%+v", hdr, rec.Code, audit.events)
		}
	}
	// 重复 Authorization 头（Values 长度 2）同样不写审计。
	audit.events = nil
	reqDup := httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/authfail", nil)
	reqDup.Header.Add("Authorization", validAPIKey)
	reqDup.Header.Add("Authorization", validAPIKey)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, reqDup)
	if rec.Code != 401 || len(audit.events) != 0 {
		t.Fatalf("duplicate authorization = %d audit=%+v", rec.Code, audit.events)
	}
	// 格式合法的 API Key（Bearer scheme 大小写不敏感）到达校验后失败 -> 记一条 auth_failed。
	for _, scheme := range []string{"Bearer", "bearer", "BEARER"} {
		audit.events = nil
		rec := do("http://example.test/api/v1/authfail", map[string]string{"Authorization": scheme + " " + testAPIKeyToken()})
		if rec.Code != 401 || len(audit.events) != 1 || audit.events[0].Outcome != "auth_failed" || audit.events[0].Reason != "invalid_api_key" {
			t.Fatalf("%s valid-format API key = %d audit=%+v", scheme, rec.Code, audit.events)
		}
	}
	// 混合凭据：格式合法 Bearer 记 mixed_credentials；畸形 Bearer 不记审计。
	audit.events = nil
	rec = do("http://example.test/api/v1/authfail", map[string]string{"Authorization": validAPIKey}, &http.Cookie{Name: sessionCookieName, Value: testSessionToken()})
	if rec.Code != 401 || len(audit.events) != 1 || audit.events[0].Reason != "mixed_credentials" {
		t.Fatalf("mixed valid bearer = %d audit=%+v", rec.Code, audit.events)
	}
	audit.events = nil
	rec = do("http://example.test/api/v1/authfail", map[string]string{"Authorization": "Bearer bad"}, &http.Cookie{Name: sessionCookieName, Value: testSessionToken()})
	if rec.Code != 401 || len(audit.events) != 0 {
		t.Fatalf("mixed malformed bearer = %d audit=%+v", rec.Code, audit.events)
	}

	// 会话路由：缺失/畸形 Cookie 不审计；格式合法会话 Cookie 被拒绝记 invalid_session。
	sessionMeta := validMeta(MetaSurfaceAPI)
	sessionMeta.ID, sessionMeta.OperationID, sessionMeta.Path = "api.session.fail", "getSessionFail", "/api/v1/sessionfail"
	sessionMeta.Auth, sessionMeta.Audit = MetaAuthSession, []string{AuditTokenDenial}
	sessionReg := NewRegistry(RegistryOptions{Logger: logger, Services: GateServices{Authenticator: failAuth, AuditSink: audit}})
	if err := sessionReg.Register(sessionMeta, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})); err != nil {
		t.Fatal(err)
	}
	hSession := New(Options{Logger: logger, LogSampleRate: 0}).Wrap(sessionReg)
	audit.events = nil
	rec = httptest.NewRecorder()
	hSession.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/sessionfail", nil))
	if rec.Code != 401 || len(audit.events) != 0 {
		t.Fatalf("missing session cookie audit=%+v", audit.events)
	}
	audit.events = nil
	reqBadCookie := httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/sessionfail", nil)
	reqBadCookie.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "malformed"})
	rec = httptest.NewRecorder()
	hSession.ServeHTTP(rec, reqBadCookie)
	if rec.Code != 401 || len(audit.events) != 0 {
		t.Fatalf("malformed session cookie audit=%+v", audit.events)
	}
	audit.events = nil
	reqGoodCookie := httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/sessionfail", nil)
	reqGoodCookie.AddCookie(&http.Cookie{Name: sessionCookieName, Value: testSessionToken()})
	rec = httptest.NewRecorder()
	hSession.ServeHTTP(rec, reqGoodCookie)
	if rec.Code != 401 || len(audit.events) != 1 || audit.events[0].Reason != "invalid_session" {
		t.Fatalf("valid session cookie = %d audit=%+v", rec.Code, audit.events)
	}

	// audit=none 路由：即使格式合法失败也不写审计。
	noAuditMeta := validMeta(MetaSurfaceAPI)
	noAuditMeta.ID, noAuditMeta.OperationID, noAuditMeta.Path = "api.noaudit.get", "getNoAudit", "/api/v1/noaudit"
	noAuditMeta.Auth = MetaAuthAPIKey
	noAuditReg := NewRegistry(RegistryOptions{Logger: logger, Services: GateServices{Authenticator: failAuth, AuditSink: audit}})
	if err := noAuditReg.Register(noAuditMeta, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})); err != nil {
		t.Fatal(err)
	}
	audit.events = nil
	rec = httptest.NewRecorder()
	reqNoAudit := httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/noaudit", nil)
	reqNoAudit.Header.Set("Authorization", validAPIKey)
	New(Options{Logger: logger, LogSampleRate: 0}).Wrap(noAuditReg).ServeHTTP(rec, reqNoAudit)
	if rec.Code != 401 || len(audit.events) != 0 {
		t.Fatalf("audit=none failure wrote audit: %+v", audit.events)
	}

	// 机器/内部令牌格式合法但被拒也区分原因记录。
	machineMeta := validMeta(MetaSurfaceMachine)
	machineMeta.ID, machineMeta.OperationID, machineMeta.Path = "machine.fail.get", "machineFail", "/api/v1/agent/fail"
	machineMeta.Auth, machineMeta.Audit = MetaAuthMachineToken, []string{AuditTokenAuth}
	internalMeta := validMeta(MetaSurfaceInternal)
	internalMeta.ID, internalMeta.Path = "internal.fail.get", "/internal/fail"
	internalMeta.Auth, internalMeta.Audit = MetaAuthInternalToken, []string{AuditTokenAuth}
	groupReg := NewRegistry(RegistryOptions{Logger: logger, Services: GateServices{Authenticator: failAuth, AuditSink: audit}})
	if err := groupReg.Register(machineMeta, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})); err != nil {
		t.Fatal(err)
	}
	if err := groupReg.Register(internalMeta, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})); err != nil {
		t.Fatal(err)
	}
	hGroup := New(Options{Logger: logger, LogSampleRate: 0}).Wrap(groupReg)
	audit.events = nil
	reqMachine := httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/agent/fail", nil)
	reqMachine.Header.Set("Authorization", "Bearer "+testMachineToken())
	hGroup.ServeHTTP(httptest.NewRecorder(), reqMachine)
	if len(audit.events) != 1 || audit.events[0].Reason != "invalid_machine_token" {
		t.Fatalf("machine failure audit = %+v", audit.events)
	}
	audit.events = nil
	reqInternal := httptest.NewRequest(http.MethodGet, "http://example.test/internal/fail", nil)
	reqInternal.Header.Set("X-Containix-Internal-Token", testInternalToken())
	hGroup.ServeHTTP(httptest.NewRecorder(), reqInternal)
	if len(audit.events) != 1 || audit.events[0].Reason != "invalid_internal_token" {
		t.Fatalf("internal failure audit = %+v", audit.events)
	}
}

func TestAuthFailureAuditReasonCredentialClassification(t *testing.T) {
	apiKey := testAPIKeyToken()
	session := testSessionToken()
	machine := testMachineToken()
	metaAPIKey := RouteMeta{ID: "api.test", OperationID: "getTest", Method: http.MethodGet,
		Path: "/api/v1/test", Surface: MetaSurfaceAPI, Auth: MetaAuthAPIKey,
		Audit: []string{AuditTokenAuth}}
	metaSessionOrAPIKey := metaAPIKey
	metaSessionOrAPIKey.Auth = MetaAuthSessionOrAPIKey
	metaMachine := metaAPIKey
	metaMachine.Auth = MetaAuthMachineToken
	metaInternal := metaAPIKey
	metaInternal.Auth = MetaAuthInternalToken

	req := func(headers map[string]string, cookies ...string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/test", nil)
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		for _, c := range cookies {
			r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: c})
		}
		return r
	}
	cases := []struct {
		name            string
		meta            RouteMeta
		r               *http.Request
		wantReason      string
		wantCredKind    string
		wantTokenPrefix string
		wantAudit       bool
	}{
		{"api_key", metaAPIKey, req(map[string]string{"Authorization": "Bearer " + apiKey}), "invalid_api_key", "api_key", apiKey[:12], true},
		{"session", metaSessionOrAPIKey, req(nil, session), "invalid_session", "session", "", true},
		{"machine", metaMachine, req(map[string]string{"Authorization": "Bearer " + machine}), "invalid_machine_token", "machine_token", "", true},
		{"internal", metaInternal, req(map[string]string{internalTokenHeader: testInternalToken()}), "invalid_internal_token", "internal_token", "", true},
		{"mixed_api_key", metaAPIKey, req(map[string]string{"Authorization": "Bearer " + apiKey}, "bad-session"), "mixed_credentials", "api_key", apiKey[:12], true},
		{"mixed_machine", metaAPIKey, req(map[string]string{"Authorization": "Bearer " + machine}, "bad-session"), "mixed_credentials", "machine_token", "", true},
		{"mixed_internal", metaAPIKey, req(map[string]string{internalTokenHeader: testInternalToken()}, "bad-session"), "mixed_credentials", "internal_token", "", true},
		{"mixed_legacy_x_api_key", metaAPIKey, req(map[string]string{legacyAPIKeyHeader: "legacy-key"}, "bad-session"), "mixed_credentials", "", "", true},
		{"mixed_empty_x_api_key", metaAPIKey, req(map[string]string{legacyAPIKeyHeader: "  "}, "bad-session"), "", "", "", false},
		{"missing", metaAPIKey, req(nil), "", "", "", false},
		{"malformed_bearer", metaAPIKey, req(map[string]string{"Authorization": "Bearer cnx_short"}), "", "", "", false},
		{"mixed_malformed", metaAPIKey, req(map[string]string{"Authorization": "Bearer cnx_short"}, "bad-session"), "", "", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reason, credKind, prefix, ok := authFailureAuditReason(tc.r, tc.meta)
			if ok != tc.wantAudit || reason != tc.wantReason || credKind != tc.wantCredKind || prefix != tc.wantTokenPrefix {
				t.Fatalf("got (%q,%q,%q,%v), want (%q,%q,%q,%v)",
					reason, credKind, prefix, ok, tc.wantReason, tc.wantCredKind, tc.wantTokenPrefix, tc.wantAudit)
			}
			if len(prefix) > 12 || strings.Contains(prefix, apiKey[12:]) {
				t.Fatalf("unsafe token prefix %q", prefix)
			}
		})
	}
}

func TestRegistryErrorAuditSinkFailClosed(t *testing.T) {
	logger, _ := newTestLogger(t)
	auth := &recordingAuth{fn: func(context.Context, *http.Request, RouteMeta, AuthMethod) (Principal, error) {
		return Principal{}, errors.New("invalid credential")
	}}
	meta := RouteMeta{
		ID: "api.audit.failclosed", OperationID: "getAuditFailClosed", Method: http.MethodGet,
		Path: "/api/v1/audit-failclosed", Surface: MetaSurfaceAPI, Auth: MetaAuthAPIKey,
		Permission: "", Scope: MetaScopeNone, CSRF: MetaCSRFNone, Elevation: MetaElevationNone,
		Audit: []string{AuditTokenAuth}, RateLimit: MetaRateLimitAPIDefault,
		Concurrency: MetaConcurrencyNone, Idempotency: MetaIdempotencyNone,
	}
	sink := &failingAuditSink{err: errors.New("audit storage down")}
	reg := NewRegistry(RegistryOptions{Logger: logger, Services: GateServices{
		Authenticator: auth, AuditSink: sink,
	}})
	if err := reg.Register(meta, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("handler must not be called")
	})); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/audit-failclosed", nil)
	req.Header.Set("Authorization", "Bearer "+testAPIKeyToken())
	rec := httptest.NewRecorder()
	New(Options{Logger: logger, LogSampleRate: 0}).Wrap(reg).ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("audit sink failure must fail closed with 503, got %d %s", rec.Code, rec.Body.String())
	}
	if len(sink.events) != 1 || sink.events[0].Reason != "invalid_api_key" {
		t.Fatalf("audit event = %+v", sink.events)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

func testTokenTail(seed byte) string {
	var raw [32]byte
	for i := range raw {
		raw[i] = seed + byte(i)
	}
	return base64.RawURLEncoding.EncodeToString(raw[:])
}

func testAPIKeyToken() string   { return "cnx_" + testTokenTail(1) }
func testSessionToken() string  { return "cnxs_" + testTokenTail(2) }
func testMachineToken() string  { return "cnxn_" + testTokenTail(3) }
func testInternalToken() string { return "internal-token-value-0123456789abcdef" }

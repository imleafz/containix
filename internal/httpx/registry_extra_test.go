package httpx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/imleafz/containix/internal/core"
)

func TestRegistryHeadImplicitExplicitAndAllow(t *testing.T) {
	logger, _ := newTestLogger(t)
	reg := NewRegistry(RegistryOptions{Logger: logger, Services: GateServices{
		Authenticator: authFunc(func(ctx context.Context, r *http.Request, meta RouteMeta, mode AuthMethod) (Principal, error) {
			if mode == AuthMethodOpsToken {
				return Principal{Method: AuthMethodOpsToken, ActorType: "ops", ActorID: "ops"}, nil
			}
			return Principal{}, ErrUnauthenticated
		}),
	}})
	apiGet := validMeta(MetaSurfaceAPI)
	apiGet.ID, apiGet.OperationID, apiGet.Path = "api.head.get", "getHead", "/api/v1/head"
	if err := reg.Register(apiGet, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Handler-Method", r.Method)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})); err != nil {
		t.Fatal(err)
	}
	explicitGet := validMeta(MetaSurfaceAPI)
	explicitGet.ID, explicitGet.OperationID, explicitGet.Path = "api.head_explicit.get", "getHeadExplicit", "/api/v1/head-explicit"
	if err := reg.Register(explicitGet, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Get", "1")
		_, _ = w.Write([]byte("get-body"))
	})); err != nil {
		t.Fatal(err)
	}
	explicitHead := explicitGet
	explicitHead.ID, explicitHead.OperationID, explicitHead.Method = "api.head_explicit.head", "headHeadExplicit", http.MethodHead
	if err := reg.Register(explicitHead, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Head", "1")
		_, _ = w.Write([]byte("head-body-should-not-matter"))
	})); err != nil {
		t.Fatal(err)
	}
	page := validMeta(MetaSurfacePage)
	page.ID, page.Path = "page.home", "/"
	if err := reg.Register(page, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Page", r.Method)
		_, _ = w.Write([]byte("<!DOCTYPE html><p>home</p>"))
	})); err != nil {
		t.Fatal(err)
	}
	healthMeta := validMeta(MetaSurfaceProbe)
	if err := reg.Register(healthMeta, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})); err != nil {
		t.Fatal(err)
	}
	metricsMeta := probeMetaFromEndpoint(opsEndpointByID(t, "probe.metrics.get"))
	if err := reg.Register(metricsMeta, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("metrics\n"))
	})); err != nil {
		t.Fatal(err)
	}
	pprofMeta := probeMetaFromEndpoint(opsEndpointByID(t, "probe.pprof.index.get"))
	if err := reg.Register(pprofMeta, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("pprof"))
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
	// 未显式注册 HEAD 的 GET 路由隐式服务 HEAD，丢弃响应体但保留状态/头。
	rec := do(http.MethodHead, "http://example.test/api/v1/head", nil)
	if rec.Code != 200 || rec.Body.Len() != 0 || rec.Header().Get("X-Handler-Method") != http.MethodHead ||
		rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("implicit HEAD API = %d bodyLen=%d headers=%v", rec.Code, rec.Body.Len(), rec.Header())
	}
	rec = do(http.MethodHead, "http://example.test/", nil)
	if rec.Code != 200 || rec.Body.Len() != 0 || rec.Header().Get("X-Page") != http.MethodHead {
		t.Fatalf("implicit HEAD page = %d bodyLen=%d headers=%v", rec.Code, rec.Body.Len(), rec.Header())
	}
	rec = do(http.MethodHead, "http://example.test/health", nil)
	if rec.Code != 200 || rec.Body.Len() != 0 {
		t.Fatalf("implicit HEAD health = %d bodyLen=%d", rec.Code, rec.Body.Len())
	}
	// 显式 HEAD 路由优先（不调用 GET handler）。
	rec = do(http.MethodHead, "http://example.test/api/v1/head-explicit", nil)
	if rec.Code != 200 || rec.Body.Len() != 0 || rec.Header().Get("X-Head") != "1" || rec.Header().Get("X-Get") != "" {
		t.Fatalf("explicit HEAD = %d headers=%v", rec.Code, rec.Header())
	}
	rec = do(http.MethodGet, "http://example.test/api/v1/head-explicit", nil)
	if rec.Code != 200 || rec.Body.String() != "get-body" || rec.Header().Get("X-Get") != "1" {
		t.Fatalf("explicit GET = %d %q", rec.Code, rec.Body.String())
	}
	// 405 Allow 包含隐式 HEAD。
	rec = do(http.MethodPost, "http://example.test/api/v1/head", nil)
	if rec.Code != 405 || rec.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("implicit HEAD Allow = %d %q", rec.Code, rec.Header().Get("Allow"))
	}
	rec = do(http.MethodDelete, "http://example.test/", nil)
	if rec.Code != 405 || rec.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("page Allow = %d %q", rec.Code, rec.Header().Get("Allow"))
	}
	rec = do(http.MethodPost, "http://example.test/api/v1/head-explicit", nil)
	if rec.Code != 405 || rec.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("explicit route Allow = %d %q", rec.Code, rec.Header().Get("Allow"))
	}
	// /metrics 与 pprof 的 ops_token 探针保持既有 HEAD 405 Allow GET 语义。
	for _, target := range []string{"http://example.test/metrics", "http://example.test/debug/pprof/"} {
		rec = do(http.MethodHead, target, map[string]string{"Authorization": "Bearer ops"})
		if rec.Code != 405 || rec.Header().Get("Allow") != "GET" {
			t.Fatalf("ops probe HEAD %s = %d Allow=%q", target, rec.Code, rec.Header().Get("Allow"))
		}
	}
	// 显式 HEAD 与 GET 同时存在时 Allow 不重复 HEAD。
	rec = do(http.MethodGet, "http://example.test/metrics", map[string]string{"Authorization": "Bearer ops"})
	if rec.Code != 200 || rec.Body.String() != "metrics\n" {
		t.Fatalf("metrics GET = %d %q", rec.Code, rec.Body.String())
	}
}

func TestRegistryPathPriorityMethodAwareAndConflict(t *testing.T) {
	logger, _ := newTestLogger(t)
	csrf := &csrfFunc{fn: func(context.Context, *http.Request, Principal) bool { return true }}
	reg := NewRegistry(RegistryOptions{Logger: logger, Services: GateServices{CSRFValidator: csrf}})
	register := func(meta RouteMeta, body string, fn func(r *http.Request) string) {
		t.Helper()
		if err := reg.Register(meta, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			value := body
			if fn != nil {
				value = fn(r)
			}
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte(value))
		})); err != nil {
			t.Fatal(err)
		}
	}
	literalGet := validMeta(MetaSurfaceAPI)
	literalGet.ID, literalGet.OperationID, literalGet.Path = "api.items.special", "getSpecialItem", "/api/v1/items/special"
	register(literalGet, "literal-get", nil)
	paramGet := validMeta(MetaSurfaceAPI)
	paramGet.ID, paramGet.OperationID, paramGet.Path = "api.items.get", "getItem", "/api/v1/items/{id}"
	register(paramGet, "", func(r *http.Request) string { return "param-get:" + r.PathValue("id") })
	paramPost := validMeta(MetaSurfaceAPI)
	paramPost.ID, paramPost.OperationID, paramPost.Method, paramPost.Path = "api.items.create", "createItem", http.MethodPost, "/api/v1/items/{itemId}"
	paramPost.CSRF = MetaCSRFRequired
	register(paramPost, "", func(r *http.Request) string { return "param-post:" + r.PathValue("itemId") })
	h := New(Options{Logger: logger, LogSampleRate: 0}).Wrap(reg)
	do := func(method, target string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, target, nil))
		return rec
	}
	// 字面路径比参数路径更具体。
	if rec := do(http.MethodGet, "http://example.test/api/v1/items/special"); rec.Code != 200 || rec.Body.String() != "literal-get" {
		t.Fatalf("literal GET = %d %q", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodGet, "http://example.test/api/v1/items/123"); rec.Code != 200 || rec.Body.String() != "param-get:123" {
		t.Fatalf("param GET = %d %q", rec.Code, rec.Body.String())
	}
	// 方法匹配纳入低特异性路径：POST /items/special 命中 POST 参数路由而非 405。
	if rec := do(http.MethodPost, "http://example.test/api/v1/items/special"); rec.Code != 200 || rec.Body.String() != "param-post:special" {
		t.Fatalf("param POST fallback = %d %q", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodDelete, "http://example.test/api/v1/items/special"); rec.Code != 405 || rec.Header().Get("Allow") != "GET, HEAD, POST" {
		t.Fatalf("DELETE Allow = %d %q", rec.Code, rec.Header().Get("Allow"))
	}

	// 同方法同路径形状（参数名不同）归一化冲突拒绝；不同方法允许。
	reg2 := NewRegistry(RegistryOptions{Logger: logger})
	conflictA := validMeta(MetaSurfaceAPI)
	conflictA.ID, conflictA.OperationID, conflictA.Path = "api.conflict.get", "getConflictA", "/api/v1/conflict/{id}"
	if err := reg2.Register(conflictA, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})); err != nil {
		t.Fatal(err)
	}
	conflictB := conflictA
	conflictB.ID, conflictB.OperationID, conflictB.Path = "api.conflict.b.get", "getConflictB", "/api/v1/conflict/{itemId}"
	if err := reg2.Register(conflictB, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})); !errors.Is(err, ErrDuplicateRouteMeta) {
		t.Fatalf("normalized path conflict err = %v", err)
	}
	conflictPost := conflictB
	conflictPost.ID, conflictPost.OperationID, conflictPost.Method = "api.conflict.post", "postConflictB", http.MethodPost
	conflictPost.CSRF = MetaCSRFRequired
	if err := reg2.Register(conflictPost, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})); err != nil {
		t.Fatalf("different method same shape rejected: %v", err)
	}
	// 字面段与参数段形状不同允许共存。
	literalConflict := conflictA
	literalConflict.ID, literalConflict.OperationID, literalConflict.Path = "api.conflict.special", "getConflictSpecial", "/api/v1/conflict/special"
	if err := reg2.Register(literalConflict, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})); err != nil {
		t.Fatalf("literal alongside param rejected: %v", err)
	}
}

func TestRegistryRateLimitPageWritePhaseOneOnly(t *testing.T) {
	logger, _ := newTestLogger(t)
	order := &orderRecorder{}
	limiter := &rateLimitRecorder{events: &order.events}
	csrf := &csrfFunc{fn: func(context.Context, *http.Request, Principal) bool {
		order.add("csrf")
		return true
	}}
	reg := NewRegistry(RegistryOptions{
		Logger:       logger,
		PublicOrigin: "https://app.example.com",
		Services:     GateServices{RateLimiter: limiter, CSRFValidator: csrf},
	})
	pagePost := validMeta(MetaSurfacePage)
	pagePost.ID, pagePost.Method, pagePost.Path = "page.form.submit", http.MethodPost, "/form"
	pagePost.CSRF, pagePost.RateLimit, pagePost.Audit = MetaCSRFRequired, MetaRateLimitAPIDefault, []string{AuditTokenAuth}
	fragmentPost := validMeta(MetaSurfaceFragment)
	fragmentPost.ID, fragmentPost.Method, fragmentPost.Path = "fragment.form.submit", http.MethodPost, "/partials/form"
	fragmentPost.CSRF, fragmentPost.RateLimit, fragmentPost.Audit = MetaCSRFRequired, MetaRateLimitAuth, []string{AuditTokenAuth}
	handlerOrder := func(name string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			order.add("handler:" + name)
			w.WriteHeader(http.StatusNoContent)
		}
	}
	if err := reg.Register(pagePost, handlerOrder("page")); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(fragmentPost, handlerOrder("fragment")); err != nil {
		t.Fatal(err)
	}
	apiGet := validMeta(MetaSurfaceAPI)
	apiGet.ID, apiGet.OperationID, apiGet.Path = "api.limit.get", "getLimit", "/api/v1/limited"
	apiGet.Auth = MetaAuthSession
	if err := reg.Register(apiGet, handlerOrder("api")); err != nil {
		t.Fatal(err)
	}
	machineGet := validMeta(MetaSurfaceMachine)
	machineGet.ID, machineGet.OperationID, machineGet.Path = "machine.limit.get", "machineLimit", "/api/v1/agent/limited"
	if err := reg.Register(machineGet, handlerOrder("machine")); err != nil {
		t.Fatal(err)
	}
	h := New(Options{Logger: logger, LogSampleRate: 0, PublicOrigin: "https://app.example.com"}).Wrap(reg)
	do := func(method, target string, headers map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, nil)
		req.Header.Set("Origin", "https://app.example.com")
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	// 页面写路由使用 api_default：只走阶段一 IP 档，不走阶段二主体档。
	rec := do(http.MethodPost, "http://app.example.com/form", nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("page write = %d %s", rec.Code, rec.Body.String())
	}
	if limiter.preCalls != 1 || limiter.principalCalls != 0 {
		t.Fatalf("page phase counts pre=%d principal=%d", limiter.preCalls, limiter.principalCalls)
	}
	if got := strings.Join(order.list(), ","); got != "limit_pre,csrf,handler:page" {
		t.Fatalf("page write order = %s", got)
	}
	// 片段写路由使用 auth 档：只走阶段一。
	order.events = nil
	limiter.preCalls, limiter.principalCalls = 0, 0
	rec = do(http.MethodPost, "http://app.example.com/partials/form", map[string]string{"HX-Request": "true", "HX-Request-Type": "partial"})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("fragment write = %d", rec.Code)
	}
	if limiter.preCalls != 1 || limiter.principalCalls != 0 {
		t.Fatalf("fragment phase counts pre=%d principal=%d", limiter.preCalls, limiter.principalCalls)
	}
	if got := strings.Join(order.list(), ","); got != "limit_pre,csrf,handler:fragment" {
		t.Fatalf("fragment write order = %s", got)
	}
	// /api/v1 的 API 与 machine 路由仍同时执行阶段一与阶段二。
	order.events = nil
	limiter.preCalls, limiter.principalCalls = 0, 0
	req := httptest.NewRequest(http.MethodGet, "http://app.example.com/api/v1/limited", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "sess"})
	rec = httptest.NewRecorder()
	// 需要认证成功才能到阶段二：注入临时认证器会改变 reg，因此单独构造。
	_ = rec
	authReg := NewRegistry(RegistryOptions{Logger: logger, PublicOrigin: "https://app.example.com", Services: GateServices{
		Authenticator: authFunc(func(ctx context.Context, r *http.Request, meta RouteMeta, mode AuthMethod) (Principal, error) {
			return Principal{Method: AuthMethodSession, ActorType: "user", ActorID: "u1", PrincipalID: "s1"}, nil
		}),
		RateLimiter: limiter,
	}})
	if err := authReg.Register(apiGet, handlerOrder("api-auth")); err != nil {
		t.Fatal(err)
	}
	hAuth := New(Options{Logger: logger, LogSampleRate: 0, PublicOrigin: "https://app.example.com"}).Wrap(authReg)
	req = httptest.NewRequest(http.MethodGet, "http://app.example.com/api/v1/limited", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "sess"})
	rec = httptest.NewRecorder()
	hAuth.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent || limiter.preCalls != 1 || limiter.principalCalls != 1 {
		t.Fatalf("api phase counts status=%d pre=%d principal=%d", rec.Code, limiter.preCalls, limiter.principalCalls)
	}
	// machine 路由同样在 /api/v1 下执行两阶段（认证器委托 machine principal）。
	order.events = nil
	limiter.preCalls, limiter.principalCalls = 0, 0
	machineReg := NewRegistry(RegistryOptions{Logger: logger, PublicOrigin: "https://app.example.com", Services: GateServices{
		Authenticator: authFunc(func(ctx context.Context, r *http.Request, meta RouteMeta, mode AuthMethod) (Principal, error) {
			return Principal{Method: AuthMethodMachineToken, ActorType: "agent", ActorID: "n1", PrincipalID: "n1"}, nil
		}),
		RateLimiter: limiter,
	}})
	if err := machineReg.Register(machineGet, handlerOrder("machine-auth")); err != nil {
		t.Fatal(err)
	}
	hMachine := New(Options{Logger: logger, LogSampleRate: 0, PublicOrigin: "https://app.example.com"}).Wrap(machineReg)
	req = httptest.NewRequest(http.MethodGet, "http://app.example.com/api/v1/agent/limited", nil)
	req.Header.Set("Authorization", "Bearer node")
	rec = httptest.NewRecorder()
	hMachine.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent || limiter.preCalls != 1 || limiter.principalCalls != 1 {
		t.Fatalf("machine phase counts status=%d pre=%d principal=%d", rec.Code, limiter.preCalls, limiter.principalCalls)
	}
}

func TestRegistryConcurrentRegisterServeSnapshotLookup(t *testing.T) {
	reg := NewRegistry(RegistryOptions{})
	base := validMeta(MetaSurfaceAPI)
	base.ID, base.OperationID, base.Path = "api.base.get", "getBase", "/api/v1/base"
	if err := reg.Register(base, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})); err != nil {
		t.Fatal(err)
	}
	h := New(Options{LogSampleRate: 0}).Wrap(reg)
	errCh := make(chan error, 128)
	var wg sync.WaitGroup
	const dynamicRoutes = 32
	for i := 0; i < dynamicRoutes; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			meta := validMeta(MetaSurfaceAPI)
			meta.ID = fmt.Sprintf("api.dynamic%d.get", i)
			meta.OperationID = fmt.Sprintf("getDynamic%d", i)
			meta.Path = fmt.Sprintf("/api/v1/dynamic/%d", i)
			if err := reg.Register(meta, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(meta.ID))
			})); err != nil {
				errCh <- fmt.Errorf("register %d: %w", i, err)
			}
		}()
	}
	// 并发读：ServeHTTP / Snapshot / Lookup / LookupOperation / Len。
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/base", nil))
				if rec.Code != http.StatusOK {
					errCh <- fmt.Errorf("base status %d", rec.Code)
					return
				}
				rec = httptest.NewRecorder()
				h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/not-found", nil))
				if rec.Code != http.StatusNotFound {
					errCh <- fmt.Errorf("missing status %d", rec.Code)
					return
				}
				snap := reg.Snapshot()
				if len(snap) == 0 {
					errCh <- errors.New("empty snapshot")
					return
				}
				if _, ok := reg.Lookup("api.base.get"); !ok {
					errCh <- errors.New("lookup base failed")
					return
				}
				if _, ok := reg.LookupOperation("getBase"); !ok {
					errCh <- errors.New("lookup operation failed")
					return
				}
				_ = reg.Len()
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	if got := reg.Len(); got != dynamicRoutes+1 {
		t.Fatalf("len = %d, want %d", got, dynamicRoutes+1)
	}
	snap := reg.Snapshot()
	if len(snap) != dynamicRoutes+1 {
		t.Fatalf("snapshot len = %d", len(snap))
	}
	for _, meta := range snap {
		if err := meta.Validate(); err != nil {
			t.Fatalf("snapshot meta invalid: %v", err)
		}
	}
	// 注册完成后所有动态路由可服务。
	for i := 0; i < dynamicRoutes; i++ {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, fmt.Sprintf("http://example.test/api/v1/dynamic/%d", i), nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("dynamic route %d status=%d", i, rec.Code)
		}
	}
}

func TestRegistryHeadMethodNotInOpenAPIAllowOrder(t *testing.T) {
	// 校验 405 JSON 外壳在 Allow 含 HEAD 时仍保持一致结构。
	reg := NewRegistry(RegistryOptions{})
	meta := validMeta(MetaSurfaceAPI)
	if err := reg.Register(meta, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	New(Options{LogSampleRate: 0}).Wrap(reg).ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "http://example.test/api/v1/test", nil))
	if rec.Code != 405 || rec.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("405 = %d Allow=%q", rec.Code, rec.Header().Get("Allow"))
	}
	var env core.Envelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil || env.Code != "METHOD_NOT_ALLOWED" {
		t.Fatalf("405 envelope = %s err=%v", rec.Body.String(), err)
	}
}

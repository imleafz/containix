package httpx

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/imleafz/containix/internal/core"
)

const streamTestSessionToken = "cnxs_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

func streamTestAuth() *recordingAuth {
	return &recordingAuth{fn: func(_ context.Context, r *http.Request, _ RouteMeta, mode AuthMethod) (Principal, error) {
		switch mode {
		case AuthMethodSession:
			if c, err := r.Cookie(sessionCookieName); err == nil && c.Value == streamTestSessionToken {
				return Principal{Method: AuthMethodSession, ActorType: "user", ActorID: "u1", PrincipalID: "s1"}, nil
			}
		case AuthMethodMachineToken:
			if r.Header.Get("Authorization") == "Bearer machine-token" {
				return Principal{Method: AuthMethodMachineToken, ActorType: "agent", ActorID: "n1", PrincipalID: "n1"}, nil
			}
		}
		return Principal{}, ErrUnauthenticated
	}}
}

func newStreamTestHandler(t *testing.T, opts Options) (http.Handler, *recordingAuth) {
	t.Helper()
	auth := streamTestAuth()
	reg := NewRegistry(RegistryOptions{Logger: opts.Logger, PublicOrigin: opts.PublicOrigin, Services: GateServices{Authenticator: auth}})
	sse := validMeta(MetaSurfaceSSE)
	sse.ID, sse.Path, sse.OperationID = "api.test.events", "/api/v1/test/events", "testEvents"
	sse.Scope = MetaScopeNone
	ws := validMeta(MetaSurfaceWS)
	ws.ID, ws.Path = "api.test.exec", "/api/v1/test/exec"
	ws.OperationID = "testExec"
	machine := validMeta(MetaSurfaceWS)
	machine.ID, machine.Path, machine.OperationID = "api.agent.tunnel", "/api/v1/agent/tunnel", "agentTunnel"
	machine.Auth = MetaAuthMachineToken
	for _, meta := range []RouteMeta{sse, ws, machine} {
		if err := meta.Validate(); err != nil {
			t.Fatalf("invalid stream meta %s: %v", meta.ID, err)
		}
		if err := reg.Register(meta, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("stream-ok"))
		})); err != nil {
			t.Fatal(err)
		}
	}
	return New(opts).Wrap(reg), auth
}

func streamRequest(method, target string, headers map[string]string, cookies ...*http.Cookie) *http.Request {
	req := httptest.NewRequest(method, target, nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	for k, v := range headers {
		if strings.EqualFold(k, "Origin") || strings.EqualFold(k, "Sec-Fetch-Site") {
			req.Header.Add(k, v)
			continue
		}
		req.Header.Set(k, v)
	}
	return req
}

func decodeStreamError(t *testing.T, rec *httptest.ResponseRecorder, wantStatus int, wantCode core.Code) {
	t.Helper()
	if rec.Code != wantStatus {
		t.Fatalf("status = %d, want %d body=%s", rec.Code, wantStatus, rec.Body.String())
	}
	var env core.Envelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil || env.Code != wantCode || env.Success {
		t.Fatalf("envelope = %+v err=%v body=%s", env, err, rec.Body.String())
	}
	for k := range rec.Header() {
		if strings.HasPrefix(k, "Access-Control-") {
			t.Fatalf("unexpected CORS header %s", k)
		}
	}
}

func TestSSEHandshakeValidation(t *testing.T) {
	logger, _ := newTestLogger(t)
	h, _ := newStreamTestHandler(t, Options{Logger: logger, LogSampleRate: 0, PublicOrigin: "https://app.example.com"})
	sessionCookie := &http.Cookie{Name: sessionCookieName, Value: streamTestSessionToken}

	cases := []struct {
		name       string
		target     string
		headers    map[string]string
		cookies    []*http.Cookie
		wantStatus int
		wantCode   core.Code
	}{
		{"valid https session without origin", "https://app.example.com/api/v1/test/events", nil, []*http.Cookie{sessionCookie}, 200, ""},
		{"valid matching origin", "https://app.example.com/api/v1/test/events", map[string]string{"Origin": "https://app.example.com"}, []*http.Cookie{sessionCookie}, 200, ""},
		{"origin default port normalized", "https://app.example.com/api/v1/test/events", map[string]string{"Origin": "https://app.example.com:443"}, []*http.Cookie{sessionCookie}, 200, ""},
		{"cross origin rejected", "https://app.example.com/api/v1/test/events", map[string]string{"Origin": "https://evil.example"}, []*http.Cookie{sessionCookie}, 403, core.CodeCSRFailed},
		{"origin null rejected", "https://app.example.com/api/v1/test/events", map[string]string{"Origin": "null"}, []*http.Cookie{sessionCookie}, 403, core.CodeCSRFailed},
		{"origin suffix rejected", "https://app.example.com/api/v1/test/events", map[string]string{"Origin": "https://app.example.com.evil.example"}, []*http.Cookie{sessionCookie}, 403, core.CodeCSRFailed},
		{"origin multiple rejected", "https://app.example.com/api/v1/test/events", map[string]string{"Origin": "https://app.example.com"}, []*http.Cookie{sessionCookie}, 403, core.CodeCSRFailed}, // updated below with duplicate header
		{"referer matching accepted", "https://app.example.com/api/v1/test/events", map[string]string{"Referer": "https://app.example.com/page"}, []*http.Cookie{sessionCookie}, 200, ""},
		{"referer cross origin rejected", "https://app.example.com/api/v1/test/events", map[string]string{"Referer": "https://evil.example/page"}, []*http.Cookie{sessionCookie}, 403, core.CodeCSRFailed},
		{"fetch metadata cross-site rejected", "https://app.example.com/api/v1/test/events", map[string]string{"Sec-Fetch-Site": "cross-site"}, []*http.Cookie{sessionCookie}, 403, core.CodeCSRFailed},
		{"fetch metadata same-site rejected", "https://app.example.com/api/v1/test/events", map[string]string{"Sec-Fetch-Site": "same-site"}, []*http.Cookie{sessionCookie}, 403, core.CodeCSRFailed},
		{"fetch metadata same-origin accepted", "https://app.example.com/api/v1/test/events", map[string]string{"Sec-Fetch-Site": "same-origin"}, []*http.Cookie{sessionCookie}, 200, ""},
		{"fetch metadata none accepted", "https://app.example.com/api/v1/test/events", map[string]string{"Sec-Fetch-Site": "none"}, []*http.Cookie{sessionCookie}, 200, ""},
		{"unauthenticated 401 no challenge", "https://app.example.com/api/v1/test/events", nil, nil, 401, core.CodeUnauthenticated},
		{"api key bearer not accepted", "https://app.example.com/api/v1/test/events", map[string]string{"Authorization": "Bearer cnx_test"}, nil, 401, core.CodeUnauthenticated},
		{"query token not accepted", "https://app.example.com/api/v1/test/events?token=cnx_test&access_token=evil", nil, nil, 401, core.CodeUnauthenticated},
		{"cookie plus bearer mixed", "https://app.example.com/api/v1/test/events", map[string]string{"Authorization": "Bearer machine-token"}, []*http.Cookie{sessionCookie}, 401, core.CodeUnauthenticated},
		{"insecure http non-loopback rejected", "http://app.example.com/api/v1/test/events", nil, []*http.Cookie{sessionCookie}, 403, core.CodeCSRFailed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := streamRequest(http.MethodGet, tc.target, tc.headers, tc.cookies...)
			if tc.name == "origin multiple rejected" {
				req.Header.Add("Origin", "https://evil.example")
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if tc.wantStatus == 200 {
				if rec.Code != 200 || rec.Body.String() != "stream-ok" {
					t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
				}
				if rec.Header().Get("WWW-Authenticate") != "" {
					t.Fatalf("unexpected challenge on SSE: %v", rec.Header())
				}
			} else {
				decodeStreamError(t, rec, tc.wantStatus, tc.wantCode)
				if tc.wantStatus == 401 && rec.Header().Get("WWW-Authenticate") != "" {
					t.Fatalf("SSE 401 must not send Bearer challenge: %v", rec.Header())
				}
			}
		})
	}

	// 本地开发回环 http（PublicOrigin 未配置）允许，http 非回环仍拒绝。
	hLocal, _ := newStreamTestHandler(t, Options{Logger: logger, LogSampleRate: 0})
	for _, headers := range []map[string]string{
		nil,
		{"Origin": "http://localhost:8090"},
	} {
		req := streamRequest(http.MethodGet, "http://localhost:8090/api/v1/test/events", headers, sessionCookie)
		req.RemoteAddr = "127.0.0.1:12345"
		rec := httptest.NewRecorder()
		hLocal.ServeHTTP(rec, req)
		if rec.Code != 200 {
			t.Fatalf("localhost SSE headers=%v status=%d body=%s", headers, rec.Code, rec.Body.String())
		}
	}
	// Host=localhost 但直连 peer 非回环：不得享受本地开发例外。
	reqLocal := streamRequest(http.MethodGet, "http://localhost:8090/api/v1/test/events", nil, sessionCookie)
	reqLocal.RemoteAddr = "203.0.113.9:1234"
	recLocal := httptest.NewRecorder()
	hLocal.ServeHTTP(recLocal, reqLocal)
	decodeStreamError(t, recLocal, 403, core.CodeCSRFailed)

	// 受信代理提供 https/host：合法同源 Origin 通过；非受信直连伪造转发头不生效。
	trusted := mustCIDR(t, "10.0.0.0/8")
	hProxy, _ := newStreamTestHandler(t, Options{Logger: logger, LogSampleRate: 0, TrustedProxies: trusted})
	req := httptest.NewRequest(http.MethodGet, "http://internal.local/api/v1/test/events", nil)
	req.RemoteAddr = "10.0.0.5:1234"
	req.AddCookie(sessionCookie)
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Host", "app.example.com")
	req.Header.Set("Origin", "https://app.example.com")
	rec := httptest.NewRecorder()
	hProxy.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("trusted proxy SSE = %d body=%s", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest(http.MethodGet, "http://internal.local/api/v1/test/events", nil)
	req.RemoteAddr = "203.0.113.9:1234"
	req.AddCookie(sessionCookie)
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Host", "app.example.com")
	req.Header.Set("Origin", "https://app.example.com")
	rec = httptest.NewRecorder()
	hProxy.ServeHTTP(rec, req)
	decodeStreamError(t, rec, 403, core.CodeCSRFailed)
}

func TestWebSocketHandshakeValidation(t *testing.T) {
	logger, _ := newTestLogger(t)
	h, _ := newStreamTestHandler(t, Options{Logger: logger, LogSampleRate: 0, PublicOrigin: "https://app.example.com"})
	sessionCookie := &http.Cookie{Name: sessionCookieName, Value: streamTestSessionToken}

	cases := []struct {
		name       string
		target     string
		headers    map[string]string
		cookies    []*http.Cookie
		wantStatus int
		wantCode   core.Code
	}{
		{"valid session exact origin https", "https://app.example.com/api/v1/test/exec", map[string]string{"Origin": "https://app.example.com"}, []*http.Cookie{sessionCookie}, 200, ""},
		{"origin missing rejected", "https://app.example.com/api/v1/test/exec", nil, []*http.Cookie{sessionCookie}, 403, core.CodeCSRFailed},
		{"origin null rejected", "https://app.example.com/api/v1/test/exec", map[string]string{"Origin": "null"}, []*http.Cookie{sessionCookie}, 403, core.CodeCSRFailed},
		{"origin cross rejected", "https://app.example.com/api/v1/test/exec", map[string]string{"Origin": "https://evil.example"}, []*http.Cookie{sessionCookie}, 403, core.CodeCSRFailed},
		{"origin prefix rejected", "https://app.example.com/api/v1/test/exec", map[string]string{"Origin": "https://evil-app.example.com"}, []*http.Cookie{sessionCookie}, 403, core.CodeCSRFailed},
		{"referer does not replace origin", "https://app.example.com/api/v1/test/exec", map[string]string{"Referer": "https://app.example.com/page"}, []*http.Cookie{sessionCookie}, 403, core.CodeCSRFailed},
		{"fetch metadata cross-site rejected", "https://app.example.com/api/v1/test/exec", map[string]string{"Origin": "https://app.example.com", "Sec-Fetch-Site": "cross-site"}, []*http.Cookie{sessionCookie}, 403, core.CodeCSRFailed},
		{"fetch metadata same-site rejected", "https://app.example.com/api/v1/test/exec", map[string]string{"Origin": "https://app.example.com", "Sec-Fetch-Site": "same-site"}, []*http.Cookie{sessionCookie}, 403, core.CodeCSRFailed},
		{"fetch metadata same-origin accepted", "https://app.example.com/api/v1/test/exec", map[string]string{"Origin": "https://app.example.com", "Sec-Fetch-Site": "same-origin"}, []*http.Cookie{sessionCookie}, 200, ""},
		{"unauthenticated 401 no challenge", "https://app.example.com/api/v1/test/exec", map[string]string{"Origin": "https://app.example.com"}, nil, 401, core.CodeUnauthenticated},
		{"query token not accepted", "https://app.example.com/api/v1/test/exec?token=cnx_test", map[string]string{"Origin": "https://app.example.com"}, nil, 401, core.CodeUnauthenticated},
		{"subprotocol token not accepted", "https://app.example.com/api/v1/test/exec", map[string]string{"Origin": "https://app.example.com", "Sec-WebSocket-Protocol": "cnx_test"}, nil, 401, core.CodeUnauthenticated},
		{"cookie plus bearer mixed", "https://app.example.com/api/v1/test/exec", map[string]string{"Origin": "https://app.example.com", "Authorization": "Bearer machine-token"}, []*http.Cookie{sessionCookie}, 401, core.CodeUnauthenticated},
		{"insecure http non-loopback rejected", "http://app.example.com/api/v1/test/exec", map[string]string{"Origin": "http://app.example.com"}, []*http.Cookie{sessionCookie}, 403, core.CodeCSRFailed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := streamRequest(http.MethodGet, tc.target, tc.headers, tc.cookies...)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if tc.wantStatus == 200 {
				if rec.Code != 200 || rec.Body.String() != "stream-ok" {
					t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
				}
				if rec.Header().Get("WWW-Authenticate") != "" {
					t.Fatalf("unexpected challenge on WS: %v", rec.Header())
				}
			} else {
				decodeStreamError(t, rec, tc.wantStatus, tc.wantCode)
			}
		})
	}

	// 多 Origin 头拒绝。
	req := streamRequest(http.MethodGet, "https://app.example.com/api/v1/test/exec", map[string]string{"Origin": "https://app.example.com"}, sessionCookie)
	req.Header.Add("Origin", "https://app.example.com")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	decodeStreamError(t, rec, 403, core.CodeCSRFailed)

	// 本地开发回环 http（PublicOrigin 未配置）允许，Origin 仍须精确匹配；peer 非回环拒绝。
	hLocal, _ := newStreamTestHandler(t, Options{Logger: logger, LogSampleRate: 0})
	req = streamRequest(http.MethodGet, "http://localhost:8090/api/v1/test/exec", map[string]string{"Origin": "http://localhost:8090"}, sessionCookie)
	req.RemoteAddr = "127.0.0.1:12345"
	rec = httptest.NewRecorder()
	hLocal.ServeHTTP(rec, req)
	if rec.Code != 200 || rec.Body.String() != "stream-ok" {
		t.Fatalf("localhost WS status=%d body=%s", rec.Code, rec.Body.String())
	}
	req = streamRequest(http.MethodGet, "http://localhost:8090/api/v1/test/exec", map[string]string{"Origin": "http://evil.example"}, sessionCookie)
	req.RemoteAddr = "127.0.0.1:12345"
	rec = httptest.NewRecorder()
	hLocal.ServeHTTP(rec, req)
	decodeStreamError(t, rec, 403, core.CodeCSRFailed)
	req = streamRequest(http.MethodGet, "http://localhost:8090/api/v1/test/exec", map[string]string{"Origin": "http://localhost:8090"}, sessionCookie)
	req.RemoteAddr = "203.0.113.9:1234"
	rec = httptest.NewRecorder()
	hLocal.ServeHTTP(rec, req)
	decodeStreamError(t, rec, 403, core.CodeCSRFailed)
}

func TestMachineWebSocketException(t *testing.T) {
	logger, _ := newTestLogger(t)
	h, _ := newStreamTestHandler(t, Options{Logger: logger, LogSampleRate: 0, PublicOrigin: "https://app.example.com"})
	bearer := map[string]string{"Authorization": "Bearer machine-token"}
	sessionCookie := &http.Cookie{Name: sessionCookieName, Value: streamTestSessionToken}

	// 有效 Bearer：无 Origin 通过；任意 Origin 不影响认证且通过。
	for _, headers := range []map[string]string{
		bearer,
		{"Authorization": "Bearer machine-token", "Origin": "https://evil.example"},
		{"Authorization": "Bearer machine-token", "Origin": "null"},
	} {
		req := streamRequest(http.MethodGet, "https://app.example.com/api/v1/agent/tunnel", headers)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != 200 || rec.Body.String() != "stream-ok" {
			t.Fatalf("machine WS headers=%v status=%d body=%s", headers, rec.Code, rec.Body.String())
		}
	}
	// 缺少/错误 Bearer：401 + Bearer challenge（API/机器端点）。
	for _, headers := range []map[string]string{
		nil,
		{"Authorization": "Bearer wrong"},
	} {
		req := streamRequest(http.MethodGet, "https://app.example.com/api/v1/agent/tunnel", headers)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		decodeStreamError(t, rec, 401, core.CodeUnauthenticated)
		if rec.Header().Get("WWW-Authenticate") != core.BearerChallenge {
			t.Fatalf("machine WS 401 challenge = %q", rec.Header().Get("WWW-Authenticate"))
		}
	}
	// Cookie 不得作为机器端点凭据，也不得与 Bearer 混用。
	req := streamRequest(http.MethodGet, "https://app.example.com/api/v1/agent/tunnel", nil, sessionCookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	decodeStreamError(t, rec, 401, core.CodeUnauthenticated)

	req = streamRequest(http.MethodGet, "https://app.example.com/api/v1/agent/tunnel", bearer, sessionCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	decodeStreamError(t, rec, 401, core.CodeUnauthenticated)

	// 机器端点同样要求安全传输（回环开发例外）。
	req = streamRequest(http.MethodGet, "http://app.example.com/api/v1/agent/tunnel", bearer)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	decodeStreamError(t, rec, 403, core.CodeCSRFailed)

	req = streamRequest(http.MethodGet, "http://localhost:8090/api/v1/agent/tunnel", bearer)
	req.RemoteAddr = "127.0.0.1:12345"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("machine WS localhost = %d body=%s", rec.Code, rec.Body.String())
	}
	req = streamRequest(http.MethodGet, "http://localhost:8090/api/v1/agent/tunnel", bearer)
	req.RemoteAddr = "203.0.113.9:1234"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	decodeStreamError(t, rec, 403, core.CodeCSRFailed)
}

func TestStreamHandshakeValidatorsAndMiddleware(t *testing.T) {
	policy := OriginPolicy{PublicOrigin: "https://app.example.com"}
	sseMeta := validMeta(MetaSurfaceSSE)
	wsMeta := validMeta(MetaSurfaceWS)
	sessionPrincipal := Principal{Method: AuthMethodSession, ActorType: "user", ActorID: "u1", PrincipalID: "s1"}

	buildReq := func(method, target string, meta RouteMeta, principal Principal, headers map[string]string) *http.Request {
		req := httptest.NewRequest(method, target, nil)
		if principal.Method == AuthMethodSession {
			req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: streamTestSessionToken})
		}
		ctx := req.Context()
		ctx = contextWithRouteMeta(ctx, meta)
		ctx = contextWithOriginPolicy(ctx, policy)
		if principal.Authenticated() {
			ctx = contextWithPrincipal(ctx, principal)
		}
		req = req.WithContext(ctx)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		return req
	}
	// 导出校验函数：Origin 缺失 SSE 通过；WS 缺失拒绝。
	req := buildReq(http.MethodGet, "https://app.example.com/api/v1/stream", sseMeta, sessionPrincipal, nil)
	if err := ValidateSSEHandshake(req); err != nil {
		t.Fatalf("SSE missing origin should pass: %v", err)
	}
	req = buildReq(http.MethodGet, "https://app.example.com/api/v1/socket", wsMeta, sessionPrincipal, nil)
	if err := ValidateWebSocketHandshake(req); core.CodeOf(err) != core.CodeCSRFailed {
		t.Fatalf("WS missing origin err = %v, want CSRF_FAILED", err)
	}
	req = buildReq(http.MethodGet, "https://app.example.com/api/v1/socket", wsMeta, sessionPrincipal, map[string]string{"Origin": "https://app.example.com"})
	if err := ValidateWebSocketHandshake(req); err != nil {
		t.Fatalf("WS matching origin err = %v", err)
	}
	// 中间件独立可用：失败写出 403 JSON 外壳且不调用 handler。
	called := false
	mw := SSEHandshakeMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusNoContent)
	}))
	req = buildReq(http.MethodGet, "https://app.example.com/api/v1/stream", sseMeta, sessionPrincipal, map[string]string{"Origin": "https://evil.example"})
	rec := httptest.NewRecorder()
	mw.ServeHTTP(rec, req)
	if called || rec.Code != 403 {
		t.Fatalf("SSE middleware cross-origin = %d called=%v", rec.Code, called)
	}
	wsMW := WebSocketHandshakeMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusNoContent)
	}))
	req = buildReq(http.MethodGet, "https://app.example.com/api/v1/socket", wsMeta, sessionPrincipal, map[string]string{"Origin": "https://app.example.com"})
	rec = httptest.NewRecorder()
	wsMW.ServeHTTP(rec, req)
	if !called || rec.Code != http.StatusNoContent {
		t.Fatalf("WS middleware valid = %d called=%v", rec.Code, called)
	}
	// 路由元数据缺失 fail-closed。
	req = httptest.NewRequest(http.MethodGet, "https://app.example.com/api/v1/stream", nil)
	rec = httptest.NewRecorder()
	mw.ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Fatalf("middleware without route meta = %d, want 403", rec.Code)
	}

	if got := NormalizeWebSocketProtocolTokens([]string{" containix.exec.binary.v1 , other ", "third"}); strings.Join(got, ",") != "containix.exec.binary.v1,other,third" {
		t.Fatalf("NormalizeWebSocketProtocolTokens = %v", got)
	}
}

func TestOriginPolicySecureTransportAndFetchMetadataHelpers(t *testing.T) {
	for _, tc := range []struct {
		target string
		remote string
		want   bool
	}{
		{"https://app.example.com/", "203.0.113.9:1234", true},
		{"http://localhost:8090/", "127.0.0.1:12345", true},
		{"http://127.0.0.1:8090/", "127.0.0.1:12345", true},
		{"http://[::1]:8090/", "[::1]:12345", true},
		{"http://localhost:8090/", "203.0.113.9:1234", false},
		{"http://127.0.0.1:8090/", "203.0.113.9:1234", false},
		{"http://app.example.com/", "127.0.0.1:12345", false},
		{"http://app.example.com/", "203.0.113.9:1234", false},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.target, nil)
		req.RemoteAddr = tc.remote
		if got := IsSecureRequest(req); got != tc.want {
			t.Errorf("IsSecureRequest(%s, remote=%s) = %v, want %v", tc.target, tc.remote, got, tc.want)
		}
	}
	req := httptest.NewRequest(http.MethodPost, "http://app.example.com/", nil)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	if !FetchMetadataSameOrigin(req) {
		t.Fatal("same-origin fetch metadata rejected")
	}
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	if FetchMetadataSameOrigin(req) {
		t.Fatal("cross-site fetch metadata accepted")
	}
	req.Header.Add("Sec-Fetch-Site", "none")
	if FetchMetadataSameOrigin(req) {
		t.Fatal("multiple fetch metadata headers accepted")
	}
}

func TestTrustedProxyResolvedClientInfoFeedsRateLimitAndAudit(t *testing.T) {
	logger, _ := newTestLogger(t)
	trusted := mustCIDR(t, "10.0.0.0/8")
	var limiterInfo []ClientInfo
	limiter := &rateLimitRecorder{pre: func(_ context.Context, _ *http.Request, _ RouteMeta, info ClientInfo) RateLimitResult {
		limiterInfo = append(limiterInfo, info)
		return RateLimitResult{Allowed: true}
	}}
	audit := &auditRecorder{}
	meta := validMeta(MetaSurfaceAPI)
	meta.ID, meta.OperationID, meta.Path = "api.test.audit", "testAudit", "/api/v1/audit-test"
	meta.Auth = MetaAuthSession
	meta.Audit = []string{AuditTokenAuth}
	meta.RateLimit = MetaRateLimitAPIDefault
	auth := &recordingAuth{fn: func(context.Context, *http.Request, RouteMeta, AuthMethod) (Principal, error) {
		return Principal{}, ErrUnauthenticated
	}}
	reg := NewRegistry(RegistryOptions{Logger: logger, Services: GateServices{
		Authenticator: auth, RateLimiter: limiter, AuditSink: audit,
	}})
	if err := reg.Register(meta, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })); err != nil {
		t.Fatal(err)
	}
	h := New(Options{Logger: logger, LogSampleRate: 0, TrustedProxies: trusted}).Wrap(reg)
	invalidSession := &http.Cookie{Name: sessionCookieName, Value: "cnxs_" + strings.Repeat("A", 43)}

	cases := []struct {
		name        string
		remote      string
		headers     map[string]string
		wantIP      string
		wantTrusted bool
	}{
		{
			name:   "trusted proxy chain skips trusted hops and ignores spoofed leftmost",
			remote: "10.0.0.5:1234",
			headers: map[string]string{
				"X-Forwarded-For":   "1.2.3.4, 203.0.113.7, 10.0.0.8",
				"X-Forwarded-Proto": "https",
				"X-Forwarded-Host":  "app.example.com",
			},
			wantIP:      "203.0.113.7",
			wantTrusted: true,
		},
		{
			name:   "untrusted direct peer ignores forged forwarding headers",
			remote: "198.51.100.10:1234",
			headers: map[string]string{
				"X-Forwarded-For":   "203.0.113.7",
				"X-Forwarded-Proto": "https",
				"X-Forwarded-Host":  "app.example.com",
			},
			wantIP:      "198.51.100.10",
			wantTrusted: false,
		},
		{
			name:   "trusted proxy malformed XFF falls back to peer",
			remote: "10.0.0.6:1234",
			headers: map[string]string{
				"X-Forwarded-For": "unknown, 203.0.113.9",
			},
			wantIP:      "10.0.0.6",
			wantTrusted: true,
		},
		{
			name:   "trusted proxy Forwarded takes precedence",
			remote: "10.0.0.7:1234",
			headers: map[string]string{
				"Forwarded":         `for=203.0.113.50;proto=https;host=app.example.com`,
				"X-Forwarded-For":   "198.51.100.1",
				"X-Forwarded-Host":  "evil.example",
				"X-Forwarded-Proto": "http",
			},
			wantIP:      "203.0.113.50",
			wantTrusted: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			limiterInfo = nil
			audit.events = nil
			req := httptest.NewRequest(http.MethodGet, "http://internal.local/api/v1/audit-test", nil)
			req.RemoteAddr = tc.remote
			req.AddCookie(invalidSession)
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
			}
			if len(audit.events) != 1 {
				t.Fatalf("audit events = %+v, want 1", audit.events)
			}
			if audit.events[0].ClientIP != tc.wantIP || audit.events[0].Reason != "invalid_session" {
				t.Fatalf("audit event = %+v, want ClientIP %s", audit.events[0], tc.wantIP)
			}
			if len(limiterInfo) != 1 || limiterInfo[0].IPString() != tc.wantIP || limiterInfo[0].TrustedProxy != tc.wantTrusted {
				t.Fatalf("limiter info = %+v, want IP %s trusted=%v", limiterInfo, tc.wantIP, tc.wantTrusted)
			}
		})
	}
}

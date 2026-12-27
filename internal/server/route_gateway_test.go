package server_test

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"encoding/base64"

	"github.com/imleafz/containix/internal/config"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/server"
)

func TestMachineAndInternalRouteAuthRulesAndCoverage(t *testing.T) {
	cfg := serverTestConfig(config.RoleAll)
	cfg.PublicOrigin = "https://app.example.com"
	cfg.InternalToken = config.Secret(token32)
	machineToken := "cnxn_" + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	wrongMachineToken := "cnxn_" + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32))

	internalMeta := httpx.RouteMeta{
		ID: "internal.test.export", OperationID: "", Method: http.MethodGet, Path: "/internal/test/export",
		Surface: httpx.MetaSurfaceInternal, Auth: httpx.MetaAuthInternalToken, Module: "",
		Permission: "", Scope: httpx.MetaScopeNone, CSRF: httpx.MetaCSRFNone, Elevation: httpx.MetaElevationNone,
		Audit: []string{httpx.AuditTokenDenial}, RateLimit: httpx.MetaRateLimitExempt,
		Concurrency: httpx.MetaConcurrencyNone, Idempotency: httpx.MetaIdempotencyNone,
	}
	machineMeta := httpx.RouteMeta{
		ID: "machine.test.get", OperationID: "machineTest", Method: http.MethodGet, Path: "/api/v1/agent/test",
		Surface: httpx.MetaSurfaceMachine, Auth: httpx.MetaAuthMachineToken, Module: "",
		Permission: "", Scope: httpx.MetaScopeNone, CSRF: httpx.MetaCSRFNone, Elevation: httpx.MetaElevationNone,
		Audit: []string{httpx.AuditTokenDenial}, RateLimit: httpx.MetaRateLimitAPIDefault,
		Concurrency: httpx.MetaConcurrencyNone, Idempotency: httpx.MetaIdempotencyNone,
	}
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	sink := &authzTestSink{}
	h, err := server.NewHandler(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)),
		server.WithAssets(testUIAssets()),
		server.WithGateServices(httpx.GateServices{
			Authenticator: testAuthFunc(func(_ context.Context, r *http.Request, _ httpx.RouteMeta, mode httpx.AuthMethod) (httpx.Principal, error) {
				if mode != httpx.AuthMethodMachineToken {
					return httpx.Principal{}, httpx.ErrUnauthenticated
				}
				token, ok := httpx.ParseBearerToken(r)
				if !ok || token != machineToken {
					return httpx.Principal{}, httpx.ErrUnauthenticated
				}
				return httpx.Principal{Method: httpx.AuthMethodMachineToken, ActorType: "agent", ActorID: "node-1", PrincipalID: "node-1"}, nil
			}),
			AuditSink: sink,
		}),
		server.WithRouteSetup(func(reg *httpx.Registry) error {
			if err := reg.Register(internalMeta, okHandler); err != nil {
				return err
			}
			return reg.Register(machineMeta, okHandler)
		}),
	)
	if err != nil {
		t.Fatalf("NewHandler synthetic machine/internal routes: %v", err)
	}

	// internal 路由：仅接受 X-Containix-Internal-Token；缺失/错误 401 JSON 外壳，
	// 非 Bearer 认证不带 WWW-Authenticate；错误令牌按格式合法记录认证失败审计。
	rec := do(h, http.MethodGet, "/internal/test/export", nil)
	if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") != "" {
		t.Fatalf("internal missing token = %d challenge=%q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}
	if env := decodeServerEnvelope(t, rec); env.Code != core.CodeUnauthenticated {
		t.Fatalf("internal missing token envelope = %+v", env)
	}
	if len(sink.snapshot()) != 0 {
		t.Fatalf("missing internal token wrote audit: %+v", sink.snapshot())
	}
	rec = do(h, http.MethodGet, "/internal/test/export", map[string]string{"X-Containix-Internal-Token": "wrong-token"})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("internal wrong token = %d body=%s", rec.Code, rec.Body.String())
	}
	events := sink.snapshot()
	if len(events) != 1 || events[0].Outcome != "auth_failed" || events[0].Reason != "invalid_internal_token" || events[0].RouteID != internalMeta.ID {
		t.Fatalf("internal wrong token audit = %+v", events)
	}
	sink.reset()
	rec = do(h, http.MethodGet, "/internal/test/export", map[string]string{"X-Containix-Internal-Token": token32})
	if rec.Code != http.StatusOK {
		t.Fatalf("internal valid token = %d body=%s", rec.Code, rec.Body.String())
	}
	// 混合凭据（Cookie + internal token）一律 401（即使 token 正确）。
	req := httptest.NewRequest(http.MethodGet, "https://app.example.com/internal/test/export", nil)
	req.AddCookie(&http.Cookie{Name: "__Host-containix_session", Value: "cnxs_" + strings.Repeat("A", 43)})
	req.Header.Set("X-Containix-Internal-Token", token32)
	mixedRec := httptest.NewRecorder()
	h.ServeHTTP(mixedRec, req)
	if mixedRec.Code != http.StatusUnauthorized {
		t.Fatalf("internal mixed credentials = %d body=%s", mixedRec.Code, mixedRec.Body.String())
	}
	if events := sink.snapshot(); len(events) != 1 || events[0].Reason != "mixed_credentials" || events[0].CredentialKind != "internal_token" {
		t.Fatalf("internal mixed credentials audit = %+v", events)
	}

	// machine 路由：仅接受 Bearer 机器凭据；缺失/错误/合法格式未知 401 + Bearer 挑战。
	sink.reset()
	rec = do(h, http.MethodGet, "/api/v1/agent/test", nil)
	if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") != core.BearerChallenge {
		t.Fatalf("machine missing token = %d challenge=%q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}
	if len(sink.snapshot()) != 0 {
		t.Fatalf("missing machine token wrote audit: %+v", sink.snapshot())
	}
	rec = do(h, http.MethodGet, "/api/v1/agent/test", map[string]string{"Authorization": "Bearer " + wrongMachineToken})
	if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") != core.BearerChallenge {
		t.Fatalf("machine wrong valid-format token = %d challenge=%q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}
	events = sink.snapshot()
	if len(events) != 1 || events[0].Reason != "invalid_machine_token" || events[0].CredentialKind != "machine_token" || events[0].RouteID != machineMeta.ID {
		t.Fatalf("machine wrong token audit = %+v", events)
	}
	sink.reset()
	rec = do(h, http.MethodGet, "/api/v1/agent/test", map[string]string{"Authorization": "Bearer " + machineToken})
	if rec.Code != http.StatusOK {
		t.Fatalf("machine valid token = %d body=%s", rec.Code, rec.Body.String())
	}
	// 机器端点不接受会话 Cookie；混合 401。
	req = httptest.NewRequest(http.MethodGet, "https://app.example.com/api/v1/agent/test", nil)
	req.AddCookie(&http.Cookie{Name: "__Host-containix_session", Value: "cnxs_" + strings.Repeat("A", 43)})
	req.Header.Set("Authorization", "Bearer "+machineToken)
	mixedRec = httptest.NewRecorder()
	h.ServeHTTP(mixedRec, req)
	if mixedRec.Code != http.StatusUnauthorized || mixedRec.Header().Get("WWW-Authenticate") != core.BearerChallenge {
		t.Fatalf("machine mixed credentials = %d challenge=%q", mixedRec.Code, mixedRec.Header().Get("WWW-Authenticate"))
	}
	events = sink.snapshot()
	if len(events) != 1 || events[0].Reason != "mixed_credentials" || events[0].CredentialKind != "machine_token" {
		t.Fatalf("machine mixed credentials audit = %+v", events)
	}

	// 启动覆盖门禁：新增已认证平台作用域路由未声明 permission/例外 -> NewHandler fail-closed。
	badMeta := httpx.RouteMeta{
		ID: "api.test.undocumented", OperationID: "testUndocumented", Method: http.MethodGet, Path: "/api/v1/undocumented",
		Surface: httpx.MetaSurfaceAPI, Auth: httpx.MetaAuthSessionOrAPIKey, Module: "",
		Permission: "", Scope: httpx.MetaScopePlatform, CSRF: httpx.MetaCSRFNone, Elevation: httpx.MetaElevationNone,
		Audit: []string{httpx.AuditTokenDenial}, RateLimit: httpx.MetaRateLimitAPIDefault,
		Concurrency: httpx.MetaConcurrencyNone, Idempotency: httpx.MetaIdempotencyNone,
	}
	_, err = server.NewHandler(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)),
		server.WithAssets(testUIAssets()),
		server.WithRouteSetup(func(reg *httpx.Registry) error {
			return reg.Register(badMeta, okHandler)
		}),
	)
	if err == nil || !strings.Contains(err.Error(), "route coverage check failed") || !strings.Contains(err.Error(), badMeta.ID) {
		t.Fatalf("undocumented route startup err = %v, want route coverage failure for %s", err, badMeta.ID)
	}
	// 启动覆盖门禁：machine 路由缺权限/认证或元数据非法同样 fail-closed。
	badMachine := machineMeta
	badMachine.ID, badMachine.OperationID, badMachine.Path = "machine.test.bad", "machineBad", "/api/v1/agent/bad"
	badMachine.Scope = httpx.MetaScopePlatform
	_, err = server.NewHandler(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)),
		server.WithAssets(testUIAssets()),
		server.WithRouteSetup(func(reg *httpx.Registry) error {
			return reg.Register(badMachine, okHandler)
		}),
	)
	if err == nil || !strings.Contains(err.Error(), "route coverage check failed") {
		t.Fatalf("bad machine route startup err = %v, want route coverage failure", err)
	}

	// 确认机器/内部路由不出现在公开 OpenAPI 契约元数据面（InOpenAPI 派生）。
	if internalMeta.InOpenAPI() {
		t.Fatal("internal route must not enter public OpenAPI")
	}
	if !machineMeta.InOpenAPI() {
		t.Fatal("machine route must enter public OpenAPI contract")
	}
}

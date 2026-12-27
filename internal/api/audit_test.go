package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/imleafz/containix/internal/api"
	"github.com/imleafz/containix/internal/audit"
	"github.com/imleafz/containix/internal/contract"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/metrics"
	"github.com/imleafz/containix/internal/testutil/testdb"
)

func TestAuditEndpointsDualDialect(t *testing.T) {
	testdb.EachDialect(t, func(t *testing.T, d *testdb.DB) {
		ctx := context.Background()
		st := d.Open(t)
		base := metrics.NewBaseline("test", "all", "1.27.5")
		writer, err := audit.NewWriter(st, audit.WriterOptions{ReplicaID: "replica-api-test", Metrics: base})
		if err != nil {
			t.Fatal(err)
		}
		signer, err := audit.NewCursorSigner(nil)
		if err != nil {
			t.Fatal(err)
		}
		svc := &audit.Service{DB: st, CursorSigner: signer}
		sink := &audit.Sink{Writer: writer}
		if _, err := writer.Record(ctx, audit.Entry{
			Action: string(audit.ActionAPIKeyFailed), ActorType: audit.ActorAnonymous,
			RequestID: "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a11",
			Details:   map[string]any{"reason": "invalid_api_key", "token_prefix": "cnx_12345678"},
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Record(ctx, audit.Entry{
			Action: string(audit.ActionSettingsUpdated), ActorType: audit.ActorUser,
			ActorID:      ptrString("019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a12"),
			ResourceType: string(audit.ResourceSettings), ResourceID: "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a13",
			Details: map[string]any{"password": "must-not-leak"},
		}); err != nil {
			t.Fatal(err)
		}

		reg := httpx.NewRegistry(httpx.RegistryOptions{Services: httpx.GateServices{
			Authenticator: authFunc(func(_ context.Context, r *http.Request, _ httpx.RouteMeta, mode httpx.AuthMethod) (httpx.Principal, error) {
				if mode == httpx.AuthMethodAPIKey && r.Header.Get("Authorization") == "Bearer cnx_test" {
					return httpx.Principal{Method: httpx.AuthMethodAPIKey, ActorType: "api_key", ActorID: "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a12"}, nil
				}
				return httpx.Principal{}, httpx.ErrUnauthenticated
			}),
			Authorizer: authorizerFunc{authorize: func(_ context.Context, _ *http.Request, meta httpx.RouteMeta, _ httpx.Principal) error {
				if meta.Permission == "audit:read" {
					return core.New(core.CodeForbidden)
				}
				return nil
			}},
			AuditSink: sink,
		}})
		if err := api.Register(reg, api.WithAuditService(svc)); err != nil {
			t.Fatal(err)
		}
		h := httpx.New(httpx.Options{LogSampleRate: 0}).Wrap(reg)
		do := func(path string, auth bool) *httptest.ResponseRecorder {
			req := httptest.NewRequest(http.MethodGet, "http://example.test"+path, nil)
			if auth {
				req.Header.Set("Authorization", "Bearer cnx_test")
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			return rec
		}

		// 未认证 401，带 Bearer 挑战头。
		rec := do("/api/v1/audit", false)
		if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Header().Get("WWW-Authenticate"), "Bearer") {
			t.Fatalf("unauthenticated audit list = %d %s", rec.Code, rec.Header().Get("WWW-Authenticate"))
		}
		// 缺 audit:read 403，且经真实 Sink 落库拒绝审计（网关准入 metadata）。
		// 注：本测试 Authorizer 对所有 audit:read 路由拒绝，因此 denial 审计同步写入成功。
		rec = do("/api/v1/audit/actions", true)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("forbidden audit actions = %d %s", rec.Code, rec.Body.String())
		}
		if base.AuditWrites.Value("success") < 1 {
			t.Fatalf("denial audit not persisted: %v", base.AuditWrites.Value("success"))
		}
	})
}

func TestAuditEndpointsSuccessDualDialect(t *testing.T) {
	testdb.EachDialect(t, func(t *testing.T, d *testdb.DB) {
		ctx := context.Background()
		st := d.Open(t)
		writer, err := audit.NewWriter(st, audit.WriterOptions{ReplicaID: "replica-api-ok"})
		if err != nil {
			t.Fatal(err)
		}
		signer, err := audit.NewCursorSigner(nil)
		if err != nil {
			t.Fatal(err)
		}
		svc := &audit.Service{DB: st, CursorSigner: signer}
		id, err := writer.Record(ctx, audit.Entry{
			Action: string(audit.ActionAPIKeyFailed), ActorType: audit.ActorAnonymous,
			RequestID: "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a11",
			Details:   map[string]any{"reason": "invalid_api_key", "token": "cnx_" + strings.Repeat("E", 43)},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Record(ctx, audit.Entry{
			Action: string(audit.ActionSettingsUpdated), ActorType: audit.ActorUser,
			ActorID:      ptrString("019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a12"),
			ResourceType: string(audit.ResourceSettings), ResourceID: "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a13",
			Details: map[string]any{"password": "must-not-leak"},
		}); err != nil {
			t.Fatal(err)
		}

		reg := httpx.NewRegistry(httpx.RegistryOptions{Services: httpx.GateServices{
			Authenticator: authFunc(func(_ context.Context, r *http.Request, _ httpx.RouteMeta, mode httpx.AuthMethod) (httpx.Principal, error) {
				if mode == httpx.AuthMethodAPIKey && r.Header.Get("Authorization") == "Bearer cnx_test" {
					return httpx.Principal{Method: httpx.AuthMethodAPIKey, ActorType: "api_key", ActorID: "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a12"}, nil
				}
				return httpx.Principal{}, httpx.ErrUnauthenticated
			}),
			Authorizer: authorizerFunc{authorize: func(_ context.Context, _ *http.Request, meta httpx.RouteMeta, _ httpx.Principal) error {
				if meta.Permission != "audit:read" {
					t.Fatalf("unexpected permission %q", meta.Permission)
				}
				return nil
			}},
		}})
		if err := api.Register(reg, api.WithAuditService(svc)); err != nil {
			t.Fatal(err)
		}
		h := httpx.New(httpx.Options{LogSampleRate: 0}).Wrap(reg)
		do := func(path string) *httptest.ResponseRecorder {
			req := httptest.NewRequest(http.MethodGet, "http://example.test"+path, nil)
			req.Header.Set("Authorization", "Bearer cnx_test")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			return rec
		}

		// 列表游标分页 + 过滤 + 未知参数 422 + 非法游标 400。
		rec := do("/api/v1/audit?limit=1&action=auth.api_key.failed")
		if rec.Code != http.StatusOK {
			t.Fatalf("list = %d %s", rec.Code, rec.Body.String())
		}
		env := decodeAPIEnvelope(t, rec)
		if env.Code != core.CodeOK || !strings.Contains(string(env.Data), `"mode":"cursor"`) || !strings.Contains(string(env.Data), `"has_more":false`) {
			t.Fatalf("list envelope = %+v", env)
		}
		if strings.Contains(string(env.Data), strings.Repeat("E", 43)) || strings.Contains(string(env.Data), "must-not-leak") {
			t.Fatalf("list leaked secret: %s", env.Data)
		}
		rec = do("/api/v1/audit?bogus=1")
		if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "VALIDATION_ERROR") {
			t.Fatalf("unknown param = %d %s", rec.Code, rec.Body.String())
		}
		rec = do("/api/v1/audit?cursor=not+valid!")
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "INVALID_CURSOR") {
			t.Fatalf("bad cursor = %d %s", rec.Code, rec.Body.String())
		}

		// 详情与枚举。
		rec = do("/api/v1/audit/" + id)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"action":"auth.api_key.failed"`) {
			t.Fatalf("detail = %d %s", rec.Code, rec.Body.String())
		}
		rec = do("/api/v1/audit/" + "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a99")
		if rec.Code != http.StatusNotFound {
			t.Fatalf("missing detail = %d", rec.Code)
		}
		rec = do("/api/v1/audit/actions")
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "auth.api_key.failed") {
			t.Fatalf("actions = %d %s", rec.Code, rec.Body.String())
		}
		rec = do("/api/v1/audit/resource-types")
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "api_key") {
			t.Fatalf("resource-types = %d %s", rec.Code, rec.Body.String())
		}

		// 同步导出兼容入口：csv + ndjson，响应头与脱敏。
		rec = do("/api/v1/audit/export?format=csv")
		if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Disposition"), "attachment;") ||
			!strings.Contains(rec.Header().Get("Content-Type"), "text/csv") ||
			strings.Contains(rec.Body.String(), "must-not-leak") {
			t.Fatalf("csv export = %d %s %s", rec.Code, rec.Header().Get("Content-Disposition"), rec.Body.String())
		}
		rec = do("/api/v1/audit/export?format=ndjson")
		if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Type"), "ndjson") {
			t.Fatalf("ndjson export = %d %s", rec.Code, rec.Header().Get("Content-Type"))
		}
		rec = do("/api/v1/audit/export?format=xml")
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("invalid format = %d", rec.Code)
		}
	})
}

func TestAuditServiceUnavailableDefaultFailClosed(t *testing.T) {
	reg := httpx.NewRegistry(httpx.RegistryOptions{Services: httpx.GateServices{
		Authenticator: authFunc(func(_ context.Context, _ *http.Request, _ httpx.RouteMeta, mode httpx.AuthMethod) (httpx.Principal, error) {
			return httpx.Principal{Method: httpx.AuthMethodAPIKey, ActorType: "api_key", ActorID: "k1"}, nil
		}),
		Authorizer: authorizerFunc{},
	}})
	if err := api.Register(reg); err != nil {
		t.Fatal(err)
	}
	h := httpx.New(httpx.Options{LogSampleRate: 0}).Wrap(reg)
	req := httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/audit", nil)
	req.Header.Set("Authorization", "Bearer cnx_test")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("default audit service = %d %s", rec.Code, rec.Body.String())
	}
	var env core.Envelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil || env.Code != core.CodeServiceUnavailable {
		t.Fatalf("envelope = %+v / %v", env, err)
	}
}

func TestAuditExportJSONMatchesOpenAPISchema(t *testing.T) {
	testdb.EachDialect(t, func(t *testing.T, d *testdb.DB) {
		ctx := context.Background()
		st := d.Open(t)
		writer, err := audit.NewWriter(st, audit.WriterOptions{ReplicaID: "replica-export-contract"})
		if err != nil {
			t.Fatal(err)
		}
		signer, err := audit.NewCursorSigner(nil)
		if err != nil {
			t.Fatal(err)
		}
		svc := &audit.Service{DB: st, CursorSigner: signer}
		if _, err := writer.Record(ctx, audit.Entry{
			Action: string(audit.ActionLoginSuccess), ActorType: audit.ActorUser,
			ActorID:   ptrString("019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a12"),
			RequestID: "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a11",
			Details:   map[string]any{"reason": "login"},
		}); err != nil {
			t.Fatal(err)
		}
		reg := httpx.NewRegistry(httpx.RegistryOptions{Services: httpx.GateServices{
			Authenticator: authFunc(func(_ context.Context, _ *http.Request, _ httpx.RouteMeta, _ httpx.AuthMethod) (httpx.Principal, error) {
				return httpx.Principal{Method: httpx.AuthMethodAPIKey, ActorType: "api_key", ActorID: "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a12"}, nil
			}),
			Authorizer: authorizerFunc{},
		}})
		if err := api.Register(reg, api.WithAuditService(svc)); err != nil {
			t.Fatal(err)
		}
		doc, err := contract.DocumentOf(reg.Snapshot())
		if err != nil {
			t.Fatal(err)
		}
		h := httpx.New(httpx.Options{LogSampleRate: 0}).Wrap(reg)
		req := httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/audit/export?format=json", nil)
		req.Header.Set("Authorization", "Bearer cnx_test")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("export json = %d %s", rec.Code, rec.Body.String())
		}
		var items []audit.LogDTO
		if err := json.Unmarshal(rec.Body.Bytes(), &items); err != nil || len(items) != 1 {
			t.Fatalf("export json body = %s / %v", rec.Body.String(), err)
		}
		input := contract.ResponseInput{
			Method: http.MethodGet, Path: "/api/v1/audit/export", Status: http.StatusOK,
			ContentType: rec.Header().Get("Content-Type"),
			Body:        rec.Body.Bytes(), Headers: rec.Header(),
		}
		if err := doc.ValidateResponse(input); err != nil {
			t.Fatalf("export json response violates OpenAPI schema: %v", err)
		}
	})
}

func ptrString(s string) *string { return &s }

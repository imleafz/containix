package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/imleafz/containix/internal/api"
	"github.com/imleafz/containix/internal/contract"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
)

// TestRegisteredRoutesRespectOpenAPIContract 将实际 handler 响应与 Go 描述符生成的
// OpenAPI 3.2 文档逐字段校验（§7.3 响应契约测试）。
func TestRegisteredRoutesRespectOpenAPIContract(t *testing.T) {
	reg := httpx.NewRegistry(httpx.RegistryOptions{})
	if err := api.Register(reg); err != nil {
		t.Fatal(err)
	}
	h := httpx.New(httpx.Options{}).Wrap(reg)
	doc, err := contract.DocumentOf(reg.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		method string
		path   string
		status int
		header http.Header
	}{
		{"version_ok", http.MethodGet, "/api/v1/version", 200, nil},
		{"version_method_not_allowed", http.MethodPost, "/api/v1/version", 405, nil},
		{"unknown_route_not_found", http.MethodGet, "/api/v1/does-not-exist", 404, nil},
		{"trailing_slash_not_found", http.MethodGet, "/api/v1/version/", 404, nil},
		{"access_surface_unauthenticated", http.MethodGet, "/api/v1/access-surface", 401, nil},
		{"access_surface_unknown_query", http.MethodGet, "/api/v1/access-surface?bogus=1", 401, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, "http://example.test"+tc.path, nil)
			for k, vals := range tc.header {
				for _, v := range vals {
					req.Header.Add(k, v)
				}
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d body=%s", rec.Code, tc.status, rec.Body.String())
			}
			var env core.Envelope
			if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
				t.Fatalf("decode envelope: %v body=%q", err, rec.Body.String())
			}
			if err := env.Validate(); err != nil {
				t.Fatalf("envelope invalid: %v", err)
			}
			pathOnly, _, _ := strings.Cut(tc.path, "?")
			input := contract.ResponseInput{
				Method: tc.method, Path: pathOnly, Status: rec.Code,
				ContentType: rec.Header().Get("Content-Type"),
				Body:        rec.Body.Bytes(), Headers: rec.Header(),
			}
			if err := doc.ValidateEnvelope(input); err != nil {
				t.Fatalf("ValidateEnvelope: %v body=%s", err, rec.Body.String())
			}
			// 有对应 OpenAPI 操作的响应同时按操作级 Schema 校验。
			if tc.status != 405 && tc.status != 404 {
				if err := doc.ValidateResponse(input); err != nil {
					t.Fatalf("ValidateResponse: %v body=%s", err, rec.Body.String())
				}
			}
		})
	}
}

// TestAccessSurfaceSuccessAndValidationErrorRespectContract 用注入的认证/授权服务
// 触发实际 200 与 422 VALIDATION_ERROR 响应，并逐字段对照生成的 OpenAPI 文档校验
// （含 AccessSurfaceData 必填可空 team_id/env_id 与 Error422 ValidationErrorData）。
func TestAccessSurfaceSuccessAndValidationErrorRespectContract(t *testing.T) {
	reg := httpx.NewRegistry(httpx.RegistryOptions{
		Services: httpx.GateServices{
			Authenticator: validAPIKeyAuth(),
			Authorizer: authorizerFunc{surface: func(context.Context, *http.Request, httpx.ScopeSelection, httpx.Principal) (httpx.AccessSurfaceDecision, error) {
				return httpx.AccessSurfaceDecision{HasPlatformRole: true, Permissions: []string{"settings:read"}}, nil
			}},
		},
	})
	if err := api.Register(reg); err != nil {
		t.Fatal(err)
	}
	h := httpx.New(httpx.Options{}).Wrap(reg)
	doc, err := contract.DocumentOf(reg.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, path string
		status     int
		wantFields string
	}{
		{"platform_ok", "/api/v1/access-surface", 200, ""},
		{"scope_conflict_422", "/api/v1/access-surface?team_id=" + testUUIDv7 + "&env_id=" + testUUIDv7, 422, `"field":"team_id","code":"conflict"`},
		{"unknown_parameter_422", "/api/v1/access-surface?unknown_filter=1", 422, `"field":"unknown_filter","code":"unknown_parameter"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "http://example.test"+tc.path, nil)
			req.Header.Set("Authorization", "Bearer cnx_test")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d body=%s", rec.Code, tc.status, rec.Body.String())
			}
			if tc.wantFields != "" && !strings.Contains(rec.Body.String(), tc.wantFields) {
				t.Fatalf("expected %s in body %s", tc.wantFields, rec.Body.String())
			}
			var env core.Envelope
			if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
				t.Fatal(err)
			}
			if err := env.Validate(); err != nil {
				t.Fatalf("envelope invalid: %v", err)
			}
			pathOnly, _, _ := strings.Cut(tc.path, "?")
			if err := doc.ValidateResponse(contract.ResponseInput{
				Method: http.MethodGet, Path: pathOnly, Status: rec.Code,
				ContentType: rec.Header().Get("Content-Type"),
				Body:        rec.Body.Bytes(), Headers: rec.Header(),
			}); err != nil {
				t.Fatalf("ValidateResponse: %v body=%s", err, rec.Body.String())
			}
		})
	}
}

package main

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/imleafz/containix/internal/contract"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/server"
)

func baseline(t *testing.T) ([]byte, []httpx.RouteMeta) {
	t.Helper()
	reg := httpx.NewRegistry(httpx.RegistryOptions{})
	if err := server.RegisterAPIRoutes(reg); err != nil {
		t.Fatal(err)
	}
	routes := reg.Snapshot()
	doc, err := contract.BuildDocument(routes)
	if err != nil {
		t.Fatal(err)
	}
	if problems := Check(doc, doc, routes); len(problems) != 0 {
		t.Fatalf("baseline document must pass: %v", problems)
	}
	return doc, routes
}

func mutateJSON(t *testing.T, base []byte, mutate func(map[string]any)) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(base, &doc); err != nil {
		t.Fatal(err)
	}
	mutate(doc)
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(out, '\n')
}

func opOf(doc map[string]any, path, method string) map[string]any {
	return doc["paths"].(map[string]any)[path].(map[string]any)[method].(map[string]any)
}

func expectProblem(t *testing.T, problems []string, contains string) {
	t.Helper()
	for _, p := range problems {
		if strings.Contains(p, contains) {
			return
		}
	}
	t.Fatalf("expected problem containing %q, got %v", contains, problems)
}

func TestDriftDetection(t *testing.T) {
	base, _ := baseline(t)
	if problems := CheckDrift(base, base); len(problems) != 0 {
		t.Fatalf("identical bytes must pass: %v", problems)
	}
	mutated := bytes.Replace(base, []byte(`"version": "1.0.0"`), []byte(`"version": "2.0.0"`), 1)
	problems := CheckDrift(base, mutated)
	expectProblem(t, problems, "drift at line")
	problems = CheckDrift(base, nil)
	expectProblem(t, problems, "drift")
}

func TestStructureFailureConditions(t *testing.T) {
	base, routes := baseline(t)
	cases := []struct {
		name     string
		mutate   func(map[string]any)
		contains string
	}{
		{"bad openapi version", func(d map[string]any) { d["openapi"] = "3.1.0" }, "openapi ="},
		{"bad dialect", func(d map[string]any) { d["jsonSchemaDialect"] = "https://example.invalid" }, "jsonSchemaDialect ="},
		{"bad info version", func(d map[string]any) { d["info"].(map[string]any)["version"] = "v1" }, "info.version"},
		{"missing required component schema", func(d map[string]any) {
			delete(d["components"].(map[string]any)["schemas"].(map[string]any), "ErrorEnvelope")
		}, "components.schemas missing"},
		{"missing common error response", func(d map[string]any) {
			delete(d["components"].(map[string]any)["responses"].(map[string]any), "Error404")
		}, "components.responses missing"},
		{"missing security scheme", func(d map[string]any) {
			delete(d["components"].(map[string]any)["securitySchemes"].(map[string]any), "bearerScim")
		}, "components.securitySchemes missing"},
		{"duplicate operationId", func(d map[string]any) {
			opOf(d, "/api/v1/version", "get")["operationId"] = "getAccessSurface"
		}, "duplicate operationId"},
		{"unresolvable ref", func(d map[string]any) {
			d["components"].(map[string]any)["schemas"].(map[string]any)["VersionData"].(map[string]any)["properties"].(map[string]any)["version"].(map[string]any)["$ref"] = "#/components/schemas/Missing"
		}, "unresolved $ref"},
		{"external ref", func(d map[string]any) {
			d["components"].(map[string]any)["schemas"].(map[string]any)["VersionData"].(map[string]any)["properties"].(map[string]any)["version"].(map[string]any)["$ref"] = "https://example.invalid/schema.json"
		}, "external or invalid $ref"},
		{"missing response content", func(d map[string]any) {
			op := opOf(d, "/api/v1/version", "get")
			delete(op["responses"].(map[string]any)["200"].(map[string]any), "content")
		}, "response 200 missing content"},
		{"oas 3.0 nullable", func(d map[string]any) {
			d["components"].(map[string]any)["schemas"].(map[string]any)["FieldError"].(map[string]any)["nullable"] = true
		}, "OAS 3.0 legacy keyword"},
		{"path param undeclared", func(d map[string]any) {
			paths := d["paths"].(map[string]any)
			paths["/api/v1/items/{itemId}"] = map[string]any{
				"get": map[string]any{
					"operationId": "getItem",
					"parameters":  []any{},
					"responses": map[string]any{"200": map[string]any{"content": map[string]any{
						"application/json; charset=utf-8": map[string]any{"schema": map[string]any{"type": "object"}},
					}}},
					"security": []any{},
				},
			}
		}, "path template parameter {itemId} is not declared"},
		{"path param not in path", func(d map[string]any) {
			opOf(d, "/api/v1/version", "get")["parameters"] = []any{
				map[string]any{"name": "ghost", "in": "path", "required": true, "schema": map[string]any{"type": "string"}},
			}
		}, "declares path parameter {ghost} absent from path"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := mutateJSON(t, base, tc.mutate)
			problems := CheckDocument(doc, routes)
			expectProblem(t, problems, tc.contains)
		})
	}
}

func TestSSEItemSchemaAndDuplicateMediaTypes(t *testing.T) {
	base, routes := baseline(t)
	var parsed map[string]any
	if err := json.Unmarshal(base, &parsed); err != nil {
		t.Fatal(err)
	}
	// SSE 与 text/event-stream itemSchema 校验（构造自定义操作以覆盖该分支）。
	sse := mutateJSON(t, base, func(d map[string]any) {
		d["paths"].(map[string]any)["/api/v1/events/stream"] = map[string]any{
			"get": map[string]any{
				"operationId": "streamEvents",
				"responses": map[string]any{
					"200": map[string]any{"description": "OK", "content": map[string]any{
						"text/event-stream": map[string]any{"schema": map[string]any{"type": "string"}},
					}},
				},
				"security": []any{map[string]any{"cookieSession": []any{}}},
			},
		}
	})
	problems := CheckDocument(sse, routes)
	expectProblem(t, problems, "text/event-stream missing itemSchema")
	expectProblem(t, problems, "text/event-stream must not use schema")

	// 重复媒体类型键（原始字节检测）。
	dup := strings.Replace(string(base), `"application/json; charset=utf-8": {`,
		`"application/json; charset=utf-8": {}, "application/json; charset=utf-8": {`, 1)
	problems = CheckDocument([]byte(dup), routes)
	expectProblem(t, problems, "duplicate JSON key")
}

func TestRouteAndMetadataFailureConditions(t *testing.T) {
	base, _ := baseline(t)
	// 注册表新增路由但生成物未更新 -> OpenAPI 缺少路由且缺少描述符。
	routes := []httpx.RouteMeta{
		{
			ID: "api.version.get", OperationID: "getVersion", Method: "GET", Path: "/api/v1/version",
			Surface: httpx.MetaSurfaceAPI, Auth: httpx.MetaAuthPublic, Scope: httpx.MetaScopeNone,
			CSRF: httpx.MetaCSRFNone, Elevation: httpx.MetaElevationNone, Audit: []string{"none"},
			RateLimit: httpx.MetaRateLimitAPIDefault, Concurrency: httpx.MetaConcurrencyNone, Idempotency: httpx.MetaIdempotencyNone,
		},
		{
			ID: "api.extra.get", OperationID: "getExtra", Method: "GET", Path: "/api/v1/extra",
			Surface: httpx.MetaSurfaceAPI, Auth: httpx.MetaAuthPublic, Scope: httpx.MetaScopeNone,
			CSRF: httpx.MetaCSRFNone, Elevation: httpx.MetaElevationNone, Audit: []string{"none"},
			RateLimit: httpx.MetaRateLimitAPIDefault, Concurrency: httpx.MetaConcurrencyNone, Idempotency: httpx.MetaIdempotencyNone,
		},
	}
	problems := CheckDocument(base, routes)
	expectProblem(t, problems, `OpenAPI missing route "GET /api/v1/extra"`)

	// 生成物新增未注册路由 -> 多余路由。
	origRoutes, err := productionRoutes()
	if err != nil {
		t.Fatal(err)
	}
	extra := mutateJSON(t, base, func(d map[string]any) {
		d["paths"].(map[string]any)["/api/v1/ghost"] = map[string]any{
			"get": map[string]any{
				"operationId": "getGhost",
				"responses":   map[string]any{"200": map[string]any{"description": "OK"}},
				"security":    []any{},
			},
		}
	})
	problems = CheckDocument(extra, origRoutes)
	expectProblem(t, problems, `OpenAPI has extra/non-public route "GET /api/v1/ghost"`)

	// 元数据扩展与安全不一致。
	mismatch := mutateJSON(t, base, func(d map[string]any) {
		op := opOf(d, "/api/v1/access-surface", "get")
		op["x-containix-scope"] = "platform-wrong"
		op["x-containix-audit"] = []any{"none"}
		op["security"] = []any{}
		op["x-containix-max-body-bytes"] = 123
	})
	problems = CheckDocument(mismatch, origRoutes)
	expectProblem(t, problems, "x-containix-scope")
	expectProblem(t, problems, "x-containix-audit")
	expectProblem(t, problems, "security does not match")
	expectProblem(t, problems, "x-containix-max-body-bytes")

	// SCIM 列表必须声明 x-containix-pagination: "scim"。
	scimRoutes := append([]httpx.RouteMeta(nil), origRoutes...)
	scimRoutes = append(scimRoutes, httpx.RouteMeta{
		ID: "api.scim.users.list", OperationID: "listSCIMUsers", Method: "GET", Path: "/api/v1/scim/v2/Users",
		Surface: httpx.MetaSurfaceMachine, Auth: httpx.MetaAuthMachineToken, Scope: httpx.MetaScopePlatform,
		CSRF: httpx.MetaCSRFNone, Elevation: httpx.MetaElevationNone, Audit: []string{"none"},
		RateLimit: httpx.MetaRateLimitAPIDefault, Concurrency: httpx.MetaConcurrencyNone, Idempotency: httpx.MetaIdempotencyNone,
	})
	scimDoc := mutateJSON(t, base, func(d map[string]any) {
		d["paths"].(map[string]any)["/api/v1/scim/v2/Users"] = map[string]any{
			"get": map[string]any{
				"operationId": "listSCIMUsers", "responses": map[string]any{
					"200": map[string]any{"description": "OK", "content": map[string]any{
						"application/scim+json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/SCIMListResponse"}},
					}},
					"400": map[string]any{"description": "Bad Request", "content": map[string]any{
						"application/scim+json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/SCIMError"}},
					}},
				},
				"security":                   []any{map[string]any{"bearerScim": []any{}}},
				"x-containix-route-id":       "api.scim.users.list",
				"x-containix-operation-id":   "listSCIMUsers",
				"x-containix-surface":        "machine",
				"x-containix-module":         "",
				"x-containix-permission":     "",
				"x-containix-scope":          "platform",
				"x-containix-csrf":           "none",
				"x-containix-elevation":      "none",
				"x-containix-audit":          []any{"none"},
				"x-containix-rate-limit":     "api_default",
				"x-containix-concurrency":    "none",
				"x-containix-idempotency":    "none",
				"x-containix-pagination":     "none",
				"x-containix-batch":          "none",
				"x-containix-max-body-bytes": 1048576,
			},
		}
	})
	problems = CheckDocument(scimDoc, scimRoutes)
	expectProblem(t, problems, "SCIM list operation must declare")
}

func TestErrorResponseFailureConditions(t *testing.T) {
	base, routes := baseline(t)
	// 非 SCIM 错误响应不引用通用错误组件。
	bad := mutateJSON(t, base, func(d map[string]any) {
		op := opOf(d, "/api/v1/version", "get")
		op["responses"].(map[string]any)["404"] = map[string]any{
			"description": "Not Found",
			"content": map[string]any{"application/json; charset=utf-8": map[string]any{
				"schema": map[string]any{"type": "object"},
			}},
		}
	})
	problems := CheckDocument(bad, routes)
	expectProblem(t, problems, "must reference common error component/ErrorEnvelope")

	// 422 必须引用 ValidationErrorData。
	bad422 := mutateJSON(t, base, func(d map[string]any) {
		d["components"].(map[string]any)["responses"].(map[string]any)["Error422"].(map[string]any)["content"] =
			map[string]any{"application/json; charset=utf-8": map[string]any{
				"schema": map[string]any{"$ref": "#/components/schemas/ErrorEnvelope"},
			}}
	})
	problems = CheckDocument(bad422, routes)
	expectProblem(t, problems, "response 422 must reference ValidationErrorData")

	// SCIM 错误不得引用 ErrorEnvelope，必须使用 application/scim+json + SCIMError。
	scim := mutateJSON(t, base, func(d map[string]any) {
		d["paths"].(map[string]any)["/api/v1/scim/v2/Groups"] = map[string]any{
			"get": map[string]any{
				"operationId": "getSCIMGroup",
				"responses": map[string]any{
					"400": map[string]any{"description": "Bad Request", "content": map[string]any{
						"application/json; charset=utf-8": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/ErrorEnvelope"}},
					}},
				},
				"security": []any{},
			},
		}
	})
	problems = CheckDocument(scim, routes)
	expectProblem(t, problems, "SCIM error must use application/scim+json and SCIMError schema")
}

func TestCommonErrorComponentBodyTampering(t *testing.T) {
	base, routes := baseline(t)
	// §7.2 条件 5：解析通用错误组件后，组件本体必须符合 ErrorEnvelope。
	tampered := mutateJSON(t, base, func(d map[string]any) {
		d["components"].(map[string]any)["responses"].(map[string]any)["Error404"].(map[string]any)["content"] =
			map[string]any{"application/json; charset=utf-8": map[string]any{"schema": map[string]any{"type": "object"}}}
	})
	problems := CheckDocument(tampered, routes)
	expectProblem(t, problems, "response 404 must reference common error component/ErrorEnvelope")

	tampered422 := mutateJSON(t, base, func(d map[string]any) {
		d["components"].(map[string]any)["responses"].(map[string]any)["Error422"].(map[string]any)["content"] =
			map[string]any{"application/json; charset=utf-8": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/ErrorEnvelope"}}}
	})
	problems = CheckDocument(tampered422, routes)
	expectProblem(t, problems, "response 422 must reference ValidationErrorData")

	wrongRef := mutateJSON(t, base, func(d map[string]any) {
		opOf(d, "/api/v1/version", "get")["responses"].(map[string]any)["404"] = map[string]any{"$ref": "#/components/responses/Error400"}
	})
	problems = CheckDocument(wrongRef, routes)
	expectProblem(t, problems, "want \"#/components/responses/Error404\"")
}

func TestSCIMSecurityFailureConditions(t *testing.T) {
	base, origRoutes := baseline(t)
	// 构造 SCIM 列表/详情/写三条路由（详情与写 PaginationNone），验证 bearerScim 规则。
	scimRoutes := append([]httpx.RouteMeta(nil), origRoutes...)
	scimRoutes = append(scimRoutes,
		scimRouteMeta("api.scim.users.list", "listSCIMUsers", "GET", "/api/v1/scim/v2/Users"),
		scimRouteMeta("api.scim.users.get", "getSCIMUser", "GET", "/api/v1/scim/v2/Users/{id}"),
		scimRouteMeta("api.scim.users.create", "createSCIMUser", "POST", "/api/v1/scim/v2/Users"),
	)
	type opSpec struct {
		path, method, routeID, opID, scheme, pagination string
		listParams, pathParam                           bool
	}
	ops := []opSpec{
		{"/api/v1/scim/v2/Users", "get", "api.scim.users.list", "listSCIMUsers", "bearerScim", "scim", true, false},
		{"/api/v1/scim/v2/Users/{id}", "get", "api.scim.users.get", "getSCIMUser", "bearerScim", "none", false, true},
		{"/api/v1/scim/v2/Users", "post", "api.scim.users.create", "createSCIMUser", "bearerScim", "none", false, false},
	}
	scimOp := func(doc map[string]any, o opSpec) {
		params := []any{}
		if o.listParams {
			params = append(params,
				map[string]any{"name": "startIndex", "in": "query", "schema": map[string]any{"type": "integer"}},
				map[string]any{"name": "count", "in": "query", "schema": map[string]any{"type": "integer"}},
			)
		}
		if o.pathParam {
			params = append(params, map[string]any{"name": "id", "in": "path", "required": true, "schema": map[string]any{"type": "string"}})
		}
		status := "200"
		if o.method == "post" {
			status = "201"
		}
		pathMap, _ := asMap(doc["paths"])
		methodMap, ok := asMap(pathMap[o.path])
		if !ok {
			methodMap = map[string]any{}
			pathMap[o.path] = methodMap
		}
		methodMap[o.method] = map[string]any{
			"operationId":                o.opID,
			"parameters":                 params,
			"responses":                  map[string]any{status: map[string]any{"content": map[string]any{"application/scim+json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/SCIMListResponse"}}}}},
			"security":                   []any{map[string]any{o.scheme: []any{}}},
			"x-containix-route-id":       o.routeID,
			"x-containix-operation-id":   o.opID,
			"x-containix-surface":        "machine",
			"x-containix-module":         "",
			"x-containix-permission":     "",
			"x-containix-scope":          "platform",
			"x-containix-csrf":           "none",
			"x-containix-elevation":      "none",
			"x-containix-audit":          []any{"none"},
			"x-containix-rate-limit":     "api_default",
			"x-containix-concurrency":    "none",
			"x-containix-idempotency":    "none",
			"x-containix-pagination":     o.pagination,
			"x-containix-batch":          "none",
			"x-containix-max-body-bytes": 1048576,
		}
	}
	good := mutateJSON(t, base, func(d map[string]any) {
		for _, o := range ops {
			scimOp(d, o)
		}
	})
	if problems := CheckDocument(good, scimRoutes); len(problems) != 0 {
		t.Fatalf("valid SCIM security mapping must pass, got %v", problems)
	}
	// SCIM 列表/详情/写错误映射为 bearerMachine 必须失败。
	for _, tc := range []struct{ path, method string }{
		{"/api/v1/scim/v2/Users", "get"},
		{"/api/v1/scim/v2/Users/{id}", "get"},
		{"/api/v1/scim/v2/Users", "post"},
	} {
		bad := mutateJSON(t, good, func(d map[string]any) {
			opOf(d, tc.path, tc.method)["security"] = []any{map[string]any{"bearerMachine": []any{}}}
		})
		problems := CheckDocument(bad, scimRoutes)
		expectProblem(t, problems, "security does not match route auth/SCIM rule")
	}
	// SCIM 列表缺少 startIndex/count 参数必须失败。
	missingParams := mutateJSON(t, good, func(d map[string]any) {
		opOf(d, "/api/v1/scim/v2/Users", "get")["x-containix-pagination"] = "scim"
		opOf(d, "/api/v1/scim/v2/Users", "get")["parameters"] = []any{}
	})
	problems := CheckDocument(missingParams, scimRoutes)
	expectProblem(t, problems, "SCIM list operation must declare startIndex and count")
}

func scimRouteMeta(id, op, method, path string) httpx.RouteMeta {
	return httpx.RouteMeta{
		ID: id, OperationID: op, Method: method, Path: path,
		Surface: httpx.MetaSurfaceMachine, Auth: httpx.MetaAuthMachineToken,
		Scope: httpx.MetaScopePlatform, CSRF: httpx.MetaCSRFNone,
		Elevation: httpx.MetaElevationNone, Audit: []string{"none"},
		RateLimit: httpx.MetaRateLimitAPIDefault, Concurrency: httpx.MetaConcurrencyNone,
		Idempotency: httpx.MetaIdempotencyNone,
	}
}

// TestSCIMErrorResponsesDefaultPassesCheckDocument 验证文档推荐的
// StatusOverrides: contract.SCIMErrorResponses() 覆盖全部通用错误码（含 428/502/507）
// 且生成的 SCIM 列表/详情/写契约通过 openapicheck。
func TestSCIMErrorResponsesDefaultPassesCheckDocument(t *testing.T) {
	routes := []httpx.RouteMeta{
		scimRouteMeta("api.scim.users.list", "listSCIMUsers", "GET", "/api/v1/scim/v2/Users"),
		scimRouteMeta("api.scim.users.get", "getSCIMUser", "GET", "/api/v1/scim/v2/Users/{id}"),
		scimRouteMeta("api.scim.users.create", "createSCIMUser", "POST", "/api/v1/scim/v2/Users"),
	}
	r := contract.NewRegistry()
	scimErrors := contract.SCIMErrorResponses()
	if len(scimErrors) != len(contract.CommonErrorStatuses) {
		t.Fatalf("SCIMErrorResponses() covers %d statuses, want %d", len(scimErrors), len(contract.CommonErrorStatuses))
	}
	for _, status := range []int{428, 502, 507} {
		spec, ok := scimErrors[status]
		if !ok {
			t.Fatalf("SCIMErrorResponses() missing status %d", status)
		}
		if spec.Headers["X-Request-Id"] == nil || (status == 401 && spec.Headers["WWW-Authenticate"] == nil) {
			t.Fatalf("SCIM error %d missing required headers: %+v", status, spec.Headers)
		}
	}
	if scimErrors[401].Headers["WWW-Authenticate"] == nil {
		t.Fatal("SCIM 401 error must carry WWW-Authenticate Bearer challenge")
	}

	scimContent := map[string]contract.MediaTypeSpec{
		"application/scim+json": {Schema: contract.Ref("SCIMListResponse")},
	}
	r.MustRegister(contract.OperationDescriptor{
		Method: "GET", Path: "/api/v1/scim/v2/Users",
		Parameters: []contract.Parameter{
			{Name: "startIndex", In: "query", Schema: contract.Schema{"type": "integer", "minimum": 1}},
			{Name: "count", In: "query", Schema: contract.Schema{"type": "integer", "minimum": 0, "maximum": 200}},
		},
		Success:         contract.ResponseSpec{Content: scimContent},
		StatusOverrides: scimErrors,
		Pagination:      contract.PaginationSCIM, Batch: contract.BatchNone,
	})
	r.MustRegister(contract.OperationDescriptor{
		Method: "GET", Path: "/api/v1/scim/v2/Users/{id}",
		Success:         contract.ResponseSpec{Content: scimContent},
		StatusOverrides: scimErrors,
		Pagination:      contract.PaginationNone, Batch: contract.BatchNone,
	})
	r.MustRegister(contract.OperationDescriptor{
		Method: "POST", Path: "/api/v1/scim/v2/Users", SuccessStatus: 201,
		RequestBody:     &contract.RequestBodySpec{Content: scimContent},
		Success:         contract.ResponseSpec{Content: scimContent},
		StatusOverrides: scimErrors,
		Pagination:      contract.PaginationNone, Batch: contract.BatchNone,
	})
	docBytes, err := r.BuildDocument(routes)
	if err != nil {
		t.Fatal(err)
	}
	if problems := CheckDocument(docBytes, routes); len(problems) != 0 {
		t.Fatalf("generated SCIM contract must pass openapicheck: %v", problems)
	}
	// 逐个错误状态确认均指向 SCIMError 而非 ErrorEnvelope。
	var parsed map[string]any
	if err := json.Unmarshal(docBytes, &parsed); err != nil {
		t.Fatal(err)
	}
	for _, status := range contract.CommonErrorStatuses {
		op := opOf(parsed, "/api/v1/scim/v2/Users/{id}", "get")
		resp, _ := asMap(op["responses"].(map[string]any)[strconv.Itoa(status)])
		if !schemaContainsRef(resp, "#/components/schemas/SCIMError") {
			t.Fatalf("SCIM status %d does not reference SCIMError: %+v", status, resp)
		}
		if schemaContainsRef(resp, "#/components/schemas/ErrorEnvelope") {
			t.Fatalf("SCIM status %d must not reference ErrorEnvelope", status)
		}
	}
}

func TestOpenAPIGenerateDeterministic(t *testing.T) {
	routes, err := productionRoutes()
	if err != nil {
		t.Fatal(err)
	}
	first, err := contract.BuildDocument(routes)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		again, err := contract.BuildDocument(routes)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(first, again) {
			t.Fatal("non-deterministic OpenAPI generation")
		}
	}
	if !bytes.HasSuffix(first, []byte("\n")) || bytes.Contains(first, []byte("\r\n")) {
		t.Fatal("generated JSON must end with LF newline and use LF line endings")
	}
}

package contract_test

import (
	"strings"
	"testing"

	"github.com/imleafz/containix/internal/contract"
	"github.com/imleafz/containix/internal/httpx"
)

func scimRoute(id, op, method, path string) httpx.RouteMeta {
	return httpx.RouteMeta{
		ID: id, OperationID: op, Method: method, Path: path,
		Surface: httpx.MetaSurfaceMachine, Auth: httpx.MetaAuthMachineToken,
		Scope: httpx.MetaScopePlatform, CSRF: httpx.MetaCSRFNone,
		Elevation: httpx.MetaElevationNone, Audit: []string{"none"},
		RateLimit: httpx.MetaRateLimitAPIDefault, Concurrency: httpx.MetaConcurrencyNone,
		Idempotency: httpx.MetaIdempotencyNone,
	}
}

func TestSCIMSecurityMappingListDetailWriteAndMachineContrast(t *testing.T) {
	routes := []httpx.RouteMeta{
		scimRoute("api.scim.users.list", "listSCIMUsers", "GET", "/api/v1/scim/v2/Users"),
		scimRoute("api.scim.users.get", "getSCIMUser", "GET", "/api/v1/scim/v2/Users/{id}"),
		scimRoute("api.scim.users.create", "createSCIMUser", "POST", "/api/v1/scim/v2/Users"),
		{
			ID: "api.machine.node.get", OperationID: "getNode", Method: "GET", Path: "/api/v1/agent/nodes/{nodeId}",
			Surface: httpx.MetaSurfaceMachine, Auth: httpx.MetaAuthMachineToken,
			Scope: httpx.MetaScopePlatform, CSRF: httpx.MetaCSRFNone,
			Elevation: httpx.MetaElevationNone, Audit: []string{"none"},
			RateLimit: httpx.MetaRateLimitAPIDefault, Concurrency: httpx.MetaConcurrencyNone,
			Idempotency: httpx.MetaIdempotencyNone,
		},
	}
	r := contract.NewRegistry()
	scimErrors := contract.SCIMErrorResponses()
	// SCIM 列表：显式 RFC 7644 分页参数 + PaginationSCIM。
	r.MustRegister(contract.OperationDescriptor{
		Method: "GET", Path: "/api/v1/scim/v2/Users",
		Parameters: []contract.Parameter{
			{Name: "startIndex", In: "query", Schema: contract.Schema{"type": "integer", "minimum": 1}},
			{Name: "count", In: "query", Schema: contract.Schema{"type": "integer", "minimum": 0, "maximum": 200}},
		},
		Success:         contract.ResponseSpec{Content: map[string]contract.MediaTypeSpec{"application/scim+json": {Schema: contract.Ref("SCIMListResponse")}}},
		StatusOverrides: scimErrors,
		Pagination:      contract.PaginationSCIM, Batch: contract.BatchNone,
	})
	// SCIM 详情：PaginationNone，仍须 bearerScim。
	r.MustRegister(contract.OperationDescriptor{
		Method: "GET", Path: "/api/v1/scim/v2/Users/{id}",
		Success:         contract.ResponseSpec{Content: map[string]contract.MediaTypeSpec{"application/scim+json": {Schema: contract.Schema{"type": "object"}}}},
		StatusOverrides: scimErrors,
		Pagination:      contract.PaginationNone, Batch: contract.BatchNone,
	})
	// SCIM 写：PaginationNone，仍须 bearerScim。
	r.MustRegister(contract.OperationDescriptor{
		Method: "POST", Path: "/api/v1/scim/v2/Users",
		RequestBody:     &contract.RequestBodySpec{Content: map[string]contract.MediaTypeSpec{"application/scim+json": {Schema: contract.Schema{"type": "object"}}}},
		SuccessStatus:   201,
		Success:         contract.ResponseSpec{Content: map[string]contract.MediaTypeSpec{"application/scim+json": {Schema: contract.Schema{"type": "object"}}}},
		StatusOverrides: scimErrors,
		Pagination:      contract.PaginationNone, Batch: contract.BatchNone,
	})
	// 非 SCIM machine 路由使用 bearerMachine。
	r.MustRegister(contract.OperationDescriptor{
		Method: "GET", Path: "/api/v1/agent/nodes/{nodeId}",
		Pagination: contract.PaginationNone, Batch: contract.BatchNone,
	})
	doc, err := r.Document(routes)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path, method, wantScheme string
	}{
		{"/api/v1/scim/v2/Users", "get", "bearerScim"},
		{"/api/v1/scim/v2/Users/{id}", "get", "bearerScim"},
		{"/api/v1/scim/v2/Users", "post", "bearerScim"},
		{"/api/v1/agent/nodes/{nodeId}", "get", "bearerMachine"},
	} {
		op := doc.Paths[tc.path][tc.method]
		if len(op.Security) != 1 {
			t.Fatalf("%s %s security = %v, want one scheme %q", tc.method, tc.path, op.Security, tc.wantScheme)
		}
		if _, ok := op.Security[0][tc.wantScheme]; !ok {
			t.Fatalf("%s %s security = %v, want %q", tc.method, tc.path, op.Security, tc.wantScheme)
		}
	}
	// SCIM 错误覆盖使用 application/scim+json + SCIMError。
	detail := doc.Paths["/api/v1/scim/v2/Users/{id}"]["get"]
	resp := detail.Responses["400"].(contract.ResponseSpec)
	media, ok := resp.Content["application/scim+json"]
	if !ok || media.Schema["$ref"] != "#/components/schemas/SCIMError" {
		t.Fatalf("SCIM error response unexpected: %+v", resp.Content)
	}
	// 错误映射（非 SCIM machine 方案）必须被 SecurityMatchesAuth 拒绝。
	if contract.SecurityMatchesAuth([]map[string][]string{{"bearerMachine": {}}}, httpx.MetaAuthMachineToken, "/api/v1/scim/v2/Users/{id}") {
		t.Fatal("bearerMachine must not be accepted on SCIM detail route")
	}
}

func TestSCIMDescriptorSecurityOverrideAndListPaginationValidation(t *testing.T) {
	routes := []httpx.RouteMeta{
		scimRoute("api.scim.users.get", "getSCIMUser", "GET", "/api/v1/scim/v2/Users/{id}"),
	}
	r := contract.NewRegistry()
	// Descriptor.Security 覆盖与 SCIM 路径规则冲突时必须失败。
	err := r.Register(contract.OperationDescriptor{
		Method: "GET", Path: "/api/v1/scim/v2/Users/{id}",
		Security:   []map[string][]string{{"bearerMachine": {}}},
		Pagination: contract.PaginationNone, Batch: contract.BatchNone,
	})
	if err != nil {
		t.Fatal(err)
	}
	if problems := r.CheckRouteCoverage(routes); len(problems) == 0 || !strings.Contains(problems[0], "conflicts") {
		t.Fatalf("expected descriptor security conflict, got %v", problems)
	}
	if _, err := r.Document(routes); err == nil {
		t.Fatal("Document must fail on conflicting SCIM security override")
	}
	// SCIM 列表分页描述符必须声明 startIndex/count。
	if err := r.Register(contract.OperationDescriptor{
		Method: "GET", Path: "/api/v1/scim/v2/Groups", Pagination: contract.PaginationSCIM, Batch: contract.BatchNone,
	}); err == nil || !strings.Contains(err.Error(), "startIndex") {
		t.Fatalf("expected SCIM list parameter validation error, got %v", err)
	}
}

package contract_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/imleafz/containix/internal/contract"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/server"
)

const (
	fixedRequestID = "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a11"
	fixedTimestamp = "2026-12-25T09:00:00.000Z"
)

func testRoutes(t *testing.T) []httpx.RouteMeta {
	t.Helper()
	reg := httpx.NewRegistry(httpx.RegistryOptions{})
	if err := server.RegisterAPIRoutes(reg); err != nil {
		t.Fatal(err)
	}
	return reg.Snapshot()
}

func testDocument(t *testing.T) *contract.Document {
	t.Helper()
	doc, err := contract.DocumentOf(testRoutes(t))
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

func fixedMillis(t *testing.T) core.Millis {
	t.Helper()
	m, err := core.ParseRFC3339Millis(fixedTimestamp)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// goldenCase 固化通用外壳/错误/分页/批量响应的线级 JSON 与契约校验结果。
type goldenCase struct {
	name     string
	status   int
	wantJSON string
	headers  http.Header
}

type offsetPageData struct {
	Items      []map[string]string   `json:"items"`
	Pagination core.OffsetPagination `json:"pagination"`
}

type cursorPageData struct {
	Items      []any                 `json:"items"`
	Pagination core.CursorPagination `json:"pagination"`
}

type batchItemResult struct {
	ID      string `json:"id"`
	Status  string `json:"status"`
	Code    string `json:"code,omitempty"`
	Message string `json:"message,omitempty"`
}

type batchSummary struct {
	Total     int `json:"total"`
	Succeeded int `json:"succeeded"`
	Failed    int `json:"failed"`
}

type batchResultData struct {
	Items   []batchItemResult `json:"items"`
	Summary batchSummary      `json:"summary"`
}

func batchResultSentinel() batchResultData {
	return batchResultData{
		Items: []batchItemResult{
			{ID: "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a10", Status: "succeeded"},
			{ID: "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a11", Status: "failed", Code: "CONFLICT", Message: "conflict"},
		},
		Summary: batchSummary{Total: 2, Succeeded: 1, Failed: 1},
	}
}

func goldenEnvelopeCases(t *testing.T) []goldenCase {
	headers := func(h http.Header) http.Header {
		out := make(http.Header)
		out.Set("X-Request-Id", fixedRequestID)
		for k, vals := range h {
			for _, v := range vals {
				out.Add(k, v)
			}
		}
		return out
	}

	cases := []goldenCase{
		{
			name: "success_ok_version", status: 200,
			wantJSON: `{"success":true,"code":"OK","message":"OK","data":{"version":"0.1.0"},"request_id":"` + fixedRequestID + `","timestamp":"` + fixedTimestamp + `"}`,
			headers:  headers(nil),
		},
		{
			name: "success_offset_pagination", status: 200,
			wantJSON: `{"success":true,"code":"OK","message":"OK","data":{"items":[{"id":"019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a10"}],"pagination":{"mode":"offset","limit":50,"offset":0,"total":1,"has_more":false}},"request_id":"` + fixedRequestID + `","timestamp":"` + fixedTimestamp + `"}`,
			headers:  headers(nil),
		},
		{
			name: "success_cursor_pagination_null_next", status: 200,
			wantJSON: `{"success":true,"code":"OK","message":"OK","data":{"items":[],"pagination":{"mode":"cursor","limit":50,"next_cursor":null,"has_more":false}},"request_id":"` + fixedRequestID + `","timestamp":"` + fixedTimestamp + `"}`,
			headers:  headers(nil),
		},
		{
			name: "success_batch_partial_failure", status: 200,
			wantJSON: `{"success":true,"code":"BATCH_PARTIAL_FAILURE","message":"Batch partially failed.","data":{"items":[{"id":"019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a10","status":"succeeded"},{"id":"019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a11","status":"failed","code":"CONFLICT","message":"conflict"}],"summary":{"total":2,"succeeded":1,"failed":1}},"request_id":"` + fixedRequestID + `","timestamp":"` + fixedTimestamp + `"}`,
			headers:  headers(nil),
		},
		{
			name: "error_404_uniform", status: 404,
			wantJSON: `{"success":false,"code":"NOT_FOUND","message":"Not found.","request_id":"` + fixedRequestID + `","timestamp":"` + fixedTimestamp + `"}`,
			headers:  headers(nil),
		},
		{
			name: "error_401_bearer_challenge", status: 401,
			wantJSON: `{"success":false,"code":"UNAUTHENTICATED","message":"Authentication required.","request_id":"` + fixedRequestID + `","timestamp":"` + fixedTimestamp + `"}`,
			headers:  headers(http.Header{"WWW-Authenticate": {core.BearerChallenge}}),
		},
		{
			name: "error_422_sorted_fields", status: 422,
			wantJSON: `{"success":false,"code":"VALIDATION_ERROR","message":"Request validation failed.","data":{"fields":[{"field":"endpoint","code":"invalid_format","message":"must be a valid tcp://host:port endpoint"},{"field":"security.allow_privileged","code":"invalid_type","message":"must be a boolean"}]},"request_id":"` + fixedRequestID + `","timestamp":"` + fixedTimestamp + `"}`,
			headers:  headers(nil),
		},
		{
			name: "error_403_restriction", status: 403,
			wantJSON: `{"success":false,"code":"OPERATION_NOT_ALLOWED","message":"Operation not allowed by environment policy.","data":{"restriction":"allow_host_network"},"request_id":"` + fixedRequestID + `","timestamp":"` + fixedTimestamp + `"}`,
			headers:  headers(nil),
		},
		{
			name: "error_409_version_conflict", status: 409,
			wantJSON: `{"success":false,"code":"VERSION_CONFLICT","message":"Version conflict.","data":{"current_version":7},"request_id":"` + fixedRequestID + `","timestamp":"` + fixedTimestamp + `"}`,
			headers:  headers(nil),
		},
		{
			name: "error_429_rate_limit", status: 429,
			wantJSON: `{"success":false,"code":"RATE_LIMIT_EXCEEDED","message":"Rate limit exceeded.","request_id":"` + fixedRequestID + `","timestamp":"` + fixedTimestamp + `"}`,
			headers:  headers(http.Header{"Retry-After": {"30"}}),
		},
		{
			name: "error_400_invalid_cursor", status: 400,
			wantJSON: `{"success":false,"code":"INVALID_CURSOR","message":"Invalid cursor.","request_id":"` + fixedRequestID + `","timestamp":"` + fixedTimestamp + `"}`,
			headers:  headers(nil),
		},
		{
			name: "error_503_agent_unavailable", status: 503,
			wantJSON: `{"success":false,"code":"AGENT_UNAVAILABLE","message":"Agent unavailable.","request_id":"` + fixedRequestID + `","timestamp":"` + fixedTimestamp + `"}`,
			headers:  headers(http.Header{"Retry-After": {"5"}}),
		},
		{
			name: "error_507_insufficient_storage", status: 507,
			wantJSON: `{"success":false,"code":"INSUFFICIENT_STORAGE","message":"Insufficient storage.","request_id":"` + fixedRequestID + `","timestamp":"` + fixedTimestamp + `"}`,
			headers:  headers(nil),
		},
		{
			name: "error_500_internal", status: 500,
			wantJSON: `{"success":false,"code":"INTERNAL_ERROR","message":"Internal server error.","request_id":"` + fixedRequestID + `","timestamp":"` + fixedTimestamp + `"}`,
			headers:  headers(nil),
		},
	}
	return cases
}

func TestGoldenEnvelopesAndResponseContract(t *testing.T) {
	doc := testDocument(t)
	cases := goldenEnvelopeCases(t)
	envelopes := goldenEnvelopeValues(t)
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(envelopes[i])
			if err != nil {
				t.Fatal(err)
			}
			if string(raw) != tc.wantJSON {
				t.Fatalf("golden mismatch:\n got: %s\nwant: %s", raw, tc.wantJSON)
			}
			var env core.Envelope
			if err := json.Unmarshal(raw, &env); err != nil {
				t.Fatal(err)
			}
			if err := env.Validate(); err != nil {
				t.Fatalf("envelope.Validate: %v", err)
			}
			input := contract.ResponseInput{
				Method: "GET", Path: "/api/v1/version", Status: tc.status,
				ContentType: core.ContentTypeJSON, Body: raw, Headers: tc.headers,
			}
			if err := doc.ValidateEnvelope(input); err != nil {
				t.Fatalf("ValidateEnvelope: %v", err)
			}
			// /api/v1/version 的成功数据与错误外壳同时按操作级 Schema 校验。
			if tc.name == "success_ok_version" || tc.status >= 400 {
				if err := doc.ValidateResponse(input); err != nil {
					t.Fatalf("ValidateResponse: %v", err)
				}
			}
		})
	}
}

func goldenEnvelopeValues(t *testing.T) []core.Envelope {
	now := fixedMillis(t)
	mustOK := func(data any) core.Envelope {
		env, err := core.NewSuccessEnvelope(fixedRequestID, data, now)
		if err != nil {
			t.Fatal(err)
		}
		return env
	}
	versionEnv := mustOK(map[string]string{"version": "0.1.0"})
	offsetEnv := mustOK(offsetPageData{
		Items:      []map[string]string{{"id": "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a10"}},
		Pagination: core.NewOffsetPagination(core.OffsetPageRequest{Limit: 50, Offset: 0}, 1, 1),
	})
	cursorEnv := mustOK(cursorPageData{
		Items:      []any{},
		Pagination: core.NewCursorPagination(50, ""),
	})
	batchEnv := mustOK(batchResultSentinel())
	batchEnv.Code = core.CodeBatchPartialFailure
	batchEnv.Message = core.CodeBatchPartialFailure.DefaultMessage()

	return []core.Envelope{
		versionEnv,
		offsetEnv,
		cursorEnv,
		batchEnv,
		core.NewErrorEnvelope(core.New(core.CodeNotFound), fixedRequestID, now),
		core.NewErrorEnvelope(core.New(core.CodeUnauthenticated, core.WithBearerChallenge()), fixedRequestID, now),
		core.NewErrorEnvelope(core.ValidationError(
			core.FieldError{Field: "security.allow_privileged", Code: core.FieldInvalidType, Message: "must be a boolean"},
			core.FieldError{Field: "endpoint", Code: core.FieldInvalidFormat, Message: "must be a valid tcp://host:port endpoint"},
		), fixedRequestID, now),
		core.NewErrorEnvelope(core.New(core.CodeOperationNotAllowed, core.WithData(core.RestrictionData{Restriction: "allow_host_network"})), fixedRequestID, now),
		core.NewErrorEnvelope(core.New(core.CodeVersionConflict, core.WithData(core.CurrentVersionData{CurrentVersion: 7})), fixedRequestID, now),
		core.NewErrorEnvelope(core.New(core.CodeRateLimitExceeded, core.WithRetryAfter(30)), fixedRequestID, now),
		core.NewErrorEnvelope(core.New(core.CodeInvalidCursor), fixedRequestID, now),
		core.NewErrorEnvelope(core.New(core.CodeAgentUnavailable, core.WithRetryAfter(5)), fixedRequestID, now),
		core.NewErrorEnvelope(core.New(core.CodeInsufficientStorage), fixedRequestID, now),
		core.NewErrorEnvelope(errors.New("secret: db password=xyz"), fixedRequestID, now),
	}
}

func TestValidateResponseNegativeCases(t *testing.T) {
	doc := testDocument(t)
	base := contract.ResponseInput{
		Method: "GET", Path: "/api/v1/version", Status: 200,
		ContentType: core.ContentTypeJSON,
		Body:        []byte(`{"success":true,"code":"OK","message":"OK","data":{"version":"0.1.0"},"request_id":"` + fixedRequestID + `","timestamp":"` + fixedTimestamp + `"}`),
		Headers:     http.Header{"X-Request-Id": {fixedRequestID}},
	}
	negatives := []struct {
		name   string
		mutate func(*contract.ResponseInput)
	}{
		{"missing required field", func(in *contract.ResponseInput) {
			in.Body = []byte(`{"success":true,"code":"OK","request_id":"` + fixedRequestID + `","timestamp":"` + fixedTimestamp + `"}`)
		}},
		{"wrong field type", func(in *contract.ResponseInput) {
			in.Body = []byte(`{"success":true,"code":"OK","data":{"version":123},"request_id":"` + fixedRequestID + `","timestamp":"` + fixedTimestamp + `"}`)
		}},
		{"invalid enum code", func(in *contract.ResponseInput) {
			in.Body = []byte(`{"success":true,"code":"NOT_A_CODE","request_id":"` + fixedRequestID + `","timestamp":"` + fixedTimestamp + `"}`)
		}},
		{"invalid request_id uuidv7", func(in *contract.ResponseInput) {
			in.Body = []byte(`{"success":true,"code":"OK","request_id":"not-uuid","timestamp":"` + fixedTimestamp + `"}`)
		}},
		{"missing X-Request-Id", func(in *contract.ResponseInput) { in.Headers = nil }},
		{"X-Request-Id mismatch", func(in *contract.ResponseInput) {
			in.Headers.Set("X-Request-Id", "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a12")
		}},
		{"code/status mismatch", func(in *contract.ResponseInput) { in.Status = 422 }},
		{"unexpected content-type", func(in *contract.ResponseInput) { in.ContentType = "text/plain" }},
		{"invalid JSON", func(in *contract.ResponseInput) { in.Body = []byte(`{invalid`) }},
		{"unknown operation", func(in *contract.ResponseInput) { in.Path = "/api/v1/not-registered" }},
	}
	for _, tc := range negatives {
		t.Run(tc.name, func(t *testing.T) {
			in := base
			in.Headers = base.Headers.Clone()
			tc.mutate(&in)
			if err := doc.ValidateResponse(in); err == nil {
				t.Fatalf("expected validation failure for %s", tc.name)
			}
		})
	}
}

func TestErrorRequiresSpecificHeader(t *testing.T) {
	doc := testDocument(t)
	h := http.Header{"X-Request-Id": {fixedRequestID}}
	body := []byte(`{"success":false,"code":"RATE_LIMIT_EXCEEDED","message":"Rate limit exceeded.","request_id":"` + fixedRequestID + `","timestamp":"` + fixedTimestamp + `"}`)
	if err := doc.ValidateResponse(contract.ResponseInput{
		Method: "GET", Path: "/api/v1/version", Status: 429, ContentType: core.ContentTypeJSON, Body: body, Headers: h,
	}); err == nil || !strings.Contains(err.Error(), "Retry-After") {
		t.Fatalf("expected Retry-After requirement, got %v", err)
	}
	h.Set("Retry-After", "0")
	if err := doc.ValidateResponse(contract.ResponseInput{
		Method: "GET", Path: "/api/v1/version", Status: 429, ContentType: core.ContentTypeJSON, Body: body, Headers: h,
	}); err == nil {
		t.Fatal("expected Retry-After >= 1 validation failure")
	}
	h.Set("Retry-After", "30")
	if err := doc.ValidateResponse(contract.ResponseInput{
		Method: "GET", Path: "/api/v1/version", Status: 429, ContentType: core.ContentTypeJSON, Body: body, Headers: h,
	}); err != nil {
		t.Fatalf("valid 429 response rejected: %v", err)
	}
}

func TestDescriptorCoverageFailClosed(t *testing.T) {
	routes := testRoutes(t)
	if problems := contract.Default.CheckRouteCoverage(routes); len(problems) != 0 {
		t.Fatalf("production coverage problems: %v", problems)
	}
	reg := contract.NewRegistry()
	problems := reg.CheckRouteCoverage(routes)
	if len(problems) != 2 {
		t.Fatalf("expected 2 missing descriptors, got %v", problems)
	}
	reg.MustRegister(contract.OperationDescriptor{
		Method: "GET", Path: "/api/v1/ghost",
		Pagination: contract.PaginationNone, Batch: contract.BatchNone,
	})
	problems = reg.CheckRouteCoverage(routes)
	hasOrphan := false
	for _, p := range problems {
		if strings.Contains(p, "orphan") {
			hasOrphan = true
		}
	}
	if !hasOrphan {
		t.Fatalf("expected orphan descriptor problem, got %v", problems)
	}
	// 描述符必须属于 /api/v1 且分页/批量枚举合法。
	if err := reg.Register(contract.OperationDescriptor{Method: "GET", Path: "/api/v1/bad", Pagination: "weird"}); err == nil {
		t.Fatal("expected invalid pagination rejection")
	}
}

func TestDTORegistrationReflectBinding(t *testing.T) {
	reg := contract.NewRegistry()
	type sample struct {
		ID string `json:"id"`
	}
	if err := reg.RegisterDTO(contract.DTODefinition{
		Name: "SampleDTO", GoType: reflect.TypeOf(sample{}),
		Fields: []contract.DTOField{{Name: "id", Type: "string", Constraint: contract.Constraint{Required: true}}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, ok := reg.SchemaOf("SampleDTO"); !ok {
		t.Fatal("registered DTO schema missing")
	}
	if err := reg.RegisterDTO(contract.DTODefinition{
		Name: "BadDTO", GoType: reflect.TypeOf(sample{}),
		Fields: []contract.DTOField{{Name: "absent", Type: "string"}},
	}); err == nil {
		t.Fatal("expected reflect field mismatch error")
	}
	if err := reg.RegisterDTO(contract.DTODefinition{Name: "SampleDTO"}); err == nil {
		t.Fatal("expected duplicate DTO error")
	}
}

func TestHandlerBoundaryCheck(t *testing.T) {
	root := ".."
	problems := contract.CheckHandlerBoundaries(root)
	if len(problems) != 0 {
		t.Fatalf("handler boundary violations: %v", problems)
	}
	// 注入违规文件到临时目录，确认检查器能捕获直接导入与 SQL 字面量。
	dir := t.TempDir()
	if err := writeBoundarySample(dir, "internal/api/bad.go", "database/sql"); err != nil {
		t.Fatal(err)
	}
	problems = contract.CheckHandlerBoundaries(dir)
	if len(problems) == 0 || !strings.Contains(problems[0], "database/sql") {
		t.Fatalf("expected forbidden import detection, got %v", problems)
	}
}

func writeBoundarySample(root, rel, importPath string) error {
	full := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
		return err
	}
	content := "package api\n\nimport _ \"" + importPath + "\"\n"
	return os.WriteFile(full, []byte(content), 0644)
}

package contract_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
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
			name: "error_409_idempotency_key_reused", status: 409,
			wantJSON: `{"success":false,"code":"IDEMPOTENCY_KEY_REUSED","message":"Idempotency key reused with a different payload.","request_id":"` + fixedRequestID + `","timestamp":"` + fixedTimestamp + `"}`,
			headers:  headers(nil),
		},
		{
			name: "error_412_precondition_failed", status: 412,
			wantJSON: `{"success":false,"code":"PRECONDITION_FAILED","message":"Precondition failed.","request_id":"` + fixedRequestID + `","timestamp":"` + fixedTimestamp + `"}`,
			headers:  headers(nil),
		},
		{
			name: "error_428_precondition_required", status: 428,
			wantJSON: `{"success":false,"code":"PRECONDITION_REQUIRED","message":"Precondition required.","request_id":"` + fixedRequestID + `","timestamp":"` + fixedTimestamp + `"}`,
			headers:  headers(nil),
		},
		{
			name: "error_403_csrf_failed", status: 403,
			wantJSON: `{"success":false,"code":"CSRF_FAILED","message":"CSRF validation failed.","request_id":"` + fixedRequestID + `","timestamp":"` + fixedTimestamp + `"}`,
			headers:  headers(nil),
		},
		{
			name: "error_415_unsupported_media_type", status: 415,
			wantJSON: `{"success":false,"code":"UNSUPPORTED_MEDIA_TYPE","message":"Unsupported media type.","request_id":"` + fixedRequestID + `","timestamp":"` + fixedTimestamp + `"}`,
			headers:  headers(nil),
		},
		{
			name: "error_502_identity_provider_unreachable", status: 502,
			wantJSON: `{"success":false,"code":"IDENTITY_PROVIDER_UNREACHABLE","message":"Identity provider unreachable.","request_id":"` + fixedRequestID + `","timestamp":"` + fixedTimestamp + `"}`,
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
		core.NewErrorEnvelope(core.New(core.CodeIdempotencyKeyReused), fixedRequestID, now),
		core.NewErrorEnvelope(core.New(core.CodePreconditionFailed), fixedRequestID, now),
		core.NewErrorEnvelope(core.New(core.CodePreconditionRequired), fixedRequestID, now),
		core.NewErrorEnvelope(core.New(core.CodeCSRFailed), fixedRequestID, now),
		core.NewErrorEnvelope(core.New(core.CodeUnsupportedMediaType), fixedRequestID, now),
		core.NewErrorEnvelope(core.New(core.CodeIdentityProviderUnreachable), fixedRequestID, now),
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
	if len(problems) != len(routes) {
		t.Fatalf("expected %d missing descriptors, got %v", len(routes), problems)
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
	// go test 在包目录 internal/contract 下运行，仓库根位于 ../..
	root := filepath.Join("..", "..")
	for _, dir := range []string{"internal/api", "internal/server"} {
		if _, err := os.Stat(filepath.Join(root, dir)); err != nil {
			t.Fatalf("test root %q does not contain %s: %v", root, dir, err)
		}
	}
	problems := contract.CheckHandlerBoundaries(root)
	if len(problems) != 0 {
		t.Fatalf("handler boundary violations: %v", problems)
	}
	// 注入违规文件到临时目录，确认检查器能捕获直接导入（store/驱动与授权规则）与 SQL 字面量。
	for _, tc := range []struct {
		name, rel, importPath, want string
	}{
		{"driver import", "internal/api/bad.go", "database/sql", "database/sql"},
		{"server handler authorization import", "internal/server/bad.go", "github.com/imleafz/containix/internal/authzengine", "handler must not import"},
		{"api handler authz catalog import", "internal/api/bad_authz.go", "github.com/imleafz/containix/internal/authz", "handler must not import"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := writeBoundarySample(dir, tc.rel, tc.importPath); err != nil {
				t.Fatal(err)
			}
			got := contract.CheckHandlerBoundaries(dir)
			if len(got) == 0 || !strings.Contains(got[0], tc.want) {
				t.Fatalf("expected forbidden import detection %q, got %v", tc.want, got)
			}
		})
	}
	// 真实 SQL 字面量必须拒绝；普通英文文案不得误伤（含大小写/上下文回归）。
	for _, lit := range []string{
		"SELECT id, name FROM users WHERE id = ?",
		"SELECT *\nFROM audit_logs\nWHERE action = ?",
		"INSERT INTO users (id, email) VALUES (?, ?)",
		"UPDATE users SET email = ? WHERE id = ?",
		"DELETE FROM users WHERE id = ?",
	} {
		dir := t.TempDir()
		if err := writeBoundaryStringSample(dir, "internal/api/bad_sql.go", lit); err != nil {
			t.Fatal(err)
		}
		got := contract.CheckHandlerBoundaries(dir)
		if len(got) == 0 || !strings.Contains(got[0], "handler must not contain SQL") {
			t.Fatalf("SQL literal %q not rejected: %v", lit, got)
		}
	}
	for _, lit := range []string{
		"Select a team from the list.",
		"select a team from the list.",
		"Please update the settings for this team and set it active.",
		"Delete from the list after confirmation.",
		"Choose an option from the menu.",
	} {
		dir := t.TempDir()
		if err := writeBoundaryStringSample(dir, "internal/api/ok_text.go", lit); err != nil {
			t.Fatal(err)
		}
		if got := contract.CheckHandlerBoundaries(dir); len(got) != 0 {
			t.Fatalf("ordinary copy %q falsely rejected: %v", lit, got)
		}
	}
}

func TestUnknownResponseFieldsAllowed(t *testing.T) {
	doc := testDocument(t)
	body := []byte(`{"success":true,"code":"OK","message":"OK","data":{"version":"0.1.0","future_data_field":123},"future_envelope_field":"ignored","request_id":"` +
		fixedRequestID + `","timestamp":"` + fixedTimestamp + `"}`)
	in := contract.ResponseInput{
		Method: "GET", Path: "/api/v1/version", Status: 200,
		ContentType: core.ContentTypeJSON, Body: body,
		Headers: http.Header{"X-Request-Id": {fixedRequestID}},
	}
	if err := doc.ValidateResponse(in); err != nil {
		t.Fatalf("unknown response fields must not fail: %v", err)
	}
	if err := doc.ValidateEnvelope(in); err != nil {
		t.Fatalf("unknown envelope fields must not fail: %v", err)
	}
	// DTO 零值默认允许未知字段；只有显式 DisallowAdditional 才写 false。
	isolated := contract.NewRegistry()
	type dto struct {
		Version string `json:"version"`
	}
	if err := isolated.RegisterDTO(contract.DTODefinition{
		Name: "OpenDTO", GoType: reflect.TypeOf(dto{}),
		Fields: []contract.DTOField{{Name: "version", Type: "string", Constraint: contract.Constraint{Required: true}}},
	}); err != nil {
		t.Fatal(err)
	}
	schema, ok := isolated.SchemaOf("OpenDTO")
	if !ok || schema["additionalProperties"] != true {
		t.Fatalf("expected additionalProperties=true by default, got %v", schema)
	}
	if err := isolated.RegisterDTO(contract.DTODefinition{
		Name: "ClosedDTO", GoType: reflect.TypeOf(dto{}), DisallowAdditional: true,
		Fields: []contract.DTOField{{Name: "version", Type: "string", Constraint: contract.Constraint{Required: true}}},
	}); err != nil {
		t.Fatal(err)
	}
	closed, _ := isolated.SchemaOf("ClosedDTO")
	if closed["additionalProperties"] != false {
		t.Fatalf("expected additionalProperties=false when explicitly disallowed, got %v", closed)
	}
}

func TestNestedDTOAdditionalProperties(t *testing.T) {
	newDoc := func(disallowNested bool) (*contract.Document, string) {
		r := contract.NewRegistry()
		type sample struct {
			Nested map[string]string `json:"nested"`
		}
		if err := r.RegisterDTO(contract.DTODefinition{
			Name: "NestedDTO", GoType: reflect.TypeOf(sample{}),
			Fields: []contract.DTOField{{
				Name: "nested", Type: "object", DisallowAdditional: disallowNested,
				Constraint: contract.Constraint{Required: true},
				Fields:     []contract.DTOField{{Name: "known", Type: "string", Constraint: contract.Constraint{Required: true}}},
			}},
		}); err != nil {
			t.Fatal(err)
		}
		meta := httpx.RouteMeta{
			ID: "api.nested.get", OperationID: "getNested", Method: "GET", Path: "/api/v1/nested",
			Surface: httpx.MetaSurfaceAPI, Auth: httpx.MetaAuthPublic, Scope: httpx.MetaScopeNone,
			CSRF: httpx.MetaCSRFNone, Elevation: httpx.MetaElevationNone, Audit: []string{"none"},
			RateLimit: httpx.MetaRateLimitAPIDefault, Concurrency: httpx.MetaConcurrencyNone, Idempotency: httpx.MetaIdempotencyNone,
		}
		r.MustRegister(contract.OperationDescriptor{
			Method: "GET", Path: "/api/v1/nested", Pagination: contract.PaginationNone, Batch: contract.BatchNone,
			Success: contract.ResponseSpec{Content: contract.EnvelopeContent("NestedDTO")},
		})
		doc, err := r.Document([]httpx.RouteMeta{meta})
		if err != nil {
			t.Fatal(err)
		}
		return doc, fmt.Sprintf(`{"success":true,"code":"OK","message":"OK","data":{"nested":{"known":"v","future_nested":123}},"request_id":%q,"timestamp":%q}`, fixedRequestID, fixedTimestamp)
	}
	openDoc, body := newDoc(false)
	nested := contract.Schema(openDoc.Components.Schemas["NestedDTO"]["properties"].(map[string]any)["nested"].(contract.Schema))
	if nested["additionalProperties"] != true {
		t.Fatalf("nested DTO must allow unknown fields by default, got %v", nested["additionalProperties"])
	}
	in := contract.ResponseInput{
		Method: "GET", Path: "/api/v1/nested", Status: 200,
		ContentType: core.ContentTypeJSON, Body: []byte(body),
		Headers: http.Header{"X-Request-Id": {fixedRequestID}},
	}
	if err := openDoc.ValidateResponse(in); err != nil {
		t.Fatalf("unknown nested response field must pass: %v", err)
	}
	closedDoc, closedBody := newDoc(true)
	closedNested := contract.Schema(closedDoc.Components.Schemas["NestedDTO"]["properties"].(map[string]any)["nested"].(contract.Schema))
	if closedNested["additionalProperties"] != false {
		t.Fatalf("explicitly disallowed nested DTO must have additionalProperties=false, got %v", closedNested["additionalProperties"])
	}
	in.Body = []byte(closedBody)
	if err := closedDoc.ValidateResponse(in); err == nil || !strings.Contains(err.Error(), "future_nested") {
		t.Fatalf("explicitly closed nested DTO must reject unknown field, got %v", err)
	}
}

func TestSecurityMatchesAuthScopesAndSSEBlankLineReset(t *testing.T) {
	// scopes 值差异（空 vs 非空）必须被识别。
	if contract.SecurityMatchesAuth([]map[string][]string{{"cookieSession": {"extra"}}}, httpx.MetaAuthSession, "/api/v1/version") {
		t.Fatal("extra security scopes must not match")
	}
	if !contract.SecurityMatchesAuth([]map[string][]string{{"cookieSession": {}}}, httpx.MetaAuthSession, "/api/v1/version") {
		t.Fatal("empty scopes must match session auth")
	}
	// SSE 空行清空事件缓冲：含 event/id 但无 data 的注释事件不得污染下一事件。
	strict := contract.ObjectSchema([]string{"event", "data"}, map[string]contract.Schema{
		"event": {"type": "string", "enum": []any{"message"}},
		"data":  {"type": "string"},
	})
	doc := &contract.Document{
		Paths: map[string]map[string]contract.OperationSpec{
			"/api/v1/events/stream": {"get": {
				Responses: map[string]any{"200": contract.ResponseSpec{
					Content: map[string]contract.MediaTypeSpec{"text/event-stream": {ItemSchema: strict}},
				}},
				Security: []map[string][]string{{"cookieSession": {}}},
			}},
		},
	}
	in := contract.ResponseInput{
		Method: "GET", Path: "/api/v1/events/stream", Status: 200,
		ContentType: "text/event-stream",
		Body:        []byte("event: stale\nid: 1\n\n: comment\nevent: message\ndata: ok\n\n"),
		Headers:     http.Header{"X-Request-Id": {fixedRequestID}},
	}
	if err := doc.ValidateResponse(in); err != nil {
		t.Fatalf("blank line must reset stale SSE event fields: %v", err)
	}
}

func TestAccessSurfaceDataRequiredNullableFields(t *testing.T) {
	doc := testDocument(t)
	schema, ok := doc.Components.Schemas["AccessSurfaceData"]
	if !ok {
		t.Fatal("missing AccessSurfaceData schema")
	}
	required, _ := schema["required"].([]string)
	for _, name := range []string{"scope", "team_id", "env_id", "allowed", "permissions", "menu"} {
		found := false
		for _, r := range required {
			if r == name {
				found = true
			}
		}
		if !found {
			t.Errorf("AccessSurfaceData required missing %q: %v", name, required)
		}
	}
	for _, name := range []string{"team_id", "env_id"} {
		prop := schema["properties"].(map[string]any)[name].(contract.Schema)
		if types, ok := prop["type"].([]string); !ok || len(types) != 2 || types[0] != "string" || types[1] != "null" {
			t.Errorf("%s must be nullable string, got %v", name, prop["type"])
		}
		if prop["pattern"] != contract.UUIDv7Pattern {
			t.Errorf("%s must enforce UUIDv7 pattern when non-null, got %v", name, prop["pattern"])
		}
	}
	baseData := func(extra string) []byte {
		return []byte(`{"success":true,"code":"OK","message":"OK","data":{"scope":"platform","team_id":null,"env_id":null,"allowed":[],"permissions":[],"menu":[]` + extra + `},"request_id":"` +
			fixedRequestID + `","timestamp":"` + fixedTimestamp + `"}`)
	}
	input := func(body []byte) contract.ResponseInput {
		return contract.ResponseInput{
			Method: "GET", Path: "/api/v1/access-surface", Status: 200,
			ContentType: core.ContentTypeJSON, Body: body,
			Headers: http.Header{"X-Request-Id": {fixedRequestID}},
		}
	}
	if err := doc.ValidateResponse(input(baseData(""))); err != nil {
		t.Fatalf("nullable null fields must pass: %v", err)
	}
	validUUID := `"019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a10"`
	withUUID := []byte(`{"success":true,"code":"OK","message":"OK","data":{"scope":"team","team_id":` + validUUID + `,"env_id":null,"allowed":[],"permissions":[],"menu":[]},"request_id":"` +
		fixedRequestID + `","timestamp":"` + fixedTimestamp + `"}`)
	if err := doc.ValidateResponse(input(withUUID)); err != nil {
		t.Fatalf("valid UUIDv7 team_id must pass: %v", err)
	}
	missingTeam := []byte(`{"success":true,"code":"OK","message":"OK","data":{"scope":"platform","env_id":null,"allowed":[],"permissions":[],"menu":[]},"request_id":"` +
		fixedRequestID + `","timestamp":"` + fixedTimestamp + `"}`)
	if err := doc.ValidateResponse(input(missingTeam)); err == nil || !strings.Contains(err.Error(), "team_id") {
		t.Fatalf("missing team_id must fail, got %v", err)
	}
	invalidTeam := []byte(`{"success":true,"code":"OK","message":"OK","data":{"scope":"team","team_id":"not-uuid","env_id":null,"allowed":[],"permissions":[],"menu":[]},"request_id":"` +
		fixedRequestID + `","timestamp":"` + fixedTimestamp + `"}`)
	if err := doc.ValidateResponse(input(invalidTeam)); err == nil {
		t.Fatal("invalid non-null team_id must fail UUIDv7 pattern")
	}
}

func TestRetryAfterByErrorCodeAndBatchSummary(t *testing.T) {
	doc := testDocument(t)
	body := []byte(`{"success":false,"code":"AGENT_UNAVAILABLE","message":"Agent unavailable.","request_id":"` + fixedRequestID + `","timestamp":"` + fixedTimestamp + `"}`)
	in := contract.ResponseInput{
		Method: "GET", Path: "/api/v1/version", Status: 503,
		ContentType: core.ContentTypeJSON, Body: body,
		Headers: http.Header{"X-Request-Id": {fixedRequestID}},
	}
	if err := doc.ValidateResponse(in); err == nil || !strings.Contains(err.Error(), "Retry-After") {
		t.Fatalf("AGENT_UNAVAILABLE requires Retry-After, got %v", err)
	}
	in.Headers.Set("Retry-After", "5")
	if err := doc.ValidateResponse(in); err != nil {
		t.Fatalf("valid AGENT_UNAVAILABLE rejected: %v", err)
	}
	// BATCH_PARTIAL_FAILURE 要求 summary.failed > 0 且 total == succeeded + failed。
	badBatch := []byte(`{"success":true,"code":"BATCH_PARTIAL_FAILURE","message":"Batch partially failed.","data":{"items":[],"summary":{"total":0,"succeeded":0,"failed":0}},"request_id":"` +
		fixedRequestID + `","timestamp":"` + fixedTimestamp + `"}`)
	batchIn := contract.ResponseInput{
		Method: "GET", Path: "/api/v1/version", Status: 200,
		ContentType: core.ContentTypeJSON, Body: badBatch,
		Headers: http.Header{"X-Request-Id": {fixedRequestID}},
	}
	if err := doc.ValidateEnvelope(batchIn); err == nil {
		t.Fatal("BATCH_PARTIAL_FAILURE with failed=0 must fail")
	}
}

func TestValidateSSEResponseItemSchema(t *testing.T) {
	// 使用要求 id 字段的 itemSchema 验证 SSE 事件对象字段级校验。
	strict := contract.ObjectSchema([]string{"event", "data", "id"}, map[string]contract.Schema{
		"event": {"type": "string"},
		"data":  {"type": "string"},
		"id":    {"type": "string"},
	})
	routes := testRoutes(t)
	doc, err := contract.DocumentOf(routes)
	if err != nil {
		t.Fatal(err)
	}
	doc.Paths["/api/v1/events/stream"] = map[string]contract.OperationSpec{
		"get": {
			OperationID: "streamEvents",
			Responses: map[string]any{"200": contract.ResponseSpec{
				Content: map[string]contract.MediaTypeSpec{
					"text/event-stream": {ItemSchema: strict},
				},
			}},
			Security: []map[string][]string{{"cookieSession": {}}},
		},
	}
	base := contract.ResponseInput{
		Method: "GET", Path: "/api/v1/events/stream", Status: 200,
		ContentType: "text/event-stream",
		Headers:     http.Header{"X-Request-Id": {fixedRequestID}},
	}
	base.Body = []byte("event: ping\ndata: {\"x\":1}\nid: 7\n\n")
	if err := doc.ValidateResponse(base); err != nil {
		t.Fatalf("valid SSE event must pass: %v", err)
	}
	base.Body = []byte("event: ping\ndata: {\"x\":1}\n\n")
	if err := doc.ValidateResponse(base); err == nil || !strings.Contains(err.Error(), "id") {
		t.Fatalf("SSE event missing required id must fail, got %v", err)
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

func writeBoundaryStringSample(root, rel, literal string) error {
	full := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
		return err
	}
	content := "package api\n\nvar sample = " + strconv.Quote(literal) + "\n"
	return os.WriteFile(full, []byte(content), 0644)
}

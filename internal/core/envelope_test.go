package core

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const (
	testRequestID = "019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a11"
	testNow       = Millis(1769322085514)
)

func TestSuccessEnvelopeGolden(t *testing.T) {
	env, err := NewSuccessEnvelope(testRequestID, map[string]string{"version": "v0.1.0"}, testNow)
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"success":true,"code":"OK","message":"OK","data":{"version":"v0.1.0"},"request_id":"019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a11","timestamp":"2026-01-25T06:21:25.514Z"}`
	raw, err := json.Marshal(env)
	if err != nil || string(raw) != want {
		t.Fatalf("success envelope = %s, %v\nwant %s", raw, err, want)
	}
	if err := env.Validate(); err != nil {
		t.Fatalf("Validate = %v", err)
	}
	// 空 data 省略；空集合 [] 与 0/false 不得被隐藏。
	empty, err := NewSuccessEnvelope(testRequestID, nil, testNow)
	if err != nil || strings.Contains(string(mustJSON(empty)), `"data"`) {
		t.Fatalf("nil data not omitted: %s, %v", mustJSON(empty), err)
	}
	collection, err := NewSuccessEnvelope(testRequestID, struct {
		Items []string `json:"items"`
		Total int      `json:"total"`
	}{Items: []string{}, Total: 0}, testNow)
	if err != nil || !strings.Contains(string(mustJSON(collection)), `"items":[],"total":0`) {
		t.Fatalf("empty items/zero hidden: %s, %v", mustJSON(collection), err)
	}
	if _, err := NewSuccessEnvelope("", nil, testNow); !errors.Is(err, ErrInvalidEnvelope) {
		t.Fatal("empty request_id accepted")
	}
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

func TestErrorEnvelopeValidationFieldsAndOmission(t *testing.T) {
	appErr := ValidationError(
		FieldError{Field: "security.allow_privileged", Code: FieldInvalidType, Message: "must be a boolean"},
		FieldError{Field: "endpoint", Code: FieldInvalidFormat, Message: "must be a valid tcp://host:port endpoint"},
	)
	env := NewErrorEnvelope(appErr, testRequestID, testNow)
	const want = `{"success":false,"code":"VALIDATION_ERROR","message":"Request validation failed.","data":{"fields":[{"field":"endpoint","code":"invalid_format","message":"must be a valid tcp://host:port endpoint"},{"field":"security.allow_privileged","code":"invalid_type","message":"must be a boolean"}]},"request_id":"019bf3d0-7c8a-7b2e-9a41-2f6c1d8e9a11","timestamp":"2026-01-25T06:21:25.514Z"}`
	if got := string(mustJSON(env)); got != want {
		t.Fatalf("error envelope =\n%s\nwant\n%s", got, want)
	}
	if err := env.Validate(); err != nil {
		t.Fatalf("Validate = %v", err)
	}
	// 422 无字段时仍输出空 fields 数组。
	emptyFields := NewErrorEnvelope(ValidationError(), testRequestID, testNow)
	if !strings.Contains(string(mustJSON(emptyFields)), `"data":{"fields":[]}`) || emptyFields.Validate() != nil {
		t.Fatalf("empty fields = %s", mustJSON(emptyFields))
	}
	// 404 防枚举：统一 message、无 data。
	nf := NewErrorEnvelope(
		New(CodeNotFound, WithMessage("secret user 42 missing"), WithData(ReasonData{"exists"})),
		testRequestID, testNow,
	)
	if nf.Message != "Not found." || len(nf.Data) != 0 || nf.Validate() != nil {
		t.Fatalf("404 envelope = %+v", nf)
	}
	// 非领域错误一律 500，不泄露原始文本。
	internal := NewErrorEnvelope(errors.New("SQL: password=secret"), testRequestID, testNow)
	if internal.Code != CodeInternalError || strings.Contains(string(mustJSON(internal)), "secret") || internal.Validate() != nil {
		t.Fatalf("internal envelope = %+v", internal)
	}
	// 直接提供 ValidationData 时也做排序/截断规范化。
	unsorted := New(CodeValidationError, WithData(ValidationData{Fields: []FieldError{
		{Field: "b", Code: FieldRequired}, {Field: "a", Code: FieldInvalidFormat},
	}}))
	normalized := NewErrorEnvelope(unsorted, testRequestID, testNow)
	if normalized.Data == nil || string(normalized.Data) != `{"fields":[{"field":"a","code":"invalid_format","message":""},{"field":"b","code":"required","message":""}]}` || normalized.Validate() != nil {
		t.Fatalf("ValidationData not normalized: %s", normalized.Data)
	}
	// 结构化 data 细节。
	detail := NewErrorEnvelope(
		New(CodeOperationNotAllowed, WithData(RestrictionData{Restriction: "allow_host_network"})),
		testRequestID, testNow,
	)
	if string(detail.Data) != `{"restriction":"allow_host_network"}` || detail.Validate() != nil {
		t.Fatalf("detail = %+v", detail)
	}
}

func TestEnvelopeValidateRejectsInvalid(t *testing.T) {
	base, err := NewSuccessEnvelope(testRequestID, nil, testNow)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		mut  func(*Envelope)
	}{
		{"bad request_id", func(e *Envelope) { e.RequestID = "not-uuid" }},
		{"bad timestamp", func(e *Envelope) { e.Timestamp = "2026-12-25T09:00:00Z" }},
		{"success with error code", func(e *Envelope) { e.Code = CodeValidationError }},
		{"failure without message", func(e *Envelope) { e.Success = false; e.Code = CodeForbidden; e.Message = "" }},
		{"failure with OK", func(e *Envelope) { e.Success = false }},
		{"unknown code", func(e *Envelope) { e.Success = false; e.Code = "MADE_UP" }},
		{"scalar data", func(e *Envelope) { e.Data = json.RawMessage(`"oops"`) }},
		{"invalid JSON data", func(e *Envelope) { e.Data = json.RawMessage(`{`) }},
		{"404 with data", func(e *Envelope) {
			e.Success = false
			e.Code = CodeNotFound
			e.Message = "Not found."
			e.Data = json.RawMessage(`{"a":1}`)
		}},
		{"validation without fields", func(e *Envelope) {
			e.Success = false
			e.Code = CodeValidationError
			e.Message = "bad"
			e.Data = json.RawMessage(`{}`)
		}},
		{"unsorted fields", func(e *Envelope) {
			e.Success = false
			e.Code = CodeValidationError
			e.Message = "bad"
			e.Data = json.RawMessage(`{"fields":[{"field":"b","code":"required","message":"x"},{"field":"a","code":"required","message":"y"}]}`)
		}},
		{"invalid field code", func(e *Envelope) {
			e.Success = false
			e.Code = CodeValidationError
			e.Message = "bad"
			e.Data = json.RawMessage(`{"fields":[{"field":"a","code":"made_up","message":"x"}]}`)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := base
			tc.mut(&e)
			if err := e.Validate(); !errors.Is(err, ErrInvalidEnvelope) {
				t.Fatalf("Validate = %v, want ErrInvalidEnvelope", err)
			}
		})
	}
}

func TestWriteEnvelopeAndErrorHeaders(t *testing.T) {
	rec := httptest.NewRecorder()
	rl := New(CodeRateLimitExceeded, WithRetryAfter(3))
	rl.WriteJSON(rec, testRequestID, testNow)
	if rec.Code != 429 || rec.Header().Get("Retry-After") != "3" ||
		rec.Header().Get("Content-Type") != ContentTypeJSON ||
		rec.Header().Get("Cache-Control") != CacheControlNoStore {
		t.Fatalf("headers = %v, status = %d", rec.Header(), rec.Code)
	}
	var env Envelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil || env.Code != CodeRateLimitExceeded || env.Success {
		t.Fatalf("body = %s, %v", rec.Body.String(), err)
	}
	authRec := httptest.NewRecorder()
	New(CodeUnauthenticated, WithBearerChallenge()).WriteJSON(authRec, testRequestID, testNow)
	if authRec.Code != 401 || authRec.Header().Get("WWW-Authenticate") != BearerChallenge {
		t.Fatalf("401 headers = %v", authRec.Header())
	}
}

func TestHTMLMappingOf(t *testing.T) {
	appErr := ValidationError(FieldError{Field: "limit", Code: FieldOutOfRange, Message: "out of range"})
	mapped := HTMLMappingOf(appErr, testRequestID)
	if mapped.Status != 422 || mapped.Code != CodeValidationError || len(mapped.Fields) != 1 ||
		mapped.Fields[0].Field != "limit" || mapped.Fields[0].Code != FieldOutOfRange {
		t.Fatalf("html 422 = %+v", mapped)
	}
	h := mapped.Headers()
	if h.Get("Vary") != HTMLVaryHeader || h.Get("Cache-Control") != "no-store" || h.Get("HX-Trigger") != "" {
		t.Fatalf("422 headers = %v", h)
	}
	unauth := HTMLMappingOf(New(CodeUnauthenticated), testRequestID)
	unauth.SetLoginRedirect("/environments")
	h = unauth.Headers()
	if h.Get("HX-Redirect") != "/login?return_to=%2Fenvironments" || h.Get("WWW-Authenticate") != "" {
		t.Fatalf("401 html headers = %v", h)
	}
	unauth.SetLoginRedirect("//evil.example")
	if unauth.Headers().Get("HX-Redirect") != "/login?return_to=%2F" {
		t.Fatalf("unsafe return_to accepted: %v", unauth.Headers())
	}
	nf := HTMLMappingOf(New(CodeNotFound, WithMessage("leak")), testRequestID)
	if nf.Status != http.StatusNotFound || nf.Message != "Not found." {
		t.Fatalf("404 html mapping = %+v", nf)
	}
	rl := HTMLMappingOf(New(CodeRateLimitExceeded, WithRetryAfter(9)), testRequestID)
	if rl.Headers().Get("Retry-After") != "9" {
		t.Fatalf("429 html headers = %v", rl.Headers())
	}
}

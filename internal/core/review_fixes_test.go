package core

import (
	"database/sql"
	"database/sql/driver"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// 1. 默认时钟不得在包初始化时被冻结。
func TestDefaultGeneratorClockNotFrozen(t *testing.T) {
	before := NowMillis()
	id, err := NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	after := NowMillis()
	if id.Time() < before || id.Time() > after {
		t.Fatalf("generated ms=%d outside [%d,%d]", id.Time(), before, after)
	}
}

// 2. offset+limit 溢出与严格数字解析。
func TestParseOffsetPageOverflowAndStrictDigits(t *testing.T) {
	cases := []struct {
		name      string
		limit     string
		offset    string
		wantLimit int
		wantOff   int
		wantField string
		wantCode  FieldErrorCode
	}{
		{"max int64 limit overflow", fmt.Sprintf("%d", math.MaxInt64), "0", 0, 0, "limit", FieldOutOfRange},
		{"max int64 offset overflow", "50", fmt.Sprintf("%d", math.MaxInt64), 0, 0, "offset", FieldOutOfRange},
		{"min int64 offset", "50", fmt.Sprintf("%d", math.MinInt64), 0, 0, "offset", FieldOutOfRange},
		{"exact 10000", "200", "9800", 200, 9800, "", ""},
		{"over by one", "200", "9801", 0, 0, "offset", FieldOutOfRange},
		{"offset equals 10000", "1", "10000", 0, 0, "offset", FieldOutOfRange},
		{"plus sign limit", "+50", "0", 0, 0, "limit", FieldInvalidFormat},
		{"plus sign offset", "50", "+10", 0, 0, "offset", FieldInvalidFormat},
		{"leading zero limit", "050", "0", 0, 0, "limit", FieldInvalidFormat},
		{"leading zero offset", "50", "00", 0, 0, "offset", FieldInvalidFormat},
		{"negative zero offset", "50", "-0", 0, 0, "offset", FieldInvalidFormat},
		{"whitespace", " 50", "0", 0, 0, "limit", FieldInvalidFormat},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, errs := ParseOffsetPage(tc.limit, tc.offset)
			if tc.wantField == "" {
				if len(errs) != 0 || got.Limit != tc.wantLimit || got.Offset != tc.wantOff {
					t.Fatalf("got %+v, errs %+v", got, errs)
				}
				return
			}
			if len(errs) != 1 || errs[0].Field != tc.wantField || errs[0].Code != tc.wantCode {
				t.Fatalf("errs = %+v, want %s/%s", errs, tc.wantField, tc.wantCode)
			}
		})
	}
}

// 3. fields=id 与 id 始终返回。
func TestParseFieldsExplicitID(t *testing.T) {
	allowed := map[string]bool{"id": true, "name": true, "status": true}
	cases := []struct {
		raw  string
		want string
	}{
		{"id", "id"},
		{"id,name", "id,name"},
		{"name,id", "name,id"},
		{"name", "id,name"},
		{"", ""},
	}
	for _, tc := range cases {
		got, errs := ParseFields(tc.raw, allowed)
		if len(errs) != 0 || strings.Join(got, ",") != tc.want {
			t.Errorf("ParseFields(%q) = %v, errs %+v; want %q", tc.raw, got, errs, tc.want)
		}
	}
	if _, errs := ParseFields("id,id", allowed); len(errs) != 1 || errs[0].Code != FieldDuplicate {
		t.Fatalf("duplicate explicit id = %+v", errs)
	}
}

// 4. typed-nil *Error 与 nil 接收者 fail-closed。
func TestTypedNilErrorFailClosed(t *testing.T) {
	var typedNil *Error
	var err error = typedNil
	if got, ok := AsError(err); ok || got != nil {
		t.Fatalf("AsError(typed nil) = %v, %v", got, ok)
	}
	if CodeOf(err) != CodeInternalError || HTTPStatusOf(err) != http.StatusInternalServerError {
		t.Fatalf("typed nil code=%s status=%d", CodeOf(err), HTTPStatusOf(err))
	}
	if typedNil.StatusCode() != http.StatusInternalServerError || FieldErrorsOf(err) != nil {
		t.Fatal("typed nil receiver classification broken")
	}
	if errors.Is(err, CodeNotFound) {
		t.Fatal("typed nil matched NOT_FOUND")
	}
	rec := httptest.NewRecorder()
	typedNil.WriteJSON(rec, testRequestID, testNow)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("typed nil WriteJSON status = %d", rec.Code)
	}
	var env Envelope
	if json.Unmarshal(rec.Body.Bytes(), &env) != nil || env.Code != CodeInternalError || env.Validate() != nil {
		t.Fatalf("typed nil WriteJSON body = %s", rec.Body.String())
	}
}

// 5. VALIDATION_ERROR 必须有合法 data.fields；自定义 data 失败时回退。
type unmarshalableData struct{}

func (unmarshalableData) MarshalJSON() ([]byte, error) { return nil, errors.New("boom") }

func TestValidationEnvelopeRequiresFieldsAndFallsBack(t *testing.T) {
	fallback := NewErrorEnvelope(
		New(CodeValidationError, WithData(unmarshalableData{}), WithFields(FieldError{Field: "limit", Code: FieldOutOfRange})),
		testRequestID, testNow,
	)
	if fallback.Validate() != nil || string(fallback.Data) != `{"fields":[{"field":"limit","code":"out_of_range","message":""}]}` {
		t.Fatalf("fallback = %s, %v", fallback.Data, fallback.Validate())
	}
	for _, bad := range []string{
		"", "{}", `{"fields":null}`, `{"fields":"oops"}`,
		`{"fields":[{"field":"a","code":"made_up","message":"x"}]}`,
		`{"fields":[{"field":"b","code":"required","message":"x"},{"field":"a","code":"required","message":"y"}]}`,
		`{"fields":[` + strings.Repeat(`{"field":"f","code":"required","message":"x"},`, MaxFieldErrors) + `{"field":"f","code":"required","message":"x"}]}`,
	} {
		env := Envelope{
			Success: false, Code: CodeValidationError, Message: "Request validation failed.",
			RequestID: testRequestID, Timestamp: testNow.Format(),
		}
		if bad != "" {
			env.Data = json.RawMessage(bad)
		}
		if err := env.Validate(); !errors.Is(err, ErrInvalidEnvelope) {
			t.Errorf("Validate data=%q accepted", bad)
		}
	}
	// 额外码级 data 细节校验。
	partialOK := Envelope{Success: true, Code: CodeBatchPartialFailure, RequestID: testRequestID, Timestamp: testNow.Format(), Data: json.RawMessage(`{"summary":{"total":2,"succeeded":1,"failed":1}}`)}
	if err := partialOK.Validate(); err != nil {
		t.Fatalf("BATCH_PARTIAL_FAILURE valid rejected: %v", err)
	}
	partialBad := partialOK
	partialBad.Data = json.RawMessage(`{"summary":{"total":2,"succeeded":2,"failed":0}}`)
	if err := partialBad.Validate(); !errors.Is(err, ErrInvalidEnvelope) {
		t.Fatal("BATCH_PARTIAL_FAILURE failed=0 accepted")
	}
	customBad := NewErrorEnvelope(
		New(CodeValidationError, WithData(map[string]any{"unexpected": 1}), WithFields(FieldError{Field: "limit", Code: FieldOutOfRange})),
		testRequestID, testNow,
	)
	if customBad.Validate() != nil || string(customBad.Data) != `{"fields":[{"field":"limit","code":"out_of_range","message":""}]}` {
		t.Fatalf("invalid custom 422 data not replaced: %s", customBad.Data)
	}
	// 空 requestID 不 panic 且外壳有效。
	noID := NewErrorEnvelope(New(CodeForbidden), "", testNow)
	if err := noID.Validate(); err != nil {
		t.Fatalf("empty requestID fallback invalid: %v", err)
	}
}

// 6. Millis 零值 SQL NULL 往返与 NOT NULL 误写防护。
func TestMillisSQLZeroAsymmetry(t *testing.T) {
	var zero Millis
	if err := zero.Scan(nil); err != nil {
		t.Fatal(err)
	}
	v, err := zero.Value()
	if err != nil || v != nil {
		t.Fatalf("ZeroMillis.Value() = %v, %v; want nil (NULL)", v, err)
	}
	converted, err := driver.DefaultParameterConverter.ConvertValue(v)
	if err != nil || converted != nil {
		t.Fatalf("NULL parameter conversion = %v, %v; NOT NULL 列会拒绝该写入", converted, err)
	}
	m := Millis(1769322085514)
	v, err = m.Value()
	if err != nil || v != int64(1769322085514) {
		t.Fatalf("non-zero Value = %v, %v", v, err)
	}
	var roundtrip Millis
	if err := roundtrip.Scan(v); err != nil || roundtrip != m {
		t.Fatalf("roundtrip = %d, %v", roundtrip, err)
	}
	// 模拟 NOT NULL 列：零值写入产生 NULL 参数，被驱动/数据库拒绝；非零值写入成功。
	db := openNotNullStubDB(t)
	if _, err := db.Exec("INSERT INTO t (ts) VALUES (?)", zero); err == nil {
		t.Fatal("ZeroMillis written to NOT NULL column was accepted")
	}
	if _, err := db.Exec("INSERT INTO t (ts) VALUES (?)", m); err != nil {
		t.Fatalf("non-zero Millis rejected by NOT NULL column: %v", err)
	}
}

type notNullStubDriver struct{}

func (notNullStubDriver) Open(string) (driver.Conn, error) { return notNullStubConn{}, nil }

type notNullStubConn struct{}

func (notNullStubConn) Prepare(string) (driver.Stmt, error) { return notNullStubStmt{}, nil }
func (notNullStubConn) Close() error                        { return nil }
func (notNullStubConn) Begin() (driver.Tx, error)           { return nil, errors.New("not supported") }

type notNullStubStmt struct{}

func (notNullStubStmt) Close() error  { return nil }
func (notNullStubStmt) NumInput() int { return 1 }
func (notNullStubStmt) Exec(args []driver.Value) (driver.Result, error) {
	if len(args) != 1 || args[0] == nil {
		return nil, errors.New("NOT NULL constraint failed")
	}
	return driver.RowsAffected(1), nil
}
func (notNullStubStmt) Query([]driver.Value) (driver.Rows, error) {
	return nil, errors.New("not supported")
}

var registerNotNullOnce sync.Once

func openNotNullStubDB(t *testing.T) *sql.DB {
	t.Helper()
	registerNotNullOnce.Do(func() { sql.Register("core-not-null-stub", notNullStubDriver{}) })
	db, err := sql.Open("core-not-null-stub", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// 7. return_to 解码契约与 + 保持。
func TestReturnToDecodingContract(t *testing.T) {
	// 已解码入参：字面 '+' 与 '%2B' 原样保留，不做二次解码。
	for _, ok := range []string{"/environments?a=1+2", "/a%2Bb", "/environments/abc?tab=1"} {
		got, err := ValidateReturnTo(ok)
		if err != nil || got != ok {
			t.Errorf("ValidateReturnTo(%q) = %q, %v", ok, got, err)
		}
	}
	// 已编码入参：PathUnescape 不把 '+' 改写为空格。
	got, err := ValidateEncodedReturnTo("/environments%3Fa%3D1%2B2")
	if err != nil || got != "/environments?a=1+2" {
		t.Fatalf("ValidateEncodedReturnTo = %q, %v", got, err)
	}
	for _, bad := range []string{
		"%2F%2Fevil.example", "%252F%252Fevil.example", "%5Cevil", "%00", "%zz",
		"https://evil.example", "/%2f/evil", "/%5c", "/%0a",
	} {
		if _, err := ValidateEncodedReturnTo(bad); !errors.Is(err, ErrUnsafePath) {
			t.Errorf("ValidateEncodedReturnTo(%q) = %v", bad, err)
		}
	}
	if got := LoginRedirectPath("/environments?a=1+2"); got != "/login?return_to=%2Fenvironments%3Fa%3D1%2B2" {
		t.Fatalf("LoginRedirectPath = %q", got)
	}
}

// 8. API/HTML 字段集合一致性、ValidationData 来源与 404 清理。
func TestAPIAndHTMLFieldConsistency(t *testing.T) {
	fields := []FieldError{{Field: "b", Code: FieldOutOfRange}, {Field: "a", Code: FieldRequired}}
	cases := []struct {
		name string
		err  *Error
	}{
		{"WithFields", New(CodeValidationError, WithFields(fields...))},
		{"WithData", New(CodeValidationError, WithData(ValidationData{Fields: fields}))},
		{"both", New(CodeValidationError, WithFields(fields[0]), WithData(ValidationData{Fields: fields[1:]}))},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := NewErrorEnvelope(tc.err, testRequestID, testNow)
			html := HTMLMappingOf(tc.err, testRequestID)
			if env.Validate() != nil || html.Status != 422 || html.Code != CodeValidationError {
				t.Fatalf("env=%+v html=%+v", env, html)
			}
			var payload ValidationData
			if err := json.Unmarshal(env.Data, &payload); err != nil {
				t.Fatal(err)
			}
			want := NormalizeFieldErrors(fields)
			if len(payload.Fields) != len(want) || len(html.Fields) != len(want) {
				t.Fatalf("API fields=%+v HTML fields=%+v want=%+v", payload.Fields, html.Fields, want)
			}
			for i := range want {
				if payload.Fields[i] != want[i] || html.Fields[i] != want[i] {
					t.Fatalf("field %d mismatch: API=%+v HTML=%+v want=%+v", i, payload.Fields[i], html.Fields[i], want[i])
				}
			}
		})
	}
	nfErr := New(CodeNotFound, WithFields(FieldError{Field: "id", Code: FieldRequired}), WithData(ReasonData{"leak"}))
	nfEnv := NewErrorEnvelope(nfErr, testRequestID, testNow)
	nfHTML := HTMLMappingOf(nfErr, testRequestID)
	if nfEnv.Validate() != nil || len(nfEnv.Data) != 0 || len(nfHTML.Fields) != 0 || nfHTML.Message != "Not found." {
		t.Fatalf("404 leaked fields/data: env=%+v html=%+v", nfEnv, nfHTML)
	}
	unknownHTML := HTMLMappingOf(&Error{Code: Code("MADE_UP"), Message: "oops"}, testRequestID)
	if unknownHTML.Code != CodeInternalError || unknownHTML.Status != 500 || unknownHTML.Message != CodeInternalError.DefaultMessage() {
		t.Fatalf("unknown HTML mapping = %+v", unknownHTML)
	}
	okHTML := HTMLMappingOf(&Error{Code: CodeOK}, testRequestID)
	if okHTML.Code != CodeInternalError || okHTML.Status != 500 {
		t.Fatalf("success code HTML mapping = %+v", okHTML)
	}
}

// 9. 游标严格签名长度与非规范 base64url。
func TestCursorTokenStrictness(t *testing.T) {
	payload, err := MarshalCursorPayload(CursorPayload{LastID: "id", Binding: "b", ExpiresAt: testNow.Add(DefaultCursorTTL)})
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{0, 1, 31, 33} {
		if _, err := EncodeCursorToken(payload, make([]byte, n)); !errors.Is(err, ErrInvalidCursor) {
			t.Errorf("signature len %d accepted", n)
		}
	}
	token, err := EncodeCursorToken(payload, make([]byte, CursorSignatureBytes))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(token)
	// 修改最后一个 base64url 字符的低位以制造非规范编码（解码字节相同但尾随位非零）。
	nonCanonical := token[:len(token)-1] + string(base64.RawURLEncoding.EncodeToString([]byte{raw[len(raw)-1] | 0x01})[0])
	if nonCanonical != token {
		if _, _, _, err := DecodeCursorToken(nonCanonical); !errors.Is(err, ErrInvalidCursor) {
			t.Fatalf("non-canonical base64url accepted: %q", nonCanonical)
		}
	}
}

// 非阻塞：中文按 Unicode 字符计数。
func TestParseSearchTextUnicodeRunes(t *testing.T) {
	cn200 := strings.Repeat("中", MaxSearchLength)
	if got, errs := ParseSearchText(cn200); got != cn200 || len(errs) != 0 {
		t.Fatalf("200 Chinese chars rejected (bytes=%d): %+v", len(cn200), errs)
	}
	if _, errs := ParseSearchText(strings.Repeat("中", MaxSearchLength+1)); len(errs) != 1 || errs[0].Code != FieldTooLong {
		t.Fatalf("201 Chinese chars = %+v", errs)
	}
}

// 非阻塞：Secret Clone 独立性与 Unmarshal 覆盖前清零。
func TestSecretCloneAndOverwriteSemantics(t *testing.T) {
	orig := NewSecret("first-secret-value")
	clone := orig.Clone()
	clone.Clear()
	if !clone.IsEmpty() || !orig.EqualString("first-secret-value") {
		t.Fatal("Clone/Clear shared underlying buffer")
	}
	target := NewSecret("old-secret")
	oldBuffer := target.value
	if err := target.UnmarshalText([]byte("new-secret")); err != nil {
		t.Fatal(err)
	}
	for _, b := range oldBuffer {
		if b != 0 {
			t.Fatal("UnmarshalText did not zero old secret buffer")
		}
	}
	if !target.EqualString("new-secret") {
		t.Fatal("UnmarshalText value broken")
	}
}

// 非阻塞：ContainedInRoot 内部拒绝危险字符与非规范路径。
func TestContainedInRootInternalValidation(t *testing.T) {
	const root = "/srv/root"
	for _, bad := range []string{
		"/srv/root/a\x00b", "/srv/root/a\nb", `/srv/root/a\b`,
		"/srv/root/../root/a.txt", "/srv/root//a.txt",
		"/srv/root2/a.txt", "/srv/root/./a.txt",
	} {
		if ContainedInRoot(root, bad) {
			t.Errorf("ContainedInRoot(%q, %q) = true", root, bad)
		}
	}
	for _, badRoot := range []string{"relative", "/srv/root/", "/srv/root\x00", "/srv/../root"} {
		if ContainedInRoot(badRoot, "/srv/root/a.txt") {
			t.Errorf("ContainedInRoot(%q, ...) = true", badRoot)
		}
	}
	if !ContainedInRoot(root, "/srv/root/a.txt") || !ContainedInRoot("/", "/etc/passwd") {
		t.Fatal("valid containment rejected")
	}
}

// 非阻塞：URL 查询值只解码一次的典型调用路径。
func TestReturnToFromURLValues(t *testing.T) {
	q := url.Values{"return_to": {"/environments?a=1+2"}}
	safe, err := ValidateReturnTo(q.Get("return_to"))
	if err != nil || safe != "/environments?a=1+2" {
		t.Fatalf("URL values path broken: %q, %v", safe, err)
	}
}

// 第二轮复核：成功 OK / 普通错误允许数组 data，仅固定对象细节码强制对象。
func TestEnvelopeArrayDataAllowedForNonObjectCodes(t *testing.T) {
	okArray, err := NewSuccessEnvelope(testRequestID, []string{"a", "b"}, testNow)
	if err != nil || okArray.Validate() != nil {
		t.Fatalf("success OK with array data rejected: %v", err)
	}
	errArray := Envelope{
		Success: false, Code: CodeInvalidRequest, Message: "Invalid request.",
		Data: json.RawMessage(`["a"]`), RequestID: testRequestID, Timestamp: testNow.Format(),
	}
	if err := errArray.Validate(); err != nil {
		t.Fatalf("error code with array data rejected: %v", err)
	}
	// 要求对象细节的码遇到数组 data 必须失败。
	for _, code := range []Code{CodeBatchPartialFailure, CodeOperationNotAllowed, CodeScanPolicyBlocked, CodeHelmAgentModeUnsupported} {
		env := Envelope{
			Success: code.IsSuccess(), Code: code, Message: code.DefaultMessage(),
			Data: json.RawMessage(`["a"]`), RequestID: testRequestID, Timestamp: testNow.Format(),
		}
		if err := env.Validate(); !errors.Is(err, ErrInvalidEnvelope) {
			t.Errorf("%s with array data accepted", code)
		}
	}
}

// 第二轮复核：必填 data 的四个码缺 data 必失败，可选 data 的码仍可通过。
func TestEnvelopeRequiredDataCodes(t *testing.T) {
	required := map[Code]json.RawMessage{
		CodeBatchPartialFailure:      json.RawMessage(`{"items":[{"id":"a","status":"succeeded"},{"id":"b","status":"failed"}],"summary":{"total":2,"succeeded":1,"failed":1}}`),
		CodeOperationNotAllowed:      json.RawMessage(`{"restriction":"allow_host_network"}`),
		CodeScanPolicyBlocked:        json.RawMessage(`{"reason":"severity"}`),
		CodeHelmAgentModeUnsupported: json.RawMessage(`{"reason":"agent_capability_missing"}`),
	}
	for code, data := range required {
		missing := Envelope{
			Success: code.IsSuccess(), Code: code, Message: code.DefaultMessage(),
			RequestID: testRequestID, Timestamp: testNow.Format(),
		}
		if err := missing.Validate(); !errors.Is(err, ErrInvalidEnvelope) {
			t.Errorf("%s without data accepted", code)
		}
		present := missing
		present.Data = data
		if err := present.Validate(); err != nil {
			t.Errorf("%s with required data rejected: %v", code, err)
		}
	}
	// BATCH_PARTIAL_FAILURE 汇总字段一致性与非法边界。
	badSummaries := []string{
		`{"summary":{"total":2,"succeeded":2,"failed":0}}`,
		`{"summary":{"total":3,"succeeded":1,"failed":1}}`,
		`{"summary":{"total":2,"failed":1}}`,
		`{"summary":{"total":2,"succeeded":-1,"failed":3}}`,
		`{"items":[{"id":"a"}],"summary":{"total":2,"succeeded":1,"failed":1}}`,
	}
	for _, data := range badSummaries {
		env := Envelope{
			Success: true, Code: CodeBatchPartialFailure, Message: CodeBatchPartialFailure.DefaultMessage(),
			Data: json.RawMessage(data), RequestID: testRequestID, Timestamp: testNow.Format(),
		}
		if err := env.Validate(); !errors.Is(err, ErrInvalidEnvelope) {
			t.Errorf("BATCH_PARTIAL_FAILURE data=%s accepted", data)
		}
	}
	// 可选 data 的错误码缺 data 仍合法。
	for _, code := range []Code{CodeFeatureDisabled, CodeVersionConflict, CodeForbidden, CodeInternalError} {
		env := Envelope{
			Success: false, Code: code, Message: code.DefaultMessage(),
			RequestID: testRequestID, Timestamp: testNow.Format(),
		}
		if err := env.Validate(); err != nil {
			t.Errorf("optional data code %s rejected: %v", code, err)
		}
	}
}

// 第二轮复核：%xx 通用控制/分隔符检测含双重编码。
func TestReturnToEncodedControlAndDelimiterRejection(t *testing.T) {
	decodedBad := []string{
		"/a%09b", "/a%1fb", "/a%7fb", "/a%2509b", "/a%251Fb",
		"/a%252Fb", "/a%255Cb", "/a%0Ab", "/a%0Db", "/a%2Fb", "/a%5Cb", "/a%00b",
	}
	for _, bad := range decodedBad {
		if _, err := ValidateReturnTo(bad); !errors.Is(err, ErrUnsafePath) {
			t.Errorf("ValidateReturnTo(%q) accepted", bad)
		}
	}
	encodedBad := []string{
		"/a%09b", "/a%1fb", "/a%7fb", "/a%2509b", "/a%251Fb",
		"/a%252Fb", "/a%255Cb", "/a%0Ab", "/a%0Db", "/a%00b",
		"/%2F%2Fevil.example", "%252F%252Fevil.example", "%5Cevil", "%zz",
	}
	for _, bad := range encodedBad {
		if _, err := ValidateEncodedReturnTo(bad); !errors.Is(err, ErrUnsafePath) {
			t.Errorf("ValidateEncodedReturnTo(%q) accepted", bad)
		}
	}
	for _, ok := range []string{"/environments?a=1+2", "/a%2Bb", "/a%20b"} {
		if got, err := ValidateEncodedReturnTo(ok); err != nil || got != strings.ReplaceAll(strings.ReplaceAll(ok, "%2B", "+"), "%20", " ") {
			t.Errorf("ValidateEncodedReturnTo(%q) = %q, %v", ok, got, err)
		}
	}
}

// 非阻塞：WithData(map{"fields": ...}) 归一化与 HTML 空字段切片。
func TestCustomFieldsMapNormalizedAndHTMLEmptyFields(t *testing.T) {
	custom := New(CodeValidationError, WithData(map[string]any{"fields": []FieldError{
		{Field: "b", Code: FieldRequired}, {Field: "a", Code: FieldInvalidFormat},
	}}))
	env := NewErrorEnvelope(custom, testRequestID, testNow)
	if env.Validate() != nil || string(env.Data) != `{"fields":[{"field":"a","code":"invalid_format","message":""},{"field":"b","code":"required","message":""}]}` {
		t.Fatalf("custom fields map not normalized: %s, %v", env.Data, env.Validate())
	}
	html := HTMLMappingOf(New(CodeForbidden), testRequestID)
	if html.Fields == nil || len(html.Fields) != 0 {
		t.Fatalf("HTML empty fields should be non-nil empty slice: %#v", html.Fields)
	}
}

// 非阻塞：UUIDv7 默认时钟经过短暂推进接近当前时间。
func TestUUIDv7DefaultClockAdvances(t *testing.T) {
	first, err := NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(3 * time.Millisecond)
	second, err := NewUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	if second.Time() <= first.Time() || second.Time() > NowMillis() {
		t.Fatalf("clock advance failed: %d -> %d", first.Time(), second.Time())
	}
}

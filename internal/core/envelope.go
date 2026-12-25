package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

const (
	// EnvelopeCodeOK 是成功响应 code 字段的固定取值。
	EnvelopeCodeOK = "OK"
	// ContentTypeJSON 是全部 /api/v1 JSON 响应的固定 Content-Type。
	ContentTypeJSON = "application/json; charset=utf-8"
	// CacheControlNoStore 是全部 API 与敏感响应的缓存策略。
	CacheControlNoStore = "no-store"
)

// ErrInvalidEnvelope 表示响应外壳不满足 API 契约 §3 的字段/码值约束。
var ErrInvalidEnvelope = errors.New("core: invalid API envelope")

// fallbackRequestID 仅在 CSPRNG 失败且调用方未提供 request_id 时作为安全回退，
// 保持 UUIDv7 格式以满足外壳校验，不作为真实请求标识。
// 正常请求由上游请求 ID 中间件（#42）使用 crypto/rand 生成并注入，
// 上游应对 CSPRNG 失败记录告警指标；此处回退仅为避免 panic 的兜底。
const fallbackRequestID = "00000000-0000-7000-8000-000000000000"

// Envelope 是 /api/v1 统一响应外壳（API 契约 §3.1）。
// 字段顺序固定；message（成功可选）与 data（无响应体/错误默认省略）使用 omitempty。
type Envelope struct {
	Success   bool            `json:"success"`
	Code      Code            `json:"code"`
	Message   string          `json:"message,omitempty"`
	Data      json.RawMessage `json:"data,omitempty"`
	RequestID string          `json:"request_id"`
	Timestamp string          `json:"timestamp"`
}

// NewSuccessEnvelope 构造 2xx 成功外壳；data 为 nil 或 JSON null 时省略 data。
func NewSuccessEnvelope(requestID string, data any, now Millis) (Envelope, error) {
	if requestID == "" {
		return Envelope{}, fmt.Errorf("%w: empty request_id", ErrInvalidEnvelope)
	}
	if now.IsZero() {
		now = NowMillis()
	}
	env := Envelope{
		Success:   true,
		Code:      CodeOK,
		Message:   CodeOK.DefaultMessage(),
		RequestID: requestID,
		Timestamp: now.Format(),
	}
	if data != nil {
		raw, err := json.Marshal(data)
		if err != nil {
			return Envelope{}, fmt.Errorf("%w: marshal data: %v", ErrInvalidEnvelope, err)
		}
		if string(raw) != "null" {
			env.Data = raw
		}
	}
	return env, nil
}

// NewErrorEnvelope 将任意 error 翻译为不泄露内部细节的失败外壳。
// 非 *Error 一律映射为 500 INTERNAL_ERROR，404 统一 message 且无 data。
func NewErrorEnvelope(err error, requestID string, now Millis) Envelope {
	appErr, ok := AsError(err)
	if !ok {
		appErr = New(CodeInternalError)
	}
	code := appErr.Code
	if !code.IsKnown() || code.IsSuccess() {
		code = CodeInternalError
	}
	if requestID == "" {
		if id, err := NewUUIDv7(); err == nil {
			requestID = id.String()
		} else {
			requestID = fallbackRequestID
		}
	}
	if now.IsZero() {
		now = NowMillis()
	}
	env := Envelope{
		Success:   false,
		Code:      code,
		Message:   appErr.Message,
		RequestID: requestID,
		Timestamp: now.Format(),
	}
	if env.Message == "" {
		env.Message = code.DefaultMessage()
	}
	if code == CodeNotFound {
		env.Message = CodeNotFound.DefaultMessage()
		return env
	}
	fields := NormalizeFieldErrors(ErrorFields(appErr))
	data := appErr.Data
	_, isValidationData := data.(ValidationData)
	_, isValidationPtr := data.(*ValidationData)
	if data == nil && (hasFieldsData(code) || len(fields) > 0) {
		data = ValidationData{Fields: fields}
	} else if isValidationData || isValidationPtr {
		data = ValidationData{Fields: fields}
	}
	if data != nil {
		raw, marshalErr := json.Marshal(data)
		if marshalErr != nil && code == CodeValidationError {
			// 自定义 data 序列化失败时回退到规范的 ValidationData，绝不产生缺 fields 的 422 外壳。
			raw, marshalErr = json.Marshal(ValidationData{Fields: NormalizeFieldErrors(fields)})
		}
		if marshalErr == nil && string(raw) != "null" {
			env.Data = raw
		}
	}
	if code == CodeValidationError {
		var check struct {
			Fields []FieldError `json:"fields"`
		}
		if len(env.Data) == 0 || json.Unmarshal(env.Data, &check) != nil || check.Fields == nil {
			raw, _ := json.Marshal(ValidationData{Fields: NormalizeFieldErrors(fields)})
			env.Data = raw
		}
	}
	if len(env.Data) > 0 {
		env.Data = normalizeDataFields(env.Data)
	}
	return env
}

// normalizeDataFields 对任何含顶层 fields 数组的自定义 data 做统一排序与截断，
// 确保 WithData(map[string]any{"fields": ...}) 与 WithFields 得到一致顺序。
func normalizeDataFields(raw json.RawMessage) json.RawMessage {
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil || obj == nil {
		return raw
	}
	fieldRaw, ok := obj["fields"]
	if !ok {
		return raw
	}
	var parsed []FieldError
	if json.Unmarshal(fieldRaw, &parsed) != nil || parsed == nil {
		return raw
	}
	normalized, err := json.Marshal(NormalizeFieldErrors(parsed))
	if err != nil {
		return raw
	}
	obj["fields"] = normalized
	out, err := json.Marshal(obj)
	if err != nil {
		return raw
	}
	return out
}

// Validate 校验外壳字段与稳定码值约束（供生成侧与测试断言复用）。
func (e Envelope) Validate() error {
	if !ValidateUUIDv7(e.RequestID) {
		return fmt.Errorf("%w: request_id must be a UUIDv7", ErrInvalidEnvelope)
	}
	if _, err := ParseRFC3339Millis(e.Timestamp); err != nil {
		return fmt.Errorf("%w: timestamp: %v", ErrInvalidEnvelope, err)
	}
	if e.Success {
		if !e.Code.IsSuccess() {
			return fmt.Errorf("%w: success=true with non-success code %q", ErrInvalidEnvelope, e.Code)
		}
	} else {
		if e.Code.IsSuccess() || !e.Code.IsKnown() {
			return fmt.Errorf("%w: success=false with invalid code %q", ErrInvalidEnvelope, e.Code)
		}
		if strings.TrimSpace(e.Message) == "" {
			return fmt.Errorf("%w: error message required", ErrInvalidEnvelope)
		}
	}
	if len(e.Data) > 0 {
		if !json.Valid(e.Data) {
			return fmt.Errorf("%w: invalid data JSON", ErrInvalidEnvelope)
		}
		trimmed := strings.TrimSpace(string(e.Data))
		if !strings.HasPrefix(trimmed, "{") && !strings.HasPrefix(trimmed, "[") {
			return fmt.Errorf("%w: data must be an object or array", ErrInvalidEnvelope)
		}
	}
	if e.Code == CodeNotFound {
		if e.Message != CodeNotFound.DefaultMessage() || len(e.Data) > 0 {
			return fmt.Errorf("%w: NOT_FOUND requires uniform message and no data", ErrInvalidEnvelope)
		}
	}
	if e.Code == CodeValidationError && len(e.Data) == 0 {
		return fmt.Errorf("%w: VALIDATION_ERROR requires data.fields", ErrInvalidEnvelope)
	}
	if len(e.Data) > 0 && hasFieldsData(e.Code) {
		var payload struct {
			Fields []FieldError `json:"fields"`
		}
		if err := json.Unmarshal(e.Data, &payload); err != nil {
			return fmt.Errorf("%w: decode data.fields: %v", ErrInvalidEnvelope, err)
		}
		if payload.Fields == nil {
			return fmt.Errorf("%w: data.fields required for %s", ErrInvalidEnvelope, e.Code)
		}
		if len(payload.Fields) > MaxFieldErrors {
			return fmt.Errorf("%w: too many field errors", ErrInvalidEnvelope)
		}
		if err := validateSortedFieldErrors(payload.Fields); err != nil {
			return err
		}
	}
	return validateCodeSpecificData(e)
}

func validateSortedFieldErrors(fields []FieldError) error {
	for i, f := range fields {
		if f.Field == "" || !f.Code.IsKnown() {
			return fmt.Errorf("%w: invalid field error at %d", ErrInvalidEnvelope, i)
		}
		if i > 0 {
			prev := fields[i-1]
			if prev.Field > f.Field || (prev.Field == f.Field && prev.Code > f.Code) {
				return fmt.Errorf("%w: data.fields not stably sorted", ErrInvalidEnvelope)
			}
		}
	}
	return nil
}

// 固定 data 细节为必填的错误码（API 契约 §3.4/§3.5）；其它码的 data 均为可选。
func requiresData(e Code) bool {
	switch e {
	case CodeBatchPartialFailure, CodeOperationNotAllowed, CodeScanPolicyBlocked, CodeHelmAgentModeUnsupported:
		return true
	default:
		return false
	}
}

// validateCodeSpecificData 仅校验要求对象形状 data 的固定码；
// 成功 OK 与其它码允许 data 为数组或对象，不在此强制对象形状。
func validateCodeSpecificData(e Envelope) error {
	if !requiresData(e.Code) {
		return nil
	}
	if len(e.Data) == 0 {
		return fmt.Errorf("%w: %s requires data", ErrInvalidEnvelope, e.Code)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(e.Data, &raw); err != nil || raw == nil {
		return fmt.Errorf("%w: %s data must be an object", ErrInvalidEnvelope, e.Code)
	}
	switch e.Code {
	case CodeBatchPartialFailure:
		var detail struct {
			Items   json.RawMessage `json:"items"`
			Summary *struct {
				Total     *int `json:"total"`
				Succeeded *int `json:"succeeded"`
				Failed    *int `json:"failed"`
			} `json:"summary"`
		}
		if err := json.Unmarshal(e.Data, &detail); err != nil || detail.Summary == nil ||
			detail.Summary.Total == nil || detail.Summary.Succeeded == nil || detail.Summary.Failed == nil {
			return fmt.Errorf("%w: BATCH_PARTIAL_FAILURE requires summary.total/succeeded/failed", ErrInvalidEnvelope)
		}
		total, succeeded, failed := *detail.Summary.Total, *detail.Summary.Succeeded, *detail.Summary.Failed
		if succeeded < 0 || failed <= 0 || total != succeeded+failed {
			return fmt.Errorf("%w: BATCH_PARTIAL_FAILURE requires failed > 0 and total == succeeded + failed", ErrInvalidEnvelope)
		}
		if len(detail.Items) > 0 {
			var items []json.RawMessage
			if err := json.Unmarshal(detail.Items, &items); err != nil || len(items) != total {
				return fmt.Errorf("%w: BATCH_PARTIAL_FAILURE items length must equal summary.total", ErrInvalidEnvelope)
			}
		}
	case CodeOperationNotAllowed:
		var detail RestrictionData
		if err := json.Unmarshal(e.Data, &detail); err != nil || detail.Restriction == "" {
			return fmt.Errorf("%w: OPERATION_NOT_ALLOWED requires data.restriction", ErrInvalidEnvelope)
		}
	case CodeScanPolicyBlocked:
		var detail ReasonData
		if err := json.Unmarshal(e.Data, &detail); err != nil {
			return fmt.Errorf("%w: invalid SCAN_POLICY_BLOCKED data", ErrInvalidEnvelope)
		}
		switch detail.Reason {
		case "severity", "missing", "stale", "scan_unavailable":
		default:
			return fmt.Errorf("%w: invalid SCAN_POLICY_BLOCKED reason", ErrInvalidEnvelope)
		}
	case CodeHelmAgentModeUnsupported:
		var detail ReasonData
		if err := json.Unmarshal(e.Data, &detail); err != nil || detail.Reason != "agent_capability_missing" {
			return fmt.Errorf("%w: HELM_AGENT_MODE_UNSUPPORTED requires reason=agent_capability_missing", ErrInvalidEnvelope)
		}
	}
	return nil
}

func hasFieldsData(code Code) bool {
	switch code {
	case CodeValidationError, CodeGitSourceDeferred, CodeAgentUpgradeIncompatible, CodeRBACDangerousRules:
		return true
	default:
		return false
	}
}

// WriteEnvelope 写出统一 JSON 响应（含固定 Content-Type、Cache-Control 与调用方附加头）。
// status 由调用方按 HTTP 状态码选择，错误响应应传 appErr.StatusCode()。
func WriteEnvelope(w http.ResponseWriter, status int, env Envelope, headers http.Header) {
	for k, vals := range headers {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.Header().Set("Content-Type", ContentTypeJSON)
	w.Header().Set("Cache-Control", CacheControlNoStore)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(env)
}

// WriteJSON 将领域错误直接写为统一失败响应，并附带错误要求的响应头。
// nil 接收者按 500 INTERNAL_ERROR fail-closed，不泄露内部细节。
func (e *Error) WriteJSON(w http.ResponseWriter, requestID string, now Millis) {
	status := CodeInternalError.HTTPStatus()
	var headers http.Header
	if e != nil {
		status = e.StatusCode()
		headers = e.Headers()
	}
	WriteEnvelope(w, status, NewErrorEnvelope(e, requestID, now), headers)
}

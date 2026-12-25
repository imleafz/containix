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
		requestID = MustUUIDv7().String()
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
	data := appErr.Data
	if vd, ok := data.(ValidationData); ok {
		data = ValidationData{Fields: NormalizeFieldErrors(vd.Fields)}
	}
	if data == nil && (hasFieldsData(code) || len(appErr.Fields) > 0) {
		data = ValidationData{Fields: NormalizeFieldErrors(appErr.Fields)}
	}
	if data != nil {
		if raw, marshalErr := json.Marshal(data); marshalErr == nil && string(raw) != "null" {
			env.Data = raw
		}
	}
	return env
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
		for i, f := range payload.Fields {
			if f.Field == "" || !f.Code.IsKnown() {
				return fmt.Errorf("%w: invalid field error at %d", ErrInvalidEnvelope, i)
			}
			if i > 0 {
				prev := payload.Fields[i-1]
				if prev.Field > f.Field || (prev.Field == f.Field && prev.Code > f.Code) {
					return fmt.Errorf("%w: data.fields not stably sorted", ErrInvalidEnvelope)
				}
			}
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
func (e *Error) WriteJSON(w http.ResponseWriter, requestID string, now Millis) {
	WriteEnvelope(w, e.StatusCode(), NewErrorEnvelope(e, requestID, now), e.Headers())
}

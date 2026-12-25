package core

import (
	"net/http"
	"sort"
)

// Code 是 /api/v1 全局稳定错误码（API 契约 §3.4/§3.5）。
// 已发布码不可改名、删除或改变语义；新增码属于非破坏性扩展。
type Code string

// 成功码。
const (
	CodeOK                  Code = "OK"
	CodeBatchPartialFailure Code = "BATCH_PARTIAL_FAILURE"
)

// 传输/请求/认证/授权/限流与通用业务错误码。
const (
	CodeInvalidRequest       Code = "INVALID_REQUEST"
	CodeInvalidCursor        Code = "INVALID_CURSOR"
	CodeUnauthenticated      Code = "UNAUTHENTICATED"
	CodeForbidden            Code = "FORBIDDEN"
	CodeCSRFailed            Code = "CSRF_FAILED"
	CodeElevationRequired    Code = "ELEVATION_REQUIRED"
	CodeFeatureDisabled      Code = "FEATURE_DISABLED"
	CodeOperationNotAllowed  Code = "OPERATION_NOT_ALLOWED"
	CodeScanPolicyBlocked    Code = "SCAN_POLICY_BLOCKED"
	CodeQuotaExceeded        Code = "QUOTA_EXCEEDED"
	CodeNotFound             Code = "NOT_FOUND"
	CodeMethodNotAllowed     Code = "METHOD_NOT_ALLOWED"
	CodeConflict             Code = "CONFLICT"
	CodeVersionConflict      Code = "VERSION_CONFLICT"
	CodeIdempotencyKeyReused Code = "IDEMPOTENCY_KEY_REUSED"
	CodeTOTPAlreadyEnabled   Code = "TOTP_ALREADY_ENABLED"
	CodePreconditionFailed   Code = "PRECONDITION_FAILED"
	CodePayloadTooLarge      Code = "PAYLOAD_TOO_LARGE"
	CodeNodeFileTooLarge     Code = "NODE_FILE_TOO_LARGE"
	CodeUnsupportedMediaType Code = "UNSUPPORTED_MEDIA_TYPE"
	CodeValidationError      Code = "VALIDATION_ERROR"
	CodePreconditionRequired Code = "PRECONDITION_REQUIRED"
	CodeRateLimitExceeded    Code = "RATE_LIMIT_EXCEEDED"
	CodeInternalError        Code = "INTERNAL_ERROR"
	CodeServiceUnavailable   Code = "SERVICE_UNAVAILABLE"
)

// 领域与 NF-06/Agent 相关稳定错误码（与矩阵 #33、ADR 0019、安全基线及 #35 逐字一致）。
const (
	CodeGitSourceDeferred           Code = "GIT_SOURCE_DEFERRED"
	CodeAgentUpgradeIncompatible    Code = "AGENT_UPGRADE_INCOMPATIBLE"
	CodeRBACDangerousRules          Code = "RBAC_DANGEROUS_RULES"
	CodeIdentityProviderUnreachable Code = "IDENTITY_PROVIDER_UNREACHABLE"
	CodeAgentOwnershipConflict      Code = "AGENT_OWNERSHIP_CONFLICT"
	CodeAgentUnavailable            Code = "AGENT_UNAVAILABLE"
	CodeInternalForwardUnavailable  Code = "INTERNAL_FORWARD_UNAVAILABLE"
	CodeScanUnavailable             Code = "SCAN_UNAVAILABLE"
	CodeHelmAgentModeUnsupported    Code = "HELM_AGENT_MODE_UNSUPPORTED"
	CodeInsufficientStorage         Code = "INSUFFICIENT_STORAGE"
)

// codeSpec 固定单个错误码的 HTTP 状态与默认安全诊断文案。
type codeSpec struct {
	status  int
	message string
}

var codeSpecs = map[Code]codeSpec{
	CodeOK:                          {http.StatusOK, "OK"},
	CodeBatchPartialFailure:         {http.StatusOK, "Batch partially failed."},
	CodeInvalidRequest:              {http.StatusBadRequest, "Invalid request."},
	CodeInvalidCursor:               {http.StatusBadRequest, "Invalid cursor."},
	CodeUnauthenticated:             {http.StatusUnauthorized, "Authentication required."},
	CodeForbidden:                   {http.StatusForbidden, "Forbidden."},
	CodeCSRFailed:                   {http.StatusForbidden, "CSRF validation failed."},
	CodeElevationRequired:           {http.StatusForbidden, "Elevation required."},
	CodeFeatureDisabled:             {http.StatusForbidden, "Feature disabled."},
	CodeOperationNotAllowed:         {http.StatusForbidden, "Operation not allowed by environment policy."},
	CodeScanPolicyBlocked:           {http.StatusForbidden, "Blocked by scan policy."},
	CodeQuotaExceeded:               {http.StatusForbidden, "Team quota exceeded."},
	CodeNotFound:                    {http.StatusNotFound, "Not found."},
	CodeMethodNotAllowed:            {http.StatusMethodNotAllowed, "Method not allowed."},
	CodeConflict:                    {http.StatusConflict, "Resource conflict."},
	CodeVersionConflict:             {http.StatusConflict, "Version conflict."},
	CodeIdempotencyKeyReused:        {http.StatusConflict, "Idempotency key reused with a different payload."},
	CodeTOTPAlreadyEnabled:          {http.StatusConflict, "TOTP already enabled."},
	CodeAgentOwnershipConflict:      {http.StatusConflict, "Agent ownership conflict."},
	CodePreconditionFailed:          {http.StatusPreconditionFailed, "Precondition failed."},
	CodePayloadTooLarge:             {http.StatusRequestEntityTooLarge, "Payload too large."},
	CodeNodeFileTooLarge:            {http.StatusRequestEntityTooLarge, "Node file too large."},
	CodeUnsupportedMediaType:        {http.StatusUnsupportedMediaType, "Unsupported media type."},
	CodeValidationError:             {http.StatusUnprocessableEntity, "Request validation failed."},
	CodeGitSourceDeferred:           {http.StatusUnprocessableEntity, "Git source is deferred."},
	CodeAgentUpgradeIncompatible:    {http.StatusUnprocessableEntity, "Incompatible agent version selected."},
	CodeRBACDangerousRules:          {http.StatusUnprocessableEntity, "Dangerous RBAC rules require exact confirmation."},
	CodePreconditionRequired:        {http.StatusPreconditionRequired, "Precondition required."},
	CodeRateLimitExceeded:           {http.StatusTooManyRequests, "Rate limit exceeded."},
	CodeInternalError:               {http.StatusInternalServerError, "Internal server error."},
	CodeIdentityProviderUnreachable: {http.StatusBadGateway, "Identity provider unreachable."},
	CodeServiceUnavailable:          {http.StatusServiceUnavailable, "Service unavailable."},
	CodeAgentUnavailable:            {http.StatusServiceUnavailable, "Agent unavailable."},
	CodeInternalForwardUnavailable:  {http.StatusServiceUnavailable, "Internal forward unavailable."},
	CodeScanUnavailable:             {http.StatusServiceUnavailable, "Scanner unavailable."},
	CodeHelmAgentModeUnsupported:    {http.StatusServiceUnavailable, "Helm agent mode unsupported."},
	CodeInsufficientStorage:         {http.StatusInsufficientStorage, "Insufficient storage."},
}

// Error 实现 error 接口，使 errors.Is(err, CodeNotFound) 可用。
func (c Code) Error() string { return string(c) }

// IsKnown 报告是否为 API 契约 §3.5 中已定义的稳定错误码。
func (c Code) IsKnown() bool {
	_, ok := codeSpecs[c]
	return ok
}

// IsSuccess 报告是否为 2xx 成功码（OK 或 BATCH_PARTIAL_FAILURE）。
func (c Code) IsSuccess() bool {
	return c == CodeOK || c == CodeBatchPartialFailure
}

// HTTPStatus 返回该错误码的 HTTP 状态码；未知码按 500 fail-closed。
func (c Code) HTTPStatus() int {
	if spec, ok := codeSpecs[c]; ok {
		return spec.status
	}
	return http.StatusInternalServerError
}

// DefaultMessage 返回不泄露内部细节的默认英文诊断文案。
func (c Code) DefaultMessage() string {
	if spec, ok := codeSpecs[c]; ok {
		return spec.message
	}
	return codeSpecs[CodeInternalError].message
}

// AllCodes 返回按字典序排序的全部稳定错误码（供契约一致性测试固化）。
func AllCodes() []Code {
	out := make([]Code, 0, len(codeSpecs))
	for c := range codeSpecs {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// FieldErrorCode 是 data.fields[].code 的固定枚举（API 契约 §3.3）。
type FieldErrorCode string

const (
	FieldRequired         FieldErrorCode = "required"
	FieldInvalidFormat    FieldErrorCode = "invalid_format"
	FieldInvalidType      FieldErrorCode = "invalid_type"
	FieldOutOfRange       FieldErrorCode = "out_of_range"
	FieldTooShort         FieldErrorCode = "too_short"
	FieldTooLong          FieldErrorCode = "too_long"
	FieldUnknownField     FieldErrorCode = "unknown_field"
	FieldUnknownParameter FieldErrorCode = "unknown_parameter"
	FieldNotAllowed       FieldErrorCode = "not_allowed"
	FieldUnsupportedValue FieldErrorCode = "unsupported_value"
	FieldConflict         FieldErrorCode = "conflict"
	FieldDuplicate        FieldErrorCode = "duplicate"
)

// IsKnown 报告是否为契约允许的字段错误码。
func (c FieldErrorCode) IsKnown() bool {
	switch c {
	case FieldRequired, FieldInvalidFormat, FieldInvalidType, FieldOutOfRange,
		FieldTooShort, FieldTooLong, FieldUnknownField, FieldUnknownParameter,
		FieldNotAllowed, FieldUnsupportedValue, FieldConflict, FieldDuplicate:
		return true
	default:
		return false
	}
}

// AllFieldErrorCodes 返回按字典序排序的字段错误码全集。
func AllFieldErrorCodes() []FieldErrorCode {
	out := []FieldErrorCode{
		FieldRequired, FieldInvalidFormat, FieldInvalidType, FieldOutOfRange,
		FieldTooShort, FieldTooLong, FieldUnknownField, FieldUnknownParameter,
		FieldNotAllowed, FieldUnsupportedValue, FieldConflict, FieldDuplicate,
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

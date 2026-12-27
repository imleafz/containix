package contract

import (
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/opsbaseline"
)

const (
	// OpenAPIVersion 是固定契约版本（API 契约 §1.1/§7.1）。
	OpenAPIVersion = "3.2.1"
	// ContractInfoVersion 是 /api/v1 契约版本，与运行构建版本解耦。
	ContractInfoVersion = "1.0.0"
	// JSONSchemaDialect 是 OpenAPI 3.2 固定方言 URI。
	JSONSchemaDialect = "https://spec.openapis.org/oas/3.2/dialect/2026-02-26"
	// ErrorResponsePrefix 是 components.responses 通用错误响应命名前缀。
	ErrorResponsePrefix = "Error"
	// UUIDv7Pattern 是业务标识与 request_id 的固定格式（API 契约 §2.2/§3.1）。
	UUIDv7Pattern = `^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`
	// RFC3339MillisPattern 是 UTC RFC 3339 毫秒时间格式（API 契约 §2.2）。
	RFC3339MillisPattern = `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$`
)

// CommonErrorStatuses 是 components.responses 通用的错误状态码全集（§7.1）。
var CommonErrorStatuses = []int{
	http.StatusBadRequest,
	http.StatusUnauthorized,
	http.StatusForbidden,
	http.StatusNotFound,
	http.StatusMethodNotAllowed,
	http.StatusConflict,
	http.StatusPreconditionFailed,
	http.StatusRequestEntityTooLarge,
	http.StatusUnsupportedMediaType,
	http.StatusUnprocessableEntity,
	http.StatusPreconditionRequired,
	http.StatusTooManyRequests,
	http.StatusInternalServerError,
	http.StatusBadGateway,
	http.StatusServiceUnavailable,
	http.StatusInsufficientStorage,
}

// HeaderSpec 是 OpenAPI Header Object。
type HeaderSpec struct {
	Description string `json:"description,omitempty"`
	Required    bool   `json:"required,omitempty"`
	Schema      Schema `json:"schema"`
}

// SecuritySchemeSpec 是 OpenAPI Security Scheme Object。
type SecuritySchemeSpec struct {
	Type        string `json:"type"`
	Description string `json:"description,omitempty"`
	Name        string `json:"name,omitempty"`
	In          string `json:"in,omitempty"`
	Scheme      string `json:"scheme,omitempty"`
}

// ErrorResponseName 返回指定状态码在 components.responses 中的通用错误响应名。
func ErrorResponseName(status int) string { return ErrorResponsePrefix + strconv.Itoa(status) }

func (r *Registry) installCommon() {
	// 响应头（§7.1）。
	r.headers["X-Request-Id"] = HeaderSpec{
		Description: "服务端生成的 UUIDv7 请求 ID，与外壳 request_id 一致。",
		Schema:      Schema{"type": "string", "format": "uuid", "pattern": UUIDv7Pattern},
	}
	r.headers["Retry-After"] = HeaderSpec{
		Description: "限流或暂不可用时的整数秒（>=1）。",
		Schema:      Schema{"type": "integer", "minimum": 1},
	}
	r.headers["ETag"] = HeaderSpec{
		Description: "单资源强 ETag（不带 W/）。",
		Schema:      Schema{"type": "string", "pattern": `^"[^"]+"$`},
	}
	r.headers["Location"] = HeaderSpec{
		Description: "创建资源或异步任务的位置。",
		Schema:      Schema{"type": "string"},
	}
	r.headers["Idempotent-Replayed"] = HeaderSpec{
		Description: "幂等键重放标记。",
		Schema:      Schema{"type": "boolean"},
	}

	// 安全方案（§7.1）。
	r.security["cookieSession"] = SecuritySchemeSpec{
		Type: "apiKey", Name: "__Host-containix_session", In: "cookie",
		Description: "同源 HttpOnly Cookie 会话。",
	}
	r.security["bearerApiKey"] = SecuritySchemeSpec{
		Type: "http", Scheme: "bearer", Description: "API Key Bearer 凭据。",
	}
	r.security["bearerMachine"] = SecuritySchemeSpec{
		Type: "http", Scheme: "bearer", Description: "Agent 节点凭据。",
	}
	r.security["bearerScim"] = SecuritySchemeSpec{
		Type: "http", Scheme: "bearer", Description: "SCIM 独立 cnxt_ Bearer 令牌。",
	}

	// 公共 Schema（§3、§4、§5.4、§7.1）。
	envelopeBase := func(success bool, codes []CodeLike) Schema {
		enum := make([]string, 0, len(codes))
		for _, c := range codes {
			enum = append(enum, string(c))
		}
		sort.Strings(enum)
		return ObjectSchema([]string{"success", "code", "request_id", "timestamp"}, map[string]Schema{
			"success":    {"type": "boolean", "enum": []any{success}},
			"code":       EnumSchema(enum),
			"message":    {"type": "string"},
			"data":       {"type": []string{"object", "array"}},
			"request_id": {"type": "string", "format": "uuid", "pattern": UUIDv7Pattern},
			"timestamp":  {"type": "string", "format": "date-time", "pattern": RFC3339MillisPattern},
		})
	}
	successCodes := []CodeLike{CodeLike(core.CodeOK), CodeLike(core.CodeBatchPartialFailure)}
	errorCodes := make([]CodeLike, 0, len(core.AllCodes()))
	for _, c := range core.AllCodes() {
		if !c.IsSuccess() {
			errorCodes = append(errorCodes, CodeLike(c))
		}
	}
	successEnv := envelopeBase(true, successCodes)
	errorEnv := envelopeBase(false, errorCodes)
	successEnv["required"] = []string{"success", "code", "request_id", "timestamp"}
	errorEnv["required"] = []string{"success", "code", "message", "request_id", "timestamp"}
	successEnv["additionalProperties"] = true
	errorEnv["additionalProperties"] = true
	r.schemas["SuccessEnvelope"] = successEnv
	r.schemas["ErrorEnvelope"] = errorEnv

	fieldErrCodes := make([]string, 0, len(core.AllFieldErrorCodes()))
	for _, c := range core.AllFieldErrorCodes() {
		fieldErrCodes = append(fieldErrCodes, string(c))
	}
	r.schemas["FieldError"] = ObjectSchema([]string{"field", "code", "message"}, map[string]Schema{
		"field":   {"type": "string", "minLength": 1},
		"code":    EnumSchema(fieldErrCodes),
		"message": {"type": "string"},
	})
	r.schemas["ValidationErrorData"] = ObjectSchema([]string{"fields"}, map[string]Schema{
		"fields": ArraySchema(Ref("FieldError")),
	})
	r.schemas["ValidationErrorData"]["properties"].(map[string]any)["fields"].(Schema)["maxItems"] = core.MaxFieldErrors

	r.schemas["OffsetPagination"] = ObjectSchema(
		[]string{"mode", "limit", "offset", "total", "has_more"},
		map[string]Schema{
			"mode":     {"type": "string", "enum": []any{"offset"}},
			"limit":    {"type": "integer", "minimum": core.MinLimit, "maximum": core.MaxLimit},
			"offset":   {"type": "integer", "minimum": 0},
			"total":    {"type": "integer", "minimum": 0},
			"has_more": {"type": "boolean"},
		},
	)
	r.schemas["CursorPagination"] = ObjectSchema(
		[]string{"mode", "limit", "next_cursor", "has_more"},
		map[string]Schema{
			"mode":        {"type": "string", "enum": []any{"cursor"}},
			"limit":       {"type": "integer", "minimum": core.MinLimit, "maximum": core.MaxLimit},
			"next_cursor": {"type": []string{"string", "null"}, "minLength": core.MinCursorLength, "maxLength": core.MaxCursorLength},
			"has_more":    {"type": "boolean"},
		},
	)
	r.schemas["BatchItemResult"] = ObjectSchema([]string{"id", "status"}, map[string]Schema{
		"id":      {"type": "string", "minLength": 1},
		"status":  {"type": "string", "enum": []any{"succeeded", "failed"}},
		"code":    {"type": "string"},
		"message": {"type": "string"},
	})
	r.schemas["BatchResult"] = ObjectSchema([]string{"items", "summary"}, map[string]Schema{
		"items": ArraySchema(Ref("BatchItemResult")),
		"summary": ObjectSchema([]string{"total", "succeeded", "failed"}, map[string]Schema{
			"total":     {"type": "integer", "minimum": 0},
			"succeeded": {"type": "integer", "minimum": 0},
			"failed":    {"type": "integer", "minimum": 0},
		}),
	})
	r.schemas["BatchRequest"] = ObjectSchema([]string{"items"}, map[string]Schema{
		"items": ArraySchema(Schema{"type": "object"}),
	})
	r.schemas["SCIMError"] = ObjectSchema([]string{"schemas", "status"}, map[string]Schema{
		"schemas":  {"type": "array", "items": Schema{"type": "string", "enum": []any{"urn:ietf:params:scim:api:messages:2.0:Error"}}},
		"status":   {"type": "string"},
		"scimType": {"type": "string"},
		"detail":   {"type": "string"},
	})
	r.schemas["SCIMListResponse"] = ObjectSchema([]string{"schemas", "totalResults", "startIndex", "itemsPerPage", "Resources"}, map[string]Schema{
		"schemas":      ArraySchema(Schema{"type": "string"}),
		"totalResults": {"type": "integer", "minimum": 0},
		"startIndex":   {"type": "integer", "minimum": 1},
		"itemsPerPage": {"type": "integer", "minimum": 0},
		"Resources":    ArraySchema(Schema{"type": "object"}),
	})
	r.schemas["StreamEvent"] = ObjectSchema([]string{"event", "data"}, map[string]Schema{
		"event": {"type": "string"},
		"data":  {"type": "string"},
		"id":    {"type": "string"},
	})
	// 资源 DTO（VersionData、AccessSurfaceData、AccessSurfaceMenuItem 等）由各 route owner
	// 通过 RegisterDTO 注册并绑定 Go 类型，避免第二份手写 Schema 事实源。

	// 通用错误响应组件（§7.1/§7.2）。
	requestIDHeader := map[string]any{"$ref": "#/components/headers/X-Request-Id"}
	for _, status := range CommonErrorStatuses {
		headers := map[string]any{"X-Request-Id": requestIDHeader}
		switch status {
		case http.StatusUnauthorized:
			headers["WWW-Authenticate"] = map[string]any{
				"description": `仅 Bearer API/机器端点发送 Bearer realm="containix"；Cookie/SSE 不发。`,
				"schema":      Schema{"type": "string"},
			}
		case http.StatusMethodNotAllowed:
			headers["Allow"] = map[string]any{
				"description": "该路径支持的方法列表（含隐式 HEAD）。",
				"schema":      Schema{"type": "string"},
			}
		case http.StatusTooManyRequests, http.StatusServiceUnavailable:
			headers["Retry-After"] = map[string]any{"$ref": "#/components/headers/Retry-After"}
		}
		resp := ResponseSpec{
			Description: http.StatusText(status),
			Headers:     headers,
			Content: map[string]MediaTypeSpec{
				"application/json; charset=utf-8": {Schema: Schema{"$ref": "#/components/schemas/ErrorEnvelope"}},
			},
		}
		if status == http.StatusUnprocessableEntity {
			resp.Content["application/json; charset=utf-8"] = MediaTypeSpec{Schema: Schema{
				"allOf": []any{
					Schema{"$ref": "#/components/schemas/ErrorEnvelope"},
					ObjectSchema([]string{"data"}, map[string]Schema{"data": Ref("ValidationErrorData")}),
				},
			}}
		}
		r.responses[ErrorResponseName(status)] = resp
	}
}

// CodeLike 将 core.Code 转为字符串枚举值。
type CodeLike core.Code

// EnvelopeContent 构造引用 SuccessEnvelope 与特定 data Schema 的 JSON 响应内容。
// dataRef 为空时仅引用 SuccessEnvelope（data 形态由端点文档声明）。
func EnvelopeContent(dataRef string) map[string]MediaTypeSpec {
	schema := Schema{"$ref": "#/components/schemas/SuccessEnvelope"}
	if dataRef != "" {
		schema = Schema{"allOf": []any{
			Schema{"$ref": "#/components/schemas/SuccessEnvelope"},
			ObjectSchema([]string{"data"}, map[string]Schema{"data": Ref(dataRef)}),
		}}
	}
	return map[string]MediaTypeSpec{
		"application/json; charset=utf-8": {Schema: schema},
	}
}

// ErrorContent 构造引用 ErrorEnvelope 的错误响应内容。
func ErrorContent() map[string]MediaTypeSpec {
	return map[string]MediaTypeSpec{
		"application/json; charset=utf-8": {Schema: Schema{"$ref": "#/components/schemas/ErrorEnvelope"}},
	}
}

// DefaultMaxBodyBytes 返回契约默认请求体上限。
func DefaultMaxBodyBytes() int64 { return opsbaseline.DefaultMaxBodyBytes }

// SCIMPathPrefix 是 SCIM RFC 7644 端点的固定路径前缀（API 契约 §3.6）。
const SCIMPathPrefix = "/api/v1/scim/v2/"

// IsSCIMPath 按路径前缀判定 SCIM 端点（列表/详情/写路由一致，与分页模式无关）。
func IsSCIMPath(path string) bool { return strings.HasPrefix(path, SCIMPathPrefix) }

// SecurityForAuth 将 RouteMeta.Auth 与路径前缀映射为 OpenAPI security 数组；不公开访问面返回 nil。
// SCIM 路径下 machine_token 使用 bearerScim，其他 machine_token 使用 bearerMachine。
func SecurityForAuth(auth httpx.MetaAuth, path string) []map[string][]string {
	switch auth {
	case httpx.MetaAuthPublic:
		return []map[string][]string{}
	case httpx.MetaAuthSession:
		return []map[string][]string{{"cookieSession": {}}}
	case httpx.MetaAuthAPIKey:
		return []map[string][]string{{"bearerApiKey": {}}}
	case httpx.MetaAuthSessionOrAPIKey:
		return []map[string][]string{{"cookieSession": {}}, {"bearerApiKey": {}}}
	case httpx.MetaAuthMachineToken:
		if IsSCIMPath(path) {
			return []map[string][]string{{"bearerScim": {}}}
		}
		return []map[string][]string{{"bearerMachine": {}}}
	default:
		return nil
	}
}

// SCIMErrorResponses 生成 SCIM RFC 7644 错误响应覆盖（application/scim+json + SCIMError），
// 供 SCIM 路由 owner 直接放入 OperationDescriptor.StatusOverrides，降低覆盖成本。
// statuses 为空时使用 CommonErrorStatuses（含 428/502/507），避免遗漏状态码后回退为 ErrorEnvelope。
func SCIMErrorResponses(statuses ...int) map[int]ResponseSpec {
	if len(statuses) == 0 {
		statuses = CommonErrorStatuses
	}
	requestIDHeader := map[string]any{"$ref": "#/components/headers/X-Request-Id"}
	out := make(map[int]ResponseSpec, len(statuses))
	for _, status := range statuses {
		headers := map[string]any{"X-Request-Id": requestIDHeader}
		switch status {
		case http.StatusUnauthorized:
			headers["WWW-Authenticate"] = map[string]any{
				"description": `Bearer realm="containix"`,
				"schema":      Schema{"type": "string"},
			}
		case http.StatusMethodNotAllowed:
			headers["Allow"] = map[string]any{
				"description": "该路径支持的方法列表。",
				"schema":      Schema{"type": "string"},
			}
		case http.StatusTooManyRequests, http.StatusServiceUnavailable:
			headers["Retry-After"] = map[string]any{"$ref": "#/components/headers/Retry-After"}
		}
		out[status] = ResponseSpec{
			Description: "SCIM RFC 7644 Error",
			Headers:     headers,
			Content: map[string]MediaTypeSpec{
				"application/scim+json": {Schema: Ref("SCIMError")},
			},
		}
	}
	return out
}

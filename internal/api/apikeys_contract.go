package api

import (
	"net/http"
	"reflect"

	"github.com/imleafz/containix/internal/contract"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/identity"
)

func init() {
	registerAPIKeyContracts()
}

func registerAPIKeyContracts() {
	apiKeyFields := func(withToken bool) []contract.DTOField {
		fields := []contract.DTOField{
			{Name: "id", Type: "string", Constraint: contract.Constraint{Required: true, Pattern: contract.UUIDv7Pattern}},
			{Name: "scope", Type: "string", Constraint: contract.Constraint{Required: true, Enum: []string{"personal", "team"}}},
			{Name: "owner_user_id", Type: "string", Constraint: contract.Constraint{Required: true, Pattern: contract.UUIDv7Pattern}},
			{Name: "team_id", Type: "string", Constraint: contract.Constraint{Required: true, Nullable: true, Pattern: contract.UUIDv7Pattern}},
			{Name: "name", Type: "string", Constraint: contract.Constraint{Required: true, MinLength: intPtr(1), MaxLength: intPtr(100)}},
			{Name: "token_prefix", Type: "string", Constraint: contract.Constraint{
				Required: true, MinLength: intPtr(12), MaxLength: intPtr(12), Pattern: `^cnx_[A-Za-z0-9_-]{8}$`,
			}},
		}
		if withToken {
			fields = append(fields, contract.DTOField{
				Name: "token", Type: "string",
				Description: "API Key 明文令牌（cnx_ + 43 字符 base64url），仅创建响应返回一次，Cache-Control: no-store。",
				Constraint:  contract.Constraint{Required: true, MinLength: intPtr(47), MaxLength: intPtr(47), Pattern: `^cnx_[A-Za-z0-9_-]{43}$`},
			})
		}
		fields = append(fields,
			contract.DTOField{Name: "permissions", Type: "array", Constraint: contract.Constraint{
				Required: true, Items: &contract.Constraint{Type: "string"},
			}},
			contract.DTOField{Name: "expires_at", Type: "string", Constraint: contract.Constraint{
				Required: true, Nullable: true, Format: "date-time", Pattern: contract.RFC3339MillisPattern,
			}},
			contract.DTOField{Name: "last_used_at", Type: "string", Constraint: contract.Constraint{
				Required: true, Nullable: true, Format: "date-time", Pattern: contract.RFC3339MillisPattern,
			}},
			contract.DTOField{Name: "revoked_at", Type: "string", Constraint: contract.Constraint{
				Required: true, Nullable: true, Format: "date-time", Pattern: contract.RFC3339MillisPattern,
			}},
			contract.DTOField{Name: "revoked_reason", Type: "string", Constraint: contract.Constraint{
				Required: true, Nullable: true, MaxLength: intPtr(64),
			}},
			contract.DTOField{Name: "created_at", Type: "string", Constraint: contract.Constraint{
				Required: true, Format: "date-time", Pattern: contract.RFC3339MillisPattern,
			}},
			contract.DTOField{Name: "updated_at", Type: "string", Constraint: contract.Constraint{
				Required: true, Format: "date-time", Pattern: contract.RFC3339MillisPattern,
			}},
		)
		return fields
	}
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:        "APIKey",
		GoType:      reflect.TypeOf(identity.APIKey{}),
		Description: "API Key 安全元数据（不含明文 token 与 token_hash；包含吊销历史）。",
		Fields:      apiKeyFields(false),
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:        "APIKeyCreated",
		GoType:      reflect.TypeOf(identity.APIKeyCreated{}),
		Description: "创建 API Key 响应 data：安全元数据 + 仅本次返回的明文 token。",
		Fields:      apiKeyFields(true),
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:   "APIKeyListData",
		GoType: reflect.TypeOf(identity.APIKeyListData{}),
		Fields: []contract.DTOField{
			{Name: "items", Type: "array", ItemsRef: "APIKey", Constraint: contract.Constraint{Required: true}},
			{Name: "pagination", Ref: "OffsetPagination", Constraint: contract.Constraint{Required: true}},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:               "APIKeyCreateRequest",
		GoType:             reflect.TypeOf(apiKeyCreateRequest{}),
		Description:        "创建 API Key 请求体；严格 JSON，未知字段 422。scope 缺省为 personal；团队密钥需 team_id 与非空 permissions；expires_at 缺省 90 天、最长 365 天且必须晚于当前时间。",
		DisallowAdditional: true,
		Fields: []contract.DTOField{
			{Name: "name", Type: "string", Constraint: contract.Constraint{Required: true, MinLength: intPtr(1), MaxLength: intPtr(100)}},
			{Name: "scope", Type: "string", Constraint: contract.Constraint{Enum: []string{"personal", "team"}}},
			{Name: "team_id", Type: "string", Constraint: contract.Constraint{Nullable: true, Pattern: contract.UUIDv7Pattern}},
			{Name: "permissions", Type: "array", Constraint: contract.Constraint{Items: &contract.Constraint{Type: "string"}}},
			{Name: "expires_at", Type: "string", Constraint: contract.Constraint{Nullable: true, Format: "date-time", Pattern: contract.RFC3339MillisPattern}},
		},
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method:      http.MethodGet,
		Path:        "/api/v1/apikeys",
		Summary:     "列出可见 API Key",
		Description: "仅用户会话可调用；返回本人个人密钥及具备 membership:manage 的团队密钥元数据（含吊销历史），永不返回明文 token 或 token_hash；支持 scope/team_id 过滤与偏移分页。",
		Tags:        []string{"apikeys"},
		Parameters: []contract.Parameter{
			{Name: "scope", In: "query", Description: "作用域过滤（personal/team）。", Schema: contract.Schema{"type": "string", "enum": []any{"personal", "team"}}},
			{Name: "team_id", In: "query", Description: "团队过滤（UUIDv7；需该团队 membership:manage）。", Schema: contract.Schema{"type": "string", "pattern": contract.UUIDv7Pattern}},
			{Name: "limit", In: "query", Description: "每页条数，默认 50，1..200。", Schema: contract.Schema{"type": "integer", "minimum": core.MinLimit, "maximum": core.MaxLimit}},
			{Name: "offset", In: "query", Description: "偏移量（默认 0；offset+limit<=10000）。", Schema: contract.Schema{"type": "integer", "minimum": 0}},
		},
		Success:    contract.ResponseSpec{Content: contract.EnvelopeContent("APIKeyListData")},
		Pagination: contract.PaginationOffset,
		Batch:      contract.BatchNone,
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method:      http.MethodPost,
		Path:        "/api/v1/apikeys",
		Summary:     "创建 API Key",
		Description: "仅用户会话（Cookie + CSRF/Origin）；团队密钥另需该团队 membership:manage 且权限不得超过签发人当前团队权限、不得含平台专属动作或 *。响应 Cache-Control: no-store 且仅本次返回明文 token。",
		Tags:        []string{"apikeys"},
		RequestBody: &contract.RequestBodySpec{
			Description: "创建 API Key 请求体（严格 JSON，上限 64 KiB）。",
			Required:    true,
			Content: map[string]contract.MediaTypeSpec{
				"application/json": {Schema: contract.Ref("APIKeyCreateRequest")},
			},
		},
		SuccessStatus: http.StatusCreated,
		Success: contract.ResponseSpec{
			Description: "Created",
			Headers: map[string]any{
				"Location": map[string]any{"$ref": "#/components/headers/Location"},
			},
			Content: contract.EnvelopeContent("APIKeyCreated"),
		},
		Pagination:   contract.PaginationNone,
		Batch:        contract.BatchNone,
		MaxBodyBytes: apiKeyMaxBodyBytes,
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method:      http.MethodDelete,
		Path:        "/api/v1/apikeys/{id}",
		Summary:     "吊销 API Key",
		Description: "仅用户会话（Cookie + CSRF/Origin）；个人密钥仅 owner 可吊销，团队密钥需该团队 membership:manage。保留历史行并写 revoked_at/revoked_reason，立即生效；已吊销返回 409 CONFLICT。",
		Tags:        []string{"apikeys"},
		Parameters: []contract.Parameter{
			{Name: "id", In: "path", Required: true, Schema: contract.Schema{"type": "string", "pattern": contract.UUIDv7Pattern}},
		},
		SuccessStatus: http.StatusNoContent,
		Success:       contract.ResponseSpec{Description: "No Content"},
		Pagination:    contract.PaginationNone,
		Batch:         contract.BatchNone,
	})
}

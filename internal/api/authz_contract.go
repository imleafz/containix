package api

import (
	"net/http"
	"reflect"

	"github.com/imleafz/containix/internal/authzadmin"
	"github.com/imleafz/containix/internal/contract"
	"github.com/imleafz/containix/internal/core"
)

func authzUUIDPath(name string) contract.Parameter {
	return contract.Parameter{
		Name: name, In: "path", Required: true,
		Schema: contract.Schema{"type": "string", "pattern": contract.UUIDv7Pattern},
	}
}

func authzStringPath(name string) contract.Parameter {
	return contract.Parameter{
		Name: name, In: "path", Required: true,
		Schema: contract.Schema{"type": "string", "minLength": 1},
	}
}

func authzListParams(extra ...contract.Parameter) []contract.Parameter {
	params := []contract.Parameter{
		{Name: "limit", In: "query", Description: "每页条数，默认 50，1..200。", Schema: contract.Schema{"type": "integer", "minimum": core.MinLimit, "maximum": core.MaxLimit}},
		{Name: "offset", In: "query", Description: "偏移量，默认 0；offset+limit <= 10000。", Schema: contract.Schema{"type": "integer", "minimum": 0}},
	}
	return append(params, extra...)
}

func authzIfMatchParam(required bool) contract.Parameter {
	desc := "可选单个强 ETag；缺失为 last-write-wins，弱标签/多值/*/非法/不匹配返回 412 PRECONDITION_FAILED。"
	if required {
		desc = "必填单个强 ETag；缺失 428 PRECONDITION_REQUIRED，弱标签/多值/*/非法/不匹配返回 412 PRECONDITION_FAILED。"
	}
	return contract.Parameter{
		Name: "If-Match", In: "header", Required: required,
		Description: desc,
		Schema:      contract.Schema{"type": "string"},
	}
}

func authzJSONBody(description, ref string) *contract.RequestBodySpec {
	return &contract.RequestBodySpec{
		Description: description,
		Required:    true,
		Content: map[string]contract.MediaTypeSpec{
			"application/json": {Schema: contract.Ref(ref)},
		},
	}
}

func authzResponse(contentRef string, headers ...string) contract.ResponseSpec {
	spec := contract.ResponseSpec{Content: contract.EnvelopeContent(contentRef)}
	if len(headers) > 0 {
		spec.Headers = make(map[string]any, len(headers))
		for _, name := range headers {
			spec.Headers[name] = map[string]any{"$ref": "#/components/headers/" + name}
		}
	}
	return spec
}

func authzNoContentResponse() contract.ResponseSpec {
	return contract.ResponseSpec{Description: "No Content"}
}

func init() { registerAuthzAdminContracts() }

func registerAuthzAdminContracts() {
	// ---- DTOs：响应 ----
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:        "Team",
		GoType:      reflect.TypeOf(authzadmin.Team{}),
		Description: "团队公开对象；软删除团队不在读取/列表响应返回。",
		Fields: []contract.DTOField{
			{Name: "id", Type: "string", Constraint: contract.Constraint{Required: true, Pattern: contract.UUIDv7Pattern}},
			{Name: "name", Type: "string", Constraint: contract.Constraint{Required: true, MinLength: intPtr(1), MaxLength: intPtr(100)}},
			{Name: "description", Type: "string", Constraint: contract.Constraint{Required: true, MaxLength: intPtr(1000)}},
			{Name: "created_at", Type: "string", Constraint: contract.Constraint{Required: true, Format: "date-time", Pattern: contract.RFC3339MillisPattern}},
			{Name: "updated_at", Type: "string", Constraint: contract.Constraint{Required: true, Format: "date-time", Pattern: contract.RFC3339MillisPattern}},
			{Name: "deleted_at", Type: "string", Constraint: contract.Constraint{Required: true, Nullable: true, Format: "date-time", Pattern: contract.RFC3339MillisPattern}},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:        "TeamListData",
		GoType:      reflect.TypeOf(authzadmin.TeamListData{}),
		Description: "团队列表（偏移分页）。",
		Fields: []contract.DTOField{
			{Name: "items", Type: "array", ItemsRef: "Team", Constraint: contract.Constraint{Required: true}},
			{Name: "pagination", Ref: "OffsetPagination", Constraint: contract.Constraint{Required: true}},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:        "Role",
		GoType:      reflect.TypeOf(authzadmin.Role{}),
		Description: "角色（内置模板角色或自定义角色）及其权限表达式集合。",
		Fields: []contract.DTOField{
			{Name: "id", Type: "string", Constraint: contract.Constraint{Required: true, Pattern: contract.UUIDv7Pattern}},
			{Name: "team_id", Type: "string", Constraint: contract.Constraint{Required: true, Nullable: true, Pattern: contract.UUIDv7Pattern}},
			{Name: "template_key", Type: "string", Constraint: contract.Constraint{Required: true, MinLength: intPtr(1), MaxLength: intPtr(100)}},
			{Name: "name", Type: "string", Constraint: contract.Constraint{Required: true, MinLength: intPtr(1), MaxLength: intPtr(100)}},
			{Name: "description", Type: "string", Constraint: contract.Constraint{Required: true, MaxLength: intPtr(1000)}},
			{Name: "is_builtin", Type: "boolean", Constraint: contract.Constraint{Required: true}},
			{Name: "permissions", Type: "array", Constraint: contract.Constraint{Required: true, Items: &contract.Constraint{Type: "string"}}},
			{Name: "created_at", Type: "string", Constraint: contract.Constraint{Required: true, Format: "date-time", Pattern: contract.RFC3339MillisPattern}},
			{Name: "updated_at", Type: "string", Constraint: contract.Constraint{Required: true, Format: "date-time", Pattern: contract.RFC3339MillisPattern}},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:        "TeamMember",
		GoType:      reflect.TypeOf(authzadmin.TeamMember{}),
		Description: "团队成员关系与团队角色分配视图。",
		Fields: []contract.DTOField{
			{Name: "user_id", Type: "string", Constraint: contract.Constraint{Required: true, Pattern: contract.UUIDv7Pattern}},
			{Name: "email", Type: "string", Constraint: contract.Constraint{Required: true, MinLength: intPtr(1), MaxLength: intPtr(254)}},
			{Name: "display_name", Type: "string", Constraint: contract.Constraint{Required: true}},
			{Name: "role", Type: "string", Constraint: contract.Constraint{Required: true, Enum: []string{"owner", "member"}}},
			{Name: "source", Type: "string", Constraint: contract.Constraint{Required: true, Enum: []string{"manual", "identity", "scim"}}},
			{Name: "identity_provider_id", Type: "string", Constraint: contract.Constraint{Required: true, Nullable: true, Pattern: contract.UUIDv7Pattern}},
			{Name: "roles", Type: "array", ItemsRef: "Role", Constraint: contract.Constraint{Required: true}},
			{Name: "created_at", Type: "string", Constraint: contract.Constraint{Required: true, Format: "date-time", Pattern: contract.RFC3339MillisPattern}},
			{Name: "updated_at", Type: "string", Constraint: contract.Constraint{Required: true, Format: "date-time", Pattern: contract.RFC3339MillisPattern}},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:        "TeamDetail",
		GoType:      reflect.TypeOf(authzadmin.TeamDetail{}),
		Description: "团队详情（含成员与团队角色）。",
		Fields: []contract.DTOField{
			{Name: "id", Type: "string", Constraint: contract.Constraint{Required: true, Pattern: contract.UUIDv7Pattern}},
			{Name: "name", Type: "string", Constraint: contract.Constraint{Required: true, MinLength: intPtr(1), MaxLength: intPtr(100)}},
			{Name: "description", Type: "string", Constraint: contract.Constraint{Required: true, MaxLength: intPtr(1000)}},
			{Name: "created_at", Type: "string", Constraint: contract.Constraint{Required: true, Format: "date-time", Pattern: contract.RFC3339MillisPattern}},
			{Name: "updated_at", Type: "string", Constraint: contract.Constraint{Required: true, Format: "date-time", Pattern: contract.RFC3339MillisPattern}},
			{Name: "deleted_at", Type: "string", Constraint: contract.Constraint{Required: true, Nullable: true, Format: "date-time", Pattern: contract.RFC3339MillisPattern}},
			{Name: "members", Type: "array", ItemsRef: "TeamMember", Constraint: contract.Constraint{Required: true}},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:        "RoleListData",
		GoType:      reflect.TypeOf(authzadmin.RoleListData{}),
		Description: "角色列表（偏移分页，含内置模板与自定义角色权限）。",
		Fields: []contract.DTOField{
			{Name: "items", Type: "array", ItemsRef: "Role", Constraint: contract.Constraint{Required: true}},
			{Name: "pagination", Ref: "OffsetPagination", Constraint: contract.Constraint{Required: true}},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:        "EnvironmentGrant",
		GoType:      reflect.TypeOf(authzadmin.EnvironmentGrant{}),
		Description: "环境授权边（范围级别 environment:read/use/manage，不授予目录动作）。",
		Fields: []contract.DTOField{
			{Name: "id", Type: "string", Constraint: contract.Constraint{Required: true, Pattern: contract.UUIDv7Pattern}},
			{Name: "env_id", Type: "string", Constraint: contract.Constraint{Required: true, Pattern: contract.UUIDv7Pattern}},
			{Name: "subject_type", Type: "string", Constraint: contract.Constraint{Required: true, Enum: []string{"user", "team"}}},
			{Name: "subject_id", Type: "string", Constraint: contract.Constraint{Required: true, Pattern: contract.UUIDv7Pattern}},
			{Name: "permission", Type: "string", Constraint: contract.Constraint{Required: true, Enum: []string{"environment:read", "environment:use", "environment:manage"}}},
			{Name: "granted_by", Type: "string", Constraint: contract.Constraint{Required: true, Nullable: true, Pattern: contract.UUIDv7Pattern}},
			{Name: "created_at", Type: "string", Constraint: contract.Constraint{Required: true, Format: "date-time", Pattern: contract.RFC3339MillisPattern}},
			{Name: "updated_at", Type: "string", Constraint: contract.Constraint{Required: true, Format: "date-time", Pattern: contract.RFC3339MillisPattern}},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:        "EnvironmentGrantListData",
		GoType:      reflect.TypeOf(authzadmin.EnvironmentGrantListData{}),
		Description: "环境授权边列表（偏移分页）。",
		Fields: []contract.DTOField{
			{Name: "items", Type: "array", ItemsRef: "EnvironmentGrant", Constraint: contract.Constraint{Required: true}},
			{Name: "pagination", Ref: "OffsetPagination", Constraint: contract.Constraint{Required: true}},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:        "EnvironmentGrantException",
		GoType:      reflect.TypeOf(authzadmin.EnvironmentGrantException{}),
		Description: "环境限时例外（含已过期/已撤销状态）。",
		Fields: []contract.DTOField{
			{Name: "id", Type: "string", Constraint: contract.Constraint{Required: true, Pattern: contract.UUIDv7Pattern}},
			{Name: "env_id", Type: "string", Constraint: contract.Constraint{Required: true, Pattern: contract.UUIDv7Pattern}},
			{Name: "subject_type", Type: "string", Constraint: contract.Constraint{Required: true, Enum: []string{"user", "team"}}},
			{Name: "subject_id", Type: "string", Constraint: contract.Constraint{Required: true, Pattern: contract.UUIDv7Pattern}},
			{Name: "permission", Type: "string", Constraint: contract.Constraint{Required: true, Enum: []string{"environment:read", "environment:use", "environment:manage"}}},
			{Name: "reason", Type: "string", Constraint: contract.Constraint{Required: true, MinLength: intPtr(1), MaxLength: intPtr(500)}},
			{Name: "expires_at", Type: "string", Constraint: contract.Constraint{Required: true, Format: "date-time", Pattern: contract.RFC3339MillisPattern}},
			{Name: "granted_by", Type: "string", Constraint: contract.Constraint{Required: true, Nullable: true, Pattern: contract.UUIDv7Pattern}},
			{Name: "revoked_at", Type: "string", Constraint: contract.Constraint{Required: true, Nullable: true, Format: "date-time", Pattern: contract.RFC3339MillisPattern}},
			{Name: "revoked_by", Type: "string", Constraint: contract.Constraint{Required: true, Nullable: true, Pattern: contract.UUIDv7Pattern}},
			{Name: "created_at", Type: "string", Constraint: contract.Constraint{Required: true, Format: "date-time", Pattern: contract.RFC3339MillisPattern}},
			{Name: "updated_at", Type: "string", Constraint: contract.Constraint{Required: true, Format: "date-time", Pattern: contract.RFC3339MillisPattern}},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:        "EnvironmentGrantExceptionListData",
		GoType:      reflect.TypeOf(authzadmin.EnvironmentGrantExceptionListData{}),
		Description: "环境限时例外列表（偏移分页）。",
		Fields: []contract.DTOField{
			{Name: "items", Type: "array", ItemsRef: "EnvironmentGrantException", Constraint: contract.Constraint{Required: true}},
			{Name: "pagination", Ref: "OffsetPagination", Constraint: contract.Constraint{Required: true}},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:        "EnvironmentTags",
		GoType:      reflect.TypeOf(authzadmin.EnvironmentTags{}),
		Description: "环境标签（仅批量授权选择器，不是运行时授权事实源）。",
		Fields: []contract.DTOField{
			{Name: "env_id", Type: "string", Constraint: contract.Constraint{Required: true, Pattern: contract.UUIDv7Pattern}},
			{Name: "tags", Type: "array", Constraint: contract.Constraint{Required: true, Items: &contract.Constraint{Type: "string"}}},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:        "GrantBatchItem",
		GoType:      reflect.TypeOf(authzadmin.GrantBatchItem{}),
		Description: "标签批量授权结果中单个环境的处理结果（id 为环境 UUIDv7）。",
		Fields: []contract.DTOField{
			{Name: "id", Type: "string", Constraint: contract.Constraint{Required: true, Pattern: contract.UUIDv7Pattern}},
			{Name: "status", Type: "string", Constraint: contract.Constraint{Required: true, Enum: []string{"succeeded", "failed"}}},
			{Name: "grant_id", Type: "string", Constraint: contract.Constraint{MinLength: intPtr(1), Pattern: contract.UUIDv7Pattern}},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:        "GrantBatchSummary",
		GoType:      reflect.TypeOf(authzadmin.BatchSummary{}),
		Description: "标签批量授权摘要。",
		Fields: []contract.DTOField{
			{Name: "total", Type: "integer", Constraint: contract.Constraint{Required: true, Minimum: floatPtr(0)}},
			{Name: "succeeded", Type: "integer", Constraint: contract.Constraint{Required: true, Minimum: floatPtr(0)}},
			{Name: "failed", Type: "integer", Constraint: contract.Constraint{Required: true, Minimum: floatPtr(0)}},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:        "EnvironmentGrantBatchData",
		GoType:      reflect.TypeOf(authzadmin.EnvironmentGrantBatchData{}),
		Description: "按环境标签批量物化/撤销授权边结果（原子批量）。",
		Fields: []contract.DTOField{
			{Name: "items", Type: "array", ItemsRef: "GrantBatchItem", Constraint: contract.Constraint{Required: true}},
			{Name: "summary", Ref: "GrantBatchSummary", Constraint: contract.Constraint{Required: true}},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:        "ObjectOwnership",
		GoType:      reflect.TypeOf(authzadmin.ObjectOwnership{}),
		Description: "对象归属唯一事实源视图。",
		Fields: []contract.DTOField{
			{Name: "env_id", Type: "string", Constraint: contract.Constraint{Required: true, Pattern: contract.UUIDv7Pattern}},
			{Name: "object_kind", Type: "string", Constraint: contract.Constraint{Required: true, Enum: []string{"container", "image", "volume", "network", "config", "secret"}}},
			{Name: "object_id", Type: "string", Constraint: contract.Constraint{Required: true, MinLength: intPtr(1)}},
			{Name: "owner_type", Type: "string", Constraint: contract.Constraint{Required: true, Enum: []string{"user", "team"}}},
			{Name: "owner_id", Type: "string", Constraint: contract.Constraint{Required: true, Pattern: contract.UUIDv7Pattern}},
			{Name: "claimed_by", Type: "string", Constraint: contract.Constraint{Required: true, Nullable: true, Pattern: contract.UUIDv7Pattern}},
			{Name: "claimed_at", Type: "string", Constraint: contract.Constraint{Required: true, Format: "date-time", Pattern: contract.RFC3339MillisPattern}},
			{Name: "last_seen_at", Type: "string", Constraint: contract.Constraint{Required: true, Nullable: true, Format: "date-time", Pattern: contract.RFC3339MillisPattern}},
			{Name: "created_at", Type: "string", Constraint: contract.Constraint{Required: true, Format: "date-time", Pattern: contract.RFC3339MillisPattern}},
			{Name: "updated_at", Type: "string", Constraint: contract.Constraint{Required: true, Format: "date-time", Pattern: contract.RFC3339MillisPattern}},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:        "ObjectShare",
		GoType:      reflect.TypeOf(authzadmin.ObjectShare{}),
		Description: "对象引用共享视图（permission 仅 reference，不授予对象操作权限）。",
		Fields: []contract.DTOField{
			{Name: "id", Type: "string", Constraint: contract.Constraint{Required: true, Pattern: contract.UUIDv7Pattern}},
			{Name: "env_id", Type: "string", Constraint: contract.Constraint{Required: true, Pattern: contract.UUIDv7Pattern}},
			{Name: "object_kind", Type: "string", Constraint: contract.Constraint{Required: true, Enum: []string{"container", "image", "volume", "network", "config", "secret"}}},
			{Name: "object_id", Type: "string", Constraint: contract.Constraint{Required: true, MinLength: intPtr(1)}},
			{Name: "grantee_type", Type: "string", Constraint: contract.Constraint{Required: true, Enum: []string{"user", "team"}}},
			{Name: "grantee_id", Type: "string", Constraint: contract.Constraint{Required: true, Pattern: contract.UUIDv7Pattern}},
			{Name: "permission", Type: "string", Constraint: contract.Constraint{Required: true, Enum: []string{"reference"}}},
			{Name: "granted_by", Type: "string", Constraint: contract.Constraint{Required: true, Nullable: true, Pattern: contract.UUIDv7Pattern}},
			{Name: "created_at", Type: "string", Constraint: contract.Constraint{Required: true, Format: "date-time", Pattern: contract.RFC3339MillisPattern}},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:        "ObjectShareListData",
		GoType:      reflect.TypeOf(authzadmin.ObjectShareListData{}),
		Description: "对象引用共享列表（偏移分页）。",
		Fields: []contract.DTOField{
			{Name: "items", Type: "array", ItemsRef: "ObjectShare", Constraint: contract.Constraint{Required: true}},
			{Name: "pagination", Ref: "OffsetPagination", Constraint: contract.Constraint{Required: true}},
		},
	})

	// ---- DTOs：请求 ----
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:               "TeamCreateRequest",
		GoType:             reflect.TypeOf(teamCreateRequest{}),
		Description:        "POST /api/v1/teams 请求体；严格 JSON，未知字段 422。",
		DisallowAdditional: true,
		Fields: []contract.DTOField{
			{Name: "name", Type: "string", Constraint: contract.Constraint{Required: true, MinLength: intPtr(1), MaxLength: intPtr(100)}},
			{Name: "description", Type: "string", Constraint: contract.Constraint{MaxLength: intPtr(1000)}},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:               "TeamUpdateRequest",
		GoType:             reflect.TypeOf(teamUpdateRequest{}),
		Description:        "PATCH /api/v1/teams/{id} 部分更新请求体；name/description 至少提供一个，严格 JSON。",
		DisallowAdditional: true,
		Fields: []contract.DTOField{
			{Name: "name", Type: "string", Constraint: contract.Constraint{MinLength: intPtr(1), MaxLength: intPtr(100)}},
			{Name: "description", Type: "string", Constraint: contract.Constraint{MaxLength: intPtr(1000)}},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:               "TeamMemberAddRequest",
		GoType:             reflect.TypeOf(teamMemberAddRequest{}),
		Description:        "POST /api/v1/teams/{id}/members 请求体；role 默认 member，role_ids 省略时 owner 自动分配内置 team_owner、member 不分配角色。",
		DisallowAdditional: true,
		Fields: []contract.DTOField{
			{Name: "user_id", Type: "string", Constraint: contract.Constraint{Required: true, Pattern: contract.UUIDv7Pattern}},
			{Name: "role", Type: "string", Constraint: contract.Constraint{Enum: []string{"owner", "member"}}},
			{Name: "role_ids", Type: "array", Constraint: contract.Constraint{Items: &contract.Constraint{Type: "string", Pattern: contract.UUIDv7Pattern}}},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:               "TeamMemberUpdateRequest",
		GoType:             reflect.TypeOf(teamMemberUpdateRequest{}),
		Description:        "PATCH /api/v1/teams/{id}/members/{userId} 请求体；role 与 role_ids 至少提供一个。",
		DisallowAdditional: true,
		Fields: []contract.DTOField{
			{Name: "role", Type: "string", Constraint: contract.Constraint{Enum: []string{"owner", "member"}}},
			{Name: "role_ids", Type: "array", Constraint: contract.Constraint{Items: &contract.Constraint{Type: "string", Pattern: contract.UUIDv7Pattern}}},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:               "RoleCreateRequest",
		GoType:             reflect.TypeOf(roleCreateRequest{}),
		Description:        "POST /api/v1/roles 请求体；team_id 为空创建平台自定义角色，否则创建团队自定义角色；团队角色不得含平台专属/config:share/secret:share/*。",
		DisallowAdditional: true,
		Fields: []contract.DTOField{
			{Name: "team_id", Type: "string", Constraint: contract.Constraint{Nullable: true, Pattern: contract.UUIDv7Pattern}},
			{Name: "name", Type: "string", Constraint: contract.Constraint{Required: true, MinLength: intPtr(1), MaxLength: intPtr(100)}},
			{Name: "description", Type: "string", Constraint: contract.Constraint{MaxLength: intPtr(1000)}},
			{Name: "permissions", Type: "array", Constraint: contract.Constraint{Required: true, Items: &contract.Constraint{Type: "string"}}},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:               "RoleUpdateRequest",
		GoType:             reflect.TypeOf(roleUpdateRequest{}),
		Description:        "PATCH /api/v1/roles/{id} 部分更新请求体；内置模板只读，严格 JSON。",
		DisallowAdditional: true,
		Fields: []contract.DTOField{
			{Name: "name", Type: "string", Constraint: contract.Constraint{MinLength: intPtr(1), MaxLength: intPtr(100)}},
			{Name: "description", Type: "string", Constraint: contract.Constraint{MaxLength: intPtr(1000)}},
			{Name: "permissions", Type: "array", Constraint: contract.Constraint{Items: &contract.Constraint{Type: "string"}}},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:               "GrantCreateRequest",
		GoType:             reflect.TypeOf(grantCreateRequest{}),
		Description:        "POST /api/v1/environments/{envId}/grants 请求体；permission 仅接受范围级别 environment:read/use/manage。",
		DisallowAdditional: true,
		Fields: []contract.DTOField{
			{Name: "subject_type", Type: "string", Constraint: contract.Constraint{Required: true, Enum: []string{"user", "team"}}},
			{Name: "subject_id", Type: "string", Constraint: contract.Constraint{Required: true, Pattern: contract.UUIDv7Pattern}},
			{Name: "permission", Type: "string", Constraint: contract.Constraint{Required: true, Enum: []string{"environment:read", "environment:use", "environment:manage"}}},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:               "GrantBatchRequest",
		GoType:             reflect.TypeOf(grantBatchRequest{}),
		Description:        "POST /api/v1/environments/{envId}/grants/batch 请求体：按 tag/tags 选择环境（任一标签匹配）物化或撤销 environment_grants 行。",
		DisallowAdditional: true,
		Fields: []contract.DTOField{
			{Name: "tags", Type: "array", Constraint: contract.Constraint{Items: &contract.Constraint{Type: "string"}}},
			{Name: "tag", Type: "string", Constraint: contract.Constraint{MaxLength: intPtr(64)}},
			{Name: "subject_type", Type: "string", Constraint: contract.Constraint{Required: true, Enum: []string{"user", "team"}}},
			{Name: "subject_id", Type: "string", Constraint: contract.Constraint{Required: true, Pattern: contract.UUIDv7Pattern}},
			{Name: "permission", Type: "string", Constraint: contract.Constraint{Required: true, Enum: []string{"environment:read", "environment:use", "environment:manage"}}},
			{Name: "action", Type: "string", Constraint: contract.Constraint{Required: true, Enum: []string{"grant", "revoke"}}},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:               "ExceptionCreateRequest",
		GoType:             reflect.TypeOf(exceptionCreateRequest{}),
		Description:        "POST /api/v1/environments/{envId}/exceptions 请求体；expires_at 必须晚于数据库当前时间且 reason 必填。",
		DisallowAdditional: true,
		Fields: []contract.DTOField{
			{Name: "subject_type", Type: "string", Constraint: contract.Constraint{Required: true, Enum: []string{"user", "team"}}},
			{Name: "subject_id", Type: "string", Constraint: contract.Constraint{Required: true, Pattern: contract.UUIDv7Pattern}},
			{Name: "permission", Type: "string", Constraint: contract.Constraint{Required: true, Enum: []string{"environment:read", "environment:use", "environment:manage"}}},
			{Name: "reason", Type: "string", Constraint: contract.Constraint{Required: true, MinLength: intPtr(1), MaxLength: intPtr(500)}},
			{Name: "expires_at", Type: "string", Constraint: contract.Constraint{Required: true, Format: "date-time", Pattern: contract.RFC3339MillisPattern}},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:               "TagsPutRequest",
		GoType:             reflect.TypeOf(tagsPutRequest{}),
		Description:        "PUT /api/v1/environments/{envId}/tags 请求体；完整替换环境标签（归一化小写，最多 100 个）。",
		DisallowAdditional: true,
		Fields: []contract.DTOField{
			{Name: "tags", Type: "array", Constraint: contract.Constraint{Required: true, Items: &contract.Constraint{Type: "string"}}},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:               "ObjectClaimRequest",
		GoType:             reflect.TypeOf(objectClaimRequest{}),
		Description:        "POST .../objects/{kind}/{objectId}/claim 可选请求体；owner_type/owner_id 省略时归属操作者用户。",
		DisallowAdditional: true,
		Fields: []contract.DTOField{
			{Name: "owner_type", Type: "string", Constraint: contract.Constraint{Enum: []string{"user", "team"}}},
			{Name: "owner_id", Type: "string", Constraint: contract.Constraint{Pattern: contract.UUIDv7Pattern}},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:               "ObjectShareCreateRequest",
		GoType:             reflect.TypeOf(objectShareCreateRequest{}),
		Description:        "创建对象引用共享请求体（六类规范字面量路径 /objects/<kind>/...）；permission 仅允许 reference（默认 reference）。",
		DisallowAdditional: true,
		Fields: []contract.DTOField{
			{Name: "grantee_type", Type: "string", Constraint: contract.Constraint{Required: true, Enum: []string{"user", "team"}}},
			{Name: "grantee_id", Type: "string", Constraint: contract.Constraint{Required: true, Pattern: contract.UUIDv7Pattern}},
			{Name: "permission", Type: "string", Constraint: contract.Constraint{Enum: []string{"reference"}}},
		},
	})

	// ---- 操作描述符 ----
	contract.MustRegister(contract.OperationDescriptor{
		Method: http.MethodGet, Path: "/api/v1/teams", Summary: "列出团队",
		Description: "平台 team:list 列出未删除团队（偏移分页，软删除团队不返回）。",
		Tags:        []string{"teams"},
		Parameters:  authzListParams(),
		Success:     authzResponse("TeamListData"),
		Pagination:  contract.PaginationOffset, Batch: contract.BatchNone,
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method: http.MethodPost, Path: "/api/v1/teams", Summary: "创建团队",
		Description:   "平台 team:create 创建团队并在同一事务物化三个团队内置角色模板；重名 409 CONFLICT；写 team.created 审计。",
		Tags:          []string{"teams"},
		RequestBody:   authzJSONBody("团队创建请求体", "TeamCreateRequest"),
		SuccessStatus: http.StatusCreated,
		Success:       authzResponse("TeamDetail", "Location", "ETag"),
		Pagination:    contract.PaginationNone, Batch: contract.BatchNone,
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method: http.MethodGet, Path: "/api/v1/teams/{id}", Summary: "获取团队详情",
		Description: "team:read（平台或所属团队）返回团队详情（含成员与团队角色）与强 ETag；不存在/已删除 404。",
		Tags:        []string{"teams"},
		Parameters:  []contract.Parameter{authzUUIDPath("id")},
		Success:     authzResponse("TeamDetail", "ETag"),
		Pagination:  contract.PaginationNone, Batch: contract.BatchNone,
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method: http.MethodPatch, Path: "/api/v1/teams/{id}", Summary: "更新团队",
		Description: "team:update 部分更新团队名称/描述；可选 If-Match 强 ETag（不匹配/非法 412）；重名 409；写 team.updated 审计。",
		Tags:        []string{"teams"},
		Parameters:  []contract.Parameter{authzUUIDPath("id"), authzIfMatchParam(false)},
		RequestBody: authzJSONBody("团队部分更新请求体", "TeamUpdateRequest"),
		Success:     authzResponse("TeamDetail", "ETag"),
		Pagination:  contract.PaginationNone, Batch: contract.BatchNone,
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method: http.MethodDelete, Path: "/api/v1/teams/{id}", Summary: "软删除团队",
		Description:   "team:delete（平台专属）软删除团队：同一事务吊销团队 API Key（保留历史行，revoked_reason=team_deleted）、清理成员/团队角色/环境授权/例外/团队共享关系并写 team.deleted 与 auth.api_key.batch_revoked 审计；可选 If-Match 强 ETag；重复删除 404。",
		Tags:          []string{"teams"},
		Parameters:    []contract.Parameter{authzUUIDPath("id"), authzIfMatchParam(false)},
		SuccessStatus: http.StatusNoContent,
		Success:       authzNoContentResponse(),
		Pagination:    contract.PaginationNone, Batch: contract.BatchNone,
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method: http.MethodPost, Path: "/api/v1/teams/{id}/members", Summary: "添加团队成员",
		Description:   "membership:manage（或团队 owner/平台管理者）添加团队成员并分配团队角色；owner 自动包含内置 team_owner 角色；权威/角色防提权；重复成员 409；写 team.membership.added 审计。",
		Tags:          []string{"teams"},
		Parameters:    []contract.Parameter{authzUUIDPath("id")},
		RequestBody:   authzJSONBody("团队成员创建请求体", "TeamMemberAddRequest"),
		SuccessStatus: http.StatusCreated,
		Success:       authzResponse("TeamMember", "Location"),
		Pagination:    contract.PaginationNone, Batch: contract.BatchNone,
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method: http.MethodPatch, Path: "/api/v1/teams/{id}/members/{userId}", Summary: "更新团队成员角色",
		Description: "membership:manage 更新成员角色或团队角色分配；不得降级最后一个团队 owner（409 CONFLICT data.reason=last_team_owner）；写 team.membership.role_changed 审计。",
		Tags:        []string{"teams"},
		Parameters:  []contract.Parameter{authzUUIDPath("id"), authzUUIDPath("userId")},
		RequestBody: authzJSONBody("团队成员更新请求体", "TeamMemberUpdateRequest"),
		Success:     authzResponse("TeamMember"),
		Pagination:  contract.PaginationNone, Batch: contract.BatchNone,
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method: http.MethodDelete, Path: "/api/v1/teams/{id}/members/{userId}", Summary: "移除团队成员",
		Description:   "membership:manage 移除团队成员并清理其团队角色分配；不得移除最后一个团队 owner（409 CONFLICT data.reason=last_team_owner）；写 team.membership.removed 审计。",
		Tags:          []string{"teams"},
		Parameters:    []contract.Parameter{authzUUIDPath("id"), authzUUIDPath("userId")},
		SuccessStatus: http.StatusNoContent,
		Success:       authzNoContentResponse(),
		Pagination:    contract.PaginationNone, Batch: contract.BatchNone,
	})

	contract.MustRegister(contract.OperationDescriptor{
		Method: http.MethodGet, Path: "/api/v1/roles", Summary: "列出角色",
		Description: "role:list 列出角色（含内置模板与自定义角色/权限，偏移分页）：指定 team_id 返回该团队角色（团队 role:list）；省略 team_id 时平台 role:list 返回全部已物化角色，否则返回调用者拥有 role:list 的团队角色。",
		Tags:        []string{"roles"},
		Parameters: authzListParams(contract.Parameter{
			Name: "team_id", In: "query", Description: "团队角色作用域 UUIDv7；省略时返回平台角色。",
			Schema: contract.Schema{"type": "string", "pattern": contract.UUIDv7Pattern},
		}),
		Success:    authzResponse("RoleListData"),
		Pagination: contract.PaginationOffset, Batch: contract.BatchNone,
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method: http.MethodPost, Path: "/api/v1/roles", Summary: "创建自定义角色",
		Description:   "membership:manage 创建自定义角色（team_id 为空为平台自定义角色，否则为团队自定义角色）；权限表达式按通道校验并防提权，* 仅内置 platform_admin，团队角色禁止平台专属/config:share/secret:share/*；写 role.created 审计。",
		Tags:          []string{"roles"},
		RequestBody:   authzJSONBody("角色创建请求体", "RoleCreateRequest"),
		SuccessStatus: http.StatusCreated,
		Success:       authzResponse("Role", "Location", "ETag"),
		Pagination:    contract.PaginationNone, Batch: contract.BatchNone,
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method: http.MethodGet, Path: "/api/v1/roles/{id}", Summary: "获取角色详情",
		Description: "role:list 返回单个角色（含权限）与强 ETag；平台/团队通道按目标角色作用域校验；不存在 404。",
		Tags:        []string{"roles"},
		Parameters:  []contract.Parameter{authzUUIDPath("id")},
		Success:     authzResponse("Role", "ETag"),
		Pagination:  contract.PaginationNone, Batch: contract.BatchNone,
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method: http.MethodPatch, Path: "/api/v1/roles/{id}", Summary: "更新自定义角色",
		Description: "membership:manage 更新自定义角色 name/description/permissions；内置模板只读返回 403；防提权与通道权限校验；可选 If-Match 强 ETag；写 role.updated 审计。",
		Tags:        []string{"roles"},
		Parameters:  []contract.Parameter{authzUUIDPath("id"), authzIfMatchParam(false)},
		RequestBody: authzJSONBody("角色部分更新请求体", "RoleUpdateRequest"),
		Success:     authzResponse("Role", "ETag"),
		Pagination:  contract.PaginationNone, Batch: contract.BatchNone,
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method: http.MethodDelete, Path: "/api/v1/roles/{id}", Summary: "删除自定义角色",
		Description:   "membership:manage 删除自定义角色；内置模板不可删除（403）；仍被 user_roles 引用返回 409 CONFLICT（data.reason=role_in_use）；可选 If-Match 强 ETag；写 role.deleted 审计。",
		Tags:          []string{"roles"},
		Parameters:    []contract.Parameter{authzUUIDPath("id"), authzIfMatchParam(false)},
		SuccessStatus: http.StatusNoContent,
		Success:       authzNoContentResponse(),
		Pagination:    contract.PaginationNone, Batch: contract.BatchNone,
	})

	contract.MustRegister(contract.OperationDescriptor{
		Method: http.MethodGet, Path: "/api/v1/environments/{envId}/grants", Summary: "列出环境授权边",
		Description: "敏感环境页面读取要求 environment:manage 范围级别（团队）或平台全局范围（平台角色按 environment:read 动作）；偏移分页。",
		Tags:        []string{"environment-access"},
		Parameters:  []contract.Parameter{authzUUIDPath("envId"), {Name: "limit", In: "query", Description: "每页条数，默认 50，1..200。", Schema: contract.Schema{"type": "integer", "minimum": core.MinLimit, "maximum": core.MaxLimit}}, {Name: "offset", In: "query", Description: "偏移量，默认 0。", Schema: contract.Schema{"type": "integer", "minimum": 0}}},
		Success:     authzResponse("EnvironmentGrantListData"),
		Pagination:  contract.PaginationOffset, Batch: contract.BatchNone,
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method: http.MethodPost, Path: "/api/v1/environments/{envId}/grants", Summary: "创建环境授权边",
		Description:   "写授权边需要平台专属 environment:manage 动作与 manage 范围级别；permission 仅接受范围级别 environment:read/use/manage；唯一冲突 409；写 environment.grant.created 审计。",
		Tags:          []string{"environment-access"},
		Parameters:    []contract.Parameter{authzUUIDPath("envId")},
		RequestBody:   authzJSONBody("环境授权边创建请求体", "GrantCreateRequest"),
		SuccessStatus: http.StatusCreated,
		Success:       authzResponse("EnvironmentGrant", "Location"),
		Pagination:    contract.PaginationNone, Batch: contract.BatchNone,
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method: http.MethodPost, Path: "/api/v1/environments/{envId}/grants/batch", Summary: "按环境标签批量物化/撤销授权边",
		Description: "平台 environment:manage 动作；按 environment_tags 中 tag/tags 选择器（任一匹配）匹配未删除环境，原子预检每个环境授权后物化或撤销 environment_grants 行并逐环境写 environment.grant.batch_applied 审计；environment_tags 不参与运行时授权求值。",
		Tags:        []string{"environment-access"},
		Parameters:  []contract.Parameter{authzUUIDPath("envId")},
		RequestBody: authzJSONBody("标签批量授权请求体", "GrantBatchRequest"),
		Success:     authzResponse("EnvironmentGrantBatchData"),
		Pagination:  contract.PaginationNone, Batch: contract.BatchAtomic,
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method: http.MethodDelete, Path: "/api/v1/environments/{envId}/grants/{grantId}", Summary: "删除环境授权边",
		Description:   "平台 environment:manage 动作删除指定环境授权边；不存在/不属于该环境 404；写 environment.grant.deleted 审计。",
		Tags:          []string{"environment-access"},
		Parameters:    []contract.Parameter{authzUUIDPath("envId"), authzUUIDPath("grantId")},
		SuccessStatus: http.StatusNoContent,
		Success:       authzNoContentResponse(),
		Pagination:    contract.PaginationNone, Batch: contract.BatchNone,
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method: http.MethodGet, Path: "/api/v1/environments/{envId}/exceptions", Summary: "列出环境限时例外",
		Description: "敏感环境页面读取要求 environment:manage 范围级别（团队）或平台全局范围（平台角色按 environment:read 动作）；返回含已过期/已撤销行的偏移分页列表。",
		Tags:        []string{"environment-access"},
		Parameters:  []contract.Parameter{authzUUIDPath("envId"), {Name: "limit", In: "query", Description: "每页条数，默认 50，1..200。", Schema: contract.Schema{"type": "integer", "minimum": core.MinLimit, "maximum": core.MaxLimit}}, {Name: "offset", In: "query", Description: "偏移量，默认 0。", Schema: contract.Schema{"type": "integer", "minimum": 0}}},
		Success:     authzResponse("EnvironmentGrantExceptionListData"),
		Pagination:  contract.PaginationOffset, Batch: contract.BatchNone,
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method: http.MethodPost, Path: "/api/v1/environments/{envId}/exceptions", Summary: "创建环境限时例外",
		Description:   "平台专属 environment:manage 动作创建限时例外；expires_at 必须晚于数据库当前时间、reason 必填；permission 仅接受范围级别 environment:read/use/manage；写 environment.grant_exception.created 审计。",
		Tags:          []string{"environment-access"},
		Parameters:    []contract.Parameter{authzUUIDPath("envId")},
		RequestBody:   authzJSONBody("环境限时例外创建请求体", "ExceptionCreateRequest"),
		SuccessStatus: http.StatusCreated,
		Success:       authzResponse("EnvironmentGrantException", "Location"),
		Pagination:    contract.PaginationNone, Batch: contract.BatchNone,
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method: http.MethodDelete, Path: "/api/v1/environments/{envId}/exceptions/{id}", Summary: "撤销环境限时例外",
		Description:   "平台专属 environment:manage 动作软撤销例外（写 revoked_at/revoked_by，保留历史行）；已撤销重复撤销幂等 204；不存在 404；写 environment.grant_exception.revoked 审计。",
		Tags:          []string{"environment-access"},
		Parameters:    []contract.Parameter{authzUUIDPath("envId"), authzUUIDPath("id")},
		SuccessStatus: http.StatusNoContent,
		Success:       authzNoContentResponse(),
		Pagination:    contract.PaginationNone, Batch: contract.BatchNone,
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method: http.MethodGet, Path: "/api/v1/environments/{envId}/tags", Summary: "获取环境标签",
		Description: "敏感环境页面读取要求 environment:manage 范围级别（团队）或平台全局范围（平台角色按 environment:read 动作）与 environment:read 动作；返回归一化排序标签与强 ETag。",
		Tags:        []string{"environment-access"},
		Parameters:  []contract.Parameter{authzUUIDPath("envId")},
		Success:     authzResponse("EnvironmentTags", "ETag"),
		Pagination:  contract.PaginationNone, Batch: contract.BatchNone,
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method: http.MethodPut, Path: "/api/v1/environments/{envId}/tags", Summary: "替换环境标签",
		Description: "写环境标签需 environment:update 动作且团队通道需 environment:manage 范围级别；etag_required：缺失 If-Match 428 PRECONDITION_REQUIRED，非法/不匹配 412 PRECONDITION_FAILED；标签仅作为批量授权选择器，写 environment.tags.updated 审计。",
		Tags:        []string{"environment-access"},
		Parameters:  []contract.Parameter{authzUUIDPath("envId"), authzIfMatchParam(true)},
		RequestBody: authzJSONBody("环境标签替换请求体", "TagsPutRequest"),
		Success:     authzResponse("EnvironmentTags", "ETag"),
		Pagination:  contract.PaginationNone, Batch: contract.BatchNone,
	})

	objectPathParams := func(objectID bool, shareID bool) []contract.Parameter {
		params := []contract.Parameter{authzUUIDPath("envId"), authzStringPath("kind")}
		if objectID {
			params = append(params, authzStringPath("objectId"))
		}
		if shareID {
			params = append(params, authzUUIDPath("shareId"))
		}
		return params
	}
	contract.MustRegister(contract.OperationDescriptor{
		Method: http.MethodPost, Path: "/api/v1/docker/{envId}/objects/{kind}/{objectId}/claim", Summary: "认领/转移对象归属",
		Description: "需要平台专属 environment:claim 动作与 manage 范围级别；kind 为六类可共享对象（container/image/volume/network/config/secret）；省略请求体默认归属操作者用户；object_ownership 是唯一归属事实源；写 object.claimed / object.ownership.transferred 审计。",
		Tags:        []string{"objects"},
		Parameters:  objectPathParams(true, false),
		RequestBody: &contract.RequestBodySpec{
			Description: "可选认领/转移归属请求体（空体或严格 JSON；省略 owner_type/owner_id 时归属操作者用户）。",
			Required:    false,
			Content: map[string]contract.MediaTypeSpec{
				"application/json": {Schema: contract.Ref("ObjectClaimRequest")},
			},
		},
		Success:    authzResponse("ObjectOwnership"),
		Pagination: contract.PaginationNone, Batch: contract.BatchNone,
	})
	// 六类资源的字面量路径精确声明对应 :share 权限（路径匹配优先于 {kind} 通用路由）。
	for _, spec := range objectShareKinds {
		basePath := "/api/v1/docker/{envId}/objects/" + spec.Kind + "/{objectId}/shares"
		contract.MustRegister(contract.OperationDescriptor{
			Method: http.MethodGet, Path: basePath, Summary: "列出" + spec.Kind + "对象引用共享",
			Description: "需要归属者/环境管理者与 " + spec.Kind + ":share 动作；对象缺失/无权限统一 404；偏移分页。",
			Tags:        []string{"objects"},
			Parameters:  append([]contract.Parameter{authzUUIDPath("envId"), authzStringPath("objectId")}, authzListParams()...),
			Success:     authzResponse("ObjectShareListData"),
			Pagination:  contract.PaginationOffset, Batch: contract.BatchNone,
		})
		contract.MustRegister(contract.OperationDescriptor{
			Method: http.MethodPost, Path: basePath, Summary: "创建" + spec.Kind + "对象引用共享",
			Description:   "需要归属者/环境管理者与 " + spec.Kind + ":share 动作；仅允许 permission=reference；重复共享 409；写 object.share.created 审计。",
			Tags:          []string{"objects"},
			Parameters:    []contract.Parameter{authzUUIDPath("envId"), authzStringPath("objectId")},
			RequestBody:   authzJSONBody("对象共享创建请求体", "ObjectShareCreateRequest"),
			SuccessStatus: http.StatusCreated,
			Success:       authzResponse("ObjectShare", "Location"),
			Pagination:    contract.PaginationNone, Batch: contract.BatchNone,
		})
		contract.MustRegister(contract.OperationDescriptor{
			Method: http.MethodDelete, Path: basePath + "/{shareId}", Summary: "撤回" + spec.Kind + "对象引用共享",
			Description:   "需要归属者/环境管理者与 " + spec.Kind + ":share 动作；仅删除 object_shares 行，不拆除既有引用；写 object.share.revoked 审计。",
			Tags:          []string{"objects"},
			Parameters:    []contract.Parameter{authzUUIDPath("envId"), authzStringPath("objectId"), authzUUIDPath("shareId")},
			SuccessStatus: http.StatusNoContent,
			Success:       authzNoContentResponse(),
			Pagination:    contract.PaginationNone, Batch: contract.BatchNone,
		})
	}
}

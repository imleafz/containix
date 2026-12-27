package api

import (
	"net/http"
	"reflect"

	"github.com/imleafz/containix/internal/contract"
	"github.com/imleafz/containix/internal/identity"
)

func adminUserDTOFields() []contract.DTOField {
	return []contract.DTOField{
		{Name: "id", Type: "string", Constraint: contract.Constraint{Required: true, Pattern: contract.UUIDv7Pattern}},
		{Name: "email", Type: "string", Constraint: contract.Constraint{Required: true, MinLength: intPtr(1), MaxLength: intPtr(identity.MaxEmailBytes)}},
		{Name: "display_name", Type: "string", Constraint: contract.Constraint{Required: true}},
		{Name: "is_active", Type: "boolean", Constraint: contract.Constraint{Required: true}},
		{Name: "avatar_key", Type: "string", Constraint: contract.Constraint{Required: true, Nullable: true, Pattern: avatarObjectKeyPattern}},
		{Name: "avatar_url", Type: "string", Constraint: contract.Constraint{Required: true, Nullable: true, Pattern: avatarURLPattern}},
		{Name: "last_login_at", Type: "string", Constraint: contract.Constraint{Required: true, Nullable: true, Format: "date-time", Pattern: contract.RFC3339MillisPattern}},
		{Name: "password_changed_at", Type: "string", Constraint: contract.Constraint{Required: true, Nullable: true, Format: "date-time", Pattern: contract.RFC3339MillisPattern}},
		{Name: "created_at", Type: "string", Constraint: contract.Constraint{Required: true, Format: "date-time", Pattern: contract.RFC3339MillisPattern}},
		{Name: "updated_at", Type: "string", Constraint: contract.Constraint{Required: true, Format: "date-time", Pattern: contract.RFC3339MillisPattern}},
		{Name: "totp_enabled", Type: "boolean", Constraint: contract.Constraint{Required: true}},
		{Name: "roles", Type: "array", ItemsRef: "UserRole", Constraint: contract.Constraint{Required: true}},
	}
}

func registerUserContracts() {
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:        "UserRole",
		GoType:      reflect.TypeOf(identity.RoleSummary{}),
		Description: "平台/团队角色与权限表达式（安全公开视图）。",
		Fields: []contract.DTOField{
			{Name: "id", Type: "string", Constraint: contract.Constraint{Required: true, Pattern: contract.UUIDv7Pattern}},
			{Name: "template_key", Type: "string", Constraint: contract.Constraint{Required: true}},
			{Name: "name", Type: "string", Constraint: contract.Constraint{Required: true}},
			{Name: "description", Type: "string", Constraint: contract.Constraint{Required: true}},
			{Name: "is_builtin", Type: "boolean", Constraint: contract.Constraint{Required: true}},
			{Name: "permissions", Type: "array", Constraint: contract.Constraint{
				Required: true, Items: &contract.Constraint{Type: "string"},
			}},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:        "UserTeam",
		GoType:      reflect.TypeOf(identity.UserTeam{}),
		Description: "用户团队关系与团队角色（不含其他租户内容）。",
		Fields: []contract.DTOField{
			{Name: "id", Type: "string", Constraint: contract.Constraint{Required: true, Pattern: contract.UUIDv7Pattern}},
			{Name: "name", Type: "string", Constraint: contract.Constraint{Required: true}},
			{Name: "description", Type: "string", Constraint: contract.Constraint{Required: true}},
			{Name: "role", Type: "string", Constraint: contract.Constraint{Required: true, Enum: []string{"owner", "member"}}},
			{Name: "source", Type: "string", Constraint: contract.Constraint{Required: true, Enum: []string{"manual", "identity", "scim"}}},
			{Name: "member_since", Type: "string", Constraint: contract.Constraint{Required: true, Format: "date-time", Pattern: contract.RFC3339MillisPattern}},
			{Name: "roles", Type: "array", ItemsRef: "UserRole", Constraint: contract.Constraint{Required: true}},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:        "AdminUser",
		GoType:      reflect.TypeOf(identity.AdminUser{}),
		Description: "管理后台用户列表条目（非秘密字段、平台角色与 TOTP 启用状态）。",
		Fields:      adminUserDTOFields(),
	})
	detailFields := append(adminUserDTOFields(), contract.DTOField{
		Name: "teams", Type: "array", ItemsRef: "UserTeam", Constraint: contract.Constraint{Required: true},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:        "AdminUserDetail",
		GoType:      reflect.TypeOf(identity.AdminUserDetail{}),
		Description: "管理后台用户详情（非秘密字段、平台角色、TOTP 启用状态与团队关系）；绝不返回 password_hash 或 TOTP secret。",
		Fields:      detailFields,
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:        "AdminUserListData",
		GoType:      reflect.TypeOf(identity.AdminUserListData{}),
		Description: "GET /api/v1/users 偏移分页响应 data。",
		Fields: []contract.DTOField{
			{Name: "items", Type: "array", ItemsRef: "AdminUser", Constraint: contract.Constraint{Required: true}},
			{Name: "pagination", Ref: "OffsetPagination", Constraint: contract.Constraint{Required: true}},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:        "UserTeamsData",
		GoType:      reflect.TypeOf(identity.UserTeamsData{}),
		Description: "GET /api/v1/users/{id}/teams 响应 data（空集合为 []）。",
		Fields: []contract.DTOField{
			{Name: "items", Type: "array", ItemsRef: "UserTeam", Constraint: contract.Constraint{Required: true}},
		},
	})

	contract.MustRegisterDTO(contract.DTODefinition{
		Name:               "AdminCreateUserRequest",
		GoType:             reflect.TypeOf(userCreateRequest{}),
		Description:        "POST /api/v1/users 创建用户请求体；严格 JSON，未知字段 422。",
		DisallowAdditional: true,
		Fields: []contract.DTOField{
			{Name: "email", Type: "string", Description: "邮箱（归一化小写且唯一；冲突 409）。",
				Constraint: contract.Constraint{Required: true, MinLength: intPtr(1), MaxLength: intPtr(identity.MaxEmailBytes)}},
			{Name: "password", Type: "string", Description: "初始口令：12–128 Unicode 标量且 UTF-8 不超过 1024 字节。",
				Constraint: contract.Constraint{Required: true, MinLength: intPtr(identity.MinPasswordScalars), MaxLength: intPtr(identity.MaxPasswordScalars)}},
			{Name: "display_name", Type: "string", Description: "可选显示名（去首尾空白，最多 100 字符，拒绝控制字符）。",
				Constraint: contract.Constraint{MaxLength: intPtr(identity.MaxDisplayNameScalars)}},
			{Name: "role_ids", Type: "array", Description: "可选平台角色 ID 列表（UUIDv7）；防提权校验。",
				Constraint: contract.Constraint{Items: &contract.Constraint{Type: "string", Pattern: contract.UUIDv7Pattern}}},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:               "AdminUpdateUserRequest",
		GoType:             reflect.TypeOf(userUpdateRequest{}),
		Description:        "PATCH /api/v1/users/{id} 部分更新请求体（仅 email/display_name）；严格 JSON，未知字段 422。",
		DisallowAdditional: true,
		Fields: []contract.DTOField{
			{Name: "email", Type: "string", Description: "新邮箱（归一化小写、唯一冲突 409）。",
				Constraint: contract.Constraint{MinLength: intPtr(1), MaxLength: intPtr(identity.MaxEmailBytes)}},
			{Name: "display_name", Type: "string", Description: "新显示名（去首尾空白，最多 100 字符；空串清空）。",
				Constraint: contract.Constraint{MaxLength: intPtr(identity.MaxDisplayNameScalars)}},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:               "AdminResetPasswordRequest",
		GoType:             reflect.TypeOf(userPasswordResetRequest{}),
		Description:        "POST /api/v1/users/{id}/reset-password 请求体；严格 JSON，未知字段 422，不返回口令/哈希。",
		DisallowAdditional: true,
		Fields: []contract.DTOField{
			{Name: "new_password", Type: "string", Description: "新口令：12–128 Unicode 标量且 UTF-8 不超过 1024 字节。",
				Constraint: contract.Constraint{Required: true, MinLength: intPtr(identity.MinPasswordScalars), MaxLength: intPtr(identity.MaxPasswordScalars)}},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:               "AdminRoleAssignRequest",
		GoType:             reflect.TypeOf(userRoleAssignRequest{}),
		Description:        "POST /api/v1/users/{id}/roles 平台角色分配请求体；严格 JSON，未知字段 422。",
		DisallowAdditional: true,
		Fields: []contract.DTOField{
			{Name: "role_id", Type: "string", Description: "平台角色 UUIDv7。",
				Constraint: contract.Constraint{Required: true, Pattern: contract.UUIDv7Pattern}},
		},
	})

	idParam := contract.Parameter{Name: "id", In: "path", Required: true,
		Schema: contract.Schema{"type": "string", "pattern": contract.UUIDv7Pattern}}
	roleIDParam := contract.Parameter{Name: "roleId", In: "path", Required: true,
		Schema: contract.Schema{"type": "string", "pattern": contract.UUIDv7Pattern}}
	ifMatchParam := contract.Parameter{Name: "If-Match", In: "header",
		Description: "可选单个强 ETag；不匹配/弱标签/多值/*/非法返回 412 PRECONDITION_FAILED。",
		Schema:      contract.Schema{"type": "string"}}
	etagHeader := map[string]any{"ETag": map[string]any{"$ref": "#/components/headers/ETag"}}

	contract.MustRegister(contract.OperationDescriptor{
		Method:  http.MethodGet,
		Path:    "/api/v1/users",
		Summary: "列出用户（偏移分页、筛选、排序）",
		Description: "平台 user:list（会话 + 权限）。返回非秘密用户字段、平台角色与 TOTP 启用状态；排除软删除用户。" +
			"支持 status（active,disabled）、role_id、q 过滤与 sort（email/display_name/created_at/updated_at/last_login_at，- 前缀降序，始终追加 id 升序 tiebreaker；默认 -created_at）。",
		Tags: []string{"users"},
		Parameters: []contract.Parameter{
			{Name: "limit", In: "query", Description: "每页条数，默认 50，1..200。",
				Schema: contract.Schema{"type": "integer", "minimum": 1, "maximum": 200}},
			{Name: "offset", In: "query", Description: "偏移量，默认 0；offset+limit<=10000。",
				Schema: contract.Schema{"type": "integer", "minimum": 0, "maximum": 10000}},
			{Name: "sort", In: "query", Description: "逗号分隔排序字段（email/display_name/created_at/updated_at/last_login_at，可加 - 前缀）。",
				Schema: contract.Schema{"type": "string"}},
			{Name: "status", In: "query", Description: "状态过滤（逗号分隔 active,disabled；OR 语义）。",
				Schema: contract.Schema{"type": "string"}},
			{Name: "role_id", In: "query", Description: "按已分配角色 UUIDv7 过滤。",
				Schema: contract.Schema{"type": "string", "pattern": contract.UUIDv7Pattern}},
			{Name: "q", In: "query", Description: "自由文本搜索（1..200 字符，匹配邮箱/显示名，大小写不敏感）。",
				Schema: contract.Schema{"type": "string", "minLength": 1, "maxLength": 200}},
		},
		Success:    contract.ResponseSpec{Content: contract.EnvelopeContent("AdminUserListData")},
		Pagination: contract.PaginationOffset,
		Batch:      contract.BatchNone,
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method:  http.MethodPost,
		Path:    "/api/v1/users",
		Summary: "创建用户",
		Description: "平台 user:create（会话 + CSRF）。邮箱归一化小写唯一（冲突 409）、口令策略、显示名校验；可选平台角色须存在且为平台作用域" +
			"并校验角色定义完整性（内置模板精确权限、自定义平台角色拒绝 * /未知表达式/复用内置模板键，损坏角色 422 并写 invalid_role_definition 拒绝审计）、" +
			"执行防提权（不得授予超出操作者有效权限的角色，platform_admin 需操作者具备 *）；成功 201 + Location、强 ETag 与用户详情，强制审计 user.created。",
		Tags: []string{"users"},
		RequestBody: &contract.RequestBodySpec{
			Description: "创建用户请求体（严格 JSON；未知字段 422；请求体上限 64 KiB）。",
			Required:    true,
			Content: map[string]contract.MediaTypeSpec{
				"application/json": {Schema: contract.Ref("AdminCreateUserRequest")},
			},
		},
		SuccessStatus: http.StatusCreated,
		Success: contract.ResponseSpec{
			Description: "Created",
			Headers: map[string]any{
				"Location": map[string]any{"$ref": "#/components/headers/Location"},
				"ETag":     map[string]any{"$ref": "#/components/headers/ETag"},
			},
			Content: contract.EnvelopeContent("AdminUserDetail"),
		},
		Pagination:   contract.PaginationNone,
		Batch:        contract.BatchNone,
		MaxBodyBytes: authMaxBodyBytes,
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method:      http.MethodGet,
		Path:        "/api/v1/users/{id}",
		Summary:     "获取用户详情",
		Description: "平台 user:read（会话）。返回非秘密用户字段、平台角色、TOTP 启用状态与团队关系，并返回强 ETag（覆盖用户行、TOTP 状态、平台角色与团队关系/团队角色）；绝不返回 password_hash 或 TOTP secret；不存在/已软删除 404。",
		Tags:        []string{"users"},
		Parameters:  []contract.Parameter{idParam},
		Success: contract.ResponseSpec{
			Headers: etagHeader,
			Content: contract.EnvelopeContent("AdminUserDetail"),
		},
		Pagination: contract.PaginationNone,
		Batch:      contract.BatchNone,
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method:      http.MethodPatch,
		Path:        "/api/v1/users/{id}",
		Summary:     "更新用户显示名/邮箱",
		Description: "平台 user:update（会话 + CSRF）。仅接受 email/display_name；邮箱归一化小写唯一（冲突 409）；可选 If-Match 按详情强 ETag 校验（不匹配/非法 412）；成功返回更新后详情与强 ETag，审计 user.updated 仅记录 changed_fields。",
		Tags:        []string{"users"},
		Parameters:  []contract.Parameter{idParam, ifMatchParam},
		RequestBody: &contract.RequestBodySpec{
			Description: "部分更新请求体（严格 JSON；未知字段 422；null 非法类型 422；请求体上限 64 KiB）。",
			Required:    true,
			Content: map[string]contract.MediaTypeSpec{
				"application/json": {Schema: contract.Ref("AdminUpdateUserRequest")},
			},
		},
		Success: contract.ResponseSpec{
			Headers: etagHeader,
			Content: contract.EnvelopeContent("AdminUserDetail"),
		},
		Pagination:   contract.PaginationNone,
		Batch:        contract.BatchNone,
		MaxBodyBytes: authMaxBodyBytes,
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method:        http.MethodDelete,
		Path:          "/api/v1/users/{id}",
		Summary:       "软删除用户",
		Description:   "平台 user:delete（会话 + CSRF）。软删除 users.deleted_at、停用、递增 session_generation、吊销全部会话（user_disabled）并解除平台角色；不得删除最后活跃平台管理员（409 CONFLICT + data.reason=last_platform_admin）；可选 If-Match 按详情强 ETag 校验（不匹配/非法 412）；成功 204，强制审计 user.deleted；自删时清除当前 Cookie。",
		Tags:          []string{"users"},
		Parameters:    []contract.Parameter{idParam, ifMatchParam},
		SuccessStatus: http.StatusNoContent,
		Success: contract.ResponseSpec{
			Description: "No Content",
		},
		Pagination: contract.PaginationNone,
		Batch:      contract.BatchNone,
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method:      http.MethodPost,
		Path:        "/api/v1/users/{id}/enable",
		Summary:     "启用用户",
		Description: "平台 user:update（会话 + CSRF）。启用已停用用户（幂等；重新启用不恢复旧会话、旧会话仍失效）；返回详情与强 ETag，强制审计 user.enabled。",
		Tags:        []string{"users"},
		Parameters:  []contract.Parameter{idParam},
		Success: contract.ResponseSpec{
			Headers: etagHeader,
			Content: contract.EnvelopeContent("AdminUserDetail"),
		},
		Pagination: contract.PaginationNone,
		Batch:      contract.BatchNone,
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method:      http.MethodPost,
		Path:        "/api/v1/users/{id}/disable",
		Summary:     "停用用户",
		Description: "平台 user:update（会话 + CSRF）。停用用户、递增 session_generation 并吊销全部会话（user_disabled，即时失效）；不得停用最后活跃平台管理员（409 CONFLICT + data.reason=last_platform_admin）；返回详情与强 ETag，强制审计 user.disabled；自停用时清除当前 Cookie。",
		Tags:        []string{"users"},
		Parameters:  []contract.Parameter{idParam},
		Success: contract.ResponseSpec{
			Headers: etagHeader,
			Content: contract.EnvelopeContent("AdminUserDetail"),
		},
		Pagination: contract.PaginationNone,
		Batch:      contract.BatchNone,
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method:      http.MethodPost,
		Path:        "/api/v1/users/{id}/reset-password",
		Summary:     "管理员重置用户口令",
		Description: "平台 user:update（会话 + CSRF，认证档限流）。新口令策略校验（422 字段 new_password）；复用 identity.AdminResetPassword：递增 session_generation、吊销全部旧会话（admin_reset）、不签发新会话、不返回口令/哈希；强制审计 user.password.admin_reset（配置 AuditWriter 时同事务落库）；成功 204，自重置时清除当前 Cookie 与 Clear-Site-Data。",
		Tags:        []string{"users"},
		Parameters:  []contract.Parameter{idParam},
		RequestBody: &contract.RequestBodySpec{
			Description: "管理员重置口令请求体（严格 JSON；未知字段 422；请求体上限 64 KiB）。",
			Required:    true,
			Content: map[string]contract.MediaTypeSpec{
				"application/json": {Schema: contract.Ref("AdminResetPasswordRequest")},
			},
		},
		SuccessStatus: http.StatusNoContent,
		Success: contract.ResponseSpec{
			Description: "No Content",
		},
		Pagination:   contract.PaginationNone,
		Batch:        contract.BatchNone,
		MaxBodyBytes: authMaxBodyBytes,
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method:      http.MethodPost,
		Path:        "/api/v1/users/{id}/roles",
		Summary:     "为用户分配平台角色",
		Description: "平台 user:update（会话 + CSRF）。role_id 非法格式 422 invalid_format；角色须存在且为平台角色（不存在 404、团队角色 422）；校验目标角色定义完整性（内置模板精确权限、自定义平台角色拒绝 * /未知表达式/复用内置模板键，损坏角色 422 并写 invalid_role_definition 拒绝审计）；重复分配 409；防提权（不得授予超出操作者当前可授予范围的角色，platform_admin 需操作者具备 *，否则 403）；成功返回详情与强 ETag，强制审计 user.role.assigned。",
		Tags:        []string{"users"},
		Parameters:  []contract.Parameter{idParam},
		RequestBody: &contract.RequestBodySpec{
			Description: "角色分配请求体（严格 JSON；未知字段 422；请求体上限 64 KiB）。",
			Required:    true,
			Content: map[string]contract.MediaTypeSpec{
				"application/json": {Schema: contract.Ref("AdminRoleAssignRequest")},
			},
		},
		Success: contract.ResponseSpec{
			Headers: etagHeader,
			Content: contract.EnvelopeContent("AdminUserDetail"),
		},
		Pagination:   contract.PaginationNone,
		Batch:        contract.BatchNone,
		MaxBodyBytes: authMaxBodyBytes,
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method:        http.MethodDelete,
		Path:          "/api/v1/users/{id}/roles/{roleId}",
		Summary:       "移除用户平台角色",
		Description:   "平台 user:update（会话 + CSRF）。仅校验权限、平台角色存在/已分配（404/422）与最后活跃平台管理员保护（409 CONFLICT + data.reason=last_platform_admin）；不执行授予侧角色定义校验（允许清理损坏角色）；成功 204，强制审计 user.role.revoked。",
		Tags:          []string{"users"},
		Parameters:    []contract.Parameter{idParam, roleIDParam},
		SuccessStatus: http.StatusNoContent,
		Success: contract.ResponseSpec{
			Description: "No Content",
		},
		Pagination: contract.PaginationNone,
		Batch:      contract.BatchNone,
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method:      http.MethodGet,
		Path:        "/api/v1/users/{id}/teams",
		Summary:     "查看用户团队关系与团队角色",
		Description: "平台 user:read（会话）。返回用户所属未删除团队、团队成员角色/来源/加入时间与分配的团队角色；空集合为 []；不存在/已软删除 404。",
		Tags:        []string{"users"},
		Parameters:  []contract.Parameter{idParam},
		Success:     contract.ResponseSpec{Content: contract.EnvelopeContent("UserTeamsData")},
		Pagination:  contract.PaginationNone,
		Batch:       contract.BatchNone,
	})
}

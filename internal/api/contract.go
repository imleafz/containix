package api

import (
	"net/http"
	"reflect"

	"github.com/imleafz/containix/internal/accesssurface"
	"github.com/imleafz/containix/internal/contract"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/settings"
)

// versionDataDTO 与 /api/v1/version 响应 data 对齐（reflect 绑定校验）。
type versionDataDTO struct {
	Version string `json:"version"`
}

// 本包导入时注册 API 路由契约描述符（Go 为唯一事实源，fail-closed）。
// 下游新增 API/SSE/WS/machine 路由时，按同样方式在 route owner 包中调用
// contract.MustRegister，并通过 server.RegisterAPIRoutes 注册 RouteMeta；
// 任一侧缺失都会导致 tools/openapicheck 失败。
func init() {
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:   "VersionData",
		GoType: reflect.TypeOf(versionDataDTO{}),
		Fields: []contract.DTOField{
			{Name: "version", Type: "string", Constraint: contract.Constraint{Required: true, MinLength: intPtr(1)}},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:   "AccessSurfaceMenuItem",
		GoType: reflect.TypeOf(accesssurface.MenuItem{}),
		Fields: []contract.DTOField{
			{Name: "id", Type: "string", Constraint: contract.Constraint{Required: true}},
			{Name: "method", Type: "string", Constraint: contract.Constraint{Required: true}},
			{Name: "path", Type: "string", Constraint: contract.Constraint{Required: true}},
			{Name: "module", Type: "string", Constraint: contract.Constraint{Required: true}},
			{Name: "permission", Type: "string", Constraint: contract.Constraint{Required: true}},
			{Name: "scope", Type: "string", Constraint: contract.Constraint{Required: true}},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:   "AccessSurfaceData",
		GoType: reflect.TypeOf(accesssurface.Data{}),
		Fields: []contract.DTOField{
			{Name: "scope", Type: "string", Constraint: contract.Constraint{
				Required: true, Enum: []string{"platform", "team", "environment"},
			}},
			{Name: "team_id", Type: "string", Constraint: contract.Constraint{
				Required: true, Nullable: true, Pattern: contract.UUIDv7Pattern,
			}},
			{Name: "env_id", Type: "string", Constraint: contract.Constraint{
				Required: true, Nullable: true, Pattern: contract.UUIDv7Pattern,
			}},
			{Name: "allowed", Type: "array", Constraint: contract.Constraint{
				Required: true, Items: &contract.Constraint{Type: "string"},
			}},
			{Name: "permissions", Type: "array", Constraint: contract.Constraint{
				Required: true, Items: &contract.Constraint{Type: "string"},
			}},
			{Name: "menu", Type: "array", ItemsRef: "AccessSurfaceMenuItem", Constraint: contract.Constraint{
				Required: true,
			}},
		},
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method:      http.MethodGet,
		Path:        "/api/v1/version",
		Summary:     "获取运行构建版本",
		Description: "匿名只读返回构建版本字符串；data.version 与 OpenAPI info.version（契约版本）相互独立。",
		Tags:        []string{"system"},
		Success: contract.ResponseSpec{
			Content: contract.EnvelopeContent("VersionData"),
		},
		Pagination: contract.PaginationNone,
		Batch:      contract.BatchNone,
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method:      http.MethodGet,
		Path:        "/api/v1/access-surface",
		Summary:     "获取当前作用域访问面",
		Description: "按当前认证主体与作用域返回可访问路由 id、有效权限与页面菜单；同源校验由服务端执行。",
		Tags:        []string{"access"},
		Parameters: []contract.Parameter{
			{
				Name: "team_id", In: "query",
				Description: "团队作用域 UUIDv7；与 env_id 互斥。",
				Schema:      contract.Schema{"type": "string", "pattern": contract.UUIDv7Pattern},
			},
			{
				Name: "env_id", In: "query",
				Description: "环境作用域 UUIDv7；与 team_id 互斥。",
				Schema:      contract.Schema{"type": "string", "pattern": contract.UUIDv7Pattern},
			},
		},
		Success: contract.ResponseSpec{
			Content: contract.EnvelopeContent("AccessSurfaceData"),
		},
		Pagination: contract.PaginationNone,
		Batch:      contract.BatchNone,
	})

	// AUTH-01：本地注册/登录/me/登出/全部登出（#49）。
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:               "AuthRegisterRequest",
		GoType:             reflect.TypeOf(authRegisterRequest{}),
		Description:        "本地注册请求体；严格 JSON，未知字段返回 422。",
		DisallowAdditional: true,
		Fields: []contract.DTOField{
			{
				Name: "email", Type: "string",
				Description: "注册邮箱，服务端去首尾空白、转小写并校验 ASCII 格式；数据库内唯一。",
				Constraint:  contract.Constraint{Required: true, MinLength: intPtr(1), MaxLength: intPtr(254)},
			},
			{
				Name: "password", Type: "string",
				Description: "新口令：12–128 个 Unicode 标量值且 UTF-8 不超过 1024 字节；不裁剪首尾空格。",
				Constraint:  contract.Constraint{Required: true, MinLength: intPtr(12), MaxLength: intPtr(128)},
			},
			{
				Name: "display_name", Type: "string",
				Description: "可选显示名（去首尾空白，最多 100 个字符）。",
				Constraint:  contract.Constraint{Required: false, MaxLength: intPtr(100)},
			},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:               "AuthLoginRequest",
		GoType:             reflect.TypeOf(authLoginRequest{}),
		Description:        "本地登录请求体；严格 JSON，未知字段返回 422。",
		DisallowAdditional: true,
		Fields: []contract.DTOField{
			{
				Name: "email", Type: "string",
				Description: "登录邮箱（归一化小写查找）。",
				Constraint:  contract.Constraint{Required: true, MinLength: intPtr(1), MaxLength: intPtr(254)},
			},
			{
				Name: "password", Type: "string",
				Description: "口令原文（不裁剪；UTF-8 超过 1024 字节返回 422）。",
				Constraint:  contract.Constraint{Required: true, MinLength: intPtr(1), MaxLength: intPtr(1024)},
			},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:        "AuthUser",
		GoType:      reflect.TypeOf(identity.User{}),
		Description: "认证域安全公开用户对象；不含 password_hash 或任何口令/令牌。",
		Fields: []contract.DTOField{
			{
				Name: "id", Type: "string",
				Constraint: contract.Constraint{Required: true, Pattern: contract.UUIDv7Pattern},
			},
			{
				Name: "email", Type: "string",
				Constraint: contract.Constraint{Required: true, MinLength: intPtr(1), MaxLength: intPtr(254)},
			},
			{
				Name: "display_name", Type: "string",
				Constraint: contract.Constraint{Required: true},
			},
			{
				Name: "is_active", Type: "boolean",
				Constraint: contract.Constraint{Required: true},
			},
			{
				Name: "last_login_at", Type: "string",
				Constraint: contract.Constraint{
					Required: true, Nullable: true, Format: "date-time", Pattern: contract.RFC3339MillisPattern,
				},
			},
			{
				Name: "password_changed_at", Type: "string",
				Constraint: contract.Constraint{
					Required: true, Nullable: true, Format: "date-time", Pattern: contract.RFC3339MillisPattern,
				},
			},
			{
				Name: "created_at", Type: "string",
				Constraint: contract.Constraint{Required: true, Format: "date-time", Pattern: contract.RFC3339MillisPattern},
			},
			{
				Name: "updated_at", Type: "string",
				Constraint: contract.Constraint{Required: true, Format: "date-time", Pattern: contract.RFC3339MillisPattern},
			},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:        "AuthLoginData",
		GoType:      reflect.TypeOf(authLoginDataDTO{}),
		Description: "登录成功 data：普通登录包含 user；MFA 分支包含 challenge_token 与 challenge_expires_at，不创建会话。",
		Fields: []contract.DTOField{
			{
				Name: "mfa_required", Type: "boolean",
				Description: "是否需要完成 TOTP 预认证（POST /api/v1/auth/verify-mfa，由 #51 提供）。",
				Constraint:  contract.Constraint{Required: true},
			},
			{
				Name: "user", Ref: "AuthUser",
				Description: "登录成功的用户安全公开对象；mfa_required=true 时省略。",
				Constraint:  contract.Constraint{Required: false},
			},
			{
				Name: "challenge_token", Type: "string",
				Description: "mfa_login 一次性预认证挑战令牌（cnxc_ + 32 字节 base64url）；仅 mfa_required=true 时返回，绝不写日志。",
				Constraint:  contract.Constraint{Required: false, MinLength: intPtr(1)},
			},
			{
				Name: "challenge_expires_at", Type: "string",
				Description: "预认证挑战过期时间；仅 mfa_required=true 时返回。",
				Constraint:  contract.Constraint{Required: false, Format: "date-time", Pattern: contract.RFC3339MillisPattern},
			},
		},
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method:      http.MethodPost,
		Path:        "/api/v1/auth/register",
		Summary:     "注册本地用户",
		Description: "公开注册；无用户时为首管理员引导（自动授予 platform_admin），否则需 security.registration_enabled=true。成功返回 201 与用户资源，不自动签发会话。",
		Tags:        []string{"auth"},
		RequestBody: &contract.RequestBodySpec{
			Description: "本地注册请求体（严格 JSON；未知字段 422；认证端点请求体上限 64 KiB）。",
			Required:    true,
			Content: map[string]contract.MediaTypeSpec{
				"application/json": {Schema: contract.Ref("AuthRegisterRequest")},
			},
		},
		SuccessStatus: http.StatusCreated,
		Success: contract.ResponseSpec{
			Description: "Created",
			Headers: map[string]any{
				"Location": map[string]any{"$ref": "#/components/headers/Location"},
			},
			Content: contract.EnvelopeContent("AuthUser"),
		},
		Pagination:   contract.PaginationNone,
		Batch:        contract.BatchNone,
		MaxBodyBytes: authMaxBodyBytes,
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method:      http.MethodPost,
		Path:        "/api/v1/auth/login",
		Summary:     "本地口令登录",
		Description: "公开登录；失败统一 401（dummy Argon2id 抗枚举）。普通成功设置会话与 CSRF Cookie；启用 TOTP 且 otp_enabled=true 时返回 mfa_required=true 与 mfa_login 挑战，不创建会话。",
		Tags:        []string{"auth"},
		RequestBody: &contract.RequestBodySpec{
			Description: "本地登录请求体（严格 JSON；未知字段 422；认证端点请求体上限 64 KiB）。",
			Required:    true,
			Content: map[string]contract.MediaTypeSpec{
				"application/json": {Schema: contract.Ref("AuthLoginRequest")},
			},
		},
		Success: contract.ResponseSpec{
			Content: contract.EnvelopeContent("AuthLoginData"),
		},
		Pagination:   contract.PaginationNone,
		Batch:        contract.BatchNone,
		MaxBodyBytes: authMaxBodyBytes,
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method:      http.MethodGet,
		Path:        "/api/v1/auth/me",
		Summary:     "获取当前登录用户",
		Description: "需要有效 Cookie 会话；返回当前用户安全公开字段，不返回口令哈希或令牌。",
		Tags:        []string{"auth"},
		Success: contract.ResponseSpec{
			Content: contract.EnvelopeContent("AuthUser"),
		},
		Pagination: contract.PaginationNone,
		Batch:      contract.BatchNone,
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method:        http.MethodPost,
		Path:          "/api/v1/auth/logout",
		Summary:       "登出当前会话",
		Description:   "无有效会话时幂等返回 204（不要求 CSRF）；有效会话时校验 CSRF/Origin、吊销当前会话（reason=logout）、清除 Cookie 并返回 Clear-Site-Data。",
		Tags:          []string{"auth"},
		SuccessStatus: http.StatusNoContent,
		Success: contract.ResponseSpec{
			Description: "No Content",
		},
		Pagination: contract.PaginationNone,
		Batch:      contract.BatchNone,
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method:        http.MethodPost,
		Path:          "/api/v1/auth/logout-all",
		Summary:       "登出全部会话",
		Description:   "吊销当前用户全部活跃会话（reason=logout_all）；无有效会话时幂等返回 204（不要求 CSRF）；清除 Cookie 并返回 Clear-Site-Data。",
		Tags:          []string{"auth"},
		SuccessStatus: http.StatusNoContent,
		Success: contract.ResponseSpec{
			Description: "No Content",
		},
		Pagination: contract.PaginationNone,
		Batch:      contract.BatchNone,
	})

	// ---- 系统设置（#68）DTO 与契约描述符 ----
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:        "SettingsAgent",
		GoType:      reflect.TypeOf(settings.Agent{}),
		Description: "保留的 Agent 设置对象；当前 slice 无子字段，未知响应字段由客户端忽略。",
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:        "SettingsTheme",
		GoType:      reflect.TypeOf(settings.Theme{}),
		Description: "白标主题设置；亮/暗主色必须成对（同时为空或同时为 6 位十六进制色），radius 0..32。",
		Fields: []contract.DTOField{
			{Name: "primary_light", Type: "string", Constraint: contract.Constraint{
				Required: true, Pattern: `^(#[0-9a-fA-F]{6})?$`,
			}},
			{Name: "primary_dark", Type: "string", Constraint: contract.Constraint{
				Required: true, Pattern: `^(#[0-9a-fA-F]{6})?$`,
			}},
			{Name: "radius", Type: "integer", Constraint: contract.Constraint{
				Required: true, Minimum: float64Ptr(0), Maximum: float64Ptr(32),
			}},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:        "SettingsLogin",
		GoType:      reflect.TypeOf(settings.Login{}),
		Description: "登录页定制设置；background_path 为内部相对对象键，公开读取不返回。",
		Fields: []contract.DTOField{
			{Name: "title", Type: "string", Constraint: contract.Constraint{Required: true, MaxLength: intPtr(200)}},
			{Name: "subtitle", Type: "string", Constraint: contract.Constraint{Required: true, MaxLength: intPtr(400)}},
			{Name: "footer", Type: "string", Constraint: contract.Constraint{Required: true, MaxLength: intPtr(400)}},
			{Name: "background_path", Type: "string", Constraint: contract.Constraint{Required: true}},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:        "SettingsPublicLogin",
		GoType:      reflect.TypeOf(settings.PublicLogin{}),
		Description: "公开设置中的登录文案子集（不含 background_path）。",
		Fields: []contract.DTOField{
			{Name: "title", Type: "string", Constraint: contract.Constraint{Required: true, MaxLength: intPtr(200)}},
			{Name: "subtitle", Type: "string", Constraint: contract.Constraint{Required: true, MaxLength: intPtr(400)}},
			{Name: "footer", Type: "string", Constraint: contract.Constraint{Required: true, MaxLength: intPtr(400)}},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:        "SettingsSecurity",
		GoType:      reflect.TypeOf(settings.Security{}),
		Description: "安全开关；registration_enabled 与顶层注册开关保持同步。",
		Fields: []contract.DTOField{
			{Name: "registration_enabled", Type: "boolean", Constraint: contract.Constraint{Required: true}},
			{Name: "single_session", Type: "boolean", Constraint: contract.Constraint{Required: true}},
			{Name: "otp_enabled", Type: "boolean", Constraint: contract.Constraint{Required: true}},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:        "SettingsModules",
		GoType:      reflect.TypeOf(settings.Modules{}),
		Description: "唯一运营门控开关；所有模块默认关闭（fail-closed）。",
		Fields: []contract.DTOField{
			{Name: "docker_standalone", Type: "boolean", Constraint: contract.Constraint{Required: true}},
			{Name: "docker_swarm", Type: "boolean", Constraint: contract.Constraint{Required: true}},
			{Name: "kubernetes", Type: "boolean", Constraint: contract.Constraint{Required: true}},
			{Name: "helm", Type: "boolean", Constraint: contract.Constraint{Required: true}},
			{Name: "node_files", Type: "boolean", Constraint: contract.Constraint{Required: true}},
			{Name: "node_files_write", Type: "boolean", Constraint: contract.Constraint{Required: true}},
			{Name: "image_scan", Type: "boolean", Constraint: contract.Constraint{Required: true}},
			{Name: "notifications", Type: "boolean", Constraint: contract.Constraint{Required: true}},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:        "SettingsData",
		GoType:      reflect.TypeOf(settings.View{}),
		Description: "完整系统设置（文档字段扁平化 + version/updated_by/updated_at + 派生 logo_url）。",
		Fields: []contract.DTOField{
			{Name: "version", Type: "integer", Constraint: contract.Constraint{Required: true, Minimum: float64Ptr(1)}},
			{Name: "system_name", Type: "string", Constraint: contract.Constraint{
				Required: true, MinLength: intPtr(1), MaxLength: intPtr(settings.MaxSystemNameRunes),
			}},
			{Name: "logo_url", Type: "string", Constraint: contract.Constraint{Required: true}},
			{Name: "logo_path", Type: "string", Constraint: contract.Constraint{Required: true}},
			{Name: "default_locale", Type: "string", Constraint: contract.Constraint{Required: true, Enum: []string{"en", "zh-CN"}}},
			{Name: "registration_enabled", Type: "boolean", Constraint: contract.Constraint{Required: true}},
			{Name: "theme", Ref: "SettingsTheme", Constraint: contract.Constraint{Required: true}},
			{Name: "login", Ref: "SettingsLogin", Constraint: contract.Constraint{Required: true}},
			{Name: "security", Ref: "SettingsSecurity", Constraint: contract.Constraint{Required: true}},
			{Name: "agent", Ref: "SettingsAgent", Constraint: contract.Constraint{Required: true}},
			{Name: "modules", Ref: "SettingsModules", Constraint: contract.Constraint{Required: true}},
			{Name: "updated_by", Type: "string", Constraint: contract.Constraint{Required: true, Nullable: true}},
			{Name: "updated_at", Type: "string", Constraint: contract.Constraint{
				Required: true, Nullable: true, Pattern: contract.RFC3339MillisPattern,
			}},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:        "SettingsPublicData",
		GoType:      reflect.TypeOf(settings.Public{}),
		Description: "公开设置固定 6 字段白名单：system_name/logo_url/default_locale/registration_enabled/theme/login（不泄露内部字段与路径）。",
		Fields: []contract.DTOField{
			{Name: "system_name", Type: "string", Constraint: contract.Constraint{
				Required: true, MinLength: intPtr(1), MaxLength: intPtr(settings.MaxSystemNameRunes),
			}},
			{Name: "logo_url", Type: "string", Constraint: contract.Constraint{Required: true}},
			{Name: "default_locale", Type: "string", Constraint: contract.Constraint{Required: true, Enum: []string{"en", "zh-CN"}}},
			{Name: "registration_enabled", Type: "boolean", Constraint: contract.Constraint{Required: true}},
			{Name: "theme", Ref: "SettingsTheme", Constraint: contract.Constraint{Required: true}},
			{Name: "login", Ref: "SettingsPublicLogin", Constraint: contract.Constraint{Required: true}},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:               "SettingsPatch",
		Description:        "PATCH /api/v1/settings 部分更新请求体（仅可写字段；未知/只读字段拒绝）。",
		DisallowAdditional: true,
		Fields: []contract.DTOField{
			{Name: "system_name", Type: "string", Constraint: contract.Constraint{MinLength: intPtr(1), MaxLength: intPtr(settings.MaxSystemNameRunes)}},
			{Name: "default_locale", Type: "string", Constraint: contract.Constraint{Enum: []string{"en", "zh-CN"}}},
			{Name: "registration_enabled", Type: "boolean"},
			{Name: "theme", Type: "object", DisallowAdditional: true, Fields: []contract.DTOField{
				{Name: "primary_light", Type: "string", Constraint: contract.Constraint{Pattern: `^(#[0-9a-fA-F]{6})?$`}},
				{Name: "primary_dark", Type: "string", Constraint: contract.Constraint{Pattern: `^(#[0-9a-fA-F]{6})?$`}},
				{Name: "radius", Type: "integer", Constraint: contract.Constraint{Minimum: float64Ptr(0), Maximum: float64Ptr(32)}},
			}},
			{Name: "login", Type: "object", DisallowAdditional: true, Fields: []contract.DTOField{
				{Name: "title", Type: "string", Constraint: contract.Constraint{MaxLength: intPtr(200)}},
				{Name: "subtitle", Type: "string", Constraint: contract.Constraint{MaxLength: intPtr(400)}},
				{Name: "footer", Type: "string", Constraint: contract.Constraint{MaxLength: intPtr(400)}},
			}},
			{Name: "security", Type: "object", DisallowAdditional: true, Fields: []contract.DTOField{
				{Name: "registration_enabled", Type: "boolean"},
				{Name: "single_session", Type: "boolean"},
				{Name: "otp_enabled", Type: "boolean"},
			}},
			{Name: "agent", Type: "object", DisallowAdditional: true},
			{Name: "modules", Type: "object", DisallowAdditional: true, Fields: []contract.DTOField{
				{Name: "docker_standalone", Type: "boolean"},
				{Name: "docker_swarm", Type: "boolean"},
				{Name: "kubernetes", Type: "boolean"},
				{Name: "helm", Type: "boolean"},
				{Name: "node_files", Type: "boolean"},
				{Name: "node_files_write", Type: "boolean"},
				{Name: "image_scan", Type: "boolean"},
				{Name: "notifications", Type: "boolean"},
			}},
		},
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method:      http.MethodGet,
		Path:        "/api/v1/settings",
		Summary:     "获取系统设置",
		Description: "返回完整系统设置文档、version 与强 ETag；需要 settings:read。PATCH 使用 If-Match（ETag）做乐观并发条件写。",
		Tags:        []string{"settings"},
		Success: contract.ResponseSpec{
			Description: "OK",
			Headers: map[string]any{
				"ETag": map[string]any{"$ref": "#/components/headers/ETag"},
			},
			Content: contract.EnvelopeContent("SettingsData"),
		},
		Pagination: contract.PaginationNone,
		Batch:      contract.BatchNone,
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method:      http.MethodPatch,
		Path:        "/api/v1/settings",
		Summary:     "更新系统设置",
		Description: "需要 settings:update；必须携带匹配当前 version 的强 ETag If-Match（缺失 428，非法/弱/*/多值 412，版本不匹配或条件写冲突 409 VERSION_CONFLICT + data.current_version）。成功递增 version 并写 settings.update 强制审计。",
		Tags:        []string{"settings"},
		Parameters: []contract.Parameter{
			{
				Name: "If-Match", In: "header", Required: true,
				Description: "当前 system_settings.version 的强 ETag（如 \"1\"）；version_required 语义。",
				Schema:      contract.Schema{"type": "string"},
			},
		},
		RequestBody: &contract.RequestBodySpec{
			Required: true,
			Content: map[string]contract.MediaTypeSpec{
				"application/json": {Schema: contract.Ref("SettingsPatch")},
			},
		},
		Success: contract.ResponseSpec{
			Description: "OK",
			Headers: map[string]any{
				"ETag": map[string]any{"$ref": "#/components/headers/ETag"},
			},
			Content: contract.EnvelopeContent("SettingsData"),
		},
		Pagination: contract.PaginationNone,
		Batch:      contract.BatchNone,
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method:      http.MethodGet,
		Path:        "/api/v1/settings/public",
		Summary:     "获取公开设置",
		Description: "匿名读取；仅返回固定 6 字段白名单（system_name/logo_url/default_locale/registration_enabled/theme/login），绝不泄露 modules/security/agent/updated_by/logo_path/login.background_path；读取失败 fail-closed。",
		Tags:        []string{"settings"},
		Success: contract.ResponseSpec{
			Content: contract.EnvelopeContent("SettingsPublicData"),
		},
		Pagination: contract.PaginationNone,
		Batch:      contract.BatchNone,
	})
}

func intPtr(v int) *int { return &v }

func float64Ptr(v float64) *float64 { return &v }

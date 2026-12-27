package api

import (
	"net/http"
	"reflect"

	"github.com/imleafz/containix/internal/accesssurface"
	"github.com/imleafz/containix/internal/audit"
	"github.com/imleafz/containix/internal/contract"
	"github.com/imleafz/containix/internal/core"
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
				Name: "avatar_key", Type: "string",
				Description: "头像相对对象键（avatars/<UUIDv7>.png|jpg）；无头像时为 null。",
				Constraint:  contract.Constraint{Required: true, Nullable: true, Pattern: avatarObjectKeyPattern},
			},
			{
				Name: "avatar_url", Type: "string",
				Description: "同源头像读取地址 /files/avatars/<name>；无头像时为 null。",
				Constraint:  contract.Constraint{Required: true, Nullable: true, Pattern: avatarURLPattern},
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
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:        "AuthCSRFData",
		GoType:      reflect.TypeOf(authCSRFDataDTO{}),
		Description: "CSRF 预令牌响应 data：csrf_token 为 43 字符 32 字节无填充 base64url（预认证随机 double-submit 或已认证会话派生 HMAC），同时写入 __Host-containix_csrf Cookie；绝不返回会话明文令牌。",
		Fields: []contract.DTOField{
			{
				Name: "csrf_token", Type: "string",
				Constraint: contract.Constraint{
					Required: true, MinLength: intPtr(43), MaxLength: intPtr(43),
					Pattern: `^[A-Za-z0-9_-]{43}$`,
				},
			},
		},
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method:      http.MethodGet,
		Path:        "/api/v1/auth/csrf",
		Summary:     "获取预认证 CSRF 令牌",
		Description: "公开只读（同源）获取 CSRF token 并初始化/刷新 __Host-containix_csrf Cookie：匿名请求为 32 字节随机 double-submit token；已认证会话（有效会话 Cookie）返回由会话令牌派生的 HMAC token。用于公开登录/注册/MFA/登出及 htmx 表单的 CSRF 预令牌获取。",
		Tags:        []string{"auth"},
		Success: contract.ResponseSpec{
			Content: contract.EnvelopeContent("AuthCSRFData"),
		},
		Pagination: contract.PaginationNone,
		Batch:      contract.BatchNone,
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
		Description: "需要有效 Cookie 会话；返回当前用户安全公开字段（含可空 avatar_key/avatar_url）与强 ETag，不返回口令哈希或令牌。",
		Tags:        []string{"auth"},
		Success: contract.ResponseSpec{
			Description: "当前用户安全公开对象。",
			Headers: map[string]any{
				"ETag": map[string]any{"$ref": "#/components/headers/ETag"},
			},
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

	// AUTH-02：TOTP 双因素、预认证与管理员解绑（#51）。
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:               "TOTPCodeRequest",
		GoType:             reflect.TypeOf(totpCodeRequest{}),
		Description:        "TOTP 验证/启用请求体；严格 JSON，未知字段 422。",
		DisallowAdditional: true,
		Fields: []contract.DTOField{
			{
				Name: "totp_code", Type: "string",
				Description: "6 位数字 TOTP 验证码（HMAC-SHA1/30s/±1 步）。",
				Constraint:  contract.Constraint{Required: true, Pattern: `^[0-9]{6}$`},
			},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:               "TOTPDisableRequest",
		GoType:             reflect.TypeOf(totpDisableRequest{}),
		Description:        "禁用 TOTP 请求体；需当前口令 + 有效 TOTP，严格 JSON，未知字段 422。",
		DisallowAdditional: true,
		Fields: []contract.DTOField{
			{
				Name: "current_password", Type: "string",
				Description: "当前口令（Argon2id 验证；失败统一 401）。",
				Constraint:  contract.Constraint{Required: true, MinLength: intPtr(1), MaxLength: intPtr(1024)},
			},
			{
				Name: "totp_code", Type: "string",
				Description: "6 位数字 TOTP 验证码。",
				Constraint:  contract.Constraint{Required: true, Pattern: `^[0-9]{6}$`},
			},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:               "AuthVerifyMFARequest",
		GoType:             reflect.TypeOf(authVerifyMFARequest{}),
		Description:        "POST /api/v1/auth/verify-mfa 请求体；challenge_token 可选（缺省读取 __Host-containix_preauth Cookie），严格 JSON，未知字段 422。",
		DisallowAdditional: true,
		Fields: []contract.DTOField{
			{
				Name: "challenge_token", Type: "string",
				Description: "mfa_login 预认证挑战令牌（cnxc_ + 32 字节 base64url，48 字符）；与 Cookie 同时存在时必须一致。",
				Constraint:  contract.Constraint{Required: false, MinLength: intPtr(48), MaxLength: intPtr(48), Pattern: `^cnxc_[A-Za-z0-9_-]{43}$`},
			},
			{
				Name: "totp_code", Type: "string",
				Description: "6 位数字 TOTP 验证码；错误不消耗挑战且原子递增 attempts，5 次后挑战失效。",
				Constraint:  contract.Constraint{Required: true, Pattern: `^[0-9]{6}$`},
			},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:        "TOTPSetupData",
		GoType:      reflect.TypeOf(totpSetupDataDTO{}),
		Description: "TOTP setup 成功 data：secret/otpauth_uri/qr_code 仅在本次响应返回一次，响应带 Cache-Control: no-store，绝不写日志/审计。",
		Fields: []contract.DTOField{
			{
				Name: "secret", Type: "string",
				Description: "20 字节随机 secret 的无填充 base32 展示（32 字符）。",
				Constraint:  contract.Constraint{Required: true, MinLength: intPtr(32), MaxLength: intPtr(32), Pattern: `^[A-Z2-7]{32}$`},
			},
			{
				Name: "otpauth_uri", Type: "string",
				Description: "otpauth://totp/Containix:<email>?secret=...&issuer=Containix&algorithm=SHA1&digits=6&period=30。",
				Constraint:  contract.Constraint{Required: true, Pattern: `^otpauth://totp/`},
			},
			{
				Name: "qr_code", Type: "string",
				Description: "二维码 PNG 的 data URI（data:image/png;base64,...）。",
				Constraint:  contract.Constraint{Required: true, Pattern: `^data:image/png;base64,`},
			},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:        "TOTPVerifyData",
		GoType:      reflect.TypeOf(totpVerifyDataDTO{}),
		Description: "TOTP verify 成功 data：验证码校验结果与当前启用状态（不消费验证码/不改库）。",
		Fields: []contract.DTOField{
			{Name: "valid", Type: "boolean", Constraint: contract.Constraint{Required: true}},
			{Name: "enabled", Type: "boolean", Constraint: contract.Constraint{Required: true}},
			{
				Name: "confirmed_at", Type: "string",
				Constraint: contract.Constraint{Required: true, Nullable: true, Format: "date-time", Pattern: contract.RFC3339MillisPattern},
			},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:        "TOTPStatusData",
		GoType:      reflect.TypeOf(totpStatusDataDTO{}),
		Description: "TOTP 启用/禁用成功 data：enabled 与 confirmed_at（未启用为 null）；会话与 CSRF Cookie 已轮换。",
		Fields: []contract.DTOField{
			{Name: "enabled", Type: "boolean", Constraint: contract.Constraint{Required: true}},
			{
				Name: "confirmed_at", Type: "string",
				Constraint: contract.Constraint{Required: true, Nullable: true, Format: "date-time", Pattern: contract.RFC3339MillisPattern},
			},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:        "AuthVerifyMFAData",
		GoType:      reflect.TypeOf(authVerifyMFADataDTO{}),
		Description: "verify-mfa 成功 data：返回新会话对应的用户安全公开对象；会话与 CSRF Cookie 已轮换，预认证 Cookie 已清除。",
		Fields: []contract.DTOField{
			{Name: "user", Ref: "AuthUser", Constraint: contract.Constraint{Required: true}},
		},
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method:      http.MethodPost,
		Path:        "/api/v1/totp/setup",
		Summary:     "生成待确认 TOTP secret 与二维码",
		Description: "已认证会话（CSRF）生成 20 字节随机 secret，经 #41 v1 信封加密存于 user_totp.secret_encrypted（上下文 containix:v1:user_totp.secret_encrypted:<user_id>）并返回 secret/otpauth_uri/qr_code 一次（Cache-Control: no-store）。security.otp_enabled=false 返回 403 FEATURE_DISABLED；已启用 TOTP 时重复 setup 返回 409 TOTP_ALREADY_ENABLED；未启用存在待确认 secret 时覆盖并清空 confirmed_at。",
		Tags:        []string{"totp"},
		Success:     contract.ResponseSpec{Content: contract.EnvelopeContent("TOTPSetupData")},
		Pagination:  contract.PaginationNone,
		Batch:       contract.BatchNone,
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method:      http.MethodPost,
		Path:        "/api/v1/totp/verify",
		Summary:     "校验 TOTP 验证码（注册确认）",
		Description: "已认证会话（CSRF，认证档限流）校验 6 位 TOTP 验证码并返回 valid/enabled/confirmed_at 状态；仅校验不消费验证码/不改库；格式非法 422，验证码错误 401，security.otp_enabled=false 返回 403 FEATURE_DISABLED。",
		Tags:        []string{"totp"},
		RequestBody: &contract.RequestBodySpec{
			Description: "TOTP 校验请求体（严格 JSON；未知字段 422；请求体上限 64 KiB）。",
			Required:    true,
			Content: map[string]contract.MediaTypeSpec{
				"application/json": {Schema: contract.Ref("TOTPCodeRequest")},
			},
		},
		Success:      contract.ResponseSpec{Content: contract.EnvelopeContent("TOTPVerifyData")},
		Pagination:   contract.PaginationNone,
		Batch:        contract.BatchNone,
		MaxBodyBytes: authMaxBodyBytes,
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method:      http.MethodPost,
		Path:        "/api/v1/totp/enable",
		Summary:     "启用 TOTP 并轮换会话",
		Description: "已认证会话（CSRF，认证档限流）提交有效 6 位 TOTP 验证码：置 enabled=1、confirmed_at=now、写入 last_used_at 拒绝重放；递增 session_generation、吊销全部旧会话（totp_changed）并签发全新会话与 CSRF Cookie；写审计 auth.totp.enabled。security.otp_enabled=false 403 FEATURE_DISABLED；已启用 409 TOTP_ALREADY_ENABLED；验证码错误/重放 401。",
		Tags:        []string{"totp"},
		RequestBody: &contract.RequestBodySpec{
			Description: "TOTP 启用请求体（严格 JSON；未知字段 422；请求体上限 64 KiB）。",
			Required:    true,
			Content: map[string]contract.MediaTypeSpec{
				"application/json": {Schema: contract.Ref("TOTPCodeRequest")},
			},
		},
		Success:      contract.ResponseSpec{Content: contract.EnvelopeContent("TOTPStatusData")},
		Pagination:   contract.PaginationNone,
		Batch:        contract.BatchNone,
		MaxBodyBytes: authMaxBodyBytes,
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method:      http.MethodPost,
		Path:        "/api/v1/totp/disable",
		Summary:     "禁用 TOTP 并轮换会话",
		Description: "已认证会话（CSRF，认证档限流）校验当前口令 + 有效 TOTP（重放保护）：删除 user_totp 行、递增 session_generation、吊销全部旧会话（totp_changed）并签发全新会话与 CSRF Cookie；写审计 auth.totp.disabled。security.otp_enabled=false 403 FEATURE_DISABLED；字段非法 422；口令或验证码错误 401。",
		Tags:        []string{"totp"},
		RequestBody: &contract.RequestBodySpec{
			Description: "TOTP 禁用请求体（严格 JSON；未知字段 422；请求体上限 64 KiB）。",
			Required:    true,
			Content: map[string]contract.MediaTypeSpec{
				"application/json": {Schema: contract.Ref("TOTPDisableRequest")},
			},
		},
		Success:      contract.ResponseSpec{Content: contract.EnvelopeContent("TOTPStatusData")},
		Pagination:   contract.PaginationNone,
		Batch:        contract.BatchNone,
		MaxBodyBytes: authMaxBodyBytes,
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method:      http.MethodPost,
		Path:        "/api/v1/auth/verify-mfa",
		Summary:     "完成登录 MFA 预认证",
		Description: "公开预认证表单（CSRF/Origin，认证档限流）：校验 mfa_login 预认证挑战（Cookie/字段，5 分钟、最多 5 次）与 TOTP；TOTP 错误不消耗挑战并原子递增 attempts（条件更新），5 次后失效；仅正确时条件消费挑战、更新 last_used_at，创建全新会话（single_session 先吊销旧会话）、轮换会话/CSRF Cookie 并清除预认证 Cookie；挑战不可跨会话复用，改密/重置前签发的挑战失效；security.otp_enabled=false 返回 403 FEATURE_DISABLED。",
		Tags:        []string{"auth"},
		RequestBody: &contract.RequestBodySpec{
			Description: "MFA 校验请求体（严格 JSON；未知字段 422；请求体上限 64 KiB）。",
			Required:    true,
			Content: map[string]contract.MediaTypeSpec{
				"application/json": {Schema: contract.Ref("AuthVerifyMFARequest")},
			},
		},
		Success:      contract.ResponseSpec{Content: contract.EnvelopeContent("AuthVerifyMFAData")},
		Pagination:   contract.PaginationNone,
		Batch:        contract.BatchNone,
		MaxBodyBytes: authMaxBodyBytes,
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method:      http.MethodDelete,
		Path:        "/api/v1/users/{id}/totp",
		Summary:     "管理员解绑用户 TOTP",
		Description: "需平台 user:update（会话 + CSRF）；不受 security.otp_enabled 限制，可清理已启用或待确认 TOTP 行并写强制审计 auth.totp.admin_reset；删除 user_totp、递增 session_generation、吊销全部会话（totp_admin_reset），不签发新会话；目标不存在/已删除 404，无 TOTP 行时幂等 204。",
		Tags:        []string{"totp"},
		Parameters: []contract.Parameter{
			{Name: "id", In: "path", Required: true, Schema: contract.Schema{"type": "string", "pattern": contract.UUIDv7Pattern}},
		},
		SuccessStatus: http.StatusNoContent,
		Success: contract.ResponseSpec{
			Description: "No Content",
		},
		Pagination: contract.PaginationNone,
		Batch:      contract.BatchNone,
	})

	// AUTH-03/AUTH-12：个人资料、自助改密与头像（#52）。
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:               "ProfileUpdateRequest",
		GoType:             reflect.TypeOf(profileUpdateRequest{}),
		Description:        "PATCH /api/v1/profile 部分更新请求体；仅接受 display_name/email（schema users 表无 phone 列），严格 JSON，未知字段 422。",
		DisallowAdditional: true,
		Fields: []contract.DTOField{
			{
				Name: "email", Type: "string",
				Description: "新邮箱（去首尾空白、转小写、ASCII 格式校验；唯一冲突 409 CONFLICT）。",
				Constraint:  contract.Constraint{Required: false, MinLength: intPtr(1), MaxLength: intPtr(254)},
			},
			{
				Name: "display_name", Type: "string",
				Description: "新显示名（去首尾空白，最多 100 个字符；空串清空；拒绝 NUL/C0/C1/DEL 控制字符）。",
				Constraint:  contract.Constraint{Required: false, MaxLength: intPtr(100)},
			},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:               "ProfilePasswordChangeRequest",
		GoType:             reflect.TypeOf(profilePasswordRequest{}),
		Description:        "POST /api/v1/profile/password 自助改密请求体；严格 JSON，未知字段 422。",
		DisallowAdditional: true,
		Fields: []contract.DTOField{
			{
				Name: "current_password", Type: "string",
				Description: "当前口令（不裁剪；UTF-8 超过 1024 字节返回 422；验证失败统一 401）。",
				Constraint:  contract.Constraint{Required: true, MinLength: intPtr(1), MaxLength: intPtr(1024)},
			},
			{
				Name: "new_password", Type: "string",
				Description: "新口令：12–128 个 Unicode 标量值且 UTF-8 不超过 1024 字节；不裁剪首尾空格。",
				Constraint:  contract.Constraint{Required: true, MinLength: intPtr(12), MaxLength: intPtr(128)},
			},
			{
				Name: "totp_code", Type: "string",
				Description: "TOTP 6 位数字验证码；仅 security.otp_enabled=true 且用户已启用 TOTP 时必需（缺失/非法 422，校验失败 401，校验器未注入 503 fail-closed）；可省略或空字符串。",
				Constraint:  contract.Constraint{Required: false, MaxLength: intPtr(6), Pattern: `^([0-9]{6})?$`},
			},
		},
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method:      http.MethodPatch,
		Path:        "/api/v1/profile",
		Summary:     "更新当前用户资料",
		Description: "已认证会话自助更新 display_name/email；email 归一化小写且唯一（冲突 409 CONFLICT）；缺省 last-write-wins，携带 If-Match 时校验单个强 ETag（不匹配/非法 412 PRECONDITION_FAILED）；成功返回更新后的 AuthUser 与强 ETag。当前资料读取复用 GET /api/v1/auth/me。",
		Tags:        []string{"profile"},
		Parameters: []contract.Parameter{
			{
				Name: "If-Match", In: "header",
				Description: "可选单个强 ETag；缺失为 last-write-wins，弱标签/多值/*/非法/不匹配返回 412 PRECONDITION_FAILED。",
				Schema:      contract.Schema{"type": "string"},
			},
		},
		RequestBody: &contract.RequestBodySpec{
			Description: "资料部分更新请求体（严格 JSON；未知字段 422；请求体上限 64 KiB）。",
			Required:    true,
			Content: map[string]contract.MediaTypeSpec{
				"application/json": {Schema: contract.Ref("ProfileUpdateRequest")},
			},
		},
		Success: contract.ResponseSpec{
			Description: "更新后的用户资料。",
			Headers: map[string]any{
				"ETag": map[string]any{"$ref": "#/components/headers/ETag"},
			},
			Content: contract.EnvelopeContent("AuthUser"),
		},
		Pagination:   contract.PaginationNone,
		Batch:        contract.BatchNone,
		MaxBodyBytes: authMaxBodyBytes,
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method:      http.MethodPost,
		Path:        "/api/v1/profile/password",
		Summary:     "自助修改口令",
		Description: "已认证会话校验当前口令（security.otp_enabled=true 且用户已启用 TOTP 时还需有效 TOTP，未注入 TOTP 校验器 503 fail-closed）；新口令遵循 12–128 标量/≤1024 字节策略与 Argon2id 存储；成功后递增 session_generation、吊销全部旧会话（password_changed）、不签发新会话，返回 204 并清除 Cookie 与 Clear-Site-Data；v0.1.0 不提供公开自助密码重置。",
		Tags:        []string{"profile"},
		RequestBody: &contract.RequestBodySpec{
			Description: "自助改密请求体（严格 JSON；未知字段 422；请求体上限 64 KiB）。",
			Required:    true,
			Content: map[string]contract.MediaTypeSpec{
				"application/json": {Schema: contract.Ref("ProfilePasswordChangeRequest")},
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
		Path:        "/api/v1/profile/avatar",
		Summary:     "上传并替换头像",
		Description: "已认证会话上传原始图片请求体；仅接受 PNG/JPEG（按魔数与完整解码判定、不信任 Content-Type；≤1 MiB、单边≤1024px、总像素≤1,048,576，拒绝 APNG/GIF/WebP/SVG/动画），重编码剥离元数据后写入 avatars/ 下 UUIDv7 对象键并替换 users.avatar_key、删除旧对象；成功返回更新后的 AuthUser 与强 ETag。尺寸/像素/格式非法 422，超过 1 MiB 413。",
		Tags:        []string{"profile"},
		RequestBody: &contract.RequestBodySpec{
			Description: "原始 PNG/JPEG 图片字节（服务端按魔数校验并重编码；请求体上限 1 MiB）。",
			Required:    true,
			Content: map[string]contract.MediaTypeSpec{
				"image/png":                {Schema: contract.Schema{"type": "string", "contentEncoding": "binary"}},
				"image/jpeg":               {Schema: contract.Schema{"type": "string", "contentEncoding": "binary"}},
				"application/octet-stream": {Schema: contract.Schema{"type": "string", "contentEncoding": "binary"}},
			},
		},
		Success: contract.ResponseSpec{
			Description: "更新后的用户资料。",
			Headers: map[string]any{
				"ETag": map[string]any{"$ref": "#/components/headers/ETag"},
			},
			Content: contract.EnvelopeContent("AuthUser"),
		},
		Pagination:   contract.PaginationNone,
		Batch:        contract.BatchNone,
		MaxBodyBytes: identity.MaxAvatarUploadBytes,
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method:      http.MethodDelete,
		Path:        "/api/v1/profile/avatar",
		Summary:     "删除当前用户头像",
		Description: "已认证会话删除当前头像并清空 users.avatar_key、删除存储对象；合法 If-Match 不匹配/非法返回 412 PRECONDITION_FAILED（优先于无头像 404）；成功返回 204 与新的强 ETag。",
		Tags:        []string{"profile"},
		Parameters: []contract.Parameter{
			{
				Name: "If-Match", In: "header",
				Description: "可选单个强 ETag；缺失为 last-write-wins，弱标签/多值/*/非法/不匹配返回 412 PRECONDITION_FAILED。",
				Schema:      contract.Schema{"type": "string"},
			},
		},
		SuccessStatus: http.StatusNoContent,
		Success: contract.ResponseSpec{
			Description: "No Content",
			Headers: map[string]any{
				"ETag": map[string]any{"$ref": "#/components/headers/ETag"},
			},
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

	registerAuditContracts()
	registerUserContracts()
}

const (
	uuidv7RegexSegment     = `[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}`
	avatarObjectKeyPattern = `^avatars/` + uuidv7RegexSegment + `\.(png|jpg)$`
	avatarURLPattern       = `^/files/avatars/` + uuidv7RegexSegment + `\.(png|jpg)$`
)

func intPtr(v int) *int { return &v }

func float64Ptr(v float64) *float64 { return &v }

func floatPtr(v float64) *float64 { return float64Ptr(v) }

func auditActionEnums() []string {
	metas := audit.AllActions()
	out := make([]string, 0, len(metas))
	for _, m := range metas {
		out = append(out, string(m.Action))
	}
	return out
}

func auditResourceTypeEnums() []string {
	types := audit.ResourceTypes()
	out := make([]string, 0, len(types)+1)
	out = append(out, "") // 无目标资源使用空字符串，禁止 NULL
	return append(out, types...)
}

func auditFilterParams(pagination bool) []contract.Parameter {
	params := []contract.Parameter{
		{Name: "action", In: "query", Description: "动作名（逗号分隔，OR 语义）。", Schema: contract.Schema{"type": "string"}},
		{Name: "resource_type", In: "query", Description: "目标资源类型（逗号分隔，OR 语义）。", Schema: contract.Schema{"type": "string"}},
		{Name: "resource_id", In: "query", Description: "目标资源 UUIDv7。", Schema: contract.Schema{"type": "string", "pattern": contract.UUIDv7Pattern}},
		{Name: "actor_type", In: "query", Description: "主体类别（逗号分隔，OR 语义）。", Schema: contract.Schema{"type": "string"}},
		{Name: "actor_id", In: "query", Description: "主体内部 ID（UUIDv7）。", Schema: contract.Schema{"type": "string", "pattern": contract.UUIDv7Pattern}},
		{Name: "outcome", In: "query", Description: "结果（逗号分隔，OR 语义）。", Schema: contract.Schema{"type": "string"}},
		{Name: "severity", In: "query", Description: "严重度（逗号分隔，OR 语义）。", Schema: contract.Schema{"type": "string"}},
		{Name: "request_id", In: "query", Description: "请求 ID（UUIDv7）。", Schema: contract.Schema{"type": "string", "pattern": contract.UUIDv7Pattern}},
		{Name: "team_id", In: "query", Description: "团队 ID（UUIDv7）。", Schema: contract.Schema{"type": "string", "pattern": contract.UUIDv7Pattern}},
		{Name: "env_id", In: "query", Description: "环境 ID（UUIDv7）。", Schema: contract.Schema{"type": "string", "pattern": contract.UUIDv7Pattern}},
		{Name: "occurred_from", In: "query", Description: "发生时间下界（UTC RFC 3339 毫秒，闭区间）。", Schema: contract.Schema{"type": "string", "format": "date-time", "pattern": contract.RFC3339MillisPattern}},
		{Name: "occurred_to", In: "query", Description: "发生时间上界（UTC RFC 3339 毫秒，闭区间）。", Schema: contract.Schema{"type": "string", "format": "date-time", "pattern": contract.RFC3339MillisPattern}},
		{Name: "sort", In: "query", Description: "逗号分隔排序字段（可加 - 前缀）；始终追加 id 升序 tiebreaker。", Schema: contract.Schema{"type": "string"}},
	}
	if pagination {
		params = append(params,
			contract.Parameter{Name: "limit", In: "query", Description: "每页条数，默认 50，1..200。", Schema: contract.Schema{"type": "integer", "minimum": 1, "maximum": core.MaxLimit}},
			contract.Parameter{Name: "cursor", In: "query", Description: "服务端 HMAC-SHA256 签名的不透明游标（1..512 字符）。", Schema: contract.Schema{"type": "string", "minLength": core.MinCursorLength, "maxLength": core.MaxCursorLength}},
		)
	}
	return params
}

func registerAuditContracts() {
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:   "AuditLog",
		GoType: reflect.TypeOf(audit.LogDTO{}),
		Fields: []contract.DTOField{
			{Name: "id", Type: "string", Constraint: contract.Constraint{Required: true, Pattern: contract.UUIDv7Pattern}},
			{Name: "chain_id", Type: "string", Constraint: contract.Constraint{Required: true, Pattern: contract.UUIDv7Pattern}},
			{Name: "chain_seq", Type: "integer", Constraint: contract.Constraint{Required: true, Minimum: floatPtr(1)}},
			{Name: "prev_hash", Type: "string", Constraint: contract.Constraint{Required: true, MinLength: intPtr(64), MaxLength: intPtr(64), Pattern: `^[0-9a-f]{64}$`}},
			{Name: "row_hash", Type: "string", Constraint: contract.Constraint{Required: true, MinLength: intPtr(64), MaxLength: intPtr(64), Pattern: `^[0-9a-f]{64}$`}},
			{Name: "occurred_at", Type: "string", Constraint: contract.Constraint{Required: true, Format: "date-time", Pattern: contract.RFC3339MillisPattern}},
			{Name: "created_at", Type: "string", Constraint: contract.Constraint{Required: true, Format: "date-time", Pattern: contract.RFC3339MillisPattern}},
			{Name: "action", Type: "string", Constraint: contract.Constraint{Required: true, Enum: auditActionEnums()}},
			{Name: "severity", Type: "string", Constraint: contract.Constraint{Required: true, Enum: []string{"debug", "info", "warning", "error", "critical"}}},
			{Name: "outcome", Type: "string", Constraint: contract.Constraint{Required: true, Enum: []string{"success", "failure", "denied", "error"}}},
			{Name: "actor_type", Type: "string", Constraint: contract.Constraint{Required: true, Enum: []string{"user", "api_key", "agent", "system", "anonymous"}}},
			{Name: "actor_id", Type: "string", Constraint: contract.Constraint{Required: true, Nullable: true, Pattern: contract.UUIDv7Pattern}},
			{Name: "team_id", Type: "string", Constraint: contract.Constraint{Required: true, Nullable: true, Pattern: contract.UUIDv7Pattern}},
			{Name: "env_id", Type: "string", Constraint: contract.Constraint{Required: true, Nullable: true, Pattern: contract.UUIDv7Pattern}},
			{Name: "resource_type", Type: "string", Constraint: contract.Constraint{Required: true, Enum: auditResourceTypeEnums()}},
			{Name: "resource_id", Type: "string", Constraint: contract.Constraint{Required: true}},
			{Name: "details", Type: "object", Constraint: contract.Constraint{Required: true}},
			{Name: "request_id", Type: "string", Constraint: contract.Constraint{Required: true}},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:   "AuditLogListData",
		GoType: reflect.TypeOf(audit.ListData{}),
		Fields: []contract.DTOField{
			{Name: "items", Type: "array", ItemsRef: "AuditLog", Constraint: contract.Constraint{Required: true}},
			{Name: "pagination", Ref: "CursorPagination", Constraint: contract.Constraint{Required: true}},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:   "AuditActionInfo",
		GoType: reflect.TypeOf(audit.ActionInfo{}),
		Fields: []contract.DTOField{
			{Name: "action", Type: "string", Constraint: contract.Constraint{Required: true}},
			{Name: "resource_type", Type: "string", Constraint: contract.Constraint{Required: true}},
			{Name: "description", Type: "string", Constraint: contract.Constraint{Required: true}},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:   "AuditActionsData",
		GoType: reflect.TypeOf(audit.ActionsData{}),
		Fields: []contract.DTOField{
			{Name: "items", Type: "array", ItemsRef: "AuditActionInfo", Constraint: contract.Constraint{Required: true}},
		},
	})
	contract.MustRegisterDTO(contract.DTODefinition{
		Name:   "AuditResourceTypesData",
		GoType: reflect.TypeOf(audit.ResourceTypesData{}),
		Fields: []contract.DTOField{
			{Name: "items", Type: "array", Constraint: contract.Constraint{Required: true, Items: &contract.Constraint{Type: "string"}}},
		},
	})

	contract.MustRegister(contract.OperationDescriptor{
		Method:      http.MethodGet,
		Path:        "/api/v1/audit",
		Summary:     "查询审计日志（游标分页）",
		Description: "按平台 audit:read 权限查询脱敏审计日志；游标由服务端 HMAC 签名并绑定主体、作用域、过滤、排序与 limit。",
		Tags:        []string{"audit"},
		Parameters:  auditFilterParams(true),
		Success:     contract.ResponseSpec{Content: contract.EnvelopeContent("AuditLogListData")},
		Pagination:  contract.PaginationCursor,
		Batch:       contract.BatchNone,
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method:      http.MethodGet,
		Path:        "/api/v1/audit/{id}",
		Summary:     "获取审计日志详情",
		Description: "按 UUIDv7 审计行 ID 返回单条脱敏记录；不存在或非法 ID 统一 404。",
		Tags:        []string{"audit"},
		Parameters: []contract.Parameter{
			{Name: "id", In: "path", Required: true, Schema: contract.Schema{"type": "string", "pattern": contract.UUIDv7Pattern}},
		},
		Success:    contract.ResponseSpec{Content: contract.EnvelopeContent("AuditLog")},
		Pagination: contract.PaginationNone,
		Batch:      contract.BatchNone,
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method:      http.MethodGet,
		Path:        "/api/v1/audit/actions",
		Summary:     "列出审计动作枚举",
		Description: "返回 #66 固化的全部审计事件名、默认资源类型与说明。",
		Tags:        []string{"audit"},
		Success:     contract.ResponseSpec{Content: contract.EnvelopeContent("AuditActionsData")},
		Pagination:  contract.PaginationNone,
		Batch:       contract.BatchNone,
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method:      http.MethodGet,
		Path:        "/api/v1/audit/resource-types",
		Summary:     "列出审计资源类型枚举",
		Description: "返回 #66 固化的目标资源类型闭集（不含无目标资源的空字符串）。",
		Tags:        []string{"audit"},
		Success:     contract.ResponseSpec{Content: contract.EnvelopeContent("AuditResourceTypesData")},
		Pagination:  contract.PaginationNone,
		Batch:       contract.BatchNone,
	})
	contract.MustRegister(contract.OperationDescriptor{
		Method:      http.MethodGet,
		Path:        "/api/v1/audit/export",
		Summary:     "同步导出审计日志（兼容入口）",
		Description: "按与列表相同的过滤条件同步导出 csv/json/ndjson 下载流；上限 10000 行（超出截断）/10 MiB（实时检测并返回 413 PAYLOAD_TOO_LARGE）；csv/ndjson 为文本流，json 为 AuditLog 数组；异步导出与签名清单属 AUD-02（M6），本入口不生成任务。",
		Tags:        []string{"audit"},
		Parameters: append(auditFilterParams(false), contract.Parameter{
			Name: "format", In: "query", Description: "导出格式（csv/json/ndjson，默认 csv）。",
			Schema: contract.Schema{"type": "string", "enum": []any{"csv", "json", "ndjson"}},
		}),
		Success: contract.ResponseSpec{Content: map[string]contract.MediaTypeSpec{
			"text/csv; charset=utf-8":             {Schema: contract.Schema{"type": "string"}},
			"application/json; charset=utf-8":     {Schema: contract.ArraySchema(contract.Ref("AuditLog"))},
			"application/x-ndjson; charset=utf-8": {Schema: contract.Schema{"type": "string"}},
		}},
		Pagination: contract.PaginationNone,
		Batch:      contract.BatchNone,
	})
}

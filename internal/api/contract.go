package api

import (
	"net/http"
	"reflect"

	"github.com/imleafz/containix/internal/accesssurface"
	"github.com/imleafz/containix/internal/contract"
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
}

func intPtr(v int) *int { return &v }

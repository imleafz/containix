// Package accesssurface 从路由注册表与当前授权上下文构建访问面结果。
// 过滤逻辑作为可复用 service 供 /api/v1/access-surface 与 Web 服务端渲染共用，
// 不维护第二份页面/路由清单。
package accesssurface

import (
	"context"
	"sort"
	"strings"

	"github.com/imleafz/containix/internal/authz"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
)

// Data 是访问面响应的 data 结构（API 契约 §8.5；字段始终出现，空集合用 []）。
type Data struct {
	Scope       string     `json:"scope"`
	TeamID      *string    `json:"team_id"`
	EnvID       *string    `json:"env_id"`
	Allowed     []string   `json:"allowed"`
	Permissions []string   `json:"permissions"`
	Menu        []MenuItem `json:"menu"`
}

// MenuItem 是可访问页面菜单项（仅来自注册表 surface=page 的 GET 路由）。
type MenuItem struct {
	ID         string `json:"id"`
	Method     string `json:"method"`
	Path       string `json:"path"`
	Module     string `json:"module"`
	Permission string `json:"permission"`
	Scope      string `json:"scope"`
}

// Service 读取同一注册表 + 模块门控 + 当前作用域授权上下文生成访问面。
type Service struct {
	Registry *httpx.Registry
	Modules  httpx.ModuleGate
}

// Resolve 校验所选作用域并过滤出当前作用域、当前主体可访问的路由、有效权限与页面菜单。
// 作用域不可访问返回 403 FORBIDDEN；无平台角色且未选择作用域返回 422 VALIDATION_ERROR
// （字段 team_id，code=required）。模块门控未注入/关闭/读取失败按关闭处理（不暴露条目）。
func (s Service) Resolve(ctx context.Context, principal httpx.Principal, sel httpx.ScopeSelection, decision httpx.AccessSurfaceDecision) (Data, *core.Error) {
	switch sel.Kind {
	case httpx.AccessScopePlatform:
		if !decision.HasPlatformRole {
			fieldErr := core.FieldError{
				Field:   "team_id",
				Code:    core.FieldRequired,
				Message: "platform scope requires a platform role or an explicit team_id/env_id selector",
			}
			return Data{}, core.ValidationError(fieldErr)
		}
	case httpx.AccessScopeTeam, httpx.AccessScopeEnvironment:
		if !decision.ScopeAllowed {
			return Data{}, core.New(core.CodeForbidden)
		}
	default:
		return Data{}, core.New(core.CodeForbidden)
	}

	permissions := normalizePermissions(decision.Permissions)
	allowed := make([]string, 0, 8)
	menu := make([]MenuItem, 0, 2)
	if s.Registry != nil {
		for _, route := range s.Registry.Snapshot() {
			switch route.Surface {
			case httpx.MetaSurfacePage, httpx.MetaSurfaceFragment, httpx.MetaSurfaceAPI,
				httpx.MetaSurfaceSSE, httpx.MetaSurfaceWS:
			default:
				continue // machine/internal/probe 不进入 UI 访问面
			}
			if route.Module != "" {
				if s.Modules == nil {
					continue // 未注入模块门控按关闭 fail-closed，不暴露条目
				}
				enabled, gateErr := s.Modules.Enabled(ctx, route.Module)
				if gateErr != nil || !enabled {
					continue
				}
			}
			if route.Permission != "" && !permissionAllowed(permissions, route.Permission) {
				continue
			}
			if sel.Kind == httpx.AccessScopeEnvironment && !environmentScopeAllows(decision, route) {
				continue
			}
			if !scopeAllows(sel.Kind, route.Scope) {
				continue
			}
			if !authAllowsPrincipal(principal.Method, route.Auth) {
				continue
			}
			allowed = append(allowed, route.ID)
			if route.Surface == httpx.MetaSurfacePage && route.Method == "GET" {
				menu = append(menu, MenuItem{
					ID:         route.ID,
					Method:     route.Method,
					Path:       route.Path,
					Module:     route.Module,
					Permission: route.Permission,
					Scope:      string(route.Scope),
				})
			}
		}
	}
	sort.Strings(allowed)
	sort.Slice(menu, func(i, j int) bool { return menu[i].ID < menu[j].ID })

	data := Data{
		Scope:       string(sel.Kind),
		Allowed:     allowed,
		Permissions: permissions,
		Menu:        menu,
	}
	if sel.TeamID != "" {
		teamID := sel.TeamID
		data.TeamID = &teamID
	}
	if sel.EnvID != "" {
		envID := sel.EnvID
		data.EnvID = &envID
	}
	return data, nil
}

func normalizePermissions(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, p := range in {
		p = strings.TrimSpace(p)
		if p == "" || seen[p] {
			continue
		}
		if p == "*" {
			// 防御性折叠：含通配符时有效权限集合规范为 ["*"]。
			return []string{"*"}
		}
		seen[p] = true
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// environmentScopeAllows 使用与后端 RequiredScopeLevel 相同的路由级最小环境范围
// 级别（httpx.EnvironmentScopeRequirement）过滤环境作用域访问面：权限集合中的
// environment:read 不能在只有 read 范围时暴露敏感环境管理页面（tags/security-policy/
// file-roots/grants/exceptions/access 等要求 manage）。若调用方未提供环境级别元数据
// （旧测试/自定义 Authorizer 仅返回 Permissions），保持原有仅按权限过滤的行为。
func environmentScopeAllows(decision httpx.AccessSurfaceDecision, route httpx.RouteMeta) bool {
	hasMetadata := decision.EnvironmentScopeLevel.Valid() || decision.PermissionLevels != nil
	if !hasMetadata {
		return true
	}
	required := httpx.EnvironmentScopeRequirement(route)
	if !required.Valid() {
		return false
	}
	if route.Permission == "" {
		return decision.EnvironmentScopeLevel.Valid() && decision.EnvironmentScopeLevel.Satisfies(required)
	}
	best := authz.ScopeLevel("")
	if level, ok := decision.PermissionLevels[route.Permission]; ok && level.Valid() {
		best = level
	}
	if level, ok := decision.PermissionLevels["*"]; ok && level.Valid() {
		if !best.Valid() || level.Rank() > best.Rank() {
			best = level
		}
	}
	return best.Valid() && best.Satisfies(required)
}

func permissionAllowed(permissions []string, required string) bool {
	for _, p := range permissions {
		if p == "*" || p == required {
			return true
		}
	}
	return false
}

func authAllowsPrincipal(method httpx.AuthMethod, routeAuth httpx.MetaAuth) bool {
	switch routeAuth {
	case httpx.MetaAuthPublic, httpx.MetaAuthNone:
		return true
	case httpx.MetaAuthSession:
		return method == httpx.AuthMethodSession
	case httpx.MetaAuthSessionOrAPIKey:
		return method == httpx.AuthMethodSession || method == httpx.AuthMethodAPIKey
	case httpx.MetaAuthAPIKey:
		return method == httpx.AuthMethodAPIKey
	default:
		return false
	}
}

func scopeAllows(selected httpx.AccessScopeKind, routeScope httpx.MetaScope) bool {
	switch selected {
	case httpx.AccessScopePlatform:
		return routeScope != httpx.MetaScopeTeam
	case httpx.AccessScopeTeam:
		return routeScope != httpx.MetaScopePlatform
	case httpx.AccessScopeEnvironment:
		switch routeScope {
		case httpx.MetaScopeEnvironment, httpx.MetaScopeObject, httpx.MetaScopeSelf, httpx.MetaScopeNone:
			return true
		default:
			return false
		}
	default:
		return false
	}
}

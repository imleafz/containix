package httpx

import (
	"fmt"
	"sort"
)

// RoutePermissionException 显式记录「已认证但无目录权限」的例外路由。
// 例外必须逐条给出理由，并在覆盖校验中与真实注册元数据逐字段比对，
// 防止新增路由静默跳过权限声明或例外清单过期。
type RoutePermissionException struct {
	ID      string
	Auth    MetaAuth
	Surface MetaSurface
	Scope   MetaScope
	Reason  string
}

// ValidateRouteCoverage 对一组已注册路由执行通用授权覆盖校验（issue #60）：
//   - 每条元数据通过 RouteMeta.Validate，且 id/operation_id/(method, 路径形状) 唯一；
//   - 全部访问面（page/fragment/api/sse/ws/machine/internal/probe）完整声明元数据；
//   - 公开/无认证路由不得声明权限，作用域仅允许 self/none；
//   - 非公开认证路由必须显式声明 permission，或属于 self/none 作用域，
//     或列入显式文档化的 RoutePermissionException（字段与理由必须精确匹配）；
//   - machine 路由仅允许 machine_token + 空权限 + scope=none；
//   - ws 路由使用 machine_token（如 Agent 隧道）时同样要求空权限 + scope=none；
//   - internal 路由仅允许 internal_token + 空权限 + scope=none；
//   - probe 固定元数据由 RouteMeta.Validate 校验；
//   - 例外清单中的每一条都必须对应一条实际注册路由（不允许过期/重复例外）。
func ValidateRouteCoverage(routes []RouteMeta, exceptions []RoutePermissionException) []string {
	var problems []string
	byID := make(map[string]RouteMeta, len(routes))
	byOp := make(map[string]string, len(routes))
	byShape := make(map[string]string, len(routes))

	for _, meta := range routes {
		if err := meta.Validate(); err != nil {
			problems = append(problems, fmt.Sprintf("route %q: %v", meta.ID, err))
			continue
		}
		if _, dup := byID[meta.ID]; dup {
			problems = append(problems, fmt.Sprintf("route %q: duplicate route id", meta.ID))
		}
		byID[meta.ID] = meta
		if meta.OperationID != "" {
			if other, dup := byOp[meta.OperationID]; dup {
				problems = append(problems, fmt.Sprintf("route %q: duplicate operation_id %q (also %s)", meta.ID, meta.OperationID, other))
			}
			byOp[meta.OperationID] = meta.ID
		}
		shape := meta.Method + " " + NormalizePathTemplate(meta.Path)
		if other, dup := byShape[shape]; dup {
			problems = append(problems, fmt.Sprintf("route %q: duplicate method+path template %q (also %s)", meta.ID, shape, other))
		}
		byShape[shape] = meta.ID
	}

	exceptionByID := make(map[string]RoutePermissionException, len(exceptions))
	for _, ex := range exceptions {
		if ex.ID == "" {
			problems = append(problems, "route permission exception: empty route id")
			continue
		}
		if _, dup := exceptionByID[ex.ID]; dup {
			problems = append(problems, fmt.Sprintf("route permission exception %q: duplicate entry", ex.ID))
			continue
		}
		if ex.Reason == "" {
			problems = append(problems, fmt.Sprintf("route permission exception %q: reason must be documented", ex.ID))
		}
		exceptionByID[ex.ID] = ex
	}

	usedExceptions := make(map[string]bool, len(exceptionByID))
	for _, meta := range routes {
		if meta.Validate() != nil {
			continue
		}
		id := meta.ID
		switch meta.Surface {
		case MetaSurfaceMachine:
			if meta.Auth != MetaAuthMachineToken {
				problems = append(problems, fmt.Sprintf("route %q: machine surface requires machine_token auth", id))
			}
			if meta.Permission != "" {
				problems = append(problems, fmt.Sprintf("route %q: machine surface must not declare catalog permission (machine tokens carry no user permissions)", id))
			}
			if meta.Scope != MetaScopeNone {
				problems = append(problems, fmt.Sprintf("route %q: machine surface requires scope=none", id))
			}
		case MetaSurfaceWS:
			if meta.Auth == MetaAuthMachineToken {
				if meta.Permission != "" {
					problems = append(problems, fmt.Sprintf("route %q: ws machine_token route must not declare catalog permission (machine tokens carry no user permissions)", id))
				}
				if meta.Scope != MetaScopeNone {
					problems = append(problems, fmt.Sprintf("route %q: ws machine_token route requires scope=none", id))
				}
			}
		case MetaSurfaceInternal:
			if meta.Auth != MetaAuthInternalToken {
				problems = append(problems, fmt.Sprintf("route %q: internal surface requires internal_token auth", id))
			}
			if meta.Permission != "" {
				problems = append(problems, fmt.Sprintf("route %q: internal surface must not declare catalog permission", id))
			}
			if meta.Scope != MetaScopeNone {
				problems = append(problems, fmt.Sprintf("route %q: internal surface requires scope=none", id))
			}
		case MetaSurfaceProbe:
			// 固定探针元数据由 RouteMeta.Validate/validateProbeMeta 精确校验。
			if meta.InOpenAPI() {
				problems = append(problems, fmt.Sprintf("route %q: probe route must not enter public OpenAPI", id))
			}
		}

		switch meta.Auth {
		case MetaAuthPublic, MetaAuthNone:
			if meta.Permission != "" {
				problems = append(problems, fmt.Sprintf("route %q: public/none auth route must not declare permission %q", id, meta.Permission))
			}
			if meta.Scope != MetaScopeSelf && meta.Scope != MetaScopeNone {
				problems = append(problems, fmt.Sprintf("route %q: public/none auth route must use scope self or none, got %q", id, meta.Scope))
			}
		default:
			if meta.Permission != "" {
				continue
			}
			if meta.Scope == MetaScopeSelf || meta.Scope == MetaScopeNone {
				continue
			}
			ex, ok := exceptionByID[id]
			if !ok {
				problems = append(problems, fmt.Sprintf("route %q: authenticated route without permission must declare a documented permission exception or use scope self/none (auth=%s scope=%s)", id, meta.Auth, meta.Scope))
				continue
			}
			usedExceptions[id] = true
			if ex.Auth != meta.Auth || ex.Surface != meta.Surface || ex.Scope != meta.Scope {
				problems = append(problems, fmt.Sprintf("route %q: permission exception metadata mismatch (exception auth=%s surface=%s scope=%s, route auth=%s surface=%s scope=%s)",
					id, ex.Auth, ex.Surface, ex.Scope, meta.Auth, meta.Surface, meta.Scope))
			}
		}
	}

	unused := make([]string, 0)
	for id := range exceptionByID {
		if _, exists := byID[id]; !exists || !usedExceptions[id] {
			unused = append(unused, id)
		}
	}
	sort.Strings(unused)
	for _, id := range unused {
		problems = append(problems, fmt.Sprintf("route permission exception %q: does not match an authenticated permission-less route", id))
	}
	return problems
}

package httpx

import (
	"strings"

	"github.com/imleafz/containix/internal/authz"
)

// ActionEnvironmentScopeRequirement 返回权限目录动作在环境作用域中的默认最小
// 范围级别（安全基线 §5.3）：
//   - list/read/logs 为 environment:read；
//   - environment 资源的写/管理/认领动作为 environment:manage；
//   - 其余变更/使用/触发/exec/share 类动作为 environment:use。
//
// 未知动作返回空值（fail-closed，不满足任何级别）。
func ActionEnvironmentScopeRequirement(action string) authz.ScopeLevel {
	info, ok := authz.LookupAction(action)
	if !ok {
		return ""
	}
	switch {
	case info.Resource == "environment":
		switch info.Name {
		case "list", "read":
			return authz.ScopeLevelRead
		default:
			return authz.ScopeLevelManage
		}
	case info.Name == "list" || info.Name == "read" || info.Name == "logs":
		return authz.ScopeLevelRead
	default:
		return authz.ScopeLevelUse
	}
}

// EnvironmentScopeRequirement 结合路由权限与路径判定环境/对象作用域所需的最小
// 范围级别；后端 Authorize 与 /api/v1/access-surface 路由过滤共用同一规则。
// 敏感环境管理页面（tags/security-policy/file-roots/grants/exceptions/access）
// 的读与写统一要求 environment:manage，且该检查优先于空权限默认 read。
func EnvironmentScopeRequirement(meta RouteMeta) authz.ScopeLevel {
	if isSensitiveEnvironmentPath(meta.Path) {
		return authz.ScopeLevelManage
	}
	if meta.Permission == "" {
		return authz.ScopeLevelRead
	}
	return ActionEnvironmentScopeRequirement(meta.Permission)
}

func isSensitiveEnvironmentPath(path string) bool {
	segments := splitRoutePath(path)
	for i, seg := range segments {
		if seg != "environments" && seg != "environment" {
			continue
		}
		if i+2 >= len(segments) {
			continue
		}
		// /environments/{envId}/{sub}
		if !isRouteParamSegment(segments[i+1]) {
			continue
		}
		switch segments[i+2] {
		case "tags", "security-policy", "file-roots", "grants", "exceptions", "access":
			return true
		}
	}
	return false
}

func splitRoutePath(path string) []string {
	trimmed := strings.Trim(path, "/")
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "/")
}

func isRouteParamSegment(seg string) bool {
	return strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") && len(seg) > 2
}

package authzengine

import (
	"net/http"
	"strings"

	"github.com/imleafz/containix/internal/authz"
	"github.com/imleafz/containix/internal/httpx"
)

// ActionScopeLevel 返回目录动作在环境作用域中的默认最小范围级别（安全基线 §5.3），
// 与 httpx.ActionEnvironmentScopeRequirement 共用同一规则（兼容导出入口）。
func ActionScopeLevel(action string) authz.ScopeLevel {
	return httpx.ActionEnvironmentScopeRequirement(action)
}

// RequiredScopeLevel 结合路由权限与路径判定环境/对象作用域所需的最小范围级别，
// 与 /api/v1/access-surface 路由过滤共用 httpx.EnvironmentScopeRequirement 同一规则：
// 敏感环境管理页面（tags/security-policy/file-roots/grants/exceptions/access）
// 的读与写统一要求 environment:manage（优先于空权限默认 read）。
func RequiredScopeLevel(meta httpx.RouteMeta) authz.ScopeLevel {
	return httpx.EnvironmentScopeRequirement(meta)
}

// actionRequiresObjectIdentity 报告对象级动作是否必须有可识别的对象身份（kind+id）
// 才能执行归属规则；node_file 等非 object_ownership 资源不在此列。读类动作
// （list/read/logs）不按归属隐藏，也不需要对象身份。
func actionRequiresObjectIdentity(action string) bool {
	if actionSkipsOwnership(action) {
		return false
	}
	info, ok := authz.LookupAction(action)
	if !ok {
		return true // 未知动作 fail-closed
	}
	switch info.Resource {
	case "container", "image", "volume", "network", "config", "secret", "service", "project":
		return true
	case "environment":
		return info.Name == "claim"
	default:
		return false
	}
}

// isBatchOrPruneObjectPath 标记批处理/清理路径：这些端点不携带单对象 ID，对象级
// 规则由 service 在事务前调用 AuthorizeObjects/逐项预检；路由层仅校验范围/动作。
func isBatchOrPruneObjectPath(path string) bool {
	segs := splitPath(path)
	if len(segs) == 0 {
		return false
	}
	switch segs[len(segs)-1] {
	case "batch", "prune":
		return true
	default:
		return false
	}
}

func splitPath(path string) []string {
	trimmed := strings.Trim(path, "/")
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "/")
}

func isParamSegment(seg string) bool {
	return strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") && len(seg) > 2
}

func paramNameOf(seg string) string {
	if !isParamSegment(seg) {
		return ""
	}
	return seg[1 : len(seg)-1]
}

func templateParamNames(path string) []string {
	var names []string
	for _, seg := range splitPath(path) {
		if name := paramNameOf(seg); name != "" {
			names = append(names, name)
		}
	}
	return names
}

// requestPathParams 读取路由已绑定的 PathValue，并在直接调用（未经过 Registry）时
// 按 RouteMeta.Path 与请求路径逐段回退解析。
func requestPathParams(meta httpx.RouteMeta, r *http.Request) map[string]string {
	params := make(map[string]string)
	if r == nil {
		return params
	}
	for _, name := range templateParamNames(meta.Path) {
		if value := r.PathValue(name); value != "" {
			params[name] = value
		}
	}
	if r.URL == nil || meta.Path == "" {
		return params
	}
	templateSegs := splitPath(meta.Path)
	actualSegs := splitPath(r.URL.Path)
	if len(templateSegs) != len(actualSegs) {
		return params
	}
	for i, seg := range templateSegs {
		name := paramNameOf(seg)
		if name == "" || actualSegs[i] == "" {
			continue
		}
		if _, ok := params[name]; !ok {
			params[name] = actualSegs[i]
		}
	}
	return params
}

func firstParam(params map[string]string, names ...string) string {
	for _, name := range names {
		if value := params[name]; value != "" {
			return value
		}
	}
	return ""
}

func extractEnvID(meta httpx.RouteMeta, r *http.Request) string {
	params := requestPathParams(meta, r)
	if value := firstParam(params, "envId", "env_id", "environmentId", "environment_id"); value != "" {
		return value
	}
	segs := splitPath(meta.Path)
	for i, seg := range segs {
		if seg != "environments" && seg != "environment" {
			continue
		}
		if i+1 < len(segs) {
			if name := paramNameOf(segs[i+1]); name != "" {
				if value := params[name]; value != "" {
					return value
				}
			}
		}
	}
	if r != nil && r.URL != nil {
		q := r.URL.Query()
		for _, key := range []string{"env_id", "envId", "environment_id"} {
			if value := q.Get(key); value != "" {
				return value
			}
		}
	}
	return ""
}

func extractTeamID(meta httpx.RouteMeta, r *http.Request) string {
	params := requestPathParams(meta, r)
	if value := firstParam(params, "teamId", "team_id"); value != "" {
		return value
	}
	segs := splitPath(meta.Path)
	for i, seg := range segs {
		if seg != "teams" && seg != "team" {
			continue
		}
		if i+1 < len(segs) {
			if name := paramNameOf(segs[i+1]); name != "" {
				if value := params[name]; value != "" {
					return value
				}
			}
		}
	}
	if r != nil && r.URL != nil {
		if value := r.URL.Query().Get("team_id"); value != "" {
			return value
		}
	}
	return ""
}

type objectIdentity struct {
	kind       string
	objectID   string
	identified bool
	valid      bool
}

func normalizeObjectKind(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "container", "containers":
		return "container", true
	case "image", "images":
		return "image", true
	case "volume", "volumes":
		return "volume", true
	case "network", "networks":
		return "network", true
	case "config", "configs":
		return "config", true
	case "secret", "secrets":
		return "secret", true
	case "service", "services":
		return "service", true
	case "stack", "stacks":
		return "stack", true
	default:
		return "", false
	}
}

// extractObjectIdentity 从路径模板参数识别 object_ownership 的对象类型与 ID。
// 支持显式 /objects/{kind}/{objectId}、Docker 资源路径与 /environments/{envId}/
// {resources}/{id} 等路径中的已知对象资源段；显式 kind 非法时返回 identified=true,
// valid=false（按对象不存在 fail-closed 404）。Kubernetes 路径含命名空间层级，
// 不映射到本地 object_ownership，交由后续专用端点/服务处理。
func extractObjectIdentity(meta httpx.RouteMeta, r *http.Request) objectIdentity {
	params := requestPathParams(meta, r)
	if objectID := firstParam(params, "objectId", "object_id"); objectID != "" {
		kindRaw := firstParam(params, "kind", "object_kind")
		if kindRaw == "" {
			// 字面量对象种类路由（如 /objects/container/{objectId}/shares）没有
			// {kind} 参数；从路由模板中的已知种类字面段回退识别，找不到仍 fail-closed 404。
			for _, seg := range splitPath(meta.Path) {
				if seg == "object" || seg == "objects" || isParamSegment(seg) {
					continue
				}
				if _, ok := normalizeObjectKind(seg); ok {
					kindRaw = seg
					break
				}
			}
		}
		kind, ok := normalizeObjectKind(kindRaw)
		if !ok {
			return objectIdentity{identified: true, valid: false}
		}
		return objectIdentity{kind: kind, objectID: objectID, identified: true, valid: true}
	}
	segs := splitPath(meta.Path)
	for _, seg := range segs {
		if seg == "kubernetes" {
			return objectIdentity{}
		}
	}
	for i, seg := range segs {
		kind, ok := normalizeObjectKind(seg)
		if !ok {
			continue
		}
		if i+1 >= len(segs) {
			continue
		}
		name := paramNameOf(segs[i+1])
		if name == "" {
			continue
		}
		if objectID := params[name]; objectID != "" {
			return objectIdentity{kind: kind, objectID: objectID, identified: true, valid: true}
		}
	}
	return objectIdentity{}
}

func actionSkipsOwnership(action string) bool {
	info, ok := authz.LookupAction(action)
	if !ok {
		return false
	}
	switch info.Name {
	case "list", "read", "logs":
		return true
	default:
		return false
	}
}

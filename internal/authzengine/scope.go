package authzengine

import (
	"net/http"
	"strings"

	"github.com/imleafz/containix/internal/authz"
	"github.com/imleafz/containix/internal/httpx"
)

// ActionScopeLevel 返回目录动作在环境作用域中的默认最小范围级别（安全基线 §5.3）：
//   - list/read/logs 为 environment:read；
//   - environment:update/create/delete/manage/claim 为 environment:manage；
//   - 其余变更/使用/触发/exec/share 类动作为 environment:use。
//
// 未知动作返回空值（fail-closed，不满足任何级别）。环境标签/安全策略/文件根/
// 授权边/例外等敏感页面即使权限为 environment:read 也要求 manage 级别，由
// RequiredScopeLevel(RouteMeta) 结合路径统一判定。
func ActionScopeLevel(action string) authz.ScopeLevel {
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

// RequiredScopeLevel 结合路由权限与路径判定环境/对象作用域所需的最小范围级别。
// 敏感环境管理页面（tags/security-policy/file-roots/grants/exceptions/access）
// 的读与写统一要求 environment:manage；permission 为空时默认 read。
func RequiredScopeLevel(meta httpx.RouteMeta) authz.ScopeLevel {
	if meta.Permission == "" {
		return authz.ScopeLevelRead
	}
	if isSensitiveEnvironmentPath(meta.Path) {
		return authz.ScopeLevelManage
	}
	return ActionScopeLevel(meta.Permission)
}

func isSensitiveEnvironmentPath(path string) bool {
	segments := splitPath(path)
	for i, seg := range segments {
		if seg != "environments" && seg != "environment" {
			continue
		}
		if i+2 >= len(segments) {
			continue
		}
		// /environments/{envId}/{sub}
		if !isParamSegment(segments[i+1]) {
			continue
		}
		switch segments[i+2] {
		case "tags", "security-policy", "file-roots", "grants", "exceptions", "access":
			return true
		}
	}
	return false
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

// extractObjectIdentity 从路径参数识别 object_ownership 的对象类型与 ID。
// 显式 /objects/{kind}/{objectId} 路径在 kind 非法时返回 identified=true, valid=false
// （按对象不存在 fail-closed 404）；Docker 资源路径仅在存在 docker 路径段时推断，
// 避免误把 Kubernetes 同名资源段当作本地对象归属。
func extractObjectIdentity(meta httpx.RouteMeta, r *http.Request) objectIdentity {
	params := requestPathParams(meta, r)
	if objectID := firstParam(params, "objectId", "object_id"); objectID != "" {
		kindRaw := firstParam(params, "kind", "object_kind")
		kind, ok := normalizeObjectKind(kindRaw)
		if !ok {
			return objectIdentity{identified: true, valid: false}
		}
		return objectIdentity{kind: kind, objectID: objectID, identified: true, valid: true}
	}
	segs := splitPath(meta.Path)
	hasDocker := false
	for _, seg := range segs {
		if seg == "docker" {
			hasDocker = true
			break
		}
	}
	if !hasDocker {
		return objectIdentity{}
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

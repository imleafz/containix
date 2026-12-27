package server

import (
	"fmt"
	"strings"

	"github.com/imleafz/containix/internal/api"
	"github.com/imleafz/containix/internal/httpx"
)

// documentedRoutePermissionExceptions 是安全基线/API 契约显式允许的
// 「已认证但无目录权限」路由例外清单（issue #60）。新增例外必须同步更新
// 中英文 API 契约 §8.1/§8.4、门禁文档与测试；未列入的已认证非 self/none 路由
// 缺 permission 会在启动时被 ValidateRouteCoverage fail-closed 拒绝。
var documentedRoutePermissionExceptions = []httpx.RoutePermissionException{
	{
		ID:      api.RouteIDAccessSurface,
		Auth:    httpx.MetaAuthSessionOrAPIKey,
		Surface: httpx.MetaSurfaceAPI,
		Scope:   httpx.MetaScopePlatform,
		Reason:  "仅需已认证；平台/团队/环境作用域由 accesssurface.Service 与 Authorizer.AccessSurface 按互斥查询参数和当前 AuthzContext 校验，路由级不绑定单一目录动作（API 契约 §8.4/§8.5）",
	},
}

// DocumentedRoutePermissionExceptions 返回文档化的路由权限例外清单副本
// （供覆盖测试与审查核对；新增例外必须同步更新中英文文档）。
func DocumentedRoutePermissionExceptions() []httpx.RoutePermissionException {
	out := make([]httpx.RoutePermissionException, len(documentedRoutePermissionExceptions))
	copy(out, documentedRoutePermissionExceptions)
	return out
}

func validateRegisteredRouteCoverage(reg *httpx.Registry, servesUsers bool) error {
	var exceptions []httpx.RoutePermissionException
	if servesUsers {
		exceptions = documentedRoutePermissionExceptions
	}
	problems := httpx.ValidateRouteCoverage(reg.Snapshot(), exceptions)
	if len(problems) > 0 {
		return fmt.Errorf("route coverage check failed: %s", strings.Join(problems, "; "))
	}
	return nil
}

package authz

import (
	"regexp"
	"sort"
	"strings"

	"github.com/imleafz/containix/internal/core"
)

// Wildcard 是全部动作通配表达式，仅内置 platform_admin 角色模板可持有。
const Wildcard = "*"

// Action 是权限目录中经校验的精确动作表达式 `resource:action`（不含通配符）。
type Action string

// ActionInfo 描述静态权限目录中的单个动作条目（安全基线 §5.4）。
type ActionInfo struct {
	Action        Action
	Resource      string
	Name          string
	PlatformOnly  bool // 平台专属动作（§5.4 标注；团队角色/团队 API Key 不可持有）
	TeamForbidden bool // 团队角色/团队 API Key 不可持有（平台专属动作及 config/secret 的 share）
}

// Expression 返回规范表达式 `resource:action`。
func (i ActionInfo) Expression() string { return string(i.Action) }

// String 返回规范表达式 `resource:action`。
func (i ActionInfo) String() string { return string(i.Action) }

// Resource 返回资源名（冒号前部分）。
func (a Action) Resource() string {
	resource, _, _ := strings.Cut(string(a), ":")
	return resource
}

// Name 返回动作名（冒号后部分）。
func (a Action) Name() string {
	_, name, _ := strings.Cut(string(a), ":")
	return name
}

var actionPattern = regexp.MustCompile(`^[a-z][a-z0-9_]*:[a-z][a-z0-9_]*$`)

// catalogGroup 按资源声明 §5.4 静态目录；动作集合必须与安全基线逐字一致。
type catalogGroup struct {
	resource      string
	actions       []string
	platformOnly  []string
	teamForbidden []string
}

var catalogGroups = []catalogGroup{
	{
		resource:     "user",
		actions:      []string{"list", "read", "create", "update", "delete"},
		platformOnly: []string{"list", "read", "create", "update", "delete"},
	},
	{
		resource:     "team",
		actions:      []string{"list", "read", "create", "update", "delete"},
		platformOnly: []string{"list", "create", "delete"},
	},
	{resource: "membership", actions: []string{"manage"}},
	{resource: "role", actions: []string{"list"}},
	{
		resource:     "settings",
		actions:      []string{"read", "update"},
		platformOnly: []string{"read", "update"},
	},
	{
		resource:     "audit",
		actions:      []string{"read", "manage"},
		platformOnly: []string{"read", "manage"},
	},
	{
		resource:     "identity",
		actions:      []string{"list", "read", "manage", "use"},
		platformOnly: []string{"list", "read", "manage", "use"},
	},
	{
		resource:     "notification",
		actions:      []string{"read", "manage"},
		platformOnly: []string{"read", "manage"},
	},
	{
		resource:     "environment",
		actions:      []string{"list", "read", "create", "update", "delete", "manage", "claim"},
		platformOnly: []string{"create", "delete", "manage", "claim"},
	},
	{
		resource:     "node",
		actions:      []string{"list", "read", "update", "manage"},
		platformOnly: []string{"update", "manage"},
	},
	{
		resource:     "node_file",
		actions:      []string{"list", "read", "update"},
		platformOnly: []string{"update"},
	},
	{
		resource: "container",
		actions:  []string{"list", "read", "use", "create", "update", "delete", "logs", "exec", "share"},
	},
	{
		resource: "image",
		actions:  []string{"list", "read", "create", "update", "delete", "scan", "cancel", "share"},
	},
	{
		resource: "volume",
		actions:  []string{"list", "read", "create", "delete", "use", "share"},
	},
	{
		resource: "network",
		actions:  []string{"list", "read", "create", "delete", "use", "share"},
	},
	{
		resource: "project",
		actions:  []string{"list", "read", "create", "update", "delete", "use", "logs"},
	},
	{
		resource: "service",
		actions:  []string{"list", "read", "create", "update", "delete", "logs"},
	},
	{
		resource:      "config",
		actions:       []string{"list", "read", "create", "update", "delete", "share"},
		teamForbidden: []string{"share"}, // share 仅平台通道角色可持有
	},
	{
		resource:      "secret",
		actions:       []string{"list", "create", "update", "delete", "share"},
		teamForbidden: []string{"share"}, // share 仅平台通道角色可持有；secret 无 read
	},
	{
		resource: "registry",
		actions:  []string{"list", "read", "create", "update", "delete"},
	},
}

var (
	catalogByAction map[Action]ActionInfo
	catalogActions  []ActionInfo
)

func init() {
	catalogByAction, catalogActions = buildCatalog()
}

func buildCatalog() (map[Action]ActionInfo, []ActionInfo) {
	byAction := make(map[Action]ActionInfo)
	for _, group := range catalogGroups {
		allowed := make(map[string]bool, len(group.actions))
		for _, name := range group.actions {
			allowed[name] = true
		}
		platformOnly := make(map[string]bool, len(group.platformOnly))
		for _, name := range group.platformOnly {
			if !allowed[name] {
				panic("authz: platform-only action not in resource actions: " + group.resource + ":" + name)
			}
			platformOnly[name] = true
		}
		teamForbidden := make(map[string]bool, len(group.teamForbidden)+len(group.platformOnly))
		for name := range platformOnly {
			teamForbidden[name] = true
		}
		for _, name := range group.teamForbidden {
			if !allowed[name] {
				panic("authz: team-forbidden action not in resource actions: " + group.resource + ":" + name)
			}
			teamForbidden[name] = true
		}
		for _, name := range group.actions {
			expr := Action(group.resource + ":" + name)
			if _, duplicate := byAction[expr]; duplicate {
				panic("authz: duplicate catalog action: " + string(expr))
			}
			byAction[expr] = ActionInfo{
				Action:        expr,
				Resource:      group.resource,
				Name:          name,
				PlatformOnly:  platformOnly[name],
				TeamForbidden: teamForbidden[name],
			}
		}
	}
	ordered := make([]ActionInfo, 0, len(byAction))
	for _, info := range byAction {
		ordered = append(ordered, info)
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Action < ordered[j].Action })
	return byAction, ordered
}

// IsWildcard 报告表达式是否为通配符 `*`（仅内置 platform_admin 可持有）。
func IsWildcard(expression string) bool { return expression == Wildcard }

// ParseAction 解析并校验精确的权限目录动作表达式（不含 `*`）。
// 畸形表达式返回 ErrInvalidExpression，通配符返回 ErrWildcardNotAllowed，
// 未列入静态目录的表达式返回 ErrUnknownPermission（均 fail-closed）。
func ParseAction(expression string) (Action, error) {
	if IsWildcard(expression) {
		return "", &ValidationError{
			Index:      0,
			Permission: expression,
			Code:       core.FieldNotAllowed,
			Err:        ErrWildcardNotAllowed,
		}
	}
	if !actionPattern.MatchString(expression) {
		return "", &ValidationError{
			Index:      0,
			Permission: expression,
			Code:       core.FieldInvalidFormat,
			Err:        ErrInvalidExpression,
		}
	}
	action := Action(expression)
	if _, ok := catalogByAction[action]; !ok {
		return "", &ValidationError{
			Index:      0,
			Permission: expression,
			Code:       core.FieldUnsupportedValue,
			Err:        ErrUnknownPermission,
		}
	}
	return action, nil
}

// IsCatalogAction 报告表达式是否为静态权限目录中的精确动作（不含 `*`）。
func IsCatalogAction(expression string) bool {
	_, ok := catalogByAction[Action(expression)]
	return ok
}

// LookupAction 返回静态目录条目；未知表达式或 `*` 返回 false（fail-closed）。
func LookupAction(expression string) (ActionInfo, bool) {
	info, ok := catalogByAction[Action(expression)]
	return info, ok
}

// AllActions 返回按表达式排序的完整目录条目副本。
func AllActions() []ActionInfo {
	return append([]ActionInfo(nil), catalogActions...)
}

// IsPlatformOnly 报告表达式是否为平台专属动作；未知表达式返回 false。
func IsPlatformOnly(expression string) bool {
	info, ok := catalogByAction[Action(expression)]
	return ok && info.PlatformOnly
}

// IsTeamForbidden 报告表达式是否禁止写入团队角色/团队 API Key；
// 未知表达式返回 false（写入路径必须先经 ParseAction 校验，未知一律拒绝）。
func IsTeamForbidden(expression string) bool {
	info, ok := catalogByAction[Action(expression)]
	return ok && info.TeamForbidden
}

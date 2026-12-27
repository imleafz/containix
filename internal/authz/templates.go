package authz

import (
	"fmt"
	"sort"

	"github.com/imleafz/containix/internal/core"
)

// Channel 是角色/权限通道（平台级角色 team_id IS NULL 或团队角色）。
type Channel string

const (
	// ChannelPlatform 是平台通道角色（roles.team_id IS NULL）。
	ChannelPlatform Channel = "platform"
	// ChannelTeam 是团队通道角色（roles.team_id NOT NULL）。
	ChannelTeam Channel = "team"
)

// TemplateKey 是内置角色模板键（roles.template_key / roles_builtin_key_uq）。
type TemplateKey string

const (
	// TemplatePlatformAdmin 是平台管理员模板：唯一可持有 `*` 且不可删除。
	TemplatePlatformAdmin TemplateKey = "platform_admin"
	// TemplatePlatformOperator 是平台运维模板。
	TemplatePlatformOperator TemplateKey = "platform_operator"
	// TemplatePlatformViewer 是平台只读模板。
	TemplatePlatformViewer TemplateKey = "platform_viewer"
	// TemplateTeamOwner 是团队所有者模板。
	TemplateTeamOwner TemplateKey = "team_owner"
	// TemplateTeamOperator 是团队运维模板。
	TemplateTeamOperator TemplateKey = "team_operator"
	// TemplateTeamViewer 是团队只读模板。
	TemplateTeamViewer TemplateKey = "team_viewer"
)

// RoleTemplate 描述一个内置角色模板及其精确动作集合。
type RoleTemplate struct {
	Key                    TemplateKey
	Channel                Channel
	Builtin                bool
	Wildcard               bool // 仅 platform_admin 为 true
	GlobalEnvironmentScope bool // 平台内置三角色自动拥有全部未删除环境的全局环境范围（§5.3）
	permissions            []string
}

// Permissions 返回按字典序排序的模板权限表达式副本（platform_admin 为 ["*"]）。
func (t RoleTemplate) Permissions() []string {
	return append([]string(nil), t.permissions...)
}

// Expand 返回模板展开后的权限表达式副本（与 ExpandTemplate 一致）。
func (t RoleTemplate) Expand() []string { return t.Permissions() }

type templateSpec struct {
	key         TemplateKey
	channel     Channel
	wildcard    bool
	globalScope bool
	permissions []string
}

func actions(resource string, names ...string) []string {
	out := make([]string, 0, len(names))
	for _, name := range names {
		out = append(out, resource+":"+name)
	}
	return out
}

func joinActions(parts ...[]string) []string {
	total := 0
	for _, part := range parts {
		total += len(part)
	}
	out := make([]string, 0, total)
	for _, part := range parts {
		out = append(out, part...)
	}
	return out
}

// builtinTemplateSpecs 必须与安全基线 §5.5 表格逐字一致（测试固化）。
var builtinTemplateSpecs = []templateSpec{
	{
		key:         TemplatePlatformAdmin,
		channel:     ChannelPlatform,
		wildcard:    true,
		globalScope: true,
		permissions: []string{Wildcard},
	},
	{
		key:         TemplatePlatformOperator,
		channel:     ChannelPlatform,
		globalScope: true,
		permissions: joinActions(
			actions("environment", "list", "read", "update"),
			actions("node", "list", "read", "update", "manage"),
			actions("node_file", "list", "read"),
			actions("team", "list", "read"),
			actions("role", "list"),
			actions("settings", "read"),
			actions("audit", "read"),
			actions("container", "list", "read", "use", "create", "update", "delete", "logs", "exec", "share"),
			actions("image", "list", "read", "create", "update", "delete", "scan", "cancel", "share"),
			actions("volume", "list", "read", "create", "delete", "use", "share"),
			actions("network", "list", "read", "create", "delete", "use", "share"),
			actions("project", "list", "read", "create", "update", "delete", "use", "logs"),
			actions("service", "list", "read", "create", "update", "delete", "logs"),
			actions("config", "list", "read", "create", "update", "delete"),
			actions("secret", "list", "create", "update", "delete"),
			actions("registry", "list", "read", "create", "update", "delete"),
		),
	},
	{
		key:         TemplatePlatformViewer,
		channel:     ChannelPlatform,
		globalScope: true,
		permissions: joinActions(
			actions("environment", "list", "read"),
			actions("node", "list", "read"),
			actions("node_file", "list", "read"),
			actions("team", "list", "read"),
			actions("role", "list"),
			actions("settings", "read"),
			actions("audit", "read"),
			actions("container", "list", "read", "logs"),
			actions("image", "list", "read"),
			actions("volume", "list", "read"),
			actions("network", "list", "read"),
			actions("project", "list", "read", "logs"),
			actions("service", "list", "read", "logs"),
			actions("config", "list", "read"),
			actions("secret", "list"),
			actions("registry", "list", "read"),
		),
	},
	{
		key:     TemplateTeamOwner,
		channel: ChannelTeam,
		permissions: joinActions(
			actions("team", "read", "update"),
			actions("membership", "manage"),
			actions("role", "list"),
			actions("environment", "list", "read", "update"),
			actions("node", "list", "read"),
			actions("node_file", "list", "read"),
			actions("container", "list", "read", "use", "create", "update", "delete", "logs", "exec", "share"),
			actions("image", "list", "read", "create", "update", "delete", "scan", "cancel", "share"),
			actions("volume", "list", "read", "create", "delete", "use", "share"),
			actions("network", "list", "read", "create", "delete", "use", "share"),
			actions("project", "list", "read", "create", "update", "delete", "use", "logs"),
			actions("service", "list", "read", "create", "update", "delete", "logs"),
			actions("config", "list", "read", "create", "update", "delete"),
			actions("secret", "list", "create", "update", "delete"),
			actions("registry", "list", "read", "create", "update", "delete"),
		),
	},
	{
		key:     TemplateTeamOperator,
		channel: ChannelTeam,
		permissions: joinActions(
			actions("role", "list"),
			actions("environment", "list", "read"),
			actions("node", "list", "read"),
			actions("node_file", "list", "read"),
			actions("container", "list", "read", "use", "create", "update", "delete", "logs", "exec"),
			actions("image", "list", "read", "create", "update", "delete", "scan", "cancel"),
			actions("volume", "list", "read", "create", "delete", "use"),
			actions("network", "list", "read", "create", "delete", "use"),
			actions("project", "list", "read", "create", "update", "delete", "use", "logs"),
			actions("service", "list", "read", "create", "update", "delete", "logs"),
			actions("config", "list", "read", "create", "update", "delete"),
			actions("secret", "list", "create", "update", "delete"),
			actions("registry", "list", "read", "create", "update", "delete"),
		),
	},
	{
		key:     TemplateTeamViewer,
		channel: ChannelTeam,
		permissions: joinActions(
			actions("role", "list"),
			actions("environment", "list", "read"),
			actions("node", "list", "read"),
			actions("node_file", "list", "read"),
			actions("container", "list", "read", "logs"),
			actions("image", "list", "read"),
			actions("volume", "list", "read"),
			actions("network", "list", "read"),
			actions("project", "list", "read", "logs"),
			actions("service", "list", "read", "logs"),
			actions("config", "list", "read"),
			actions("secret", "list"),
			actions("registry", "list", "read"),
		),
	},
}

var (
	templatesByKey map[TemplateKey]RoleTemplate
	templatesList  []RoleTemplate
)

func init() {
	templatesByKey, templatesList = buildTemplates()
}

func buildTemplates() (map[TemplateKey]RoleTemplate, []RoleTemplate) {
	byKey := make(map[TemplateKey]RoleTemplate, len(builtinTemplateSpecs))
	ordered := make([]RoleTemplate, 0, len(builtinTemplateSpecs))
	for _, spec := range builtinTemplateSpecs {
		if _, duplicate := byKey[spec.key]; duplicate {
			panic("authz: duplicate role template: " + string(spec.key))
		}
		seen := make(map[string]bool, len(spec.permissions))
		normalized := make([]string, 0, len(spec.permissions))
		for _, expr := range spec.permissions {
			if seen[expr] {
				panic("authz: duplicate action in template " + string(spec.key) + ": " + expr)
			}
			seen[expr] = true
			if IsWildcard(expr) {
				if spec.key != TemplatePlatformAdmin || spec.channel != ChannelPlatform || len(spec.permissions) != 1 {
					panic("authz: wildcard only allowed as sole permission of platform_admin")
				}
				normalized = append(normalized, Wildcard)
				continue
			}
			info, ok := catalogByAction[Action(expr)]
			if !ok {
				panic("authz: unknown action in template " + string(spec.key) + ": " + expr)
			}
			if spec.channel == ChannelTeam && info.TeamForbidden {
				panic("authz: team template contains forbidden action " + string(spec.key) + ": " + expr)
			}
			normalized = append(normalized, expr)
		}
		sort.Strings(normalized)
		template := RoleTemplate{
			Key:                    spec.key,
			Channel:                spec.channel,
			Builtin:                true,
			Wildcard:               spec.wildcard,
			GlobalEnvironmentScope: spec.globalScope,
			permissions:            normalized,
		}
		byKey[spec.key] = template
		ordered = append(ordered, template)
	}
	return byKey, ordered
}

// LookupTemplate 按模板键查找内置角色模板；未知模板返回 false（fail-closed）。
func LookupTemplate(key TemplateKey) (RoleTemplate, bool) {
	template, ok := templatesByKey[key]
	return template, ok
}

// IsBuiltinTemplate 报告模板键是否为六个内置角色模板之一。
func IsBuiltinTemplate(key TemplateKey) bool {
	_, ok := templatesByKey[key]
	return ok
}

// AllTemplates 返回六个内置模板的副本，顺序固定为
// platform_admin、platform_operator、platform_viewer、team_owner、team_operator、team_viewer。
func AllTemplates() []RoleTemplate {
	return append([]RoleTemplate(nil), templatesList...)
}

// ExpandTemplate 返回模板展开后的权限表达式（按字典序排序）；未知模板返回
// ErrUnknownTemplate。
func ExpandTemplate(key TemplateKey) ([]string, error) {
	template, ok := templatesByKey[key]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownTemplate, key)
	}
	return template.Permissions(), nil
}

// HasGlobalEnvironmentScope 报告模板是否为自动拥有全局环境范围的平台内置角色模板
// （platform_admin/platform_operator/platform_viewer）；未知模板返回 false。
func HasGlobalEnvironmentScope(key TemplateKey) bool {
	template, ok := templatesByKey[key]
	return ok && template.GlobalEnvironmentScope
}

// ValidateBuiltinTemplatePermissions 校验给定权限集合是否与内置模板展开结果精确一致。
// 模板未知返回 ErrUnknownTemplate；集合不一致（含重复、缺失、额外动作或把 `*`
// 写入非 platform_admin 模板）返回 ErrTemplateMismatch。
func ValidateBuiltinTemplatePermissions(key TemplateKey, permissions []string) error {
	template, ok := templatesByKey[key]
	if !ok {
		return fmt.Errorf("%w: %q", ErrUnknownTemplate, key)
	}
	expected := template.Permissions()
	got := append([]string(nil), permissions...)
	sort.Strings(got)
	if len(got) != len(expected) {
		return &ValidationError{
			Index: -1,
			Code:  core.FieldNotAllowed,
			Err:   ErrTemplateMismatch,
		}
	}
	for i := range expected {
		if got[i] != expected[i] {
			return &ValidationError{
				Index:      i,
				Permission: got[i],
				Code:       core.FieldNotAllowed,
				Err:        ErrTemplateMismatch,
			}
		}
	}
	return nil
}

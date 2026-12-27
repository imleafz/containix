package audit

import (
	"sort"
	"strings"

	"github.com/imleafz/containix/internal/httpx"
)

// Action 是审计事件动作名的闭集（安全基线、矩阵 AUD-01、部署基线 §4.6）。
// 新增事件必须同时更新本枚举、事件元数据表与中英文规格文档。
type Action string

const (
	// 认证与 API Key 生命周期/失败事件。
	ActionLoginSuccess       Action = "auth.login.success"
	ActionLoginFailed        Action = "auth.login.failed"
	ActionLogout             Action = "auth.logout"
	ActionLogoutAll          Action = "auth.logout_all"
	ActionMFChallengeCreated Action = "auth.mfa.challenge_created"
	ActionMFAVerified        Action = "auth.mfa.verified"
	ActionMFAFailed          Action = "auth.mfa.failed"
	ActionTOTPEnabled        Action = "auth.totp.enabled"
	ActionTOTPDisabled       Action = "auth.totp.disabled"
	ActionTOTPAdminReset     Action = "auth.totp.admin_reset"
	ActionSessionRevoked     Action = "auth.session.revoked"
	ActionAuthenticationFail Action = "auth.authentication.failed"
	ActionCSRFailed          Action = "auth.csrf.failed"
	ActionAPIKeyCreated      Action = "auth.api_key.created"
	ActionAPIKeyRevoked      Action = "auth.api_key.revoked"
	ActionAPIKeyBatchRevoked Action = "auth.api_key.batch_revoked"
	ActionAPIKeyFailed       Action = "auth.api_key.failed"

	// 授权、对象层与 break-glass 事件。
	ActionAuthorizationDenied Action = "authorization.denied"
	ActionObjectDenied        Action = "authorization.object_denied"
	ActionElevationGranted    Action = "authorization.elevation_granted"
	ActionElevationDenied     Action = "authorization.elevation_denied"
	ActionAccessGranted       Action = "authorization.access_granted"
	ActionAgentPolicyDenied   Action = "agent.policy_denied"

	// 系统设置与品牌资源。
	ActionSettingsUpdated       Action = "settings.updated"
	ActionSettingsLogoUpdated   Action = "settings.logo.updated"
	ActionSettingsLogoDeleted   Action = "settings.logo.deleted"
	ActionSettingsBackgroundPut Action = "settings.login_background.updated"
	ActionSettingsBackgroundDel Action = "settings.login_background.deleted"

	// 用户管理与凭据重置。
	ActionUserCreated         Action = "user.created"
	ActionUserUpdated         Action = "user.updated"
	ActionUserDeleted         Action = "user.deleted"
	ActionUserDisabled        Action = "user.disabled"
	ActionUserEnabled         Action = "user.enabled"
	ActionUserPasswordChanged Action = "user.password.changed"
	ActionUserPasswordReset   Action = "user.password.admin_reset"
	ActionUserRoleAssigned    Action = "user.role.assigned"
	ActionUserRoleRevoked     Action = "user.role.revoked"

	// 团队与成员治理。
	ActionTeamCreated           Action = "team.created"
	ActionTeamUpdated           Action = "team.updated"
	ActionTeamDeleted           Action = "team.deleted"
	ActionTeamMemberAdded       Action = "team.membership.added"
	ActionTeamMemberRemoved     Action = "team.membership.removed"
	ActionTeamMemberRoleChanged Action = "team.membership.role_changed"

	// 角色与权限。
	ActionRoleCreated Action = "role.created"
	ActionRoleUpdated Action = "role.updated"
	ActionRoleDeleted Action = "role.deleted"

	// 环境授权边、限时例外、环境标签与对象归属/共享。
	ActionEnvironmentGrantCreated      Action = "environment.grant.created"
	ActionEnvironmentGrantDeleted      Action = "environment.grant.deleted"
	ActionEnvironmentGrantBatchApplied Action = "environment.grant.batch_applied"
	ActionEnvironmentExceptionCreated  Action = "environment.grant_exception.created"
	ActionEnvironmentExceptionRevoked  Action = "environment.grant_exception.revoked"
	ActionEnvironmentTagsUpdated       Action = "environment.tags.updated"
	ActionObjectClaimed                Action = "object.claimed"
	ActionObjectOwnershipTransferred   Action = "object.ownership.transferred"
	ActionObjectShareCreated           Action = "object.share.created"
	ActionObjectShareRevoked           Action = "object.share.revoked"

	// 审计域自身（部分由 M6 入口触发，此处仅固化事件名，不实现 M6 能力）。
	ActionRetentionApplied Action = "audit.retention_applied"
	ActionForwarderUpdated Action = "audit.forwarder.updated"
	ActionExportCreated    Action = "audit.export.created"
)

// Severity 与 Outcome 与 schema CHECK 约束逐字一致。
const (
	SeverityDebug    = "debug"
	SeverityInfo     = "info"
	SeverityWarning  = "warning"
	SeverityError    = "error"
	SeverityCritical = "critical"

	OutcomeSuccess = "success"
	OutcomeFailure = "failure"
	OutcomeDenied  = "denied"
	OutcomeError   = "error"
)

// ActorType 与 schema CHECK 约束逐字一致。
const (
	ActorUser      = "user"
	ActorAPIKey    = "api_key"
	ActorAgent     = "agent"
	ActorSystem    = "system"
	ActorAnonymous = "anonymous"
)

// ResourceType 是审计目标资源类型闭集；无目标资源时使用空字符串 ""（禁止 NULL）。
type ResourceType string

const (
	ResourceNone                 ResourceType = ""
	ResourceAPIKey               ResourceType = "api_key"
	ResourceUser                 ResourceType = "user"
	ResourceSession              ResourceType = "session"
	ResourceTeam                 ResourceType = "team"
	ResourceMembership           ResourceType = "membership"
	ResourceRole                 ResourceType = "role"
	ResourceSettings             ResourceType = "settings"
	ResourceEnvironment          ResourceType = "environment"
	ResourceEnvironmentGrant     ResourceType = "environment_grant"
	ResourceEnvironmentException ResourceType = "environment_grant_exception"
	ResourceAuditLog             ResourceType = "audit_log"
	ResourceAuditExport          ResourceType = "audit_export"
	ResourceAuditForwarder       ResourceType = "audit_forwarder"
	ResourceAuditRetentionRule   ResourceType = "audit_retention_rule"
	ResourceNode                 ResourceType = "node"
	ResourceNodeFile             ResourceType = "node_file"
	ResourceContainer            ResourceType = "container"
	ResourceImage                ResourceType = "image"
	ResourceVolume               ResourceType = "volume"
	ResourceNetwork              ResourceType = "network"
	ResourceProject              ResourceType = "project"
	ResourceService              ResourceType = "service"
	ResourceConfig               ResourceType = "config"
	ResourceSecret               ResourceType = "secret"
	ResourceRegistry             ResourceType = "registry"
	ResourceIdentityProvider     ResourceType = "identity_provider"
	ResourceNotificationChannel  ResourceType = "notification_channel"
	ResourceAgentPolicy          ResourceType = "agent_policy"
	ResourceObjectOwnership      ResourceType = "object_ownership"
	ResourceObjectShare          ResourceType = "object_share"
)

// ActionMeta 描述一个动作的默认资源类型、严重度、结果与稳定说明。
type ActionMeta struct {
	Action       Action
	ResourceType ResourceType
	Severity     string
	Outcome      string
	Description  string
}

var actionCatalog = []ActionMeta{
	{ActionLoginSuccess, ResourceUser, SeverityInfo, OutcomeSuccess, "用户密码登录成功"},
	{ActionLoginFailed, ResourceNone, SeverityWarning, OutcomeFailure, "用户登录失败（不含口令与完整邮箱）"},
	{ActionLogout, ResourceSession, SeverityInfo, OutcomeSuccess, "用户登出并吊销当前会话"},
	{ActionLogoutAll, ResourceUser, SeverityInfo, OutcomeSuccess, "用户登出全部会话"},
	{ActionMFChallengeCreated, ResourceUser, SeverityInfo, OutcomeSuccess, "创建 MFA 预认证挑战"},
	{ActionMFAVerified, ResourceUser, SeverityInfo, OutcomeSuccess, "TOTP MFA 校验成功"},
	{ActionMFAFailed, ResourceNone, SeverityWarning, OutcomeFailure, "TOTP MFA 校验失败"},
	{ActionTOTPEnabled, ResourceUser, SeverityWarning, OutcomeSuccess, "启用用户 TOTP 并递增会话代际"},
	{ActionTOTPDisabled, ResourceUser, SeverityWarning, OutcomeSuccess, "禁用用户 TOTP 并递增会话代际"},
	{ActionTOTPAdminReset, ResourceUser, SeverityCritical, OutcomeSuccess, "平台管理员解绑用户 TOTP"},
	{ActionSessionRevoked, ResourceSession, SeverityWarning, OutcomeSuccess, "用户会话被吊销"},
	{ActionAuthenticationFail, ResourceNone, SeverityWarning, OutcomeFailure, "认证失败（仅格式合法且到达凭据校验）"},
	{ActionCSRFailed, ResourceNone, SeverityWarning, OutcomeDenied, "CSRF/Origin 校验失败"},
	{ActionAPIKeyCreated, ResourceAPIKey, SeverityWarning, OutcomeSuccess, "创建个人/团队 API Key"},
	{ActionAPIKeyRevoked, ResourceAPIKey, SeverityWarning, OutcomeSuccess, "吊销 API Key"},
	{ActionAPIKeyBatchRevoked, ResourceAPIKey, SeverityCritical, OutcomeSuccess, "团队删除批量吊销团队 API Key（逐条或批次，详情含 team_id）"},
	{ActionAPIKeyFailed, ResourceNone, SeverityWarning, OutcomeFailure, "格式合法 Bearer API Key 认证失败"},

	{ActionAuthorizationDenied, ResourceNone, SeverityWarning, OutcomeDenied, "权限/通道/范围拒绝"},
	{ActionObjectDenied, ResourceNone, SeverityInfo, OutcomeDenied, "对象层不存在或无权（响应统一 404）"},
	{ActionElevationGranted, ResourceNone, SeverityCritical, OutcomeSuccess, "break-glass elevation 使用留痕"},
	{ActionElevationDenied, ResourceNone, SeverityWarning, OutcomeDenied, "break-glass elevation 缺失或非法"},
	{ActionAccessGranted, ResourceNone, SeverityInfo, OutcomeSuccess, "平台只读通道/break-glass 集合或订阅允许留痕"},
	{ActionAgentPolicyDenied, ResourceNode, SeverityWarning, OutcomeDenied, "Agent 本地代理策略拒绝"},

	{ActionSettingsUpdated, ResourceSettings, SeverityWarning, OutcomeSuccess, "系统设置变更"},
	{ActionSettingsLogoUpdated, ResourceSettings, SeverityWarning, OutcomeSuccess, "品牌 Logo 更新"},
	{ActionSettingsLogoDeleted, ResourceSettings, SeverityWarning, OutcomeSuccess, "品牌 Logo 删除"},
	{ActionSettingsBackgroundPut, ResourceSettings, SeverityWarning, OutcomeSuccess, "登录背景更新"},
	{ActionSettingsBackgroundDel, ResourceSettings, SeverityWarning, OutcomeSuccess, "登录背景删除"},

	{ActionUserCreated, ResourceUser, SeverityWarning, OutcomeSuccess, "创建用户"},
	{ActionUserUpdated, ResourceUser, SeverityWarning, OutcomeSuccess, "更新用户"},
	{ActionUserDeleted, ResourceUser, SeverityCritical, OutcomeSuccess, "删除用户"},
	{ActionUserDisabled, ResourceUser, SeverityCritical, OutcomeSuccess, "停用用户并递增会话代际"},
	{ActionUserEnabled, ResourceUser, SeverityWarning, OutcomeSuccess, "启用用户"},
	{ActionUserPasswordChanged, ResourceUser, SeverityCritical, OutcomeSuccess, "自助改密并吊销全部会话"},
	{ActionUserPasswordReset, ResourceUser, SeverityCritical, OutcomeSuccess, "管理员重置口令并吊销全部会话"},
	{ActionUserRoleAssigned, ResourceUser, SeverityCritical, OutcomeSuccess, "分配用户角色"},
	{ActionUserRoleRevoked, ResourceUser, SeverityCritical, OutcomeSuccess, "撤销用户角色"},

	{ActionTeamCreated, ResourceTeam, SeverityWarning, OutcomeSuccess, "创建团队"},
	{ActionTeamUpdated, ResourceTeam, SeverityWarning, OutcomeSuccess, "更新团队"},
	{ActionTeamDeleted, ResourceTeam, SeverityCritical, OutcomeSuccess, "软删除团队并吊销团队 API Key"},
	{ActionTeamMemberAdded, ResourceMembership, SeverityWarning, OutcomeSuccess, "添加团队成员"},
	{ActionTeamMemberRemoved, ResourceMembership, SeverityWarning, OutcomeSuccess, "移除团队成员"},
	{ActionTeamMemberRoleChanged, ResourceMembership, SeverityWarning, OutcomeSuccess, "变更团队角色"},

	{ActionRoleCreated, ResourceRole, SeverityWarning, OutcomeSuccess, "创建角色"},
	{ActionRoleUpdated, ResourceRole, SeverityWarning, OutcomeSuccess, "更新角色权限"},
	{ActionRoleDeleted, ResourceRole, SeverityWarning, OutcomeSuccess, "删除角色"},

	{ActionEnvironmentGrantCreated, ResourceEnvironmentGrant, SeverityWarning, OutcomeSuccess, "创建环境授权边"},
	{ActionEnvironmentGrantDeleted, ResourceEnvironmentGrant, SeverityWarning, OutcomeSuccess, "删除环境授权边"},
	{ActionEnvironmentGrantBatchApplied, ResourceEnvironmentGrant, SeverityWarning, OutcomeSuccess, "按环境标签批量物化/撤销环境授权边"},
	{ActionEnvironmentExceptionCreated, ResourceEnvironmentException, SeverityWarning, OutcomeSuccess, "创建环境限时例外"},
	{ActionEnvironmentExceptionRevoked, ResourceEnvironmentException, SeverityWarning, OutcomeSuccess, "撤销环境限时例外"},
	{ActionEnvironmentTagsUpdated, ResourceEnvironment, SeverityWarning, OutcomeSuccess, "更新环境标签"},
	{ActionObjectClaimed, ResourceObjectOwnership, SeverityWarning, OutcomeSuccess, "认领对象归属"},
	{ActionObjectOwnershipTransferred, ResourceObjectOwnership, SeverityWarning, OutcomeSuccess, "转移对象归属"},
	{ActionObjectShareCreated, ResourceObjectShare, SeverityWarning, OutcomeSuccess, "创建对象引用共享"},
	{ActionObjectShareRevoked, ResourceObjectShare, SeverityWarning, OutcomeSuccess, "撤回对象引用共享"},

	{ActionRetentionApplied, ResourceAuditRetentionRule, SeverityCritical, OutcomeSuccess, "执行审计保留裁剪"},
	{ActionForwarderUpdated, ResourceAuditForwarder, SeverityCritical, OutcomeSuccess, "变更审计转发器配置"},
	{ActionExportCreated, ResourceAuditExport, SeverityWarning, OutcomeSuccess, "发起审计导出"},
}

var (
	actionMetaByAction = func() map[Action]ActionMeta {
		m := make(map[Action]ActionMeta, len(actionCatalog))
		for _, meta := range actionCatalog {
			m[meta.Action] = meta
		}
		return m
	}()
	validResourceTypes = func() map[ResourceType]bool {
		m := make(map[ResourceType]bool, len(resourceTypeCatalog))
		for _, rt := range resourceTypeCatalog {
			m[rt] = true
		}
		return m
	}()
)

var resourceTypeCatalog = []ResourceType{
	ResourceAPIKey, ResourceUser, ResourceSession, ResourceTeam, ResourceMembership,
	ResourceRole, ResourceSettings, ResourceEnvironment, ResourceEnvironmentGrant,
	ResourceEnvironmentException, ResourceAuditLog, ResourceAuditExport,
	ResourceAuditForwarder, ResourceAuditRetentionRule, ResourceNode, ResourceNodeFile,
	ResourceContainer, ResourceImage, ResourceVolume, ResourceNetwork, ResourceProject,
	ResourceService, ResourceConfig, ResourceSecret, ResourceRegistry,
	ResourceIdentityProvider, ResourceNotificationChannel, ResourceAgentPolicy,
	ResourceObjectOwnership, ResourceObjectShare,
}

// ActionInfo 是 GET /api/v1/audit/actions 的单项响应。
type ActionInfo struct {
	Action       string `json:"action"`
	ResourceType string `json:"resource_type"`
	Description  string `json:"description"`
}

// AllActions 返回按动作名升序排列的全部已固化事件与默认元数据。
func AllActions() []ActionMeta {
	out := make([]ActionMeta, len(actionCatalog))
	copy(out, actionCatalog)
	sort.Slice(out, func(i, j int) bool { return out[i].Action < out[j].Action })
	return out
}

// ActionInfos 返回 /audit/actions 的稳定响应列表（与 AllActions 同序）。
func ActionInfos() []ActionInfo {
	all := AllActions()
	out := make([]ActionInfo, 0, len(all))
	for _, meta := range all {
		out = append(out, ActionInfo{
			Action:       string(meta.Action),
			ResourceType: string(meta.ResourceType),
			Description:  meta.Description,
		})
	}
	return out
}

// ResourceTypes 返回按字典序升序排列的全部目标资源类型（不含无目标资源的空字符串）。
func ResourceTypes() []string {
	out := make([]string, len(resourceTypeCatalog))
	for i, rt := range resourceTypeCatalog {
		out[i] = string(rt)
	}
	sort.Strings(out)
	return out
}

// ValidAction 报告动作是否属于已固化闭集。
func ValidAction(action string) bool {
	_, ok := actionMetaByAction[Action(action)]
	return ok
}

// ValidResourceType 报告资源类型是否属于已固化闭集；空字符串表示无目标资源，合法。
func ValidResourceType(rt string) bool { return rt == "" || validResourceTypes[ResourceType(rt)] }

// Meta 返回动作的默认元数据。
func Meta(action Action) (ActionMeta, bool) {
	m, ok := actionMetaByAction[action]
	return m, ok
}

// EventForAuditToken 将 RouteMeta 的 audit token 映射到通用事件名。
// 业务 service 在事务内写入时应使用具体 Action 常量；本映射用于仅知分类的通用路径
// 与路由元数据到事件名的契约对齐（API 契约 §8.3/§10）。
func EventForAuditToken(token string) (Action, bool) {
	switch token {
	case httpx.AuditTokenSuccess:
		return ActionAccessGranted, true
	case httpx.AuditTokenDenial:
		return ActionAuthorizationDenied, true
	case httpx.AuditTokenAuth:
		return ActionAuthenticationFail, true
	default:
		return "", false
	}
}

// MapGateEvent 将 httpx.AuditEvent 映射为统一审计 Entry（#66 契约）。
// 已知固定原因分类与主体、请求 ID、客户端 IP、路由与操作 ID 落入脱敏后的 details；
// 绝不透传完整令牌、口令或 Authorization 头。
func MapGateEvent(ev httpx.AuditEvent, info httpx.ClientInfo) Entry {
	action, severity, outcome := mapGateAction(ev)
	meta, ok := Meta(action)
	if !ok {
		severity, outcome = SeverityWarning, OutcomeFailure
	}
	entry := Entry{
		Action:       string(action),
		Severity:     severity,
		Outcome:      outcome,
		ResourceType: string(meta.ResourceType),
		ResourceID:   "",
		RequestID:    ev.RequestID,
		Details:      make(map[string]any),
	}
	if ev.Outcome == "auth_failed" {
		// 认证失败（含混合凭据）按安全基线 §4.2 一律匿名，actor_id 为 NULL。
		entry.ActorType = ActorAnonymous
	} else {
		entry.setActor(ev.Principal)
	}
	addContext(&entry, ev, info)
	return entry
}

func mapGateAction(ev httpx.AuditEvent) (Action, string, string) {
	switch ev.Outcome {
	case "auth_failed":
		switch ev.Reason {
		case "invalid_api_key":
			return ActionAPIKeyFailed, SeverityWarning, OutcomeFailure
		case "mixed_credentials":
			// 仅格式合法 API Key 的混合凭据冲突按 API Key 失败认证审计；
			// 机器令牌/内部令牌等混合按通用认证失败审计（安全基线 §4/§11.1）。
			if ev.CredentialKind == "api_key" {
				return ActionAPIKeyFailed, SeverityWarning, OutcomeFailure
			}
			return ActionAuthenticationFail, SeverityWarning, OutcomeFailure
		case "invalid_session", "invalid_machine_token", "invalid_internal_token":
			return ActionAuthenticationFail, SeverityWarning, OutcomeFailure
		default:
			return ActionAuthenticationFail, SeverityWarning, OutcomeFailure
		}
	case "csrf_failed":
		return ActionCSRFailed, SeverityWarning, OutcomeDenied
	case "elevation_denied":
		return ActionElevationDenied, SeverityWarning, OutcomeDenied
	case "elevation_granted":
		return ActionElevationGranted, SeverityCritical, OutcomeSuccess
	case "denied":
		if ev.Reason == "object_denied" {
			return ActionObjectDenied, SeverityInfo, OutcomeDenied
		}
		return ActionAuthorizationDenied, SeverityWarning, OutcomeDenied
	case "allow":
		return ActionAccessGranted, SeverityInfo, OutcomeSuccess
	default:
		return ActionAuthenticationFail, SeverityWarning, OutcomeFailure
	}
}

func (e *Entry) setActor(p httpx.Principal) {
	if !p.Authenticated() {
		e.ActorType = ActorAnonymous
		return
	}
	switch p.Method {
	case httpx.AuthMethodSession:
		e.ActorType = ActorUser
	case httpx.AuthMethodAPIKey:
		e.ActorType = ActorAPIKey
	case httpx.AuthMethodMachineToken:
		e.ActorType = ActorAgent
	default:
		e.ActorType = ActorSystem
	}
	if e.ActorType == ActorUser || e.ActorType == ActorAPIKey || e.ActorType == ActorAgent {
		if p.ActorID != "" {
			id := p.ActorID
			e.ActorID = &id
		}
	}
}

func addContext(entry *Entry, ev httpx.AuditEvent, info httpx.ClientInfo) {
	if ev.RequestID != "" {
		entry.Details["request_id"] = ev.RequestID
	}
	if ev.RouteID != "" {
		entry.Details["route_id"] = ev.RouteID
	}
	if ev.OperationID != "" {
		entry.Details["operation_id"] = ev.OperationID
	}
	if ev.Reason != "" {
		entry.Details["reason"] = ev.Reason
	}
	if ev.CredentialKind != "" {
		entry.Details["credential_kind"] = ev.CredentialKind
	}
	if ev.TokenPrefix != "" {
		// 仅展示前 12 字符前缀（cnx_ + 8），由 SanitizeDetails 二次保障无完整令牌/哈希。
		prefix := ev.TokenPrefix
		if len(prefix) > 12 {
			prefix = prefix[:12]
		}
		entry.Details["token_prefix"] = prefix
	}
	if ev.Elevation.Reason != "" {
		entry.Details["elevation_reason"] = ev.Elevation.Reason
		entry.Details["elevation_seconds"] = ev.Elevation.Seconds
	}
	if ip := strings.TrimSpace(info.IPString()); ip != "" {
		entry.Details["client_ip"] = ip
	}
}

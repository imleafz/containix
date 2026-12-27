package identity

import (
	"context"

	"github.com/imleafz/containix/internal/audit"
)

// IdentityEventSink 将 identity.AuditSink 事件适配为 #66 audit.Writer 独立事务写入。
// 仅在业务事务提交/回滚之后由 identity service 调用（SQLite 单连接事务外同步边界），
// 写入失败由 Writer 记录不可采样 ERROR 与 failure 指标；未知/未映射的旧事件名忽略。
type IdentityEventSink struct {
	Writer *audit.Writer
}

var _ AuditSink = (*IdentityEventSink)(nil)

// Record 实现 identity.AuditSink。
func (s *IdentityEventSink) Record(ctx context.Context, ev AuditEvent) {
	if s == nil || s.Writer == nil {
		return
	}
	action, ok := mapIdentityAuditAction(ev.Action)
	if !ok || !audit.ValidAction(action) {
		return
	}
	entry := audit.Entry{
		Action:       action,
		Outcome:      ev.Outcome,
		ActorType:    ev.ActorType,
		ResourceType: ev.ResourceType,
		ResourceID:   ev.ResourceID,
		RequestID:    ev.RequestID,
	}
	if entry.Outcome == "" {
		if meta, exists := audit.Meta(audit.Action(action)); exists {
			entry.Outcome = meta.Outcome
		}
	}
	if ev.ActorID != "" {
		id := ev.ActorID
		entry.ActorID = &id
	}
	if ev.Details != nil {
		details := make(map[string]any, len(ev.Details))
		for k, v := range ev.Details {
			details[k] = v
		}
		entry.Details = details
		if teamID, ok := details["team_id"].(string); ok && teamID != "" {
			t := teamID
			entry.TeamID = &t
		}
	}
	_, _ = s.Writer.Record(ctx, entry)
}

// mapIdentityAuditAction 将 identity 域事件名映射到 #66 审计闭集；API Key 生命周期事件
// 使用闭集原名。旧认证/资料事件仅映射到有明确对应动作的事件，其余忽略。
func mapIdentityAuditAction(action string) (string, bool) {
	switch action {
	case string(audit.ActionAPIKeyCreated):
		return string(audit.ActionAPIKeyCreated), true
	case string(audit.ActionAPIKeyRevoked):
		return string(audit.ActionAPIKeyRevoked), true
	case string(audit.ActionAPIKeyBatchRevoked):
		return string(audit.ActionAPIKeyBatchRevoked), true
	case "auth.register":
		return string(audit.ActionUserCreated), true
	case "auth.login":
		return string(audit.ActionLoginSuccess), true
	case "auth.login.failed":
		return string(audit.ActionLoginFailed), true
	case "auth.login.mfa_required":
		return string(audit.ActionMFChallengeCreated), true
	case "auth.logout":
		return string(audit.ActionLogout), true
	case "auth.logout_all":
		return string(audit.ActionLogoutAll), true
	case "auth.session.revoked":
		return string(audit.ActionSessionRevoked), true
	case "auth.sessions.revoked":
		return string(audit.ActionSessionRevoked), true
	case "auth.password.changed":
		return string(audit.ActionUserPasswordChanged), true
	case "auth.password.reset":
		return string(audit.ActionUserPasswordReset), true
	case "auth.mfa.verified":
		return string(audit.ActionMFAVerified), true
	case "auth.mfa.failed":
		return string(audit.ActionMFAFailed), true
	case "auth.totp.enabled":
		return string(audit.ActionTOTPEnabled), true
	case "auth.totp.disabled":
		return string(audit.ActionTOTPDisabled), true
	case "auth.totp.admin_reset":
		return string(audit.ActionTOTPAdminReset), true
	case "profile.update", "profile.avatar.updated", "profile.avatar.deleted":
		return string(audit.ActionUserUpdated), true
	default:
		return "", false
	}
}

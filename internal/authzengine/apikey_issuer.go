package authzengine

import (
	"context"

	"github.com/imleafz/containix/internal/authz"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
)

// AuthorizeTeamAction 供 service 层以指定会话/密钥主体检查某团队的单一通道权限
// （平台通道或该团队通道完整满足；团队不存在/已删除返回 404，权限不足 403）。
func (e *Engine) AuthorizeTeamAction(ctx context.Context, principal httpx.Principal, teamID, action string) error {
	if e == nil {
		return core.New(core.CodeForbidden)
	}
	ac, err := e.BuildContext(ctx, principal)
	if err != nil {
		return core.New(core.CodeForbidden, core.WithCause(err))
	}
	if !ac.valid {
		return core.New(core.CodeForbidden)
	}
	return ac.AuthorizeTeam(ctx, teamID, action)
}

// EffectiveTeamPermissions 返回主体在指定未删除团队的团队通道当前有效权限
// （仅团队角色动作，不含平台通道；非团队成员返回 403）。用于团队 API Key
// 签发上限校验：密钥权限不得超过签发人该团队当前有效权限。
func (e *Engine) EffectiveTeamPermissions(ctx context.Context, principal httpx.Principal, teamID string) ([]string, error) {
	if e == nil || teamID == "" {
		return nil, core.New(core.CodeForbidden)
	}
	ac, err := e.BuildContext(ctx, principal)
	if err != nil {
		return nil, core.New(core.CodeForbidden, core.WithCause(err))
	}
	if !ac.valid {
		return nil, core.New(core.CodeForbidden)
	}
	active, err := ac.teamActive(ctx, teamID)
	if err != nil {
		return nil, core.New(core.CodeForbidden, core.WithCause(err))
	}
	if !active {
		return nil, core.New(core.CodeNotFound)
	}
	perms, ok := ac.TeamPermissions(teamID)
	if !ok {
		return nil, core.New(core.CodeForbidden)
	}
	return perms, nil
}

// ManageableTeamIDs 返回主体满足指定团队动作（如 membership:manage）的未删除团队 ID，
// 按团队 ID 升序。平台通道具备该动作时返回全部未删除团队；团队成员通道具备时返回
// 对应团队（不跨团队并集授权，仅用于列表可见性筛选）。
func (e *Engine) ManageableTeamIDs(ctx context.Context, principal httpx.Principal, action string) ([]string, error) {
	if e == nil || !authz.IsCatalogAction(action) {
		return nil, core.New(core.CodeForbidden)
	}
	ac, err := e.BuildContext(ctx, principal)
	if err != nil {
		return nil, core.New(core.CodeForbidden, core.WithCause(err))
	}
	if !ac.valid {
		return nil, core.New(core.CodeForbidden)
	}
	rows, err := e.db.Query(ctx, `SELECT id FROM teams WHERE deleted_at IS NULL ORDER BY id`)
	if err != nil {
		return nil, core.New(core.CodeForbidden, core.WithCause(err))
	}
	defer func() { _ = rows.Close() }()
	platformAllowed := ac.platformAllowsAction(action)
	out := make([]string, 0, 8)
	for rows.Next() {
		var teamID string
		if err := rows.Scan(&teamID); err != nil {
			return nil, core.New(core.CodeForbidden, core.WithCause(err))
		}
		if platformAllowed || ac.teamAllowsAction(teamID, action) {
			out = append(out, teamID)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, core.New(core.CodeForbidden, core.WithCause(err))
	}
	return out, nil
}

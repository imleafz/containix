package authzengine

import (
	"context"

	"github.com/imleafz/containix/internal/authz"
	"github.com/imleafz/containix/internal/core"
)

type channelCandidate struct {
	platform bool
	teamID   string
	manager  bool
}

// envCandidates 返回对指定环境同时满足动作（可为空=仅检查范围）与最小范围级别
// 的单一通道集合。每个候选通道自身完整满足要求，绝不做跨通道/跨团队并集。
func (c *AuthzContext) envCandidates(action, envID string, required authz.ScopeLevel) []channelCandidate {
	if c == nil || !c.valid || envID == "" || !required.Valid() {
		return nil
	}
	var out []channelCandidate
	if level, ok := c.platformEnvLevel(envID); ok && level.Satisfies(required) {
		if action == "" || c.platformAllowsAction(action) {
			out = append(out, channelCandidate{platform: true, manager: true})
		}
	}
	for teamID, channel := range c.teams {
		if channel == nil || !channel.usable() {
			continue
		}
		if action != "" && !c.teamAllowsAction(teamID, action) {
			continue
		}
		level, ok := c.teamEnvLevel(teamID, envID)
		if !ok || !level.Satisfies(required) {
			continue
		}
		out = append(out, channelCandidate{
			teamID:  teamID,
			manager: level.Rank() >= authz.ScopeLevelManage.Rank(),
		})
	}
	return out
}

func hasPlatformCandidate(candidates []channelCandidate) bool {
	for _, candidate := range candidates {
		if candidate.platform {
			return true
		}
	}
	return false
}

type authOutcome struct {
	err         *core.Error
	viaPlatform bool
}

func denyForbidden(cause error) authOutcome {
	if cause != nil {
		return authOutcome{err: core.New(core.CodeForbidden, core.WithCause(cause))}
	}
	return authOutcome{err: core.New(core.CodeForbidden)}
}

func denyNotFound() authOutcome {
	return authOutcome{err: core.New(core.CodeNotFound)}
}

func allowOutcome(viaPlatform bool) authOutcome {
	return authOutcome{viaPlatform: viaPlatform}
}

func (o authOutcome) ok() bool { return o.err == nil }

// AuthorizeEnvironment 按服务层调用方给定的最小范围级别与环境动作执行检查；
// 查环境存在性/软删除（缺失或删除返回 404）、范围/通道/动作不足返回 403。
func (c *AuthzContext) AuthorizeEnvironment(ctx context.Context, envID, action string, level authz.ScopeLevel) error {
	out := c.authorizeEnvironment(ctx, envID, action, level)
	if out.err != nil {
		return out.err
	}
	return nil
}

func (c *AuthzContext) authorizeEnvironment(ctx context.Context, envID, action string, level authz.ScopeLevel) authOutcome {
	if c == nil || !c.valid {
		return denyForbidden(nil)
	}
	if envID == "" || !level.Valid() {
		return denyForbidden(nil)
	}
	if action != "" && !authz.IsCatalogAction(action) {
		return denyForbidden(nil)
	}
	active, err := c.environmentActive(ctx, envID)
	if err != nil {
		return denyForbidden(err)
	}
	if !active {
		return denyNotFound()
	}
	candidates := c.envCandidates(action, envID, level)
	if len(candidates) == 0 {
		return denyForbidden(nil)
	}
	return allowOutcome(hasPlatformCandidate(candidates))
}

// AuthorizeObject 对单个对象执行对象层授权：先要求动作+环境范围，再按对象归属/
// 共享/管理者规则判定；对象权限不足或对象不可见统一返回 404，范围/动作不足返回 403。
func (c *AuthzContext) AuthorizeObject(ctx context.Context, envID, kindRaw, objectID, action string) error {
	if c == nil || !c.valid {
		return core.New(core.CodeForbidden)
	}
	if envID == "" || action == "" || !authz.IsCatalogAction(action) {
		return core.New(core.CodeForbidden)
	}
	level := ActionScopeLevel(action)
	if !level.Valid() {
		return core.New(core.CodeForbidden)
	}
	active, err := c.environmentActive(ctx, envID)
	if err != nil {
		return core.New(core.CodeForbidden, core.WithCause(err))
	}
	if !active {
		return core.New(core.CodeNotFound)
	}
	kind, ok := normalizeObjectKind(kindRaw)
	if !ok || objectID == "" {
		return core.New(core.CodeNotFound)
	}
	out := c.authorizeObjectAction(ctx, envID, kind, objectID, action, level)
	if out.err != nil {
		return out.err
	}
	return nil
}

func (c *AuthzContext) authorizeObjectAction(ctx context.Context, envID, kind, objectID, action string, level authz.ScopeLevel) authOutcome {
	candidates := c.envCandidates(action, envID, level)
	if len(candidates) == 0 {
		return denyForbidden(nil)
	}
	if actionSkipsOwnership(action) {
		return allowOutcome(hasPlatformCandidate(candidates))
	}
	fact, found, err := c.ownership(ctx, objectKey{envID: envID, kind: kind, objectID: objectID})
	if err != nil {
		return denyForbidden(err)
	}
	if !found {
		// 无归属行对象可由通过环境范围与角色动作的用户使用；但共享管理需要归属行
		// （object_shares 复合外键指向 object_ownership），缺失按对象不存在 404。
		info, _ := authz.LookupAction(action)
		if info.Name == "share" {
			return denyNotFound()
		}
		return allowOutcome(hasPlatformCandidate(candidates))
	}
	for _, candidate := range candidates {
		if candidate.platform {
			// 平台通道管理者可管理全部对象。
			return allowOutcome(true)
		}
		if candidate.manager {
			// 环境范围 manage 级别可管理该环境内全部对象。
			return allowOutcome(false)
		}
		switch fact.ownerType {
		case "user":
			if fact.ownerID == c.user.ID {
				return allowOutcome(false)
			}
		case "team":
			if fact.ownerID == candidate.teamID {
				return allowOutcome(false)
			}
		}
	}
	// 对象归属其他用户/团队且当前通道非管理者；object_shares 仅 reference，
	// 不授予对象操作权限。返回与不存在一致的 404。
	return denyNotFound()
}

// AuthorizeObjects 对批量对象执行统一预检：任一对象缺少对象权限或不存在时整批
// 返回 404；范围/动作不足返回 403。方法本身不执行任何副作用，调用方必须在全部
// 通过后再进入事务执行，确保不做部分执行。
func (c *AuthzContext) AuthorizeObjects(ctx context.Context, envID, kindRaw string, objectIDs []string, action string) error {
	if c == nil || !c.valid {
		return core.New(core.CodeForbidden)
	}
	if envID == "" || action == "" || !authz.IsCatalogAction(action) {
		return core.New(core.CodeForbidden)
	}
	level := ActionScopeLevel(action)
	if !level.Valid() {
		return core.New(core.CodeForbidden)
	}
	active, err := c.environmentActive(ctx, envID)
	if err != nil {
		return core.New(core.CodeForbidden, core.WithCause(err))
	}
	if !active {
		return core.New(core.CodeNotFound)
	}
	kind, ok := normalizeObjectKind(kindRaw)
	if !ok {
		return core.New(core.CodeNotFound)
	}
	candidates := c.envCandidates(action, envID, level)
	if len(candidates) == 0 {
		return core.New(core.CodeForbidden)
	}
	for _, objectID := range objectIDs {
		if objectID == "" {
			return core.New(core.CodeNotFound)
		}
		if actionSkipsOwnership(action) {
			continue
		}
		fact, found, err := c.ownership(ctx, objectKey{envID: envID, kind: kind, objectID: objectID})
		if err != nil {
			return core.New(core.CodeForbidden, core.WithCause(err))
		}
		if !found {
			info, _ := authz.LookupAction(action)
			if info.Name == "share" {
				return core.New(core.CodeNotFound)
			}
			continue
		}
		allowed := false
		for _, candidate := range candidates {
			if candidate.platform || candidate.manager {
				allowed = true
				break
			}
			if fact.ownerType == "user" && fact.ownerID == c.user.ID {
				allowed = true
				break
			}
			if fact.ownerType == "team" && fact.ownerID == candidate.teamID {
				allowed = true
				break
			}
		}
		if !allowed {
			return core.New(core.CodeNotFound)
		}
	}
	return nil
}

// CanReferenceObject 判断主体是否可引用指定对象（object_shares 仅授予 reference）：
// 拥有者（用户/所属团队成员）、环境管理者、归属当前用户/团队的对象，或被授予
// reference 的用户/所属团队成员可引用；该判断不授予详情/exec/更新/删除权限。
func (c *AuthzContext) CanReferenceObject(ctx context.Context, envID, kindRaw, objectID string) (bool, error) {
	if c == nil || !c.valid || envID == "" || objectID == "" {
		return false, nil
	}
	kind, ok := normalizeObjectKind(kindRaw)
	if !ok {
		return false, nil
	}
	active, err := c.environmentActive(ctx, envID)
	if err != nil || !active {
		return false, err
	}
	// 引用权仍在环境边界内：至少具备环境 read 范围（平台全局或所属团队 grant/例外）。
	if len(c.envCandidates("", envID, authz.ScopeLevelRead)) == 0 {
		return false, nil
	}
	fact, found, err := c.ownership(ctx, objectKey{envID: envID, kind: kind, objectID: objectID})
	if err != nil {
		return false, err
	}
	if !found {
		return true, nil
	}
	if fact.ownerType == "user" && fact.ownerID == c.user.ID {
		return true, nil
	}
	if fact.ownerType == "team" && c.IsTeamMember(fact.ownerID) {
		if c.key == nil || c.key.scope != authz.APIKeyScopeTeam || c.key.teamID == fact.ownerID {
			return true, nil
		}
	}
	if len(c.envCandidates("", envID, authz.ScopeLevelManage)) > 0 {
		return true, nil
	}
	shares, err := c.objectShares(ctx, objectKey{envID: envID, kind: kind, objectID: objectID})
	if err != nil {
		return false, err
	}
	for _, share := range shares {
		if share.permission != "reference" {
			continue
		}
		switch share.granteeType {
		case "user":
			if share.granteeID == c.user.ID {
				return true, nil
			}
		case "team":
			if c.key != nil && c.key.scope == authz.APIKeyScopeTeam && c.key.teamID != share.granteeID {
				continue
			}
			if c.IsTeamMember(share.granteeID) {
				return true, nil
			}
		}
	}
	return false, nil
}

package authzengine

import (
	"context"

	"github.com/imleafz/containix/internal/authz"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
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
			// 仅环境 manage 级别（内置平台角色全局范围映射 manage，或自定义平台角色
			// 显式 manage grant/例外）可作为全对象管理者；use/read 级别不是管理者。
			out = append(out, channelCandidate{
				platform: true,
				manager:  level.Rank() >= authz.ScopeLevelManage.Rank(),
			})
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
		if candidate.manager {
			// 环境 manage 级别（含内置平台角色全局范围映射的 manage）可管理全部对象。
			return allowOutcome(candidate.platform)
		}
		switch fact.ownerType {
		case "user":
			if fact.ownerID == c.user.ID {
				return allowOutcome(candidate.platform)
			}
		case "team":
			if !candidate.platform && fact.ownerID == candidate.teamID {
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
//
// 批处理路由通常不含单对象 ID，网关路由级授权只校验范围/动作，对象层预检在
// service 层调用本方法完成；因此预检失败时在此按当前路由/主体上下文写一次拒绝
// 审计（经 WithAuditSink 注入的 sink；无路由上下文的直接单元测试不写），避免
// 批量整批 404/403 漏记审计；写入失败经 ErrorAuditSink 返回 503 fail-closed。
func (c *AuthzContext) AuthorizeObjects(ctx context.Context, envID, kindRaw string, objectIDs []string, action string) error {
	return c.auditPreflightDenial(ctx, c.authorizeObjects(ctx, envID, kindRaw, objectIDs, action))
}

func (c *AuthzContext) auditPreflightDenial(ctx context.Context, err error) error {
	if err == nil || c == nil || c.engine == nil || c.engine.audit == nil {
		return err
	}
	meta, ok := httpx.RouteMetaFromContext(ctx)
	if !ok || meta.ID == "" || !meta.HasAuditToken(httpx.AuditTokenDenial) {
		return err
	}
	principal, ok := httpx.PrincipalFromContext(ctx)
	if !ok {
		principal = c.principal
	}
	reason := "forbidden"
	if appErr, ok := core.AsError(err); ok && appErr.Code == core.CodeNotFound {
		reason = "object_denied"
	}
	ev := httpx.AuditEvent{
		RequestID:   httpx.RequestID(ctx),
		RouteID:     meta.ID,
		OperationID: meta.OperationID,
		Outcome:     "denied",
		Reason:      reason,
		Principal:   principal,
	}
	if info, ok := httpx.ClientInfoFromContext(ctx); ok {
		ev.ClientIP = info.IPString()
	}
	if sink, ok := c.engine.audit.(httpx.ErrorAuditSink); ok {
		if auditErr := sink.RecordWithError(ctx, ev); auditErr != nil {
			return core.New(core.CodeServiceUnavailable, core.WithCause(auditErr))
		}
		return err
	}
	c.engine.audit.Record(ctx, ev)
	return err
}

func (c *AuthzContext) authorizeObjects(ctx context.Context, envID, kindRaw string, objectIDs []string, action string) error {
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
			if candidate.manager {
				allowed = true
				break
			}
			if fact.ownerType == "user" && fact.ownerID == c.user.ID {
				allowed = true
				break
			}
			if fact.ownerType == "team" && !candidate.platform && fact.ownerID == candidate.teamID {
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

type referenceChannel struct {
	platform bool
	teamID   string
	level    authz.ScopeLevel
	manager  bool
}

// referenceChannels 返回可用于对象引用判断的单一通道集合：团队通道必须自身有效、
// 具备有效角色（hasRole）且拥有该环境 grant/例外范围；团队 API Key 仅匹配其指定
// 团队。引用判断不得跨通道组合环境范围与对象归属/共享资格。
func (c *AuthzContext) referenceChannels(envID string) []referenceChannel {
	if c == nil || !c.valid || envID == "" {
		return nil
	}
	var out []referenceChannel
	if level, ok := c.platformEnvLevel(envID); ok && c.platform.usable() && !c.teamKeyOnly() {
		out = append(out, referenceChannel{
			platform: true,
			level:    level,
			manager:  level.Rank() >= authz.ScopeLevelManage.Rank(),
		})
	}
	for teamID, channel := range c.teams {
		if channel == nil || !channel.usable() || !channel.hasRole {
			continue
		}
		if c.key != nil && c.key.scope == authz.APIKeyScopeTeam && c.key.teamID != teamID {
			continue
		}
		level, ok := c.teamEnvLevel(teamID, envID)
		if !ok {
			continue
		}
		out = append(out, referenceChannel{
			teamID:  teamID,
			level:   level,
			manager: level.Rank() >= authz.ScopeLevelManage.Rank(),
		})
	}
	return out
}

// CanReferenceObject 判断主体是否可引用指定对象（object_shares 仅授予 reference）：
// 拥有者（用户/所属团队成员）、环境管理者、归属当前用户/团队的对象，或被授予
// reference 的用户/所属团队成员可引用；该判断不授予详情/exec/更新/删除权限。
// 团队归属/团队共享必须由同一团队通道自身具备环境范围与有效角色，不得用其他团队
// 的环境范围拼接。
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
	channels := c.referenceChannels(envID)
	if len(channels) == 0 {
		return false, nil
	}
	// 环境 manage 级别通道（或内置平台角色全局范围映射的 manage）可管理/引用全部对象。
	for _, channel := range channels {
		if channel.manager {
			return true, nil
		}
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
	if fact.ownerType == "team" && c.teamChannelHasReferenceScope(channels, fact.ownerID) {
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
			if c.teamChannelHasReferenceScope(channels, share.granteeID) {
				return true, nil
			}
		}
	}
	return false, nil
}

func (c *AuthzContext) teamChannelHasReferenceScope(channels []referenceChannel, teamID string) bool {
	if teamID == "" {
		return false
	}
	if c.key != nil && c.key.scope == authz.APIKeyScopeTeam && c.key.teamID != teamID {
		return false
	}
	for _, channel := range channels {
		if !channel.platform && channel.teamID == teamID && channel.level.Satisfies(authz.ScopeLevelRead) {
			return true
		}
	}
	return false
}

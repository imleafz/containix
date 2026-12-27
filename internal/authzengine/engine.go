package authzengine

import (
	"context"
	"errors"
	"net/http"
	"sort"

	"github.com/imleafz/containix/internal/authz"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/objectmeta"
	"github.com/imleafz/containix/internal/store"
)

type engineOptions struct {
	keys  APIKeyProvider
	audit httpx.AuditSink
}

// Option 配置 Engine。
type Option func(*engineOptions)

// WithAPIKeyProvider 覆盖 API Key 事实解析实现（#63 扩展点；默认读取 api_keys 表）。
func WithAPIKeyProvider(p APIKeyProvider) Option {
	return func(o *engineOptions) {
		if p != nil {
			o.keys = p
		}
	}
}

// WithAuditSink 注入 allow 审计钩子（通常为 #66 internal/audit.Sink）。
// 拒绝与对象 404 审计由网关按 RouteMeta.audit 写入，本引擎不重复写拒绝事件。
func WithAuditSink(sink httpx.AuditSink) Option {
	return func(o *engineOptions) {
		if sink != nil {
			o.audit = sink
		}
	}
}

// Engine 是逐请求授权判定引擎，同时实现 httpx.Authorizer。
type Engine struct {
	db    store.DB
	keys  APIKeyProvider
	audit httpx.AuditSink
}

var _ httpx.Authorizer = (*Engine)(nil)

// NewEngine 构造授权引擎；db 为 nil 时 fail-closed 返回错误。
// 引擎不维护任何跨请求事实/判定缓存，每次 Authorize/AccessSurface 都从数据库
// 重新构建 AuthzContext；schema 无 authz_epoch 列，当前不引入授权缓存。
func NewEngine(db store.DB, opts ...Option) (*Engine, error) {
	if db == nil {
		return nil, errors.New("authzengine: nil store")
	}
	o := engineOptions{}
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	keys := o.keys
	if keys == nil {
		keys = storeAPIKeyProvider{db: db}
	}
	return &Engine{db: db, keys: keys, audit: o.audit}, nil
}

// New 是 NewEngine 的别名。
func New(db store.DB, opts ...Option) (*Engine, error) { return NewEngine(db, opts...) }

// Authorize 实现 httpx.Authorizer：按路由元数据 permission/scope/elevation 与
// 数据库事实逐请求判定；返回 *core.Error（403/404）或 fail-closed 错误。
func (e *Engine) Authorize(ctx context.Context, r *http.Request, meta httpx.RouteMeta, principal httpx.Principal) error {
	if ctx == nil {
		ctx = context.Background()
	}
	ac, err := e.BuildContext(ctx, principal)
	if err != nil {
		return core.New(core.CodeForbidden, core.WithCause(err))
	}
	if !ac.valid {
		return core.New(core.CodeForbidden)
	}
	out := ac.authorizeMeta(ctx, r, meta)
	if out.err != nil {
		return out.err
	}
	if err := ac.auditPlatformReadAllow(ctx, meta, principal, out.viaPlatform); err != nil {
		return err
	}
	return nil
}

func (c *AuthzContext) authorizeMeta(ctx context.Context, r *http.Request, meta httpx.RouteMeta) authOutcome {
	if c == nil || !c.valid {
		return denyForbidden(nil)
	}
	if meta.Permission != "" && !authz.IsCatalogAction(meta.Permission) {
		return denyForbidden(nil)
	}
	var out authOutcome
	switch meta.Scope {
	case httpx.MetaScopePlatform:
		out = c.authorizePlatformMeta(meta)
	case httpx.MetaScopeTeam:
		out = c.authorizeTeamMeta(ctx, r, meta)
	case httpx.MetaScopeEnvironment, httpx.MetaScopeObject:
		out = c.authorizeEnvironmentMeta(ctx, r, meta)
	case httpx.MetaScopeSelf:
		out = c.authorizeSelfMeta(meta)
	case httpx.MetaScopeNone:
		out = c.authorizeNoneMeta(meta)
	default:
		out = denyForbidden(nil)
	}
	if !out.ok() {
		return out
	}
	if meta.Elevation == httpx.MetaElevationRequired && c.principal.Method == httpx.AuthMethodSession {
		// 用户会话访问 elevation=required 路由必须是内置 platform_admin；非管理员 403
		// （不泄露权限细节）。API Key 主体先完成权限授权，随后由网关 elevation 阶段
		// 返回 ELEVATION_REQUIRED。
		if !c.IsPlatformAdmin() {
			return denyForbidden(nil)
		}
	}
	return out
}

func (c *AuthzContext) authorizePlatformMeta(meta httpx.RouteMeta) authOutcome {
	if c.teamKeyOnly() || !c.platform.usable() {
		return denyForbidden(nil)
	}
	if meta.Permission == "" {
		return allowOutcome(true)
	}
	if !c.platformAllowsAction(meta.Permission) {
		return denyForbidden(nil)
	}
	return allowOutcome(true)
}

func (c *AuthzContext) authorizeTeamMeta(ctx context.Context, r *http.Request, meta httpx.RouteMeta) authOutcome {
	teamID := extractTeamID(meta, r)
	if teamID == "" {
		return denyForbidden(nil)
	}
	active, err := c.teamActive(ctx, teamID)
	if err != nil {
		return denyForbidden(err)
	}
	if !active {
		return denyNotFound()
	}
	if meta.Permission == "" {
		if !c.teamKeyOnly() && c.platform.usable() && c.platformAllowsAction("team:read") {
			return allowOutcome(true)
		}
		if c.teamKeyOnly() && c.key.teamID != teamID {
			return denyForbidden(nil)
		}
		if channel := c.teams[teamID]; channel != nil && channel.usable() {
			return allowOutcome(false)
		}
		return denyForbidden(nil)
	}
	if c.platformAllowsAction(meta.Permission) {
		return allowOutcome(true)
	}
	if c.teamAllowsAction(teamID, meta.Permission) {
		return allowOutcome(false)
	}
	return denyForbidden(nil)
}

func (c *AuthzContext) authorizeEnvironmentMeta(ctx context.Context, r *http.Request, meta httpx.RouteMeta) authOutcome {
	envID := extractEnvID(meta, r)
	if envID == "" {
		// 缺失环境上下文：fail-closed 拒绝（范围层 403）。
		return denyForbidden(nil)
	}
	active, err := c.environmentActive(ctx, envID)
	if err != nil {
		return denyForbidden(err)
	}
	if !active {
		return denyNotFound()
	}
	required := RequiredScopeLevel(meta)
	if !required.Valid() {
		return denyForbidden(nil)
	}
	if meta.Scope == httpx.MetaScopeObject && meta.Permission != "" && !actionSkipsOwnership(meta.Permission) {
		ident := extractObjectIdentity(meta, r)
		if ident.identified {
			if !ident.valid {
				// 先判定范围/动作层（403），再按对象不存在 fail-closed 404。
				if len(c.envCandidates(meta.Permission, envID, required)) == 0 {
					return denyForbidden(nil)
				}
				return denyNotFound()
			}
			return c.authorizeObjectAction(ctx, envID, ident.kind, ident.objectID, meta.Permission, required)
		}
		// 需要归属校验的对象动作无法识别对象身份：不得退化为仅检查环境范围+动作。
		// 批处理/清理路径由 service 在事务前调用 AuthorizeObjects/逐项预检。
		if actionRequiresObjectIdentity(meta.Permission) && !isBatchOrPruneObjectPath(meta.Path) {
			if len(c.envCandidates(meta.Permission, envID, required)) == 0 {
				return denyForbidden(nil)
			}
			return denyNotFound()
		}
	}
	if meta.Permission == "" {
		candidates := c.envCandidates("", envID, required)
		if len(candidates) == 0 {
			return denyForbidden(nil)
		}
		return allowOutcome(hasPlatformCandidate(candidates))
	}
	return c.authorizeEnvironment(ctx, envID, meta.Permission, required)
}

func (c *AuthzContext) authorizeSelfMeta(meta httpx.RouteMeta) authOutcome {
	if meta.Permission == "" {
		return allowOutcome(false)
	}
	if c.platformAllowsAction(meta.Permission) {
		return allowOutcome(true)
	}
	for teamID := range c.teams {
		if c.teamAllowsAction(teamID, meta.Permission) {
			return allowOutcome(false)
		}
	}
	return denyForbidden(nil)
}

func (c *AuthzContext) authorizeNoneMeta(meta httpx.RouteMeta) authOutcome {
	if meta.Permission == "" {
		return allowOutcome(false)
	}
	if c.platformAllowsAction(meta.Permission) {
		return allowOutcome(true)
	}
	return denyForbidden(nil)
}

// AuthorizePlatform 供 service 层校验平台通道动作（如团队角色/角色治理 API 的
// 平台角色分支）；未知动作或缺失平台通道 fail-closed。
func (c *AuthzContext) AuthorizePlatform(ctx context.Context, action string) error {
	if c == nil || !c.valid || !c.platform.usable() || c.teamKeyOnly() {
		return core.New(core.CodeForbidden)
	}
	if action != "" {
		if !authz.IsCatalogAction(action) {
			return core.New(core.CodeForbidden)
		}
		if !c.platformAllowsAction(action) {
			return core.New(core.CodeForbidden)
		}
	}
	return nil
}

// AuthorizeTeam 供 service 层校验指定团队通道动作（platform 通道或该团队的团队
// 通道单一通道完整满足；不跨团队并集）。团队不存在/已删除返回 404，权限/通道
// 不足返回 403。
func (c *AuthzContext) AuthorizeTeam(ctx context.Context, teamID, action string) error {
	if c == nil || !c.valid || teamID == "" {
		return core.New(core.CodeForbidden)
	}
	if action != "" && !authz.IsCatalogAction(action) {
		return core.New(core.CodeForbidden)
	}
	active, err := c.teamActive(ctx, teamID)
	if err != nil {
		return core.New(core.CodeForbidden, core.WithCause(err))
	}
	if !active {
		return core.New(core.CodeNotFound)
	}
	if action == "" {
		if !c.teamKeyOnly() && c.platform.usable() && c.platformAllowsAction("team:read") {
			return nil
		}
		if c.teamKeyOnly() && c.key.teamID != teamID {
			return core.New(core.CodeForbidden)
		}
		if channel := c.teams[teamID]; channel != nil && channel.usable() {
			return nil
		}
		return core.New(core.CodeForbidden)
	}
	if c.platformAllowsAction(action) || c.teamAllowsAction(teamID, action) {
		return nil
	}
	return core.New(core.CodeForbidden)
}

// Engine 层便捷方法：每次调用按当前数据库事实构建请求级 Context（不复用旧事实）。

// AuthorizeEnvironment 检查主体对指定环境是否满足动作与最小范围级别。
func (e *Engine) AuthorizeEnvironment(ctx context.Context, principal httpx.Principal, envID, action string, level authz.ScopeLevel) error {
	ac, err := e.BuildContext(ctx, principal)
	if err != nil {
		return core.New(core.CodeForbidden, core.WithCause(err))
	}
	if !ac.valid {
		return core.New(core.CodeForbidden)
	}
	return ac.AuthorizeEnvironment(ctx, envID, action, level)
}

// AuthorizeObject 检查主体对单个对象的对象级权限（缺失/无权限统一 404）。
func (e *Engine) AuthorizeObject(ctx context.Context, principal httpx.Principal, envID, kind, objectID, action string) error {
	ac, err := e.BuildContext(ctx, principal)
	if err != nil {
		return core.New(core.CodeForbidden, core.WithCause(err))
	}
	if !ac.valid {
		return core.New(core.CodeForbidden)
	}
	return ac.AuthorizeObject(ctx, envID, kind, objectID, action)
}

// AuthorizeObjectWithLabels 是面向对象服务层的标签安全入口（安全基线 §5.3/ADR 0017）：
// 先剥离 containix.* 与 com.docker.compose.* 保留标签并返回可安全用于响应/日志的副本，
// 再仅依据 object_ownership 与角色/环境范围数据库事实执行对象授权。标签永远不参与
// 归属、权限或策略推导——不可信标签不能伪造归属/权限/标签策略。
//
// M4 对象路由尚未全部落地时，测试通过本方法 + 真实 authzengine 验证标签剥离与
// 归属事实源边界；后续对象服务/适配器应在读取对象标签时复用
// objectmeta.StripReservedLabels（或本方法）并在返回/落库前使用剥离后的副本。
func (e *Engine) AuthorizeObjectWithLabels(ctx context.Context, principal httpx.Principal, envID, kind, objectID, action string, labels map[string]string) (map[string]string, error) {
	sanitized := objectmeta.StripReservedLabels(labels)
	return sanitized, e.AuthorizeObject(ctx, principal, envID, kind, objectID, action)
}

// AuthorizeObjects 检查主体对批量对象的对象级权限；任一失败整批 404，不部分执行。
func (e *Engine) AuthorizeObjects(ctx context.Context, principal httpx.Principal, envID, kind string, objectIDs []string, action string) error {
	ac, err := e.BuildContext(ctx, principal)
	if err != nil {
		return core.New(core.CodeForbidden, core.WithCause(err))
	}
	if !ac.valid {
		return core.New(core.CodeForbidden)
	}
	return ac.AuthorizeObjects(ctx, envID, kind, objectIDs, action)
}

// CanReferenceObject 判断主体是否可引用指定对象（object_shares 仅 reference）。
func (e *Engine) CanReferenceObject(ctx context.Context, principal httpx.Principal, envID, kind, objectID string) (bool, error) {
	ac, err := e.BuildContext(ctx, principal)
	if err != nil {
		return false, err
	}
	if !ac.valid {
		return false, nil
	}
	return ac.CanReferenceObject(ctx, envID, kind, objectID)
}

// AccessSurface 实现 httpx.Authorizer：返回所选作用域（平台/团队/环境）的
// HasPlatformRole/ScopeAllowed 与去重排序后的有效权限（含 `*`）。团队/环境校验
// 依据当前 AuthzContext；不可访问或不存在返回 ScopeAllowed=false（accesssurface
// service 映射为 403，不泄露存在性）。
func (e *Engine) AccessSurface(ctx context.Context, r *http.Request, sel httpx.ScopeSelection, principal httpx.Principal) (httpx.AccessSurfaceDecision, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	ac, err := e.BuildContext(ctx, principal)
	if err != nil {
		return httpx.AccessSurfaceDecision{}, core.New(core.CodeForbidden, core.WithCause(err))
	}
	if !ac.valid {
		return httpx.AccessSurfaceDecision{}, core.New(core.CodeForbidden)
	}
	switch sel.Kind {
	case httpx.AccessScopePlatform:
		return ac.accessSurfacePlatform(), nil
	case httpx.AccessScopeTeam:
		return ac.accessSurfaceTeam(ctx, sel.TeamID)
	case httpx.AccessScopeEnvironment:
		return ac.accessSurfaceEnvironment(ctx, sel.EnvID)
	default:
		return httpx.AccessSurfaceDecision{}, core.New(core.CodeForbidden)
	}
}

func (c *AuthzContext) accessSurfacePlatform() httpx.AccessSurfaceDecision {
	hasPlatform := c.HasPlatformRole()
	if !hasPlatform {
		return httpx.AccessSurfaceDecision{HasPlatformRole: false, ScopeAllowed: false, Permissions: []string{}}
	}
	return httpx.AccessSurfaceDecision{
		HasPlatformRole: true,
		ScopeAllowed:    true,
		Permissions:     c.PlatformPermissions(),
	}
}

func (c *AuthzContext) accessSurfaceTeam(ctx context.Context, teamID string) (httpx.AccessSurfaceDecision, error) {
	hasPlatform := c.HasPlatformRole()
	if teamID == "" {
		return httpx.AccessSurfaceDecision{HasPlatformRole: hasPlatform, ScopeAllowed: false, Permissions: []string{}}, nil
	}
	active, err := c.teamActive(ctx, teamID)
	if err != nil {
		return httpx.AccessSurfaceDecision{}, core.New(core.CodeForbidden, core.WithCause(err))
	}
	if !active {
		return httpx.AccessSurfaceDecision{HasPlatformRole: hasPlatform, ScopeAllowed: false, Permissions: []string{}}, nil
	}
	allowed := false
	set := make(map[string]struct{})
	if !c.teamKeyOnly() && c.platform.usable() && c.platformAllowsAction("team:read") {
		allowed = true
		for _, p := range canonicalPermissions(c.platform.sortedActions(), c.key) {
			set[p] = struct{}{}
		}
	}
	if c.key != nil && c.key.scope == authz.APIKeyScopeTeam && c.key.teamID != teamID {
		// 其他团队的团队密钥不可见所选团队。
	} else if channel := c.teams[teamID]; channel != nil && channel.usable() {
		allowed = true
		for _, p := range canonicalPermissions(channel.sortedActions(), c.key) {
			set[p] = struct{}{}
		}
	}
	return httpx.AccessSurfaceDecision{
		HasPlatformRole: hasPlatform,
		ScopeAllowed:    allowed,
		Permissions:     finalizePermissionSet(set),
	}, nil
}

func (c *AuthzContext) accessSurfaceEnvironment(ctx context.Context, envID string) (httpx.AccessSurfaceDecision, error) {
	hasPlatform := c.HasPlatformRole()
	if envID == "" {
		return httpx.AccessSurfaceDecision{HasPlatformRole: hasPlatform, ScopeAllowed: false, Permissions: []string{}}, nil
	}
	active, err := c.environmentActive(ctx, envID)
	if err != nil {
		return httpx.AccessSurfaceDecision{}, core.New(core.CodeForbidden, core.WithCause(err))
	}
	if !active {
		return httpx.AccessSurfaceDecision{HasPlatformRole: hasPlatform, ScopeAllowed: false, Permissions: []string{}}, nil
	}
	allowed := false
	set := make(map[string]struct{})
	permissionLevels := make(map[string]authz.ScopeLevel)
	var maxLevel authz.ScopeLevel
	if level, ok := c.platformEnvLevel(envID); ok && !c.teamKeyOnly() && c.platform.usable() {
		allowed = true
		maxLevel = maxScopeLevel(maxLevel, level)
		c.addEnvironmentPermissions(set, permissionLevels, c.platform.sortedActions(), level)
	}
	for teamID, channel := range c.teams {
		if channel == nil || !channel.usable() {
			continue
		}
		if c.key != nil && c.key.scope == authz.APIKeyScopeTeam && c.key.teamID != teamID {
			continue
		}
		level, ok := c.teamEnvLevel(teamID, envID)
		if !ok {
			continue
		}
		allowed = true
		maxLevel = maxScopeLevel(maxLevel, level)
		c.addEnvironmentPermissions(set, permissionLevels, channel.sortedActions(), level)
	}
	return httpx.AccessSurfaceDecision{
		HasPlatformRole:       hasPlatform,
		ScopeAllowed:          allowed,
		Permissions:           finalizePermissionSet(set),
		EnvironmentScopeLevel: maxLevel,
		PermissionLevels:      permissionLevels,
	}, nil
}

func maxScopeLevel(current, candidate authz.ScopeLevel) authz.ScopeLevel {
	if !candidate.Valid() {
		return current
	}
	if !current.Valid() || candidate.Rank() > current.Rank() {
		return candidate
	}
	return current
}

func recordPermissionLevel(levels map[string]authz.ScopeLevel, action string, level authz.ScopeLevel) {
	if action == "" || !level.Valid() {
		return
	}
	levels[action] = maxScopeLevel(levels[action], level)
}

func (c *AuthzContext) addEnvironmentPermissions(set map[string]struct{}, levels map[string]authz.ScopeLevel, actions []string, level authz.ScopeLevel) {
	if !level.Valid() {
		return
	}
	if len(actions) == 1 && actions[0] == authz.Wildcard {
		if c.key != nil && c.key.narrow {
			for action := range c.key.permissions {
				if required := ActionScopeLevel(action); required.Valid() && level.Satisfies(required) {
					set[action] = struct{}{}
					recordPermissionLevel(levels, action, level)
				}
			}
			return
		}
		set[authz.Wildcard] = struct{}{}
		recordPermissionLevel(levels, authz.Wildcard, level)
		return
	}
	for _, action := range actions {
		if action == authz.Wildcard {
			continue
		}
		if !c.keyAllows(action) {
			continue
		}
		required := ActionScopeLevel(action)
		if !required.Valid() || !level.Satisfies(required) {
			continue
		}
		set[action] = struct{}{}
		recordPermissionLevel(levels, action, level)
	}
}

func finalizePermissionSet(set map[string]struct{}) []string {
	if _, ok := set[authz.Wildcard]; ok {
		return []string{authz.Wildcard}
	}
	out := make([]string, 0, len(set))
	for p := range set {
		if p != "" {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

func isPlatformReadAuditRoute(meta httpx.RouteMeta) bool {
	switch meta.Surface {
	case httpx.MetaSurfaceSSE, httpx.MetaSurfaceWS:
		return true
	}
	if meta.Method != http.MethodGet && meta.Method != http.MethodHead {
		return false
	}
	// 集合/导出类只读访问按路由元数据判定（不绑定路由 id 命名）：路径末尾为字面量
	// 段（集合、/export 等）或权限动作属于 list/export/download；单对象路径末尾为
	// {param} 时仅在动作明确为集合读取时留痕。
	segs := splitPath(meta.Path)
	if len(segs) == 0 || !isParamSegment(segs[len(segs)-1]) {
		return true
	}
	if meta.Permission != "" {
		if info, ok := authz.LookupAction(meta.Permission); ok {
			switch info.Name {
			case "list", "export", "download":
				return true
			}
		}
	}
	return false
}

// auditPlatformReadAllow 仅在平台只读通道（仅内置 platform_viewer）访问集合/
// 导出或 SSE/WS 订阅且通过 WithAuditSink 注入了审计 sink 时写一条 allow 审计；
// 对象/权限拒绝与对象 404 审计由网关按路由 audit 元数据写入，此处不重复；
// elevation 允许事件由网关 elevation 阶段写入。
func (c *AuthzContext) auditPlatformReadAllow(ctx context.Context, meta httpx.RouteMeta, principal httpx.Principal, viaPlatform bool) error {
	if c == nil || c.engine == nil || c.engine.audit == nil || !viaPlatform {
		return nil
	}
	if !c.platform.usable() || c.platform.roleCount == 0 || !c.platform.onlyViewer {
		return nil
	}
	if meta.Elevation == httpx.MetaElevationRequired || !isPlatformReadAuditRoute(meta) {
		return nil
	}
	ev := httpx.AuditEvent{
		RequestID:   httpx.RequestID(ctx),
		RouteID:     meta.ID,
		OperationID: meta.OperationID,
		Outcome:     "allow",
		Reason:      "platform_read_only_access",
		Principal:   principal,
	}
	if info, ok := httpx.ClientInfoFromContext(ctx); ok {
		ev.ClientIP = info.IPString()
	}
	if sink, ok := c.engine.audit.(httpx.ErrorAuditSink); ok {
		if err := sink.RecordWithError(ctx, ev); err != nil {
			return core.New(core.CodeServiceUnavailable, core.WithCause(err))
		}
		return nil
	}
	c.engine.audit.Record(ctx, ev)
	return nil
}

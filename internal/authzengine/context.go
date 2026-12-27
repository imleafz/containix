package authzengine

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"sync"

	"github.com/imleafz/containix/internal/authz"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/store"
)

type userFact struct {
	ID                string
	Email             string
	Active            bool
	DeletedAt         sql.NullInt64
	SessionGeneration int64
}

type platformChannel struct {
	present        bool
	valid          bool
	roleCount      int
	actions        map[string]struct{}
	isAdmin        bool
	hasGlobalScope bool
	onlyViewer     bool
}

func newPlatformChannel() platformChannel {
	return platformChannel{valid: true, actions: make(map[string]struct{}), onlyViewer: true}
}

func (p *platformChannel) usable() bool {
	return p != nil && p.present && p.valid
}

func (p *platformChannel) hasAction(action string) bool {
	if !p.usable() {
		return false
	}
	if _, ok := p.actions[authz.Wildcard]; ok {
		return true
	}
	if action == "" {
		return false
	}
	_, ok := p.actions[action]
	return ok
}

func (p *platformChannel) sortedActions() []string {
	if !p.usable() {
		return nil
	}
	if _, ok := p.actions[authz.Wildcard]; ok {
		return []string{authz.Wildcard}
	}
	out := make([]string, 0, len(p.actions))
	for action := range p.actions {
		out = append(out, action)
	}
	sort.Strings(out)
	return out
}

type teamChannel struct {
	teamID     string
	memberRole string
	valid      bool
	hasRole    bool
	actions    map[string]struct{}
}

func newTeamChannel(teamID, memberRole string) *teamChannel {
	return &teamChannel{teamID: teamID, memberRole: memberRole, valid: true, actions: make(map[string]struct{})}
}

func (t *teamChannel) usable() bool {
	return t != nil && t.valid
}

func (t *teamChannel) hasAction(action string) bool {
	if !t.usable() || action == "" {
		return false
	}
	if _, ok := t.actions[authz.Wildcard]; ok {
		return false // 通配符仅内置 platform_admin 平台角色可持有；团队通道 fail-closed
	}
	_, ok := t.actions[action]
	return ok
}

func (t *teamChannel) sortedActions() []string {
	if !t.usable() {
		return nil
	}
	out := make([]string, 0, len(t.actions))
	for action := range t.actions {
		if action != authz.Wildcard {
			out = append(out, action)
		}
	}
	sort.Strings(out)
	return out
}

type objectKey struct {
	envID    string
	kind     string
	objectID string
}

type ownershipFact struct {
	ownerType string
	ownerID   string
}

type ownershipEntry struct {
	found bool
	fact  ownershipFact
}

type shareFact struct {
	granteeType string
	granteeID   string
	permission  string
}

type shareEntry struct {
	items []shareFact
}

// AuthzContext 是单次请求/单次调用的授权事实视图。它只在本次调用内有效，
// 不得跨请求缓存或长期持有；内部对只读事实与惰性查询做请求内 memoize。
type AuthzContext struct {
	engine    *Engine
	principal httpx.Principal
	valid     bool
	user      userFact
	key       *apiKeyState

	platform   platformChannel
	teams      map[string]*teamChannel
	userGrants map[string]authz.ScopeLevel
	teamGrants map[string]map[string]authz.ScopeLevel

	cacheMu   sync.Mutex
	envLoaded map[string]bool
	envActive map[string]bool
	teamKnown map[string]bool
	teamOK    map[string]bool
	ownCache  map[objectKey]ownershipEntry
	shareMemo map[objectKey]shareEntry
}

// BuildContext 按当前数据库事实构建请求级 AuthzContext；不在调用间复用。
func (e *Engine) BuildContext(ctx context.Context, principal httpx.Principal) (*AuthzContext, error) {
	if e == nil || e.db == nil {
		return nil, errors.New("authzengine: engine unavailable")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	c := &AuthzContext{
		engine:     e,
		principal:  principal,
		platform:   newPlatformChannel(),
		teams:      make(map[string]*teamChannel),
		userGrants: make(map[string]authz.ScopeLevel),
		teamGrants: make(map[string]map[string]authz.ScopeLevel),
		envLoaded:  make(map[string]bool),
		envActive:  make(map[string]bool),
		teamKnown:  make(map[string]bool),
		teamOK:     make(map[string]bool),
		ownCache:   make(map[objectKey]ownershipEntry),
		shareMemo:  make(map[objectKey]shareEntry),
	}

	var actorUserID string
	switch principal.Method {
	case httpx.AuthMethodSession:
		if principal.ActorType != "" && principal.ActorType != "user" {
			return c, nil
		}
		if principal.ActorID == "" {
			return c, nil
		}
		actorUserID = principal.ActorID
	case httpx.AuthMethodAPIKey:
		keyID, ok := apiKeyFromPrincipal(principal)
		if !ok {
			return c, nil
		}
		facts, err := e.keys.ResolveAPIKey(ctx, keyID)
		if err != nil {
			if errors.Is(err, ErrAPIKeyInvalid) {
				return c, nil
			}
			return nil, fmt.Errorf("authzengine: resolve api key: %w", err)
		}
		if facts.ID != "" && facts.ID != keyID {
			return c, nil
		}
		facts.ID = keyID
		state, err := normalizeAPIKeyFacts(facts)
		if err != nil {
			return c, nil
		}
		c.key = state
		actorUserID = facts.OwnerUserID
	default:
		return c, nil
	}

	user, err := e.loadUser(ctx, actorUserID)
	if err != nil {
		if errors.Is(err, store.ErrNoRows) {
			return c, nil
		}
		return nil, fmt.Errorf("authzengine: load user: %w", err)
	}
	c.user = user
	if !user.Active || user.DeletedAt.Valid {
		return c, nil
	}

	if err := c.loadTeamMemberships(ctx); err != nil {
		return nil, fmt.Errorf("authzengine: load team memberships: %w", err)
	}
	if err := c.loadRoles(ctx); err != nil {
		return nil, fmt.Errorf("authzengine: load roles: %w", err)
	}
	if err := c.loadEnvironmentScopes(ctx); err != nil {
		return nil, fmt.Errorf("authzengine: load environment grants: %w", err)
	}

	if c.key != nil && c.key.scope == authz.APIKeyScopeTeam {
		if _, member := c.teams[c.key.teamID]; !member {
			// 团队密钥 owner 被移出团队或团队软删除：密钥即时失效（fail-closed）。
			return c, nil
		}
	}
	c.valid = true
	return c, nil
}

func (e *Engine) loadUser(ctx context.Context, userID string) (userFact, error) {
	var (
		email     string
		active    int64
		deletedAt sql.NullInt64
		gen       int64
	)
	err := e.db.QueryRow(ctx,
		`SELECT email, is_active, deleted_at, session_generation FROM users WHERE id = ?`, userID,
	).Scan(&email, &active, &deletedAt, &gen)
	if err != nil {
		return userFact{}, err
	}
	return userFact{
		ID:                userID,
		Email:             email,
		Active:            active == 1,
		DeletedAt:         deletedAt,
		SessionGeneration: gen,
	}, nil
}

func (c *AuthzContext) loadTeamMemberships(ctx context.Context) error {
	rows, err := c.engine.db.Query(ctx,
		`SELECT tm.team_id, tm.role
		 FROM team_members tm
		 JOIN teams t ON t.id = tm.team_id
		 WHERE tm.user_id = ? AND t.deleted_at IS NULL
		 ORDER BY tm.team_id`, c.user.ID)
	if err != nil {
		return err
	}
	items := make([]struct{ teamID, role string }, 0, 4)
	for rows.Next() {
		var teamID, role string
		if err := rows.Scan(&teamID, &role); err != nil {
			_ = rows.Close()
			return err
		}
		items = append(items, struct{ teamID, role string }{teamID, role})
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, item := range items {
		c.teams[item.teamID] = newTeamChannel(item.teamID, item.role)
	}
	return nil
}

type roleRecord struct {
	id          string
	teamID      string
	templateKey string
	isBuiltin   bool
	perms       []string
}

func (c *AuthzContext) loadRoles(ctx context.Context) error {
	rows, err := c.engine.db.Query(ctx,
		`SELECT r.id, r.team_id, r.template_key, r.is_builtin, rp.permission
		 FROM user_roles ur
		 JOIN roles r ON r.id = ur.role_id
		 LEFT JOIN role_permissions rp ON rp.role_id = r.id
		 WHERE ur.user_id = ?
		 ORDER BY r.id, rp.permission`, c.user.ID)
	if err != nil {
		return err
	}
	byID := make(map[string]*roleRecord)
	order := make([]string, 0, 4)
	for rows.Next() {
		var (
			roleID      string
			teamID      sql.NullString
			templateKey string
			isBuiltin   int64
			perm        sql.NullString
		)
		if err := rows.Scan(&roleID, &teamID, &templateKey, &isBuiltin, &perm); err != nil {
			_ = rows.Close()
			return err
		}
		rec := byID[roleID]
		if rec == nil {
			rec = &roleRecord{
				id:          roleID,
				templateKey: templateKey,
				isBuiltin:   isBuiltin == 1,
			}
			if teamID.Valid {
				rec.teamID = teamID.String
			}
			byID[roleID] = rec
			order = append(order, roleID)
		}
		if perm.Valid && perm.String != "" {
			rec.perms = append(rec.perms, perm.String)
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}

	for _, roleID := range order {
		rec := byID[roleID]
		if rec.teamID == "" {
			c.platform.present = true
			applyPlatformRole(&c.platform, *rec)
			continue
		}
		channel := c.teams[rec.teamID]
		if channel == nil {
			continue // 非有效成员所属团队的角色不生效
		}
		applyTeamRole(channel, *rec)
	}
	if !c.platform.usable() {
		c.platform.onlyViewer = false
	}
	return nil
}

func applyPlatformRole(platform *platformChannel, role roleRecord) {
	platform.roleCount++
	key := authz.TemplateKey(role.templateKey)
	tmpl, knownTemplate := authz.LookupTemplate(key)
	if role.isBuiltin {
		if !knownTemplate || tmpl.Channel != authz.ChannelPlatform {
			platform.valid = false
			platform.onlyViewer = false
			return
		}
		if err := authz.ValidateBuiltinTemplatePermissions(tmpl.Key, role.perms); err != nil {
			platform.valid = false
			platform.onlyViewer = false
			return
		}
		addActions(platform.actions, tmpl.Permissions())
		if tmpl.GlobalEnvironmentScope {
			platform.hasGlobalScope = true
		}
		switch tmpl.Key {
		case authz.TemplatePlatformAdmin:
			platform.isAdmin = true
			platform.onlyViewer = false
		case authz.TemplatePlatformOperator:
			platform.onlyViewer = false
		case authz.TemplatePlatformViewer:
			// 仅内置 platform_viewer 且不存在其他平台角色时保持 onlyViewer。
		default:
			platform.onlyViewer = false
		}
		return
	}
	// 自定义平台角色不得复用任何内置模板键（is_builtin=0 与内置 template_key 不一致
	// 属伪造/损坏数据，fail-closed）；也不走模板校验、不获得全局环境范围或管理员资格。
	if knownTemplate {
		platform.valid = false
		platform.onlyViewer = false
		return
	}
	normalized, err := authz.ValidatePlatformRolePermissions(role.perms)
	if err != nil {
		platform.valid = false
		platform.onlyViewer = false
		return
	}
	platform.onlyViewer = false
	addActions(platform.actions, normalized)
}

func applyTeamRole(channel *teamChannel, role roleRecord) {
	if !channel.valid {
		return
	}
	key := authz.TemplateKey(role.templateKey)
	tmpl, knownTemplate := authz.LookupTemplate(key)
	if role.isBuiltin {
		if !knownTemplate || tmpl.Channel != authz.ChannelTeam {
			channel.valid = false
			return
		}
		if err := authz.ValidateBuiltinTemplatePermissions(tmpl.Key, role.perms); err != nil {
			channel.valid = false
			return
		}
		addActions(channel.actions, tmpl.Permissions())
		channel.hasRole = true
		return
	}
	// 自定义团队角色不得复用内置模板键；按普通团队权限校验（拒绝 *、平台专属动作与
	// config:share/secret:share），不获得任何内置模板能力。
	if knownTemplate {
		channel.valid = false
		return
	}
	normalized, err := authz.ValidateTeamPermissionList(role.perms)
	if err != nil {
		channel.valid = false
		return
	}
	channel.hasRole = true
	addActions(channel.actions, normalized)
}

func addActions(dst map[string]struct{}, actions []string) {
	for _, action := range actions {
		dst[action] = struct{}{}
	}
}

type grantRow struct {
	envID       string
	subjectType string
	subjectID   string
	permission  string
}

func (c *AuthzContext) loadEnvironmentScopes(ctx context.Context) error {
	nowExpr := store.CurrentMillisExpr(c.engine.db.Dialect())
	if nowExpr == "" {
		return store.ErrUnsupportedDialect
	}
	const subjectFilter = `((subject_type = 'user' AND subject_id = ?)
		OR (subject_type = 'team' AND subject_id IN (
			SELECT tm.team_id FROM team_members tm JOIN teams t ON t.id = tm.team_id
			WHERE tm.user_id = ? AND t.deleted_at IS NULL)))`

	grants, err := c.queryGrantRows(ctx,
		`SELECT env_id, subject_type, subject_id, permission
		 FROM environment_grants WHERE `+subjectFilter, c.user.ID, c.user.ID)
	if err != nil {
		return err
	}
	for _, row := range grants {
		c.applyScopeRow(row)
	}

	exceptions, err := c.queryGrantRows(ctx,
		`SELECT env_id, subject_type, subject_id, permission
		 FROM environment_grant_exceptions
		 WHERE revoked_at IS NULL AND expires_at > `+nowExpr+` AND `+subjectFilter,
		c.user.ID, c.user.ID)
	if err != nil {
		return err
	}
	for _, row := range exceptions {
		c.applyScopeRow(row)
	}
	return nil
}

func (c *AuthzContext) queryGrantRows(ctx context.Context, query string, args ...any) ([]grantRow, error) {
	rows, err := c.engine.db.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	var out []grantRow
	for rows.Next() {
		var row grantRow
		if err := rows.Scan(&row.envID, &row.subjectType, &row.subjectID, &row.permission); err != nil {
			_ = rows.Close()
			return nil, err
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *AuthzContext) applyScopeRow(row grantRow) {
	level, err := authz.ParseScopeLevel(row.permission)
	if err != nil {
		return // 非法环境范围级别不授予任何范围（fail-closed）
	}
	switch row.subjectType {
	case "user":
		if row.subjectID != c.user.ID {
			return
		}
		setMaxScopeLevel(c.userGrants, row.envID, level)
	case "team":
		if _, ok := c.teams[row.subjectID]; !ok {
			return
		}
		levels := c.teamGrants[row.subjectID]
		if levels == nil {
			levels = make(map[string]authz.ScopeLevel)
			c.teamGrants[row.subjectID] = levels
		}
		setMaxScopeLevel(levels, row.envID, level)
	}
}

func setMaxScopeLevel(levels map[string]authz.ScopeLevel, envID string, level authz.ScopeLevel) {
	if envID == "" || !level.Valid() {
		return
	}
	if current, ok := levels[envID]; !ok || level.Rank() > current.Rank() {
		levels[envID] = level
	}
}

// Valid 报告主体与用户状态是否可用于授权（未认证/停用/删除/密钥无效为 false）。
func (c *AuthzContext) Valid() bool { return c != nil && c.valid }

// Principal 返回本次上下文对应的认证主体。
func (c *AuthzContext) Principal() httpx.Principal {
	if c == nil {
		return httpx.Principal{}
	}
	return c.principal
}

// ActorUserID 返回授权事实所归属的用户 ID（API Key 返回 owner_user_id）。
func (c *AuthzContext) ActorUserID() string {
	if c == nil {
		return ""
	}
	return c.user.ID
}

// IsPlatformAdmin 报告主体是否为有效内置 platform_admin 平台角色。
func (c *AuthzContext) IsPlatformAdmin() bool {
	return c != nil && c.valid && c.platform.usable() && c.platform.isAdmin && !c.teamKeyOnly()
}

// HasPlatformRole 报告主体是否有有效平台角色通道（团队 API Key 恒为 false）。
func (c *AuthzContext) HasPlatformRole() bool {
	return c != nil && c.valid && c.platform.usable() && c.platform.roleCount > 0 && !c.teamKeyOnly()
}

// IsTeamMember 报告主体是否为指定未删除团队的有效成员。
func (c *AuthzContext) IsTeamMember(teamID string) bool {
	if c == nil || !c.valid || teamID == "" {
		return false
	}
	if c.key != nil && c.key.scope == authz.APIKeyScopeTeam && c.key.teamID != teamID {
		return false
	}
	_, ok := c.teams[teamID]
	return ok
}

// PlatformPermissions 返回平台通道有效权限（已按个人 API Key permissions 收窄；
// 含 `*` 时仅返回 `["*"]`）。
func (c *AuthzContext) PlatformPermissions() []string {
	if c == nil || !c.valid || !c.platform.usable() || c.teamKeyOnly() {
		return []string{}
	}
	return canonicalPermissions(c.platform.sortedActions(), c.key)
}

// TeamPermissions 返回指定团队通道有效权限；无有效成员关系/团队或通道无效返回 false。
func (c *AuthzContext) TeamPermissions(teamID string) ([]string, bool) {
	if c == nil || !c.valid || teamID == "" {
		return nil, false
	}
	if c.key != nil && c.key.scope == authz.APIKeyScopeTeam && c.key.teamID != teamID {
		return nil, false
	}
	channel := c.teams[teamID]
	if channel == nil || !channel.usable() {
		return nil, false
	}
	return canonicalPermissions(channel.sortedActions(), c.key), true
}

func (c *AuthzContext) teamKeyOnly() bool {
	return c != nil && c.key != nil && c.key.scope == authz.APIKeyScopeTeam
}

func (c *AuthzContext) keyAllows(action string) bool {
	if c == nil || c.key == nil {
		return true
	}
	return c.key.allowsAction(action)
}

func canonicalPermissions(actions []string, key *apiKeyState) []string {
	if len(actions) == 1 && actions[0] == authz.Wildcard {
		if key != nil && key.narrow {
			// platform_admin 的 `*` 与个人密钥非空 permissions 交集 = 密钥 permissions。
			out := make([]string, 0, len(key.permissions))
			for action := range key.permissions {
				out = append(out, action)
			}
			sort.Strings(out)
			return out
		}
		return []string{authz.Wildcard}
	}
	set := make(map[string]struct{}, len(actions))
	for _, action := range actions {
		if action == "" || action == authz.Wildcard {
			continue
		}
		if key != nil && !key.allowsAction(action) {
			continue
		}
		set[action] = struct{}{}
	}
	out := make([]string, 0, len(set))
	for action := range set {
		out = append(out, action)
	}
	sort.Strings(out)
	return out
}

func (c *AuthzContext) environmentActive(ctx context.Context, envID string) (bool, error) {
	if c == nil || envID == "" {
		return false, nil
	}
	c.cacheMu.Lock()
	defer c.cacheMu.Unlock()
	if c.envLoaded[envID] {
		return c.envActive[envID], nil
	}
	var deletedAt sql.NullInt64
	err := c.engine.db.QueryRow(ctx, `SELECT deleted_at FROM environments WHERE id = ?`, envID).Scan(&deletedAt)
	if err != nil {
		if errors.Is(err, store.ErrNoRows) {
			c.envLoaded[envID] = true
			c.envActive[envID] = false
			return false, nil
		}
		return false, err
	}
	active := !deletedAt.Valid
	c.envLoaded[envID] = true
	c.envActive[envID] = active
	return active, nil
}

func (c *AuthzContext) teamActive(ctx context.Context, teamID string) (bool, error) {
	if c == nil || teamID == "" {
		return false, nil
	}
	c.cacheMu.Lock()
	defer c.cacheMu.Unlock()
	if c.teamKnown[teamID] {
		return c.teamOK[teamID], nil
	}
	var deletedAt sql.NullInt64
	err := c.engine.db.QueryRow(ctx, `SELECT deleted_at FROM teams WHERE id = ?`, teamID).Scan(&deletedAt)
	if err != nil {
		if errors.Is(err, store.ErrNoRows) {
			c.teamKnown[teamID] = true
			c.teamOK[teamID] = false
			return false, nil
		}
		return false, err
	}
	active := !deletedAt.Valid
	c.teamKnown[teamID] = true
	c.teamOK[teamID] = active
	return active, nil
}

func (c *AuthzContext) ownership(ctx context.Context, key objectKey) (ownershipFact, bool, error) {
	c.cacheMu.Lock()
	defer c.cacheMu.Unlock()
	if entry, ok := c.ownCache[key]; ok {
		return entry.fact, entry.found, nil
	}
	var ownerType, ownerID string
	err := c.engine.db.QueryRow(ctx,
		`SELECT owner_type, owner_id FROM object_ownership
		 WHERE env_id = ? AND object_kind = ? AND object_id = ?`,
		key.envID, key.kind, key.objectID).Scan(&ownerType, &ownerID)
	if err != nil {
		if errors.Is(err, store.ErrNoRows) {
			c.ownCache[key] = ownershipEntry{}
			return ownershipFact{}, false, nil
		}
		return ownershipFact{}, false, err
	}
	fact := ownershipFact{ownerType: ownerType, ownerID: ownerID}
	c.ownCache[key] = ownershipEntry{found: true, fact: fact}
	return fact, true, nil
}

func (c *AuthzContext) objectShares(ctx context.Context, key objectKey) ([]shareFact, error) {
	c.cacheMu.Lock()
	defer c.cacheMu.Unlock()
	if entry, ok := c.shareMemo[key]; ok {
		return entry.items, nil
	}
	rows, err := c.engine.db.Query(ctx,
		`SELECT grantee_type, grantee_id, permission FROM object_shares
		 WHERE env_id = ? AND object_kind = ? AND object_id = ?
		 ORDER BY id`, key.envID, key.kind, key.objectID)
	if err != nil {
		return nil, err
	}
	var items []shareFact
	for rows.Next() {
		var fact shareFact
		if err := rows.Scan(&fact.granteeType, &fact.granteeID, &fact.permission); err != nil {
			_ = rows.Close()
			return nil, err
		}
		items = append(items, fact)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	c.shareMemo[key] = shareEntry{items: items}
	return items, nil
}

func (c *AuthzContext) platformEnvLevel(envID string) (authz.ScopeLevel, bool) {
	if c == nil || !c.valid || !c.platform.usable() || c.teamKeyOnly() {
		return "", false
	}
	if c.platform.hasGlobalScope {
		return authz.ScopeLevelManage, true
	}
	level, ok := c.userGrants[envID]
	if !ok || !level.Valid() {
		return "", false
	}
	return level, true
}

func (c *AuthzContext) teamEnvLevel(teamID, envID string) (authz.ScopeLevel, bool) {
	if c == nil || !c.valid || teamID == "" || envID == "" {
		return "", false
	}
	if c.key != nil && c.key.scope == authz.APIKeyScopeTeam && c.key.teamID != teamID {
		return "", false
	}
	channel := c.teams[teamID]
	if channel == nil || !channel.usable() {
		return "", false
	}
	levels := c.teamGrants[teamID]
	if levels == nil {
		return "", false
	}
	level, ok := levels[envID]
	if !ok || !level.Valid() {
		return "", false
	}
	return level, true
}

func (c *AuthzContext) platformAllowsAction(action string) bool {
	if c == nil || !c.valid || c.teamKeyOnly() {
		return false
	}
	if !c.platform.hasAction(action) {
		return false
	}
	return c.keyAllows(action)
}

func (c *AuthzContext) teamAllowsAction(teamID, action string) bool {
	if c == nil || !c.valid || teamID == "" || action == "" {
		return false
	}
	if authz.IsTeamForbidden(action) {
		return false
	}
	if c.key != nil && c.key.scope == authz.APIKeyScopeTeam && c.key.teamID != teamID {
		return false
	}
	channel := c.teams[teamID]
	if channel == nil || !channel.hasAction(action) {
		return false
	}
	return c.keyAllows(action)
}

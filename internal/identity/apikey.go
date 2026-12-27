package identity

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/imleafz/containix/internal/audit"
	"github.com/imleafz/containix/internal/authz"
	"github.com/imleafz/containix/internal/authzengine"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/store"
)

// API Key 常量（安全基线 §1/§4）。
const (
	// APIKeyTokenPrefix 是 API Key 明文前缀：cnx_ + 32 字节无填充 base64url（共 47 字符）。
	APIKeyTokenPrefix = "cnx_"
	// APIKeyTokenDisplayLength 是展示前缀长度（前 12 字符：cnx_ + 8）。
	APIKeyTokenDisplayLength = 12
	// APIKeyDefaultTTL 是未指定 expires_at 时的默认有效期（90 天）。
	APIKeyDefaultTTL = 90 * 24 * time.Hour
	// APIKeyMaxTTL 是 expires_at 允许的最长有效期（365 天）。
	APIKeyMaxTTL = 365 * 24 * time.Hour
	// APIKeyLastUsedThrottle 是 last_used_at 写入节流（每 60 秒至多一次）。
	APIKeyLastUsedThrottle = 60 * time.Second

	// APIKeyRevokeReasonUser 是用户显式吊销的固定原因。
	APIKeyRevokeReasonUser = "user_revoked"
	// APIKeyRevokeReasonTeamDeleted 是团队删除批量吊销的固定原因。
	APIKeyRevokeReasonTeamDeleted = "team_deleted"

	// APIKey 生命周期审计事件（#66 闭集）。
	AuditActionAPIKeyCreated      = "auth.api_key.created"
	AuditActionAPIKeyRevoked      = "auth.api_key.revoked"
	AuditActionAPIKeyBatchRevoked = "auth.api_key.batch_revoked"

	apiKeyMaxNameScalars = 100
)

// APIKeyTeamAuthorizer 是 API Key service 需要的团队授权事实入口（由 authzengine
// 实现，App 组合根注入同一 Engine；默认 identity.New 以同一 DB 构造 Engine）。
type APIKeyTeamAuthorizer interface {
	AuthorizeTeamAction(ctx context.Context, principal httpx.Principal, teamID, action string) error
	EffectiveTeamPermissions(ctx context.Context, principal httpx.Principal, teamID string) ([]string, error)
	ManageableTeamIDs(ctx context.Context, principal httpx.Principal, action string) ([]string, error)
}

// APIKey 是 API Key 的安全公开元数据视图；不含明文 token 与 token_hash。
type APIKey struct {
	ID            string            `json:"id"`
	Scope         authz.APIKeyScope `json:"scope"`
	OwnerUserID   string            `json:"owner_user_id"`
	TeamID        *string           `json:"team_id"`
	Name          string            `json:"name"`
	TokenPrefix   string            `json:"token_prefix"`
	Permissions   []string          `json:"permissions"`
	ExpiresAt     core.Millis       `json:"expires_at"`
	LastUsedAt    core.Millis       `json:"last_used_at"`
	RevokedAt     core.Millis       `json:"revoked_at"`
	RevokedReason *string           `json:"revoked_reason"`
	CreatedAt     core.Millis       `json:"created_at"`
	UpdatedAt     core.Millis       `json:"updated_at"`
}

// APIKeyCreated 是创建响应的一次性明文返回视图：Token 仅在本次创建响应出现。
type APIKeyCreated struct {
	ID            string            `json:"id"`
	Scope         authz.APIKeyScope `json:"scope"`
	OwnerUserID   string            `json:"owner_user_id"`
	TeamID        *string           `json:"team_id"`
	Name          string            `json:"name"`
	TokenPrefix   string            `json:"token_prefix"`
	Token         string            `json:"token"`
	Permissions   []string          `json:"permissions"`
	ExpiresAt     core.Millis       `json:"expires_at"`
	LastUsedAt    core.Millis       `json:"last_used_at"`
	RevokedAt     core.Millis       `json:"revoked_at"`
	RevokedReason *string           `json:"revoked_reason"`
	CreatedAt     core.Millis       `json:"created_at"`
	UpdatedAt     core.Millis       `json:"updated_at"`
}

// APIKeyListData 是偏移分页列表响应 data。
type APIKeyListData struct {
	Items      []APIKey              `json:"items"`
	Pagination core.OffsetPagination `json:"pagination"`
}

// CreateAPIKeyInput 是创建 API Key 的服务输入。
type CreateAPIKeyInput struct {
	Name        string
	Scope       string
	TeamID      *string
	Permissions []string
	ExpiresAt   *core.Millis
}

// ListAPIKeysInput 是列表过滤与偏移分页输入。
type ListAPIKeysInput struct {
	Scope  string
	TeamID string
	Limit  int
	Offset int
}

// WithAPIKeyProvider 注入 API Key 事实解析实现（默认 authzengine 默认 DB provider）。
func WithAPIKeyProvider(p authzengine.APIKeyProvider) Option {
	return func(c *serviceConfig) {
		if p != nil {
			c.apiKeyProvider = p
		}
	}
}

// WithAPIKeyTeamAuthorizer 注入团队授权事实入口（默认同一 DB 的 authzengine.Engine）。
func WithAPIKeyTeamAuthorizer(a APIKeyTeamAuthorizer) Option {
	return func(c *serviceConfig) {
		if a != nil {
			c.apiKeyAuthz = a
		}
	}
}

func (s *Service) configureAPIKeys(db store.DB, provider authzengine.APIKeyProvider, authorizer APIKeyTeamAuthorizer) error {
	if provider == nil {
		provider = authzengine.NewStoreAPIKeyProvider(db)
	}
	if authorizer == nil {
		engine, err := authzengine.NewEngine(db, authzengine.WithAPIKeyProvider(provider))
		if err != nil {
			return fmt.Errorf("identity: api key authorizer: %w", err)
		}
		authorizer = engine
	}
	s.apiKeyProvider = provider
	s.apiKeyAuthz = authorizer
	return nil
}

func apiKeySessionPrincipal(userID string) httpx.Principal {
	return httpx.Principal{
		Method:      httpx.AuthMethodSession,
		ActorType:   "user",
		ActorID:     userID,
		PrincipalID: userID,
	}
}

func mapAPIKeyAuthzError(err error) *core.Error {
	if err == nil {
		return nil
	}
	if appErr, ok := core.AsError(err); ok {
		return appErr
	}
	return core.New(core.CodeForbidden, core.WithCause(err))
}

func apiKeyPermissionError(err error) *core.Error {
	var validationErr *authz.ValidationError
	if errors.As(err, &validationErr) && validationErr != nil {
		return core.ValidationError(validationErr.FieldError("permissions"))
	}
	return core.ValidationError(core.FieldError{
		Field: "permissions", Code: core.FieldInvalidFormat, Message: "invalid permissions",
	})
}

func validateAPIKeyName(raw string) (string, []core.FieldError) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", []core.FieldError{{Field: "name", Code: core.FieldRequired, Message: "name is required"}}
	}
	if !utf8.ValidString(trimmed) {
		return "", []core.FieldError{{Field: "name", Code: core.FieldInvalidFormat, Message: "name must be valid UTF-8"}}
	}
	if utf8.RuneCountInString(trimmed) > apiKeyMaxNameScalars {
		return "", []core.FieldError{{Field: "name", Code: core.FieldTooLong, Message: "name must contain at most 100 characters"}}
	}
	for _, rn := range trimmed {
		if unicode.IsControl(rn) {
			return "", []core.FieldError{{Field: "name", Code: core.FieldInvalidFormat, Message: "name must not contain control characters"}}
		}
	}
	return trimmed, nil
}

func normalizeAPIKeyPermissionsJSON(perms []string) string {
	if len(perms) == 0 {
		return "[]"
	}
	raw, err := json.Marshal(perms)
	if err != nil {
		return "[]"
	}
	return string(raw)
}

const apiKeySelectColumns = `id, scope, owner_user_id, team_id, name, token_prefix, permissions,
	expires_at, last_used_at, revoked_at, revoked_reason, created_at, updated_at`

func scanAPIKey(row interface{ Scan(...any) error }) (APIKey, error) {
	var (
		key           APIKey
		scopeRaw      string
		teamID        sql.NullString
		permsRaw      string
		revokedReason sql.NullString
	)
	if err := row.Scan(
		&key.ID, &scopeRaw, &key.OwnerUserID, &teamID, &key.Name, &key.TokenPrefix, &permsRaw,
		&key.ExpiresAt, &key.LastUsedAt, &key.RevokedAt, &revokedReason, &key.CreatedAt, &key.UpdatedAt,
	); err != nil {
		return APIKey{}, err
	}
	key.Scope = authz.APIKeyScope(scopeRaw)
	if teamID.Valid {
		v := teamID.String
		key.TeamID = &v
	}
	if revokedReason.Valid {
		v := revokedReason.String
		key.RevokedReason = &v
	}
	perms, err := parseStoredAPIKeyPermissions(permsRaw)
	if err != nil {
		return APIKey{}, err
	}
	key.Permissions = perms
	return key, nil
}

func parseStoredAPIKeyPermissions(raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "[]" {
		return []string{}, nil
	}
	var perms []string
	if err := json.Unmarshal([]byte(trimmed), &perms); err != nil {
		return nil, err
	}
	if perms == nil {
		perms = []string{}
	}
	return perms, nil
}

// apiKeyAuditActor 返回 API Key 生命周期审计的主体类型与 ID（空 actor 记为 system）。
func apiKeyAuditActor(actorUserID string) (string, *string) {
	if strings.TrimSpace(actorUserID) == "" {
		return audit.ActorSystem, nil
	}
	id := actorUserID
	return audit.ActorUser, &id
}

func apiKeyAuditEntry(ctx context.Context, action, actorUserID, keyID, teamID string, details map[string]any) audit.Entry {
	actorType, actorID := apiKeyAuditActor(actorUserID)
	entry := audit.Entry{
		Action:       action,
		Outcome:      audit.OutcomeSuccess,
		ActorType:    actorType,
		ActorID:      actorID,
		ResourceType: string(audit.ResourceAPIKey),
		ResourceID:   keyID,
		Details:      details,
		RequestID:    httpx.RequestID(ctx),
	}
	if teamID != "" {
		t := teamID
		entry.TeamID = &t
	}
	return entry
}

// appendAPIKeyAuditTx 将 API Key 强制生命周期审计追加到业务事务；配置了 audit.Writer 时
// 写入失败返回 503 并回滚业务变更（fail-closed）。
func (s *Service) appendAPIKeyAuditTx(ctx context.Context, tx store.Tx, entry audit.Entry) *core.Error {
	if s.auditWriter == nil {
		return nil
	}
	if _, err := s.auditWriter.AppendTx(ctx, tx, entry); err != nil {
		return errServiceUnavailable(err)
	}
	return nil
}

func (s *Service) commitAPIKeyAuditTx(ctx context.Context, tx store.Tx, audited bool) error {
	if s.auditWriter != nil && audited {
		return s.auditWriter.Commit(ctx, tx)
	}
	return tx.Commit(ctx)
}

// CreateAPIKey 创建个人/团队 API Key。仅允许用户会话调用（由 API 路由与授权保证）。
// 团队密钥需签发人在该团队具备 membership:manage，且 permissions 非空、均为团队可持有
// 的静态目录动作并通过签发人当前团队权限上限；配置 audit.Writer 时审计
// auth.api_key.created 与业务变更同事务追加（失败回滚并返回 503）。
func (s *Service) CreateAPIKey(ctx context.Context, actorUserID string, in CreateAPIKeyInput) (APIKeyCreated, *core.Error) {
	if s == nil || s.db == nil {
		return APIKeyCreated{}, errServiceUnavailable(errors.New("identity: nil service"))
	}
	if s.auditWriter == nil {
		return APIKeyCreated{}, errServiceUnavailable(errors.New("identity: audit writer not configured"))
	}
	if strings.TrimSpace(actorUserID) == "" {
		return APIKeyCreated{}, core.New(core.CodeUnauthenticated)
	}
	name, nameFields := validateAPIKeyName(in.Name)
	fields := append([]core.FieldError(nil), nameFields...)

	scopeRaw := strings.TrimSpace(in.Scope)
	if scopeRaw == "" {
		scopeRaw = string(authz.APIKeyScopePersonal)
	}
	scope := authz.APIKeyScope(scopeRaw)
	switch scope {
	case authz.APIKeyScopePersonal, authz.APIKeyScopeTeam:
	default:
		fields = append(fields, core.FieldError{
			Field: "scope", Code: core.FieldUnsupportedValue, Message: "scope must be personal or team",
		})
	}

	var teamID string
	if in.TeamID != nil {
		teamID = strings.TrimSpace(*in.TeamID)
	}
	switch scope {
	case authz.APIKeyScopePersonal:
		if teamID != "" {
			fields = append(fields, core.FieldError{
				Field: "team_id", Code: core.FieldNotAllowed, Message: "team_id is not allowed for personal keys",
			})
		}
	case authz.APIKeyScopeTeam:
		if teamID == "" {
			fields = append(fields, core.FieldError{
				Field: "team_id", Code: core.FieldRequired, Message: "team_id is required for team keys",
			})
		} else if !core.ValidateUUIDv7(teamID) {
			fields = append(fields, core.FieldError{
				Field: "team_id", Code: core.FieldInvalidFormat, Message: "team_id must be a valid UUIDv7",
			})
		}
	}

	normalizedPerms := []string{}
	switch scope {
	case authz.APIKeyScopePersonal:
		if len(fields) == 0 {
			norm, err := authz.ValidateAPIKeyPermissions(authz.APIKeyScopePersonal, in.Permissions, nil)
			if err != nil {
				return APIKeyCreated{}, apiKeyPermissionError(err)
			}
			normalizedPerms = norm
			if normalizedPerms == nil {
				normalizedPerms = []string{}
			}
		}
	case authz.APIKeyScopeTeam:
		if len(in.Permissions) == 0 {
			fields = append(fields, core.FieldError{
				Field: "permissions", Code: core.FieldRequired, Message: authz.ErrEmptyPermissions.Error(),
			})
		} else if _, err := authz.ValidateTeamPermissionList(in.Permissions); err != nil {
			return APIKeyCreated{}, apiKeyPermissionError(err)
		}
	}
	if len(fields) > 0 {
		return APIKeyCreated{}, core.ValidationError(fields...)
	}

	// 团队密钥授权检查（在事务外执行，避免 SQLite 单连接重入；事务内再复核团队/成员）。
	if scope == authz.APIKeyScopeTeam {
		principal := apiKeySessionPrincipal(actorUserID)
		if err := s.apiKeyAuthz.AuthorizeTeamAction(ctx, principal, teamID, "membership:manage"); err != nil {
			return APIKeyCreated{}, mapAPIKeyAuthzError(err)
		}
		issuerPerms, err := s.apiKeyAuthz.EffectiveTeamPermissions(ctx, principal, teamID)
		if err != nil {
			return APIKeyCreated{}, mapAPIKeyAuthzError(err)
		}
		norm, err := authz.ValidateAPIKeyPermissions(authz.APIKeyScopeTeam, in.Permissions, issuerPerms)
		if err != nil {
			return APIKeyCreated{}, apiKeyPermissionError(err)
		}
		normalizedPerms = norm
		if normalizedPerms == nil {
			normalizedPerms = []string{}
		}
	}

	token, tokenHash, err := s.randomToken(APIKeyTokenPrefix)
	if err != nil {
		return APIKeyCreated{}, errInternal(err)
	}
	tokenPrefix := token[:APIKeyTokenDisplayLength]
	id, err := core.NewUUIDv7()
	if err != nil {
		return APIKeyCreated{}, errInternal(err)
	}
	keyID := id.String()

	tx, err := s.db.Begin(ctx, nil)
	if err != nil {
		return APIKeyCreated{}, errInternal(err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(ctx)
		}
	}()
	var (
		active  int64
		deleted core.Millis
	)
	err = tx.QueryRow(ctx, "SELECT is_active, deleted_at FROM users WHERE id = ?", actorUserID).Scan(&active, &deleted)
	if errors.Is(err, store.ErrNoRows) || (err == nil && (active != 1 || !deleted.IsZero())) {
		return APIKeyCreated{}, core.New(core.CodeUnauthenticated)
	}
	if err != nil {
		return APIKeyCreated{}, errInternal(err)
	}
	if scope == authz.APIKeyScopeTeam {
		lockSuffix := ""
		if s.db.Dialect() == store.DialectPostgres {
			lockSuffix = " FOR UPDATE"
		}
		var teamDeleted core.Millis
		err = tx.QueryRow(ctx, "SELECT deleted_at FROM teams WHERE id = ?"+lockSuffix, teamID).Scan(&teamDeleted)
		if errors.Is(err, store.ErrNoRows) || (err == nil && !teamDeleted.IsZero()) {
			return APIKeyCreated{}, core.New(core.CodeNotFound)
		}
		if err != nil {
			return APIKeyCreated{}, errInternal(err)
		}
		var member int
		err = tx.QueryRow(ctx, "SELECT 1 FROM team_members WHERE team_id = ? AND user_id = ?", teamID, actorUserID).Scan(&member)
		if errors.Is(err, store.ErrNoRows) {
			return APIKeyCreated{}, core.New(core.CodeForbidden)
		}
		if err != nil {
			return APIKeyCreated{}, errInternal(err)
		}
	}
	nowMS, err := s.currentMillis(ctx, tx)
	if err != nil {
		return APIKeyCreated{}, errInternal(err)
	}
	defaultExpires := nowMS + APIKeyDefaultTTL.Milliseconds()
	maxExpires := nowMS + APIKeyMaxTTL.Milliseconds()
	expiresAt := defaultExpires
	if in.ExpiresAt != nil {
		expiresAt = int64(*in.ExpiresAt)
		if expiresAt <= nowMS {
			return APIKeyCreated{}, core.ValidationError(core.FieldError{
				Field: "expires_at", Code: core.FieldOutOfRange, Message: "expires_at must be in the future",
			})
		}
		if expiresAt > maxExpires {
			return APIKeyCreated{}, core.ValidationError(core.FieldError{
				Field: "expires_at", Code: core.FieldOutOfRange, Message: "expires_at must not exceed 365 days",
			})
		}
	}

	var teamArg any
	if scope == authz.APIKeyScopeTeam {
		teamArg = teamID
	}
	permsJSON := normalizeAPIKeyPermissionsJSON(normalizedPerms)
	if _, err := tx.Exec(ctx,
		`INSERT INTO api_keys
			(id, scope, owner_user_id, team_id, name, token_prefix, token_hash, permissions,
			 expires_at, last_used_at, revoked_at, revoked_reason, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, ?, ?)`,
		keyID, string(scope), actorUserID, teamArg, name, tokenPrefix, tokenHash, permsJSON,
		expiresAt, nowMS, nowMS); err != nil {
		if errors.Is(err, store.ErrUniqueViolation) {
			return APIKeyCreated{}, core.New(core.CodeConflict)
		}
		return APIKeyCreated{}, errInternal(err)
	}
	details := map[string]any{
		"scope":        string(scope),
		"token_prefix": tokenPrefix,
	}
	if scope == authz.APIKeyScopeTeam {
		details["team_id"] = teamID
	} else {
		details["team_id"] = nil
	}
	entry := apiKeyAuditEntry(ctx, AuditActionAPIKeyCreated, actorUserID, keyID, teamID, details)
	if appErr := s.appendAPIKeyAuditTx(ctx, tx, entry); appErr != nil {
		return APIKeyCreated{}, appErr
	}
	if err := s.commitAPIKeyAuditTx(ctx, tx, true); err != nil {
		if errors.Is(err, store.ErrUniqueViolation) {
			return APIKeyCreated{}, core.New(core.CodeConflict)
		}
		return APIKeyCreated{}, errServiceUnavailable(err)
	}
	committed = true
	return APIKeyCreated{
		ID:            keyID,
		Scope:         scope,
		OwnerUserID:   actorUserID,
		TeamID:        nullableTeamID(teamID),
		Name:          name,
		TokenPrefix:   tokenPrefix,
		Token:         token,
		Permissions:   normalizedPerms,
		ExpiresAt:     core.Millis(expiresAt),
		RevokedReason: nil,
		CreatedAt:     core.Millis(nowMS),
		UpdatedAt:     core.Millis(nowMS),
	}, nil
}

func nullableTeamID(teamID string) *string {
	if teamID == "" {
		return nil
	}
	v := teamID
	return &v
}

// ListAPIKeys 返回调用者可见的 API Key 元数据（永不返回明文/token_hash）：
//   - 个人密钥：仅 owner 自己；
//   - 团队密钥：需要该团队 membership:manage（或平台通道具备 membership:manage）；
//     scope/team_id 过滤与偏移分页（默认 limit=50）。
func (s *Service) ListAPIKeys(ctx context.Context, actorUserID string, in ListAPIKeysInput) (APIKeyListData, *core.Error) {
	if s == nil || s.db == nil {
		return APIKeyListData{}, errServiceUnavailable(errors.New("identity: nil service"))
	}
	if strings.TrimSpace(actorUserID) == "" {
		return APIKeyListData{}, core.New(core.CodeUnauthenticated)
	}
	fields := make([]core.FieldError, 0, 3)
	scope := strings.TrimSpace(in.Scope)
	if scope != "" && scope != string(authz.APIKeyScopePersonal) && scope != string(authz.APIKeyScopeTeam) {
		fields = append(fields, core.FieldError{
			Field: "scope", Code: core.FieldUnsupportedValue, Message: "scope must be personal or team",
		})
	}
	teamID := strings.TrimSpace(in.TeamID)
	if teamID != "" && !core.ValidateUUIDv7(teamID) {
		fields = append(fields, core.FieldError{
			Field: "team_id", Code: core.FieldInvalidFormat, Message: "team_id must be a valid UUIDv7",
		})
	}
	if scope == string(authz.APIKeyScopePersonal) && teamID != "" {
		fields = append(fields, core.FieldError{
			Field: "team_id", Code: core.FieldConflict, Message: "team_id conflicts with scope=personal",
		})
	}
	limit := in.Limit
	if limit == 0 {
		limit = core.DefaultLimit
	}
	offset := in.Offset
	if limit < core.MinLimit || limit > core.MaxLimit {
		fields = append(fields, core.FieldError{
			Field: "limit", Code: core.FieldOutOfRange, Message: "must be between 1 and 200",
		})
	}
	if offset < 0 || offset > core.MaxOffset {
		fields = append(fields, core.FieldError{
			Field: "offset", Code: core.FieldOutOfRange, Message: "must be between 0 and 10000",
		})
	} else if limit >= core.MinLimit && offset > core.MaxOffsetPlusLimit-limit {
		fields = append(fields, core.FieldError{
			Field: "offset", Code: core.FieldOutOfRange, Message: "offset + limit must be <= 10000",
		})
	}
	if len(fields) > 0 {
		return APIKeyListData{}, core.ValidationError(fields...)
	}

	principal := apiKeySessionPrincipal(actorUserID)
	pageReq := core.OffsetPageRequest{Limit: limit, Offset: offset}
	empty := func() (APIKeyListData, *core.Error) {
		return APIKeyListData{
			Items:      []APIKey{},
			Pagination: core.NewOffsetPagination(pageReq, 0, 0),
		}, nil
	}

	var (
		where string
		args  []any
	)
	switch {
	case teamID != "":
		if err := s.apiKeyAuthz.AuthorizeTeamAction(ctx, principal, teamID, "membership:manage"); err != nil {
			return APIKeyListData{}, mapAPIKeyAuthzError(err)
		}
		where = "scope = ? AND team_id = ?"
		args = []any{string(authz.APIKeyScopeTeam), teamID}
	case scope == string(authz.APIKeyScopePersonal):
		where = "scope = ? AND owner_user_id = ?"
		args = []any{string(authz.APIKeyScopePersonal), actorUserID}
	case scope == string(authz.APIKeyScopeTeam):
		teamIDs, err := s.apiKeyAuthz.ManageableTeamIDs(ctx, principal, "membership:manage")
		if err != nil {
			return APIKeyListData{}, mapAPIKeyAuthzError(err)
		}
		if len(teamIDs) == 0 {
			return empty()
		}
		where, args = apiKeyTeamFilter(teamIDs)
	default:
		teamIDs, err := s.apiKeyAuthz.ManageableTeamIDs(ctx, principal, "membership:manage")
		if err != nil {
			return APIKeyListData{}, mapAPIKeyAuthzError(err)
		}
		if len(teamIDs) == 0 {
			where = "scope = ? AND owner_user_id = ?"
			args = []any{string(authz.APIKeyScopePersonal), actorUserID}
		} else {
			teamWhere, teamArgs := apiKeyTeamFilter(teamIDs)
			where = "((scope = ? AND owner_user_id = ?) OR " + teamWhere + ")"
			args = append([]any{string(authz.APIKeyScopePersonal), actorUserID}, teamArgs...)
		}
	}

	var total int64
	if err := s.db.QueryRow(ctx, "SELECT COUNT(*) FROM api_keys WHERE "+where, args...).Scan(&total); err != nil {
		return APIKeyListData{}, errInternal(err)
	}
	query := "SELECT " + apiKeySelectColumns + " FROM api_keys WHERE " + where +
		" ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?"
	pageArgs := append(append([]any(nil), args...), limit, offset)
	rows, err := s.db.Query(ctx, query, pageArgs...)
	if err != nil {
		return APIKeyListData{}, errInternal(err)
	}
	defer func() { _ = rows.Close() }()
	items := make([]APIKey, 0, limit)
	for rows.Next() {
		item, scanErr := scanAPIKey(rows)
		if scanErr != nil {
			return APIKeyListData{}, errInternal(scanErr)
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return APIKeyListData{}, errInternal(err)
	}
	return APIKeyListData{
		Items:      items,
		Pagination: core.NewOffsetPagination(pageReq, int(total), len(items)),
	}, nil
}

func apiKeyTeamFilter(teamIDs []string) (string, []any) {
	placeholders := make([]string, len(teamIDs))
	args := make([]any, len(teamIDs))
	for i, teamID := range teamIDs {
		placeholders[i] = "?"
		args[i] = teamID
	}
	return "scope = ? AND team_id IN (" + strings.Join(placeholders, ",") + ")",
		append([]any{string(authz.APIKeyScopeTeam)}, args...)
}

// RevokeAPIKey 吊销单个 API Key（保留历史行）。个人密钥仅 owner 可吊销；团队密钥需
// 该团队 membership:manage（平台通道或团队通道）。已吊销返回 409 CONFLICT。
func (s *Service) RevokeAPIKey(ctx context.Context, actorUserID, keyID string) *core.Error {
	if s == nil || s.db == nil {
		return errServiceUnavailable(errors.New("identity: nil service"))
	}
	if s.auditWriter == nil {
		return errServiceUnavailable(errors.New("identity: audit writer not configured"))
	}
	if strings.TrimSpace(actorUserID) == "" {
		return core.New(core.CodeUnauthenticated)
	}
	if !core.ValidateUUIDv7(keyID) {
		return core.New(core.CodeNotFound)
	}
	var (
		scopeRaw  string
		ownerID   string
		teamID    sql.NullString
		revokedAt core.Millis
		tokenPref string
	)
	err := s.db.QueryRow(ctx,
		"SELECT scope, owner_user_id, team_id, revoked_at, token_prefix FROM api_keys WHERE id = ?", keyID,
	).Scan(&scopeRaw, &ownerID, &teamID, &revokedAt, &tokenPref)
	if errors.Is(err, store.ErrNoRows) {
		return core.New(core.CodeNotFound)
	}
	if err != nil {
		return errInternal(err)
	}
	switch authz.APIKeyScope(scopeRaw) {
	case authz.APIKeyScopePersonal:
		if ownerID != actorUserID {
			return core.New(core.CodeNotFound)
		}
	case authz.APIKeyScopeTeam:
		if !teamID.Valid || teamID.String == "" {
			return core.New(core.CodeNotFound)
		}
		if err := s.apiKeyAuthz.AuthorizeTeamAction(ctx, apiKeySessionPrincipal(actorUserID), teamID.String, "membership:manage"); err != nil {
			return mapAPIKeyAuthzError(err)
		}
	default:
		return core.New(core.CodeNotFound)
	}

	tx, err := s.db.Begin(ctx, nil)
	if err != nil {
		return errInternal(err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(ctx)
		}
	}()
	lockSuffix := ""
	if s.db.Dialect() == store.DialectPostgres {
		lockSuffix = " FOR UPDATE"
	}
	var (
		curOwnerID   string
		curTeamID    sql.NullString
		curRevokedAt core.Millis
		curTokenPref string
		curScopeRaw  string
	)
	err = tx.QueryRow(ctx,
		"SELECT scope, owner_user_id, team_id, revoked_at, token_prefix FROM api_keys WHERE id = ?"+lockSuffix, keyID,
	).Scan(&curScopeRaw, &curOwnerID, &curTeamID, &curRevokedAt, &curTokenPref)
	if errors.Is(err, store.ErrNoRows) {
		return core.New(core.CodeNotFound)
	}
	if err != nil {
		return errInternal(err)
	}
	if !curRevokedAt.IsZero() {
		return core.New(core.CodeConflict)
	}
	if authz.APIKeyScope(curScopeRaw) == authz.APIKeyScopePersonal && curOwnerID != actorUserID {
		return core.New(core.CodeNotFound)
	}
	nowMS, err := s.currentMillis(ctx, tx)
	if err != nil {
		return errInternal(err)
	}
	res, err := tx.Exec(ctx,
		`UPDATE api_keys SET revoked_at = ?, revoked_reason = ?, updated_at = ?
		 WHERE id = ? AND revoked_at IS NULL`,
		nowMS, APIKeyRevokeReasonUser, nowMS, keyID)
	if err != nil {
		return errInternal(err)
	}
	if affected, affErr := res.RowsAffected(); affErr != nil || affected != 1 {
		return core.New(core.CodeConflict)
	}
	details := map[string]any{
		"scope":          curScopeRaw,
		"token_prefix":   curTokenPref,
		"revoked_reason": APIKeyRevokeReasonUser,
	}
	auditTeamID := ""
	if curTeamID.Valid && curTeamID.String != "" {
		auditTeamID = curTeamID.String
		details["team_id"] = auditTeamID
	} else {
		details["team_id"] = nil
	}
	entry := apiKeyAuditEntry(ctx, AuditActionAPIKeyRevoked, actorUserID, keyID, auditTeamID, details)
	if appErr := s.appendAPIKeyAuditTx(ctx, tx, entry); appErr != nil {
		return appErr
	}
	if err := s.commitAPIKeyAuditTx(ctx, tx, true); err != nil {
		return errServiceUnavailable(err)
	}
	committed = true
	return nil
}

// RevokeTeamAPIKeysTx 在调用方事务内吊销指定团队全部活跃团队密钥（revoked_reason=
// team_deleted）并保留历史行；仅完成吊销，不写审计。需要同事务批次审计的调用方
// （#59 团队删除）应调用 RevokeTeamAPIKeysWithAuditTx，或随后在同一事务内调用
// AppendTeamKeysRevokedAuditTx，再经 audit.Writer.Commit 提交以计入成功指标。
func (s *Service) RevokeTeamAPIKeysTx(ctx context.Context, tx store.Tx, teamID string, nowMS int64) ([]APIKey, error) {
	if tx == nil || teamID == "" {
		return nil, errors.New("identity: invalid team key revocation input")
	}
	lockSuffix := ""
	if s.db.Dialect() == store.DialectPostgres {
		lockSuffix = " FOR UPDATE"
	}
	rows, err := tx.Query(ctx,
		"SELECT "+apiKeySelectColumns+" FROM api_keys WHERE scope = ? AND team_id = ? AND revoked_at IS NULL ORDER BY id"+lockSuffix,
		string(authz.APIKeyScopeTeam), teamID)
	if err != nil {
		return nil, err
	}
	revoked := make([]APIKey, 0, 4)
	for rows.Next() {
		item, scanErr := scanAPIKey(rows)
		if scanErr != nil {
			_ = rows.Close()
			return nil, scanErr
		}
		revoked = append(revoked, item)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if len(revoked) == 0 {
		return revoked, nil
	}
	if _, err := tx.Exec(ctx,
		`UPDATE api_keys SET revoked_at = ?, revoked_reason = ?, updated_at = ?
		 WHERE scope = ? AND team_id = ? AND revoked_at IS NULL`,
		nowMS, APIKeyRevokeReasonTeamDeleted, nowMS, string(authz.APIKeyScopeTeam), teamID); err != nil {
		return nil, err
	}
	for i := range revoked {
		revoked[i].RevokedAt = core.Millis(nowMS)
		reason := APIKeyRevokeReasonTeamDeleted
		revoked[i].RevokedReason = &reason
		revoked[i].UpdatedAt = core.Millis(nowMS)
	}
	return revoked, nil
}

// AppendTeamKeysRevokedAuditTx 在调用方事务内逐条追加 auth.api_key.batch_revoked
// 审计（不含明文/hash），与团队删除/密钥吊销同事务原子提交或回滚；审计写入失败
// 返回错误（fail-closed）。要求已注入 audit.Writer。
func (s *Service) AppendTeamKeysRevokedAuditTx(ctx context.Context, tx store.Tx, actorUserID, teamID string, keys []APIKey) error {
	if len(keys) == 0 {
		return nil
	}
	if s == nil || s.auditWriter == nil {
		return errors.New("identity: audit writer unavailable")
	}
	for _, key := range keys {
		details := map[string]any{
			"scope":          string(key.Scope),
			"team_id":        teamID,
			"token_prefix":   key.TokenPrefix,
			"revoked_reason": APIKeyRevokeReasonTeamDeleted,
			"batch_size":     len(keys),
		}
		entry := apiKeyAuditEntry(ctx, AuditActionAPIKeyBatchRevoked, actorUserID, key.ID, teamID, details)
		if _, err := s.auditWriter.AppendTx(ctx, tx, entry); err != nil {
			return fmt.Errorf("identity: append team key revocation audit: %w", err)
		}
	}
	return nil
}

// RevokeTeamAPIKeysWithAuditTx 在单一调用方事务内完成团队全部活跃密钥吊销与逐条
// batch_revoked 审计追加；任一审计写入失败返回错误，调用方必须回滚整个事务
// （含团队删除），不得返回成功。供 #59 团队删除同事务复用。
func (s *Service) RevokeTeamAPIKeysWithAuditTx(ctx context.Context, tx store.Tx, actorUserID, teamID string, nowMS int64) ([]APIKey, error) {
	revoked, err := s.RevokeTeamAPIKeysTx(ctx, tx, teamID, nowMS)
	if err != nil || len(revoked) == 0 {
		return revoked, err
	}
	if err := s.AppendTeamKeysRevokedAuditTx(ctx, tx, actorUserID, teamID, revoked); err != nil {
		return nil, err
	}
	return revoked, nil
}

// RevokeTeamKeys 以独立事务吊销指定团队全部活跃团队密钥并逐条写批量吊销审计；
// 团队不存在返回 404。要求已注入 audit.Writer：吊销与审计同事务提交，任一审计
// 写入失败整体回滚并返回 503。
func (s *Service) RevokeTeamKeys(ctx context.Context, actorUserID, teamID string) (int64, *core.Error) {
	if s == nil || s.db == nil {
		return 0, errServiceUnavailable(errors.New("identity: nil service"))
	}
	if s.auditWriter == nil {
		return 0, errServiceUnavailable(errors.New("identity: audit writer not configured"))
	}
	if !core.ValidateUUIDv7(teamID) {
		return 0, core.New(core.CodeNotFound)
	}
	tx, err := s.db.Begin(ctx, nil)
	if err != nil {
		return 0, errInternal(err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(ctx)
		}
	}()
	var teamDeleted core.Millis
	err = tx.QueryRow(ctx, "SELECT deleted_at FROM teams WHERE id = ?", teamID).Scan(&teamDeleted)
	if errors.Is(err, store.ErrNoRows) {
		return 0, core.New(core.CodeNotFound)
	}
	if err != nil {
		return 0, errInternal(err)
	}
	nowMS, err := s.currentMillis(ctx, tx)
	if err != nil {
		return 0, errInternal(err)
	}
	revoked, err := s.RevokeTeamAPIKeysTx(ctx, tx, teamID, nowMS)
	if err != nil {
		return 0, errInternal(err)
	}
	audited := len(revoked) > 0
	if audited {
		if err := s.AppendTeamKeysRevokedAuditTx(ctx, tx, actorUserID, teamID, revoked); err != nil {
			return 0, errServiceUnavailable(err)
		}
	}
	if err := s.commitAPIKeyAuditTx(ctx, tx, audited); err != nil {
		if audited {
			return 0, errServiceUnavailable(err)
		}
		return 0, errInternal(err)
	}
	committed = true
	return int64(len(revoked)), nil
}

// APIKeyAuthenticator 实现 httpx.Authenticator 的 AuthMethodAPIKey 模式：
// 仅接受单一 Authorization: Bearer cnx_<43 字符>（scheme 大小写不敏感、单空格）；
// 格式非法直接拒绝且不查询数据库；按 token_hash 唯一索引查找后常量时间比较哈希，
// 再经共享 authzengine.APIKeyProvider 校验吊销/数据库时间过期/owner 活跃未删除/
// 团队密钥 owner 仍为团队成员且团队未删除；失败统一返回 ErrUnauthenticated。
type APIKeyAuthenticator struct {
	svc *Service
}

var _ httpx.Authenticator = (*APIKeyAuthenticator)(nil)

// NewAPIKeyAuthenticator 构造 API Key 认证器（与 identity.Service 共享 DB/provider）。
func NewAPIKeyAuthenticator(svc *Service) *APIKeyAuthenticator {
	return &APIKeyAuthenticator{svc: svc}
}

func (a *APIKeyAuthenticator) Authenticate(ctx context.Context, r *http.Request, _ httpx.RouteMeta, mode httpx.AuthMethod) (httpx.Principal, error) {
	if a == nil || a.svc == nil || a.svc.db == nil || a.svc.apiKeyProvider == nil {
		return httpx.Principal{}, httpx.ErrUnauthenticated
	}
	if mode != httpx.AuthMethodAPIKey || r == nil {
		return httpx.Principal{}, httpx.ErrUnauthenticated
	}
	token, ok := httpx.ParseBearerToken(r)
	if !ok || !httpx.IsValidAPIKeyToken(token) {
		return httpx.Principal{}, httpx.ErrUnauthenticated
	}
	expectedHash := HashToken(token)
	var (
		keyID      string
		storedHash string
	)
	err := a.svc.db.QueryRow(ctx, "SELECT id, token_hash FROM api_keys WHERE token_hash = ?", expectedHash).
		Scan(&keyID, &storedHash)
	if errors.Is(err, store.ErrNoRows) {
		return httpx.Principal{}, httpx.ErrUnauthenticated
	}
	if err != nil {
		return httpx.Principal{}, httpx.ErrUnauthenticated
	}
	if subtle.ConstantTimeCompare([]byte(expectedHash), []byte(storedHash)) != 1 {
		return httpx.Principal{}, httpx.ErrUnauthenticated
	}
	facts, err := a.svc.apiKeyProvider.ResolveAPIKey(ctx, keyID)
	if err != nil || facts.ID != keyID || facts.OwnerUserID == "" {
		return httpx.Principal{}, httpx.ErrUnauthenticated
	}
	a.touchLastUsed(ctx, keyID)
	return httpx.Principal{
		Method:      httpx.AuthMethodAPIKey,
		ActorType:   "api_key",
		ActorID:     keyID,
		PrincipalID: keyID,
	}, nil
}

// touchLastUsed 尽力而为更新 last_used_at：最多每 60 秒一次（条件更新），失败不影响认证。
func (a *APIKeyAuthenticator) touchLastUsed(ctx context.Context, keyID string) {
	expr := store.CurrentMillisExpr(a.svc.db.Dialect())
	if expr == "" {
		return
	}
	var nowMS int64
	if err := a.svc.db.QueryRow(ctx, "SELECT "+expr).Scan(&nowMS); err != nil {
		return
	}
	_, _ = a.svc.db.Exec(ctx,
		"UPDATE api_keys SET last_used_at = ? WHERE id = ? AND (last_used_at IS NULL OR last_used_at <= ?)",
		nowMS, keyID, nowMS-APIKeyLastUsedThrottle.Milliseconds())
}

// ValidateAPIKeyFromRequest 供测试/内部组件解析并校验 API Key 请求。
func (s *Service) ValidateAPIKeyFromRequest(ctx context.Context, r *http.Request) (httpx.Principal, error) {
	return NewAPIKeyAuthenticator(s).Authenticate(ctx, r, httpx.RouteMeta{}, httpx.AuthMethodAPIKey)
}

// GrantableTeamAPIKeyPermissions 返回签发人在指定团队可授予团队 API Key 的权限集合：
// 复用 CreateAPIKey 的团队授权与团队通道有效权限上限判定，并仅保留静态目录中
// 允许团队持有的动作（排除 `*`/平台专属动作与 config:share、secret:share）。
// 供 Web 页面渲染可勾选上限提示，不替代 service 创建时的逐次权限校验。
func (s *Service) GrantableTeamAPIKeyPermissions(ctx context.Context, actorUserID, teamID string) ([]string, *core.Error) {
	if s == nil || s.apiKeyAuthz == nil {
		return nil, errServiceUnavailable(errors.New("identity: api key authorizer unavailable"))
	}
	principal := apiKeySessionPrincipal(actorUserID)
	if err := s.apiKeyAuthz.AuthorizeTeamAction(ctx, principal, teamID, "membership:manage"); err != nil {
		return nil, mapAPIKeyAuthzError(err)
	}
	issuerPerms, err := s.apiKeyAuthz.EffectiveTeamPermissions(ctx, principal, teamID)
	if err != nil {
		return nil, mapAPIKeyAuthzError(err)
	}
	out := make([]string, 0, len(issuerPerms))
	for _, action := range authz.AllActions() {
		if action.TeamForbidden {
			continue
		}
		if authz.ValidatePermissionGrant(issuerPerms, []string{action.Expression()}) == nil {
			out = append(out, action.Expression())
		}
	}
	return out, nil
}

// APIKeyByID 返回单个 API Key 的安全元数据（不返回 token/hash）；不存在返回 404。
// 供测试/管理工具使用；HTTP 列表不暴露单条目接口。
func (s *Service) APIKeyByID(ctx context.Context, keyID string) (APIKey, *core.Error) {
	if s == nil || s.db == nil {
		return APIKey{}, errServiceUnavailable(errors.New("identity: nil service"))
	}
	if !core.ValidateUUIDv7(keyID) {
		return APIKey{}, core.New(core.CodeNotFound)
	}
	row := s.db.QueryRow(ctx, "SELECT "+apiKeySelectColumns+" FROM api_keys WHERE id = ?", keyID)
	key, err := scanAPIKey(row)
	if errors.Is(err, store.ErrNoRows) {
		return APIKey{}, core.New(core.CodeNotFound)
	}
	if err != nil {
		return APIKey{}, errInternal(err)
	}
	return key, nil
}

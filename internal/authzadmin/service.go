package authzadmin

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/imleafz/containix/internal/audit"
	"github.com/imleafz/containix/internal/authz"
	"github.com/imleafz/containix/internal/authzengine"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/store"
)

// AuditWriter 是本服务使用的 #66 审计写入器最小接口（*audit.Writer 满足）。
// 业务变更经 AppendTx 在同一事务内写入并在提交成功时经 Commit 计数；
// 事务外拒绝事件（403/对象 404）经 Record 独立同步写入，避免 SQLite 单连接重入死锁。
type AuditWriter interface {
	AppendTx(ctx context.Context, tx store.Tx, entry audit.Entry) (string, error)
	Commit(ctx context.Context, tx store.Tx) error
	Record(ctx context.Context, entry audit.Entry) (string, error)
}

type serviceOptions struct {
	audit             AuditWriter
	teamAPIKeyRevoker TeamAPIKeyRevoker
}

// Option 配置 Service。
type Option func(*serviceOptions)

// WithAuditWriter 注入审计写入器；未注入时仅执行业务变更（测试可注入记录器）。
func WithAuditWriter(w AuditWriter) Option {
	return func(o *serviceOptions) {
		if w != nil {
			o.audit = w
		}
	}
}

// TeamAPIKeyRevoker 是团队软删除事务内吊销团队 API Key 与批量吊销审计的最小接口。
// 由 #63 identity.Service.RevokeTeamAPIKeysWithAuditTx 直接实现：必须在调用方提供的
// 同一事务 tx 内吊销 teamID 对应的全部活跃团队密钥（revoked_reason=team_deleted，
// 保留历史行）并逐条追加 auth.api_key.batch_revoked 审计（不重复），返回被吊销密钥；
// 任一审计/数据库写入失败返回错误，调用方必须回滚整个团队删除事务并返回 503。
type TeamAPIKeyRevoker interface {
	RevokeTeamAPIKeysWithAuditTx(ctx context.Context, tx store.Tx, actorUserID, teamID string, nowMS int64) ([]identity.APIKey, error)
}

// WithTeamAPIKeyRevoker 注入团队删除时的 API Key 吊销钩子（组合根注入同一
// identity.Service 实例，共享 audit.Writer；未注入时 New 构造失败 fail-closed）。
func WithTeamAPIKeyRevoker(revoker TeamAPIKeyRevoker) Option {
	return func(o *serviceOptions) {
		if revoker != nil {
			o.teamAPIKeyRevoker = revoker
		}
	}
}

// Service 是团队/角色/环境授权/对象归属服务的统一入口。
type Service struct {
	db                store.DB
	engine            *authzengine.Engine
	audit             AuditWriter
	teamAPIKeyRevoker TeamAPIKeyRevoker
}

// New 构造服务；db 与 engine 必填（fail-closed）。构造时幂等物化三个平台内置
// 模板角色（platform_admin/platform_operator/platform_viewer），使 GET /roles 与
// 平台角色分配拥有稳定角色 ID；团队内置角色在创建团队时同事务物化。
func New(db store.DB, engine *authzengine.Engine, opts ...Option) (*Service, error) {
	if db == nil {
		return nil, errors.New("authzadmin: nil store")
	}
	if engine == nil {
		return nil, errors.New("authzadmin: nil authorizer engine")
	}
	o := serviceOptions{}
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	if o.teamAPIKeyRevoker == nil {
		return nil, errors.New("authzadmin: nil team API key revoker")
	}
	s := &Service{db: db, engine: engine, audit: o.audit, teamAPIKeyRevoker: o.teamAPIKeyRevoker}
	if err := s.ensurePlatformBuiltinRoles(context.Background()); err != nil {
		return nil, fmt.Errorf("authzadmin: provisioning built-in roles: %w", err)
	}
	return s, nil
}

// querier 是 store.DB 与 store.Tx 共用的最小 SQL 接口。
type querier interface {
	Exec(ctx context.Context, query string, args ...any) (store.Result, error)
	Query(ctx context.Context, query string, args ...any) (store.Rows, error)
	QueryRow(ctx context.Context, query string, args ...any) store.Row
}

func (s *Service) nowExpr() string { return store.CurrentMillisExpr(s.db.Dialect()) }

func (s *Service) dbNow(ctx context.Context, q querier) (int64, error) {
	expr := s.nowExpr()
	if expr == "" {
		return 0, store.ErrUnsupportedDialect
	}
	var now int64
	if err := q.QueryRow(ctx, "SELECT "+expr).Scan(&now); err != nil {
		return 0, err
	}
	return now, nil
}

func (s *Service) lockSuffix() string {
	if s.db.Dialect() == store.DialectPostgres {
		return " FOR UPDATE"
	}
	return ""
}

func errInternal(cause error) *core.Error {
	return core.New(core.CodeInternalError, core.WithCause(cause))
}

func errServiceUnavailable(cause error) *core.Error {
	return core.New(core.CodeServiceUnavailable, core.WithCause(cause))
}

func errNotFound() *core.Error { return core.New(core.CodeNotFound) }

func errConflict() *core.Error { return core.New(core.CodeConflict) }

func errForbidden() *core.Error { return core.New(core.CodeForbidden) }

func conflictReason(reason string) *core.Error {
	return core.New(core.CodeConflict, core.WithData(core.ReasonData{Reason: reason}))
}

// 业务冲突与保护规则的稳定 data.reason。
const (
	ReasonLastTeamOwner = "last_team_owner"
	ReasonRoleInUse     = "role_in_use"
)

// ParseIfMatch 解析 If-Match 头值列表为单个强 ETag（API 契约 §5.3 收紧语义：
// 仅接受单个强 ETag 精确匹配，拒绝弱标签、*、多值与逗号/空白/反斜杠）。
// present=false 表示缺失；present=true 且 ok=false 表示格式非法（412）。
func ParseIfMatch(values []string) (value string, present bool, ok bool) {
	if len(values) == 0 {
		return "", false, true
	}
	if len(values) != 1 {
		return "", true, false
	}
	raw := values[0]
	if len(raw) < 3 || raw[0] != '"' || raw[len(raw)-1] != '"' {
		return "", true, false
	}
	inner := raw[1 : len(raw)-1]
	if inner == "" || strings.ContainsAny(inner, "\"\\, \t\r\n") {
		return "", true, false
	}
	if strings.HasPrefix(raw, "W/") || strings.HasPrefix(raw, "w/") {
		return "", true, false
	}
	return raw, true, true
}

func parseStrongETagValue(raw string) (string, bool) {
	value, present, ok := ParseIfMatch([]string{raw})
	if !ok || !present {
		return "", false
	}
	return value, true
}

func etagMatches(want, got string) bool {
	if want == "" || got == "" || len(want) != len(got) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(want), []byte(got)) == 1
}

// computeETag 基于持久化状态字段计算强 ETag（不新增列；相同状态相同值）。
func computeETag(fields ...string) string {
	h := sha256.New()
	var lenBuf [8]byte
	for _, field := range fields {
		lenBuf = [8]byte{}
		n := uint64(len(field))
		for i := 7; i >= 0; i-- {
			lenBuf[i] = byte(n)
			n >>= 8
		}
		_, _ = h.Write(lenBuf[:])
		_, _ = h.Write([]byte(field))
	}
	return `"` + hex.EncodeToString(h.Sum(nil)) + `"`
}

func formatETag(fields ...string) string { return computeETag(fields...) }

func boolTag(v bool) string {
	if v {
		return "1"
	}
	return "0"
}

func intTag(v int64) string { return strconv.FormatInt(v, 10) }

// actorAuditFields 将主体映射为 #66 审计 actor_type/actor_id（不含会话/密钥明文）。
func actorAuditFields(p httpx.Principal) (string, *string) {
	switch p.Method {
	case httpx.AuthMethodSession:
		if p.ActorID != "" {
			id := p.ActorID
			return audit.ActorUser, &id
		}
		return audit.ActorUser, nil
	case httpx.AuthMethodAPIKey:
		if p.ActorID != "" {
			id := p.ActorID
			return audit.ActorAPIKey, &id
		}
		return audit.ActorAPIKey, nil
	default:
		return audit.ActorSystem, nil
	}
}

func (s *Service) auditEntry(
	ctx context.Context,
	actor httpx.Principal,
	action audit.Action,
	resourceType audit.ResourceType,
	resourceID string,
	teamID *string,
	envID *string,
	details map[string]any,
) audit.Entry {
	actorType, actorID := actorAuditFields(actor)
	entry := audit.Entry{
		Action:       string(action),
		ActorType:    actorType,
		ActorID:      actorID,
		ResourceType: string(resourceType),
		ResourceID:   resourceID,
		TeamID:       teamID,
		EnvID:        envID,
		Details:      details,
		RequestID:    httpx.RequestID(ctx),
	}
	if meta, ok := httpx.RouteMetaFromContext(ctx); ok && meta.ID != "" {
		if entry.Details == nil {
			entry.Details = map[string]any{}
		}
		entry.Details["route_id"] = meta.ID
	}
	return entry
}

// appendAuditTx 在业务事务内追加审计（未配置写入器时跳过）。
func (s *Service) appendAuditTx(ctx context.Context, tx store.Tx, entry audit.Entry) *core.Error {
	if s.audit == nil {
		return nil
	}
	if _, err := s.audit.AppendTx(ctx, tx, entry); err != nil {
		return errServiceUnavailable(err)
	}
	return nil
}

func (s *Service) commitTx(ctx context.Context, tx store.Tx, audited bool) error {
	if s.audit != nil && audited {
		return s.audit.Commit(ctx, tx)
	}
	return tx.Commit(ctx)
}

// deny 在事务外写入服务层拒绝审计（403 或对象层 404）并返回原错误；
// 审计写入失败按 fail-closed 返回 503。调用方必须保证此时没有打开的事务。
func (s *Service) deny(
	ctx context.Context,
	actor httpx.Principal,
	appErr *core.Error,
	reason string,
	teamID *string,
	envID *string,
) *core.Error {
	if appErr == nil {
		appErr = errForbidden()
	}
	if s.audit != nil {
		action := audit.ActionAuthorizationDenied
		if appErr.Code == core.CodeNotFound {
			action = audit.ActionObjectDenied
		}
		details := map[string]any{"reason": reason}
		entry := s.auditEntry(ctx, actor, action, audit.ResourceNone, "", teamID, envID, details)
		if _, err := s.audit.Record(ctx, entry); err != nil {
			return errServiceUnavailable(err)
		}
	}
	return appErr
}

func asCoreError(err error) *core.Error {
	if err == nil {
		return nil
	}
	if appErr, ok := core.AsError(err); ok && appErr != nil {
		return appErr
	}
	return core.New(core.CodeInternalError, core.WithCause(err))
}

// contextFor 构建当前请求的授权上下文；无效/停用/已删除主体 fail-closed 403。
func (s *Service) contextFor(ctx context.Context, actor httpx.Principal) (*authzengine.AuthzContext, *core.Error) {
	if !actor.Authenticated() {
		return nil, core.New(core.CodeUnauthenticated)
	}
	ac, err := s.engine.BuildContext(ctx, actor)
	if err != nil {
		return nil, errForbidden()
	}
	if ac == nil || !ac.Valid() {
		return nil, errForbidden()
	}
	return ac, nil
}

func (s *Service) requirePlatform(ctx context.Context, ac *authzengine.AuthzContext, action string) *core.Error {
	if err := ac.AuthorizePlatform(ctx, action); err != nil {
		return asCoreError(err)
	}
	return nil
}

func (s *Service) requireTeam(ctx context.Context, ac *authzengine.AuthzContext, teamID, action string) *core.Error {
	if err := ac.AuthorizeTeam(ctx, teamID, action); err != nil {
		return asCoreError(err)
	}
	return nil
}

func (s *Service) requireEnvironment(ctx context.Context, ac *authzengine.AuthzContext, envID, action string, level authz.ScopeLevel) *core.Error {
	if err := ac.AuthorizeEnvironment(ctx, envID, action, level); err != nil {
		return asCoreError(err)
	}
	return nil
}

// authorizeTeamGovernance 校验团队治理权限（membership:manage）：平台/团队通道动作，
// 另外允许该团队 role=owner 的成员会话兜底（团队 owner 定义见 team_members.role）。
func (s *Service) authorizeTeamGovernance(ctx context.Context, actor httpx.Principal, teamID string) (*authzengine.AuthzContext, *core.Error) {
	ac, appErr := s.contextFor(ctx, actor)
	if appErr != nil {
		return nil, appErr
	}
	err := ac.AuthorizeTeam(ctx, teamID, "membership:manage")
	if err == nil {
		return ac, nil
	}
	appErr = asCoreError(err)
	if appErr.Code == core.CodeNotFound {
		return nil, appErr
	}
	if actor.Method == httpx.AuthMethodSession {
		userID := ac.ActorUserID()
		if userID != "" {
			var role string
			qErr := s.db.QueryRow(ctx,
				`SELECT tm.role FROM team_members tm JOIN teams t ON t.id = tm.team_id
				 WHERE tm.team_id = ? AND tm.user_id = ? AND t.deleted_at IS NULL`,
				teamID, userID).Scan(&role)
			if qErr == nil && role == "owner" {
				return ac, nil
			}
			if qErr != nil && !errors.Is(qErr, store.ErrNoRows) {
				return nil, errInternal(qErr)
			}
		}
	}
	return nil, appErr
}

// teamGrantablePermissionSets 返回可覆盖团队角色/成员角色权限校验的单一通道权限集合：
// 拥有 membership:manage 的平台通道或拥有 membership:manage 的团队通道分别独立尝试，
// 不做跨通道并集；团队 owner 兜底时也返回其当前团队通道有效权限（可为空）。
func teamGrantablePermissionSets(ac *authzengine.AuthzContext, teamID string) [][]string {
	var candidates [][]string
	platform := ac.PlatformPermissions()
	if permissionListAllows(platform, "membership:manage") {
		candidates = append(candidates, platform)
	}
	if teamPerms, ok := ac.TeamPermissions(teamID); ok {
		if permissionListAllows(teamPerms, "membership:manage") {
			candidates = append(candidates, teamPerms)
		} else {
			// 团队 owner 兜底场景：即使尚未分配 membership:manage 角色，也不得凭空扩大
			// 权限；提供其现有团队权限作为上界（空集合只允许空权限角色）。
			candidates = append(candidates, teamPerms)
		}
	}
	if len(candidates) == 0 {
		candidates = append(candidates, []string{})
	}
	return candidates
}

func permissionListAllows(perms []string, action string) bool {
	for _, p := range perms {
		if p == authz.Wildcard || p == action {
			return true
		}
	}
	return false
}

func permissionSetsCover(candidates [][]string, permissions []string) error {
	if len(permissions) == 0 {
		return nil
	}
	var firstErr error
	for _, candidate := range candidates {
		err := authz.ValidatePermissionGrant(candidate, permissions)
		if err == nil {
			return nil
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	if firstErr == nil {
		firstErr = authz.ErrPermissionEscalation
	}
	return firstErr
}

func authzFieldError(field string, err error) core.FieldError {
	var validationErr *authz.ValidationError
	if errors.As(err, &validationErr) && validationErr != nil {
		return validationErr.FieldError(field)
	}
	return core.FieldError{Field: field, Code: core.FieldNotAllowed, Message: err.Error()}
}

func validationFrom(errs []core.FieldError) *core.Error {
	if len(errs) == 0 {
		return nil
	}
	return core.ValidationError(errs...)
}

var tagPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// NormalizeTag 归一化环境标签：去首尾空白、转小写并校验语法（1..64 字符，
// 首字符为字母/数字，其余允许小写字母、数字、点、下划线与连字符）。
func NormalizeTag(raw string) (string, bool) {
	normalized := strings.ToLower(strings.TrimSpace(raw))
	if !tagPattern.MatchString(normalized) {
		return "", false
	}
	return normalized, true
}

func validateNormalizedTags(field string, raw []string, max int) ([]string, []core.FieldError) {
	var fields []core.FieldError
	if len(raw) > max {
		fields = append(fields, core.FieldError{
			Field: field, Code: core.FieldTooLong, Message: "too many tags",
		})
	}
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		tag, ok := NormalizeTag(item)
		if !ok {
			fields = append(fields, core.FieldError{
				Field: field, Code: core.FieldInvalidFormat,
				Message: "tag must match [a-z0-9][a-z0-9._-]{0,63} after normalization",
			})
			continue
		}
		if seen[tag] {
			fields = append(fields, core.FieldError{
				Field: field, Code: core.FieldDuplicate, Message: "duplicate tag",
			})
			continue
		}
		seen[tag] = true
		out = append(out, tag)
	}
	sort.Strings(out)
	return out, fields
}

func validateUTF8Text(field, raw string, minRunes, maxRunes int, allowEmpty bool, trim bool) (string, *core.FieldError) {
	value := raw
	if trim {
		value = strings.TrimSpace(raw)
	}
	if value == "" && !allowEmpty {
		return "", &core.FieldError{Field: field, Code: core.FieldRequired, Message: "is required"}
	}
	if !utf8.ValidString(value) {
		return "", &core.FieldError{Field: field, Code: core.FieldInvalidFormat, Message: "must be valid UTF-8"}
	}
	for _, rn := range value {
		if unicode.IsControl(rn) {
			return "", &core.FieldError{Field: field, Code: core.FieldInvalidFormat, Message: "must not contain control characters"}
		}
	}
	count := utf8.RuneCountInString(value)
	if count < minRunes {
		code := core.FieldTooShort
		if minRunes == 1 {
			code = core.FieldRequired
		}
		return "", &core.FieldError{Field: field, Code: code, Message: "is too short"}
	}
	if maxRunes > 0 && count > maxRunes {
		return "", &core.FieldError{Field: field, Code: core.FieldTooLong, Message: "is too long"}
	}
	return value, nil
}

func validateTeamName(raw string) (string, *core.FieldError) {
	return validateUTF8Text("name", raw, 1, 100, false, true)
}

func validateDescription(raw string) (string, *core.FieldError) {
	return validateUTF8Text("description", raw, 0, 1000, true, true)
}

func validateRoleName(raw string) (string, *core.FieldError) {
	return validateUTF8Text("name", raw, 1, 100, false, true)
}

func validateRoleDescription(raw string) (string, *core.FieldError) {
	return validateUTF8Text("description", raw, 0, 1000, true, true)
}

func validateReason(raw string) (string, *core.FieldError) {
	return validateUTF8Text("reason", raw, 1, 500, false, true)
}

func validateUUIDField(field, raw string) *core.FieldError {
	if raw == "" {
		return &core.FieldError{Field: field, Code: core.FieldRequired, Message: "is required"}
	}
	if !core.ValidateUUIDv7(raw) {
		return &core.FieldError{Field: field, Code: core.FieldInvalidFormat, Message: "must be a UUIDv7"}
	}
	return nil
}

func validateSubjectType(raw string) (string, *core.FieldError) {
	switch raw {
	case "user", "team":
		return raw, nil
	default:
		if raw == "" {
			return "", &core.FieldError{Field: "subject_type", Code: core.FieldRequired, Message: "is required"}
		}
		return "", &core.FieldError{Field: "subject_type", Code: core.FieldUnsupportedValue, Message: "must be user or team"}
	}
}

func validateScopeLevelField(raw string) (authz.ScopeLevel, *core.FieldError) {
	if raw == "" {
		return "", &core.FieldError{Field: "permission", Code: core.FieldRequired, Message: "is required"}
	}
	level, err := authz.ParseScopeLevel(raw)
	if err != nil {
		fe := authzFieldError("permission", err)
		return "", &fe
	}
	return level, nil
}

func validateRoleIDList(raw []string) ([]string, []core.FieldError) {
	var fields []core.FieldError
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, id := range raw {
		if !core.ValidateUUIDv7(id) {
			fields = append(fields, core.FieldError{
				Field: "role_ids", Code: core.FieldInvalidFormat, Message: "role_ids must contain UUIDv7 values",
			})
			continue
		}
		if seen[id] {
			fields = append(fields, core.FieldError{
				Field: "role_ids", Code: core.FieldDuplicate, Message: "duplicate role id",
			})
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	sort.Strings(out)
	return out, fields
}

func normalizePage(limit, offset int) (int, int) {
	if limit <= 0 {
		limit = core.DefaultLimit
	}
	if limit > core.MaxLimit {
		limit = core.MaxLimit
	}
	if offset < 0 {
		offset = 0
	}
	return limit, offset
}

func nullStringPtr(ns sql.NullString) *string {
	if !ns.Valid {
		return nil
	}
	v := ns.String
	return &v
}

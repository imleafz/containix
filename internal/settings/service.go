package settings

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/store"
)

const (
	// AuditActionSettingsUpdate 是系统设置更新的强制审计动作名。
	AuditActionSettingsUpdate = "settings.update"
	// AuditResourceTypeSystemSettings / AuditResourceIDSystemSettings 是审计资源标识。
	AuditResourceTypeSystemSettings = "system_settings"
	AuditResourceIDSystemSettings   = "1"
	// AuditOutcomeSuccess 是成功审计结果。
	AuditOutcomeSuccess = "success"
	// AuditReasonUpdated 是成功更新的稳定原因分类。
	AuditReasonUpdated = "updated"
)

// AuditEvent 是 settings.Service 的最小强制审计事件（#66 审计落库接入前的中立契约）。
// Changes 仅包含脱敏后的字段路径（不含字段值、登录文案、路径或任何秘密）。
type AuditEvent struct {
	Action       string   `json:"action"`
	Outcome      string   `json:"outcome"`
	ActorType    string   `json:"actor_type"`
	ActorID      string   `json:"actor_id"`
	RequestID    string   `json:"request_id"`
	RouteID      string   `json:"route_id"`
	ResourceType string   `json:"resource_type"`
	ResourceID   string   `json:"resource_id"`
	Reason       string   `json:"reason"`
	Changes      []string `json:"changes"`
	Version      int64    `json:"version"`
}

// AuditRecorder 是 settings.Service 的强制审计钩子。实现方可使用传入的 store.Tx
// 与业务更新同事务写入（fail-closed）；#66 合入 internal/audit 后在组合根注入
// 适配器（见 docs/zh-CN/dev/gates.md 与 PR 说明）。返回错误时更新回滚。
type AuditRecorder interface {
	RecordSettingsUpdate(ctx context.Context, tx store.Tx, event AuditEvent) error
}

// AuditFunc 是 AuditRecorder 的函数适配器。
type AuditFunc func(ctx context.Context, tx store.Tx, event AuditEvent) error

// RecordSettingsUpdate 实现 AuditRecorder。
func (f AuditFunc) RecordSettingsUpdate(ctx context.Context, tx store.Tx, event AuditEvent) error {
	if f == nil {
		return nil
	}
	return f(ctx, tx, event)
}

// UpdateInput 是版本化设置更新输入（HTTP handler 与页面共用）。
type UpdateInput struct {
	// ExpectedVersion 是 If-Match 携带的当前 system_settings.version；
	// 0 表示缺失（返回 428 PRECONDITION_REQUIRED）。
	ExpectedVersion int64
	Patch           Patch
	// 审计上下文（由调用入口提供，服务不读取 HTTP 对象）。
	ActorType string
	ActorID   string
	RequestID string
	RouteID   string
}

// ErrInvalidIfMatch 表示 If-Match 不是单个强 ETag 十进制版本标签。
var ErrInvalidIfMatch = errors.New("settings: invalid If-Match header")

// ErrSettingsMissing 表示 system_settings 行缺失（模块门控 fail-closed 判据）。
var ErrSettingsMissing = errors.New("settings: system_settings row missing")

// Option 配置 settings.Service。
type Option func(*serviceOptions)

type serviceOptions struct {
	now    func() time.Time
	audit  AuditRecorder
	commit func(context.Context, store.Tx) error
}

// WithClock 注入时间源（测试使用；默认 time.Now）。
func WithClock(now func() time.Time) Option {
	return func(o *serviceOptions) {
		if now != nil {
			o.now = now
		}
	}
}

// WithAuditRecorder 注入 settings.update 强制审计钩子（nil 等价未接线）。
func WithAuditRecorder(rec AuditRecorder) Option {
	return func(o *serviceOptions) { o.audit = rec }
}

// WithCommitHook 注入事务提交钩子，使外部审计/指标写入器可在真正提交成功后计数
// （例如 audit.Writer.Commit）；nil 时直接调用 tx.Commit。
func WithCommitHook(fn func(context.Context, store.Tx) error) Option {
	return func(o *serviceOptions) { o.commit = fn }
}

// Service 是系统设置读取、版本化更新、公开投影与模块门控的统一 service。
type Service struct {
	db     store.DB
	now    func() time.Time
	audit  AuditRecorder
	commit func(context.Context, store.Tx) error
}

// NewService 构造系统设置服务；db 为 nil 时构造失败（fail-closed）。
func NewService(db store.DB, opts ...Option) (*Service, error) {
	if db == nil {
		return nil, errors.New("settings: nil store")
	}
	o := serviceOptions{now: time.Now}
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	return &Service{db: db, now: o.now, audit: o.audit, commit: o.commit}, nil
}

// New 是 NewService 的别名。
func New(db store.DB, opts ...Option) (*Service, error) { return NewService(db, opts...) }

func (s *Service) nowMillis() core.Millis {
	if s == nil || s.now == nil {
		return core.NowMillis()
	}
	return core.Millis(s.now().UnixNano() / int64(time.Millisecond))
}

// stored 是读取到的 system_settings 单行（或默认模式）。
type stored struct {
	found     bool
	version   int64
	document  Document
	updatedBy *string
	updatedAt *core.Millis
}

func (s *Service) readRow(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) store.Row
}) (stored, error) {
	var (
		version   int64
		raw       string
		updatedBy sql.NullString
		createdAt int64
		updatedAt int64
	)
	err := q.QueryRow(ctx,
		`SELECT version, document, updated_by, created_at, updated_at FROM system_settings WHERE id = 1`,
	).Scan(&version, &raw, &updatedBy, &createdAt, &updatedAt)
	if err != nil {
		if errors.Is(err, store.ErrNoRows) {
			return stored{found: false, version: 1, document: DefaultDocument()}, nil
		}
		return stored{}, err
	}
	doc, decodeErr := decodeDocument(raw)
	if decodeErr != nil {
		return stored{}, decodeErr
	}
	out := stored{
		found:    true,
		version:  version,
		document: doc,
	}
	if updatedBy.Valid {
		v := updatedBy.String
		out.updatedBy = &v
	}
	if updatedAt != 0 {
		m := core.Millis(updatedAt)
		out.updatedAt = &m
	}
	return out, nil
}

func (s *Service) load(ctx context.Context) (stored, error) {
	if s == nil || s.db == nil {
		return stored{}, errors.New("settings: service unavailable")
	}
	st, err := s.readRow(ctx, s.db)
	if err != nil {
		return stored{}, err
	}
	return st, nil
}

func viewOf(st stored) View {
	doc := st.document
	return View{
		Version:             st.version,
		SystemName:          doc.SystemName,
		LogoURL:             LogoURLFromPath(doc.LogoPath),
		LogoPath:            doc.LogoPath,
		DefaultLocale:       doc.DefaultLocale,
		RegistrationEnabled: doc.RegistrationEnabled,
		Theme:               doc.Theme,
		Login:               doc.Login,
		Security:            doc.Security,
		Agent:               doc.Agent,
		Modules:             doc.Modules,
		UpdatedBy:           st.updatedBy,
		UpdatedAt:           st.updatedAt,
	}
}

// Get 返回完整系统设置（缺失行返回默认文档模式，version=1；GET 不写库）。
func (s *Service) Get(ctx context.Context) (View, *core.Error) {
	st, err := s.load(ctx)
	if err != nil {
		return View{}, core.Wrap(core.CodeInternalError, err)
	}
	return viewOf(st), nil
}

// Public 返回公开设置固定 6 字段白名单投影（缺失行返回默认值；读取/解析失败 fail-closed）。
func (s *Service) Public(ctx context.Context) (Public, *core.Error) {
	st, err := s.load(ctx)
	if err != nil {
		return Public{}, core.Wrap(core.CodeInternalError, err)
	}
	return publicOf(st.document), nil
}

// Update 以 system_settings.version 乐观并发条件写更新完整设置文档。
// 缺失行在写事务内初始化为默认文档后按 version=1 继续比较；任何校验失败、
// 版本冲突或审计失败都回滚（不产生部分写入）。
func (s *Service) Update(ctx context.Context, in UpdateInput) (View, *core.Error) {
	if s == nil || s.db == nil {
		return View{}, core.New(core.CodeServiceUnavailable)
	}
	if in.ExpectedVersion <= 0 {
		return View{}, core.New(core.CodePreconditionRequired)
	}
	tx, err := s.db.Begin(ctx, nil)
	if err != nil {
		return View{}, core.Wrap(core.CodeInternalError, err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(ctx)
		}
	}()

	st, appErr := s.ensureRow(ctx, tx)
	if appErr != nil {
		return View{}, appErr
	}
	if in.ExpectedVersion != st.version {
		return View{}, versionConflict(st.version)
	}

	newDoc, fields, changes := applyPatch(st.document, in.Patch)
	if len(fields) > 0 {
		return View{}, core.ValidationError(fields...)
	}
	rawDoc, marshalErr := json.Marshal(newDoc)
	if marshalErr != nil {
		return View{}, core.Wrap(core.CodeInternalError, marshalErr)
	}
	newVersion := st.version + 1
	now := s.nowMillis()
	var updatedBy any
	if actorID := strings.TrimSpace(in.ActorID); actorID != "" {
		updatedBy = actorID
	}
	result, err := tx.Exec(ctx,
		`UPDATE system_settings SET version = ?, document = ?, updated_by = ?, updated_at = ? WHERE id = 1 AND version = ?`,
		newVersion, string(rawDoc), updatedBy, int64(now), st.version,
	)
	if err != nil {
		return View{}, core.Wrap(core.CodeInternalError, err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return View{}, core.Wrap(core.CodeInternalError, err)
	}
	if affected != 1 {
		// 条件写未命中（并发更新已提交）：读取当前版本返回 409 current_version。
		current := st.version
		var latest int64
		if scanErr := tx.QueryRow(ctx, `SELECT version FROM system_settings WHERE id = 1`).Scan(&latest); scanErr == nil {
			current = latest
		}
		return View{}, versionConflict(current)
	}

	if s.audit != nil {
		event := AuditEvent{
			Action:       AuditActionSettingsUpdate,
			Outcome:      AuditOutcomeSuccess,
			ActorType:    in.ActorType,
			ActorID:      in.ActorID,
			RequestID:    in.RequestID,
			RouteID:      in.RouteID,
			ResourceType: AuditResourceTypeSystemSettings,
			ResourceID:   AuditResourceIDSystemSettings,
			Reason:       AuditReasonUpdated,
			Changes:      append(make([]string, 0, len(changes)), changes...),
			Version:      newVersion,
		}
		if auditErr := s.audit.RecordSettingsUpdate(ctx, tx, event); auditErr != nil {
			return View{}, core.Wrap(core.CodeInternalError, auditErr)
		}
	}
	commit := s.commit
	if commit == nil {
		commit = func(ctx context.Context, tx store.Tx) error { return tx.Commit(ctx) }
	}
	if err := commit(ctx, tx); err != nil {
		return View{}, core.Wrap(core.CodeInternalError, err)
	}
	committed = true

	var updatedByOut *string
	if actorID := strings.TrimSpace(in.ActorID); actorID != "" {
		v := actorID
		updatedByOut = &v
	}
	updatedAt := now
	return viewOf(stored{
		found:     true,
		version:   newVersion,
		document:  newDoc,
		updatedBy: updatedByOut,
		updatedAt: &updatedAt,
	}), nil
}

// ensureRow 在写事务内读取当前行；缺失时插入默认文档（version=1）后重读。
func (s *Service) ensureRow(ctx context.Context, tx store.Tx) (stored, *core.Error) {
	st, err := s.readRow(ctx, tx)
	if err != nil {
		return stored{}, core.Wrap(core.CodeInternalError, err)
	}
	if st.found {
		return st, nil
	}
	raw, err := json.Marshal(DefaultDocument())
	if err != nil {
		return stored{}, core.Wrap(core.CodeInternalError, err)
	}
	now := s.nowMillis()
	_, err = tx.Exec(ctx,
		`INSERT INTO system_settings (id, version, document, updated_by, created_at, updated_at)
		 VALUES (1, 1, ?, NULL, ?, ?)
		 ON CONFLICT (id) DO NOTHING`,
		string(raw), int64(now), int64(now),
	)
	if err != nil {
		return stored{}, core.Wrap(core.CodeInternalError, err)
	}
	st, err = s.readRow(ctx, tx)
	if err != nil {
		return stored{}, core.Wrap(core.CodeInternalError, err)
	}
	if !st.found {
		return stored{}, core.New(core.CodeInternalError)
	}
	return st, nil
}

// SecuritySettings 实现 identity.SecuritySettingsProvider：从同一 service 读取
// 并校验 system_settings 文档的 security.* 开关（缺失行返回 ADR 0016 默认全 false；
// 读取失败或损坏文档返回错误，由 identity 映射为 503 fail-closed）。
func (s *Service) SecuritySettings(ctx context.Context) (identity.SecuritySettings, error) {
	st, err := s.load(ctx)
	if err != nil {
		return identity.SecuritySettings{}, err
	}
	return identity.SecuritySettings{
		RegistrationEnabled: st.document.Security.RegistrationEnabled,
		SingleSession:       st.document.Security.SingleSession,
		OTPEnabled:          st.document.Security.OTPEnabled,
	}, nil
}

var _ identity.SecuritySettingsProvider = (*Service)(nil)

// Enabled 实现 httpx.ModuleGate：未知模块键、读取失败、文档损坏或行缺失一律
// fail-closed（返回 false 与错误，由网关在认证/限流前映射为统一 404）。
func (s *Service) Enabled(ctx context.Context, module string) (bool, error) {
	if !IsKnownModuleKey(module) {
		return false, fmt.Errorf("settings: unknown module key %q", module)
	}
	st, err := s.load(ctx)
	if err != nil {
		return false, err
	}
	if !st.found {
		return false, ErrSettingsMissing
	}
	enabled, known := st.document.Modules.Enabled(module)
	if !known {
		return false, fmt.Errorf("settings: unknown module key %q", module)
	}
	return enabled, nil
}

func versionConflict(current int64) *core.Error {
	return core.New(core.CodeVersionConflict, core.WithData(core.CurrentVersionData{CurrentVersion: current}))
}

// FormatETag 返回 system_settings.version 的强 ETag（不带 W/）。
func FormatETag(version int64) string {
	return `"` + strconv.FormatInt(version, 10) + `"`
}

// ParseIfMatchVersion 解析 PATCH /api/v1/settings 的 If-Match 头语义：
//   - 缺失（无头）返回 (0,false,nil)，由 service 返回 428 PRECONDITION_REQUIRED；
//   - 多个头、弱 ETag、`*`、多值列表或非十进制版本强 ETag 返回 ErrInvalidIfMatch（412）；
//   - 合法强 ETag 返回版本号与 present=true（不匹配由 service 返回 409 VERSION_CONFLICT）。
func ParseIfMatchVersion(values []string) (version int64, present bool, err error) {
	if len(values) == 0 {
		return 0, false, nil
	}
	if len(values) != 1 {
		return 0, true, ErrInvalidIfMatch
	}
	raw := strings.TrimSpace(values[0])
	if len(raw) < 3 || raw[0] != '"' || raw[len(raw)-1] != '"' {
		return 0, true, ErrInvalidIfMatch
	}
	inner := raw[1 : len(raw)-1]
	if inner == "" || strings.HasPrefix(inner, "W/") || strings.ContainsAny(inner, ", \t\"") {
		return 0, true, ErrInvalidIfMatch
	}
	for i := 0; i < len(inner); i++ {
		if inner[i] < '0' || inner[i] > '9' {
			return 0, true, ErrInvalidIfMatch
		}
	}
	if inner[0] == '0' {
		return 0, true, ErrInvalidIfMatch
	}
	v, parseErr := strconv.ParseInt(inner, 10, 64)
	if parseErr != nil || v < 1 {
		return 0, true, ErrInvalidIfMatch
	}
	return v, true, nil
}

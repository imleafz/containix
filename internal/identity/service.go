package identity

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"

	"github.com/imleafz/containix/internal/audit"
	"github.com/imleafz/containix/internal/authzengine"
	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/crypto"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/store"
)

const (
	// DefaultKDFConcurrency 是并发口令哈希计算的默认信号量容量（与 Argon2id p=4 对齐）。
	DefaultKDFConcurrency     = 4
	roleTemplatePlatformAdmin = "platform_admin"
	roleNamePlatformAdmin     = "Platform Admin"
	firstUserAdvisoryLockKey  = int64(0x434f4e5458495801)
	dummyPasswordPlaintext    = "containix-dummy-password-v1"
)

// ErrSessionInvalid 表示会话令牌格式非法、不存在、已吊销、过期、空闲超时、用户失效或代际不匹配。
var ErrSessionInvalid = errors.New("identity: invalid session")

type serviceConfig struct {
	hasher         crypto.PasswordHasher
	settings       SecuritySettingsProvider
	mfa            MFAEvaluator
	audit          AuditSink
	random         func(int) ([]byte, error)
	kdfConcurrency int
	avatar         AvatarStore
	totp           TOTPVerifier
	builtinTOTP    bool
	auditWriter    AuditWriter
	apiKeyProvider authzengine.APIKeyProvider
	apiKeyAuthz    APIKeyTeamAuthorizer
}

// Option 配置 Service。
type Option func(*serviceConfig)

// WithPasswordHasher 覆盖口令哈希实现（测试/私有 provider 注入；默认使用 CryptoSuite 的 argon2id）。
func WithPasswordHasher(h crypto.PasswordHasher) Option {
	return func(c *serviceConfig) {
		if h != nil {
			c.hasher = h
		}
	}
}

// WithSecuritySettingsProvider 覆盖安全设置读取实现（#68 落地后可注入正式设置服务）。
func WithSecuritySettingsProvider(p SecuritySettingsProvider) Option {
	return func(c *serviceConfig) {
		if p != nil {
			c.settings = p
		}
	}
}

// WithMFAEvaluator 覆盖 MFA 需求判定实现（默认 StoreMFAEvaluator 读取 user_totp.enabled）。
func WithMFAEvaluator(e MFAEvaluator) Option {
	return func(c *serviceConfig) {
		if e != nil {
			c.mfa = e
		}
	}
}

// WithAuditSink 注入认证审计钩子（#66 审计持久化落地后接入）。
func WithAuditSink(s AuditSink) Option {
	return func(c *serviceConfig) {
		if s != nil {
			c.audit = s
		}
	}
}

// WithRandomBytes 覆盖随机源（默认 CryptoSuite.RandomBytes，失败 fail-closed）。
func WithRandomBytes(fn func(int) ([]byte, error)) Option {
	return func(c *serviceConfig) {
		if fn != nil {
			c.random = fn
		}
	}
}

// WithKDFConcurrency 设置并发口令哈希/验证信号量容量（默认 4）。
func WithKDFConcurrency(n int) Option {
	return func(c *serviceConfig) {
		if n > 0 {
			c.kdfConcurrency = n
		}
	}
}

// WithAvatarStore 注入共享存储实现（生产组合根注入 internal/storage.Store）。
// 未注入时所有头像写入/删除/读取按 503 fail-closed，资料读写与自助改密不依赖头像存储。
func WithAvatarStore(s AvatarStore) Option {
	return func(c *serviceConfig) {
		if s != nil {
			c.avatar = s
		}
	}
}

// WithTOTPVerifier 注入 TOTP 校验实现（生产组合根可通过 WithBuiltinTOTPVerifier
// 使用同包实现，或注入自定义 TOTPVerifier）；未注入且 security.otp_enabled=true
// 且用户已启用 TOTP 时，自助改密按 503 fail-closed。
func WithTOTPVerifier(v TOTPVerifier) Option {
	return func(c *serviceConfig) {
		if v != nil {
			c.totp = v
		}
	}
}

// WithBuiltinTOTPVerifier 将 Service 自身的 TOTP 校验实现注入为 TOTPVerifier
// （生产组合根与启用 TOTP 的测试使用；未注入其他自定义 verifier 时生效）。
func WithBuiltinTOTPVerifier() Option {
	return func(c *serviceConfig) {
		c.builtinTOTP = true
	}
}

// AuditWriter 是 #66 审计写入器的最小接口（*audit.Writer 实现）：
// AppendTx 在业务事务内追加审计，Commit 提交并计数，Record 独立写入拒绝事件。
type AuditWriter interface {
	AppendTx(ctx context.Context, tx store.Tx, entry audit.Entry) (string, error)
	Commit(ctx context.Context, tx store.Tx) error
	Record(ctx context.Context, entry audit.Entry) (string, error)
}

// WithAuditWriter 注入 #66 审计写入器：用户管理写操作、管理员重置密码与 API Key
// 生命周期（创建/吊销/团队批量吊销）在同一事务内追加 audit_logs（fail-closed，
// 审计失败回滚业务并返回 503）；API Key 生命周期在未注入 Writer 时拒绝执行（503）。
func WithAuditWriter(w AuditWriter) Option {
	return func(c *serviceConfig) {
		if w != nil {
			c.auditWriter = w
		}
	}
}

// Service 是本地认证与不透明会话服务，同时实现 httpx.Authenticator（session 模式）、
// httpx.SessionCookieCleaner 与 /api/v1/auth/* 所需的 CSRF/审计辅助。
type Service struct {
	db             store.DB
	suite          crypto.CryptoSuite
	hasher         crypto.PasswordHasher
	settings       SecuritySettingsProvider
	mfa            MFAEvaluator
	audit          AuditSink
	random         func(int) ([]byte, error)
	csrf           *CSRFResolver
	kdfSem         chan struct{}
	dummy          string
	avatar         AvatarStore
	totp           TOTPVerifier
	auditWriter    AuditWriter
	apiKeyProvider authzengine.APIKeyProvider
	apiKeyAuthz    APIKeyTeamAuthorizer
}

var (
	_ httpx.Authenticator        = (*Service)(nil)
	_ httpx.SessionCookieCleaner = (*Service)(nil)
)

// New 构造身份/认证服务并预计算同参数 dummy Argon2id 哈希（抗枚举）。
// db 与 suite 必填；默认从 suite.PasswordHasher("argon2id") 获取口令哈希能力。
func New(db store.DB, suite crypto.CryptoSuite, opts ...Option) (*Service, error) {
	if db == nil {
		return nil, errors.New("identity: nil store")
	}
	if suite == nil {
		return nil, errors.New("identity: nil crypto suite")
	}
	cfg := serviceConfig{
		settings:       StoreSecuritySettingsProvider{DB: db},
		mfa:            StoreMFAEvaluator{DB: db},
		random:         suite.RandomBytes,
		kdfConcurrency: DefaultKDFConcurrency,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.hasher == nil {
		hasher, err := suite.PasswordHasher(crypto.AlgArgon2id)
		if err != nil {
			return nil, fmt.Errorf("identity: argon2id password hasher unavailable: %w", err)
		}
		cfg.hasher = hasher
	}
	if cfg.kdfConcurrency <= 0 {
		cfg.kdfConcurrency = DefaultKDFConcurrency
	}
	if cfg.random == nil {
		return nil, errors.New("identity: nil random source")
	}
	csrfResolver, err := NewCSRFResolver(cfg.random)
	if err != nil {
		return nil, err
	}
	s := &Service{
		db:             db,
		suite:          suite,
		hasher:         cfg.hasher,
		settings:       cfg.settings,
		mfa:            cfg.mfa,
		audit:          cfg.audit,
		random:         cfg.random,
		csrf:           csrfResolver,
		kdfSem:         make(chan struct{}, cfg.kdfConcurrency),
		avatar:         cfg.avatar,
		totp:           cfg.totp,
		auditWriter:    cfg.auditWriter,
		apiKeyProvider: cfg.apiKeyProvider,
		apiKeyAuthz:    cfg.apiKeyAuthz,
	}
	dummy, err := cfg.hasher.Hash([]byte(dummyPasswordPlaintext))
	if err != nil {
		return nil, fmt.Errorf("identity: precompute dummy password hash: %w", err)
	}
	if dummy == "" {
		return nil, errors.New("identity: empty dummy password hash")
	}
	s.dummy = dummy
	if s.totp == nil && cfg.builtinTOTP {
		s.totp = s
	}
	if err := s.configureAPIKeys(db, cfg.apiKeyProvider, cfg.apiKeyAuthz); err != nil {
		return nil, err
	}
	return s, nil
}

// KDFConcurrency 返回当前口令哈希并发上限（供测试/诊断）。
func (s *Service) KDFConcurrency() int { return cap(s.kdfSem) }

type querier interface {
	Exec(ctx context.Context, query string, args ...any) (store.Result, error)
	Query(ctx context.Context, query string, args ...any) (store.Rows, error)
	QueryRow(ctx context.Context, query string, args ...any) store.Row
}

func (s *Service) nowExpr() string { return store.CurrentMillisExpr(s.db.Dialect()) }

func errInternal(cause error) *core.Error {
	return core.New(core.CodeInternalError, core.WithCause(cause))
}

func errServiceUnavailable(cause error) *core.Error {
	return core.New(core.CodeServiceUnavailable, core.WithCause(cause))
}

func invalidCredentialsError() *core.Error {
	return core.New(core.CodeUnauthenticated)
}

// credentialSnapshot 记录口令验证通过时的用户口令/代际快照。签发会话或 MFA 挑战前
// 必须在同一事务内锁定用户行并重新读取比对：任何并发改密、管理员重置、停用或
// TOTP 变化都会使快照失效（回滚并返回 UNAUTHENTICATED），避免旧口令验证结果
// 在改密提交之后被用于签发仍有效的新会话。
type credentialSnapshot struct {
	passwordHash      string
	passwordChangedAt core.Millis
	sessionGeneration int64
}

func (s *Service) verifyCredentialSnapshotTx(ctx context.Context, tx store.Tx, userID string, expected *credentialSnapshot) *core.Error {
	if expected == nil {
		return nil
	}
	suffix := ""
	if s.db.Dialect() == store.DialectPostgres {
		suffix = " FOR UPDATE"
	}
	var (
		hash       string
		changedAt  core.Millis
		generation int64
	)
	err := tx.QueryRow(ctx,
		"SELECT password_hash, password_changed_at, session_generation FROM users WHERE id = ? AND is_active = 1 AND deleted_at IS NULL"+suffix,
		userID).Scan(&hash, &changedAt, &generation)
	if errors.Is(err, store.ErrNoRows) {
		return invalidCredentialsError()
	}
	if err != nil {
		return errInternal(err)
	}
	if hash != expected.passwordHash || changedAt != expected.passwordChangedAt || generation != expected.sessionGeneration {
		return invalidCredentialsError()
	}
	return nil
}

func (s *Service) recordLoginFailure(ctx context.Context) error {
	return s.recordAudit(ctx, AuditEvent{
		Action: "auth.login.failed", Outcome: "failure", ActorType: "anonymous",
		Details: map[string]any{"reason": "invalid_credentials"},
	})
}

func (s *Service) loginFailure(ctx context.Context) (LoginResult, *core.Error) {
	if err := s.recordLoginFailure(ctx); err != nil {
		return LoginResult{}, errServiceUnavailable(err)
	}
	return LoginResult{}, invalidCredentialsError()
}

func registrationDisabledError() *core.Error {
	return core.New(core.CodeFeatureDisabled)
}

func invalidReasonError() *core.Error {
	return core.ValidationError(core.FieldError{
		Field: "reason", Code: core.FieldNotAllowed, Message: "unsupported session revocation reason",
	})
}

func (s *Service) acquireKDF(ctx context.Context) *core.Error {
	select {
	case s.kdfSem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return errServiceUnavailable(ctx.Err())
	}
}

func (s *Service) releaseKDF() { <-s.kdfSem }

func (s *Service) hashPassword(ctx context.Context, password string) (string, *core.Error) {
	if appErr := s.acquireKDF(ctx); appErr != nil {
		return "", appErr
	}
	defer s.releaseKDF()
	encoded, err := s.hasher.Hash([]byte(password))
	if err != nil {
		return "", errInternal(err)
	}
	return encoded, nil
}

// verifyPassword 在并发信号量内验证口令。任何哈希格式/算法错误均按验证失败处理（401 fail-closed）。
func (s *Service) verifyPassword(ctx context.Context, password []byte, encoded string) (bool, bool, *core.Error) {
	if appErr := s.acquireKDF(ctx); appErr != nil {
		return false, false, appErr
	}
	defer s.releaseKDF()
	ok, needsRehash, err := s.hasher.Verify(password, encoded)
	if err != nil {
		if errors.Is(err, crypto.ErrPasswordTooLong) {
			return false, false, nil
		}
		return false, false, nil
	}
	return ok, needsRehash, nil
}

func (s *Service) verifyDummyPassword(ctx context.Context, password []byte) *core.Error {
	_, _, appErr := s.verifyPassword(ctx, password, s.dummy)
	return appErr
}

func (s *Service) randomToken(prefix string) (string, string, error) {
	raw, err := s.random(tokenRandomBytes)
	if err != nil {
		return "", "", errors.New("identity: random source failed")
	}
	if len(raw) != tokenRandomBytes {
		return "", "", errors.New("identity: random source returned wrong length")
	}
	token := prefix + base64.RawURLEncoding.EncodeToString(raw)
	return token, HashToken(token), nil
}

func (s *Service) recordAudit(ctx context.Context, event AuditEvent) error {
	if s.audit == nil {
		return nil
	}
	if event.RequestID == "" {
		event.RequestID = httpx.RequestID(ctx)
	}
	if event.Details != nil {
		copied := make(map[string]any, len(event.Details))
		for k, v := range event.Details {
			copied[k] = v
		}
		event.Details = copied
	}
	return s.audit.Record(ctx, event)
}

func (s *Service) loadSettings(ctx context.Context) (SecuritySettings, *core.Error) {
	settings, err := s.settings.SecuritySettings(ctx)
	if err != nil {
		return SecuritySettings{}, errServiceUnavailable(err)
	}
	return settings, nil
}

// currentMillis 单次读取数据库当前 UTC 毫秒时间；同一事务/同一语句的多个时间列必须复用
// 该绑定值，避免 PostgreSQL clock_timestamp() 在同一语句内跨毫秒产生抖动。
func (s *Service) currentMillis(ctx context.Context, q querier) (int64, error) {
	var now int64
	if err := q.QueryRow(ctx, "SELECT "+s.nowExpr()).Scan(&now); err != nil {
		return 0, err
	}
	return now, nil
}

func (s *Service) countUsers(ctx context.Context, q querier) (int64, error) {
	var n int64
	if err := q.QueryRow(ctx, "SELECT COUNT(*) FROM users").Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

func (s *Service) lockFirstUserTx(ctx context.Context, tx store.Tx) error {
	if s.db.Dialect() != store.DialectPostgres {
		return nil
	}
	// SQLite 写事务使用 BEGIN IMMEDIATE 已串行化；PostgreSQL 用事务级 advisory lock
	// 串行化“首用户/注册开关”判定与插入，避免并发首注册产生两个平台管理员。
	_, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(?)", firstUserAdvisoryLockKey)
	return err
}

// Register 创建本地用户。规则：
//   - 数据库中尚无任何用户（含已软删除）时允许首用户引导注册，且首用户自动获得内置
//     platform_admin 角色与 `*` 权限；该路径不受 registration_enabled=false 阻断；
//   - 非首用户仅在 system_settings.security.registration_enabled=true 时允许注册（否则
//     403 FEATURE_DISABLED）；
//   - 邮箱归一化小写且唯一（冲突 409 CONFLICT）；口令按 §3.1 策略校验；
//   - 注册不自动签发会话（不设置 Cookie），登录需调用 Login。
func (s *Service) Register(ctx context.Context, in RegisterInput) (RegisterResult, *core.Error) {
	fields := make([]core.FieldError, 0, 4)
	email, ok := NormalizeEmail(in.Email)
	if !ok {
		fields = append(fields, core.FieldError{
			Field: "email", Code: core.FieldInvalidFormat, Message: "must be a valid email address",
		})
	}
	fields = append(fields, passwordPolicyFields(in.Password)...)
	displayName, nameFields := validateDisplayName(in.DisplayName)
	fields = append(fields, nameFields...)
	if len(fields) > 0 {
		return RegisterResult{}, core.ValidationError(fields...)
	}

	settings, appErr := s.loadSettings(ctx)
	if appErr != nil {
		return RegisterResult{}, appErr
	}
	count, err := s.countUsers(ctx, s.db)
	if err != nil {
		return RegisterResult{}, errInternal(err)
	}
	if count > 0 && !settings.RegistrationEnabled {
		return RegisterResult{}, registrationDisabledError()
	}

	passwordHash, appErr := s.hashPassword(ctx, in.Password)
	if appErr != nil {
		return RegisterResult{}, appErr
	}

	tx, err := s.db.Begin(ctx, nil)
	if err != nil {
		return RegisterResult{}, errInternal(err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(ctx)
		}
	}()
	if err := s.lockFirstUserTx(ctx, tx); err != nil {
		return RegisterResult{}, errInternal(err)
	}
	count, err = s.countUsers(ctx, tx)
	if err != nil {
		return RegisterResult{}, errInternal(err)
	}
	firstUser := count == 0
	if !firstUser && !settings.RegistrationEnabled {
		return RegisterResult{}, registrationDisabledError()
	}

	uid, err := core.NewUUIDv7()
	if err != nil {
		return RegisterResult{}, errInternal(err)
	}
	userID := uid.String()
	nowMS, err := s.currentMillis(ctx, tx)
	if err != nil {
		return RegisterResult{}, errInternal(err)
	}
	if _, err := tx.Exec(ctx,
		`INSERT INTO users (id, email, display_name, password_hash, session_generation, is_active, avatar_key, last_login_at, password_changed_at, created_at, updated_at, deleted_at)
			VALUES (?, ?, ?, ?, 1, 1, NULL, NULL, ?, ?, ?, NULL)`,
		userID, email, displayName, passwordHash, nowMS, nowMS, nowMS); err != nil {
		if errors.Is(err, store.ErrUniqueViolation) {
			return RegisterResult{}, core.New(core.CodeConflict)
		}
		return RegisterResult{}, errInternal(err)
	}
	if firstUser {
		if err := s.provisionPlatformAdminTx(ctx, tx, userID, nowMS); err != nil {
			return RegisterResult{}, errInternal(err)
		}
	}
	rec, err := s.findUserByIDWith(ctx, tx, userID)
	if err != nil {
		return RegisterResult{}, errInternal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		return RegisterResult{}, errInternal(err)
	}
	committed = true

	if err := s.recordAudit(ctx, AuditEvent{
		Action:       "auth.register",
		Outcome:      "success",
		ActorType:    "user",
		ActorID:      userID,
		ResourceType: "user",
		ResourceID:   userID,
		Details:      map[string]any{"first_user": firstUser},
	}); err != nil {
		return RegisterResult{}, errServiceUnavailable(err)
	}
	return RegisterResult{User: rec.public(), FirstUser: firstUser}, nil
}

func (s *Service) provisionPlatformAdminTx(ctx context.Context, tx store.Tx, userID string, nowMS int64) error {
	var roleID string
	err := tx.QueryRow(ctx, "SELECT id FROM roles WHERE team_id IS NULL AND template_key = ?", roleTemplatePlatformAdmin).Scan(&roleID)
	if errors.Is(err, store.ErrNoRows) {
		rid, genErr := core.NewUUIDv7()
		if genErr != nil {
			return genErr
		}
		roleID = rid.String()
		if _, err := tx.Exec(ctx,
			`INSERT INTO roles (id, team_id, template_key, name, description, is_builtin, created_at, updated_at)
				VALUES (?, NULL, ?, ?, '', 1, ?, ?)`,
			roleID, roleTemplatePlatformAdmin, roleNamePlatformAdmin, nowMS, nowMS); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx,
		"INSERT INTO role_permissions (role_id, permission) VALUES (?, '*') ON CONFLICT DO NOTHING", roleID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx,
		"INSERT INTO user_roles (user_id, role_id, assigned_by, created_at) VALUES (?, ?, NULL, ?) ON CONFLICT DO NOTHING",
		userID, roleID, nowMS); err != nil {
		return err
	}
	return nil
}

// Login 执行本地口令登录：
//   - 邮箱归一化查找；用户不存在/停用/软删除/SSO 空口令/口令错误统一执行同参数 dummy
//     或真实 Argon2id 验证并返回相同 401（不泄露账户状态）；
//   - 验证成功且参数低于当前默认值时在事务外重新哈希并条件更新 password_hash；
//   - otp_enabled=true 且用户已启用 TOTP 时不创建会话，签发 mfa_login 挑战（5 分钟）
//     并返回 ChallengeToken（Cookie 与响应均由 handler 设置）；
//   - 否则创建全新会话并写入 last_login_at；single_session=true 时同事务吊销其他活跃会话。
func (s *Service) Login(ctx context.Context, rawEmail, password string) (LoginResult, *core.Error) {
	if appErr := validateLoginPassword(password); appErr != nil {
		return LoginResult{}, appErr
	}
	settings, appErr := s.loadSettings(ctx)
	if appErr != nil {
		return LoginResult{}, appErr
	}

	normalized, validEmail := NormalizeEmail(rawEmail)
	var rec userRecord
	found := false
	if validEmail {
		foundRec, err := s.findUserByEmail(ctx, s.db, normalized)
		if err == nil {
			rec = foundRec
			found = true
		} else if !errors.Is(err, store.ErrNoRows) {
			return LoginResult{}, errInternal(err)
		}
	}
	if !found || !rec.IsActive || !rec.DeletedAt.IsZero() || rec.PasswordHash == "" {
		if appErr := s.verifyDummyPassword(ctx, []byte(password)); appErr != nil {
			return LoginResult{}, appErr
		}
		return s.loginFailure(ctx)
	}

	ok, needsRehash, appErr := s.verifyPassword(ctx, []byte(password), rec.PasswordHash)
	if appErr != nil {
		return LoginResult{}, appErr
	}
	if !ok {
		return s.loginFailure(ctx)
	}
	expected := &credentialSnapshot{
		passwordHash:      rec.PasswordHash,
		passwordChangedAt: rec.PasswordChangedAt,
		sessionGeneration: rec.SessionGeneration,
	}
	if needsRehash {
		if newHash, hErr := s.hashPassword(ctx, password); hErr == nil {
			if nowMS, nowErr := s.currentMillis(ctx, s.db); nowErr == nil {
				res, execErr := s.db.Exec(ctx,
					"UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ? AND password_hash = ? AND deleted_at IS NULL",
					newHash, nowMS, rec.ID, rec.PasswordHash)
				if execErr == nil {
					if affected, affErr := res.RowsAffected(); affErr == nil && affected == 1 {
						expected.passwordHash = newHash
					}
				}
			}
		}
	}

	if settings.OTPEnabled {
		requiresMFA, err := s.mfa.RequiresMFA(ctx, rec.ID)
		if err != nil {
			return LoginResult{}, errServiceUnavailable(err)
		}
		if requiresMFA {
			token, expiresAt, appErr := s.issueMFAChallenge(ctx, rec.ID, expected)
			if appErr != nil {
				if appErr.Code == core.CodeUnauthenticated {
					return s.loginFailure(ctx)
				}
				return LoginResult{}, appErr
			}
			if err := s.recordAudit(ctx, AuditEvent{
				Action: "auth.login.mfa_required", Outcome: "success", ActorType: "user", ActorID: rec.ID,
				ResourceType: "user", ResourceID: rec.ID,
				Details: map[string]any{"reason": "mfa_required"},
			}); err != nil {
				return LoginResult{}, errServiceUnavailable(err)
			}
			return LoginResult{
				User: rec.public(), MFARequired: true, ChallengeToken: token, ChallengeExpiresAt: expiresAt,
			}, nil
		}
	}

	session, appErr := s.createSessionForUser(ctx, rec.ID, settings.SingleSession, true, expected)
	if appErr != nil {
		if appErr.Code == core.CodeUnauthenticated {
			return s.loginFailure(ctx)
		}
		return LoginResult{}, appErr
	}
	if refreshed, err := s.findUserByIDWith(ctx, s.db, rec.ID); err == nil {
		rec = refreshed
	}
	if err := s.recordAudit(ctx, AuditEvent{
		Action: "auth.login", Outcome: "success", ActorType: "user", ActorID: rec.ID,
		ResourceType: "user", ResourceID: rec.ID,
	}); err != nil {
		return LoginResult{}, errServiceUnavailable(err)
	}
	return LoginResult{User: rec.public(), Session: &session}, nil
}

func (s *Service) issueMFAChallenge(ctx context.Context, userID string, expected *credentialSnapshot) (string, core.Millis, *core.Error) {
	token, tokenHash, err := s.randomToken(MFAChallengeTokenPrefix)
	if err != nil {
		return "", 0, errInternal(err)
	}
	id, err := core.NewUUIDv7()
	if err != nil {
		return "", 0, errInternal(err)
	}
	challengeID := id.String()
	ttlMS := MFAChallengeTTL.Milliseconds()

	tx, err := s.db.Begin(ctx, nil)
	if err != nil {
		return "", 0, errInternal(err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(ctx)
		}
	}()
	if appErr := s.verifyCredentialSnapshotTx(ctx, tx, userID, expected); appErr != nil {
		return "", 0, appErr
	}
	nowMS, err := s.currentMillis(ctx, tx)
	if err != nil {
		return "", 0, errInternal(err)
	}
	expiresAt := nowMS + ttlMS
	if _, err := tx.Exec(ctx,
		`INSERT INTO auth_challenges (id, user_id, purpose, token_hash, attempts, expires_at, consumed_at, created_at)
			VALUES (?, ?, 'mfa_login', ?, 0, ?, NULL, ?)`,
		challengeID, userID, tokenHash, expiresAt, nowMS); err != nil {
		return "", 0, errInternal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		return "", 0, errInternal(err)
	}
	committed = true
	return token, core.Millis(expiresAt), nil
}

func (s *Service) createSessionForUser(ctx context.Context, userID string, singleSession, updateLastLogin bool, expected *credentialSnapshot) (Session, *core.Error) {
	tx, err := s.db.Begin(ctx, nil)
	if err != nil {
		return Session{}, errInternal(err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(ctx)
		}
	}()
	nowMS, err := s.currentMillis(ctx, tx)
	if err != nil {
		return Session{}, errInternal(err)
	}
	session, appErr := s.issueSessionInTx(ctx, tx, userID, singleSession, updateLastLogin, nowMS, expected)
	if appErr != nil {
		return Session{}, appErr
	}
	if err := tx.Commit(ctx); err != nil {
		return Session{}, errInternal(err)
	}
	committed = true
	return session, nil
}

func (s *Service) issueSessionInTx(ctx context.Context, tx store.Tx, userID string, singleSession, updateLastLogin bool, nowMS int64, expected *credentialSnapshot) (Session, *core.Error) {
	if appErr := s.verifyCredentialSnapshotTx(ctx, tx, userID, expected); appErr != nil {
		return Session{}, appErr
	}
	var generation, active int64
	var deletedAt core.Millis
	err := tx.QueryRow(ctx, "SELECT session_generation, is_active, deleted_at FROM users WHERE id = ?", userID).
		Scan(&generation, &active, &deletedAt)
	if errors.Is(err, store.ErrNoRows) {
		return Session{}, invalidCredentialsError()
	}
	if err != nil {
		return Session{}, errInternal(err)
	}
	if active != 1 || !deletedAt.IsZero() {
		return Session{}, invalidCredentialsError()
	}

	token, tokenHash, err := s.randomToken(SessionTokenPrefix)
	if err != nil {
		return Session{}, errInternal(err)
	}
	id, err := core.NewUUIDv7()
	if err != nil {
		return Session{}, errInternal(err)
	}
	sessionID := id.String()
	absTTLMS := SessionAbsoluteTTL.Milliseconds()
	expiresMS := nowMS + absTTLMS
	if _, err := tx.Exec(ctx,
		`INSERT INTO user_sessions (id, user_id, token_hash, generation, created_at, expires_at, last_seen_at, revoked_at, revoked_reason)
			VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL)`,
		sessionID, userID, tokenHash, generation, nowMS, expiresMS, nowMS); err != nil {
		if errors.Is(err, store.ErrUniqueViolation) {
			return Session{}, errInternal(err)
		}
		return Session{}, errInternal(err)
	}
	if singleSession {
		if _, err := tx.Exec(ctx,
			"UPDATE user_sessions SET revoked_at = ?, revoked_reason = ? WHERE user_id = ? AND revoked_at IS NULL AND id <> ?",
			nowMS, string(RevokeReasonSingleSession), userID, sessionID); err != nil {
			return Session{}, errInternal(err)
		}
	}
	if updateLastLogin {
		if _, err := tx.Exec(ctx, "UPDATE users SET last_login_at = ? WHERE id = ?", nowMS, userID); err != nil {
			return Session{}, errInternal(err)
		}
	}
	return Session{ID: sessionID, UserID: userID, Token: token, ExpiresAt: core.Millis(expiresMS)}, nil
}

// IssueSessionTx 在调用方事务内签发全新会话（供 #51 verify-mfa/#125 SSO 兑换复用）。
// 读取用户当前 session_generation 并写入快照；singleSession=true 时同事务吊销其他活跃会话
// （revoked_reason=single_session）；写入 last_login_at。事务失败由调用方回滚。
func (s *Service) IssueSessionTx(ctx context.Context, tx store.Tx, userID string, singleSession bool) (Session, *core.Error) {
	if tx == nil {
		return Session{}, errInternal(errors.New("identity: nil transaction"))
	}
	nowMS, err := s.currentMillis(ctx, tx)
	if err != nil {
		return Session{}, errInternal(err)
	}
	return s.issueSessionInTx(ctx, tx, userID, singleSession, true, nowMS, nil)
}

// IssueSession 按当前 security.single_session 策略签发全新会话（SSO/外部认证完成后的本地会话建立入口）。
func (s *Service) IssueSession(ctx context.Context, userID string) (Session, *core.Error) {
	settings, appErr := s.loadSettings(ctx)
	if appErr != nil {
		return Session{}, appErr
	}
	session, appErr := s.createSessionForUser(ctx, userID, settings.SingleSession, true, nil)
	if appErr != nil {
		return Session{}, appErr
	}
	if err := s.recordAudit(ctx, AuditEvent{
		Action: "auth.session.issued", Outcome: "success", ActorType: "user", ActorID: userID,
		ResourceType: "session", ResourceID: session.ID,
	}); err != nil {
		return Session{}, errServiceUnavailable(err)
	}
	return session, nil
}

// ValidateSession 按安全基线 §2.2 固定顺序校验不透明会话令牌：
// 令牌格式 → 按 token_hash 查行 → 未吊销 → 数据库时间下未超过绝对/空闲有效期
// （空闲基准 COALESCE(last_seen_at, created_at)）→ 用户活跃且未软删除 → 会话代际匹配。
// 任一失败返回 ErrSessionInvalid。last_seen_at 写入按 5 分钟节流（非权威优化）。
func (s *Service) ValidateSession(ctx context.Context, token string) (SessionInfo, error) {
	if !httpx.IsValidSessionToken(token) {
		return SessionInfo{}, ErrSessionInvalid
	}
	nowExpr := s.nowExpr()
	query := fmt.Sprintf(`SELECT s.id, s.user_id, s.generation, s.created_at, s.expires_at, s.last_seen_at,
			s.revoked_at, COALESCE(s.revoked_reason, ''),
			u.email, u.display_name, u.password_hash, u.session_generation, u.is_active, u.avatar_key,
			u.last_login_at, u.password_changed_at, u.created_at, u.updated_at, u.deleted_at,
			%s AS now_ms
		FROM user_sessions s JOIN users u ON u.id = s.user_id
		WHERE s.token_hash = ?`, nowExpr)

	var (
		sessionID, userID             string
		sessionGen, userGen           int64
		sCreated, sExpires, sLastSeen core.Millis
		sRevoked                      core.Millis
		sRevokedReason                string
		uEmail, uDisplay, uPassword   string
		uLastLogin, uPasswordChanged  core.Millis
		uCreated, uUpdated, uDeleted  core.Millis
		userActive                    int64
		uAvatar                       sql.NullString
		nowMS                         int64
	)
	err := s.db.QueryRow(ctx, query, HashToken(token)).Scan(
		&sessionID, &userID, &sessionGen, &sCreated, &sExpires, &sLastSeen,
		&sRevoked, &sRevokedReason,
		&uEmail, &uDisplay, &uPassword, &userGen, &userActive, &uAvatar,
		&uLastLogin, &uPasswordChanged, &uCreated, &uUpdated, &uDeleted,
		&nowMS,
	)
	if errors.Is(err, store.ErrNoRows) {
		return SessionInfo{}, ErrSessionInvalid
	}
	if err != nil {
		return SessionInfo{}, err
	}
	if !sRevoked.IsZero() || sRevokedReason != "" {
		return SessionInfo{}, ErrSessionInvalid
	}
	if int64(sExpires) <= nowMS {
		return SessionInfo{}, ErrSessionInvalid
	}
	idleBase := sLastSeen
	if idleBase.IsZero() {
		idleBase = sCreated
	}
	if nowMS-int64(idleBase) > SessionIdleTimeout.Milliseconds() {
		return SessionInfo{}, ErrSessionInvalid
	}
	if userActive != 1 || !uDeleted.IsZero() {
		return SessionInfo{}, ErrSessionInvalid
	}
	if sessionGen != userGen {
		return SessionInfo{}, ErrSessionInvalid
	}

	// last_seen_at 节流更新：复用本次查询读取的数据库时间作为绑定参数（非权威优化，
	// 失败不影响本次认证结果）。
	throttleMS := SessionLastSeenThrottle.Milliseconds()
	if nowMS-int64(idleBase) >= throttleMS {
		update := `UPDATE user_sessions SET last_seen_at = ?
			WHERE id = ? AND (last_seen_at IS NULL OR last_seen_at <= ?)`
		if _, updateErr := s.db.Exec(ctx, update, nowMS, sessionID, nowMS-throttleMS); updateErr == nil {
			sLastSeen = core.Millis(nowMS)
		}
	}

	user := userRecord{
		ID:                userID,
		Email:             uEmail,
		DisplayName:       uDisplay,
		PasswordHash:      uPassword,
		SessionGeneration: userGen,
		IsActive:          userActive == 1,
		AvatarKey:         nullStringValue(uAvatar),
		LastLoginAt:       uLastLogin,
		PasswordChangedAt: uPasswordChanged,
		CreatedAt:         uCreated,
		UpdatedAt:         uUpdated,
		DeletedAt:         uDeleted,
	}.public()
	return SessionInfo{
		SessionID: sessionID, UserID: userID, Generation: sessionGen,
		CreatedAt: sCreated, ExpiresAt: sExpires, LastSeenAt: sLastSeen,
		User: user,
	}, nil
}

// UserByID 返回未删除用户的安全公开视图；不存在或已删除返回 404 NOT_FOUND。
func (s *Service) UserByID(ctx context.Context, userID string) (User, *core.Error) {
	rec, err := s.findUserByIDWith(ctx, s.db, userID)
	if errors.Is(err, store.ErrNoRows) || (err == nil && !rec.DeletedAt.IsZero()) {
		return User{}, core.New(core.CodeNotFound)
	}
	if err != nil {
		return User{}, errInternal(err)
	}
	if !rec.DeletedAt.IsZero() {
		return User{}, core.New(core.CodeNotFound)
	}
	return rec.public(), nil
}

// Logout 吊销当前会话（revoked_reason=logout）；会话不存在或已吊销时幂等成功。
func (s *Service) Logout(ctx context.Context, sessionID string) *core.Error {
	if sessionID == "" {
		return nil
	}
	userID, nowMS, err := s.sessionUserAndNow(ctx, sessionID)
	if err != nil {
		return errInternal(err)
	}
	if userID == "" {
		return nil
	}
	res, err := s.db.Exec(ctx,
		"UPDATE user_sessions SET revoked_at = ?, revoked_reason = ? WHERE id = ? AND revoked_at IS NULL",
		nowMS, string(RevokeReasonLogout), sessionID)
	if err != nil {
		return errInternal(err)
	}
	if affected, _ := res.RowsAffected(); affected > 0 {
		if err := s.recordAudit(ctx, AuditEvent{
			Action: "auth.logout", Outcome: "success", ActorType: "user", ActorID: userID,
			ResourceType: "session", ResourceID: sessionID,
			Details: map[string]any{"reason": string(RevokeReasonLogout)},
		}); err != nil {
			return errServiceUnavailable(err)
		}
	}
	return nil
}

// LogoutAll 吊销用户全部活跃会话（revoked_reason=logout_all，generation 不变）。
func (s *Service) LogoutAll(ctx context.Context, userID string) *core.Error {
	if userID == "" {
		return nil
	}
	_, appErr := s.revokeAllUserSessions(ctx, userID, RevokeReasonLogoutAll, "auth.logout_all")
	return appErr
}

// RevokeSession 按固定原因吊销单个会话（管理/策略吊销复用）；已吊销/不存在时幂等成功。
func (s *Service) RevokeSession(ctx context.Context, sessionID string, reason RevokeReason) *core.Error {
	if !reason.Valid() {
		return invalidReasonError()
	}
	if sessionID == "" {
		return nil
	}
	userID, nowMS, err := s.sessionUserAndNow(ctx, sessionID)
	if err != nil {
		return errInternal(err)
	}
	if userID == "" {
		return nil
	}
	res, err := s.db.Exec(ctx,
		"UPDATE user_sessions SET revoked_at = ?, revoked_reason = ? WHERE id = ? AND revoked_at IS NULL",
		nowMS, string(reason), sessionID)
	if err != nil {
		return errInternal(err)
	}
	if affected, _ := res.RowsAffected(); affected > 0 {
		if err := s.recordAudit(ctx, AuditEvent{
			Action: "auth.session.revoked", Outcome: "success", ActorType: "user", ActorID: userID,
			ResourceType: "session", ResourceID: sessionID,
			Details: map[string]any{"reason": string(reason)},
		}); err != nil {
			return errServiceUnavailable(err)
		}
	}
	return nil
}

// RevokeUserSessions 按固定原因吊销用户全部活跃会话；返回受影响行数。
func (s *Service) RevokeUserSessions(ctx context.Context, userID string, reason RevokeReason) (int64, *core.Error) {
	if !reason.Valid() {
		return 0, invalidReasonError()
	}
	if userID == "" {
		return 0, nil
	}
	return s.revokeAllUserSessions(ctx, userID, reason, "auth.sessions.revoked")
}

func (s *Service) revokeAllUserSessions(ctx context.Context, userID string, reason RevokeReason, action string) (int64, *core.Error) {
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
	nowMS, err := s.currentMillis(ctx, tx)
	if err != nil {
		return 0, errInternal(err)
	}
	affected, err := s.revokeUserSessionsTx(ctx, tx, userID, string(reason), nowMS)
	if err != nil {
		return 0, errInternal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, errInternal(err)
	}
	committed = true
	if affected > 0 {
		if err := s.recordAudit(ctx, AuditEvent{
			Action: action, Outcome: "success", ActorType: "user", ActorID: userID,
			ResourceType: "user", ResourceID: userID,
			Details: map[string]any{"reason": string(reason), "revoked_sessions": affected},
		}); err != nil {
			return 0, errServiceUnavailable(err)
		}
	}
	return affected, nil
}

func (s *Service) revokeUserSessionsTx(ctx context.Context, tx store.Tx, userID, reason string, nowMS int64) (int64, error) {
	res, err := tx.Exec(ctx,
		"UPDATE user_sessions SET revoked_at = ?, revoked_reason = ? WHERE user_id = ? AND revoked_at IS NULL",
		nowMS, reason, userID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// sessionUserAndNow 在单条语句内同时读取会话所属用户与数据库当前毫秒时间（仅一次时钟读取），
// 供吊销语句绑定同一时间值。会话不存在返回空 userID。
func (s *Service) sessionUserAndNow(ctx context.Context, sessionID string) (string, int64, error) {
	var (
		userID string
		nowMS  int64
	)
	err := s.db.QueryRow(ctx, "SELECT user_id, "+s.nowExpr()+" FROM user_sessions WHERE id = ?", sessionID).
		Scan(&userID, &nowMS)
	if errors.Is(err, store.ErrNoRows) {
		return "", 0, nil
	}
	if err != nil {
		return "", 0, err
	}
	return userID, nowMS, nil
}

// RotateSession 吊销旧会话（写入调用方指定的固定原因）并为同一用户签发全新会话令牌。
// 旧会话必须存在且未吊销；新会话使用用户当前 session_generation，并遵循
// security.single_session（同事务吊销其他活跃会话）。旧令牌立即失效。
func (s *Service) RotateSession(ctx context.Context, oldSessionID string, reason RevokeReason) (Session, *core.Error) {
	if !reason.Valid() {
		return Session{}, invalidReasonError()
	}
	if oldSessionID == "" {
		return Session{}, invalidCredentialsError()
	}
	settings, appErr := s.loadSettings(ctx)
	if appErr != nil {
		return Session{}, appErr
	}
	tx, err := s.db.Begin(ctx, nil)
	if err != nil {
		return Session{}, errInternal(err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback(ctx)
		}
	}()
	nowMS, err := s.currentMillis(ctx, tx)
	if err != nil {
		return Session{}, errInternal(err)
	}
	var (
		userID                        string
		sessionGen, userGen           int64
		sCreated, sExpires, sLastSeen core.Millis
		sRevoked                      core.Millis
		sRevokedReason                string
		userActive                    int64
		userDeleted                   core.Millis
	)
	err = tx.QueryRow(ctx, `SELECT s.user_id, s.generation, s.created_at, s.expires_at, s.last_seen_at,
			s.revoked_at, COALESCE(s.revoked_reason, ''), u.session_generation, u.is_active, u.deleted_at
		FROM user_sessions s JOIN users u ON u.id = s.user_id WHERE s.id = ?`, oldSessionID).
		Scan(&userID, &sessionGen, &sCreated, &sExpires, &sLastSeen, &sRevoked, &sRevokedReason,
			&userGen, &userActive, &userDeleted)
	if errors.Is(err, store.ErrNoRows) {
		return Session{}, invalidCredentialsError()
	}
	if err != nil {
		return Session{}, errInternal(err)
	}
	idleBase := sLastSeen
	if idleBase.IsZero() {
		idleBase = sCreated
	}
	if !sRevoked.IsZero() || sRevokedReason != "" || int64(sExpires) <= nowMS ||
		nowMS-int64(idleBase) > SessionIdleTimeout.Milliseconds() ||
		userActive != 1 || !userDeleted.IsZero() || sessionGen != userGen {
		return Session{}, invalidCredentialsError()
	}
	res, err := tx.Exec(ctx,
		"UPDATE user_sessions SET revoked_at = ?, revoked_reason = ? WHERE id = ? AND revoked_at IS NULL",
		nowMS, string(reason), oldSessionID)
	if err != nil {
		return Session{}, errInternal(err)
	}
	// 并发轮换同一旧会话时只有一个事务能成功吊销旧行；影响 0 行即回滚，避免并发签发多个新会话。
	if affected, err := res.RowsAffected(); err != nil || affected != 1 {
		return Session{}, invalidCredentialsError()
	}
	session, appErr := s.issueSessionInTx(ctx, tx, userID, settings.SingleSession, false, nowMS, nil)
	if appErr != nil {
		return Session{}, appErr
	}
	if err := tx.Commit(ctx); err != nil {
		return Session{}, errInternal(err)
	}
	committed = true
	if err := s.recordAudit(ctx, AuditEvent{
		Action: "auth.session.rotated", Outcome: "success", ActorType: "user", ActorID: userID,
		ResourceType: "session", ResourceID: session.ID,
		Details: map[string]any{"reason": string(reason), "rotated_from": oldSessionID},
	}); err != nil {
		return Session{}, errServiceUnavailable(err)
	}
	return session, nil
}

// AdminResetPassword 管理员重置用户口令：
//   - 新口令执行与注册一致的口令策略（12–128 标量 / ≤1024 字节）；
//   - 在单一事务内更新 password_hash/password_changed_at、递增 session_generation，
//     并吊销该用户全部活跃会话（revoked_reason=admin_reset）；
//   - 不签发新会话、不创建 password_reset 挑战（v0.1.0 不提供公开自助密码重置）。
//
// 调用方（#53 管理接口）负责授权（user:update）并在目标是当前浏览器用户时清除 Cookie。
func (s *Service) AdminResetPassword(ctx context.Context, actorID, targetUserID, newPassword string) *core.Error {
	if appErr := ValidatePassword(newPassword); appErr != nil {
		return appErr
	}
	passwordHash, appErr := s.hashPassword(ctx, newPassword)
	if appErr != nil {
		return appErr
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
	var generation int64
	err = tx.QueryRow(ctx, "SELECT session_generation FROM users WHERE id = ? AND deleted_at IS NULL", targetUserID).Scan(&generation)
	if errors.Is(err, store.ErrNoRows) {
		return core.New(core.CodeNotFound)
	}
	if err != nil {
		return errInternal(err)
	}
	nowMS, err := s.currentMillis(ctx, tx)
	if err != nil {
		return errInternal(err)
	}
	res, err := tx.Exec(ctx,
		`UPDATE users SET password_hash = ?, password_changed_at = ?,
			session_generation = session_generation + 1, updated_at = ?
			WHERE id = ? AND deleted_at IS NULL`,
		passwordHash, nowMS, nowMS, targetUserID)
	if err != nil {
		return errInternal(err)
	}
	if affected, _ := res.RowsAffected(); affected != 1 {
		return core.New(core.CodeNotFound)
	}
	revoked, err := s.revokeUserSessionsTx(ctx, tx, targetUserID, string(RevokeReasonAdminReset), nowMS)
	if err != nil {
		return errInternal(err)
	}
	auditRec := adminAuditRecord{
		action: AuditActionUserPasswordReset, outcome: audit.OutcomeSuccess,
		actorID: actorID, resourceID: targetUserID,
		details: map[string]any{
			"reason": string(RevokeReasonAdminReset), "new_generation": generation + 1,
			"revoked_sessions": revoked,
		},
	}
	if appErr := s.appendAdminAuditTx(ctx, tx, auditRec); appErr != nil {
		return appErr
	}
	if err := s.commitAdminTx(ctx, tx, s.auditWriter != nil); err != nil {
		return errInternal(err)
	}
	committed = true
	if err := s.recordAudit(ctx, AuditEvent{
		Action: auditRec.action, Outcome: "success", ActorType: "user", ActorID: actorID,
		ResourceType: "user", ResourceID: targetUserID,
		Details: map[string]any{
			"reason": string(RevokeReasonAdminReset), "new_generation": generation + 1,
			"revoked_sessions": revoked,
		},
	}); err != nil {
		return errServiceUnavailable(err)
	}
	return nil
}

// Authenticate 实现 httpx.Authenticator 的 session 模式。
func (s *Service) Authenticate(ctx context.Context, r *http.Request, meta httpx.RouteMeta, mode httpx.AuthMethod) (httpx.Principal, error) {
	if mode != httpx.AuthMethodSession || r == nil {
		return httpx.Principal{}, httpx.ErrUnauthenticated
	}
	cookie, err := r.Cookie(SessionCookieName)
	if err != nil || !httpx.IsValidSessionToken(cookie.Value) {
		return httpx.Principal{}, httpx.ErrUnauthenticated
	}
	info, err := s.ValidateSession(ctx, cookie.Value)
	if err != nil {
		return httpx.Principal{}, httpx.ErrUnauthenticated
	}
	return httpx.Principal{
		Method:      httpx.AuthMethodSession,
		ActorType:   "user",
		ActorID:     info.UserID,
		PrincipalID: info.SessionID,
	}, nil
}

// ClearSessionCookie 实现 httpx.SessionCookieCleaner：会话无效/过期/吊销时清除 Cookie。
func (s *Service) ClearSessionCookie(w http.ResponseWriter, _ *http.Request) {
	ClearSessionCookies(w)
}

type userRecord struct {
	ID                string
	Email             string
	DisplayName       string
	PasswordHash      string
	SessionGeneration int64
	IsActive          bool
	AvatarKey         string
	LastLoginAt       core.Millis
	PasswordChangedAt core.Millis
	CreatedAt         core.Millis
	UpdatedAt         core.Millis
	DeletedAt         core.Millis
}

const userSelectColumns = `id, email, display_name, password_hash, session_generation, is_active,
	avatar_key, last_login_at, password_changed_at, created_at, updated_at, deleted_at`

func scanUserRecord(row interface{ Scan(...any) error }) (userRecord, error) {
	var (
		rec    userRecord
		active int64
		avatar sql.NullString
	)
	err := row.Scan(
		&rec.ID, &rec.Email, &rec.DisplayName, &rec.PasswordHash, &rec.SessionGeneration, &active,
		&avatar, &rec.LastLoginAt, &rec.PasswordChangedAt, &rec.CreatedAt, &rec.UpdatedAt, &rec.DeletedAt,
	)
	if err != nil {
		return userRecord{}, err
	}
	rec.IsActive = active == 1
	rec.AvatarKey = nullStringValue(avatar)
	return rec, nil
}

func (s *Service) findUserByEmail(ctx context.Context, q querier, email string) (userRecord, error) {
	row := q.QueryRow(ctx, "SELECT "+userSelectColumns+" FROM users WHERE email = ?", email)
	return scanUserRecord(row)
}

func (s *Service) findUserByIDWith(ctx context.Context, q querier, id string) (userRecord, error) {
	row := q.QueryRow(ctx, "SELECT "+userSelectColumns+" FROM users WHERE id = ?", id)
	return scanUserRecord(row)
}

// Package identity 实现本地用户注册、本地口令登录、不透明 Cookie 会话、
// 会话轮换/吊销、管理员重置密码、TOTP 双因素与 MFA 预认证服务。
//
// 规则事实源为 docs/zh-CN/specs/security-baseline.md（§1/§2/§3.1/§3.2）与 ADR 0016；
// v0.1.0 不提供公开自助密码重置（auth_challenges.password_reset 仅 schema 保留）；
// TOTP 校验、重放保护与 mfa_login 挑战消费由 totp.go（#51）实现。
package identity

import (
	"context"
	"time"

	"github.com/imleafz/containix/internal/core"
)

const (
	// SessionCookieName 是已认证会话 Cookie（__Host- 前缀强制 Secure/Path=/ 且无 Domain）。
	SessionCookieName = "__Host-containix_session"
	// CSRFCookieName 是 CSRF token Cookie（非 HttpOnly，供模板/htmx 读取）。
	CSRFCookieName = "__Host-containix_csrf"
	// PreAuthCookieName 是登录 MFA 预认证挑战 Cookie。
	PreAuthCookieName = "__Host-containix_preauth"
	// CSRFHeaderName 是 CSRF token 请求头。
	CSRFHeaderName = "X-CSRF-Token"
	// CSRFFieldName 是 CSRF token 表单字段。
	CSRFFieldName = "_csrf"
	// CSRFHMACMessage 是已认证会话派生 CSRF token 的固定 HMAC 消息。
	CSRFHMACMessage = "containix-csrf-v1"

	// SessionTokenPrefix 是不透明会话令牌前缀：cnxs_ + 32 字节无填充 base64url（48 字符）。
	SessionTokenPrefix = "cnxs_"
	// MFAChallengeTokenPrefix 是 MFA 预认证挑战令牌前缀：cnxc_ + 43 字符。
	MFAChallengeTokenPrefix = "cnxc_"

	// SessionAbsoluteTTL 是会话绝对有效期 12 小时。
	SessionAbsoluteTTL = 12 * time.Hour
	// SessionIdleTimeout 是会话空闲超时 60 分钟。
	SessionIdleTimeout = 60 * time.Minute
	// SessionLastSeenThrottle 是 last_seen_at 写入节流 5 分钟（非权威优化）。
	SessionLastSeenThrottle = 5 * time.Minute
	// MFAChallengeTTL 是 mfa_login 预认证挑战有效期 5 分钟。
	MFAChallengeTTL = 5 * time.Minute
	// MFAChallengeMaxAttempts 是 mfa_login 挑战最大尝试次数；VerifyMFA 消费时强制。
	MFAChallengeMaxAttempts = 5

	tokenRandomBytes = 32
)

// RevokeReason 是 user_sessions.revoked_reason 的固定常量集合（安全基线 §2.2）。
// service 在写入前校验取值，拒绝未知原因。
type RevokeReason string

const (
	RevokeReasonPasswordChanged RevokeReason = "password_changed"
	RevokeReasonAdminReset      RevokeReason = "admin_reset"
	RevokeReasonUserDisabled    RevokeReason = "user_disabled"
	RevokeReasonTOTPChanged     RevokeReason = "totp_changed"
	RevokeReasonTOTPAdminReset  RevokeReason = "totp_admin_reset"
	RevokeReasonLogout          RevokeReason = "logout"
	RevokeReasonLogoutAll       RevokeReason = "logout_all"
	RevokeReasonAdminRevoke     RevokeReason = "admin_revoke"
	RevokeReasonSingleSession   RevokeReason = "single_session"
	RevokeReasonExpired         RevokeReason = "expired"
)

// Valid 报告吊销原因是否属于安全基线固定集合。
func (r RevokeReason) Valid() bool {
	switch r {
	case RevokeReasonPasswordChanged, RevokeReasonAdminReset, RevokeReasonUserDisabled,
		RevokeReasonTOTPChanged, RevokeReasonTOTPAdminReset, RevokeReasonLogout,
		RevokeReasonLogoutAll, RevokeReasonAdminRevoke, RevokeReasonSingleSession,
		RevokeReasonExpired:
		return true
	default:
		return false
	}
}

// User 是安全的用户公开表示（不含 password_hash 或任何秘密）。
// AvatarKey/AvatarURL 为可空字段（无头像时 JSON null）；AvatarKey 仅在通过
// storage 对象键严格校验后输出，AvatarURL 为同源 /files/avatars/<name>。
type User struct {
	ID                string      `json:"id"`
	Email             string      `json:"email"`
	DisplayName       string      `json:"display_name"`
	IsActive          bool        `json:"is_active"`
	AvatarKey         *string     `json:"avatar_key"`
	AvatarURL         *string     `json:"avatar_url"`
	LastLoginAt       core.Millis `json:"last_login_at"`
	PasswordChangedAt core.Millis `json:"password_changed_at"`
	CreatedAt         core.Millis `json:"created_at"`
	UpdatedAt         core.Millis `json:"updated_at"`
	etag              string
}

// ETag 返回基于当前持久化用户状态计算的强 ETag（含双引号；空值表示未计算）。
func (u User) ETag() string { return u.etag }

// Session 是服务端创建的会话结果；Token 仅用于写入 HttpOnly Cookie，绝不落库/输出 JSON/日志。
type Session struct {
	ID        string      `json:"id"`
	UserID    string      `json:"user_id"`
	Token     string      `json:"-"`
	ExpiresAt core.Millis `json:"expires_at"`
}

// SessionInfo 是会话校验成功后的内部视图。
type SessionInfo struct {
	SessionID  string
	UserID     string
	Generation int64
	CreatedAt  core.Millis
	ExpiresAt  core.Millis
	LastSeenAt core.Millis
	User       User
}

// RegisterInput 是本地注册输入。
type RegisterInput struct {
	Email       string
	Password    string
	DisplayName string
}

// RegisterResult 是注册结果；FirstUser 表示本次注册引导了首个平台管理员。
type RegisterResult struct {
	User      User
	FirstUser bool
}

// LoginResult 是本地登录结果。MFARequired=true 时不创建会话，仅签发 mfa_login 挑战；
// Session 为 nil。ChallengeToken 仅返回给当前响应/Cookie 且绝不落库明文或写日志。
type LoginResult struct {
	User               User
	Session            *Session
	MFARequired        bool
	ChallengeToken     string
	ChallengeExpiresAt core.Millis
}

// SecuritySettings 是认证服务消费的 security.* 配置子集。
// 默认值（system_settings 行缺失时）：registration_enabled=false、single_session=false、
// otp_enabled=false（安全基线 §3.2 明确 otp_enabled 默认 false）。
type SecuritySettings struct {
	RegistrationEnabled bool
	SingleSession       bool
	OTPEnabled          bool
}

// SecuritySettingsProvider 读取认证相关安全设置；默认实现直读 system_settings 单行文档，
// #68 系统设置服务落地后可注入正式实现。
type SecuritySettingsProvider interface {
	SecuritySettings(ctx context.Context) (SecuritySettings, error)
}

// MFAEvaluator 判断用户登录是否需要 TOTP 预认证挑战；默认实现只读取 user_totp.enabled，
// 不验证 TOTP 业务（验证与挑战消费由同包 VerifyMFA 实现）。
type MFAEvaluator interface {
	RequiresMFA(ctx context.Context, userID string) (bool, error)
}

// AuditEvent 是认证服务的审计钩子事件。Details 只允许固定安全分类/内部 ID，
// 禁止写入口令、令牌、Cookie、CSRF、password_hash 或完整邮箱。
type AuditEvent struct {
	Action       string
	Outcome      string // success / failure / denied / error
	ActorType    string // user / anonymous
	ActorID      string
	ResourceType string
	ResourceID   string
	RequestID    string
	Details      map[string]any
}

// AuditSink 接收认证/资料域审计事件。安全相关事件持久化失败必须返回错误，
// 由 service 按 fail-closed 语义终止当前操作（不得静默成功）；未纳入 #66 闭集的
// 遥测事件明确忽略并返回 nil。
type AuditSink interface {
	Record(ctx context.Context, event AuditEvent) error
}

// TOTPVerifier 是自助改密等敏感操作所需的 TOTP 校验钩子（#51 TOTP 服务实现）。
// 返回 (true, nil) 表示验证码有效且已完成重放保护；任何 error 均按不可用 fail-closed。
// 未注入时若 security.otp_enabled=true 且用户已启用 TOTP，改密返回 503 且不修改口令。
type TOTPVerifier interface {
	VerifyTOTP(ctx context.Context, userID string, code string) (bool, error)
}

package identity

import (
	"context"
	"errors"
	"net/http"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/store"
)

// TOTPStatus 是用户 TOTP 自助状态的只读展示视图（不含任何秘密）。
// Enabled 表示已完成启用；Configured 表示存在待确认的 secret；
// ConfirmedAt 为启用确认的数据库毫秒时间（零值表示尚未确认）。
type TOTPStatus struct {
	Enabled     bool
	Configured  bool
	ConfirmedAt core.Millis
}

// SecuritySettings 读取系统设置中的 security.* 开关（fail-closed，读取失败返回错误）。
func (s *Service) SecuritySettings(ctx context.Context) (SecuritySettings, error) {
	if s == nil {
		return SecuritySettings{}, errors.New("identity: nil service")
	}
	out, appErr := s.loadSettings(ctx)
	if appErr != nil {
		return SecuritySettings{}, appErr
	}
	return out, nil
}

// HasUsers 报告数据库中是否存在任意用户（含已软删除）；供首用户引导注册展示使用。
func (s *Service) HasUsers(ctx context.Context) (bool, error) {
	if s == nil || s.db == nil {
		return false, errors.New("identity: nil store")
	}
	count, err := s.countUsers(ctx, s.db)
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

// TOTPStatus 读取用户的 TOTP 自助状态；无 user_totp 行时返回全零状态。
func (s *Service) TOTPStatus(ctx context.Context, userID string) (TOTPStatus, *core.Error) {
	if s == nil || s.db == nil {
		return TOTPStatus{}, errServiceUnavailable(errors.New("identity: nil store"))
	}
	row, err := s.selectTOTPRow(ctx, s.db, userID, false)
	if errors.Is(err, store.ErrNoRows) {
		return TOTPStatus{}, nil
	}
	if err != nil {
		return TOTPStatus{}, errInternal(err)
	}
	return TOTPStatus{
		Enabled:     row.enabled == 1,
		Configured:  row.secretEncrypted != "",
		ConfirmedAt: row.confirmedAt,
	}, nil
}

// ApplyLoginResult 将 Login 结果对应的认证 Cookie 变更统一写入响应；
// 页面与 JSON API 共用，避免认证状态/Cookie 语义在入口间分叉。
// 返回当前响应应使用的 CSRF token（MFA 分支为轮换后的预认证 token，
// 普通登录为会话派生 token）；随机源失败时返回 500 且不写认证 Cookie。
func (s *Service) ApplyLoginResult(w http.ResponseWriter, r *http.Request, result LoginResult) (string, *core.Error) {
	ClearOneTimeAPIKeyCookieIfPresent(w, r)
	if result.MFARequired {
		csrfToken, err := s.PreAuthCSRFToken()
		if err != nil {
			return "", core.New(core.CodeInternalError)
		}
		ClearCookie(w, SessionCookieName, true)
		SetPreAuthCookie(w, result.ChallengeToken)
		SetCSRFCookie(w, csrfToken)
		return csrfToken, nil
	}
	if result.Session == nil {
		return "", core.New(core.CodeInternalError)
	}
	ClearPreAuthCookieIfPresent(w, r)
	return SetSessionCookies(w, result.Session.Token), nil
}

// ApplyMFASuccess 将 VerifyMFA 成功后的新会话 Cookie 与 CSRF 轮换写入响应。
func (s *Service) ApplyMFASuccess(w http.ResponseWriter, r *http.Request, result VerifyMFAResult) string {
	ClearOneTimeAPIKeyCookieIfPresent(w, r)
	ClearCookie(w, PreAuthCookieName, true)
	return SetSessionCookies(w, result.Session.Token)
}

// ApplyMFAFailure 在预认证校验失败时清除预认证挑战 Cookie（安全基线 §2.4）。
func (s *Service) ApplyMFAFailure(w http.ResponseWriter) {
	ClearCookie(w, PreAuthCookieName, true)
}

// ResolvePreAuthChallengeToken 读取预认证挑战令牌：表单字段优先，
// 否则读取单一 __Host-containix_preauth Cookie；两者同时存在但不一致或多值 Cookie 时返回 false。
// 页面与 JSON API 共用，避免挑战提取语义分叉。
func (s *Service) ResolvePreAuthChallengeToken(r *http.Request, fieldToken string) (string, bool) {
	cookieCount := 0
	cookieToken := ""
	if r != nil {
		for _, c := range r.Cookies() {
			if c.Name == PreAuthCookieName {
				cookieCount++
				cookieToken = c.Value
			}
		}
	}
	if cookieCount > 1 {
		return "", false
	}
	if fieldToken != "" {
		if cookieToken != "" && cookieToken != fieldToken {
			return "", false
		}
		return fieldToken, true
	}
	if cookieCount == 1 && cookieToken != "" {
		return cookieToken, true
	}
	return "", true
}

// ApplySessionRotation 将 TOTP 启用/禁用后的新会话与 CSRF Cookie 写入响应。
func (s *Service) ApplySessionRotation(w http.ResponseWriter, r *http.Request, session Session) string {
	ClearOneTimeAPIKeyCookieIfPresent(w, r)
	ClearPreAuthCookieIfPresent(w, r)
	return SetSessionCookies(w, session.Token)
}

// ApplyAuthCookiesCleared 在登出/全部登出/自助改密后清除全部认证 Cookie，
// 并设置 Clear-Site-Data 与 Cache-Control: no-store（安全基线 §2.2/§8.1）。
func (s *Service) ApplyAuthCookiesCleared(w http.ResponseWriter) {
	ClearAuthCookies(w)
	w.Header().Set("Clear-Site-Data", ClearSiteDataValue)
	w.Header().Set("Cache-Control", core.CacheControlNoStore)
}

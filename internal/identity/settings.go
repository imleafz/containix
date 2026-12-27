package identity

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/imleafz/containix/internal/store"
)

// StoreSecuritySettingsProvider 从 system_settings 单行 JSON 文档读取 security.* 子集。
// 行不存在时返回安全默认（全部 false）；文档非法/读取失败返回错误，由调用方 fail-closed。
type StoreSecuritySettingsProvider struct {
	DB store.DB
}

// SecuritySettings 实现 SecuritySettingsProvider。
func (p StoreSecuritySettingsProvider) SecuritySettings(ctx context.Context) (SecuritySettings, error) {
	if p.DB == nil {
		return SecuritySettings{}, errors.New("identity: nil store for settings")
	}
	var document string
	err := p.DB.QueryRow(ctx, "SELECT document FROM system_settings WHERE id = 1").Scan(&document)
	if errors.Is(err, store.ErrNoRows) {
		return SecuritySettings{}, nil
	}
	if err != nil {
		return SecuritySettings{}, err
	}
	var doc struct {
		Security struct {
			RegistrationEnabled *bool `json:"registration_enabled"`
			SingleSession       *bool `json:"single_session"`
			OTPEnabled          *bool `json:"otp_enabled"`
		} `json:"security"`
	}
	if err := json.Unmarshal([]byte(document), &doc); err != nil {
		return SecuritySettings{}, err
	}
	var out SecuritySettings
	if doc.Security.RegistrationEnabled != nil {
		out.RegistrationEnabled = *doc.Security.RegistrationEnabled
	}
	if doc.Security.SingleSession != nil {
		out.SingleSession = *doc.Security.SingleSession
	}
	if doc.Security.OTPEnabled != nil {
		out.OTPEnabled = *doc.Security.OTPEnabled
	}
	return out, nil
}

// StoreMFAEvaluator 从 user_totp.enabled 判断登录是否需要 TOTP 预认证。
// 仅读取启用标记；TOTP 码校验与挑战消费由同包 totp.go（#51）实现。
type StoreMFAEvaluator struct {
	DB store.DB
}

// RequiresMFA 实现 MFAEvaluator。
func (e StoreMFAEvaluator) RequiresMFA(ctx context.Context, userID string) (bool, error) {
	if e.DB == nil {
		return false, errors.New("identity: nil store for mfa")
	}
	var enabled int64
	err := e.DB.QueryRow(ctx, "SELECT enabled FROM user_totp WHERE user_id = ?", userID).Scan(&enabled)
	if errors.Is(err, store.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return enabled == 1, nil
}

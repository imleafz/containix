package app_test

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/imleafz/containix/internal/app"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/opsbaseline"
	"github.com/imleafz/containix/internal/testutil/testkeys"
)

func TestAppWithStoreWiresTOTPKeyringAndBuiltinVerifier(t *testing.T) {
	keyringPath := testkeys.WriteKeyring(t, testkeys.Keyring())
	cfg, _ := sqliteAppConfig(t, map[string]string{opsbaseline.EnvKeyringFile: keyringPath})
	st := openAppStore(t, cfg)
	a, err := app.NewWithStore(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), st, appTestOptions()...)
	if err != nil {
		_ = st.Close()
		_ = cfg.Close()
		t.Fatalf("NewWithStore: %v", err)
	}
	// App 未 Start 也持有已装配的 identity/Store 句柄；直接使用 service 验证组合根接线。
	t.Cleanup(func() {
		_ = st.Close()
		_ = cfg.Close()
	})
	svc := a.Identity()
	ctx := context.Background()
	reg, appErr := svc.Register(ctx, identity.RegisterInput{
		Email: "totp@app.example.com", Password: "correct horse battery staple", DisplayName: "TOTP",
	})
	if appErr != nil {
		t.Fatalf("Register: %v", appErr)
	}
	now, err := st.CurrentMillis(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Exec(ctx,
		`INSERT INTO system_settings (id, version, document, updated_by, created_at, updated_at)
		 VALUES (1, 1, '{"security":{"registration_enabled":true,"otp_enabled":true}}', 'test', ?, ?)
		 ON CONFLICT(id) DO UPDATE SET document=excluded.document`, now, now); err != nil {
		t.Fatalf("write settings: %v", err)
	}

	// 密钥环由 CONTAINIX_KEYRING_FILE 装配：setup 成功写入加密信封。
	setup, appErr := svc.SetupTOTP(ctx, reg.User.ID)
	if appErr != nil {
		t.Fatalf("SetupTOTP via composition root: %v", appErr)
	}
	if len(setup.Secret) != 32 || setup.OTPAuthURI == "" || setup.QRCodeDataURI == "" {
		t.Fatalf("setup result = %+v", setup)
	}
	login, appErr := svc.Login(ctx, "totp@app.example.com", "correct horse battery staple")
	if appErr != nil || login.Session == nil {
		t.Fatalf("pre-enable login: %+v %v", login, appErr)
	}
	code, err := identity.GenerateTOTPCode(setup.Secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	enabled, appErr := svc.EnableTOTP(ctx, reg.User.ID, login.Session.ID, code)
	if appErr != nil {
		t.Fatalf("EnableTOTP: %v", appErr)
	}
	// 组合根注入内置 TOTPVerifier：自助改密在 otp_enabled=true 且已启用 TOTP 时可用
	// 下一时间步验证码通过（未注入时会 fail-closed 503）。
	nextCode, err := identity.GenerateTOTPCode(setup.Secret, time.Now().Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if _, appErr := svc.ChangePassword(ctx, reg.User.ID, identity.ChangePasswordInput{
		CurrentPassword: "correct horse battery staple",
		NewPassword:     "another long passphrase value",
		TOTPCode:        nextCode,
	}); appErr != nil {
		t.Fatalf("ChangePassword with builtin TOTP verifier: %v (enabled session %s)", appErr, enabled.Session.ID)
	}
	// 改密后必须重新登录，且 otp_enabled=true 时要求 MFA 预认证。
	relogin, appErr := svc.Login(ctx, "totp@app.example.com", "another long passphrase value")
	if appErr != nil || !relogin.MFARequired || relogin.Session != nil {
		t.Fatalf("relogin after password+TOTP change = (%+v,%v)", relogin, appErr)
	}
	// 自助改密已消费 t+1 步边界（同一 30s 窗口内重放将被拒绝）；测试清空重放标记以验证
	// composition root 的 verify-mfa 接线，无需等待真实时间步入下一周期。
	if _, err := st.Exec(ctx, "UPDATE user_totp SET last_used_at = NULL WHERE user_id = ?", reg.User.ID); err != nil {
		t.Fatal(err)
	}
	code2, err := identity.GenerateTOTPCode(setup.Secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, appErr := svc.VerifyMFA(ctx, identity.VerifyMFAInput{ChallengeToken: relogin.ChallengeToken, TOTPCode: code2}); appErr != nil {
		t.Fatalf("VerifyMFA via composition root: %v", appErr)
	}
}

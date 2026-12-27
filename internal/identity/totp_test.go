package identity_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/crypto"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/store"
	"github.com/imleafz/containix/internal/testutil/testdb"
	"github.com/imleafz/containix/internal/testutil/testkeys"
)

type totpTestEnv struct {
	*testEnv
	suite *crypto.Suite
}

func newTOTPTestEnv(t *testing.T, st *store.Store, suite *crypto.Suite, opts ...identity.Option) *totpTestEnv {
	t.Helper()
	if suite == nil {
		var err error
		suite, err = crypto.NewDefaultSuite("")
		if err != nil {
			t.Fatalf("crypto.NewDefaultSuite: %v", err)
		}
	}
	base := newTestEnv(t, st)
	allOpts := append([]identity.Option{
		identity.WithPasswordHasher(base.fh),
		identity.WithAuditSink(base.audit),
		identity.WithBuiltinTOTPVerifier(),
	}, opts...)
	svc, err := identity.New(st, suite, allOpts...)
	if err != nil {
		t.Fatalf("identity.New: %v", err)
	}
	base.svc = svc
	return &totpTestEnv{testEnv: base, suite: suite}
}

func eachTOTPDialect(t *testing.T, fn func(t *testing.T, env *totpTestEnv)) {
	t.Helper()
	testdb.EachDialect(t, func(t *testing.T, db *testdb.DB) {
		st := db.Open(t)
		suite := testkeys.Suite(t)
		env := newTOTPTestEnv(t, st, suite)
		fn(t, env)
	})
}

func totpCodeNow(t *testing.T, secret string, offset time.Duration) string {
	t.Helper()
	code, err := identity.GenerateTOTPCode(secret, time.Now().Add(offset))
	if err != nil {
		t.Fatalf("GenerateTOTPCode: %v", err)
	}
	return code
}

func differentTOTPCode(t *testing.T, secret string, offset time.Duration) string {
	t.Helper()
	actual := totpCodeNow(t, secret, offset)
	other := "000000"
	if actual == other {
		other = "111111"
	}
	return other
}

func (e *totpTestEnv) setupAndEnable(t *testing.T, userID, email string) (string, identity.Session) {
	t.Helper()
	setup, appErr := e.svc.SetupTOTP(e.ctx, userID)
	if appErr != nil {
		t.Fatalf("SetupTOTP: %v", appErr)
	}
	login, appErr := e.svc.Login(e.ctx, email, testPassword)
	if appErr != nil || login.Session == nil {
		t.Fatalf("pre-enable Login: %+v %v", login, appErr)
	}
	enabled, appErr := e.svc.EnableTOTP(e.ctx, userID, login.Session.ID, totpCodeNow(t, setup.Secret, 0))
	if appErr != nil {
		t.Fatalf("EnableTOTP: %v", appErr)
	}
	return setup.Secret, enabled.Session
}

func TestTOTPSetupEnvelopeVerifyEnableReplayDisable(t *testing.T) {
	eachTOTPDialect(t, func(t *testing.T, env *totpTestEnv) {
		user := env.mustRegister("totp@example.com", testPassword, "TOTP").User
		env.writeSettings(`{"security":{"registration_enabled":true,"otp_enabled":true}}`)

		setup, appErr := env.svc.SetupTOTP(env.ctx, user.ID)
		if appErr != nil {
			t.Fatalf("SetupTOTP: %v", appErr)
		}
		if len(setup.Secret) != 32 {
			t.Fatalf("secret = %q", setup.Secret)
		}
		rawSecret, err := identity.DecodeTOTPSecret(setup.Secret)
		if err != nil || len(rawSecret) != identity.TOTPSecretBytes {
			t.Fatalf("secret decode = (%d,%v)", len(rawSecret), err)
		}
		wantURI := "otpauth://totp/Containix:totp@example.com?secret=" + setup.Secret +
			"&issuer=Containix&algorithm=SHA1&digits=6&period=30"
		if setup.OTPAuthURI != wantURI {
			t.Fatalf("otpauth URI = %q, want %q", setup.OTPAuthURI, wantURI)
		}
		if !strings.HasPrefix(setup.QRCodeDataURI, "data:image/png;base64,") {
			t.Fatalf("qr data uri prefix missing")
		}
		pngBytes, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(setup.QRCodeDataURI, "data:image/png;base64,"))
		if err != nil || len(pngBytes) < 8 || string(pngBytes[:8]) != "\x89PNG\r\n\x1a\n" {
			t.Fatalf("qr png invalid: err=%v len=%d", err, len(pngBytes))
		}

		// secret 以 v1 信封加密存储，上下文绑定 user_totp.secret_encrypted:<user_id>。
		encrypted := env.queryString("SELECT secret_encrypted FROM user_totp WHERE user_id = ?", user.ID)
		if !strings.HasPrefix(encrypted, `{"v":1,`) || strings.Contains(encrypted, setup.Secret) {
			t.Fatalf("unexpected stored envelope: %q", encrypted)
		}
		if env.queryInt("SELECT enabled FROM user_totp WHERE user_id = ?", user.ID) != 0 {
			t.Fatal("setup enabled TOTP prematurely")
		}
		plain := testkeys.Decrypt(t, env.suite, encrypted, "user_totp", "secret_encrypted", user.ID)
		if string(plain) != string(rawSecret) {
			t.Fatalf("decrypted secret = %q, want %q", plain, rawSecret)
		}
		wrongCtx, _ := crypto.EnvelopeContext("user_totp", "secret_encrypted", "other-user")
		if _, err := env.suite.Decrypt(encrypted, wrongCtx); err == nil {
			t.Fatal("envelope decrypted under wrong user context")
		}

		// 未启用时重复 setup 覆盖 secret 并清空 confirmed_at/last_used_at。
		env.exec("UPDATE user_totp SET confirmed_at = 123, last_used_at = 456 WHERE user_id = ?", user.ID)
		second, appErr := env.svc.SetupTOTP(env.ctx, user.ID)
		if appErr != nil {
			t.Fatalf("second SetupTOTP: %v", appErr)
		}
		if second.Secret == setup.Secret {
			t.Fatal("pending setup did not rotate secret")
		}
		if n := env.queryInt("SELECT COUNT(*) FROM user_totp WHERE user_id = ? AND confirmed_at IS NULL AND last_used_at IS NULL AND enabled = 0", user.ID); n != 1 {
			t.Fatalf("pending setup state rows = %d", n)
		}
		setup = second

		// verify：有效验证码返回状态且不写 last_used_at；错误 401；格式非法 422。
		verify, appErr := env.svc.VerifySetupTOTP(env.ctx, user.ID, totpCodeNow(t, setup.Secret, 0))
		if appErr != nil || !verify.Valid || verify.Enabled || !verify.ConfirmedAt.IsZero() {
			t.Fatalf("VerifySetupTOTP = (%+v,%v)", verify, appErr)
		}
		if n := env.queryInt("SELECT COUNT(*) FROM user_totp WHERE user_id = ? AND last_used_at IS NULL", user.ID); n != 1 {
			t.Fatal("verify mutated last_used_at")
		}
		requireCode(t, func() *core.Error {
			_, err := env.svc.VerifySetupTOTP(env.ctx, user.ID, differentTOTPCode(t, setup.Secret, 0))
			return err
		}(), core.CodeUnauthenticated)
		if _, appErr := env.svc.VerifySetupTOTP(env.ctx, user.ID, "12ab"); appErr == nil || appErr.Code != core.CodeValidationError ||
			len(appErr.Fields) != 1 || appErr.Fields[0].Field != "totp_code" || appErr.Fields[0].Code != core.FieldInvalidFormat {
			t.Fatalf("malformed verify = %+v", appErr)
		}

		// enable：需要有效会话与验证码；成功后 enabled=1、confirmed_at、代际+1、旧会话全部吊销并签发新会话。
		login, appErr := env.svc.Login(env.ctx, "totp@example.com", testPassword)
		if appErr != nil || login.Session == nil {
			t.Fatalf("pre-enable login: %+v %v", login, appErr)
		}
		oldSession := *login.Session
		generationBefore := env.queryInt("SELECT session_generation FROM users WHERE id = ?", user.ID)
		env.audit.reset()
		enableCode := totpCodeNow(t, setup.Secret, 0)
		enabled, appErr := env.svc.EnableTOTP(env.ctx, user.ID, oldSession.ID, enableCode)
		if appErr != nil {
			t.Fatalf("EnableTOTP: %v", appErr)
		}
		if !enabled.Enabled || enabled.ConfirmedAt.IsZero() || enabled.Session.ID == oldSession.ID ||
			enabled.Session.Token == oldSession.Token {
			t.Fatalf("enable result = %+v", enabled)
		}
		if got := env.queryInt("SELECT session_generation FROM users WHERE id = ?", user.ID); got != generationBefore+1 {
			t.Fatalf("generation = %d, want %d", got, generationBefore+1)
		}
		if n := env.queryInt("SELECT COUNT(*) FROM user_totp WHERE user_id = ? AND enabled = 1 AND confirmed_at IS NOT NULL AND last_used_at IS NOT NULL", user.ID); n != 1 {
			t.Fatalf("enabled totp row count = %d", n)
		}
		if _, err := env.svc.ValidateSession(env.ctx, oldSession.Token); !errors.Is(err, identity.ErrSessionInvalid) {
			t.Fatalf("old session still valid: %v", err)
		}
		if n := env.queryInt("SELECT COUNT(*) FROM user_sessions WHERE id = ? AND revoked_reason = 'totp_changed' AND revoked_at IS NOT NULL", oldSession.ID); n != 1 {
			t.Fatal("old session not revoked with totp_changed")
		}
		if _, err := env.svc.ValidateSession(env.ctx, enabled.Session.Token); err != nil {
			t.Fatalf("new session invalid: %v", err)
		}
		events := env.audit.snapshot()
		if len(events) != 1 || events[0].Action != identity.AuditActionTOTPEnabled || events[0].Outcome != "success" ||
			events[0].ActorID != user.ID || events[0].ResourceID != user.ID {
			t.Fatalf("enable audit = %+v", events)
		}
		rawAudit, _ := json.Marshal(events)
		for _, secret := range []string{setup.Secret, enableCode, testPassword, env.queryString("SELECT secret_encrypted FROM user_totp WHERE user_id = ?", user.ID)} {
			if strings.Contains(string(rawAudit), secret) {
				t.Fatalf("audit leaked secret %q: %s", secret, rawAudit)
			}
		}

		// 已启用时重复 setup / enable -> 409 TOTP_ALREADY_ENABLED。
		requireCode(t, func() *core.Error {
			_, err := env.svc.SetupTOTP(env.ctx, user.ID)
			return err
		}(), core.CodeTOTPAlreadyEnabled)
		requireCode(t, func() *core.Error {
			_, err := env.svc.EnableTOTP(env.ctx, user.ID, enabled.Session.ID, enableCode)
			return err
		}(), core.CodeTOTPAlreadyEnabled)

		// 重放：刚用于启用的验证码经 VerifyTOTP 拒绝；last_used_at 已写入对齐的步边界。
		if ok, err := env.svc.VerifyTOTP(env.ctx, user.ID, enableCode); err != nil || ok {
			t.Fatalf("replayed enable code VerifyTOTP = (%v,%v), want (false,nil)", ok, err)
		}
		lastUsed := env.queryInt("SELECT last_used_at FROM user_totp WHERE user_id = ?", user.ID)
		nowMS := env.nowMillis()
		if lastUsed == 0 || lastUsed%identity.TOTPPeriodMillis != 0 ||
			lastUsed < nowMS-2*identity.TOTPPeriodMillis || lastUsed > nowMS+identity.TOTPPeriodMillis {
			t.Fatalf("last_used_at = %d not an accepted step boundary (now=%d)", lastUsed, nowMS)
		}

		// disable：错误口令/错误验证码 401 不改状态；正确口令+有效验证码删除行、递增代际、轮换会话并审计。
		nextCode := totpCodeNow(t, setup.Secret, 30*time.Second)
		generationBeforeDisable := env.queryInt("SELECT session_generation FROM users WHERE id = ?", user.ID)
		requireCode(t, func() *core.Error {
			_, err := env.svc.DisableTOTP(env.ctx, user.ID, enabled.Session.ID, "wrong password value", nextCode)
			return err
		}(), core.CodeUnauthenticated)
		requireCode(t, func() *core.Error {
			_, err := env.svc.DisableTOTP(env.ctx, user.ID, enabled.Session.ID, testPassword, differentTOTPCode(t, setup.Secret, 30*time.Second))
			return err
		}(), core.CodeUnauthenticated)
		if env.queryInt("SELECT COUNT(*) FROM user_totp WHERE user_id = ? AND enabled = 1", user.ID) != 1 ||
			env.queryInt("SELECT session_generation FROM users WHERE id = ?", user.ID) != generationBeforeDisable {
			t.Fatal("failed disable mutated state")
		}
		env.audit.reset()
		disabled, appErr := env.svc.DisableTOTP(env.ctx, user.ID, enabled.Session.ID, testPassword, nextCode)
		if appErr != nil {
			t.Fatalf("DisableTOTP: %v", appErr)
		}
		if disabled.Enabled || !disabled.ConfirmedAt.IsZero() || disabled.Session.ID == enabled.Session.ID {
			t.Fatalf("disable result = %+v", disabled)
		}
		if n := env.queryInt("SELECT COUNT(*) FROM user_totp WHERE user_id = ?", user.ID); n != 0 {
			t.Fatalf("user_totp row remains after disable: %d", n)
		}
		if got := env.queryInt("SELECT session_generation FROM users WHERE id = ?", user.ID); got != generationBeforeDisable+1 {
			t.Fatalf("generation after disable = %d, want %d", got, generationBeforeDisable+1)
		}
		if n := env.queryInt("SELECT COUNT(*) FROM user_sessions WHERE id = ? AND revoked_reason = 'totp_changed'", enabled.Session.ID); n != 1 {
			t.Fatal("enable session not revoked on disable")
		}
		if _, err := env.svc.ValidateSession(env.ctx, disabled.Session.Token); err != nil {
			t.Fatalf("post-disable session invalid: %v", err)
		}
		events = env.audit.snapshot()
		if len(events) != 1 || events[0].Action != identity.AuditActionTOTPDisabled || events[0].Outcome != "success" {
			t.Fatalf("disable audit = %+v", events)
		}
		// 禁用后登录不再要求 MFA。
		afterLogin, appErr := env.svc.Login(env.ctx, "totp@example.com", testPassword)
		if appErr != nil || afterLogin.MFARequired || afterLogin.Session == nil {
			t.Fatalf("post-disable login = (%+v,%v)", afterLogin, appErr)
		}
	})
}

func TestTOTPFeatureDisabledAndKeyringFailClosed(t *testing.T) {
	testdb.EachDialect(t, func(t *testing.T, db *testdb.DB) {
		st := db.Open(t)
		suite := testkeys.Suite(t)
		env := newTOTPTestEnv(t, st, suite)
		user := env.mustRegister("off@example.com", testPassword, "").User
		// 默认 otp_enabled=false：四个自助端点均 403 FEATURE_DISABLED（先于字段校验）。
		for name, call := range map[string]func() *core.Error{
			"setup":   func() *core.Error { _, err := env.svc.SetupTOTP(env.ctx, user.ID); return err },
			"verify":  func() *core.Error { _, err := env.svc.VerifySetupTOTP(env.ctx, user.ID, "bad"); return err },
			"enable":  func() *core.Error { _, err := env.svc.EnableTOTP(env.ctx, user.ID, "sess", "bad"); return err },
			"disable": func() *core.Error { _, err := env.svc.DisableTOTP(env.ctx, user.ID, "sess", "", "bad"); return err },
		} {
			appErr := call()
			if appErr == nil || appErr.Code != core.CodeFeatureDisabled {
				t.Fatalf("%s disabled feature = %+v, want FEATURE_DISABLED", name, appErr)
			}
		}
		if n := env.queryInt("SELECT COUNT(*) FROM user_totp"); n != 0 {
			t.Fatalf("disabled feature wrote user_totp rows=%d", n)
		}
		// verify-mfa 在 otp_enabled=false 时拒绝。
		requireCode(t, func() *core.Error {
			_, err := env.svc.VerifyMFA(env.ctx, identity.VerifyMFAInput{ChallengeToken: "cnxc_" + strings.Repeat("A", 43), TOTPCode: "123456"})
			return err
		}(), core.CodeFeatureDisabled)

		// otp_enabled=true 但密钥环缺失：setup fail-closed 503 且不写行。
		env.writeSettings(`{"security":{"otp_enabled":true}}`)
		noKeyringSuite, err := crypto.NewDefaultSuite("")
		if err != nil {
			t.Fatal(err)
		}
		noKeyring := newTOTPTestEnv(t, st, noKeyringSuite)
		requireCode(t, func() *core.Error {
			_, err := noKeyring.svc.SetupTOTP(noKeyring.ctx, user.ID)
			return err
		}(), core.CodeServiceUnavailable)
		if n := env.queryInt("SELECT COUNT(*) FROM user_totp WHERE user_id = ?", user.ID); n != 0 {
			t.Fatal("missing keyring wrote user_totp row")
		}

		// 随机源失败：fail-closed 且不写行。
		failRandom := newTOTPTestEnv(t, st, suite, identity.WithRandomBytes(func(int) ([]byte, error) {
			return nil, errors.New("rng unavailable")
		}))
		requireCode(t, func() *core.Error {
			_, err := failRandom.svc.SetupTOTP(failRandom.ctx, user.ID)
			return err
		}(), core.CodeInternalError)
		if n := env.queryInt("SELECT COUNT(*) FROM user_totp WHERE user_id = ?", user.ID); n != 0 {
			t.Fatal("random failure wrote user_totp row")
		}

		// 已存在 enabled=1 行时，otp_enabled=false 登录不要求/不接受 TOTP 预认证。
		now := env.nowMillis()
		env.exec(`INSERT INTO user_totp (user_id, secret_encrypted, enabled, confirmed_at, last_used_at, created_at, updated_at)
			VALUES (?, 'cipher', 1, ?, NULL, ?, ?)`, user.ID, now, now, now)
		env.writeSettings(`{"security":{"otp_enabled":false}}`)
		login, appErr := env.svc.Login(env.ctx, "off@example.com", testPassword)
		if appErr != nil || login.MFARequired || login.Session == nil {
			t.Fatalf("otp_enabled=false login = (%+v,%v)", login, appErr)
		}
	})
}

func TestTOTPAdminUnbindGenerationAuditAndIdempotency(t *testing.T) {
	eachTOTPDialect(t, func(t *testing.T, env *totpTestEnv) {
		env.writeSettings(`{"security":{"registration_enabled":true,"otp_enabled":true}}`)
		admin := env.mustRegister("admin-unbind@example.com", testPassword, "").User
		target := env.mustRegister("target@example.com", testPassword, "").User
		secret, activeSession := env.setupAndEnable(t, target.ID, "target@example.com")
		// 为测试管理员解绑吊销，准备一次 verify-mfa 新会话（与启用后的会话共 2 个活跃会话）。
		challenge, appErr := env.svc.Login(env.ctx, "target@example.com", testPassword)
		if appErr != nil || !challenge.MFARequired {
			t.Fatalf("mfa login: %+v %v", challenge, appErr)
		}
		// 清空 last_used_at 后使用当前步验证码完成 MFA 登录。
		env.exec("UPDATE user_totp SET last_used_at = NULL WHERE user_id = ?", target.ID)
		mfaResult, appErr := env.svc.VerifyMFA(env.ctx, identity.VerifyMFAInput{
			ChallengeToken: challenge.ChallengeToken, TOTPCode: totpCodeNow(t, secret, 0),
		})
		if appErr != nil {
			t.Fatalf("VerifyMFA: %v", appErr)
		}
		secondSession := mfaResult.Session
		_ = activeSession

		// 即使 otp_enabled=false，管理员解绑仍可清理并审计。
		env.writeSettings(`{"security":{"registration_enabled":true,"otp_enabled":false}}`)
		genBefore := env.queryInt("SELECT session_generation FROM users WHERE id = ?", target.ID)
		env.audit.reset()
		if appErr := env.svc.AdminUnbindTOTP(env.ctx, admin.ID, target.ID); appErr != nil {
			t.Fatalf("AdminUnbindTOTP: %v", appErr)
		}
		if n := env.queryInt("SELECT COUNT(*) FROM user_totp WHERE user_id = ?", target.ID); n != 0 {
			t.Fatalf("user_totp remains: %d", n)
		}
		if got := env.queryInt("SELECT session_generation FROM users WHERE id = ?", target.ID); got != genBefore+1 {
			t.Fatalf("generation = %d, want %d", got, genBefore+1)
		}
		if n := env.queryInt("SELECT COUNT(*) FROM user_sessions WHERE user_id = ? AND revoked_at IS NOT NULL AND revoked_reason = 'totp_admin_reset'", target.ID); n != 2 {
			t.Fatalf("revoked sessions = %d, want 2", n)
		}
		if n := env.queryInt("SELECT COUNT(*) FROM user_sessions WHERE user_id = ? AND revoked_at IS NULL", target.ID); n != 0 {
			t.Fatalf("active sessions remain after admin unbind: %d", n)
		}
		for _, token := range []string{activeSession.Token, secondSession.Token} {
			if _, err := env.svc.ValidateSession(env.ctx, token); !errors.Is(err, identity.ErrSessionInvalid) {
				t.Fatalf("session still valid after admin unbind: %v", err)
			}
		}
		events := env.audit.snapshot()
		if len(events) != 1 || events[0].Action != identity.AuditActionTOTPAdminReset || events[0].Outcome != "success" ||
			events[0].ActorID != admin.ID || events[0].ResourceID != target.ID ||
			events[0].Details["reason"] != "totp_admin_reset" {
			t.Fatalf("admin unbind audit = %+v", events)
		}
		rawAudit, _ := json.Marshal(events)
		if strings.Contains(string(rawAudit), secret) {
			t.Fatalf("admin unbind audit leaked secret: %s", rawAudit)
		}
		// 重复解绑幂等：不再递增代际/不写审计；不存在或软删除目标 404。
		env.audit.reset()
		if appErr := env.svc.AdminUnbindTOTP(env.ctx, admin.ID, target.ID); appErr != nil {
			t.Fatalf("repeat AdminUnbindTOTP: %v", appErr)
		}
		if env.queryInt("SELECT session_generation FROM users WHERE id = ?", target.ID) != genBefore+1 || len(env.audit.snapshot()) != 0 {
			t.Fatal("idempotent admin unbind mutated state/audit")
		}
		requireCode(t, env.svc.AdminUnbindTOTP(env.ctx, admin.ID, core.MustUUIDv7().String()), core.CodeNotFound)
		env.exec("UPDATE users SET deleted_at = ? WHERE id = ?", env.nowMillis(), target.ID)
		requireCode(t, env.svc.AdminUnbindTOTP(env.ctx, admin.ID, target.ID), core.CodeNotFound)
	})
}

func TestVerifyMFAChallengeAttemptsConsumeReplayAndInvalidation(t *testing.T) {
	eachTOTPDialect(t, func(t *testing.T, env *totpTestEnv) {
		env.writeSettings(`{"security":{"registration_enabled":true,"otp_enabled":true}}`)
		user := env.mustRegister("mfa-flow@example.com", testPassword, "").User
		secret, _ := env.setupAndEnable(t, user.ID, "mfa-flow@example.com")

		// 登录签发 mfa_login 挑战（不签会话）。
		login, appErr := env.svc.Login(env.ctx, "mfa-flow@example.com", testPassword)
		if appErr != nil || !login.MFARequired || login.Session != nil || login.ChallengeToken == "" {
			t.Fatalf("MFA login = (%+v,%v)", login, appErr)
		}
		token1 := login.ChallengeToken
		// 格式错误 422；错误验证码 401 且不消耗挑战、attempts 原子递增。
		if _, appErr := env.svc.VerifyMFA(env.ctx, identity.VerifyMFAInput{ChallengeToken: token1, TOTPCode: "12ab"}); appErr == nil ||
			appErr.Code != core.CodeValidationError || len(appErr.Fields) != 1 || appErr.Fields[0].Field != "totp_code" {
			t.Fatalf("malformed verify-mfa = %+v", appErr)
		}
		env.audit.reset()
		for attempt := 1; attempt <= 5; attempt++ {
			wrong := differentTOTPCode(t, secret, 0)
			_, appErr := env.svc.VerifyMFA(env.ctx, identity.VerifyMFAInput{ChallengeToken: token1, TOTPCode: wrong})
			requireCode(t, appErr, core.CodeUnauthenticated)
			if got := env.queryInt("SELECT attempts FROM auth_challenges WHERE token_hash = ?", identity.HashToken(token1)); got != int64(attempt) {
				t.Fatalf("attempts after %d failures = %d", attempt, got)
			}
			if got := env.queryInt("SELECT COUNT(*) FROM auth_challenges WHERE token_hash = ? AND consumed_at IS NULL", identity.HashToken(token1)); got != 1 {
				t.Fatal("wrong TOTP consumed challenge")
			}
		}
		// 5 次后即使 TOTP 正确也拒绝（挑战失效），仍不消费。
		_, appErr = env.svc.VerifyMFA(env.ctx, identity.VerifyMFAInput{
			ChallengeToken: token1, TOTPCode: totpCodeNow(t, secret, 0),
		})
		requireCode(t, appErr, core.CodeUnauthenticated)
		if got := env.queryInt("SELECT attempts FROM auth_challenges WHERE token_hash = ?", identity.HashToken(token1)); got != 5 {
			t.Fatalf("attempts after exhausted = %d, want 5", got)
		}
		if got := env.queryInt("SELECT COUNT(*) FROM user_sessions WHERE user_id = ? AND revoked_at IS NULL", user.ID); got != 1 {
			t.Fatalf("active sessions before successful MFA = %d, want pre-enable session only", got)
		}
		events := env.audit.snapshot()
		if len(events) < 6 {
			t.Fatalf("mfa failure audit events = %d", len(events))
		}
		for _, ev := range events {
			if ev.Action != identity.AuditActionMFAFailed || ev.Outcome != "failure" || ev.Details["reason"] == nil {
				t.Fatalf("unexpected mfa failure audit: %+v", ev)
			}
		}
		rawAudit, _ := json.Marshal(events)
		for _, leaked := range []string{token1, secret, testPassword, totpCodeNow(t, secret, 0)} {
			if strings.Contains(string(rawAudit), leaked) {
				t.Fatalf("MFA failure audit leaked %q", leaked)
			}
		}

		// 新挑战 + 正确验证码：条件消费挑战、更新 last_used_at、创建全新会话。
		env.exec("UPDATE user_totp SET last_used_at = NULL WHERE user_id = ?", user.ID)
		login2, appErr := env.svc.Login(env.ctx, "mfa-flow@example.com", testPassword)
		if appErr != nil || !login2.MFARequired {
			t.Fatalf("second mfa login: %+v %v", login2, appErr)
		}
		token2 := login2.ChallengeToken
		env.audit.reset()
		code2 := totpCodeNow(t, secret, 0)
		result, appErr := env.svc.VerifyMFA(env.ctx, identity.VerifyMFAInput{ChallengeToken: token2, TOTPCode: code2})
		if appErr != nil {
			t.Fatalf("VerifyMFA success: %v", appErr)
		}
		if result.Session.Token == "" || result.Session.ID == "" || result.User.ID != user.ID || result.User.Email != "mfa-flow@example.com" {
			t.Fatalf("VerifyMFA result = %+v", result)
		}
		if _, err := env.svc.ValidateSession(env.ctx, result.Session.Token); err != nil {
			t.Fatalf("MFA session invalid: %v", err)
		}
		if got := env.queryInt("SELECT COUNT(*) FROM auth_challenges WHERE token_hash = ? AND consumed_at IS NOT NULL", identity.HashToken(token2)); got != 1 {
			t.Fatal("successful MFA did not consume challenge")
		}
		if got := env.queryInt("SELECT last_used_at FROM user_totp WHERE user_id = ?", user.ID); got == 0 {
			t.Fatal("successful MFA did not update last_used_at")
		}
		if got := env.queryInt("SELECT last_login_at FROM users WHERE id = ?", user.ID); got == 0 {
			t.Fatal("successful MFA did not update last_login_at")
		}
		events = env.audit.snapshot()
		if len(events) != 1 || events[0].Action != identity.AuditActionMFAVerified || events[0].Outcome != "success" ||
			events[0].ActorID != user.ID || events[0].ResourceID != user.ID {
			t.Fatalf("MFA verified audit = %+v", events)
		}
		// 挑战不可复用（已消费，再次正确验证码也拒绝且不再创建会话）。
		sessionsBefore := env.queryInt("SELECT COUNT(*) FROM user_sessions WHERE user_id = ?", user.ID)
		_, appErr = env.svc.VerifyMFA(env.ctx, identity.VerifyMFAInput{ChallengeToken: token2, TOTPCode: code2})
		requireCode(t, appErr, core.CodeUnauthenticated)
		if got := env.queryInt("SELECT COUNT(*) FROM user_sessions WHERE user_id = ?", user.ID); got != sessionsBefore {
			t.Fatal("reused challenge created session")
		}

		// 新挑战 + 重放相同验证码：拒绝、不消费挑战、attempts 递增；下一时间步成功。
		login3, appErr := env.svc.Login(env.ctx, "mfa-flow@example.com", testPassword)
		if appErr != nil || !login3.MFARequired {
			t.Fatalf("third mfa login: %+v %v", login3, appErr)
		}
		token3 := login3.ChallengeToken
		_, appErr = env.svc.VerifyMFA(env.ctx, identity.VerifyMFAInput{ChallengeToken: token3, TOTPCode: code2})
		requireCode(t, appErr, core.CodeUnauthenticated)
		if got := env.queryInt("SELECT attempts FROM auth_challenges WHERE token_hash = ?", identity.HashToken(token3)); got != 1 {
			t.Fatalf("replay did not increment attempts: %d", got)
		}
		if got := env.queryInt("SELECT COUNT(*) FROM auth_challenges WHERE token_hash = ? AND consumed_at IS NULL", identity.HashToken(token3)); got != 1 {
			t.Fatal("replay consumed challenge")
		}
		if _, appErr := env.svc.VerifyMFA(env.ctx, identity.VerifyMFAInput{
			ChallengeToken: token3, TOTPCode: totpCodeNow(t, secret, 30*time.Second),
		}); appErr != nil {
			t.Fatalf("next-step MFA after replay: %v", appErr)
		}
	})
}

func TestVerifyMFAConcurrentSingleWinnerAndSingleSession(t *testing.T) {
	eachTOTPDialect(t, func(t *testing.T, env *totpTestEnv) {
		env.writeSettings(`{"security":{"registration_enabled":true,"otp_enabled":true,"single_session":true}}`)
		user := env.mustRegister("mfa-race@example.com", testPassword, "").User
		secret, enableSession := env.setupAndEnable(t, user.ID, "mfa-race@example.com")

		login, appErr := env.svc.Login(env.ctx, "mfa-race@example.com", testPassword)
		if appErr != nil || !login.MFARequired {
			t.Fatalf("mfa login: %+v %v", login, appErr)
		}
		env.exec("UPDATE user_totp SET last_used_at = NULL WHERE user_id = ?", user.ID)
		code := totpCodeNow(t, secret, 0)
		const workers = 6
		start := make(chan struct{})
		var wg sync.WaitGroup
		type outcome struct {
			res    identity.VerifyMFAResult
			appErr *core.Error
		}
		results := make(chan outcome, workers)
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				res, err := env.svc.VerifyMFA(env.ctx, identity.VerifyMFAInput{
					ChallengeToken: login.ChallengeToken, TOTPCode: code,
				})
				results <- outcome{res: res, appErr: err}
			}()
		}
		close(start)
		wg.Wait()
		close(results)
		successes := 0
		var winner identity.VerifyMFAResult
		for out := range results {
			if out.appErr == nil {
				successes++
				winner = out.res
			} else if out.appErr.Code != core.CodeUnauthenticated {
				t.Fatalf("concurrent loser error = %+v", out.appErr)
			}
		}
		if successes != 1 {
			t.Fatalf("concurrent verify-mfa successes = %d, want 1", successes)
		}
		if got := env.queryInt("SELECT COUNT(*) FROM auth_challenges WHERE token_hash = ? AND consumed_at IS NOT NULL", identity.HashToken(login.ChallengeToken)); got != 1 {
			t.Fatalf("consumed challenge rows = %d, want 1", got)
		}
		// single_session：旧会话（含启用时轮换出的会话）全部吊销，仅新会话活跃。
		if _, err := env.svc.ValidateSession(env.ctx, enableSession.Token); !errors.Is(err, identity.ErrSessionInvalid) {
			t.Fatalf("old enable session still valid under single_session: %v", err)
		}
		if _, err := env.svc.ValidateSession(env.ctx, winner.Session.Token); err != nil {
			t.Fatalf("winning MFA session invalid: %v", err)
		}
		if got := env.queryInt("SELECT COUNT(*) FROM user_sessions WHERE user_id = ? AND revoked_at IS NULL", user.ID); got != 1 {
			t.Fatalf("active sessions after single_session MFA = %d, want 1", got)
		}
		if got := env.queryInt("SELECT COUNT(*) FROM user_sessions WHERE user_id = ? AND revoked_reason = 'single_session'", user.ID); got < 1 {
			t.Fatalf("single_session revocations = %d", got)
		}
	})
}

func TestVerifyMFAChallengeInvalidationExpiryInactiveAndPasswordChange(t *testing.T) {
	eachTOTPDialect(t, func(t *testing.T, env *totpTestEnv) {
		env.writeSettings(`{"security":{"registration_enabled":true,"otp_enabled":true}}`)
		user := env.mustRegister("mfa-invalidate@example.com", testPassword, "").User
		secret, _ := env.setupAndEnable(t, user.ID, "mfa-invalidate@example.com")

		loginPassword := testPassword
		newChallenge := func() string {
			env.exec("UPDATE user_totp SET last_used_at = NULL WHERE user_id = ?", user.ID)
			login, appErr := env.svc.Login(env.ctx, "mfa-invalidate@example.com", loginPassword)
			if appErr != nil || !login.MFARequired {
				t.Fatalf("mfa login: %+v %v", login, appErr)
			}
			return login.ChallengeToken
		}

		// 过期挑战：拒绝且不消费，也不递增 attempts。
		tokenExpired := newChallenge()
		env.exec("UPDATE auth_challenges SET expires_at = ? WHERE token_hash = ?", env.nowMillis()-1, identity.HashToken(tokenExpired))
		_, appErr := env.svc.VerifyMFA(env.ctx, identity.VerifyMFAInput{ChallengeToken: tokenExpired, TOTPCode: totpCodeNow(t, secret, 0)})
		requireCode(t, appErr, core.CodeUnauthenticated)
		if got := env.queryInt("SELECT attempts FROM auth_challenges WHERE token_hash = ?", identity.HashToken(tokenExpired)); got != 0 {
			t.Fatalf("expired challenge attempts=%d", got)
		}
		if got := env.queryInt("SELECT COUNT(*) FROM auth_challenges WHERE token_hash = ? AND consumed_at IS NULL", identity.HashToken(tokenExpired)); got != 1 {
			t.Fatal("expired challenge consumed")
		}

		// 未知/畸形挑战令牌 -> 401。
		for _, bad := range []string{"", "cnxc_short", "cnxs_" + strings.Repeat("A", 43)} {
			_, appErr := env.svc.VerifyMFA(env.ctx, identity.VerifyMFAInput{ChallengeToken: bad, TOTPCode: totpCodeNow(t, secret, 0)})
			requireCode(t, appErr, core.CodeUnauthenticated)
		}

		// 改密（管理员重置）前签发的挑战失效，且不被消费。
		tokenPwd := newChallenge()
		time.Sleep(2 * time.Millisecond)
		loginPassword = "another long passphrase value"
		if appErr := env.svc.AdminResetPassword(env.ctx, "admin-actor", user.ID, loginPassword); appErr != nil {
			t.Fatalf("AdminResetPassword: %v", appErr)
		}
		_, appErr = env.svc.VerifyMFA(env.ctx, identity.VerifyMFAInput{ChallengeToken: tokenPwd, TOTPCode: totpCodeNow(t, secret, 30*time.Second)})
		requireCode(t, appErr, core.CodeUnauthenticated)
		if got := env.queryInt("SELECT COUNT(*) FROM auth_challenges WHERE token_hash = ? AND consumed_at IS NULL AND attempts = 0", identity.HashToken(tokenPwd)); got != 1 {
			t.Fatal("password-invalidated challenge was consumed/incremented")
		}

		// 停用 / 软删除用户：拒绝且不消费。
		tokenDisabled := newChallenge()
		env.exec("UPDATE users SET is_active = 0 WHERE id = ?", user.ID)
		_, appErr = env.svc.VerifyMFA(env.ctx, identity.VerifyMFAInput{ChallengeToken: tokenDisabled, TOTPCode: totpCodeNow(t, secret, 30*time.Second)})
		requireCode(t, appErr, core.CodeUnauthenticated)
		env.exec("UPDATE users SET is_active = 1, deleted_at = ? WHERE id = ?", env.nowMillis(), user.ID)
		_, appErr = env.svc.VerifyMFA(env.ctx, identity.VerifyMFAInput{ChallengeToken: tokenDisabled, TOTPCode: totpCodeNow(t, secret, 30*time.Second)})
		requireCode(t, appErr, core.CodeUnauthenticated)
		if got := env.queryInt("SELECT COUNT(*) FROM auth_challenges WHERE token_hash = ? AND consumed_at IS NULL", identity.HashToken(tokenDisabled)); got != 1 {
			t.Fatal("inactive/deleted user challenge consumed")
		}

		// TOTP 未启用（管理员解绑）时挑战拒绝。
		env.exec("UPDATE users SET deleted_at = NULL WHERE id = ?", user.ID)
		tokenUnbound := newChallenge()
		if appErr := env.svc.AdminUnbindTOTP(env.ctx, "admin-actor", user.ID); appErr != nil {
			t.Fatalf("AdminUnbindTOTP: %v", appErr)
		}
		_, appErr = env.svc.VerifyMFA(env.ctx, identity.VerifyMFAInput{ChallengeToken: tokenUnbound, TOTPCode: totpCodeNow(t, secret, 30*time.Second)})
		requireCode(t, appErr, core.CodeUnauthenticated)
	})
}

func TestVerifyMFATransactionFailureRollsBackChallengeAndReplayState(t *testing.T) {
	eachTOTPDialect(t, func(t *testing.T, env *totpTestEnv) {
		env.writeSettings(`{"security":{"registration_enabled":true,"otp_enabled":true}}`)
		user := env.mustRegister("mfa-rollback@example.com", testPassword, "").User
		secret, _ := env.setupAndEnable(t, user.ID, "mfa-rollback@example.com")

		login, appErr := env.svc.Login(env.ctx, "mfa-rollback@example.com", testPassword)
		if appErr != nil || !login.MFARequired || login.ChallengeToken == "" {
			t.Fatalf("mfa login: %+v %v", login, appErr)
		}
		token := login.ChallengeToken
		env.exec("UPDATE user_totp SET last_used_at = NULL WHERE user_id = ?", user.ID)
		code := totpCodeNow(t, secret, 0)
		sessionsBefore := env.queryInt("SELECT COUNT(*) FROM user_sessions WHERE user_id = ?", user.ID)

		// 注入事务后段失败：user_sessions INSERT 失败（SQLite/PostgreSQL 双方言 trigger）。
		if env.st.Dialect() == store.DialectSQLite {
			env.exec(`CREATE TRIGGER containix_test_fail_session_insert
				BEFORE INSERT ON user_sessions
				BEGIN
					SELECT RAISE(ABORT, 'session insert failed');
				END`)
		} else {
			env.exec(`CREATE OR REPLACE FUNCTION containix_test_fail_session_insert() RETURNS trigger
				LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'session insert failed'; END $$`)
			env.exec(`CREATE TRIGGER containix_test_fail_session_insert
				BEFORE INSERT ON user_sessions
				FOR EACH ROW EXECUTE FUNCTION containix_test_fail_session_insert()`)
		}
		dropFailure := func() {
			if env.st.Dialect() == store.DialectSQLite {
				env.exec("DROP TRIGGER IF EXISTS containix_test_fail_session_insert")
				return
			}
			env.exec("DROP TRIGGER IF EXISTS containix_test_fail_session_insert ON user_sessions")
			env.exec("DROP FUNCTION IF EXISTS containix_test_fail_session_insert()")
		}

		env.audit.reset()
		_, appErr = env.svc.VerifyMFA(env.ctx, identity.VerifyMFAInput{ChallengeToken: token, TOTPCode: code})
		requireCode(t, appErr, core.CodeInternalError)
		if got := env.queryInt("SELECT COUNT(*) FROM auth_challenges WHERE token_hash = ? AND consumed_at IS NULL AND attempts = 0", identity.HashToken(token)); got != 1 {
			t.Fatal("failed VerifyMFA transaction consumed/incremented challenge")
		}
		if got := env.queryInt("SELECT COUNT(*) FROM user_totp WHERE user_id = ? AND last_used_at IS NULL", user.ID); got != 1 {
			t.Fatal("failed VerifyMFA transaction persisted last_used_at")
		}
		if got := env.queryInt("SELECT COUNT(*) FROM user_sessions WHERE user_id = ?", user.ID); got != sessionsBefore {
			t.Fatalf("sessions after failed VerifyMFA = %d, want %d", got, sessionsBefore)
		}
		for _, ev := range env.audit.snapshot() {
			if ev.Action == identity.AuditActionMFAVerified {
				t.Fatalf("failed VerifyMFA transaction wrote verified audit: %+v", ev)
			}
		}

		// 移除失败条件后，同一挑战 + 同一验证码（同一步边界）可成功消费并创建会话。
		dropFailure()
		result, appErr := env.svc.VerifyMFA(env.ctx, identity.VerifyMFAInput{ChallengeToken: token, TOTPCode: code})
		if appErr != nil {
			t.Fatalf("VerifyMFA retry after rollback: %v", appErr)
		}
		if result.Session.Token == "" {
			t.Fatal("VerifyMFA retry did not create session")
		}
		if got := env.queryInt("SELECT COUNT(*) FROM auth_challenges WHERE token_hash = ? AND consumed_at IS NOT NULL AND attempts = 0", identity.HashToken(token)); got != 1 {
			t.Fatal("VerifyMFA retry did not consume challenge")
		}
		if got := env.queryInt("SELECT COUNT(*) FROM user_totp WHERE user_id = ? AND last_used_at IS NOT NULL", user.ID); got != 1 {
			t.Fatal("VerifyMFA retry did not persist last_used_at")
		}
		if got := env.queryInt("SELECT COUNT(*) FROM user_sessions WHERE user_id = ?", user.ID); got != sessionsBefore+1 {
			t.Fatalf("sessions after retry = %d, want %d", got, sessionsBefore+1)
		}
	})
}

func TestVerifyMFAChallengeInvalidatedBySelfPasswordChange(t *testing.T) {
	eachTOTPDialect(t, func(t *testing.T, env *totpTestEnv) {
		env.writeSettings(`{"security":{"registration_enabled":true,"otp_enabled":true}}`)
		user := env.mustRegister("mfa-self-pwd@example.com", testPassword, "").User
		secret, _ := env.setupAndEnable(t, user.ID, "mfa-self-pwd@example.com")
		login, appErr := env.svc.Login(env.ctx, "mfa-self-pwd@example.com", testPassword)
		if appErr != nil || !login.MFARequired {
			t.Fatalf("mfa login: %+v %v", login, appErr)
		}
		token := login.ChallengeToken
		// 确保改密时间晚于挑战创建，避免同毫秒边界使断言不确定。
		time.Sleep(2 * time.Millisecond)
		env.exec("UPDATE user_totp SET last_used_at = NULL WHERE user_id = ?", user.ID)
		if _, appErr := env.svc.ChangePassword(env.ctx, user.ID, identity.ChangePasswordInput{
			CurrentPassword: testPassword,
			NewPassword:     testPassword2,
			TOTPCode:        totpCodeNow(t, secret, 0),
		}); appErr != nil {
			t.Fatalf("self ChangePassword: %v", appErr)
		}
		_, appErr = env.svc.VerifyMFA(env.ctx, identity.VerifyMFAInput{
			ChallengeToken: token, TOTPCode: totpCodeNow(t, secret, 30*time.Second),
		})
		requireCode(t, appErr, core.CodeUnauthenticated)
		if got := env.queryInt("SELECT COUNT(*) FROM auth_challenges WHERE token_hash = ? AND consumed_at IS NULL AND attempts = 0", identity.HashToken(token)); got != 1 {
			t.Fatal("self password change did not invalidate old mfa challenge without consuming it")
		}
	})
}

func TestSetupTOTPEnvelopeContextUsesUserID(t *testing.T) {
	eachTOTPDialect(t, func(t *testing.T, env *totpTestEnv) {
		env.writeSettings(`{"security":{"otp_enabled":true}}`)
		user := env.mustRegister("ctx@example.com", testPassword, "").User
		res, appErr := env.svc.SetupTOTP(env.ctx, user.ID)
		if appErr != nil {
			t.Fatalf("SetupTOTP: %v", appErr)
		}
		encrypted := env.queryString("SELECT secret_encrypted FROM user_totp WHERE user_id = ?", user.ID)
		var envJSON map[string]any
		if err := json.Unmarshal([]byte(encrypted), &envJSON); err != nil {
			t.Fatalf("envelope json: %v", err)
		}
		wantContext := "containix:v1:user_totp.secret_encrypted:" + user.ID
		if envJSON["context"] != wantContext || envJSON["v"] != float64(1) {
			t.Fatalf("envelope fields = %+v", envJSON)
		}
		decrypted := testkeys.Decrypt(t, env.suite, encrypted, "user_totp", "secret_encrypted", user.ID)
		if len(decrypted) != identity.TOTPSecretBytes {
			t.Fatalf("decrypted secret length=%d", len(decrypted))
		}
		if got, _ := identity.DecodeTOTPSecret(res.Secret); string(got) != string(decrypted) {
			t.Fatal("setup response secret differs from encrypted secret")
		}
	})
}

func TestTOTPVerifierReplayProtection(t *testing.T) {
	eachTOTPDialect(t, func(t *testing.T, env *totpTestEnv) {
		env.writeSettings(`{"security":{"registration_enabled":true,"otp_enabled":true}}`)
		user := env.mustRegister("verifier@example.com", testPassword, "").User
		secret, _ := env.setupAndEnable(t, user.ID, "verifier@example.com")
		enableCode := totpCodeNow(t, secret, 0)
		if ok, err := env.svc.VerifyTOTP(env.ctx, user.ID, enableCode); err != nil || ok {
			t.Fatalf("replayed enable code = (%v,%v), want (false,nil)", ok, err)
		}
		nextCode := totpCodeNow(t, secret, 30*time.Second)
		if ok, err := env.svc.VerifyTOTP(env.ctx, user.ID, nextCode); err != nil || !ok {
			t.Fatalf("next-step VerifyTOTP = (%v,%v), want (true,nil)", ok, err)
		}
		if ok, err := env.svc.VerifyTOTP(env.ctx, user.ID, nextCode); err != nil || ok {
			t.Fatalf("replayed next-step VerifyTOTP = (%v,%v), want (false,nil)", ok, err)
		}
		requireCode(t, func() *core.Error {
			_, err := env.svc.VerifySetupTOTP(env.ctx, user.ID, nextCode)
			return err
		}(), core.CodeUnauthenticated)
		if ok, err := env.svc.VerifyTOTP(env.ctx, user.ID, "not-valid"); err != nil || ok {
			t.Fatalf("malformed VerifyTOTP = (%v,%v), want (false,nil)", ok, err)
		}
		// 未启用/不存在用户返回 false 而非错误。
		other := env.mustRegister("no-totp@example.com", testPassword, "").User
		if ok, err := env.svc.VerifyTOTP(env.ctx, other.ID, "123456"); err != nil || ok {
			t.Fatalf("missing row VerifyTOTP = (%v,%v)", ok, err)
		}
	})
}

func TestVerifyMFAConcurrentDifferentCodesSingleWinner(t *testing.T) {
	eachTOTPDialect(t, func(t *testing.T, env *totpTestEnv) {
		env.writeSettings(`{"security":{"registration_enabled":true,"otp_enabled":true}}`)
		user := env.mustRegister("mfa-multi@example.com", testPassword, "").User
		secret, _ := env.setupAndEnable(t, user.ID, "mfa-multi@example.com")
		login, appErr := env.svc.Login(env.ctx, "mfa-multi@example.com", testPassword)
		if appErr != nil || !login.MFARequired {
			t.Fatalf("mfa login: %+v %v", login, appErr)
		}
		env.exec("UPDATE user_totp SET last_used_at = NULL WHERE user_id = ?", user.ID)
		codes := []string{totpCodeNow(t, secret, 0), totpCodeNow(t, secret, 30*time.Second)}
		start := make(chan struct{})
		var wg sync.WaitGroup
		var mu sync.Mutex
		successes := 0
		for _, code := range codes {
			for i := 0; i < 4; i++ {
				code := code
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-start
					_, err := env.svc.VerifyMFA(env.ctx, identity.VerifyMFAInput{ChallengeToken: login.ChallengeToken, TOTPCode: code})
					if err == nil {
						mu.Lock()
						successes++
						mu.Unlock()
					} else if err.Code != core.CodeUnauthenticated {
						t.Errorf("unexpected error: %+v", err)
					}
				}()
			}
		}
		close(start)
		wg.Wait()
		if successes != 1 {
			t.Fatalf("successes = %d, want 1", successes)
		}
		if got := env.queryInt("SELECT COUNT(*) FROM auth_challenges WHERE token_hash = ? AND consumed_at IS NOT NULL", identity.HashToken(login.ChallengeToken)); got != 1 {
			t.Fatalf("consumed rows = %d", got)
		}
	})
}

func TestLoginMFAAndChallengeHashNoSecrets(t *testing.T) {
	eachTOTPDialect(t, func(t *testing.T, env *totpTestEnv) {
		env.writeSettings(`{"security":{"registration_enabled":true,"otp_enabled":true}}`)
		user := env.mustRegister("hash@example.com", testPassword, "").User
		_, _ = env.setupAndEnable(t, user.ID, "hash@example.com")
		login, appErr := env.svc.Login(env.ctx, "hash@example.com", testPassword)
		if appErr != nil || !login.MFARequired {
			t.Fatalf("mfa login: %+v %v", login, appErr)
		}
		hash := env.queryString("SELECT token_hash FROM auth_challenges WHERE user_id = ? ORDER BY created_at DESC LIMIT 1", user.ID)
		sum := sha256.Sum256([]byte(login.ChallengeToken))
		wantHash := strings.ToLower(strings.TrimSpace(jsonHex(sum[:])))
		if hash != wantHash || len(hash) != 64 || strings.Contains(hash, login.ChallengeToken) {
			t.Fatalf("challenge hash mismatch: %q", hash)
		}
		if appErr := env.svc.AdminResetPassword(env.ctx, "admin-actor", user.ID, "another long passphrase value"); appErr != nil {
			t.Fatal(appErr)
		}
	})
}

func jsonHex(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, v := range b {
		out[i*2] = digits[v>>4]
		out[i*2+1] = digits[v&0x0f]
	}
	return string(out)
}

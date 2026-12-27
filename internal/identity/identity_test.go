package identity_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/imleafz/containix/internal/core"
	"github.com/imleafz/containix/internal/crypto"
	"github.com/imleafz/containix/internal/httpx"
	"github.com/imleafz/containix/internal/identity"
	"github.com/imleafz/containix/internal/testutil/testdb"
)

func TestEmailNormalizationAndPasswordPolicy(t *testing.T) {
	validEmails := map[string]string{
		"  Admin@Example.COM ":     "admin@example.com",
		"user+tag@sub.example.org": "user+tag@sub.example.org",
		"a.b@example.com":          "a.b@example.com",
		"A@LOCALHOST":              "a@localhost",
	}
	for raw, want := range validEmails {
		got, ok := identity.NormalizeEmail(raw)
		if !ok || got != want {
			t.Errorf("NormalizeEmail(%q) = (%q,%v), want (%q,true)", raw, got, ok, want)
		}
	}
	invalidEmails := []string{
		"", "   ", "no-at.example.com", "a@", "@example.com", "a@@example.com",
		"a b@example.com", "a@example..com", "a@.example.com", "a@example.com.",
		".a@example.com", "a..b@example.com", "a@-example.com", "a@example-.com",
		"üser@example.com", "a@exämple.com", strings.Repeat("a", 65) + "@example.com",
		strings.Repeat("a", 250) + "@example.com",
	}
	for _, raw := range invalidEmails {
		if got, ok := identity.NormalizeEmail(raw); ok {
			t.Errorf("NormalizeEmail(%q) unexpectedly succeeded => %q", raw, got)
		}
	}

	// 12–128 个 Unicode 标量值且不裁剪/不强制组合。
	validPasswords := []string{
		"abcdefghijkl",
		strings.Repeat("x", 128),
		strings.Repeat("密", 12),    // 12 scalars, 36 bytes
		strings.Repeat(" ", 12),    // 允许全空格
		"  leading and trailing  ", // 原样保留
	}
	for _, pw := range validPasswords {
		if appErr := identity.ValidatePassword(pw); appErr != nil {
			t.Errorf("ValidatePassword(%q) error=%v", pw, appErr)
		}
	}
	invalidPasswords := []struct {
		name string
		pw   string
		code core.FieldErrorCode
	}{
		{"empty", "", core.FieldRequired},
		{"11 scalars", strings.Repeat("a", 11), core.FieldTooShort},
		{"11 multibyte scalars", strings.Repeat("密", 11), core.FieldTooShort},
		{"129 scalars", strings.Repeat("a", 129), core.FieldTooLong},
		{"invalid utf8", "aaaaaaaaaaaa\xff", core.FieldInvalidFormat},
	}
	for _, tc := range invalidPasswords {
		appErr := identity.ValidatePassword(tc.pw)
		if appErr == nil || appErr.Code != core.CodeValidationError || len(appErr.Fields) != 1 ||
			appErr.Fields[0].Field != "password" || appErr.Fields[0].Code != tc.code {
			t.Errorf("%s: ValidatePassword error=%+v", tc.name, appErr)
		}
	}
	if utf8.RuneCountInString(strings.Repeat("密", 12)) != 12 {
		t.Fatal("test assumption broken")
	}
}

func TestStoreSecuritySettingsProvider(t *testing.T) {
	testdb.EachDialect(t, func(t *testing.T, db *testdb.DB) {
		st := db.Open(t)
		env := newTestEnv(t, st)
		provider := identity.StoreSecuritySettingsProvider{DB: st}
		got, err := provider.SecuritySettings(env.ctx)
		if err != nil || got != (identity.SecuritySettings{}) {
			t.Fatalf("default settings = (%+v,%v), want zero", got, err)
		}
		env.writeSettings(`{"security":{"registration_enabled":true,"single_session":true,"otp_enabled":true},"system_name":"x"}`)
		got, err = provider.SecuritySettings(env.ctx)
		if err != nil || !got.RegistrationEnabled || !got.SingleSession || !got.OTPEnabled {
			t.Fatalf("full settings = (%+v,%v)", got, err)
		}
		env.writeSettings(`{"security":{"single_session":true}}`)
		got, err = provider.SecuritySettings(env.ctx)
		if err != nil || got.RegistrationEnabled || !got.SingleSession || got.OTPEnabled {
			t.Fatalf("partial settings = (%+v,%v)", got, err)
		}
		env.writeSettings(`{invalid-json`)
		if _, err := provider.SecuritySettings(env.ctx); err == nil {
			t.Fatal("invalid settings document must fail closed")
		}
	})
}

func TestRegisterFirstUserBootstrapAndRegistrationSwitch(t *testing.T) {
	eachDialect(t, func(t *testing.T, env *testEnv) {
		first := env.mustRegister("  Admin@Example.COM ", testPassword, "  Admin  ")
		if !first.FirstUser || first.User.Email != "admin@example.com" || first.User.DisplayName != "Admin" ||
			!first.User.IsActive || first.User.CreatedAt.IsZero() || first.User.PasswordChangedAt.IsZero() {
			t.Fatalf("first register result = %+v", first)
		}
		if !core.ValidateUUIDv7(first.User.ID) {
			t.Fatalf("user id not UUIDv7: %q", first.User.ID)
		}
		hash := env.queryString("SELECT password_hash FROM users WHERE id = ?", first.User.ID)
		if hash == testPassword || !strings.HasPrefix(hash, "$argon2id$v=19$m=65536,t=3,p=4$") {
			t.Fatalf("unexpected stored password_hash shape: %q", hash)
		}
		if rows := env.queryInt("SELECT COUNT(*) FROM users WHERE id = ? AND password_changed_at IS NOT NULL AND deleted_at IS NULL", first.User.ID); rows != 1 {
			t.Fatalf("user timestamps missing rows=%d", rows)
		}
		if n := env.queryInt("SELECT COUNT(*) FROM roles WHERE team_id IS NULL AND template_key = 'platform_admin' AND is_builtin = 1"); n != 1 {
			t.Fatalf("platform_admin role rows=%d", n)
		}
		if n := env.queryInt(`SELECT COUNT(*) FROM role_permissions rp JOIN roles r ON r.id = rp.role_id
			WHERE r.template_key = 'platform_admin' AND r.team_id IS NULL AND rp.permission = '*'`); n != 1 {
			t.Fatalf("platform_admin permission rows=%d", n)
		}
		if n := env.queryInt(`SELECT COUNT(*) FROM user_roles ur JOIN roles r ON r.id = ur.role_id
			WHERE ur.user_id = ? AND r.template_key = 'platform_admin' AND r.team_id IS NULL`, first.User.ID); n != 1 {
			t.Fatalf("first user admin assignment rows=%d", n)
		}

		// 默认 registration_enabled=false：第二个用户被拒绝且不执行口令哈希。
		env.fh.reset()
		_, appErr := env.svc.Register(env.ctx, identity.RegisterInput{Email: "user2@example.com", Password: testPassword})
		requireCode(t, appErr, core.CodeFeatureDisabled)
		if env.fh.hashCount() != 0 {
			t.Fatalf("closed registration hashed password %d times", env.fh.hashCount())
		}
		if n := env.queryInt("SELECT COUNT(*) FROM users"); n != 1 {
			t.Fatalf("users after closed registration = %d", n)
		}

		// 打开 registration_enabled 后允许普通用户注册（不授予平台管理员）。
		env.writeSettings(`{"security":{"registration_enabled":true}}`)
		second := env.mustRegister("User2@Example.com", testPassword2, "")
		if second.FirstUser || second.User.Email != "user2@example.com" || second.User.DisplayName != "" {
			t.Fatalf("second register result = %+v", second)
		}
		if n := env.queryInt(`SELECT COUNT(*) FROM user_roles WHERE user_id = ?`, second.User.ID); n != 0 {
			t.Fatalf("second user unexpectedly got roles: %d", n)
		}

		// 邮箱大小写归一化后唯一冲突 -> 409 CONFLICT。
		_, appErr = env.svc.Register(env.ctx, identity.RegisterInput{Email: "USER2@example.com", Password: testPassword})
		requireCode(t, appErr, core.CodeConflict)

		// 字段校验返回排序后的 422 字段集合，且不写库。
		_, appErr = env.svc.Register(env.ctx, identity.RegisterInput{
			Email: "bad", Password: "short", DisplayName: strings.Repeat("名", identity.MaxDisplayNameScalars+1),
		})
		requireCode(t, appErr, core.CodeValidationError)
		if len(appErr.Fields) != 3 ||
			appErr.Fields[0].Field != "display_name" || appErr.Fields[0].Code != core.FieldTooLong ||
			appErr.Fields[1].Field != "email" || appErr.Fields[1].Code != core.FieldInvalidFormat ||
			appErr.Fields[2].Field != "password" || appErr.Fields[2].Code != core.FieldTooShort {
			t.Fatalf("validation fields = %+v", appErr.Fields)
		}
		if n := env.queryInt("SELECT COUNT(*) FROM users"); n != 2 {
			t.Fatalf("users after invalid register = %d", n)
		}

		// 所有用户均软删除后也不允许重新引导首管理员。
		env.writeSettings(`{"security":{"registration_enabled":false}}`)
		env.exec("UPDATE users SET deleted_at = ?", env.nowMillis())
		_, appErr = env.svc.Register(env.ctx, identity.RegisterInput{Email: "takeover@example.com", Password: testPassword})
		requireCode(t, appErr, core.CodeFeatureDisabled)

		// 设置文档损坏 fail-closed（503），不泄露文档内容。
		env.writeSettings(`{broken`)
		_, appErr = env.svc.Register(env.ctx, identity.RegisterInput{Email: "x@example.com", Password: testPassword})
		requireCode(t, appErr, core.CodeServiceUnavailable)
	})
}

func TestConcurrentFirstUserRegistration(t *testing.T) {
	eachDialect(t, func(t *testing.T, env *testEnv) {
		env.fh.delay = 5 * time.Millisecond
		start := make(chan struct{})
		type outcome struct {
			res    identity.RegisterResult
			appErr *core.Error
		}
		results := make(chan outcome, 2)
		for _, email := range []string{"first-a@example.com", "first-b@example.com"} {
			go func(email string) {
				<-start
				res, appErr := env.svc.Register(env.ctx, identity.RegisterInput{Email: email, Password: testPassword})
				results <- outcome{res: res, appErr: appErr}
			}(email)
		}
		close(start)
		var winners int
		var disabled int
		for i := 0; i < 2; i++ {
			out := <-results
			if out.appErr == nil {
				winners++
				if !out.res.FirstUser {
					t.Fatalf("winner not FirstUser: %+v", out.res)
				}
				continue
			}
			if out.appErr.Code == core.CodeFeatureDisabled {
				disabled++
				continue
			}
			t.Fatalf("unexpected concurrent register error: %+v", out.appErr)
		}
		if winners != 1 || disabled != 1 {
			t.Fatalf("concurrent first registration winners=%d disabled=%d", winners, disabled)
		}
		if n := env.queryInt("SELECT COUNT(*) FROM users"); n != 1 {
			t.Fatalf("users after concurrent first registration = %d", n)
		}
		if n := env.queryInt("SELECT COUNT(*) FROM user_roles"); n != 1 {
			t.Fatalf("admin role assignments = %d", n)
		}
	})
}

func TestLoginUniformFailuresRehashAndSession(t *testing.T) {
	eachDialect(t, func(t *testing.T, env *testEnv) {
		user := env.mustRegister("admin@example.com", testPassword, "Admin").User
		env.fh.reset()
		env.audit.reset()

		wrongRes, wrongErr := env.svc.Login(env.ctx, "admin@example.com", "wrong password value")
		if wrongRes.Session != nil || wrongRes.MFARequired {
			t.Fatalf("wrong login result = %+v", wrongRes)
		}
		requireCode(t, wrongErr, core.CodeUnauthenticated)
		if calls := env.fh.verifyCallList(); len(calls) != 1 || calls[0] == env.fh.dummy() {
			t.Fatalf("wrong password verify calls not against user hash: %d", len(calls))
		}
		if n := env.queryInt("SELECT COUNT(*) FROM user_sessions"); n != 0 {
			t.Fatalf("sessions after wrong login = %d", n)
		}
		if n := env.queryInt("SELECT COUNT(*) FROM users WHERE last_login_at IS NULL"); n != 1 {
			t.Fatalf("last_login_at changed on failed login")
		}

		// 不存在/畸形邮箱/停用/软删除/SSO 空口令统一 dummy 验证并返回同一 401。
		originalHash := env.queryString("SELECT password_hash FROM users WHERE id = ?", user.ID)
		uniformCases := []struct {
			name     string
			setup    func()
			restore  func()
			email    string
			password string
		}{
			{"unknown email", func() {}, func() {}, "nobody@example.com", testPassword},
			{"malformed email", func() {}, func() {}, "not-an-email", testPassword},
			{"disabled", func() { env.exec("UPDATE users SET is_active = 0 WHERE id = ?", user.ID) },
				func() { env.exec("UPDATE users SET is_active = 1 WHERE id = ?", user.ID) },
				"admin@example.com", testPassword},
			{"deleted", func() { env.exec("UPDATE users SET deleted_at = ? WHERE id = ?", env.nowMillis(), user.ID) },
				func() { env.exec("UPDATE users SET deleted_at = NULL WHERE id = ?", user.ID) },
				"admin@example.com", testPassword},
			{"empty password hash", func() { env.exec("UPDATE users SET password_hash = '' WHERE id = ?", user.ID) },
				func() { env.exec("UPDATE users SET password_hash = ? WHERE id = ?", originalHash, user.ID) },
				"admin@example.com", testPassword},
		}
		for _, tc := range uniformCases {
			tc.setup()
			env.fh.reset()
			_, appErr := env.svc.Login(env.ctx, tc.email, tc.password)
			requireCode(t, appErr, core.CodeUnauthenticated)
			if appErr.Message != wrongErr.Message {
				t.Fatalf("%s message=%q want %q", tc.name, appErr.Message, wrongErr.Message)
			}
			calls := env.fh.verifyCallList()
			if len(calls) != 1 || calls[0] != env.fh.dummy() {
				t.Fatalf("%s did not verify dummy hash (calls=%d)", tc.name, len(calls))
			}
			tc.restore()
		}
		env.exec("UPDATE users SET is_active = 1, deleted_at = NULL WHERE id = ?", user.ID)
		// 用确认口令正确的用户继续验证成功登录。
		env.writeSettings(`{"security":{"registration_enabled":true}}`)
		env.fh.reset()
		other := env.mustRegister("other@example.com", testPassword2, "").User
		env.exec("UPDATE users SET deleted_at = ? WHERE id = ?", env.nowMillis(), other.ID)
		env.fh.reset()
		_, appErr := env.svc.Login(env.ctx, "other@example.com", testPassword2)
		requireCode(t, appErr, core.CodeUnauthenticated)
		if calls := env.fh.verifyCallList(); len(calls) != 1 || calls[0] != env.fh.dummy() {
			t.Fatalf("deleted user did not verify dummy: %v", calls)
		}

		// 登录仅做最大长度保护：>1024 字节返回 422 且不触发 KDF。
		env.fh.reset()
		_, appErr = env.svc.Login(env.ctx, "admin@example.com", strings.Repeat("a", crypto.MaxPasswordBytes+1))
		requireCode(t, appErr, core.CodeValidationError)
		if len(appErr.Fields) != 1 || appErr.Fields[0].Field != "password" || appErr.Fields[0].Code != core.FieldTooLong {
			t.Fatalf("oversized login fields = %+v", appErr.Fields)
		}
		if len(env.fh.verifyCallList()) != 0 {
			t.Fatal("oversized login password reached KDF")
		}

		// 恢复 admin 的可用口令哈希后验证成功登录、PHC 重哈希与会话字段。
		env.fh.reset()
		env.writeSettings(`{"security":{"registration_enabled":true}}`)
		admin := env.mustRegister("admin2@example.com", testPassword, "Admin").User
		env.fh.reset()
		env.audit.reset()
		res := env.mustLogin("  ADMIN2@Example.com ", testPassword)
		if res.MFARequired || res.Session == nil {
			t.Fatalf("login result = %+v", res)
		}
		token := res.Session.Token
		if !httpx.IsValidSessionToken(token) || len(token) != 48 || !strings.HasPrefix(token, "cnxs_") {
			t.Fatalf("session token format invalid: len=%d", len(token))
		}
		info, err := env.svc.ValidateSession(env.ctx, token)
		if err != nil || info.UserID != admin.ID || info.SessionID != res.Session.ID {
			t.Fatalf("ValidateSession = (%+v,%v)", info, err)
		}
		storedHash := env.queryString("SELECT token_hash FROM user_sessions WHERE id = ?", res.Session.ID)
		if storedHash != identity.HashToken(token) || len(storedHash) != 64 || storedHash == token {
			t.Fatalf("stored token_hash invalid: %q", storedHash)
		}
		if strings.Contains(storedHash, token) {
			t.Fatal("plaintext token leaked into token_hash")
		}
		if diff := int64(env.queryInt("SELECT expires_at - created_at FROM user_sessions WHERE id = ?", res.Session.ID)); diff != identity.SessionAbsoluteTTL.Milliseconds() {
			t.Fatalf("session absolute ttl = %d ms, want %d", diff, identity.SessionAbsoluteTTL.Milliseconds())
		}
		if diff := env.queryInt("SELECT last_seen_at - created_at FROM user_sessions WHERE id = ?", res.Session.ID); diff != 0 {
			t.Fatalf("last_seen_at - created_at = %d, want 0", diff)
		}
		if n := env.queryInt("SELECT COUNT(*) FROM users WHERE id = ? AND last_login_at IS NOT NULL", admin.ID); n != 1 {
			t.Fatal("last_login_at not updated")
		}
		body, _ := json.Marshal(res.User)
		if strings.Contains(string(body), `"password_hash"`) || strings.Contains(string(body), testPassword) || strings.Contains(string(body), token) {
			t.Fatalf("user JSON leaked secret fields: %s", body)
		}
		if n := env.queryInt("SELECT COUNT(*) FROM users WHERE password_hash = ? OR email = ? OR display_name = ?",
			testPassword, testPassword, testPassword); n != 0 {
			t.Fatal("password leaked into users table")
		}
		events := env.audit.snapshot()
		if len(events) == 0 || events[len(events)-1].Action != "auth.login" || events[len(events)-1].Outcome != "success" {
			t.Fatalf("login audit events = %+v", events)
		}
		auditJSON, _ := json.Marshal(events)
		for _, secret := range []string{token, testPassword, storedHash, "ADMIN2@Example.com"} {
			if strings.Contains(string(auditJSON), secret) {
				t.Fatalf("audit leaked secret %q: %s", secret, auditJSON)
			}
		}

		// 参数低于默认值时登录成功后在事务外重新哈希并更新 password_hash。
		oldHash := env.queryString("SELECT password_hash FROM users WHERE id = ?", admin.ID)
		genBefore := env.queryInt("SELECT session_generation FROM users WHERE id = ?", admin.ID)
		env.fh.reset()
		env.fh.needsRehash = true
		rehashRes := env.mustLogin("admin2@example.com", testPassword)
		if rehashRes.Session == nil {
			t.Fatal("rehash login did not issue session")
		}
		env.fh.needsRehash = false
		newHash := env.queryString("SELECT password_hash FROM users WHERE id = ?", admin.ID)
		if newHash == oldHash || newHash == testPassword {
			t.Fatalf("password_hash not rehashed: old=%q new=%q", oldHash, newHash)
		}
		if gen := env.queryInt("SELECT session_generation FROM users WHERE id = ?", admin.ID); gen != genBefore {
			t.Fatalf("rehash changed session_generation: %d -> %d", genBefore, gen)
		}
		if res2 := env.mustLogin("admin2@example.com", testPassword); res2.Session == nil {
			t.Fatal("login after rehash failed")
		}
	})
}

func TestSessionExpiryIdleGenerationAndRevocation(t *testing.T) {
	eachDialect(t, func(t *testing.T, env *testEnv) {
		user := env.mustRegister("session@example.com", testPassword, "").User
		login := env.mustLogin("session@example.com", testPassword)
		if login.Session == nil {
			t.Fatal("login did not issue session")
		}
		session := *login.Session
		if _, err := env.svc.ValidateSession(env.ctx, session.Token); err != nil {
			t.Fatalf("fresh session invalid: %v", err)
		}
		now := env.nowMillis()

		// 空闲超时：last_seen_at 超过 60 分钟。
		env.exec("UPDATE user_sessions SET last_seen_at = ? WHERE id = ?", now-identity.SessionIdleTimeout.Milliseconds()-1000, session.ID)
		if _, err := env.svc.ValidateSession(env.ctx, session.Token); !errors.Is(err, identity.ErrSessionInvalid) {
			t.Fatalf("idle-expired session err=%v, want ErrSessionInvalid", err)
		}
		env.exec("UPDATE user_sessions SET last_seen_at = ? WHERE id = ?", now, session.ID)

		// 绝对过期：expires_at <= now（严格大于才有效）。
		env.exec("UPDATE user_sessions SET expires_at = ? WHERE id = ?", now, session.ID)
		if _, err := env.svc.ValidateSession(env.ctx, session.Token); !errors.Is(err, identity.ErrSessionInvalid) {
			t.Fatalf("absolute-expired session err=%v, want ErrSessionInvalid", err)
		}
		env.exec("UPDATE user_sessions SET expires_at = ? WHERE id = ?", now+identity.SessionAbsoluteTTL.Milliseconds(), session.ID)

		// last_seen_at=NULL 时空闲基准回退 created_at。
		env.exec("UPDATE user_sessions SET last_seen_at = NULL, created_at = ? WHERE id = ?",
			now-identity.SessionIdleTimeout.Milliseconds()-1000, session.ID)
		if _, err := env.svc.ValidateSession(env.ctx, session.Token); !errors.Is(err, identity.ErrSessionInvalid) {
			t.Fatalf("null last_seen_at idle fallback err=%v, want ErrSessionInvalid", err)
		}

		// NULL last_seen_at 但 created_at 在节流窗口外且未超空闲：校验成功并写回 last_seen_at。
		env.exec("UPDATE user_sessions SET last_seen_at = NULL, created_at = ?, expires_at = ? WHERE id = ?",
			now-10*60*1000, now+identity.SessionAbsoluteTTL.Milliseconds(), session.ID)
		info, err := env.svc.ValidateSession(env.ctx, session.Token)
		if err != nil {
			t.Fatalf("valid null last_seen_at err=%v", err)
		}
		updated := env.queryInt("SELECT last_seen_at FROM user_sessions WHERE id = ?", session.ID)
		if updated <= now-10*60*1000 || updated == 0 {
			t.Fatalf("last_seen_at not updated by throttle: %d", updated)
		}
		// 立即再次校验不重复写（5 分钟节流）。
		if _, err := env.svc.ValidateSession(env.ctx, session.Token); err != nil {
			t.Fatalf("second validate err=%v", err)
		}
		if again := env.queryInt("SELECT last_seen_at FROM user_sessions WHERE id = ?", session.ID); again != updated {
			t.Fatalf("last_seen_at changed within throttle: %d -> %d", updated, again)
		}
		if info.UserID != user.ID {
			t.Fatalf("session user = %q want %q", info.UserID, user.ID)
		}

		// 代际不匹配。
		env.exec("UPDATE users SET session_generation = session_generation + 1 WHERE id = ?", user.ID)
		if _, err := env.svc.ValidateSession(env.ctx, session.Token); !errors.Is(err, identity.ErrSessionInvalid) {
			t.Fatalf("generation mismatch err=%v, want ErrSessionInvalid", err)
		}
		env.exec("UPDATE users SET session_generation = session_generation - 1 WHERE id = ?", user.ID)

		// 用户停用/软删除。
		env.exec("UPDATE users SET is_active = 0 WHERE id = ?", user.ID)
		if _, err := env.svc.ValidateSession(env.ctx, session.Token); !errors.Is(err, identity.ErrSessionInvalid) {
			t.Fatalf("disabled user err=%v, want ErrSessionInvalid", err)
		}
		env.exec("UPDATE users SET is_active = 1, deleted_at = ? WHERE id = ?", now, user.ID)
		if _, err := env.svc.ValidateSession(env.ctx, session.Token); !errors.Is(err, identity.ErrSessionInvalid) {
			t.Fatalf("deleted user err=%v, want ErrSessionInvalid", err)
		}
		env.exec("UPDATE users SET deleted_at = NULL WHERE id = ?", user.ID)

		// 令牌格式非法/未知会话。
		for _, bad := range []string{"", "cnxs_short", "cnxs_" + strings.Repeat("A", 43), "not-a-token"} {
			if _, err := env.svc.ValidateSession(env.ctx, bad); !errors.Is(err, identity.ErrSessionInvalid) {
				t.Fatalf("ValidateSession(%q) err=%v, want ErrSessionInvalid", bad, err)
			}
		}

		// 吊销原因常量校验与幂等吊销。
		if _, appErr := env.svc.RevokeUserSessions(env.ctx, user.ID, identity.RevokeReason("bogus")); appErr == nil || appErr.Code != core.CodeValidationError {
			t.Fatalf("invalid revoke reason error=%+v", appErr)
		}
		env.audit.reset()
		if appErr := env.svc.RevokeSession(env.ctx, session.ID, identity.RevokeReasonAdminRevoke); appErr != nil {
			t.Fatalf("RevokeSession: %v", appErr)
		}
		if _, err := env.svc.ValidateSession(env.ctx, session.Token); !errors.Is(err, identity.ErrSessionInvalid) {
			t.Fatalf("revoked session err=%v", err)
		}
		if reason := env.queryString("SELECT revoked_reason FROM user_sessions WHERE id = ?", session.ID); reason != "admin_revoke" {
			t.Fatalf("revoked_reason=%q", reason)
		}
		if appErr := env.svc.RevokeSession(env.ctx, session.ID, identity.RevokeReasonAdminRevoke); appErr != nil {
			t.Fatalf("idempotent RevokeSession: %v", appErr)
		}
		if events := env.audit.snapshot(); len(events) != 1 || events[0].Action != "auth.session.revoked" {
			t.Fatalf("revoke audit events = %+v", events)
		}
	})
}

func TestSingleSessionLogoutAndLogoutAll(t *testing.T) {
	eachDialect(t, func(t *testing.T, env *testEnv) {
		user := env.mustRegister("single@example.com", testPassword, "").User
		s1 := *env.mustLogin("single@example.com", testPassword).Session
		s2 := *env.mustLogin("single@example.com", testPassword).Session
		for _, s := range []identity.Session{s1, s2} {
			if _, err := env.svc.ValidateSession(env.ctx, s.Token); err != nil {
				t.Fatalf("multi-session invalid: %v", err)
			}
		}
		env.writeSettings(`{"security":{"registration_enabled":true,"single_session":true}}`)
		s3 := *env.mustLogin("single@example.com", testPassword).Session
		for _, s := range []identity.Session{s1, s2} {
			if _, err := env.svc.ValidateSession(env.ctx, s.Token); !errors.Is(err, identity.ErrSessionInvalid) {
				t.Fatalf("old session still valid under single_session")
			}
			if reason := env.queryString("SELECT revoked_reason FROM user_sessions WHERE id = ?", s.ID); reason != "single_session" {
				t.Fatalf("old session revoked_reason=%q, want single_session", reason)
			}
		}
		if _, err := env.svc.ValidateSession(env.ctx, s3.Token); err != nil {
			t.Fatalf("newest session invalid: %v", err)
		}
		if gen := env.queryInt("SELECT generation FROM user_sessions WHERE id = ?", s3.ID); gen != 1 {
			t.Fatalf("new session generation=%d want 1", gen)
		}
		if gen := env.queryInt("SELECT session_generation FROM users WHERE id = ?", user.ID); gen != 1 {
			t.Fatalf("single_session changed generation=%d", gen)
		}

		// 登出当前会话：revoked_reason=logout，generation 不变，幂等。
		env.audit.reset()
		if appErr := env.svc.Logout(env.ctx, s3.ID); appErr != nil {
			t.Fatalf("Logout: %v", appErr)
		}
		if _, err := env.svc.ValidateSession(env.ctx, s3.Token); !errors.Is(err, identity.ErrSessionInvalid) {
			t.Fatalf("logged out session still valid")
		}
		if reason := env.queryString("SELECT revoked_reason FROM user_sessions WHERE id = ?", s3.ID); reason != "logout" {
			t.Fatalf("logout revoked_reason=%q", reason)
		}
		if appErr := env.svc.Logout(env.ctx, s3.ID); appErr != nil {
			t.Fatalf("idempotent Logout: %v", appErr)
		}
		if events := env.audit.snapshot(); len(events) != 1 || events[0].Action != "auth.logout" {
			t.Fatalf("logout audit events = %+v", events)
		}

		// 多会话下全部登出，只影响该用户。
		env.writeSettings(`{"security":{"registration_enabled":true,"single_session":false}}`)
		s4 := *env.mustLogin("single@example.com", testPassword).Session
		s5 := *env.mustLogin("single@example.com", testPassword).Session
		env.writeSettings(`{"security":{"registration_enabled":true,"single_session":false}}`)
		otherUser := env.mustRegister("other@example.com", testPassword2, "").User
		otherSession := *env.mustLogin("other@example.com", testPassword2).Session
		if appErr := env.svc.LogoutAll(env.ctx, user.ID); appErr != nil {
			t.Fatalf("LogoutAll: %v", appErr)
		}
		for _, s := range []identity.Session{s4, s5} {
			if _, err := env.svc.ValidateSession(env.ctx, s.Token); !errors.Is(err, identity.ErrSessionInvalid) {
				t.Fatalf("session still valid after logout_all")
			}
			if reason := env.queryString("SELECT revoked_reason FROM user_sessions WHERE id = ?", s.ID); reason != "logout_all" {
				t.Fatalf("logout_all revoked_reason=%q", reason)
			}
		}
		if gen := env.queryInt("SELECT session_generation FROM users WHERE id = ?", user.ID); gen != 1 {
			t.Fatalf("logout_all changed generation=%d", gen)
		}
		if _, err := env.svc.ValidateSession(env.ctx, otherSession.Token); err != nil {
			t.Fatalf("logout_all revoked other user's session: %v", err)
		}
		_ = otherUser
		if appErr := env.svc.LogoutAll(env.ctx, user.ID); appErr != nil {
			t.Fatalf("idempotent LogoutAll: %v", appErr)
		}
	})
}

func TestRotateSessionConcurrentOnlyOneWins(t *testing.T) {
	eachDialect(t, func(t *testing.T, env *testEnv) {
		user := env.mustRegister("rotate-race@example.com", testPassword, "").User
		old := *env.mustLogin("rotate-race@example.com", testPassword).Session
		const workers = 6
		start := make(chan struct{})
		type rotateOutcome struct {
			session identity.Session
			appErr  *core.Error
		}
		outcomes := make(chan rotateOutcome, workers)
		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				session, appErr := env.svc.RotateSession(env.ctx, old.ID, identity.RevokeReasonTOTPChanged)
				outcomes <- rotateOutcome{session: session, appErr: appErr}
			}()
		}
		close(start)
		wg.Wait()
		close(outcomes)
		var winners []identity.Session
		rejected := 0
		for out := range outcomes {
			if out.appErr == nil {
				winners = append(winners, out.session)
				continue
			}
			if out.appErr.Code != core.CodeUnauthenticated {
				t.Fatalf("concurrent rotate unexpected error: %+v", out.appErr)
			}
			rejected++
		}
		if len(winners) != 1 || rejected != workers-1 {
			t.Fatalf("concurrent rotate winners=%d rejected=%d, want 1/%d", len(winners), rejected, workers-1)
		}
		if _, err := env.svc.ValidateSession(env.ctx, old.Token); !errors.Is(err, identity.ErrSessionInvalid) {
			t.Fatalf("old rotated session still valid: %v", err)
		}
		if _, err := env.svc.ValidateSession(env.ctx, winners[0].Token); err != nil {
			t.Fatalf("winning rotated session invalid: %v", err)
		}
		if n := env.queryInt("SELECT COUNT(*) FROM user_sessions WHERE user_id = ? AND revoked_at IS NULL", user.ID); n != 1 {
			t.Fatalf("active sessions after concurrent rotate = %d, want 1", n)
		}
		if reason := env.queryString("SELECT revoked_reason FROM user_sessions WHERE id = ?", old.ID); reason != "totp_changed" {
			t.Fatalf("old session revoked_reason=%q", reason)
		}
	})
}

func TestRotateSessionAndAdminResetPassword(t *testing.T) {
	eachDialect(t, func(t *testing.T, env *testEnv) {
		user := env.mustRegister("rotate@example.com", testPassword, "").User
		old := *env.mustLogin("rotate@example.com", testPassword).Session
		rotated, appErr := env.svc.RotateSession(env.ctx, old.ID, identity.RevokeReasonTOTPChanged)
		if appErr != nil {
			t.Fatalf("RotateSession: %v", appErr)
		}
		if rotated.Token == old.Token || rotated.ID == old.ID {
			t.Fatal("RotateSession reused token/session id")
		}
		if _, err := env.svc.ValidateSession(env.ctx, old.Token); !errors.Is(err, identity.ErrSessionInvalid) {
			t.Fatalf("old rotated session still valid: %v", err)
		}
		if reason := env.queryString("SELECT revoked_reason FROM user_sessions WHERE id = ?", old.ID); reason != "totp_changed" {
			t.Fatalf("rotation revoked_reason=%q", reason)
		}
		if _, err := env.svc.ValidateSession(env.ctx, rotated.Token); err != nil {
			t.Fatalf("rotated session invalid: %v", err)
		}
		if gen := env.queryInt("SELECT generation FROM user_sessions WHERE id = ?", rotated.ID); gen != 1 {
			t.Fatalf("rotated generation=%d", gen)
		}
		if _, appErr := env.svc.RotateSession(env.ctx, rotated.ID, identity.RevokeReason("bogus")); appErr == nil || appErr.Code != core.CodeValidationError {
			t.Fatalf("invalid rotate reason error=%+v", appErr)
		}
		if _, err := env.svc.ValidateSession(env.ctx, rotated.Token); err != nil {
			t.Fatalf("invalid rotate attempt revoked session: %v", err)
		}

		// 管理员重置密码：递增代际、吊销全部会话、不签发会话、不创建 password_reset 挑战。
		oldHash := env.queryString("SELECT password_hash FROM users WHERE id = ?", user.ID)
		env.audit.reset()
		appErr = env.svc.AdminResetPassword(env.ctx, "admin-actor", user.ID, "short")
		requireCode(t, appErr, core.CodeValidationError)
		if len(appErr.Fields) != 1 || appErr.Fields[0].Field != "password" || appErr.Fields[0].Code != core.FieldTooShort {
			t.Fatalf("reset weak password fields=%+v", appErr.Fields)
		}
		if gen := env.queryInt("SELECT session_generation FROM users WHERE id = ?", user.ID); gen != 1 {
			t.Fatalf("weak reset changed generation=%d", gen)
		}
		if _, err := env.svc.ValidateSession(env.ctx, rotated.Token); err != nil {
			t.Fatalf("weak reset revoked session: %v", err)
		}

		newPassword := "brand new long passphrase"
		if appErr := env.svc.AdminResetPassword(env.ctx, "admin-actor", user.ID, newPassword); appErr != nil {
			t.Fatalf("AdminResetPassword: %v", appErr)
		}
		if gen := env.queryInt("SELECT session_generation FROM users WHERE id = ?", user.ID); gen != 2 {
			t.Fatalf("session_generation=%d want 2", gen)
		}
		newHash := env.queryString("SELECT password_hash FROM users WHERE id = ?", user.ID)
		if newHash == oldHash || newHash == newPassword {
			t.Fatal("admin reset did not replace password_hash")
		}
		if n := env.queryInt("SELECT COUNT(*) FROM users WHERE id = ? AND password_changed_at IS NOT NULL", user.ID); n != 1 {
			t.Fatal("password_changed_at not set")
		}
		if _, err := env.svc.ValidateSession(env.ctx, rotated.Token); !errors.Is(err, identity.ErrSessionInvalid) {
			t.Fatalf("session valid after admin reset")
		}
		if reason := env.queryString("SELECT revoked_reason FROM user_sessions WHERE id = ?", rotated.ID); reason != "admin_reset" {
			t.Fatalf("admin reset revoked_reason=%q", reason)
		}
		if n := env.queryInt("SELECT COUNT(*) FROM user_sessions WHERE user_id = ? AND revoked_at IS NULL", user.ID); n != 0 {
			t.Fatalf("active sessions after reset=%d, want 0", n)
		}
		if n := env.queryInt("SELECT COUNT(*) FROM auth_challenges WHERE purpose = 'password_reset'"); n != 0 {
			t.Fatalf("password_reset challenges created=%d, want 0", n)
		}
		if _, appErr := env.svc.Login(env.ctx, "rotate@example.com", testPassword); appErr == nil || appErr.Code != core.CodeUnauthenticated {
			t.Fatalf("old password login error=%+v", appErr)
		}
		relogin := env.mustLogin("rotate@example.com", newPassword)
		if relogin.Session == nil {
			t.Fatal("login with new password did not issue session")
		}
		if gen := env.queryInt("SELECT generation FROM user_sessions WHERE id = ?", relogin.Session.ID); gen != 2 {
			t.Fatalf("relogin generation=%d want 2", gen)
		}
		events := env.audit.snapshot()
		var resetEvent *identity.AuditEvent
		for i := range events {
			if events[i].Action == identity.AuditActionUserPasswordReset {
				resetEvent = &events[i]
			}
		}
		if resetEvent == nil || resetEvent.ActorID != "admin-actor" || resetEvent.ResourceID != user.ID ||
			resetEvent.Outcome != "success" {
			t.Fatalf("reset audit event = %+v (all=%+v)", resetEvent, events)
		}
		auditJSON, _ := json.Marshal(events)
		for _, secret := range []string{newPassword, testPassword, oldHash, newHash} {
			if strings.Contains(string(auditJSON), secret) {
				t.Fatalf("audit leaked secret %q: %s", secret, auditJSON)
			}
		}

		// 已删除/不存在用户 -> 404 NOT_FOUND，不创建挑战。
		env.exec("UPDATE users SET deleted_at = ? WHERE id = ?", env.nowMillis(), user.ID)
		requireCode(t, env.svc.AdminResetPassword(env.ctx, "admin-actor", user.ID, newPassword), core.CodeNotFound)
		requireCode(t, env.svc.AdminResetPassword(env.ctx, "admin-actor", core.MustUUIDv7().String(), newPassword), core.CodeNotFound)
	})
}

func TestLoginMFABranchAndChallenges(t *testing.T) {
	eachDialect(t, func(t *testing.T, env *testEnv) {
		user := env.mustRegister("mfa@example.com", testPassword, "").User
		now := env.nowMillis()
		env.exec(`INSERT INTO user_totp (user_id, secret_encrypted, enabled, confirmed_at, last_used_at, created_at, updated_at)
			VALUES (?, '{"v":1}', 1, ?, NULL, ?, ?)`, user.ID, now, now, now)

		// otp_enabled=false（默认）：即使 user_totp.enabled=1 也不要求 MFA。
		login := env.mustLogin("mfa@example.com", testPassword)
		if login.MFARequired || login.Session == nil {
			t.Fatalf("otp disabled login = %+v", login)
		}
		if appErr := env.svc.Logout(env.ctx, login.Session.ID); appErr != nil {
			t.Fatalf("logout: %v", appErr)
		}

		env.writeSettings(`{"security":{"registration_enabled":true,"otp_enabled":true}}`)
		env.audit.reset()
		beforeLastLogin := env.queryInt("SELECT last_login_at FROM users WHERE id = ?", user.ID)
		beforeSessions := env.queryInt("SELECT COUNT(*) FROM user_sessions WHERE user_id = ?", user.ID)
		res, appErr := env.svc.Login(env.ctx, "mfa@example.com", testPassword)
		if appErr != nil {
			t.Fatalf("mfa login: %v", appErr)
		}
		if !res.MFARequired || res.Session != nil || len(res.ChallengeToken) != 48 ||
			!strings.HasPrefix(res.ChallengeToken, "cnxc_") || res.ChallengeExpiresAt.IsZero() {
			t.Fatalf("mfa login result = %+v", res)
		}
		if got := env.queryInt("SELECT COUNT(*) FROM user_sessions WHERE user_id = ?", user.ID); got != beforeSessions {
			t.Fatalf("MFA-required login created session: %d -> %d", beforeSessions, got)
		}
		if got := env.queryInt("SELECT last_login_at FROM users WHERE id = ?", user.ID); got != beforeLastLogin {
			t.Fatalf("MFA-required login updated last_login_at: %d -> %d", beforeLastLogin, got)
		}
		if n := env.queryInt("SELECT COUNT(*) FROM auth_challenges WHERE user_id = ? AND purpose = 'mfa_login'", user.ID); n != 1 {
			t.Fatalf("mfa_login challenges=%d", n)
		}
		row := struct {
			purpose   string
			tokenHash string
			attempts  int64
			ttl       int64
			consumed  any
		}{}
		var consumed *int64
		err := env.st.QueryRow(env.ctx, `SELECT purpose, token_hash, attempts, expires_at - created_at, consumed_at
			FROM auth_challenges WHERE user_id = ? AND purpose = 'mfa_login'`, user.ID).
			Scan(&row.purpose, &row.tokenHash, &row.attempts, &row.ttl, &consumed)
		if err != nil {
			t.Fatalf("query challenge: %v", err)
		}
		if row.tokenHash != identity.HashToken(res.ChallengeToken) || row.attempts != 0 ||
			row.ttl != identity.MFAChallengeTTL.Milliseconds() || consumed != nil {
			t.Fatalf("challenge row = %+v consumed=%v", row, consumed)
		}
		events := env.audit.snapshot()
		if len(events) == 0 || events[len(events)-1].Action != "auth.login.mfa_required" {
			t.Fatalf("mfa audit events = %+v", events)
		}
		auditJSON, _ := json.Marshal(events)
		if strings.Contains(string(auditJSON), res.ChallengeToken) || strings.Contains(string(auditJSON), testPassword) {
			t.Fatalf("audit leaked MFA challenge/password: %s", auditJSON)
		}
		if n := env.queryInt("SELECT COUNT(*) FROM auth_challenges WHERE purpose = 'password_reset'"); n != 0 {
			t.Fatalf("password_reset challenges=%d", n)
		}
		// 挑战令牌为一次性高熵值，数据库只存哈希。
		if strings.Contains(row.tokenHash, res.ChallengeToken) || len(row.tokenHash) != 64 {
			t.Fatalf("challenge token_hash=%q", row.tokenHash)
		}

		// 用户 TOTP 未启用时，即使 otp_enabled=true 也直接签发会话。
		env.exec("UPDATE user_totp SET enabled = 0 WHERE user_id = ?", user.ID)
		after := env.mustLogin("mfa@example.com", testPassword)
		if after.MFARequired || after.Session == nil {
			t.Fatalf("disabled user_totp login = %+v", after)
		}
	})
}

func TestEnumerationTimingDummyAndKDFConcurrency(t *testing.T) {
	db := testdb.SQLite(t)
	st := db.Open(t)
	env := newTestEnv(t, st, identity.WithKDFConcurrency(2))
	env.mustRegister("timing@example.com", testPassword, "")
	env.fh.delay = 20 * time.Millisecond
	env.fh.reset()

	// 每次登录都经过同一 dummy/真实 Argon2id 延迟；在共享 CI 机器上取多次最小值，
	// 避免单次调度抖动造成假失败，同时仍断言两条路径都实际执行了 KDF。
	const timingRuns = 3
	var minUnknown, minWrong time.Duration
	for i := 0; i < timingRuns; i++ {
		startUnknown := time.Now()
		_, errUnknown := env.svc.Login(env.ctx, "nobody@example.com", "wrong password value")
		unknownDur := time.Since(startUnknown)
		if errUnknown == nil || errUnknown.Code != core.CodeUnauthenticated {
			t.Fatalf("unknown email login error = %+v", errUnknown)
		}
		startWrong := time.Now()
		_, errWrong := env.svc.Login(env.ctx, "timing@example.com", "wrong password value")
		wrongDur := time.Since(startWrong)
		if errWrong == nil || errWrong.Code != core.CodeUnauthenticated {
			t.Fatalf("wrong password login error = %+v", errWrong)
		}
		if i == 0 || unknownDur < minUnknown {
			minUnknown = unknownDur
		}
		if i == 0 || wrongDur < minWrong {
			minWrong = wrongDur
		}
	}
	if minUnknown < 15*time.Millisecond || minWrong < 15*time.Millisecond {
		t.Fatalf("login KDF skipped: unknown=%s wrong=%s", minUnknown, minWrong)
	}
	diff := minUnknown - minWrong
	if diff < 0 {
		diff = -diff
	}
	if diff > 30*time.Millisecond {
		t.Fatalf("unknown vs wrong-password timing diverged: unknown=%s wrong=%s", minUnknown, minWrong)
	}
	calls := env.fh.verifyCallList()
	if len(calls) != 2*timingRuns {
		t.Fatalf("dummy verification call count = %d, want %d", len(calls), 2*timingRuns)
	}
	for i := 0; i < len(calls); i += 2 {
		if calls[i] != env.fh.dummy() || calls[i+1] == env.fh.dummy() {
			t.Fatalf("dummy verification contract broken at pair %d", i/2)
		}
	}
	events := env.audit.snapshot()
	auditJSON, _ := json.Marshal(events)
	for _, secret := range []string{"nobody@example.com", "timing@example.com", "wrong password value", env.fh.dummy()} {
		if strings.Contains(string(auditJSON), secret) {
			t.Fatalf("audit leaked secret %q: %s", secret, auditJSON)
		}
	}

	// KDF 并发信号量：最多 2 个并发验证。
	env.fh.delay = 25 * time.Millisecond
	env.fh.reset()
	var wg sync.WaitGroup
	errs := make(chan *core.Error, 6)
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, appErr := env.svc.Login(env.ctx, "missing"+string(rune('a'+i))+"@example.com", "wrong password value")
			errs <- appErr
		}(i)
	}
	wg.Wait()
	close(errs)
	for appErr := range errs {
		if appErr == nil || appErr.Code != core.CodeUnauthenticated {
			t.Fatalf("concurrent login error=%+v", appErr)
		}
	}
	if max := env.fh.maxConcurrent(); max > 2 || max < 2 {
		t.Fatalf("KDF max concurrency=%d, want 2", max)
	}

	// 获取信号量期间上下文取消：快速返回服务不可用而不是阻塞。
	cancelSuite, err := crypto.NewDefaultSuite("")
	if err != nil {
		t.Fatal(err)
	}
	slowHasher := newFakeHasher()
	slowHasher.delay = 150 * time.Millisecond
	slowSvc, err := identity.New(st, cancelSuite, identity.WithPasswordHasher(slowHasher), identity.WithKDFConcurrency(1))
	if err != nil {
		t.Fatal(err)
	}
	blockingDone := make(chan struct{})
	go func() {
		defer close(blockingDone)
		_, _ = slowSvc.Login(env.ctx, "timing@example.com", testPassword)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for slowHasher.activeCount() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if slowHasher.activeCount() == 0 {
		t.Fatal("blocking login did not enter KDF")
	}
	canceledCtx, cancel := context.WithCancel(env.ctx)
	cancel()
	start := time.Now()
	_, appErr := slowSvc.Login(canceledCtx, "timing@example.com", testPassword)
	if time.Since(start) > 100*time.Millisecond {
		t.Fatalf("canceled KDF wait blocked for %s", time.Since(start))
	}
	if appErr == nil {
		t.Fatal("canceled login unexpectedly succeeded")
	}
	<-blockingDone
}

func TestAuthenticatorAndCookieHelpers(t *testing.T) {
	db := testdb.SQLite(t)
	st := db.Open(t)
	env := newTestEnv(t, st)
	env.mustRegister("cookie@example.com", testPassword, "")
	login := env.mustLogin("cookie@example.com", testPassword)
	token := login.Session.Token

	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	req.AddCookie(&http.Cookie{Name: identity.SessionCookieName, Value: token})
	principal, err := env.svc.Authenticate(env.ctx, req, httpx.RouteMeta{}, httpx.AuthMethodSession)
	if err != nil || principal.Method != httpx.AuthMethodSession || principal.ActorType != "user" ||
		principal.PrincipalID != login.Session.ID || principal.ActorID != login.User.ID {
		t.Fatalf("Authenticate = (%+v,%v)", principal, err)
	}
	if _, err := env.svc.Authenticate(env.ctx, req, httpx.RouteMeta{}, httpx.AuthMethodAPIKey); !errors.Is(err, httpx.ErrUnauthenticated) {
		t.Fatalf("wrong mode err=%v", err)
	}
	badReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	badReq.AddCookie(&http.Cookie{Name: identity.SessionCookieName, Value: "bad"})
	if _, err := env.svc.Authenticate(env.ctx, badReq, httpx.RouteMeta{}, httpx.AuthMethodSession); !errors.Is(err, httpx.ErrUnauthenticated) {
		t.Fatalf("malformed cookie err=%v", err)
	}

	csrf := identity.SessionCSRFToken(token)
	if len(csrf) != 43 || csrf != identity.SessionCSRFToken(token) {
		t.Fatalf("SessionCSRFToken invalid: %q", csrf)
	}

	// Cookie 属性：__Host-、HttpOnly/Secure/SameSite=Lax/Path=/、无 Domain、会话 Cookie。
	rec := httptest.NewRecorder()
	gotCSRF := identity.SetSessionCookies(rec, token)
	if gotCSRF != csrf {
		t.Fatalf("SetSessionCookies csrf=%q want %q", gotCSRF, csrf)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 2 {
		t.Fatalf("SetSessionCookies cookies=%d", len(cookies))
	}
	byName := map[string]*http.Cookie{}
	for _, c := range cookies {
		byName[c.Name] = c
	}
	sc := byName[identity.SessionCookieName]
	if sc == nil || sc.Value != token || !sc.HttpOnly || !sc.Secure || sc.SameSite != http.SameSiteLaxMode ||
		sc.Path != "/" || sc.Domain != "" || sc.MaxAge != 0 || !sc.Expires.IsZero() {
		t.Fatalf("session cookie attrs = %+v", sc)
	}
	cc := byName[identity.CSRFCookieName]
	if cc == nil || cc.Value != csrf || cc.HttpOnly || !cc.Secure || cc.SameSite != http.SameSiteLaxMode ||
		cc.Path != "/" || cc.Domain != "" || cc.MaxAge != 0 || !cc.Expires.IsZero() {
		t.Fatalf("csrf cookie attrs = %+v", cc)
	}

	preRec := httptest.NewRecorder()
	identity.SetPreAuthCookie(preRec, "cnxc_"+strings.Repeat("a", 43))
	preCookies := preRec.Result().Cookies()
	if len(preCookies) != 1 {
		t.Fatalf("preauth cookies=%d", len(preCookies))
	}
	pc := preCookies[0]
	if pc.Name != identity.PreAuthCookieName || !pc.HttpOnly || !pc.Secure ||
		pc.SameSite != http.SameSiteLaxMode || pc.Path != "/" || pc.Domain != "" || pc.MaxAge != 300 {
		t.Fatalf("preauth cookie attrs = %+v", pc)
	}

	clearRec := httptest.NewRecorder()
	identity.ClearAuthCookies(clearRec)
	clearCookies := clearRec.Result().Cookies()
	if len(clearCookies) != 4 {
		t.Fatalf("clear cookies=%d", len(clearCookies))
	}
	for _, c := range clearCookies {
		if c.MaxAge >= 0 || c.Value != "" || !c.Secure || c.Path != "/" || c.Domain != "" ||
			c.Expires.Year() != 1970 {
			t.Fatalf("clear cookie attrs = %+v", c)
		}
	}

	clientRec := httptest.NewRecorder()
	env.svc.ClearSessionCookie(clientRec, req)
	if got := clientRec.Result().Cookies(); len(got) != 3 {
		t.Fatalf("ClearSessionCookie cookies=%d", len(got))
	}
}

func TestRealArgon2WiringWithStore(t *testing.T) {
	db := testdb.SQLite(t)
	st := db.Open(t)
	suite, err := crypto.NewDefaultSuite("")
	if err != nil {
		t.Fatal(err)
	}
	audit := &auditRecorder{}
	svc, err := identity.New(st, suite, identity.WithAuditSink(audit))
	if err != nil {
		t.Fatalf("identity.New with real argon2id: %v", err)
	}
	env := &testEnv{t: t, ctx: context.Background(), st: st, audit: audit, svc: svc}
	user := env.mustRegister("real@example.com", testPassword, "Real").User
	hash := env.queryString("SELECT password_hash FROM users WHERE id = ?", user.ID)
	if !strings.HasPrefix(hash, "$argon2id$v=19$m=65536,t=3,p=4$") {
		t.Fatalf("password_hash not locked Argon2id PHC: %q", hash)
	}
	if hash == testPassword || len(hash) < 80 {
		t.Fatalf("unexpected password_hash: %q", hash)
	}
	login, appErr := svc.Login(env.ctx, "real@example.com", testPassword)
	if appErr != nil || login.Session == nil {
		t.Fatalf("real argon2 login = (%+v,%v)", login, appErr)
	}
	if _, err := svc.ValidateSession(env.ctx, login.Session.Token); err != nil {
		t.Fatalf("ValidateSession: %v", err)
	}
	if _, appErr := svc.Login(env.ctx, "real@example.com", "wrong password value"); appErr == nil || appErr.Code != core.CodeUnauthenticated {
		t.Fatalf("wrong password error=%+v", appErr)
	}
}

func TestServiceConstructorValidation(t *testing.T) {
	db := testdb.SQLite(t)
	st := db.Open(t)
	if _, err := identity.New(nil, nil); err == nil {
		t.Fatal("identity.New(nil,nil) succeeded")
	}
	suite, err := crypto.NewDefaultSuite("")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := identity.New(nil, suite); err == nil {
		t.Fatal("identity.New(nil store) succeeded")
	}
	if _, err := identity.New(st, nil); err == nil {
		t.Fatal("identity.New(nil suite) succeeded")
	}
}
